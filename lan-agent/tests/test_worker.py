"""Tests for the standalone SENTINELSCOPE LAN Agent worker without any web/DB imports."""

import http.server
import json
import socketserver
import threading

from sentinelscope.agent.worker import LanAgentWorker


class _MockTargetWebHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "AgentUnitWeb/1.0")
        self.end_headers()
        self.wfile.write(b"LAN target alive")

    def log_message(self, format, *args):
        return


def test_lan_agent_heartbeat_and_job_execution():
    recorded = {"heartbeat": None, "updates": []}

    with socketserver.TCPServer(("127.0.0.1", 0), _MockTargetWebHandler) as target_srv:
        target_port = target_srv.server_address[1]
        t_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
        t_thread.start()

        class _MockCloudHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                assert self.headers.get("Authorization") == "Bearer ssk_test_token"
                assert self.headers.get("X-Agent-Id") == "agt-unit1"

                if self.path == "/api/agent/heartbeat":
                    job = None
                    if recorded["heartbeat"] is None:
                        recorded["heartbeat"] = body
                        job = {
                            "scan_id": "scan-unit-1",
                            "raw_target": "127.0.0.1",
                            "target": "127.0.0.1",
                            "ports": [target_port],
                            "use_nmap": False,
                        }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "job": job, "cancel_scan_ids": []}).encode())
                    return

                if self.path == "/api/agent/jobs/scan-unit-1/update":
                    recorded["updates"].append(body)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "status": body.get("status", "running")}).encode())
                    return

                self.send_response(404)
                self.end_headers()

            def log_message(self, format, *args):
                return

        with socketserver.TCPServer(("127.0.0.1", 0), _MockCloudHandler) as cloud_srv:
            cloud_port = cloud_srv.server_address[1]
            c_thread = threading.Thread(target=cloud_srv.serve_forever, daemon=True)
            c_thread.start()
            try:
                worker = LanAgentWorker(
                    server_url=f"http://127.0.0.1:{cloud_port}",
                    agent_id="agt-unit1",
                    token="ssk_test_token",
                )
                ran = worker.run_once()
                assert ran is True
                assert recorded["heartbeat"] is not None
                final = recorded["updates"][-1]
                assert final["status"] == "completed"
                assert final["summary"]["devices_reachable"] == 1
                assert final["summary"]["open_ports_total"] == 1
            finally:
                cloud_srv.shutdown()
                target_srv.shutdown()
