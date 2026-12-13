"""Unit tests for Service Analyzer and Security Analyzer."""

import http.server
import socketserver
import threading

from sentinelscope.analysis.diff import compare_scans
from sentinelscope.analysis.risk_assessment import assess_risk
from sentinelscope.analysis.security_analyzer import analyze_devices_security, analyze_devices_with_matrix
from sentinelscope.models import Device, PortResult, ScanRecord
from sentinelscope.scanner.service_analyzer import analyze_port_service


class _DemoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", "DemoServer/2.4.1")
        self.send_header("Set-Cookie", "session=abc123; Path=/")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
        self.end_headers()

    def log_message(self, format, *args):
        return


def test_service_and_security_analyzer_against_real_http_server():
    with socketserver.TCPServer(("127.0.0.1", 0), _DemoHandler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            pr = PortResult(port=port, state="open", service="http")
            analyzed = analyze_port_service("127.0.0.1", pr)
            assert analyzed.http_info is not None
            assert analyzed.http_info["status_code"] == 200
            assert "DemoServer/2.4.1" in analyzed.http_info["server"]
            assert "TRACE" in analyzed.http_info["allowed_methods"]

            dev = Device(ip="127.0.0.1", hostname="localhost", ports=[analyzed])
            findings, matrix = analyze_devices_with_matrix([dev])
            rule_ids = {f.rule_id for f in findings}
            assert "SVC-HTTP-01" in rule_ids
            assert "HTTP-HDR-CSP" in rule_ids
            assert "HTTP-HDR-XFO" in rule_ids
            assert "HTTP-HDR-XCTO" in rule_ids
            assert "HTTP-HDR-DISCLOSURE" in rule_ids
            assert "HTTP-COOKIE-FLAGS" in rule_ids
            assert "HTTP-METH-TRACE" in rule_ids
            assert any(m["check_id"] == "HTTP-CSP" and m["status"] == "fail" for m in matrix)
        finally:
            httpd.shutdown()


def test_insecure_telnet_and_docker_severity_rules():
    dev = Device(
        ip="192.168.1.25",
        hostname="lab-box",
        ports=[
            PortResult(port=23, state="open", service="telnet", banner="Welcome to Telnet"),
            PortResult(port=2375, state="open", service="docker"),
        ],
    )
    findings = analyze_devices_security([dev])
    severities = {f.rule_id: f.severity for f in findings}
    assert severities["SVC-TELNET-01"] == "critical"
    assert severities["SVC-DOCKER-01"] == "critical"


def test_ldap_nfs_oracle_and_ssh_rules():
    dev = Device(
        ip="10.10.0.15",
        hostname="infra-srv",
        ports=[
            PortResult(port=22, state="open", service="ssh", banner="SSH-2.0-OpenSSH_9.2"),
            PortResult(port=389, state="open", service="ldap"),
            PortResult(port=1521, state="open", service="oracle"),
            PortResult(port=2049, state="open", service="nfs"),
        ],
    )
    findings = analyze_devices_security([dev])
    severities = {f.rule_id: f.severity for f in findings}
    assert severities["SVC-SSH-01"] == "informational"
    assert severities["SVC-LDAP-01"] == "medium"
    assert severities["SVC-DB-01"] == "high"
    assert severities["SVC-NFS-01"] == "high"


def test_host_risk_and_scan_diff():
    d1 = Device(ip="192.168.1.10", ports=[PortResult(port=80, state="open", service="http")])
    f1, s1 = assess_risk(1, [d1], analyze_devices_security([d1]))
    assert d1.host_risk_score > 0
    base = ScanRecord(
        scan_id="s1", target="192.168.1.10", profile="quick", status="completed",
        created_at="2026-12-10T18:00:00Z", devices=[d1], findings=f1, summary=s1,
    )

    d2 = Device(
        ip="192.168.1.10",
        ports=[PortResult(port=80, state="open", service="http"), PortResult(port=23, state="open", service="telnet")],
    )
    f2, s2 = assess_risk(1, [d2], analyze_devices_security([d2]))
    target = ScanRecord(
        scan_id="s2", target="192.168.1.10", profile="quick", status="completed",
        created_at="2026-12-10T18:05:00Z", devices=[d2], findings=f2, summary=s2,
    )

    delta = compare_scans(base, target)
    assert delta["risk_score_delta"] > 0
    assert any(p["port"] == 23 for p in delta["opened_ports"])
    assert any(nf["rule_id"] == "SVC-TELNET-01" for nf in delta["new_findings"])
