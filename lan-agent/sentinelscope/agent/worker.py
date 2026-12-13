"""Outbound LAN agent worker that polls cloud backend and executes local scans safely."""

from __future__ import annotations

import ipaddress
import json
import platform
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from sentinelscope.analysis.risk_assessment import assess_risk
from sentinelscope.analysis.security_analyzer import analyze_devices_with_matrix
from sentinelscope.scanner.discovery import discover_devices, refine_device_fingerprint
from sentinelscope.scanner.nmap_integration import is_nmap_available
from sentinelscope.scanner.port_scanner import scan_host_ports_with_states
from sentinelscope.scanner.service_analyzer import analyze_port_service
from sentinelscope.validators import ValidationError, validate_target


def detect_local_network_hint() -> dict[str, str]:
    """Detect the local Windows adapter private IPv4 and /24 subnet hint safely."""
    local_ip = ""
    local_cidr = ""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.2)
        sock.connect(("10.255.255.255", 1))
        candidate = sock.getsockname()[0]
        sock.close()
        ip_obj = ipaddress.IPv4Address(candidate)
        if ip_obj.is_private and not ip_obj.is_loopback:
            local_ip = str(ip_obj)
            local_cidr = str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
    except OSError:
        pass
    return {"local_ip": local_ip, "local_cidr": local_cidr}


class LanAgentWorker:
    """Connects outbound to the SENTINELSCOPE cloud backend via HTTPS/HTTP polling."""

    def __init__(
        self,
        server_url: str,
        agent_id: str,
        token: str,
        poll_interval: float = 2.0,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.agent_id = agent_id.strip()
        self.token = token.strip()
        self.poll_interval = max(1.0, poll_interval)
        self.stop_event = threading.Event()
        self._cancel_flags: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def _post_json(self, path: str, payload: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        url = f"{self.server_url}{path}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.token}",
                "X-Agent-Id": self.agent_id,
                "User-Agent": "SentinelScope-LAN-Agent/2.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def send_heartbeat(self) -> dict[str, Any]:
        hints = detect_local_network_hint()
        payload = {
            "os_info": f"{platform.system()} {platform.release()} ({platform.node()})",
            "local_ip": hints.get("local_ip", ""),
            "local_cidr": hints.get("local_cidr", ""),
            "nmap_available": is_nmap_available(),
        }
        res = self._post_json("/api/agent/heartbeat", payload)
        for cid in res.get("cancel_scan_ids") or []:
            with self._lock:
                if cid in self._cancel_flags:
                    self._cancel_flags[cid].set()
        return res

    def run_job(self, job: dict[str, Any]) -> None:
        scan_id = str(job["scan_id"])
        raw_target = str(job.get("raw_target") or job.get("target") or "")
        ports = [int(p) for p in (job.get("ports") or [])]
        use_nmap = bool(job.get("use_nmap", False)) and is_nmap_available()
        engine = "agent-nmap+python" if use_nmap else "agent-python"

        cancel_ev = threading.Event()
        with self._lock:
            self._cancel_flags[scan_id] = cancel_ev

        started = time.perf_counter()
        activity_log: list[dict[str, str]] = []

        def log_ev(level: str, stage: str, message: str) -> None:
            if len(activity_log) < 250:
                activity_log.append(
                    {
                        "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                        "level": level,
                        "stage": stage,
                        "message": message,
                    }
                )

        def push_update(payload: dict[str, Any]) -> None:
            for attempt in range(2):
                try:
                    res = self._post_json(f"/api/agent/jobs/{scan_id}/update", payload, timeout=20.0)
                    pct = payload.get("progress")
                    st = res.get("status") or payload.get("status") or "running"
                    if pct is not None or payload.get("status"):
                        print(f"[AGENT] Synced {scan_id}: {pct if pct is not None else '-'}% ({st})", flush=True)
                    return
                except Exception as exc:
                    if attempt == 0:
                        time.sleep(1.0)
                        continue
                    print(f"[AGENT] Sync warning for {scan_id}: {exc}", flush=True)

        # Background heartbeat watcher during active job so remote cancel is honored quickly
        job_done = threading.Event()

        def _hb_watcher() -> None:
            while not job_done.is_set() and not self.stop_event.is_set():
                try:
                    self.send_heartbeat()
                except Exception:
                    pass
                job_done.wait(2.0)

        hb_thread = threading.Thread(target=_hb_watcher, daemon=True)
        hb_thread.start()

        try:
            # Defense-in-depth: validate target locally on the agent before touching any LAN socket
            validated = validate_target(raw_target, allow_public=False)
            hosts = validated.hosts
            log_ev("info", "agent", f"Local LAN agent validated target {validated.normalized} ({len(hosts)} host(s)).")
            push_update({"progress": 8, "current_stage": f"LAN agent discovering {len(hosts)} host(s)...", "engine": engine, "activity_log": activity_log})

            devices = discover_devices(hosts=hosts, use_nmap=use_nmap, cancel_event=cancel_ev)
            for d in devices:
                log_ev("success", "discovery", f"Reachable host {d.ip} ({d.hostname or 'no-hostname'}) via {d.discovery_method}.")

            if cancel_ev.is_set():
                raise InterruptedError("Assessment cancelled by operator.")

            total_devs = max(1, len(devices))
            for idx, dev in enumerate(devices):
                if cancel_ev.is_set():
                    raise InterruptedError("Assessment cancelled by operator.")
                pct = 30 + int((idx / total_devs) * 45)
                push_update({"progress": pct, "current_stage": f"Scanning {len(ports)} TCP ports on {dev.ip}...", "activity_log": activity_log})
                open_ports, state_counts = scan_host_ports_with_states(
                    ip=dev.ip, ports=ports, use_nmap=use_nmap, cancel_event=cancel_ev
                )
                dev.port_state_counts = state_counts
                log_ev("info", "port-scan", f"{dev.ip}: {state_counts.get('open', 0)} open, {state_counts.get('closed', 0)} closed, {state_counts.get('filtered', 0)} filtered.")

                if cancel_ev.is_set():
                    dev.ports = open_ports
                    raise InterruptedError("Assessment cancelled by operator.")

                analyzed_ports = []
                for pr in open_ports:
                    if cancel_ev.is_set():
                        break
                    analyzed = analyze_port_service(dev.ip, pr)
                    analyzed_ports.append(analyzed)
                    log_ev("info", "service", f"{dev.ip}:{analyzed.port}/tcp -> {analyzed.service}")
                dev.ports = analyzed_ports
                refine_device_fingerprint(dev)

            push_update({"progress": 88, "current_stage": "Running security checks & risk scoring...", "activity_log": activity_log})
            raw_findings, check_matrix = analyze_devices_with_matrix(devices)
            sorted_findings, summary = assess_risk(len(hosts), devices, raw_findings)
            duration = round(time.perf_counter() - started, 2)
            log_ev("warn" if summary.findings_total else "success", "analysis", f"Completed in {duration}s: {summary.findings_total} finding(s), score {summary.risk_score}/100.")

            push_update(
                {
                    "status": "completed",
                    "progress": 100,
                    "current_stage": "Assessment completed via LAN agent.",
                    "engine": engine,
                    "duration_seconds": duration,
                    "devices": [d.to_dict() for d in devices],
                    "findings": [f.to_dict() for f in sorted_findings],
                    "summary": summary.to_dict(),
                    "check_matrix": check_matrix,
                    "activity_log": activity_log,
                }
            )
            print(f"[AGENT] Completed {scan_id}: {len(devices)} host(s), {summary.findings_total} finding(s).")

        except InterruptedError as exc:
            duration = round(time.perf_counter() - started, 2)
            log_ev("warn", "cancel", str(exc))
            push_update(
                {
                    "status": "cancelled",
                    "current_stage": "Assessment cancelled by operator.",
                    "duration_seconds": duration,
                    "activity_log": activity_log,
                }
            )
        except (ValidationError, Exception) as exc:
            duration = round(time.perf_counter() - started, 2)
            log_ev("error", "error", f"Agent job failed: {exc}")
            push_update(
                {
                    "status": "failed",
                    "current_stage": f"Agent failed: {exc}",
                    "error": str(exc),
                    "duration_seconds": duration,
                    "activity_log": activity_log,
                }
            )
        finally:
            job_done.set()
            with self._lock:
                self._cancel_flags.pop(scan_id, None)

    def run_once(self) -> bool:
        """Send one heartbeat and execute a queued job if assigned. Returns True if a job ran."""
        res = self.send_heartbeat()
        job = res.get("job")
        if job:
            self.run_job(job)
            return True
        return False

    def run_forever(self) -> None:
        print(f"[AGENT] Connecting outbound to {self.server_url} as {self.agent_id}...")
        while not self.stop_event.is_set():
            try:
                ran_job = self.run_once()
                if ran_job:
                    continue
            except urllib.error.HTTPError as exc:
                print(f"[AGENT] Server returned HTTP {exc.code}: check Agent ID / Token.")
            except (OSError, urllib.error.URLError) as exc:
                print(f"[AGENT] Connection waiting ({exc}); retrying in {self.poll_interval}s...")
            self.stop_event.wait(self.poll_interval)
