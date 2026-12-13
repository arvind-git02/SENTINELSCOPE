"""Module 2: TCP Port Scanner for checking selected TCP ports and recording states."""

from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from sentinelscope.config import MAX_CONCURRENT_WORKERS, PORT_SCAN_TIMEOUT_SEC, PORT_SERVICE_MAP
from sentinelscope.models import PortResult
from sentinelscope.scanner.nmap_integration import run_nmap_port_scan


def scan_single_tcp_port(
    ip: str,
    port: int,
    timeout_sec: float = PORT_SCAN_TIMEOUT_SEC,
) -> PortResult:
    """Check one TCP port via socket.connect_ex and record open/closed/filtered state."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    service_name, service_desc = PORT_SERVICE_MAP.get(port, ("unknown", "Unmapped TCP Service"))
    start = time.perf_counter()
    try:
        err = sock.connect_ex((ip, port))
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        if err == 0:
            state = "open"
        elif err in (10061, 111):  # WSAECONNREFUSED / ECONNREFUSED
            state = "closed"
        else:  # 10035 (WSAEWOULDBLOCK on timeout), 10060 (WSAETIMEDOUT), etc.
            state = "filtered"
    except socket.timeout:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        state = "filtered"
    except OSError:
        latency_ms = None
        state = "filtered"
    finally:
        sock.close()

    return PortResult(
        port=port,
        protocol="tcp",
        state=state,
        service=service_name,
        service_description=service_desc,
        latency_ms=latency_ms,
    )


def scan_host_ports_with_states(
    ip: str,
    ports: list[int],
    use_nmap: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    timeout_sec: float = PORT_SCAN_TIMEOUT_SEC,
) -> tuple[list[PortResult], dict[str, int]]:
    """Scan selected TCP ports on a host and return (open_ports, state_counts)."""
    state_counts = {"open": 0, "closed": 0, "filtered": 0}
    if not ports or (cancel_event and cancel_event.is_set()):
        return [], state_counts

    if use_nmap:
        nmap_ports = run_nmap_port_scan(ip, ports, detect_versions=True)
        if nmap_ports is not None:
            results: list[PortResult] = []
            for p_num in sorted(nmap_ports.keys()):
                info = nmap_ports[p_num]
                default_name, default_desc = PORT_SERVICE_MAP.get(p_num, ("unknown", "Unmapped TCP Service"))
                svc_name = info.get("service") or default_name
                results.append(
                    PortResult(
                        port=p_num,
                        protocol="tcp",
                        state="open",
                        service=svc_name,
                        service_description=default_desc,
                        version=info.get("version", ""),
                    )
                )
            state_counts["open"] = len(results)
            state_counts["closed"] = max(0, len(ports) - len(results))
            if progress_cb:
                progress_cb(len(ports), len(ports))
            return results, state_counts

    open_ports: list[PortResult] = []
    workers = min(MAX_CONCURRENT_WORKERS, max(1, len(ports)))
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(scan_single_tcp_port, ip, port, timeout_sec): port
            for port in ports
        }
        for future in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                break
            completed += 1
            if progress_cb:
                progress_cb(completed, len(ports))
            res = future.result()
            state_counts[res.state] = state_counts.get(res.state, 0) + 1
            if res.state == "open":
                open_ports.append(res)

    return sorted(open_ports, key=lambda r: r.port), state_counts


def scan_host_ports(
    ip: str,
    ports: list[int],
    use_nmap: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
    timeout_sec: float = PORT_SCAN_TIMEOUT_SEC,
) -> list[PortResult]:
    """Scan selected TCP ports on a host and return observed open ports sorted by port."""
    open_ports, _ = scan_host_ports_with_states(
        ip=ip,
        ports=ports,
        use_nmap=use_nmap,
        cancel_event=cancel_event,
        progress_cb=progress_cb,
        timeout_sec=timeout_sec,
    )
    return open_ports
