"""Module 1: Cross-platform Network Discovery (Windows / Linux / macOS) for authorized local networks."""

from __future__ import annotations

import os
import platform
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable

from sentinelscope.config import DISCOVERY_PROBE_PORTS, DISCOVERY_TIMEOUT_SEC, MAX_CONCURRENT_WORKERS
from sentinelscope.models import Device
from sentinelscope.scanner.nmap_integration import run_nmap_discovery
from sentinelscope.scanner.oui import lookup_mac_vendor

_ARP_WIN_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+", re.MULTILINE)
_ARP_POSIX_RE = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})\b", re.IGNORECASE)
_IP_NEIGH_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+.*\blladdr\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", re.MULTILINE)
_TTL_RE = re.compile(r"ttl[=:](\d+)", re.IGNORECASE)
_NBT_NAME_RE = re.compile(r"^\s*([A-Za-z0-9\-_]{1,15})\s+<00>\s+UNIQUE", re.MULTILINE)


def _normalize_mac(raw_mac: str) -> str:
    parts = re.split(r"[:-]", raw_mac.strip())
    if len(parts) != 6:
        return raw_mac.replace("-", ":").upper()
    return ":".join(p.zfill(2).upper() for p in parts)


def parse_arp_table_output(raw_text: str) -> dict[str, str]:
    """Parse `arp -a` or `ip neigh` output across Windows, Linux, and macOS."""
    mac_map: dict[str, str] = {}
    for pattern in (_ARP_WIN_RE, _ARP_POSIX_RE, _IP_NEIGH_RE):
        for match in pattern.finditer(raw_text or ""):
            ip_str = match.group(1)
            mac_str = _normalize_mac(match.group(2))
            if mac_str not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                mac_map[ip_str] = mac_str
    return mac_map


def read_arp_table() -> dict[str, str]:
    """Read local ARP / neighbor cache on Windows, Linux, or macOS to enrich discovered MACs."""
    commands = [["arp", "-a"]]
    if os.name != "nt":
        commands.append(["ip", "neigh", "show"])

    mac_map: dict[str, str] = {}
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                mac_map.update(parse_arp_table_output(proc.stdout))
        except (OSError, subprocess.SubprocessError):
            continue
        if mac_map:
            break
    return mac_map


read_windows_arp_table = read_arp_table


def _infer_os_from_ttl(ttl: int | None) -> str:
    if ttl is None:
        return ""
    if 100 <= ttl <= 128:
        return f"Windows (TTL {ttl})"
    if 40 <= ttl <= 64:
        return f"Linux / macOS / Embedded (TTL {ttl})"
    if 200 <= ttl <= 255:
        return f"Network Device / Router (TTL {ttl})"
    return f"Unknown (TTL {ttl})"


def _ping_host(ip: str, timeout_sec: float = DISCOVERY_TIMEOUT_SEC) -> tuple[bool, float | None, int | None]:
    """Send a single ICMP echo using OS ping utility (no raw sockets/admin required)."""
    timeout_ms = max(200, int(timeout_sec * 1000))
    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_sec))), ip]

    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec + 1.5,
            shell=False,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        if proc.returncode == 0:
            # Windows ping can return 0 even on "Destination host unreachable" in rare setups; check TTL=
            out_text = proc.stdout or ""
            out_lower = out_text.lower()
            if "ttl=" in out_lower or "bytes=" in out_lower:
                ttl_match = _TTL_RE.search(out_text)
                ttl_val = int(ttl_match.group(1)) if ttl_match else None
                return True, elapsed_ms, ttl_val
            return False, None, None
    except (OSError, subprocess.SubprocessError):
        pass
    return False, None, None


def _tcp_reachability_probe(ip: str, timeout_sec: float = 0.45) -> tuple[bool, float | None]:
    """Probe common TCP ports to detect hosts that block ICMP echo."""
    for port in DISCOVERY_PROBE_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_sec)
        start = time.perf_counter()
        try:
            err = sock.connect_ex((ip, port))
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            # 0 = open; ECONNREFUSED (10061 on Windows, 111 on POSIX) proves host is alive!
            if err in (0, 10061, 111):
                return True, elapsed_ms
        except OSError:
            pass
        finally:
            sock.close()
    return False, None


def resolve_hostname(ip: str) -> str:
    """Perform safe reverse DNS lookup for a reachable IP."""
    if ip == "127.0.0.1":
        return "localhost"
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except OSError:
        return ""


def resolve_netbios_hostname(ip: str) -> str:
    """Resolve Windows NetBIOS computer name via `nbtstat -A` when DNS rDNS is unavailable."""
    if os.name != "nt" or ip == "127.0.0.1":
        return ""
    try:
        proc = subprocess.run(
            ["nbtstat", "-A", ip],
            capture_output=True,
            text=True,
            timeout=1.5,
            shell=False,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            match = _NBT_NAME_RE.search(proc.stdout)
            if match:
                return match.group(1).strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _probe_single_host(ip: str, single_target: bool = False) -> Device | None:
    if ip == "127.0.0.1":
        return Device(
            ip=ip,
            hostname="localhost",
            os_guess=f"{platform.system()} {platform.release()} (Localhost)".strip(),
            status="reachable",
            discovery_method="loopback",
            latency_ms=0.2,
        )

    alive, latency, ttl = _ping_host(ip)
    method = "icmp-ping"
    if not alive:
        alive, latency = _tcp_reachability_probe(ip)
        method = "tcp-probe"

    # If the user explicitly targeted a single host IP, still inspect its ports even if ICMP/common probes filtered
    if not alive and single_target:
        return Device(
            ip=ip,
            hostname=resolve_hostname(ip),
            os_guess=_infer_os_from_ttl(ttl),
            status="unconfirmed (direct-target)",
            discovery_method="explicit-target",
            latency_ms=None,
        )

    if not alive:
        return None

    return Device(
        ip=ip,
        hostname=resolve_hostname(ip),
        os_guess=_infer_os_from_ttl(ttl),
        status="reachable",
        discovery_method=method,
        latency_ms=latency,
    )


def discover_devices(
    hosts: list[str],
    use_nmap: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
) -> list[Device]:
    """Discover reachable devices across the validated target host list."""
    if not hosts:
        return []

    discovered: dict[str, Device] = {}

    if use_nmap and not (cancel_event and cancel_event.is_set()):
        nmap_hosts = run_nmap_discovery(hosts)
        if nmap_hosts is not None:
            for item in nmap_hosts:
                discovered[item["ip"]] = Device(
                    ip=item["ip"],
                    hostname=item.get("hostname") or resolve_hostname(item["ip"]),
                    mac=item.get("mac", ""),
                    status="reachable",
                    discovery_method="nmap-sn",
                )
            if len(hosts) == 1 and hosts[0] not in discovered:
                discovered[hosts[0]] = Device(
                    ip=hosts[0],
                    hostname=resolve_hostname(hosts[0]),
                    status="unconfirmed (direct-target)",
                    discovery_method="explicit-target",
                )
            arp_map = read_arp_table()
            for ip, dev in discovered.items():
                if not dev.mac and ip in arp_map:
                    dev.mac = arp_map[ip]
                if dev.mac and not dev.vendor:
                    dev.vendor = lookup_mac_vendor(dev.mac)
            return sorted(discovered.values(), key=lambda d: tuple(int(x) for x in d.ip.split(".")))

    single_target = len(hosts) == 1
    workers = min(MAX_CONCURRENT_WORKERS, max(1, len(hosts)))
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_probe_single_host, ip, single_target): ip for ip in hosts}
        for future in as_completed(futures):
            if cancel_event and cancel_event.is_set():
                break
            completed += 1
            if progress_cb:
                progress_cb(completed, len(hosts))
            dev = future.result()
            if dev is not None:
                discovered[dev.ip] = dev

    arp_map = read_arp_table()
    for ip, dev in discovered.items():
        if not dev.mac and ip in arp_map:
            dev.mac = arp_map[ip]
        if dev.mac and not dev.vendor:
            dev.vendor = lookup_mac_vendor(dev.mac)

    return sorted(discovered.values(), key=lambda d: tuple(int(x) for x in d.ip.split(".")))


def refine_device_fingerprint(device: Device) -> None:
    """Refine OS guess and NetBIOS hostname using discovered open ports and service banners."""
    if device.ip == "127.0.0.1":
        return

    open_port_nums = {p.port for p in device.ports}
    banners = " ".join(
        filter(None, [p.banner for p in device.ports] + [p.version for p in device.ports])
    ).lower()

    if not device.hostname and ({139, 445} & open_port_nums):
        nbt = resolve_netbios_hostname(device.ip)
        if nbt:
            device.hostname = nbt

    if "openssh_for_windows" in banners or "microsoft-iis" in banners or ({135, 445, 3389, 5985} & open_port_nums):
        if "Windows" not in device.os_guess:
            device.os_guess = "Windows (SMB / RPC / RDP)"
    elif "ubuntu" in banners:
        device.os_guess = "Linux (Ubuntu)"
    elif "debian" in banners:
        device.os_guess = "Linux (Debian)"
    elif 548 in open_port_nums or "apple" in device.vendor.lower():
        if not device.os_guess or "Embedded" in device.os_guess:
            device.os_guess = "macOS / Apple Device"
    elif 22 in open_port_nums and not device.os_guess:
        device.os_guess = "Linux / Unix-like (SSH)"
