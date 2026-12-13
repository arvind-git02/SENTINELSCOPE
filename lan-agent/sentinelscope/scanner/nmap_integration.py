"""Optional Nmap integration for Windows 10/11 network discovery and service detection."""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def find_nmap_executable() -> str | None:
    """Locate nmap.exe in PATH or standard Windows installation directories."""
    found = shutil.which("nmap")
    if found:
        return found

    if os.name == "nt":
        candidates = [
            Path(r"C:\Program Files (x86)\Nmap\nmap.exe"),
            Path(r"C:\Program Files\Nmap\nmap.exe"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    return None


def is_nmap_available() -> bool:
    return find_nmap_executable() is not None


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    """Parse Nmap XML (-oX -) output into structured host and port dictionaries."""
    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    hosts: list[dict[str, Any]] = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") != "up":
            continue

        ip = ""
        mac = ""
        for addr_el in host_el.findall("address"):
            addr_type = addr_el.get("addrtype", "")
            if addr_type == "ipv4":
                ip = addr_el.get("addr", "")
            elif addr_type == "mac":
                mac = addr_el.get("addr", "")

        if not ip:
            continue

        hostname = ""
        hostnames_el = host_el.find("hostnames")
        if hostnames_el is not None:
            hn_el = hostnames_el.find("hostname")
            if hn_el is not None:
                hostname = hn_el.get("name", "")

        ports: list[dict[str, Any]] = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                if port_el.get("protocol") != "tcp":
                    continue
                state_el = port_el.find("state")
                state = state_el.get("state", "unknown") if state_el is not None else "unknown"
                if state != "open":
                    continue
                service_el = port_el.find("service")
                service_name = ""
                version_str = ""
                if service_el is not None:
                    service_name = service_el.get("name", "")
                    parts = [
                        service_el.get("product", ""),
                        service_el.get("version", ""),
                        service_el.get("extrainfo", ""),
                    ]
                    version_str = " ".join(p for p in parts if p).strip()

                ports.append(
                    {
                        "port": int(port_el.get("portid", "0")),
                        "protocol": "tcp",
                        "state": state,
                        "service": service_name,
                        "version": version_str,
                    }
                )

        hosts.append({"ip": ip, "hostname": hostname, "mac": mac, "ports": ports})
    return hosts


def run_nmap_discovery(hosts: list[str], timeout_sec: int = 30) -> list[dict[str, Any]] | None:
    """Run Nmap host discovery (-sn) if installed; returns None if unavailable or failed."""
    nmap_bin = find_nmap_executable()
    if not nmap_bin or not hosts:
        return None

    cmd = [nmap_bin, "-sn", "-n", "-oX", "-", *hosts]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if proc.returncode != 0:
        return None
    return parse_nmap_xml(proc.stdout)


def run_nmap_port_scan(
    host_ip: str, ports: list[int], detect_versions: bool = True, timeout_sec: int = 45
) -> dict[int, dict[str, Any]] | None:
    """Run Nmap TCP connect (-sT) and optional service detection (-sV) for one host."""
    nmap_bin = find_nmap_executable()
    if not nmap_bin or not ports:
        return None

    port_arg = ",".join(str(p) for p in ports)
    cmd = [nmap_bin, "-sT", "-Pn", "-n", "-p", port_arg]
    if detect_versions:
        cmd.extend(["-sV", "--version-light"])
    cmd.extend(["-oX", "-", host_ip])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    if proc.returncode != 0:
        return None

    parsed = parse_nmap_xml(proc.stdout)
    if not parsed:
        return {}
    return {p["port"]: p for p in parsed[0]["ports"]}
