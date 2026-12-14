"""Unit tests for network discovery, TCP port scanner, and Nmap XML parser."""

import socket
import threading

from sentinelscope.models import Device, PortResult
from sentinelscope.scanner.discovery import discover_devices, parse_arp_table_output, refine_device_fingerprint
from sentinelscope.scanner.nmap_integration import parse_nmap_xml
from sentinelscope.scanner.oui import lookup_mac_vendor
from sentinelscope.scanner.port_scanner import (
    scan_host_ports,
    scan_host_ports_with_states,
    scan_single_tcp_port,
)


def _start_ephemeral_tcp_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    stop = threading.Event()

    def _accept():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    return srv, port, stop


def test_discover_loopback():
    devices = discover_devices(["127.0.0.1"], use_nmap=False)
    assert len(devices) == 1
    assert devices[0].ip == "127.0.0.1"
    assert devices[0].hostname == "localhost"
    assert devices[0].status == "reachable"


def test_port_scanner_detects_real_open_and_closed_ports():
    srv, open_port, stop = _start_ephemeral_tcp_server()
    # Find a closed port
    tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tmp.bind(("127.0.0.1", 0))
    closed_port = tmp.getsockname()[1]
    tmp.close()

    try:
        open_res = scan_single_tcp_port("127.0.0.1", open_port, timeout_sec=0.5)
        assert open_res.state == "open"

        closed_res = scan_single_tcp_port("127.0.0.1", closed_port, timeout_sec=2.5)
        assert closed_res.state == "closed"

        open_list, state_counts = scan_host_ports_with_states(
            "127.0.0.1", [open_port, closed_port], use_nmap=False, timeout_sec=1.5
        )
        assert [p.port for p in open_list] == [open_port]
        assert state_counts["open"] == 1
        assert state_counts["closed"] + state_counts["filtered"] == 1

        # Backward-compatible helper still returns open PortResult list
        assert [p.port for p in scan_host_ports("127.0.0.1", [open_port, closed_port], use_nmap=False)] == [open_port]
    finally:
        stop.set()
        srv.close()


def test_parse_nmap_xml():
    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <status state="up"/>
        <address addr="192.168.1.10" addrtype="ipv4"/>
        <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
        <hostnames><hostname name="workstation.local"/></hostnames>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24.0"/>
          </port>
        </ports>
      </host>
    </nmaprun>"""
    parsed = parse_nmap_xml(sample_xml)
    assert len(parsed) == 1
    assert parsed[0]["ip"] == "192.168.1.10"
    assert parsed[0]["mac"] == "AA:BB:CC:DD:EE:FF"
    assert parsed[0]["hostname"] == "workstation.local"
    assert parsed[0]["ports"][0]["service"] == "http"
    assert parsed[0]["ports"][0]["version"] == "nginx 1.24.0"


def test_oui_vendor_and_device_fingerprint():
    assert lookup_mac_vendor("00:50:56:11:22:33") == "VMware"
    assert lookup_mac_vendor("00-15-5D-AA-BB-CC") == "Microsoft Hyper-V"
    assert "Randomized" in lookup_mac_vendor("02:11:22:33:44:55")

    dev = Device(
        ip="192.168.1.50",
        mac="00:50:56:11:22:33",
        vendor="VMware",
        ports=[PortResult(port=445, state="open", service="microsoft-ds")],
    )
    refine_device_fingerprint(dev)
    assert "Windows" in dev.os_guess


def test_parse_arp_table_windows_linux_and_macos():
    win_sample = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n"
    linux_arp = "? (192.168.1.10) at 11:22:33:44:55:66 [ether] on eth0\n"
    linux_neigh = "192.168.1.20 dev wlan0 lladdr 00:50:56:aa:bb:cc REACHABLE\n"
    macos_arp = "router.local (10.0.0.1) at a:b:c:d:e:f on en0 ifscope [ethernet]\n"

    combined = win_sample + linux_arp + linux_neigh + macos_arp
    parsed = parse_arp_table_output(combined)
    assert parsed["192.168.1.1"] == "AA:BB:CC:DD:EE:FF"
    assert parsed["192.168.1.10"] == "11:22:33:44:55:66"
    assert parsed["192.168.1.20"] == "00:50:56:AA:BB:CC"
    assert parsed["10.0.0.1"] == "0A:0B:0C:0D:0E:0F"
