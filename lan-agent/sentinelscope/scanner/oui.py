"""Offline MAC OUI vendor prefix lookup for local Windows network device identification."""

from __future__ import annotations

# Curated offline OUI prefixes (XX:XX:XX) for common enterprise, consumer, and VM NICs.
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "08:00:27": "Oracle VirtualBox",
    "00:15:5D": "Microsoft Hyper-V",
    "52:54:00": "QEMU / KVM",
    "00:1C:42": "Parallels",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Trading",
    "E4:5F:01": "Raspberry Pi Trading",
    "28:CD:C1": "Raspberry Pi Trading",
    "00:1B:21": "Intel Corporate",
    "00:1E:67": "Intel Corporate",
    "3C:97:0E": "Intel / Wistron",
    "48:2A:E3": "Intel Corporate",
    "5C:87:9C": "Intel Corporate",
    "7C:B2:7D": "Intel Corporate",
    "8C:8D:28": "Intel Corporate",
    "A4:34:D9": "Intel Corporate",
    "D4:3D:7E": "Micro-Star (MSI)",
    "00:E0:4C": "Realtek Semiconductor",
    "52:54:4C": "Realtek Semiconductor",
    "00:D8:61": "Micro-Star / Realtek",
    "18:31:BF": "ASUSTek Computer",
    "2C:FD:A1": "ASUSTek Computer",
    "04:D4:C4": "ASUSTek Computer",
    "30:5A:3A": "ASUSTek Computer",
    "D8:BB:C1": "Micro-Star (MSI)",
    "00:1A:A0": "Dell Inc.",
    "14:FE:B5": "Dell Inc.",
    "18:A9:9B": "Dell Inc.",
    "F8:BC:12": "Dell Inc.",
    "00:1E:0B": "Hewlett Packard",
    "3C:D9:2B": "Hewlett Packard",
    "9C:B6:54": "Hewlett Packard Enterprise",
    "00:21:CC": "Lenovo",
    "28:D2:44": "Lenovo",
    "54:EE:75": "Lenovo",
    "98:FA:9B": "Lenovo",
    "00:03:93": "Apple, Inc.",
    "00:1C:B3": "Apple, Inc.",
    "3C:15:C2": "Apple, Inc.",
    "A4:83:E7": "Apple, Inc.",
    "F0:18:98": "Apple, Inc.",
    "00:0E:8E": "TP-Link Technologies",
    "50:C7:BF": "TP-Link Technologies",
    "60:32:B1": "TP-Link Technologies",
    "98:DA:C4": "TP-Link Technologies",
    "B0:95:75": "TP-Link Technologies",
    "C0:06:C3": "TP-Link Technologies",
    "00:14:6C": "Netgear",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
    "E0:46:9A": "Netgear",
    "00:00:0C": "Cisco Systems",
    "00:1B:D5": "Cisco Systems",
    "F4:CF:E2": "Cisco Systems",
    "18:E8:29": "Ubiquiti Inc.",
    "24:5A:4C": "Ubiquiti Inc.",
    "74:83:C2": "Ubiquiti Inc.",
    "FC:EC:DA": "Ubiquiti Inc.",
    "00:11:32": "Synology Inc.",
    "24:0A:C4": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "A4:CF:12": "Espressif (IoT)",
    "EC:FA:BC": "Espressif (IoT)",
    "3C:5A:B4": "Google, Inc.",
    "F4:F5:D8": "Google, Inc.",
    "00:16:3E": "Xen Virtual",
    "00:1D:D8": "Microsoft Corporation",
    "28:18:78": "Microsoft Corporation",
    "7C:1E:52": "Microsoft Corporation",
}


def lookup_mac_vendor(mac: str) -> str:
    """Resolve a MAC address (XX:XX:XX:XX:XX:XX or XX-XX-XX-XX-XX-XX) to a vendor name."""
    if not mac:
        return ""
    norm = mac.strip().upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3:
        return ""
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    # Check locally administered bit (second hex char in {2, 6, A, E})
    try:
        first_octet = int(parts[0], 16)
        if first_octet & 0x02:
            return "Locally Administered / Randomized MAC"
    except ValueError:
        pass
    return ""
