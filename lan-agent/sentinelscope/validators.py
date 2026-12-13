"""Secure input validation for targets, ports, scan profiles, and authorization gates."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass

from sentinelscope.config import MAX_CIDR_HOSTS, MAX_CUSTOM_PORTS, PORT_PROFILES

_FORBIDDEN_CHARS_RE = re.compile(r"[;&|`$<>()\\'\"]|\s")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9\-]{1,63})*$")


class ValidationError(ValueError):
    """Raised when user-supplied scan parameters fail security or format validation."""


@dataclass(frozen=True)
class ValidatedTarget:
    raw_input: str
    normalized: str
    hosts: list[str]
    target_type: str  # "single", "cidr", "range", "hostname"


def is_local_or_private_ip(ip_obj: ipaddress.IPv4Address) -> bool:
    """Allow loopback, RFC 1918 private, link-local, or CGNAT addresses for local auditing."""
    if ip_obj.is_unspecified or ip_obj.is_multicast:
        return False
    if ip_obj == ipaddress.IPv4Address("255.255.255.255"):
        return False
    cgnat = ipaddress.IPv4Network("100.64.0.0/10")
    return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or (ip_obj in cgnat)


def _ensure_authorized_ip(ip_obj: ipaddress.IPv4Address, allow_public: bool = False) -> None:
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj == ipaddress.IPv4Address("255.255.255.255"):
        raise ValidationError(f"IP address '{ip_obj}' is reserved or broadcast and cannot be scanned.")
    if not allow_public and not is_local_or_private_ip(ip_obj):
        raise ValidationError(
            f"Target IP '{ip_obj}' is a public address. SENTINELSCOPE restricts scans to "
            "authorized local/private/loopback networks (RFC 1918, 127.0.0.0/8, 169.254.0.0/16)."
        )


def validate_target(raw_target: str, allow_public: bool = False) -> ValidatedTarget:
    """Validate and expand a target IPv4 address, CIDR block, IP range, or local hostname."""
    if not isinstance(raw_target, str):
        raise ValidationError("Target must be a string.")
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValidationError("Target network or host is required.")
    if len(cleaned) > 128:
        raise ValidationError("Target specification is too long.")
    if _FORBIDDEN_CHARS_RE.search(cleaned):
        raise ValidationError("Target contains invalid or disallowed characters.")

    # 1. CIDR notation (e.g., 192.168.1.0/24)
    if "/" in cleaned:
        try:
            network = ipaddress.IPv4Network(cleaned, strict=False)
        except ValueError as exc:
            raise ValidationError(f"Invalid IPv4 CIDR target '{cleaned}': {exc}") from exc

        if network.num_addresses > MAX_CIDR_HOSTS:
            raise ValidationError(
                f"Network '{network}' contains {network.num_addresses} addresses, exceeding the "
                f"safe local audit limit of {MAX_CIDR_HOSTS} hosts (/24 or smaller)."
            )

        if network.prefixlen == 32:
            hosts = [str(network.network_address)]
        elif network.prefixlen == 31:
            hosts = [str(ip) for ip in network]
        else:
            hosts = [str(ip) for ip in network.hosts()]

        for host_ip in hosts:
            _ensure_authorized_ip(ipaddress.IPv4Address(host_ip), allow_public=allow_public)

        return ValidatedTarget(
            raw_input=raw_target,
            normalized=str(network),
            hosts=hosts,
            target_type="cidr",
        )

    # 2. Range notation (e.g., 192.168.1.1-192.168.1.20 or 192.168.1.1-20)
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        is_ipv4_range_start = False
        try:
            start_ip = ipaddress.IPv4Address(parts[0])
            is_ipv4_range_start = True
        except ValueError:
            start_ip = None

        if is_ipv4_range_start and start_ip is not None:
            try:
                if "." in parts[1]:
                    end_ip = ipaddress.IPv4Address(parts[1])
                else:
                    end_octet = int(parts[1])
                    if not 0 <= end_octet <= 255:
                        raise ValueError("Last octet must be between 0 and 255.")
                    prefix = ".".join(parts[0].split(".")[:3])
                    end_ip = ipaddress.IPv4Address(f"{prefix}.{end_octet}")
            except ValueError as exc:
                raise ValidationError(f"Invalid IPv4 range '{cleaned}': {exc}") from exc

            if int(end_ip) < int(start_ip):
                raise ValidationError("IP range end address must be greater than or equal to start address.")
            count = int(end_ip) - int(start_ip) + 1
            if count > MAX_CIDR_HOSTS:
                raise ValidationError(f"IP range contains {count} hosts, exceeding the limit of {MAX_CIDR_HOSTS}.")

            hosts = []
            for val in range(int(start_ip), int(end_ip) + 1):
                ip_obj = ipaddress.IPv4Address(val)
                _ensure_authorized_ip(ip_obj, allow_public=allow_public)
                hosts.append(str(ip_obj))

            return ValidatedTarget(
                raw_input=raw_target,
                normalized=f"{start_ip}-{end_ip}",
                hosts=hosts,
                target_type="range",
            )

    # 3. Single IPv4 address
    try:
        ip_obj = ipaddress.IPv4Address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        _ensure_authorized_ip(ip_obj, allow_public=allow_public)
        return ValidatedTarget(
            raw_input=raw_target,
            normalized=str(ip_obj),
            hosts=[str(ip_obj)],
            target_type="single",
        )

    # 4. Local hostname (e.g. localhost or LAN device name)
    if not _HOSTNAME_RE.match(cleaned):
        raise ValidationError(f"Invalid target '{cleaned}'. Provide a valid IPv4 address, CIDR, range, or hostname.")

    if cleaned.lower() == "localhost":
        resolved_ip = "127.0.0.1"
    else:
        try:
            resolved_ip = socket.gethostbyname(cleaned)
        except OSError as exc:
            raise ValidationError(f"Hostname '{cleaned}' could not be resolved: {exc}") from exc

    ip_obj = ipaddress.IPv4Address(resolved_ip)
    _ensure_authorized_ip(ip_obj, allow_public=allow_public)
    return ValidatedTarget(
        raw_input=raw_target,
        normalized=f"{cleaned} ({resolved_ip})",
        hosts=[resolved_ip],
        target_type="hostname",
    )


def validate_ports(profile: str, custom_ports: str = "") -> list[int]:
    """Validate scan profile and optional custom TCP port list/ranges."""
    if not isinstance(profile, str):
        raise ValidationError("Scan profile must be a string.")
    prof = profile.strip().lower()
    if prof in PORT_PROFILES:
        return list(PORT_PROFILES[prof])
    if prof != "custom":
        raise ValidationError(f"Unsupported scan profile '{profile}'. Choose quick, standard, comprehensive, or custom.")

    if not isinstance(custom_ports, str) or not custom_ports.strip():
        raise ValidationError("Custom ports string is required when profile is 'custom'.")

    selected: set[int] = set()
    tokens = [tok.strip() for tok in custom_ports.split(",") if tok.strip()]
    if not tokens:
        raise ValidationError("No valid TCP ports provided.")

    for tok in tokens:
        if "-" in tok:
            bounds = tok.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise ValidationError(f"Invalid port range '{tok}'.")
            start, end = int(bounds[0]), int(bounds[1])
            if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
                raise ValidationError(f"Port range '{tok}' must be within 1-65535 with start <= end.")
            if (end - start + 1) > MAX_CUSTOM_PORTS:
                raise ValidationError(f"Port range '{tok}' exceeds maximum {MAX_CUSTOM_PORTS} ports.")
            selected.update(range(start, end + 1))
        else:
            if not tok.isdigit():
                raise ValidationError(f"Invalid port number '{tok}'.")
            port = int(tok)
            if not 1 <= port <= 65535:
                raise ValidationError(f"Port '{port}' must be between 1 and 65535.")
            selected.add(port)

        if len(selected) > MAX_CUSTOM_PORTS:
            raise ValidationError(f"Total custom ports exceed maximum limit of {MAX_CUSTOM_PORTS}.")

    return sorted(selected)


def validate_authorization(confirmed: bool, owner: str = "") -> tuple[bool, str]:
    """Verify explicit operator confirmation of authorized assessment."""
    if confirmed is not True:
        raise ValidationError(
            "Explicit authorization confirmation is required before starting a scan. "
            "Confirm that you own or have permission to assess the target network."
        )
    owner_clean = (owner or "").strip()[:120]
    return True, owner_clean
