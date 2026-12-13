"""Module 4: Security Analyzer for misconfigurations, insecure services, HTTP headers, TLS, and audit matrix."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from sentinelscope.models import Device, Finding, PortResult

_CONTEXT_DEFAULT = (
    "An open port or detected service is not automatically a vulnerability; "
    "verify business need, firewall scope, and compensating controls in context."
)
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_WEAK_CIPHER_RE = re.compile(r"(RC4|3DES|DES|MD5|NULL|EXPORT|ANON)", re.IGNORECASE)


def _is_loopback_ip(ip: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip).is_loopback
    except ValueError:
        return ip == "127.0.0.1"


def _make_finding(
    idx: int,
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    host_ip: str,
    port_res: PortResult | None,
    description: str,
    evidence: str,
    remediation: str,
    context_note: str = _CONTEXT_DEFAULT,
) -> Finding:
    return Finding(
        finding_id=f"FND-{idx:04d}",
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        host_ip=host_ip,
        port=port_res.port if port_res else None,
        protocol=port_res.protocol if port_res else "tcp",
        service=port_res.service if port_res else "host",
        description=description,
        evidence=evidence,
        remediation=remediation,
        context_note=context_note,
    )


def _record_check(
    matrix: list[dict[str, Any]],
    check_id: str,
    check_name: str,
    category: str,
    host_ip: str,
    port: int | None,
    status: str,
    detail: str,
) -> None:
    matrix.append(
        {
            "check_id": check_id,
            "check_name": check_name,
            "category": category,
            "host_ip": host_ip,
            "port": port,
            "status": status,  # pass | fail | warn | info
            "detail": detail,
        }
    )


def _check_service_exposure(
    host_ip: str,
    port_res: PortResult,
    next_idx: list[int],
    matrix: list[dict[str, Any]],
) -> list[Finding]:
    """Evaluate potentially insecure or sensitive exposed TCP services."""
    findings: list[Finding] = []
    p = port_res.port
    is_local = _is_loopback_ip(host_ip)
    banner_ev = f"Banner: {port_res.banner}" if port_res.banner else "No banner returned"
    base_ev = f"Port {p}/tcp ({port_res.service}) observed in state '{port_res.state}'. {banner_ev}."

    def add(rule_id: str, title: str, severity: str, category: str, desc: str, rem: str, ev: str = base_ev) -> None:
        next_idx[0] += 1
        findings.append(
            _make_finding(next_idx[0], rule_id, title, severity, category, host_ip, port_res, desc, ev, rem)
        )

    if p == 23 or port_res.service == "telnet":
        add(
            "SVC-TELNET-01",
            "Cleartext Telnet Service Exposed",
            "critical" if not is_local else "high",
            "Insecure Service",
            "Telnet transmits authentication credentials and terminal sessions in unencrypted plaintext, enabling eavesdropping and session hijacking on local networks.",
            "Disable the Telnet service and migrate remote administration to SSH (port 22) with key-based authentication.",
        )
        _record_check(matrix, "SVC-TELNET", "Cleartext Telnet Exposure", "Service Security", host_ip, p, "fail", "Telnet open")
    elif p in (512, 513, 514):
        add(
            "SVC-RSERVICE-01",
            f"Legacy Cleartext R-Service ({port_res.service}) Exposed",
            "critical",
            "Insecure Service",
            "Legacy BSD r-services (rexec/rlogin/rsh) rely on cleartext communication and weak host-based trust models.",
            "Disable legacy r-services immediately and replace with SSH or authenticated encrypted management tools.",
        )
    elif p == 2375:
        add(
            "SVC-DOCKER-01",
            "Unencrypted Docker Daemon TCP API Exposed",
            "critical" if not is_local else "high",
            "Service Exposure",
            "Docker Engine API on port 2375 operates without TLS or client certificate authentication by default, allowing full container/host control if reachable.",
            "Bind Docker to a local Unix/named pipe only, or enable TLS mutual authentication on port 2376 and restrict firewall access.",
        )
        _record_check(matrix, "SVC-DOCKER", "Docker Daemon API Protection", "Service Security", host_ip, p, "fail", "Unencrypted TCP 2375 open")
    elif p in (21, 2121) or port_res.service == "ftp":
        ftp_cap = (port_res.extra_info or {}).get("ftp")
        if ftp_cap and ftp_cap.get("supports_auth_tls"):
            add(
                "SVC-FTP-01",
                "FTP Service Exposed (AUTH TLS Available)",
                "medium" if not is_local else "low",
                "Insecure Service",
                "FTP service is exposed, though FEAT indicates AUTH TLS is supported. Clients that do not enforce explicit TLS may still send cleartext credentials.",
                "Require explicit FTPS (TLS) for all clients or migrate to SFTP over SSH.",
            )
            _record_check(matrix, "FTP-TLS", "FTP Explicit TLS Support", "Transport Encryption", host_ip, p, "warn", "AUTH TLS supported; plain FTP port open")
        elif ftp_cap and not ftp_cap.get("supports_auth_tls"):
            add(
                "SVC-FTP-NO-TLS",
                "Unencrypted FTP Service Without AUTH TLS Support",
                "high" if not is_local else "medium",
                "Insecure Service",
                "FTP FEAT probe confirmed that AUTH TLS is not advertised, meaning usernames, passwords, and files are transmitted in cleartext.",
                "Replace plain FTP with SFTP (over SSH) or enable FTPS (explicit TLS) and disable cleartext authentication.",
                ev=f"{base_ev} FEAT response did not advertise AUTH TLS.",
            )
            _record_check(matrix, "FTP-TLS", "FTP Explicit TLS Support", "Transport Encryption", host_ip, p, "fail", "AUTH TLS not advertised")
        else:
            add(
                "SVC-FTP-01",
                "Unencrypted FTP Service Exposed",
                "high" if not is_local else "medium",
                "Insecure Service",
                "Standard FTP transmits usernames, passwords, and file contents in plaintext.",
                "Replace plain FTP with SFTP (over SSH) or FTPS (explicit TLS), and disable anonymous FTP logins if unused.",
            )
    elif p in (445, 139):
        add(
            "SVC-SMB-01",
            f"Windows SMB / NetBIOS Service Exposed (Port {p})",
            "high" if not is_local else "informational",
            "Service Exposure",
            "SMB/NetBIOS file-sharing ports are prime targets for lateral movement, credential relay, and legacy protocol attacks when exposed broadly.",
            "Restrict ports 139 and 445 via Windows Defender Firewall to trusted subnets only, disable SMBv1, and enforce SMB signing.",
        )
        _record_check(matrix, f"SVC-SMB-{p}", f"Windows SMB Exposure ({p})", "Network Exposure", host_ip, p, "info" if is_local else "warn", "Listening on host")
    elif p == 3389:
        add(
            "SVC-RDP-01",
            "Windows Remote Desktop Protocol (RDP) Exposed",
            "high" if not is_local else "low",
            "Remote Administration",
            "RDP provides interactive graphical access to Windows systems and increases unauthorized access risk if exposed without strict network controls.",
            "Enable Network Level Authentication (NLA), enforce strong passwords/MFA, and restrict port 3389 to VPN or authorized management IPs.",
        )
        _record_check(matrix, "SVC-RDP", "RDP Remote Access Scope", "Remote Admin", host_ip, p, "warn", "Port 3389 open")
    elif p == 5900:
        add(
            "SVC-VNC-01",
            "VNC Remote Desktop Service Exposed",
            "high" if not is_local else "medium",
            "Remote Administration",
            "VNC servers often lack strong encryption by default and expose graphical desktop sessions.",
            "Tunnel VNC over SSH or VPN, enable strong authentication and encryption, and block port 5900 on untrusted interfaces.",
        )
    elif p == 5985:
        add(
            "SVC-WINRM-01",
            "WinRM Unencrypted HTTP Management Port Open",
            "medium" if not is_local else "low",
            "Remote Administration",
            "Windows Remote Management over port 5985 uses HTTP rather than HTTPS (5986).",
            "Prefer WinRM over HTTPS (port 5986) with Kerberos/certificate authentication and restrict listener scope via Windows Firewall.",
        )
    elif p in (1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017):
        add(
            "SVC-DB-01",
            f"Database / Data Store Service Exposed ({port_res.service.upper()})",
            "high" if not is_local else "low",
            "Service Exposure",
            f"Database or cache service '{port_res.service}' is listening on TCP port {p}. Direct network exposure increases risk of unauthorized data access.",
            "Bind database listeners to localhost/internal subnets only, enforce authentication and TLS, and apply firewall allowlists.",
        )
        _record_check(matrix, f"SVC-DB-{p}", f"Database Exposure ({port_res.service})", "Service Security", host_ip, p, "warn" if is_local else "fail", f"Port {p} reachable")
    elif p == 389 or port_res.service == "ldap":
        add(
            "SVC-LDAP-01",
            "Unencrypted LDAP Directory Service Exposed",
            "medium" if not is_local else "low",
            "Insecure Service",
            "Standard LDAP on port 389 transmits directory queries and simple-bind credentials without transport encryption unless StartTLS is enforced.",
            "Prefer LDAPS (port 636) or enforce StartTLS/channel binding, and restrict directory access via firewall policies.",
        )
    elif p == 2049 or port_res.service == "nfs":
        add(
            "SVC-NFS-01",
            "Network File System (NFS) Service Exposed",
            "high" if not is_local else "low",
            "Service Exposure",
            "NFS shares on port 2049 can expose sensitive filesystems if export permissions or host firewall allowlists are overly permissive.",
            "Restrict NFS exports to explicit trusted host IPs, enforce Kerberos authentication (NFSv4), and block port 2049 on untrusted subnets.",
        )
    elif p == 6443:
        add(
            "SVC-K8S-01",
            "Kubernetes API Server Port Reachable (6443)",
            "medium" if not is_local else "low",
            "Remote Administration",
            "The Kubernetes API control plane is reachable on port 6443. Broad network exposure increases cluster management attack surface.",
            "Restrict API server access to authorized management CIDRs, enforce RBAC, and disable anonymous authentication.",
        )
    elif p == 22 or port_res.service == "ssh":
        if port_res.banner.upper().startswith("SSH-1."):
            add(
                "SVC-SSH-LEGACY",
                "Legacy Deprecated SSH-1 Protocol Detected",
                "critical",
                "Insecure Service",
                "SSH protocol version 1.x has known cryptographic flaws and is deprecated.",
                "Disable SSH protocol v1 immediately and require SSH-2.0 with modern key exchange and ciphers.",
            )
            _record_check(matrix, "SSH-PROTO", "SSH Protocol Version", "Transport Encryption", host_ip, p, "fail", "SSH-1.x detected")
        else:
            add(
                "SVC-SSH-01",
                "SSH Remote Administration Service Detected (Port 22)",
                "informational",
                "Remote Administration",
                "Secure Shell (SSH) provides encrypted remote administration. Verify that strong authentication and version hygiene are enforced.",
                "Use key-based authentication, disable root password login, keep OpenSSH patched, and restrict port 22 to trusted subnets.",
            )
            _record_check(matrix, "SSH-PROTO", "SSH Protocol Version", "Transport Encryption", host_ip, p, "pass", port_res.banner or "SSH-2.0 service")
    elif p in (25, 587) or port_res.service in ("smtp", "submission"):
        smtp_cap = (port_res.extra_info or {}).get("smtp")
        if smtp_cap and not smtp_cap.get("supports_starttls"):
            add(
                "SVC-SMTP-NO-STARTTLS",
                f"SMTP Service Without STARTTLS Support (Port {p})",
                "medium",
                "Insecure Service",
                f"SMTP EHLO probe on port {p} did not advertise STARTTLS, allowing mail credentials and messages to traverse unencrypted.",
                "Enable STARTTLS with a valid certificate on SMTP listeners or require SMTPS (port 465).",
                ev=f"{base_ev} EHLO did not advertise STARTTLS.",
            )
            _record_check(matrix, f"SMTP-TLS-{p}", "SMTP STARTTLS Support", "Transport Encryption", host_ip, p, "fail", "STARTTLS missing")
        else:
            add(
                "SVC-CLEARTEXT-02",
                f"Mail / SMTP Service Detected (Port {p})",
                "informational" if (smtp_cap and smtp_cap.get("supports_starttls")) else "medium",
                "Service Inventory",
                f"SMTP port {p} is open" + (" and advertises STARTTLS." if smtp_cap and smtp_cap.get("supports_starttls") else "."),
                "Enforce STARTTLS for client/relay sessions and restrict open relaying.",
            )
            if smtp_cap and smtp_cap.get("supports_starttls"):
                _record_check(matrix, f"SMTP-TLS-{p}", "SMTP STARTTLS Support", "Transport Encryption", host_ip, p, "pass", "STARTTLS advertised")
    elif p in (110, 143, 1883):
        add(
            "SVC-CLEARTEXT-02",
            f"Potentially Unencrypted Protocol ({port_res.service.upper()})",
            "medium",
            "Insecure Service",
            f"Port {p} ({port_res.service}) commonly operates without mandatory transport encryption unless TLS is enforced.",
            "Require TLS-wrapped equivalents (IMAPS 993, POP3S 995, or MQTTS 8883).",
        )
    elif (port_res.http_info and port_res.http_info.get("scheme") == "http") or (
        not port_res.http_info and port_res.service.startswith("http") and p not in (443, 4443, 8443, 9443)
    ):
        if port_res.http_info and port_res.http_info.get("redirects_to_https"):
            add(
                "SVC-HTTP-REDIRECT",
                "HTTP Service Redirects to HTTPS",
                "informational",
                "Transport Security",
                "Unencrypted HTTP endpoint automatically redirects requests to HTTPS.",
                "Ensure HSTS is also configured on the target HTTPS endpoint to prevent initial-request downgrade.",
                ev=f"HTTP {port_res.http_info.get('status_code')} redirects to {port_res.http_info.get('redirect_location')}.",
            )
            _record_check(matrix, f"HTTP-HTTPS-REDIR-{p}", "HTTP to HTTPS Redirect", "Transport Encryption", host_ip, p, "pass", f"Redirects to {port_res.http_info.get('redirect_location')}")
        else:
            add(
                "SVC-HTTP-01",
                "Unencrypted HTTP Web Service Exposed",
                "medium" if not is_local else "low",
                "Insecure Service",
                "HTTP transmits web requests, cookies, and form submissions without encryption.",
                "Serve web interfaces over HTTPS with a valid TLS certificate and redirect HTTP traffic to HTTPS.",
            )
            _record_check(matrix, f"HTTP-ENC-{p}", "Web Transport Encryption", "Transport Encryption", host_ip, p, "warn" if is_local else "fail", "Plain HTTP without HTTPS redirect")
    elif p == 135:
        add(
            "SVC-RPC-01",
            "Microsoft RPC Endpoint Mapper (Port 135) Reachable",
            "low" if not is_local else "informational",
            "Service Exposure",
            "Windows RPC Endpoint Mapper is active. While normal on Windows hosts, it should not be exposed to untrusted networks.",
            "Restrict port 135 access to trusted local administrative subnets using Windows Defender Firewall.",
        )
    else:
        add(
            "SVC-INFO-01",
            f"Open TCP Service Detected: {port_res.service} (Port {p})",
            "informational",
            "Service Inventory",
            f"TCP port {p} ({port_res.service_description or port_res.service}) is open and accepting connections.",
            "Confirm this service is required for operations and properly restricted by host firewall rules.",
        )

    return findings


def _check_http_headers(
    host_ip: str,
    port_res: PortResult,
    next_idx: list[int],
    matrix: list[dict[str, Any]],
) -> list[Finding]:
    """Audit HTTP security headers, version disclosure, allowed methods, and cookie attributes."""
    http_info = port_res.http_info
    if not http_info:
        return []

    findings: list[Finding] = []
    headers: dict[str, str] = http_info.get("headers", {})
    scheme = http_info.get("scheme", "http")
    status_code = http_info.get("status_code", "")
    p = port_res.port

    def add(rule_id: str, title: str, severity: str, desc: str, ev: str, rem: str) -> None:
        next_idx[0] += 1
        findings.append(
            _make_finding(
                next_idx[0],
                rule_id,
                title,
                severity,
                "HTTP Security Headers",
                host_ip,
                port_res,
                desc,
                ev,
                rem,
            )
        )

    # 1. HSTS on HTTPS
    if scheme == "https":
        hsts = headers.get("strict-transport-security", "")
        if not hsts:
            add(
                "HTTP-HDR-HSTS",
                "Missing Strict-Transport-Security (HSTS) Header",
                "medium",
                "The HTTPS service does not send an HSTS header, leaving clients vulnerable to protocol downgrade on initial navigation.",
                f"GET {scheme}://{host_ip}:{p}/ returned HTTP {status_code} without 'Strict-Transport-Security'.",
                "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to HTTPS responses.",
            )
            _record_check(matrix, "HTTP-HSTS", "HSTS Header", "Web Security", host_ip, p, "fail", "Missing")
        else:
            age_match = _HSTS_MAX_AGE_RE.search(hsts)
            max_age = int(age_match.group(1)) if age_match else 0
            if max_age < 15768000:
                add(
                    "HTTP-HDR-HSTS-WEAK",
                    "Weak Strict-Transport-Security (HSTS) max-age",
                    "low",
                    "HSTS max-age is shorter than 6 months (15768000 seconds), reducing downgrade protection persistence.",
                    f"Observed Strict-Transport-Security: '{hsts}' on port {p}.",
                    "Increase HSTS max-age to at least 31536000 seconds (1 year) and consider includeSubDomains.",
                )
                _record_check(matrix, "HTTP-HSTS", "HSTS Header", "Web Security", host_ip, p, "warn", f"Short max-age ({max_age}s)")
            else:
                _record_check(matrix, "HTTP-HSTS", "HSTS Header", "Web Security", host_ip, p, "pass", hsts[:120])

    # 2. Content-Security-Policy
    csp = headers.get("content-security-policy", "")
    if not csp:
        add(
            "HTTP-HDR-CSP",
            "Missing Content-Security-Policy (CSP) Header",
            "medium",
            "Without a Content-Security-Policy header, browsers have reduced protection against cross-site scripting (XSS) and unauthorized script injection.",
            f"GET {scheme}://{host_ip}:{p}/ returned HTTP {status_code} without 'Content-Security-Policy'.",
            "Define a restrictive Content-Security-Policy header limiting script, style, and frame sources.",
        )
        _record_check(matrix, "HTTP-CSP", "Content-Security-Policy", "Web Security", host_ip, p, "fail", "Missing")
    else:
        _record_check(matrix, "HTTP-CSP", "Content-Security-Policy", "Web Security", host_ip, p, "pass", csp[:120])

    # 3. X-Frame-Options
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        add(
            "HTTP-HDR-XFO",
            "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
            "low",
            "Neither X-Frame-Options nor CSP frame-ancestors is configured, allowing the page to potentially be embedded in external frames.",
            f"GET {scheme}://{host_ip}:{p}/ lacked 'X-Frame-Options' and CSP 'frame-ancestors'.",
            "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and include 'frame-ancestors' in Content-Security-Policy.",
        )
        _record_check(matrix, "HTTP-XFO", "Clickjacking Protection", "Web Security", host_ip, p, "fail", "Missing X-Frame-Options & frame-ancestors")
    else:
        _record_check(matrix, "HTTP-XFO", "Clickjacking Protection", "Web Security", host_ip, p, "pass", headers.get("x-frame-options", "CSP frame-ancestors"))

    # 4. X-Content-Type-Options
    xcto = headers.get("x-content-type-options", "").lower()
    if xcto != "nosniff":
        add(
            "HTTP-HDR-XCTO",
            "Missing or Misconfigured X-Content-Type-Options Header",
            "low",
            "Browsers may perform MIME-type sniffing when 'X-Content-Type-Options: nosniff' is absent.",
            f"Observed X-Content-Type-Options='{headers.get('x-content-type-options', '<missing>')}' on HTTP {status_code}.",
            "Configure the web server to return 'X-Content-Type-Options: nosniff' on all responses.",
        )
        _record_check(matrix, "HTTP-XCTO", "X-Content-Type-Options", "Web Security", host_ip, p, "fail", "Not set to nosniff")
    else:
        _record_check(matrix, "HTTP-XCTO", "X-Content-Type-Options", "Web Security", host_ip, p, "pass", "nosniff")

    # 5. Referrer-Policy & Permissions-Policy
    missing_hardening = []
    if "referrer-policy" not in headers:
        missing_hardening.append("Referrer-Policy")
    if "permissions-policy" not in headers:
        missing_hardening.append("Permissions-Policy")
    if missing_hardening:
        add(
            "HTTP-HDR-HARDENING",
            "Recommended Web Hardening Headers Missing",
            "informational",
            "Additional defense-in-depth HTTP headers are not configured.",
            f"Missing headers on {scheme}://{host_ip}:{p}/: {', '.join(missing_hardening)}.",
            "Configure 'Referrer-Policy: strict-origin-when-cross-origin' and a restrictive 'Permissions-Policy' header.",
        )
        _record_check(matrix, "HTTP-HARDEN", "Referrer & Permissions Policy", "Web Security", host_ip, p, "warn", f"Missing: {', '.join(missing_hardening)}")
    else:
        _record_check(matrix, "HTTP-HARDEN", "Referrer & Permissions Policy", "Web Security", host_ip, p, "pass", "Both configured")

    # 6. Server / X-Powered-By disclosure
    server_hdr = http_info.get("server", "")
    powered_by = http_info.get("x_powered_by", "")
    if (server_hdr and any(ch.isdigit() for ch in server_hdr)) or powered_by:
        disclosed = "; ".join(
            part for part in [f"Server: {server_hdr}" if server_hdr else "", f"X-Powered-By: {powered_by}" if powered_by else ""] if part
        )
        add(
            "HTTP-HDR-DISCLOSURE",
            "Web Server / Framework Version Disclosure",
            "low",
            "HTTP response headers disclose specific server or runtime version information that helps attackers fingerprint software versions.",
            f"Observed response headers on port {p}: {disclosed}.",
            "Configure the web server/application framework to suppress or generalize Server and X-Powered-By headers.",
        )

    # 7. Wildcard CORS
    if headers.get("access-control-allow-origin", "").strip() == "*":
        add(
            "HTTP-HDR-CORS",
            "Permissive CORS Policy (Access-Control-Allow-Origin: *)",
            "low",
            "The web endpoint allows cross-origin requests from any origin via wildcard CORS.",
            f"Observed 'Access-Control-Allow-Origin: *' on {scheme}://{host_ip}:{p}/.",
            "Restrict Access-Control-Allow-Origin to explicit trusted origins if the endpoint serves sensitive or authenticated data.",
        )

    # 8. Risky HTTP methods advertised via OPTIONS
    allowed_methods = http_info.get("allowed_methods") or []
    if "TRACE" in allowed_methods:
        add(
            "HTTP-METH-TRACE",
            "HTTP TRACE Method Enabled",
            "medium",
            "The HTTP TRACE method echoes request headers back to the client and should be disabled in production web servers.",
            f"OPTIONS / on {scheme}://{host_ip}:{p}/ advertised Allow: {', '.join(allowed_methods)}.",
            "Disable HTTP TRACE/TRACK methods in web server configuration.",
        )
        _record_check(matrix, "HTTP-METHODS", "HTTP Allowed Methods", "Web Security", host_ip, p, "fail", f"TRACE enabled ({', '.join(allowed_methods)})")
    elif any(m in allowed_methods for m in ("PUT", "DELETE")):
        risky = [m for m in allowed_methods if m in ("PUT", "DELETE")]
        add(
            "HTTP-METH-WRITE",
            f"Potentially Permissive HTTP Methods Advertised ({', '.join(risky)})",
            "low",
            "The web endpoint advertises state-modifying HTTP methods (PUT/DELETE) on the root path.",
            f"OPTIONS / on {scheme}://{host_ip}:{p}/ advertised Allow: {', '.join(allowed_methods)}.",
            "Confirm PUT/DELETE are intentionally enabled and strictly authenticated/authorized.",
        )

    # 9. Cookie security flags
    for cookie_val in http_info.get("set_cookies", []):
        lower_c = cookie_val.lower()
        missing_flags = []
        if "httponly" not in lower_c:
            missing_flags.append("HttpOnly")
        if "samesite" not in lower_c:
            missing_flags.append("SameSite")
        if scheme == "https" and "secure" not in lower_c:
            missing_flags.append("Secure")
        if missing_flags:
            cookie_name = cookie_val.split("=", 1)[0].strip()
            add(
                "HTTP-COOKIE-FLAGS",
                f"Cookie '{cookie_name}' Missing Recommended Security Flags",
                "medium" if "Secure" in missing_flags or "HttpOnly" in missing_flags else "low",
                "Cookies lacking protective attributes increase exposure to script access, CSRF, or cleartext leakage.",
                f"Set-Cookie for '{cookie_name}' on port {p} is missing: {', '.join(missing_flags)}.",
                "Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on session and sensitive cookies.",
            )

    return findings


def _check_tls_configuration(
    host_ip: str,
    port_res: PortResult,
    next_idx: list[int],
    matrix: list[dict[str, Any]],
) -> list[Finding]:
    """Evaluate TLS protocol version, cipher strength, certificate trust, and expiration."""
    tls_info = port_res.tls_info
    if not tls_info:
        return []

    findings: list[Finding] = []
    proto = tls_info.get("protocol_version", "")
    cipher = tls_info.get("cipher", "")
    cipher_bits = tls_info.get("cipher_bits")
    verified = tls_info.get("verified", False)
    verify_err = tls_info.get("verify_error", "")
    days_left = tls_info.get("days_until_expiry")
    p = port_res.port

    def add(rule_id: str, title: str, severity: str, desc: str, ev: str, rem: str) -> None:
        next_idx[0] += 1
        findings.append(
            _make_finding(
                next_idx[0],
                rule_id,
                title,
                severity,
                "TLS Configuration",
                host_ip,
                port_res,
                desc,
                ev,
                rem,
            )
        )

    if proto in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        add(
            "TLS-PROTO-WEAK",
            f"Deprecated TLS/SSL Protocol Negotiated ({proto})",
            "high",
            f"The service negotiated deprecated protocol '{proto}', which has known cryptographic weaknesses.",
            f"TLS handshake on {host_ip}:{p} negotiated {proto} (cipher: {cipher or 'unknown'}).",
            "Disable SSLv3, TLS 1.0, and TLS 1.1; configure the server to support TLS 1.2 and TLS 1.3 only.",
        )
        _record_check(matrix, "TLS-PROTO", "TLS Protocol Version", "TLS Security", host_ip, p, "fail", f"Deprecated {proto}")
    elif proto:
        _record_check(matrix, "TLS-PROTO", "TLS Protocol Version", "TLS Security", host_ip, p, "pass", f"{proto} ({cipher})")

    if cipher and (_WEAK_CIPHER_RE.search(cipher) or (isinstance(cipher_bits, int) and cipher_bits < 128)):
        add(
            "TLS-CIPHER-WEAK",
            f"Weak TLS Cipher Negotiated ({cipher})",
            "high",
            "The server negotiated a legacy or insufficient-strength TLS cipher suite.",
            f"TLS handshake on {host_ip}:{p} selected cipher '{cipher}' ({cipher_bits or '?'} bits).",
            "Configure modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with >= 128-bit strength and forward secrecy.",
        )
        _record_check(matrix, "TLS-CIPHER", "TLS Cipher Strength", "TLS Security", host_ip, p, "fail", f"{cipher} ({cipher_bits} bits)")
    elif cipher:
        _record_check(matrix, "TLS-CIPHER", "TLS Cipher Strength", "TLS Security", host_ip, p, "pass", f"{cipher} ({cipher_bits or '?'} bits)")

    if isinstance(days_left, int) and days_left < 0:
        add(
            "TLS-CERT-EXPIRED",
            "Expired TLS Certificate Detected",
            "high",
            "The TLS certificate validity period has expired, causing browser and client trust failures.",
            f"Certificate Subject='{tls_info.get('subject_cn', '?')}' expired {abs(days_left)} day(s) ago (notAfter: {tls_info.get('not_after', '?')}).",
            "Renew and deploy a valid TLS certificate immediately and automate certificate renewal.",
        )
        _record_check(matrix, "TLS-EXPIRY", "Certificate Validity", "TLS Security", host_ip, p, "fail", f"Expired ({tls_info.get('not_after', '')})")
    elif isinstance(days_left, int) and days_left <= 30:
        add(
            "TLS-CERT-EXPIRING",
            f"TLS Certificate Expiring Soon ({days_left} Days Remaining)",
            "medium",
            "The TLS certificate will expire within 30 days and risks imminent service disruption.",
            f"Certificate Subject='{tls_info.get('subject_cn', '?')}' expires on '{tls_info.get('not_after', '?')}' ({days_left} days remaining).",
            "Renew the TLS certificate before expiration and verify automated renewal tasks.",
        )
        _record_check(matrix, "TLS-EXPIRY", "Certificate Validity", "TLS Security", host_ip, p, "warn", f"{days_left} days left")
    elif tls_info.get("not_after"):
        _record_check(matrix, "TLS-EXPIRY", "Certificate Validity", "TLS Security", host_ip, p, "pass", f"Valid until {tls_info.get('not_after')}")

    if not verified:
        is_expired = "expired" in verify_err.lower() or (isinstance(days_left, int) and days_left < 0)
        if not is_expired:
            add(
                "TLS-CERT-UNTRUSTED",
                "Untrusted or Self-Signed TLS Certificate",
                "medium",
                "The TLS certificate failed standard trust validation (self-signed, internal CA, or hostname mismatch).",
                f"TLS validation on {host_ip}:{p} failed: {verify_err or 'certificate verification error'} (Subject: {tls_info.get('subject_cn', '?')}, Issuer: {tls_info.get('issuer_cn', '?')}).",
                "Install a valid certificate issued by an organizational PKI/trusted CA matching the target hostname or IP.",
            )
            _record_check(matrix, "TLS-TRUST", "Certificate Trust Chain", "TLS Security", host_ip, p, "warn", verify_err or "Self-signed / untrusted")
    elif proto:
        add(
            "TLS-STATUS-OK",
            f"Valid TLS Service Observed ({proto})",
            "informational",
            "HTTPS endpoint presented a trusted certificate and modern TLS protocol.",
            f"Negotiated {proto} with cipher '{cipher}'; expires '{tls_info.get('not_after', 'unknown')}'.",
            "Continue monitoring certificate expiration and TLS cipher policies periodically.",
        )
        _record_check(matrix, "TLS-TRUST", "Certificate Trust Chain", "TLS Security", host_ip, p, "pass", "Trusted CA chain")

    return findings


def analyze_devices_with_matrix(devices: list[Device]) -> tuple[list[Finding], list[dict[str, Any]]]:
    """Run all evidence-based security checks and return (findings, check_matrix)."""
    findings: list[Finding] = []
    matrix: list[dict[str, Any]] = []
    idx_counter = [0]

    for dev in devices:
        for port_res in dev.ports:
            findings.extend(_check_service_exposure(dev.ip, port_res, idx_counter, matrix))
            findings.extend(_check_http_headers(dev.ip, port_res, idx_counter, matrix))
            findings.extend(_check_tls_configuration(dev.ip, port_res, idx_counter, matrix))

    return findings, matrix


def analyze_devices_security(devices: list[Device]) -> list[Finding]:
    """Run all evidence-based security configuration checks across discovered devices."""
    findings, _ = analyze_devices_with_matrix(devices)
    return findings
