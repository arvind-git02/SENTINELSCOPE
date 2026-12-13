"""Module 3: Deep Service Analyzer for service identification, banner grabbing, HTTP, TLS, and safe probes."""

from __future__ import annotations

import http.client
import os
import re
import socket
import ssl
import tempfile
import time
from typing import Any

from sentinelscope.config import (
    BANNER_TIMEOUT_SEC,
    HTTP_PORTS,
    HTTP_TIMEOUT_SEC,
    HTTPS_PORTS,
    PORT_SERVICE_MAP,
)
from sentinelscope.models import PortResult

_SERVER_VERSION_RE = re.compile(
    r"(OpenSSH[_/][\d.p]+|Apache/[\d.]+|nginx/[\d.]+|Microsoft-IIS/[\d.]+|Werkzeug/[\d.]+|Python/[\d.]+|"
    r"vsftpd\s+[\d.]+|FileZilla\s+Server[\s\d.]*|Postfix|Exim\s+[\d.]+|MariaDB[\s\d.\-]*|MySQL[\s\d.\-]*|"
    r"PostgreSQL[\s\d.]*|Redis[\s\d.v=]*)",
    re.IGNORECASE,
)


def _grab_tcp_banner(ip: str, port: int, timeout_sec: float = BANNER_TIMEOUT_SEC) -> str:
    """Passively read an initial service banner from an open TCP port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        sock.connect((ip, port))
        try:
            data = sock.recv(512)
        except socket.timeout:
            data = b""

        if not data and port not in HTTPS_PORTS:
            try:
                if port in HTTP_PORTS or port not in PORT_SERVICE_MAP:
                    sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode("ascii"))
                else:
                    sock.sendall(b"\r\n")
                data = sock.recv(512)
            except OSError:
                data = b""

        if not data:
            return ""
        text = data.decode("utf-8", errors="replace")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        return " | ".join(lines[:3])[:300]
    except OSError:
        return ""
    finally:
        sock.close()


def _probe_http(ip: str, port: int, use_tls: bool, timeout_sec: float = HTTP_TIMEOUT_SEC) -> dict[str, Any] | None:
    """Inspect HTTP response status, headers, redirects, allowed methods, and cookies safely."""
    conn: http.client.HTTPConnection | http.client.HTTPSConnection | None = None
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(ip, port, timeout=timeout_sec, context=ctx)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout_sec)

        conn.request("GET", "/", headers={"Host": ip, "User-Agent": "SentinelScope-Audit/2.0", "Connection": "close"})
        resp = conn.getresponse()
        resp.read(1024)

        headers_list = resp.getheaders()
        headers_lower: dict[str, str] = {}
        set_cookies: list[str] = []
        for k, v in headers_list:
            kl = k.lower()
            if kl == "set-cookie":
                set_cookies.append(v)
            if kl in headers_lower:
                headers_lower[kl] = f"{headers_lower[kl]}; {v}"
            else:
                headers_lower[kl] = v

        location = headers_lower.get("location", "")
        redirects_to_https = (
            not use_tls
            and resp.status in (301, 302, 307, 308)
            and location.lower().startswith("https://")
        )
        conn.close()
        conn = None

        # Safe OPTIONS check for advertised HTTP methods (e.g., TRACE/PUT/DELETE)
        allowed_methods: list[str] = []
        try:
            if use_tls:
                ctx2 = ssl.create_default_context()
                ctx2.check_hostname = False
                ctx2.verify_mode = ssl.CERT_NONE
                opt_conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    ip, port, timeout=min(2.0, timeout_sec), context=ctx2
                )
            else:
                opt_conn = http.client.HTTPConnection(ip, port, timeout=min(2.0, timeout_sec))
            opt_conn.request(
                "OPTIONS",
                "/",
                headers={"Host": ip, "User-Agent": "SentinelScope-Audit/2.0", "Connection": "close"},
            )
            opt_resp = opt_conn.getresponse()
            opt_resp.read(256)
            allow_hdr = opt_resp.getheader("Allow") or opt_resp.getheader("Public") or ""
            if allow_hdr:
                allowed_methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
            opt_conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError):
            pass

        return {
            "scheme": "https" if use_tls else "http",
            "status_code": resp.status,
            "reason": resp.reason,
            "headers": headers_lower,
            "set_cookies": set_cookies,
            "server": headers_lower.get("server", ""),
            "x_powered_by": headers_lower.get("x-powered-by", ""),
            "redirects_to_https": redirects_to_https,
            "redirect_location": location,
            "allowed_methods": allowed_methods,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _decode_der_certificate(der_bytes: bytes) -> dict[str, Any]:
    """Decode a DER-encoded X.509 certificate safely using Python's stdlib decoder."""
    if not der_bytes or not hasattr(ssl, "_ssl") or not hasattr(ssl._ssl, "_test_decode_cert"):
        return {}
    tmp_path = ""
    try:
        pem_text = ssl.DER_cert_to_PEM_cert(der_bytes)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as tmp:
            tmp.write(pem_text)
            tmp_path = tmp.name
        return ssl._ssl._test_decode_cert(tmp_path) or {}
    except Exception:
        return {}
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _extract_cert_fields(cert: dict[str, Any]) -> dict[str, Any]:
    subject_cn = ""
    issuer_cn = ""
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                subject_cn = v
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k == "commonName":
                issuer_cn = v

    not_after = cert.get("notAfter", "")
    days_until_expiry: int | None = None
    if not_after:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after)
            days_until_expiry = int((expiry_ts - time.time()) // 86400)
        except (ValueError, OverflowError):
            days_until_expiry = None

    san_entries = [val for kind, val in cert.get("subjectAltName", ()) if kind in ("DNS", "IP Address")]
    self_signed = bool(subject_cn and issuer_cn and subject_cn == issuer_cn)

    return {
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "not_after": not_after,
        "days_until_expiry": days_until_expiry,
        "san_list": san_entries[:8],
        "self_signed": self_signed,
    }


def _probe_tls(ip: str, port: int, timeout_sec: float = HTTP_TIMEOUT_SEC) -> dict[str, Any] | None:
    """Inspect TLS protocol version, cipher strength, and certificate trust/expiry metadata."""
    verified = False
    verify_error = ""
    protocol_version = ""
    cipher_name = ""
    cipher_bits: int | None = None
    cert_meta: dict[str, Any] = {}

    try:
        strict_ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout_sec) as raw_sock:
            with strict_ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                verified = True
                protocol_version = tls_sock.version() or ""
                cipher = tls_sock.cipher()
                if cipher:
                    cipher_name = cipher[0]
                    cipher_bits = cipher[2]
                cert_meta = _extract_cert_fields(tls_sock.getpeercert() or {})
    except ssl.SSLCertVerificationError as exc:
        verified = False
        verify_error = str(exc.verify_message or exc)
    except (OSError, ssl.SSLError) as exc:
        verify_error = str(exc)

    if not protocol_version or not cert_meta:
        try:
            lax_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            lax_ctx.check_hostname = False
            lax_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=timeout_sec) as raw_sock:
                with lax_ctx.wrap_socket(raw_sock, server_hostname=ip) as tls_sock:
                    protocol_version = protocol_version or (tls_sock.version() or "")
                    cipher = tls_sock.cipher()
                    if cipher and not cipher_name:
                        cipher_name = cipher[0]
                        cipher_bits = cipher[2]
                    if not cert_meta:
                        der = tls_sock.getpeercert(binary_form=True)
                        if der:
                            cert_meta = _extract_cert_fields(_decode_der_certificate(der))
        except (OSError, ssl.SSLError):
            if not verify_error and not protocol_version:
                return None

    return {
        "verified": verified,
        "verify_error": verify_error,
        "protocol_version": protocol_version,
        "cipher": cipher_name,
        "cipher_bits": cipher_bits,
        "subject_cn": cert_meta.get("subject_cn", ""),
        "issuer_cn": cert_meta.get("issuer_cn", ""),
        "not_after": cert_meta.get("not_after", ""),
        "days_until_expiry": cert_meta.get("days_until_expiry"),
        "san_list": cert_meta.get("san_list", []),
        "self_signed": cert_meta.get("self_signed", False),
    }


def _probe_ftp_capabilities(ip: str, port: int, timeout_sec: float = BANNER_TIMEOUT_SEC) -> dict[str, Any] | None:
    """Safely check FTP banner and FEAT extensions (such as AUTH TLS) without authentication."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        sock.connect((ip, port))
        greeting = sock.recv(512).decode("utf-8", errors="replace").strip()
        sock.sendall(b"FEAT\r\n")
        feat_resp = sock.recv(1024).decode("utf-8", errors="replace")
        try:
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
        upper_feat = feat_resp.upper()
        return {
            "greeting": greeting[:200],
            "supports_auth_tls": "AUTH TLS" in upper_feat or "AUTH SSL" in upper_feat,
            "utf8": "UTF8" in upper_feat,
        }
    except OSError:
        return None
    finally:
        sock.close()


def _probe_smtp_capabilities(ip: str, port: int, timeout_sec: float = BANNER_TIMEOUT_SEC) -> dict[str, Any] | None:
    """Safely check SMTP banner and EHLO extensions (such as STARTTLS) without sending mail."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_sec)
    try:
        sock.connect((ip, port))
        greeting = sock.recv(512).decode("utf-8", errors="replace").strip()
        sock.sendall(b"EHLO sentinelscope.local\r\n")
        ehlo_resp = sock.recv(1024).decode("utf-8", errors="replace")
        try:
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass
        upper_ehlo = ehlo_resp.upper()
        return {
            "greeting": greeting[:200],
            "supports_starttls": "STARTTLS" in upper_ehlo,
            "advertises_auth": "AUTH " in upper_ehlo,
        }
    except OSError:
        return None
    finally:
        sock.close()


def _extract_version(banner: str, http_info: dict[str, Any] | None, existing_version: str = "") -> str:
    if existing_version:
        return existing_version
    sources = [banner]
    if http_info:
        sources.append(http_info.get("server", ""))
        sources.append(http_info.get("x_powered_by", ""))
    combined = " ".join(s for s in sources if s)
    match = _SERVER_VERSION_RE.search(combined)
    if match:
        return match.group(1)
    if http_info and http_info.get("server"):
        return http_info["server"][:80]
    return ""


def analyze_port_service(ip: str, port_result: PortResult) -> PortResult:
    """Enrich an open PortResult with service identity, banner, HTTP, TLS, and safe capability metadata."""
    default_svc, default_desc = PORT_SERVICE_MAP.get(
        port_result.port, ("unknown", "Unmapped TCP Service")
    )
    if not port_result.service or port_result.service == "unknown":
        port_result.service = default_svc
    if not port_result.service_description:
        port_result.service_description = default_desc

    is_https = port_result.port in HTTPS_PORTS or port_result.service in ("https", "https-alt", "ssl/http")
    is_http = port_result.port in HTTP_PORTS or port_result.service.startswith("http")

    if is_https:
        port_result.tls_info = _probe_tls(ip, port_result.port)
        port_result.http_info = _probe_http(ip, port_result.port, use_tls=True)
    elif is_http:
        port_result.http_info = _probe_http(ip, port_result.port, use_tls=False)

    # Protocol-specific non-intrusive capability probes
    if port_result.port in (21, 2121) or port_result.service == "ftp":
        ftp_cap = _probe_ftp_capabilities(ip, port_result.port)
        if ftp_cap:
            port_result.extra_info = {"ftp": ftp_cap}
            if not port_result.banner and ftp_cap.get("greeting"):
                port_result.banner = ftp_cap["greeting"]
    elif port_result.port in (25, 587) or port_result.service in ("smtp", "submission"):
        smtp_cap = _probe_smtp_capabilities(ip, port_result.port)
        if smtp_cap:
            port_result.extra_info = {"smtp": smtp_cap}
            if not port_result.banner and smtp_cap.get("greeting"):
                port_result.banner = smtp_cap["greeting"]

    if not port_result.banner:
        if port_result.http_info and port_result.http_info.get("server"):
            port_result.banner = f"HTTP {port_result.http_info.get('status_code')} | Server: {port_result.http_info['server']}"
        elif not is_https:
            port_result.banner = _grab_tcp_banner(ip, port_result.port)

    if not is_http and not is_https and port_result.banner.startswith("HTTP/"):
        port_result.service = "http"
        port_result.service_description = "Hypertext Transfer Protocol (detected via banner)"
        port_result.http_info = _probe_http(ip, port_result.port, use_tls=False)

    port_result.version = _extract_version(
        port_result.banner, port_result.http_info, port_result.version
    )
    return port_result
