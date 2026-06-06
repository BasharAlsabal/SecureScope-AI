import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


def _extract_name(name_tuple):
    parts = []
    for item in name_tuple:
        for key, value in item:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def scan_ssl_tls(url: str, timeout: int = 10):
    parsed = urlparse(url)
    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid URL. Hostname could not be detected.")

    port = parsed.port or 443

    result = {
        "target_url": url,
        "host": hostname,
        "port": port,
        "https_enabled": False,
        "tls_version": None,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "expired": None,
        "severity": "High",
        "finding": "SSL/TLS connection could not be verified.",
    }

    context = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()

        not_after_raw = cert.get("notAfter")
        not_before_raw = cert.get("notBefore")

        not_after = datetime.strptime(
            not_after_raw, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        not_before = datetime.strptime(
            not_before_raw, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        days_remaining = (not_after - now).days
        expired = days_remaining < 0

        severity = "Info"
        finding = "SSL/TLS certificate is valid."

        if expired:
            severity = "Critical"
            finding = "SSL/TLS certificate is expired."
        elif days_remaining <= 7:
            severity = "High"
            finding = "SSL/TLS certificate expires within 7 days."
        elif days_remaining <= 30:
            severity = "Medium"
            finding = "SSL/TLS certificate expires within 30 days."

        return {
            **result,
            "https_enabled": True,
            "tls_version": tls_version,
            "issuer": _extract_name(cert.get("issuer", [])),
            "subject": _extract_name(cert.get("subject", [])),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_remaining": days_remaining,
            "expired": expired,
            "severity": severity,
            "finding": finding,
        }

    except ssl.SSLError as exc:
        result["finding"] = f"SSL/TLS error: {exc}"
        return result

    except socket.timeout:
        result["finding"] = "Connection timed out while checking SSL/TLS."
        return result

    except Exception as exc:
        result["finding"] = f"SSL/TLS scan failed: {exc}"
        return result