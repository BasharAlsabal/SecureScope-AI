from typing import Any, Dict, List
from urllib.parse import urlparse

import dns.resolver


COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "webmail",
    "admin",
    "api",
    "dev",
    "test",
    "staging",
    "portal",
    "dashboard",
    "cdn",
    "blog",
    "shop",
    "support",
    "ftp",
]


def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    hostname = parsed.hostname or url

    if hostname.startswith("www."):
        hostname = hostname[4:]

    return hostname


def resolve_subdomain(subdomain: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(subdomain, "A")
        return [answer.to_text() for answer in answers]
    except Exception:
        return []


def discover_subdomains(url: str) -> Dict[str, Any]:
    domain = extract_domain(url)
    findings = []

    for prefix in COMMON_SUBDOMAINS:
        subdomain = f"{prefix}.{domain}"
        ip_addresses = resolve_subdomain(subdomain)

        if ip_addresses:
            severity = "Info"

            if prefix in ["admin", "dev", "test", "staging", "portal", "dashboard"]:
                severity = "Medium"

            findings.append(
                {
                    "subdomain": subdomain,
                    "ip_addresses": ip_addresses,
                    "severity": severity,
                    "description": f"Subdomain discovered: {subdomain}",
                    "recommendation": "Review whether this subdomain should be publicly exposed.",
                }
            )

    return {
        "target_url": url,
        "domain": domain,
        "total_found": len(findings),
        "subdomains": findings,
        "note": "Subdomain discovery uses common DNS names. Results depend on public DNS records.",
    }