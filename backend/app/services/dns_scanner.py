from typing import Any, Dict, List
from urllib.parse import urlparse

import dns.resolver


def extract_domain(url: str) -> str:
    parsed = urlparse(url)
    hostname = parsed.hostname or url

    if hostname.startswith("www."):
        hostname = hostname[4:]

    return hostname


def query_records(domain: str, record_type: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(domain, record_type)
        return [answer.to_text() for answer in answers]
    except Exception:
        return []


def find_spf_record(txt_records: List[str]) -> str | None:
    for record in txt_records:
        clean = record.replace('"', "")
        if clean.lower().startswith("v=spf1"):
            return clean
    return None


def find_dmarc_record(domain: str) -> str | None:
    records = query_records(f"_dmarc.{domain}", "TXT")

    for record in records:
        clean = record.replace('"', "")
        if clean.lower().startswith("v=dmarc1"):
            return clean

    return None


def analyze_dns_security(url: str) -> Dict[str, Any]:
    domain = extract_domain(url)

    a_records = query_records(domain, "A")
    aaaa_records = query_records(domain, "AAAA")
    mx_records = query_records(domain, "MX")
    ns_records = query_records(domain, "NS")
    txt_records = query_records(domain, "TXT")

    spf_record = find_spf_record(txt_records)
    dmarc_record = find_dmarc_record(domain)

    findings = []

    if not mx_records:
        findings.append(
            {
                "name": "MX Records Missing",
                "severity": "Medium",
                "status": "Missing",
                "description": "No MX records were detected for this domain.",
                "recommendation": "If the domain sends or receives email, configure valid MX records.",
            }
        )

    if not spf_record:
        findings.append(
            {
                "name": "SPF Record Missing",
                "severity": "High",
                "status": "Missing",
                "description": "No SPF record was detected. SPF helps prevent email spoofing.",
                "recommendation": "Add a TXT record beginning with v=spf1 to authorize legitimate mail servers.",
            }
        )

    if not dmarc_record:
        findings.append(
            {
                "name": "DMARC Record Missing",
                "severity": "High",
                "status": "Missing",
                "description": "No DMARC record was detected. DMARC helps protect against domain spoofing and phishing.",
                "recommendation": "Add a TXT record at _dmarc.domain.com with a DMARC policy.",
            }
        )

    risk_level = "Low"

    if not spf_record and not dmarc_record:
        risk_level = "High"
    elif not spf_record or not dmarc_record:
        risk_level = "Medium"

    return {
        "target_url": url,
        "domain": domain,
        "a_records": a_records,
        "aaaa_records": aaaa_records,
        "mx_records": mx_records,
        "ns_records": ns_records,
        "txt_records": txt_records,
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
        "risk_level": risk_level,
        "findings": findings,
        "note": "DNS analysis checks public DNS records and email authentication posture. DKIM requires selector knowledge and is not fully discoverable automatically.",
    }