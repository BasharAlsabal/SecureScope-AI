import asyncio
from typing import Any, Dict

from app.services.header_scanner import scan_security_headers
from app.services.cookie_scanner import scan_cookies
from app.services.ssl_scanner import scan_ssl_tls
from app.services.technology_scanner import scan_technologies
from app.services.security_score import calculate_security_score
from app.services.history_service import save_scan
from app.services.ai_analyst import generate_ai_analysis
from app.services.vulnerability_indicator_scanner import (
    scan_vulnerability_indicators,
)
from app.services.discovery_scanner import discover_paths
from app.services.subdomain_scanner import discover_subdomains


async def run_full_scan(url: str, timeout: int = 10) -> Dict[str, Any]:

    (
        headers_result,
        cookies_result,
        technologies_result,
        vulnerability_result,
        discovery_result,
    ) = await asyncio.gather(
        scan_security_headers(url=url, timeout=timeout),
        scan_cookies(url=url, timeout=timeout),
        scan_technologies(url=url, timeout=timeout),
        scan_vulnerability_indicators(url=url, timeout=timeout),
        discover_paths(url=url, timeout=timeout),
    )

    subdomain_result = discover_subdomains(url=url)

    ssl_result = scan_ssl_tls(
        url=url,
        timeout=timeout,
    )

    security_score = calculate_security_score(
        headers_result=headers_result,
        cookies_findings=cookies_result,
        ssl_result=ssl_result,
        tech_result=technologies_result,
    )

    ai_analysis = generate_ai_analysis(
        security_score=security_score,
        headers_result=headers_result,
        cookies_findings=cookies_result,
        ssl_result=ssl_result,
        tech_result=technologies_result,
    )

    save_scan(
        url=url,
        score=security_score["score"],
        risk_level=security_score["risk_level"],
        results={
            "headers": str(headers_result),
            "ssl": ssl_result,
            "technologies": technologies_result,
            "ai_analysis": ai_analysis,
            "vulnerability_indicators": vulnerability_result,
            "discovery": discovery_result,
            "subdomains": subdomain_result,
        },
    )

    return {
        "target_url": url,
        "security_score": security_score,
        "ai_analysis": ai_analysis,
        "headers": headers_result,
        "cookies": {
            "target_url": url,
            "findings": cookies_result,
        },
        "ssl_tls": ssl_result,
        "technologies": technologies_result,
        "vulnerability_indicators": vulnerability_result,
        "discovery": discovery_result,
        "subdomains": subdomain_result,
    }