from typing import Any, Dict, List


def generate_ai_analysis(
    security_score: Dict[str, Any],
    headers_result: Any,
    cookies_findings: List[Any],
    ssl_result: Dict[str, Any],
    tech_result: Dict[str, Any],
) -> Dict[str, Any]:
    key_findings = []
    recommendations = []

    for finding in getattr(headers_result, "findings", []):
        if finding.status == "Missing" and finding.severity in ["High", "Medium"]:
            key_findings.append(f"{finding.name} is missing")
            recommendations.append(finding.recommendation)

    for finding in cookies_findings:
        if finding.status == "Missing":
            key_findings.append(f"{finding.name} is missing")
            recommendations.append(finding.recommendation)

    if ssl_result.get("expired"):
        key_findings.append("SSL/TLS certificate is expired")
        recommendations.append("Renew the SSL/TLS certificate immediately.")
    elif ssl_result.get("days_remaining") is not None and ssl_result["days_remaining"] <= 30:
        key_findings.append("SSL/TLS certificate expires soon")
        recommendations.append("Renew the SSL/TLS certificate before expiration.")

    technologies = tech_result.get("technologies_detected", [])
    for tech in technologies:
        if tech.get("name") in ["Server Header", "X-Powered-By"]:
            key_findings.append(f"Technology disclosure detected: {tech.get('name')}")
            recommendations.append("Reduce exposed server and framework information in HTTP headers.")

    if not key_findings:
        key_findings.append("No major high-risk configuration issues were detected.")
        recommendations.append("Continue regular monitoring and periodic security reviews.")

    score = security_score.get("score", 0)
    risk_level = security_score.get("risk_level", "Unknown")

    if score >= 80:
        summary = (
            "The target shows a generally strong security posture. "
            "Only minor improvements may be required based on detected configuration findings."
        )
    elif score >= 60:
        summary = (
            "The target has a moderate security posture. Several configuration weaknesses were detected "
            "that should be reviewed and remediated to reduce exposure."
        )
    else:
        summary = (
            "The target has a weak security posture. Multiple security weaknesses were detected "
            "and should be prioritized for remediation."
        )

    return {
        "executive_summary": summary,
        "security_score": score,
        "risk_level": risk_level,
        "key_findings": key_findings[:8],
        "priority_recommendations": list(dict.fromkeys(recommendations))[:8],
        "business_impact": (
            "The detected issues may increase exposure to attacks such as clickjacking, "
            "content injection, cookie theft, session abuse, information disclosure, "
            "or weakened transport security depending on the affected application context."
        ),
    }