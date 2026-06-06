from typing import List
import httpx

from app.schemas.scan import HeaderFinding


async def scan_cookies(url: str, timeout: int = 10) -> List[HeaderFinding]:
    findings: List[HeaderFinding] = []

    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "SecureScope-AI-Local-Scanner/1.0"},
        ) as client:
            response = await client.get(url)
    except httpx.RequestError as exc:
        raise ValueError(f"Could not connect to target URL: {exc}") from exc

    cookies = response.headers.get_list("set-cookie")

    if not cookies:
        findings.append(
            HeaderFinding(
                name="Set-Cookie",
                status="Not Found",
                severity="Info",
                description="No cookies were set by the target website.",
                recommendation="No action required unless the website uses login sessions.",
                value=None,
            )
        )
        return findings

    for cookie in cookies:
        cookie_lower = cookie.lower()

        if "secure" not in cookie_lower:
            findings.append(
                HeaderFinding(
                    name="Cookie Secure Flag",
                    status="Missing",
                    severity="High",
                    description="A cookie is missing the Secure flag.",
                    recommendation="Add the Secure flag so cookies are only sent over HTTPS.",
                    value=cookie,
                )
            )

        if "httponly" not in cookie_lower:
            findings.append(
                HeaderFinding(
                    name="Cookie HttpOnly Flag",
                    status="Missing",
                    severity="High",
                    description="A cookie is missing the HttpOnly flag.",
                    recommendation="Add HttpOnly to prevent JavaScript from accessing the cookie.",
                    value=cookie,
                )
            )

        if "samesite" not in cookie_lower:
            findings.append(
                HeaderFinding(
                    name="Cookie SameSite Attribute",
                    status="Missing",
                    severity="Medium",
                    description="A cookie is missing the SameSite attribute.",
                    recommendation="Add SameSite=Lax or SameSite=Strict to reduce CSRF risk.",
                    value=cookie,
                )
            )

    if not findings:
        findings.append(
            HeaderFinding(
                name="Cookie Security",
                status="Secure",
                severity="Info",
                description="All detected cookies include Secure, HttpOnly, and SameSite attributes.",
                recommendation="Continue monitoring cookie configuration.",
                value=None,
            )
        )

    return findings