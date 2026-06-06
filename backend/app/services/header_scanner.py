import httpx
from app.schemas.scan import HeaderFinding, ScanResponse


SECURITY_HEADERS = {
    "strict-transport-security": {
        "severity": "High",
        "description": "HTTP Strict Transport Security helps force browsers to use HTTPS.",
        "recommendation": "Add Strict-Transport-Security with a safe max-age value after confirming HTTPS works correctly.",
    },
    "content-security-policy": {
        "severity": "High",
        "description": "Content Security Policy helps reduce Cross-Site Scripting and content injection risks.",
        "recommendation": "Add a strict Content-Security-Policy that only allows trusted scripts, styles, images, and connections.",
    },
    "x-frame-options": {
        "severity": "Medium",
        "description": "X-Frame-Options helps protect against clickjacking.",
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN.",
    },
    "x-content-type-options": {
        "severity": "Medium",
        "description": "X-Content-Type-Options prevents MIME-sniffing in browsers.",
        "recommendation": "Set X-Content-Type-Options to nosniff.",
    },
    "referrer-policy": {
        "severity": "Low",
        "description": "Referrer-Policy controls how much referrer information is shared.",
        "recommendation": "Use strict-origin-when-cross-origin or no-referrer depending on business needs.",
    },
    "permissions-policy": {
        "severity": "Low",
        "description": "Permissions-Policy limits browser features such as camera, microphone, and geolocation.",
        "recommendation": "Disable unnecessary browser features using Permissions-Policy.",
    },
}


async def scan_security_headers(url: str, timeout: int = 10) -> ScanResponse:
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "SecureScope-AI-Local-Scanner/1.0"},
        ) as client:
            response = await client.get(url)
    except httpx.RequestError as exc:
        raise ValueError(f"Could not connect to target URL: {exc}") from exc

    headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[HeaderFinding] = []

    for header_name, metadata in SECURITY_HEADERS.items():
        value = headers.get(header_name)

        if value:
            findings.append(
                HeaderFinding(
                    name=header_name,
                    status="Present",
                    severity="Info",
                    description=f"{header_name} is present.",
                    recommendation="Review the value to confirm it follows your security policy.",
                    value=value,
                )
            )
        else:
            findings.append(
                HeaderFinding(
                    name=header_name,
                    status="Missing",
                    severity=metadata["severity"],
                    description=metadata["description"],
                    recommendation=metadata["recommendation"],
                    value=None,
                )
            )

    return ScanResponse(
        target_url=url,
        final_url=str(response.url),
        status_code=response.status_code,
        findings=findings,
    )