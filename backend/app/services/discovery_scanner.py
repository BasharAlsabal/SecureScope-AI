import hashlib
import re
import secrets
from typing import Any, Dict, List

import httpx


COMMON_PATHS = [
    "/admin",
    "/administrator",
    "/login",
    "/dashboard",
    "/uploads",
    "/backup",
    "/backups",
    "/swagger",
    "/docs",
    "/api",
    "/graphql",
    "/openapi.json",
    "/robots.txt",
    "/sitemap.xml",
    "/.env",
    "/.git",
    "/phpmyadmin",
    "/config",
    "/config.php",
    "/server-status",
]


SENSITIVE_PATTERNS = {
    "/.env": [
        "APP_KEY=",
        "DB_PASSWORD=",
        "DB_USERNAME=",
        "AWS_SECRET",
        "MAIL_PASSWORD=",
    ],
    "/.git": [
        "Index of",
        "HEAD",
        "refs",
        "objects",
    ],
    "/backup": [
        "Index of",
        ".zip",
        ".sql",
        ".tar",
        ".gz",
    ],
    "/backups": [
        "Index of",
        ".zip",
        ".sql",
        ".tar",
        ".gz",
    ],
    "/phpmyadmin": [
        "phpMyAdmin",
        "pma_username",
        "Welcome to phpMyAdmin",
    ],
    "/swagger": [
        "Swagger UI",
        "OpenAPI",
        "swagger",
    ],
    "/docs": [
        "Swagger UI",
        "OpenAPI",
        "api documentation",
    ],
    "/openapi.json": [
        "openapi",
        "paths",
        "components",
    ],
}


def content_fingerprint(text: str) -> str:
    normalized = re.sub(r"\s+", " ", text.strip().lower())
    return hashlib.sha256(normalized[:5000].encode("utf-8", errors="ignore")).hexdigest()


def get_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()


def looks_like_sensitive_content(path: str, body: str) -> bool:
    patterns = SENSITIVE_PATTERNS.get(path, [])
    body_lower = body.lower()

    for pattern in patterns:
        if pattern.lower() in body_lower:
            return True

    return False


def classify_severity(path: str, sensitive_confirmed: bool) -> str:
    if path in ["/.env", "/.git", "/backup", "/backups", "/config", "/config.php"]:
        return "Critical" if sensitive_confirmed else "High"

    if path in ["/admin", "/administrator", "/dashboard", "/phpmyadmin"]:
        return "Medium"

    if path in ["/swagger", "/docs", "/openapi.json", "/graphql", "/api"]:
        return "Medium"

    return "Low"


def is_probably_false_positive(
    candidate_status: int,
    candidate_length: int,
    candidate_fingerprint: str,
    baseline_status: int,
    baseline_length: int,
    baseline_fingerprint: str,
) -> bool:
    if candidate_status != baseline_status:
        return False

    if candidate_fingerprint == baseline_fingerprint:
        return True

    if baseline_length == 0:
        return False

    size_difference = abs(candidate_length - baseline_length) / baseline_length

    if size_difference < 0.05:
        return True

    return False


async def fetch_path(client: httpx.AsyncClient, url: str) -> Dict[str, Any]:
    response = await client.get(url)

    text = response.text or ""

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "content_length": len(text),
        "fingerprint": content_fingerprint(text),
        "title": get_title(text),
        "body": text[:10000],
    }


async def discover_paths(url: str, timeout: int = 10):
    findings: List[Dict[str, Any]] = []
    base_url = url.rstrip("/")

    random_path = f"/securescope-random-{secrets.token_hex(8)}"
    baseline_url = f"{base_url}{random_path}"

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        headers={"User-Agent": "SecureScope-AI-Discovery-Scanner/1.0"},
    ) as client:
        try:
            baseline = await fetch_path(client, baseline_url)
        except Exception:
            baseline = {
                "status_code": 404,
                "content_length": 0,
                "fingerprint": "",
                "title": None,
            }

        for path in COMMON_PATHS:
            target = f"{base_url}{path}"

            try:
                candidate = await fetch_path(client, target)
            except Exception:
                continue

            status_code = candidate["status_code"]

            if status_code not in [200, 301, 302, 401, 403]:
                continue

            sensitive_confirmed = looks_like_sensitive_content(
                path,
                candidate.get("body", ""),
            )

            false_positive = is_probably_false_positive(
                candidate_status=status_code,
                candidate_length=candidate["content_length"],
                candidate_fingerprint=candidate["fingerprint"],
                baseline_status=baseline["status_code"],
                baseline_length=baseline["content_length"],
                baseline_fingerprint=baseline["fingerprint"],
            )

            if false_positive and not sensitive_confirmed:
                continue

            severity = classify_severity(path, sensitive_confirmed)

            findings.append(
                {
                    "path": path,
                    "url": target,
                    "final_url": candidate["url"],
                    "status_code": status_code,
                    "severity": severity,
                    "title": candidate["title"],
                    "content_length": candidate["content_length"],
                    "sensitive_content_confirmed": sensitive_confirmed,
                    "description": (
                        f"Potentially exposed endpoint discovered: {path}"
                    ),
                    "recommendation": (
                        "Review whether this endpoint should be publicly reachable. "
                        "For sensitive files or admin panels, restrict access immediately."
                    ),
                }
            )

    return {
        "target_url": url,
        "baseline_test_path": random_path,
        "total_found": len(findings),
        "findings": findings,
        "note": (
            "Discovery results are filtered against a random baseline path to reduce false positives. "
            "Manual validation is still required."
        ),
    }