import httpx


COMMON_SUBDOMAINS = [
    "www",
    "api",
    "dev",
    "test",
    "staging",
    "mail",
    "blog",
    "shop",
    "admin",
    "portal",
    "auth",
]


async def discover_subdomains(domain: str):
    findings = []

    async with httpx.AsyncClient(
        timeout=5,
        follow_redirects=True,
    ) as client:

        for sub in COMMON_SUBDOMAINS:
            host = f"https://{sub}.{domain}"

            try:
                response = await client.get(host)

                findings.append(
                    {
                        "subdomain": f"{sub}.{domain}",
                        "status_code": response.status_code,
                    }
                )

            except Exception:
                pass

    return findings