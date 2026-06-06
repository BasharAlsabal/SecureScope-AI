import socket
from typing import Any, Dict, List
from urllib.parse import urlparse


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def extract_hostname(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or url.replace("https://", "").replace("http://", "").split("/")[0]


def classify_port(port: int) -> str:
    if port in [3306, 5432, 6379, 3389, 21, 22]:
        return "High"
    if port in [25, 110, 143, 8080, 8443]:
        return "Medium"
    return "Info"


def scan_open_ports(url: str, timeout: float = 1.5) -> Dict[str, Any]:
    host = extract_hostname(url)
    open_ports: List[Dict[str, Any]] = []

    for port, service in COMMON_PORTS.items():
        try:
            with socket.create_connection((host, port), timeout=timeout):
                open_ports.append(
                    {
                        "port": port,
                        "service": service,
                        "severity": classify_port(port),
                        "description": f"Port {port} appears open for {service}.",
                        "recommendation": "Verify whether this service must be publicly accessible. Restrict access if unnecessary.",
                    }
                )
        except Exception:
            continue

    risk_level = "Low"

    if any(item["severity"] == "High" for item in open_ports):
        risk_level = "High"
    elif any(item["severity"] == "Medium" for item in open_ports):
        risk_level = "Medium"

    return {
        "target_url": url,
        "host": host,
        "total_open": len(open_ports),
        "risk_level": risk_level,
        "open_ports": open_ports,
        "note": "This is a basic TCP connection check for common ports. It does not exploit services.",
    }