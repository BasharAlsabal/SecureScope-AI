from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from app.core.config import settings
from app.schemas.scan import ScanRequest, ScanResponse
from app.services.header_scanner import scan_security_headers
from app.services.cookie_scanner import scan_cookies
from app.services.ssl_scanner import scan_ssl_tls
from app.services.technology_scanner import scan_technologies
from app.services.full_scanner import run_full_scan
from app.services.history_service import get_scan_history, get_scan_statistics
from app.services.pdf_report import generate_pdf_report
from app.services.vulnerability_indicator_scanner import scan_vulnerability_indicators
from app.services.discovery_scanner import discover_paths
from app.services.dns_scanner import analyze_dns_security
from app.services.subdomain_scanner import discover_subdomains
from app.services.port_scanner import scan_open_ports

router = APIRouter()


@router.get("/health")
async def health_check():
    return {"status": "ok", "app": settings.APP_NAME}


@router.post("/scan/headers", response_model=ScanResponse)
async def scan_headers(payload: ScanRequest):
    try:
        return await scan_security_headers(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/cookies")
async def scan_cookie_security(payload: ScanRequest):
    try:
        findings = await scan_cookies(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )

        return {
            "target_url": str(payload.url),
            "findings": findings,
        }

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/ssl")
async def scan_ssl(payload: ScanRequest):
    try:
        return scan_ssl_tls(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/technologies")
async def scan_technology_detection(payload: ScanRequest):
    try:
        return await scan_technologies(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/full")
async def full_scan(payload: ScanRequest):
    try:
        scan_result = await run_full_scan(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )

        ports = scan_open_ports(str(payload.url))

        scan_result["ports"] = ports

        return scan_result

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/history")
async def scan_history():
    return {
        "history": get_scan_history()
    }


@router.get("/statistics")
async def scan_statistics():
    return get_scan_statistics()


@router.post("/scan/report")
async def generate_report(payload: ScanRequest):
    try:
        scan_data = await run_full_scan(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )

        ports = scan_open_ports(str(payload.url))
        scan_data["ports"] = ports

        filename = "reports/SecureScope_Report.pdf"

        path = generate_pdf_report(
            scan_data=scan_data,
            filename=filename,
        )

        return FileResponse(
            path,
            media_type="application/pdf",
            filename="SecureScope_Report.pdf",
        )

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/vulnerabilities")
async def scan_vulnerabilities(payload: ScanRequest):
    try:
        return await scan_vulnerability_indicators(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/discovery")
async def scan_discovery(payload: ScanRequest):
    try:
        return await discover_paths(
            url=str(payload.url),
            timeout=settings.REQUEST_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/dns")
async def scan_dns(payload: ScanRequest):
    try:
        return analyze_dns_security(url=str(payload.url))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/subdomains")
async def scan_subdomains(payload: ScanRequest):
    try:
        return discover_subdomains(url=str(payload.url))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/scan/ports")
async def scan_ports(payload: ScanRequest):
    try:
        return scan_open_ports(url=str(payload.url))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))