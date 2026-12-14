"""FastAPI application entrypoint and HTTP API routes for ReconLens."""

from __future__ import annotations

import hmac
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend import db, diff, scoring
from backend.collectors import runner
from backend.export import build_export_filename, export_json, export_markdown
from backend.models import HealthResponse, HistoryItem, ReconReport, ReconRequest
from backend.rate_limit import get_client_ip, live_scan_limiter
from backend.security import SecurityValidationError, validate_domain

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema on application startup."""
    await db.init_db()
    yield


app = FastAPI(
    title="ReconLens API",
    description="Passive external attack-surface reconnaissance, scoring, diffing, and reporting API.",
    version="1.0.0",
    lifespan=lifespan,
)

if FRONTEND_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _get_configured_access_key() -> str:
    """Return configured RECON_ACCESS_KEY or empty string if authentication is disabled."""
    return os.getenv("RECON_ACCESS_KEY") or ""


def _redact_secrets(text: str) -> str:
    """Ensure configured secret values never leak into HTTP error details."""
    redacted = text
    for env_name in ("GITHUB_TOKEN", "RECON_ACCESS_KEY"):
        secret = (os.getenv(env_name) or "").strip()
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def require_access_key(
    x_recon_key: str | None = Header(default=None, alias="X-Recon-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> None:
    """Enforce optional shared access key on protected write/delete endpoints."""
    expected = _get_configured_access_key()
    if not expected:
        return

    provided: str | None = None
    if x_recon_key is not None and x_recon_key != "":
        provided = x_recon_key
    elif authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            provided = token.strip()

    if not provided or not hmac.compare_digest(
        provided.encode("utf-8"), expected.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing access key.",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.get("/", include_in_schema=False)
async def serve_index() -> FileResponse:
    """Serve the ReconLens web dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Frontend not found.")
    return FileResponse(index_path, media_type="text/html")


@app.get("/styles.css", include_in_schema=False)
async def serve_styles_css() -> FileResponse:
    """Serve frontend stylesheet directly if requested at root."""
    css_path = FRONTEND_DIR / "styles.css"
    if not css_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Stylesheet not found.")
    return FileResponse(css_path, media_type="text/css")


@app.get("/app.js", include_in_schema=False)
async def serve_app_js() -> FileResponse:
    """Serve frontend script directly if requested at root."""
    js_path = FRONTEND_DIR / "app.js"
    if not js_path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Script not found.")
    return FileResponse(js_path, media_type="application/javascript")


_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
    'stroke="#38bdf8" stroke-width="2">'
    '<circle cx="11" cy="11" r="7"/>'
    '<path d="M21 21l-4.35-4.35"/>'
    '<circle cx="11" cy="11" r="3"/>'
    "</svg>"
)


@app.get("/favicon.ico", include_in_schema=False)
async def serve_favicon() -> Response:
    """Serve an inline SVG favicon so browser requests never 404."""
    return Response(
        content=_FAVICON_SVG,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/api/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Return service health, SQLite status, and whether access-key auth is enabled."""
    db_status = await db.db_health_check()
    return HealthResponse(
        status="ok",
        db_status=db_status,
        auth_required=bool(_get_configured_access_key()),
    )


@app.post(
    "/api/recon",
    response_model=ReconReport,
    dependencies=[Depends(require_access_key)],
)
async def run_recon(req: ReconRequest, request: Request) -> ReconReport:
    """Validate domain, return 15-minute cached report or execute rate-limited live recon."""
    try:
        domain = validate_domain(req.domain)
    except SecurityValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # Cached reads are exempt from live-scan rate limiting.
    if not req.refresh:
        cached_report = await db.get_recent_cached_scan(domain, max_age_minutes=15)
        if cached_report is not None:
            return cached_report

    client_ip = get_client_ip(request)
    allowed, retry_after = live_scan_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for live scans. Please retry later.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        bundle = await runner.run_all_collectors(domain)
    except SecurityValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=_redact_secrets(str(exc)),
        ) from exc

    findings, risk_summary = scoring.evaluate_findings(
        dns=bundle.dns,
        subdomains=bundle.subdomains,
        ip_intel=bundle.ip_intel,
        rdap=bundle.rdap,
        wayback=bundle.wayback,
        surface=bundle.surface,
        github_osint=bundle.github_osint,
    )

    scan_id = str(uuid.uuid4())
    scanned_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    report = ReconReport(
        scan_id=scan_id,
        domain=bundle.domain,
        scanned_at=scanned_at,
        cached=False,
        risk=risk_summary,
        findings=findings,
        dns=bundle.dns,
        subdomains=bundle.subdomains,
        ip_intel=bundle.ip_intel,
        rdap=bundle.rdap,
        wayback=bundle.wayback,
        surface=bundle.surface,
        github_osint=bundle.github_osint,
        diff=None,
    )

    previous_report = await db.get_previous_scan(bundle.domain, exclude_scan_id=scan_id)
    scan_diff = diff.compute_diff(report, previous_report)
    if scan_diff is not None:
        report = report.model_copy(update={"diff": scan_diff})

    await db.save_scan(report)
    return report


@app.get("/api/history", response_model=list[HistoryItem])
async def get_history(limit: int = Query(default=50, ge=1, le=200)) -> list[HistoryItem]:
    """List recent reconnaissance scans ordered newest first."""
    return await db.list_history(limit=limit)


@app.get("/api/history/{scan_id}", response_model=ReconReport)
async def get_history_scan(scan_id: str) -> ReconReport:
    """Fetch a full persisted reconnaissance report by scan ID."""
    report = await db.get_scan(scan_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return report


@app.delete(
    "/api/history/{scan_id}",
    dependencies=[Depends(require_access_key)],
)
async def delete_history_scan(scan_id: str) -> dict[str, object]:
    """Delete a persisted scan report by scan ID."""
    deleted = await db.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/export/{scan_id}")
async def export_scan(
    scan_id: str,
    format: Literal["json", "markdown"] = Query(default="json"),
) -> Response:
    """Download a persisted reconnaissance report in JSON or Markdown format."""
    report = await db.get_scan(scan_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    filename = build_export_filename(report, format)
    if format == "json":
        content = export_json(report)
        media_type = "application/json; charset=utf-8"
    else:
        content = export_markdown(report)
        media_type = "text/markdown; charset=utf-8"

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
