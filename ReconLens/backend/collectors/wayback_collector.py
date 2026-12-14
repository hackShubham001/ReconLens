"""Passive Wayback Machine CDX historical URL collector."""

from __future__ import annotations

import time

import httpx

from backend.collectors import (
    SLOW_SOURCE_TIMEOUT_SECONDS,
    USER_AGENT,
    elapsed_ms,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import CollectorStatus, WaybackEntry, WaybackResult
from backend.security import SecurityValidationError, validate_domain

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
MAX_CDX_LIMIT = "75"


async def collect_wayback(
    domain: str,
    timeout: float = SLOW_SOURCE_TIMEOUT_SECONDS,
) -> WaybackResult:
    """Query Wayback Machine CDX index for historical captured endpoints."""
    start = time.perf_counter()
    try:
        clean_domain = validate_domain(domain)
    except SecurityValidationError as exc:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="error",
                duration_ms=elapsed_ms(start),
                error=str(exc),
            )
        )

    params = {
        "url": f"{clean_domain}/*",
        "output": "json",
        "collapse": "urlkey",
        "limit": MAX_CDX_LIMIT,
        "fl": "timestamp,original,statuscode,mimetype",
    }

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            resp = await client.get(WAYBACK_CDX_URL, params=params)
    except Exception as exc:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=format_exception_reason(exc),
            )
        )

    if resp.status_code == 429:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="error",
                duration_ms=elapsed_ms(start),
                error="Rate limited by Wayback CDX (HTTP 429)",
            )
        )

    if resp.status_code != 200:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="error",
                duration_ms=elapsed_ms(start),
                error=f"HTTP {resp.status_code}",
            )
        )

    body = resp.text.strip()
    if not body:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="ok",
                duration_ms=elapsed_ms(start),
            ),
            total_count=0,
            entries=[],
        )

    try:
        rows = resp.json()
    except Exception as exc:
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="error",
                duration_ms=elapsed_ms(start),
                error=f"Malformed CDX JSON: {format_exception_reason(exc)}",
            )
        )

    if not isinstance(rows, list):
        return WaybackResult(
            status=CollectorStatus(
                name="wayback",
                status="error",
                duration_ms=elapsed_ms(start),
                error="Unexpected Wayback CDX payload shape",
            )
        )

    data_rows = rows
    if (
        rows
        and isinstance(rows[0], list)
        and len(rows[0]) >= 2
        and [str(col).strip().lower() for col in rows[0][:2]] == ["timestamp", "original"]
    ):
        data_rows = rows[1:]

    entries: list[WaybackEntry] = []
    for row in data_rows:
        if not isinstance(row, list) or len(row) < 2:
            continue
        timestamp = str(row[0]).strip()
        original = str(row[1]).strip()
        if not timestamp or not original:
            continue

        raw_status = str(row[2]).strip() if len(row) > 2 and row[2] is not None else ""
        raw_mime = str(row[3]).strip() if len(row) > 3 and row[3] is not None else ""
        entries.append(
            WaybackEntry(
                timestamp=timestamp,
                original=original,
                statuscode=raw_status if raw_status and raw_status != "-" else None,
                mimetype=raw_mime if raw_mime and raw_mime != "-" else None,
            )
        )

    return WaybackResult(
        status=CollectorStatus(
            name="wayback",
            status="ok",
            duration_ms=elapsed_ms(start),
        ),
        total_count=len(entries),
        entries=entries,
    )
