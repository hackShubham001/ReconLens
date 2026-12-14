"""Async SQLite persistence layer for ReconLens scan history and caching."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aiosqlite

from backend.models import HistoryItem, ReconReport

DEFAULT_DB_PATH = Path("data/reconlens.db")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    finding_counts_json TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_domain_scanned_at
    ON scans (domain, scanned_at DESC);

CREATE INDEX IF NOT EXISTS idx_scans_scanned_at
    ON scans (scanned_at DESC);
"""


def _resolve_db_path(db_path: str | Path | None = None) -> str:
    """Resolve the SQLite database path from explicit argument, env var, or default."""
    if db_path is not None:
        raw_path = str(db_path)
    else:
        env_path = os.getenv("RECONLENS_DB_PATH", "").strip()
        raw_path = env_path if env_path else str(DEFAULT_DB_PATH)

    if raw_path != ":memory:":
        path_obj = Path(raw_path)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        return str(path_obj)
    return raw_path


def _normalize_domain(domain: str) -> str:
    """Normalize domain names consistently for storage and cache lookup."""
    cleaned = domain.strip().lower()
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    return cleaned


def _parse_iso_utc(timestamp: str) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    try:
        dt = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _pick_latest_row(rows: list[aiosqlite.Row]) -> aiosqlite.Row | None:
    """Select the chronologically newest row, using rowid as a tiebreaker."""
    if not rows:
        return None
    min_dt = datetime.min.replace(tzinfo=timezone.utc)
    return max(
        rows,
        key=lambda row: (_parse_iso_utc(row["scanned_at"]) or min_dt, int(row["rowid"])),
    )


async def init_db(db_path: str | Path | None = None) -> None:
    """Initialize the SQLite database schema and indexes if they do not exist."""
    resolved = _resolve_db_path(db_path)
    async with aiosqlite.connect(resolved) as db:
        await db.execute("PRAGMA busy_timeout = 5000;")
        if resolved != ":memory:":
            await db.execute("PRAGMA journal_mode = WAL;")
        await db.executescript(_SCHEMA_SQL)
        await db.commit()


async def save_scan(report: ReconReport, db_path: str | Path | None = None) -> None:
    """Persist or replace a ReconReport in the scans table."""
    resolved = _resolve_db_path(db_path)
    normalized_domain = _normalize_domain(report.domain)
    counts_json = json.dumps(report.risk.counts)
    payload_json = report.model_dump_json()

    async with aiosqlite.connect(resolved) as db:
        await db.execute("PRAGMA busy_timeout = 5000;")
        await db.execute(
            """
            INSERT OR REPLACE INTO scans (
                scan_id,
                domain,
                scanned_at,
                risk_score,
                grade,
                finding_counts_json,
                payload_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.scan_id,
                normalized_domain,
                report.scanned_at,
                report.risk.risk_score,
                report.risk.grade,
                counts_json,
                payload_json,
            ),
        )
        await db.commit()


async def _fetch_latest_row_for_domain(
    domain: str,
    exclude_scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> tuple[str, str] | None:
    """Return (scanned_at, payload_json) for the chronologically newest scan of domain."""
    resolved = _resolve_db_path(db_path)
    normalized_domain = _normalize_domain(domain)

    query = "SELECT rowid, scanned_at FROM scans WHERE domain = ?"
    params: list[str] = [normalized_domain]
    if exclude_scan_id is not None:
        query += " AND scan_id != ?"
        params.append(exclude_scan_id)

    async with aiosqlite.connect(resolved) as db:
        db.row_factory = aiosqlite.Row
        await db.execute("PRAGMA busy_timeout = 5000;")
        async with db.execute(query, params) as cursor:
            rows = list(await cursor.fetchall())

        latest = _pick_latest_row(rows)
        if latest is None:
            return None

        async with db.execute(
            "SELECT scanned_at, payload_json FROM scans WHERE rowid = ?",
            (int(latest["rowid"]),),
        ) as cursor:
            payload_row = await cursor.fetchone()

    if payload_row is None:
        return None
    return payload_row["scanned_at"], payload_row["payload_json"]


async def get_recent_cached_scan(
    domain: str,
    max_age_minutes: int = 15,
    db_path: str | Path | None = None,
) -> ReconReport | None:
    """Return the latest cached scan for domain if within max_age_minutes, marked cached=True."""
    if max_age_minutes <= 0:
        return None

    latest = await _fetch_latest_row_for_domain(domain, db_path=db_path)
    if latest is None:
        return None

    scanned_at, payload_json = latest
    scanned_dt = _parse_iso_utc(scanned_at)
    if scanned_dt is None:
        return None

    now_utc = datetime.now(timezone.utc)
    if now_utc - scanned_dt > timedelta(minutes=max_age_minutes):
        return None

    report = ReconReport.model_validate_json(payload_json)
    return report.model_copy(update={"cached": True})


async def get_previous_scan(
    domain: str,
    exclude_scan_id: str | None = None,
    db_path: str | Path | None = None,
) -> ReconReport | None:
    """Return the most recent prior scan for domain, optionally excluding a scan_id."""
    latest = await _fetch_latest_row_for_domain(
        domain,
        exclude_scan_id=exclude_scan_id,
        db_path=db_path,
    )
    if latest is None:
        return None

    _, payload_json = latest
    return ReconReport.model_validate_json(payload_json)


async def list_history(
    limit: int = 50,
    db_path: str | Path | None = None,
) -> list[HistoryItem]:
    """Return recent scan summaries ordered from newest to oldest."""
    if limit <= 0:
        return []

    resolved = _resolve_db_path(db_path)
    async with aiosqlite.connect(resolved) as db:
        db.row_factory = aiosqlite.Row
        await db.execute("PRAGMA busy_timeout = 5000;")
        async with db.execute(
            """
            SELECT scan_id, domain, scanned_at, risk_score, grade, finding_counts_json
            FROM scans
            ORDER BY scanned_at DESC, rowid DESC
            LIMIT ?
            """,
            (limit,),
        ) as cursor:
            rows = await cursor.fetchall()

    items: list[HistoryItem] = []
    for row in rows:
        try:
            counts = json.loads(row["finding_counts_json"])
        except (TypeError, json.JSONDecodeError):
            counts = {}
        items.append(
            HistoryItem(
                scan_id=row["scan_id"],
                domain=row["domain"],
                scanned_at=row["scanned_at"],
                risk_score=row["risk_score"],
                grade=row["grade"],
                finding_counts=counts,
            )
        )
    return items


async def get_scan(
    scan_id: str,
    db_path: str | Path | None = None,
) -> ReconReport | None:
    """Fetch a single persisted ReconReport by scan_id."""
    resolved = _resolve_db_path(db_path)
    async with aiosqlite.connect(resolved) as db:
        db.row_factory = aiosqlite.Row
        await db.execute("PRAGMA busy_timeout = 5000;")
        async with db.execute(
            "SELECT payload_json FROM scans WHERE scan_id = ?",
            (scan_id,),
        ) as cursor:
            row = await cursor.fetchone()

    if row is None:
        return None
    return ReconReport.model_validate_json(row["payload_json"])


async def delete_scan(
    scan_id: str,
    db_path: str | Path | None = None,
) -> bool:
    """Delete a scan by scan_id, returning True if a row was removed."""
    resolved = _resolve_db_path(db_path)
    async with aiosqlite.connect(resolved) as db:
        await db.execute("PRAGMA busy_timeout = 5000;")
        cursor = await db.execute(
            "DELETE FROM scans WHERE scan_id = ?",
            (scan_id,),
        )
        await db.commit()
        return cursor.rowcount > 0


async def db_health_check(db_path: str | Path | None = None) -> str:
    """Check SQLite connectivity and return 'ok' or 'error'."""
    try:
        resolved = _resolve_db_path(db_path)
        async with aiosqlite.connect(resolved) as db:
            await db.execute("PRAGMA busy_timeout = 2000;")
            async with db.execute("SELECT 1") as cursor:
                row = await cursor.fetchone()
        return "ok" if row and row[0] == 1 else "error"
    except Exception:
        return "error"
