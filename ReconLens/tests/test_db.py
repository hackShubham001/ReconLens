"""Async SQLite persistence, 15-minute cache, history, and deletion tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import aiosqlite
import pytest

from backend.db import (
    db_health_check,
    delete_scan,
    get_previous_scan,
    get_recent_cached_scan,
    get_scan,
    init_db,
    list_history,
    save_scan,
)
from backend.models import (
    GitHubCodeMatch,
    GitHubDorkCategory,
    GitHubDorkLink,
    GitHubOSINTResult,
    GitHubRepoItem,
    ScanDiff,
    VulnerabilityFinding,
)
from tests.conftest import make_report


class TestDatabasePersistence:
    @pytest.mark.asyncio
    async def test_init_and_health_check(self, tmp_path: Path) -> None:
        db_path = tmp_path / "deep" / "sub" / "recon.db"
        await init_db(db_path)
        assert db_path.exists()
        assert await db_health_check(db_path) == "ok"

        # Passing an existing directory path as db_path should fail cleanly with "error".
        bad_dir = tmp_path / "not_a_file"
        bad_dir.mkdir()
        assert await db_health_check(bad_dir) == "error"

    @pytest.mark.asyncio
    async def test_save_and_get_scan_roundtrip(self, temp_db: Path) -> None:
        finding = VulnerabilityFinding(
            id="HDR-HSTS-001",
            title="Missing Strict-Transport-Security Header",
            severity="Medium",
            cwe="CWE-319",
            owasp_category="A05:2021-Security Misconfiguration",
            evidence="HSTS header absent on https://example.com/",
            remediation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )
        diff = ScanDiff(
            previous_scan_id="scan-000",
            previous_scanned_at="2026-12-14T00:00:00+00:00",
            has_changes=True,
            new_subdomains=["api.example.com"],
            score_delta=5,
        )
        report = make_report(
            scan_id="scan-roundtrip",
            domain="EXAMPLE.COM.",
            risk_score=25,
            grade="B",
            findings=[finding],
            diff=diff,
        )

        await save_scan(report, db_path=temp_db)
        loaded = await get_scan("scan-roundtrip", db_path=temp_db)
        assert loaded is not None
        assert loaded.scan_id == "scan-roundtrip"
        assert loaded.risk.risk_score == 25
        assert loaded.risk.grade == "B"
        assert len(loaded.findings) == 1
        assert loaded.findings[0].cwe == "CWE-319"
        assert loaded.diff is not None
        assert loaded.diff.new_subdomains == ["api.example.com"]

        assert await get_scan("nonexistent-id", db_path=temp_db) is None

    @pytest.mark.asyncio
    async def test_recent_cache_hit_and_expiry(self, temp_db: Path) -> None:
        now = datetime.now(timezone.utc)
        fresh = make_report(
            scan_id="scan-fresh",
            domain="example.com",
            scanned_at=(now - timedelta(minutes=5)).isoformat(),
            cached=False,
        )
        stale = make_report(
            scan_id="scan-stale",
            domain="stale.example.com",
            scanned_at=(now - timedelta(minutes=16)).isoformat(),
            cached=False,
        )
        await save_scan(fresh, db_path=temp_db)
        await save_scan(stale, db_path=temp_db)

        hit = await get_recent_cached_scan("  EXAMPLE.COM. ", max_age_minutes=15, db_path=temp_db)
        assert hit is not None
        assert hit.scan_id == "scan-fresh"
        assert hit.cached is True

        miss = await get_recent_cached_scan("stale.example.com", max_age_minutes=15, db_path=temp_db)
        assert miss is None

        bypassed = await get_recent_cached_scan("example.com", max_age_minutes=0, db_path=temp_db)
        assert bypassed is None

    @pytest.mark.asyncio
    async def test_get_previous_scan_excludes_current(self, temp_db: Path) -> None:
        now = datetime.now(timezone.utc)
        older = make_report(
            scan_id="scan-1",
            domain="example.com",
            scanned_at=(now - timedelta(hours=2)).isoformat(),
            risk_score=10,
        )
        newer = make_report(
            scan_id="scan-2",
            domain="example.com",
            scanned_at=(now - timedelta(minutes=5)).isoformat(),
            risk_score=30,
        )
        await save_scan(older, db_path=temp_db)
        await save_scan(newer, db_path=temp_db)

        prev = await get_previous_scan("example.com", exclude_scan_id="scan-2", db_path=temp_db)
        assert prev is not None
        assert prev.scan_id == "scan-1"
        assert prev.risk.risk_score == 10

        assert await get_previous_scan("other.example.com", db_path=temp_db) is None

    @pytest.mark.asyncio
    async def test_list_history_ordering_limit_and_delete(self, temp_db: Path) -> None:
        now = datetime.now(timezone.utc)
        r1 = make_report(scan_id="h1", domain="a.example.com", scanned_at=(now - timedelta(minutes=30)).isoformat(), risk_score=5, grade="A")
        r2 = make_report(scan_id="h2", domain="b.example.com", scanned_at=(now - timedelta(minutes=10)).isoformat(), risk_score=40, grade="C")
        r3 = make_report(scan_id="h3", domain="c.example.com", scanned_at=(now - timedelta(minutes=1)).isoformat(), risk_score=80, grade="F")
        for r in (r1, r2, r3):
            await save_scan(r, db_path=temp_db)

        all_items = await list_history(limit=50, db_path=temp_db)
        assert [item.scan_id for item in all_items] == ["h3", "h2", "h1"]

        limited = await list_history(limit=2, db_path=temp_db)
        assert [item.scan_id for item in limited] == ["h3", "h2"]
        assert await list_history(limit=0, db_path=temp_db) == []

        assert await delete_scan("h2", db_path=temp_db) is True
        assert await delete_scan("h2", db_path=temp_db) is False
        remaining = await list_history(limit=50, db_path=temp_db)
        assert [item.scan_id for item in remaining] == ["h3", "h1"]
        assert await get_scan("h2", db_path=temp_db) is None

    @pytest.mark.asyncio
    async def test_env_var_db_path_override(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        env_db = tmp_path / "env_override.db"
        monkeypatch.setenv("RECONLENS_DB_PATH", str(env_db))
        await init_db()
        report = make_report(scan_id="env-scan", domain="env.example.com")
        await save_scan(report)
        loaded = await get_scan("env-scan")
        assert loaded is not None
        assert loaded.scan_id == "env-scan"

    @pytest.mark.asyncio
    async def test_legacy_sqlite_rows_without_github_osint_fields_load_cleanly(
        self, temp_db: Path
    ) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        legacy_payload = {
            "scan_id": "legacy-001",
            "domain": "legacy.example.com",
            "scanned_at": now_iso,
            "cached": False,
            "risk": {
                "risk_score": 14,
                "grade": "A",
                "counts": {"Critical": 0, "High": 0, "Medium": 1, "Low": 0, "Info": 0},
                "score_formula": "legacy",
            },
            "findings": [
                {
                    "id": "MISSING-HSTS",
                    "title": "Missing HSTS",
                    "severity": "Medium",
                    "cwe": "CWE-319",
                    "owasp_category": "A02:2021",
                    "evidence": "absent",
                    "remediation": "enable",
                }
            ],
            "dns": {"status": {"name": "dns", "status": "ok", "duration_ms": 10}},
            "subdomains": {
                "status": {"name": "subdomains", "status": "ok", "duration_ms": 10},
                "total_count": 1,
                "subdomains": ["www.legacy.example.com"],
                "sources": {"crt.sh": "ok"},
            },
            "ip_intel": {"status": {"name": "ip_intel", "status": "ok", "duration_ms": 10}, "items": []},
            "rdap": {"status": {"name": "rdap", "status": "ok", "duration_ms": 10}},
            "wayback": {"status": {"name": "wayback", "status": "ok", "duration_ms": 10}},
            "surface": {"status": {"name": "surface", "status": "ok", "duration_ms": 10}},
            "diff": {
                "previous_scan_id": "legacy-000",
                "previous_scanned_at": now_iso,
                "has_changes": False,
                "score_delta": 0,
            },
        }
        async with aiosqlite.connect(temp_db) as conn:
            await conn.execute(
                """
                INSERT INTO scans (
                    scan_id, domain, scanned_at, risk_score, grade, finding_counts_json, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "legacy-001",
                    "legacy.example.com",
                    now_iso,
                    14,
                    "A",
                    json.dumps(legacy_payload["risk"]["counts"]),
                    json.dumps(legacy_payload),
                ),
            )
            await conn.commit()

        loaded = await get_scan("legacy-001", db_path=temp_db)
        assert loaded is not None
        assert loaded.github_osint.mode == "zero_key"
        assert loaded.github_osint.repositories == []
        assert loaded.findings[0].confidence is None
        assert loaded.subdomains.subdomain_sources == {}
        assert loaded.diff is not None
        assert loaded.diff.new_github_repos == []
        assert loaded.diff.new_github_dork_categories == []

        cached = await get_recent_cached_scan("legacy.example.com", db_path=temp_db)
        assert cached is not None
        assert cached.cached is True
        assert cached.github_osint.mode == "zero_key"

        prev = await get_previous_scan("legacy.example.com", exclude_scan_id="other", db_path=temp_db)
        assert prev is not None
        assert prev.scan_id == "legacy-001"

        hist = await list_history(db_path=temp_db)
        assert len(hist) == 1
        assert hist[0].scan_id == "legacy-001"

    @pytest.mark.asyncio
    async def test_roundtrip_github_osint_payload(self, temp_db: Path) -> None:
        gh = GitHubOSINTResult(
            mode="enhanced_token",
            token_configured=True,
            rate_limited=True,
            notes=["Rate limit encountered on category 4."],
            repositories=[
                GitHubRepoItem(
                    full_name="org/public-app",
                    html_url="https://github.com/org/public-app",
                    description="App for api.example.com",
                    stargazers_count=42,
                    language="Python",
                )
            ],
            code_dorks=[
                GitHubDorkCategory(
                    category="exposed_configs",
                    label="Exposed Configs",
                    severity="High",
                    total_count=1,
                    matches=[
                        GitHubCodeMatch(
                            repo="org/public-app",
                            path=".env.example",
                            html_url="https://github.com/org/public-app/blob/abc/.env.example",
                            sha="abc",
                        )
                    ],
                )
            ],
            dork_links=[
                GitHubDorkLink(
                    category="configs",
                    label="Configs & .env",
                    search_type="code",
                    url="https://github.com/search?q=example.com&type=code",
                )
            ],
            extracted_subdomains=["api.example.com"],
        )
        report = make_report(scan_id="gh-rt-1", domain="example.com", github_osint=gh)
        await save_scan(report, db_path=temp_db)
        loaded = await get_scan("gh-rt-1", db_path=temp_db)
        assert loaded is not None
        assert loaded.github_osint.mode == "enhanced_token"
        assert loaded.github_osint.rate_limited is True
        assert loaded.github_osint.repositories[0].full_name == "org/public-app"
        assert loaded.github_osint.code_dorks[0].matches[0].sha == "abc"
        assert loaded.github_osint.extracted_subdomains == ["api.example.com"]
