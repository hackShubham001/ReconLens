"""FastAPI endpoint, caching, diffing, rate-limit, auth, and export tests."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

from backend.collectors import runner
from backend.collectors.runner import CollectorBundle
from backend.main import app
from backend.models import (
    DNSRecords,
    DNSResult,
    EmailSecurityPosture,
    GitHubCodeMatch,
    GitHubDorkCategory,
    GitHubDorkLink,
    GitHubIssueItem,
    GitHubOSINTResult,
    GitHubOrgItem,
    GitHubRepoItem,
    IPIntelItem,
    IPIntelResult,
    RDAPResult,
    SecurityHeaderStatus,
    SubdomainResult,
    SurfaceResult,
    TLSCertInfo,
    WaybackEntry,
    WaybackResult,
)
from backend.rate_limit import SlidingWindowRateLimiter, live_scan_limiter
from tests.conftest import make_status


def _make_bundle(
    domain: str = "example.com",
    *,
    subdomains: list[str] | None = None,
    ports: list[int] | None = None,
    vulns: list[str] | None = None,
    with_hsts: bool = False,
    github_osint: GitHubOSINTResult | None = None,
) -> CollectorBundle:
    subs = subdomains if subdomains is not None else ["example.com", "www.example.com"]
    ip_ports = ports if ports is not None else [80, 443]
    ip_vulns = vulns if vulns is not None else []
    return CollectorBundle(
        domain=domain,
        dns=DNSResult(
            status=make_status("dns"),
            records=DNSRecords(
                a=["93.184.216.34"],
                txt=["v=spf1 -all"],
                dmarc_txt=["v=DMARC1; p=reject;"],
            ),
            email_security=EmailSecurityPosture(
                has_spf=True,
                spf_records=["v=spf1 -all"],
                has_dmarc=True,
                dmarc_policy="reject",
                dmarc_records=["v=DMARC1; p=reject;"],
                spoofing_risk="low",
            ),
        ),
        subdomains=SubdomainResult(
            status=make_status("subdomains"),
            total_count=len(subs),
            subdomains=subs,
            sources={"crt.sh": "ok"},
        ),
        ip_intel=IPIntelResult(
            status=make_status("ip_intel"),
            items=[
                IPIntelItem(
                    ip="93.184.216.34",
                    ports=ip_ports,
                    hostnames=[domain],
                    vulns=ip_vulns,
                )
            ],
        ),
        rdap=RDAPResult(
            status=make_status("rdap"),
            registrar="Example Registrar",
            days_until_expiry=200,
        ),
        wayback=WaybackResult(
            status=make_status("wayback"),
            total_count=1,
            entries=[
                WaybackEntry(
                    timestamp="20260101000000",
                    original=f"https://{domain}/",
                    statuscode="200",
                    mimetype="text/html",
                )
            ],
        ),
        surface=SurfaceResult(
            status=make_status("surface"),
            tls=TLSCertInfo(
                available=True,
                protocol_version="TLSv1.3",
                issuer="DigiCert",
                subject=domain,
                sans=[domain],
                expires_at="2027-01-01T00:00:00Z",
                days_remaining=200,
            ),
            final_url=f"https://{domain}/",
            status_code=200,
            security_headers=[
                SecurityHeaderStatus(
                    name="Strict-Transport-Security",
                    present=with_hsts,
                    value="max-age=31536000" if with_hsts else None,
                ),
                SecurityHeaderStatus(
                    name="Content-Security-Policy",
                    present=True,
                    value="default-src 'self'",
                ),
                SecurityHeaderStatus(name="X-Frame-Options", present=True, value="DENY"),
                SecurityHeaderStatus(
                    name="X-Content-Type-Options", present=True, value="nosniff"
                ),
                SecurityHeaderStatus(name="Referrer-Policy", present=True, value="no-referrer"),
                SecurityHeaderStatus(
                    name="Permissions-Policy", present=True, value="geolocation=()"
                ),
            ],
            technologies=["Nginx"],
        ),
        github_osint=github_osint or GitHubOSINTResult(),
    )


@pytest.fixture
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    db_file = tmp_path / "api_test.db"
    monkeypatch.setenv("RECONLENS_DB_PATH", str(db_file))
    monkeypatch.delenv("RECON_ACCESS_KEY", raising=False)
    live_scan_limiter.reset()
    with TestClient(app) as client:
        yield client
    live_scan_limiter.reset()


class TestHealthAndFrontend:
    def test_serves_frontend_and_static_assets(self, api_client: TestClient) -> None:
        idx = api_client.get("/")
        assert idx.status_code == 200
        assert "ReconLens" in idx.text

        css = api_client.get("/static/styles.css")
        assert css.status_code == 200

        js = api_client.get("/static/app.js")
        assert js.status_code == 200

        fav = api_client.get("/favicon.ico")
        assert fav.status_code == 200
        assert "image/svg+xml" in fav.headers.get("content-type", "")

    def test_health_endpoint(self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
        resp = api_client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "db_status": "ok", "auth_required": False}

        monkeypatch.setenv("RECON_ACCESS_KEY", "secret-key")
        resp_auth = api_client.get("/api/health")
        assert resp_auth.status_code == 200
        assert resp_auth.json()["auth_required"] is True


class TestReconCacheDiffHistoryExport:
    @pytest.mark.parametrize(
        "bad_domain",
        [
            "127.0.0.1",
            "localhost",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "::1",
            "internal.local",
            "https://example.com",
        ],
    )
    def test_recon_rejects_ssrf_domains_with_400(
        self, api_client: TestClient, bad_domain: str
    ) -> None:
        resp = api_client.post("/api/recon", json={"domain": bad_domain})
        assert resp.status_code == 400

    def test_cache_hit_refresh_diff_history_and_export(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        call_count = 0

        async def fake_run(domain: str) -> CollectorBundle:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return _make_bundle(
                    domain,
                    subdomains=["example.com", "old.example.com"],
                    ports=[80, 443],
                    with_hsts=False,
                )
            return _make_bundle(
                domain,
                subdomains=["example.com", "api.example.com"],
                ports=[80, 443, 6379],
                vulns=["CVE-2024-1234"],
                with_hsts=True,
            )

        monkeypatch.setattr(runner, "run_all_collectors", fake_run)

        # 1. Live scan
        first = api_client.post("/api/recon", json={"domain": "EXAMPLE.COM."})
        assert first.status_code == 200
        first_data = first.json()
        assert first_data["domain"] == "example.com"
        assert first_data["cached"] is False
        assert first_data["diff"] is None
        assert call_count == 1

        # 2. Cached hit within 15 minutes does not invoke runner
        second = api_client.post("/api/recon", json={"domain": "example.com", "refresh": False})
        assert second.status_code == 200
        second_data = second.json()
        assert second_data["scan_id"] == first_data["scan_id"]
        assert second_data["cached"] is True
        assert call_count == 1

        # 3. refresh=True bypasses cache, runs live scan, and produces diff
        third = api_client.post("/api/recon", json={"domain": "example.com", "refresh": True})
        assert third.status_code == 200
        third_data = third.json()
        assert third_data["scan_id"] != first_data["scan_id"]
        assert third_data["cached"] is False
        assert call_count == 2
        diff = third_data["diff"]
        assert diff is not None
        assert diff["previous_scan_id"] == first_data["scan_id"]
        assert diff["has_changes"] is True
        assert diff["new_subdomains"] == ["api.example.com"]
        assert diff["removed_subdomains"] == ["old.example.com"]
        assert diff["new_ports"] == ["93.184.216.34:6379"]
        assert diff["new_cves"] == ["CVE-2024-1234"]

        # 4. History listing & get by ID
        hist = api_client.get("/api/history")
        assert hist.status_code == 200
        hist_items = hist.json()
        assert [item["scan_id"] for item in hist_items] == [
            third_data["scan_id"],
            first_data["scan_id"],
        ]

        detail = api_client.get(f"/api/history/{third_data['scan_id']}")
        assert detail.status_code == 200
        assert detail.json()["scan_id"] == third_data["scan_id"]

        assert api_client.get("/api/history/does-not-exist").status_code == 404

        # 5. Exports (JSON and Markdown)
        exp_json = api_client.get(f"/api/export/{third_data['scan_id']}?format=json")
        assert exp_json.status_code == 200
        assert "attachment" in exp_json.headers.get("content-disposition", "")
        assert exp_json.json()["scan_id"] == third_data["scan_id"]

        exp_md = api_client.get(f"/api/export/{third_data['scan_id']}?format=markdown")
        assert exp_md.status_code == 200
        assert "attachment" in exp_md.headers.get("content-disposition", "")
        assert "# ReconLens Security Audit Report: `example.com`" in exp_md.text
        assert "CVE-2024-1234" in exp_md.text

        assert api_client.get("/api/export/missing-id?format=json").status_code == 404

        # 6. Delete scan
        del_resp = api_client.delete(f"/api/history/{first_data['scan_id']}")
        assert del_resp.status_code == 200
        assert del_resp.json() == {"deleted": True, "scan_id": first_data["scan_id"]}
        assert api_client.delete(f"/api/history/{first_data['scan_id']}").status_code == 404


class TestAuthAndRateLimiting:
    def test_access_key_enforcement(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RECON_ACCESS_KEY", "top-secret-key")
        monkeypatch.setattr(runner, "run_all_collectors", lambda domain: _async_bundle(domain))

        # Unauthenticated POST and DELETE rejected with 401
        assert api_client.post("/api/recon", json={"domain": "example.com"}).status_code == 401
        assert api_client.post(
            "/api/recon",
            json={"domain": "example.com"},
            headers={"X-Recon-Key": "wrong-key"},
        ).status_code == 401
        assert api_client.delete("/api/history/some-id").status_code == 401

        # X-Recon-Key succeeds
        ok = api_client.post(
            "/api/recon",
            json={"domain": "example.com"},
            headers={"X-Recon-Key": "top-secret-key"},
        )
        assert ok.status_code == 200
        scan_id = ok.json()["scan_id"]

        # Authorization: Bearer also succeeds on DELETE
        del_ok = api_client.delete(
            f"/api/history/{scan_id}",
            headers={"Authorization": "Bearer top-secret-key"},
        )
        assert del_ok.status_code == 200

    def test_rate_limit_applies_to_live_scans_but_exempts_cached_reads(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from backend import main

        tight_limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
        monkeypatch.setattr(main, "live_scan_limiter", tight_limiter)
        monkeypatch.setattr(runner, "run_all_collectors", lambda domain: _async_bundle(domain))

        # 2 live scans allowed
        r1 = api_client.post("/api/recon", json={"domain": "one.example.com", "refresh": True})
        r2 = api_client.post("/api/recon", json={"domain": "two.example.com", "refresh": True})
        assert r1.status_code == 200
        assert r2.status_code == 200

        # 3rd live scan is rate-limited with 429 and Retry-After
        r3 = api_client.post("/api/recon", json={"domain": "three.example.com", "refresh": True})
        assert r3.status_code == 429
        assert int(r3.headers["Retry-After"]) >= 1

        # Cached read for previously scanned domain MUST still succeed!
        cached_resp = api_client.post("/api/recon", json={"domain": "one.example.com", "refresh": False})
        assert cached_resp.status_code == 200
        assert cached_resp.json()["cached"] is True


class TestGitHubOSINTAPIAndExportSafety:
    def test_recon_pipeline_wires_github_osint_diff_and_neutralizes_xss_in_markdown(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_tok = "ghp_API_SECRET_SHOULD_NEVER_APPEAR_456"
        monkeypatch.setenv("GITHUB_TOKEN", secret_tok)

        gh_first = GitHubOSINTResult(
            mode="enhanced_token",
            token_configured=True,
            repositories=[
                GitHubRepoItem(
                    full_name="org/base-repo",
                    html_url="https://github.com/org/base-repo",
                    description="Base repo",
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
        )
        gh_second = GitHubOSINTResult(
            mode="enhanced_token",
            token_configured=True,
            rate_limited=True,
            notes=["Rate limit reached after exposed_configs check."],
            repositories=[
                GitHubRepoItem(
                    full_name="org/base-repo",
                    html_url="https://github.com/org/base-repo",
                    description="Base repo",
                ),
                GitHubRepoItem(
                    full_name="org/xss-repo",
                    html_url="javascript:alert(1)",
                    description="<script>alert('xss')</script> repo desc",
                ),
            ],
            issues=[
                GitHubIssueItem(
                    title="<img src=x onerror=alert(1)> leak issue",
                    html_url="https://github.com/org/xss-repo/issues/1",
                    repository_name="org/xss-repo",
                )
            ],
            orgs=[
                GitHubOrgItem(
                    login="<svg/onload=alert(1)>",
                    type="Organization",
                    html_url="https://evil.example/phish",
                )
            ],
            code_dorks=[
                GitHubDorkCategory(
                    category="exposed_configs",
                    label="Exposed Configs & Env Files",
                    severity="High",
                    total_count=1,
                    matches=[
                        GitHubCodeMatch(
                            repo="org/xss-repo",
                            path=".env",
                            html_url="https://github.com/org/xss-repo/blob/123/.env",
                            sha="123abc",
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
        )

        step = 0

        async def fake_run(domain: str) -> CollectorBundle:
            nonlocal step
            step += 1
            return _make_bundle(domain, github_osint=gh_first if step == 1 else gh_second)

        monkeypatch.setattr(runner, "run_all_collectors", fake_run)

        r1 = api_client.post("/api/recon", json={"domain": "example.com", "refresh": True})
        assert r1.status_code == 200

        r2 = api_client.post("/api/recon", json={"domain": "example.com", "refresh": True})
        assert r2.status_code == 200
        data2 = r2.json()
        assert data2["github_osint"]["mode"] == "enhanced_token"
        assert any(f["id"] == "GH-CONF-01" and f["confidence"] == "Potential (Verify Manually)" for f in data2["findings"])
        assert data2["diff"]["new_github_repos"] == ["org/xss-repo"]
        assert data2["diff"]["new_github_dork_categories"] == ["exposed_configs"]
        assert secret_tok not in r2.text

        exp_md = api_client.get(f"/api/export/{data2['scan_id']}?format=markdown")
        assert exp_md.status_code == 200
        md = exp_md.text
        assert "## GitHub OSINT Summary" in md
        assert "Potential (Verify Manually)" in md
        assert "<script>" not in md
        assert "<img " not in md
        assert "<svg/" not in md
        assert "javascript:alert(1)" not in md
        assert "[blocked unsafe URL]" in md
        assert secret_tok not in md

    def test_error_response_redacts_github_token(
        self, api_client: TestClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from backend.security import SecurityValidationError

        secret_tok = "ghp_ERR_SECRET_SHOULD_BE_REDACTED_789"
        monkeypatch.setenv("GITHUB_TOKEN", secret_tok)

        async def fail_run(domain: str) -> CollectorBundle:
            raise SecurityValidationError(f"Failed upstream with token={secret_tok}")

        monkeypatch.setattr(runner, "run_all_collectors", fail_run)
        resp = api_client.post("/api/recon", json={"domain": "example.com", "refresh": True})
        assert resp.status_code == 400
        assert secret_tok not in resp.text
        assert "[REDACTED]" in resp.text


async def _async_bundle(domain: str) -> CollectorBundle:
    return _make_bundle(domain)
