"""Pytest fixtures and report factories for ReconLens test suite."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from backend.db import init_db
from backend.models import (
    CollectorStatus,
    CookieIssue,
    DiscoveryFiles,
    DNSRecords,
    DNSResult,
    EmailSecurityPosture,
    GitHubOSINTResult,
    IPIntelItem,
    IPIntelResult,
    RDAPResult,
    ReconReport,
    RiskSummary,
    ScanDiff,
    SecurityHeaderStatus,
    SubdomainResult,
    SurfaceResult,
    TLSCertInfo,
    VulnerabilityFinding,
    WaybackEntry,
    WaybackResult,
)


def make_status(name: str, status: str = "ok", duration_ms: int = 25, error: str | None = None) -> CollectorStatus:
    """Create a CollectorStatus instance for test reports."""
    return CollectorStatus(name=name, status=status, duration_ms=duration_ms, error=error)


def make_report(
    *,
    scan_id: str = "scan-001",
    domain: str = "example.com",
    scanned_at: str | None = None,
    cached: bool = False,
    risk_score: int = 10,
    grade: str = "A",
    counts: dict[str, int] | None = None,
    findings: list[VulnerabilityFinding] | None = None,
    dns: DNSResult | None = None,
    subdomains: SubdomainResult | None = None,
    ip_intel: IPIntelResult | None = None,
    rdap: RDAPResult | None = None,
    wayback: WaybackResult | None = None,
    surface: SurfaceResult | None = None,
    github_osint: GitHubOSINTResult | None = None,
    diff: ScanDiff | None = None,
    **extra: Any,
) -> ReconReport:
    """Build a valid ReconReport with sensible defaults and selective overrides."""
    if scanned_at is None:
        scanned_at = datetime.now(timezone.utc).isoformat()

    findings_list = findings if findings is not None else []
    if counts is None:
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for item in findings_list:
            counts[item.severity] = counts.get(item.severity, 0) + 1

    default_dns = DNSResult(
        status=make_status("dns"),
        records=DNSRecords(
            a=["93.184.216.34"],
            aaaa=["2606:2800:220:1:248:1893:25c8:1946"],
            mx=["0 ."],
            ns=["a.iana-servers.net", "b.iana-servers.net"],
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
    )

    default_subdomains = SubdomainResult(
        status=make_status("subdomains"),
        total_count=2,
        subdomains=["example.com", "www.example.com"],
        sources={"example.com": "crt.sh", "www.example.com": "crt.sh,hackertarget"},
    )

    default_ip_intel = IPIntelResult(
        status=make_status("ip_intel"),
        items=[
            IPIntelItem(
                ip="93.184.216.34",
                ports=[80, 443],
                hostnames=["example.com"],
                cpes=[],
                tags=[],
                vulns=[],
            )
        ],
    )

    default_rdap = RDAPResult(
        status=make_status("rdap"),
        registrar="RESERVED-Internet Assigned Numbers Authority",
        registration_date="1995-08-14T04:00:00Z",
        expiration_date="2027-08-13T04:00:00Z",
        days_until_expiry=240,
        statuses=["client delete prohibited"],
        nameservers=["a.iana-servers.net", "b.iana-servers.net"],
    )

    default_wayback = WaybackResult(
        status=make_status("wayback"),
        total_count=1,
        entries=[
            WaybackEntry(
                timestamp="20260101000000",
                original="https://example.com/",
                statuscode="200",
                mimetype="text/html",
            )
        ],
    )

    default_surface = SurfaceResult(
        status=make_status("surface"),
        tls=TLSCertInfo(
            available=True,
            protocol_version="TLSv1.3",
            issuer="DigiCert",
            subject="example.com",
            sans=["example.com", "www.example.com"],
            expires_at="2027-01-01T00:00:00+00:00",
            days_remaining=180,
        ),
        final_url="https://example.com/",
        status_code=200,
        redirect_chain=[],
        title="Example Domain",
        server_banners={},
        security_headers=[
            SecurityHeaderStatus(name="Strict-Transport-Security", present=True, value="max-age=31536000"),
            SecurityHeaderStatus(name="Content-Security-Policy", present=True, value="default-src 'self'"),
            SecurityHeaderStatus(name="X-Frame-Options", present=True, value="DENY"),
            SecurityHeaderStatus(name="X-Content-Type-Options", present=True, value="nosniff"),
            SecurityHeaderStatus(name="Referrer-Policy", present=True, value="strict-origin-when-cross-origin"),
            SecurityHeaderStatus(name="Permissions-Policy", present=True, value="geolocation=()"),
        ],
        cors_acao=None,
        cors_acac=None,
        cors_reflected_untrusted=False,
        cookies=[],
        discovery_files=DiscoveryFiles(robots_txt_status=404, security_txt_status=404),
        technologies=[],
    )

    return ReconReport(
        scan_id=scan_id,
        domain=domain,
        scanned_at=scanned_at,
        cached=cached,
        risk=RiskSummary(
            risk_score=risk_score,
            grade=grade,  # type: ignore[arg-type]
            counts=counts,
            score_formula="test formula",
        ),
        findings=findings_list,
        dns=dns or default_dns,
        subdomains=subdomains or default_subdomains,
        ip_intel=ip_intel or default_ip_intel,
        rdap=rdap or default_rdap,
        wayback=wayback or default_wayback,
        surface=surface or default_surface,
        github_osint=github_osint or GitHubOSINTResult(),
        diff=diff,
        **extra,
    )


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    """Provide an initialized temporary SQLite database path."""
    db_file = tmp_path / "nested" / "reconlens_test.db"
    asyncio.run(init_db(db_file))
    return db_file
