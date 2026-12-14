"""Risk scoring, CWE/OWASP mapping, and grade boundary tests."""

from __future__ import annotations

import pytest

from backend.models import (
    CollectorStatus,
    CookieIssue,
    DNSRecords,
    DNSResult,
    EmailSecurityPosture,
    GitHubCodeMatch,
    GitHubDorkCategory,
    GitHubOSINTResult,
    IPIntelItem,
    IPIntelResult,
    SecurityHeaderStatus,
    SurfaceResult,
    TLSCertInfo,
)
from backend.scoring import _compute_grade, evaluate_findings


def _status(name: str, status: str = "ok") -> CollectorStatus:
    return CollectorStatus(name=name, status=status, duration_ms=10)


def _clean_dns() -> DNSResult:
    return DNSResult(
        status=_status("dns"),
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
    )


def _clean_headers() -> list[SecurityHeaderStatus]:
    return [
        SecurityHeaderStatus(name="Strict-Transport-Security", present=True, value="max-age=31536000"),
        SecurityHeaderStatus(name="Content-Security-Policy", present=True, value="default-src 'self'"),
        SecurityHeaderStatus(name="X-Frame-Options", present=True, value="DENY"),
        SecurityHeaderStatus(name="X-Content-Type-Options", present=True, value="nosniff"),
        SecurityHeaderStatus(name="Referrer-Policy", present=True, value="no-referrer"),
        SecurityHeaderStatus(name="Permissions-Policy", present=True, value="geolocation=()"),
    ]


def _clean_surface() -> SurfaceResult:
    return SurfaceResult(
        status=_status("surface"),
        tls=TLSCertInfo(
            available=True,
            protocol_version="TLSv1.3",
            issuer="DigiCert",
            subject="example.com",
            sans=["example.com"],
            expires_at="2028-01-01T00:00:00Z",
            days_remaining=365,
        ),
        final_url="https://example.com/",
        status_code=200,
        security_headers=_clean_headers(),
    )


class TestGradeBoundaries:
    @pytest.mark.parametrize(
        ("score", "expected_grade"),
        [
            (0, "A"),
            (14, "A"),
            (15, "B"),
            (29, "B"),
            (30, "C"),
            (49, "C"),
            (50, "D"),
            (69, "D"),
            (70, "F"),
            (100, "F"),
        ],
    )
    def test_grade_boundaries(self, score: int, expected_grade: str) -> None:
        assert _compute_grade(score) == expected_grade

    def test_clean_posture_scores_zero_grade_a(self) -> None:
        findings, risk = evaluate_findings(
            dns=_clean_dns(),
            ip_intel=IPIntelResult(
                status=_status("ip_intel"),
                items=[IPIntelItem(ip="93.184.216.34", ports=[80, 443])],
            ),
            surface=_clean_surface(),
        )
        assert findings == []
        assert risk.risk_score == 0
        assert risk.grade == "A"
        assert risk.counts == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}


class TestVulnerabilityRules:
    def test_internetdb_cves_high_and_critical_thresholds(self) -> None:
        ip_two_cves = IPIntelResult(
            status=_status("ip_intel"),
            items=[IPIntelItem(ip="93.184.216.34", vulns=["CVE-2024-0001", "CVE-2024-0002"])],
        )
        findings, risk = evaluate_findings(dns=_clean_dns(), ip_intel=ip_two_cves, surface=_clean_surface())
        assert len(findings) == 1
        assert findings[0].id == "INTERNETDB-CVES"
        assert findings[0].severity == "High"
        assert findings[0].cwe == "CWE-1395"
        assert "A06:2021" in findings[0].owasp_category
        assert risk.risk_score == 15
        assert risk.grade == "B"

        ip_three_cves = IPIntelResult(
            status=_status("ip_intel"),
            items=[
                IPIntelItem(
                    ip="93.184.216.34",
                    vulns=["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
                )
            ],
        )
        findings_crit, risk_crit = evaluate_findings(
            dns=_clean_dns(), ip_intel=ip_three_cves, surface=_clean_surface()
        )
        assert findings_crit[0].severity == "Critical"
        assert risk_crit.risk_score == 25

    def test_risky_exposed_ports_severity_and_cwe(self) -> None:
        ip_intel = IPIntelResult(
            status=_status("ip_intel"),
            items=[IPIntelItem(ip="93.184.216.34", ports=[21, 22, 80, 443, 6379])],
        )
        findings, risk = evaluate_findings(dns=_clean_dns(), ip_intel=ip_intel, surface=_clean_surface())
        by_id = {f.id: f for f in findings}
        assert set(by_id) == {"EXPOSED-PORT-21", "EXPOSED-PORT-22", "EXPOSED-PORT-6379"}
        assert by_id["EXPOSED-PORT-21"].severity == "High"
        assert by_id["EXPOSED-PORT-21"].cwe == "CWE-319"
        assert by_id["EXPOSED-PORT-22"].severity == "Medium"
        assert by_id["EXPOSED-PORT-22"].cwe == "CWE-284"
        assert by_id["EXPOSED-PORT-6379"].severity == "High"
        assert risk.risk_score == 15 + 7 + 15  # 37 -> C
        assert risk.grade == "C"

    def test_tls_expired_expiring_unavailable_and_weak_protocol(self) -> None:
        expiring_surface = _clean_surface().model_copy(
            update={
                "tls": TLSCertInfo(
                    available=True,
                    protocol_version="TLSv1.1",
                    expires_at="2026-12-20T00:00:00Z",
                    days_remaining=5,
                )
            }
        )
        findings, _ = evaluate_findings(dns=_clean_dns(), surface=expiring_surface)
        by_id = {f.id: f for f in findings}
        assert by_id["TLS-EXPIRING-SOON"].severity == "High"
        assert by_id["TLS-EXPIRING-SOON"].cwe == "CWE-298"
        assert by_id["TLS-WEAK-PROTOCOL"].severity == "High"
        assert by_id["TLS-WEAK-PROTOCOL"].cwe == "CWE-326"

        expiring_20d = _clean_surface().model_copy(
            update={"tls": TLSCertInfo(available=True, protocol_version="TLSv1.3", days_remaining=20)}
        )
        findings_20d, _ = evaluate_findings(dns=_clean_dns(), surface=expiring_20d)
        assert findings_20d[0].id == "TLS-EXPIRING-SOON"
        assert findings_20d[0].severity == "Medium"

        expired_surface = _clean_surface().model_copy(
            update={"tls": TLSCertInfo(available=True, protocol_version="TLSv1.3", days_remaining=-2)}
        )
        findings_exp, _ = evaluate_findings(dns=_clean_dns(), surface=expired_surface)
        assert findings_exp[0].id == "TLS-EXPIRED"
        assert findings_exp[0].severity == "Critical"
        assert findings_exp[0].cwe == "CWE-298"

        unavail_surface = _clean_surface().model_copy(
            update={"tls": TLSCertInfo(available=False, error="TLS handshake failed")}
        )
        findings_unavail, _ = evaluate_findings(dns=_clean_dns(), surface=unavail_surface)
        assert findings_unavail[0].id == "TLS-UNAVAILABLE"
        assert findings_unavail[0].severity == "High"
        assert findings_unavail[0].cwe == "CWE-295"

    def test_cors_reflection_with_and_without_acac(self) -> None:
        cors_crit_surface = _clean_surface().model_copy(
            update={
                "cors_acao": "https://untrusted.example",
                "cors_acac": "true",
                "cors_reflected_untrusted": True,
            }
        )
        findings, _ = evaluate_findings(dns=_clean_dns(), surface=cors_crit_surface)
        assert findings[0].id == "CORS-REFLECTION-CREDENTIALS"
        assert findings[0].severity == "Critical"
        assert findings[0].cwe == "CWE-942"
        assert "A01:2021" in findings[0].owasp_category

        cors_high_surface = _clean_surface().model_copy(
            update={
                "cors_acao": "https://untrusted.example",
                "cors_acac": None,
                "cors_reflected_untrusted": True,
            }
        )
        findings_h, _ = evaluate_findings(dns=_clean_dns(), surface=cors_high_surface)
        assert findings_h[0].id == "CORS-ORIGIN-REFLECTION"
        assert findings_h[0].severity == "High"
        assert findings_h[0].cwe == "CWE-942"

    def test_missing_security_headers_and_clickjacking(self) -> None:
        missing_all_surface = _clean_surface().model_copy(
            update={
                "security_headers": [
                    SecurityHeaderStatus(name="Strict-Transport-Security", present=False),
                    SecurityHeaderStatus(name="Content-Security-Policy", present=False),
                    SecurityHeaderStatus(name="X-Frame-Options", present=False),
                    SecurityHeaderStatus(name="X-Content-Type-Options", present=False),
                    SecurityHeaderStatus(name="Referrer-Policy", present=False),
                    SecurityHeaderStatus(name="Permissions-Policy", present=False),
                ]
            }
        )
        findings, risk = evaluate_findings(dns=_clean_dns(), surface=missing_all_surface)
        by_id = {f.id: f for f in findings}
        assert by_id["MISSING-CLICKJACKING-PROTECTION"].cwe == "CWE-1021"
        assert by_id["MISSING-CLICKJACKING-PROTECTION"].severity == "Medium"
        assert by_id["MISSING-HSTS"].cwe == "CWE-319"
        assert by_id["MISSING-HSTS"].severity == "Medium"
        assert by_id["MISSING-CSP"].cwe == "CWE-693"
        assert by_id["MISSING-XCTO"].severity == "Low"
        assert by_id["MISSING-REFERRER-POLICY"].cwe == "CWE-200"
        assert by_id["MISSING-PERMISSIONS-POLICY"].severity == "Low"
        # 3 Medium (21) + 3 Low (9) = 30 -> Grade C
        assert risk.risk_score == 30
        assert risk.grade == "C"

        # CSP frame-ancestors satisfies clickjacking check even without X-Frame-Options
        csp_fa_headers = [
            SecurityHeaderStatus(name="Strict-Transport-Security", present=True, value="max-age=31536000"),
            SecurityHeaderStatus(
                name="Content-Security-Policy",
                present=True,
                value="default-src 'self'; frame-ancestors 'none'",
            ),
            SecurityHeaderStatus(name="X-Frame-Options", present=False),
            SecurityHeaderStatus(name="X-Content-Type-Options", present=True, value="nosniff"),
            SecurityHeaderStatus(name="Referrer-Policy", present=True, value="no-referrer"),
            SecurityHeaderStatus(name="Permissions-Policy", present=True, value="geolocation=()"),
        ]
        fa_surface = _clean_surface().model_copy(update={"security_headers": csp_fa_headers})
        fa_findings, _ = evaluate_findings(dns=_clean_dns(), surface=fa_surface)
        assert fa_findings == []

    def test_insecure_cookies_and_verbose_banners(self) -> None:
        surface = _clean_surface().model_copy(
            update={
                "cookies": [
                    CookieIssue(
                        name="session_id",
                        missing_httponly=True,
                        missing_secure=True,
                        missing_samesite=True,
                        raw_flags=[],
                    )
                ],
                "server_banners": {
                    "Server": "Apache/2.4.49 (Unix)",
                    "X-Powered-By": "PHP/8.1.2",
                },
            }
        )
        findings, _ = evaluate_findings(dns=_clean_dns(), surface=surface)
        by_id = {f.id: f for f in findings}
        assert by_id["INSECURE-COOKIES"].severity == "Medium"
        assert by_id["INSECURE-COOKIES"].cwe == "CWE-614"
        assert by_id["VERBOSE-SERVER-BANNERS"].severity == "Low"
        assert by_id["VERBOSE-SERVER-BANNERS"].cwe == "CWE-200"

        # Non-version vendor banner produces Info only (0 points)
        info_surface = _clean_surface().model_copy(
            update={"server_banners": {"Server": "cloudflare"}}
        )
        info_findings, info_risk = evaluate_findings(dns=_clean_dns(), surface=info_surface)
        assert info_findings[0].id == "SERVER-BANNER-INFO"
        assert info_findings[0].severity == "Info"
        assert info_risk.risk_score == 0

    def test_weak_and_missing_spf_and_dmarc(self) -> None:
        weak_dns = DNSResult(
            status=_status("dns"),
            records=DNSRecords(
                txt=["v=spf1 +all"],
                dmarc_txt=["v=DMARC1; p=none;"],
            ),
            email_security=EmailSecurityPosture(
                has_spf=True,
                spf_records=["v=spf1 +all"],
                has_dmarc=True,
                dmarc_policy="none",
                dmarc_records=["v=DMARC1; p=none;"],
                spoofing_risk="high",
            ),
        )
        findings, _ = evaluate_findings(dns=weak_dns, surface=_clean_surface())
        by_id = {f.id: f for f in findings}
        assert by_id["WEAK-SPF-PLUS-ALL"].severity == "High"
        assert by_id["WEAK-SPF-PLUS-ALL"].cwe == "CWE-290"
        assert by_id["WEAK-DMARC-POLICY-NONE"].severity == "Medium"
        assert by_id["WEAK-DMARC-POLICY-NONE"].cwe == "CWE-290"

        missing_dns = DNSResult(
            status=_status("dns"),
            records=DNSRecords(),
            email_security=EmailSecurityPosture(has_spf=False, has_dmarc=False),
        )
        missing_findings, _ = evaluate_findings(dns=missing_dns, surface=_clean_surface())
        assert {f.id for f in missing_findings} == {"MISSING-SPF", "MISSING-DMARC"}

    def test_score_capped_at_100_and_grade_f(self) -> None:
        worst_ip = IPIntelResult(
            status=_status("ip_intel"),
            items=[
                IPIntelItem(
                    ip="93.184.216.34",
                    ports=[21, 23, 445, 3389, 6379],
                    vulns=["CVE-2024-1", "CVE-2024-2", "CVE-2024-3"],
                )
            ],
        )
        worst_surface = _clean_surface().model_copy(
            update={
                "tls": TLSCertInfo(available=True, protocol_version="TLSv1.0", days_remaining=-1),
                "cors_acao": "https://untrusted.example",
                "cors_acac": "true",
                "cors_reflected_untrusted": True,
            }
        )
        _, risk = evaluate_findings(dns=_clean_dns(), ip_intel=worst_ip, surface=worst_surface)
        assert risk.risk_score == 100
        assert risk.grade == "F"

    def test_github_osint_dork_findings_and_confidence(self) -> None:
        gh = GitHubOSINTResult(
            mode="enhanced_token",
            token_configured=True,
            code_dorks=[
                GitHubDorkCategory(
                    category="exposed_configs",
                    label="Exposed Configs & Env Files",
                    severity="High",
                    total_count=2,
                    matches=[
                        GitHubCodeMatch(
                            repo="org/app",
                            path=".env",
                            html_url="https://github.com/org/app/blob/1/.env",
                            sha="1",
                        )
                    ],
                ),
                GitHubDorkCategory(
                    category="potential_secrets",
                    label="Potential Secrets & Credentials",
                    severity="High",
                    total_count=1,
                    matches=[
                        GitHubCodeMatch(
                            repo="org/app",
                            path="config.py",
                            html_url="https://github.com/org/app/blob/2/config.py",
                            sha="2",
                        )
                    ],
                ),
                GitHubDorkCategory(
                    category="api_specs",
                    label="Exposed API Specs & Postman Collections",
                    severity="Medium",
                    total_count=1,
                ),
                GitHubDorkCategory(
                    category="staging_endpoints",
                    label="Staging / Dev / Internal Endpoints",
                    severity="Low",
                    total_count=3,
                ),
                GitHubDorkCategory(
                    category="cicd_workflows",
                    label="CI/CD Workflow Files",
                    severity="Info",
                    total_count=4,
                ),
            ],
        )

        findings, risk = evaluate_findings(
            dns=_clean_dns(),
            surface=_clean_surface(),
            github_osint=gh,
        )
        by_id = {f.id: f for f in findings}
        assert set(by_id) == {"GH-CONF-01", "GH-SEC-01", "GH-API-01", "GH-STG-01"}
        assert by_id["GH-CONF-01"].severity == "High"
        assert by_id["GH-CONF-01"].cwe == "CWE-200"
        assert by_id["GH-SEC-01"].severity == "High"
        assert by_id["GH-SEC-01"].cwe == "CWE-798"
        assert by_id["GH-API-01"].severity == "Medium"
        assert by_id["GH-STG-01"].severity == "Low"
        assert all(f.confidence == "Potential (Verify Manually)" for f in findings)
        assert risk.risk_score == 15 + 15 + 7 + 3  # 40 -> Grade C
        assert risk.grade == "C"
