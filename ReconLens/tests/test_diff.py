"""Scan-over-scan diff engine tests."""

from __future__ import annotations

from backend.diff import compute_diff
from backend.models import (
    GitHubDorkCategory,
    GitHubOSINTResult,
    GitHubRepoItem,
    IPIntelItem,
    IPIntelResult,
    SubdomainResult,
    VulnerabilityFinding,
)
from tests.conftest import make_report, make_status


class TestDiffEngine:
    def test_returns_none_without_previous_scan(self) -> None:
        current = make_report(scan_id="curr-1")
        assert compute_diff(current, None) is None

    def test_identical_scans_report_no_changes(self) -> None:
        prev = make_report(scan_id="scan-1", scanned_at="2026-12-14T09:00:00+00:00")
        curr = make_report(scan_id="scan-2", scanned_at="2026-12-14T10:00:00+00:00")
        diff = compute_diff(curr, prev)
        assert diff is not None
        assert diff.previous_scan_id == "scan-1"
        assert diff.has_changes is False
        assert diff.score_delta == 0
        assert diff.new_subdomains == []
        assert diff.removed_subdomains == []
        assert diff.new_ports == []
        assert diff.removed_ports == []
        assert diff.new_cves == []
        assert diff.removed_cves == []
        assert diff.new_findings == []
        assert diff.resolved_findings == []

    def test_detects_subdomains_ports_cves_findings_and_score_delta(self) -> None:
        f_old = VulnerabilityFinding(
            id="MISSING-HSTS",
            title="Missing HSTS",
            severity="Medium",
            cwe="CWE-319",
            owasp_category="A02:2021",
            evidence="none",
            remediation="enable",
        )
        f_shared = VulnerabilityFinding(
            id="MISSING-CSP",
            title="Missing CSP",
            severity="Medium",
            cwe="CWE-693",
            owasp_category="A05:2021",
            evidence="none",
            remediation="enable",
        )
        f_new = VulnerabilityFinding(
            id="EXPOSED-PORT-6379",
            title="Risky Exposed Redis Service (Port 6379)",
            severity="High",
            cwe="CWE-284",
            owasp_category="A05:2021",
            evidence="6379 open",
            remediation="close",
        )

        previous = make_report(
            scan_id="prev-1",
            scanned_at="2026-12-14T08:00:00+00:00",
            risk_score=14,
            grade="A",
            findings=[f_old, f_shared],
            subdomains=SubdomainResult(
                status=make_status("subdomains"),
                total_count=2,
                subdomains=["example.com", "legacy.example.com"],
            ),
            ip_intel=IPIntelResult(
                status=make_status("ip_intel"),
                items=[
                    IPIntelItem(
                        ip="93.184.216.34",
                        ports=[80, 443, 22],
                        vulns=["CVE-2023-1111"],
                    )
                ],
            ),
        )

        current = make_report(
            scan_id="curr-2",
            scanned_at="2026-12-14T10:00:00+00:00",
            risk_score=37,
            grade="C",
            findings=[f_shared, f_new],
            subdomains=SubdomainResult(
                status=make_status("subdomains"),
                total_count=2,
                subdomains=["example.com", "api.example.com"],
            ),
            ip_intel=IPIntelResult(
                status=make_status("ip_intel"),
                items=[
                    IPIntelItem(
                        ip="93.184.216.34",
                        ports=[80, 443, 6379],
                        vulns=["CVE-2024-9999"],
                    )
                ],
            ),
        )

        diff = compute_diff(current, previous)
        assert diff is not None
        assert diff.has_changes is True
        assert diff.previous_scan_id == "prev-1"
        assert diff.previous_scanned_at == "2026-12-14T08:00:00+00:00"
        assert diff.new_subdomains == ["api.example.com"]
        assert diff.removed_subdomains == ["legacy.example.com"]
        assert diff.new_ports == ["93.184.216.34:6379"]
        assert diff.removed_ports == ["93.184.216.34:22"]
        assert diff.new_cves == ["CVE-2024-9999"]
        assert diff.removed_cves == ["CVE-2023-1111"]
        assert diff.new_findings == ["EXPOSED-PORT-6379: Risky Exposed Redis Service (Port 6379)"]
        assert diff.resolved_findings == ["MISSING-HSTS: Missing HSTS"]
        assert diff.score_delta == 23

    def test_detects_new_github_repos_and_dork_categories(self) -> None:
        prev = make_report(
            scan_id="gh-prev",
            scanned_at="2026-12-14T09:00:00+00:00",
            github_osint=GitHubOSINTResult(
                repositories=[
                    GitHubRepoItem(full_name="org/existing", html_url="https://github.com/org/existing")
                ],
                code_dorks=[
                    GitHubDorkCategory(category="api_specs", label="API Specs", severity="Medium", total_count=1),
                    GitHubDorkCategory(category="exposed_configs", label="Configs", severity="High", total_count=0),
                ],
            ),
        )
        curr = make_report(
            scan_id="gh-curr",
            scanned_at="2026-12-14T10:00:00+00:00",
            github_osint=GitHubOSINTResult(
                repositories=[
                    GitHubRepoItem(full_name="org/existing", html_url="https://github.com/org/existing"),
                    GitHubRepoItem(full_name="org/new-leak", html_url="https://github.com/org/new-leak"),
                ],
                code_dorks=[
                    GitHubDorkCategory(category="api_specs", label="API Specs", severity="Medium", total_count=1),
                    GitHubDorkCategory(category="exposed_configs", label="Configs", severity="High", total_count=2),
                ],
            ),
        )
        diff = compute_diff(curr, prev)
        assert diff is not None
        assert diff.has_changes is True
        assert diff.new_github_repos == ["org/new-leak"]
        assert diff.new_github_dork_categories == ["exposed_configs"]
