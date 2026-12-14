"""Scan-over-scan change detection engine for ReconLens reports."""

from __future__ import annotations

from backend.models import ReconReport, ScanDiff


def _collect_ports(report: ReconReport) -> set[str]:
    """Collect unique 'ip:port' identifiers across all IP intelligence items."""
    ports: set[str] = set()
    for item in report.ip_intel.items:
        for port in item.ports:
            ports.add(f"{item.ip}:{port}")
    return ports


def _collect_cves(report: ReconReport) -> set[str]:
    """Collect unique CVE identifiers across all IP intelligence items."""
    cves: set[str] = set()
    for item in report.ip_intel.items:
        for cve in item.vulns:
            cleaned = cve.strip()
            if cleaned:
                cves.add(cleaned)
    return cves


def _collect_findings_map(report: ReconReport) -> dict[str, str]:
    """Map finding id to human-readable label for diff tracking."""
    return {
        finding.id: f"{finding.id}: {finding.title}"
        for finding in report.findings
    }


def compute_diff(current: ReconReport, previous: ReconReport | None) -> ScanDiff | None:
    """Compute attack-surface, finding, and risk score changes against a prior scan."""
    if previous is None:
        return None

    curr_subs = set(current.subdomains.subdomains)
    prev_subs = set(previous.subdomains.subdomains)
    new_subdomains = sorted(curr_subs - prev_subs)
    removed_subdomains = sorted(prev_subs - curr_subs)

    curr_ports = _collect_ports(current)
    prev_ports = _collect_ports(previous)
    new_ports = sorted(curr_ports - prev_ports)
    removed_ports = sorted(prev_ports - curr_ports)

    curr_cves = _collect_cves(current)
    prev_cves = _collect_cves(previous)
    new_cves = sorted(curr_cves - prev_cves)
    removed_cves = sorted(prev_cves - curr_cves)

    curr_findings = _collect_findings_map(current)
    prev_findings = _collect_findings_map(previous)
    new_finding_ids = sorted(set(curr_findings) - set(prev_findings))
    resolved_finding_ids = sorted(set(prev_findings) - set(curr_findings))

    new_findings = [curr_findings[fid] for fid in new_finding_ids]
    resolved_findings = [prev_findings[fid] for fid in resolved_finding_ids]

    curr_repos = {repo.full_name for repo in current.github_osint.repositories if repo.full_name}
    prev_repos = {repo.full_name for repo in previous.github_osint.repositories if repo.full_name}
    new_github_repos = sorted(curr_repos - prev_repos)

    curr_dork_cats = {
        cat.category
        for cat in current.github_osint.code_dorks
        if cat.total_count > 0 and cat.category
    }
    prev_dork_cats = {
        cat.category
        for cat in previous.github_osint.code_dorks
        if cat.total_count > 0 and cat.category
    }
    new_github_dork_categories = sorted(curr_dork_cats - prev_dork_cats)

    score_delta = current.risk.risk_score - previous.risk.risk_score

    has_changes = bool(
        new_subdomains
        or removed_subdomains
        or new_ports
        or removed_ports
        or new_cves
        or removed_cves
        or new_findings
        or resolved_findings
        or new_github_repos
        or new_github_dork_categories
        or score_delta != 0
    )

    return ScanDiff(
        previous_scan_id=previous.scan_id,
        previous_scanned_at=previous.scanned_at,
        has_changes=has_changes,
        new_subdomains=new_subdomains,
        removed_subdomains=removed_subdomains,
        new_ports=new_ports,
        removed_ports=removed_ports,
        new_cves=new_cves,
        removed_cves=removed_cves,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        new_github_repos=new_github_repos,
        new_github_dork_categories=new_github_dork_categories,
        score_delta=score_delta,
    )
