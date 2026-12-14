"""Report formatting and export helpers (JSON and Markdown) for ReconLens."""

from __future__ import annotations

import re
from typing import Literal

from backend.models import ReconReport

_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _md_inline(value: object) -> str:
    """Sanitize untrusted inline Markdown text against newlines and raw HTML tags."""
    if value is None:
        return ""
    text = str(value).strip()
    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("<", "&lt;").replace(">", "&gt;")


def _md_cell(value: object) -> str:
    """Escape a value so it renders safely inside a Markdown table cell."""
    if value is None:
        return "-"
    text = _md_inline(value)
    if not text:
        return "-"
    return text.replace("|", "\\|")


def _safe_github_url(url: str | None) -> str | None:
    """Validate that a URL is an HTTPS GitHub or Gist URL safe for Markdown linking."""
    if not isinstance(url, str):
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return None
    if any(ch in cleaned for ch in ("<", ">", ")", "\"", "'", "`")):
        return None
    lower = cleaned.lower()
    if "javascript:" in lower or "vbscript:" in lower or "data:" in lower:
        return None
    if lower.startswith("https://github.com/") or lower.startswith("https://gist.github.com/"):
        return cleaned
    return None


def _format_github_link(url: str | None, label: str = "Open") -> str:
    """Render a validated GitHub/Gist URL as a Markdown link or safe placeholder."""
    if not url or not str(url).strip():
        return "-"
    safe_url = _safe_github_url(url)
    if safe_url is None:
        return "[blocked unsafe URL]"
    safe_label = _md_cell(label).replace("[", "\\[").replace("]", "\\]")
    return f"[{safe_label}]({safe_url})"


def _format_list(items: list[str], empty_label: str = "None") -> str:
    if not items:
        return empty_label
    return ", ".join(f"`{_md_inline(item).replace('`', '')}`" for item in items)


def _md_fenced_block(text: str, lang: str = "text") -> list[str]:
    """Wrap text in a Markdown code fence longer than any backtick run inside text."""
    runs = [len(match.group(0)) for match in re.finditer(r"`+", text)]
    fence = "`" * max(3, (max(runs, default=0) + 1))
    return [f"{fence}{lang}", text, fence]


def build_export_filename(
    report: ReconReport,
    fmt: Literal["json", "markdown"],
) -> str:
    """Build a sanitized download filename for a ReconReport export."""
    safe_domain = _SAFE_FILENAME_RE.sub("_", report.domain.lower()).strip("._-") or "scan"
    safe_id = _SAFE_FILENAME_RE.sub("_", report.scan_id).strip("._-")[:16] or "report"
    ext = "json" if fmt == "json" else "md"
    return f"reconlens-{safe_domain}-{safe_id}.{ext}"


def export_json(report: ReconReport) -> str:
    """Serialize a ReconReport as formatted JSON for download."""
    return report.model_dump_json(indent=2)


def export_markdown(report: ReconReport) -> str:
    """Render a ReconReport as a structured Markdown security audit report."""
    lines: list[str] = []

    # 1. Header & Executive Summary
    lines.append(f"# ReconLens Security Audit Report: `{report.domain}`")
    lines.append("")
    lines.append("> **Disclaimer:** Passive external reconnaissance only. Conduct scans only on authorized domains.")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Target Domain | `{_md_cell(report.domain)}` |")
    lines.append(f"| Scan ID | `{_md_cell(report.scan_id)}` |")
    lines.append(f"| Scanned At (UTC) | `{_md_cell(report.scanned_at)}` |")
    lines.append(f"| Cache Hit | {'Yes' if report.cached else 'No (Live Scan)'} |")
    lines.append(f"| Risk Score | **{report.risk.risk_score}/100** (Grade **{report.risk.grade}**) |")
    if report.surface.final_url:
        status_note = f" (HTTP {report.surface.status_code})" if report.surface.status_code is not None else ""
        lines.append(f"| Final URL | `{_md_cell(report.surface.final_url)}`{status_note} |")
    if report.surface.technologies:
        lines.append(f"| Detected Technologies | {_format_list(report.surface.technologies)} |")
    lines.append("")

    # Risk Breakdown
    lines.append("### Risk Score & Severity Distribution")
    lines.append("")
    counts = report.risk.counts
    lines.append("| Critical | High | Medium | Low | Info |")
    lines.append("| ---: | ---: | ---: | ---: | ---: |")
    lines.append(
        f"| {counts.get('Critical', 0)} "
        f"| {counts.get('High', 0)} "
        f"| {counts.get('Medium', 0)} "
        f"| {counts.get('Low', 0)} "
        f"| {counts.get('Info', 0)} |"
    )
    if report.risk.score_formula:
        lines.append("")
        lines.append(f"- **Scoring Formula:** `{report.risk.score_formula}`")
    lines.append("")

    # Collector Execution Summary
    lines.append("### Collector Execution Status")
    lines.append("")
    lines.append("| Collector | Status | Duration (ms) | Error |")
    lines.append("| --- | --- | ---: | --- |")
    collectors = [
        report.dns.status,
        report.subdomains.status,
        report.ip_intel.status,
        report.rdap.status,
        report.wayback.status,
        report.surface.status,
        report.github_osint.status,
    ]
    for st in collectors:
        lines.append(
            f"| {_md_cell(st.name)} | `{_md_cell(st.status)}` | {st.duration_ms} | {_md_cell(st.error)} |"
        )
    lines.append("")

    # 2. Scan Diff (if present)
    if report.diff is not None:
        diff = report.diff
        lines.append("## Changes Since Previous Scan")
        lines.append("")
        lines.append(f"- **Previous Scan:** `{diff.previous_scan_id}` (`{diff.previous_scanned_at}`)")
        lines.append(f"- **Changes Detected:** {'Yes' if diff.has_changes else 'No'}")
        delta_sign = "+" if diff.score_delta > 0 else ""
        lines.append(f"- **Risk Score Delta:** `{delta_sign}{diff.score_delta}`")
        if diff.has_changes:
            lines.append(f"- **New Subdomains ({len(diff.new_subdomains)}):** {_format_list(diff.new_subdomains)}")
            lines.append(f"- **Removed Subdomains ({len(diff.removed_subdomains)}):** {_format_list(diff.removed_subdomains)}")
            lines.append(f"- **New Ports ({len(diff.new_ports)}):** {_format_list(diff.new_ports)}")
            lines.append(f"- **Removed Ports ({len(diff.removed_ports)}):** {_format_list(diff.removed_ports)}")
            lines.append(f"- **New CVEs ({len(diff.new_cves)}):** {_format_list(diff.new_cves)}")
            lines.append(f"- **Removed CVEs ({len(diff.removed_cves)}):** {_format_list(diff.removed_cves)}")
            lines.append(f"- **New Findings ({len(diff.new_findings)}):** {_format_list(diff.new_findings)}")
            lines.append(f"- **Resolved Findings ({len(diff.resolved_findings)}):** {_format_list(diff.resolved_findings)}")
            if diff.new_github_repos:
                lines.append(
                    f"- **New GitHub Repos ({len(diff.new_github_repos)}):** "
                    f"{_format_list(diff.new_github_repos)}"
                )
            if diff.new_github_dork_categories:
                lines.append(
                    f"- **New GitHub Dork Categories ({len(diff.new_github_dork_categories)}):** "
                    f"{_format_list(diff.new_github_dork_categories)}"
                )
        lines.append("")

    # 3. Vulnerability Findings & Remediations
    lines.append("## Vulnerability Findings & Remediations")
    lines.append("")
    if not report.findings:
        lines.append("No vulnerability findings recorded for this scan.")
        lines.append("")
    else:
        lines.append("| ID | Severity | Title | Confidence | CWE | OWASP Category |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for finding in report.findings:
            lines.append(
                f"| `{_md_cell(finding.id)}` "
                f"| **{_md_cell(finding.severity)}** "
                f"| {_md_cell(finding.title)} "
                f"| {_md_cell(finding.confidence)} "
                f"| `{_md_cell(finding.cwe)}` "
                f"| {_md_cell(finding.owasp_category)} |"
            )
        lines.append("")

        lines.append("### Detailed Findings & Remediations")
        lines.append("")
        for finding in report.findings:
            lines.append(
                f"#### [{_md_inline(finding.severity)}] {_md_inline(finding.title)} (`{_md_inline(finding.id)}`)"
            )
            lines.append("")
            if finding.confidence:
                lines.append(f"- **Confidence:** {_md_inline(finding.confidence)}")
            lines.append(f"- **CWE:** `{_md_inline(finding.cwe)}`")
            lines.append(f"- **OWASP:** {_md_inline(finding.owasp_category)}")
            lines.append(f"- **Evidence:** {_md_inline(finding.evidence)}")
            lines.append(f"- **Remediation:** {_md_inline(finding.remediation)}")
            lines.append("")

    # 4. DNS & Email Security Posture
    lines.append("## DNS & Email Security Posture")
    lines.append("")
    email = report.dns.email_security
    lines.append("### Email Authentication")
    lines.append("")
    lines.append(f"- **Spoofing Risk:** `{email.spoofing_risk}`")
    lines.append(f"- **SPF Present:** {'Yes' if email.has_spf else 'No'}")
    if email.spf_records:
        lines.append(f"- **SPF Records:** {_format_list(email.spf_records)}")
    lines.append(f"- **DMARC Present:** {'Yes' if email.has_dmarc else 'No'}")
    lines.append(f"- **DMARC Policy:** `{email.dmarc_policy or 'none/missing'}`")
    if email.dmarc_records:
        lines.append(f"- **DMARC Records:** {_format_list(email.dmarc_records)}")
    lines.append("")

    records = report.dns.records
    lines.append("### DNS Records")
    lines.append("")
    lines.append(f"- **A:** {_format_list(records.a)}")
    lines.append(f"- **AAAA:** {_format_list(records.aaaa)}")
    lines.append(f"- **MX:** {_format_list(records.mx)}")
    lines.append(f"- **NS:** {_format_list(records.ns)}")
    lines.append(f"- **TXT:** {_format_list(records.txt)}")
    lines.append(f"- **_dmarc TXT:** {_format_list(records.dmarc_txt)}")
    lines.append("")

    # 5. IP Intelligence, Ports & CVEs
    lines.append("## IP Intelligence, Open Ports & CVEs")
    lines.append("")
    if not report.ip_intel.items:
        lines.append("No IP intelligence items available.")
        lines.append("")
    else:
        lines.append("| IP Address | Open Ports | Hostnames | Tags | CVEs | Error |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for item in report.ip_intel.items:
            ports_str = ", ".join(str(p) for p in item.ports) if item.ports else "-"
            hosts_str = ", ".join(item.hostnames) if item.hostnames else "-"
            tags_str = ", ".join(item.tags) if item.tags else "-"
            vulns_str = ", ".join(item.vulns) if item.vulns else "-"
            lines.append(
                f"| `{_md_cell(item.ip)}` "
                f"| {_md_cell(ports_str)} "
                f"| {_md_cell(hosts_str)} "
                f"| {_md_cell(tags_str)} "
                f"| {_md_cell(vulns_str)} "
                f"| {_md_cell(item.error)} |"
            )
        lines.append("")

        cpes_present = [item for item in report.ip_intel.items if item.cpes]
        if cpes_present:
            lines.append("### Detected CPEs")
            lines.append("")
            for item in cpes_present:
                lines.append(f"- `{item.ip}`: {_format_list(item.cpes)}")
            lines.append("")

    # 6. RDAP Registration Metadata
    lines.append("## Domain Registration (RDAP)")
    lines.append("")
    rdap = report.rdap
    lines.append(f"- **Registrar:** {rdap.registrar or 'Unknown'}")
    lines.append(f"- **Registration Date:** `{rdap.registration_date or 'Unknown'}`")
    lines.append(f"- **Expiration Date:** `{rdap.expiration_date or 'Unknown'}`")
    days_exp = str(rdap.days_until_expiry) if rdap.days_until_expiry is not None else "Unknown"
    lines.append(f"- **Days Until Expiry:** `{days_exp}`")
    lines.append(f"- **Domain Statuses:** {_format_list(rdap.statuses)}")
    lines.append(f"- **Nameservers:** {_format_list(rdap.nameservers)}")
    lines.append("")

    # 7. TLS & Web Security Headers
    lines.append("## TLS & Web Surface Posture")
    lines.append("")
    surface = report.surface
    tls = surface.tls
    lines.append("### TLS Certificate")
    lines.append("")
    lines.append(f"- **TLS Available:** {'Yes' if tls.available else 'No'}")
    lines.append(f"- **Protocol Version:** `{tls.protocol_version or 'N/A'}`")
    lines.append(f"- **Issuer:** {tls.issuer or 'N/A'}")
    lines.append(f"- **Subject:** {tls.subject or 'N/A'}")
    lines.append(f"- **Expires At:** `{tls.expires_at or 'N/A'}`")
    lines.append(
        f"- **Days Remaining:** `{tls.days_remaining if tls.days_remaining is not None else 'N/A'}`"
    )
    if tls.sans:
        lines.append(f"- **SANs ({len(tls.sans)}):** {_format_list(tls.sans)}")
    if tls.error:
        lines.append(f"- **TLS Error:** {tls.error}")
    lines.append("")

    lines.append("### HTTP Surface & CORS")
    lines.append("")
    lines.append(f"- **Final URL:** `{surface.final_url or 'N/A'}`")
    lines.append(f"- **Status Code:** `{surface.status_code if surface.status_code is not None else 'N/A'}`")
    lines.append(f"- **Page Title:** {_md_inline(surface.title) or 'N/A'}")
    lines.append(f"- **Redirect Chain:** {_format_list(surface.redirect_chain)}")
    if surface.server_banners:
        banner_summary = ", ".join(f"`{k}: {v}`" for k, v in surface.server_banners.items())
        lines.append(f"- **Server Banners:** {banner_summary}")
    else:
        lines.append("- **Server Banners:** None")
    lines.append(f"- **CORS Access-Control-Allow-Origin:** `{surface.cors_acao or 'None'}`")
    lines.append(f"- **CORS Access-Control-Allow-Credentials:** `{surface.cors_acac or 'None'}`")
    lines.append(f"- **CORS Reflected Untrusted Origin:** {'Yes' if surface.cors_reflected_untrusted else 'No'}")
    lines.append("")

    lines.append("### Security Headers")
    lines.append("")
    if not surface.security_headers:
        lines.append("No security header inspection results.")
        lines.append("")
    else:
        lines.append("| Header | Present | Value |")
        lines.append("| --- | --- | --- |")
        for hdr in surface.security_headers:
            lines.append(
                f"| `{_md_cell(hdr.name)}` "
                f"| {'Yes' if hdr.present else 'No'} "
                f"| {_md_cell(hdr.value)} |"
            )
        lines.append("")

    if surface.cookies:
        lines.append("### Cookie Flag Audit")
        lines.append("")
        lines.append("| Cookie | Missing HttpOnly | Missing Secure | Missing SameSite | Raw Flags |")
        lines.append("| --- | --- | --- | --- | --- |")
        for cookie in surface.cookies:
            flags_str = ", ".join(cookie.raw_flags) if cookie.raw_flags else "-"
            lines.append(
                f"| `{_md_cell(cookie.name)}` "
                f"| {'Yes' if cookie.missing_httponly else 'No'} "
                f"| {'Yes' if cookie.missing_secure else 'No'} "
                f"| {'Yes' if cookie.missing_samesite else 'No'} "
                f"| {_md_cell(flags_str)} |"
            )
        lines.append("")

    df = surface.discovery_files
    lines.append("### Discovery Files")
    lines.append("")
    lines.append(f"- **robots.txt HTTP Status:** `{df.robots_txt_status if df.robots_txt_status is not None else 'N/A'}`")
    if df.robots_txt_preview:
        lines.append("")
        lines.extend(_md_fenced_block(df.robots_txt_preview))
    lines.append(
        f"- **/.well-known/security.txt HTTP Status:** "
        f"`{df.security_txt_status if df.security_txt_status is not None else 'N/A'}`"
    )
    if df.security_txt_preview:
        lines.append("")
        lines.extend(_md_fenced_block(df.security_txt_preview))
    lines.append("")

    # 8. Subdomains & Historical Attack Surface
    lines.append("## Attack Surface: Subdomains & Wayback History")
    lines.append("")
    lines.append(f"### Discovered Subdomains ({report.subdomains.total_count})")
    lines.append("")
    if not report.subdomains.subdomains:
        lines.append("No subdomains discovered.")
    else:
        for sub in report.subdomains.subdomains:
            source_tags = report.subdomains.subdomain_sources.get(sub)
            if source_tags:
                tag_str = ", ".join(_md_inline(tag) for tag in source_tags)
                lines.append(f"- `{_md_inline(sub)}` ({tag_str})")
            else:
                source = report.subdomains.sources.get(sub)
                if source:
                    lines.append(f"- `{_md_inline(sub)}` ({_md_inline(source)})")
                else:
                    lines.append(f"- `{_md_inline(sub)}`")
    lines.append("")

    lines.append(f"### Wayback Historical URLs ({report.wayback.total_count})")
    lines.append("")
    if not report.wayback.entries:
        lines.append("No historical Wayback entries recorded.")
    else:
        lines.append("| Timestamp | Status | MIME Type | URL |")
        lines.append("| --- | --- | --- | --- |")
        for entry in report.wayback.entries:
            lines.append(
                f"| `{_md_cell(entry.timestamp)}` "
                f"| `{_md_cell(entry.statuscode)}` "
                f"| {_md_cell(entry.mimetype)} "
                f"| `{_md_cell(entry.original)}` |"
            )
    lines.append("")

    # 9. GitHub OSINT Summary
    gh = report.github_osint
    lines.append("## GitHub OSINT Summary")
    lines.append("")
    mode_label = (
        "Enhanced Token Mode (`GITHUB_TOKEN` configured)"
        if gh.mode == "enhanced_token"
        else "Zero-Key Basic Mode"
    )
    lines.append(f"- **Collection Mode:** {mode_label}")
    lines.append(f"- **Token Configured:** {'Yes' if gh.token_configured else 'No'}")
    lines.append(f"- **Rate Limited:** {'Yes' if gh.rate_limited else 'No'}")
    if gh.extracted_subdomains:
        lines.append(
            f"- **GitHub-Extracted Subdomains ({len(gh.extracted_subdomains)}):** "
            f"{_format_list(gh.extracted_subdomains)}"
        )
    if gh.notes:
        lines.append("- **Notes & Warnings:**")
        for note in gh.notes:
            lines.append(f"  - {_md_inline(note)}")
    lines.append("")

    lines.append("### GitHub Code Dork Hits")
    lines.append("")
    if not gh.code_dorks:
        lines.append(
            "No automated code dork matches recorded (set optional read-only `GITHUB_TOKEN` "
            "to enable live GitHub code search dorks, or use the manual dork links below)."
        )
        lines.append("")
    else:
        lines.append("| Category | Label | Severity | Total Hits |")
        lines.append("| --- | --- | --- | ---: |")
        for dork in gh.code_dorks:
            lines.append(
                f"| `{_md_cell(dork.category)}` "
                f"| {_md_cell(dork.label)} "
                f"| **{_md_cell(dork.severity)}** "
                f"| {dork.total_count} |"
            )
        lines.append("")

        dorks_with_matches = [dork for dork in gh.code_dorks if dork.matches]
        if dorks_with_matches:
            lines.append("#### Code Match Metadata References")
            lines.append("")
            lines.append("| Category | Repository | Path | SHA | Link |")
            lines.append("| --- | --- | --- | --- | --- |")
            for dork in dorks_with_matches:
                for match in dork.matches:
                    lines.append(
                        f"| `{_md_cell(dork.category)}` "
                        f"| `{_md_cell(match.repo)}` "
                        f"| `{_md_cell(match.path)}` "
                        f"| `{_md_cell(match.sha[:12] if match.sha else '')}` "
                        f"| {_format_github_link(match.html_url, 'View File')} |"
                    )
            lines.append("")

    lines.append(f"### Public Repositories ({len(gh.repositories)})")
    lines.append("")
    if not gh.repositories:
        lines.append("No matching public GitHub repositories found.")
    else:
        lines.append("| Repository | Stars | Language | Updated | Description | Link |")
        lines.append("| --- | ---: | --- | --- | --- | --- |")
        for repo in gh.repositories:
            lines.append(
                f"| `{_md_cell(repo.full_name)}` "
                f"| {repo.stargazers_count} "
                f"| {_md_cell(repo.language)} "
                f"| `{_md_cell(repo.updated_at)}` "
                f"| {_md_cell(repo.description)} "
                f"| {_format_github_link(repo.html_url, 'Repo')} |"
            )
    lines.append("")

    lines.append(f"### Public Issues & Pull Requests ({len(gh.issues)})")
    lines.append("")
    if not gh.issues:
        lines.append("No matching public GitHub issues or pull requests found.")
    else:
        lines.append("| Type | State | Title | Repository | Updated | Link |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for issue in gh.issues:
            kind = "PR" if issue.is_pull_request else "Issue"
            lines.append(
                f"| {kind} "
                f"| `{_md_cell(issue.state)}` "
                f"| {_md_cell(issue.title)} "
                f"| `{_md_cell(issue.repository_name)}` "
                f"| `{_md_cell(issue.updated_at)}` "
                f"| {_format_github_link(issue.html_url, kind)} |"
            )
    lines.append("")

    lines.append(f"### Related GitHub Organizations & Users ({len(gh.orgs)})")
    lines.append("")
    if not gh.orgs:
        lines.append("No matching GitHub organizations or users found.")
    else:
        lines.append("| Login | Type | Link |")
        lines.append("| --- | --- | --- |")
        for org in gh.orgs:
            lines.append(
                f"| `{_md_cell(org.login)}` "
                f"| {_md_cell(org.type)} "
                f"| {_format_github_link(org.html_url, 'Profile')} |"
            )
    lines.append("")

    lines.append(f"### Manual GitHub Dork Links ({len(gh.dork_links)})")
    lines.append("")
    if not gh.dork_links:
        lines.append("No manual GitHub dork links generated.")
    else:
        lines.append("| Category | Label | Search Type | Link |")
        lines.append("| --- | --- | --- | --- |")
        for link in gh.dork_links:
            lines.append(
                f"| `{_md_cell(link.category)}` "
                f"| {_md_cell(link.label)} "
                f"| `{_md_cell(link.search_type)}` "
                f"| {_format_github_link(link.url, 'Search GitHub')} |"
            )
    lines.append("")

    return "\n".join(lines)
