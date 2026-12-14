"""Transparent vulnerability scoring, CWE/OWASP mapping, and risk grading engine."""

from __future__ import annotations

import re
from typing import Any, Literal

from backend.models import (
    DNSResult,
    GitHubOSINTResult,
    IPIntelResult,
    RDAPResult,
    RiskSummary,
    SubdomainResult,
    SurfaceResult,
    VulnerabilityFinding,
    WaybackResult,
)

SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Info"]
GradeLetter = Literal["A", "B", "C", "D", "F"]

_SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}

_SEVERITY_WEIGHTS: dict[str, int] = {
    "Critical": 25,
    "High": 15,
    "Medium": 7,
    "Low": 3,
    "Info": 0,
}

SCORE_FORMULA_TEXT = (
    "min(100, Critical*25 + High*15 + Medium*7 + Low*3 + Info*0); "
    "Grades: A(0-14), B(15-29), C(30-49), D(50-69), F(70-100)"
)

_RISKY_PORTS: dict[int, tuple[str, SeverityLevel, str]] = {
    21: ("FTP", "High", "CWE-319"),
    22: ("SSH", "Medium", "CWE-284"),
    23: ("Telnet", "High", "CWE-319"),
    25: ("SMTP", "Medium", "CWE-284"),
    445: ("SMB", "High", "CWE-284"),
    1433: ("Microsoft SQL Server", "High", "CWE-284"),
    3306: ("MySQL", "High", "CWE-284"),
    3389: ("RDP", "High", "CWE-284"),
    5432: ("PostgreSQL", "High", "CWE-284"),
    6379: ("Redis", "High", "CWE-284"),
    9200: ("Elasticsearch", "High", "CWE-284"),
    27017: ("MongoDB", "High", "CWE-284"),
}

_WEAK_TLS_PROTOCOLS = frozenset({"TLSV1", "TLSV1.0", "TLSV1.1", "SSLV3", "SSLV2"})


def _compute_grade(score: int) -> GradeLetter:
    """Map numeric 0-100 risk score to letter grade A-F."""
    if score <= 14:
        return "A"
    if score <= 29:
        return "B"
    if score <= 49:
        return "C"
    if score <= 69:
        return "D"
    return "F"


def _evaluate_ip_intel(
    ip_intel: IPIntelResult | None,
    findings: list[VulnerabilityFinding],
) -> None:
    """Flag InternetDB CVEs and risky exposed network ports."""
    if ip_intel is None or not ip_intel.items:
        return

    cve_by_ip: list[str] = []
    unique_cves: set[str] = set()
    port_to_ips: dict[int, list[str]] = {}

    for item in ip_intel.items:
        if item.vulns:
            sorted_vulns = sorted(set(item.vulns))
            unique_cves.update(sorted_vulns)
            preview = ", ".join(sorted_vulns[:6])
            suffix = f" (+{len(sorted_vulns) - 6} more)" if len(sorted_vulns) > 6 else ""
            cve_by_ip.append(f"{item.ip}: {preview}{suffix}")

        for port in item.ports:
            if port in _RISKY_PORTS:
                port_to_ips.setdefault(port, []).append(item.ip)

    if unique_cves:
        severity: SeverityLevel = "Critical" if len(unique_cves) >= 3 else "High"
        findings.append(
            VulnerabilityFinding(
                id="INTERNETDB-CVES",
                title=f"Known CVEs Associated with Public IP(s) ({len(unique_cves)} detected)",
                severity=severity,
                cwe="CWE-1395",
                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                evidence="; ".join(cve_by_ip),
                remediation=(
                    "Verify software versions on the affected IP addresses, apply vendor security "
                    "patches promptly, and restrict public access to non-essential services."
                ),
            )
        )

    for port in sorted(port_to_ips):
        service_name, severity, cwe = _RISKY_PORTS[port]
        ips = sorted(set(port_to_ips[port]))
        findings.append(
            VulnerabilityFinding(
                id=f"EXPOSED-PORT-{port}",
                title=f"Risky Exposed {service_name} Service (Port {port})",
                severity=severity,
                cwe=cwe,
                owasp_category="A05:2021 - Security Misconfiguration",
                evidence=f"Port {port} ({service_name}) observed publicly open on: {', '.join(ips)}",
                remediation=(
                    f"Restrict public internet exposure of port {port} ({service_name}) via firewall "
                    "allowlists, VPN/bastion access, or encrypted alternatives where applicable."
                ),
            )
        )


def _evaluate_tls(
    surface: SurfaceResult | None,
    findings: list[VulnerabilityFinding],
) -> None:
    """Flag unavailable, untrusted, expired, expiring-soon, or weak TLS configuration."""
    if surface is None:
        return

    tls = surface.tls
    should_check_tls = (
        tls.available
        or tls.error is not None
        or surface.status.status in ("ok", "partial")
        or surface.status_code is not None
    )
    if not should_check_tls:
        return

    if not tls.available:
        err_text = tls.error or "TLS handshake unavailable on port 443"
        is_expired = "expired" in err_text.lower()
        findings.append(
            VulnerabilityFinding(
                id="TLS-EXPIRED" if is_expired else "TLS-UNAVAILABLE",
                title=(
                    "Expired TLS Certificate"
                    if is_expired
                    else "Missing or Untrusted TLS Certificate"
                ),
                severity="Critical" if is_expired else "High",
                cwe="CWE-298" if is_expired else "CWE-295",
                owasp_category="A02:2021 - Cryptographic Failures",
                evidence=err_text,
                remediation=(
                    "Provision a valid, CA-trusted TLS certificate covering the domain SANs, "
                    "ensure port 443 serves the full certificate chain, and automate renewal."
                ),
            )
        )
        return

    if tls.days_remaining is not None:
        if tls.days_remaining < 0:
            findings.append(
                VulnerabilityFinding(
                    id="TLS-EXPIRED",
                    title="Expired TLS Certificate",
                    severity="Critical",
                    cwe="CWE-298",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    evidence=(
                        f"Certificate expired {abs(tls.days_remaining)} day(s) ago "
                        f"(notAfter={tls.expires_at})"
                    ),
                    remediation="Renew and deploy a valid TLS certificate immediately and automate renewal.",
                )
            )
        elif tls.days_remaining < 30:
            severity: SeverityLevel = "High" if tls.days_remaining < 7 else "Medium"
            findings.append(
                VulnerabilityFinding(
                    id="TLS-EXPIRING-SOON",
                    title="TLS Certificate Expiring Soon (<30 Days)",
                    severity=severity,
                    cwe="CWE-298",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    evidence=(
                        f"TLS certificate expires in {tls.days_remaining} day(s) "
                        f"(expires_at={tls.expires_at})"
                    ),
                    remediation="Renew the TLS certificate before expiration and enable automated ACME/CA renewal.",
                )
            )

    if tls.protocol_version and tls.protocol_version.strip().upper() in _WEAK_TLS_PROTOCOLS:
        findings.append(
            VulnerabilityFinding(
                id="TLS-WEAK-PROTOCOL",
                title=f"Deprecated TLS Protocol Negotiated ({tls.protocol_version})",
                severity="High",
                cwe="CWE-326",
                owasp_category="A02:2021 - Cryptographic Failures",
                evidence=f"TLS handshake negotiated legacy protocol {tls.protocol_version}.",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
            )
        )


def _evaluate_http_surface(
    surface: SurfaceResult | None,
    findings: list[VulnerabilityFinding],
) -> None:
    """Flag CORS reflection, missing security headers, insecure cookies, and banners."""
    if surface is None:
        return

    # CORS checks
    acao = (surface.cors_acao or "").strip()
    acac_true = (surface.cors_acac or "").strip().lower() == "true"

    if surface.cors_reflected_untrusted and acac_true:
        findings.append(
            VulnerabilityFinding(
                id="CORS-REFLECTION-CREDENTIALS",
                title="Permissive CORS Origin Reflection with Credentials Enabled",
                severity="Critical",
                cwe="CWE-942",
                owasp_category="A01:2021 - Broken Access Control",
                evidence=(
                    f"Request with untrusted Origin received Access-Control-Allow-Origin: {acao} "
                    f"and Access-Control-Allow-Credentials: {surface.cors_acac}"
                ),
                remediation=(
                    "Replace dynamic Origin reflection with an explicit allowlist of trusted origins, "
                    "and never combine untrusted origins with Access-Control-Allow-Credentials: true."
                ),
            )
        )
    elif surface.cors_reflected_untrusted:
        findings.append(
            VulnerabilityFinding(
                id="CORS-ORIGIN-REFLECTION",
                title="Permissive CORS Untrusted Origin Reflection",
                severity="High",
                cwe="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
                evidence=f"Untrusted Origin was reflected in Access-Control-Allow-Origin: {acao}",
                remediation="Validate the Origin header strictly against a static allowlist of trusted domains.",
            )
        )
    elif acao == "*" and acac_true:
        findings.append(
            VulnerabilityFinding(
                id="CORS-WILDCARD-CREDENTIALS",
                title="Permissive Wildcard CORS Combined with Credentials Header",
                severity="High",
                cwe="CWE-942",
                owasp_category="A05:2021 - Security Misconfiguration",
                evidence="Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true.",
                remediation="Use explicit origin allowlists instead of '*' when credentials are required.",
            )
        )

    # Security header checks (only if an HTTP response was observed or headers populated)
    if surface.status_code is not None or surface.security_headers:
        header_map = {h.name.lower(): h for h in surface.security_headers}

        def _header_val(name: str) -> str:
            hdr = header_map.get(name.lower())
            if hdr and hdr.present and hdr.value:
                return hdr.value.strip()
            return ""

        xfo_val = _header_val("X-Frame-Options")
        csp_val = _header_val("Content-Security-Policy")
        hsts_val = _header_val("Strict-Transport-Security")
        xcto_val = _header_val("X-Content-Type-Options")
        referrer_val = _header_val("Referrer-Policy")
        permissions_val = _header_val("Permissions-Policy")

        has_valid_xfo = xfo_val.upper() in ("DENY", "SAMEORIGIN")
        has_frame_ancestors = "frame-ancestors" in csp_val.lower()
        if not has_valid_xfo and not has_frame_ancestors:
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-CLICKJACKING-PROTECTION",
                    title="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                    severity="Medium",
                    cwe="CWE-1021",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="Neither X-Frame-Options nor a CSP frame-ancestors directive was present.",
                    remediation=(
                        "Set Content-Security-Policy with 'frame-ancestors 'self'' (or 'none') "
                        "and X-Frame-Options: DENY or SAMEORIGIN."
                    ),
                )
            )

        if not hsts_val:
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-HSTS",
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    severity="Medium",
                    cwe="CWE-319",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    evidence="Strict-Transport-Security header was absent from the HTTPS response.",
                    remediation=(
                        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                        "over HTTPS responses."
                    ),
                )
            )

        if not csp_val:
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-CSP",
                    title="Missing Content-Security-Policy (CSP) Header",
                    severity="Medium",
                    cwe="CWE-693",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="Content-Security-Policy header was absent from the HTTP response.",
                    remediation=(
                        "Define a restrictive Content-Security-Policy limiting script, object, "
                        "and frame sources."
                    ),
                )
            )

        if not xcto_val or xcto_val.lower() != "nosniff":
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-XCTO",
                    title="Missing or Misconfigured X-Content-Type-Options Header",
                    severity="Low",
                    cwe="CWE-693",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence=(
                        "X-Content-Type-Options header was absent."
                        if not xcto_val
                        else f"X-Content-Type-Options set to '{xcto_val}' instead of 'nosniff'."
                    ),
                    remediation="Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
                )
            )

        if not referrer_val:
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-REFERRER-POLICY",
                    title="Missing Referrer-Policy Header",
                    severity="Low",
                    cwe="CWE-200",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="Referrer-Policy header was absent from the HTTP response.",
                    remediation=(
                        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
                    ),
                )
            )

        if not permissions_val:
            findings.append(
                VulnerabilityFinding(
                    id="MISSING-PERMISSIONS-POLICY",
                    title="Missing Permissions-Policy Header",
                    severity="Low",
                    cwe="CWE-693",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="Permissions-Policy header was absent from the HTTP response.",
                    remediation=(
                        "Add a Permissions-Policy header restricting unneeded browser APIs "
                        "(e.g., geolocation=(), microphone=(), camera=())."
                    ),
                )
            )

    # Cookie audit
    insecure_cookies: list[str] = []
    has_missing_secure = False
    has_missing_httponly = False
    for cookie in surface.cookies:
        missing_flags: list[str] = []
        if cookie.missing_httponly:
            missing_flags.append("HttpOnly")
            has_missing_httponly = True
        if cookie.missing_secure:
            missing_flags.append("Secure")
            has_missing_secure = True
        if cookie.missing_samesite:
            missing_flags.append("SameSite")
        if missing_flags:
            insecure_cookies.append(f"{cookie.name} (missing {', '.join(missing_flags)})")

    if insecure_cookies:
        cookie_sev: SeverityLevel = (
            "Medium" if (has_missing_secure or has_missing_httponly) else "Low"
        )
        cookie_cwe = (
            "CWE-614"
            if has_missing_secure
            else ("CWE-1004" if has_missing_httponly else "CWE-1275")
        )
        findings.append(
            VulnerabilityFinding(
                id="INSECURE-COOKIES",
                title=f"Cookies Missing Security Attributes ({len(insecure_cookies)} cookie(s))",
                severity=cookie_sev,
                cwe=cookie_cwe,
                owasp_category="A05:2021 - Security Misconfiguration",
                evidence="; ".join(insecure_cookies[:10]),
                remediation=(
                    "Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on cookies, "
                    "especially session and authentication cookies."
                ),
            )
        )

    # Verbose server banners
    if surface.server_banners:
        banner_pairs = [f"{k}: {v}" for k, v in sorted(surface.server_banners.items())]
        is_verbose = any(
            k.lower() in ("x-powered-by", "x-aspnet-version")
            or bool(re.search(r"\d", v))
            or "/" in v
            for k, v in surface.server_banners.items()
        )
        if is_verbose:
            findings.append(
                VulnerabilityFinding(
                    id="VERBOSE-SERVER-BANNERS",
                    title="Verbose Server / Technology Version Banners Exposed",
                    severity="Low",
                    cwe="CWE-200",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="; ".join(banner_pairs),
                    remediation=(
                        "Suppress or strip Server version tokens, X-Powered-By, and "
                        "X-AspNet-Version headers at the web server or reverse proxy."
                    ),
                )
            )
        else:
            findings.append(
                VulnerabilityFinding(
                    id="SERVER-BANNER-INFO",
                    title="Server Header Discloses Infrastructure Vendor",
                    severity="Info",
                    cwe="CWE-200",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    evidence="; ".join(banner_pairs),
                    remediation="Optionally strip or normalize the Server header if minimizing stack exposure.",
                )
            )


def _evaluate_email_security(
    dns: DNSResult | None,
    findings: list[VulnerabilityFinding],
) -> None:
    """Flag missing or weak SPF and DMARC email authentication posture."""
    if dns is None:
        return
    if dns.status.status not in ("ok", "partial") and not (
        dns.email_security.spf_records or dns.email_security.dmarc_records
    ):
        return

    email = dns.email_security

    if not email.has_spf:
        findings.append(
            VulnerabilityFinding(
                id="MISSING-SPF",
                title="Missing SPF Record",
                severity="Medium",
                cwe="CWE-290",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                evidence="No TXT record beginning with 'v=spf1' was observed for the domain.",
                remediation=(
                    "Publish a single SPF TXT record authorizing legitimate mail senders and "
                    "ending with '-all' (or '~all' during rollout)."
                ),
            )
        )
    elif len(email.spf_records) > 1:
        findings.append(
            VulnerabilityFinding(
                id="MULTIPLE-SPF-RECORDS",
                title="Multiple SPF Records Published (RFC 7208 PermError)",
                severity="Medium",
                cwe="CWE-290",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                evidence=f"Found {len(email.spf_records)} SPF TXT records: {'; '.join(email.spf_records)}",
                remediation="Consolidate all authorized mail senders into a single 'v=spf1' TXT record.",
            )
        )
    else:
        spf = email.spf_records[0]
        spf_lower = f" {spf.lower()} "
        if " +all " in spf_lower or spf.lower().endswith("+all"):
            findings.append(
                VulnerabilityFinding(
                    id="WEAK-SPF-PLUS-ALL",
                    title="Permissive SPF Record Uses '+all' (Allows Any Sender)",
                    severity="High",
                    cwe="CWE-290",
                    owasp_category="A07:2021 - Identification and Authentication Failures",
                    evidence=f"SPF record permits all hosts: {spf}",
                    remediation="Replace '+all' with '-all' (hard fail) or '~all' after listing valid senders.",
                )
            )
        elif (
            " ?all " in spf_lower
            or spf.lower().endswith("?all")
            or (" -all " not in spf_lower and not spf.lower().endswith("-all")
                and " ~all " not in spf_lower and not spf.lower().endswith("~all")
                and "redirect=" not in spf_lower)
        ):
            findings.append(
                VulnerabilityFinding(
                    id="WEAK-SPF-POLICY",
                    title="Weak or Non-Enforcing SPF Policy",
                    severity="Medium",
                    cwe="CWE-290",
                    owasp_category="A07:2021 - Identification and Authentication Failures",
                    evidence=f"SPF record lacks a strict '-all' or '~all' qualifier: {spf}",
                    remediation="Configure the SPF record to terminate with '-all' (or '~all').",
                )
            )

    if not email.has_dmarc:
        findings.append(
            VulnerabilityFinding(
                id="MISSING-DMARC",
                title="Missing DMARC Record",
                severity="Medium",
                cwe="CWE-290",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                evidence="No valid 'v=DMARC1' TXT record was found at _dmarc.<domain>.",
                remediation=(
                    "Publish a _dmarc TXT record with at least 'v=DMARC1; p=quarantine;' "
                    "and work toward 'p=reject'."
                ),
            )
        )
    elif (email.dmarc_policy or "").lower() == "none":
        findings.append(
            VulnerabilityFinding(
                id="WEAK-DMARC-POLICY-NONE",
                title="DMARC Policy Set to Monitoring Mode (p=none)",
                severity="Medium",
                cwe="CWE-290",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                evidence=f"DMARC record does not enforce spoofing rejection: {'; '.join(email.dmarc_records)}",
                remediation=(
                    "After reviewing DMARC aggregate reports, upgrade the policy from 'p=none' "
                    "to 'p=quarantine' or 'p=reject'."
                ),
            )
        )
    elif email.dmarc_policy is None:
        findings.append(
            VulnerabilityFinding(
                id="INVALID-DMARC-POLICY",
                title="DMARC Record Missing Valid Policy Tag (p=)",
                severity="Medium",
                cwe="CWE-290",
                owasp_category="A07:2021 - Identification and Authentication Failures",
                evidence=f"Unable to parse p= policy in DMARC record: {'; '.join(email.dmarc_records)}",
                remediation="Ensure the DMARC record contains a valid policy tag: p=none, p=quarantine, or p=reject.",
            )
        )


_GITHUB_DORK_RULES: dict[
    str, tuple[str, str, SeverityLevel, str, str, str]
] = {
    "exposed_configs": (
        "GH-CONF-01",
        "Potential Exposed Configuration Files on Public GitHub",
        "High",
        "CWE-200",
        "A05:2021 - Security Misconfiguration",
        (
            "Audit the referenced repositories and file paths immediately, remove sensitive "
            "configuration files from version control, scrub Git history, enable GitHub Secret "
            "Scanning and Push Protection, and keep internal configs in private repositories."
        ),
    ),
    "potential_secrets": (
        "GH-SEC-01",
        "Potential Credentials or API Keys Referenced on Public GitHub",
        "High",
        "CWE-798",
        "A07:2021 - Identification and Authentication Failures",
        (
            "Verify each flagged repository/path manually; rotate any exposed credentials or API "
            "keys immediately, scrub affected commits from Git history, enable GitHub Secret "
            "Scanning and Push Protection, and move internal repositories to private visibility."
        ),
    ),
    "api_specs": (
        "GH-API-01",
        "Public API Specifications or Postman Collections Found on GitHub",
        "Medium",
        "CWE-200",
        "A05:2021 - Security Misconfiguration",
        (
            "Review public OpenAPI/Swagger/Postman specs for unintended internal routes or test "
            "tokens, restrict internal API specifications to private repositories, and enable "
            "GitHub Secret Scanning / Push Protection."
        ),
    ),
    "staging_endpoints": (
        "GH-STG-01",
        "Staging, Dev, or Internal Host References Found on Public GitHub",
        "Low",
        "CWE-200",
        "A05:2021 - Security Misconfiguration",
        (
            "Verify referenced staging/dev/internal hostnames enforce authentication and network "
            "restrictions, remove internal infrastructure references from public code, and make "
            "internal repositories private."
        ),
    ),
}


def _evaluate_github_osint(
    github_osint: GitHubOSINTResult | None,
    findings: list[VulnerabilityFinding],
) -> None:
    """Flag potential public GitHub leak-surface dork hits using metadata only."""
    if github_osint is None or not github_osint.code_dorks:
        return

    for dork in github_osint.code_dorks:
        if dork.total_count <= 0:
            continue
        rule = _GITHUB_DORK_RULES.get(dork.category)
        if rule is None:
            continue
        finding_id, title, severity, cwe, owasp_category, remediation = rule
        sample_refs = [f"{m.repo}/{m.path}" for m in dork.matches[:5]]
        refs_text = "; ".join(sample_refs) if sample_refs else "see GitHub code search link"
        findings.append(
            VulnerabilityFinding(
                id=finding_id,
                title=title,
                severity=severity,
                cwe=cwe,
                owasp_category=owasp_category,
                evidence=(
                    f"GitHub code search reported {dork.total_count} metadata hit(s) "
                    f"for '{dork.label}': {refs_text}"
                ),
                remediation=remediation,
                confidence="Potential (Verify Manually)",
            )
        )


def evaluate_findings(
    dns: DNSResult | Any | None = None,
    subdomains: SubdomainResult | None = None,
    ip_intel: IPIntelResult | None = None,
    rdap: RDAPResult | None = None,
    wayback: WaybackResult | None = None,
    surface: SurfaceResult | None = None,
    github_osint: GitHubOSINTResult | None = None,
) -> tuple[list[VulnerabilityFinding], RiskSummary]:
    """Evaluate passive collector results into sorted findings and a 0-100 risk summary."""
    # Convenience duck-typed support if a CollectorBundle or ReconReport is passed directly.
    if (
        dns is not None
        and hasattr(dns, "dns")
        and hasattr(dns, "ip_intel")
        and hasattr(dns, "surface")
    ):
        bundle = dns
        dns = bundle.dns
        subdomains = bundle.subdomains
        ip_intel = bundle.ip_intel
        rdap = bundle.rdap
        wayback = bundle.wayback
        surface = bundle.surface
        if github_osint is None:
            github_osint = getattr(bundle, "github_osint", None)

    del subdomains, rdap, wayback  # Reserved for consistent bundle signature across callers.

    findings: list[VulnerabilityFinding] = []
    _evaluate_ip_intel(ip_intel, findings)
    _evaluate_tls(surface, findings)
    _evaluate_http_surface(surface, findings)
    _evaluate_email_security(dns, findings)
    _evaluate_github_osint(github_osint, findings)

    findings.sort(key=lambda item: (_SEVERITY_ORDER.get(item.severity, 99), item.id))

    counts: dict[str, int] = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Info": 0,
    }
    raw_points = 0
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        raw_points += _SEVERITY_WEIGHTS.get(finding.severity, 0)

    risk_score = min(100, raw_points)
    grade = _compute_grade(risk_score)

    summary = RiskSummary(
        risk_score=risk_score,
        grade=grade,
        counts=counts,
        score_formula=SCORE_FORMULA_TEXT,
    )
    return findings, summary
