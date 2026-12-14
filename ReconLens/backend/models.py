"""Pydantic v2 data models for ReconLens requests, collector outputs, scoring, diffing, and persistence."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ReconRequest(BaseModel):
    """Input payload for initiating a domain reconnaissance scan."""

    domain: str
    refresh: bool = False


class CollectorStatus(BaseModel):
    """Execution status and timing metadata for a single passive collector."""

    name: str
    status: Literal["ok", "partial", "error", "timeout"]
    duration_ms: int = 0
    error: str | None = None


class DNSRecords(BaseModel):
    """Collected passive DNS records for the target domain."""

    a: list[str] = Field(default_factory=list)
    aaaa: list[str] = Field(default_factory=list)
    mx: list[str] = Field(default_factory=list)
    ns: list[str] = Field(default_factory=list)
    txt: list[str] = Field(default_factory=list)
    dmarc_txt: list[str] = Field(default_factory=list)


class EmailSecurityPosture(BaseModel):
    """Evaluated SPF and DMARC posture derived from DNS TXT records."""

    has_spf: bool = False
    spf_records: list[str] = Field(default_factory=list)
    has_dmarc: bool = False
    dmarc_policy: str | None = None
    dmarc_records: list[str] = Field(default_factory=list)
    spoofing_risk: str = "high"


class DNSResult(BaseModel):
    """Combined DNS records and email authentication posture."""

    status: CollectorStatus
    records: DNSRecords = Field(default_factory=DNSRecords)
    email_security: EmailSecurityPosture = Field(default_factory=EmailSecurityPosture)


class SubdomainResult(BaseModel):
    """Deduplicated passive subdomain enumeration results."""

    status: CollectorStatus
    total_count: int = 0
    subdomains: list[str] = Field(default_factory=list)
    sources: dict[str, str] = Field(default_factory=dict)
    subdomain_sources: dict[str, list[str]] = Field(default_factory=dict)


class IPIntelItem(BaseModel):
    """Passive host intelligence for a single public IPv4 address."""

    ip: str
    ports: list[int] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    vulns: list[str] = Field(default_factory=list)
    error: str | None = None


class IPIntelResult(BaseModel):
    """Aggregated passive IP intelligence across resolved A records."""

    status: CollectorStatus
    items: list[IPIntelItem] = Field(default_factory=list)


class RDAPResult(BaseModel):
    """Domain registration and lifecycle metadata from RDAP."""

    status: CollectorStatus
    registrar: str | None = None
    registration_date: str | None = None
    expiration_date: str | None = None
    days_until_expiry: int | None = None
    statuses: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)


class WaybackEntry(BaseModel):
    """Single historical URL snapshot from the Wayback Machine CDX index."""

    timestamp: str
    original: str
    statuscode: str | None = None
    mimetype: str | None = None


class WaybackResult(BaseModel):
    """Historical endpoint inventory from Wayback Machine CDX."""

    status: CollectorStatus
    total_count: int = 0
    entries: list[WaybackEntry] = Field(default_factory=list)


class TLSCertInfo(BaseModel):
    """TLS handshake and X.509 certificate metadata for the target domain."""

    available: bool = False
    protocol_version: str | None = None
    issuer: str | None = None
    subject: str | None = None
    sans: list[str] = Field(default_factory=list)
    expires_at: str | None = None
    days_remaining: int | None = None
    error: str | None = None


class SecurityHeaderStatus(BaseModel):
    """Presence and observed value for an HTTP security header."""

    name: str
    present: bool
    value: str | None = None


class CookieIssue(BaseModel):
    """Security flag audit details for an HTTP Set-Cookie header."""

    name: str
    missing_httponly: bool = False
    missing_secure: bool = False
    missing_samesite: bool = False
    raw_flags: list[str] = Field(default_factory=list)


class DiscoveryFiles(BaseModel):
    """Inspection summary for robots.txt and /.well-known/security.txt."""

    robots_txt_status: int | None = None
    robots_txt_preview: str | None = None
    security_txt_status: int | None = None
    security_txt_preview: str | None = None


class SurfaceResult(BaseModel):
    """Minimal passive HTTP/TLS surface and header posture inspection."""

    status: CollectorStatus
    tls: TLSCertInfo = Field(default_factory=TLSCertInfo)
    final_url: str | None = None
    status_code: int | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    title: str | None = None
    server_banners: dict[str, str] = Field(default_factory=dict)
    security_headers: list[SecurityHeaderStatus] = Field(default_factory=list)
    cors_acao: str | None = None
    cors_acac: str | None = None
    cors_reflected_untrusted: bool = False
    cookies: list[CookieIssue] = Field(default_factory=list)
    discovery_files: DiscoveryFiles = Field(default_factory=DiscoveryFiles)
    technologies: list[str] = Field(default_factory=list)


class GitHubRepoItem(BaseModel):
    """Public GitHub repository metadata matching the target domain."""

    full_name: str
    html_url: str
    description: str | None = None
    stargazers_count: int = 0
    language: str | None = None
    updated_at: str | None = None


class GitHubIssueItem(BaseModel):
    """Public GitHub issue or pull request metadata mentioning the target domain."""

    title: str
    html_url: str
    state: str = "open"
    repository_url: str | None = None
    repository_name: str | None = None
    is_pull_request: bool = False
    updated_at: str | None = None


class GitHubOrgItem(BaseModel):
    """Public GitHub user or organization profile associated with the target domain."""

    login: str
    type: str = "User"
    html_url: str


class GitHubCodeMatch(BaseModel):
    """Metadata reference for a public GitHub code search hit (never raw content)."""

    repo: str
    path: str
    html_url: str
    sha: str


class GitHubDorkCategory(BaseModel):
    """Aggregated public GitHub dork category hit counts and metadata matches."""

    category: str
    label: str
    severity: Literal["High", "Medium", "Low", "Info"] = "Low"
    total_count: int = 0
    matches: list[GitHubCodeMatch] = Field(default_factory=list)


class GitHubDorkLink(BaseModel):
    """Manual verification search link for GitHub OSINT dorking."""

    category: str
    label: str
    search_type: str
    url: str


class GitHubOSINTResult(BaseModel):
    """Passive GitHub OSINT and public leak-surface metadata intelligence."""

    status: CollectorStatus = Field(
        default_factory=lambda: CollectorStatus(
            name="github_osint",
            status="ok",
            duration_ms=0,
        )
    )
    mode: Literal["zero_key", "enhanced_token"] = "zero_key"
    token_configured: bool = False
    rate_limited: bool = False
    notes: list[str] = Field(default_factory=list)
    repositories: list[GitHubRepoItem] = Field(default_factory=list)
    issues: list[GitHubIssueItem] = Field(default_factory=list)
    orgs: list[GitHubOrgItem] = Field(default_factory=list)
    code_dorks: list[GitHubDorkCategory] = Field(default_factory=list)
    dork_links: list[GitHubDorkLink] = Field(default_factory=list)
    extracted_subdomains: list[str] = Field(default_factory=list)


class VulnerabilityFinding(BaseModel):
    """Actionable security finding with CWE/OWASP mapping and remediation."""

    id: str
    title: str
    severity: Literal["Critical", "High", "Medium", "Low", "Info"]
    cwe: str
    owasp_category: str
    evidence: str
    remediation: str
    confidence: str | None = None


class RiskSummary(BaseModel):
    """Aggregate numeric risk score, letter grade, and severity counts."""

    risk_score: int
    grade: Literal["A", "B", "C", "D", "F"]
    counts: dict[str, int] = Field(default_factory=dict)
    score_formula: str = ""


class ScanDiff(BaseModel):
    """Attack-surface and finding delta relative to a prior scan."""

    previous_scan_id: str
    previous_scanned_at: str
    has_changes: bool
    new_subdomains: list[str] = Field(default_factory=list)
    removed_subdomains: list[str] = Field(default_factory=list)
    new_ports: list[str] = Field(default_factory=list)
    removed_ports: list[str] = Field(default_factory=list)
    new_cves: list[str] = Field(default_factory=list)
    removed_cves: list[str] = Field(default_factory=list)
    new_findings: list[str] = Field(default_factory=list)
    resolved_findings: list[str] = Field(default_factory=list)
    new_github_repos: list[str] = Field(default_factory=list)
    new_github_dork_categories: list[str] = Field(default_factory=list)
    score_delta: int = 0


class ReconReport(BaseModel):
    """Complete reconnaissance report returned by the API and persisted in SQLite."""

    scan_id: str
    domain: str
    scanned_at: str
    cached: bool = False
    risk: RiskSummary
    findings: list[VulnerabilityFinding] = Field(default_factory=list)
    dns: DNSResult
    subdomains: SubdomainResult
    ip_intel: IPIntelResult
    rdap: RDAPResult
    wayback: WaybackResult
    surface: SurfaceResult
    github_osint: GitHubOSINTResult = Field(default_factory=GitHubOSINTResult)
    diff: ScanDiff | None = None


class HistoryItem(BaseModel):
    """Lightweight summary record for the scan history listing."""

    scan_id: str
    domain: str
    scanned_at: str
    risk_score: int
    grade: str
    finding_counts: dict[str, int] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    """Service and database health status response."""

    status: str
    db_status: str
    auth_required: bool
