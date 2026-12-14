"""Concurrent orchestrator for all ReconLens passive collectors."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from backend.collectors.dns_collector import collect_dns
from backend.collectors.github_collector import collect_github_osint
from backend.collectors.ip_intel_collector import collect_ip_intel
from backend.collectors.rdap_collector import collect_rdap
from backend.collectors.subdomain_collector import collect_subdomains
from backend.collectors.surface_collector import collect_surface
from backend.collectors.wayback_collector import collect_wayback
from backend.models import (
    CollectorStatus,
    DNSResult,
    GitHubOSINTResult,
    IPIntelResult,
    RDAPResult,
    SubdomainResult,
    SurfaceResult,
    WaybackResult,
)
from backend.security import validate_domain


@dataclass(slots=True)
class CollectorBundle:
    """Aggregated typed outputs from all ReconLens passive reconnaissance collectors."""

    domain: str
    dns: DNSResult
    subdomains: SubdomainResult
    ip_intel: IPIntelResult
    rdap: RDAPResult
    wayback: WaybackResult
    surface: SurfaceResult
    github_osint: GitHubOSINTResult = field(default_factory=GitHubOSINTResult)


def _error_status(name: str, exc: BaseException) -> CollectorStatus:
    """Build a safe fallback CollectorStatus when an unexpected task failure occurs."""
    is_timeout = isinstance(exc, (TimeoutError, asyncio.TimeoutError))
    detail = str(exc).strip() or type(exc).__name__
    return CollectorStatus(
        name=name,
        status="timeout" if is_timeout else "error",
        duration_ms=0,
        error=detail[:240],
    )


async def _collect_dns_and_ip_intel(domain: str) -> tuple[DNSResult, IPIntelResult]:
    """Run DNS collection and immediately feed discovered A records into IP intelligence."""
    try:
        dns_result = await collect_dns(domain)
    except Exception as exc:
        dns_result = DNSResult(status=_error_status("dns", exc))

    try:
        ip_intel_result = await collect_ip_intel(dns_result.records.a)
    except Exception as exc:
        ip_intel_result = IPIntelResult(status=_error_status("ip_intel", exc))

    return dns_result, ip_intel_result


def _merge_github_subdomains(
    subdomains_result: SubdomainResult,
    github_osint_result: GitHubOSINTResult,
    clean_domain: str,
) -> SubdomainResult:
    """Cross-merge GitHub-extracted subdomains and source tags into SubdomainResult."""
    merged_sources_map: dict[str, list[str]] = {}
    for host in subdomains_result.subdomains:
        existing_tags = list(subdomains_result.subdomain_sources.get(host, []))
        merged_sources_map[host] = list(dict.fromkeys(existing_tags))

    for host, tags in subdomains_result.subdomain_sources.items():
        if host not in merged_sources_map:
            merged_sources_map[host] = list(dict.fromkeys(tags))

    added_from_github = False
    for host in github_osint_result.extracted_subdomains:
        norm_host = host.strip().lower().rstrip(".")
        if not norm_host or (norm_host != clean_domain and not norm_host.endswith(f".{clean_domain}")):
            continue
        tags = merged_sources_map.setdefault(norm_host, [])
        if "github" not in tags:
            tags.append("github")
        added_from_github = True

    merged_subdomains = sorted(merged_sources_map)
    merged_subdomain_sources = {host: merged_sources_map[host] for host in merged_subdomains}

    updated_sources = dict(subdomains_result.sources)
    if github_osint_result.status.status == "ok":
        updated_sources["github"] = "ok"
    elif github_osint_result.rate_limited:
        updated_sources["github"] = "rate_limited"
    else:
        updated_sources["github"] = github_osint_result.status.status

    updated_status = subdomains_result.status
    if added_from_github and updated_status.status in ("error", "timeout"):
        updated_status = updated_status.model_copy(update={"status": "partial"})

    return subdomains_result.model_copy(
        update={
            "status": updated_status,
            "total_count": len(merged_subdomains),
            "subdomains": merged_subdomains,
            "sources": updated_sources,
            "subdomain_sources": merged_subdomain_sources,
        }
    )


async def run_all_collectors(domain: str) -> CollectorBundle:
    """Validate target domain and execute all passive collectors concurrently."""
    clean_domain = validate_domain(domain)

    outcomes = await asyncio.gather(
        _collect_dns_and_ip_intel(clean_domain),
        collect_subdomains(clean_domain),
        collect_rdap(clean_domain),
        collect_wayback(clean_domain),
        collect_surface(clean_domain),
        collect_github_osint(clean_domain),
        return_exceptions=True,
    )

    (
        dns_ip_outcome,
        sub_outcome,
        rdap_outcome,
        wayback_outcome,
        surface_outcome,
        github_outcome,
    ) = outcomes

    if isinstance(dns_ip_outcome, BaseException):
        dns_result = DNSResult(status=_error_status("dns", dns_ip_outcome))
        ip_intel_result = IPIntelResult(status=_error_status("ip_intel", dns_ip_outcome))
    else:
        dns_result, ip_intel_result = dns_ip_outcome

    subdomains_result = (
        SubdomainResult(status=_error_status("subdomains", sub_outcome))
        if isinstance(sub_outcome, BaseException)
        else sub_outcome
    )
    rdap_result = (
        RDAPResult(status=_error_status("rdap", rdap_outcome))
        if isinstance(rdap_outcome, BaseException)
        else rdap_outcome
    )
    wayback_result = (
        WaybackResult(status=_error_status("wayback", wayback_outcome))
        if isinstance(wayback_outcome, BaseException)
        else wayback_outcome
    )
    surface_result = (
        SurfaceResult(status=_error_status("surface", surface_outcome))
        if isinstance(surface_outcome, BaseException)
        else surface_outcome
    )
    github_osint_result = (
        GitHubOSINTResult(status=_error_status("github_osint", github_outcome))
        if isinstance(github_outcome, BaseException)
        else github_outcome
    )

    subdomains_result = _merge_github_subdomains(
        subdomains_result,
        github_osint_result,
        clean_domain,
    )

    return CollectorBundle(
        domain=clean_domain,
        dns=dns_result,
        subdomains=subdomains_result,
        ip_intel=ip_intel_result,
        rdap=rdap_result,
        wayback=wayback_result,
        surface=surface_result,
        github_osint=github_osint_result,
    )
