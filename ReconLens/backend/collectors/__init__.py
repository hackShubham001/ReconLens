"""Shared helpers and public exports for ReconLens passive collectors."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from backend.security import SecurityValidationError, validate_redirect_url

USER_AGENT = "ReconLens/1.0 (+passive-security-recon)"
DEFAULT_TIMEOUT_SECONDS = 10.0
SLOW_SOURCE_TIMEOUT_SECONDS = 12.0
MAX_REDIRECT_HOPS = 5

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass(slots=True)
class RedirectFetchResult:
    """Result of an HTTP GET request with manual SSRF-validated redirect handling."""

    response: httpx.Response | None
    redirect_chain: list[str] = field(default_factory=list)
    final_url: str | None = None
    responses: list[httpx.Response] = field(default_factory=list)
    error: str | None = None
    timed_out: bool = False


def elapsed_ms(start_perf: float) -> int:
    """Return elapsed duration in milliseconds from a perf_counter timestamp."""
    return max(0, int((time.perf_counter() - start_perf) * 1000))


def is_timeout_exception(exc: BaseException) -> bool:
    """Return True when an exception represents a request or operation timeout."""
    return isinstance(exc, (TimeoutError, httpx.TimeoutException))


def format_exception_reason(exc: BaseException) -> str:
    """Convert an exception into a concise, safe diagnostic summary."""
    if is_timeout_exception(exc):
        return "Request timed out"
    detail = str(exc).strip()
    if detail:
        return f"{type(exc).__name__}: {detail[:240]}"
    return type(exc).__name__


async def fetch_with_safe_redirects(
    client: httpx.AsyncClient,
    initial_url: str,
    *,
    headers: dict[str, str] | None = None,
    max_hops: int = MAX_REDIRECT_HOPS,
    allow_http: bool = True,
    validate_initial: bool = False,
) -> RedirectFetchResult:
    """Perform GET with follow_redirects=False and validate every redirect hop against SSRF."""
    visited_urls: list[str] = []
    visited_responses: list[httpx.Response] = []
    current_url = initial_url

    try:
        if validate_initial:
            current_url = await validate_redirect_url(current_url, allow_http=allow_http)

        for hop in range(max_hops + 1):
            resp = await client.get(current_url, headers=headers)
            visited_urls.append(current_url)
            visited_responses.append(resp)

            location = resp.headers.get("location")
            if resp.status_code in _REDIRECT_STATUS_CODES and location:
                if hop >= max_hops:
                    return RedirectFetchResult(
                        response=None,
                        redirect_chain=visited_urls,
                        final_url=current_url,
                        responses=visited_responses,
                        error=f"Exceeded maximum redirect hops ({max_hops})",
                    )

                candidate_url = urljoin(current_url, location.strip())
                current_url = await validate_redirect_url(candidate_url, allow_http=allow_http)
                continue

            chain = visited_urls if len(visited_urls) > 1 else []
            return RedirectFetchResult(
                response=resp,
                redirect_chain=chain,
                final_url=current_url,
                responses=visited_responses,
            )
    except SecurityValidationError as exc:
        chain = visited_urls if len(visited_urls) > 1 else visited_urls[:]
        return RedirectFetchResult(
            response=None,
            redirect_chain=chain,
            final_url=visited_urls[-1] if visited_urls else initial_url,
            responses=visited_responses,
            error=f"Blocked unsafe redirect: {exc}",
        )
    except (TimeoutError, httpx.TimeoutException) as exc:
        chain = visited_urls if len(visited_urls) > 1 else []
        return RedirectFetchResult(
            response=None,
            redirect_chain=chain,
            final_url=visited_urls[-1] if visited_urls else None,
            responses=visited_responses,
            error=format_exception_reason(exc),
            timed_out=True,
        )
    except httpx.HTTPError as exc:
        chain = visited_urls if len(visited_urls) > 1 else []
        return RedirectFetchResult(
            response=None,
            redirect_chain=chain,
            final_url=visited_urls[-1] if visited_urls else None,
            responses=visited_responses,
            error=format_exception_reason(exc),
        )
    except Exception as exc:  # pragma: no cover - defensive fallback
        chain = visited_urls if len(visited_urls) > 1 else []
        return RedirectFetchResult(
            response=None,
            redirect_chain=chain,
            final_url=visited_urls[-1] if visited_urls else None,
            responses=visited_responses,
            error=format_exception_reason(exc),
        )

    return RedirectFetchResult(
        response=None,
        redirect_chain=visited_urls,
        final_url=current_url,
        responses=visited_responses,
        error="Redirect loop terminated unexpectedly",
    )


from backend.collectors.dns_collector import collect_dns
from backend.collectors.github_collector import collect_github_osint
from backend.collectors.ip_intel_collector import collect_ip_intel
from backend.collectors.rdap_collector import collect_rdap
from backend.collectors.runner import CollectorBundle, run_all_collectors
from backend.collectors.subdomain_collector import collect_subdomains
from backend.collectors.surface_collector import collect_surface
from backend.collectors.wayback_collector import collect_wayback

__all__ = [
    "USER_AGENT",
    "DEFAULT_TIMEOUT_SECONDS",
    "SLOW_SOURCE_TIMEOUT_SECONDS",
    "MAX_REDIRECT_HOPS",
    "RedirectFetchResult",
    "CollectorBundle",
    "elapsed_ms",
    "is_timeout_exception",
    "format_exception_reason",
    "fetch_with_safe_redirects",
    "collect_dns",
    "collect_github_osint",
    "collect_subdomains",
    "collect_ip_intel",
    "collect_rdap",
    "collect_wayback",
    "collect_surface",
    "run_all_collectors",
]
