"""Passive subdomain enumeration collector using crt.sh and HackerTarget."""

from __future__ import annotations

import asyncio
import re
import time

import httpx

from backend.collectors import (
    SLOW_SOURCE_TIMEOUT_SECONDS,
    USER_AGENT,
    elapsed_ms,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import CollectorStatus, SubdomainResult
from backend.security import SecurityValidationError, validate_domain

CRT_SH_URL = "https://crt.sh/"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"

_SUBDOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def _normalize_candidate_subdomain(raw_host: str, target_domain: str) -> str | None:
    """Normalize a hostname candidate and accept only target_domain or its subdomains."""
    candidate = raw_host.strip().lower().rstrip(".")
    while candidate.startswith("*."):
        candidate = candidate[2:]

    if not candidate or "*" in candidate or len(candidate) > 253:
        return None
    if any(ch in candidate for ch in (" ", "\t", "/", ":", "@", "?", "#", "\\")):
        return None

    if candidate != target_domain and not candidate.endswith(f".{target_domain}"):
        return None

    labels = candidate.split(".")
    if any(not label or len(label) > 63 or not _SUBDOMAIN_LABEL_RE.match(label) for label in labels):
        return None

    return candidate


async def _fetch_crtsh(
    client: httpx.AsyncClient,
    target_domain: str,
) -> tuple[set[str], str, bool]:
    """Fetch passive CT log subdomains from crt.sh."""
    try:
        resp = await client.get(
            CRT_SH_URL,
            params={"q": f"%.{target_domain}", "output": "json"},
        )
        if resp.status_code == 429:
            return set(), "rate_limited (HTTP 429)", False
        if resp.status_code != 200:
            return set(), f"error (HTTP {resp.status_code})", False

        text = resp.text.strip()
        if not text:
            return set(), "ok", False

        data = resp.json()
        if not isinstance(data, list):
            return set(), "error (unexpected JSON format)", False

        found: set[str] = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for field in ("name_value", "common_name"):
                raw_val = entry.get(field)
                if not isinstance(raw_val, str):
                    continue
                for line in re.split(r"[\r\n,\s]+", raw_val):
                    norm = _normalize_candidate_subdomain(line, target_domain)
                    if norm:
                        found.add(norm)

        return found, "ok", False
    except Exception as exc:
        timed_out = is_timeout_exception(exc)
        label = "timeout" if timed_out else f"error ({format_exception_reason(exc)})"
        return set(), label, timed_out


async def _fetch_hackertarget(
    client: httpx.AsyncClient,
    target_domain: str,
) -> tuple[set[str], str, bool]:
    """Fetch supplementary passive hostsearch subdomains from HackerTarget."""
    try:
        resp = await client.get(
            HACKERTARGET_URL,
            params={"q": target_domain},
        )
        if resp.status_code == 429:
            return set(), "rate_limited (HTTP 429)", False
        if resp.status_code != 200:
            return set(), f"error (HTTP {resp.status_code})", False

        body = resp.text.strip()
        if not body:
            return set(), "ok", False

        lower_body = body.lower()
        if "api count exceeded" in lower_body:
            return set(), "rate_limited (API count exceeded)", False
        if lower_body.startswith("error ") or "error check your search parameter" in lower_body:
            return set(), f"error ({body[:120]})", False

        found: set[str] = set()
        for line in body.splitlines():
            host_part = line.split(",", 1)[0]
            norm = _normalize_candidate_subdomain(host_part, target_domain)
            if norm:
                found.add(norm)

        return found, "ok", False
    except Exception as exc:
        timed_out = is_timeout_exception(exc)
        label = "timeout" if timed_out else f"error ({format_exception_reason(exc)})"
        return set(), label, timed_out


async def collect_subdomains(
    domain: str,
    timeout: float = SLOW_SOURCE_TIMEOUT_SECONDS,
) -> SubdomainResult:
    """Collect deduplicated passive subdomains from crt.sh and HackerTarget."""
    start = time.perf_counter()
    try:
        clean_domain = validate_domain(domain)
    except SecurityValidationError as exc:
        return SubdomainResult(
            status=CollectorStatus(
                name="subdomains",
                status="error",
                duration_ms=elapsed_ms(start),
                error=str(exc),
            )
        )

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            results = await asyncio.gather(
                _fetch_crtsh(client, clean_domain),
                _fetch_hackertarget(client, clean_domain),
                return_exceptions=True,
            )
    except Exception as exc:
        return SubdomainResult(
            status=CollectorStatus(
                name="subdomains",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=format_exception_reason(exc),
            )
        )

    source_names = ("crt.sh", "hackertarget")
    found_by_source: dict[str, set[str]] = {name: set() for name in source_names}
    combined: set[str] = set()
    sources: dict[str, str] = {}
    ok_count = 0
    timeout_count = 0
    errors: list[str] = []

    for name, outcome in zip(source_names, results):
        if isinstance(outcome, BaseException):
            timed_out = is_timeout_exception(outcome)
            reason = "timeout" if timed_out else format_exception_reason(outcome)
            sources[name] = reason
            errors.append(f"{name}: {reason}")
            if timed_out:
                timeout_count += 1
            continue

        found, status_text, timed_out = outcome
        sources[name] = status_text
        if status_text == "ok":
            ok_count += 1
            found_by_source[name] = found
            combined.update(found)
        else:
            errors.append(f"{name}: {status_text}")
            if timed_out:
                timeout_count += 1

    sorted_subs = sorted(combined)
    subdomain_sources: dict[str, list[str]] = {}
    for host in sorted_subs:
        tags = [name for name in source_names if host in found_by_source[name]]
        subdomain_sources[host] = tags

    if ok_count == len(source_names):
        overall_status = "ok"
        error_msg = None
    elif ok_count > 0:
        overall_status = "partial"
        error_msg = "; ".join(errors)
    elif timeout_count == len(source_names):
        overall_status = "timeout"
        error_msg = "; ".join(errors)
    else:
        overall_status = "error"
        error_msg = "; ".join(errors)

    return SubdomainResult(
        status=CollectorStatus(
            name="subdomains",
            status=overall_status,
            duration_ms=elapsed_ms(start),
            error=error_msg,
        ),
        total_count=len(sorted_subs),
        subdomains=sorted_subs,
        sources=sources,
        subdomain_sources=subdomain_sources,
    )
