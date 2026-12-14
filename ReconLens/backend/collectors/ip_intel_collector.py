"""Passive IP intelligence collector querying Shodan InternetDB."""

from __future__ import annotations

import asyncio
import ipaddress
import time

import httpx

from backend.collectors import (
    DEFAULT_TIMEOUT_SECONDS,
    USER_AGENT,
    elapsed_ms,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import CollectorStatus, IPIntelItem, IPIntelResult
from backend.security import is_global_public_ip

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
MAX_IPS_TO_QUERY = 5


def _filter_public_ipv4s(ips: list[str]) -> list[str]:
    """Extract up to 5 unique globally public IPv4 addresses."""
    selected: list[str] = []
    seen: set[str] = set()
    for raw_ip in ips:
        if not isinstance(raw_ip, str):
            continue
        candidate = raw_ip.strip()
        if not candidate or candidate in seen:
            continue
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not isinstance(parsed, ipaddress.IPv4Address):
            continue
        if not is_global_public_ip(candidate):
            continue
        seen.add(candidate)
        selected.append(candidate)
        if len(selected) >= MAX_IPS_TO_QUERY:
            break
    return selected


async def _query_internetdb(
    client: httpx.AsyncClient,
    ip: str,
) -> tuple[IPIntelItem, bool, bool]:
    """Query Shodan InternetDB for a single validated public IPv4 address."""
    try:
        resp = await client.get(INTERNETDB_URL.format(ip=ip))
        if resp.status_code == 404:
            return IPIntelItem(ip=ip), True, False
        if resp.status_code != 200:
            return IPIntelItem(ip=ip, error=f"HTTP {resp.status_code}"), False, False

        data = resp.json()
        if not isinstance(data, dict):
            return IPIntelItem(ip=ip, error="Malformed InternetDB JSON"), False, False

        ports = sorted(
            {int(p) for p in (data.get("ports") or []) if isinstance(p, int) and 0 < p <= 65535}
        )
        hostnames = sorted(
            {str(h).strip().lower() for h in (data.get("hostnames") or []) if str(h).strip()}
        )
        cpes = sorted({str(c).strip() for c in (data.get("cpes") or []) if str(c).strip()})
        tags = sorted({str(t).strip() for t in (data.get("tags") or []) if str(t).strip()})
        vulns = sorted({str(v).strip() for v in (data.get("vulns") or []) if str(v).strip()})

        return (
            IPIntelItem(
                ip=ip,
                ports=ports,
                hostnames=hostnames,
                cpes=cpes,
                tags=tags,
                vulns=vulns,
            ),
            True,
            False,
        )
    except Exception as exc:
        timed_out = is_timeout_exception(exc)
        return IPIntelItem(ip=ip, error=format_exception_reason(exc)), False, timed_out


async def collect_ip_intel(
    ips: list[str],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> IPIntelResult:
    """Collect passive ports, hostnames, CPEs, tags, and CVEs for public A-record IPs."""
    start = time.perf_counter()
    target_ips = _filter_public_ipv4s(ips)
    if not target_ips:
        return IPIntelResult(
            status=CollectorStatus(
                name="ip_intel",
                status="ok",
                duration_ms=elapsed_ms(start),
            ),
            items=[],
        )

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            outcomes = await asyncio.gather(
                *(_query_internetdb(client, ip) for ip in target_ips),
                return_exceptions=True,
            )
    except Exception as exc:
        return IPIntelResult(
            status=CollectorStatus(
                name="ip_intel",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=format_exception_reason(exc),
            ),
            items=[],
        )

    items: list[IPIntelItem] = []
    ok_count = 0
    timeout_count = 0
    errors: list[str] = []

    for ip, outcome in zip(target_ips, outcomes):
        if isinstance(outcome, BaseException):
            timed_out = is_timeout_exception(outcome)
            reason = format_exception_reason(outcome)
            items.append(IPIntelItem(ip=ip, error=reason))
            errors.append(f"{ip}: {reason}")
            if timed_out:
                timeout_count += 1
            continue

        item, ok, timed_out = outcome
        items.append(item)
        if ok:
            ok_count += 1
        else:
            errors.append(f"{ip}: {item.error}")
            if timed_out:
                timeout_count += 1

    if ok_count == len(target_ips):
        status_val = "ok"
        error_msg = None
    elif ok_count > 0:
        status_val = "partial"
        error_msg = "; ".join(errors[:4])
    elif timeout_count == len(target_ips):
        status_val = "timeout"
        error_msg = "; ".join(errors[:4])
    else:
        status_val = "error"
        error_msg = "; ".join(errors[:4])

    return IPIntelResult(
        status=CollectorStatus(
            name="ip_intel",
            status=status_val,
            duration_ms=elapsed_ms(start),
            error=error_msg,
        ),
        items=items,
    )
