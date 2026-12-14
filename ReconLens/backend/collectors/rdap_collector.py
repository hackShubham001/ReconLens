"""Passive RDAP domain registration collector with SSRF-validated redirect handling."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import httpx

from backend.collectors import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_REDIRECT_HOPS,
    USER_AGENT,
    elapsed_ms,
    fetch_with_safe_redirects,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import CollectorStatus, RDAPResult
from backend.security import SecurityValidationError, validate_domain

RDAP_BOOTSTRAP_URL = "https://rdap.org/domain/{domain}"


def _extract_vcard_name(vcard_array: Any) -> str | None:
    """Extract display name ('fn' or 'org') from an RDAP jCard vcardArray."""
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return None
    properties = vcard_array[1]
    if not isinstance(properties, list):
        return None

    org_fallback: str | None = None
    for prop in properties:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        key = str(prop[0]).lower()
        val = prop[3]
        if not isinstance(val, str) or not val.strip():
            continue
        if key == "fn":
            return val.strip()
        if key == "org" and org_fallback is None:
            org_fallback = val.strip()
    return org_fallback


def _find_registrar(entities: Any) -> str | None:
    """Recursively locate the registrar entity name from RDAP entities."""
    if not isinstance(entities, list):
        return None

    for entity in entities:
        if not isinstance(entity, dict):
            continue
        roles = [str(r).lower() for r in (entity.get("roles") or [])]
        if "registrar" in roles:
            name = _extract_vcard_name(entity.get("vcardArray"))
            if name:
                return name
            handle = entity.get("handle")
            if isinstance(handle, str) and handle.strip():
                return handle.strip()
            public_ids = entity.get("publicIds") or []
            if isinstance(public_ids, list):
                for pid in public_ids:
                    if isinstance(pid, dict) and pid.get("identifier"):
                        return str(pid["identifier"]).strip()
        nested = _find_registrar(entity.get("entities"))
        if nested:
            return nested
    return None


def _parse_iso_datetime(raw_date: str | None) -> datetime | None:
    """Parse an RDAP ISO-8601 timestamp into a timezone-aware UTC datetime."""
    if not raw_date or not isinstance(raw_date, str):
        return None
    cleaned = raw_date.strip()
    if cleaned.endswith("Z"):
        cleaned = f"{cleaned[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


async def collect_rdap(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> RDAPResult:
    """Passively retrieve RDAP registration, expiry, statuses, and nameservers."""
    start = time.perf_counter()
    try:
        clean_domain = validate_domain(domain)
    except SecurityValidationError as exc:
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="error",
                duration_ms=elapsed_ms(start),
                error=str(exc),
            )
        )

    url = RDAP_BOOTSTRAP_URL.format(domain=clean_domain)
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
        ) as client:
            fetch = await fetch_with_safe_redirects(
                client,
                url,
                max_hops=MAX_REDIRECT_HOPS,
                allow_http=True,
                validate_initial=False,
            )
    except Exception as exc:
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=format_exception_reason(exc),
            )
        )

    if fetch.response is None:
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="timeout" if fetch.timed_out else "error",
                duration_ms=elapsed_ms(start),
                error=fetch.error or "RDAP request failed",
            )
        )

    resp = fetch.response
    if resp.status_code != 200:
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="error",
                duration_ms=elapsed_ms(start),
                error=f"HTTP {resp.status_code}",
            )
        )

    try:
        data = resp.json()
    except Exception as exc:
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="error",
                duration_ms=elapsed_ms(start),
                error=f"Malformed RDAP JSON: {format_exception_reason(exc)}",
            )
        )

    if not isinstance(data, dict):
        return RDAPResult(
            status=CollectorStatus(
                name="rdap",
                status="error",
                duration_ms=elapsed_ms(start),
                error="Unexpected RDAP payload shape",
            )
        )

    registrar = _find_registrar(data.get("entities"))

    registration_date: str | None = None
    expiration_date: str | None = None
    for event in data.get("events") or []:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction") or "").strip().lower()
        event_date = event.get("eventDate")
        if not isinstance(event_date, str) or not event_date.strip():
            continue
        if action in ("registration", "registered") and registration_date is None:
            registration_date = event_date.strip()
        elif action in ("expiration", "soft expiration") and expiration_date is None:
            expiration_date = event_date.strip()

    days_until_expiry: int | None = None
    exp_dt = _parse_iso_datetime(expiration_date)
    if exp_dt is not None:
        days_until_expiry = (exp_dt - datetime.now(timezone.utc)).days

    statuses = sorted(
        {str(s).strip() for s in (data.get("status") or []) if isinstance(s, str) and s.strip()}
    )

    nameservers_raw: list[str] = []
    for ns in data.get("nameservers") or []:
        if not isinstance(ns, dict):
            continue
        name = ns.get("ldhName") or ns.get("unicodeName")
        if isinstance(name, str) and name.strip():
            nameservers_raw.append(name.strip().rstrip(".").lower())
    nameservers = sorted(set(nameservers_raw))

    return RDAPResult(
        status=CollectorStatus(
            name="rdap",
            status="ok",
            duration_ms=elapsed_ms(start),
        ),
        registrar=registrar,
        registration_date=registration_date,
        expiration_date=expiration_date,
        days_until_expiry=days_until_expiry,
        statuses=statuses,
        nameservers=nameservers,
    )
