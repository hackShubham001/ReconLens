"""Passive DNS-over-HTTPS collector using Cloudflare DoH JSON API."""

from __future__ import annotations

import asyncio
import re
import time

import httpx

from backend.collectors import (
    DEFAULT_TIMEOUT_SECONDS,
    USER_AGENT,
    elapsed_ms,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import CollectorStatus, DNSRecords, DNSResult, EmailSecurityPosture
from backend.security import SecurityValidationError, validate_domain

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"

_DNS_TYPE_CODES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}

_TXT_SEGMENT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DMARC_START_RE = re.compile(r"^\s*v\s*=\s*DMARC1\b", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"(?:^|[;\s])p\s*=\s*(none|quarantine|reject)\b", re.IGNORECASE)


def _clean_txt_record(raw: str) -> str:
    """Unquote and concatenate Cloudflare DoH TXT character-string segments."""
    stripped = raw.strip()
    if stripped.startswith('"') and stripped.endswith('"'):
        parts = _TXT_SEGMENT_RE.findall(stripped)
        if parts:
            joined = "".join(parts)
            return joined.replace('\\"', '"').replace("\\\\", "\\").strip()
    return stripped.strip('"').strip()


def _normalize_dns_name(raw: str) -> str:
    """Normalize trailing dots and casing for NS/MX hostnames."""
    return raw.strip().rstrip(".").lower()


def _normalize_mx_record(raw: str) -> str:
    """Normalize an MX record string such as '10 mail.example.com.'."""
    parts = raw.strip().split(maxsplit=1)
    if len(parts) == 2:
        return f"{parts[0]} {_normalize_dns_name(parts[1])}"
    return _normalize_dns_name(raw)


def _evaluate_email_security(txt_records: list[str], dmarc_txt: list[str]) -> EmailSecurityPosture:
    """Parse SPF and DMARC records and assess domain spoofing risk posture."""
    spf_records = [
        rec
        for rec in txt_records
        if rec.strip().lower() == "v=spf1" or rec.strip().lower().startswith("v=spf1 ")
    ]
    has_spf = bool(spf_records)

    dmarc_records = [rec for rec in dmarc_txt if _DMARC_START_RE.match(rec)]
    has_dmarc = bool(dmarc_records)

    dmarc_policy: str | None = None
    for rec in dmarc_records:
        match = _DMARC_POLICY_RE.search(rec)
        if match:
            dmarc_policy = match.group(1).lower()
            break

    spf_strong = False
    if has_spf and len(spf_records) == 1:
        spf_lower = f" {spf_records[0].lower()} "
        has_plus_all = " +all " in spf_lower or spf_records[0].lower().endswith("+all")
        has_neutral_all = " ?all " in spf_lower or spf_records[0].lower().endswith("?all")
        has_strict_all = (
            " -all " in spf_lower
            or spf_records[0].lower().endswith("-all")
            or " ~all " in spf_lower
            or spf_records[0].lower().endswith("~all")
        )
        spf_strong = has_strict_all and not has_plus_all and not has_neutral_all

    if has_dmarc and dmarc_policy in ("quarantine", "reject"):
        spoofing_risk = "low" if spf_strong else "medium"
    elif has_dmarc and dmarc_policy == "none" and spf_strong:
        spoofing_risk = "medium"
    else:
        spoofing_risk = "high"

    return EmailSecurityPosture(
        has_spf=has_spf,
        spf_records=spf_records,
        has_dmarc=has_dmarc,
        dmarc_policy=dmarc_policy,
        dmarc_records=dmarc_records,
        spoofing_risk=spoofing_risk,
    )


async def _query_doh_record(
    client: httpx.AsyncClient,
    qname: str,
    qtype: str,
) -> tuple[str, list[str], str | None, bool]:
    """Query a single DNS record type from Cloudflare DoH."""
    expected_code = _DNS_TYPE_CODES[qtype]
    try:
        resp = await client.get(
            DOH_ENDPOINT,
            params={"name": qname, "type": qtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return qtype, [], f"HTTP {resp.status_code}", False

        payload = resp.json()
        if not isinstance(payload, dict):
            return qtype, [], "Malformed DoH JSON payload", False

        answers = payload.get("Answer") or []
        if not isinstance(answers, list):
            return qtype, [], None, False

        values: list[str] = []
        for entry in answers:
            if not isinstance(entry, dict):
                continue
            if entry.get("type") != expected_code:
                continue
            raw_data = entry.get("data")
            if not isinstance(raw_data, str) or not raw_data.strip():
                continue
            if qtype == "TXT":
                values.append(_clean_txt_record(raw_data))
            elif qtype == "MX":
                values.append(_normalize_mx_record(raw_data))
            elif qtype == "NS":
                values.append(_normalize_dns_name(raw_data))
            else:
                values.append(raw_data.strip())

        return qtype, list(dict.fromkeys(values)), None, False
    except Exception as exc:
        return qtype, [], format_exception_reason(exc), is_timeout_exception(exc)


async def collect_dns(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> DNSResult:
    """Passively collect DNS records and SPF/DMARC posture via Cloudflare DoH."""
    start = time.perf_counter()
    try:
        clean_domain = validate_domain(domain)
    except SecurityValidationError as exc:
        return DNSResult(
            status=CollectorStatus(
                name="dns",
                status="error",
                duration_ms=elapsed_ms(start),
                error=str(exc),
            )
        )

    queries: list[tuple[str, str, str]] = [
        ("a", clean_domain, "A"),
        ("aaaa", clean_domain, "AAAA"),
        ("mx", clean_domain, "MX"),
        ("ns", clean_domain, "NS"),
        ("txt", clean_domain, "TXT"),
        ("dmarc_txt", f"_dmarc.{clean_domain}", "TXT"),
    ]

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            raw_results = await asyncio.gather(
                *(_query_doh_record(client, qname, qtype) for _, qname, qtype in queries),
                return_exceptions=True,
            )
    except Exception as exc:
        return DNSResult(
            status=CollectorStatus(
                name="dns",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=format_exception_reason(exc),
            )
        )

    parsed: dict[str, list[str]] = {field: [] for field, _, _ in queries}
    errors: list[str] = []
    success_count = 0
    timeout_count = 0

    for (field_name, _, qtype), outcome in zip(queries, raw_results):
        if isinstance(outcome, BaseException):
            errors.append(f"{field_name}: {format_exception_reason(outcome)}")
            if is_timeout_exception(outcome):
                timeout_count += 1
            continue
        _, values, err, timed_out = outcome
        if err:
            errors.append(f"{field_name}({qtype}): {err}")
            if timed_out:
                timeout_count += 1
        else:
            parsed[field_name] = values
            success_count += 1

    records = DNSRecords(
        a=parsed["a"],
        aaaa=parsed["aaaa"],
        mx=parsed["mx"],
        ns=parsed["ns"],
        txt=parsed["txt"],
        dmarc_txt=parsed["dmarc_txt"],
    )
    email_security = _evaluate_email_security(records.txt, records.dmarc_txt)

    if success_count == len(queries):
        status_val = "ok"
        error_msg = None
    elif success_count > 0:
        status_val = "partial"
        error_msg = "; ".join(errors[:4])
    elif timeout_count == len(queries):
        status_val = "timeout"
        error_msg = "; ".join(errors[:4])
    else:
        status_val = "error"
        error_msg = "; ".join(errors[:4])

    return DNSResult(
        status=CollectorStatus(
            name="dns",
            status=status_val,
            duration_ms=elapsed_ms(start),
            error=error_msg,
        ),
        records=records,
        email_security=email_security,
    )
