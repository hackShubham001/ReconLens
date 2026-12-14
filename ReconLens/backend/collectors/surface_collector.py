"""Minimal passive HTTP/TLS surface, security header, cookie, and tech collector."""

from __future__ import annotations

import asyncio
import html
import re
import socket
import ssl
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
from backend.models import (
    CollectorStatus,
    CookieIssue,
    DiscoveryFiles,
    SecurityHeaderStatus,
    SurfaceResult,
    TLSCertInfo,
)
from backend.security import (
    SecurityValidationError,
    resolve_and_validate_host,
    validate_domain,
)

UNTRUSTED_CORS_ORIGIN = "https://untrusted.example"
MAX_DISCOVERY_PREVIEW_CHARS = 1500
MAX_HTML_INSPECT_BYTES = 262_144

SECURITY_HEADERS_ORDER = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

BANNER_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version")

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_HTML_TECH_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("WordPress", ("/wp-content/", "/wp-includes/", 'name="generator" content="wordpress')),
    ("Next.js", ("/_next/static", "__next_data__", "next/dist")),
    ("React", ("data-reactroot", "__react_devtools", "react-dom")),
    ("Shopify", ("cdn.shopify.com", "shopify.theme")),
    ("Angular", ("ng-version=", "ng-app=")),
    ("Vue.js", ("data-v-", "__vue__")),
    ("Nuxt.js", ("/_nuxt/", "__nuxt__")),
    ("SvelteKit", ("__sveltekit", "/_app/immutable/")),
    ("Drupal", ("drupal.settings", "/sites/default/files/")),
    ("Bootstrap", ("bootstrap.min.css", "bootstrap.min.js")),
    ("Tailwind CSS", ("tailwindcss",)),
    ("jQuery", ("jquery.min.js", "jquery-")),
    ("Google Analytics / GTM", ("googletagmanager.com", "gtag(")),
)


def _format_rdn(rdn_sequence: Any) -> str | None:
    """Format an X.509 RDN tuple sequence from ssl.SSLSocket.getpeercert()."""
    if not rdn_sequence:
        return None
    parts: list[str] = []
    for rdn in rdn_sequence:
        if not isinstance(rdn, tuple):
            continue
        for item in rdn:
            if isinstance(item, tuple) and len(item) == 2:
                key, val = item
                parts.append(f"{key}={val}")
    return ", ".join(parts) if parts else None


def _create_tls_context() -> ssl.SSLContext:
    """Create a TLS client context using certifi CA roots and system trust defaults."""
    try:
        import certifi

        ctx = ssl.create_default_context(cafile=certifi.where())
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        return ctx
    except Exception:
        return ssl.create_default_context()


def _inspect_tls_sync(validated_ips: list[str], domain: str, timeout: float) -> TLSCertInfo:
    """Connect directly to a validated IP on port 443 with SNI to inspect TLS cert."""
    ordered_ips = sorted(validated_ips, key=lambda ip: 0 if ":" not in ip else 1)
    ctx = _create_tls_context()
    last_error = "No validated IP addresses available"

    for ip in ordered_ips[:3]:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        raw_sock: socket.socket | None = None
        try:
            raw_sock = socket.socket(family, socket.SOCK_STREAM)
            raw_sock.settimeout(min(timeout, 8.0))
            raw_sock.connect((ip, 443))
            with ctx.wrap_socket(raw_sock, server_hostname=domain) as tls_sock:
                raw_sock = None
                protocol_version = tls_sock.version()
                cert = tls_sock.getpeercert() or {}

                sans = [
                    str(val)
                    for typ, val in (cert.get("subjectAltName") or ())
                    if typ == "DNS" and val
                ]
                expires_at: str | None = None
                days_remaining: int | None = None
                not_after = cert.get("notAfter")
                if isinstance(not_after, str) and not_after.strip():
                    exp_ts = ssl.cert_time_to_seconds(not_after)
                    exp_dt = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
                    expires_at = exp_dt.isoformat().replace("+00:00", "Z")
                    days_remaining = (exp_dt - datetime.now(timezone.utc)).days

                return TLSCertInfo(
                    available=True,
                    protocol_version=protocol_version,
                    issuer=_format_rdn(cert.get("issuer")),
                    subject=_format_rdn(cert.get("subject")),
                    sans=sans,
                    expires_at=expires_at,
                    days_remaining=days_remaining,
                )
        except ssl.SSLCertVerificationError as exc:
            return TLSCertInfo(
                available=False,
                error=f"TLS certificate verification failed: {exc.verify_message or exc}",
            )
        except ssl.SSLError as exc:
            last_error = f"TLS error: {exc}"
        except (OSError, TimeoutError) as exc:
            last_error = format_exception_reason(exc)
        finally:
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass

    return TLSCertInfo(available=False, error=last_error)


def _extract_html_title(body_text: str, content_type: str | None) -> str | None:
    """Extract normalized HTML <title> text from bounded response content."""
    if content_type and "html" not in content_type.lower() and "<title" not in body_text[:4096].lower():
        return None
    snippet = body_text[:MAX_HTML_INSPECT_BYTES]
    match = _TITLE_RE.search(snippet)
    if not match:
        return None
    raw_title = html.unescape(match.group(1))
    cleaned = " ".join(raw_title.split()).strip()
    if not cleaned:
        return None
    return cleaned[:300]


def _get_set_cookie_headers(headers: Any) -> list[str]:
    """Safely extract all Set-Cookie header values from httpx.Headers or dict mocks."""
    if hasattr(headers, "get_list"):
        return list(headers.get_list("set-cookie"))
    for key in ("set-cookie", "Set-Cookie"):
        val = headers.get(key)
        if isinstance(val, list):
            return [str(v) for v in val]
        if isinstance(val, str) and val.strip():
            return [val]
    return []


def _audit_set_cookies(responses: list[httpx.Response]) -> list[CookieIssue]:
    """Audit all Set-Cookie headers across visited responses for security attributes."""
    audited: list[CookieIssue] = []
    seen_keys: set[tuple[str, tuple[str, ...]]] = set()

    for resp in responses:
        raw_headers = _get_set_cookie_headers(resp.headers)
        for header_val in raw_headers:
            parts = [part.strip() for part in header_val.split(";") if part.strip()]
            if not parts:
                continue
            cookie_name = parts[0].split("=", 1)[0].strip() or "<unnamed>"
            raw_flags = parts[1:]
            lower_flags = [flag.lower() for flag in raw_flags]

            has_httponly = any(flag == "httponly" for flag in lower_flags)
            has_secure = any(flag == "secure" for flag in lower_flags)
            has_samesite = any(
                flag.startswith("samesite=")
                and flag.split("=", 1)[1].strip() in ("lax", "strict", "none")
                for flag in lower_flags
            )

            dedup_key = (cookie_name, tuple(lower_flags))
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            audited.append(
                CookieIssue(
                    name=cookie_name,
                    missing_httponly=not has_httponly,
                    missing_secure=not has_secure,
                    missing_samesite=not has_samesite,
                    raw_flags=raw_flags,
                )
            )
    return audited


def _fingerprint_technologies(
    headers: httpx.Headers,
    body_text: str,
    cookies: list[CookieIssue],
) -> list[str]:
    """Passively detect technologies from HTTP response headers, cookies, and HTML markers."""
    detected: list[str] = []

    def _add(name: str) -> None:
        if name not in detected:
            detected.append(name)

    server = (headers.get("server") or "").lower()
    powered_by = (headers.get("x-powered-by") or "").lower()
    via = (headers.get("via") or "").lower()
    cookie_names = {c.name.lower() for c in cookies}

    if "cloudflare" in server or headers.get("cf-ray"):
        _add("Cloudflare")
    if "nginx" in server:
        _add("Nginx")
    if "apache" in server:
        _add("Apache")
    if "vercel" in server or headers.get("x-vercel-id"):
        _add("Vercel")
    if (
        "cloudfront" in server
        or "cloudfront" in via
        or headers.get("x-amz-cf-id")
        or headers.get("x-amz-cf-pop")
    ):
        _add("AWS CloudFront")
    if "microsoft-iis" in server:
        _add("Microsoft IIS")
    if "caddy" in server:
        _add("Caddy")
    if "envoy" in server:
        _add("Envoy")
    if "fastly" in via or headers.get("x-fastly-request-id"):
        _add("Fastly")
    if "varnish" in via or headers.get("x-varnish"):
        _add("Varnish")
    if headers.get("x-github-request-id") or "github.com" in server:
        _add("GitHub Pages")
    if headers.get("x-shopify-stage") or "shopify" in server:
        _add("Shopify")

    if "express" in powered_by:
        _add("Express")
    if "php" in powered_by or "phpsessid" in cookie_names:
        _add("PHP")
    if "next.js" in powered_by:
        _add("Next.js")
    if "asp.net" in powered_by or headers.get("x-aspnet-version") or "asp.net_sessionid" in cookie_names:
        _add("ASP.NET")
    if "jsessionid" in cookie_names:
        _add("Java")

    lower_body = body_text[:MAX_HTML_INSPECT_BYTES].lower()
    for tech_name, markers in _HTML_TECH_PATTERNS:
        if any(marker in lower_body for marker in markers):
            _add(tech_name)

    return detected


async def _fetch_discovery_file(
    client: httpx.AsyncClient,
    url: str,
) -> tuple[int | None, str | None]:
    """Fetch /robots.txt or /.well-known/security.txt safely and extract bounded preview."""
    fetch = await fetch_with_safe_redirects(
        client,
        url,
        max_hops=MAX_REDIRECT_HOPS,
        allow_http=True,
        validate_initial=False,
    )
    if fetch.response is None:
        return None, None

    status_code = fetch.response.status_code
    if 200 <= status_code < 300:
        preview = fetch.response.text[:MAX_DISCOVERY_PREVIEW_CHARS]
        return status_code, preview
    return status_code, None


async def collect_surface(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> SurfaceResult:
    """Perform minimal passive HTTP/TLS inspection and technology fingerprinting."""
    start = time.perf_counter()
    try:
        clean_domain = validate_domain(domain)
        validated_ips = await resolve_and_validate_host(clean_domain)
    except SecurityValidationError as exc:
        return SurfaceResult(
            status=CollectorStatus(
                name="surface",
                status="error",
                duration_ms=elapsed_ms(start),
                error=str(exc),
            )
        )

    async def _run_tls() -> TLSCertInfo:
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(_inspect_tls_sync, validated_ips, clean_domain, timeout),
                timeout=timeout,
            )
        except Exception as exc:
            return TLSCertInfo(available=False, error=format_exception_reason(exc))

    async def _run_http() -> tuple[Any, tuple[int | None, str | None], tuple[int | None, str | None]]:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            homepage_task = fetch_with_safe_redirects(
                client,
                f"https://{clean_domain}",
                headers={"Origin": UNTRUSTED_CORS_ORIGIN},
                max_hops=MAX_REDIRECT_HOPS,
                allow_http=True,
                validate_initial=False,
            )
            robots_task = _fetch_discovery_file(client, f"https://{clean_domain}/robots.txt")
            security_task = _fetch_discovery_file(
                client, f"https://{clean_domain}/.well-known/security.txt"
            )
            return await asyncio.gather(homepage_task, robots_task, security_task)

    tls_res, http_outcome = await asyncio.gather(
        _run_tls(),
        _run_http(),
        return_exceptions=True,
    )

    if isinstance(tls_res, BaseException):
        tls_info = TLSCertInfo(available=False, error=format_exception_reason(tls_res))
    else:
        tls_info = tls_res

    if isinstance(http_outcome, BaseException):
        http_err = format_exception_reason(http_outcome)
        http_timed_out = is_timeout_exception(http_outcome)
        return SurfaceResult(
            status=CollectorStatus(
                name="surface",
                status="partial" if tls_info.available else ("timeout" if http_timed_out else "error"),
                duration_ms=elapsed_ms(start),
                error=http_err,
            ),
            tls=tls_info,
        )

    homepage_fetch, (robots_status, robots_preview), (security_status, security_preview) = http_outcome
    discovery_files = DiscoveryFiles(
        robots_txt_status=robots_status,
        robots_txt_preview=robots_preview,
        security_txt_status=security_status,
        security_txt_preview=security_preview,
    )

    resp = homepage_fetch.response
    if resp is None:
        errors = [err for err in (tls_info.error, homepage_fetch.error) if err]
        if tls_info.available:
            status_val = "partial"
        elif homepage_fetch.timed_out:
            status_val = "timeout"
        else:
            status_val = "error"

        return SurfaceResult(
            status=CollectorStatus(
                name="surface",
                status=status_val,
                duration_ms=elapsed_ms(start),
                error="; ".join(errors) if errors else "HTTPS inspection failed",
            ),
            tls=tls_info,
            final_url=homepage_fetch.final_url,
            redirect_chain=homepage_fetch.redirect_chain,
            discovery_files=discovery_files,
        )

    server_banners: dict[str, str] = {}
    for banner_name in BANNER_HEADERS:
        val = resp.headers.get(banner_name)
        if val is not None and val.strip():
            server_banners[banner_name] = val.strip()

    security_headers: list[SecurityHeaderStatus] = []
    for header_name in SECURITY_HEADERS_ORDER:
        val = resp.headers.get(header_name)
        security_headers.append(
            SecurityHeaderStatus(
                name=header_name,
                present=val is not None and bool(val.strip()),
                value=val.strip() if val is not None and val.strip() else None,
            )
        )

    cors_acao_raw = resp.headers.get("access-control-allow-origin")
    cors_acac_raw = resp.headers.get("access-control-allow-credentials")
    cors_acao = cors_acao_raw.strip() if cors_acao_raw is not None and cors_acao_raw.strip() else None
    cors_acac = cors_acac_raw.strip() if cors_acac_raw is not None and cors_acac_raw.strip() else None
    cors_reflected_untrusted = (
        cors_acao is not None and cors_acao.lower() == UNTRUSTED_CORS_ORIGIN
    )

    cookies = _audit_set_cookies(homepage_fetch.responses)
    body_text = resp.text or ""
    title = _extract_html_title(body_text, resp.headers.get("content-type"))
    technologies = _fingerprint_technologies(resp.headers, body_text, cookies)

    if tls_info.available:
        overall_status = "ok"
        error_msg = None
    else:
        overall_status = "partial"
        error_msg = tls_info.error

    return SurfaceResult(
        status=CollectorStatus(
            name="surface",
            status=overall_status,
            duration_ms=elapsed_ms(start),
            error=error_msg,
        ),
        tls=tls_info,
        final_url=homepage_fetch.final_url,
        status_code=resp.status_code,
        redirect_chain=homepage_fetch.redirect_chain,
        title=title,
        server_banners=server_banners,
        security_headers=security_headers,
        cors_acao=cors_acao,
        cors_acac=cors_acac,
        cors_reflected_untrusted=cors_reflected_untrusted,
        cookies=cookies,
        discovery_files=discovery_files,
        technologies=technologies,
    )
