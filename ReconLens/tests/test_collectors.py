"""Unit tests for passive collectors, redirect SSRF checks, and runner orchestration."""

from __future__ import annotations

import socket
from typing import Any

import httpx
import pytest

from backend import security
from backend.collectors import fetch_with_safe_redirects
import backend.collectors.rdap_collector as rdap_collector
import backend.collectors.runner as runner
import backend.collectors.surface_collector as surface_collector
from backend.collectors.dns_collector import collect_dns
from backend.collectors.ip_intel_collector import collect_ip_intel
from backend.collectors.subdomain_collector import collect_subdomains
from backend.collectors.wayback_collector import collect_wayback
from backend.models import TLSCertInfo
from backend.security import SecurityValidationError

_REAL_ASYNC_CLIENT = httpx.AsyncClient


class _MockTransportClient:
    """Minimal httpx.AsyncClient drop-in using httpx.MockTransport."""

    def __init__(self, handler: Any) -> None:
        self._client = _REAL_ASYNC_CLIENT(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
        )

    async def __aenter__(self) -> httpx.AsyncClient:
        return self._client

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self._client.aclose()


class TestRedirectSSRFProtection:
    @pytest.mark.asyncio
    async def test_fetch_with_safe_redirects_blocks_ssrf_target(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
            result = await fetch_with_safe_redirects(client, "https://example.com/")

        assert result.response is None
        assert result.error is not None
        assert "Blocked unsafe redirect" in result.error

    @pytest.mark.asyncio
    async def test_rdap_collector_blocks_private_redirect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://127.0.0.1:8080/internal-rdap"})

        monkeypatch.setattr(
            rdap_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler),
        )
        res = await rdap_collector.collect_rdap("example.com")
        assert res.status.status == "error"
        assert res.status.error is not None
        assert "Blocked unsafe redirect" in res.status.error


class TestCollectorsGracefulHandling:
    @pytest.mark.asyncio
    async def test_ip_intel_filters_private_ips_and_handles_404(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        queried: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            queried.append(str(request.url))
            if request.url.path.endswith("/8.8.8.8"):
                return httpx.Response(
                    200,
                    json={
                        "ports": [443, 53],
                        "hostnames": ["dns.google"],
                        "cpes": [],
                        "tags": [],
                        "vulns": [],
                    },
                )
            return httpx.Response(404)

        from backend.collectors import ip_intel_collector

        monkeypatch.setattr(
            ip_intel_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler),
        )

        res = await collect_ip_intel(["127.0.0.1", "10.0.0.1", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
        assert res.status.status == "ok"
        assert len(queried) == 2
        assert {item.ip for item in res.items} == {"8.8.8.8", "1.1.1.1"}
        item_404 = next(item for item in res.items if item.ip == "1.1.1.1")
        assert item_404.ports == []
        assert item_404.error is None

    @pytest.mark.asyncio
    async def test_subdomains_deduplicates_and_handles_hackertarget_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if "crt.sh" in str(request.url):
                return httpx.Response(
                    200,
                    json=[
                        {"name_value": "*.example.com\napi.example.com\nevil.com"},
                        {"common_name": "API.example.com"},
                    ],
                )
            return httpx.Response(200, text="API count exceeded - Increase Quota with Membership")

        from backend.collectors import subdomain_collector

        monkeypatch.setattr(
            subdomain_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler),
        )
        res = await collect_subdomains("example.com")
        assert res.status.status == "partial"
        assert res.subdomains == ["api.example.com", "example.com"]
        assert "rate_limited" in res.sources["hackertarget"]

    @pytest.mark.asyncio
    async def test_wayback_handles_empty_and_valid_cdx_rows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from backend.collectors import wayback_collector

        monkeypatch.setattr(
            wayback_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(lambda req: httpx.Response(200, text="")),
        )
        empty_res = await collect_wayback("example.com")
        assert empty_res.status.status == "ok"
        assert empty_res.total_count == 0

        def valid_handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json=[
                    ["timestamp", "original", "statuscode", "mimetype"],
                    ["20260101000000", "https://example.com/", "200", "text/html"],
                ],
            )

        monkeypatch.setattr(
            wayback_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(valid_handler),
        )
        ok_res = await collect_wayback("example.com")
        assert ok_res.status.status == "ok"
        assert ok_res.total_count == 1
        assert ok_res.entries[0].original == "https://example.com/"

    @pytest.mark.asyncio
    async def test_surface_collector_audits_headers_cors_cookies_and_discovery(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )
        monkeypatch.setattr(
            surface_collector,
            "_inspect_tls_sync",
            lambda ips, domain, timeout: TLSCertInfo(
                available=True,
                protocol_version="TLSv1.3",
                issuer="DigiCert",
                subject="example.com",
                sans=["example.com"],
                expires_at="2027-01-01T00:00:00Z",
                days_remaining=180,
            ),
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/robots.txt":
                return httpx.Response(200, text="User-agent: *\nDisallow: /admin")
            if request.url.path == "/.well-known/security.txt":
                return httpx.Response(404, text="Not Found")
            return httpx.Response(
                200,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Server", "nginx/1.24.0"),
                    ("Access-Control-Allow-Origin", "https://untrusted.example"),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Set-Cookie", "sid=abc123; Path=/"),
                    ("Set-Cookie", "prefs=dark; HttpOnly; Secure; SameSite=Lax"),
                ],
                text="<html><head><title>Example App</title></head><body><script src='/_next/static/app.js'></script></body></html>",
            )

        monkeypatch.setattr(
            surface_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler),
        )
        res = await surface_collector.collect_surface("example.com")
        assert res.status.status == "ok"
        assert res.title == "Example App"
        assert res.cors_reflected_untrusted is True
        assert res.cors_acac == "true"
        assert len(res.cookies) == 2
        assert res.cookies[0].name == "sid"
        assert res.cookies[0].missing_httponly is True
        assert res.cookies[0].missing_secure is True
        assert res.cookies[0].missing_samesite is True
        assert res.discovery_files.robots_txt_status == 200
        assert "Disallow: /admin" in (res.discovery_files.robots_txt_preview or "")
        assert res.discovery_files.security_txt_status == 404
        assert "Nginx" in res.technologies
        assert "Next.js" in res.technologies

    @pytest.mark.asyncio
    async def test_dns_collector_parses_spf_dmarc_and_handles_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from backend.collectors import dns_collector

        def handler(request: httpx.Request) -> httpx.Response:
            qtype = request.url.params.get("type")
            qname = request.url.params.get("name")
            if qname == "_dmarc.example.com" and qtype == "TXT":
                return httpx.Response(200, json={"Answer": [{"type": 16, "data": '"v=DMARC1; p=reject;"'}]})
            if qtype == "A":
                return httpx.Response(200, json={"Answer": [{"type": 1, "data": "93.184.216.34"}]})
            if qtype == "TXT":
                return httpx.Response(200, json={"Answer": [{"type": 16, "data": '"v=spf1 -all"'}]})
            if qtype == "MX":
                raise httpx.ReadTimeout("timed out")
            return httpx.Response(200, json={"Answer": []})

        monkeypatch.setattr(
            dns_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler),
        )
        res = await collect_dns("example.com")
        assert res.status.status == "partial"
        assert res.records.a == ["93.184.216.34"]
        assert res.email_security.has_spf is True
        assert res.email_security.has_dmarc is True
        assert res.email_security.dmarc_policy == "reject"
        assert res.email_security.spoofing_risk == "low"

    def test_create_tls_context_enforces_verification_and_loads_ca_certs(self) -> None:
        import ssl

        ctx = surface_collector._create_tls_context()
        assert ctx.verify_mode == ssl.CERT_REQUIRED
        assert ctx.check_hostname is True
        assert ctx.cert_store_stats()["x509_ca"] > 0

    @pytest.mark.asyncio
    async def test_runner_rejects_ssrf_domain(self) -> None:
        with pytest.raises(SecurityValidationError):
            await runner.run_all_collectors("169.254.169.254")

    @pytest.mark.asyncio
    async def test_runner_cross_merges_github_subdomains(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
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

        async def fake_dns(domain: str) -> DNSResult:
            return DNSResult(status=CollectorStatus(name="dns", status="ok", duration_ms=5))

        async def fake_ip(ips: list[str]) -> IPIntelResult:
            return IPIntelResult(status=CollectorStatus(name="ip_intel", status="ok", duration_ms=5))

        async def fake_sub(domain: str) -> SubdomainResult:
            return SubdomainResult(
                status=CollectorStatus(name="subdomains", status="ok", duration_ms=5),
                total_count=2,
                subdomains=["api.example.com", "www.example.com"],
                sources={"crt.sh": "ok", "hackertarget": "ok"},
                subdomain_sources={
                    "api.example.com": ["crt.sh"],
                    "www.example.com": ["crt.sh", "hackertarget"],
                },
            )

        async def fake_rdap(domain: str) -> RDAPResult:
            return RDAPResult(status=CollectorStatus(name="rdap", status="ok", duration_ms=5))

        async def fake_wayback(domain: str) -> WaybackResult:
            return WaybackResult(status=CollectorStatus(name="wayback", status="ok", duration_ms=5))

        async def fake_surface(domain: str) -> SurfaceResult:
            return SurfaceResult(status=CollectorStatus(name="surface", status="ok", duration_ms=5))

        async def fake_github(domain: str) -> GitHubOSINTResult:
            return GitHubOSINTResult(
                status=CollectorStatus(name="github_osint", status="ok", duration_ms=5),
                extracted_subdomains=["api.example.com", "staging.example.com"],
            )

        monkeypatch.setattr(runner, "collect_dns", fake_dns)
        monkeypatch.setattr(runner, "collect_ip_intel", fake_ip)
        monkeypatch.setattr(runner, "collect_subdomains", fake_sub)
        monkeypatch.setattr(runner, "collect_rdap", fake_rdap)
        monkeypatch.setattr(runner, "collect_wayback", fake_wayback)
        monkeypatch.setattr(runner, "collect_surface", fake_surface)
        monkeypatch.setattr(runner, "collect_github_osint", fake_github)

        bundle = await runner.run_all_collectors("example.com")
        assert bundle.subdomains.subdomains == [
            "api.example.com",
            "staging.example.com",
            "www.example.com",
        ]
        assert bundle.subdomains.total_count == 3
        assert bundle.subdomains.subdomain_sources["api.example.com"] == ["crt.sh", "github"]
        assert bundle.subdomains.subdomain_sources["staging.example.com"] == ["github"]
        assert bundle.subdomains.sources["github"] == "ok"
