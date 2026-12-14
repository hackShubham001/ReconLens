"""SSRF defense and domain/URL input validation tests."""

from __future__ import annotations

import socket

import pytest

from backend import security
from backend.security import (
    SecurityValidationError,
    is_global_public_ip,
    resolve_and_validate_host,
    resolve_and_validate_host_sync,
    validate_domain,
    validate_redirect_url,
)


class TestValidateDomain:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("example.com", "example.com"),
            ("  EXAMPLE.COM.  ", "example.com"),
            ("sub-1.example.co.uk", "sub-1.example.co.uk"),
            ("a.b.c.example.org", "a.b.c.example.org"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("example.xn--p1ai", "example.xn--p1ai"),
        ],
    )
    def test_valid_domains_normalized(self, raw: str, expected: str) -> None:
        assert validate_domain(raw) == expected

    @pytest.mark.parametrize(
        "bad_domain",
        [
            "",
            "   ",
            ".",
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "printer.local",
            "metadata.google.internal",
            "host.localdomain",
            "1.0.0.127.in-addr.arpa",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "0.0.0.0",
            "::1",
            "[::1]",
            "fe80::1",
            "https://example.com",
            "http://example.com",
            "https://127.0.0.1",
            "example.com:8080",
            "example.com/admin",
            "example.com\\admin",
            "user@example.com",
            "example.com?foo=bar",
            "example.com#frag",
            "singlelabel",
            "-leading.example.com",
            "trailing-.example.com",
            "double..dot.example.com",
            "under_score.example.com",
            "example.123",
            "example.c",
            "example.com\nX-Injected: 1",
            "a" * 64 + ".example.com",
            ".".join(["a" * 60] * 5) + ".com",
        ],
    )
    def test_rejects_ssrf_and_invalid_domains(self, bad_domain: str) -> None:
        with pytest.raises(SecurityValidationError):
            validate_domain(bad_domain)

    def test_rejects_non_string_domain(self) -> None:
        with pytest.raises(SecurityValidationError):
            validate_domain(None)  # type: ignore[arg-type]


class TestIsGlobalPublicIP:
    @pytest.mark.parametrize(
        "ip",
        [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "151.101.1.69",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
        ],
    )
    def test_accepts_global_public_ips(self, ip: str) -> None:
        assert is_global_public_ip(ip) is True

    @pytest.mark.parametrize(
        "ip",
        [
            "",
            "  ",
            "not-an-ip",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80::1%eth0",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "100::1",
            "64:ff9b::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
        ],
    )
    def test_rejects_non_public_ips(self, ip: str) -> None:
        assert is_global_public_ip(ip) is False


class TestResolveAndValidateHost:
    def test_sync_resolution_returns_deduplicated_public_ips(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def fake_getaddrinfo(host: str, port: object) -> list[tuple[object, ...]]:
            assert host == "example.com"
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("93.184.216.34", 0)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            ]

        monkeypatch.setattr(security.socket, "getaddrinfo", fake_getaddrinfo)
        ips = resolve_and_validate_host_sync("EXAMPLE.COM.")
        assert ips == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    @pytest.mark.parametrize(
        "resolved_ip",
        [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.5",
            "::1",
            "fe80::1",
        ],
    )
    def test_rejects_if_any_resolved_ip_is_non_public(
        self,
        monkeypatch: pytest.MonkeyPatch,
        resolved_ip: str,
    ) -> None:
        def fake_getaddrinfo(host: str, port: object) -> list[tuple[object, ...]]:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (resolved_ip, 0)),
            ]

        monkeypatch.setattr(security.socket, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(SecurityValidationError):
            resolve_and_validate_host_sync("rebind.example.com")

    def test_rejects_empty_or_failed_dns_resolution(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(security.socket, "getaddrinfo", lambda host, port: [])
        with pytest.raises(SecurityValidationError):
            resolve_and_validate_host_sync("empty.example.com")

        def fail_dns(host: str, port: object) -> list[tuple[object, ...]]:
            raise socket.gaierror("Name or service not known")

        monkeypatch.setattr(security.socket, "getaddrinfo", fail_dns)
        with pytest.raises(SecurityValidationError):
            resolve_and_validate_host_sync("missing.example.com")

    @pytest.mark.asyncio
    async def test_async_resolve_and_validate_host(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 0))],
        )
        assert await resolve_and_validate_host("one.one.one.one") == ["1.1.1.1"]

    def test_nat64_public_mixed_and_fallback_allowed_while_private_blocked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Mixed OS DNS64 + native public IPv4 -> prefers native public IPv4
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::6814:179a", 0, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.20.23.154", 0)),
            ],
        )
        assert resolve_and_validate_host_sync("example.com") == ["104.20.23.154"]

        # NAT64-only public IPv4 -> falls back to validated embedded IPv4
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::6814:179a", 0, 0, 0)),
            ],
        )
        assert resolve_and_validate_host_sync("example.com") == ["104.20.23.154"]

        # NAT64 embedding loopback/link-local/private IPv4 MUST remain blocked
        for bad_nat64 in ("64:ff9b::127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b::10.0.0.1"):
            monkeypatch.setattr(
                security.socket,
                "getaddrinfo",
                lambda host, port, ip=bad_nat64: [
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, 0, 0, 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.20.23.154", 0)),
                ],
            )
            with pytest.raises(SecurityValidationError):
                resolve_and_validate_host_sync("ssrf.example.com")


class TestValidateRedirectUrl:
    @pytest.mark.asyncio
    async def test_allows_safe_https_and_http_redirects(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )
        assert await validate_redirect_url("https://www.example.com/home") == "https://www.example.com/home"
        assert await validate_redirect_url("http://example.com/login", allow_http=True) == "http://example.com/login"

        with pytest.raises(SecurityValidationError):
            await validate_redirect_url("http://example.com/login", allow_http=False)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "gopher://example.com:70/1",
            "https://user:pass@example.com/",
            "https://example.com\\@127.0.0.1/",
            "http://127.0.0.1/admin",
            "http://localhost:8000/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "https://[::1]/",
            "https://printer.local/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://example.com:99999/",
            "https://example.com/\nLocation: evil",
        ],
    )
    async def test_blocks_ssrf_and_malformed_redirect_urls(
        self,
        monkeypatch: pytest.MonkeyPatch,
        bad_url: str,
    ) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
        )
        with pytest.raises(SecurityValidationError):
            await validate_redirect_url(bad_url)

    @pytest.mark.asyncio
    async def test_blocks_redirect_resolving_to_private_ip(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            security.socket,
            "getaddrinfo",
            lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))],
        )
        with pytest.raises(SecurityValidationError):
            await validate_redirect_url("https://redirect-target.example.com/metadata")
