"""Unit and security tests for passive GitHub OSINT collector."""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest

from backend.collectors import github_collector
from backend.collectors.github_collector import (
    _extract_brand_label,
    _extract_subdomains_from_texts,
    _safe_github_url,
    collect_github_osint,
)

_REAL_ASYNC_CLIENT = httpx.AsyncClient


class _MockTransportClient:
    """Minimal httpx.AsyncClient wrapper backed by MockTransport."""

    def __init__(self, handler: Any, **kwargs: Any) -> None:
        self._client = _REAL_ASYNC_CLIENT(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
            headers=kwargs.get("headers"),
        )

    async def __aenter__(self) -> httpx.AsyncClient:
        return self._client

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self._client.aclose()


class TestHelpers:
    def test_brand_label_extraction(self) -> None:
        assert _extract_brand_label("example.com") == "example"
        assert _extract_brand_label("api.example.co.uk") == "example"
        assert _extract_brand_label("sub.corp.org") == "corp"

    def test_safe_github_url_blocks_xss_and_non_github_urls(self) -> None:
        assert _safe_github_url("https://github.com/org/repo") == "https://github.com/org/repo"
        assert _safe_github_url("https://gist.github.com/search?q=example") == "https://gist.github.com/search?q=example"
        assert _safe_github_url("javascript:alert(1)") is None
        assert _safe_github_url("http://github.com/org/repo") is None
        assert _safe_github_url("https://evil.example/github.com/org") is None
        assert _safe_github_url("https://user@github.com/org/repo") is None

    def test_subdomain_extraction_ignores_file_extensions(self) -> None:
        subs = _extract_subdomains_from_texts(
            [
                "Deploying api.example.com and staging-2.example.com",
                "configs/example.com.yml and deploy/dev.example.com/app.py",
                "notexample.com should not match",
            ],
            "example.com",
        )
        assert subs == ["api.example.com", "dev.example.com", "staging-2.example.com"]


class TestGitHubCollectorModes:
    @pytest.mark.asyncio
    async def test_zero_key_mode_skips_code_search_and_populates_dork_links(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        requested_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested_paths.append(request.url.path)
            assert "authorization" not in {k.lower() for k in request.headers}

            if request.url.path == "/search/repositories":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "full_name": "org/portal",
                                "html_url": "https://github.com/org/portal",
                                "description": "Portal connecting to api.example.com " + ("x" * 250),
                                "stargazers_count": 12,
                                "language": "Python",
                                "updated_at": "2026-12-10T00:00:00Z",
                            },
                            {
                                "full_name": "bad/xss",
                                "html_url": "javascript:alert(1)",
                                "description": "Should be filtered out",
                            },
                        ]
                    },
                )
            if request.url.path == "/search/issues":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "title": "Fix auth on staging.example.com",
                                "html_url": "https://github.com/org/portal/issues/5",
                                "state": "open",
                                "repository_url": "https://api.github.com/repos/org/portal",
                                "updated_at": "2026-12-11T00:00:00Z",
                            },
                            {
                                "title": "Update CI config",
                                "html_url": "https://github.com/org/portal/pull/6",
                                "state": "closed",
                                "repository_url": "https://api.github.com/repos/org/portal",
                                "pull_request": {"url": "https://api.github.com/repos/org/portal/pulls/6"},
                            },
                        ]
                    },
                )
            if request.url.path == "/search/users":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "login": "example-org",
                                "type": "Organization",
                                "html_url": "https://github.com/example-org",
                            }
                        ]
                    },
                )
            return httpx.Response(404)

        monkeypatch.setattr(
            github_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler, **kwargs),
        )

        res = await collect_github_osint("example.com")
        assert res.status.status == "ok"
        assert res.mode == "zero_key"
        assert res.token_configured is False
        assert "/search/code" not in requested_paths
        assert len(res.repositories) == 1
        assert res.repositories[0].full_name == "org/portal"
        assert len(res.repositories[0].description or "") == 200
        assert len(res.issues) == 2
        assert res.issues[0].repository_name == "org/portal"
        assert res.issues[0].is_pull_request is False
        assert res.issues[1].is_pull_request is True
        assert len(res.orgs) == 1
        assert res.orgs[0].login == "example-org"
        assert res.code_dorks == []
        assert len(res.dork_links) == 8
        assert res.extracted_subdomains == ["api.example.com", "staging.example.com"]
        assert any("zero-key" in n.lower() for n in res.notes)

    @pytest.mark.asyncio
    async def test_enhanced_token_mode_runs_code_dorks_metadata_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_tok = "ghp_TEST_SECRET_TOKEN_VALUE_999999"
        monkeypatch.setenv("GITHUB_TOKEN", secret_tok)

        sleep_calls: list[float] = []

        async def fake_sleep(delay: float) -> None:
            sleep_calls.append(delay)

        monkeypatch.setattr(github_collector.asyncio, "sleep", fake_sleep)

        seen_headers: list[str] = []
        requested_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requested_urls.append(str(request.url))
            seen_headers.append(request.headers.get("Authorization", ""))
            assert "text-match" not in request.headers.get("Accept", "").lower()

            if request.url.path in ("/search/repositories", "/search/issues", "/search/users"):
                return httpx.Response(200, json={"items": []})
            if request.url.path == "/search/code":
                q = request.url.params.get("q", "")
                if "path:.env" in q:
                    return httpx.Response(
                        200,
                        headers={"X-RateLimit-Remaining": "9"},
                        json={
                            "total_count": 2,
                            "items": [
                                {
                                    "path": "deploy/dev.example.com/.env",
                                    "html_url": "https://github.com/org/app/blob/sha1/.env",
                                    "sha": "sha1",
                                    "repository": {"full_name": "org/app"},
                                }
                            ],
                        },
                    )
                if "api_key" in q:
                    return httpx.Response(
                        200,
                        headers={"X-RateLimit-Remaining": "8"},
                        json={
                            "total_count": 1,
                            "items": [
                                {
                                    "path": "src/client.ts",
                                    "html_url": "https://github.com/org/app/blob/sha2/src/client.ts",
                                    "sha": "sha2",
                                    "repository": {"full_name": "org/app"},
                                }
                            ],
                        },
                    )
                return httpx.Response(
                    200,
                    headers={"X-RateLimit-Remaining": "5"},
                    json={"total_count": 0, "items": []},
                )
            return httpx.Response(404)

        monkeypatch.setattr(
            github_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler, **kwargs),
        )

        res = await collect_github_osint("example.com")
        assert res.status.status == "ok"
        assert res.mode == "enhanced_token"
        assert res.token_configured is True
        assert all(h == f"Bearer {secret_tok}" for h in seen_headers)
        assert len(sleep_calls) == 4  # 1.2s delay between 5 code dork requests
        assert all(d == 1.2 for d in sleep_calls)
        assert len(res.code_dorks) == 5
        dork_map = {d.category: d for d in res.code_dorks}
        assert dork_map["exposed_configs"].total_count == 2
        assert dork_map["exposed_configs"].matches[0].repo == "org/app"
        assert dork_map["potential_secrets"].total_count == 1
        assert "dev.example.com" in res.extracted_subdomains
        # Verify raw blobs / raw content endpoints were never requested
        assert not any("raw.githubusercontent" in u or "/git/blobs/" in u for u in requested_urls)
        assert secret_tok not in res.model_dump_json()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limit_status", [403, 429])
    async def test_graceful_rate_limit_handling_preserves_partial_results(
        self, monkeypatch: pytest.MonkeyPatch, limit_status: int
    ) -> None:
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_RATE_LIMIT_TEST_123")

        async def fake_sleep(delay: float) -> None:
            return None

        monkeypatch.setattr(github_collector.asyncio, "sleep", fake_sleep)

        code_call_num = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal code_call_num
            if request.url.path == "/search/repositories":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "full_name": "org/repo1",
                                "html_url": "https://github.com/org/repo1",
                            }
                        ]
                    },
                )
            if request.url.path in ("/search/issues", "/search/users"):
                return httpx.Response(200, json={"items": []})
            if request.url.path == "/search/code":
                code_call_num += 1
                if code_call_num == 1:
                    return httpx.Response(
                        200,
                        headers={"X-RateLimit-Remaining": "1"},
                        json={"total_count": 1, "items": []},
                    )
                return httpx.Response(
                    limit_status,
                    headers={"Retry-After": "60"},
                    json={"message": "API rate limit exceeded"},
                )
            return httpx.Response(404)

        monkeypatch.setattr(
            github_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(handler, **kwargs),
        )

        res = await collect_github_osint("example.com")
        assert res.rate_limited is True
        assert res.status.status == "partial"
        assert len(res.repositories) == 1
        assert len(res.code_dorks) == 1
        assert len(res.dork_links) == 8
        assert any("rate limit" in note.lower() for note in res.notes)

    @pytest.mark.asyncio
    async def test_token_never_leaks_in_errors_notes_or_logs(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        secret_tok = "ghp_TOP_SECRET_NEVER_LEAK_TOKEN_XYZ"
        monkeypatch.setenv("GITHUB_TOKEN", secret_tok)

        async def fake_sleep(delay: float) -> None:
            return None

        monkeypatch.setattr(github_collector.asyncio, "sleep", fake_sleep)

        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError(f"Connection failed using token {secret_tok}")

        monkeypatch.setattr(
            github_collector.httpx,
            "AsyncClient",
            lambda **kwargs: _MockTransportClient(failing_handler, **kwargs),
        )

        with caplog.at_level(logging.DEBUG):
            res = await collect_github_osint("example.com")

        assert res.status.status == "error"
        serialized = res.model_dump_json()
        assert secret_tok not in serialized
        assert secret_tok not in (res.status.error or "")
        assert all(secret_tok not in n for n in res.notes)
        assert secret_tok not in caplog.text
