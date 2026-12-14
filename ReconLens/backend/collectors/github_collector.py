"""Passive GitHub OSINT & public leak-surface metadata collector."""

from __future__ import annotations

import asyncio
import os
import re
import time
from typing import Any, Literal
from urllib.parse import quote, quote_plus, urlsplit

import httpx

from backend.collectors import (
    DEFAULT_TIMEOUT_SECONDS,
    USER_AGENT,
    elapsed_ms,
    format_exception_reason,
    is_timeout_exception,
)
from backend.models import (
    CollectorStatus,
    GitHubCodeMatch,
    GitHubDorkCategory,
    GitHubDorkLink,
    GitHubIssueItem,
    GitHubOSINTResult,
    GitHubOrgItem,
    GitHubRepoItem,
)
from backend.security import SecurityValidationError, validate_domain

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
CODE_SEARCH_DELAY_SECONDS = 1.2
MAX_DESCRIPTION_CHARS = 200

_ALLOWED_HTML_PREFIXES = ("https://github.com/", "https://gist.github.com/")
_SUBDOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

_SECOND_LEVEL_PUBLIC_PREFIXES = frozenset({"co", "com", "net", "org", "gov", "edu", "ac"})

_DORK_DEFINITIONS: tuple[
    tuple[str, str, Literal["High", "Medium", "Low", "Info"], str], ...
] = (
    (
        "exposed_configs",
        "Exposed Configs & Env Files",
        "High",
        '"{domain}" (path:.env OR path:config.yml OR path:settings.py OR path:docker-compose.yml)',
    ),
    (
        "potential_secrets",
        "Potential Secrets & Credentials",
        "High",
        '"{domain}" ("api_key" OR "secret_key" OR "client_secret" OR "Authorization: Bearer" OR "mongodb+srv://" OR "postgres://")',
    ),
    (
        "api_specs",
        "Exposed API Specs & Postman Collections",
        "Medium",
        '"{domain}" (path:swagger OR path:openapi OR path:postman_collection.json)',
    ),
    (
        "staging_endpoints",
        "Staging / Dev / Internal Endpoints",
        "Low",
        '"{domain}" ("staging." OR "dev." OR "internal." OR "admin.")',
    ),
    (
        "cicd_workflows",
        "CI/CD Workflow Files",
        "Info",
        '"{domain}" path:.github/workflows',
    ),
)


def _redact_token(text: str, token: str) -> str:
    """Ensure GITHUB_TOKEN never leaks in notes, errors, or diagnostic text."""
    if not text or not token:
        return text
    redacted = text.replace(token, "[REDACTED]")
    for encoded in (quote(token, safe=""), quote_plus(token)):
        if encoded and encoded != token:
            redacted = redacted.replace(encoded, "[REDACTED]")
    return redacted


def _safe_github_url(raw_url: Any) -> str | None:
    """Validate that a GitHub link uses an allowed https://github.com/ or gist.github.com/ prefix."""
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return None
    if not cleaned.startswith(_ALLOWED_HTML_PREFIXES):
        return None
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.netloc.lower() not in ("github.com", "gist.github.com")
    ):
        return None
    return cleaned


def _safe_api_repo_url(raw_url: Any) -> str | None:
    """Validate GitHub repository API or web URL safely."""
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        return None
    if not cleaned.startswith(("https://api.github.com/", "https://github.com/")):
        return None
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme.lower() != "https"
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.netloc.lower() not in ("api.github.com", "github.com")
    ):
        return None
    return cleaned


def _extract_repo_name_from_url(repository_url: str | None) -> str | None:
    """Extract 'owner/repo' from a GitHub repository API URL."""
    if not repository_url:
        return None
    parsed = urlsplit(repository_url)
    parts = [segment for segment in parsed.path.split("/") if segment]
    if len(parts) >= 3 and parts[0] == "repos":
        return f"{parts[1]}/{parts[2]}"
    if len(parts) >= 2:
        return f"{parts[-2]}/{parts[-1]}"
    return None


def _extract_brand_label(clean_domain: str) -> str:
    """Extract the root organization/brand label from a validated domain."""
    labels = clean_domain.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL_PUBLIC_PREFIXES:
        return labels[-3]
    if len(labels) >= 2:
        return labels[-2]
    return labels[0]


def _extract_subdomains_from_texts(texts: list[str], clean_domain: str) -> list[str]:
    """Scan metadata texts for valid *.<domain> hostnames without matching file extensions."""
    pattern = re.compile(
        rf"(?<![a-z0-9_.-])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+{re.escape(clean_domain)})(?![a-z0-9_.-])",
        re.IGNORECASE,
    )
    found: set[str] = set()
    for text in texts:
        if not text:
            continue
        for match in pattern.finditer(text):
            host = match.group(1).strip().lower().rstrip(".")
            if not host or len(host) > 253 or host == clean_domain:
                continue
            if not host.endswith(f".{clean_domain}"):
                continue
            labels = host.split(".")
            if all(label and len(label) <= 63 and _SUBDOMAIN_LABEL_RE.match(label) for label in labels):
                found.add(host)
    return sorted(found)


def _build_dork_links(clean_domain: str) -> list[GitHubDorkLink]:
    """Generate zero-rate-limit manual GitHub and Gist OSINT dork links."""
    quoted_domain = f'"{clean_domain}"'
    links: list[GitHubDorkLink] = []

    dork_link_labels = {
        "exposed_configs": "Configs & .env",
        "potential_secrets": "Secrets & Keys",
        "api_specs": "API Specs",
        "staging_endpoints": "Staging Hosts",
    }
    for category, default_label, _, template in _DORK_DEFINITIONS:
        if category not in dork_link_labels:
            continue
        query = template.format(domain=clean_domain)
        links.append(
            GitHubDorkLink(
                category=category,
                label=dork_link_labels[category] or default_label,
                search_type="code",
                url=f"https://github.com/search?q={quote_plus(query)}&type=code",
            )
        )

    links.extend(
        [
            GitHubDorkLink(
                category="commits",
                label="Commit History",
                search_type="commits",
                url=f"https://github.com/search?q={quote_plus(quoted_domain)}&type=commits",
            ),
            GitHubDorkLink(
                category="pull_requests",
                label="Pull Requests",
                search_type="pullrequests",
                url=f"https://github.com/search?q={quote_plus(quoted_domain)}&type=pullrequests",
            ),
            GitHubDorkLink(
                category="gists",
                label="Public Gists",
                search_type="gists",
                url=f"https://gist.github.com/search?q={quote_plus(quoted_domain)}",
            ),
            GitHubDorkLink(
                category="issues",
                label="Issues / Errors",
                search_type="issues",
                url=f"https://github.com/search?q={quote_plus(quoted_domain)}&type=issues",
            ),
        ]
    )
    return links


def _rate_limit_note(resp: httpx.Response, context: str) -> str:
    """Build a concise human-readable rate-limit notice from GitHub response headers."""
    retry_after = (resp.headers.get("Retry-After") or "").strip()
    if retry_after:
        return f"GitHub API rate limit reached during {context} (HTTP {resp.status_code}; retry after {retry_after}s)."
    return f"GitHub API rate limit reached during {context} (HTTP {resp.status_code}); manual dork links remain available."


def _is_rate_limited_response(resp: httpx.Response) -> bool:
    """Return True when a GitHub response indicates rate limiting or exhausted quota."""
    if resp.status_code in (403, 429):
        return True
    remaining = (resp.headers.get("X-RateLimit-Remaining") or "").strip()
    return remaining == "0"


async def _fetch_repositories(
    client: httpx.AsyncClient,
    clean_domain: str,
    token: str,
) -> tuple[list[GitHubRepoItem], bool, str | None, str | None, bool]:
    """Query public repositories mentioning the target domain."""
    try:
        resp = await client.get(
            f"{GITHUB_API_BASE}/search/repositories",
            params={"q": f'"{clean_domain}"', "sort": "updated", "order": "desc", "per_page": 15},
        )
        if resp.status_code in (403, 429):
            note = _rate_limit_note(resp, "repository search")
            return [], True, note, note, False
        if resp.status_code == 401:
            msg = "GitHub token rejected during repository search (HTTP 401)."
            return [], False, msg, msg, False
        if resp.status_code != 200:
            return [], False, None, f"Repository search returned HTTP {resp.status_code}", False

        payload = resp.json()
        if not isinstance(payload, dict):
            return [], False, None, "Malformed GitHub repository search JSON", False

        items: list[GitHubRepoItem] = []
        for raw in payload.get("items") or []:
            if not isinstance(raw, dict):
                continue
            full_name = str(raw.get("full_name") or "").strip()
            html_url = _safe_github_url(raw.get("html_url"))
            if not full_name or not html_url:
                continue
            raw_desc = raw.get("description")
            desc = str(raw_desc).strip()[:MAX_DESCRIPTION_CHARS] if isinstance(raw_desc, str) and raw_desc.strip() else None
            stars = raw.get("stargazers_count")
            lang = raw.get("language")
            updated_at = raw.get("updated_at")
            items.append(
                GitHubRepoItem(
                    full_name=full_name,
                    html_url=html_url,
                    description=desc,
                    stargazers_count=int(stars) if isinstance(stars, int) else 0,
                    language=str(lang).strip() if isinstance(lang, str) and lang.strip() else None,
                    updated_at=str(updated_at).strip() if isinstance(updated_at, str) and updated_at.strip() else None,
                )
            )
        rate_hit = _is_rate_limited_response(resp)
        note = "GitHub search rate limit remaining is 0 after repository search." if rate_hit else None
        return items, rate_hit, note, None, False
    except Exception as exc:
        reason = _redact_token(format_exception_reason(exc), token)
        return [], False, None, f"Repository search failed: {reason}", is_timeout_exception(exc)


async def _fetch_issues(
    client: httpx.AsyncClient,
    clean_domain: str,
    token: str,
) -> tuple[list[GitHubIssueItem], bool, str | None, str | None, bool]:
    """Query public issues and pull requests mentioning the target domain."""
    try:
        resp = await client.get(
            f"{GITHUB_API_BASE}/search/issues",
            params={"q": f'"{clean_domain}"', "sort": "updated", "order": "desc", "per_page": 15},
        )
        if resp.status_code in (403, 429):
            note = _rate_limit_note(resp, "issue search")
            return [], True, note, note, False
        if resp.status_code == 401:
            msg = "GitHub token rejected during issue search (HTTP 401)."
            return [], False, msg, msg, False
        if resp.status_code != 200:
            return [], False, None, f"Issue search returned HTTP {resp.status_code}", False

        payload = resp.json()
        if not isinstance(payload, dict):
            return [], False, None, "Malformed GitHub issue search JSON", False

        items: list[GitHubIssueItem] = []
        for raw in payload.get("items") or []:
            if not isinstance(raw, dict):
                continue
            title = str(raw.get("title") or "").strip()
            html_url = _safe_github_url(raw.get("html_url"))
            if not title or not html_url:
                continue
            repo_url = _safe_api_repo_url(raw.get("repository_url"))
            repo_name = _extract_repo_name_from_url(repo_url)
            state = str(raw.get("state") or "open").strip() or "open"
            updated_at = raw.get("updated_at")
            items.append(
                GitHubIssueItem(
                    title=title[:300],
                    html_url=html_url,
                    state=state,
                    repository_url=repo_url,
                    repository_name=repo_name,
                    is_pull_request="pull_request" in raw and raw.get("pull_request") is not None,
                    updated_at=str(updated_at).strip() if isinstance(updated_at, str) and updated_at.strip() else None,
                )
            )
        rate_hit = _is_rate_limited_response(resp)
        note = "GitHub search rate limit remaining is 0 after issue search." if rate_hit else None
        return items, rate_hit, note, None, False
    except Exception as exc:
        reason = _redact_token(format_exception_reason(exc), token)
        return [], False, None, f"Issue search failed: {reason}", is_timeout_exception(exc)


async def _fetch_orgs(
    client: httpx.AsyncClient,
    brand_label: str,
    token: str,
) -> tuple[list[GitHubOrgItem], bool, str | None, str | None, bool]:
    """Query GitHub users and organizations matching the domain root brand label."""
    try:
        resp = await client.get(
            f"{GITHUB_API_BASE}/search/users",
            params={"q": brand_label, "per_page": 5},
        )
        if resp.status_code in (403, 429):
            note = _rate_limit_note(resp, "organization/user search")
            return [], True, note, note, False
        if resp.status_code == 401:
            msg = "GitHub token rejected during user search (HTTP 401)."
            return [], False, msg, msg, False
        if resp.status_code != 200:
            return [], False, None, f"User search returned HTTP {resp.status_code}", False

        payload = resp.json()
        if not isinstance(payload, dict):
            return [], False, None, "Malformed GitHub user search JSON", False

        items: list[GitHubOrgItem] = []
        for raw in payload.get("items") or []:
            if not isinstance(raw, dict):
                continue
            login = str(raw.get("login") or "").strip()
            html_url = _safe_github_url(raw.get("html_url"))
            if not login or not html_url:
                continue
            user_type = str(raw.get("type") or "User").strip() or "User"
            items.append(
                GitHubOrgItem(
                    login=login,
                    type=user_type,
                    html_url=html_url,
                )
            )
        rate_hit = _is_rate_limited_response(resp)
        note = "GitHub search rate limit remaining is 0 after user search." if rate_hit else None
        return items, rate_hit, note, None, False
    except Exception as exc:
        reason = _redact_token(format_exception_reason(exc), token)
        return [], False, None, f"User search failed: {reason}", is_timeout_exception(exc)


async def _fetch_code_dorks(
    client: httpx.AsyncClient,
    clean_domain: str,
    token: str,
) -> tuple[list[GitHubDorkCategory], bool, list[str], int, int, list[str]]:
    """Run Mode B GitHub code search dorks sequentially using GITHUB_TOKEN metadata only."""
    categories: list[GitHubDorkCategory] = []
    notes: list[str] = []
    errors: list[str] = []
    ok_calls = 0
    timeout_calls = 0
    rate_limited = False

    for index, (category, label, severity, template) in enumerate(_DORK_DEFINITIONS):
        if index > 0:
            await asyncio.sleep(CODE_SEARCH_DELAY_SECONDS)

        query = template.format(domain=clean_domain)
        try:
            resp = await client.get(
                f"{GITHUB_API_BASE}/search/code",
                params={"q": query, "per_page": 5},
            )
        except Exception as exc:
            reason = _redact_token(format_exception_reason(exc), token)
            errors.append(f"code_dork[{category}]: {reason}")
            if is_timeout_exception(exc):
                timeout_calls += 1
            continue

        if resp.status_code in (403, 429):
            rate_limited = True
            note = _rate_limit_note(resp, f"code search ({category})")
            notes.append(note)
            errors.append(note)
            break

        if resp.status_code == 401:
            msg = "GITHUB_TOKEN rejected by GitHub code search API (HTTP 401)."
            notes.append(msg)
            errors.append(msg)
            break

        if resp.status_code != 200:
            errors.append(f"code_dork[{category}]: HTTP {resp.status_code}")
            continue

        try:
            payload = resp.json()
        except Exception as exc:
            errors.append(f"code_dork[{category}]: malformed JSON ({_redact_token(format_exception_reason(exc), token)})")
            continue

        if not isinstance(payload, dict):
            errors.append(f"code_dork[{category}]: unexpected JSON payload")
            continue

        ok_calls += 1
        total_count = payload.get("total_count")
        parsed_total = int(total_count) if isinstance(total_count, int) and total_count >= 0 else 0

        matches: list[GitHubCodeMatch] = []
        for raw in (payload.get("items") or [])[:5]:
            if not isinstance(raw, dict):
                continue
            repo_obj = raw.get("repository")
            repo_name = (
                str(repo_obj.get("full_name") or "").strip()
                if isinstance(repo_obj, dict)
                else ""
            )
            path = str(raw.get("path") or "").strip()
            html_url = _safe_github_url(raw.get("html_url"))
            sha = str(raw.get("sha") or "").strip()
            if not repo_name or not path or not html_url or not sha:
                continue
            matches.append(
                GitHubCodeMatch(
                    repo=repo_name,
                    path=path,
                    html_url=html_url,
                    sha=sha,
                )
            )

        categories.append(
            GitHubDorkCategory(
                category=category,
                label=label,
                severity=severity,
                total_count=parsed_total,
                matches=matches,
            )
        )

        if _is_rate_limited_response(resp) and index < len(_DORK_DEFINITIONS) - 1:
            rate_limited = True
            note = (
                f"GitHub API rate limit exhausted (X-RateLimit-Remaining: 0) after code search '{category}'; "
                "stopped remaining code dorks gracefully."
            )
            notes.append(note)
            break

    return categories, rate_limited, notes, ok_calls, timeout_calls, errors


async def collect_github_osint(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> GitHubOSINTResult:
    """Passively collect GitHub repository, issue, org, and metadata-only code dork OSINT."""
    start = time.perf_counter()
    token = (os.getenv("GITHUB_TOKEN") or "").strip()
    token_configured = bool(token)
    mode: Literal["zero_key", "enhanced_token"] = "enhanced_token" if token_configured else "zero_key"

    try:
        clean_domain = validate_domain(domain)
    except SecurityValidationError as exc:
        return GitHubOSINTResult(
            status=CollectorStatus(
                name="github_osint",
                status="error",
                duration_ms=elapsed_ms(start),
                error=_redact_token(str(exc), token),
            ),
            mode=mode,
            token_configured=token_configured,
        )

    dork_links = _build_dork_links(clean_domain)
    brand_label = _extract_brand_label(clean_domain)

    headers: dict[str, str] = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": USER_AGENT,
    }
    if token_configured:
        headers["Authorization"] = f"Bearer {token}"

    notes: list[str] = []
    if not token_configured:
        notes.append(
            "Zero-key basic mode active: set optional free read-only GITHUB_TOKEN to unlock live code dork counts."
        )

    repositories: list[GitHubRepoItem] = []
    issues: list[GitHubIssueItem] = []
    orgs: list[GitHubOrgItem] = []
    code_dorks: list[GitHubDorkCategory] = []
    rate_limited = False
    errors: list[str] = []
    ok_calls = 0
    timeout_calls = 0
    total_calls = 3

    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            headers=headers,
        ) as client:
            mode_a_outcomes = await asyncio.gather(
                _fetch_repositories(client, clean_domain, token),
                _fetch_issues(client, clean_domain, token),
                _fetch_orgs(client, brand_label, token),
                return_exceptions=True,
            )

            repos_out, issues_out, orgs_out = mode_a_outcomes

            if isinstance(repos_out, BaseException):
                reason = _redact_token(format_exception_reason(repos_out), token)
                errors.append(f"repositories: {reason}")
                if is_timeout_exception(repos_out):
                    timeout_calls += 1
            else:
                repositories, rl, rl_note, err, timed_out = repos_out
                if rl:
                    rate_limited = True
                if rl_note:
                    notes.append(rl_note)
                if err:
                    errors.append(err)
                    if timed_out:
                        timeout_calls += 1
                else:
                    ok_calls += 1

            if isinstance(issues_out, BaseException):
                reason = _redact_token(format_exception_reason(issues_out), token)
                errors.append(f"issues: {reason}")
                if is_timeout_exception(issues_out):
                    timeout_calls += 1
            else:
                issues, rl, rl_note, err, timed_out = issues_out
                if rl:
                    rate_limited = True
                if rl_note:
                    notes.append(rl_note)
                if err:
                    errors.append(err)
                    if timed_out:
                        timeout_calls += 1
                else:
                    ok_calls += 1

            if isinstance(orgs_out, BaseException):
                reason = _redact_token(format_exception_reason(orgs_out), token)
                errors.append(f"orgs: {reason}")
                if is_timeout_exception(orgs_out):
                    timeout_calls += 1
            else:
                orgs, rl, rl_note, err, timed_out = orgs_out
                if rl:
                    rate_limited = True
                if rl_note:
                    notes.append(rl_note)
                if err:
                    errors.append(err)
                    if timed_out:
                        timeout_calls += 1
                else:
                    ok_calls += 1

            if token_configured and not rate_limited:
                total_calls += len(_DORK_DEFINITIONS)
                (
                    code_dorks,
                    dork_rl,
                    dork_notes,
                    dork_ok,
                    dork_timeouts,
                    dork_errors,
                ) = await _fetch_code_dorks(client, clean_domain, token)
                if dork_rl:
                    rate_limited = True
                notes.extend(dork_notes)
                ok_calls += dork_ok
                timeout_calls += dork_timeouts
                errors.extend(dork_errors)
            elif token_configured and rate_limited:
                notes.append("Skipped live code dork queries because GitHub rate limit was reached.")

    except Exception as exc:
        reason = _redact_token(format_exception_reason(exc), token)
        return GitHubOSINTResult(
            status=CollectorStatus(
                name="github_osint",
                status="timeout" if is_timeout_exception(exc) else "error",
                duration_ms=elapsed_ms(start),
                error=reason,
            ),
            mode=mode,
            token_configured=token_configured,
            rate_limited=rate_limited,
            notes=[_redact_token(n, token) for n in dict.fromkeys(notes)],
            dork_links=dork_links,
        )

    texts_to_scan: list[str] = []
    for repo in repositories:
        if repo.description:
            texts_to_scan.append(repo.description)
    for issue in issues:
        texts_to_scan.append(issue.title)
    for category in code_dorks:
        for match in category.matches:
            texts_to_scan.append(match.path)

    extracted_subdomains = _extract_subdomains_from_texts(texts_to_scan, clean_domain)
    clean_notes = [_redact_token(n, token) for n in dict.fromkeys(notes) if n.strip()]
    clean_errors = [_redact_token(e, token) for e in dict.fromkeys(errors) if e.strip()]

    if ok_calls == total_calls and not clean_errors and not rate_limited:
        status_val: Literal["ok", "partial", "error", "timeout"] = "ok"
        error_msg: str | None = None
    elif ok_calls > 0:
        status_val = "partial"
        error_msg = "; ".join(clean_errors[:4]) if clean_errors else None
    elif timeout_calls > 0 and timeout_calls >= len(clean_errors):
        status_val = "timeout"
        error_msg = "; ".join(clean_errors[:4]) if clean_errors else "GitHub API requests timed out"
    else:
        status_val = "error"
        error_msg = "; ".join(clean_errors[:4]) if clean_errors else "GitHub API requests failed"

    return GitHubOSINTResult(
        status=CollectorStatus(
            name="github_osint",
            status=status_val,
            duration_ms=elapsed_ms(start),
            error=_redact_token(error_msg, token) if error_msg else None,
        ),
        mode=mode,
        token_configured=token_configured,
        rate_limited=rate_limited,
        notes=clean_notes,
        repositories=repositories,
        issues=issues,
        orgs=orgs,
        code_dorks=code_dorks,
        dork_links=dork_links,
        extracted_subdomains=extracted_subdomains,
    )
