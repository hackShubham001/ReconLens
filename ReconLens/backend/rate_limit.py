"""Per-IP sliding-window rate limiter for live ReconLens scans."""

from __future__ import annotations

import ipaddress
import math
import os
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from fastapi import Request


def _parse_ip(raw_ip: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not raw_ip:
        return None
    candidate = raw_ip.strip()
    if not candidate:
        return None
    # Strip IPv6 zone ID if present (e.g., fe80::1%eth0)
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


_TRUSTED_PROXY_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)

_TRUSTED_PROXY_V6 = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_trusted_proxy_ip(ip_str: str | None) -> bool:
    parsed = _parse_ip(ip_str)
    if parsed is None:
        return False
    if isinstance(parsed, ipaddress.IPv6Address):
        if parsed.ipv4_mapped is not None:
            return any(parsed.ipv4_mapped in net for net in _TRUSTED_PROXY_V4)
        return any(parsed in net for net in _TRUSTED_PROXY_V6)
    return any(parsed in net for net in _TRUSTED_PROXY_V4)


def get_client_ip(request: Request) -> str:
    """Resolve client IP from request, honoring X-Forwarded-For only from trusted proxies."""
    peer_host = request.client.host if request.client and request.client.host else None
    trust_proxy_env = os.getenv("RECON_TRUST_PROXY", "auto").strip().lower()

    should_trust_xff = False
    if trust_proxy_env in {"1", "true", "yes"}:
        should_trust_xff = True
    elif trust_proxy_env in {"0", "false", "no"}:
        should_trust_xff = False
    else:
        # "auto": trust forwarded headers only when the immediate peer is a local/private proxy
        should_trust_xff = _is_trusted_proxy_ip(peer_host)

    if should_trust_xff:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            parsed_xff = _parse_ip(first_hop)
            if parsed_xff is not None:
                return str(parsed_xff)

    parsed_peer = _parse_ip(peer_host)
    if parsed_peer is not None:
        return str(parsed_peer)
    return peer_host or "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter."""

    def __init__(
        self,
        max_requests: int = 10,
        window_seconds: int = 600,
        time_func: Callable[[], float] | None = None,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._time_func = time_func or time.monotonic
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def allow(self, key: str) -> tuple[bool, int]:
        """Attempt to consume 1 token for `key`.

        Returns (allowed, retry_after_seconds). When allowed is True,
        retry_after_seconds is 0.
        """
        now = self._time_func()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._prune(bucket, cutoff)

            if len(bucket) < self.max_requests:
                bucket.append(now)
                return True, 0

            oldest = bucket[0]
            retry_after = max(1, math.ceil(self.window_seconds - (now - oldest)))
            return False, retry_after

    def remaining(self, key: str) -> int:
        """Return remaining allowed requests in the current window without consuming one."""
        now = self._time_func()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                return self.max_requests
            self._prune(bucket, cutoff)
            if not bucket:
                del self._buckets[key]
                return self.max_requests
            return max(0, self.max_requests - len(bucket))

    def reset(self, key: str | None = None) -> None:
        """Clear rate-limit history for a single key or all keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
        return parsed if parsed > 0 else default
    except ValueError:
        return default


# Default: 10 live scans per 10 minutes (600 seconds) per client IP.
live_scan_limiter = SlidingWindowRateLimiter(
    max_requests=_env_int("RECON_RATE_LIMIT_MAX", 10),
    window_seconds=_env_int("RECON_RATE_LIMIT_WINDOW_SECONDS", 600),
)
