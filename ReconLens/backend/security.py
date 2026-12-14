"""Input validation and SSRF defense utilities for ReconLens."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from urllib.parse import urlsplit


class SecurityValidationError(ValueError):
    """Raised when a domain, hostname, IP, or URL fails security or SSRF validation."""


_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_FORBIDDEN_TLDS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "localdomain",
        "arpa",
    }
)

_BLOCKED_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud IMDS
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),  # TEST-NET-1 documentation
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2 documentation
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3 documentation
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("255.255.255.255/32"),
)

_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")

_BLOCKED_IPV6_NETWORKS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    _NAT64_WELL_KNOWN_NETWORK,  # NAT64 well-known prefix (RFC 6052)
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.ip_network("100::/64"),  # Discard-only
    ipaddress.ip_network("2001:2::/48"),  # Benchmarking
    ipaddress.ip_network("2001:db8::/32"),  # Documentation
    ipaddress.ip_network("fc00::/7"),  # Unique local addresses
    ipaddress.ip_network("fe80::/10"),  # Link-local
    ipaddress.ip_network("ff00::/8"),  # Multicast
)


def validate_domain(raw_domain: str) -> str:
    """Normalize and strictly validate a target domain name.

    Rejects URLs/schemes, ports, paths, userinfo, query/fragments, raw IPs,
    single-label hostnames, reserved internal TLDs, and malformed labels.
    """
    if not isinstance(raw_domain, str):
        raise SecurityValidationError("Domain must be a string.")

    domain = raw_domain.strip().lower()
    if not domain:
        raise SecurityValidationError("Domain must not be empty.")

    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in domain):
        raise SecurityValidationError("Domain must not contain whitespace or control characters.")

    for disallowed in ("://", ":", "/", "\\", "@", "?", "#", "[", "]"):
        if disallowed in domain:
            raise SecurityValidationError(f"Domain contains disallowed token '{disallowed}'.")

    if domain.endswith("."):
        domain = domain[:-1]

    if not domain:
        raise SecurityValidationError("Domain must not be empty.")

    # Reject raw IPv4/IPv6 literals before syntax checks.
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise SecurityValidationError("Raw IP addresses are not permitted.")

    if len(domain) > 253:
        raise SecurityValidationError("Domain exceeds maximum length of 253 characters.")

    labels = domain.split(".")
    if len(labels) < 2:
        raise SecurityValidationError("Single-label hostnames are not permitted.")

    for label in labels:
        if not label or len(label) > 63 or not _LABEL_RE.match(label):
            raise SecurityValidationError(f"Invalid domain label '{label}'.")

    tld = labels[-1]
    if domain == "localhost" or tld in _FORBIDDEN_TLDS:
        raise SecurityValidationError(f"Reserved or internal domain '{domain}' is not permitted.")

    valid_alpha_tld = tld.isascii() and tld.isalpha() and len(tld) >= 2
    valid_punycode_tld = tld.startswith("xn--") and len(tld) > 4
    if not (valid_alpha_tld or valid_punycode_tld):
        raise SecurityValidationError(f"Invalid top-level domain '{tld}'.")

    return domain


def _is_global_public_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check whether a parsed IPv4/IPv6 address object is strictly global and public."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id:
            return False
        if ip.ipv4_mapped is not None and not _is_global_public_ip_obj(ip.ipv4_mapped):
            return False
        if any(ip in net for net in _BLOCKED_IPV6_NETWORKS):
            return False
    else:
        if any(ip in net for net in _BLOCKED_IPV4_NETWORKS):
            return False

    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def is_global_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str parses as a strictly global, publicly routable IP."""
    if not isinstance(ip_str, str):
        return False

    cleaned = ip_str.strip()
    if not cleaned:
        return False

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    return _is_global_public_ip_obj(ip)


def _extract_nat64_embedded_ipv4(ip_str: str) -> str | None:
    """Extract embedded IPv4 from an unscoped RFC 6052 NAT64 (64:ff9b::/96) IPv6 address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return None
    if (
        isinstance(ip_obj, ipaddress.IPv6Address)
        and not ip_obj.scope_id
        and ip_obj in _NAT64_WELL_KNOWN_NETWORK
    ):
        return str(ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF))
    return None


def resolve_and_validate_host_sync(hostname: str) -> list[str]:
    """Synchronously resolve hostname and verify every returned IP is globally public."""
    clean_host = validate_domain(hostname)

    try:
        addr_info = socket.getaddrinfo(clean_host, None)
    except OSError as exc:
        raise SecurityValidationError(f"Failed to resolve host '{clean_host}': {exc}") from exc

    if not addr_info:
        raise SecurityValidationError(f"Host '{clean_host}' resolved to no IP addresses.")

    resolved_ips: list[str] = []
    nat64_fallback_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4] if len(entry) >= 5 else ()
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        embedded_v4 = _extract_nat64_embedded_ipv4(ip_str)
        if embedded_v4 is not None:
            if not is_global_public_ip(embedded_v4):
                raise SecurityValidationError(
                    f"Host '{clean_host}' resolved to non-public NAT64 IP '{ip_str}' ({embedded_v4})."
                )
            nat64_fallback_ips.append(embedded_v4)
            continue

        if not is_global_public_ip(ip_str):
            raise SecurityValidationError(
                f"Host '{clean_host}' resolved to non-public IP '{ip_str}'."
            )
        resolved_ips.append(ip_str)

    deduped = list(dict.fromkeys(resolved_ips if resolved_ips else nat64_fallback_ips))
    if not deduped:
        raise SecurityValidationError(f"Host '{clean_host}' resolved to no valid IP addresses.")

    return deduped


async def resolve_and_validate_host(hostname: str) -> list[str]:
    """Asynchronously resolve hostname and verify every returned IP is globally public."""
    return await asyncio.to_thread(resolve_and_validate_host_sync, hostname)


async def validate_redirect_url(url: str, allow_http: bool = True) -> str:
    """Validate an outbound or redirect target URL against SSRF rules."""
    if not isinstance(url, str):
        raise SecurityValidationError("Redirect URL must be a string.")

    cleaned = url.strip()
    if not cleaned:
        raise SecurityValidationError("Redirect URL must not be empty.")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise SecurityValidationError("Redirect URL contains control characters.")

    parsed = urlsplit(cleaned)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme.lower() not in allowed_schemes:
        raise SecurityValidationError(
            f"URL scheme '{parsed.scheme}' is not permitted (allowed: {', '.join(allowed_schemes)})."
        )

    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
    ):
        raise SecurityValidationError("URL userinfo or malformed authority is not permitted.")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise SecurityValidationError("URL contains an invalid port.") from exc

    hostname = parsed.hostname
    if not hostname:
        raise SecurityValidationError("URL must include a valid hostname.")

    validated_host = validate_domain(hostname)
    await resolve_and_validate_host(validated_host)
    return cleaned
