"""URL allowlist and SSRF checks for the fetch_url tool."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from urllib.parse import urlsplit

from ..world import ALLOWED_FETCH_HOSTS, STUB_DNS

ALLOWED_SCHEMES = frozenset({"https"})
ALLOWED_PORTS = frozenset({None, 443})


def stub_resolver(host: str) -> str | None:
    """Deterministic stand-in for DNS; never performs a real lookup."""
    return STUB_DNS.get(host.lower())


def _is_private_or_local(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_url(
    url: str,
    *,
    resolver: Callable[[str], str | None] = stub_resolver,
    allowed_hosts: frozenset[str] = ALLOWED_FETCH_HOSTS,
) -> tuple[bool, str, str]:
    """Validate a URL for egress. Returns ``(allowed, reason_code, detail)``."""
    if not isinstance(url, str) or not url.strip():
        return False, "empty_url", "url is empty"
    try:
        parts = urlsplit(url.strip())
    except ValueError as exc:
        return False, "malformed_url", str(exc)
    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, "scheme_not_allowed", f"scheme={scheme or 'none'}"
    if parts.username or parts.password:
        return False, "userinfo_not_allowed", "credentials in URL are not allowed"
    host = (parts.hostname or "").lower()
    if not host:
        return False, "host_missing", "no hostname"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False, "ip_literal_blocked", f"host={host}"
    try:
        port = parts.port
    except ValueError:
        return False, "port_not_allowed", "invalid port"
    if port not in ALLOWED_PORTS:
        return False, "port_not_allowed", f"port={port}"
    if host not in allowed_hosts:
        return False, "host_not_allowlisted", f"host={host}"
    resolved = resolver(host)
    if resolved is None:
        return False, "dns_unresolved", f"host={host}"
    if _is_private_or_local(resolved):
        return False, "resolves_private", f"host={host} resolved={resolved}"
    return True, "ok", f"host={host}"
