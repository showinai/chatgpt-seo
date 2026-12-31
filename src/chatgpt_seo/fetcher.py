"""SSRF-safe HTTP/HTTPS text fetcher for optional live URL audits.

Security invariants:
  - Strict http:// and https:// allowlist (blocks file://, ftp://, gopher://, etc.).
  - Rejects embedded credentials in URLs (defeats parser-differential SSRF).
  - Blocks loopback, RFC 1918 private, RFC 6598 CGNAT, link-local / cloud metadata,
    IPv6 ULA/link-local, multicast, unspecified, and IPv4-mapped/tunneled IPv6 addresses
    both on literal IP hostnames and on EVERY resolved DNS A/AAAA record.
  - Manual redirect loop capped at `max_redirects` (default 5) re-validating every hop.
  - Bounded streaming read capped at `max_bytes` (default 2 MiB) and 15s timeout.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DEFAULT_TIMEOUT_S = 15.0
DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_USER_AGENT = "chatgpt-seo/0.1.0 (+https://github.com/showinai/chatgpt-seo)"

# RFC 6598 CGNAT (shared address space) and RFC 1918 / link-local / metadata ranges
# constructed programmatically via integer network addresses.
_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
_BENCHMARK_NET = ipaddress.IPv4Network((0xC6120000, 15))
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

DnsResolverFn = Callable[[str, int], list[str]]
# Transport returns (status_code, headers_lower_dict, body_bytes)
TransportFn = Callable[[str, dict[str, str], float, int], tuple[int, dict[str, str], bytes]]


class FetchSecurityError(ValueError):
    """Raised when a URL or redirect hop violates SSRF or scheme safety rules."""


class ResponseTooLargeError(ValueError):
    """Raised when an HTTP response body exceeds `max_bytes`."""


@dataclass(frozen=True)
class FetchResult:
    url: str
    final_url: str
    status: int
    content_type: str
    text: str
    redirects_followed: int


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is non-global, private, loopback, CGNAT, metadata, or reserved."""
    cleaned = ip_str.strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_private_or_reserved_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None and is_private_or_reserved_ip(str(addr.sixtofour)):
            return True
        if addr.teredo is not None:
            server, client = addr.teredo
            if is_private_or_reserved_ip(str(server)) or is_private_or_reserved_ip(str(client)):
                return True

    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET or addr in _BENCHMARK_NET:
            return True

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or (not addr.is_global)
    )


def _default_dns_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str) and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def assert_public_url(
    raw_url: str,
    *,
    allow_private_hosts: bool = False,
    resolver: DnsResolverFn | None = None,
) -> urllib.parse.SplitResult:
    """Validate URL scheme, host syntax, and public IP resolution (fail-closed)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise FetchSecurityError("URL must be a non-empty string.")
    parsed = urllib.parse.urlsplit(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchSecurityError(f"Unsupported URL scheme {parsed.scheme!r}; only http/https allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise FetchSecurityError("Credentials embedded in URL are forbidden.")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise FetchSecurityError("URL must contain a valid hostname.")

    if allow_private_hosts:
        return parsed

    if hostname == "localhost" or any(hostname.endswith(sfx) for sfx in _LOCAL_SUFFIXES):
        raise FetchSecurityError(f"Blocked local/internal hostname: {hostname!r}")

    # Check if hostname is an IP literal
    try:
        ipaddress.ip_address(hostname.split("%", 1)[0])
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_private_or_reserved_ip(hostname):
            raise FetchSecurityError(f"Blocked non-public IP literal: {hostname!r}")
        return parsed

    port = parsed.port or (443 if scheme == "https" else 80)
    resolve_fn = resolver or _default_dns_resolver
    try:
        resolved_ips = resolve_fn(hostname, port)
    except OSError as exc:
        raise FetchSecurityError(f"DNS resolution failed for {hostname!r}: {exc}") from exc

    if not resolved_ips:
        raise FetchSecurityError(f"DNS returned no addresses for {hostname!r}")

    for ip in resolved_ips:
        if is_private_or_reserved_ip(ip):
            raise FetchSecurityError(f"DNS resolved {hostname!r} to non-public address {ip!r}")

    return parsed


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_bounded_stream(resp: Any, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    chunk_size = 65536
    while True:
        chunk = resp.read(min(chunk_size, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError(f"Response exceeded max_bytes limit ({max_bytes} bytes).")
        chunks.append(chunk)
    return b"".join(chunks)


def _default_transport(
    url: str, headers: dict[str, str], timeout_s: float, max_bytes: int
) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(_NoRedirectHandler)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200))
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = _read_bounded_stream(resp, max_bytes)
            return status, hdrs, body
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code)
            hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            body = (
                _read_bounded_stream(exc, max_bytes)
                if status not in (301, 302, 303, 307, 308)
                else b""
            )
            return status, hdrs, body
        finally:
            exc.close()


def fetch_text_safe(
    url: str,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    allow_private_hosts: bool = False,
    resolver: DnsResolverFn | None = None,
    transport: TransportFn | None = None,
    user_agent: str = DEFAULT_USER_AGENT,
) -> FetchResult:
    """Fetch a public HTTP/HTTPS text resource with SSRF, redirect, size, and timeout guards."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive.")
    if max_redirects < 0:
        raise ValueError("max_redirects must be non-negative.")

    current_url = url.strip()
    headers = {"User-Agent": user_agent, "Accept": "text/html,text/plain,*/*;q=0.8"}
    send = transport or _default_transport

    redirects = 0
    while True:
        assert_public_url(
            current_url,
            allow_private_hosts=allow_private_hosts,
            resolver=resolver,
        )
        status, resp_headers, raw_body = send(current_url, headers, timeout_s, max_bytes)
        if len(raw_body) > max_bytes:
            raise ResponseTooLargeError(f"Response exceeded max_bytes limit ({max_bytes} bytes).")

        if status in (301, 302, 303, 307, 308):
            location = resp_headers.get("location", "").strip()
            if not location:
                raise FetchSecurityError(f"HTTP {status} redirect missing Location header.")
            if redirects >= max_redirects:
                raise FetchSecurityError(f"Exceeded max_redirects limit ({max_redirects}).")
            current_url = urllib.parse.urljoin(current_url, location)
            redirects += 1
            continue

        content_type = resp_headers.get("content-type", "")
        text = raw_body.decode("utf-8", errors="replace")
        return FetchResult(
            url=url,
            final_url=current_url,
            status=status,
            content_type=content_type,
            text=text,
            redirects_followed=redirects,
        )
