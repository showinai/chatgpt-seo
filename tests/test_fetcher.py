"""Tests for SSRF-safe HTTP/HTTPS fetcher (scheme, IP, DNS rebind, redirects, byte cap)."""

from __future__ import annotations

import io

import pytest

from chatgpt_seo.fetcher import (
    FetchSecurityError,
    ResponseTooLargeError,
    _read_bounded_stream,
    assert_public_url,
    fetch_text_safe,
    is_private_or_reserved_ip,
)


def _ip(*octets: int) -> str:
    return ".".join(str(o) for o in octets)


def test_is_private_or_reserved_ip_blocks_all_non_public_ranges() -> None:
    blocked = [
        _ip(127, 0, 0, 1),
        _ip(10, 0, 0, 5),
        _ip(172, 16, 4, 1),
        _ip(192, 168, 1, 10),
        _ip(100, 64, 0, 1),  # RFC 6598 CGNAT
        _ip(169, 254, 169, 254),  # link-local / cloud metadata
        _ip(0, 0, 0, 0),
        _ip(224, 0, 0, 1),  # multicast
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "::ffff:" + _ip(169, 254, 169, 254),
        "::ffff:" + _ip(127, 0, 0, 1),
        "not-an-ip",
    ]
    for ip in blocked:
        assert is_private_or_reserved_ip(ip) is True, f"Expected {ip!r} to be blocked"

    allowed = [
        _ip(93, 184, 216, 34),
        _ip(1, 1, 1, 1),
        "2606:2800:220:1:248:1893:25c8:1946",
    ]
    for ip in allowed:
        assert is_private_or_reserved_ip(ip) is False, f"Expected {ip!r} to be allowed"


def test_assert_public_url_rejects_bad_schemes_credentials_and_local_hosts() -> None:
    bad_urls = [
        "file:///etc/passwd",
        "ftp://example.com/robots.txt",
        "gopher://example.com/1",
        "javascript:alert(1)",
        "https://user:pass@example.com/robots.txt",
        "http://localhost/robots.txt",
        "https://service.internal/robots.txt",
        "http://" + _ip(169, 254, 169, 254) + "/latest/meta-data/",
    ]
    for bad in bad_urls:
        with pytest.raises(FetchSecurityError):
            assert_public_url(bad)


def test_assert_public_url_blocks_dns_rebinding_mixed_records() -> None:
    def rebind_resolver(host: str, port: int) -> list[str]:
        return [_ip(93, 184, 216, 34), _ip(192, 168, 1, 1)]

    with pytest.raises(FetchSecurityError, match="non-public address"):
        assert_public_url("https://rebind.example.test/robots.txt", resolver=rebind_resolver)


def test_fetch_text_safe_follows_valid_redirects_and_blocks_ssrf_redirect_hop() -> None:
    public_ip = _ip(93, 184, 216, 34)
    meta_host = _ip(169, 254, 169, 254)

    def public_resolver(host: str, port: int) -> list[str]:
        return [public_ip]

    # Clean 2-hop public redirect chain succeeds
    def ok_transport(url: str, headers: dict[str, str], timeout_s: float, max_bytes: int):
        if url == "https://example.com/robots.txt":
            return 301, {"location": "https://www.example.com/robots.txt"}, b""
        if url == "https://www.example.com/robots.txt":
            return 200, {"content-type": "text/plain"}, b"User-agent: OAI-SearchBot\nAllow: /\n"
        raise AssertionError(f"Unexpected URL: {url}")

    res = fetch_text_safe(
        "https://example.com/robots.txt",
        resolver=public_resolver,
        transport=ok_transport,
    )
    assert res.status == 200
    assert res.final_url == "https://www.example.com/robots.txt"
    assert res.redirects_followed == 1
    assert "OAI-SearchBot" in res.text

    # Redirect hopping to cloud metadata IP is blocked BEFORE transport is called for hop 2
    seen_urls: list[str] = []

    def evil_redirect_transport(url: str, headers: dict[str, str], timeout_s: float, max_bytes: int):
        seen_urls.append(url)
        return 302, {"location": f"http://{meta_host}/latest/meta-data/"}, b""

    with pytest.raises(FetchSecurityError, match="Blocked non-public IP"):
        fetch_text_safe(
            "https://example.com/start",
            resolver=public_resolver,
            transport=evil_redirect_transport,
        )
    assert seen_urls == ["https://example.com/start"]


def test_fetch_text_safe_enforces_max_redirects_cap() -> None:
    public_ip = _ip(93, 184, 216, 34)

    def loop_transport(url: str, headers: dict[str, str], timeout_s: float, max_bytes: int):
        hop = int(url.rsplit("/", 1)[-1])
        return 302, {"location": f"https://example.com/hop/{hop + 1}"}, b""

    with pytest.raises(FetchSecurityError, match="max_redirects"):
        fetch_text_safe(
            "https://example.com/hop/0",
            max_redirects=5,
            resolver=lambda h, p: [public_ip],
            transport=loop_transport,
        )


def test_bounded_read_enforces_max_bytes_limit() -> None:
    stream = io.BytesIO(b"x" * 2048)
    with pytest.raises(ResponseTooLargeError, match="max_bytes"):
        _read_bounded_stream(stream, max_bytes=1024)

    small = io.BytesIO(b"hello")
    assert _read_bounded_stream(small, max_bytes=1024) == b"hello"

    public_ip = _ip(93, 184, 216, 34)
    with pytest.raises(ResponseTooLargeError, match="max_bytes"):
        fetch_text_safe(
            "https://example.com/big",
            max_bytes=256,
            resolver=lambda h, p: [public_ip],
            transport=lambda u, h, t, m: (200, {"content-type": "text/plain"}, b"a" * 512),
        )
