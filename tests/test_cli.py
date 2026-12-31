"""CLI integration tests for chatgpt-seo."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from chatgpt_seo import __version__, cli
from chatgpt_seo.cli import main
from chatgpt_seo.fetcher import FetchResult


def test_cli_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out

    rc = main([])
    assert rc == 0
    assert "audit-robots" in capsys.readouterr().out


def test_cli_generate_and_audit_robots_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_gen = main(
        [
            "generate-robots",
            "--preset",
            "allow_search_block_training",
            "--disallow",
            "/admin/",
            "--sitemap",
            "https://example.com/sitemap.xml",
        ]
    )
    assert rc_gen == 0
    generated = capsys.readouterr().out
    robots_file = tmp_path / "robots.txt"
    robots_file.write_text(generated, encoding="utf-8")

    rc_audit = main(["audit-robots", str(robots_file), "--path", "/", "--path", "/admin/"])
    assert rc_audit == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["visibility_status"] == "partially_blocked"
    assert payload["oai_searchbot_root_allowed"] is True
    assert payload["training_opt_out"] is True

    # Blocked robots.txt exits with status code 1
    blocked_file = tmp_path / "blocked.txt"
    blocked_file.write_text("User-agent: *\nDisallow: /\n", encoding="utf-8")
    rc_blocked = main(["audit-robots", str(blocked_file)])
    assert rc_blocked == 1
    b_payload = json.loads(capsys.readouterr().out)
    assert b_payload["visibility_status"] == "blocked_from_chatgpt_search"


def test_cli_audit_html_and_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    md_file = tmp_path / "guide.md"
    md_file.write_text(
        "---\ntitle: Guide\ndescription: Short summary\n---\n\n# Guide\n\n"
        + " ".join(["factual"] * 45)
        + " 2026.\n",
        encoding="utf-8",
    )
    rc = main(["audit-html", str(md_file)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["source_format"] == "markdown"
    assert out["lead_capsule"]["within_40_60_words"] is True


def test_cli_ga4_regex_all_formats(capsys: pytest.CaptureFixture[str]) -> None:
    for fmt, needle in (
        ("regex", r"chatgpt\.com"),
        ("bigquery-where", "REGEXP_CONTAINS"),
        ("bigquery-case", "THEN 'ChatGPT'"),
        ("looker", "REGEXP_MATCH"),
    ):
        rc = main(["ga4-regex", "--providers", "chatgpt,perplexity", "--format", fmt])
        assert rc == 0
        out = capsys.readouterr().out
        assert needle in out


def test_cli_url_mode_blocks_file_scheme(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["audit-robots", "--url", "file:///etc/passwd"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Unsupported URL scheme" in err


@pytest.mark.parametrize("bad_status", [401, 403, 429, 500, 502, 503])
def test_cli_audit_robots_url_fails_closed_on_waf_and_5xx(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_status: int,
) -> None:
    monkeypatch.setattr(
        cli,
        "fetch_text_safe",
        lambda url, **kw: FetchResult(url, url, bad_status, "text/html", "Blocked", 0),
    )
    rc = main(["audit-robots", "--url", "https://example.com"])
    assert rc == 2
    assert f"HTTP {bad_status}" in capsys.readouterr().err


def test_cli_audit_robots_url_treats_404_as_absent_and_audit_html_fails_on_404(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        cli,
        "fetch_text_safe",
        lambda url, **kw: FetchResult(url, url, 404, "text/plain", "Not Found", 0),
    )
    rc_rob = main(["audit-robots", "--url", "https://example.com"])
    assert rc_rob == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["visibility_status"] == "eligible_for_chatgpt_search"

    rc_html = main(["audit-html", "--url", "https://example.com/missing"])
    assert rc_html == 2
    assert "HTTP 404" in capsys.readouterr().err
