"""Tests for RFC 9309 OpenAI crawler evaluation, diagnostics, and policy generation."""

from __future__ import annotations

import pytest

from chatgpt_seo.robots_openai import (
    VALID_PRESETS,
    audit_openai_robots,
    evaluate_path,
    generate_openai_robots_policy,
    parse_robots_txt,
)


def test_rfc9309_longest_match_and_allow_tie_breaker() -> None:
    robots = """
    User-agent: OAI-SearchBot
    Disallow: /docs/
    Allow: /docs/public/
    Disallow: /exact
    Allow: /exact
    """
    parsed = parse_robots_txt(robots)
    assert evaluate_path(parsed, "OAI-SearchBot", "/docs/private/a").allowed is False
    assert evaluate_path(parsed, "OAI-SearchBot", "/docs/public/guide").allowed is True
    # Equal byte-length tie: Allow wins over Disallow per RFC 9309
    assert evaluate_path(parsed, "OAI-SearchBot", "/exact").allowed is True


def test_rfc9309_wildcard_dollar_anchor_and_percent_encoding() -> None:
    robots = """
    User-agent: *
    Disallow: /*.pdf$
    Disallow: /~secret/
    Allow: /docs/guide.pdf?download=1
    """
    parsed = parse_robots_txt(robots)
    assert evaluate_path(parsed, "OAI-SearchBot", "/files/report.pdf").allowed is False
    assert evaluate_path(parsed, "OAI-SearchBot", "/files/report.pdf?v=2").allowed is True
    # %7E decodes to unreserved '~'
    assert evaluate_path(parsed, "OAI-SearchBot", "/%7esecret/notes").allowed is False
    assert evaluate_path(parsed, "OAI-SearchBot", "/%7Esecret/notes").allowed is False


def test_rfc9309_empty_disallow_allows_all_and_merges_duplicate_groups() -> None:
    robots = """
    User-agent: *
    Disallow: /

    User-agent: OAI-SearchBot
    Disallow:

    User-agent: oai-searchbot
    Disallow: /private/
    """
    audit = audit_openai_robots(robots, paths=["/", "/blog/", "/private/draft"])
    assert audit.oai_searchbot_root_allowed is True
    assert audit.visibility_status == "partially_blocked"
    decs = {(d.bot, d.path): d for d in audit.decisions}
    assert decs[("OAI-SearchBot", "/")].allowed is True
    assert decs[("OAI-SearchBot", "/blog/")].allowed is True
    assert decs[("OAI-SearchBot", "/private/draft")].allowed is False
    assert decs[("OAI-SearchBot", "/")].inherited_from_wildcard is False
    assert decs[("GPTBot", "/")].allowed is False
    assert decs[("GPTBot", "/")].inherited_from_wildcard is True


def test_wildcard_accidental_block_diagnoses_oai_searchbot() -> None:
    robots = """
    # Blanket block unintentionally hiding site from ChatGPT Search
    User-agent: *
    Disallow: /
    """
    audit = audit_openai_robots(robots)
    assert audit.visibility_status == "blocked_from_chatgpt_search"
    assert audit.oai_searchbot_root_allowed is False
    assert audit.training_opt_out is True
    codes = {d.code for d in audit.diagnostics}
    assert "WILDCARD_BLOCKS_OAI_SEARCHBOT" in codes
    assert "NO_SITEMAP_DECLARED" in codes


def test_inverted_policy_search_blocked_while_training_allowed() -> None:
    robots = """
    User-agent: OAI-SearchBot
    Disallow: /

    User-agent: GPTBot
    Allow: /

    Sitemap: https://example.com/sitemap.xml
    """
    audit = audit_openai_robots(robots)
    assert audit.oai_searchbot_root_allowed is False
    assert audit.gptbot_root_allowed is True
    assert audit.training_opt_out is False
    assert audit.sitemaps == ("https://example.com/sitemap.xml",)
    codes = {d.code for d in audit.diagnostics}
    assert "EXPLICIT_OAI_SEARCHBOT_BLOCKED" in codes
    assert "SEARCH_BLOCKED_WHILE_TRAINING_ALLOWED" in codes
    assert "NO_SITEMAP_DECLARED" not in codes


def test_user_fetch_blocked_while_search_allowed_warning() -> None:
    robots = """
    User-agent: OAI-SearchBot
    Allow: /

    User-agent: ChatGPT-User
    Disallow: /

    User-agent: GPTBot
    Disallow: /
    """
    audit = audit_openai_robots(robots)
    assert audit.oai_searchbot_root_allowed is True
    assert audit.chatgpt_user_root_allowed is False
    assert audit.gptbot_root_allowed is False
    codes = {d.code for d in audit.diagnostics}
    assert "USER_FETCH_BLOCKED_WHILE_SEARCH_ALLOWED" in codes


@pytest.mark.parametrize("preset", VALID_PRESETS)
def test_generate_openai_robots_policy_roundtrip(preset: str) -> None:
    text = generate_openai_robots_policy(
        preset=preset,
        disallow_paths=["/admin/"],
        sitemaps=["https://example.com/sitemap.xml"],
    )
    audit = audit_openai_robots(text, paths=["/", "/docs/", "/admin/"])
    assert audit.sitemaps == ("https://example.com/sitemap.xml",)

    if preset == "allow_search_block_training":
        assert audit.oai_searchbot_root_allowed is True
        assert audit.chatgpt_user_root_allowed is True
        assert audit.gptbot_root_allowed is False
        assert audit.training_opt_out is True
    elif preset == "allow_all_openai":
        assert audit.oai_searchbot_root_allowed is True
        assert audit.chatgpt_user_root_allowed is True
        assert audit.gptbot_root_allowed is True
    elif preset == "block_all_openai":
        assert audit.oai_searchbot_root_allowed is False
        assert audit.chatgpt_user_root_allowed is False
        assert audit.gptbot_root_allowed is False
    elif preset == "search_only":
        assert audit.oai_searchbot_root_allowed is True
        assert audit.chatgpt_user_root_allowed is False
        assert audit.gptbot_root_allowed is False


def test_generate_policy_rejects_unknown_preset() -> None:
    with pytest.raises(ValueError, match="Unknown preset"):
        generate_openai_robots_policy(preset="invalid_mode")


def test_utf8_bom_and_full_url_path_normalization() -> None:
    robots = "\ufeffUser-agent: OAI-SearchBot\r\nDisallow: /account\r\nAllow: /\r\n"
    audit = audit_openai_robots(robots, paths=["https://example.com/account?tab=billing", "docs/intro"])
    decs = {(d.bot, d.path): d.allowed for d in audit.decisions}
    assert decs[("OAI-SearchBot", "/account?tab=billing")] is False
    assert decs[("OAI-SearchBot", "/docs/intro")] is True


def test_rfc9309_percent_encoded_unreserved_tie_prefers_allow() -> None:
    robots = """
    User-agent: OAI-SearchBot
    Disallow: /%7Euser
    Allow: /~user
    """
    parsed = parse_robots_txt(robots)
    dec = evaluate_path(parsed, "OAI-SearchBot", "/~user")
    assert dec.allowed is True
    assert dec.matched_directive == "allow"
