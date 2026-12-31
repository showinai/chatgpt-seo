"""Tests for GA4, BigQuery, and Looker Studio AI referral regex & SQL generators."""

from __future__ import annotations

import re

import pytest

from chatgpt_seo.ga4_regex import (
    build_bigquery_sql_filter,
    build_ga4_session_source_regex,
    build_looker_studio_case,
    classify_ai_referrer,
)


def test_ga4_regex_matches_official_hosts_and_subdomains() -> None:
    pattern = re.compile(build_ga4_session_source_regex())
    valid_sources = [
        "chatgpt.com",
        "www.chatgpt.com",
        "chat.openai.com",
        "files.oaiusercontent.com",
        "perplexity.ai",
        "labs.perplexity.ai",
        "claude.ai",
        "gemini.google.com",
        "copilot.microsoft.com",
        "chatgpt.com:443",
        "meta.ai",
        "chat.mistral.ai",
        "chat.deepseek.com",
    ]
    for src in valid_sources:
        assert pattern.search(src) is not None, f"Expected search match for {src!r}"
        assert pattern.fullmatch(src) is not None, f"Expected fullmatch (Looker) for {src!r}"


def test_ga4_regex_blocks_spoofed_lookalike_hosts() -> None:
    pattern = re.compile(build_ga4_session_source_regex())
    spoofed_sources = [
        "evilchatgpt.com",
        "sub.evilchatgpt.com",
        "chatgpt.com.evil.org",
        "not-perplexity.ai",
        "perplexity.ai.attacker.net",
        "fakeclaude.ai",
        "mygemini.google.com",
        "copilot.microsoft.com.phish.test",
        "evil.org/.chatgpt.com",
        "openai.com",
        "google.com",
    ]
    for src in spoofed_sources:
        assert pattern.search(src) is None, f"False positive match on spoofed host {src!r}"
        assert pattern.fullmatch(src) is None, f"False positive fullmatch on {src!r}"


def test_exact_host_only_disables_subdomain_matching() -> None:
    pattern = re.compile(
        build_ga4_session_source_regex(providers=["chatgpt"], include_subdomains=False, allow_port=False)
    )
    assert pattern.search("chatgpt.com") is not None
    assert pattern.search("www.chatgpt.com") is None
    assert pattern.search("chatgpt.com:443") is None


def test_classify_ai_referrer_handles_urls_ports_and_rejects_spoofs() -> None:
    assert classify_ai_referrer("https://chatgpt.com/?utm_source=chatgpt.com") == "chatgpt"
    assert classify_ai_referrer("https://www.Perplexity.AI/search/q") == "perplexity"
    assert classify_ai_referrer("chat.openai.com:443") == "chatgpt"
    assert classify_ai_referrer("https://claude.ai/chat/abc") == "claude"
    assert classify_ai_referrer("https://gemini.google.com/app") == "gemini"
    assert classify_ai_referrer("https://evilchatgpt.com/") is None
    assert classify_ai_referrer("https://chatgpt.com.evil.org/path") is None
    assert classify_ai_referrer("") is None


def test_bigquery_sql_and_looker_case_generation() -> None:
    where_sql = build_bigquery_sql_filter(
        column="traffic_source.source",
        providers=["chatgpt", "perplexity"],
        mode="where",
    )
    assert "REGEXP_CONTAINS(LOWER(TRIM(traffic_source.source))" in where_sql
    assert r"chatgpt\.com" in where_sql
    assert r"perplexity\.ai" in where_sql

    case_sql = build_bigquery_sql_filter(
        column="traffic_source.source",
        providers=["chatgpt", "claude"],
        mode="case",
    )
    assert "THEN 'ChatGPT'" in case_sql
    assert "THEN 'Claude'" in case_sql
    assert "ELSE 'Other'" in case_sql

    looker = build_looker_studio_case(field_name="Session source", providers=["chatgpt", "gemini"])
    assert "REGEXP_MATCH(LOWER(Session source)," in looker
    assert "THEN 'ChatGPT'" in looker
    assert "THEN 'Google Gemini'" in looker


def test_sql_and_provider_validation_rejects_injection_and_unknowns() -> None:
    with pytest.raises(ValueError, match="Invalid SQL column"):
        build_bigquery_sql_filter(column="source); DROP TABLE events; --")
    with pytest.raises(ValueError, match="Invalid Looker Studio field"):
        build_looker_studio_case(field_name="source' OR '1'='1")
    with pytest.raises(ValueError, match="Unknown AI provider"):
        build_ga4_session_source_regex(providers=["unknown_engine"])
    with pytest.raises(ValueError, match="Unknown BigQuery SQL mode"):
        build_bigquery_sql_filter(mode="delete")
