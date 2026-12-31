"""Tests for offline HTML/Markdown SSR Answer Capsule & JSON-LD analyzer."""

from __future__ import annotations

import json

from chatgpt_seo.answer_capsule import (
    analyze_html_capsule,
    analyze_markdown_capsule,
    parse_json_ld_blocks,
)

SAMPLE_SSR_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>RFC 9309 OpenAI Crawler Guide</title>
  <meta name="description" content="Complete technical guide to OAI-SearchBot, ChatGPT-User, and GPTBot.">
  <link rel="canonical" href="https://example.com/guides/openai-crawlers/">
  <style>body { font-family: sans-serif; }</style>
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Organization",
        "name": "Example Labs",
        "sameAs": [
          "https://github.com/example-labs",
          "https://www.wikidata.org/wiki/Q42"
        ]
      },
      {
        "@type": "TechArticle",
        "headline": "RFC 9309 OpenAI Crawler Guide",
        "datePublished": "2026-10-01",
        "dateModified": "2026-12-30",
        "author": {"@type": "Person", "name": "Lucas Vance"}
      },
      {
        "@type": "FAQPage",
        "mainEntity": [
          {"@type": "Question", "name": "Does OAI-SearchBot train models?"},
          {"@type": "Question", "name": "How do I allow ChatGPT Search?"}
        ]
      }
    ]
  }
  </script>
</head>
<body>
  <header><nav><a href="/">Home</a><a href="/pricing">Pricing</a></nav></header>
  <main>
    <h1>How OpenAI Crawlers Evaluate robots.txt Rules</h1>
    <p>
      OpenAI operates three distinct web crawlers governed by RFC 9309 robots.txt rules:
      OAI-SearchBot indexes public pages for ChatGPT Search citations, ChatGPT-User fetches
      live URLs triggered by user prompts, and GPTBot collects corpora for model training.
      Publishers can allow OAI-SearchBot while disallowing GPTBot in under ten lines.
    </p>
    <h2>Why Wildcard Blocks Hide Sites From Search</h2>
    <p>
      Under RFC 9309 Section 2.2.1, any crawler without an explicit user-agent block inherits
      the wildcard group. When a site blocks all bots globally without an explicit OAI-SearchBot
      allow rule, ChatGPT Search cannot crawl or cite the domain, even when sitemaps exist
      and pages return HTTP 200 status codes.
    </p>
    <p>
      Additional technical context confirms that static server-rendered HTML keeps main prose
      accessible without JavaScript execution, reducing crawler timeouts and ensuring accurate
      passage extraction across structured documentation, API references, and engineering guides.
    </p>
  </main>
  <footer><p>Copyright 2026 Example Labs. All rights reserved.</p></footer>
  <script>console.log("analytics noise that must not count as SSR text");</script>
</body>
</html>
"""


def test_analyze_html_extracts_capsule_strips_boilerplate_and_parses_json_ld() -> None:
    report = analyze_html_capsule(SAMPLE_SSR_HTML)
    assert report.source_format == "html"
    assert report.title == "RFC 9309 OpenAI Crawler Guide"
    assert report.lang == "en"
    assert report.canonical_url == "https://example.com/guides/openai-crawlers/"
    assert report.h1_headings == ("How OpenAI Crawlers Evaluate robots.txt Rules",)
    assert report.spa_shell_risk is False
    assert report.ssr_word_count >= 120

    # Lead Answer Capsule falls strictly in 40-60 word band
    assert report.lead_capsule is not None
    assert 40 <= report.lead_capsule.word_count <= 60
    assert report.lead_capsule.within_40_60_words is True
    assert report.lead_capsule.has_factual_signal is True
    assert "analytics noise" not in report.lead_capsule.capsule_text
    assert len(report.section_capsules) == 2

    # JSON-LD @graph extraction
    jld = report.json_ld
    assert jld.blocks_found == 1
    assert jld.parse_errors == ()
    assert set(jld.schema_types) >= {"Organization", "TechArticle", "FAQPage"}
    assert "https://github.com/example-labs" in jld.same_as_urls
    assert jld.date_published == ("2026-10-01",)
    assert jld.date_modified == ("2026-12-30",)
    assert jld.authors == ("Lucas Vance",)
    assert jld.faq_question_count == 2
    assert report.readiness_score == 100


def test_analyze_html_detects_empty_spa_shell() -> None:
    bundle_js = "var x = '" + ("a" * 5000) + "';"
    spa_html = (
        f"<!doctype html><html><head><title>App</title></head>"
        f"<body><div id=\"root\"></div><script>{bundle_js}</script></body></html>"
    )
    report = analyze_html_capsule(spa_html)
    assert report.spa_shell_risk is True
    assert report.ssr_word_count == 0
    assert report.lead_capsule is None
    assert report.readiness_score < 20


def test_parse_json_ld_handles_malformed_blocks_without_crashing() -> None:
    valid_block = json.dumps({"@type": "SoftwareApplication", "name": "Tool", "sameAs": "https://example.org"})
    summary = parse_json_ld_blocks(["{invalid json", valid_block])
    assert summary.blocks_found == 2
    assert len(summary.parse_errors) == 1
    assert "SoftwareApplication" in summary.schema_types
    assert summary.same_as_urls == ("https://example.org",)


def test_long_lead_paragraph_trims_cleanly_at_sentence_boundary() -> None:
    long_p = (
        "Answer Engine Optimization defines structured publishing practices for AI search retrieval. "
        "Static server-rendered HTML allows crawlers to inspect core definitions in under 50 milliseconds "
        "without running heavy client-side JavaScript bundles. "
        "A concise opening capsule summarizes the primary claim, scope, and baseline immediately "
        "below the page heading. "
        "This extra fourth sentence adds verbose narrative padding that pushes the paragraph beyond "
        "seventy-five words so the extractor must trim cleanly at a sentence boundary rather than mid-word. "
        "A fifth sentence adds even more editorial background commentary to guarantee the raw paragraph "
        "comfortably exceeds eighty-five words before sentence-level truncation runs."
    )
    html = f"<html><body><h1>AEO Guide</h1><p>{long_p}</p></body></html>"
    report = analyze_html_capsule(html)
    assert report.lead_capsule is not None
    assert 40 <= report.lead_capsule.word_count <= 68
    assert report.lead_capsule.capsule_text.endswith(".")


def test_analyze_markdown_capsule_parses_frontmatter_and_ignores_code_fences() -> None:
    md = """---
title: "Measuring AI Search Citations"
description: "Offline guide to answer capsules and structured entity attribution."
datePublished: 2026-12-01
dateModified: 2026-12-30
---

# Measuring AI Search Citations

AI search engines evaluate pages by combining crawler eligibility with passage-level clarity.
Providing a 40-to-60 word factual overview directly under the primary heading helps retrieval
pipelines extract clean definitions, key metrics, and canonical attribution links without
relying on JavaScript hydration or deeply nested navigation chrome.

```python
# Code block words must not inflate prose word counts
def ignored_helper_code():
    return "ignored " * 50
```

## Tracking Referrals in GA4

Boundary-anchored RE2 regular expressions match canonical AI hosts such as [ChatGPT](https://chatgpt.com/)
and Perplexity while preventing spoofed domains from polluting referral attribution dashboards.
Additional analysis notes explain how BigQuery SQL and Looker Studio standardize cross-engine traffic
across daily organic and referral reporting views for engineering and analytics teams.
Teams should also monitor server-side access logs for OAI-SearchBot and ChatGPT-User status codes
so crawl regressions, redirect loops, or accidental wildcard blocks are detected before citations drop.
"""
    report = analyze_markdown_capsule(md)
    assert report.source_format == "markdown"
    assert report.title == "Measuring AI Search Citations"
    assert report.meta_description is not None
    assert report.json_ld.date_published == ("2026-12-01",)
    assert report.json_ld.date_modified == ("2026-12-30",)
    assert report.lead_capsule is not None
    assert report.lead_capsule.within_40_60_words is True
    assert "ignored_helper_code" not in report.lead_capsule.capsule_text
    assert len(report.section_capsules) == 2
    assert report.readiness_score == 100
