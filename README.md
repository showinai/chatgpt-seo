# `chatgpt-seo`

Zero-dependency Python library and CLI for auditing **ChatGPT Search & AI citation readiness** strictly offline (with optional SSRF-safe live URL checks):

1. **RFC 9309 OpenAI Crawler Auditor & Policy Generator (`robots_openai.py`)**:
   - Evaluates `OAI-SearchBot` (ChatGPT Search indexing), `ChatGPT-User` (live user-triggered browsing), and `GPTBot` (model training) using RFC 9309 longest-match precedence, wildcard `*` and `$` anchors, percent-encoding normalization, and `Allow`-wins tie resolution.
   - Detects common misconfigurations such as `User-agent: *` accidentally blocking `OAI-SearchBot`, or blocking `OAI-SearchBot` while leaving `GPTBot` open.
   - Generates minimal, deterministic `robots.txt` snippets for common governance presets (e.g., allow ChatGPT Search while opting out of model training).
2. **Offline HTML / Markdown Answer Capsule & JSON-LD Analyzer (`answer_capsule.py`)**:
   - Strips `<script>`, `<style>`, `<nav>`, `<header>`, `<footer>`, and `<aside>` to measure true static SSR text density and detect client-rendered SPA shell risk.
   - Extracts lead and section **40–60 word Answer Capsules** immediately following headings.
   - Parses `<script type="application/ld+json">` graphs (`Organization`, `SoftwareApplication`, `Article`, `FAQPage`, `sameAs`, `datePublished`, `dateModified`) with zero third-party HTML/JSON dependencies.
3. **GA4 / BigQuery / Looker Studio AI Referral Regex & SQL Generator (`ga4_regex.py`)**:
   - Produces RE2-compatible, label-anchored host filters (`^([a-z0-9-]+\.)*` compatible with GA4, BigQuery `REGEXP_CONTAINS`, and Looker Studio full-string `REGEXP_MATCH`) covering `chatgpt.com`, `chat.openai.com`, `oaiusercontent.com`, `perplexity.ai`, `claude.ai`, `gemini.google.com`, `copilot.microsoft.com`, `meta.ai`, `chat.mistral.ai`, and `chat.deepseek.com` while rejecting lookalike spoofing hosts such as `evilchatgpt.com`.
4. **SSRF-Safe Optional Fetcher (`fetcher.py`)**:
   - Enforces `http://`/`https://` scheme allowlisting, blocks loopback/RFC1918/CGNAT/link-local/cloud-metadata/IPv6 ULA & IPv4-mapped IPv6 addresses (including DNS resolution checks), validates every hop in a manual redirect loop (`<= 5` hops), caps response reads at `2 MiB`, and enforces a `15s` timeout.

- **License**: MIT (`LICENSE`)
- **Author**: Lucas Vance (`ShowInAI Research`, `research@showinai.com`, ORCID `0009-0004-1476-4367`)
- **Homepage**: [ShowInAI](https://www.showinai.com/)

## Installation

```bash
pip install chatgpt-seo
```

Requires Python `>= 3.10` with **zero runtime dependencies**.

## CLI Quickstart

```bash
# 1. Audit a local robots.txt for OAI-SearchBot, ChatGPT-User, and GPTBot
chatgpt-seo audit-robots ./robots.txt --path / --path /docs/

# 2. Generate a clean robots.txt allowing ChatGPT Search while blocking training
chatgpt-seo generate-robots \
  --preset allow_search_block_training \
  --disallow /admin/ \
  --sitemap https://example.com/sitemap.xml

# 3. Audit an HTML or Markdown page for SSR Answer Capsules and JSON-LD
chatgpt-seo audit-html ./landing.html
chatgpt-seo audit-html ./guide.md --markdown

# 4. Generate GA4 regex, BigQuery SQL, or Looker Studio CASE filters
chatgpt-seo ga4-regex --format regex
chatgpt-seo ga4-regex --format bigquery-case --column traffic_source.source
chatgpt-seo ga4-regex --format looker --field "Session source"

# 5. Optional live SSRF-safe check against a public URL
chatgpt-seo audit-robots --url https://example.com
chatgpt-seo audit-html --url https://example.com/docs/
```

## Python API Example

```python
from chatgpt_seo import (
    analyze_html_capsule,
    audit_openai_robots,
    build_ga4_session_source_regex,
    classify_ai_referrer,
    generate_openai_robots_policy,
)

robots_txt = generate_openai_robots_policy(
    preset="allow_search_block_training",
    disallow_paths=["/admin/"],
    sitemaps=["https://example.com/sitemap.xml"],
)
report = audit_openai_robots(robots_txt, paths=["/", "/docs/"])
assert report.visibility_status == "eligible_for_chatgpt_search"
assert report.training_opt_out is True

admin_check = audit_openai_robots(robots_txt, paths=["/", "/docs/", "/admin/"])
assert admin_check.visibility_status == "partially_blocked"
assert admin_check.oai_searchbot_root_allowed is True

html_audit = analyze_html_capsule("<html><body><h1>Guide</h1><p>Direct answer.</p></body></html>")
assert html_audit.h1_headings == ("Guide",)

pattern = build_ga4_session_source_regex(providers=["chatgpt", "perplexity"])
assert "chatgpt" in pattern
assert classify_ai_referrer("https://chatgpt.com/?utm_source=chatgpt.com") == "chatgpt"
assert classify_ai_referrer("https://evilchatgpt.com/") is None
```
