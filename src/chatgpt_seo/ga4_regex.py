"""Deterministic GA4, BigQuery, and Looker Studio AI referral regex & SQL generators.

All generated patterns are RE2-compatible (required by Google Analytics 4, BigQuery
REGEXP_CONTAINS, and Looker Studio full-string REGEXP_MATCH) and strictly label-anchored
(`^([a-z0-9-]+\\.)*` + optional port + `$`) so spoofing lookalike hosts such as
`evilchatgpt.com`, `chatgpt.com.example.org`, or `evil.org/.chatgpt.com` never false-match.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Sequence

AI_REFERRAL_PROVIDERS: dict[str, tuple[str, ...]] = {
    "chatgpt": ("chatgpt.com", "chat.openai.com", "oaiusercontent.com"),
    "perplexity": ("perplexity.ai",),
    "claude": ("claude.ai",),
    "gemini": ("gemini.google.com", "bard.google.com"),
    "copilot": ("copilot.microsoft.com", "edgeservices.bing.com"),
    "meta_ai": ("meta.ai",),
    "mistral": ("chat.mistral.ai",),
    "deepseek": ("chat.deepseek.com",),
}

PROVIDER_DISPLAY_NAMES: dict[str, str] = {
    "chatgpt": "ChatGPT",
    "perplexity": "Perplexity",
    "claude": "Claude",
    "gemini": "Google Gemini",
    "copilot": "Microsoft Copilot",
    "meta_ai": "Meta AI",
    "mistral": "Mistral Le Chat",
    "deepseek": "DeepSeek",
}

_SAFE_SQL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_SAFE_LOOKER_FIELD_RE = re.compile(r"^[A-Za-z0-9 _./()-]{1,96}$")


def _resolve_providers(providers: Sequence[str] | None) -> list[str]:
    if providers is None:
        return list(AI_REFERRAL_PROVIDERS.keys())
    selected: list[str] = []
    for raw in providers:
        key = raw.strip().lower()
        if not key:
            continue
        if key not in AI_REFERRAL_PROVIDERS:
            valid = ", ".join(AI_REFERRAL_PROVIDERS.keys())
            raise ValueError(f"Unknown AI provider {raw!r}; expected subset of: {valid}")
        if key not in selected:
            selected.append(key)
    if not selected:
        raise ValueError("At least one AI provider must be selected.")
    return selected


def _hosts_to_re2_pattern(
    hosts: Sequence[str],
    *,
    include_subdomains: bool = True,
    allow_port: bool = True,
) -> str:
    escaped = [h.replace(".", r"\.") for h in hosts]
    inner = "|".join(escaped)
    prefix = r"^([a-z0-9-]+\.)*" if include_subdomains else "^"
    suffix = r"(:[0-9]+)?$" if allow_port else "$"
    return f"{prefix}({inner}){suffix}"


def build_ga4_session_source_regex(
    *,
    providers: Sequence[str] | None = None,
    include_subdomains: bool = True,
    allow_port: bool = True,
) -> str:
    """Build a boundary-anchored RE2 regex for GA4 `Session source` AI traffic filtering."""
    selected = _resolve_providers(providers)
    hosts: list[str] = []
    for p in selected:
        hosts.extend(AI_REFERRAL_PROVIDERS[p])
    return _hosts_to_re2_pattern(hosts, include_subdomains=include_subdomains, allow_port=allow_port)


def build_bigquery_sql_filter(
    *,
    column: str = "traffic_source.source",
    providers: Sequence[str] | None = None,
    mode: str = "where",
    include_subdomains: bool = True,
) -> str:
    """Generate a BigQuery Standard SQL WHERE predicate or CASE provider classifier."""
    if not _SAFE_SQL_IDENT_RE.match(column):
        raise ValueError(f"Invalid SQL column identifier: {column!r}")
    selected = _resolve_providers(providers)

    if mode == "where":
        pattern = build_ga4_session_source_regex(
            providers=selected,
            include_subdomains=include_subdomains,
            allow_port=True,
        )
        return f"REGEXP_CONTAINS(LOWER(TRIM({column})), r'{pattern}')"

    if mode == "case":
        lines = ["CASE"]
        for p in selected:
            pat = _hosts_to_re2_pattern(
                AI_REFERRAL_PROVIDERS[p],
                include_subdomains=include_subdomains,
                allow_port=True,
            )
            label = PROVIDER_DISPLAY_NAMES[p]
            lines.append(f"  WHEN REGEXP_CONTAINS(LOWER(TRIM({column})), r'{pat}') THEN '{label}'")
        lines.append("  ELSE 'Other'")
        lines.append("END")
        return "\n".join(lines)

    raise ValueError(f"Unknown BigQuery SQL mode {mode!r}; expected 'where' or 'case'.")


def build_looker_studio_case(
    *,
    field_name: str = "Session source",
    providers: Sequence[str] | None = None,
    include_subdomains: bool = True,
) -> str:
    """Generate a Looker Studio calculated-field CASE expression for AI search attribution."""
    if not _SAFE_LOOKER_FIELD_RE.match(field_name):
        raise ValueError(f"Invalid Looker Studio field name: {field_name!r}")
    selected = _resolve_providers(providers)
    lines = ["CASE"]
    for p in selected:
        pat = _hosts_to_re2_pattern(
            AI_REFERRAL_PROVIDERS[p],
            include_subdomains=include_subdomains,
            allow_port=True,
        )
        # Looker Studio single-quoted regex string requires doubling backslashes
        escaped_pat = pat.replace("\\", "\\\\")
        label = PROVIDER_DISPLAY_NAMES[p]
        lines.append(f"  WHEN REGEXP_MATCH(LOWER({field_name}), '{escaped_pat}') THEN '{label}'")
    lines.append("  ELSE 'Other'")
    lines.append("END")
    return "\n".join(lines)


def _extract_host(value: str) -> str:
    raw = value.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        return (parsed.hostname or "").rstrip(".")
    # Bare hostname or host:port or host/path
    candidate = raw.split("/", 1)[0].split("?", 1)[0]
    host = candidate.split(":", 1)[0]
    return host.rstrip(".")


def classify_ai_referrer(
    value: str,
    *,
    providers: Sequence[str] | None = None,
    include_subdomains: bool = True,
) -> str | None:
    """Classify a referrer URL or GA4 session source host into its canonical AI provider key."""
    host = _extract_host(value)
    if not host:
        return None
    selected = _resolve_providers(providers)
    for p in selected:
        pat = _hosts_to_re2_pattern(
            AI_REFERRAL_PROVIDERS[p],
            include_subdomains=include_subdomains,
            allow_port=False,
        )
        if re.search(pat, host) is not None:
            return p
    return None
