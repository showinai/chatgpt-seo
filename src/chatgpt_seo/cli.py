"""Command-line interface for chatgpt-seo."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path

from . import __version__
from .answer_capsule import analyze_html_capsule, analyze_markdown_capsule
from .fetcher import (
    DEFAULT_MAX_BYTES,
    DEFAULT_TIMEOUT_S,
    FetchSecurityError,
    ResponseTooLargeError,
    fetch_text_safe,
)
from .ga4_regex import (
    AI_REFERRAL_PROVIDERS,
    build_bigquery_sql_filter,
    build_ga4_session_source_regex,
    build_looker_studio_case,
)
from .robots_openai import VALID_PRESETS, audit_openai_robots, generate_openai_robots_policy


def _read_local_or_stdin(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    return Path(source).read_text(encoding="utf-8")


def _normalize_robots_url(raw_url: str) -> str:
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if not parsed.path or parsed.path == "/":
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/robots.txt", "", ""))
    return raw_url.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chatgpt-seo",
        description=(
            "Zero-dependency ChatGPT Search & AI citation readiness toolkit: RFC 9309 OpenAI crawler "
            "auditor, SSR Answer Capsule & JSON-LD analyzer, and GA4/BigQuery/Looker regex generator."
        ),
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    # 1. audit-robots
    p_rob = sub.add_parser(
        "audit-robots",
        help="Audit robots.txt for OAI-SearchBot, ChatGPT-User, and GPTBot.",
    )
    p_rob.add_argument("source", nargs="?", help="Path to local robots.txt (or '-' for stdin).")
    p_rob.add_argument("--url", help="Public origin or robots.txt URL to fetch safely.")
    p_rob.add_argument(
        "--path",
        dest="paths",
        action="append",
        help="Path to evaluate (repeatable; defaults to '/').",
    )
    p_rob.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)

    # 2. generate-robots
    p_gen = sub.add_parser(
        "generate-robots",
        help="Generate a minimal RFC 9309 robots.txt policy for OpenAI crawlers.",
    )
    p_gen.add_argument("--preset", choices=VALID_PRESETS, default="allow_search_block_training")
    p_gen.add_argument("--allow", dest="allows", action="append", default=[])
    p_gen.add_argument("--disallow", dest="disallows", action="append", default=[])
    p_gen.add_argument("--sitemap", dest="sitemaps", action="append", default=[])

    # 3. audit-html
    p_html = sub.add_parser(
        "audit-html",
        help="Audit HTML or Markdown for SSR text density, 40-60 word Answer Capsules, and JSON-LD.",
    )
    p_html.add_argument("source", nargs="?", help="Path to local HTML/Markdown file (or '-' for stdin).")
    p_html.add_argument("--url", help="Public HTTP/HTTPS page URL to fetch safely.")
    p_html.add_argument("--markdown", action="store_true", help="Parse input as Markdown instead of HTML.")
    p_html.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S)

    # 4. ga4-regex
    p_ga4 = sub.add_parser(
        "ga4-regex",
        help="Generate GA4 RE2 regex, BigQuery SQL, or Looker Studio CASE filters for AI search referrals.",
    )
    p_ga4.add_argument(
        "--providers",
        help=f"Comma-separated provider subset (default all: {','.join(AI_REFERRAL_PROVIDERS)}).",
    )
    p_ga4.add_argument(
        "--format",
        choices=("regex", "bigquery-where", "bigquery-case", "looker"),
        default="regex",
    )
    p_ga4.add_argument("--column", default="traffic_source.source")
    p_ga4.add_argument("--field", default="Session source")
    p_ga4.add_argument("--exact-host-only", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    if args.command == "generate-robots":
        policy = generate_openai_robots_policy(
            preset=args.preset,
            allow_paths=args.allows or ("/",),
            disallow_paths=args.disallows,
            sitemaps=args.sitemaps,
        )
        print(policy, end="")
        return 0

    if args.command == "ga4-regex":
        providers = [p.strip() for p in args.providers.split(",") if p.strip()] if args.providers else None
        inc_sub = not args.exact_host_only
        if args.format == "regex":
            print(build_ga4_session_source_regex(providers=providers, include_subdomains=inc_sub))
        elif args.format == "bigquery-where":
            print(
                build_bigquery_sql_filter(
                    column=args.column, providers=providers, mode="where", include_subdomains=inc_sub
                )
            )
        elif args.format == "bigquery-case":
            print(
                build_bigquery_sql_filter(
                    column=args.column, providers=providers, mode="case", include_subdomains=inc_sub
                )
            )
        elif args.format == "looker":
            print(
                build_looker_studio_case(
                    field_name=args.field, providers=providers, include_subdomains=inc_sub
                )
            )
        return 0

    if args.command == "audit-robots":
        if bool(args.source) == bool(args.url):
            print("Error: specify either a local PATH/'-' or --url.", file=sys.stderr)
            return 2
        try:
            if args.url:
                target_url = _normalize_robots_url(args.url)
                fetched = fetch_text_safe(target_url, timeout_s=args.timeout, max_bytes=DEFAULT_MAX_BYTES)
                if 200 <= fetched.status < 300:
                    robots_text = fetched.text
                elif fetched.status in (404, 410):
                    # RFC 9309 s2.3.1.4: unavailable (404/410) robots.txt means unrestricted crawl
                    robots_text = ""
                else:
                    print(
                        f"Error: HTTP {fetched.status} fetching robots.txt from {fetched.final_url} "
                        "(refusing to fail open on non-404/410 error or WAF block).",
                        file=sys.stderr,
                    )
                    return 2
            else:
                robots_text = _read_local_or_stdin(args.source)
        except (FetchSecurityError, ResponseTooLargeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        report = audit_openai_robots(robots_text, paths=args.paths or ("/",))
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0 if report.oai_searchbot_root_allowed else 1

    if args.command == "audit-html":
        if bool(args.source) == bool(args.url):
            print("Error: specify either a local PATH/'-' or --url.", file=sys.stderr)
            return 2
        try:
            if args.url:
                fetched = fetch_text_safe(args.url, timeout_s=args.timeout, max_bytes=DEFAULT_MAX_BYTES)
                if not (200 <= fetched.status < 300):
                    print(
                        f"Error: HTTP {fetched.status} fetching page from {fetched.final_url}.",
                        file=sys.stderr,
                    )
                    return 2
                content = fetched.text
            else:
                content = _read_local_or_stdin(args.source)
        except (FetchSecurityError, ResponseTooLargeError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        is_md = args.markdown or (bool(args.source) and args.source.lower().endswith((".md", ".markdown")))
        report = analyze_markdown_capsule(content) if is_md else analyze_html_capsule(content)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
