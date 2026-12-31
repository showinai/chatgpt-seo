"""RFC 9309 robots.txt evaluator, OpenAI 3-bot diagnostics, and policy generator.

Implements RFC 9309 longest-match precedence for OpenAI's three official crawlers:
  - OAI-SearchBot : ChatGPT Search indexing and citation visibility
  - ChatGPT-User  : Real-time user-triggered browsing / live page fetch
  - GPTBot        : Foundation-model training crawl
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

OPENAI_BOTS: tuple[tuple[str, str], ...] = (
    ("OAI-SearchBot", "search_indexing"),
    ("ChatGPT-User", "live_user_fetch"),
    ("GPTBot", "model_training"),
)

VALID_PRESETS: tuple[str, ...] = (
    "allow_search_block_training",
    "allow_all_openai",
    "block_all_openai",
    "search_only",
)

_UNRESERVED_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_UNRESERVED_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


@dataclass(frozen=True)
class RobotsRule:
    directive: str  # "allow" or "disallow"
    pattern: str
    line_number: int


@dataclass(frozen=True)
class RobotsGroup:
    user_agents: tuple[str, ...]
    rules: tuple[RobotsRule, ...]


@dataclass(frozen=True)
class ParsedRobotsTxt:
    groups: tuple[RobotsGroup, ...]
    sitemaps: tuple[str, ...]


@dataclass(frozen=True)
class PathDecision:
    bot: str
    role: str
    path: str
    allowed: bool
    matched_group: str  # exact bot token, "*", or "none"
    matched_directive: str | None
    matched_pattern: str | None
    matched_line: int | None
    inherited_from_wildcard: bool


@dataclass(frozen=True)
class RobotsDiagnostic:
    code: str
    severity: str  # "error", "warning", "info"
    message: str


@dataclass(frozen=True)
class OpenAIRobotsAudit:
    visibility_status: str
    training_opt_out: bool
    oai_searchbot_root_allowed: bool
    chatgpt_user_root_allowed: bool
    gptbot_root_allowed: bool
    sitemaps: tuple[str, ...]
    decisions: tuple[PathDecision, ...]
    diagnostics: tuple[RobotsDiagnostic, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_percent_encoding(value: str) -> str:
    """Normalize percent-encoding per RFC 9309 s2.2.2 (decode unreserved, uppercase hex)."""

    def _repl(match: re.Match[str]) -> str:
        hex_str = match.group(1)
        code = int(hex_str, 16)
        ch = chr(code)
        if ch in _UNRESERVED_CHARS:
            return ch
        return f"%{hex_str.upper()}"

    return _UNRESERVED_HEX_RE.sub(_repl, value)


def _normalize_target_path(raw_path: str) -> str:
    text = raw_path.strip()
    if not text:
        return "/"
    if text.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(text)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        text = path
    if not text.startswith("/"):
        text = f"/{text}"
    return _normalize_percent_encoding(text)


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile an RFC 9309 path pattern (`*` wildcard, trailing `$` end anchor)."""
    norm = _normalize_percent_encoding(pattern)
    anchored = norm.endswith("$")
    body = norm[:-1] if anchored else norm
    parts = [re.escape(part) for part in body.split("*")]
    regex_str = "^" + ".*".join(parts) + ("$" if anchored else "")
    return re.compile(regex_str)


def parse_robots_txt(content: str) -> ParsedRobotsTxt:
    """Parse robots.txt text into RFC 9309 groups and sitemap URLs."""
    text = content.lstrip("\ufeff")
    groups: list[RobotsGroup] = []
    sitemaps: list[str] = []
    seen_sitemaps: set[str] = set()

    cur_agents: list[str] = []
    cur_rules: list[RobotsRule] = []
    seen_rule_in_group = False

    def _flush() -> None:
        nonlocal cur_agents, cur_rules, seen_rule_in_group
        if cur_agents:
            groups.append(RobotsGroup(tuple(cur_agents), tuple(cur_rules)))
        cur_agents = []
        cur_rules = []
        seen_rule_in_group = False

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        # Strip comments
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, raw_val = line.split(":", 1)
        directive = field.strip().lower()
        value = raw_val.strip()

        if directive == "user-agent":
            if not value:
                continue
            if seen_rule_in_group:
                _flush()
            cur_agents.append(value)
        elif directive == "sitemap":
            if value and value not in seen_sitemaps:
                seen_sitemaps.add(value)
                sitemaps.append(value)
        elif directive in ("allow", "disallow"):
            if not cur_agents:
                continue
            seen_rule_in_group = True
            # RFC 9309: empty Disallow/Allow carries no path restriction
            if not value:
                continue
            cur_rules.append(RobotsRule(directive=directive, pattern=value, line_number=line_no))

    _flush()
    return ParsedRobotsTxt(groups=tuple(groups), sitemaps=tuple(sitemaps))


def _select_rules_for_bot(
    parsed: ParsedRobotsTxt, bot_token: str
) -> tuple[str, list[RobotsRule], bool]:
    """Select applicable rules per RFC 9309 s2.2.1 (exact token groups override `*`)."""
    token_lower = bot_token.strip().lower()
    specific_rules: list[RobotsRule] = []
    wildcard_rules: list[RobotsRule] = []
    has_specific = False
    has_wildcard = False

    for group in parsed.groups:
        agents_lower = {a.lower() for a in group.user_agents}
        if token_lower in agents_lower:
            has_specific = True
            specific_rules.extend(group.rules)
        elif "*" in agents_lower:
            has_wildcard = True
            wildcard_rules.extend(group.rules)

    if has_specific:
        return bot_token, specific_rules, False
    if has_wildcard:
        return "*", wildcard_rules, True
    return "none", [], False


def evaluate_path(
    parsed: ParsedRobotsTxt,
    bot_token: str,
    path: str = "/",
    *,
    role: str = "custom",
) -> PathDecision:
    """Evaluate whether `bot_token` is allowed to crawl `path` under RFC 9309 longest-match."""
    target = _normalize_target_path(path)
    matched_group, rules, inherited = _select_rules_for_bot(parsed, bot_token)

    best_rule: RobotsRule | None = None
    best_len = -1

    for rule in rules:
        norm_pattern = _normalize_percent_encoding(rule.pattern)
        if _compile_pattern(norm_pattern).match(target) is None:
            continue
        # RFC 9309 s2.2.2: longest match in normalized UTF-8 bytes wins; Allow wins ties
        rule_len = len(norm_pattern.encode("utf-8"))
        if rule_len > best_len:
            best_len = rule_len
            best_rule = rule
        elif rule_len == best_len and best_rule is not None:
            if rule.directive == "allow" and best_rule.directive == "disallow":
                best_rule = rule

    if best_rule is None:
        return PathDecision(
            bot=bot_token,
            role=role,
            path=target,
            allowed=True,
            matched_group=matched_group,
            matched_directive=None,
            matched_pattern=None,
            matched_line=None,
            inherited_from_wildcard=inherited,
        )

    return PathDecision(
        bot=bot_token,
        role=role,
        path=target,
        allowed=(best_rule.directive == "allow"),
        matched_group=matched_group,
        matched_directive=best_rule.directive,
        matched_pattern=best_rule.pattern,
        matched_line=best_rule.line_number,
        inherited_from_wildcard=inherited,
    )


def audit_openai_robots(
    robots_txt: str,
    *,
    paths: Sequence[str] = ("/",),
) -> OpenAIRobotsAudit:
    """Audit robots.txt for OAI-SearchBot, ChatGPT-User, and GPTBot across `paths`."""
    parsed = parse_robots_txt(robots_txt)
    norm_paths = list(dict.fromkeys(_normalize_target_path(p) for p in (paths or ("/",))))
    if "/" not in norm_paths:
        eval_paths = ["/", *norm_paths]
    else:
        eval_paths = norm_paths

    decisions: list[PathDecision] = []
    for bot_name, role in OPENAI_BOTS:
        for p in eval_paths:
            decisions.append(evaluate_path(parsed, bot_name, p, role=role))

    def _by_bot(name: str) -> list[PathDecision]:
        return [d for d in decisions if d.bot == name]

    search_decs = _by_bot("OAI-SearchBot")
    user_decs = _by_bot("ChatGPT-User")
    gpt_decs = _by_bot("GPTBot")

    search_root = next(d for d in search_decs if d.path == "/")
    user_root = next(d for d in user_decs if d.path == "/")
    gpt_root = next(d for d in gpt_decs if d.path == "/")

    diagnostics: list[RobotsDiagnostic] = []

    if not search_root.allowed and search_root.inherited_from_wildcard:
        diagnostics.append(
            RobotsDiagnostic(
                code="WILDCARD_BLOCKS_OAI_SEARCHBOT",
                severity="error",
                message=(
                    "OAI-SearchBot is blocked on '/' solely via inherited 'User-agent: *' "
                    f"(line {search_root.matched_line}: Disallow: {search_root.matched_pattern}). "
                    "Add an explicit 'User-agent: OAI-SearchBot' Allow group to enable ChatGPT Search."
                ),
            )
        )
    elif not search_root.allowed:
        diagnostics.append(
            RobotsDiagnostic(
                code="EXPLICIT_OAI_SEARCHBOT_BLOCKED",
                severity="error",
                message=(
                    "OAI-SearchBot is explicitly blocked on '/' "
                    f"(line {search_root.matched_line}: Disallow: {search_root.matched_pattern})."
                ),
            )
        )

    blocked_search_subpaths = [d.path for d in search_decs if d.path != "/" and not d.allowed]
    if blocked_search_subpaths:
        diagnostics.append(
            RobotsDiagnostic(
                code="OAI_SEARCHBOT_SUBPATH_BLOCKED",
                severity="warning",
                message=(
                    "OAI-SearchBot is blocked on tested path(s): "
                    + ", ".join(blocked_search_subpaths)
                ),
            )
        )

    if not search_root.allowed and gpt_root.allowed:
        diagnostics.append(
            RobotsDiagnostic(
                code="SEARCH_BLOCKED_WHILE_TRAINING_ALLOWED",
                severity="warning",
                message=(
                    "Inverted OpenAI policy detected: OAI-SearchBot (ChatGPT Search) is blocked on '/', "
                    "while GPTBot (model training) remains allowed."
                ),
            )
        )

    if search_root.allowed and not user_root.allowed:
        diagnostics.append(
            RobotsDiagnostic(
                code="USER_FETCH_BLOCKED_WHILE_SEARCH_ALLOWED",
                severity="warning",
                message=(
                    "ChatGPT-User is blocked on '/' while OAI-SearchBot is allowed; live user-triggered "
                    "page fetches from ChatGPT may fail."
                ),
            )
        )

    if not parsed.sitemaps:
        diagnostics.append(
            RobotsDiagnostic(
                code="NO_SITEMAP_DECLARED",
                severity="info",
                message="No Sitemap directive declared in robots.txt.",
            )
        )

    all_search_allowed = all(d.allowed for d in search_decs)
    if all_search_allowed:
        visibility = "eligible_for_chatgpt_search"
    elif search_root.allowed:
        visibility = "partially_blocked"
    else:
        visibility = "blocked_from_chatgpt_search"

    # Keep only decisions for caller-requested paths
    requested_set = set(norm_paths)
    reported_decisions = tuple(d for d in decisions if d.path in requested_set)

    return OpenAIRobotsAudit(
        visibility_status=visibility,
        training_opt_out=(not gpt_root.allowed),
        oai_searchbot_root_allowed=search_root.allowed,
        chatgpt_user_root_allowed=user_root.allowed,
        gptbot_root_allowed=gpt_root.allowed,
        sitemaps=parsed.sitemaps,
        decisions=reported_decisions,
        diagnostics=tuple(diagnostics),
    )


def generate_openai_robots_policy(
    *,
    preset: str = "allow_search_block_training",
    allow_paths: Sequence[str] = ("/",),
    disallow_paths: Sequence[str] = (),
    sitemaps: Sequence[str] = (),
) -> str:
    """Generate a minimal, RFC 9309 compliant robots.txt policy for OpenAI crawlers."""
    if preset not in VALID_PRESETS:
        raise ValueError(f"Unknown preset {preset!r}; expected one of {VALID_PRESETS}")

    norm_allows = [_normalize_target_path(p) for p in allow_paths] if allow_paths else ["/"]
    norm_disallows = [_normalize_target_path(p) for p in disallow_paths]

    blocks: list[str] = []

    def _allowed_block(agents: Sequence[str]) -> str:
        lines = [f"User-agent: {a}" for a in agents]
        for p in norm_disallows:
            lines.append(f"Disallow: {p}")
        for p in norm_allows:
            lines.append(f"Allow: {p}")
        return "\n".join(lines)

    def _blocked_block(agents: Sequence[str]) -> str:
        lines = [f"User-agent: {a}" for a in agents]
        lines.append("Disallow: /")
        return "\n".join(lines)

    if preset == "allow_search_block_training":
        blocks.append(_allowed_block(("OAI-SearchBot", "ChatGPT-User")))
        blocks.append(_blocked_block(("GPTBot",)))
    elif preset == "allow_all_openai":
        blocks.append(_allowed_block(("OAI-SearchBot", "ChatGPT-User", "GPTBot")))
    elif preset == "block_all_openai":
        blocks.append(_blocked_block(("OAI-SearchBot", "ChatGPT-User", "GPTBot")))
    elif preset == "search_only":
        blocks.append(_allowed_block(("OAI-SearchBot",)))
        blocks.append(_blocked_block(("ChatGPT-User", "GPTBot")))

    if sitemaps:
        sm_lines = [f"Sitemap: {s.strip()}" for s in sitemaps if s.strip()]
        if sm_lines:
            blocks.append("\n".join(sm_lines))

    return "\n\n".join(blocks) + "\n"
