"""Offline HTML and Markdown SSR Answer Capsule & JSON-LD citation-readiness analyzer.

Pure standard-library implementation (zero third-party HTML/JSON dependencies):
  - Strips script/style/nav/header/footer/aside/svg/template boilerplate to measure
    true static server-rendered (SSR) text density and flag SPA empty-shell risk.
  - Extracts 40-60 word direct Answer Capsules immediately below H1/H2 headings.
  - Parses JSON-LD (@graph, Organization, SoftwareApplication, Article, FAQPage)
    to verify entity `sameAs` links, authorship, and freshness dates.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from html.parser import HTMLParser
from typing import Any

IDEAL_CAPSULE_MIN_WORDS = 40
IDEAL_CAPSULE_MAX_WORDS = 60

TARGET_SCHEMA_TYPES = frozenset(
    {
        "Organization",
        "SoftwareApplication",
        "Article",
        "TechArticle",
        "BlogPosting",
        "NewsArticle",
        "FAQPage",
        "WebPage",
        "Product",
        "HowTo",
    }
)

_SKIP_CONTENT_TAGS = frozenset(
    {"script", "style", "noscript", "template", "svg", "nav", "header", "footer", "aside"}
)
_HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4"})
_BLOCK_TAGS = frozenset({"p", "li", "blockquote", "dd", "figcaption"})
_SPA_ROOT_RE = re.compile(r'<div\s+[^>]*id=["\'](?:root|app|__next|__nuxt)["\'][^>]*>\s*</div>', re.I)
_WORD_RE = re.compile(r"[A-Za-z0-9]+(?:['\u2019-][A-Za-z0-9]+)*|[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")
_WS_RE = re.compile(r"\s+")
_FENCE_RE = re.compile(r"```[\s\S]*?```", re.M)
_MD_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]+\)")
_MD_INLINE_RE = re.compile(r"[`*_~]+")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n([\s\S]*?)\n---\s*\n")


@dataclass(frozen=True)
class AnswerCapsule:
    heading_level: str
    heading_text: str
    capsule_text: str
    word_count: int
    within_40_60_words: bool
    has_factual_signal: bool


@dataclass(frozen=True)
class JsonLdSummary:
    blocks_found: int
    parse_errors: tuple[str, ...]
    schema_types: tuple[str, ...]
    same_as_urls: tuple[str, ...]
    date_published: tuple[str, ...]
    date_modified: tuple[str, ...]
    authors: tuple[str, ...]
    faq_question_count: int


@dataclass(frozen=True)
class ReadinessCheck:
    code: str
    passed: bool
    weight: int
    detail: str


@dataclass(frozen=True)
class CitationReadinessReport:
    source_format: str  # "html" or "markdown"
    title: str | None
    meta_description: str | None
    canonical_url: str | None
    lang: str | None
    h1_headings: tuple[str, ...]
    heading_count: int
    raw_bytes: int
    ssr_text_bytes: int
    ssr_word_count: int
    ssr_text_ratio: float
    spa_shell_risk: bool
    lead_capsule: AnswerCapsule | None
    section_capsules: tuple[AnswerCapsule, ...]
    json_ld: JsonLdSummary
    readiness_score: int
    checks: tuple[ReadinessCheck, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _count_words(text: str) -> int:
    return len(_WORD_RE.findall(text))


def _clean_text(text: str) -> str:
    return _WS_RE.sub(" ", text).strip()


def _has_factual_signal(text: str) -> bool:
    """Detect declarative definitions, numbers, versions, dates, or standards."""
    if re.search(r"\b\d+(?:\.\d+)?%?\b", text):
        return True
    if re.search(r"\b(?:is|are|refers to|defines|supports|measures|evaluates|provides)\b", text, re.I):
        return True
    return False


def _extract_capsule_window(paragraphs: list[str]) -> tuple[str, int]:
    """Assemble lead paragraph(s) targeting the 40-60 word direct Answer Capsule window."""
    if not paragraphs:
        return "", 0
    combined: list[str] = []
    words = 0
    for para in paragraphs:
        clean = _clean_text(para)
        if not clean:
            continue
        p_words = _count_words(clean)
        if combined and words >= IDEAL_CAPSULE_MIN_WORDS:
            break
        combined.append(clean)
        words += p_words
        if words >= IDEAL_CAPSULE_MAX_WORDS:
            break

    full = " ".join(combined).strip()
    if words <= 75:
        return full, _count_words(full)

    # Trim gracefully at sentence boundary near 40-60 words when lead paragraph is long
    sentences = re.split(r"(?<=[.!?])\s+", full)
    selected: list[str] = []
    acc = 0
    for sent in sentences:
        sw = _count_words(sent)
        if selected and acc + sw > IDEAL_CAPSULE_MAX_WORDS + 8:
            break
        selected.append(sent)
        acc += sw
        if acc >= IDEAL_CAPSULE_MIN_WORDS:
            break
    trimmed = " ".join(selected).strip() or full
    return trimmed, _count_words(trimmed)


class _SsrHtmlExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str | None = None
        self.meta_description: str | None = None
        self.canonical_url: str | None = None
        self.lang: str | None = None
        self.json_ld_raw: list[str] = []
        self.visible_chunks: list[str] = []
        self.headings: list[tuple[str, str]] = []
        # Map each heading index -> list of immediately following paragraph texts
        self.section_paragraphs: list[tuple[str, str, list[str]]] = []

        self._skip_depth = 0
        self._in_title = False
        self._title_buf: list[str] = []
        self._in_json_ld = False
        self._json_ld_buf: list[str] = []
        self._cur_heading_tag: str | None = None
        self._cur_heading_buf: list[str] = []
        self._cur_block_tag: str | None = None
        self._cur_block_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "html" and "lang" in attr_map and not self.lang:
            self.lang = attr_map["lang"].strip() or None
        elif t == "title":
            self._in_title = True
            self._title_buf = []
        elif t == "meta":
            name = attr_map.get("name", "").lower()
            if name == "description" and attr_map.get("content"):
                self.meta_description = _clean_text(attr_map["content"])
        elif t == "link":
            rel_tokens = {r.lower() for r in attr_map.get("rel", "").split()}
            if "canonical" in rel_tokens and attr_map.get("href"):
                self.canonical_url = attr_map["href"].strip()
        elif t == "script":
            stype = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            if stype == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_buf = []

        if t in _SKIP_CONTENT_TAGS:
            self._skip_depth += 1
            return

        if self._skip_depth == 0:
            if t in _HEADING_TAGS:
                self._cur_heading_tag = t
                self._cur_heading_buf = []
            elif t in _BLOCK_TAGS and self._cur_block_tag is None:
                self._cur_block_tag = t
                self._cur_block_buf = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title" and self._in_title:
            self.title = _clean_text("".join(self._title_buf)) or None
            self._in_title = False
        elif t == "script" and self._in_json_ld:
            raw = "".join(self._json_ld_buf).strip()
            if raw:
                self.json_ld_raw.append(raw)
            self._in_json_ld = False

        if t in _SKIP_CONTENT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return

        if self._skip_depth == 0:
            if self._cur_heading_tag == t:
                htext = _clean_text("".join(self._cur_heading_buf))
                if htext:
                    self.headings.append((t, htext))
                    self.section_paragraphs.append((t, htext, []))
                self._cur_heading_tag = None
                self._cur_heading_buf = []
            elif self._cur_block_tag == t:
                btext = _clean_text("".join(self._cur_block_buf))
                if btext and self.section_paragraphs:
                    self.section_paragraphs[-1][2].append(btext)
                self._cur_block_tag = None
                self._cur_block_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_buf.append(data)
        if self._in_json_ld:
            self._json_ld_buf.append(data)
        if self._skip_depth > 0:
            return
        if self._cur_heading_tag is not None:
            self._cur_heading_buf.append(data)
        if self._cur_block_tag is not None:
            self._cur_block_buf.append(data)
        if not self._in_title:
            cleaned = data.strip()
            if cleaned:
                self.visible_chunks.append(cleaned)


def _walk_json_ld_nodes(obj: Any) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    if isinstance(obj, list):
        for item in obj:
            nodes.extend(_walk_json_ld_nodes(item))
    elif isinstance(obj, dict):
        nodes.append(obj)
        graph = obj.get("@graph")
        if isinstance(graph, list):
            nodes.extend(_walk_json_ld_nodes(graph))
        for key in ("author", "publisher", "mainEntity", "creator"):
            sub = obj.get(key)
            if isinstance(sub, (dict, list)):
                nodes.extend(_walk_json_ld_nodes(sub))
    return nodes


def parse_json_ld_blocks(raw_blocks: list[str]) -> JsonLdSummary:
    """Parse raw JSON-LD strings into a normalized entity & freshness summary."""
    errors: list[str] = []
    types: list[str] = []
    same_as: list[str] = []
    pub_dates: list[str] = []
    mod_dates: list[str] = []
    authors: list[str] = []
    faq_count = 0

    for idx, raw in enumerate(raw_blocks, start=1):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"block_{idx}: {exc.msg} (line {exc.lineno})")
            continue

        for node in _walk_json_ld_nodes(parsed):
            raw_type = node.get("@type")
            node_types = [raw_type] if isinstance(raw_type, str) else (
                [t for t in raw_type if isinstance(t, str)] if isinstance(raw_type, list) else []
            )
            for t in node_types:
                if t not in types:
                    types.append(t)

            if "FAQPage" in node_types:
                me = node.get("mainEntity")
                if isinstance(me, list):
                    faq_count += len(me)
                elif isinstance(me, dict):
                    faq_count += 1

            raw_same_as = node.get("sameAs")
            if isinstance(raw_same_as, str) and raw_same_as.strip():
                if raw_same_as.strip() not in same_as:
                    same_as.append(raw_same_as.strip())
            elif isinstance(raw_same_as, list):
                for u in raw_same_as:
                    if isinstance(u, str) and u.strip() and u.strip() not in same_as:
                        same_as.append(u.strip())

            dp = node.get("datePublished")
            if isinstance(dp, str) and dp.strip() and dp.strip() not in pub_dates:
                pub_dates.append(dp.strip())

            dm = node.get("dateModified")
            if isinstance(dm, str) and dm.strip() and dm.strip() not in mod_dates:
                mod_dates.append(dm.strip())

            auth = node.get("author")
            auth_list = auth if isinstance(auth, list) else ([auth] if auth else [])
            for a in auth_list:
                if isinstance(a, str) and a.strip() and a.strip() not in authors:
                    authors.append(a.strip())
                elif isinstance(a, dict):
                    name = a.get("name")
                    if isinstance(name, str) and name.strip() and name.strip() not in authors:
                        authors.append(name.strip())

    return JsonLdSummary(
        blocks_found=len(raw_blocks),
        parse_errors=tuple(errors),
        schema_types=tuple(types),
        same_as_urls=tuple(same_as),
        date_published=tuple(pub_dates),
        date_modified=tuple(mod_dates),
        authors=tuple(authors),
        faq_question_count=faq_count,
    )


def _score_readiness(
    *,
    source_format: str,
    ssr_word_count: int,
    spa_shell_risk: bool,
    h1_headings: tuple[str, ...],
    lead_capsule: AnswerCapsule | None,
    meta_description: str | None,
    canonical_url: str | None,
    json_ld: JsonLdSummary,
) -> tuple[int, tuple[ReadinessCheck, ...]]:
    checks: list[ReadinessCheck] = []

    checks.append(
        ReadinessCheck(
            code="SSR_CONTENT_PRESENT",
            passed=(ssr_word_count >= 120 and not spa_shell_risk),
            weight=25,
            detail=f"Static SSR word count = {ssr_word_count}; spa_shell_risk = {spa_shell_risk}.",
        )
    )
    checks.append(
        ReadinessCheck(
            code="SINGLE_H1_HEADING",
            passed=(len(h1_headings) == 1),
            weight=10,
            detail=f"Found {len(h1_headings)} H1 heading(s).",
        )
    )

    cap_ok = lead_capsule is not None and lead_capsule.within_40_60_words
    cap_near = lead_capsule is not None and (30 <= lead_capsule.word_count <= 75)
    checks.append(
        ReadinessCheck(
            code="LEAD_ANSWER_CAPSULE_40_60",
            passed=cap_ok,
            weight=25,
            detail=(
                f"Lead capsule has {lead_capsule.word_count} words "
                f"(optimal 40-60; near_window={cap_near})."
                if lead_capsule is not None
                else "No lead paragraph found under H1/H2 heading."
            ),
        )
    )
    checks.append(
        ReadinessCheck(
            code="CAPSULE_FACTUAL_SIGNAL",
            passed=(lead_capsule is not None and lead_capsule.has_factual_signal),
            weight=10,
            detail="Declarative/quantitative signal present in lead capsule."
            if (lead_capsule is not None and lead_capsule.has_factual_signal)
            else "Lead capsule lacks explicit factual/declarative phrasing.",
        )
    )

    if source_format == "html":
        has_target_schema = bool(set(json_ld.schema_types) & TARGET_SCHEMA_TYPES)
        checks.append(
            ReadinessCheck(
                code="JSON_LD_ENTITY_SCHEMA",
                passed=(has_target_schema and not json_ld.parse_errors),
                weight=15,
                detail=f"JSON-LD types={list(json_ld.schema_types)}, errors={len(json_ld.parse_errors)}.",
            )
        )
        checks.append(
            ReadinessCheck(
                code="METADATA_AND_FRESHNESS",
                passed=bool(
                    meta_description
                    and canonical_url
                    and (json_ld.date_modified or json_ld.date_published)
                ),
                weight=15,
                detail=(
                    f"meta_description={bool(meta_description)}, canonical={bool(canonical_url)}, "
                    f"dates={len(json_ld.date_published) + len(json_ld.date_modified)}."
                ),
            )
        )
    else:
        checks.append(
            ReadinessCheck(
                code="MARKDOWN_METADATA",
                passed=bool(meta_description),
                weight=30,
                detail=f"Frontmatter/summary description present={bool(meta_description)}.",
            )
        )

    score = sum(c.weight for c in checks if c.passed)
    # Award partial credit (15/25) when lead capsule is in the near 30-75 word band
    if not cap_ok and cap_near:
        score += 15
    return min(100, score), tuple(checks)


def analyze_html_capsule(html: str) -> CitationReadinessReport:
    """Analyze an HTML document offline for SSR text density, Answer Capsules, and JSON-LD."""
    parser = _SsrHtmlExtractor()
    parser.feed(html)
    parser.close()

    visible_text = _clean_text(" ".join(parser.visible_chunks))
    raw_bytes = len(html.encode("utf-8"))
    ssr_bytes = len(visible_text.encode("utf-8"))
    ssr_words = _count_words(visible_text)
    ratio = round(ssr_bytes / raw_bytes, 4) if raw_bytes > 0 else 0.0
    spa_risk = bool(_SPA_ROOT_RE.search(html) and ssr_words < 80) or (raw_bytes > 4096 and ratio < 0.05)

    capsules: list[AnswerCapsule] = []
    for h_tag, h_text, paras in parser.section_paragraphs:
        if not paras:
            continue
        cap_text, wc = _extract_capsule_window(paras)
        if not cap_text:
            continue
        capsules.append(
            AnswerCapsule(
                heading_level=h_tag,
                heading_text=h_text,
                capsule_text=cap_text,
                word_count=wc,
                within_40_60_words=(IDEAL_CAPSULE_MIN_WORDS <= wc <= IDEAL_CAPSULE_MAX_WORDS),
                has_factual_signal=_has_factual_signal(cap_text),
            )
        )

    h1_headings = tuple(text for tag, text in parser.headings if tag == "h1")
    lead = next((c for c in capsules if c.heading_level == "h1"), capsules[0] if capsules else None)
    json_ld = parse_json_ld_blocks(parser.json_ld_raw)

    score, checks = _score_readiness(
        source_format="html",
        ssr_word_count=ssr_words,
        spa_shell_risk=spa_risk,
        h1_headings=h1_headings,
        lead_capsule=lead,
        meta_description=parser.meta_description,
        canonical_url=parser.canonical_url,
        json_ld=json_ld,
    )

    return CitationReadinessReport(
        source_format="html",
        title=parser.title,
        meta_description=parser.meta_description,
        canonical_url=parser.canonical_url,
        lang=parser.lang,
        h1_headings=h1_headings,
        heading_count=len(parser.headings),
        raw_bytes=raw_bytes,
        ssr_text_bytes=ssr_bytes,
        ssr_word_count=ssr_words,
        ssr_text_ratio=ratio,
        spa_shell_risk=spa_risk,
        lead_capsule=lead,
        section_capsules=tuple(capsules),
        json_ld=json_ld,
        readiness_score=score,
        checks=checks,
    )


def analyze_markdown_capsule(markdown: str) -> CitationReadinessReport:
    """Analyze a Markdown document offline for Answer Capsules and frontmatter metadata."""
    raw_bytes = len(markdown.encode("utf-8"))
    title: str | None = None
    description: str | None = None
    pub_dates: list[str] = []
    mod_dates: list[str] = []

    body = markdown
    fm = _FRONTMATTER_RE.match(markdown)
    if fm:
        for line in fm.group(1).splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key = k.strip().lower()
            val = v.strip().strip('"').strip("'")
            if key == "title" and val:
                title = val
            elif key == "description" and val:
                description = val
            elif key in ("date", "datepublished") and val:
                pub_dates.append(val)
            elif key in ("updated", "datemodified") and val:
                mod_dates.append(val)
        body = markdown[fm.end() :]

    body_no_code = _FENCE_RE.sub("\n", body)
    sections: list[tuple[str, str, list[str]]] = []
    headings: list[tuple[str, str]] = []
    para_buf: list[str] = []
    prose_chunks: list[str] = []

    def _flush_para() -> None:
        nonlocal para_buf
        if not para_buf:
            return
        raw_p = " ".join(para_buf)
        plain = _MD_INLINE_RE.sub("", _MD_LINK_RE.sub(r"\1", raw_p))
        clean = _clean_text(plain)
        if clean:
            prose_chunks.append(clean)
            if sections:
                sections[-1][2].append(clean)
        para_buf = []

    for line in body_no_code.splitlines():
        stripped = line.strip()
        if not stripped:
            _flush_para()
            continue
        hm = re.match(r"^(#{1,4})\s+(.+?)\s*#*$", stripped)
        if hm:
            _flush_para()
            lvl = f"h{len(hm.group(1))}"
            htext = _clean_text(_MD_INLINE_RE.sub("", _MD_LINK_RE.sub(r"\1", hm.group(2))))
            headings.append((lvl, htext))
            sections.append((lvl, htext, []))
            prose_chunks.append(htext)
            if lvl == "h1" and title is None:
                title = htext
            continue
        # Strip leading blockquote / bullet syntax
        cleaned_line = re.sub(r"^(?:>\s*|[-*+]\s+|\d+\.\s+)", "", stripped)
        para_buf.append(cleaned_line)
    _flush_para()

    visible_text = _clean_text(" ".join(prose_chunks))
    ssr_bytes = len(visible_text.encode("utf-8"))
    ssr_words = _count_words(visible_text)
    ratio = round(ssr_bytes / raw_bytes, 4) if raw_bytes > 0 else 0.0

    capsules: list[AnswerCapsule] = []
    for h_tag, h_text, paras in sections:
        if not paras:
            continue
        cap_text, wc = _extract_capsule_window(paras)
        if not cap_text:
            continue
        capsules.append(
            AnswerCapsule(
                heading_level=h_tag,
                heading_text=h_text,
                capsule_text=cap_text,
                word_count=wc,
                within_40_60_words=(IDEAL_CAPSULE_MIN_WORDS <= wc <= IDEAL_CAPSULE_MAX_WORDS),
                has_factual_signal=_has_factual_signal(cap_text),
            )
        )

    h1_headings = tuple(text for tag, text in headings if tag == "h1")
    lead = next((c for c in capsules if c.heading_level == "h1"), capsules[0] if capsules else None)
    json_ld = JsonLdSummary(
        blocks_found=0,
        parse_errors=(),
        schema_types=(),
        same_as_urls=(),
        date_published=tuple(pub_dates),
        date_modified=tuple(mod_dates),
        authors=(),
        faq_question_count=0,
    )

    score, checks = _score_readiness(
        source_format="markdown",
        ssr_word_count=ssr_words,
        spa_shell_risk=False,
        h1_headings=h1_headings,
        lead_capsule=lead,
        meta_description=description,
        canonical_url=None,
        json_ld=json_ld,
    )

    return CitationReadinessReport(
        source_format="markdown",
        title=title,
        meta_description=description,
        canonical_url=None,
        lang=None,
        h1_headings=h1_headings,
        heading_count=len(headings),
        raw_bytes=raw_bytes,
        ssr_text_bytes=ssr_bytes,
        ssr_word_count=ssr_words,
        ssr_text_ratio=ratio,
        spa_shell_risk=False,
        lead_capsule=lead,
        section_capsules=tuple(capsules),
        json_ld=json_ld,
        readiness_score=score,
        checks=checks,
    )
