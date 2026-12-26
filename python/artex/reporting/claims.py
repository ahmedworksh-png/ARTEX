"""Reject unsupported absolute security claims in reporter-authored Markdown."""
from __future__ import annotations

import html
import re
from dataclasses import dataclass

from markdown_it import MarkdownIt
from markdown_it.token import Token

_ABSOLUTE_SECURE = re.compile(
    r"\b100\s*(?:%|percent\b|per cent\b)\s*(?:secure|safe)\b", re.IGNORECASE
)
_ABSOLUTE_UNHACKABLE = re.compile(r"\bun-?hackable\b", re.IGNORECASE)
_ABSOLUTE_COMPLIANT = re.compile(r"\bfully[\s-]+compliant\b", re.IGNORECASE)
_ABSOLUTE_ZERO_DAY = re.compile(
    r"\b(?:zero[\s-]?day|0-?day|zero-days|0-days)\b", re.IGNORECASE
)
_ZERO_DAY_SUPPORT = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|ZDI-\d{2}-\d{3,}|VU#\d{4,})\b",
    re.IGNORECASE,
)
_CLAUSE_SPLIT = re.compile(
    r"(?i)[.!?;:,|\n]+(?:\s|$)|\s(?:and|but|so|while|because|although|therefore|however)\s"
)
# This is ARTEX's claim-negation grammar, expressed as Python's Unicode regex.
_CLAIM_NEGATE = re.compile(
    r"""(?i)(?:(?:\b(?:no|not|never|without|cannot|none|neither|nor)\b|n['’]t\b)\s+(?:(?:a|an|the|any|this|that|these|those|be|been|being|become|remain|stay|seem|appear|prove|proven|shown|deemed|considered|guaranteed|claimed|truly|really|actually|strictly|completely|entirely|currently|yet|even|still|to|of)\s+){0,4}|(?:\b(?:not|never|cannot)\b|n['’]t\b)\s+(?:(?:have|had|be|been)\s+)?(?:find|found|see|seen|observe|observed|detect|detected|identify|identified|confirm|confirmed|discover|discovered|uncover|uncovered|verify|verified|reproduce|reproduced|encounter|encountered|establish|established|claim|assert|guarantee)\s+(?:(?:a|an|the|any|this|that|these|those|of)\s+){0,2}|\b(?:no|without|neither|never)\s+(?:(?:any|such)\s+)?(?:evidence|proof|signs?|indications?|traces?|records?|reports?)\s+(?:of\s+)?(?:(?:a|an|the|any|this|that|these|those)\s+){0,2}|\b(?:(?:nothing|none|nobody|no\s+one)\s+|(?:no|neither)\s+(?:\w+\s+){1,2}?)(?:of\s+(?:the|these|those|them|our|its)\s+(?:\w+\s+){0,2})?(?:is|are|was|were|can\s+be|could\s+be|will\s+be|remains?|stays?|becomes?|proves?\s+to\s+be)\s+(?:(?:truly|really|actually|ever|currently|still|a|an|the|considered|deemed)\s+){0,2}|\bnor\s+(?:is|are|was|were)\s+(?:(?:the|this|that|a|an|our|its|their)\s+)?(?:\w+\s+){1,2})$"""
)
_CLAIM_GOAL = re.compile(
    r"(?i)(?:\b(?:to\s+(?:be|become|remain|stay)|(?:must|should|shall|ought\s+to|needs?\s+to|required\s+to|expected\s+to)\s+(?:be|become|remain|stay)|(?:to\s+)?(?:make|keep|render)\s+(?:(?:the|a|an|this|that|these|those)\s+)?\w+)|\b(?:ensure(?:\s+that)?|verify(?:\s+that)?|check(?:\s+whether)?|confirm(?:\s+whether)?|until|unless|if|whether)\s+(?:(?:the|a|an|this|that|these|those|it|they|its|their|our|your)\s+)?(?:\w+\s+){0,3}(?:is|are|was|were|be|becomes?|remains?|stays?))\s+$"
)
_CLAIM_DENIED_OBSERVATION = re.compile(
    r"(?i)^(?:\s+\w+){0,2}\s+(?:(?:is|are|was|were|has|have|does|did|could|can)\s+not\b|(?:is|are|was|were|has|have|does|did|could)n['’]t\b|can['’]t\b|cannot\b)(?:\s+(?:been|be))?\s+(?:observed|seen|found|detected|confirmed|present|identified|demonstrated|proven|proved|verified|evidenced|reproduced|applicable|claimed|asserted|real|true|exist\w*)\b"
)
_CLAIM_DENIED_FEASIBLE = re.compile(
    r"(?i)^(?:\s+\w+){0,2}\s+(?:(?:is|are|was|were|has|have|does|did|could|can)\s+not\b|(?:is|are|was|were|has|have|does|did|could)n['’]t\b|can['’]t\b|cannot\b)(?:\s+(?:been|be))?\s+(?:achievable|achieved|attainable|possible|realistic|guaranteed|feasible)(?:\s+(?:here|yet|today|anymore|in\s+(?:practice|general|reality)))?\s*$"
)
_QUOTED = re.compile(r'"[^"]+"|“[^”]+”|«[^»]+»')
_URL = re.compile(r"\S+://\S+")
_HYPHEN = re.compile(r"[\u2010-\u2015\u2212]")


@dataclass(frozen=True, slots=True)
class ClaimViolation:
    phrase: str
    remediation: str

    def __str__(self) -> str:
        return f'the report claims "{self.phrase}" without support: {self.remediation}'


def _markdown_prose(markdown: str) -> tuple[str, ...]:
    """Collect Markdown paragraphs/headings, skipping blockquotes and code/HTML."""
    parser = MarkdownIt("commonmark", {"html": True})
    tokens = parser.parse(markdown)
    output: list[str] = []
    quote_depth = 0
    active = False
    current: list[str] = []

    def flush() -> None:
        nonlocal current
        value = "".join(current)
        if value.strip():
            output.append(value)
        current = []

    for token in tokens:
        if token.type == "blockquote_open":
            quote_depth += 1
            if active:
                flush()
                active = False
            continue
        if token.type == "blockquote_close":
            quote_depth = max(0, quote_depth - 1)
            continue
        if token.type in {"paragraph_open", "heading_open"}:
            if active:
                flush()
            active = quote_depth == 0
            current = []
            continue
        if token.type in {"paragraph_close", "heading_close"}:
            if active:
                flush()
            active = False
            continue
        if token.type == "inline" and active and quote_depth == 0:
            current.append(_inline_prose(token))
    if active:
        flush()
    return tuple(output)


def _inline_prose(token: Token) -> str:
    """Flatten inline nodes while excluding code spans, raw HTML and autolinks."""
    output: list[str] = []
    skip_autolink = False
    for child in token.children or []:
        if child.type == "link_open":
            skip_autolink = child.markup in {"autolink", "<"}
            if skip_autolink:
                output.append(" ")
            continue
        if child.type == "link_close":
            if skip_autolink:
                output.append(" ")
            skip_autolink = False
            continue
        if skip_autolink:
            continue
        if child.type in {"code_inline", "html_inline", "image"}:
            output.append(" ")
        elif child.type in {"text", "softbreak", "hardbreak"}:
            output.append(" " if child.type != "text" else child.content)
    return "".join(output)


def _asserted_phrase(pattern: re.Pattern[str], clause: str) -> str:
    """Find an assertion that is not negated or qualified by nearby context."""
    for match in pattern.finditer(clause):
        prefix, suffix = clause[: match.start()], clause[match.end() :]
        if _CLAIM_NEGATE.search(prefix) or _CLAIM_DENIED_OBSERVATION.search(suffix):
            continue
        if pattern is not _ABSOLUTE_ZERO_DAY and _CLAIM_DENIED_FEASIBLE.search(suffix):
            continue
        if pattern is _ABSOLUTE_COMPLIANT and _CLAIM_GOAL.search(prefix):
            continue
        return match.group(0)
    return ""


_COMMONMARK_ENTITY = re.compile(
    r"&(?:#[0-9]{1,7}|#x[0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
)
_ASCII_PUNCTUATION = frozenset(
    "!\"#$%&'()*+,-./:;<=>?@[\\]^_" + chr(96) + "{|}~"
)


def _decode_commonmark_text(value: str) -> str:
    """Decode backslash escapes and HTML references once, left to right."""
    output: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value) and value[index + 1] in _ASCII_PUNCTUATION:
            output.append(value[index + 1])
            index += 2
            continue
        if char == "&":
            match = _COMMONMARK_ENTITY.match(value, index)
            if match is not None:
                raw = match.group(0)
                decoded = html.unescape(raw)
                if decoded != raw:
                    output.append(decoded)
                    index = match.end()
                    continue
        output.append(char)
        index += 1
    return "".join(output)



def unsupported_claim(markdown: str) -> ClaimViolation | None:
    """Return the first unsupported absolute claim, or None when prose is safe."""
    has_public_record = bool(_ZERO_DAY_SUPPORT.search(_decode_commonmark_text(markdown)))
    for block in _markdown_prose(markdown):
        block = _HYPHEN.sub("-", _URL.sub(" ", _QUOTED.sub(" ", block)))
        for clause in _CLAUSE_SPLIT.split(block):
            for pattern, remediation in (
                (_ABSOLUTE_SECURE, "a test cannot show that; state what was tested and that no issue was found there"),
                (_ABSOLUTE_UNHACKABLE, "a test cannot show that; state which attacks were tried and how the target answered"),
                (_ABSOLUTE_COMPLIANT, "a test is no audit; name the requirements that were checked and their result"),
            ):
                phrase = _asserted_phrase(pattern, clause)
                if phrase:
                    return ClaimViolation(phrase, remediation)
            phrase = _asserted_phrase(_ABSOLUTE_ZERO_DAY, clause)
            if phrase and not has_public_record:
                return ClaimViolation(
                    phrase,
                    "cite its public record (a CVE, GHSA, ZDI or CERT/CC VU# id), "
                    "or write that no public advisory was found for it",
                )
    return None


def require_supported_claims(markdown: str) -> None:
    violation = unsupported_claim(markdown)
    if violation is not None:
        raise ValueError(str(violation))
