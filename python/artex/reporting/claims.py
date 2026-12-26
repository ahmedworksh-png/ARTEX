"""Markdown report claims scanner."""
from __future__ import annotations
import re
from dataclasses import dataclass
from markdown_it import MarkdownIt

_ABSOLUTE_SECURE = re.compile(r"\b100\s*(?:%|percent\b|per\s+cent\b)\s*(?:secure|safe)\b", re.I)
_ABSOLUTE_UNHACKABLE = re.compile(r"\bun-?hackable\b", re.I)
_ABSOLUTE_COMPLIANT = re.compile(r"\bfully[\s-]+compliant\b", re.I)
_ABSOLUTE_ZERO_DAY = re.compile(r"\b(?:zero[\s-]?day|0-?day|zero-days|0-days)\b", re.I)
_SUPPORT = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[0-9a-z]{4}){3}|ZDI-\d{2}-\d{3,}|VU#\d{4,})\b", re.I)
_SPLIT = re.compile(r"(?i)[.!?;:,|\n]+(?:\s|$)|\s(?:and|but|so|while|because|although|therefore|however)\s")
_NEGATE = re.compile(r"(?i)(?:\b(?:no|not|never|without|cannot|none|neither|nor)\b|n['’]t\b)\s+(?:(?:a|an|the|any|this|that|these|those|be|been|being|become|remain|stay|seem|appear|prove|proven|shown|deemed|considered|guaranteed|claimed|truly|really|actually|strictly|completely|entirely|currently|yet|even|still|to|of)\s+){0,4}$")
_GOAL = re.compile(r"(?i)(?:\b(?:to\s+(?:be|become|remain|stay)|(?:must|should|shall|ought\s+to|needs?\s+to|required\s+to|expected\s+to)\s+(?:be|become|remain|stay))|ensure(?:\s+that)?)\s*$")
_DENIED = re.compile(r"(?i)^(?:\s+\w+){0,2}\s+(?:(?:is|are|was|were|has|have|does|did|could|can)\s+not\b|cannot\b)(?:\s+(?:been|be))?\s+(?:observed|seen|found|detected|confirmed|present|identified|demonstrated|proven|proved|verified|evidenced|reproduced|applicable|claimed|asserted|real|true|exist\w*)\b")
_DENIED_FEASIBLE = re.compile(r"(?i)^(?:\s+\w+){0,2}\s+(?:(?:is|are|was|were|has|have|does|did|could|can)\s+not\b|cannot\b)(?:\s+(?:been|be))?\s+(?:achievable|achieved|attainable|possible|realistic|guaranteed|feasible)(?:\s+(?:here|yet|today|anymore|in\s+(?:practice|general|reality)))?\s*$")
_QUOTED = re.compile(r'"[^"]+"|“[^”]+”|«[^»]+»')
_URL = re.compile(r"\S+://\S+")
_HYPHEN = re.compile(r"[\u2010-\u2015\u2212]")

@dataclass(frozen=True, slots=True)
class ClaimViolation:
    phrase: str
    remediation: str

    def __str__(self) -> str:
        return f'the report claims "{self.phrase}" without support: {self.remediation}'

def _prose(markdown: str) -> tuple[str, ...]:
    tokens = MarkdownIt("commonmark", {"html": True}).parse(markdown)
    out: list[str] = []
    quote_depth = 0
    active = False
    current: list[str] = []
    def flush() -> None:
        nonlocal current
        value = "".join(current)
        if value.strip():
            out.append(value)
        current = []
    for token in tokens:
        if token.type == "blockquote_open":
            quote_depth += 1
            if active:
                flush()
                active = False
        elif token.type == "blockquote_close":
            quote_depth = max(0, quote_depth - 1)
        elif token.type in {"paragraph_open", "heading_open"}:
            if active:
                flush()
            active = quote_depth == 0
            current = []
        elif token.type in {"paragraph_close", "heading_close"}:
            if active:
                flush()
            active = False
        elif token.type == "inline" and active and quote_depth == 0:
            skip_link = False
            for child in token.children or []:
                if child.type == "link_open":
                    skip_link = child.markup in {"autolink", "<"}
                    current.append(" ")
                elif child.type == "link_close":
                    if skip_link:
                        current.append(" ")
                    skip_link = False
                elif skip_link:
                    continue
                elif child.type in {"code_inline", "html_inline", "image"}:
                    current.append(" ")
                elif child.type in {"text", "softbreak", "hardbreak"}:
                    current.append(" " if child.type != "text" else child.content)
    if active:
        flush()
    return tuple(out)

def _asserted(pattern: re.Pattern[str], clause: str) -> str:
    for match in pattern.finditer(clause):
        prefix, suffix = clause[:match.start()], clause[match.end():]
        if _NEGATE.search(prefix) or _DENIED.search(suffix):
            continue
        if pattern is not _ABSOLUTE_ZERO_DAY and _DENIED_FEASIBLE.search(suffix):
            continue
        if pattern is _ABSOLUTE_COMPLIANT and _GOAL.search(prefix):
            continue
        return match.group(0)
    return ""

def unsupported_claim(markdown: str) -> ClaimViolation | None:
    has_public_record = bool(_SUPPORT.search(markdown))
    for block in _prose(markdown):
        block = _HYPHEN.sub("-", _URL.sub(" ", _QUOTED.sub(" ", block)))
        for clause in _SPLIT.split(block):
            for pattern, remediation in (
                (_ABSOLUTE_SECURE, "a test cannot show that; state what was tested and that no issue was found there"),
                (_ABSOLUTE_UNHACKABLE, "a test cannot show that; state which attacks were tried and how the target answered"),
                (_ABSOLUTE_COMPLIANT, "a test is no audit; name the requirements that were checked and their result"),
            ):
                phrase = _asserted(pattern, clause)
                if phrase:
                    return ClaimViolation(phrase, remediation)
            phrase = _asserted(_ABSOLUTE_ZERO_DAY, clause)
            if phrase and not has_public_record:
                return ClaimViolation(phrase, "cite a public advisory ID (CVE, GHSA, ZDI or VU#), or say no public advisory was found")
    return None

def require_supported_claims(markdown: str) -> None:
    violation = unsupported_claim(markdown)
    if violation:
        raise ValueError(str(violation))
