"""Task-local evidence and provenance text rules shared by graph gates."""
from __future__ import annotations

from collections.abc import Iterable

FACT_EVIDENCE_MIN_RUNES = 12
FACT_EVIDENCE_MAX_LINES = 20


def fact_evidence_lines(evidence: str) -> tuple[str, ...]:
    """Return distinct substantive lines used for activity lookup."""
    output: list[str] = []
    seen: set[str] = set()
    for raw in (evidence or "").split("\n"):
        line = raw.strip()
        if len(line) < FACT_EVIDENCE_MIN_RUNES or line in seen:
            continue
        seen.add(line)
        output.append(line)
    return tuple(output)


def fact_quoted_lines(evidence: str) -> tuple[tuple[str, ...], bool]:
    """Return every distinct non-blank evidence line and enforce the line cap."""
    output: list[str] = []
    seen: set[str] = set()
    for raw in (evidence or "").split("\n"):
        line = raw.strip()
        if not line or line in seen:
            continue
        seen.add(line)
        output.append(line)
    return tuple(output), len(output) <= FACT_EVIDENCE_MAX_LINES


def evidence_lines_in(output: str, quoted: Iterable[str]) -> bool:
    """Match long quotes as substrings and short quotes as whole output lines."""
    whole_lines: set[str] | None = None
    for raw in quoted:
        line = str(raw or "").strip()
        if not line:
            continue
        if len(line) >= FACT_EVIDENCE_MIN_RUNES:
            if line not in output:
                return False
            continue
        if whole_lines is None:
            whole_lines = {item.strip() for item in (output or "").split("\n")}
        if line not in whole_lines:
            return False
    return True


def normalize_operator_match_text(value: str) -> str:
    """Collapse whitespace and case-fold a human statement for containment checks."""
    return " ".join((value or "").lower().split())


__all__ = [
    "FACT_EVIDENCE_MAX_LINES",
    "FACT_EVIDENCE_MIN_RUNES",
    "evidence_lines_in",
    "fact_evidence_lines",
    "fact_quoted_lines",
    "normalize_operator_match_text",
]
