"""Capability-aware goal proof gate ported from ARTEX's Go agent layer."""
from __future__ import annotations

import re
from typing import Any

from artex.persistence.exploration import Node


def _compile(pattern: str) -> re.Pattern[str]:
    # Go regexp's Perl character classes are ASCII. Unicode whitespace is
    # normalized separately by flatten_goal, matching Go's unicode.IsSpace.
    return re.compile(pattern, re.IGNORECASE | re.ASCII)


_CAPABILITY_NOUN = (
    r"rce|shell|(?:code|command) execution|privilege escalation|"
    r"takeover|flags?|root|admin access"
)
_OBTAINED_NOUN = (
    _CAPABILITY_NOUN
    + r"|secrets?|credentials?|passwords?|hash(?:es)?|keys?|tokens?|"
      r"databases?|tables?|users?|records?|accounts?"
)
_COULD_NOT = r"(?:unable to|not able to|failed to|cannot|can't|could not|couldn't|did not|didn't)"
_CAPABILITY_OUTPUT = r"\buid=\d+\(|\bflag\{"

_CAPABILITY_GOAL_RE = _compile(
    r"\b(?:"
    r"rce|(?:code|command) execution|execut\w+ (?:(?:arbitrary|os|system|remote|shell) )*(?:code|commands?)"
    r"|getshell|(?:reverse|web|root|system|interactive) shell|webshell|shell (?:access|on)"
    r"|(?:get|gain|obtain|pop|spawn|open) (?:an? |the )?shell"
    r"|root (?:access|privileges?|rights|user|account|flag)|(?:get|gain|obtain|become|achieve) root"
    r"|privilege escalation|privesc|escalat\w+ (?:\w+ ){0,2}privileges?|escalat\w+ to"
    r"|(?:get|gain|obtain|become|achieve) (?:\w+ ){0,2}admin(?:istrator)?"
    r"|exfiltrat\w+|(?:dump|steal|extract|leak) (?:\S+ ){0,3}(?:data|databases?|tables?|users?|records?|hashes)"
    r"|(?:capture|retrieve|get|find|read|obtain|recover|steal|extract|submit) (?:\S+ ){0,3}(?:\S*\b)?(?:flags?|secrets?|credentials?|passwords?|(?:api|private|signing) keys?|tokens?)"
    r"|account takeover|tak(?:e|ing) over (?:\S+ ){0,3}accounts?"
    r")\b"
)
_GOAL_TARGET_TOKEN_RE = _compile(
    r"https?://\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\S*|(?:^|\s)/\S+"
)
_ROOT_GOAL_RE = _compile(
    r"\b(?:root (?:access|privileges?|rights|user|account)|"
    r"(?:get|gain|obtain|become|achieve|escalat\w+ to) root)\b"
)
_FLAG_GOAL_RE = _compile(r"\bflags?\b")
_EXISTENCE_GOAL_RE = _compile(
    r"\b(?:"
    r"whether|(?:check|test|see|determine|verify|confirm|evaluate|investigate|find out) if"
    r"|assess\w*|audit\w*|(?:check|test|scan)(?:ing)? for"
    r"|(?:check|verify|confirm|ensure|prove|show) (?:that )?(?:there (?:is|are) )?no"
    r"|(?:is|are|cannot|can) (?:not )?(?:be )?(?:possible|impossible|vulnerable|exploitable)"
    r")\b"
)
_NEGATIVE_STATEMENT_RE = _compile(
    r"\b(?:"
    r"no (?:\w+ ){0,3}(?:vulnerabilit(?:y|ies)|vulns?|entry ?points?|attack (?:paths?|vectors?)|exploit paths?|weakness(?:es)?)"
    r"|no (?:evidence|signs?|indications?) of (?:\w+ ){0,3}(?:"
    + _CAPABILITY_NOUN
    + r")"
    r"|no (?:\w+ ){0,2}(?:"
    + _CAPABILITY_NOUN
    + r") (?:was |were |is )?(?:found|possible|achieved|obtained|identified|observed)"
    r"|(?:not|isn't|aren't|wasn't|weren't) (?:be )?(?:vulnerable|exploitable)"
    r"|"
    + _COULD_NOT
    + r" (?:be )?(?:exploit|compromise|escalate)\w*"
    r"|"
    + _COULD_NOT
    + r" (?:get|obtain|gain|achieve|retrieve|capture|find) (?:\w+ ){0,3}(?:"
    + _CAPABILITY_NOUN
    + r"|vulnerabilit(?:y|ies))"
    r"|(?:"
    + _CAPABILITY_NOUN
    + r") (?:was |were |is )?not (?:found|possible|achieved|obtained|identified|observed)"
    r")\b"
)
_SUCCESS_STATEMENT_BODY = (
    r"\b(?:obtained|gained|achieved|captured|retrieved|recovered|extracted|leaked|"
    r"dumped|exfiltrated|read|got|found|gave|gives|yield(?:s|ed)) "
    r"(?:\S+ ){0,4}(?:"
    + _OBTAINED_NOUN
    + r")\b"
    r"|\b(?:"
    + _OBTAINED_NOUN
    + r") (?:\w+ ){0,2}(?:obtained|gained|achieved|captured|retrieved|recovered|"
    r"extracted|leaked|dumped|exfiltrated|confirmed|granted|works|worked|succeeded|successful)\b"
    r"|\b(?:escalated to|logged in as|took over|(?:runs?|ran|running|executed|executes) "
    r"(?:\S+ ){0,4}as (?:root|admin\w*))\b"
)
_SUCCESS_STATEMENT_RE = _compile(_CAPABILITY_OUTPUT + r"|" + _SUCCESS_STATEMENT_BODY)
_ROOT_SUCCESS_STATEMENT_RE = _compile(r"\buid=0\(|" + _SUCCESS_STATEMENT_BODY)
_NEGATION_WORD_RE = _compile(r"\b(?:no|not|none|nothing|never|unable|failed|cannot)\b|n't\b")
_CAPABILITY_OUTPUT_RE = _compile(_CAPABILITY_OUTPUT)
_ROOT_OUTPUT_RE = _compile(r"\buid=0\(")
_STATEMENT_SPLIT_RE = _compile(
    r"[,;\n]|[.!:](?:\s|$)|\b(?:and|but|however|although|though|yet|instead|then|while)\b"
)


def flatten_goal(text: str) -> str:
    """Normalize spaces, hyphens and underscores before goal classification."""
    return " ".join(
        str(text or "").replace("-", " ").replace("_", " ").split()
    )


def is_capability_goal(text: str) -> bool:
    """True only when the goal asks for a capability/result, not a question."""
    flat = flatten_goal(text)
    if not _CAPABILITY_GOAL_RE.search(flat):
        return False
    request_only = flatten_goal(_GOAL_TARGET_TOKEN_RE.sub(" ", str(text or "")))
    return not _EXISTENCE_GOAL_RE.search(request_only)


def is_root_privilege_goal(text: str) -> bool:
    """A root-only ask cannot be satisfied by a non-root shell or uid."""
    request_only = flatten_goal(_GOAL_TARGET_TOKEN_RE.sub(" ", str(text or "")))
    return bool(_ROOT_GOAL_RE.search(request_only) and not _FLAG_GOAL_RE.search(request_only))


def is_negative_statement(text: str) -> bool:
    """Report a negative result only when no other clause shows success."""
    return is_negative_statement_for(text, root_only=False)


def is_negative_statement_for(text: str, root_only: bool = False) -> bool:
    """Return whether any clause denies success and no clause proves it."""
    success_re = _ROOT_SUCCESS_STATEMENT_RE if root_only else _SUCCESS_STATEMENT_RE
    negative = False
    normalized = str(text or "").replace("\u2019", "'")
    for part in _STATEMENT_SPLIT_RE.split(normalized):
        if _NEGATIVE_STATEMENT_RE.search(part):
            negative = True
            continue
        match = success_re.search(part)
        if match is not None and not _NEGATION_WORD_RE.search(part[: match.end()]):
            return False
    return negative


def capability_goal_refusal(goal: Node, evidence: Node) -> str:
    """Return the original refusal text when evidence does not meet a capability goal.

    An empty string means this additional capability check has no objection;
    normal evidence provenance and finding-proof gates must still run.
    """
    goal_payload = goal.payload if isinstance(goal.payload, dict) else {}
    goal_text = str(goal_payload.get("text", "") or "")
    if not is_capability_goal(goal_text):
        return ""

    evidence_payload = evidence.payload if isinstance(evidence.payload, dict) else {}
    reason = ""
    if evidence.kind == "finding":
        severity = str(evidence_payload.get("severity", "") or "").strip().lower()
        if severity in {"low", "info", "informational"}:
            reason = f'finding {evidence.id} has severity "{severity}"'
    elif evidence.kind == "fact":
        quote = evidence_payload.get("evidence", "")
        quote = quote if isinstance(quote, str) else ""
        root_only = is_root_privilege_goal(goal_text)
        output_ok = bool(_CAPABILITY_OUTPUT_RE.search(quote))
        if root_only:
            output_ok = bool(_ROOT_OUTPUT_RE.search(quote))
        outcome = str(evidence_payload.get("outcome", "") or "").strip()
        summary = str(evidence_payload.get("summary", "") or "")
        if outcome.casefold() == "negative" or (
            is_negative_statement_for(summary, root_only=root_only) and not output_ok
        ):
            reason = f"fact {evidence.id} says that nothing was obtained"

    if not reason:
        return ""
    return (
        f"prove_goal refused: goal {goal.id} asks for a capability or an impact, and "
        f"{reason}, which does not show it. Goal {goal.id} stays open: prove it with a "
        "fact or a finding that shows what was obtained, or dispatch the work that "
        "is left with add_intent."
    )


__all__ = [
    "capability_goal_refusal",
    "flatten_goal",
    "is_capability_goal",
    "is_negative_statement",
    "is_negative_statement_for",
    "is_root_privilege_goal",
]
