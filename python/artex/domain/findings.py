"""Finding triage, report workflow and evidence-quality domain rules.

These are pure domain contracts mirrored from ARTEX's Go db package. Persistence
and notification side effects deliberately remain in the repository layer.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_DERIVED_FINDING_NAME_RUNES = 120

FINDING_PENDING = "pending"
FINDING_IN_PROGRESS = "in_progress"
FINDING_CONFIRMED = "confirmed"
FINDING_RESOLVED = "resolved"
FINDING_FIXED = "fixed"
FINDING_FALSE_POSITIVE = "false_positive"
FINDING_IGNORED = "ignored"
FINDING_DUPLICATE = "duplicate"
FINDING_RISK_ACCEPTED = "risk_accepted"

FINDING_STATUSES = frozenset({
    FINDING_PENDING, FINDING_IN_PROGRESS, FINDING_CONFIRMED, FINDING_RESOLVED,
    FINDING_FIXED, FINDING_FALSE_POSITIVE, FINDING_IGNORED, FINDING_DUPLICATE,
    FINDING_RISK_ACCEPTED,
})

REPORT_NONE = "none"
REPORT_SUBMITTED = "submitted"
REPORT_ACCEPTED = "accepted"
REPORT_REJECTED = "rejected"
REPORT_DUPLICATE = "duplicate"
REPORT_STATES = frozenset({
    REPORT_NONE, REPORT_SUBMITTED, REPORT_ACCEPTED, REPORT_REJECTED, REPORT_DUPLICATE,
})

SEVERITY_CRITICAL = "critical"
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITIES = frozenset({
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW,
})
_SEVERITY_RANK = {
    SEVERITY_CRITICAL: 4,
    SEVERITY_HIGH: 3,
    SEVERITY_MEDIUM: 2,
    SEVERITY_LOW: 1,
}

VERIFICATION_VERIFIED = "verified"
VERIFICATION_UNVERIFIED = "unverified"
VERIFICATION_BLOCKED = "blocked"
VERIFICATION_NOT_ASSESSED = "not_assessed"
VERIFICATION_FALSE_POSITIVE = "false_positive"
VERIFICATION_STATUSES = frozenset({
    VERIFICATION_VERIFIED, VERIFICATION_UNVERIFIED, VERIFICATION_BLOCKED,
    VERIFICATION_NOT_ASSESSED, VERIFICATION_FALSE_POSITIVE,
})


def valid_finding_status(value: str) -> bool:
    return value in FINDING_STATUSES


def valid_report_state(value: str) -> bool:
    return value in REPORT_STATES


def valid_severity(value: str) -> bool:
    return value in SEVERITIES


def valid_verification_status(value: str) -> bool:
    return value in VERIFICATION_STATUSES


def normalize_severity(value: str) -> str:
    """Canonicalize ARTEX severities while preserving unknown legacy labels."""
    normalized = value.strip().lower()
    return SEVERITY_MEDIUM if normalized == "moderate" else normalized


def severity_rank(value: str) -> int:
    """Return ARTEX's ordering; unknown severities rank below low."""
    return _SEVERITY_RANK.get(normalize_severity(value), 0)


def _clean_title(value: str, max_runes: int = 0) -> str:
    cleaned = " ".join(value.split())
    if not cleaned or max_runes <= 0 or len(cleaned) <= max_runes:
        return cleaned
    if max_runes <= 3:
        return cleaned[:max_runes]
    cut = max_runes - 3
    prefix = cleaned[:cut]
    boundary = prefix.rfind(" ")
    if boundary > cut // 2:
        prefix = prefix[:boundary]
    prefix = prefix.rstrip(" ,;:.-")
    if not prefix:
        prefix = cleaned[:cut]
    return prefix + "..."


def resolve_finding_name(name: str, summary: str, vulnclass: str) -> str:
    """Use explicit name, first non-empty summary line, then vulnerability class."""
    explicit = _clean_title(name)
    if explicit:
        return explicit
    first_line = next((line.strip() for line in summary.splitlines() if line.strip()), "")
    if first_line:
        return _clean_title(first_line, MAX_DERIVED_FINDING_NAME_RUNES)
    return _clean_title(vulnclass, MAX_DERIVED_FINDING_NAME_RUNES)


@dataclass(frozen=True, slots=True)
class FindingQuality:
    """Report-facing proof metadata, kept separate from human triage state."""

    poe_level: int = 0
    verification_status: str = VERIFICATION_UNVERIFIED
    verification_note: str = ""
    counterevidence: str = ""
    confidence_rationale: str = ""
    report: str = ""
    evidence_version: int = 0
    report_evidence_version: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.poe_level <= 4:
            raise ValueError("POE level must be between 0 and 4")
        if not valid_verification_status(self.verification_status):
            raise ValueError(f"invalid verification status {self.verification_status!r}")
        if self.evidence_version < 0 or self.report_evidence_version < 0:
            raise ValueError("evidence versions must be non-negative")

    @property
    def report_stale(self) -> bool:
        """A non-empty report is stale when evidence changed after it was written."""
        return bool(self.report) and self.evidence_version != self.report_evidence_version
