from __future__ import annotations

import pytest

from artex.domain.findings import (
    FINDING_STATUSES,
    REPORT_STATES,
    SEVERITIES,
    VERIFICATION_STATUSES,
    FindingQuality,
    normalize_severity,
    resolve_finding_name,
    severity_rank,
    valid_finding_status,
    valid_report_state,
    valid_severity,
    valid_verification_status,
)


def test_workflow_state_sets_are_distinct_and_validated():
    assert valid_finding_status("confirmed")
    assert valid_report_state("submitted")
    assert valid_verification_status("verified")
    assert not valid_finding_status("submitted")
    assert not valid_report_state("confirmed")
    assert not valid_verification_status("accepted")
    assert len(FINDING_STATUSES) == 9
    assert len(REPORT_STATES) == 5
    assert len(VERIFICATION_STATUSES) == 5


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(" CRITICAL ", "critical"), ("Moderate", "medium"), ("MEDIUM", "medium"),
     ("informational", "informational"), ("", "")],
)
def test_severity_normalization_preserves_unknown_values(raw: str, expected: str):
    assert normalize_severity(raw) == expected


def test_severity_rank_matches_art_ex_order():
    assert [severity_rank(v) for v in ("critical", "high", "medium", "low", "other")] == [4, 3, 2, 1, 0]
    assert valid_severity("critical")
    assert not valid_severity("moderate")


def test_resolve_finding_name_precedence_and_whitespace():
    assert resolve_finding_name("  Explicit\n  title ", "ignored", "XSS") == "Explicit title"
    assert resolve_finding_name("", "\n  Summary   title \nsecond line", "XSS") == "Summary title"
    assert resolve_finding_name(" ", "\n ", "  XSS   ") == "XSS"


def test_derived_name_is_bounded_without_splitting_unicode_codepoints():
    long_summary = "مشكلة أمنية " * 30
    title = resolve_finding_name("", long_summary, "XSS")
    assert len(title) <= 120
    assert title.endswith("...")


def test_short_limit_behavior_and_unknown_empty_fallback():
    assert resolve_finding_name("", "", "") == ""
    assert resolve_finding_name("", "", "a" * 130) == "a" * 117 + "..."


def test_report_staleness_is_independent_of_verification_and_triage():
    current = FindingQuality(
        poe_level=4, verification_status="verified", report="Report",
        evidence_version=8, report_evidence_version=8,
    )
    stale = FindingQuality(
        poe_level=4, verification_status="verified", report="Report",
        evidence_version=9, report_evidence_version=8,
    )
    no_report = FindingQuality(evidence_version=9, report_evidence_version=8)
    assert current.report_stale is False
    assert stale.report_stale is True
    assert no_report.report_stale is False


@pytest.mark.parametrize("poe", [-1, 5])
def test_poe_level_is_rejected_outside_contract(poe: int):
    with pytest.raises(ValueError, match="POE level"):
        FindingQuality(poe_level=poe)


def test_invalid_verification_state_is_rejected():
    with pytest.raises(ValueError, match="verification status"):
        FindingQuality(verification_status="accepted")
