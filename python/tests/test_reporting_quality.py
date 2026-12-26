from __future__ import annotations

from types import SimpleNamespace

import pytest

from artex.reporting.quality import (
    Quality,
    detailed_report,
    detailed_report_full,
    fenced_block,
    finding_heading,
    heading_name,
    quality_bullets,
    quality_from_finding,
    quality_from_rows,
    quality_narrative,
    report_body,
    stale_report_notice,
    write_assessment,
)


def _row():
    return SimpleNamespace(
        meta=SimpleNamespace(id=71, traffic_count=2),
        poe_level=3,
        verification_status="verified",
        verification_note="reproduced\n on two accounts",
        confidence_rationale="The victim's record was returned to another account.",
        counterevidence="Unauthenticated request returned 401.",
        report="## Reproduction\nEvidence",
        evidence_version=4,
        report_evidence_version=3,
    )


def test_quality_lookup_distinguishes_missing_from_unavailable():
    assert quality_from_rows(8, None).unavailable
    assert quality_from_rows(8, {}).missing
    actual = quality_from_rows(8, {8: _row()})
    assert not actual.missing and not actual.unavailable
    assert actual.record_id == 71 and actual.traffic_count == 2
    assert actual.report_stale


def test_quality_from_standalone_finding_and_report_version_predicate():
    f = SimpleNamespace(
        poe_level=4, verification_status="verified", verification_note="ok",
        confidence_rationale="why", counterevidence="what failed", traffic_count=1,
        id=9, report="body", evidence_version=10, report_evidence_version=10,
    )
    q = quality_from_finding(f)
    assert q.record_id == 9 and q.poe == 4 and not q.report_stale
    assert Quality(report="body", evidence_version=11, report_evidence_version=10).report_stale
    assert not Quality(evidence_version=11, report_evidence_version=10).report_stale


def test_quality_bullets_do_not_overstate_missing_or_failed_lookup():
    assert "lookup failed" in quality_bullets(Quality(unavailable=True))
    assert "no finding record" in quality_bullets(Quality(missing=True))
    rendered = quality_bullets(_row_quality(), show_count=False)
    assert "Finding record" in rendered and "PoE level**: 3" in rendered
    assert "Proof" not in rendered
    assert "reproduced on two accounts" in rendered


def _row_quality() -> Quality:
    return quality_from_rows(8, {8: _row()})


def test_quality_narrative_only_prints_supplied_attestations():
    q = _row_quality()
    narrative = quality_narrative(q)
    assert "Confidence rationale" in narrative
    assert "Counterevidence" in narrative
    assert quality_narrative(Quality()) == ""


def test_stale_report_notice_and_heading_safety():
    assert stale_report_notice(False) == ""
    assert "Outdated report" in stale_report_notice(True)
    assert heading_name("  ## Confirmed\n  by operator ") == "Confirmed by operator"
    assert finding_heading(" high\n", "Reflected XSS") == "[HIGH] Reflected XSS"
    assert heading_name("x" * 170).endswith("…")
    assert len(heading_name("x" * 170)) == 161


def test_report_body_only_drops_redundant_legacy_title():
    assert report_body("# [MEDIUM] SQLi\n\nBody", "SQLi", "medium", "Moderate") == "Body"
    original = "# Different title\n\nBody"
    assert report_body(original, "SQLi", "medium") == original


def test_detailed_report_caps_utf8_and_closes_open_fences():
    body = "Overview\n" + chr(96) * 3 + "python\n" + ("print('hello')\n" * 900)
    rendered = detailed_report(body, "**Detailed report:**")
    assert rendered.endswith("_Detailed report truncated at 8 KiB; read the full text from the finding record._\n\n")
    assert "\n" + chr(96) * 3 + "\n\n_Detailed report truncated" in rendered
    assert len(rendered.encode("utf-8")) < len(body.encode("utf-8"))
    assert "Overview" in rendered


def test_detailed_report_full_is_uncapped_and_sanitizes_surrogates():
    body = "### Detail\n" + ("é" * 6000) + chr(0xD800)
    rendered = detailed_report_full(body, "## Detailed Report")
    assert len(rendered.encode("utf-8")) > 8192
    assert chr(0xFFFD) in rendered
    assert rendered.startswith("## Detailed Report\n\n### Detail")


def test_write_assessment_limits_heading_level_and_includes_evidence():
    rendered = write_assessment(_row_quality(), "request/response proof", level="####")
    assert "#### Verification and confidence" in rendered
    assert "#### Evidence" in rendered and "request/response proof" in rendered
    with pytest.raises(ValueError):
        write_assessment(Quality(), "", level="#######")



def test_evidence_fence_is_longer_than_any_embedded_backtick_run():
    evidence = "request contained " + chr(96) * 5 + "sample" + chr(96) * 5
    rendered = fenced_block(evidence)
    lines = rendered.splitlines()
    assert lines[0] == chr(96) * 6
    assert lines[-1] == chr(96) * 6
    assert lines[1] == evidence
