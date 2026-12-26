from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from artex.reporting.finding_markdown import (
    finding_traffic_markdown,
    findings_markdown,
    single_finding_markdown,
)


def _finding(
    id: int,
    *,
    severity: str = "medium",
    name: str = "Example",
    vulnclass: str = "cwe-639",
    created_at: datetime | None = None,
    status: str = "confirmed",
    report_state: str = "submitted",
    report: str = "## Overview\n\nAn evidence-backed description.",
    evidence: str = "HTTP request and response evidence",
    traffic_bindings=(),
    summary: str = "A useful summary",
):
    return SimpleNamespace(
        id=id,
        severity=severity,
        name=name,
        vulnclass=vulnclass,
        created_at=created_at or datetime(2026, 12, 26, tzinfo=timezone.utc),
        status=status,
        report_state=report_state,
        task_description="Test target",
        summary=summary,
        evidence=evidence,
        poe_level=3,
        verification_status="verified",
        verification_note="reproduced\non two accounts",
        confidence_rationale="The victim's record was returned to another account.",
        counterevidence="A neighbouring request was denied.",
        traffic_count=len(traffic_bindings),
        traffic_bindings=traffic_bindings,
        report=report,
        evidence_version=4,
        report_evidence_version=4,
    )


def _binding(
    id: int = 8,
    *,
    role: str = "proof",
    note: str = "Verified from a second account\nwith a separate session",
):
    tick = chr(96)
    return SimpleNamespace(
        id=id,
        finding_id=7,
        role=role,
        note=note,
        snapshot=SimpleNamespace(
            method="GET",
            url="https://api.example.test/orders/7?x=" + tick + "marker" + tick,
            status=200,
        ),
    )


def test_single_finding_markdown_contains_quality_metadata_and_body():
    finding = _finding(
        7,
        severity="Moderate",
        name="BOLA",
        report="## Overview\n\nProof of cross-account object access.\n\n## Fix\n\nBind owner server-side.",
    )
    generated = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    rendered = single_finding_markdown(finding, generated)

    assert rendered.startswith("# [MEDIUM] BOLA\n\n")
    assert "- **Class**: cwe-639" in rendered
    assert "- **Status**: confirmed" in rendered
    assert "- **CWE**: CWE-639" in rendered
    assert "- **Report stage**: submitted" in rendered
    assert "- **Task**: Test target" in rendered
    assert "- **Found at**: 2026-12-26 00:00:00 +00:00" in rendered
    assert "- **Generated at**: 2026-12-26 10:00:00 +00:00" in rendered
    assert "## Verification and confidence" in rendered
    assert "- **Finding record**: #7" in rendered
    assert "- **PoE level**: 3" in rendered
    assert "- **Verification**: Verified" in rendered
    assert "- **Verification note**: reproduced on two accounts" in rendered
    assert "**Confidence rationale**:" in rendered
    assert "**Counterevidence**:" in rendered
    assert "## Evidence" in rendered
    assert "## Detailed Report\n\n## Overview" in rendered
    assert "### Fix" in rendered


def test_combined_findings_markdown_orders_and_separates_severity_and_verification():
    findings = [
        _finding(1, severity="low", name="cookie"),
        _finding(2, severity="critical", name="RCE"),
        _finding(3, severity="high", name="BOLA"),
        _finding(4, severity="informational", name="banner"),
        _finding(5, severity="", name="unrated"),
    ]
    rendered = findings_markdown(
        findings,
        datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
    )
    assert rendered.startswith("# Vulnerability Findings Summary Report")
    assert "- **Total findings**: 5" in rendered
    assert "| Critical | 1 |" in rendered
    assert "| High | 1 |" in rendered
    assert "| Medium | 0 |" in rendered
    assert "| Low | 1 |" in rendered
    assert "| Other / unrated | 2 |" in rendered
    assert "**Verification**: Verified 5" in rendered
    assert rendered.index("[CRITICAL] RCE") < rendered.index("[HIGH] BOLA")
    assert rendered.index("[HIGH] BOLA") < rendered.index("[LOW] cookie")
    assert rendered.index("[LOW] cookie") < rendered.index("[INFORMATIONAL] banner")
    assert "#### Overview" in rendered


def test_findings_markdown_empty_export_keeps_summary_rows():
    rendered = findings_markdown([], datetime(2026, 12, 26, tzinfo=timezone.utc))
    assert "- **Total findings**: 0" in rendered
    for severity in ("Critical", "High", "Medium", "Low"):
        assert f"| {severity} | 0 |" in rendered
    assert "_No matching vulnerabilities._" in rendered
    assert "## Findings" not in rendered


def test_traffic_markdown_replaces_backticks_and_links_only_in_single_export():
    binding = _binding()
    finding = _finding(7, traffic_bindings=(binding,))
    combined = findings_markdown([finding], datetime(2026, 12, 26, tzinfo=timezone.utc))
    single = single_finding_markdown(finding, datetime(2026, 12, 26, tzinfo=timezone.utc))

    tick = chr(96)
    for rendered in (combined, single):
        assert "Evidence version: 4 · bindings: 1" in rendered
        expected = tick + "GET https://api.example.test/orders/7?x=%60marker%60" + tick + ", status 200"
        assert expected in rendered
        assert "Verified from a second account\n   with a separate session" in rendered
        assert "- **Proof**" not in rendered

    assert "evidence/7/8/request.http" not in combined
    assert "evidence/7/8/response.http" not in combined
    assert "[Request message](evidence/7/8/request.http)" in single
    assert "[Response message](evidence/7/8/response.http)" in single


def test_stale_finding_report_warns_before_the_report_body():
    finding = _finding(10, report="## Overview\n\nStale body.")
    finding.evidence_version = 9
    finding.report_evidence_version = 8
    rendered = single_finding_markdown(finding, datetime(2026, 12, 26, tzinfo=timezone.utc))
    warning = "The evidence has changed; the detailed report needs updating."
    assert rendered.count(warning) == 1
    assert rendered.index(warning) < rendered.index("## Detailed Report")


def test_findings_export_preserves_triage_values_and_missing_defaults():
    finding = _finding(
        12,
        status="ignored",
        report_state="none",
        evidence="",
        summary="",
        report="",
    )
    rendered = single_finding_markdown(finding, datetime(2026, 12, 26, tzinfo=timezone.utc))
    assert "- **Status**: ignored" in rendered
    assert "- **Report stage**: none" in rendered
    assert "_No summary provided._" in rendered
    assert "## Evidence" not in rendered
    assert "## Detailed Report" not in rendered


def test_finding_traffic_markdown_is_empty_without_bindings():
    assert finding_traffic_markdown(_finding(1)) == ""
