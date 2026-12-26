from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from artex.reporting.task import (
    CoverageCompleteness,
    CoverageGap,
    CoverageLedger,
    CoverageResidual,
    FrontierCell,
    ResidualCell,
    TaskFindingNode,
    TaskReportInput,
    task_report_markdown,
)


def _node(
    id: int,
    *,
    severity: str = "high",
    name: str = "Example",
    summary: str = "A useful summary",
    status: str = "confirmed",
    report: str = "",
):
    import json

    return TaskFindingNode(
        id=id,
        payload=json.dumps({
            "vulnclass": "cwe-639",
            "name": name,
            "severity": severity,
            "summary": summary,
            "status": status,
            "evidence": {"poc": "reproduction request"},
        }),
    )


def _quality_row(
    *,
    id: int = 71,
    status: str = "confirmed",
    poe: int = 3,
    verification: str = "verified",
    traffic_count: int = 2,
    report: str = "## Overview\n\nA user-controlled identifier selected another user's record.",
    evidence_version: int = 4,
    report_evidence_version: int = 4,
):
    return SimpleNamespace(
        meta=SimpleNamespace(id=id, status=status, traffic_count=traffic_count),
        poe_level=poe,
        verification_status=verification,
        verification_note="reproduced\non two accounts",
        confidence_rationale="The victim record was returned to another account.",
        counterevidence="A neighbouring request was denied.",
        report=report,
        evidence_version=evidence_version,
        report_evidence_version=report_evidence_version,
    )


def test_task_report_summary_sorts_severity_and_excludes_invalid_triage():
    rows = {
        1: _quality_row(status="false_positive"),
        2: _quality_row(id=72, status="confirmed", verification="blocked"),
    }
    report = TaskReportInput(
        title="Shop API",
        goal="Check order isolation",
        generated_at=datetime(2026, 12, 26, 10, 30, tzinfo=timezone.utc),
        asset_counts={"web": 2, "ip": 1},
        findings=(
            _node(1, severity="critical", name="excluded critical"),
            _node(2, severity="High", name="BOLA"),
            _node(3, severity="low", name="cookie flag"),
            _node(4, severity="informational", name="banner disclosure"),
            _node(5, severity="", name="unrated"),
        ),
        quality=rows,
    )
    rendered = task_report_markdown(report)

    assert rendered.startswith("# Penetration Test Report — Shop API")
    assert "- **Task goal**: Check order isolation" in rendered
    assert "- **Generated at**: 2026-12-26 10:30:00 +00:00" in rendered
    assert "- Confirmed findings: **4**" in rendered
    assert "- Left out after triage (false positive, duplicate or ignored): 1" in rendered
    assert "- Assets: ip 1, web 2" in rendered
    assert "| Critical | 0 |" in rendered
    assert "| High | 1 |" in rendered
    assert "| Low | 1 |" in rendered
    assert "| Other / unrated | 2 |" in rendered
    assert "**Verification**: Blocked 1 · Lookup failed 2 · No record 1" in rendered
    assert rendered.index("[HIGH] BOLA") < rendered.index("[LOW] cookie flag")
    assert rendered.index("[LOW] cookie flag") < rendered.index("[INFORMATIONAL] banner disclosure")
    assert "excluded critical" not in rendered


def test_task_report_preserves_missing_and_unavailable_quality_states():
    absent = task_report_markdown(TaskReportInput(
        title="t",
        findings=(_node(1, name="missing row"),),
        quality={},
    ))
    unavailable = task_report_markdown(TaskReportInput(
        title="t",
        findings=(_node(2, name="lookup failure"),),
        quality=None,
    ))
    assert "- **Verification**: not assessed (no finding record" in absent
    assert "- **PoE level**" not in absent
    assert "- **Verification**: unknown (quality lookup failed" in unavailable
    assert "no finding record" not in unavailable
    assert "- **Proof**" not in unavailable


def test_task_report_uses_latest_row_triage_and_stale_report_warning():
    report = TaskReportInput(
        title="t",
        findings=(_node(3, name="reopened finding", status="false_positive"),),
        quality={
            3: _quality_row(
                status="confirmed",
                report="## Overview\n\nA meaningful report body.\n\n## Fix\n\nBind ownership server-side.",
                evidence_version=8,
                report_evidence_version=7,
            )
        },
    )
    rendered = task_report_markdown(report)
    assert "Confirmed findings: **1**" in rendered
    assert "[HIGH] reopened finding" in rendered
    warning = "The evidence has changed; the detailed report needs updating."
    assert rendered.count(warning) == 1
    assert rendered.index(warning) < rendered.index("**Detailed report:**")
    assert "#### Overview" in rendered
    assert "##### Fix" in rendered


def test_task_report_handles_legacy_payloads_empty_summary_and_empty_findings():
    report = TaskReportInput(
        title=" ",
        goal="",
        asset_counts={},
        findings=(
            TaskFindingNode(
                4,
                '{"vulnclass":"SQLi","severity":"medium","summary":"","evidence":{"poc":""}}',
            ),
        ),
    )
    rendered = task_report_markdown(report)
    assert "# Penetration Test Report — Unnamed task" in rendered
    assert "- **Task goal**: (unspecified)" in rendered
    assert "- **Generated at**: Unknown" in rendered
    assert "- Assets: none recorded" in rendered
    assert "[MEDIUM] SQLi" in rendered
    assert "_No summary provided._" in rendered
    assert "_No vulnerabilities confirmed this time._" not in rendered


def test_task_report_keeps_summary_safe_when_heading_name_is_sanitized():
    node = _node(
        5,
        name="## Operator-confirmed issue",
        summary="## Operator-confirmed issue",
    )
    rendered = task_report_markdown(TaskReportInput(
        title="t",
        findings=(node,),
        quality={},
    ))
    assert "[HIGH] Operator-confirmed issue" in rendered
    assert "\\## Operator-confirmed issue" in rendered
    assert "\n## Operator-confirmed issue\n" not in rendered


def test_task_report_renders_coverage_ledger_and_caps_gap_list():
    gaps = tuple(
        CoverageGap(
            kind="needs_follow_up",
            surface=f"/route/{index:03d}",
            risk_area="injection",
        )
        for index in range(203)
    )
    report = TaskReportInput(
        title="coverage",
        coverage=CoverageLedger(
            entries=({"surface": "/a"}, {"surface": "/b"}),
            gaps=gaps,
            completeness=CoverageCompleteness("timeout", "Incomplete scan"),
        ),
    )
    rendered = task_report_markdown(report)
    assert "## Coverage gaps" in rendered
    assert "- **Completeness**: timeout. Incomplete scan" in rendered
    assert "- Ledger entries: 2, open gaps: 203" in rendered
    assert rendered.count("\n- needs_follow_up /route/") == 200
    assert "- and 3 more (see the coverage API)" in rendered
    assert "/route/202" not in rendered


def test_task_report_renders_untested_surface_dispositions_and_late_cells():
    residual = CoverageResidual(
        finished=False,
        epoch=4,
        late=2,
        omitted=True,
        counts={
            "blocked_missing_auth": 1,
            "untested_at_finish": 2,
        },
        cells=(
            ResidualCell(
                "blocked_missing_auth",
                FrontierCell("https://a.test/r001", "authn_authz"),
            ),
            ResidualCell(
                "untested_at_finish",
                FrontierCell(
                    "https://a.test/r002",
                    "injection",
                    vector="http:post",
                    actor="customer",
                    requires_device=True,
                    stalled=True,
                ),
            ),
        ),
    )
    rendered = task_report_markdown(TaskReportInput(title="t", residual=residual))
    assert "## Untested surface" in rendered
    assert "The task has not ended: these cells are open so far." in rendered
    assert "**blocked_missing_auth**: 1 (needs an account or a session that the task did not have)" in rendered
    assert "**untested_at_finish**: 2 (not tested; not clean)" in rendered
    assert "coverage epoch 4 was frozen: 2" in rendered
    assert "More candidates were found than the frontier can hold: this list is not complete." in rendered
    assert "authn_authz @ https://a.test/r001" in rendered
    assert "injection @ https://a.test/r002 [vector=http:post] [actor=customer] [device] [stalled]" in rendered


def test_task_report_omits_empty_coverage_and_residual_sections():
    rendered = task_report_markdown(TaskReportInput(
        title="plain",
        coverage=None,
        residual=CoverageResidual(finished=True),
    ))
    assert "Coverage gaps" not in rendered
    assert "Untested surface" not in rendered
