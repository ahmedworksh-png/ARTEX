"""Task-level Markdown report renderer, ported from ARTEX's report package."""
from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from artex.domain.findings import normalize_severity
from artex.reporting.markdown import reindent_markdown_headings
from artex.reporting.quality import (
    Quality,
    detailed_report_shaped,
    finding_heading,
    heading_name,
    quality_from_rows,
    report_body,
    stale_report_notice,
    verification_label,
    write_assessment,
)

REPORT_MAX_GAPS = 200
MAX_FRONTIER_CELLS_PER_TASK = 2_000
INVALIDATING_FINDING_STATUSES = frozenset({"false_positive", "duplicate", "ignored"})
RESIDUAL_BLOCKED_MISSING_AUTH = "blocked_missing_auth"
RESIDUAL_UNTESTED_AT_FINISH = "untested_at_finish"


@dataclass(frozen=True, slots=True)
class TaskFindingNode:
    """The report-facing part of an exploration finding node."""
    id: int
    payload: bytes | str | Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class CoverageCompleteness:
    state: str
    caveat: str


@dataclass(frozen=True, slots=True)
class CoverageGap:
    kind: str
    risk_area: str
    surface: str = ""
    vector: str = ""

    def __str__(self) -> str:
        base = f"{self.kind} {self.risk_area}" if not self.surface else (
            f"{self.kind} {self.surface} {self.risk_area}"
        )
        return f"{base} [vector={self.vector}]" if self.vector else base


@dataclass(frozen=True, slots=True)
class CoverageLedger:
    entries: Sequence[Any] = ()
    gaps: Sequence[CoverageGap] = ()
    completeness: CoverageCompleteness | None = None


@dataclass(frozen=True, slots=True)
class FrontierCell:
    surface: str
    risk_area: str
    vector: str = ""
    actor: str = ""
    requires_device: bool = False
    stalled: bool = False
    stagnation_count: int = 0

    def __str__(self) -> str:
        value = f"{self.risk_area} @ {self.surface}"
        if self.vector:
            value += f" [vector={self.vector}]"
        if self.actor:
            value += f" [actor={self.actor}]"
        if self.requires_device:
            value += " [device]"
        if self.stalled or self.stagnation_count > 0:
            value += " [stalled]"
        return value


@dataclass(frozen=True, slots=True)
class ResidualCell:
    disposition: str
    frontier_cell: FrontierCell


@dataclass(frozen=True, slots=True)
class CoverageResidual:
    finished: bool
    epoch: int = 0
    late: int = 0
    omitted: bool = False
    counts: Mapping[str, int] = field(default_factory=dict)
    cells: Sequence[ResidualCell] = ()


@dataclass(frozen=True, slots=True)
class TaskReportInput:
    title: str = ""
    goal: str = ""
    generated_at: datetime | None = None
    asset_counts: Mapping[str, int] | None = None
    findings: Sequence[TaskFindingNode] = ()
    coverage: CoverageLedger | None = None
    residual: CoverageResidual | None = None
    # None means the DB lookup failed; an empty map means no standalone rows.
    quality: Mapping[int, Any] | None = None


@dataclass(frozen=True, slots=True)
class _FindingView:
    vuln_class: str
    name: str
    severity: str
    summary: str
    poc: str
    status: str
    quality: Quality


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _payload(value: bytes | str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return parsed if isinstance(parsed, Mapping) else {}


def _parse_finding(node: TaskFindingNode, rows: Mapping[int, Any] | None) -> _FindingView:
    payload = _payload(node.payload)
    evidence = payload.get("evidence")
    evidence_map = evidence if isinstance(evidence, Mapping) else {}
    return _FindingView(
        vuln_class=_text(payload.get("vulnclass")),
        name=_text(payload.get("name")),
        severity=_text(payload.get("severity")),
        summary=_text(payload.get("summary")),
        poc=_text(evidence_map.get("poc")),
        status=_text(payload.get("status")),
        quality=quality_from_rows(node.id, rows),
    )


def _row_status(rows: Mapping[int, Any] | None, node_id: int) -> str:
    if rows is None:
        return ""
    row = rows.get(node_id)
    meta = getattr(row, "meta", None) if row is not None else None
    status = getattr(meta, "status", "") if meta is not None else ""
    return status if isinstance(status, str) else ""


def _severity_rank(value: str) -> int:
    return {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
    }.get(normalize_severity(value), 4)


def _report_time(value: datetime | None) -> str:
    if value is None or (value.year == 1 and value.month == 1 and value.day == 1
                         and value.hour == 0 and value.minute == 0 and value.second == 0
                         and value.microsecond == 0):
        return "Unknown"
    offset = value.utcoffset() if value.tzinfo is not None else None
    total_seconds = int(offset.total_seconds()) if offset is not None else 0
    sign = "+" if total_seconds >= 0 else "-"
    total_seconds = abs(total_seconds)
    zone = f"{sign}{total_seconds // 3600:02d}:{(total_seconds % 3600) // 60:02d}"
    return value.strftime("%Y-%m-%d %H:%M:%S") + " " + zone


def _nz(value: str, fallback: str) -> str:
    return fallback if not value.strip() else value


def _escape_heading_markers(value: str) -> str:
    lines = value.split("\n")
    for index, line in enumerate(lines):
        trimmed = line.lstrip(" ")
        if not trimmed:
            continue
        marker = trimmed[0]
        if marker in {"#", ">"}:
            escaped = trimmed.replace(marker, "\\" + marker)
            lines[index] = line[: len(line) - len(trimmed)] + escaped
    return "\n".join(lines)


def _write_finding_summary(name: str, summary: str, out: list[str]) -> None:
    if summary == heading_name(name):
        return
    if summary == name:
        summary = _escape_heading_markers(summary)
    out.append((summary if summary.strip() else "_No summary provided._") + "\n\n")


def _write_severity_summary(counts: Mapping[str, int], out: list[str]) -> None:
    out.extend(("| Severity | Count |\n| --- | ---: |\n",))
    for label in ("Critical", "High", "Medium", "Low"):
        out.append(f"| {label} | {counts.get(label, 0)} |\n")
    other = counts.get("Other / unrated", 0)
    if other > 0:
        out.append(f"| Other / unrated | {other} |\n")
    out.append("\n")


def _write_coverage(out: list[str], coverage: CoverageLedger | None) -> None:
    if coverage is None:
        return
    out.append("## Coverage gaps\n\n")
    if coverage.completeness is not None:
        out.append(
            f"- **Completeness**: {coverage.completeness.state}. "
            f"{coverage.completeness.caveat}\n"
        )
    entries = tuple(coverage.entries)
    gaps = tuple(coverage.gaps)
    out.append(f"- Ledger entries: {len(entries)}, open gaps: {len(gaps)}\n")
    for index, gap in enumerate(gaps):
        if index == REPORT_MAX_GAPS:
            out.append(f"- and {len(gaps) - REPORT_MAX_GAPS} more (see the coverage API)\n")
            break
        out.append(f"- {gap}\n")
    out.append("\n")


def _write_residual(out: list[str], residual: CoverageResidual | None) -> None:
    if residual is None or (not residual.cells and not residual.omitted):
        return
    out.append("## Untested surface\n\n")
    if not residual.finished:
        out.append("_The task has not ended: these cells are open so far._\n\n")
    for disposition, explanation in (
        (RESIDUAL_BLOCKED_MISSING_AUTH, "needs an account or a session that the task did not have"),
        (RESIDUAL_UNTESTED_AT_FINISH, "not tested; not clean"),
    ):
        count = residual.counts.get(disposition, 0)
        if count > 0:
            out.append(f"- **{disposition}**: {count} ({explanation})\n")
    if residual.late > 0:
        out.append(
            f"- Found after coverage epoch {residual.epoch} was frozen: {residual.late}\n"
        )
    if residual.omitted:
        out.append(
            "- More candidates were found than the frontier can hold: this list is not complete.\n"
        )
    out.append("\n")
    for index, item in enumerate(residual.cells):
        if index == MAX_FRONTIER_CELLS_PER_TASK:
            out.append(
                f"- and {len(residual.cells) - MAX_FRONTIER_CELLS_PER_TASK} more "
                f"(capped at {MAX_FRONTIER_CELLS_PER_TASK})\n"
            )
            break
        out.append(f"- {item.disposition}: {item.frontier_cell}\n")
    if residual.cells:
        out.append("\n")


def task_report_markdown(report: TaskReportInput) -> str:
    """Render ARTEX's task report, including triage, proof quality and coverage residuals."""
    out: list[str] = [
        f"# Penetration Test Report — {_nz(report.title, 'Unnamed task')}\n\n",
        f"- **Task goal**: {_nz(report.goal, '(unspecified)')}\n",
        f"- **Generated at**: {_report_time(report.generated_at)}\n\n",
    ]

    findings: list[_FindingView] = []
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Other / unrated": 0}
    verification_counts: dict[str, int] = {}
    excluded = 0
    for node in report.findings:
        finding = _parse_finding(node, report.quality)
        current_status = _row_status(report.quality, node.id)
        if current_status.strip():
            finding = _FindingView(
                finding.vuln_class, finding.name, finding.severity, finding.summary,
                finding.poc, current_status, finding.quality,
            )
        if finding.status.strip().lower() in INVALIDATING_FINDING_STATUSES:
            excluded += 1
            continue
        findings.append(finding)
        normalized = normalize_severity(finding.severity)
        severity_label = {
            "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"
        }.get(normalized, "Other / unrated")
        severity_counts[severity_label] += 1

        quality = finding.quality
        label = verification_label(quality.verification)
        if quality.missing:
            label = "No record"
        elif quality.unavailable:
            label = "Lookup failed"
        elif quality.verification and quality.verification not in {
            "verified", "unverified", "blocked", "not_assessed", "false_positive"
        }:
            label = "Other"
        verification_counts[label] = verification_counts.get(label, 0) + 1

    out.append("## Summary\n\n")
    out.append(f"- Confirmed findings: **{len(findings)}**\n")
    if excluded > 0:
        out.append(
            f"- Left out after triage (false positive, duplicate or ignored): {excluded}\n"
        )
    out.append("- Assets: ")
    if report.asset_counts is None:
        out.append("counts unavailable")
    elif not report.asset_counts:
        out.append("none recorded")
    for index, asset_type in enumerate(sorted(report.asset_counts or {})):
        if index:
            out.append(", ")
        out.append(f"{asset_type} {report.asset_counts[asset_type]}")
    out.append("\n\n")

    if findings:
        _write_severity_summary(severity_counts, out)
        verification = " · ".join(
            f"{label} {count}" for label, count in sorted(verification_counts.items())
        )
        if verification:
            out.append(f"**Verification**: {verification}\n\n")

    out.append("## Findings\n\n")
    if not findings:
        out.append("_No vulnerabilities confirmed this time._\n\n")
    else:
        findings.sort(key=lambda item: _severity_rank(normalize_severity(item.severity)))
        for index, finding in enumerate(findings):
            if index:
                out.append("---\n\n")
            name = _nz(finding.name, _nz(finding.vuln_class, "Uncategorized"))
            severity = normalize_severity(finding.severity)
            out.append(
                f"### {index + 1}. {finding_heading(severity, name)}\n\n"
            )
            _write_finding_summary(name, finding.summary, out)
            out.append(f"- **Status**: {_nz(finding.status, 'Not recorded')}\n\n")
            out.append(write_assessment(finding.quality, finding.poc, level="####", show_count=True))
            out.append(stale_report_notice(finding.quality.report_stale))
            detail = report_body(
                finding.quality.report, name, severity, finding.severity
            )
            out.append(detailed_report_shaped(
                detail, "**Detailed report:**", shape=lambda body: reindent_markdown_headings(body, 4)
            ))

    _write_coverage(out, report.coverage)
    _write_residual(out, report.residual)
    return "".join(out)
