"""Markdown exports for individual findings and finding collections."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from artex.domain.findings import normalize_severity
from artex.knowledge import canonical_cwe
from artex.reporting.exports import finding_title, sort_findings_for_export
from artex.reporting.markdown import reindent_markdown_headings
from artex.reporting.quality import (
    detailed_report_full,
    finding_heading,
    quality_from_finding,
    report_body,
    stale_report_notice,
    verification_label,
    write_assessment,
)
from artex.reporting.task import _write_finding_summary


def _get(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, dict):
        return value.get(key, default)
    return getattr(value, key, default)


def _date_time(value: Any) -> str:
    if not isinstance(value, datetime):
        return "Unknown"
    if value.year == value.month == value.day == 1 and (
        value.hour == value.minute == value.second == value.microsecond == 0
    ):
        return "Unknown"
    offset = value.utcoffset() if value.tzinfo is not None else None
    seconds = int(offset.total_seconds()) if offset is not None else 0
    sign = "+" if seconds >= 0 else "-"
    seconds = abs(seconds)
    zone = f"{sign}{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}"
    return value.strftime("%Y-%m-%d %H:%M:%S") + " " + zone


def _nz(value: Any, fallback: str) -> str:
    text = str(value or "")
    return fallback if not text.strip() else text


def _traffic_bindings(finding: Any) -> tuple[Any, ...]:
    value = _get(finding, "traffic_bindings", ()) or ()
    return tuple(value)


def _snapshot(binding: Any) -> Any:
    return _get(binding, "snapshot", {}) or {}


def finding_traffic_markdown(finding: Any, *, attachments: bool = False) -> str:
    """Describe linked captured exchanges; add relative body paths in ZIP manifests."""
    bindings = _traffic_bindings(finding)
    if not bindings:
        return ""
    finding_id = int(_get(finding, "id", 0) or 0)
    evidence_version = int(_get(finding, "evidence_version", 0) or 0)
    out = [
        ("## Related Traffic Evidence\n\n" if attachments else "#### Related Traffic Evidence\n\n"),
        f"Evidence version: {evidence_version} · bindings: {len(bindings)}\n\n",
    ]
    tick = chr(96)
    for index, binding in enumerate(bindings, start=1):
        binding_id = int(_get(binding, "id", 0) or 0)
        role = str(_get(binding, "role", "") or "")
        snap = _snapshot(binding)
        method = str(_get(snap, "method", "") or "")
        url = str(_get(snap, "url", "") or "").replace(tick, "%60")
        status = int(_get(snap, "status", 0) or 0)
        out.append(
            f"{index}. **Evidence #{binding_id} · {role}** — "
            f"{tick}{method} {url}{tick}, status {status}\n"
        )
        note = str(_get(binding, "note", "") or "")
        if note:
            out.append("   " + note.replace("\n", "\n   ") + "\n")
        if attachments:
            prefix = f"evidence/{finding_id}/{binding_id}"
            out.append(
                f"   [Request message]({prefix}/request.http) · "
                f"[Response message]({prefix}/response.http)\n"
            )
    out.append("\n")
    return "".join(out)


def _write_export_details(finding: Any, generated_at: datetime | None) -> str:
    single = generated_at is not None
    level = "##" if single else "####"
    detail_heading = "## Detailed Report" if single else "**Detailed report:**"
    name = finding_title(finding)
    out: list[str] = []
    _write_finding_summary(name, str(_get(finding, "summary", "") or ""), out)

    vulnclass = str(_get(finding, "vulnclass", "") or "")
    if vulnclass and vulnclass != name:
        out.append(f"- **Class**: {vulnclass}\n")
    out.append(f"- **Status**: {_nz(_get(finding, 'status'), 'pending')}\n")
    cwe = canonical_cwe(vulnclass)
    if cwe:
        out.append(f"- **CWE**: {cwe}\n")
    out.append(f"- **Report stage**: {_nz(_get(finding, 'report_state'), 'none')}\n")
    task_description = str(_get(finding, "task_description", "") or "").strip()
    if task_description:
        out.append(f"- **Task**: {task_description}\n")
    out.append(f"- **Found at**: {_date_time(_get(finding, 'created_at'))}\n")
    if single:
        out.append(f"- **Generated at**: {_date_time(generated_at)}\n")
    out.append("\n")

    quality = quality_from_finding(finding)
    bindings = _traffic_bindings(finding)
    evidence = str(_get(finding, "evidence", "") or "")
    out.append(write_assessment(quality, evidence, level=level, show_count=not bool(bindings)))
    out.append(finding_traffic_markdown(finding, attachments=single))
    out.append(stale_report_notice(quality.report_stale))

    severity = normalize_severity(str(_get(finding, "severity", "") or ""))
    body = report_body(quality.report, name, severity, str(_get(finding, "severity", "") or ""))
    body = reindent_markdown_headings(body, 2 if single else 4)
    out.append(detailed_report_full(body, detail_heading))
    return "".join(out)


def single_finding_markdown(finding: Any, generated_at: datetime) -> str:
    """Render the canonical per-finding document used in evidence ZIP exports."""
    heading = finding_heading(
        normalize_severity(str(_get(finding, "severity", "") or "")),
        finding_title(finding),
    )
    return f"# {heading}\n\n" + _write_export_details(finding, generated_at)


def findings_markdown(findings: Iterable[Any], generated_at: datetime) -> str:
    """Render a stable collection export, retaining triage decisions in the selection."""
    items = sort_findings_for_export(findings)
    out = [
        "# Vulnerability Findings Summary Report\n\n",
        f"- **Generated at**: {_date_time(generated_at)}\n\n",
        "## Summary\n\n",
        f"- **Total findings**: {len(items)}\n\n",
    ]

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Other / unrated": 0}
    verification_counts: dict[str, int] = {}
    for finding in items:
        quality = quality_from_finding(finding)
        severity = normalize_severity(str(_get(finding, "severity", "") or ""))
        label = {
            "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"
        }.get(severity, "Other / unrated")
        severity_counts[label] += 1
        verification = verification_label(quality.verification)
        if quality.verification and quality.verification not in {
            "verified", "unverified", "blocked", "not_assessed", "false_positive"
        }:
            verification = "Other"
        verification_counts[verification] = verification_counts.get(verification, 0) + 1

    out.append("| Severity | Count |\n| --- | ---: |\n")
    for severity in ("Critical", "High", "Medium", "Low"):
        out.append(f"| {severity} | {severity_counts[severity]} |\n")
    if severity_counts["Other / unrated"]:
        out.append(f"| Other / unrated | {severity_counts['Other / unrated']} |\n")
    out.append("\n")
    if verification_counts:
        summary = " · ".join(
            f"{label} {count}" for label, count in sorted(verification_counts.items())
        )
        out.append(f"**Verification**: {summary}\n\n")

    if not items:
        out.append("_No matching vulnerabilities._\n")
        return "".join(out)

    out.append("## Findings\n\n")
    for index, finding in enumerate(items, start=1):
        if index > 1:
            out.append("---\n\n")
        heading = finding_heading(
            normalize_severity(str(_get(finding, "severity", "") or "")),
            finding_title(finding),
        )
        out.append(f"### {index}. {heading}\n\n")
        out.append(_write_export_details(finding, None))
    return "".join(out)
