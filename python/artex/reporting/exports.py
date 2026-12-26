"""Safe filename and CSV exports for ARTEX finding records."""
from __future__ import annotations

import csv
import io
import posixpath
import unicodedata
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

from artex.domain.findings import normalize_severity

MAX_FINDING_FILENAME_BASE_BYTES = 120
CSV_HEADERS = (
    "ID",
    "Name",
    "Class",
    "Severity",
    "Status",
    "Report Stage",
    "Task",
    "Found At",
    "Summary",
    "Traffic Evidence Count",
    "Traffic Evidence IDs",
    "CWE",
)


def finding_title(finding: Any) -> str:
    """Readable title: name, then vulnerability class, then Uncategorized."""
    for value in (getattr(finding, "name", ""), getattr(finding, "vulnclass", "")):
        if str(value).strip():
            return str(value)
    return "Uncategorized"


def _safe_filename_component(value: str) -> str:
    """NFC-normalize and retain letters, numbers and the safe filename alphabet."""
    normalized = unicodedata.normalize("NFC", value)
    cleaned: list[str] = []
    replacing = False
    for char in normalized:
        category = unicodedata.category(char)
        if category in {"Mn", "Cf"}:
            continue
        if category[0] in {"L", "N"} or char in "._-":
            cleaned.append(char)
            replacing = False
        elif not replacing:
            cleaned.append("_")
            replacing = True
    return "".join(cleaned).strip("._")


def _truncate_utf8(value: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = value.encode("utf-8")
    if len(raw) <= max_bytes:
        return value
    return raw[:max_bytes].decode("utf-8", errors="ignore")


def finding_filename(finding: Any) -> str:
    """Build a bounded, traversal-safe per-finding Markdown filename."""
    severity = normalize_severity(str(getattr(finding, "severity", "")))
    safe_severity = _safe_filename_component(severity) or "info"
    safe_title = _safe_filename_component(finding_title(finding))
    identifier = int(getattr(finding, "id"))
    suffix = f"_{identifier}"
    prefix = safe_severity if not safe_title else f"{safe_severity}_{safe_title}"
    byte_budget = MAX_FINDING_FILENAME_BASE_BYTES - len(suffix.encode("utf-8"))
    if len(prefix.encode("utf-8")) > byte_budget:
        prefix = _truncate_utf8(prefix, byte_budget).rstrip("._")
    name = f"finding_{identifier}" if not prefix else prefix + suffix
    # Keep one last path boundary in the model even though separators were replaced.
    name = posixpath.basename(name)
    if name in {"", ".", ".."}:
        name = f"finding_{identifier}"
    return name + ".md"


def csv_cell(value: str) -> str:
    """Prevent spreadsheet formula interpretation for dangerous leading characters."""
    if value and value[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + value
    return value


def finding_traffic_ids(finding: Any) -> str:
    bindings = getattr(finding, "traffic_bindings", ()) or ()
    return ",".join(str(int(binding.id)) for binding in bindings)


def _severity_rank(value: str) -> int:
    return {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
    }.get(normalize_severity(value), 4)


def sort_findings_for_export(findings: Iterable[Any]) -> tuple[Any, ...]:
    """Stable severity-descending order, then newest first."""
    return tuple(
        sorted(
            findings,
            key=lambda item: (
                _severity_rank(str(getattr(item, "severity", ""))),
                _created_sort_key(getattr(item, "created_at", None)),
            ),
        )
    )


def _created_sort_key(value: datetime | None) -> tuple[int, float]:
    if value is None:
        return (1, 0.0)
    try:
        return (0, -value.timestamp())
    except (OverflowError, OSError, ValueError):
        # Deterministic fallback for extreme or platform-unsupported timestamps.
        return (1, 0.0)


def _found_at(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value is not None else ""


def findings_csv(
    findings: Iterable[Any],
    *,
    canonical_cwe: Callable[[str], str] | None = None,
) -> bytes:
    """Render the ARTEX findings CSV with BOM and spreadsheet-formula protection.

    The canonical resolver validates IDs against the embedded MITRE CWE pack.
    A caller may inject an equivalent resolver for tests or another deployment;
    free text is never guessed to be a CWE identifier.
    """
    if canonical_cwe is None:
        from artex.knowledge import canonical_cwe as resolver
    else:
        resolver = canonical_cwe
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(CSV_HEADERS)
    for finding in sort_findings_for_export(findings):
        identifier = int(getattr(finding, "id"))
        severity = normalize_severity(str(getattr(finding, "severity", "")))
        status = str(getattr(finding, "status", "") or "pending")
        report_state = str(getattr(finding, "report_state", "") or "none")
        task_description = str(getattr(finding, "task_description", "") or "")
        summary = str(getattr(finding, "summary", "") or "").strip()
        traffic_count = int(getattr(finding, "traffic_count", 0) or 0)
        vulnclass = str(getattr(finding, "vulnclass", "") or "")
        cwe = resolver(vulnclass)
        created_at = getattr(finding, "created_at", None)
        row = (
            str(identifier),
            csv_cell(finding_title(finding)),
            csv_cell(vulnclass),
            csv_cell(severity),
            csv_cell(status),
            csv_cell(report_state),
            csv_cell(task_description),
            csv_cell(_found_at(created_at)),
            csv_cell(summary),
            str(traffic_count),
            csv_cell(finding_traffic_ids(finding)),
            csv_cell(cwe),
        )
        writer.writerow(row)
    return b"\xef\xbb\xbf" + output.getvalue().encode("utf-8")
