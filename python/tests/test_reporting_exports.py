from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from types import SimpleNamespace

from artex.reporting.exports import (
    CSV_HEADERS,
    MAX_FINDING_FILENAME_BASE_BYTES,
    csv_cell,
    finding_filename,
    finding_traffic_ids,
    finding_title,
    findings_csv,
    sort_findings_for_export,
)


def _finding(
    id: int,
    *,
    name: str = "Example finding",
    vulnclass: str = "IDOR",
    severity: str = "medium",
    created_at: datetime | None = None,
    summary: str = "A summary",
    traffic_bindings=(),
):
    return SimpleNamespace(
        id=id,
        name=name,
        vulnclass=vulnclass,
        severity=severity,
        status="confirmed",
        report_state="submitted",
        task_description="Task description",
        created_at=created_at or datetime(2026, 12, 26, tzinfo=timezone.utc),
        summary=summary,
        traffic_count=len(traffic_bindings),
        traffic_bindings=traffic_bindings,
    )


def test_finding_title_precedence_and_filename_is_bounded():
    finding = _finding(42, name="  ", vulnclass="  BOLA ")
    assert finding_title(finding) == "  BOLA "
    filename = finding_filename(finding)
    assert filename == "medium_BOLA_42.md"

    long = _finding(987654321, name="漏洞" * 150, severity=" Critical ")
    filename = finding_filename(long)
    assert filename.endswith("_987654321.md")
    base = filename[:-3]
    assert len(base.encode("utf-8")) <= MAX_FINDING_FILENAME_BASE_BYTES


def test_finding_filename_removes_path_separators_and_format_controls():
    malicious = _finding(7, name="../../etc/passwd\n#heading\u202e")
    filename = finding_filename(malicious)
    assert "/" not in filename and "\\" not in filename
    assert ".." not in filename
    assert "\u202e" not in filename
    assert filename.endswith("_7.md")


def test_finding_filename_keeps_unicode_letters_and_numbers():
    finding = _finding(18, name="اختبار ثغرة / 漏洞 ١٢٣", severity="High")
    filename = finding_filename(finding)
    assert filename.startswith("high_اختبار_ثغرة_漏洞_١٢٣_")
    assert filename.endswith("_18.md")


def test_csv_formula_cells_are_prefixed_without_changing_safe_values():
    for value in ("=1+1", "+cmd", "-2+3", "@SUM(A1:A2)", "\tformula", "\rformula"):
        assert csv_cell(value) == "'" + value
    assert csv_cell("ordinary") == "ordinary"
    assert csv_cell("") == ""


def test_csv_is_utf8_bom_sorted_and_cwe_resolver_is_explicit():
    newer = _finding(
        2,
        severity="high",
        name="=HYPERLINK(\"x\")",
        summary=" +payload",
        traffic_bindings=(SimpleNamespace(id=19), SimpleNamespace(id=20)),
    )
    older_critical = _finding(1, severity="critical")
    moderate = _finding(3, severity=" Moderate ")
    raw = findings_csv(
        [newer, moderate, older_critical],
        canonical_cwe=lambda value: "CWE-79" if value == "IDOR" else "",
    )
    assert raw.startswith(b"\xef\xbb\xbf")
    decoded = raw[3:].decode("utf-8")
    rows = list(csv.reader(io.StringIO(decoded)))
    assert tuple(rows[0]) == CSV_HEADERS
    assert [row[0] for row in rows[1:]] == ["1", "2", "3"]
    assert rows[2][1] == "'=HYPERLINK(\"x\")"
    assert rows[2][8] == "'+payload"
    assert rows[2][10] == "19,20"
    assert rows[2][11] == "CWE-79"
    # The default resolver uses the exact embedded MITRE list; free text is not guessed.
    without_resolver = list(csv.reader(io.StringIO(findings_csv([newer])[3:].decode("utf-8"))))
    assert without_resolver[1][11] == ""
    known = _finding(8, vulnclass="cwe-79")
    default_resolved = list(csv.reader(io.StringIO(findings_csv([known])[3:].decode("utf-8"))))
    assert default_resolved[1][11] == "CWE-79"


def test_sort_is_stable_for_equal_severity_and_timestamp():
    stamp = datetime(2026, 12, 26, tzinfo=timezone.utc)
    a = _finding(11, severity="high", created_at=stamp)
    b = _finding(12, severity="HIGH", created_at=stamp)
    assert [item.id for item in sort_findings_for_export([a, b])] == [11, 12]


def test_traffic_ids_are_stable_and_empty_when_no_bindings():
    f = _finding(1, traffic_bindings=(SimpleNamespace(id=8), SimpleNamespace(id=3)))
    assert finding_traffic_ids(f) == "8,3"
    assert finding_traffic_ids(_finding(2)) == ""
