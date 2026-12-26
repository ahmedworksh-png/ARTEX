"""Proof-quality formatting shared by ARTEX task reports and finding exports."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from artex.domain.findings import normalize_severity

REPORT_MAX_REPORT_BYTES = 8 << 10
HEADING_NAME_MAX_RUNES = 160


@dataclass(frozen=True, slots=True)
class Quality:
    poe: int = 0
    verification: str = ""
    verification_note: str = ""
    confidence_rationale: str = ""
    counterevidence: str = ""
    traffic_count: int = 0
    record_id: int = 0
    report: str = ""
    evidence_version: int = 0
    report_evidence_version: int = 0
    missing: bool = False
    unavailable: bool = False

    @property
    def report_stale(self) -> bool:
        return report_stale(self.report, self.evidence_version, self.report_evidence_version)


def report_stale(report: str, evidence_version: int, report_evidence_version: int) -> bool:
    return bool(report) and evidence_version != report_evidence_version


def quality_from_rows(node_id: int, rows: Mapping[int, Any] | None) -> Quality:
    """None means lookup failure; an empty map means no standalone finding row."""
    if rows is None:
        return Quality(unavailable=True)
    row = rows.get(node_id)
    if row is None:
        return Quality(missing=True)
    meta = row.meta
    return Quality(
        poe=int(row.poe_level),
        verification=str(row.verification_status),
        verification_note=str(row.verification_note),
        confidence_rationale=str(row.confidence_rationale),
        counterevidence=str(row.counterevidence),
        traffic_count=int(meta.traffic_count),
        record_id=int(meta.id),
        report=str(row.report),
        evidence_version=int(row.evidence_version),
        report_evidence_version=int(row.report_evidence_version),
    )


def quality_from_finding(finding: Any) -> Quality:
    return Quality(
        poe=int(finding.poe_level),
        verification=str(finding.verification_status),
        verification_note=str(finding.verification_note),
        confidence_rationale=str(finding.confidence_rationale),
        counterevidence=str(finding.counterevidence),
        traffic_count=int(finding.traffic_count),
        record_id=int(finding.id),
        report=str(finding.report),
        evidence_version=int(finding.evidence_version),
        report_evidence_version=int(finding.report_evidence_version),
    )


def verification_label(value: str) -> str:
    return {
        "": "Unverified",
        "unverified": "Unverified",
        "verified": "Verified",
        "blocked": "Blocked",
        "not_assessed": "Not assessed",
        "false_positive": "False positive",
    }.get(value, value)


def one_line(value: str) -> str:
    return " ".join(value.split())


def quality_bullets(quality: Quality, *, show_count: bool = True) -> str:
    if quality.unavailable:
        return "- **Verification**: unknown (quality lookup failed — proof strength unavailable)\n\n"
    if quality.missing:
        return "- **Verification**: not assessed (no finding record — quality fields unavailable)\n\n"

    lines: list[str] = []
    if quality.record_id > 0:
        lines.append(f"- **Finding record**: #{quality.record_id}")
    lines.append(f"- **Verification**: {verification_label(quality.verification)}")
    lines.append(f"- **PoE level**: {quality.poe}")
    if show_count:
        lines.append(
            f"- **Proof**: {quality.traffic_count} bound traffic exchange(s)"
            if quality.traffic_count > 0 else
            "- **Proof**: no bound traffic evidence"
        )
    note = one_line(quality.verification_note)
    if note:
        lines.append(f"- **Verification note**: {note}")
    return "\n".join(lines) + "\n\n"


def quality_narrative(quality: Quality) -> str:
    if quality.missing or quality.unavailable:
        return ""
    chunks: list[str] = []
    if quality.confidence_rationale.strip():
        chunks.append(f"**Confidence rationale**:\n\n{quality.confidence_rationale}\n\n")
    if quality.counterevidence.strip():
        chunks.append(f"**Counterevidence**:\n\n{quality.counterevidence}\n\n")
    return "".join(chunks)


def stale_report_notice(stale: bool) -> str:
    if not stale:
        return ""
    return "> **Outdated report** — The evidence has changed; the detailed report needs updating.\n\n"


def severity_label(value: str) -> str:
    return one_line(value)


def heading_name(value: str) -> str:
    name = one_line(value).lstrip("#> ")
    if not name:
        return "Uncategorized"
    if len(name) > HEADING_NAME_MAX_RUNES:
        name = name[:HEADING_NAME_MAX_RUNES].rstrip() + "…"
    return name


def finding_heading(severity: str, name: str) -> str:
    return f"[{severity_label(severity).upper() or 'UNRATED'}] {heading_name(name)}"


def report_body(body: str, name: str, severity: str, *legacy_severities: str) -> str:
    stripped = body.lstrip("\r\n")
    first, separator, rest = stripped.partition("\n")
    title = first.removesuffix("\r")
    candidates = {f"# {name}", f"# {finding_heading(severity, name)}"}
    for legacy in legacy_severities:
        if legacy:
            candidates.add(f"# {finding_heading(legacy, name)}")
            candidates.add(f"# {finding_heading(normalize_severity(legacy), name)}")
    if normalize_severity(severity) == "medium":
        candidates.add(f"# {finding_heading('moderate', name)}")
    return rest.lstrip("\r\n") if title in candidates and separator else (
        "" if title in candidates else body
    )


def _unclosed_fence(value: str) -> str:
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    fence = ""
    for line in normalized.split("\n"):
        indent = len(line) - len(line.lstrip(" "))
        if indent > 3:
            continue
        line = line[indent:]
        if len(line) < 3 or line[0] not in (chr(96), "~"):
            continue
        count = 1
        while count < len(line) and line[count] == line[0]:
            count += 1
        if count < 3:
            continue
        tail = line[count:]
        if not fence:
            if line[0] == chr(96) and chr(96) in tail:
                continue
            fence = line[:count]
        elif line[0] == fence[0] and count >= len(fence) and not tail.strip(" \t"):
            fence = ""
    return fence


def detailed_report_shaped(
    body: str,
    heading: str,
    *,
    limit: int = REPORT_MAX_REPORT_BYTES,
    shape: Callable[[str], str] | None = None,
) -> str:
    """Cap Markdown by UTF-8 bytes; parser-based reindentation is an optional hook."""
    if not body.strip():
        return ""
    safe = body.encode("utf-8", errors="surrogatepass").decode("utf-8", errors="replace")
    safe = safe.strip("\r\n")
    if limit > 0 and len(safe.encode("utf-8")) > limit:
        cut = safe.encode("utf-8")[:limit].decode("utf-8", errors="ignore")
        cut = cut.rstrip(" \t\r\n")
        fence = _unclosed_fence(cut)
        if fence:
            cut += "\n" + fence
        if shape is not None:
            cut = shape(cut)
        size_kib = limit >> 10
        return (
            f"{heading}\n\n{cut}\n\n"
            f"_Detailed report truncated at {size_kib} KiB; read the full text "
            "from the finding record._\n\n"
        )
    if shape is not None:
        safe = shape(safe)
    return f"{heading}\n\n{safe}\n\n"


def detailed_report(body: str, heading: str) -> str:
    return detailed_report_shaped(body, heading)


def detailed_report_full(body: str, heading: str) -> str:
    return detailed_report_shaped(body, heading, limit=0)


def fenced_block(value: str) -> str:
    """Wrap evidence in a fence longer than every backtick run it contains."""
    longest = 0
    run = 0
    for char in value:
        if char == chr(96):
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = chr(96) * max(3, longest + 1)
    return f"{fence}\n{value}\n{fence}\n"


def write_assessment(
    quality: Quality, evidence: str, *, level: str = "####", show_count: bool = True
) -> str:
    if not level or any(char != "#" for char in level) or len(level) > 6:
        raise ValueError("heading level must be one to six '#' characters")
    output = [f"{level} Verification and confidence\n\n"]
    output.append(quality_bullets(quality, show_count=show_count))
    output.append(quality_narrative(quality))
    if evidence.strip():
        output.append(f"{level} Evidence\n\n{fenced_block(evidence)}")
    return "".join(output)
