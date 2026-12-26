"""Evidence-version-fenced report writes with POE verification."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from typing import Any, Sequence

from artex.domain.findings import (
    VERIFICATION_NOT_ASSESSED,
    VERIFICATION_UNVERIFIED,
    VERIFICATION_VERIFIED,
    normalize_severity,
)
from artex.domain.verification import (
    VERIFICATION_MIN_QUOTE_RUNES,
    VerificationAssessment,
    assess_finding_verification,
    normalize_evidence_text,
)
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY
from artex.persistence.finding_retests import (
    CLEAN_ROOM_MESSAGE,
    CLEAN_ROOM_NOTES,
    CLEAN_ROOM_PASSED,
    CLEAN_ROOM_SUPERSEDED,
    FINDING_RETEST_AGENT_KEY,
    CleanRoomRecord,
    CleanRoomRun,
)
from artex.persistence.counterevidence import FindingTaskOwnershipError
from artex.persistence.traffic_locks import (
    EvidenceVersionConflict,
    FindingNotFoundError,
    lock_finding_evidence_tx,
)
from artex.reporting.claims import require_supported_claims


@dataclass(frozen=True, slots=True)
class FindingReportVerificationResult:
    saved: bool
    finding_id: int
    node_id: int
    evidence_version: int
    verification_status: str
    verification_note: str
    attempts: int
    stale: bool = False
    held: bool = False
    reserved_retest_id: int | None = None
    reserved_conversation_id: int | None = None


class ReportEvidenceChanged(RuntimeError):
    """The evidence kept changing while a report was being verified."""


def clean_room_next(
    runs: Sequence[CleanRoomRun],
    evidence_version: int,
) -> tuple[str, str]:
    """Apply ARTEX's per-evidence/per-finding clean-room retry limits."""
    same_version = 0
    for run in runs:
        if run.status in {"pending", "running"}:
            return "refused", (
                f"clean-room retest #{run.retest_id} of this finding has not ended"
            )
        if run.record.evidence_version != evidence_version:
            continue
        same_version += 1
        if run.record.outcome == CLEAN_ROOM_PASSED:
            return "confirmed", f"confirmed by clean-room retest #{run.retest_id}"
        if (
            run.status == "completed"
            and run.record.outcome
            and run.record.outcome != CLEAN_ROOM_SUPERSEDED
        ):
            return (
                "refused",
                f"clean-room retest #{run.retest_id} did not confirm the finding: "
                f"{run.record.outcome}",
            )
    if same_version >= 2 or len(runs) >= 5:
        return (
            "refused",
            f"no further clean-room retest: {len(runs)} ran for this finding without a conclusion that confirms it",
        )
    return "start", ""


def clean_room_retest_enabled() -> bool:
    """Read the opt-in server switch; off unless explicitly enabled."""
    return os.getenv("ARTEX_CLEAN_ROOM_RETEST", "").strip().lower() in {
        "1", "true", "on", "yes"
    }


async def _clean_room_runs_tx(
    connection: Any,
    finding_id: int,
) -> tuple[CleanRoomRun, ...]:
    rows = await connection.fetch(
        """
        SELECT id,status,snapshot->'clean_room' AS clean_room
        FROM finding_retests
        WHERE finding_id=$1
          AND jsonb_typeof(snapshot->'clean_room')='object'
        ORDER BY id DESC
        FOR UPDATE
        """,
        finding_id,
    )
    runs = []
    for row in rows:
        raw = row["clean_room"]
        if isinstance(raw, (str, bytes, bytearray)):
            raw = json.loads(raw)
        if not isinstance(raw, dict):
            continue
        quotes = raw.get("quotes", [])
        if not isinstance(quotes, list) or any(not isinstance(q, str) for q in quotes):
            continue
        runs.append(
            CleanRoomRun(
                retest_id=int(row["id"]),
                status=str(row["status"] or ""),
                record=CleanRoomRecord(
                    evidence_version=int(raw.get("evidence_version", 0)),
                    poe_level=int(raw.get("poe_level", 0)),
                    quotes=tuple(quotes),
                    outcome=str(raw.get("outcome", "") or ""),
                ),
            )
        )
    return tuple(runs)


async def _supersede_active_clean_rooms_tx(
    connection: Any,
    finding_id: int,
) -> None:
    await connection.execute(
        """
        UPDATE finding_retests
        SET snapshot=jsonb_set(
            snapshot,
            '{clean_room,outcome}',
            to_jsonb($2::text)
        )
        WHERE finding_id=$1
          AND status IN ('pending','running')
          AND jsonb_typeof(snapshot->'clean_room')='object'
          AND COALESCE(snapshot->'clean_room'->>'outcome','')=''
        """,
        finding_id,
        CLEAN_ROOM_SUPERSEDED,
    )


async def _reserve_clean_room_tx(
    connection: Any,
    finding_id: int,
    task_id: int,
    node_id: int,
    evidence_version: int,
    poe_level: int,
    quotes: Sequence[str],
) -> tuple[int, int]:
    snapshot = {
        "clean_room": {
            "evidence_version": evidence_version,
            "poe_level": poe_level,
            "quotes": list(quotes),
        }
    }
    finding = await connection.fetchrow(
        """
        SELECT COALESCE(NULLIF(name,''),NULLIF(vulnclass,''),'Uncategorized') AS title
        FROM findings
        WHERE id=$1
        """,
        finding_id,
    )
    title = str(finding["title"] if finding else "Uncategorized")
    title = title.strip()[:100]
    conversation = await connection.fetchrow(
        """
        INSERT INTO conversations(agent_key,title,target_gate)
        VALUES(
            $1,$2,
            COALESCE((SELECT target_gate FROM tasks WHERE id=$3),false)
        )
        RETURNING id
        """,
        FINDING_RETEST_AGENT_KEY,
        f"Retest #{finding_id} · {title}",
        task_id,
    )
    if conversation is None:
        raise RuntimeError("clean-room conversation insert returned no row")
    conversation_id = int(conversation["id"])
    retest = await connection.fetchrow(
        """
        INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot)
        VALUES($1,$2,$3,$4::jsonb)
        RETURNING id
        """,
        finding_id,
        conversation_id,
        CLEAN_ROOM_NOTES,
        json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
    )
    if retest is None:
        raise RuntimeError("clean-room retest insert returned no row")
    retest_id = int(retest["id"])
    await connection.execute(
        """
        INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail)
        VALUES($1,$2,'user',$3,$4)
        """,
        conversation_id,
        FINDING_RETEST_AGENT_KEY,
        f"Please retest vulnerability #{finding_id}",
        CLEAN_ROOM_MESSAGE,
    )
    return retest_id, conversation_id


async def update_finding_report_with_verification(
    database: Any,
    task_id: int,
    node_id: int,
    report: str,
    poe_level: int,
    evidence_quotes: Sequence[str],
    blob_store: Any,
    *,
    max_attempts: int = 3,
    clean_room_enabled: bool | None = None,
) -> FindingReportVerificationResult:
    """Save a task-owned report and verification on the exact bound evidence version.

    If clean-room retesting is enabled, a high/critical finding that passes the
    POE quote check is held as unverified and a clean-room retest is reserved
    within the same transaction. The caller must dispatch the reservation only
    after this function commits.
    """
    for name, value in (
        ("task_id", task_id),
        ("node_id", node_id),
        ("max_attempts", max_attempts),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer")
    if not isinstance(report, str) or not report.strip():
        raise ValueError("report must not be empty")
    if isinstance(poe_level, bool) or not isinstance(poe_level, int) or not 0 <= poe_level <= 4:
        raise ValueError("poe_level must be between 0 and 4")
    if not isinstance(evidence_quotes, (list, tuple)) or any(
        not isinstance(quote, str) for quote in evidence_quotes
    ):
        raise TypeError("evidence_quotes must contain strings")
    require_supported_claims(report)
    if clean_room_enabled is None:
        clean_room_enabled = clean_room_retest_enabled()
    if not isinstance(clean_room_enabled, bool):
        raise TypeError("clean_room_enabled must be boolean")

    async with database.acquire() as connection:
        owner = await connection.fetchrow(
            "SELECT id,task_id FROM findings WHERE node_id=$1",
            node_id,
        )
    if owner is None:
        raise FindingNotFoundError(f"no finding record for node {node_id}")
    finding_id = int(owner["id"])
    actual_task_id = owner["task_id"]
    if actual_task_id is None or int(actual_task_id) != task_id:
        raise FindingTaskOwnershipError(
            f"finding {finding_id} is not writable by task {task_id}"
        )

    last_assessment: VerificationAssessment | None = None
    for attempt in range(1, max_attempts + 1):
        assessment = await assess_finding_verification(
            database,
            finding_id,
            poe_level,
            evidence_quotes,
            blob_store,
        )
        last_assessment = assessment
        expected = assessment.evidence_version if assessment.has_version else None

        try:
            async with database.transaction() as connection:
                await connection.execute(
                    "SELECT pg_advisory_xact_lock($1)",
                    FINDING_EVIDENCE_LOCK_KEY,
                )
                current_version = await lock_finding_evidence_tx(
                    connection,
                    finding_id,
                    expected,
                )
                row = await connection.fetchrow(
                    """
                    SELECT task_id,node_id,severity,verification_status,verification_note
                    FROM findings
                    WHERE id=$1
                    FOR UPDATE
                    """,
                    finding_id,
                )
                if row is None:
                    raise FindingNotFoundError(f"finding {finding_id} does not exist")
                current_task_id = row["task_id"]
                if current_task_id is None or int(current_task_id) != task_id:
                    raise FindingTaskOwnershipError(
                        f"finding {finding_id} ownership changed during report update"
                    )
                current_node_id = int(row["node_id"] or 0)
                if current_node_id != node_id:
                    raise FindingNotFoundError(
                        f"finding {finding_id} no longer belongs to node {node_id}"
                    )

                status = assessment.status
                note = assessment.note
                if not assessment.has_version:
                    status = VERIFICATION_NOT_ASSESSED
                    note = assessment.note or "evidence version was unavailable during verification"

                severity = normalize_severity(str(row["severity"] or ""))
                already_verified = str(row["verification_status"] or "") == VERIFICATION_VERIFIED
                held = False
                reserved_retest_id = None
                reserved_conversation_id = None

                if clean_room_enabled and status == VERIFICATION_VERIFIED:
                    if severity in {"high", "critical"} and not already_verified:
                        runs = await _clean_room_runs_tx(connection, finding_id)
                        decision, reason = clean_room_next(runs, current_version)
                        if decision == "confirmed":
                            note = reason
                        elif decision == "refused":
                            status = VERIFICATION_UNVERIFIED
                            note = reason + "; save the report again after it ends"
                        else:
                            quotes = tuple(
                                quote for quote in evidence_quotes
                                if len(normalize_evidence_text(quote)) >= VERIFICATION_MIN_QUOTE_RUNES
                            )
                            if not quotes:
                                status = VERIFICATION_UNVERIFIED
                                note = "clean-room re-verification not started: no usable evidence quote"
                            else:
                                reserved_retest_id, reserved_conversation_id = await _reserve_clean_room_tx(
                                    connection,
                                    finding_id,
                                    task_id,
                                    node_id,
                                    current_version,
                                    poe_level,
                                    quotes,
                                )
                                status = VERIFICATION_UNVERIFIED
                                note = (
                                    "The quotes passed the check against the bound traffic. "
                                    "Before a high or critical finding becomes verified, "
                                    "a separate session has to reproduce its exchange; "
                                    "the note on the finding says how that stands. "
                                    "There is nothing to change in the quotes."
                                )
                                held = True
                    elif already_verified:
                        await _supersede_active_clean_rooms_tx(connection, finding_id)
                        note = str(row["verification_note"] or note)
                    else:
                        # Clean-room applies only to high/critical findings.
                        await _supersede_active_clean_rooms_tx(connection, finding_id)
                else:
                    await _supersede_active_clean_rooms_tx(connection, finding_id)

                await connection.execute(
                    """
                    UPDATE findings
                    SET report=$2,
                        report_evidence_version=$3,
                        poe_level=$4,
                        verification_status=$5,
                        verification_note=$6
                    WHERE id=$1 AND evidence_version=$3
                    """,
                    finding_id,
                    report,
                    current_version,
                    poe_level,
                    status,
                    note,
                )
                return FindingReportVerificationResult(
                    saved=True,
                    finding_id=finding_id,
                    node_id=node_id,
                    evidence_version=current_version,
                    verification_status=status,
                    verification_note=note,
                    attempts=attempt,
                    stale=False,
                    held=held,
                    reserved_retest_id=reserved_retest_id,
                    reserved_conversation_id=reserved_conversation_id,
                )
        except EvidenceVersionConflict:
            if attempt == max_attempts:
                break
            continue

    return FindingReportVerificationResult(
        saved=False,
        finding_id=finding_id,
        node_id=node_id,
        evidence_version=last_assessment.evidence_version if last_assessment else 0,
        verification_status=VERIFICATION_UNVERIFIED,
        verification_note=(
            "finding evidence changed repeatedly during verification assessment; "
            "save the report again to re-verify"
        ),
        attempts=max_attempts,
        stale=True,
    )




__all__ = [
    "FindingReportVerificationResult",
    "ReportEvidenceChanged",
    "update_finding_report_with_verification",
]
