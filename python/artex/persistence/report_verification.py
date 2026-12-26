"""Evidence-version-fenced report writes with POE verification."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from artex.domain.findings import VERIFICATION_NOT_ASSESSED, VERIFICATION_UNVERIFIED
from artex.domain.verification import (
    VerificationAssessment,
    assess_finding_verification,
)
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY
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


class ReportEvidenceChanged(RuntimeError):
    """The evidence kept changing while a report was being verified."""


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
) -> FindingReportVerificationResult:
    """Save report and verification atomically against the exact bound evidence version.

    The caller must supply the task context, never trust the task id contained
    in tool arguments. A report is not committed if the underlying evidence
    changes after the verifier reads it. We retry the complete assessment up to
    max_attempts, then return a stale conflict with no report write.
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
                    SELECT task_id,node_id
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
