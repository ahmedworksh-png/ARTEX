"""Task-scoped, lock-safe updates to finding counterevidence."""
from __future__ import annotations

from typing import Any

from artex.persistence.traffic_locks import (
    EvidenceWriteError,
    lock_finding_evidence_tx,
)
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY


class FindingTaskOwnershipError(EvidenceWriteError):
    """A task attempted to update a finding owned by a different task."""


async def append_finding_counterevidence_for_task(
    database: Any,
    task_id: int,
    finding_id: int,
    note: str,
) -> bool:
    """Append one distinct counterevidence note for the owning task.

    Empty/invalid non-positive arguments are no-ops, as in Go. Positive values
    are checked under the global evidence lock and the finding/task row locks.
    The current field is searched with substring semantics to avoid duplicate
    warnings from repeated tool calls.
    """
    if isinstance(task_id, bool) or not isinstance(task_id, int):
        raise TypeError("task_id must be an integer")
    if isinstance(finding_id, bool) or not isinstance(finding_id, int):
        raise TypeError("finding_id must be an integer")
    if not isinstance(note, str):
        raise TypeError("note must be a string")
    normalized = note.strip()
    if task_id <= 0 or finding_id <= 0 or not normalized:
        return False

    async with database.transaction() as connection:
        await connection.execute(
            "SELECT pg_advisory_xact_lock($1)",
            FINDING_EVIDENCE_LOCK_KEY,
        )
        await lock_finding_evidence_tx(connection, finding_id, None)
        row = await connection.fetchrow(
            """
            SELECT task_id,COALESCE(counterevidence,'') AS counterevidence
            FROM findings
            WHERE id=$1
            """,
            finding_id,
        )
        if row is None:
            from artex.persistence.traffic_locks import FindingNotFoundError

            raise FindingNotFoundError(f"finding {finding_id} does not exist")
        owner = row["task_id"]
        current = str(row["counterevidence"] or "")
        if owner is None or int(owner) != task_id:
            raise FindingTaskOwnershipError("the finding belongs to another task")
        if normalized in current:
            return False
        updated = (current + "\n" + normalized).strip()
        await connection.execute(
            "UPDATE findings SET counterevidence=$1 WHERE id=$2",
            updated,
            finding_id,
        )
        return True


__all__ = [
    "FindingTaskOwnershipError",
    "append_finding_counterevidence_for_task",
]
