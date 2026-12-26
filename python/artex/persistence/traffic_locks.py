"""Task/archive and optimistic finding-version locks for traffic evidence writes."""
from __future__ import annotations

from typing import Any

from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY

ARCHIVE_FAILED = "archive_failed"
ACTIVE_ARCHIVE_STATES = frozenset({
    "archive_queued",
    "archiving",
    "ready",
    "restore_queued",
    "restoring",
    "restore_failed",
    "delete_queued",
    "deleting",
    "delete_failed",
})


class EvidenceWriteError(RuntimeError):
    """A traffic evidence write cannot safely proceed."""


class TaskArchiveStateError(EvidenceWriteError):
    """The task is deleted or an archive/restore lifecycle is in progress."""


class FindingNotFoundError(EvidenceWriteError):
    """The target finding no longer exists."""


class EvidenceVersionConflict(EvidenceWriteError):
    """The caller's optimistic evidence version is stale."""


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


async def lock_task_evidence_tx(connection: Any, task_id: int | None) -> None:
    """Serialize evidence writes with task archive queueing, matching Go lock order."""
    if task_id is None or task_id == 0:
        return
    if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id < 0:
        raise ValueError("task_id must be a non-negative integer")

    row = await connection.fetchrow(
        "SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE",
        task_id,
    )
    if row is None:
        # Go propagates sql.ErrNoRows here rather than reclassifying it.
        raise LookupError(f"task {task_id} does not exist")
    if _value(row, "deleted_at") is not None:
        raise TaskArchiveStateError("task archive state does not allow this operation")

    archive = await connection.fetchrow(
        "SELECT state FROM task_archives WHERE task_id=$1",
        task_id,
    )
    if archive is None:
        return
    state = str(_value(archive, "state", "") or "")
    if state != ARCHIVE_FAILED:
        raise TaskArchiveStateError("task archive state does not allow this operation")


async def lock_finding_evidence_tx(
    connection: Any,
    finding_id: int,
    expected_version: int | None = None,
) -> int:
    """Lock task first, then finding row; reject stale expected versions."""
    if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id <= 0:
        raise ValueError("finding_id must be a positive integer")
    if expected_version is not None and (
        isinstance(expected_version, bool)
        or not isinstance(expected_version, int)
        or expected_version < 0
    ):
        raise ValueError("expected_version must be a non-negative integer")

    task_row = await connection.fetchrow(
        "SELECT task_id FROM findings WHERE id=$1",
        finding_id,
    )
    if task_row is None:
        raise FindingNotFoundError(f"finding {finding_id} does not exist")
    task_id = _value(task_row, "task_id")
    await lock_task_evidence_tx(connection, task_id)

    finding = await connection.fetchrow(
        "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE",
        finding_id,
    )
    if finding is None:
        raise FindingNotFoundError(f"finding {finding_id} does not exist")
    current = int(_value(finding, "evidence_version", 0) or 0)
    if expected_version is not None and expected_version != current:
        raise EvidenceVersionConflict(
            f"finding evidence version conflict: expected {expected_version}, current {current}"
        )
    return current


async def bump_finding_evidence_version_tx(connection: Any, finding_id: int) -> None:
    """Increment the locked finding's evidence version."""
    if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id <= 0:
        raise ValueError("finding_id must be a positive integer")
    result = await connection.execute(
        "UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1",
        finding_id,
    )
    if result.endswith(" 0"):
        raise FindingNotFoundError(f"finding {finding_id} does not exist")


__all__ = [
    "ACTIVE_ARCHIVE_STATES",
    "ARCHIVE_FAILED",
    "EvidenceVersionConflict",
    "EvidenceWriteError",
    "FindingNotFoundError",
    "TaskArchiveStateError",
    "bump_finding_evidence_version_tx",
    "lock_finding_evidence_tx",
    "lock_task_evidence_tx",
]
