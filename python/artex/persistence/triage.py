"""Transactional triage-state updates and notification events."""
from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from typing import Any

from artex.domain.findings import (
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_IGNORED,
    FINDING_STATUSES,
)
from artex.persistence.findings import FindingBatchResult
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY
from artex.persistence.counterevidence import FindingTaskOwnershipError
from artex.persistence.traffic_locks import (
    FindingNotFoundError,
    lock_finding_evidence_tx,
)

NOTIFY_EVENT_FINDING_STATUS_CHANGED = "finding_status_changed"
GOAL_INVALIDATING_FINDING_STATUSES = frozenset({
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_IGNORED,
})


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


def _ids(values: Iterable[int], field: str) -> tuple[int, ...]:
    result = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{field} must contain positive integers")
        result.append(value)
    return tuple(result)


async def _record_status_notification(
    connection: Any,
    *,
    finding_id: int,
    task_id: int,
    vuln_class: str,
    name: str,
    severity: str,
    summary: str,
    asset_ids: Sequence[int],
    from_status: str,
    to_status: str,
) -> bool:
    """Best-effort outbox event; notification failure must not abort triage."""
    snapshot = {
        "kind": NOTIFY_EVENT_FINDING_STATUS_CHANGED,
        "finding_id": finding_id,
        "task_id": task_id,
        "vulnclass": vuln_class,
        "name": name,
        "severity": severity,
        "summary": summary,
        "asset_ids": list(asset_ids),
        "from_status": from_status,
        "to_status": to_status,
    }
    try:
        await connection.execute("SAVEPOINT notify_event")
    except Exception:
        return False
    try:
        await connection.execute(
            """
            INSERT INTO notification_events(kind,finding_id,snapshot)
            VALUES($1,$2,$3::jsonb)
            """,
            NOTIFY_EVENT_FINDING_STATUS_CHANGED,
            finding_id,
            json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
        )
    except Exception:
        try:
            await connection.execute("ROLLBACK TO SAVEPOINT notify_event")
        except Exception:
            pass
        try:
            await connection.execute("RELEASE SAVEPOINT notify_event")
        except Exception:
            pass
        return False
    try:
        await connection.execute("RELEASE SAVEPOINT notify_event")
    except Exception:
        try:
            await connection.execute("ROLLBACK TO SAVEPOINT notify_event")
        except Exception:
            pass
        return False
    return True


async def _status_one_tx(
    connection: Any,
    database: Any,
    finding_id: int,
    status: str,
    task_ids: tuple[int, ...],
) -> FindingBatchResult:
    owner = await connection.fetchrow(
        "SELECT task_id FROM findings WHERE id=$1",
        finding_id,
    )
    if owner is None:
        return FindingBatchResult(id=finding_id)

    # This obtains task/archive and finding row locks in the repository's
    # canonical order. The global evidence advisory lock is already held.
    await lock_finding_evidence_tx(connection, finding_id, None)
    row = await connection.fetchrow(
        """
        SELECT vulnclass,COALESCE(name,'') AS name,severity,summary,
               task_id,asset_ids,COALESCE(status,'pending') AS status,node_id
        FROM findings
        WHERE id=$1
        FOR UPDATE
        """,
        finding_id,
    )
    if row is None:
        raise FindingNotFoundError(f"finding {finding_id} does not exist")
    task_value = _value(row, "task_id")
    task_id = int(task_value or 0)
    if task_ids and (task_value is None or task_id not in task_ids):
        raise FindingTaskOwnershipError(
            f"finding {finding_id} belongs to another task"
        )
    previous = str(_value(row, "status", "pending") or "pending")
    if previous == status:
        return FindingBatchResult(
            id=finding_id,
            previous=previous,
            found=True,
            changed=False,
            notified=False,
        )

    await connection.execute(
        "UPDATE findings SET status=$2 WHERE id=$1",
        finding_id,
        status,
    )
    node_value = _value(row, "node_id")
    if node_value is not None:
        node_id = int(node_value)
        await connection.execute(
            """
            UPDATE exploration_nodes
            SET payload=jsonb_set(payload,'{status}',to_jsonb($1::text),true)
            WHERE id=$2
            """,
            status,
            node_id,
        )
        if status in GOAL_INVALIDATING_FINDING_STATUSES:
            from artex.persistence.goal_revalidation import (
                reopen_goals_proved_by_node_tx,
            )

            checker = (
                database.decoy_traffic_checker()
                if hasattr(database, "decoy_traffic_checker")
                else None
            )
            await reopen_goals_proved_by_node_tx(
                connection,
                node_id,
                checker,
            )

    asset_ids_raw = _value(row, "asset_ids", [])
    if isinstance(asset_ids_raw, (str, bytes, bytearray)):
        asset_ids_raw = json.loads(asset_ids_raw)
    if asset_ids_raw is None:
        asset_ids_raw = []
    if not isinstance(asset_ids_raw, (list, tuple)):
        raise ValueError("finding asset_ids must be an array")
    asset_ids = []
    for value in asset_ids_raw:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("finding asset_ids must contain integers")
        asset_ids.append(value)

    from artex.domain.findings import normalize_severity

    notified = await _record_status_notification(
        connection,
        finding_id=finding_id,
        task_id=task_id,
        vuln_class=str(_value(row, "vulnclass", "") or ""),
        name=str(_value(row, "name", "") or ""),
        severity=normalize_severity(str(_value(row, "severity", "") or "")),
        summary=str(_value(row, "summary", "") or ""),
        asset_ids=asset_ids,
        from_status=previous,
        to_status=status,
    )
    return FindingBatchResult(
        id=finding_id,
        previous=previous,
        found=True,
        changed=True,
        notified=notified,
    )


async def set_finding_statuses_with_notify(
    database: Any,
    finding_ids: Iterable[int],
    status: str,
    *,
    task_ids: Iterable[int] | None = None,
) -> tuple[FindingBatchResult, ...]:
    """Change triage state for one or more findings in a single evidence transaction.

    Missing findings are represented as found=False. A repeated status is a
    no-op and emits no notification. A task-scoped batch rolls back completely
    if any existing finding is owned by another task. Goal revalidation and
    notification snapshots share the same transaction as the status write.

    Changed findings are synchronized through the deterministic RSI lesson
    extractor before commit. Extraction failures therefore roll back the status,
    graph, notification and lesson-evidence changes together.
    """
    if not isinstance(status, str) or status not in FINDING_STATUSES:
        raise ValueError(f"invalid finding status {status!r}")
    ids = _ids(finding_ids, "finding_ids")
    scopes = _ids(task_ids, "task_ids") if task_ids is not None else ()
    if task_ids is not None and not scopes:
        raise ValueError("at least one task scope is required")
    if not ids:
        return ()

    async with database.transaction() as connection:
        await connection.execute(
            "SELECT pg_advisory_xact_lock($1)",
            FINDING_EVIDENCE_LOCK_KEY,
        )
        results = []
        changed_ids = []
        for finding_id in ids:
            result = await _status_one_tx(
                connection,
                database,
                finding_id,
                status,
                scopes,
            )
            results.append(result)
            if result.changed:
                changed_ids.append(finding_id)
        if changed_ids:
            from artex.persistence.lessons import sync_lessons_for_findings_tx

            await sync_lessons_for_findings_tx(connection, changed_ids)
        return tuple(results)


__all__ = [
    "FindingTaskOwnershipError",
    "GOAL_INVALIDATING_FINDING_STATUSES",
    "NOTIFY_EVENT_FINDING_STATUS_CHANGED",
    "set_finding_statuses_with_notify",
]
