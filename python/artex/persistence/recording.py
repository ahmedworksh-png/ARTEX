"""Atomic creation of graph-backed findings and their optional traffic evidence."""
from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from collections.abc import Sequence
from typing import Any

from artex.domain.findings import normalize_severity, resolve_finding_name
from artex.domain.traffic import TrafficRef
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    FindingTraffic,
    PreparedTrafficEvidence,
    _finding_traffic_tx,
    _insert_prepared_traffic_tx,
)
from artex.persistence.traffic_locks import lock_task_evidence_tx

REL_YIELDS = "yields"
NOTIFY_EVENT_FINDING_CREATED = "finding_created"


class RecordFindingError(RuntimeError):
    """A finding and its graph/traffic evidence could not be committed atomically."""


@dataclass(frozen=True, slots=True)
class RecordFindingInput:
    task_id: int = 0
    exploration_id: int = 0
    intent_id: int = 0
    vuln_class: str = ""
    name: str = ""
    severity: str = ""
    summary: str = ""
    evidence: str = ""
    worker: str = ""
    counterevidence: str = ""
    confidence_rationale: str = ""
    asset_ids: tuple[int, ...] | None = None


@dataclass(frozen=True, slots=True)
class RecordedFinding:
    finding_id: int
    node_id: int
    traffic: FindingTraffic


def _row_value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


def _ids(values: Sequence[int] | None) -> tuple[int, ...]:
    if values is None:
        return ()
    result = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("asset_ids must contain integers")
        if value < 0 or value > (1 << 63) - 1:
            raise ValueError("asset_ids must be non-negative int64 values")
        result.append(value)
    return tuple(result)


async def _check_task_and_intent(
    connection: Any,
    item: RecordFindingInput,
) -> None:
    if item.exploration_id <= 0:
        raise ValueError("exploration_id must be positive")
    if item.task_id < 0:
        raise ValueError("task_id must be non-negative")
    if item.task_id > 0:
        task = await connection.fetchrow(
            "SELECT exploration_id FROM tasks WHERE id=$1",
            item.task_id,
        )
        if task is None:
            raise LookupError(f"task {item.task_id} does not exist")
        task_exploration_id = int(_row_value(task, "exploration_id", 0) or 0)
        if task_exploration_id != item.exploration_id:
            raise RecordFindingError(
                "the finding's task does not match the exploration record"
            )

    if item.intent_id > 0:
        valid = await connection.fetchval(
            """
            SELECT EXISTS(
                SELECT 1 FROM exploration_nodes
                WHERE id=$1 AND exploration_id=$2 AND kind='intent'
            )
            """,
            item.intent_id,
            item.exploration_id,
        )
        if not valid:
            raise RecordFindingError(
                "intent_id must be an intent of this task "
                "(intents of associated tasks are read-only)"
            )


async def _check_anchor_assets(
    connection: Any,
    asset_ids: tuple[int, ...],
) -> None:
    if not asset_ids:
        return
    rows = await connection.fetch(
        """
        SELECT id
        FROM assets
        WHERE id=ANY($1::bigint[])
        ORDER BY id
        FOR KEY SHARE
        """,
        list(asset_ids),
    )
    found = {int(_row_value(row, "id", row[0] if not isinstance(row, dict) else 0)) for row in rows}
    seen: set[int] = set()
    missing: list[int] = []
    for asset_id in asset_ids:
        if asset_id not in found and asset_id not in seen:
            seen.add(asset_id)
            missing.append(asset_id)
    if missing:
        raise RecordFindingError(
            f"asset IDs do not exist: {missing}; use existing IDs or register the assets first"
        )


async def _insert_notification_event(
    connection: Any,
    finding_id: int,
    item: RecordFindingInput,
    severity: str,
    name: str,
    asset_ids: tuple[int, ...],
) -> bool:
    """Best-effort event insert isolated by a savepoint, matching Go semantics."""
    snapshot = {
        "kind": NOTIFY_EVENT_FINDING_CREATED,
        "finding_id": finding_id,
        "task_id": item.task_id,
        "vulnclass": item.vuln_class,
        "name": name,
        "severity": severity,
        "summary": item.summary,
        "asset_ids": list(asset_ids),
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
            NOTIFY_EVENT_FINDING_CREATED,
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
        # The event insert itself succeeded; a release failure should not make
        # notification delivery mandatory for a core finding record.
        try:
            await connection.execute("ROLLBACK TO SAVEPOINT notify_event")
        except Exception:
            pass
        return False
    return True


class FindingRecorder:
    """Task/exploration-scoped writer for Go-compatible RecordFinding semantics."""

    def __init__(self, database: Any, exploration_id: int) -> None:
        if isinstance(exploration_id, bool) or not isinstance(exploration_id, int) or exploration_id <= 0:
            raise ValueError("exploration_id must be positive")
        self.database = database
        self.exploration_id = exploration_id

    async def record(
        self,
        item: RecordFindingInput,
        *,
        refs: Sequence[TrafficRef] = (),
        preparer: Any = None,
        prepared: Sequence[PreparedTrafficEvidence] | None = None,
    ) -> RecordedFinding:
        if not isinstance(item, RecordFindingInput):
            raise TypeError("item must be RecordFindingInput")
        if (
            isinstance(item.exploration_id, bool)
            or not isinstance(item.exploration_id, int)
            or item.exploration_id < 0
        ):
            raise ValueError("exploration_id must be a non-negative integer")
        if (
            isinstance(item.intent_id, bool)
            or not isinstance(item.intent_id, int)
            or item.intent_id < 0
        ):
            raise ValueError("intent_id must be a non-negative integer")
        if (
            isinstance(item.task_id, bool)
            or not isinstance(item.task_id, int)
            or item.task_id < 0
        ):
            raise ValueError("task_id must be a non-negative integer")
        if item.exploration_id not in (0, self.exploration_id):
            raise RecordFindingError(
                "the finding's exploration does not match this recorder"
            )
        item = RecordFindingInput(
            task_id=item.task_id,
            exploration_id=self.exploration_id,
            intent_id=item.intent_id,
            vuln_class=item.vuln_class,
            name=item.name,
            severity=normalize_severity(item.severity),
            summary=item.summary,
            evidence=item.evidence,
            worker=item.worker,
            counterevidence=item.counterevidence,
            confidence_rationale=item.confidence_rationale,
            asset_ids=item.asset_ids,
        )
        asset_ids = _ids(item.asset_ids)
        name = resolve_finding_name(item.name, item.summary, item.vuln_class)
        if prepared is not None and refs:
            raise ValueError("pass either prepared evidence or refs, not both")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            await lock_task_evidence_tx(connection, item.task_id)
            await _check_task_and_intent(connection, item)
            await _check_anchor_assets(connection, asset_ids)

            if prepared is None:
                if refs:
                    if preparer is None or not callable(getattr(preparer, "prepare", None)):
                        raise TypeError("refs require a TrafficEvidencePreparer")
                    result = preparer.prepare(
                        item.task_id,
                        tuple(refs),
                        allow_unowned=False,
                    )
                    prepared_items = await result if inspect.isawaitable(result) else result
                else:
                    prepared_items = ()
            else:
                prepared_items = tuple(prepared)

            payload = {
                "vulnclass": item.vuln_class,
                "name": name,
                "severity": item.severity,
                "summary": item.summary,
                "evidence": {
                    "by": item.worker,
                    "poc": item.evidence,
                },
            }
            node_id = await connection.fetchval(
                """
                INSERT INTO exploration_nodes
                    (exploration_id,kind,payload,priority,state,origin)
                VALUES($1,'finding',$2::jsonb,9,'confirmed',$3)
                RETURNING id
                """,
                self.exploration_id,
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                item.worker,
            )
            node_id = int(node_id)

            for asset_id in asset_ids:
                await connection.execute(
                    """
                    INSERT INTO exploration_anchors(node_id,asset_id)
                    VALUES($1,$2)
                    ON CONFLICT DO NOTHING
                    """,
                    node_id,
                    asset_id,
                )

            if item.intent_id > 0:
                await connection.execute(
                    """
                    INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
                    VALUES($1,$2,$3,$4)
                    """,
                    self.exploration_id,
                    item.intent_id,
                    REL_YIELDS,
                    node_id,
                )

            finding_id = await connection.fetchval(
                """
                INSERT INTO findings(
                    task_id,node_id,vulnclass,name,severity,summary,evidence,worker,
                    asset_ids,counterevidence,confidence_rationale
                )
                VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)
                RETURNING id
                """,
                item.task_id,
                node_id,
                item.vuln_class,
                name,
                item.severity,
                item.summary,
                item.evidence,
                item.worker,
                json.dumps(list(asset_ids), separators=(",", ":")),
                item.counterevidence,
                item.confidence_rationale,
            )
            finding_id = int(finding_id)

            # Notification events are a convenience. Their failures are
            # savepoint-isolated and cannot discard the vulnerability record.
            await _insert_notification_event(
                connection,
                finding_id,
                item,
                item.severity,
                name,
                asset_ids,
            )

            if prepared_items:
                await _insert_prepared_traffic_tx(
                    connection,
                    self.database,
                    finding_id,
                    tuple(prepared_items),
                )
            traffic = await _finding_traffic_tx(
                connection,
                self.database,
                finding_id,
            )
            return RecordedFinding(
                finding_id=finding_id,
                node_id=node_id,
                traffic=traffic,
            )


__all__ = [
    "FindingRecorder",
    "NOTIFY_EVENT_FINDING_CREATED",
    "REL_YIELDS",
    "RecordFindingError",
    "RecordFindingInput",
    "RecordedFinding",
]
