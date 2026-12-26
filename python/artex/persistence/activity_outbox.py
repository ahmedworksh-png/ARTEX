"""Durable activity outbox with row-locked, bounded, exactly-once replay."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

ACTIVITY_OUTBOX_MAX_ATTEMPTS = 5


@dataclass(frozen=True, slots=True)
class ActivityRecord:
    id: int = 0
    node_id: int | None = None
    worker: str = ""
    kind: str = ""
    tool: str = ""
    tool_use_id: str = ""
    is_error: bool = False
    summary: str = ""
    detail: str = ""
    metadata: Any = field(default_factory=dict)
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    created_at: datetime | None = None
    main_seg: int | None = None
    source_task_id: int = 0
    inherited: bool = False


class ActivityOutboxError(RuntimeError):
    """Raised when an activity cannot be safely enqueued or replayed."""


class _Connection(Protocol):
    async def execute(self, query: str, *args: object) -> str: ...
    async def fetch(self, query: str, *args: object) -> list[Any]: ...
    async def fetchrow(self, query: str, *args: object) -> Any: ...
    async def fetchval(self, query: str, *args: object) -> Any: ...


def _clean_text(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _encode_activity(activity: ActivityRecord) -> str:
    payload = {
        "id": activity.id,
        "node_id": activity.node_id,
        "worker": activity.worker,
        "kind": activity.kind,
        "tool": activity.tool,
        "tool_use_id": activity.tool_use_id,
        "is_error": activity.is_error,
        "summary": activity.summary,
        "detail": activity.detail,
        "metadata": activity.metadata if activity.metadata is not None else {},
        "created_at": activity.created_at.isoformat() if activity.created_at else None,
        "source_task_id": activity.source_task_id,
        "inherited": activity.inherited,
        "input_tokens": activity.input_tokens,
        "output_tokens": activity.output_tokens,
        "cache_read_tokens": activity.cache_read_tokens,
        "cache_write_tokens": activity.cache_write_tokens,
        "main_seg": activity.main_seg,
    }
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _decode_activity(raw: object) -> ActivityRecord:
    if isinstance(raw, dict):
        payload = raw
    elif isinstance(raw, (str, bytes, bytearray)):
        payload = json.loads(raw)
    else:
        raise ValueError("activity outbox payload is not JSON")
    if not isinstance(payload, dict):
        raise ValueError("activity outbox payload must be an object")
    metadata = payload.get("metadata") if payload.get("metadata") is not None else {}
    raw_created_at = payload.get("created_at")
    created_at = None
    if raw_created_at:
        if not isinstance(raw_created_at, str):
            raise ValueError("activity created_at must be an ISO timestamp")
        created_at = datetime.fromisoformat(raw_created_at.replace("Z", "+00:00"))
    return ActivityRecord(
        id=int(payload.get("id") or 0),
        node_id=payload.get("node_id"),
        worker=str(payload.get("worker") or ""),
        kind=str(payload.get("kind") or ""),
        tool=str(payload.get("tool") or ""),
        tool_use_id=str(payload.get("tool_use_id") or ""),
        is_error=bool(payload.get("is_error", False)),
        summary=str(payload.get("summary") or ""),
        detail=str(payload.get("detail") or ""),
        metadata=metadata,
        created_at=created_at,
        source_task_id=int(payload.get("source_task_id") or 0),
        inherited=bool(payload.get("inherited", False)),
        input_tokens=payload.get("input_tokens"),
        output_tokens=payload.get("output_tokens"),
        cache_read_tokens=payload.get("cache_read_tokens"),
        cache_write_tokens=payload.get("cache_write_tokens"),
        main_seg=payload.get("main_seg"),
    )


async def _append_activity(
    connection: _Connection, exploration_id: int, activity: ActivityRecord
) -> int:
    metadata = activity.metadata or {}
    metadata_json = json.dumps(metadata if metadata is not None else {}, ensure_ascii=False, separators=(",", ":"))
    value = await connection.fetchval(
        """
        INSERT INTO activity(
            exploration_id, node_id, worker, kind, tool, tool_use_id, is_error,
            summary, detail, metadata, input_tokens, output_tokens,
            cache_read_tokens, cache_write_tokens, main_seg
        ) VALUES (
            $1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),
            $7,NULLIF($8,''),NULLIF($9,''),$10::jsonb,$11,$12,$13,$14,$15
        ) RETURNING id
        """,
        exploration_id,
        activity.node_id,
        _clean_text(activity.worker),
        _clean_text(activity.kind),
        _clean_text(activity.tool),
        _clean_text(activity.tool_use_id),
        activity.is_error,
        _clean_text(activity.summary),
        _clean_text(activity.detail),
        metadata_json,
        activity.input_tokens,
        activity.output_tokens,
        activity.cache_read_tokens,
        activity.cache_write_tokens,
        activity.main_seg,
    )
    return int(value)


class ActivityOutboxStore:
    """Exploration-scoped durable activity queue.

    A replay locks each outbox row through append/delete or attempt-update. The
    activity insert is isolated by a savepoint so PostgreSQL can record a failed
    attempt while retaining the outer row lock.
    """

    def __init__(self, database: Any, exploration_id: int) -> None:
        if exploration_id <= 0:
            raise ValueError("exploration_id must be positive")
        self.database = database
        self.exploration_id = exploration_id

    async def enqueue(self, activity: ActivityRecord, cause: str) -> None:
        try:
            payload = _encode_activity(activity)
        except (TypeError, ValueError) as exc:
            raise ActivityOutboxError(f"encode activity: {exc}") from exc
        async with self.database.acquire() as connection:
            await connection.execute(
                """INSERT INTO activity_outbox(exploration_id, payload, last_error)
                   VALUES ($1, $2::jsonb, $3)""",
                self.exploration_id,
                payload,
                _clean_text(cause),
            )

    async def flush(self) -> int:
        return await self.flush_context(None)

    async def flush_context(self, timeout_seconds: float | None = None) -> int:
        """Replay ordered rows; optional timeout interrupts the current lock/insert."""
        if timeout_seconds is not None and timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        async def run() -> int:
            async with self.database.acquire() as connection:
                rows = await connection.fetch(
                    "SELECT id FROM activity_outbox WHERE exploration_id=$1 ORDER BY id",
                    self.exploration_id,
                )
            stored = 0
            for row in rows:
                if await self._replay_one(int(row[0])):
                    stored += 1
            return stored

        if timeout_seconds is None:
            return await run()
        async with asyncio.timeout(timeout_seconds):
            return await run()

    async def _replay_one(self, outbox_id: int) -> bool:
        async with self.database.acquire() as connection:
            async with connection.transaction():
                row = await connection.fetchrow(
                    """SELECT payload, attempts FROM activity_outbox
                       WHERE id=$1 AND exploration_id=$2 FOR UPDATE""",
                    outbox_id,
                    self.exploration_id,
                )
                if row is None:
                    return False
                try:
                    activity = _decode_activity(row[0])
                except (TypeError, ValueError, json.JSONDecodeError):
                    await connection.execute(
                        "DELETE FROM activity_outbox WHERE id=$1", outbox_id
                    )
                    return False

                attempts = int(row[1] or 0)
                await connection.execute("SAVEPOINT activity_outbox_insert")
                try:
                    await _append_activity(connection, self.exploration_id, activity)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    await connection.execute("ROLLBACK TO SAVEPOINT activity_outbox_insert")
                    attempts += 1
                    if attempts < ACTIVITY_OUTBOX_MAX_ATTEMPTS:
                        await connection.execute(
                            """UPDATE activity_outbox
                               SET attempts=$2, last_error=$3 WHERE id=$1""",
                            outbox_id,
                            attempts,
                            _clean_text(str(exc)),
                        )
                        return False
                    await connection.execute(
                        "DELETE FROM activity_outbox WHERE id=$1", outbox_id
                    )
                    return False

                await connection.execute(
                    "DELETE FROM activity_outbox WHERE id=$1", outbox_id
                )
                return True
