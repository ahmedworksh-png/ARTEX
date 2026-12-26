"""Async PostgreSQL repositories for exploration-scoped state."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from artex.persistence.database import Database

_NODE_COLUMNS = (
    "id, kind, payload, priority, state, COALESCE(origin,''), COALESCE(owner,''), "
    "COALESCE(blocked_reason,''), COALESCE(delete_reason,''), created_at"
)


@dataclass(frozen=True, slots=True)
class Constraint:
    id: int
    kind: str
    text: str
    origin: str
    created_at: datetime


@dataclass(frozen=True, slots=True)
class TaskLaunchOptions:
    escalation_llm_profile_id: int | None = None
    bootstrap_grace_seconds: int = 0


@dataclass(frozen=True, slots=True)
class Node:
    id: int
    kind: str
    payload: dict[str, Any]
    priority: int
    state: str
    origin: str
    owner: str
    blocked_reason: str
    delete_reason: str
    created_at: datetime


class ExplorationStore:
    """Store whose every query is constrained to one exploration/task id."""

    def __init__(self, database: Database, exploration_id: int) -> None:
        if exploration_id <= 0:
            raise ValueError("exploration_id must be positive")
        self.database = database
        self.exploration_id = exploration_id

    async def list_constraints(self) -> tuple[Constraint, ...]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT id, kind, text, COALESCE(origin, ''), created_at
                FROM task_constraints WHERE exploration_id=$1
                ORDER BY (kind='deny'), id
                """,
                self.exploration_id,
            )
        return tuple(
            Constraint(
                id=int(row[0]), kind=str(row[1]), text=str(row[2]),
                origin=str(row[3]), created_at=row[4],
            )
            for row in rows
        )

    async def add_constraint(self, kind: str, text: str, origin: str = "") -> int:
        _validate_constraint_kind(kind)
        if not origin:
            origin = "system"
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """
                INSERT INTO task_constraints(exploration_id, kind, text, origin)
                VALUES ($1, $2, $3, $4) RETURNING id
                """,
                self.exploration_id, kind, text, origin,
            )
        return int(value)

    async def update_constraint(self, constraint_id: int, kind: str, text: str) -> None:
        _validate_constraint_kind(kind)
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """
                UPDATE task_constraints SET kind=$1, text=$2, updated_at=now()
                WHERE id=$3 AND exploration_id=$4
                """,
                kind, text, constraint_id, self.exploration_id,
            )
        if _affected_rows(status) == 0:
            raise LookupError("constraint does not exist")

    async def delete_constraint(self, constraint_id: int) -> None:
        async with self.database.acquire() as connection:
            status = await connection.execute(
                "DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2",
                constraint_id, self.exploration_id,
            )
        if _affected_rows(status) == 0:
            raise LookupError("constraint does not exist")

    async def launch_options(self) -> TaskLaunchOptions:
        async with self.database.acquire() as connection:
            raw = await connection.fetchval(
                """
                SELECT payload FROM exploration_nodes
                WHERE exploration_id=$1 AND kind='fact' AND state='origin'
                ORDER BY id LIMIT 1
                """,
                self.exploration_id,
            )
        if raw is None:
            raise LookupError("task origin fact does not exist")
        payload = _json_object(raw)
        profile_id = payload.get("escalation_llm_profile_id")
        grace = payload.get("bootstrap_grace_seconds", 0)
        if profile_id is not None and (
            isinstance(profile_id, bool) or not isinstance(profile_id, int)
        ):
            raise ValueError("escalation_llm_profile_id must be an integer or null")
        if isinstance(grace, bool) or not isinstance(grace, int):
            raise ValueError("bootstrap_grace_seconds must be an integer")
        return TaskLaunchOptions(
            escalation_llm_profile_id=profile_id,
            bootstrap_grace_seconds=grace,
        )

    async def intent_reference_ids(
        self, intent_id: int, before: int = 0, limit: int = 16
    ) -> tuple[tuple[int, ...], int, bool]:
        if limit <= 0:
            limit = 16
        limit = min(limit, 50)
        where = "exploration_id=$1 AND dst_id=$2 AND rel='derived_from'"
        async with self.database.acquire() as connection:
            total = int(await connection.fetchval(
                f"SELECT count(*) FROM exploration_edges WHERE {where}",
                self.exploration_id, intent_id,
            ))
            rows = await connection.fetch(
                f"""
                SELECT src_id FROM exploration_edges WHERE {where}
                  AND ($3<=0 OR src_id<$3)
                ORDER BY src_id DESC LIMIT $4
                """,
                self.exploration_id, intent_id, before, limit + 1,
            )
        ids = [int(row[0]) for row in rows]
        more = len(ids) > limit
        return tuple(ids[:limit]), total, more

    async def discard_open_intent(self, intent_id: int) -> None:
        """Roll back a just-created open intent while the caller holds task admission."""
        async with self.database.transaction() as connection:
            await connection.execute(
                "DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2",
                self.exploration_id, intent_id,
            )
            status = await connection.execute(
                """
                DELETE FROM exploration_nodes
                WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='open'
                """,
                intent_id, self.exploration_id,
            )
            if _affected_rows(status) != 1:
                raise LookupError(
                    f"open intent {intent_id} was not available for admission rollback"
                )

    async def facts_by_subtype(self, subtype: str) -> tuple[Node, ...]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"""
                SELECT {_NODE_COLUMNS} FROM exploration_nodes
                WHERE exploration_id=$1 AND kind='fact' AND payload->>'subtype'=$2
                ORDER BY id DESC
                """,
                self.exploration_id, subtype,
            )
        return tuple(_node_from_row(row) for row in rows)


def _validate_constraint_kind(kind: str) -> None:
    if kind not in {"allow", "deny"}:
        raise ValueError("kind must be allow or deny")


def _affected_rows(status: str) -> int:
    try:
        command, count = status.rsplit(" ", 1)
        if command not in {"UPDATE", "DELETE", "INSERT"}:
            return 0
        return int(count)
    except (AttributeError, ValueError):
        return 0


def _json_object(raw: object) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, (str, bytes, bytearray)):
        value = json.loads(raw)
    else:
        raise ValueError("JSONB payload is not an object")
    if not isinstance(value, dict):
        raise ValueError("JSONB payload is not an object")
    return value


def _node_from_row(row: Any) -> Node:
    payload = _json_object(row[2])
    return Node(
        id=int(row[0]), kind=str(row[1]), payload=payload, priority=int(row[3]),
        state=str(row[4]), origin=str(row[5]), owner=str(row[6]),
        blocked_reason=str(row[7]), delete_reason=str(row[8]), created_at=row[9],
    )
