"""Additional graph mutations and reads on top of the scoped exploration store."""

from __future__ import annotations

import json
from typing import Any

from artex.persistence.exploration import (
    ExplorationStore as _ExplorationStore,
    Node,
    _NODE_COLUMNS,
    _affected_rows,
    _node_from_row,
)




@dataclass(frozen=True, slots=True)
class Edge:
    source_id: int
    relation: str
    destination_id: int


class ExplorationStore(_ExplorationStore):
    """Exploration store with atomic node/anchor/edge writes and graph reads."""

    async def root(self) -> tuple[str, str]:
        async with self.database.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT description, goal FROM explorations WHERE id=$1",
                self.exploration_id,
            )
        if row is None:
            raise LookupError("exploration does not exist")
        return str(row[0] or ""), str(row[1] or "")

    async def add_node(
        self,
        kind: str,
        payload: dict[str, Any],
        priority: int,
        state: str,
        origin: str,
        anchors: tuple[int, ...] | list[int] = (),
        links: tuple[tuple[int, str], ...] | list[tuple[int, str]] = (),
    ) -> int:
        """Insert a node and its asset anchors/lineage links in one transaction."""
        raw_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        async with self.database.transaction() as connection:
            if kind == "goal":
                await connection.fetch(
                    "SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id FOR SHARE",
                    self.exploration_id,
                )
            anchor_ids = tuple(int(value) for value in anchors)
            if anchor_ids:
                rows = await connection.fetch(
                    "SELECT id FROM assets WHERE id = ANY($1::bigint[]) "
                    "ORDER BY id FOR KEY SHARE",
                    list(anchor_ids),
                )
                found = {int(row[0]) for row in rows}
                missing = list(dict.fromkeys(value for value in anchor_ids if value not in found))
                if missing:
                    raise ValueError(
                        f"asset IDs do not exist: {missing}; use existing IDs or register the assets first"
                    )
            node_id = int(await connection.fetchval(
                """INSERT INTO exploration_nodes(
                       exploration_id, kind, payload, priority, state, origin
                   ) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id""",
                self.exploration_id, kind, raw_payload, priority, state, origin,
            ))
            for asset_id in anchor_ids:
                await connection.execute(
                    "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) "
                    "ON CONFLICT DO NOTHING",
                    node_id, asset_id,
                )
            for source_id, relation in links:
                if source_id <= 0 or not relation:
                    raise ValueError("node link requires a source node and relation")
                source_exists = await connection.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM exploration_nodes "
                    "WHERE id=$1 AND exploration_id=$2)",
                    source_id, self.exploration_id,
                )
                if not source_exists:
                    raise ValueError(
                        f"node link source {source_id} is not in exploration {self.exploration_id}"
                    )
                await connection.execute(
                    """INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
                       VALUES ($1,$2,$3,$4)
                       ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
                    self.exploration_id, source_id, relation, node_id,
                )
        return node_id

    async def origin_fact_id(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT id FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='fact' AND state='origin'
                   ORDER BY id LIMIT 1""",
                self.exploration_id,
            )
        return int(value) if value is not None else 0

    async def anchor(self, node_id: int, asset_id: int) -> None:
        if node_id <= 0 or asset_id <= 0:
            return
        async with self.database.acquire() as connection:
            await connection.execute(
                "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) "
                "ON CONFLICT DO NOTHING",
                node_id, asset_id,
            )

    async def link(self, source_id: int, relation: str, destination_id: int) -> None:
        async with self.database.acquire() as connection:
            await connection.execute(
                """INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
                   VALUES ($1,$2,$3,$4)
                   ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
                self.exploration_id, source_id, relation, destination_id,
            )

    async def set_node_state(self, node_id: int, state: str) -> None:
        async with self.database.acquire() as connection:
            await connection.execute(
                """UPDATE exploration_nodes
                   SET state=$1, blocked_reason=NULL, content_version=content_version+1
                   WHERE id=$2 AND exploration_id=$3""",
                state, node_id, self.exploration_id,
            )

    async def update_goal_payload(self, node_id: int, text: str, vulnclass: str = "") -> None:
        payload: dict[str, str] = {"text": text}
        if vulnclass:
            payload["vulnclass"] = vulnclass
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """UPDATE exploration_nodes SET payload=$1
                   WHERE id=$2 AND exploration_id=$3 AND kind='goal' AND state='open'""",
                raw, node_id, self.exploration_id,
            )
        if _affected_rows(status) == 0:
            raise LookupError("open goal does not exist")

    async def list_by_kind(self, kind: str, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 500
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3",
                self.exploration_id, kind, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def list_by_kind_page(
        self, kind: str, before: int = 0, limit: int = 0
    ) -> tuple[tuple[Node, ...], bool]:
        if limit <= 0:
            limit = 300
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3) "
                "ORDER BY id DESC LIMIT $4",
                self.exploration_id, kind, before, limit + 1,
            )
        has_more = len(rows) > limit
        return tuple(_node_from_row(row) for row in rows[:limit]), has_more

    async def count_finished_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT COUNT(*) FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='intent'
                     AND state IN ('done','blocked','exhausted')""",
                self.exploration_id,
            )
        return int(value or 0)

    async def count_open_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT COUNT(*) FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='intent' AND state='open'""",
                self.exploration_id,
            )
        return int(value or 0)

    async def get_node(self, node_id: int) -> Node | None:
        async with self.database.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes WHERE id=$1 AND exploration_id=$2",
                node_id, self.exploration_id,
            )
        return _node_from_row(row) if row is not None else None

    async def nodes(self, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 2000
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 ORDER BY id LIMIT $2",
                self.exploration_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def nodes_by_ids(self, ids: tuple[int, ...] | list[int]) -> tuple[Node, ...]:
        if not ids:
            return ()
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND id = ANY($2::bigint[]) ORDER BY id",
                self.exploration_id, list(ids),
            )
        return tuple(_node_from_row(row) for row in rows)

    async def edges_touching(
        self, ids: tuple[int, ...] | list[int]
    ) -> tuple[Edge, ...]:
        if not ids:
            return ()
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT src_id, rel, dst_id FROM exploration_edges
                   WHERE exploration_id=$1
                     AND (src_id = ANY($2::bigint[]) OR dst_id = ANY($2::bigint[]))""",
                self.exploration_id, list(ids),
            )
        return tuple(
            Edge(source_id=int(row[0]), relation=str(row[1]), destination_id=int(row[2]))
            for row in rows
        )

    async def edges(self, limit: int = 0) -> tuple[Edge, ...]:
        if limit <= 0:
            limit = 5000
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT src_id, rel, dst_id FROM exploration_edges
                   WHERE exploration_id=$1 LIMIT $2""",
                self.exploration_id, limit,
            )
        return tuple(
            Edge(source_id=int(row[0]), relation=str(row[1]), destination_id=int(row[2]))
            for row in rows
        )

    async def facts_yielded(self, intent_id: int) -> tuple[int, ...]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT node.id
                   FROM exploration_edges AS edge
                   JOIN exploration_nodes AS node
                     ON node.id=edge.dst_id
                    AND node.exploration_id=edge.exploration_id
                   WHERE edge.exploration_id=$1
                     AND edge.src_id=$2
                     AND edge.rel='yields'
                     AND node.kind='fact'
                   ORDER BY node.id""",
                self.exploration_id, intent_id,
            )
        return tuple(int(row[0]) for row in rows)

