from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from artex.persistence.exploration_extended import Edge, ExplorationStore


class GraphConnection:
    def __init__(self):
        self.rows = []
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append((query, args))
        return list(self.rows)


class GraphDatabase:
    def __init__(self, connection):
        self.connection = connection

    async def _unused(self):
        return None

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_nodes_by_ids_is_task_scoped_and_returns_sorted_rows():
    now = datetime.now(timezone.utc)
    conn = GraphConnection()
    conn.rows = [
        (4, "fact", "{}", 0, "confirmed", "worker", "", "", "", now),
        (9, "finding", "{}", 0, "confirmed", "worker", "", "", "", now),
    ]
    store = ExplorationStore(GraphDatabase(conn), 41)
    nodes = asyncio.run(store.nodes_by_ids([9, 4]))
    assert [item.id for item in nodes] == [4, 9]
    assert conn.calls[0][1] == (41, [9, 4])
    assert "exploration_id=$1" in conn.calls[0][0]


def test_edges_touching_and_edges_return_typed_relations():
    conn = GraphConnection()
    conn.rows = [(10, "yields", 11), (11, "proves", 12)]
    store = ExplorationStore(GraphDatabase(conn), 41)
    touching = asyncio.run(store.edges_touching([11]))
    all_edges = asyncio.run(store.edges(10))
    assert touching == (
        Edge(source_id=10, relation="yields", destination_id=11),
        Edge(source_id=11, relation="proves", destination_id=12),
    )
    assert len(all_edges) == 2
    assert conn.calls[0][1] == (41, [11])
    assert conn.calls[1][1] == (41, 10)


def test_edges_touching_empty_input_skips_database_query():
    conn = GraphConnection()
    store = ExplorationStore(GraphDatabase(conn), 41)
    assert asyncio.run(store.edges_touching([])) == ()
    assert conn.calls == []


def test_facts_yielded_joins_only_fact_nodes_in_task_scope():
    conn = GraphConnection()
    conn.rows = [(8,), (13,), (21,)]
    store = ExplorationStore(GraphDatabase(conn), 41)
    result = asyncio.run(store.facts_yielded(7))
    assert result == (8, 13, 21)
    query, args = conn.calls[0]
    assert args == (41, 7)
    assert "JOIN exploration_nodes" in query
    assert "edge.rel='yields'" in query
    assert "node.kind='fact'" in query
