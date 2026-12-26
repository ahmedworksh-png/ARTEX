from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from artex.persistence.exploration_extended import (
    DirectSourceStore,
    ExplorationStore,
    SourcedNode,
    TaskSource,
)


_NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def _node_row(node_id: int, kind: str, state: str):
    return (
        node_id, kind, "{}", 3, state, "worker", "", "", "", _NOW
    )


class SourceConnection:
    def __init__(self):
        self.calls = []
        self.source_rows = []
        self.nodes_by_exploration = {}
        self.task_ids = {}

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM tasks AS owner" in query:
            return list(self.source_rows)
        if "FROM exploration_nodes" in query:
            rows = list(self.nodes_by_exploration.get(int(args[0]), []))
            if "kind=$2" in query and len(args) > 1:
                rows = [row for row in rows if row[1] == args[1]]
            return rows
        return []

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "FROM exploration_nodes" in query:
            node_id, exploration_id = int(args[0]), int(args[1])
            for row in self.nodes_by_exploration.get(exploration_id, []):
                if int(row[0]) == node_id:
                    return row
        return None

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "FROM tasks WHERE exploration_id" in query:
            return self.task_ids.get(int(args[0]))
        return None


class SourceDatabase:
    def __init__(self, connection):
        self.connection = connection

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_direct_source_stores_resolve_only_live_direct_relations_in_order():
    conn = SourceConnection()
    conn.source_rows = [
        (10, 200, "first source", "first goal", "completed"),
        (11, 300, "second source", "second goal", "running"),
    ]
    store = ExplorationStore(SourceDatabase(conn), 100)
    sources = asyncio.run(store.direct_source_stores())
    assert [source.task.task_id for source in sources] == [10, 11]
    assert sources[0].task == TaskSource(
        task_id=10, exploration_id=200, description="first source",
        goal="first goal", status="completed",
    )
    assert all(isinstance(source.store, ExplorationStore) for source in sources)
    assert [source.store.exploration_id for source in sources] == [200, 300]
    query, args = conn.calls[0][1], conn.calls[0][2]
    assert args == (100,)
    assert "owner.deleted_at IS NULL" in query
    assert "source.deleted_at IS NULL" in query
    assert "ORDER BY relation.created_at, source.id" in query


def test_task_id_returns_zero_for_an_exploration_without_a_live_task():
    conn = SourceConnection()
    conn.task_ids[100] = None
    store = ExplorationStore(SourceDatabase(conn), 100)
    assert asyncio.run(store.task_id()) == 0
    assert conn.calls[0][2] == (100,)


def test_list_by_kind_with_sources_marks_read_only_provenance_and_filters_live_intents():
    conn = SourceConnection()
    conn.source_rows = [(10, 200, "source", "goal", "completed")]
    conn.nodes_by_exploration[100] = [
        _node_row(1, "intent", "open"),
        _node_row(2, "fact", "confirmed"),
    ]
    conn.nodes_by_exploration[200] = [
        _node_row(20, "intent", "done"),
        _node_row(21, "intent", "running"),
        _node_row(22, "intent", "paused"),
        _node_row(23, "fact", "confirmed"),
    ]
    store = ExplorationStore(SourceDatabase(conn), 100)
    intents = asyncio.run(store.list_by_kind_with_sources("intent"))
    assert [(item.node.id, item.source_task_id, item.inherited) for item in intents] == [
        (1, None, False),
        (20, 10, True),
    ]
    facts = asyncio.run(store.list_by_kind_with_sources("fact"))
    assert [(item.node.id, item.source_task_id) for item in facts] == [
        (2, None),
        (23, 10),
    ]


def test_get_node_with_sources_finds_terminal_source_node_but_not_live_source_intent():
    conn = SourceConnection()
    conn.source_rows = [(10, 200, "source", "goal", "completed")]
    conn.nodes_by_exploration[200] = [
        _node_row(20, "intent", "blocked"),
        _node_row(21, "intent", "running"),
        _node_row(22, "fact", "confirmed"),
    ]
    store = ExplorationStore(SourceDatabase(conn), 100)
    terminal = asyncio.run(store.get_node_with_sources(20))
    assert terminal is not None
    assert terminal.node.id == 20 and terminal.node.state == "blocked"
    assert terminal.source_task_id == 10
    assert terminal.inherited

    assert asyncio.run(store.get_node_with_sources(21)) is None

    fact = asyncio.run(store.get_node_with_sources(22))
    assert fact is not None
    assert fact.node.id == 22
    assert fact.source_task_id == 10
    assert fact.inherited
