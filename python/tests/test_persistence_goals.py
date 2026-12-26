from __future__ import annotations

import asyncio

import pytest

from artex.persistence.exploration_extended import ExplorationStore


class FakeConnection:
    def __init__(self):
        self.values = []
        self.rows = []
        self.status = "DELETE 1"
        self.calls = []

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        return self.values.pop(0) if self.values else None

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return list(self.rows)

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return self.status


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_waive_goal_atomically_records_reason_actor_and_operator_marker():
    conn = FakeConnection()
    conn.values = ["Goal text"]
    store = ExplorationStore(FakeDatabase(conn), 41)
    text = asyncio.run(store.waive_goal(9, "out of scope", "operator@example"))
    assert text == "Goal text"
    query, args = conn.calls[0][1], conn.calls[0][2]
    assert args[0].startswith('{"waived_by_operator":true')
    assert '"waiver_reason":"out of scope"' in args[0]
    assert '"waived_by":"operator@example"' in args[0]
    assert '"waived_at":' in args[0]
    assert args[1:] == (9, 41)
    assert "payload=payload || $1::jsonb" in query
    assert "state='open'" in query and "state='abandoned'" in query
    assert "kind='goal'" in query
    assert "content_version=content_version+1" in query


def test_waive_goal_rejects_non_open_or_missing_goal():
    conn = FakeConnection()
    conn.values = [None]
    store = ExplorationStore(FakeDatabase(conn), 41)
    with pytest.raises(LookupError, match="open goal does not exist"):
        asyncio.run(store.waive_goal(9, "reason"))


def test_abandoned_goal_count_and_goal_delete_are_exploration_scoped():
    conn = FakeConnection()
    conn.values = [3]
    store = ExplorationStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.count_abandoned_goals()) == 3
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == (41,)
    assert "state='abandoned'" in query

    asyncio.run(store.delete_goal(9))
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == (9, 41)
    assert "kind='goal'" in query

    conn.status = "DELETE 0"
    with pytest.raises(LookupError, match="goal does not exist"):
        asyncio.run(store.delete_goal(10))


def test_stats_groups_node_kinds_for_one_exploration():
    conn = FakeConnection()
    conn.rows = [("fact", 5), ("intent", 3), ("goal", 2)]
    store = ExplorationStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.stats()) == {"fact": 5, "intent": 3, "goal": 2}
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == (41,)
    assert "GROUP BY kind" in query


def test_waive_goal_without_actor_omits_operator_identity():
    conn = FakeConnection()
    conn.values = ["Text"]
    store = ExplorationStore(FakeDatabase(conn), 41)
    asyncio.run(store.waive_goal(1, "waiver reason"))
    payload = conn.calls[-1][2][0]
    assert '"waived_by_operator":true' in payload
    assert '"waiver_reason":"waiver reason"' in payload
    assert '"waived_by":' not in payload
