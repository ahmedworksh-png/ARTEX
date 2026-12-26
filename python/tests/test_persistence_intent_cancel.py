from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

from artex.persistence.exploration_extended import (
    ExplorationStore,
    IntentCleanup,
    TokenUsage,
    TokenUsageBucket,
    _token_rollup,
)


def utc(day: int, hour: int = 0) -> datetime:
    return datetime(2026, 12, day, hour, tzinfo=timezone.utc)


def test_token_rollup_combines_usage_frame_with_partial_terminal_result():
    rows = [
        ("usage", 10, 20, 5, 2, utc(1, 10)),
        ("result", None, 22, None, 2, utc(1, 11)),
        ("usage", 4, 8, 0, 1, utc(2, 1)),
        ("result", None, None, None, None, utc(2, 2)),
        ("usage", 3, 0, 0, 0, utc(3, 4)),
    ]
    buckets = _token_rollup(rows)
    assert buckets == (
        TokenUsageBucket(
            day=utc(1),
            usage=TokenUsage(10, 22, 5, 2),
        ),
        TokenUsageBucket(
            day=utc(2),
            usage=TokenUsage(4, 8, 0, 1),
        ),
        TokenUsageBucket(
            day=utc(3),
            usage=TokenUsage(3, 0, 0, 0),
        ),
    )


class FakeConnection:
    def __init__(self):
        self.nodes = []
        self.edges = []
        self.activity = {}
        self.calls = []
        self.deleted_nodes = []
        self.inserted_rollups = []

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "SELECT 1" in query:
            return 1
        return None

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "SELECT id, kind, state FROM exploration_nodes" in query:
            return list(self.nodes)
        if "SELECT src_id, rel, dst_id FROM exploration_edges" in query:
            return list(self.edges)
        if "FROM activity" in query and "kind IN ('usage','result')" in query:
            return list(self.activity.get(int(args[1]), []))
        return []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "DELETE FROM exploration_nodes" in query:
            self.deleted_nodes.append(int(args[0]))
            return "DELETE 1"
        if "DELETE FROM activity" in query:
            return "DELETE 2" if int(args[1]) == 1 else "DELETE 0"
        if "INSERT INTO activity" in query:
            self.inserted_rollups.append(args)
            return "INSERT 0 1"
        if "DELETE FROM findings" in query:
            return "DELETE 1"
        return "DELETE 0"


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.transaction_entered = False

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def transaction(self):
        self.transaction_entered = True
        yield self.connection


def test_cancel_intent_deletes_exclusive_descendants_and_preserves_shared_nodes():
    conn = FakeConnection()
    conn.nodes = [
        (1, "intent", "open"),
        (2, "fact", "confirmed"),
        (3, "intent", "open"),
        (4, "fact", "confirmed"),
        (5, "goal", "open"),
        (6, "intent", "open"),
        (7, "fact", "confirmed"),
        (8, "finding", "confirmed"),
        (9, "fact", "origin"),
    ]
    conn.edges = [
        (1, "yields", 2),
        (2, "derived_from", 3),
        (3, "yields", 4),
        (4, "proves", 5),
        (1, "yields", 7),
        (6, "yields", 7),  # shared: an external parent protects it
        (1, "yields", 8),
        (8, "proves", 5),
        (1, "derived_from", 9),  # origin is always protected
    ]
    conn.activity[1] = [
        ("usage", 40, 70, 10, 4, utc(1, 12)),
        ("result", 40, 70, 10, 4, utc(1, 13)),
    ]
    database = FakeDatabase(conn)
    store = ExplorationStore(database, 41)

    cleanup = asyncio.run(store.cancel_intent(1))

    assert database.transaction_entered
    assert cleanup == IntentCleanup(intents=2, facts=2, findings=1, activities=2)
    assert conn.deleted_nodes == [1, 2, 3, 4, 8]
    assert len(conn.inserted_rollups) == 1
    rollup = conn.inserted_rollups[0]
    assert rollup[0] == 41
    assert rollup[1] == "Token metering for cancelled intent #1"
    metadata = json.loads(rollup[2])
    assert metadata == {
        "cancelled_intent_id": 1,
        "token_day": "2026-12-01",
        "token_rollup": True,
    }
    assert rollup[3:7] == (40, 70, 10, 4)
    assert rollup[7] == utc(1)


def test_cancel_intent_fails_if_root_intent_is_missing():
    class MissingConnection(FakeConnection):
        async def fetchval(self, query, *args):
            self.calls.append(("fetchval", query, args))
            return None

    conn = MissingConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    import pytest

    with pytest.raises(LookupError, match="intent not found"):
        asyncio.run(store.cancel_intent(100))
    assert conn.deleted_nodes == []


def test_cancel_intent_uses_only_yields_and_derived_from_for_downward_walk():
    conn = FakeConnection()
    conn.nodes = [
        (1, "intent", "open"),
        (2, "fact", "confirmed"),
        (3, "fact", "confirmed"),
        (4, "intent", "open"),
    ]
    conn.edges = [
        (1, "proves", 2),  # not a downward relation
        (1, "covers", 3),  # not a downward relation
        (1, "yields", 4),
    ]
    store = ExplorationStore(FakeDatabase(conn), 41)
    cleanup = asyncio.run(store.cancel_intent(1))
    assert cleanup == IntentCleanup(intents=2, activities=2)
    assert conn.deleted_nodes == [1, 4]
