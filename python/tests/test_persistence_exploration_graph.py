from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.persistence.exploration_extended import ExplorationStore


class FakeConnection:
    def __init__(self):
        self.fetch_rows = []
        self.fetchval_value = None
        self.fetchrow_value = None
        self.execute_status = "UPDATE 1"
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return list(self.fetch_rows)

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "SELECT EXISTS" in query:
            return True
        return self.fetchval_value

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        return self.fetchrow_value

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return self.execute_status


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.transaction_entered = False

    @asynccontextmanager
    async def acquire(self):
        yield self.connection

    @asynccontextmanager
    async def transaction(self):
        self.transaction_entered = True
        yield self.connection


def test_root_and_node_reads_are_scoped_to_exploration():
    now = datetime.now(timezone.utc)
    conn = FakeConnection()
    conn.fetchrow_value = ("target", "goal")
    store = ExplorationStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.root()) == ("target", "goal")
    conn.fetchrow_value = (
        12, "intent", "{}", 3, "open", "planner", "", "", "", now
    )
    node = asyncio.run(store.get_node(12))
    assert node.id == 12
    assert "WHERE id=$1" in conn.calls[0][1]
    assert conn.calls[0][2] == (41,)
    assert "WHERE id=$1 AND exploration_id=$2" in conn.calls[1][1]
    assert conn.calls[1][2] == (12, 41)


def test_add_node_atomically_validates_anchors_and_links():
    conn = FakeConnection()
    conn.fetch_rows = [(4,), (5,)]
    conn.fetchval_value = 88
    database = FakeDatabase(conn)
    store = ExplorationStore(database, 41)
    node_id = asyncio.run(store.add_node(
        "goal", {"text": "verify access"}, 0, "open", "planner",
        anchors=[4, 5], links=[(10, "derived_from")],
    ))
    assert node_id == 88
    assert database.transaction_entered
    assert any("FOR SHARE" in call[1] for call in conn.calls)
    assert any("FOR KEY SHARE" in call[1] for call in conn.calls)
    assert sum("INSERT INTO exploration_anchors" in call[1] for call in conn.calls) == 2
    assert any("INSERT INTO exploration_edges" in call[1] for call in conn.calls)


def test_add_node_fails_closed_for_missing_anchors_and_cross_task_links():
    conn = FakeConnection()
    conn.fetch_rows = [(4,)]
    conn.fetchval_value = 88
    store = ExplorationStore(FakeDatabase(conn), 41)
    with pytest.raises(ValueError, match="asset IDs do not exist"):
        asyncio.run(store.add_node("fact", {}, 0, "confirmed", "worker", anchors=[4, 5]))

    async def missing_source(query, *args):
        if "SELECT EXISTS" in query:
            return False
        return 88

    conn.fetchval = missing_source
    conn.fetch_rows = [(4,)]
    with pytest.raises(ValueError, match="not in exploration 41"):
        asyncio.run(store.add_node(
            "fact", {}, 0, "confirmed", "worker", anchors=[4], links=[(99, "yields")]
        ))


def test_anchor_link_and_state_updates_preserve_scope_and_idempotency():
    conn = FakeConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    asyncio.run(store.anchor(5, 9))
    asyncio.run(store.anchor(0, 9))
    asyncio.run(store.link(5, "derived_from", 7))
    asyncio.run(store.set_node_state(5, "done"))
    assert len(conn.calls) == 3
    assert conn.calls[0][2] == (5, 9)
    assert conn.calls[1][2] == (41, 5, "derived_from", 7)
    assert conn.calls[2][2] == ("done", 5, 41)
    assert "content_version=content_version+1" in conn.calls[-1][1]


def test_list_by_kind_paging_uses_extra_row_and_default_limit():
    now = datetime.now(timezone.utc)
    conn = FakeConnection()
    conn.fetch_rows = [
        (12, "intent", "{}", 3, "open", "planner", "", "", "", now),
        (11, "intent", "{}", 2, "open", "planner", "", "", "", now),
        (10, "intent", "{}", 1, "open", "planner", "", "", "", now),
    ]
    store = ExplorationStore(FakeDatabase(conn), 41)
    page, more = asyncio.run(store.list_by_kind_page("intent", before=0, limit=2))
    assert [node.id for node in page] == [12, 11]
    assert more
    assert conn.calls[0][2] == (41, "intent", 0, 3)
    all_nodes = asyncio.run(store.list_by_kind("intent", limit=0))
    assert [node.id for node in all_nodes] == [12, 11, 10]
    assert conn.calls[1][2] == (41, "intent", 500)


def test_goal_payload_rewrite_only_targets_an_open_goal():
    conn = FakeConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    asyncio.run(store.update_goal_payload(9, "updated goal", "IDOR"))
    args = conn.calls[0][2]
    assert '"vulnclass":"IDOR"' in args[0]
    assert args[1:] == (9, 41)
    assert "kind='goal' AND state='open'" in conn.calls[0][1]
    conn.execute_status = "UPDATE 0"
    with pytest.raises(LookupError, match="open goal does not exist"):
        asyncio.run(store.update_goal_payload(9, "updated"))
