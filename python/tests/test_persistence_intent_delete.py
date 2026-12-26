from __future__ import annotations

import asyncio

import pytest

from artex.persistence.exploration_extended import (
    ExplorationStore,
    IntentStateConflict,
)


class FakeConnection:
    def __init__(self):
        self.row = None
        self.calls = []

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        return self.row

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return "UPDATE 1"


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.in_transaction = False

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def transaction(self):
        self.in_transaction = True
        yield self.connection


def test_soft_delete_intent_preserves_summary_lineage_and_cleans_side_session():
    conn = FakeConnection()
    conn.row = ("paused", {"summary": "explore alternate owner paths"})
    database = FakeDatabase(conn)
    store = ExplorationStore(database, 41)
    summary = asyncio.run(store.soft_delete_intent(9, "wrong direction"))
    assert summary == "explore alternate owner paths"
    assert database.in_transaction
    assert conn.calls[0][2] == (9, 41)
    assert "FOR UPDATE" in conn.calls[0][1]
    update_query, update_args = conn.calls[1][1], conn.calls[1][2]
    assert update_args == (9, 41, "wrong direction")
    assert "state='deleted'" in update_query
    assert "delete_reason=$3" in update_query
    assert "content_version=content_version+1" in update_query
    assert "completed_at=now()" in update_query
    assert conn.calls[2][2] == (9,)
    assert "DELETE FROM side_question_sessions" in conn.calls[2][1]


@pytest.mark.parametrize("state", ["open", "paused", "running"])
def test_soft_delete_intent_accepts_only_supported_live_states(state):
    conn = FakeConnection()
    conn.row = (state, '{"summary":"valid"}')
    store = ExplorationStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.soft_delete_intent(9, "remove")) == "valid"


@pytest.mark.parametrize("state", ["done", "blocked", "stopped", "deleted", "exhausted"])
def test_soft_delete_intent_rejects_terminal_states(state):
    conn = FakeConnection()
    conn.row = (state, {"summary": "already settled"})
    store = ExplorationStore(FakeDatabase(conn), 41)
    with pytest.raises(IntentStateConflict, match=f"state {state} cannot be deleted"):
        asyncio.run(store.soft_delete_intent(9, "remove"))
    assert len(conn.calls) == 1


def test_soft_delete_intent_rejects_missing_or_wrong_kind_node():
    conn = FakeConnection()
    conn.row = None
    store = ExplorationStore(FakeDatabase(conn), 41)
    with pytest.raises(LookupError, match="intent not found"):
        asyncio.run(store.soft_delete_intent(9, "remove"))
    assert len(conn.calls) == 1
