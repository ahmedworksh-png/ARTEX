from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.persistence.exploration import ExplorationStore


class FakeConnection:
    def __init__(self):
        self.fetch_rows = []
        self.fetchval_value = None
        self.execute_status = "UPDATE 1"
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return list(self.fetch_rows)

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        return self.fetchval_value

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


def test_list_constraints_uses_task_scope_and_allow_before_deny():
    now = datetime.now(timezone.utc)
    conn = FakeConnection()
    conn.fetch_rows = [
        (1, "allow", "read", "human", now),
        (2, "deny", "delete", "goals", now),
    ]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio
    values = asyncio.run(store.list_constraints())
    assert [item.kind for item in values] == ["allow", "deny"]
    assert values[0].created_at == now
    assert conn.calls[0][2] == (41,)
    assert "ORDER BY (kind='deny'), id" in conn.calls[0][1]


def test_add_constraint_defaults_origin_and_rejects_invalid_kind():
    import asyncio
    conn = FakeConnection()
    conn.fetchval_value = 15
    store = ExplorationStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.add_constraint("allow", "read operation")) == 15
    assert conn.calls[0][2] == (41, "allow", "read operation", "system")
    with pytest.raises(ValueError, match="kind must be allow or deny"):
        asyncio.run(store.add_constraint("block", "bad"))


def test_update_and_delete_constraint_require_existing_task_scoped_row():
    import asyncio
    conn = FakeConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    asyncio.run(store.update_constraint(8, "deny", "delete"))
    assert conn.calls[-1][2] == ("deny", "delete", 8, 41)
    conn.execute_status = "UPDATE 0"
    with pytest.raises(LookupError, match="constraint does not exist"):
        asyncio.run(store.update_constraint(9, "allow", "read"))
    conn.execute_status = "DELETE 0"
    with pytest.raises(LookupError, match="constraint does not exist"):
        asyncio.run(store.delete_constraint(10))


def test_launch_options_parse_json_payload_and_preserve_zero_values():
    import asyncio
    conn = FakeConnection()
    conn.fetchval_value = '{"escalation_llm_profile_id":7,"bootstrap_grace_seconds":30}'
    store = ExplorationStore(FakeDatabase(conn), 41)
    options = asyncio.run(store.launch_options())
    assert options.escalation_llm_profile_id == 7
    assert options.bootstrap_grace_seconds == 30
    assert "state='origin'" in conn.calls[0][1]
    conn.fetchval_value = None
    with pytest.raises(LookupError):
        asyncio.run(store.launch_options())


def test_intent_reference_paging_clamps_limit_and_reports_more():
    import asyncio
    conn = FakeConnection()
    conn.fetchval_value = 120
    conn.fetch_rows = [(100,), (99,), (98,)]
    store = ExplorationStore(FakeDatabase(conn), 41)
    ids, total, more = asyncio.run(store.intent_reference_ids(22, before=0, limit=2))
    assert ids == (100, 99)
    assert total == 120
    assert more
    assert conn.calls[1][2] == (41, 22, 0, 3)
    conn.calls.clear()
    conn.fetch_rows = []
    asyncio.run(store.intent_reference_ids(22, limit=999))
    assert conn.calls[1][2] == (41, 22, 0, 51)


def test_discard_open_intent_is_transactional_and_fails_closed():
    import asyncio
    conn = FakeConnection()
    db = FakeDatabase(conn)
    store = ExplorationStore(db, 41)
    asyncio.run(store.discard_open_intent(73))
    assert db.transaction_entered
    assert "DELETE FROM activity" in conn.calls[0][1]
    assert "kind='intent' AND state='open'" in conn.calls[1][1]
    conn.execute_status = "DELETE 0"
    with pytest.raises(LookupError, match="not available for admission rollback"):
        asyncio.run(store.discard_open_intent(73))


def test_facts_by_subtype_parses_payload_and_scopes_to_exploration():
    import asyncio
    now = datetime.now(timezone.utc)
    conn = FakeConnection()
    conn.fetch_rows = [(
        5, "fact", '{"subtype":"hypothesis","text":"owner mismatch"}',
        4, "confirmed", "worker", "", "", "", now,
    )]
    store = ExplorationStore(FakeDatabase(conn), 41)
    nodes = asyncio.run(store.facts_by_subtype("hypothesis"))
    assert nodes[0].payload["text"] == "owner mismatch"
    assert nodes[0].id == 5
    assert conn.calls[0][2] == (41, "hypothesis")
