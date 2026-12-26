from __future__ import annotations

import math
from datetime import datetime, timezone

import pytest

from artex.persistence.exploration_extended import (
    INTENT_CLAIM_HEARTBEAT_SECONDS,
    INTENT_CLAIM_TTL_SECONDS,
    IntentClaimLost,
    IntentStateConflict,
    ExplorationStore,
    collect_kind_pages,
    normalize_intent_schedule,
)


class FakeConnection:
    def __init__(self):
        self.rows = []
        self.values = []
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return list(self.rows)

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if self.values:
            return self.values.pop(0)
        return None


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_normalize_intent_schedule_preserves_nanoseconds_and_rounds_up():
    payload = {
        "summary": "wait until after the timestamp",
        "not_before": "2026-12-26T10:00:00.000000001+02:00",
        "not_before_unix": 1,
    }
    normalized = normalize_intent_schedule(payload)
    assert normalized["not_before"] == "2026-12-26T08:00:00.000000001Z"
    base = datetime(2026, 12, 26, 8, 0, 0, tzinfo=timezone.utc)
    assert normalized["not_before_unix"] == math.floor(base.timestamp()) + 1
    assert payload["not_before_unix"] == 1  # input is never mutated


def test_normalize_intent_schedule_removes_derived_values_without_user_schedule():
    assert normalize_intent_schedule({
        "summary": "run now", "not_before_unix": 9999999999
    }) == {"summary": "run now"}


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "2026-12-26T10:00:00",
        "tomorrow",
        "2026-12-26 10:00:00Z",
        "2026-12-26T10:00:00+0200",
    ],
)
def test_normalize_intent_schedule_rejects_non_rfc3339_inputs(value):
    with pytest.raises(ValueError, match="RFC3339"):
        normalize_intent_schedule({"not_before": value})


def test_intent_claim_policy_constants_match_go():
    assert INTENT_CLAIM_TTL_SECONDS == 90
    assert INTENT_CLAIM_HEARTBEAT_SECONDS == 15


def test_frontier_queries_preserve_priority_then_fifo_cursor_order():
    conn = FakeConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    asyncio.run(store.frontier(0))
    assert conn.calls[-1][2] == (41, 50)
    assert "ORDER BY priority DESC, id ASC" in conn.calls[-1][1]
    asyncio.run(store.frontier_after(8, 99, 7))
    assert conn.calls[-1][2] == (41, 8, 99, 7)
    assert "(priority < $2 OR (priority = $2 AND id > $3))" in conn.calls[-1][1]


def test_ready_frontier_filters_delayed_intents_before_limit():
    conn = FakeConnection()
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    asyncio.run(store.ready_frontier(0))
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == (41, 50)
    assert "not_before_unix" in query
    assert "ORDER BY priority DESC, id ASC LIMIT $2" in query
    asyncio.run(store.ready_frontier_after(5, 20, 4))
    assert conn.calls[-1][2] == (41, 5, 20, 4)
    assert "not_before_unix" in conn.calls[-1][1]


def test_ready_count_and_runnable_check_use_same_schedule_predicate():
    conn = FakeConnection()
    conn.values = [14, True]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    assert asyncio.run(store.count_ready_intents()) == 14
    assert "not_before_unix" in conn.calls[-1][1]
    assert asyncio.run(store.has_runnable_or_running_intent()) is True
    assert "state='running'" in conn.calls[-1][1]
    assert "not_before_unix" in conn.calls[-1][1]


def test_root_fact_active_intent_open_goal_and_fingerprint_queries():
    conn = FakeConnection()
    conn.values = [12, True, False]
    conn.rows = [(2,), (9,), (22,)]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    assert asyncio.run(store.origin_fact_id()) == 12
    assert asyncio.run(store.has_active_intent()) is True
    assert asyncio.run(store.has_open_goal()) is False
    assert asyncio.run(store.open_goal_fingerprint()) == "2,9,22"
    assert all("exploration_id=$1" in call[1] for call in conn.calls)


def test_collect_kind_pages_stops_on_empty_or_nonadvancing_cursor():
    class Item:
        def __init__(self, id):
            self.id = id

    pages = {
        0: ([Item(10), Item(9)], True),
        9: ([Item(8), Item(7)], True),
        7: ([Item(6)], False),
    }
    seen = []

    def fetch(before):
        seen.append(before)
        return pages[before]

    assert [item.id for item in collect_kind_pages(fetch)] == [10, 9, 8, 7, 6]
    assert seen == [0, 9, 7]

    assert [item.id for item in collect_kind_pages(lambda _before: ([Item(0)], True))] == [0]


def test_claim_intent_generates_128_bit_token_and_uses_atomic_ready_update():
    conn = FakeConnection()
    conn.values = ["a" * 32]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    token = asyncio.run(store.claim_intent_token(9, "worker#1"))
    assert token == "a" * 32
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args[0:3] == ("worker#1", 9, 41)
    assert len(args[3]) == 32
    assert "state='open'" in query
    assert "unclaim_token=$4" in query
    assert "last_heartbeat_at=now()" in query
    assert "not_before_unix" in query


def test_heartbeat_and_settle_reject_stale_or_unowned_claims():
    conn = FakeConnection()
    conn.values = [None, None, "new-token", None, "new-token"]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    with pytest.raises(IntentClaimLost):
        asyncio.run(store.heartbeat_intent_claim(9, "old-token"))
    assert conn.calls[-1][2] == (9, 41, "old-token")
    with pytest.raises(IntentClaimLost):
        asyncio.run(store.settle_intent_claim(9, "old-token", "done"))
    with pytest.raises(IntentStateConflict):
        asyncio.run(store.settle_intent_claim(9, "new-token", "done"))
    assert conn.calls[-1][2] == (9, 41)


def test_settle_blocked_clears_claim_and_records_reason():
    conn = FakeConnection()
    conn.values = [19]
    store = ExplorationStore(FakeDatabase(conn), 41)
    import asyncio

    asyncio.run(store.settle_intent_claim_blocked(19, "token", "quota"))
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == ("quota", 19, 41, "token")
    assert "state='blocked'" in query
    assert "unclaim_token=NULL" in query
    assert "completed_at=now()" in query
