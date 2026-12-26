from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.persistence.activity_outbox import (
    ACTIVITY_OUTBOX_MAX_ATTEMPTS,
    ActivityOutboxError,
    ActivityOutboxStore,
    ActivityRecord,
    _decode_activity,
    _encode_activity,
)


def test_activity_outbox_payload_round_trips_full_detail_and_token_fields():
    activity = ActivityRecord(
        id=77,
        node_id=12,
        worker="worker#2",
        kind="tool_result",
        tool="Read",
        tool_use_id="call-3",
        is_error=True,
        summary="read failed",
        detail="complete body retained for replay",
        metadata={"provider": "test", "sequence": 3},
        input_tokens=10,
        output_tokens=20,
        cache_read_tokens=2,
        cache_write_tokens=1,
        main_seg=4,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        source_task_id=91,
        inherited=True,
    )
    restored = _decode_activity(_encode_activity(activity))
    assert restored == activity


def test_activity_outbox_rejects_non_json_metadata():
    activity = ActivityRecord(metadata={"ok": object()})
    with pytest.raises((ActivityOutboxError, TypeError)):
        _encode_activity(activity)


class FakeConnection:
    def __init__(self):
        self.outbox = {}
        self.activities = []
        self.next_id = 1
        self.next_activity_id = 100
        self.fail_insert_count = 0
        self.calls = []

    @asynccontextmanager
    async def transaction(self):
        yield self

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO activity_outbox" in query:
            outbox_id = self.next_id
            self.next_id += 1
            self.outbox[outbox_id] = {
                "payload": args[1],
                "last_error": args[2],
                "attempts": 0,
            }
            return "INSERT 0 1"
        if query.startswith("SAVEPOINT") or query.startswith("ROLLBACK TO SAVEPOINT"):
            return "OK"
        if "UPDATE activity_outbox" in query:
            row = self.outbox[int(args[0])]
            row["attempts"] = int(args[1])
            row["last_error"] = args[2]
            return "UPDATE 1"
        if "DELETE FROM activity_outbox" in query:
            self.outbox.pop(int(args[0]), None)
            return "DELETE 1"
        return "OK"

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return [(key,) for key in sorted(self.outbox)]

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        row = self.outbox.get(int(args[0]))
        if row is None:
            return None
        return row["payload"], row["attempts"]

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "INSERT INTO activity(" in query:
            if self.fail_insert_count > 0:
                self.fail_insert_count -= 1
                raise RuntimeError("activity parent missing")
            self.activities.append(args)
            activity_id = self.next_activity_id
            self.next_activity_id += 1
            return activity_id
        return None


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_outbox_enqueue_and_flush_store_one_copy_with_full_detail():
    conn = FakeConnection()
    store = ActivityOutboxStore(FakeDatabase(conn), 41)
    activity = ActivityRecord(
        worker="worker", kind="text", summary="saved", detail="long full detail",
        metadata={"source": "unit"}, input_tokens=3, output_tokens=5,
    )

    async def run():
        await store.enqueue(activity, "first write unavailable")
        assert await store.flush() == 1
        assert await store.flush() == 0

    asyncio.run(run())
    assert conn.outbox == {}
    assert len(conn.activities) == 1
    args = conn.activities[0]
    assert args[0] == 41
    assert args[8] == "long full detail"
    assert json.loads(args[9]) == {"source": "unit"}
    assert args[10:12] == (3, 5)


def test_outbox_retries_failed_activity_then_replays_and_clears_error():
    conn = FakeConnection()
    conn.fail_insert_count = 2
    store = ActivityOutboxStore(FakeDatabase(conn), 41)

    async def run():
        await store.enqueue(ActivityRecord(summary="retry me"), "initial failure")
        assert await store.flush() == 0
        assert await store.flush() == 0
        assert conn.outbox[1]["attempts"] == 2
        assert await store.flush() == 1
        assert conn.outbox == {}

    asyncio.run(run())
    assert len(conn.activities) == 1


def test_outbox_drops_row_at_max_attempts_after_preserving_each_error():
    conn = FakeConnection()
    conn.fail_insert_count = ACTIVITY_OUTBOX_MAX_ATTEMPTS + 1
    store = ActivityOutboxStore(FakeDatabase(conn), 41)

    async def run():
        await store.enqueue(ActivityRecord(summary="stuck"), "parent not ready")
        for _ in range(ACTIVITY_OUTBOX_MAX_ATTEMPTS - 1):
            assert await store.flush() == 0
        assert conn.outbox[1]["attempts"] == ACTIVITY_OUTBOX_MAX_ATTEMPTS - 1
        assert await store.flush() == 0
        assert conn.outbox == {}

    asyncio.run(run())
    assert conn.activities == []


def test_outbox_invalid_payload_is_removed_without_attempting_insert():
    conn = FakeConnection()
    conn.outbox[1] = {"payload": "{bad", "attempts": 0, "last_error": "old"}
    store = ActivityOutboxStore(FakeDatabase(conn), 41)
    assert asyncio.run(store.flush()) == 0
    assert conn.outbox == {}
    assert conn.activities == []


def test_outbox_requires_positive_exploration_id_and_positive_timeout():
    with pytest.raises(ValueError, match="positive"):
        ActivityOutboxStore(FakeDatabase(FakeConnection()), 0)
    store = ActivityOutboxStore(FakeDatabase(FakeConnection()), 1)
    with pytest.raises(ValueError, match="timeout_seconds"):
        asyncio.run(store.flush_context(0))
