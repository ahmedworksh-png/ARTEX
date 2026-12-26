from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json

import pytest

from artex.persistence.finding_retests import (
    CLEAN_ROOM_MESSAGE,
    CLEAN_ROOM_PASSED,
    CLEAN_ROOM_SUPERSEDED,
    CleanRoomRecord,
    FindingRetestError,
    FindingRetestStore,
    RetestNegativeControlRequired,
    RetestNotRunning,
)
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY


class CleanRoomConnection:
    def __init__(self):
        self.calls = []
        self.task_id = 9
        self.finding_id = 77
        self.evidence_version = 12
        self.finding_status = "confirmed"
        self.verification_status = "unverified"
        self.retest_id = 91
        self.conversation_id = 51
        self.retest_status = "pending"
        self.clean_room_record = None
        self.clean_room_outcome = ""
        self.snapshot = {"finding": {"id": 77}, "assets": [], "constraints": []}
        self.updates = []
        self.active = None

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO conversation_activities" in query:
            self.initial_activity = args
        elif "UPDATE finding_retests" in query and "SET snapshot=jsonb_set" in query:
            self.clean_room_outcome = args[1]
            self.updates.append(("clean_room", args))
            return "UPDATE 1"
        elif "UPDATE findings" in query and "verification_status=$2" in query:
            self.verification_status = args[1]
            self.updates.append(("finding_verification", args))
            return "UPDATE 1"
        elif "UPDATE findings SET verification_note" in query:
            self.updates.append(("finding_note", args))
            return "UPDATE 1"
        elif "UPDATE finding_retests" in query and "status='failed'" in query:
            self.retest_status = "failed"
            return "UPDATE 1"
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return {"task_id": self.task_id}
        if "SELECT deleted_at FROM tasks" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives" in query:
            return None
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            return {"evidence_version": self.evidence_version}
        if "COALESCE(NULLIF(f.name" in query:
            return {
                "title": "Account invoice access",
                "evidence_version": self.evidence_version,
                "snapshot": self.snapshot,
            }
        if "FROM finding_retests" in query and "status IN ('pending','running')" in query:
            return self.active
        if "INSERT INTO conversations" in query:
            return {
                "id": self.conversation_id,
                "agent_key": "retester",
                "title": "Retest #77 · Account invoice access",
                "target_gate": False,
                "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
            }
        if "INSERT INTO finding_retests" in query:
            self.snapshot = json.loads(args[3])
            record = self.snapshot.get("clean_room")
            self.clean_room_record = record
            return {
                "id": self.retest_id,
                "finding_id": self.finding_id,
                "conversation_id": self.conversation_id,
                "status": "pending",
                "verdict": "",
                "notes": args[2],
                "summary": "",
                "evidence": "",
                "error": "",
                "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                "started_at": None,
                "finished_at": None,
            }
        if "SELECT finding_id FROM finding_retests" in query:
            return {"finding_id": self.finding_id}
        if "SELECT status,snapshot->'clean_room' AS clean_room" in query:
            return {
                "status": self.retest_status,
                "clean_room": self.clean_room_record,
            }
        if "SELECT evidence_version,status,verification_status" in query:
            return {
                "evidence_version": self.evidence_version,
                "status": self.finding_status,
                "verification_status": self.verification_status,
            }
        if "SELECT status,snapshot FROM finding_retests" in query:
            return {
                "status": self.retest_status,
                "snapshot": {"clean_room": self.clean_room_record} if self.clean_room_record else {},
            }
        if "WHERE conversation_id=$1" in query and "FROM finding_retests" in query:
            return {
                "id": self.retest_id,
                "finding_id": self.finding_id,
                "conversation_id": args[0],
                "status": self.retest_status,
                "verdict": "",
                "notes": "",
                "summary": "",
                "evidence": "",
                "error": "",
                "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                "started_at": None,
                "finished_at": None,
                "snapshot": self.snapshot,
            }
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "snapshot->'clean_room' AS clean_room" in query:
            if self.clean_room_record is None:
                return []
            return [{
                "id": self.retest_id,
                "status": self.retest_status,
                "clean_room": self.clean_room_record,
            }]
        if "FROM task_constraints" in query:
            return []
        if "FROM task_scope" in query or "LEFT JOIN LATERAL" in query:
            return []
        if "UPDATE findings" in query and "RETURNING s.id" in query:
            return []
        return []


class CleanRoomDatabase:
    def __init__(self, connection=None):
        self.connection = connection or CleanRoomConnection()
        self.committed = False
        self.rolled_back = False

    @asynccontextmanager
    async def acquire(self):
        yield self.connection

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        else:
            self.committed = True


def _record(version=12, poe=3, quotes=("victim invoice id", "owner_id: 99")):
    return CleanRoomRecord(
        evidence_version=version,
        poe_level=poe,
        quotes=quotes,
    )


@pytest.mark.asyncio
async def test_create_clean_room_pins_evidence_version_poe_quotes_and_message():
    database = CleanRoomDatabase()
    store = FindingRetestStore(database)

    created = await store.create_clean_room(77, _record())

    assert created.created is True
    assert created.retest.clean_room() == _record()
    assert created.retest.initial_message() == CLEAN_ROOM_MESSAGE
    assert database.connection.clean_room_record == {
        "evidence_version": 12,
        "poe_level": 3,
        "quotes": ["victim invoice id", "owner_id: 99"],
    }
    assert database.connection.initial_activity[-1] == CLEAN_ROOM_MESSAGE
    assert database.connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_create_clean_room_refuses_stale_or_invalid_snapshot_records():
    connection = CleanRoomConnection()
    connection.evidence_version = 13
    database = CleanRoomDatabase(connection)

    with pytest.raises(FindingRetestError, match="evidence changed"):
        await FindingRetestStore(database).create_clean_room(77, _record(version=12))
    assert database.rolled_back
    assert connection.clean_room_record is None

    database = CleanRoomDatabase()
    with pytest.raises(ValueError, match="poe_level"):
        await FindingRetestStore(database).create_clean_room(77, _record(poe=5))
    assert database.connection.calls == []


@pytest.mark.asyncio
async def test_clean_room_history_and_supersede_preserve_audit_record():
    database = CleanRoomDatabase()
    connection = database.connection
    connection.clean_room_record = {
        "evidence_version": 12,
        "poe_level": 2,
        "quotes": ["exact response quote"],
        "outcome": "",
    }

    history = await FindingRetestStore(database).clean_room_runs(77)
    assert len(history) == 1
    assert history[0].retest_id == 91
    assert history[0].record.evidence_version == 12
    assert history[0].record.quotes == ("exact response quote",)

    changed = await FindingRetestStore(database).supersede_clean_room(77)
    assert changed == 1
    update = next(
        call for call in connection.calls
        if call[0] == "execute" and "snapshot=jsonb_set" in call[1]
    )
    assert "jsonb_set" in update[1]
    assert update[2] == (77, CLEAN_ROOM_SUPERSEDED)


@pytest.mark.asyncio
async def test_settle_clean_room_passes_only_when_evidence_and_finding_still_match():
    database = CleanRoomDatabase()
    c = database.connection
    c.clean_room_record = {
        "evidence_version": 12,
        "poe_level": 3,
        "quotes": ["quote"],
        "outcome": "",
    }
    c.retest_status = "completed"

    passed = await FindingRetestStore(database).settle_clean_room(91, True, "response matched")
    assert passed is True
    assert database.committed
    assert c.clean_room_outcome == CLEAN_ROOM_PASSED
    assert c.verification_status == "verified"
    assert ("finding_verification", (77, "verified", "confirmed by clean-room retest #91 (response matched)", 3)) in c.updates

    # The same run cannot be settled twice.
    database = CleanRoomDatabase(c)
    c.clean_room_record["outcome"] = CLEAN_ROOM_PASSED
    assert await FindingRetestStore(database).settle_clean_room(91, True) is False


@pytest.mark.asyncio
async def test_settle_clean_room_fails_closed_on_new_evidence_or_closed_finding():
    c = CleanRoomConnection()
    c.clean_room_record = {
        "evidence_version": 12,
        "poe_level": 2,
        "quotes": ["quote"],
        "outcome": "",
    }
    c.evidence_version = 13
    c.retest_status = "completed"
    database = CleanRoomDatabase(c)

    passed = await FindingRetestStore(database).settle_clean_room(91, True)
    assert passed is False
    assert c.clean_room_outcome == (
        "the evidence of the finding changed during the run; "
        "save the report again to start another"
    )
    assert c.verification_status == "unverified"

    c = CleanRoomConnection()
    c.clean_room_record = {
        "evidence_version": 12,
        "poe_level": 2,
        "quotes": ["quote"],
        "outcome": "",
    }
    c.finding_status = "fixed"
    c.retest_status = "completed"
    database = CleanRoomDatabase(c)
    assert await FindingRetestStore(database).settle_clean_room(91, True) is False
    assert c.clean_room_outcome == "the finding was closed during the run"


@pytest.mark.asyncio
async def test_settle_clean_room_requires_finished_run_and_note_restart_is_durable():
    c = CleanRoomConnection()
    c.clean_room_record = {
        "evidence_version": 12,
        "poe_level": 2,
        "quotes": ["quote"],
        "outcome": "",
    }
    c.retest_status = "running"
    database = CleanRoomDatabase(c)

    with pytest.raises(FindingRetestError, match="has not ended"):
        await FindingRetestStore(database).settle_clean_room(91, True)

    c.retest_status = "stopped"
    notes = await FindingRetestStore(database).note_interrupted_clean_rooms()
    assert notes == 0
    assert any(
        kind == "fetch"
        and "snapshot=jsonb_set" in query
        and "server restarted during the run" in args[0]
        for kind, query, args in c.calls
    )


@pytest.mark.asyncio
async def test_clean_room_context_exposes_only_bounded_proof_exchanges_and_quotes():
    import io
    from types import SimpleNamespace

    connection = CleanRoomConnection()
    connection.snapshot = {
        "finding": {
            "id": 77,
            "name": "Secret finding title",
            "summary": "Do not reveal this summary",
            "evidence": {"poc": "private PoC"},
        },
        "clean_room": {
            "evidence_version": 12,
            "poe_level": 3,
            "quotes": ["victim invoice ID 99"],
        },
        "constraints": [],
    }
    database = CleanRoomDatabase(connection)

    class TrafficStore:
        async def get(self, finding_id):
            assert finding_id == 77
            bindings = []
            for index, role in enumerate(
                ("proof", "verification", "baseline", "proof", "proof")
            ):
                snapshot = SimpleNamespace(
                    source_traffic_id=f"tx-{index}",
                    url=f"https://api.example.test/orders/{index}",
                    method="POST",
                    status=200,
                    req_head=(
                        "POST /orders HTTP/1.1\r\n"
                        "Host: api.example.test\r\n"
                        "Authorization: Bearer private-token\r\n"
                        "Cookie: session=secret\r\n"
                        "Content-Type: application/json\r\n"
                    ),
                    resp_head="HTTP/1.1 200 OK\r\n",
                    req_len=2,
                )
                bindings.append(
                    SimpleNamespace(role=role, snapshot=snapshot)
                )
            return SimpleNamespace(bindings=tuple(bindings))

    class BlobStore:
        def __init__(self):
            self.calls = []

        def open_body(self, snapshot, side):
            self.calls.append((snapshot.source_traffic_id, side))
            return io.BytesIO(b"{}"), 2

    blobs = BlobStore()
    result = await FindingRetestStore(database).clean_room_context_for_conversation(
        51,
        blobs,
        traffic_store=TrafficStore(),
    )

    assert result is not None
    assert result["clean_room"] is True
    assert "negative_control" in result["rules"]
    assert "fixed is not accepted here" in result["rules"]
    assert "finding, its report and its severity are withheld" in result["rules"]
    assert result["expected"] == {"response_contains": ["victim invoice ID 99"]}
    assert "constraints" in result
    assert len(result["exchanges"]) == 3
    first = result["exchanges"][0]
    assert first["method"] == "POST"
    assert first["request_body"] == "{}"
    assert first["expected_status"] == 200
    assert "Authorization" in first["identity"]
    assert "Cookie" in first["identity"]
    assert "private-token" not in first["identity"]
    assert "session=secret" not in first["identity"]
    assert "Secret finding title" not in repr(result)
    assert "Do not reveal this summary" not in repr(result)
    assert "private PoC" not in repr(result)
    assert all(side == "request" for _, side in blobs.calls)


@pytest.mark.asyncio
async def test_clean_room_context_rejects_normal_retests_and_missing_proof_bindings():
    from types import SimpleNamespace

    import pytest

    connection = CleanRoomConnection()
    connection.snapshot = {"finding": {"id": 77}}
    database = CleanRoomDatabase(connection)
    with pytest.raises(FindingRetestError, match="not a clean-room retest"):
        await FindingRetestStore(database).clean_room_context_for_conversation(
            51,
            object(),
            traffic_store=SimpleNamespace(get=lambda _: None),
        )

    connection = CleanRoomConnection()
    connection.snapshot = {
        "clean_room": {
            "evidence_version": 12,
            "poe_level": 3,
            "quotes": ["exact quote"],
        }
    }
    database = CleanRoomDatabase(connection)

    class EmptyTraffic:
        async def get(self, finding_id):
            return SimpleNamespace(bindings=())

    with pytest.raises(FindingRetestError, match="no recorded proof exchange"):
        await FindingRetestStore(database).clean_room_context_for_conversation(
            51,
            object(),
            traffic_store=EmptyTraffic(),
        )


@pytest.mark.asyncio
async def test_record_result_rejects_fixed_clean_room_verdict():
    c = CleanRoomConnection()
    c.retest_status = "running"
    c.snapshot = {
        "clean_room": {
            "evidence_version": 12,
            "poe_level": 2,
            "quotes": ["quote"],
        }
    }
    database = CleanRoomDatabase(c)

    with pytest.raises(FindingRetestError, match="cannot record fixed"):
        await FindingRetestStore(database).record_result(
            51,
            "fixed",
            "It no longer reproduces",
            "The response was denied",
            "Equivalent control returned 403",
        )
