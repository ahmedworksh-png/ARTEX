from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json

import pytest

from artex.config.secrets import SecretBox
from artex.domain.traffic import TrafficRef
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.recording import (
    FindingRecorder,
    RecordFindingError,
    RecordFindingInput,
)
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    PreparedTrafficEvidence,
    TrafficEvidenceSnapshot,
)


class RecordConnection:
    def __init__(self):
        self.calls = []
        self.task_exploration_id = 77
        self.task_exists = True
        self.intent_exists = True
        self.assets = (12, 13)
        self.node_id = 700
        self.finding_id = 900
        self.notification_fails = False
        self.version = 0
        self.bindings = []
        self.snapshot_insert_args = []
        self.binding_insert_args = []
        self.node_payload = None
        self.finding_args = None

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO exploration_anchors" in query:
            pass
        if "INSERT INTO exploration_edges" in query:
            pass
        if query.startswith("SAVEPOINT"):
            return "SAVEPOINT"
        if query.startswith("RELEASE SAVEPOINT"):
            return "RELEASE"
        if query.startswith("ROLLBACK TO SAVEPOINT"):
            return "ROLLBACK"
        if "INSERT INTO notification_events" in query and self.notification_fails:
            raise RuntimeError("notification table unavailable")
        if "INSERT INTO traffic_evidence_snapshots" in query:
            self.snapshot_insert_args.append(args)
        if "UPDATE findings SET evidence_version=evidence_version+1" in query:
            self.version += 1
        if "UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL" in query:
            return "UPDATE 1"
        if "INSERT INTO finding_traffic_bindings" in query:
            return "INSERT 1"
        return "OK"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT deleted_at FROM tasks" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives" in query:
            return None
        if "SELECT exploration_id FROM tasks" in query:
            return {"exploration_id": self.task_exploration_id} if self.task_exists else None
        if "SELECT evidence_version, report_evidence_version" in query:
            return {
                "evidence_version": self.version,
                "report_evidence_version": 0,
            }
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "SELECT EXISTS(" in query and "kind='intent'" in query:
            return self.intent_exists
        if "INSERT INTO exploration_nodes" in query:
            self.node_payload = json.loads(args[1])
            return self.node_id
        if "INSERT INTO findings(" in query:
            self.finding_args = args
            return self.finding_id
        if "COALESCE(MAX(position)+1" in query:
            return len(self.bindings)
        if "INSERT INTO finding_traffic_bindings" in query:
            self.binding_insert_args.append(args)
            item = self.prepared
            snap = item.snapshot
            self.bindings.append({
                "binding_id": 51,
                "finding_id": self.finding_id,
                "snapshot_id": snap.id,
                "role": args[2],
                "note": args[3],
                "position": args[4],
                "binding_created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                "source_traffic_id": snap.source_traffic_id,
                "captured_at": snap.captured_at,
                "url": snap.url,
                "method": snap.method,
                "status": snap.status,
                "content_type": snap.content_type,
                "req_head": snap.req_head,
                "resp_head": snap.resp_head,
                "req_hash": snap.req_hash,
                "resp_hash": snap.resp_hash,
                "req_len": snap.req_len,
                "resp_len": snap.resp_len,
                "snapshot_created_at": snap.created_at,
                "rewritten": snap.rewritten,
                "rewrite_rule_ids": list(snap.rewrite_rule_ids),
            })
            return 51
        raise AssertionError(f"unexpected fetchval: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "SELECT id" in query and "FROM assets" in query:
            return [{"id": value} for value in self.assets]
        if "FROM finding_traffic_bindings AS b" in query:
            return tuple(self.bindings)
        raise AssertionError(f"unexpected fetch: {query}")


class RecordDatabase:
    def __init__(self, connection=None):
        self.connection = connection or RecordConnection()
        self.secret_box = SecretBox(b"r" * 32)
        self.committed = False
        self.rolled_back = False

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        else:
            self.committed = True


class RecordPreparer:
    def __init__(self, prepared):
        self.prepared = tuple(prepared)
        self.calls = []

    async def prepare(self, task_id, refs, *, allow_unowned=False):
        self.calls.append((task_id, tuple(refs), allow_unowned))
        return self.prepared


def _prepared(role="proof"):
    request = b"GET /orders/7 HTTP/1.1\r\n"
    response = b'{"owner_id":99}'
    snapshot = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id="exchange-1",
        captured_at=1700000000,
        url="https://target.example/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\n",
        resp_head="HTTP/1.1 200 OK\r\n",
        req_hash=__import__("hashlib").sha256(request).hexdigest(),
        resp_hash=__import__("hashlib").sha256(response).hexdigest(),
        req_len=len(request),
        resp_len=len(response),
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    snapshot = TrafficEvidenceSnapshot(
        **{
            key: getattr(snapshot, key)
            for key in snapshot.__dataclass_fields__
            if key != "id"
        },
        id=traffic_snapshot_id(snapshot),
    )
    return PreparedTrafficEvidence(
        TrafficRef("exchange-1", role, "finding evidence"),
        snapshot,
    )


def _input(**changes):
    values = dict(
        task_id=9,
        exploration_id=77,
        intent_id=88,
        vuln_class="IDOR",
        name=" ",
        severity=" Moderate ",
        summary="A title derived from summary",
        evidence="reproduced with a second account",
        worker="worker-1",
        counterevidence="control request denied",
        confidence_rationale="victim object returned",
        asset_ids=(12, 13),
    )
    values.update(changes)
    return RecordFindingInput(**values)


@pytest.mark.asyncio
async def test_record_finding_creates_graph_anchors_yields_finding_and_notification():
    database = RecordDatabase()
    recorder = FindingRecorder(database, exploration_id=77)

    recorded = await recorder.record(_input())

    assert database.committed and not database.rolled_back
    assert recorded.finding_id == 900
    assert recorded.node_id == 700
    assert recorded.traffic.bindings == ()

    c = database.connection
    assert c.calls[0][0] == "execute"
    assert c.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    assert c.node_payload == {
        "vulnclass": "IDOR",
        "name": "A title derived from summary",
        "severity": "medium",
        "summary": "A title derived from summary",
        "evidence": {
            "by": "worker-1",
            "poc": "reproduced with a second account",
        },
    }
    anchor_args = [
        args for _, query, args in c.calls
        if "INSERT INTO exploration_anchors" in query
    ]
    assert anchor_args == [(700, 12), (700, 13)]
    edge = next(
        args for _, query, args in c.calls
        if "INSERT INTO exploration_edges" in query
    )
    assert edge == (77, 88, "yields", 700)
    assert c.finding_args == (
        9,
        700,
        "IDOR",
        "A title derived from summary",
        "medium",
        "A title derived from summary",
        "reproduced with a second account",
        "worker-1",
        "[12,13]",
        "control request denied",
        "victim object returned",
    )
    savepoint = next(
        query for _, query, _ in c.calls if query.startswith("SAVEPOINT")
    )
    assert savepoint == "SAVEPOINT notify_event"
    notification = next(
        call for call in c.calls if "INSERT INTO notification_events" in call[1]
    )
    snapshot = json.loads(notification[2][2])
    assert snapshot == {
        "kind": "finding_created",
        "finding_id": 900,
        "task_id": 9,
        "vulnclass": "IDOR",
        "name": "A title derived from summary",
        "severity": "medium",
        "summary": "A title derived from summary",
        "asset_ids": [12, 13],
    }


@pytest.mark.asyncio
async def test_record_finding_notification_failure_is_savepoint_isolated():
    connection = RecordConnection()
    connection.notification_fails = True
    database = RecordDatabase(connection)

    recorded = await FindingRecorder(database, 77).record(
        _input(intent_id=0, asset_ids=None)
    )

    assert database.committed
    assert recorded.finding_id == 900
    assert any(
        query.startswith("ROLLBACK TO SAVEPOINT notify_event")
        for _, query, _ in connection.calls
    )
    assert any(
        query.startswith("RELEASE SAVEPOINT notify_event")
        for _, query, _ in connection.calls
    )
    assert any(
        query.startswith("SAVEPOINT notify_event")
        for _, query, _ in connection.calls
    )


@pytest.mark.asyncio
async def test_record_finding_validates_task_exploration_and_intent_before_inserts():
    connection = RecordConnection()
    connection.task_exploration_id = 999
    database = RecordDatabase(connection)

    with pytest.raises(RecordFindingError, match="does not match"):
        await FindingRecorder(database, 77).record(_input())
    assert database.rolled_back
    assert not any("INSERT INTO exploration_nodes" in q for _, q, _ in connection.calls)

    connection = RecordConnection()
    connection.intent_exists = False
    database = RecordDatabase(connection)
    with pytest.raises(RecordFindingError, match="intent_id must be an intent"):
        await FindingRecorder(database, 77).record(_input())
    assert not any("INSERT INTO exploration_nodes" in q for _, q, _ in connection.calls)


@pytest.mark.asyncio
async def test_record_finding_rejects_missing_assets_and_wrong_exploration():
    connection = RecordConnection()
    connection.assets = (12,)
    database = RecordDatabase(connection)

    with pytest.raises(RecordFindingError, match="asset IDs do not exist"):
        await FindingRecorder(database, 77).record(_input(asset_ids=(12, 13, 13)))
    assert not any("INSERT INTO exploration_nodes" in q for _, q, _ in connection.calls)

    database = RecordDatabase()
    with pytest.raises(RecordFindingError, match="does not match this recorder"):
        await FindingRecorder(database, 77).record(_input(exploration_id=78))
    assert not database.connection.calls


@pytest.mark.asyncio
async def test_record_finding_rejects_missing_task_and_negative_or_boolean_ids():
    connection = RecordConnection()
    connection.task_exists = False
    database = RecordDatabase(connection)
    with pytest.raises(LookupError, match="task 9 does not exist"):
        await FindingRecorder(database, 77).record(_input())

    for invalid in (True, -1, "9"):
        with pytest.raises(ValueError):
            await FindingRecorder(database, 77).record(
                _input(intent_id=0, asset_ids=(invalid,))
            )


@pytest.mark.asyncio
async def test_record_finding_can_bind_prepared_traffic_in_the_same_transaction():
    connection = RecordConnection()
    prepared = _prepared("proof")
    connection.prepared = prepared
    database = RecordDatabase(connection)
    recorder = FindingRecorder(database, 77)

    result = await recorder.record(
        _input(intent_id=0, asset_ids=()),
        prepared=(prepared,),
    )

    assert database.committed
    assert result.finding_id == 900
    assert len(result.traffic.bindings) == 1
    assert result.traffic.version == 1
    assert connection.snapshot_insert_args[0][0] == prepared.snapshot.id
    assert connection.snapshot_insert_args[0][7].startswith("enc:v1:")
    assert connection.binding_insert_args[0] == (
        900,
        prepared.snapshot.id,
        "proof",
        "finding evidence",
        0,
    )


@pytest.mark.asyncio
async def test_record_finding_prepares_refs_inside_same_task_lock_transaction():
    connection = RecordConnection()
    prepared = _prepared()
    connection.prepared = prepared
    database = RecordDatabase(connection)
    preparer = RecordPreparer((prepared,))

    result = await FindingRecorder(database, 77).record(
        _input(intent_id=0, asset_ids=()),
        refs=(prepared.ref,),
        preparer=preparer,
    )

    assert database.committed
    assert result.finding_id == 900
    assert preparer.calls == [(9, (prepared.ref,), False)]
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
@pytest.mark.asyncio
async def test_record_finding_rejects_boolean_and_invalid_exploration_or_intent_ids():
    database = RecordDatabase()
    recorder = FindingRecorder(database, 77)
    for changes in (
        {"exploration_id": True},
        {"exploration_id": -1},
        {"intent_id": True},
        {"intent_id": -1},
        {"task_id": True},
        {"task_id": -1},
    ):
        with pytest.raises(ValueError):
            await recorder.record(_input(**changes))
    assert database.connection.calls == []


@pytest.mark.asyncio
async def test_record_finding_rejects_both_refs_and_prepared_evidence():
    prepared = _prepared()
    database = RecordDatabase()
    preparer = RecordPreparer((prepared,))
    with pytest.raises(ValueError, match="either prepared evidence or refs"):
        await FindingRecorder(database, 77).record(
            _input(intent_id=0, asset_ids=()),
            refs=(prepared.ref,),
            preparer=preparer,
            prepared=(prepared,),
        )


@pytest.mark.asyncio
async def test_postgres_exploration_store_records_finding_and_graph_links_atomically():
    import os

    from artex.persistence import Database

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=4)
    exploration_id = task_id = intent_id = finding_id = node_id = 0
    try:
        exploration_id = await database.create_exploration(
            "record-finding-integration",
            "record a graph-backed finding",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES('recording task','integration fixture','goal',$1)
                RETURNING id
                """,
                exploration_id,
            ))
        intent_id = await database.exploration(exploration_id).add_node(
            "intent",
            {"summary": "inspect order ownership"},
            5,
            "open",
            "planner",
        )

        recorder = database.exploration(exploration_id)
        result = await recorder.record_finding(
            RecordFindingInput(
                task_id=task_id,
                exploration_id=exploration_id,
                intent_id=intent_id,
                vuln_class="IDOR",
                name=" ",
                severity="Moderate",
                summary="Cross-account order access",
                evidence="Order 7 was returned to a second account.",
                worker="integration-worker",
                counterevidence="A control request was denied.",
                confidence_rationale="The response contained the victim order.",
                asset_ids=(),
            )
        )
        finding_id = result.finding_id
        node_id = result.node_id

        assert finding_id > 0 and node_id > 0
        assert result.traffic.bindings == ()

        async with database.acquire() as connection:
            finding = await connection.fetchrow(
                """
                SELECT task_id,node_id,vulnclass,name,severity,summary,evidence,worker,
                       asset_ids,counterevidence,confidence_rationale,status
                FROM findings WHERE id=$1
                """,
                finding_id,
            )
            node = await connection.fetchrow(
                """
                SELECT exploration_id,kind,payload,priority,state,origin
                FROM exploration_nodes WHERE id=$1
                """,
                node_id,
            )
            edge_count = await connection.fetchval(
                """
                SELECT count(*) FROM exploration_edges
                WHERE exploration_id=$1 AND src_id=$2 AND rel='yields' AND dst_id=$3
                """,
                exploration_id,
                intent_id,
                node_id,
            )
            event = await connection.fetchrow(
                """
                SELECT kind,finding_id,snapshot
                FROM notification_events WHERE finding_id=$1
                ORDER BY id DESC LIMIT 1
                """,
                finding_id,
            )

        assert finding["task_id"] == task_id
        assert finding["node_id"] == node_id
        assert finding["name"] == "Cross-account order access"
        assert finding["severity"] == "medium"
        assert finding["status"] == "pending"
        asset_values = finding["asset_ids"]
        if isinstance(asset_values, str):
            asset_values = json.loads(asset_values)
        assert list(asset_values) == []
        assert node["exploration_id"] == exploration_id
        assert node["kind"] == "finding"
        assert node["priority"] == 9
        assert node["state"] == "confirmed"
        assert node["origin"] == "integration-worker"
        payload = node["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        assert payload["evidence"]["by"] == "integration-worker"
        assert payload["evidence"]["poc"] == "Order 7 was returned to a second account."
        assert edge_count == 1
        assert event is not None
        snapshot = event["snapshot"]
        if isinstance(snapshot, str):
            snapshot = json.loads(snapshot)
        assert event["kind"] == "finding_created"
        assert event["finding_id"] == finding_id
        assert snapshot["task_id"] == task_id
        assert snapshot["severity"] == "medium"
        assert snapshot["asset_ids"] == []
    finally:
        async with database.acquire() as connection:
            if finding_id:
                await connection.execute(
                    "DELETE FROM notification_events WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM findings WHERE id=$1",
                    finding_id,
                )
            if node_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    node_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_anchors WHERE node_id=$1",
                    node_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    node_id,
                )
            if intent_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    intent_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    intent_id,
                )
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
