from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.config.secrets import SecretBox
from artex.domain.traffic import TrafficRef
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.traffic_evidence import (
    EvidenceBindingNotFoundError,
    PreparedTrafficEvidence,
    TrafficEvidenceSnapshot,
    FindingTrafficStore,
)
from artex.persistence.traffic_locks import EvidenceVersionConflict


class MutationConnection:
    def __init__(self):
        self.calls = []
        self.version = 4
        self.task_id = 9
        self.task = {"deleted_at": None}
        self.archive = None
        self.role = "proof"
        self.node_id = 901
        self.next_position = 2
        self.inserted_binding_id = 70
        self.order_rows = [{"id": 70}, {"id": 71}]
        self.binding_found = True
        self.snapshot_inserts = []
        self.binding_inserts = []
        self.updated_versions = 0

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO traffic_evidence_snapshots" in query:
            self.snapshot_inserts.append(args)
        if "UPDATE findings SET evidence_version" in query:
            self.updated_versions += 1
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings" in query:
            return {"task_id": self.task_id}
        if "SELECT deleted_at FROM tasks" in query:
            return self.task
        if "SELECT state FROM task_archives" in query:
            return self.archive
        if "SELECT evidence_version FROM findings" in query:
            return {"evidence_version": self.version}
        if "SELECT role FROM finding_traffic_bindings" in query:
            return {"role": self.role} if self.binding_found else None
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "COALESCE(MAX(position)+1" in query:
            return self.next_position
        if "INSERT INTO finding_traffic_bindings" in query:
            self.binding_inserts.append(args)
            return self.inserted_binding_id
        if "SELECT node_id FROM findings" in query:
            return self.node_id
        if "DELETE FROM finding_traffic_bindings" in query or (
            "UPDATE finding_traffic_bindings" in query and "RETURNING id" in query
        ):
            return 71 if self.binding_found else None
        raise AssertionError(f"unexpected fetchval: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "SELECT id FROM finding_traffic_bindings" in query:
            return self.order_rows
        if "SELECT g.id" in query and "FOR UPDATE" in query:
            return []
        raise AssertionError(f"unexpected fetch: {query}")


class MutationDatabase:
    def __init__(self, connection=None):
        self.connection = connection or MutationConnection()
        self.secret_box = SecretBox(b"m" * 32)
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


def _prepared(role="supporting", traffic_id="exchange-1"):
    snapshot = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id=traffic_id,
        captured_at=1700000000,
        url="https://api.example.test/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\nAuthorization: Bearer token\r\n",
        resp_head="HTTP/1.1 200 OK\r\n",
        req_hash="a" * 64,
        resp_hash="b" * 64,
        req_len=10,
        resp_len=20,
        created_at=datetime(2026, 12, 26, 12, tzinfo=timezone.utc),
    )
    snapshot = TrafficEvidenceSnapshot(
        **{
            **{field: getattr(snapshot, field) for field in snapshot.__dataclass_fields__},
            "id": traffic_snapshot_id(snapshot),
        }
    )
    return PreparedTrafficEvidence(
        TrafficRef(traffic_id=traffic_id, role=role, note="captured"),
        snapshot,
    )


def _store(connection=None):
    database = MutationDatabase(connection)
    return database, FindingTrafficStore(database)


@pytest.mark.asyncio
async def test_add_supporting_binding_inserts_snapshot_and_bumps_version():
    database, store = _store()
    added = await store.add_bindings(12, 4, (_prepared(),))

    assert added is True
    assert database.committed and not database.rolled_back
    c = database.connection
    assert c.updated_versions == 1
    assert len(c.snapshot_inserts) == 1
    assert c.snapshot_inserts[0][0] == _prepared().snapshot.id
    assert c.snapshot_inserts[0][7].startswith("enc:v1:")
    assert c.snapshot_inserts[0][8].startswith("enc:v1:")
    assert c.binding_inserts[0] == (12, _prepared().snapshot.id, "supporting", "captured", 2)
    assert any("SET unreferenced_at=NULL" in query for _, query, _ in c.calls)


@pytest.mark.asyncio
async def test_add_explicit_proof_uses_builtin_goal_revalidation_when_no_override():
    database, store = _store()
    added = await store.add_bindings(12, 4, (_prepared("proof"),))

    assert added is True
    assert database.committed
    assert not database.rolled_back
    assert database.connection.updated_versions == 1
    assert any(
        "SELECT g.id" in query and "FOR UPDATE" in query
        for _, query, _ in database.connection.calls
    )


@pytest.mark.asyncio
async def test_add_explicit_proof_calls_transactional_goal_revalidator():
    database, store = _store()
    seen = []

    async def revalidate(connection, node_id):
        seen.append((connection, node_id))

    added = await store.add_bindings(
        12,
        4,
        (_prepared("verification"),),
        goal_revalidator=revalidate,
    )
    assert added is True
    assert database.committed
    assert seen == [(database.connection, 901)]
    assert any("SELECT node_id FROM findings" in query for _, query, _ in database.connection.calls)


@pytest.mark.asyncio
async def test_duplicate_binding_does_not_bump_evidence_version():
    connection = MutationConnection()
    connection.inserted_binding_id = None
    database, store = _store(connection)

    added = await store.add_bindings(12, 4, (_prepared(),))

    assert added is False
    assert database.committed
    assert connection.updated_versions == 0
    assert len(connection.snapshot_inserts) == 1


@pytest.mark.asyncio
async def test_add_binding_rejects_stale_version_before_inserting_snapshot():
    connection = MutationConnection()
    database, store = _store(connection)

    with pytest.raises(EvidenceVersionConflict):
        await store.add_bindings(12, 3, (_prepared(),))

    assert database.rolled_back
    assert connection.snapshot_inserts == []
    assert connection.updated_versions == 0


@pytest.mark.asyncio
async def test_add_binding_rejects_snapshot_metadata_hash_mismatch():
    prepared = _prepared()
    bad_snapshot = TrafficEvidenceSnapshot(
        **{
            **{field: getattr(prepared.snapshot, field) for field in prepared.snapshot.__dataclass_fields__},
            "status": 404,
        }
    )
    database, store = _store()

    with pytest.raises(ValueError, match="metadata hash mismatch"):
        await store.add_bindings(
            12,
            4,
            (PreparedTrafficEvidence(prepared.ref, bad_snapshot),),
        )

    assert database.rolled_back
    assert not database.connection.snapshot_inserts


@pytest.mark.asyncio
async def test_edit_note_or_same_proof_tier_does_not_revalidate_goal():
    database, store = _store()
    await store.edit_binding(12, 70, 4, note="new note")
    assert database.committed
    assert database.connection.updated_versions == 1
    assert not any("SELECT node_id FROM findings" in q for _, q, _ in database.connection.calls)

    connection = MutationConnection()
    connection.role = "proof"
    database, store = _store(connection)
    await store.edit_binding(12, 70, 4, role="verification")
    assert database.committed
    assert not any("SELECT node_id FROM findings" in q for _, q, _ in connection.calls)


@pytest.mark.asyncio
async def test_downgrading_or_removing_proof_uses_builtin_revalidation():
    for kwargs in (
        {"role": "supporting"},
        {"role": "baseline"},
        {"remove": True},
    ):
        database, store = _store()
        await store.edit_binding(12, 70, 4, **kwargs)
        assert database.committed
        assert not database.rolled_back
        assert any(
            "SELECT g.id" in query and "FOR UPDATE" in query
            for _, query, _ in database.connection.calls
        )

    database, store = _store()
    seen = []

    def revalidate(connection, node_id):
        seen.append((connection, node_id))

    await store.edit_binding(
        12,
        70,
        4,
        role="supporting",
        goal_revalidator=revalidate,
    )
    assert database.committed
    assert seen == [(database.connection, 901)]


@pytest.mark.asyncio
async def test_baseline_removal_does_not_revalidate_goal():
    connection = MutationConnection()
    connection.role = "baseline"
    database, store = _store(connection)
    await store.edit_binding(12, 70, 4, remove=True)
    assert database.committed
    assert connection.updated_versions == 1
    assert not any("SELECT node_id FROM findings" in q for _, q, _ in connection.calls)


@pytest.mark.asyncio
async def test_reorder_requires_exact_unique_binding_membership_and_bumps_version():
    database, store = _store()
    await store.edit_binding(12, 0, 4, order=(71, 70))

    assert database.committed
    assert database.connection.updated_versions == 1
    reorder_updates = [
        args for _, query, args in database.connection.calls
        if "UPDATE finding_traffic_bindings SET position" in query
    ]
    assert reorder_updates == [(0, 12, 71), (1, 12, 70)]

    connection = MutationConnection()
    database, store = _store(connection)
    with pytest.raises(EvidenceVersionConflict):
        await store.edit_binding(12, 0, 4, order=(70, 70))
    assert database.rolled_back
    assert not any("UPDATE finding_traffic_bindings SET position" in q for _, q, _ in connection.calls)


@pytest.mark.asyncio
async def test_edit_rejects_missing_binding_and_invalid_roles_before_mutation():
    connection = MutationConnection()
    connection.binding_found = False
    database, store = _store(connection)
    with pytest.raises(EvidenceBindingNotFoundError):
        await store.edit_binding(12, 70, 4, note="change")
    assert database.rolled_back
    assert connection.updated_versions == 0

    database, store = _store()
    with pytest.raises(ValueError, match="invalid traffic role"):
        await store.edit_binding(12, 70, 4, role="Proof")
    assert not database.connection.calls


class StubPreparer:
    def __init__(self, prepared, after_prepare=None):
        self.prepared = prepared
        self.after_prepare = after_prepare
        self.calls = []

    async def prepare(self, task_id, refs, *, allow_unowned=False):
        self.calls.append((task_id, tuple(refs), allow_unowned))
        if self.after_prepare is not None:
            self.after_prepare()
        return self.prepared


@pytest.mark.asyncio
async def test_bind_refs_checks_owner_prepares_then_rechecks_version_before_insert():
    database, store = _store()
    prepared = _prepared("supporting")
    preparer = StubPreparer((prepared,))

    added = await store.bind_refs(
        12,
        4,
        (prepared.ref,),
        preparer,
        caller_task_id=9,
    )

    assert added is True
    assert database.committed
    assert preparer.calls == [(9, (prepared.ref,), False)]
    assert database.connection.updated_versions == 1
    assert database.connection.binding_inserts[0][0] == 12


@pytest.mark.asyncio
async def test_bind_refs_refuses_wrong_owner_before_reading_capture():
    connection = MutationConnection()
    connection.task_id = 22
    database, store = _store(connection)
    preparer = StubPreparer((_prepared(),))

    with pytest.raises(Exception, match="another task"):
        await store.bind_refs(
            12,
            4,
            (_prepared().ref,),
            preparer,
            caller_task_id=9,
        )

    assert database.rolled_back
    assert preparer.calls == []
    assert connection.snapshot_inserts == []


@pytest.mark.asyncio
async def test_bind_refs_requires_explicit_unowned_path_for_unassigned_findings():
    connection = MutationConnection()
    connection.task_id = 0
    database, store = _store(connection)
    preparer = StubPreparer((_prepared(),))

    with pytest.raises(Exception, match="no owning task"):
        await store.bind_refs(12, 4, (_prepared().ref,), preparer)

    assert database.rolled_back
    assert preparer.calls == []

    database, store = _store(connection)
    preparer = StubPreparer((_prepared(),))
    added = await store.bind_refs(
        12,
        4,
        (_prepared().ref,),
        preparer,
        allow_unowned=True,
    )
    assert added is True
    assert preparer.calls == [(0, (_prepared().ref,), True)]


@pytest.mark.asyncio
async def test_bind_refs_detects_evidence_version_race_after_body_preparation():
    connection = MutationConnection()
    database, store = _store(connection)

    def race():
        connection.version += 1

    preparer = StubPreparer((_prepared(),), after_prepare=race)
    with pytest.raises(EvidenceVersionConflict):
        await store.bind_refs(12, 4, (_prepared().ref,), preparer)

    assert database.rolled_back
    assert connection.snapshot_inserts == []
    assert connection.updated_versions == 0
