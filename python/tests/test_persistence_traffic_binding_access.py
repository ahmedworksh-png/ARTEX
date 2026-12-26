from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import hashlib

import pytest

from artex.evidence.snapshot import traffic_snapshot_id
from artex.evidence.store import EvidenceBlobStore
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    EvidenceBindingNotFoundError,
    FindingTrafficStore,
    TrafficEvidenceSnapshot,
)


class BindingConnection:
    def __init__(self, version, rows=()):
        self.version = version
        self.rows = tuple(rows)
        self.calls = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return "SELECT 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT evidence_version, report_evidence_version" in query:
            return self.version
        return None

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM finding_traffic_bindings AS b" in query:
            return self.rows
        return []


class BindingDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.secret_box = None
        self.transaction_released = False
        self.rolled_back = False

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        finally:
            self.transaction_released = True


def _snapshot(request: bytes, response: bytes):
    value = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id="exchange-1",
        captured_at=1700000000,
        url="https://api.example.test/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\n",
        resp_head="HTTP/1.1 200 OK\r\n",
        req_hash=hashlib.sha256(request).hexdigest(),
        resp_hash=hashlib.sha256(response).hexdigest(),
        req_len=len(request),
        resp_len=len(response),
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    return TrafficEvidenceSnapshot(
        **{
            field: getattr(value, field)
            for field in value.__dataclass_fields__
            if field != "id"
        },
        id=traffic_snapshot_id(value),
    )


def _row(snapshot):
    return {
        "binding_id": 81,
        "finding_id": 7,
        "snapshot_id": snapshot.id,
        "role": "proof",
        "note": "verified",
        "position": 0,
        "binding_created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
        "source_traffic_id": snapshot.source_traffic_id,
        "captured_at": snapshot.captured_at,
        "url": snapshot.url,
        "method": snapshot.method,
        "status": snapshot.status,
        "content_type": snapshot.content_type,
        "req_head": snapshot.req_head,
        "resp_head": snapshot.resp_head,
        "req_hash": snapshot.req_hash,
        "resp_hash": snapshot.resp_hash,
        "req_len": snapshot.req_len,
        "resp_len": snapshot.resp_len,
        "snapshot_created_at": snapshot.created_at,
        "rewritten": snapshot.rewritten,
        "rewrite_rule_ids": list(snapshot.rewrite_rule_ids),
    }


@pytest.mark.asyncio
async def test_get_binding_and_open_body_release_sql_lock_before_streaming(tmp_path):
    request = b"GET /orders/7 HTTP/1.1\r\n"
    response = b'{"order_id":7}'
    snapshot = _snapshot(request, response)
    connection = BindingConnection(
        {"evidence_version": 3, "report_evidence_version": 3},
        (_row(snapshot),),
    )
    database = BindingDatabase(connection)
    store = FindingTrafficStore(database)
    blobs = EvidenceBlobStore(tmp_path / "blobs")
    blobs.write_body(request, len(request), snapshot.req_hash)
    blobs.write_body(response, len(response), snapshot.resp_hash)

    binding = await store.get_binding(7, 81)
    assert binding.id == 81
    assert binding.snapshot.id == snapshot.id
    assert database.transaction_released

    database.transaction_released = False
    stream, length = await store.open_binding_body(7, 81, "response", blobs)
    try:
        assert database.transaction_released
        assert length == len(response)
        assert stream.read() == response
    finally:
        stream.close()


@pytest.mark.asyncio
async def test_get_binding_returns_not_found_after_releasing_transaction(tmp_path):
    connection = BindingConnection(
        {"evidence_version": 0, "report_evidence_version": 0},
        (),
    )
    database = BindingDatabase(connection)
    store = FindingTrafficStore(database)

    with pytest.raises(EvidenceBindingNotFoundError):
        await store.get_binding(7, 88)

    assert database.transaction_released
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_install_snapshots_verifies_copies_and_restores_inside_same_lock(tmp_path):
    request = b"GET /orders/7 HTTP/1.1\r\n"
    response = b'{"owner_id":99}'
    snapshot = _snapshot(request, response)
    source = EvidenceBlobStore(tmp_path / "archive")
    destination = EvidenceBlobStore(tmp_path / "live")
    source.write_body(request, len(request), snapshot.req_hash)
    source.write_body(response, len(response), snapshot.resp_hash)
    connection = BindingConnection(None)
    database = BindingDatabase(connection)
    store = FindingTrafficStore(database)
    calls = []

    async def restore(connection_arg, snapshots):
        calls.append((connection_arg, tuple(snapshots)))
        assert destination.body_path(snapshot.req_hash).read_bytes() == request
        assert destination.body_path(snapshot.resp_hash).read_bytes() == response
        return "restored"

    result = await store.install_snapshots(
        (snapshot,),
        source,
        destination,
        restore,
    )

    assert result == "restored"
    assert calls == [(connection, (snapshot,))]
    assert database.transaction_released
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_install_snapshots_rolls_back_metadata_callback_but_keeps_gc_safe_blobs(tmp_path):
    request = b"request"
    response = b"response"
    snapshot = _snapshot(request, response)
    source = EvidenceBlobStore(tmp_path / "archive")
    destination = EvidenceBlobStore(tmp_path / "live")
    source.write_body(request, len(request), snapshot.req_hash)
    source.write_body(response, len(response), snapshot.resp_hash)
    connection = BindingConnection(None)
    database = BindingDatabase(connection)
    store = FindingTrafficStore(database)

    async def fail(_connection, _snapshots):
        raise RuntimeError("metadata restore failed")

    with pytest.raises(RuntimeError, match="metadata restore failed"):
        await store.install_snapshots((snapshot,), source, destination, fail)

    assert database.rolled_back
    # A failed DB restore may leave content-addressed unreferenced files. They
    # remain subject to the same 24-hour grace collector as every staged body.
    assert destination.body_path(snapshot.req_hash).read_bytes() == request
    assert destination.body_path(snapshot.resp_hash).read_bytes() == response


@pytest.mark.asyncio
async def test_install_snapshots_rejects_bad_snapshot_identity_before_copy(tmp_path):
    request = b"request"
    response = b"response"
    snapshot = _snapshot(request, response)
    tampered = TrafficEvidenceSnapshot(
        **{
            **{
                field: getattr(snapshot, field)
                for field in snapshot.__dataclass_fields__
            },
            "status": 404,
        }
    )
    source = EvidenceBlobStore(tmp_path / "archive")
    destination = EvidenceBlobStore(tmp_path / "live")
    source.write_body(request, len(request), snapshot.req_hash)
    source.write_body(response, len(response), snapshot.resp_hash)
    database = BindingDatabase(BindingConnection(None))
    store = FindingTrafficStore(database)

    with pytest.raises(ValueError, match="metadata hash mismatch"):
        await store.install_snapshots(
            (tampered,),
            source,
            destination,
            lambda *_: None,
        )

    assert not destination.body_path(snapshot.req_hash).exists()
    assert not database.transaction_released
