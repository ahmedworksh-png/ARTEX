from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.config.secrets import (
    TRAFFIC_REQUEST_HEAD,
    TRAFFIC_RESPONSE_HEAD,
    SecretBox,
)
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    FindingTrafficError,
    FindingTrafficNotFound,
    FindingTrafficStore,
)


class FakeConnection:
    def __init__(self, *, version=None, rows=()):
        self.version = version
        self.rows = tuple(rows)
        self.calls = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return "SELECT 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        return self.version

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return self.rows


class FakeDatabase:
    def __init__(self, connection, secret_box=None):
        self.connection = connection
        self.secret_box = secret_box

    @asynccontextmanager
    async def transaction(self):
        yield self.connection


def _row(box=None):
    request = "POST /orders/7 HTTP/1.1\r\nAuthorization: Bearer token\r\n"
    response = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=private\r\n"
    if box is not None:
        request = box.seal_text(TRAFFIC_REQUEST_HEAD, request)
        response = box.seal_text(TRAFFIC_RESPONSE_HEAD, response)
    return {
        "binding_id": 81,
        "finding_id": 7,
        "snapshot_id": "snapshot-abc",
        "role": "proof",
        "note": "reproduced",
        "position": 0,
        "binding_created_at": datetime(2026, 12, 26, 12, tzinfo=timezone.utc),
        "source_traffic_id": "exchange-123",
        "captured_at": 1798286400,
        "url": "https://api.example.test/orders/7",
        "method": "POST",
        "status": 200,
        "content_type": "application/json",
        "req_head": request,
        "resp_head": response,
        "req_hash": "a" * 64,
        "resp_hash": "b" * 64,
        "req_len": 13,
        "resp_len": 17,
        "snapshot_created_at": datetime(2026, 12, 26, 12, tzinfo=timezone.utc),
        "rewritten": True,
        "rewrite_rule_ids": [4, 9],
    }


@pytest.mark.asyncio
async def test_get_finding_traffic_locks_and_returns_ordered_decrypted_metadata():
    box = SecretBox(b"t" * 32)
    connection = FakeConnection(
        version={"evidence_version": 9, "report_evidence_version": 8},
        rows=(_row(box),),
    )
    store = FindingTrafficStore(FakeDatabase(connection, box))

    result = await store.get(7)

    assert result.finding_id == 7
    assert result.version == 9
    assert result.report_version == 8
    assert result.bindings[0].id == 81
    assert result.bindings[0].finding_id == 7
    assert result.bindings[0].snapshot_id == "snapshot-abc"
    assert result.bindings[0].role == "proof"
    snapshot = result.bindings[0].snapshot
    assert snapshot.source_traffic_id == "exchange-123"
    assert snapshot.url == "https://api.example.test/orders/7"
    assert snapshot.req_head.startswith("POST /orders/7 HTTP/1.1")
    assert "Authorization: Bearer token" in snapshot.req_head
    assert "Set-Cookie: sid=private" in snapshot.resp_head
    assert snapshot.rewritten is True
    assert snapshot.rewrite_rule_ids == (4, 9)

    lock = connection.calls[0]
    assert lock[0] == "execute"
    assert "pg_advisory_xact_lock($1)" in lock[1]
    assert lock[2] == (FINDING_EVIDENCE_LOCK_KEY,)
    query = connection.calls[2][1]
    assert "ORDER BY b.position,b.id" in query
    assert "JOIN traffic_evidence_snapshots AS s ON s.id=b.snapshot_id" in query


@pytest.mark.asyncio
async def test_get_finding_traffic_uses_legacy_plaintext_heads_when_box_missing():
    connection = FakeConnection(
        version={"evidence_version": 2, "report_evidence_version": 2},
        rows=(_row(),),
    )
    store = FindingTrafficStore(FakeDatabase(connection, None))

    result = await store.get(7)

    assert result.bindings[0].snapshot.req_head.startswith("POST /orders/7")
    assert "Authorization: Bearer token" in result.bindings[0].snapshot.req_head


@pytest.mark.asyncio
async def test_get_finding_traffic_fails_closed_for_ciphertext_without_key():
    box = SecretBox(b"s" * 32)
    connection = FakeConnection(
        version={"evidence_version": 2, "report_evidence_version": 2},
        rows=(_row(box),),
    )
    store = FindingTrafficStore(FakeDatabase(connection, None))

    with pytest.raises(FindingTrafficError, match="refusing to expose ciphertext"):
        await store.get(7)


@pytest.mark.asyncio
async def test_get_finding_traffic_fails_on_wrong_secret_key():
    box = SecretBox(b"a" * 32)
    wrong = SecretBox(b"b" * 32)
    connection = FakeConnection(
        version={"evidence_version": 1, "report_evidence_version": 0},
        rows=(_row(box),),
    )

    with pytest.raises(FindingTrafficError, match="unable to decrypt"):
        await FindingTrafficStore(FakeDatabase(connection, wrong)).get(7)


@pytest.mark.asyncio
async def test_get_finding_traffic_reports_missing_finding():
    connection = FakeConnection(version=None, rows=())
    store = FindingTrafficStore(FakeDatabase(connection))

    with pytest.raises(FindingTrafficNotFound, match="finding 99"):
        await store.get(99)

    assert len(connection.calls) == 2
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_get_finding_traffic_validates_id_before_database_access():
    connection = FakeConnection(version=None)
    store = FindingTrafficStore(FakeDatabase(connection))

    for bad in (0, -1, True, "7"):
        with pytest.raises(ValueError, match="positive integer"):
            await store.get(bad)

    assert connection.calls == []


@pytest.mark.asyncio
async def test_stage_findings_export_copies_bodies_and_returns_frozen_metadata(tmp_path):
    import hashlib
    from artex.evidence.store import EvidenceBlobStore

    request_body = b'{"order_id":7}'
    response_body = b'{"owner_id":99}'
    request_hash = hashlib.sha256(request_body).hexdigest()
    response_hash = hashlib.sha256(response_body).hexdigest()
    box = SecretBox(b"q" * 32)
    row = _row(box)
    row["req_hash"] = request_hash
    row["resp_hash"] = response_hash
    row["req_len"] = len(request_body)
    row["resp_len"] = len(response_body)
    version = {
        "evidence_version": 6,
        "report_evidence_version": 5,
        "report": "## Overview\\n\\nStored report body.",
    }
    connection = FakeConnection(version=version, rows=(row,))
    database = FakeDatabase(connection, box)
    source = EvidenceBlobStore(tmp_path / "source")
    source.write_body(request_body, len(request_body), request_hash)
    source.write_body(response_body, len(response_body), response_hash)
    store = FindingTrafficStore(database)
    original = {"id": 7, "name": "BOLA", "severity": "high"}

    staged = await store.stage_findings_export(
        [original],
        source,
        str(tmp_path / "staged"),
    )

    assert staged[0].name == "BOLA"
    assert staged[0].traffic_count == 1
    assert staged[0].evidence_version == 6
    assert staged[0].report_evidence_version == 5
    assert staged[0].report == version["report"]
    assert staged[0].traffic_bindings[0].snapshot.req_head.startswith("POST /orders/7")
    assert original == {"id": 7, "name": "BOLA", "severity": "high"}
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    staged_store = EvidenceBlobStore(tmp_path / "staged")
    assert staged_store.body_path(request_hash).read_bytes() == request_body
    assert staged_store.body_path(response_hash).read_bytes() == response_body


@pytest.mark.asyncio
async def test_export_findings_zip_contains_frozen_report_and_verified_raw_bodies(tmp_path):
    import hashlib
    import io
    import zipfile
    from artex.evidence.store import EvidenceBlobStore

    request_body = b'GET /orders/7 HTTP/1.1\\r\\n'
    response_body = b'HTTP/1.1 200 OK\\r\\n{"owner_id":99}'
    request_hash = hashlib.sha256(request_body).hexdigest()
    response_hash = hashlib.sha256(response_body).hexdigest()
    box = SecretBox(b"z" * 32)
    row = _row(box)
    row["req_hash"] = request_hash
    row["resp_hash"] = response_hash
    row["req_len"] = len(request_body)
    row["resp_len"] = len(response_body)
    connection = FakeConnection(
        version={
            "evidence_version": 10,
            "report_evidence_version": 10,
            "report": "## Overview\\n\\nThe bound response disclosed another account's record.",
        },
        rows=(row,),
    )
    source = EvidenceBlobStore(tmp_path / "source")
    source.write_body(request_body, len(request_body), request_hash)
    source.write_body(response_body, len(response_body), response_hash)

    from types import SimpleNamespace

    finding = SimpleNamespace(
        id=7,
        name="BOLA",
        severity="high",
        vulnclass="cwe-639",
        summary="A user can access another user's order.",
        status="confirmed",
        report_state="submitted",
        task_description="Order isolation test",
        created_at=datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
        evidence="Reproduced with separate sessions.",
        poe_level=3,
        verification_status="verified",
        verification_note="Reproduced twice.",
        confidence_rationale="The victim order was returned to the attacker.",
        counterevidence="A control request was denied.",
    )
    raw = await FindingTrafficStore(FakeDatabase(connection, box)).export_findings_zip(
        [finding],
        source,
        str(tmp_path / "export"),
        datetime(2026, 12, 26, 13, 0, tzinfo=timezone.utc),
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = set(archive.namelist())
        assert "high_BOLA_7.md" in names
        assert "evidence/7/81/request.bin" in names
        assert "evidence/7/81/response.bin" in names
        assert archive.read("evidence/7/81/request.bin") == request_body
        assert archive.read("evidence/7/81/response.bin") == response_body
        assert archive.testzip() is None
        markdown = archive.read("high_BOLA_7.md").decode("utf-8")
        assert "The bound response disclosed another account's record." in markdown
        assert "Authorization: Bearer token" not in markdown
        request_http = archive.read("evidence/7/81/request.http")
        assert b"Authorization: Bearer token" in request_http
