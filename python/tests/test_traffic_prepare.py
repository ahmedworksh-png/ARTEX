from __future__ import annotations

from dataclasses import replace
import hashlib
import io
from datetime import datetime, timezone

import pytest

from artex.domain.traffic import TrafficRef
from artex.evidence.snapshot import traffic_snapshot_id
from artex.evidence.store import EvidenceBlobStore
from artex.persistence.traffic_evidence import PreparedTrafficEvidence
from artex.persistence.traffic_prepare import (
    TrafficEvidenceExchange,
    TrafficEvidencePreparer,
    TrafficPreparationError,
)


def _exchange(
    traffic_id="exchange-1",
    request=b"GET /orders/7 HTTP/1.1\r\nAuthorization: Bearer secret\r\n",
    response=b'{"order_id":7,"owner_id":99}',
):
    return TrafficEvidenceExchange(
        id=traffic_id,
        captured_at=1700000000,
        url="https://api.example.test/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\nAuthorization: Bearer secret\r\n",
        resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
        request_body=io.BytesIO(request),
        response_body=io.BytesIO(response),
        req_hash=hashlib.sha256(request).hexdigest(),
        resp_hash=hashlib.sha256(response).hexdigest(),
        req_len=len(request),
        resp_len=len(response),
    )


class FakeCaptureStore:
    def __init__(self, exchanges=()):
        self.exchanges = {item.id: item for item in exchanges}
        self.owned: dict[tuple[int, str], bool] = {}
        self.info: dict[str, dict] = {}
        self.rewrite: dict[str, tuple[bool, list[int]]] = {}
        self.calls = []

    async def exchange_exists_for_task(self, task_id, traffic_id):
        self.calls.append(("owned", task_id, traffic_id))
        return self.owned.get((task_id, traffic_id), False)

    async def exchange_info(self, traffic_id):
        self.calls.append(("info", traffic_id))
        return self.info.get(traffic_id)

    async def read_evidence(self, traffic_ids):
        self.calls.append(("read", tuple(traffic_ids)))
        return [self.exchanges[traffic_id] for traffic_id in traffic_ids if traffic_id in self.exchanges]

    async def rewrite_info(self, traffic_id):
        self.calls.append(("rewrite", traffic_id))
        return self.rewrite.get(traffic_id, (False, []))


@pytest.mark.asyncio
async def test_prepare_verifies_task_ownership_hashes_and_go_snapshot_identity(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    capture.owned[(7, "exchange-1")] = True
    capture.rewrite["exchange-1"] = (True, [9, 3, 9, -1])
    store = EvidenceBlobStore(tmp_path / "evidence")
    preparer = TrafficEvidencePreparer(capture, store)

    prepared = await preparer.prepare(
        7,
        (TrafficRef(" exchange-1 ", "proof", "source"),),
    )

    assert len(prepared) == 1
    item = prepared[0]
    assert isinstance(item, PreparedTrafficEvidence)
    assert item.ref == TrafficRef("exchange-1", "proof", "source")
    snapshot = item.snapshot
    assert snapshot.id == traffic_snapshot_id(snapshot)
    assert snapshot.source_traffic_id == "exchange-1"
    assert snapshot.created_at.year == 1
    assert snapshot.rewritten is True
    assert snapshot.rewrite_rule_ids == (-1, 3, 9)
    assert store.body_path(snapshot.req_hash).read_bytes() == (
        b"GET /orders/7 HTTP/1.1\r\nAuthorization: Bearer secret\r\n"
    )
    assert store.body_path(snapshot.resp_hash).read_bytes() == (
        b'{"order_id":7,"owner_id":99}'
    )
    assert capture.calls == [
        ("owned", 7, "exchange-1"),
        ("read", ("exchange-1",)),
        ("rewrite", "exchange-1"),
    ]


@pytest.mark.asyncio
async def test_prepare_normalizes_and_deduplicates_refs_before_capture_read(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    capture.owned[(7, "exchange-1")] = True
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path))

    prepared = await preparer.prepare(
        7,
        (
            TrafficRef("exchange-1", "supporting", "first"),
            TrafficRef(" exchange-1 ", "proof", "duplicate"),
        ),
    )

    assert len(prepared) == 1
    assert prepared[0].ref == TrafficRef("exchange-1", "supporting", "first")
    assert ("read", ("exchange-1",)) in capture.calls


@pytest.mark.asyncio
async def test_prepare_rejects_cross_task_and_missing_exchange_ownership(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path))

    with pytest.raises(TrafficPreparationError, match="does not belong to this task"):
        await preparer.prepare(7, (TrafficRef("exchange-1"),))

    assert not any(call[0] == "read" for call in capture.calls)


@pytest.mark.asyncio
async def test_prepare_allows_only_complete_unowned_exchanges_when_authorized(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    capture.info["exchange-1"] = {"task_id": None, "incomplete": 0}
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path))

    prepared = await preparer.prepare(
        0,
        (TrafficRef("exchange-1"),),
        allow_unowned=True,
    )
    assert len(prepared) == 1

    capture = FakeCaptureStore((exchange,))
    capture.info["exchange-1"] = {"task_id": 99, "incomplete": 0}
    with pytest.raises(TrafficPreparationError, match="does not belong"):
        await TrafficEvidencePreparer(
            capture, EvidenceBlobStore(tmp_path / "other")
        ).prepare(0, (TrafficRef("exchange-1"),), allow_unowned=True)

    capture = FakeCaptureStore((exchange,))
    capture.info["exchange-1"] = {"task_id": None, "incomplete": 1}
    with pytest.raises(TrafficPreparationError, match="does not belong"):
        await TrafficEvidencePreparer(
            capture, EvidenceBlobStore(tmp_path / "incomplete")
        ).prepare(0, (TrafficRef("exchange-1"),), allow_unowned=True)


@pytest.mark.asyncio
async def test_prepare_rejects_missing_capture_and_invalid_body_integrity(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore(())
    capture.owned[(7, "exchange-1")] = True
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path / "missing"))
    with pytest.raises(TrafficPreparationError, match="no longer exists"):
        await preparer.prepare(7, (TrafficRef("exchange-1"),))

    bad = replace(_exchange(), req_hash="0" * 64)
    capture = FakeCaptureStore((bad,))
    capture.owned[(7, "exchange-1")] = True
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path / "bad"))
    with pytest.raises(TrafficPreparationError, match="original traffic body hash mismatch"):
        await preparer.prepare(7, (TrafficRef("exchange-1"),))


@pytest.mark.asyncio
async def test_prepare_empty_refs_need_no_capture_backend_and_invalid_roles_fail(tmp_path):
    preparer = TrafficEvidencePreparer(None, EvidenceBlobStore(tmp_path))
    assert await preparer.prepare(7, ()) == ()

    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    capture.owned[(7, "exchange-1")] = True
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path / "bad-role"))
    with pytest.raises(ValueError, match="invalid traffic role"):
        await preparer.prepare(7, (TrafficRef("exchange-1", "Proof"),))


@pytest.mark.asyncio
async def test_prepare_requires_rewrite_provenance_and_valid_rule_ids(tmp_path):
    exchange = _exchange()
    capture = FakeCaptureStore((exchange,))
    capture.owned[(7, "exchange-1")] = True
    capture.rewrite["exchange-1"] = (True, [1, True])
    preparer = TrafficEvidencePreparer(capture, EvidenceBlobStore(tmp_path))
    with pytest.raises(TrafficPreparationError, match="invalid rewrite rule IDs"):
        await preparer.prepare(7, (TrafficRef("exchange-1"),))
