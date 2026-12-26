from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
import time

import pytest

from artex.evidence.store import EvidenceBlobStore
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    FindingTrafficStore,
)


class GCConnection:
    def __init__(self, referenced_hashes):
        self.referenced_hashes = tuple(referenced_hashes)
        self.calls = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "UPDATE traffic_evidence_snapshots" in query:
            return "UPDATE 3"
        if "DELETE FROM traffic_evidence_snapshots" in query:
            return "DELETE 1"
        return "SELECT 1"

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        return [{"hash": value} for value in self.referenced_hashes]


class GCDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.secret_box = None
        self.committed = False

    @asynccontextmanager
    async def transaction(self):
        yield self.connection
        self.committed = True


@pytest.mark.asyncio
async def test_collect_evidence_marks_deletes_then_reaps_old_unreferenced_blobs(tmp_path):
    blob_store = EvidenceBlobStore(tmp_path / "evidence")
    referenced = b"still-live-body"
    orphan = b"old-orphan-body"
    recent = b"recent-orphan-body"
    live_hash = blob_store.write_body(referenced, len(referenced))
    orphan_hash = blob_store.write_body(orphan, len(orphan))
    recent_hash = blob_store.write_body(recent, len(recent))

    old = time.time() - 72 * 3600
    os.utime(blob_store.body_path(orphan_hash), (old, old))
    os.utime(blob_store.body_path(live_hash), (old, old))

    now = datetime.now(timezone.utc)
    connection = GCConnection((live_hash,))
    database = GCDatabase(connection)
    result = await FindingTrafficStore(database).collect_evidence(
        blob_store,
        now=now,
        grace=timedelta(hours=24),
    )

    assert database.committed
    assert result == {
        "snapshots_marked": 3,
        "snapshots_deleted": 1,
        "body_files_deleted": 1,
    }
    assert blob_store.body_path(live_hash).exists()
    assert not blob_store.body_path(orphan_hash).exists()
    assert blob_store.body_path(recent_hash).exists()

    assert connection.calls[0][0] == "execute"
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    assert "UPDATE traffic_evidence_snapshots" in connection.calls[1][1]
    assert "NOT EXISTS" in connection.calls[1][1]
    assert connection.calls[1][2] == (now,)
    assert "DELETE FROM traffic_evidence_snapshots" in connection.calls[2][1]
    assert "NOT EXISTS" in connection.calls[2][1]
    assert connection.calls[3][0] == "fetch"
    assert "UNION" in connection.calls[3][1]


@pytest.mark.asyncio
async def test_collect_evidence_normalizes_naive_clock_and_requires_positive_grace(tmp_path):
    connection = GCConnection(())
    database = GCDatabase(connection)
    store = FindingTrafficStore(database)

    with pytest.raises(ValueError, match="grace period must be positive"):
        await store.collect_evidence(
            EvidenceBlobStore(tmp_path / "evidence"),
            grace=timedelta(0),
        )
    assert not connection.calls

    now = datetime(2026, 12, 26, 12, 0, 0)
    await store.collect_evidence(
        EvidenceBlobStore(tmp_path / "evidence"),
        now=now,
        grace=timedelta(hours=12),
    )
    assert connection.calls[1][2][0].tzinfo == timezone.utc
    assert connection.calls[2][2][0].tzinfo == timezone.utc
