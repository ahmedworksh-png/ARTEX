from __future__ import annotations

from datetime import datetime, timezone

import pytest

from artex.persistence.traffic_locks import (
    EvidenceVersionConflict,
    FindingNotFoundError,
    TaskArchiveStateError,
    bump_finding_evidence_version_tx,
    lock_finding_evidence_tx,
    lock_task_evidence_tx,
)


class FakeConnection:
    def __init__(self):
        self.calls = []
        self.task = {"deleted_at": None}
        self.archive = None
        self.finding = {"task_id": 9}
        self.version = {"evidence_version": 4}
        self.update_result = "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT deleted_at" in query:
            return self.task
        if "SELECT state FROM task_archives" in query:
            return self.archive
        if "SELECT task_id FROM findings" in query:
            return self.finding
        if "SELECT evidence_version" in query:
            return self.version
        raise AssertionError(f"unexpected query: {query}")

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return self.update_result


@pytest.mark.asyncio
async def test_lock_task_evidence_skips_standalone_and_locks_live_task():
    c = FakeConnection()
    await lock_task_evidence_tx(c, None)
    await lock_task_evidence_tx(c, 0)
    assert c.calls == []

    await lock_task_evidence_tx(c, 9)
    assert len(c.calls) == 2
    assert "SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE" in c.calls[0][1]
    assert c.calls[0][2] == (9,)
    assert "SELECT state FROM task_archives WHERE task_id=$1" in c.calls[1][1]


@pytest.mark.asyncio
async def test_lock_task_evidence_allows_only_failed_archive_to_be_retried():
    c = FakeConnection()
    c.archive = {"state": "archive_failed"}
    await lock_task_evidence_tx(c, 9)

    for state in (
        "archive_queued", "archiving", "ready", "restore_queued",
        "restoring", "restore_failed", "delete_queued", "deleting", "delete_failed",
        "unknown",
    ):
        c.archive = {"state": state}
        with pytest.raises(TaskArchiveStateError):
            await lock_task_evidence_tx(c, 9)


@pytest.mark.asyncio
async def test_lock_task_evidence_rejects_deleted_or_missing_tasks():
    c = FakeConnection()
    c.task = {"deleted_at": datetime(2026, 12, 26, tzinfo=timezone.utc)}
    with pytest.raises(TaskArchiveStateError):
        await lock_task_evidence_tx(c, 9)

    c.task = None
    with pytest.raises(LookupError, match="task 9 does not exist"):
        await lock_task_evidence_tx(c, 9)


@pytest.mark.asyncio
async def test_lock_finding_checks_task_lock_before_finding_row_and_version():
    c = FakeConnection()
    current = await lock_finding_evidence_tx(c, 21, expected_version=4)
    assert current == 4
    assert len(c.calls) == 4
    assert "SELECT task_id FROM findings WHERE id=$1" in c.calls[0][1]
    assert "SELECT deleted_at FROM tasks" in c.calls[1][1]
    assert "SELECT state FROM task_archives" in c.calls[2][1]
    assert "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in c.calls[3][1]


@pytest.mark.asyncio
async def test_lock_finding_rejects_stale_version_without_mutation():
    c = FakeConnection()
    with pytest.raises(EvidenceVersionConflict, match="expected 3, current 4"):
        await lock_finding_evidence_tx(c, 21, expected_version=3)

    assert not any(call[0] == "execute" for call in c.calls)


@pytest.mark.asyncio
async def test_lock_finding_rejects_missing_finding_before_or_after_lock():
    c = FakeConnection()
    c.finding = None
    with pytest.raises(FindingNotFoundError):
        await lock_finding_evidence_tx(c, 21)
    assert len(c.calls) == 1

    c = FakeConnection()
    c.version = None
    with pytest.raises(FindingNotFoundError):
        await lock_finding_evidence_tx(c, 21)


@pytest.mark.asyncio
async def test_bump_finding_evidence_version_requires_existing_row():
    c = FakeConnection()
    await bump_finding_evidence_version_tx(c, 21)
    assert c.calls[0][0] == "execute"
    assert "evidence_version=evidence_version+1" in c.calls[0][1]
    assert c.calls[0][2] == (21,)

    c = FakeConnection()
    c.update_result = "UPDATE 0"
    with pytest.raises(FindingNotFoundError):
        await bump_finding_evidence_version_tx(c, 21)
