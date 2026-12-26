from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from artex.domain.findings import VERIFICATION_NOT_ASSESSED, VERIFICATION_VERIFIED
from artex.domain.verification import VerificationAssessment
from artex.persistence.findings import FindingStore
from artex.persistence.report_verification import (
    FindingReportVerificationResult,
    ReportEvidenceChanged,
    update_finding_report_with_verification,
)


class ReportConnection:
    def __init__(self, *, owner_task=9, node_id=700, versions=(12,)):
        self.owner_task = owner_task
        self.node_id = node_id
        self.versions = list(versions)
        self.calls = []
        self.updates = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "UPDATE findings" in query and "SET report=$2" in query:
            self.updates.append(args)
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT id,task_id FROM findings WHERE node_id=$1" in query:
            if self.owner_task is None:
                return None
            return {"id": 77, "task_id": self.owner_task}
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return {"task_id": self.owner_task}
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            version = self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]
            return {"evidence_version": version}
        if "SELECT task_id,node_id" in query and "FOR UPDATE" in query:
            return {"task_id": self.owner_task, "node_id": self.node_id}
        raise AssertionError(f"unexpected fetchrow: {query}")


class ReportDatabase:
    def __init__(self, connection=None):
        self.connection = connection or ReportConnection()
        self.committed = 0
        self.rolled_back = 0

    @asynccontextmanager
    async def acquire(self):
        yield self.connection

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back += 1
            raise
        else:
            self.committed += 1


@pytest.mark.asyncio
async def test_report_write_saves_report_and_verified_poe_on_exact_evidence_version(monkeypatch):
    import artex.persistence.report_verification as module

    calls = []

    async def assessment(database, finding_id, poe, quotes, blob_store):
        calls.append((finding_id, poe, tuple(quotes)))
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=12,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase()
    store = FindingStore(database)

    result = await store.update_report_with_verification(
        9,
        700,
        "## Finding report\n\nThe API returned another account's invoice.",
        3,
        ("owner_id: 99",),
        object(),
    )

    assert result == FindingReportVerificationResult(
        saved=True,
        finding_id=77,
        node_id=700,
        evidence_version=12,
        verification_status=VERIFICATION_VERIFIED,
        verification_note="",
        attempts=1,
        stale=False,
    )
    assert calls == [(77, 3, ("owner_id: 99",))]
    assert database.committed == 1
    assert database.rolled_back == 0
    assert database.connection.updates == [(
        77,
        "## Finding report\n\nThe API returned another account's invoice.",
        12,
        3,
        VERIFICATION_VERIFIED,
        "",
    )]


@pytest.mark.asyncio
async def test_report_write_reassesses_after_evidence_version_race(monkeypatch):
    import artex.persistence.report_verification as module

    versions = iter((11, 12))
    assessed = []

    async def assessment(database, finding_id, poe, quotes, blob_store):
        version = next(versions)
        assessed.append(version)
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=version,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase(
        ReportConnection(versions=(12, 12))
    )

    result = await update_finding_report_with_verification(
        database,
        9,
        700,
        "Evidence report",
        3,
        ("owner_id: 99",),
        object(),
    )

    assert result.saved
    assert result.attempts == 2
    assert result.evidence_version == 12
    assert assessed == [11, 12]
    assert database.rolled_back == 1
    assert database.committed == 1
    assert len(database.connection.updates) == 1


@pytest.mark.asyncio
async def test_report_write_refuses_to_save_after_repeated_evidence_races(monkeypatch):
    import artex.persistence.report_verification as module

    versions = iter((11, 12, 13))

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=next(versions),
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase(
        ReportConnection(versions=(14, 15, 16))
    )

    result = await update_finding_report_with_verification(
        database,
        9,
        700,
        "Potentially stale report",
        3,
        ("owner_id: 99",),
        object(),
        max_attempts=3,
    )

    assert result.saved is False
    assert result.stale is True
    assert result.verification_status == VERIFICATION_NOT_ASSESSED or result.verification_status == "unverified"
    assert result.attempts == 3
    assert database.rolled_back == 3
    assert database.committed == 0
    assert database.connection.updates == []


@pytest.mark.asyncio
async def test_report_write_fails_closed_for_wrong_task_and_does_not_assess(monkeypatch):
    import artex.persistence.report_verification as module

    async def should_not_assess(*_args):
        raise AssertionError("assessment must not run for another task")

    monkeypatch.setattr(module, "assess_finding_verification", should_not_assess)
    database = ReportDatabase(ReportConnection(owner_task=10))

    with pytest.raises(Exception, match="not writable by task"):
        await update_finding_report_with_verification(
            database,
            9,
            700,
            "Evidence report",
            3,
            (),
            object(),
        )

    assert database.connection.updates == []
    assert database.committed == 0


@pytest.mark.asyncio
async def test_report_write_refuses_unsupported_absolute_claim_before_db_write(monkeypatch):
    import artex.persistence.report_verification as module

    async def should_not_assess(*_args):
        raise AssertionError("claim scan must run before evidence assessment")

    monkeypatch.setattr(module, "assess_finding_verification", should_not_assess)
    database = ReportDatabase()

    with pytest.raises(ValueError, match="100% secure"):
        await update_finding_report_with_verification(
            database,
            9,
            700,
            "This target is 100% secure.",
            0,
            (),
            object(),
        )

    assert database.connection.calls == []
    assert database.connection.updates == []


@pytest.mark.asyncio
async def test_report_write_persists_not_assessed_when_capture_version_is_unavailable(monkeypatch):
    import artex.persistence.report_verification as module

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_NOT_ASSESSED,
            "capture store unavailable",
            evidence_version=0,
            has_version=False,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase(ReportConnection(versions=(14,)))

    result = await update_finding_report_with_verification(
        database,
        9,
        700,
        "Evidence report",
        1,
        (),
        object(),
    )

    assert result.saved
    assert result.evidence_version == 14
    assert result.verification_status == VERIFICATION_NOT_ASSESSED
    assert "capture store unavailable" in result.verification_note
    assert database.connection.updates[0][2] == 14
