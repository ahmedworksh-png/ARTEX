from __future__ import annotations

from contextlib import asynccontextmanager
import json

import pytest

from artex.domain.findings import (
    VERIFICATION_NOT_ASSESSED,
    VERIFICATION_UNVERIFIED,
    VERIFICATION_VERIFIED,
)
from artex.domain.verification import VerificationAssessment
from artex.persistence.findings import FindingStore
from artex.persistence.report_verification import (
    FindingReportVerificationResult,
    ReportEvidenceChanged,
    clean_room_next,
    update_finding_report_with_verification,
)
from artex.persistence.finding_retests import (
    CLEAN_ROOM_PASSED,
    CLEAN_ROOM_SUPERSEDED,
    CleanRoomRecord,
    CleanRoomRun,
)


class ReportConnection:
    def __init__(
        self,
        *,
        owner_task=9,
        node_id=700,
        versions=(12,),
        severity="high",
        verification_status="unverified",
        clean_room_runs=(),
    ):
        self.owner_task = owner_task
        self.node_id = node_id
        self.severity = severity
        self.verification_status = verification_status
        self.clean_room_runs = tuple(clean_room_runs)
        self.next_conversation_id = 501
        self.next_retest_id = 601
        self.reserved_snapshot = None
        self.versions = list(versions)
        self.calls = []
        self.updates = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "UPDATE findings" in query and "SET report=$2" in query:
            self.updates.append(args)
        if "INSERT INTO conversation_activities" in query:
            self.initial_activity = args
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT id,task_id FROM findings WHERE node_id=$1" in query:
            if self.owner_task is None:
                return None
            return {"id": 77, "task_id": self.owner_task}
        if "SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives WHERE task_id=$1" in query:
            return None
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return {"task_id": self.owner_task}
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            version = self.versions.pop(0) if len(self.versions) > 1 else self.versions[0]
            return {"evidence_version": version}
        if "SELECT task_id,node_id,severity,verification_status,verification_note" in query:
            return {
                "task_id": self.owner_task,
                "node_id": self.node_id,
                "severity": self.severity,
                "verification_status": self.verification_status,
                "verification_note": "previous verification note",
            }
        if "SELECT title FROM findings" in query or "SELECT COALESCE(NULLIF(name" in query:
            return {"title": "Sensitive object access"}
        if "INSERT INTO conversations" in query:
            return {"id": self.next_conversation_id}
        if "INSERT INTO finding_retests" in query:
            self.reserved_snapshot = json.loads(args[3])
            return {"id": self.next_retest_id}
        if "SELECT task_id,node_id" in query and "FOR UPDATE" in query:
            return {"task_id": self.owner_task, "node_id": self.node_id}
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "snapshot->'clean_room' AS clean_room" in query:
            return list(self.clean_room_runs)
        raise AssertionError(f"unexpected fetch: {query}")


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


def _clean_run(run_id, status, evidence_version, outcome=""):
    return CleanRoomRun(
        retest_id=run_id,
        status=status,
        record=CleanRoomRecord(
            evidence_version=evidence_version,
            poe_level=3,
            quotes=("owner_id: 99",),
            outcome=outcome,
        ),
    )


def test_clean_room_next_obeys_active_passed_and_retry_limits():
    decision, note = clean_room_next((), 12)
    assert decision == "start" and note == ""

    decision, note = clean_room_next(
        (_clean_run(1, "running", 12),),
        12,
    )
    assert decision == "refused" and "has not ended" in note

    decision, note = clean_room_next(
        (_clean_run(1, "completed", 12, CLEAN_ROOM_PASSED),),
        12,
    )
    assert decision == "confirmed" and "confirmed by clean-room" in note

    decision, _ = clean_room_next(
        (
            _clean_run(1, "completed", 12, "could not reproduce"),
            _clean_run(2, "completed", 12, "could not reproduce again"),
        ),
        12,
    )
    assert decision == "refused"

    decision, _ = clean_room_next(
        tuple(_clean_run(i, "completed", 11, "older version") for i in range(1, 5)),
        12,
    )
    assert decision == "start"

    decision, _ = clean_room_next(
        tuple(_clean_run(i, "completed", 10, "older version") for i in range(1, 6)),
        12,
    )
    assert decision == "refused"


@pytest.mark.asyncio
async def test_high_critical_verified_report_is_held_and_clean_room_reserved_atomically(monkeypatch):
    import artex.persistence.report_verification as module

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=12,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase(
        ReportConnection(severity="critical", versions=(12,))
    )

    result = await update_finding_report_with_verification(
        database,
        9,
        700,
        "The API returned the victim invoice.",
        3,
        ("owner_id: 99",),
        object(),
        clean_room_enabled=True,
    )

    assert result.saved and result.held
    assert result.verification_status == "unverified"
    assert result.reserved_retest_id == 601
    assert result.reserved_conversation_id == 501
    assert database.connection.reserved_snapshot == {
        "clean_room": {
            "evidence_version": 12,
            "poe_level": 3,
            "quotes": ["owner_id: 99"],
        }
    }
    assert database.connection.initial_activity[-1] == module.CLEAN_ROOM_MESSAGE
    assert database.connection.updates[0][4] == "unverified"


@pytest.mark.asyncio
async def test_clean_room_is_not_started_when_disabled_low_severity_or_already_verified(monkeypatch):
    import artex.persistence.report_verification as module

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=12,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)

    low = ReportDatabase(ReportConnection(severity="medium", versions=(12,)))
    result = await update_finding_report_with_verification(
        low, 9, 700, "The endpoint exposed an invoice.", 3,
        ("owner_id: 99",), object(), clean_room_enabled=True,
    )
    assert result.verification_status == VERIFICATION_VERIFIED
    assert not result.held
    assert low.connection.reserved_snapshot is None

    disabled = ReportDatabase(ReportConnection(severity="critical", versions=(12,)))
    result = await update_finding_report_with_verification(
        disabled, 9, 700, "The endpoint exposed an invoice.", 3,
        ("owner_id: 99",), object(), clean_room_enabled=False,
    )
    assert result.verification_status == VERIFICATION_VERIFIED
    assert not result.held
    assert disabled.connection.reserved_snapshot is None

    verified = ReportDatabase(
        ReportConnection(
            severity="critical",
            versions=(12,),
            verification_status="verified",
        )
    )
    result = await update_finding_report_with_verification(
        verified, 9, 700, "The endpoint exposed an invoice.", 3,
        ("owner_id: 99",), object(), clean_room_enabled=True,
    )
    assert result.verification_status == VERIFICATION_VERIFIED
    assert result.verification_note == "previous verification note"
    assert not result.held
    assert verified.connection.reserved_snapshot is None


@pytest.mark.asyncio
async def test_clean_room_waits_for_active_run_and_preserves_prior_passed_run(monkeypatch):
    import artex.persistence.report_verification as module

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_VERIFIED,
            "",
            evidence_version=12,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    active = ReportDatabase(
        ReportConnection(
            severity="high",
            versions=(12,),
            clean_room_runs=(
                {
                    "id": 600,
                    "status": "running",
                    "clean_room": {
                        "evidence_version": 12,
                        "poe_level": 3,
                        "quotes": ["owner_id: 99"],
                        "outcome": "",
                    },
                },
            ),
        )
    )
    result = await update_finding_report_with_verification(
        active, 9, 700, "Victim invoice was disclosed.", 3,
        ("owner_id: 99",), object(), clean_room_enabled=True,
    )
    assert result.verification_status == "unverified"
    assert not result.held
    assert "has not ended" in result.verification_note
    assert active.connection.reserved_snapshot is None

    passed = ReportDatabase(
        ReportConnection(
            severity="high",
            versions=(12,),
            clean_room_runs=(
                {
                    "id": 600,
                    "status": "completed",
                    "clean_room": {
                        "evidence_version": 12,
                        "poe_level": 3,
                        "quotes": ["owner_id: 99"],
                        "outcome": CLEAN_ROOM_PASSED,
                    },
                },
            ),
        )
    )
    result = await update_finding_report_with_verification(
        passed, 9, 700, "Victim invoice was disclosed.", 3,
        ("owner_id: 99",), object(), clean_room_enabled=True,
    )
    assert result.verification_status == VERIFICATION_VERIFIED
    assert not result.held
    assert "confirmed by clean-room retest #600" in result.verification_note


@pytest.mark.asyncio
async def test_nonverified_report_supersedes_outstanding_clean_room(monkeypatch):
    import artex.persistence.report_verification as module

    async def assessment(database, finding_id, poe, quotes, blob_store):
        return VerificationAssessment(
            VERIFICATION_UNVERIFIED,
            "quote not found",
            evidence_version=12,
            has_version=True,
        )

    monkeypatch.setattr(module, "assess_finding_verification", assessment)
    database = ReportDatabase(
        ReportConnection(
            severity="critical",
            versions=(12,),
            clean_room_runs=(),
        )
    )
    result = await update_finding_report_with_verification(
        database, 9, 700, "Insufficient evidence.", 2,
        ("owner_id: 99",), object(), clean_room_enabled=True,
    )
    assert result.verification_status == VERIFICATION_UNVERIFIED
    assert any(
        "snapshot=jsonb_set" in query and CLEAN_ROOM_SUPERSEDED in args
        for kind, query, args in database.connection.calls
        if kind == "execute"
    )


@pytest.mark.asyncio
async def test_postgres_report_write_reserves_clean_room_on_exact_proof_version(tmp_path):
    import hashlib
    import json
    import os
    import uuid
    from datetime import datetime, timezone

    from artex.domain.traffic import TrafficRef
    from artex.evidence.snapshot import traffic_snapshot_id
    from artex.evidence.store import EvidenceBlobStore
    from artex.persistence import (
        Database,
        PreparedTrafficEvidence,
        RecordFindingInput,
        TrafficEvidenceSnapshot,
    )
    from artex.agents.clean_room import CleanRoomRun, CleanRoomSessionRegistry
    from artex.tools.contracts import ToolContext, ToolRegistry

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=5)
    await database.init_secrets(
        tmp_path / "report-clean-room-keys",
        environment={"ARTEX_SECRET_KEY": (b"t" * 32).hex()},
    )
    exploration_id = task_id = finding_id = node_id = retest_id = conversation_id = 0
    snapshot_id = ""
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"report-clean-room-{suffix}",
            "save a report and reserve clean-room against this evidence version",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES($1,'report verification integration','verify POE and reserve clean-room',$2)
                RETURNING id
                """,
                f"report-clean-room-task-{suffix}",
                exploration_id,
            ))

        request = (
            f"GET /invoices/7 HTTP/1.1\r\n"
            f"Host: api-{suffix}.example.test\r\n"
        ).encode()
        response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\nowner_id: 99; invoice_id: 7"
        blob_store = EvidenceBlobStore(tmp_path / "report-clean-room-blobs")
        req_hash = blob_store.write_body(request, len(request), hashlib.sha256(request).hexdigest())
        resp_hash = blob_store.write_body(response, len(response), hashlib.sha256(response).hexdigest())
        snapshot = TrafficEvidenceSnapshot(
            id="",
            source_traffic_id=f"report-clean-room-traffic-{suffix}",
            captured_at=1700000000,
            url=f"https://api-{suffix}.example.test/invoices/7",
            method="GET",
            status=200,
            content_type="application/json",
            req_head=request.decode(),
            resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            req_hash=req_hash,
            resp_hash=resp_hash,
            req_len=len(request),
            resp_len=len(response),
            created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        )
        snapshot = TrafficEvidenceSnapshot(
            **{
                field: getattr(snapshot, field)
                for field in snapshot.__dataclass_fields__
                if field != "id"
            },
            id=traffic_snapshot_id(snapshot),
        )
        snapshot_id = snapshot.id
        prepared = PreparedTrafficEvidence(
            TrafficRef(snapshot.source_traffic_id, "proof", "recorded proof"),
            snapshot,
        )
        recorded = await database.exploration(exploration_id).record_finding(
            RecordFindingInput(
                task_id=task_id,
                exploration_id=exploration_id,
                vuln_class="idor",
                name="Cross-account invoice access",
                severity="critical",
                summary=f"The API returned another account's invoice {suffix}.",
                evidence="The response included owner_id 99 for another account.",
                worker="report-verification-integration",
                asset_ids=(),
            ),
            prepared=(prepared,),
        )
        finding_id = recorded.finding_id
        node_id = recorded.node_id
        evidence_version = recorded.traffic.version
        assert evidence_version == 1

        result = await database.finding_store().update_report_with_verification(
            task_id,
            node_id,
            (
                "## Finding\n\n"
                "The API returned another account's invoice."
            ),
            3,
            ("owner_id: 99",),
            blob_store,
            clean_room_enabled=True,
        )

        assert result.saved is True
        assert result.held is True
        assert result.stale is False
        assert result.evidence_version == evidence_version
        assert result.verification_status == "unverified"
        assert result.reserved_retest_id is not None
        assert result.reserved_conversation_id is not None
        retest_id = result.reserved_retest_id
        conversation_id = result.reserved_conversation_id

        retest_store = database.finding_retest_store()
        traffic_store = database.finding_traffic_store()
        bound_traffic = await traffic_store.get(finding_id)
        clean_room = CleanRoomRun.from_bindings(
            bound_traffic.bindings,
            vuln_class="idor",
            summary="The API returned another account's invoice.",
        )
        session_registry = CleanRoomSessionRegistry()
        session_registry.register(conversation_id, clean_room)
        bound_tools = session_registry.bind_retest_tools(
            conversation_id,
            ToolRegistry(),
            retest_store,
            blob_store,
            browser_mcp_name="playwright",
            traffic_store=traffic_store,
        )
        context_tool = bound_tools.get("get_finding_retest_context")
        result_tool = bound_tools.get("record_finding_retest_result")
        assert context_tool is not None and result_tool is not None
        assert "conversation_id" not in context_tool.input_schema().get("properties", {})
        assert "finding_id" not in result_tool.input_schema().get("properties", {})
        context_result = await context_tool.call({}, ToolContext())
        assert context_result.is_error is False
        clean_context = json.loads(context_result.flatten())
        assert clean_context["clean_room"] is True
        assert len(clean_context["exchanges"]) == 1
        assert "response_contains" in clean_context["expected"]

        assert await retest_store.start(retest_id) is True
        saved = await result_tool.call(
            {
                "verdict": "inconclusive",
                "summary": "The request could not be conclusively reproduced.",
                "evidence": "The exchange was reviewed, but an equivalent control could not be completed.",
            },
            ToolContext(),
        )
        assert saved.is_error is False
        await retest_store.finish(retest_id, "completed")
        judgement = await session_registry.finish(
            conversation_id,
            retest_store,
            traffic_enabled=False,
            replay_probe=None,
        )
        assert judgement is not None and not judgement.confirmed
        assert session_registry.get(conversation_id) is None

        async with database.acquire() as connection:
            finding = await connection.fetchrow(
                """
                SELECT report,report_evidence_version,evidence_version,poe_level,
                       verification_status,verification_note
                FROM findings WHERE id=$1
                """,
                finding_id,
            )
            retest = await connection.fetchrow(
                """
                SELECT id,finding_id,conversation_id,status,notes,snapshot
                FROM finding_retests WHERE id=$1
                """,
                retest_id,
            )
            activity = await connection.fetchrow(
                """
                SELECT worker,kind,summary,detail
                FROM conversation_activities
                WHERE conversation_id=$1
                ORDER BY id LIMIT 1
                """,
                conversation_id,
            )
        report_snapshot = retest["snapshot"]
        if isinstance(report_snapshot, str):
            report_snapshot = json.loads(report_snapshot)
        assert finding["report_evidence_version"] == evidence_version
        assert finding["evidence_version"] == evidence_version
        assert finding["poe_level"] == 3
        assert finding["verification_status"] == "unverified"
        assert "clean-room retest" in finding["verification_note"]
        assert "did not confirm the finding" in finding["verification_note"]
        assert finding["verification_status"] == "unverified"
        assert retest["finding_id"] == finding_id
        assert retest["conversation_id"] == conversation_id
        assert retest["status"] == "completed"
        assert report_snapshot["clean_room"]["evidence_version"] == evidence_version
        assert report_snapshot["clean_room"]["poe_level"] == 3
        assert report_snapshot["clean_room"]["quotes"] == ["owner_id: 99"]
        assert report_snapshot["clean_room"]["outcome"].startswith("inconclusive:")
        assert activity["worker"] == "retester"
        assert "clean-room" in activity["detail"].lower()
    finally:
        async with database.acquire() as connection:
            if conversation_id:
                await connection.execute(
                    "DELETE FROM conversation_activities WHERE conversation_id=$1",
                    conversation_id,
                )
            if retest_id:
                await connection.execute(
                    "DELETE FROM finding_retests WHERE id=$1",
                    retest_id,
                )
            if conversation_id:
                await connection.execute(
                    "DELETE FROM conversations WHERE id=$1",
                    conversation_id,
                )
            if finding_id:
                await connection.execute(
                    "DELETE FROM finding_traffic_bindings WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM notification_events WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM findings WHERE id=$1",
                    finding_id,
                )
            if snapshot_id:
                await connection.execute(
                    "DELETE FROM traffic_evidence_snapshots WHERE id=$1",
                    snapshot_id,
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
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
