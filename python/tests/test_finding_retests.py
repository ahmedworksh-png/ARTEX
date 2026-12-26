from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.persistence.finding_retests import (
    ActiveFindingRetest,
    FindingRetestStore,
    RetestNegativeControlRequired,
    RetestNotRunning,
)
from artex.persistence.database import Database
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY


class RetestConnection:
    def __init__(self):
        self.calls = []
        self.finding_id = 7
        self.task_id = 9
        self.evidence_version = 2
        self.active = None
        self.next_retest_id = 91
        self.next_conversation_id = 51
        self.finding_status = "confirmed"
        self.verdict = ""
        self.summary = ""
        self.evidence = ""
        self.retest_status = "pending"
        self.fail_finding = False
        self.notifications = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO conversation_activities" in query:
            self.initial_activity = args
        elif "UPDATE finding_retests" in query and "SET status='running'" in query:
            if self.retest_status == "pending":
                self.retest_status = "running"
                return "UPDATE 1"
            return "UPDATE 0"
        elif "UPDATE finding_retests" in query and "SET verdict=$2" in query:
            self.verdict, self.summary, self.evidence = args[1:]
            return "UPDATE 1" if self.retest_status == "running" else "UPDATE 0"
        elif "UPDATE findings SET status=$2" in query:
            self.finding_status = args[1]
        elif "INSERT INTO notification_events" in query:
            self.notifications.append(args)
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return None if self.fail_finding else {"task_id": self.task_id}
        if "SELECT deleted_at FROM tasks" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives" in query:
            return None
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            return {"evidence_version": self.evidence_version}
        if "COALESCE(NULLIF(f.name" in query:
            return {
                "title": "Cross-account invoice access",
                "snapshot": {"finding": {"id": self.finding_id}, "assets": [], "constraints": []},
            }
        if "FROM finding_retests" in query and "status IN ('pending','running')" in query:
            return self.active
        if "INSERT INTO conversations" in query:
            return {
                "id": self.next_conversation_id,
                "agent_key": "retester",
                "title": "Retest #7 · Cross-account invoice access",
                "target_gate": False,
                "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
            }
        if "INSERT INTO finding_retests" in query:
            return {
                "id": self.next_retest_id,
                "finding_id": self.finding_id,
                "conversation_id": self.next_conversation_id,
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
        if "FROM finding_retests" in query and "WHERE conversation_id=$1" in query:
            return {
                "id": 91,
                "finding_id": self.finding_id,
                "conversation_id": args[0],
                "status": self.retest_status,
                "verdict": self.verdict,
                "notes": "retest notes",
                "summary": self.summary,
                "evidence": self.evidence,
                "error": "",
                "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                "started_at": None,
                "finished_at": None,
                "snapshot": {"finding": {"id": self.finding_id}},
            }
        if "UPDATE finding_retests" in query and "RETURNING status,verdict,summary,finding_id" in query:
            requested = args[1]
            final = requested
            if requested == "completed" and not self.verdict:
                final = "failed"
            self.retest_status = final
            return {
                "status": final,
                "verdict": self.verdict,
                "summary": self.summary,
                "finding_id": self.finding_id,
            }
        if "SELECT vulnclass,COALESCE(name,'') AS name,severity,summary" in query:
            return {
                "vulnclass": "idor",
                "name": "Cross-account invoice access",
                "severity": "high",
                "summary": "The API returned another account's invoice.",
                "task_id": self.task_id,
                "asset_ids": [],
                "status": self.finding_status,
                "node_id": 700,
            }
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            return {"task_id": self.task_id}
        if "SELECT category_id FROM tasks" in query:
            return {"category_id": None}
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM finding_retests" in query and "status IN ('pending','running')" in query:
            return [
                {
                    "id": 91,
                    "finding_id": 7,
                    "conversation_id": 51,
                    "status": "running",
                }
            ]
        if "FROM finding_retests" in query and "WHERE finding_id=$1" in query:
            return [
                {
                    "id": 91,
                    "finding_id": 7,
                    "conversation_id": 51,
                    "status": "completed",
                    "verdict": "fixed",
                    "notes": "notes",
                    "summary": "summary",
                    "evidence": "evidence",
                    "error": "",
                    "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                    "started_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                    "finished_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                }
            ]
        if "SELECT id" in query and "FROM rsi_lesson" in query:
            return []
        if "SELECT g.id" in query and "FOR UPDATE" in query:
            return []
        if "FROM task_constraints" in query:
            return [{"constraint_data": {"kind": "allow", "value": "api.example.test"}}]
        if "FROM task_scope" in query:
            return []
        if "LEFT JOIN LATERAL" in query:
            return []
        return []


class RetestDatabase:
    def __init__(self, connection=None):
        self.connection = connection or RetestConnection()
        self.secret_box = None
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

    def decoy_traffic_checker(self):
        return None


@pytest.mark.asyncio
async def test_create_retest_snapshots_finding_creates_conversation_and_deduplicates_active():
    database = RetestDatabase()
    store = FindingRetestStore(database)

    result = await store.create(7, "  Verify with a second account  ")

    assert result.created is True
    assert result.retest.id == 91
    assert result.retest.finding_id == 7
    assert result.retest.status == "pending"
    assert result.retest.notes == "Verify with a second account"
    assert result.retest.initial_message() == (
        "Please retest vulnerability #7. First call get_finding_retest_context to read "
        "the original evidence and constraints associated with this conversation, then "
        "perform targeted verification, and finally call record_finding_retest_result "
        "to save the conclusion.\n\nAdditional notes for this retest:\n"
        "Verify with a second account"
    )
    assert result.conversation is not None
    assert result.conversation.id == 51
    assert result.conversation.agent_key == "retester"
    assert database.committed
    assert database.connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    assert database.connection.initial_activity[1:] == (
        "retester",
        "Please retest vulnerability #7",
        "Please retest vulnerability #7. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.\n\nAdditional notes for this retest:\nVerify with a second account",
    )

    connection = RetestConnection()
    connection.active = {
        "id": 92,
        "finding_id": 7,
        "conversation_id": 52,
        "status": "running",
        "verdict": "",
        "notes": "",
        "summary": "",
        "evidence": "",
        "error": "",
        "created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
        "started_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
        "finished_at": None,
    }
    duplicate = await FindingRetestStore(RetestDatabase(connection)).create(7, "second click")
    assert duplicate.created is False
    assert duplicate.retest.id == 92
    assert duplicate.conversation is None
    assert not any("INSERT INTO conversations" in q for _, q, _ in connection.calls)


@pytest.mark.asyncio
async def test_start_retest_and_record_result_require_negative_control_and_allow_exact_retry():
    database = RetestDatabase()
    store = FindingRetestStore(database)

    assert await store.start(91) is True
    assert database.connection.retest_status == "running"
    assert await store.start(91) is False

    with pytest.raises(RetestNegativeControlRequired):
        await store.record_result(51, "fixed", "Fixed", "The second account was denied.")

    await store.record_result(
        51,
        "fixed",
        "The second account was denied.",
        "After the permission change, the victim invoice was not returned.",
        "GET /invoices/other as the test account returned 403.",
    )
    first_result = (database.connection.verdict, database.connection.summary, database.connection.evidence)
    await store.record_result(
        51,
        "fixed",
        "The second account was denied.",
        "After the permission change, the victim invoice was not returned.",
        "GET /invoices/other as the test account returned 403.",
    )
    assert (
        database.connection.verdict,
        database.connection.summary,
        database.connection.evidence,
    ) == first_result
    assert "### Equivalent negative control" in database.connection.evidence


@pytest.mark.asyncio
async def test_record_result_rejects_invalid_verdict_empty_fields_and_oversized_control():
    store = FindingRetestStore(RetestDatabase())

    with pytest.raises(ValueError, match="verdict must be"):
        await store.record_result(51, "PASS", "summary", "evidence", "control")
    with pytest.raises(ValueError, match="summary and evidence"):
        await store.record_result(51, "inconclusive", " ", " ")
    with pytest.raises(ValueError, match="exceeds maximum length"):
        await store.record_result(
            51,
            "fixed",
            "summary",
            "evidence",
            "x" * 4001,
        )


@pytest.mark.asyncio
async def test_record_result_fails_when_retest_is_not_running():
    connection = RetestConnection()
    connection.retest_status = "pending"
    with pytest.raises(RetestNotRunning):
        await FindingRetestStore(RetestDatabase(connection)).record_result(
            51,
            "inconclusive",
            "The environment was unavailable.",
            "The test could not be run.",
        )


@pytest.mark.asyncio
async def test_finish_without_verdict_seals_failed_and_fixed_completion_notifies_and_syncs(monkeypatch):
    connection = RetestConnection()
    connection.retest_status = "running"
    database = RetestDatabase(connection)
    store = FindingRetestStore(database)

    await store.finish(91, "completed")
    assert connection.retest_status == "failed"
    assert connection.finding_status == "confirmed"
    assert not connection.notifications

    connection = RetestConnection()
    connection.retest_status = "running"
    connection.verdict = "fixed"
    connection.summary = "The second account is denied."
    connection.evidence = "A 403 was observed."
    database = RetestDatabase(connection)
    seen = []

    async def sync_lessons(connection_arg, finding_ids):
        seen.append((connection_arg, tuple(finding_ids)))
        return 1

    import artex.persistence.lessons as lesson_module
    monkeypatch.setattr(lesson_module, "sync_lessons_for_findings_tx", sync_lessons)

    await FindingRetestStore(database).finish(91, "completed")

    assert database.committed
    assert connection.retest_status == "completed"
    assert connection.finding_status == "fixed"
    assert seen == [(connection, (7,))]
    assert connection.notifications
    assert any(
        "verification_note" in query
        for _, query, _ in connection.calls
    )


@pytest.mark.asyncio
async def test_finish_rejects_invalid_terminal_state_and_recover_stops_active_retests():
    store = FindingRetestStore(RetestDatabase())
    with pytest.raises(ValueError, match="invalid terminal retest status"):
        await store.finish(91, "running")

    database = RetestDatabase()
    count = await FindingRetestStore(database).recover_interrupted()
    assert count == 1
    assert any(
        kind == "execute" and "SET status='stopped'" in query
        for kind, query, _ in database.connection.calls
    )
    assert any(
        kind == "fetch"
        and "snapshot=jsonb_set" in query
        and "server restarted during the run" in args[0]
        for kind, query, args in database.connection.calls
    )


@pytest.mark.asyncio
async def test_retest_history_active_list_and_pending_failure_are_available():
    database = RetestDatabase()
    store = FindingRetestStore(database)

    history = await store.list_for_finding(7)
    assert len(history) == 1
    assert history[0].id == 91
    assert history[0].status == "completed"
    assert history[0].verdict == "fixed"

    active = await store.list_active()
    assert active == (
        ActiveFindingRetest(91, 7, 51, "running"),
    )

    count = await store.fail_pending_for_conversation(51, "conversation runner failed")
    assert count == 1
    update = next(
        call for call in database.connection.calls
        if call[0] == "execute" and "UPDATE finding_retests" in call[1]
    )
    assert "status='failed'" in update[1]
    assert update[2] == (51, "conversation runner failed")

    assert await store.fail_pending_for_conversation(0, "ignored") == 0


@pytest.mark.asyncio
async def test_retest_context_is_resolved_only_from_conversation_identity():
    database = RetestDatabase()
    context = await FindingRetestStore(database).context_for_conversation(51)

    assert context is not None
    assert context["retest"].finding_id == 7
    assert context["retest"].conversation_id == 51
    assert context["retest"].snapshot == {"finding": {"id": 7}}
    assert context["current_constraints"] == (
        {"kind": "allow", "value": "api.example.test"},
    )
    assert any(
        "WHERE conversation_id=$1" in query
        for _, query, _ in database.connection.calls
    )


@pytest.mark.asyncio
async def test_retest_context_returns_none_for_unrelated_conversation():
    database = RetestDatabase()
    connection = database.connection
    original = connection.fetchrow

    async def no_retest(query, *args):
        if "FROM finding_retests" in query and "WHERE conversation_id=$1" in query:
            connection.calls.append(("fetchrow", query, args))
            return None
        return await original(query, *args)

    connection.fetchrow = no_retest
    assert await FindingRetestStore(database).context_for_conversation(888) is None
    assert not any(
        "FROM task_constraints" in query
        for _, query, _ in connection.calls
    )


@pytest.mark.asyncio
async def test_postgres_retest_lifecycle_updates_finding_notifications_and_rsi_lessons(tmp_path):
    import json
    import os
    import uuid

    from artex.persistence import Database, RecordFindingInput

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=5)
    await database.init_secrets(
        tmp_path / "retest-secret-keys",
        environment={"ARTEX_SECRET_KEY": (b"t" * 32).hex()},
    )
    exploration_id = task_id = intent_id = finding_id = node_id = retest_id = conversation_id = 0
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"retest-{suffix}",
            "retest a finding and record the final verdict",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES($1,'retest integration','verify the fixed verdict',$2)
                RETURNING id
                """,
                f"retest-task-{suffix}",
                exploration_id,
            ))
        exploration = database.exploration(exploration_id)
        intent_id = await exploration.add_node(
            "intent",
            {"summary": "validate invoice access"},
            5,
            "open",
            "planner",
        )
        recorded = await exploration.record_finding(
            RecordFindingInput(
                task_id=task_id,
                exploration_id=exploration_id,
                intent_id=intent_id,
                vuln_class="idor",
                name="Cross-account invoice access",
                severity="high",
                summary=f"The API returned another account's invoice {suffix}.",
                evidence="The victim invoice was returned under a second account.",
                worker="retest-integration",
                asset_ids=(),
            )
        )
        finding_id = recorded.finding_id
        node_id = recorded.node_id

        store = database.finding_retest_store()
        created = await store.create(finding_id, "Repeat with a second account.")
        assert created.created is True
        assert created.conversation is not None
        retest_id = created.retest.id
        conversation_id = created.conversation.id
        assert created.retest.snapshot["finding"]["id"] == finding_id

        duplicate = await store.create(finding_id, "A duplicate click")
        assert duplicate.created is False
        assert duplicate.retest.id == retest_id
        assert duplicate.conversation is None

        assert await store.start(retest_id) is True
        assert await store.start(retest_id) is False
        with pytest.raises(RetestNegativeControlRequired):
            await store.record_result(
                conversation_id,
                "fixed",
                "The second account is denied.",
                "The invoice response is no longer exposed.",
            )
        await store.record_result(
            conversation_id,
            "fixed",
            "The second account is denied.",
            "The invoice response is no longer exposed.",
            "GET /invoices/other as the second account returned HTTP 403.",
        )
        await store.finish(retest_id, "completed")

        retest = await store.for_conversation(conversation_id)
        assert retest is not None
        assert retest.status == "completed"
        assert retest.verdict == "fixed"
        assert "Equivalent negative control" in retest.evidence
        history = await store.list_for_finding(finding_id)
        assert len(history) == 1 and history[0].id == retest_id
        assert await store.list_active() == ()

        async with database.acquire() as connection:
            finding = await connection.fetchrow(
                "SELECT status,verification_note FROM findings WHERE id=$1",
                finding_id,
            )
            node_payload = await connection.fetchval(
                "SELECT payload FROM exploration_nodes WHERE id=$1",
                node_id,
            )
            events = await connection.fetch(
                "SELECT kind,snapshot FROM notification_events WHERE finding_id=$1 ORDER BY id",
                finding_id,
            )
            lesson_evidence = await connection.fetch(
                """
                SELECT l.kind,l.action,l.status
                FROM rsi_lessons l
                JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
                WHERE e.source_kind='finding' AND e.source_id=$1
                  AND e.withdrawn_at IS NULL
                """,
                finding_id,
            )
        if isinstance(node_payload, str):
            node_payload = json.loads(node_payload)
        assert finding["status"] == "fixed"
        assert "retest #" in finding["verification_note"]
        assert node_payload["status"] == "fixed"
        assert any(row["kind"] == "finding_status_changed" for row in events)
        assert any(row["kind"] == "positive" for row in lesson_evidence)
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
                    """
                    WITH deleted AS (
                        DELETE FROM rsi_lesson_evidence
                        WHERE (source_kind='finding' AND source_id=$1)
                           OR (source_kind='retest' AND source_id=$2)
                        RETURNING lesson_id
                    )
                    DELETE FROM rsi_lessons l
                    WHERE l.id IN (SELECT lesson_id FROM deleted)
                      AND NOT EXISTS (
                          SELECT 1 FROM rsi_lesson_evidence e
                          WHERE e.lesson_id=l.id AND e.withdrawn_at IS NULL
                      )
                    """,
                    finding_id,
                    retest_id,
                )
                await connection.execute(
                    "DELETE FROM notification_events WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute("DELETE FROM findings WHERE id=$1", finding_id)
            if node_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    node_id,
                )
                await connection.execute("DELETE FROM exploration_nodes WHERE id=$1", node_id)
            if intent_id:
                await connection.execute("DELETE FROM exploration_nodes WHERE id=$1", intent_id)
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute("DELETE FROM explorations WHERE id=$1", exploration_id)
        await database.close()
