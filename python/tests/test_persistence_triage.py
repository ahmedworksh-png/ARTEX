from __future__ import annotations

from contextlib import asynccontextmanager
import json

import pytest

from artex.persistence.findings import FindingBatchResult, FindingStore
from artex.persistence.triage import (
    FindingTaskOwnershipError,
    NOTIFY_EVENT_FINDING_STATUS_CHANGED,
    set_finding_statuses_with_notify,
)
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY
from artex.persistence.traffic_locks import TaskArchiveStateError


class TriageConnection:
    def __init__(self):
        self.calls = []
        self.findings = {
            7: {
                "task_id": 9,
                "vulnclass": "IDOR",
                "name": "Cross-account object access",
                "severity": "Moderate",
                "summary": "The API returned another user's object.",
                "asset_ids": [12, 13],
                "status": "pending",
                "node_id": 700,
                "evidence_version": 3,
            },
            8: {
                "task_id": 10,
                "vulnclass": "XSS",
                "name": "Stored XSS",
                "severity": "high",
                "summary": "Stored content executes.",
                "asset_ids": [],
                "status": "confirmed",
                "node_id": 800,
                "evidence_version": 1,
            },
            11: {
                "task_id": None,
                "vulnclass": "legacy",
                "name": "",
                "severity": "low",
                "summary": "Legacy finding",
                "asset_ids": None,
                "status": "pending",
                "node_id": None,
                "evidence_version": 0,
            },
        }
        self.updates = []
        self.notification_events = []
        self.reopened = []
        self.fail_notification = False
        self.deleted_tasks = set()
        self.archived_tasks = set()
        self.fail_lesson_scope = False

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "UPDATE findings SET status=$2" in query:
            finding_id, status = args
            self.findings[finding_id]["status"] = status
            self.updates.append((finding_id, status))
            return "UPDATE 1"
        if "UPDATE exploration_nodes" in query and "payload=jsonb_set" in query:
            self.updates.append(("node", args))
            return "UPDATE 1"
        if query == "SAVEPOINT notify_event":
            return "SAVEPOINT"
        if "INSERT INTO notification_events" in query:
            if self.fail_notification:
                raise RuntimeError("notification queue unavailable")
            self.notification_events.append((args[0], args[1], json.loads(args[2])))
            return "INSERT 1"
        if query == "ROLLBACK TO SAVEPOINT notify_event":
            return "ROLLBACK"
        if query == "RELEASE SAVEPOINT notify_event":
            return "RELEASE"
        return "OK"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings WHERE id=$1" in query:
            record = self.findings.get(args[0])
            return {"task_id": record["task_id"]} if record else None
        if "SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE" in query:
            if args[0] in self.deleted_tasks:
                return None
            return {"deleted_at": None}
        if "SELECT state FROM task_archives WHERE task_id=$1" in query:
            return {"state": "archiving"} if args[0] in self.archived_tasks else None
        if "SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE" in query:
            record = self.findings.get(args[0])
            return {"evidence_version": record["evidence_version"]} if record else None
        if "SELECT category_id FROM tasks WHERE id=$1 AND deleted_at IS NULL" in query:
            if self.fail_lesson_scope:
                raise RuntimeError("lesson extraction failed")
            return {"category_id": None}
        if "SELECT vulnclass,COALESCE(name,'') AS name,severity,summary" in query:
            record = self.findings.get(args[0])
            return dict(record) if record else None
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "SELECT g.id" in query and "FOR UPDATE" in query:
            self.reopened.append(args[0])
            return []
        if "FROM task_scope" in query and "approved_by_operator=true" in query:
            return []
        if "LEFT JOIN LATERAL" in query:
            return []
        raise AssertionError(f"unexpected fetch: {query}")


class TriageDatabase:
    def __init__(self, connection=None):
        self.connection = connection or TriageConnection()
        self.committed = False
        self.rolled_back = False
        self.checker_calls = []

    @asynccontextmanager
    async def transaction(self):
        from copy import deepcopy

        findings_before = deepcopy(self.connection.findings)
        update_count = len(self.connection.updates)
        notification_count = len(self.connection.notification_events)
        reopened_count = len(self.connection.reopened)
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            self.connection.findings = findings_before
            del self.connection.updates[update_count:]
            del self.connection.notification_events[notification_count:]
            del self.connection.reopened[reopened_count:]
            raise
        else:
            self.committed = True

    def decoy_traffic_checker(self):
        def checker(task_id, traffic_ids):
            self.checker_calls.append((task_id, tuple(traffic_ids)))
            return {}
        return checker


@pytest.mark.asyncio
async def test_single_status_change_updates_finding_node_and_notification_snapshot():
    database = TriageDatabase()
    store = FindingStore(database)

    result = await store.set_status_with_notify(7, "confirmed")

    assert result == FindingBatchResult(
        id=7,
        previous="pending",
        found=True,
        changed=True,
        notified=True,
    )
    assert database.committed and not database.rolled_back
    connection = database.connection
    assert connection.findings[7]["status"] == "confirmed"
    assert connection.updates == [
        (7, "confirmed"),
        ("node", ("confirmed", 700)),
    ]
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    assert connection.notification_events == [(
        NOTIFY_EVENT_FINDING_STATUS_CHANGED,
        7,
        {
            "kind": "finding_status_changed",
            "finding_id": 7,
            "task_id": 9,
            "vulnclass": "IDOR",
            "name": "Cross-account object access",
            "severity": "medium",
            "summary": "The API returned another user's object.",
            "asset_ids": [12, 13],
            "from_status": "pending",
            "to_status": "confirmed",
        },
    )]


@pytest.mark.asyncio
async def test_repeated_status_is_a_noop_and_emits_no_notification():
    database = TriageDatabase()
    result = await FindingStore(database).set_status_with_notify(7, "pending")

    assert result.found is True
    assert result.changed is False
    assert result.notified is False
    assert result.previous == "pending"
    assert database.committed
    assert database.connection.updates == []
    assert database.connection.notification_events == []


@pytest.mark.asyncio
async def test_invalidating_status_revalidates_goals_but_risk_accepted_does_not():
    database = TriageDatabase()
    result = await FindingStore(database).set_status_with_notify(7, "false_positive")
    assert result.changed and result.notified
    assert database.connection.reopened == [700]

    connection = TriageConnection()
    database = TriageDatabase(connection)
    result = await FindingStore(database).set_status_with_notify(7, "risk_accepted")
    assert result.changed
    assert connection.reopened == []


@pytest.mark.asyncio
async def test_notification_failure_is_savepoint_isolated_and_status_still_commits():
    connection = TriageConnection()
    connection.fail_notification = True
    database = TriageDatabase(connection)

    result = await FindingStore(database).set_status_with_notify(7, "fixed")

    assert database.committed
    assert result.changed is True
    assert result.notified is False
    assert connection.findings[7]["status"] == "fixed"
    assert any(
        query == "ROLLBACK TO SAVEPOINT notify_event"
        for _, query, _ in connection.calls
    )
    assert any(
        query == "RELEASE SAVEPOINT notify_event"
        for _, query, _ in connection.calls
    )


@pytest.mark.asyncio
async def test_bulk_status_update_preserves_per_id_results_and_skips_missing_ids():
    database = TriageDatabase()
    store = FindingStore(database)

    results = await store.set_statuses_with_notify((7, 999999, 7), "confirmed")

    assert results == (
        FindingBatchResult(7, "pending", True, True, True),
        FindingBatchResult(999999, "", False, False, False),
        FindingBatchResult(7, "confirmed", True, False, False),
    )
    assert database.committed
    assert len(database.connection.notification_events) == 1


@pytest.mark.asyncio
async def test_task_scoped_bulk_rejects_foreign_finding_and_rolls_back_whole_batch():
    database = TriageDatabase()

    with pytest.raises(FindingTaskOwnershipError, match="finding 8 belongs"):
        await FindingStore(database).set_statuses_with_notify_for_tasks(
            (7, 8),
            "ignored",
            (9,),
        )

    assert database.rolled_back
    assert not database.committed


@pytest.mark.asyncio
async def test_task_scoped_bulk_requires_task_scope_and_accepts_only_owned_rows():
    database = TriageDatabase()
    store = FindingStore(database)

    with pytest.raises(ValueError, match="at least one task scope"):
        await store.set_statuses_with_notify_for_tasks((7,), "fixed", ())

    results = await store.set_statuses_with_notify_for_tasks((7,), "fixed", (9,))
    assert results[0].found and results[0].changed


@pytest.mark.asyncio
async def test_missing_finding_and_unowned_legacy_finding_are_handled_safely():
    database = TriageDatabase()
    missing = await FindingStore(database).set_status_with_notify(999, "ignored")
    assert missing.found is False

    result = await FindingStore(database).set_status_with_notify(11, "confirmed")
    assert result.changed and result.notified
    assert database.connection.notification_events[-1][2]["task_id"] == 0
    assert database.connection.updates[-1] == (11, "confirmed")


@pytest.mark.asyncio
async def test_task_archive_lock_blocks_status_transition():
    connection = TriageConnection()
    connection.archived_tasks.add(9)
    database = TriageDatabase(connection)

    with pytest.raises(TaskArchiveStateError):
        await FindingStore(database).set_status_with_notify(7, "ignored")

    assert database.rolled_back
    assert connection.updates == []


@pytest.mark.asyncio
async def test_invalid_status_and_invalid_ids_are_rejected_before_database_access():
    database = TriageDatabase()
    store = FindingStore(database)

    with pytest.raises(ValueError, match="invalid finding status"):
        await store.set_status_with_notify(7, "CONFIRMED")
    with pytest.raises(ValueError, match="positive integers"):
        await store.set_statuses_with_notify((7, True), "confirmed")
    with pytest.raises(ValueError, match="positive integers"):
        await store.set_statuses_with_notify_for_tasks((7,), "confirmed", (False,))

    assert database.connection.calls == []


@pytest.mark.asyncio
async def test_lesson_extraction_failure_rolls_back_triage_and_notification():
    connection = TriageConnection()
    connection.fail_lesson_scope = True
    database = TriageDatabase(connection)

    with pytest.raises(RuntimeError, match="lesson extraction failed"):
        await FindingStore(database).set_status_with_notify(7, "confirmed")

    assert database.rolled_back
    assert not database.committed
    assert connection.findings[7]["status"] == "pending"
    assert connection.notification_events == []
    assert connection.updates == []
    assert connection.reopened == []


@pytest.mark.asyncio
async def test_postgres_triage_updates_graph_reopens_invalid_proof_and_records_events(tmp_path):
    import json
    import os
    import uuid

    from artex.persistence import Database

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=5)
    await database.init_secrets(tmp_path / "test-secret-keys", environment={"ARTEX_SECRET_KEY": (b"t" * 32).hex()})
    exploration_id = task_id = finding_id = finding_node_id = invalid_goal_id = accepted_goal_id = 0
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"triage-{suffix}",
            "finding status side-effects",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES($1,'triage integration','verify status effects',$2)
                RETURNING id
                """,
                f"triage-task-{suffix}",
                exploration_id,
            ))

        exploration = database.exploration(exploration_id)
        finding_node_id = await exploration.add_node(
            "finding",
            {
                "vulnclass": "idor",
                "name": "Cross-account object access",
                "severity": "high",
                "summary": "Another account's object was returned.",
            },
            9,
            "confirmed",
            "triage-integration",
        )
        invalid_goal_id = await exploration.add_node(
            "goal",
            {"text": "validate the access-control proof"},
            5,
            "met",
            "planner",
        )
        accepted_goal_id = await exploration.add_node(
            "goal",
            {"text": "risk acceptance does not invalidate this proof"},
            5,
            "met",
            "planner",
        )
        await exploration.link(finding_node_id, "proves", invalid_goal_id)
        await exploration.link(finding_node_id, "proves", accepted_goal_id)

        finding_id = await database.finding_store().add_finding(
            task_id,
            finding_node_id,
            "idor",
            "Cross-account object access",
            "high",
            f"Another account's object was returned ${suffix}.",
            "The victim object was returned to another user.",
            "triage-integration",
            (),
        )

        first = await database.finding_store().set_status_with_notify(
            finding_id,
            "false_positive",
        )
        assert first.found and first.changed and first.notified
        invalid_goal = await exploration.get_node(invalid_goal_id)
        accepted_goal = await exploration.get_node(accepted_goal_id)
        assert invalid_goal is not None and invalid_goal.state == "open"
        assert accepted_goal is not None and accepted_goal.state == "open"

        # Model a separate accepted proof/capability that has settled this goal.
        await exploration.set_node_state(accepted_goal_id, "met")
        second = await database.finding_store().set_status_with_notify(
            finding_id,
            "risk_accepted",
        )
        assert second.changed and second.notified
        accepted_goal = await exploration.get_node(accepted_goal_id)
        assert accepted_goal is not None and accepted_goal.state == "met"

        no_op = await database.finding_store().set_status_with_notify(
            finding_id,
            "risk_accepted",
        )
        assert no_op.found and not no_op.changed and not no_op.notified

        async with database.acquire() as connection:
            finding = await connection.fetchrow(
                "SELECT status FROM findings WHERE id=$1",
                finding_id,
            )
            node_payload = await connection.fetchval(
                "SELECT payload FROM exploration_nodes WHERE id=$1",
                finding_node_id,
            )
            events = await connection.fetch(
                """
                SELECT kind,snapshot
                FROM notification_events
                WHERE finding_id=$1
                ORDER BY id
                """,
                finding_id,
            )
            lessons = await connection.fetch(
                """
                SELECT l.kind,l.action,l.status,
                       (SELECT count(*) FROM rsi_lesson_evidence live
                        WHERE live.lesson_id=l.id AND live.withdrawn_at IS NULL) AS support
                FROM rsi_lessons l
                JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
                WHERE e.source_kind='finding' AND e.source_id=$1
                ORDER BY l.id
                """,
                finding_id,
            )

        if isinstance(node_payload, str):
            node_payload = json.loads(node_payload)
        assert finding["status"] == "risk_accepted"
        assert node_payload["status"] == "risk_accepted"
        assert len(events) == 2
        snapshots = [
            json.loads(row["snapshot"]) if isinstance(row["snapshot"], str) else row["snapshot"]
            for row in events
        ]
        assert [row["kind"] for row in events] == [
            "finding_status_changed",
            "finding_status_changed",
        ]
        assert [(item["from_status"], item["to_status"]) for item in snapshots] == [
            ("pending", "false_positive"),
            ("false_positive", "risk_accepted"),
        ]
        assert all(item["task_id"] == task_id for item in snapshots)
        assert len(lessons) == 2
        retired = [row for row in lessons if row["status"] == "retired"]
        active = [row for row in lessons if row["status"] != "retired"]
        assert len(retired) == 1 and retired[0]["kind"] == "negative"
        assert retired[0]["support"] == 0
        assert len(active) == 1 and active[0]["kind"] == "negative"
        assert active[0]["support"] == 1
        assert "(prior risk_accepted)" in active[0]["action"]
    finally:
        async with database.acquire() as connection:
            if finding_id:
                await connection.execute(
                    """
                    WITH deleted AS (
                        DELETE FROM rsi_lesson_evidence
                        WHERE source_kind='finding' AND source_id=$1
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
                )
                await connection.execute(
                    "DELETE FROM notification_events WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM findings WHERE id=$1",
                    finding_id,
                )
            for goal_id in (invalid_goal_id, accepted_goal_id):
                if goal_id:
                    await connection.execute(
                        "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                        goal_id,
                    )
                    await connection.execute(
                        "DELETE FROM exploration_nodes WHERE id=$1",
                        goal_id,
                    )
            if finding_node_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    finding_node_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    finding_node_id,
                )
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
