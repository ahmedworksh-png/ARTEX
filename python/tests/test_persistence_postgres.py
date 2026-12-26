from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

import pytest

from artex.persistence import Database


@pytest.mark.asyncio
async def test_postgres_schema_and_all_numbered_migrations_apply_idempotently() -> None:
    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    database = await Database.open(dsn, min_size=1, max_size=4)
    try:
        async with database.acquire() as connection:
            rows = await connection.fetch(
                "SELECT version, name, checksum FROM schema_migrations ORDER BY version"
            )
            assert len(rows) == 49
            assert [int(row["version"]) for row in rows] == list(range(1, 50))
            assert all(re.fullmatch(r"[0-9a-f]{64}", row["checksum"]) for row in rows)
            assert rows[-1]["name"] == "0049_drop_unused_indexes.sql"
            assert await connection.fetchval(
                "SELECT to_regclass('public.exploration_nodes') IS NOT NULL"
            )
            assert await connection.fetchval(
                "SELECT to_regclass('public.assets') IS NOT NULL"
            )
    finally:
        await database.close()

    # A second startup must not reapply any already-recorded migration or alter
    # its checksum. The idempotent base schema is intentionally run again.
    second = await Database.open(dsn, min_size=1, max_size=4)
    try:
        async with second.acquire() as connection:
            count = await connection.fetchval("SELECT count(*) FROM schema_migrations")
            assert count == 49
    finally:
        await second.close()



@pytest.mark.asyncio
async def test_postgres_intent_claim_is_exclusive_and_stale_workers_are_fenced() -> None:
    import asyncio

    from artex.persistence.exploration_extended import IntentClaimLost

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    database = await Database.open(dsn, min_size=2, max_size=4)
    exploration_id = await database.create_exploration(
        "intent claim integration", "atomic claim, expiry and fencing"
    )
    try:
        store = database.exploration(exploration_id)
        intent_id = await store.add_node(
            "intent", {"summary": "claim test"}, 10, "open", "planner"
        )
        first, second = await asyncio.gather(
            store.claim_intent_token(intent_id, "worker-a"),
            store.claim_intent_token(intent_id, "worker-b"),
        )
        tokens = [token for token in (first, second) if token]
        assert len(tokens) == 1
        old_token = tokens[0]

        # A still-live row cannot be claimed by another worker.
        assert await store.claim_intent_token(intent_id, "worker-c") is None
        await store.heartbeat_intent_claim(intent_id, old_token)

        # Expire using the database clock, reclaim, then fence every stale write.
        async with database.acquire() as connection:
            await connection.execute(
                "UPDATE exploration_nodes SET last_heartbeat_at=now() - interval '91 seconds' "
                "WHERE id=$1 AND exploration_id=$2",
                intent_id,
                exploration_id,
            )
        assert await store.reset_running_intents() == 1
        new_token = await store.claim_intent_token(intent_id, "worker-new")
        assert new_token and new_token != old_token

        with pytest.raises(IntentClaimLost):
            await store.heartbeat_intent_claim(intent_id, old_token)
        with pytest.raises(IntentClaimLost):
            await store.settle_intent_claim(intent_id, old_token, "done")

        await store.heartbeat_intent_claim(intent_id, new_token)
        await store.settle_intent_claim(intent_id, new_token, "done")
        node = await store.get_node(intent_id)
        assert node is not None and node.state == "done"
        async with database.acquire() as connection:
            token = await connection.fetchval(
                "SELECT unclaim_token FROM exploration_nodes WHERE id=$1", intent_id
            )
        assert token is None
    finally:
        async with database.acquire() as connection:
            await connection.execute("DELETE FROM explorations WHERE id=$1", exploration_id)
        await database.close()



@pytest.mark.asyncio
async def test_postgres_egress_grants_freeze_only_operator_approved_company_scope() -> None:
    from artex.persistence.egress import TaskEgressStore

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    database = await Database.open(dsn, min_size=1, max_size=4)
    company_id = 0
    exploration_id = 0
    task_id = 0
    try:
        async with database.acquire() as connection:
            company_id = int(await connection.fetchval(
                "INSERT INTO companies(name, nkey) VALUES ($1, $2) RETURNING id",
                "Egress Snapshot Fixture",
                "egress snapshot fixture",
            ))
            exploration_id = await database.create_exploration(
                "egress fixture", "fixed operator-authorized egress"
            )
            task_id = int(await connection.fetchval(
                """INSERT INTO tasks(name, description, goal, exploration_id)
                   VALUES ('egress fixture', 'egress fixture', 'egress fixture', $1)
                   RETURNING id""",
                exploration_id,
            ))
            await connection.execute(
                """INSERT INTO company_scope(
                       company_id, kind, domain, raw, reason, approved_by_operator
                   ) VALUES
                       ($1, 'domain', 'Lab.Example.Test', 'Lab.Example.Test', 'operator', TRUE),
                       ($1, 'domain', 'agent-added.example.test', 'agent-added.example.test', 'agent', FALSE)""",
                company_id,
            )
            await connection.execute(
                """INSERT INTO company_scope(
                       company_id, kind, net, raw, reason, approved_by_operator
                   ) VALUES
                       ($1, 'cidr', '198.51.100.0/24'::cidr, '198.51.100.0/24', 'operator', TRUE)""",
                company_id,
            )
            await connection.execute(
                """INSERT INTO task_scope(
                       task_id, kind, net, source, approved_by_operator
                   ) VALUES ($1, 'ip', '192.0.2.5/32'::cidr, 'manual', TRUE)""",
                task_id,
            )
            await connection.execute(
                """INSERT INTO task_scope(
                       task_id, kind, domain, source, approved_by_operator
                   ) VALUES ($1, 'root_domain', 'not-approved.example.test', 'agent', FALSE)""",
                task_id,
            )
            await connection.execute(
                """INSERT INTO task_scope(
                       task_id, kind, domain, source, approved_by_operator, expanded
                   ) VALUES ($1, 'subdomain', 'expanded.example.test', 'manual', TRUE, TRUE)""",
                task_id,
            )
            await connection.execute(
                """INSERT INTO task_scope(
                       task_id, kind, company_id, source, approved_by_operator
                   ) VALUES ($1, 'company', $2, 'manual', TRUE)""",
                task_id,
                company_id,
            )
            egress_store = database.egress_store()
            await egress_store.snapshot_company_egress(connection, task_id, [company_id])

            # Later changes to company inventory do not widen the frozen snapshot.
            await connection.execute(
                """INSERT INTO company_scope(
                       company_id, kind, domain, raw, reason, approved_by_operator
                   ) VALUES ($1, 'domain', 'added-after-approval.example.test',
                             'added-after-approval.example.test', 'operator', TRUE)""",
                company_id,
            )

        grants = await database.egress_store().task_egress_grants(task_id)
        normalized = {(item.kind, item.value) for item in grants}
        assert ("domain", "lab.example.test") in normalized
        assert ("cidr", "198.51.100.0/24") in normalized
        assert ("cidr", "192.0.2.5/32") in normalized
        assert ("domain", "agent-added.example.test") not in normalized
        assert ("domain", "added-after-approval.example.test") not in normalized
        assert ("domain", "not-approved.example.test") not in normalized
        assert ("domain", "expanded.example.test") not in normalized
    finally:
        async with database.acquire() as connection:
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if company_id:
                await connection.execute("DELETE FROM companies WHERE id=$1", company_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1", exploration_id
                )
        await database.close()



@pytest.mark.asyncio
async def test_postgres_direct_sources_inherit_only_terminal_intents_read_only() -> None:
    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    database = await Database.open(dsn, min_size=1, max_size=4)
    owner_exploration = 0
    source_exploration = 0
    owner_task = 0
    source_task = 0
    try:
        owner_exploration = await database.create_exploration(
            "owner task", "read direct source context"
        )
        source_exploration = await database.create_exploration(
            "source task", "source worker outcomes"
        )
        async with database.acquire() as connection:
            owner_task = int(await connection.fetchval(
                """INSERT INTO tasks(name, description, goal, exploration_id)
                   VALUES ('owner', 'owner description', 'owner goal', $1) RETURNING id""",
                owner_exploration,
            ))
            source_task = int(await connection.fetchval(
                """INSERT INTO tasks(name, description, goal, exploration_id)
                   VALUES ('source', 'source description', 'source goal', $1) RETURNING id""",
                source_exploration,
            ))
            await connection.execute(
                "INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)",
                owner_task,
                source_task,
            )
        owner = database.exploration(owner_exploration)
        source = database.exploration(source_exploration)
        owner_local = await owner.add_intent({"summary": "local open"}, 5)
        inherited_done = await source.add_intent({"summary": "completed source finding"}, 9)
        inherited_running = await source.add_intent({"summary": "active source worker"}, 8)
        inherited_paused = await source.add_intent({"summary": "paused source worker"}, 7)
        await source.set_intent_state(inherited_done, "done")
        await source.set_intent_state(inherited_running, "running")
        await source.set_intent_state(inherited_paused, "paused")

        task_id = await owner.task_id()
        assert task_id == owner_task
        sources = await owner.direct_source_stores()
        assert len(sources) == 1
        assert sources[0].task.task_id == source_task
        assert sources[0].task.exploration_id == source_exploration
        assert sources[0].task.description == "source description"

        combined = await owner.list_by_kind_with_sources("intent")
        by_id = {item.node.id: item for item in combined}
        assert owner_local in by_id
        assert inherited_done in by_id
        assert inherited_running not in by_id
        assert inherited_paused not in by_id
        assert by_id[owner_local].inherited is False
        assert by_id[inherited_done].inherited is True
        assert by_id[inherited_done].source_task_id == source_task

        inherited = await owner.get_node_with_sources(inherited_done)
        assert inherited is not None
        assert inherited.inherited and inherited.source_task_id == source_task
        assert await owner.get_node_with_sources(inherited_running) is None
    finally:
        async with database.acquire() as connection:
            if owner_task:
                await connection.execute("DELETE FROM tasks WHERE id=$1", owner_task)
            if source_task:
                await connection.execute("DELETE FROM tasks WHERE id=$1", source_task)
            if owner_exploration:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1", owner_exploration
                )
            if source_exploration:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1", source_exploration
                )
        await database.close()



@pytest.mark.asyncio
async def test_postgres_activity_outbox_replays_once_and_drops_stuck_rows() -> None:
    import asyncio

    from artex.persistence.activity_outbox import (
        ACTIVITY_OUTBOX_MAX_ATTEMPTS,
        ActivityOutboxStore,
        ActivityRecord,
    )

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    database = await Database.open(dsn, min_size=2, max_size=4)
    exploration_id = await database.create_exploration(
        "activity outbox integration", "replay and bounded retry"
    )
    missing_exploration_id = 9_000_000_000_001
    try:
        store = ActivityOutboxStore(database, exploration_id)
        await store.enqueue(
            ActivityRecord(
                worker="worker-1",
                kind="tool_result",
                tool="Read",
                tool_use_id="call-1",
                is_error=True,
                summary="temporary write failure",
                detail="the complete activity detail must survive outbox serialization",
                metadata={"attempt": 1, "source": "integration"},
                input_tokens=7,
                output_tokens=11,
            ),
            "original activity insert failed",
        )
        first, second = await asyncio.gather(store.flush(), store.flush())
        assert first + second == 1
        assert await store.flush() == 0

        async with database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT worker, kind, tool, tool_use_id, is_error, summary, detail,
                          metadata, input_tokens, output_tokens
                   FROM activity WHERE exploration_id=$1 AND summary=$2""",
                exploration_id,
                "temporary write failure",
            )
            queued = await connection.fetchval(
                "SELECT count(*) FROM activity_outbox WHERE exploration_id=$1",
                exploration_id,
            )
        assert len(rows) == 1
        assert rows[0]["detail"] == (
            "the complete activity detail must survive outbox serialization"
        )
        metadata = rows[0]["metadata"]
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        assert metadata == {"attempt": 1, "source": "integration"}
        assert rows[0]["input_tokens"] == 7
        assert rows[0]["output_tokens"] == 11
        assert queued == 0

        # The outbox deliberately has no FK to explorations, so a missing
        # parent is retained for bounded attempts and then dropped.
        missing_store = ActivityOutboxStore(database, missing_exploration_id)
        await missing_store.enqueue(
            ActivityRecord(worker="worker", kind="text", summary="no parent"),
            "parent not ready",
        )
        for expected_attempts in range(1, ACTIVITY_OUTBOX_MAX_ATTEMPTS):
            assert await missing_store.flush() == 0
            async with database.acquire() as connection:
                row = await connection.fetchrow(
                    """SELECT attempts FROM activity_outbox
                       WHERE exploration_id=$1 ORDER BY id LIMIT 1""",
                    missing_exploration_id,
                )
            assert row is not None
            assert int(row["attempts"]) == expected_attempts
        assert await missing_store.flush() == 0
        async with database.acquire() as connection:
            remaining = await connection.fetchval(
                "SELECT count(*) FROM activity_outbox WHERE exploration_id=$1",
                missing_exploration_id,
            )
        assert remaining == 0
    finally:
        async with database.acquire() as connection:
            await connection.execute(
                "DELETE FROM activity_outbox WHERE exploration_id=$1",
                missing_exploration_id,
            )
            await connection.execute(
                "DELETE FROM explorations WHERE id=$1",
                exploration_id,
            )
        await database.close()
