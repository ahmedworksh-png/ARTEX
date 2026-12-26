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
