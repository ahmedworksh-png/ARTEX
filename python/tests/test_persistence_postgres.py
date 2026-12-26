from __future__ import annotations

import os
import re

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
