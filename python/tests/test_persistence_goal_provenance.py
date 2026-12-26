from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from artex.persistence.exploration_extended import ExplorationStore


class ProvenanceConnection:
    def __init__(self):
        self.calls = []

    async def fetchval(self, query, *args):
        self.calls.append((query, args))
        if "worker='user' AND kind='user'" in query:
            return args[1] == 31
        if "kind='tool_result'" in query:
            return args[1] == 32
        if "SELECT id" in query and "node_id=$2" in query:
            return 31 if args[2] == "exact human quote" else None
        raise AssertionError(f"unexpected fetchval: {query}")

    async def fetchrow(self, query, *args):
        self.calls.append((query, args))
        if "SELECT COALESCE(summary,'') AS summary" in query:
            if args[1] == 32:
                return {
                    "summary": "tool completed",
                    "detail": "account_id: 123 was returned\nuid=33(www-data)",
                }
            return None
        raise AssertionError(f"unexpected fetchrow: {query}")


class ProvenanceDatabase:
    def __init__(self):
        self.connection = ProvenanceConnection()

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


@pytest.mark.asyncio
async def test_activity_provenance_uses_local_operator_and_authoritative_result_rules():
    database = ProvenanceDatabase()
    store = ExplorationStore(database, 4)

    assert await store.activity_matches_provenance(31, want_operator=True)
    assert not await store.activity_matches_provenance(32, want_operator=True)
    assert await store.activity_matches_provenance(32, want_operator=False)
    assert not await store.activity_matches_provenance(33, want_operator=False)
    assert not await store.activity_matches_provenance(0, want_operator=False)

    tool_query = next(
        query for query, _ in database.connection.calls
        if "kind='tool_result'" in query
    )
    for fragment in (
        "worker,'')<>'dnslog'",
        "metadata->>'source','')<>'target_response'",
        "metadata->>'oob_callback','')<>'true'",
        "dnslog_oob_callback",
    ):
        assert fragment in tool_query


@pytest.mark.asyncio
async def test_tool_result_quote_matching_rejects_partial_or_missing_lines():
    store = ExplorationStore(ProvenanceDatabase(), 4)

    assert await store.tool_result_contains_quoted_lines(
        32,
        ("account_id: 123", "uid=33(www-data)"),
    )
    assert not await store.tool_result_contains_quoted_lines(
        32,
        ("account_id: 123", "admin access granted"),
    )
    assert not await store.tool_result_contains_quoted_lines(33, ("account_id: 123",))
    assert not await store.tool_result_contains_quoted_lines(0, ("account_id: 123",))


@pytest.mark.asyncio
async def test_operator_activity_match_requires_the_full_quote():
    store = ExplorationStore(ProvenanceDatabase(), 4)
    assert await store.operator_activity_containing_quote(20, "exact human quote") == 31
    assert await store.operator_activity_containing_quote(20, "human") == 0
    assert await store.operator_activity_containing_quote(0, "exact human quote") == 0


@pytest.mark.asyncio
async def test_postgres_provenance_and_quote_checks_exclude_target_and_oob_rows():
    import os
    import uuid

    from artex.persistence import Database

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=4)
    exploration_id = intent_id = 0
    activity_ids: list[int] = []
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"provenance-{suffix}",
            "task local fact provenance",
        )
        store = database.exploration(exploration_id)
        intent_id = await store.add_node(
            "intent",
            {"text": "verify task-local observed output"},
            priority=5,
            state="running",
            origin="planner",
        )
        async with database.acquire() as connection:
            rows = [
                (
                    "user",
                    "user",
                    "",
                    "operator requested the check",
                    "Please verify the account ownership behavior.",
                    {},
                ),
                (
                    "worker-1",
                    "tool_result",
                    "Bash",
                    "tool output",
                    "account_id: 123 was returned\nuid=33(www-data)",
                    {},
                ),
                (
                    "worker-1",
                    "tool_result",
                    "Bash",
                    "target response",
                    "account_id: 123 was returned",
                    {"source": "target_response"},
                ),
                (
                    "worker-1",
                    "tool_result",
                    "WebFetch",
                    "OOB callback",
                    "callback result: account_id: 123",
                    {"oob_callback": "true", "kind": "oob_callback"},
                ),
                (
                    "dnslog",
                    "tool_result",
                    "dnslog",
                    "OOB DNSLog callback test",
                    "dnslog_oob callback account_id: 123",
                    {},
                ),
            ]
            for worker, kind, tool, summary, detail, metadata in rows:
                activity_id = int(await connection.fetchval(
                    """
                    INSERT INTO activity(
                        exploration_id,node_id,worker,kind,tool,
                        summary,detail,metadata
                    )
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb)
                    RETURNING id
                    """,
                    exploration_id,
                    intent_id if kind == "user" or tool == "Bash" else None,
                    worker,
                    kind,
                    tool,
                    summary,
                    detail,
                    __import__("json").dumps(metadata),
                ))
                activity_ids.append(activity_id)

        human_id, tool_id, target_id, oob_id, dnslog_id = activity_ids
        assert await store.activity_matches_provenance(human_id, want_operator=True)
        assert not await store.activity_matches_provenance(tool_id, want_operator=True)
        assert await store.activity_matches_provenance(tool_id, want_operator=False)
        assert not await store.activity_matches_provenance(target_id, want_operator=False)
        assert not await store.activity_matches_provenance(oob_id, want_operator=False)
        assert not await store.activity_matches_provenance(dnslog_id, want_operator=False)

        assert await store.tool_result_contains_quoted_lines(
            tool_id,
            ("account_id: 123", "uid=33(www-data)"),
        )
        assert not await store.tool_result_contains_quoted_lines(
            tool_id,
            ("account_id: 123", "admin access granted"),
        )
        assert not await store.tool_result_contains_quoted_lines(
            target_id,
            ("account_id: 123",),
        )
        assert not await store.tool_result_contains_quoted_lines(
            oob_id,
            ("account_id: 123",),
        )
        assert not await store.tool_result_contains_quoted_lines(
            dnslog_id,
            ("account_id: 123",),
        )
        assert await store.operator_activity_containing_quote(
            intent_id,
            "Please verify the account ownership behavior.",
        ) == human_id
        assert await store.operator_activity_containing_quote(
            intent_id,
            "not present",
        ) == 0
    finally:
        async with database.acquire() as connection:
            if activity_ids:
                await connection.execute(
                    "DELETE FROM activity WHERE id=ANY($1::bigint[])",
                    activity_ids,
                )
            if intent_id:
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    intent_id,
                )
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
