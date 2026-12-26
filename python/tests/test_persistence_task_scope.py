from __future__ import annotations

from contextlib import asynccontextmanager
import json
import os
import uuid

import pytest

from artex.persistence.task_scope import (
    TaskScopeError,
    TaskScopeRecord,
    TaskScopeStore,
    domain_key,
    normalize_android_package,
    root_domain,
)


class TaskScopeConnection:
    def __init__(self, *, existing=(), company_rows=(), company_domain_match=False):
        self.rows = [dict(row) for row in existing]
        self.company_rows = list(company_rows)
        self.company_domain_match = company_domain_match
        self.calls = []
        self.next_id = max((int(row["id"]) for row in self.rows), default=0) + 1
        self.force_conflict = False
        self.deleted_egress = []

    def _row(self, row):
        return {
            "id": row["id"],
            "task_id": row["task_id"],
            "kind": row["kind"],
            "company_id": row.get("company_id"),
            "company_name": row.get("company_name", ""),
            "domain": row.get("domain", ""),
            "net": row.get("net", ""),
            "value": row.get("value", ""),
            "source": row.get("source", "agent"),
            "reason": row.get("reason", ""),
            "expanded": row.get("expanded", False),
            "approved_by_operator": row.get("approved_by_operator", False),
        }

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT id FROM tasks WHERE id=$1 FOR KEY SHARE" in query:
            return {"id": args[0]}
        if "SELECT id FROM companies WHERE id=$1" in query:
            return {"id": args[0]} if any(int(row["id"]) == args[0] for row in self.company_rows) else None
        if "SELECT id FROM companies WHERE nkey=$1" in query:
            return next(
                ({"id": row["id"]} for row in self.company_rows if row.get("nkey") == args[0]),
                None,
            )
        if "INSERT INTO task_scope" in query:
            if self.force_conflict:
                return None
            row = {
                "id": self.next_id,
                "task_id": args[0],
                "kind": args[1],
                "company_id": args[2],
                "domain": args[3] or "",
                "net": args[4] or "",
                "value": args[5] or "",
                "source": "agent",
                "reason": args[6],
                "expanded": args[7],
                "approved_by_operator": False,
            }
            self.next_id += 1
            self.rows.append(row)
            return {"id": row["id"]}
        if "SELECT id" in query and "COALESCE(domain,'')=$3" in query:
            for row in self.rows:
                if (
                    row["task_id"] == args[0]
                    and row["kind"] == args[1]
                    and row.get("domain", "") == args[2]
                    and row.get("net", "") == args[3]
                    and (row.get("company_id") or 0) == (args[4] or 0)
                    and row.get("value", "") == args[5]
                ):
                    return {"id": row["id"]}
            return None
        if "FROM task_scope ts" in query and "WHERE ts.id=$1" in query:
            row = next((row for row in self.rows if row["id"] == args[0]), None)
            return self._row(row) if row else None
        if "DELETE FROM task_scope" in query and "RETURNING kind,company_id" in query:
            row = next(
                (row for row in self.rows if row["id"] == args[0] and row["task_id"] == args[1]),
                None,
            )
            if row is None:
                return None
            self.rows.remove(row)
            return {"kind": row["kind"], "company_id": row.get("company_id")}
        if "SELECT id FROM tasks WHERE id=$1 FOR UPDATE" in query:
            return {"id": args[0]}
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM task_scope ts" in query:
            return [self._row(row) for row in self.rows if row["task_id"] == args[0]]
        raise AssertionError(f"unexpected fetch: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "FROM company_scope" in query:
            return self.company_domain_match
        raise AssertionError(f"unexpected fetchval: {query}")

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "DELETE FROM task_scope_egress" in query:
            self.deleted_egress.append(args)
            return "DELETE 1"
        raise AssertionError(f"unexpected execute: {query}")


class TaskScopeDatabase:
    def __init__(self, connection=None):
        self.connection = connection or TaskScopeConnection()
        self.commits = 0
        self.rollbacks = 0

    @asynccontextmanager
    async def acquire(self):
        yield self.connection

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rollbacks += 1
            raise
        else:
            self.commits += 1


def _scope_row(
    scope_id,
    kind,
    *,
    task_id=7,
    company_id=None,
    domain="",
    net="",
    value="",
    source="agent",
    reason="old",
    expanded=False,
    approved=False,
):
    return {
        "id": scope_id,
        "task_id": task_id,
        "kind": kind,
        "company_id": company_id,
        "domain": domain,
        "net": net,
        "value": value,
        "source": source,
        "reason": reason,
        "expanded": expanded,
        "approved_by_operator": approved,
    }


def test_domain_and_android_scope_normalization():
    assert domain_key("  API.Example.Test. ") == "api.example.test"
    assert root_domain("https://api.example.co.uk/v2") == "example.co.uk"
    assert root_domain("localhost") == "localhost"
    assert root_domain("192.0.2.2") == "192.0.2.2"

    assert normalize_android_package(" Com.Example.App ") == "com.example.app"
    for invalid in (
        "",
        "com",
        ".com.example",
        "com.example.",
        "com..example",
        "com.1example.app",
        "com.example.app-with-dash",
        "x" * 201,
    ):
        with pytest.raises(TaskScopeError):
            normalize_android_package(invalid)


@pytest.mark.asyncio
async def test_add_agent_scope_root_domain_then_narrow_subdomain_is_coverage_only():
    database = TaskScopeDatabase()
    store = TaskScopeStore(database)

    root = await store.add_agent_scope(
        7,
        "root_domain",
        "https://api.example.co.uk/path",
        "The operator explicitly named api.example.co.uk.",
    )
    child = await store.add_agent_scope(
        7,
        "subdomain",
        "shop.example.co.uk:8443",
        "The operator explicitly named shop.example.co.uk.",
    )

    assert root.kind == "root_domain"
    assert root.domain == "example.co.uk"
    assert root.expanded is False
    assert child.kind == "subdomain"
    assert child.domain == "shop.example.co.uk"
    assert child.expanded is False
    assert root.source == child.source == "agent"
    assert root.approved_by_operator is child.approved_by_operator is False
    assert database.commits == 2
    assert not any(
        "INSERT INTO task_scope_egress" in query
        for _, query, _ in database.connection.calls
    )


@pytest.mark.asyncio
async def test_add_agent_scope_marks_scope_expansion_and_ignores_auto_rows():
    auto = _scope_row(1, "root_domain", domain="example.test", source="auto")
    database = TaskScopeDatabase(TaskScopeConnection(existing=(auto,)))
    store = TaskScopeStore(database)

    first = await store.add_agent_scope(7, "subdomain", "api.example.test", "explicit subdomain")
    assert first.expanded is False

    declared = _scope_row(
        1,
        "subdomain",
        domain="api.example.test",
        source="manual",
        approved=True,
    )
    database = TaskScopeDatabase(TaskScopeConnection(existing=(declared,)))
    second = await TaskScopeStore(database).add_agent_scope(
        7,
        "subdomain",
        "other.example.test",
        "a second explicit host",
    )
    assert second.expanded is True
    assert second.approved_by_operator is False


@pytest.mark.asyncio
async def test_add_agent_scope_uses_company_domain_scope_for_expansion():
    company = _scope_row(4, "company", company_id=19, source="manual", approved=True)
    connection = TaskScopeConnection(
        existing=(company,),
        company_domain_match=True,
    )
    result = await TaskScopeStore(TaskScopeDatabase(connection)).add_agent_scope(
        7,
        "subdomain",
        "api.example.test",
        "domain belongs to the declared company",
    )
    assert result.expanded is False
    assert any("FROM company_scope" in query for _, query, _ in connection.calls)


@pytest.mark.asyncio
async def test_add_agent_scope_canonicalizes_host_prefix_kind_and_supports_all_value_scopes():
    connection = TaskScopeConnection(
        company_rows=({"id": 19, "nkey": "example company"},),
    )
    store = TaskScopeStore(TaskScopeDatabase(connection))

    ipv4 = await store.add_agent_scope(7, "cidr", "192.0.2.9/32", "single host")
    wide = await store.add_agent_scope(7, "ip", "192.0.2.9/24", "network")
    company = await store.add_agent_scope(7, "company", "Example   Company", "company scope")
    icp = await store.add_agent_scope(7, "icp", " ICP 12345 - 1 ", "registry identifier")
    keyword = await store.add_agent_scope(7, "keyword", " ACME   Hosting ", "company keyword")
    app = await store.add_agent_scope(7, "app", "Com.Example.App", "APK coverage")

    assert (ipv4.kind, ipv4.net) == ("ip", "192.0.2.9/32")
    assert (wide.kind, wide.net) == ("cidr", "192.0.2.0/24")
    assert company.company_id == 19
    assert icp.value == "icp12345-1"
    assert keyword.value == "acme hosting"
    assert app.value == "com.example.app"
    assert all(not row.approved_by_operator for row in (ipv4, wide, company, icp, keyword, app))


@pytest.mark.asyncio
async def test_add_agent_scope_returns_existing_row_when_unique_key_conflicts():
    existing = _scope_row(
        91,
        "subdomain",
        domain="api.example.test",
        source="agent",
        reason="first reason",
    )
    connection = TaskScopeConnection(existing=(existing,))
    connection.force_conflict = True

    result = await TaskScopeStore(TaskScopeDatabase(connection)).add_agent_scope(
        7,
        "subdomain",
        "api.example.test",
        "repeat request",
    )
    assert result.id == 91
    assert result.reason == "first reason"
    assert result.approved_by_operator is False


@pytest.mark.asyncio
async def test_company_lookup_rejects_unknown_company_and_unknown_task():
    database = TaskScopeDatabase()
    with pytest.raises(TaskScopeError, match="company does not exist"):
        await TaskScopeStore(database).add_agent_scope(7, "company", "Unknown Corp", "reason")
    database.connection.fetchrow = async def_missing_task
    with pytest.raises(LookupError, match="does not exist"):
        await TaskScopeStore(database).add_agent_scope(999, "subdomain", "api.example.test", "reason")


async def async_def_missing_task(query, *args):
    if "FOR KEY SHARE" in query:
        return None
    raise AssertionError(query)


@pytest.mark.asyncio
async def test_delete_company_scope_also_removes_materialized_egress_rows():
    existing = _scope_row(12, "company", company_id=19)
    database = TaskScopeDatabase(TaskScopeConnection(existing=(existing,)))
    deleted = await TaskScopeStore(database).delete_task_scope(7, 12)
    assert deleted is True
    assert database.connection.deleted_egress == [(7, 19)]
    assert database.connection.rows == []


@pytest.mark.asyncio
async def test_postgres_agent_scope_is_unapproved_and_coverage_expansion_is_recorded():
    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")

    from artex.persistence import Database

    database = await Database.open(dsn, min_size=1, max_size=4)
    exploration_id = task_id = 0
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"task-scope-{suffix}",
            "register operator named coverage",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES($1,'scope integration','register a coverage root',$2)
                RETURNING id
                """,
                f"task-scope-task-{suffix}",
                exploration_id,
            ))

        store = database.task_scope_store()
        root = await store.add_agent_scope(
            task_id,
            "root_domain",
            "https://app.example.co.uk/login",
            "The operator explicitly supplied this URL.",
        )
        child = await store.add_agent_scope(
            task_id,
            "subdomain",
            "api.example.co.uk",
            "The operator explicitly supplied this subdomain.",
        )
        other = await store.add_agent_scope(
            task_id,
            "subdomain",
            f"api-{suffix}.example.net",
            "The operator explicitly supplied this unrelated host.",
        )
        assert root.domain == "example.co.uk"
        assert root.expanded is False
        assert child.expanded is False
        assert other.expanded is True
        assert all(item.source == "agent" for item in (root, child, other))
        assert all(item.approved_by_operator is False for item in (root, child, other))

        rows = await store.list_task_scope(task_id)
        assert len(rows) == 3
        assert {row.kind for row in rows} == {"root_domain", "subdomain"}
        async with database.acquire() as connection:
            egress_count = await connection.fetchval(
                "SELECT count(*) FROM task_scope_egress WHERE task_id=$1",
                task_id,
            )
        assert egress_count == 0
    finally:
        async with database.acquire() as connection:
            if task_id:
                await connection.execute(
                    "DELETE FROM task_scope WHERE task_id=$1",
                    task_id,
                )
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
