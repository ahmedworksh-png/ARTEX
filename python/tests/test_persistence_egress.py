from __future__ import annotations

import asyncio

import pytest

from artex.persistence.egress import ScopeEgress, TaskEgressStore


class FakeConnection:
    def __init__(self):
        self.task_rows = []
        self.company_rows = []
        self.calls = []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return "INSERT 0 1"

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM task_scope_egress" in query:
            return list(self.company_rows)
        return list(self.task_rows)


class FakeDatabase:
    def __init__(self, connection):
        self.connection = connection

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


def test_snapshot_company_egress_is_operator_only_idempotent_and_transaction_friendly():
    conn = FakeConnection()
    store = TaskEgressStore(FakeDatabase(conn))
    asyncio.run(store.snapshot_company_egress(conn, 41, [5, 9]))
    query, args = conn.calls[-1][1], conn.calls[-1][2]
    assert args == (41, [5, 9])
    assert "cs.approved_by_operator = TRUE" in query
    assert "cs.kind = 'domain'" in query
    assert "cs.kind IN ('ip', 'cidr')" in query
    assert "ON CONFLICT DO NOTHING" in query


def test_snapshot_company_egress_skips_empty_inputs_and_rejects_bad_ids():
    conn = FakeConnection()
    store = TaskEgressStore(FakeDatabase(conn))
    asyncio.run(store.snapshot_company_egress(conn, 0, [5]))
    asyncio.run(store.snapshot_company_egress(conn, 41, []))
    assert conn.calls == []
    with pytest.raises(ValueError, match="positive integers"):
        asyncio.run(store.snapshot_company_egress(conn, 41, [5, 0]))


def test_company_egress_reads_frozen_rows_in_stable_order():
    conn = FakeConnection()
    conn.company_rows = [("cidr", "198.51.100.0/24"), ("domain", "lab.test")]
    store = TaskEgressStore(FakeDatabase(conn))
    entries = asyncio.run(store.company_egress_for_task(41, 5))
    assert entries == (
        ScopeEgress("cidr", "198.51.100.0/24"),
        ScopeEgress("domain", "lab.test"),
    )
    assert conn.calls[0][2] == (41, 5)
    assert "ORDER BY kind, value" in conn.calls[0][1]


def test_task_egress_grants_excludes_unapproved_and_expanded_rows_and_deduplicates():
    conn = FakeConnection()
    conn.task_rows = [
        ("ip", "", "192.0.2.5/32", "", 0),
        ("root_domain", "Example.Test", "", "", 0),
        ("subdomain", ".sub.example.test", "", "", 0),
        ("exact_host", "API.Example.Test.", "", "", 0),
        ("cidr", "", "", "198.51.100.0/24", 0),
        ("company", "", "", "", 5),
        ("company", "", "", "", 5),
    ]
    conn.company_rows = [
        ("domain", "*.Lab.Test"),
        ("cidr", "198.51.100.0/24"),
    ]
    store = TaskEgressStore(FakeDatabase(conn))
    grants = asyncio.run(store.task_egress_grants(41))
    assert grants == (
        ScopeEgress("cidr", "192.0.2.5/32"),
        ScopeEgress("domain", "example.test"),
        ScopeEgress("domain", "sub.example.test"),
        ScopeEgress("exact_host", "api.example.test"),
        ScopeEgress("cidr", "198.51.100.0/24"),
        ScopeEgress("domain", "lab.test"),
    )
    assert len(conn.calls) == 2
    assert "approved_by_operator=true" in conn.calls[0][1]
    assert "COALESCE(expanded,false)=false" in conn.calls[0][1]
    assert conn.calls[1][2] == (41, 5)


def test_task_egress_for_invalid_task_is_empty_without_database_access():
    conn = FakeConnection()
    store = TaskEgressStore(FakeDatabase(conn))
    assert asyncio.run(store.task_egress_grants(0)) == ()
    assert conn.calls == []
