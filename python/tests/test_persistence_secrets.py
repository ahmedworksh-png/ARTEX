from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from artex.config.secrets import SecretBox, SecretError, SecretColumn
from artex.persistence.secrets import (
    SECRET_COLUMNS,
    _backfill_plaintext,
    _check_secret_key,
    initialize_secrets,
)


class FakeConnection:
    def __init__(self):
        self.encrypted_count = 0
        self.check_rows: dict[str, list[tuple[str]]] = {}
        self.backfill_rows: dict[str, list[tuple[object, str]]] = {}
        self.executed: list[tuple[str, tuple[object, ...]]] = []

    async def execute(self, query: str, *args):
        self.executed.append((query, args))
        return "UPDATE 1" if query.lstrip().startswith("UPDATE") else "SELECT 1"

    async def fetchval(self, query: str, *args):
        self.executed.append((query, args))
        return self.encrypted_count

    async def fetch(self, query: str, *args):
        self.executed.append((query, args))
        if "SELECT id, req_head::text" in query:
            return self.backfill_rows.get("req_head", [])
        if "SELECT id, env::text" in query and "mcp_servers" in query:
            return self.backfill_rows.get("env", [])
        for key, rows in self.check_rows.items():
            if f"SELECT {key} " in query:
                return rows
        return []


class FakeDatabase:
    def __init__(self, connection: FakeConnection):
        self.connection = connection
        self.secret_box = None
        self.traffic_trace_key = None

    @asynccontextmanager
    async def acquire(self):
        yield self.connection


@pytest.mark.asyncio
async def test_initialize_secrets_generates_key_checks_all_columns_and_publishes_box(tmp_path):
    connection = FakeConnection()
    database = FakeDatabase(connection)

    count = await initialize_secrets(database, tmp_path / "keys", environment={})

    assert count == 0
    assert database.secret_box is not None
    assert len(database.traffic_trace_key) == 32
    assert len(SECRET_COLUMNS) >= 20
    assert connection.executed[0][0].startswith("SELECT pg_advisory_lock")
    assert connection.executed[-1][0].startswith("SELECT pg_advisory_unlock")
    assert len([query for query, _ in connection.executed if query.startswith("SELECT")]) >= len(SECRET_COLUMNS) + 3


@pytest.mark.asyncio
async def test_initialize_secrets_refuses_missing_key_when_database_has_ciphertext(tmp_path):
    connection = FakeConnection()
    connection.encrypted_count = 1
    database = FakeDatabase(connection)

    with pytest.raises(SecretError, match="refusing to generate a new key"):
        await initialize_secrets(
            database,
            tmp_path / "missing",
            environment={},
        )

    assert database.secret_box is None
    assert not (tmp_path / "missing" / "secret.key").exists()
    assert connection.executed[-1][0].startswith("SELECT pg_advisory_unlock")


@pytest.mark.asyncio
async def test_initialize_secrets_rejects_wrong_key_before_backfill(tmp_path):
    right_box = SecretBox(b"r" * 32)
    column = SecretColumn("traffic_evidence_snapshots", "req_head")
    ciphertext = right_box.seal_text(column, "Authorization: Bearer secret")

    connection = FakeConnection()
    connection.encrypted_count = 1
    connection.check_rows["req_head"] = [(ciphertext,)]
    database = FakeDatabase(connection)

    with pytest.raises(SecretError, match="authentication failed"):
        await initialize_secrets(
            database,
            tmp_path / "keys",
            environment={"ARTEX_SECRET_KEY": (b"w" * 32).hex()},
        )

    assert database.secret_box is None
    assert not any(query.startswith("UPDATE") for query, _ in connection.executed)


@pytest.mark.asyncio
async def test_backfill_encrypts_legacy_header_and_compares_old_value_atomically():
    connection = FakeConnection()
    connection.backfill_rows["req_head"] = [
        (41, "Authorization: Bearer legacy-token"),
    ]
    box = SecretBox(b"a" * 32)

    count = await _backfill_plaintext(connection, box)

    assert count == 1
    updates = [(query, args) for query, args in connection.executed if query.startswith("UPDATE")]
    assert len(updates) == 1
    query, args = updates[0]
    assert "UPDATE traffic_evidence_snapshots SET req_head=$1" in query
    assert "WHERE id=$2 AND req_head::text=$3" in query
    assert args[1:] == (41, "Authorization: Bearer legacy-token")
    assert args[0].startswith("enc:v1:")
    assert box.open_text(
        SecretColumn("traffic_evidence_snapshots", "req_head"),
        args[0],
    ) == "Authorization: Bearer legacy-token"


@pytest.mark.asyncio
async def test_backfill_encrypts_jsonb_using_cast_and_preserves_canonical_numbers():
    connection = FakeConnection()
    connection.backfill_rows["env"] = [
        (7, '{"token":"legacy","n":1.20}'),
    ]
    box = SecretBox(b"j" * 32)

    count = await _backfill_plaintext(connection, box)

    assert count == 1
    query, args = next(
        (query, args) for query, args in connection.executed if query.startswith("UPDATE")
    )
    assert "UPDATE mcp_servers SET env=$1::jsonb" in query
    assert args[1:] == (7, '{"token":"legacy","n":1.20}')
    assert box.decrypt("mcp_servers.env", __import__("json").loads(args[0])["__artex_enc"]) == (
        '{"n":1.20,"token":"legacy"}'
    )


@pytest.mark.asyncio
async def test_check_secret_key_checks_each_ciphertext_not_only_a_sample():
    first = SecretBox(b"k" * 32)
    column = SecretColumn("traffic_evidence_snapshots", "req_head")
    good = first.seal_text(column, "good")
    bad = SecretBox(b"x" * 32).seal_text(column, "bad")

    connection = FakeConnection()
    connection.check_rows["req_head"] = [(good,), (bad,)]

    with pytest.raises(SecretError, match="authentication failed"):
        await _check_secret_key(connection, first)


def test_tool_exec_secret_backfill_uses_tools_key_primary_key():
    from artex.persistence.secrets import SECRET_COLUMNS, _encrypted_value_query

    spec = next(
        item for item in SECRET_COLUMNS
        if item.column.table == "tools" and item.column.column == "exec"
    )
    assert spec.id_column == "key"
    query = _encrypted_value_query(spec)
    assert "SELECT exec->>'__artex_enc' FROM tools" in query
    assert "AND system=false" in query
