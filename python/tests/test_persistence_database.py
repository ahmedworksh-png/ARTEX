from __future__ import annotations

import asyncio

import pytest

from artex.persistence.database import (
    Database,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    MAX_CONNECT_TIMEOUT_SECONDS,
    MAX_OPEN_CONNECTIONS,
    SCHEMA_DEADLOCK_RETRY_DELAYS,
    SCHEMA_MIGRATION_LOCK_KEY,
    _apply_schema_with_retry,
    _connect_timeout,
    _parse_go_duration,
    _safe_dsn,
)


def test_go_duration_parser_accepts_seconds_and_compound_go_units() -> None:
    assert _parse_go_duration("12") == 12.0
    assert _parse_go_duration("30s") == 30.0
    assert _parse_go_duration("1m30s") == 90.0
    assert _parse_go_duration("250ms") == 0.25
    assert _parse_go_duration("1h2m3.5s") == 3723.5
    with pytest.raises(ValueError):
        _parse_go_duration("30 seconds")


def test_connect_timeout_matches_go_default_and_bounds(monkeypatch) -> None:
    monkeypatch.delenv("ARTEX_PG_CONNECT_TIMEOUT", raising=False)
    assert _connect_timeout(None) == DEFAULT_CONNECT_TIMEOUT_SECONDS
    monkeypatch.setenv("ARTEX_PG_CONNECT_TIMEOUT", "45s")
    assert _connect_timeout(None) == 45.0
    monkeypatch.setenv("ARTEX_PG_CONNECT_TIMEOUT", "-1")
    assert _connect_timeout(None) == DEFAULT_CONNECT_TIMEOUT_SECONDS
    monkeypatch.setenv("ARTEX_PG_CONNECT_TIMEOUT", str(MAX_CONNECT_TIMEOUT_SECONDS + 1))
    assert _connect_timeout(None) == DEFAULT_CONNECT_TIMEOUT_SECONDS
    with pytest.raises(ValueError):
        _connect_timeout(MAX_CONNECT_TIMEOUT_SECONDS + 1)


def test_database_runtime_constants_match_go_pool_and_advisory_lock() -> None:
    assert MAX_OPEN_CONNECTIONS == 32
    assert SCHEMA_MIGRATION_LOCK_KEY == 7_337_741_001
    assert SCHEMA_DEADLOCK_RETRY_DELAYS == (0.1, 0.25, 0.5, 1.0)


def test_startup_errors_redact_database_password() -> None:
    assert _safe_dsn("postgres://user:secret@db.local:5432/artex") == (
        "postgres://user:%2A%2A%2A%2A@db.local:5432/artex"
    )


@pytest.mark.asyncio
async def test_schema_deadlock_retry_uses_the_go_backoff_schedule(monkeypatch) -> None:
    waits: list[float] = []

    async def fake_sleep(delay: float) -> None:
        waits.append(delay)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class Deadlock(Exception):
        sqlstate = "40P01"

    class Connection:
        def __init__(self) -> None:
            self.calls = 0

        async def execute(self, _query: str) -> str:
            self.calls += 1
            if self.calls < 3:
                raise Deadlock("deadlock detected")
            return "OK"

    connection = Connection()
    await _apply_schema_with_retry(connection, "CREATE TABLE test (id INT)")
    assert connection.calls == 3
    assert waits == [0.1, 0.25]


@pytest.mark.asyncio
async def test_non_deadlock_schema_failure_is_not_retried(monkeypatch) -> None:
    calls = 0

    async def fake_sleep(_delay: float) -> None:
        raise AssertionError("unexpected retry")

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    class Connection:
        async def execute(self, _query: str) -> str:
            nonlocal calls
            calls += 1
            raise RuntimeError("syntax error")

    with pytest.raises(RuntimeError, match="syntax error"):
        await _apply_schema_with_retry(Connection(), "BAD SQL")
    assert calls == 1
