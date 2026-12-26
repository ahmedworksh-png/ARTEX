from __future__ import annotations

from datetime import datetime, timezone
import sqlite3

import pytest

from artex.traffic.replay import (
    MAX_REPLAY_ROWS,
    ReplayCapturedStore,
    ReplayLookupError,
)


def _database(path):
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE exchanges (
            id TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            task_id TEXT NOT NULL DEFAULT '',
            incomplete INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    connection.commit()
    connection.close()


def _insert(path, rows):
    connection = sqlite3.connect(path)
    connection.executemany(
        """
        INSERT INTO exchanges(id,ts,method,url,task_id,incomplete)
        VALUES(?,?,?,?,?,?)
        """,
        rows,
    )
    connection.commit()
    connection.close()


def _since():
    return datetime.fromtimestamp(100, timezone.utc)


def test_replay_captured_matches_owner_method_origin_path_and_effective_port(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    _insert(
        path,
        [
            ("other-owner", 110, "GET", "https://api.example.test/a", "retest-2", 0),
            ("other-scheme", 111, "GET", "http://api.example.test/a", "retest-1", 0),
            ("other-port", 112, "GET", "https://api.example.test:444/a", "retest-1", 0),
            ("other-path", 113, "GET", "https://api.example.test/a/b", "retest-1", 0),
            ("incomplete", 114, "GET", "https://api.example.test/a", "retest-1", 1),
            ("too-old", 99, "GET", "https://api.example.test/a", "retest-1", 0),
            ("match", 120, "get", "https://API.EXAMPLE.TEST:443/a?different=1", "retest-1", 0),
        ],
    )

    store = ReplayCapturedStore(path)
    assert store.replay_captured(
        "GET",
        "https://api.example.test/a?original=1",
        "retest-1",
        _since(),
    )


def test_replay_captured_matches_decoded_path_but_not_different_path(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    _insert(
        path,
        [
            ("same-decoded-path", 110, "GET", "https://api.example.test/a/%2F/b", "retest-1", 0),
        ],
    )
    store = ReplayCapturedStore(path)

    assert store.replay_captured(
        "GET",
        "https://api.example.test/a///b",
        "retest-1",
        _since(),
    )
    assert not store.replay_captured(
        "GET",
        "https://api.example.test/a/%2F/c",
        "retest-1",
        _since(),
    )


def test_replay_captured_does_not_match_a_different_task_or_retest(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    _insert(
        path,
        [
            ("source-task", 110, "GET", "https://api.example.test/a", "task-9", 0),
            ("another-retest", 111, "GET", "https://api.example.test/a", "retest-52", 0),
        ],
    )
    store = ReplayCapturedStore(path)

    assert not store.replay_captured(
        "GET", "https://api.example.test/a", "retest-51", _since()
    )


def test_replay_captured_paginates_past_page_limit(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    rows = [
        (
            f"row-{index:05d}",
            110 + index,
            "GET",
            f"https://other-{index}.example.test/a",
            "retest-51",
            0,
        )
        for index in range(MAX_REPLAY_ROWS + 5)
    ]
    rows.append((
        "last-match",
        110 + MAX_REPLAY_ROWS + 6,
        "GET",
        "https://api.example.test/a",
        "retest-51",
        0,
    ))
    _insert(path, rows)

    store = ReplayCapturedStore(path, page_size=MAX_REPLAY_ROWS)
    assert store.replay_captured(
        "GET", "https://api.example.test/a", "retest-51", _since()
    )


def test_replay_captured_rejects_missing_owner_invalid_urls_and_naive_time(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    store = ReplayCapturedStore(path)

    with pytest.raises(ValueError, match="retest owner"):
        store.replay_captured("GET", "https://api.example.test/a", " ", _since())
    with pytest.raises(ValueError, match="usable HTTP URL"):
        store.replay_captured("GET", "javascript:alert(1)", "retest-51", _since())
    with pytest.raises(ValueError, match="invalid percent escape"):
        store.replay_captured("GET", "https://api.example.test/%ZZ", "retest-51", _since())
    with pytest.raises(ValueError, match="offset-aware"):
        store.replay_captured(
            "GET",
            "https://api.example.test/a",
            "retest-51",
            datetime(2026, 12, 26),
        )


def test_replay_captured_never_creates_a_missing_index(tmp_path):
    path = tmp_path / "missing.db"
    store = ReplayCapturedStore(path)
    with pytest.raises(ReplayLookupError, match="does not exist"):
        store.replay_captured(
            "GET",
            "https://api.example.test/a",
            "retest-51",
            _since(),
        )
    assert not path.exists()


@pytest.mark.asyncio
async def test_async_replay_probe_uses_same_owner_and_timestamp_rules(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    _insert(
        path,
        [
            ("same-owner", 120, "POST", "https://api.example.test/orders/7", "retest-51", 0),
        ],
    )

    store = ReplayCapturedStore(path)
    assert await store.probe(
        "POST",
        "https://api.example.test/orders/7",
        "retest-51",
        _since(),
    )
    assert not await store.probe(
        "POST",
        "https://api.example.test/orders/7",
        "retest-52",
        _since(),
    )


def test_replay_captured_opens_database_read_only(tmp_path):
    path = tmp_path / "traffic.db"
    _database(path)
    store = ReplayCapturedStore(path)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as connection:
            connection.execute(
                "INSERT INTO exchanges(id,ts,method,url,task_id,incomplete) VALUES('x',1,'GET','https://x.test','retest-1',0)"
            )
