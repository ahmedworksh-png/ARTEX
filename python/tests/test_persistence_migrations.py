from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from artex.persistence.migrations import (
    Migration,
    MigrationError,
    apply_migrations,
    load_migrations,
    validate_migration_history,
)


def _migration(version: int, name: str, sql: str) -> Migration:
    import hashlib
    return Migration(version, name, sql, hashlib.sha256(sql.encode()).hexdigest())


def test_load_migrations_orders_versions_and_hashes_raw_file_bytes(tmp_path: Path) -> None:
    (tmp_path / "0002_second.sql").write_text("SELECT 2;\\n", encoding="utf-8")
    (tmp_path / "0001_first.sql").write_text("SELECT 1;\\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("ignored", encoding="utf-8")
    loaded = load_migrations(tmp_path)
    assert [item.version for item in loaded] == [1, 2]
    assert loaded[0].name == "0001_first.sql"
    assert loaded[0].checksum == _migration(1, "0001_first.sql", "SELECT 1;\\n").checksum


def test_load_migrations_rejects_bad_names_zero_and_duplicate_versions(tmp_path: Path) -> None:
    (tmp_path / "bad-name.sql").write_text("SELECT 1;", encoding="utf-8")
    with pytest.raises(MigrationError, match="NNNN_slug.sql"):
        load_migrations(tmp_path)
    (tmp_path / "bad-name.sql").unlink()
    (tmp_path / "0000_zero.sql").write_text("SELECT 0;", encoding="utf-8")
    with pytest.raises(MigrationError, match="version must be > 0"):
        load_migrations(tmp_path)
    (tmp_path / "0000_zero.sql").unlink()
    (tmp_path / "0001_first.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "0001_second.sql").write_text("SELECT 2;", encoding="utf-8")
    with pytest.raises(MigrationError, match="used by both"):
        load_migrations(tmp_path)


def test_validate_migration_history_rejects_missing_or_changed_files() -> None:
    first = _migration(1, "0001_first.sql", "SELECT 1;")
    second = _migration(2, "0002_second.sql", "SELECT 2;")
    with pytest.raises(MigrationError, match="missing from this binary"):
        validate_migration_history((first, second), [(3, "0003_future.sql", "abc")])
    with pytest.raises(MigrationError, match="records file"):
        validate_migration_history((first, second), [(1, "0001_renamed.sql", first.checksum)])
    with pytest.raises(MigrationError, match="checksum changed"):
        validate_migration_history((first, second), [(1, first.name, "wrong")])


def test_validate_migration_history_rejects_inserted_older_migration() -> None:
    first = _migration(1, "0001_first.sql", "SELECT 1;")
    second = _migration(2, "0002_second.sql", "SELECT 2;")
    third = _migration(3, "0003_third.sql", "SELECT 3;")
    with pytest.raises(MigrationError, match="must be appended, never inserted"):
        validate_migration_history((first, second, third), [(2, second.name, second.checksum)])
    assert validate_migration_history(
        (first, second, third), [(1, first.name, first.checksum)]
    ) == (second, third)


class _FakeConnection:
    def __init__(self) -> None:
        self.statements: list[tuple[str, tuple[object, ...]]] = []
        self.rows: list[tuple[int, str, str]] = []

    async def execute(self, query: str, *args: object) -> str:
        self.statements.append((query, args))
        if query.startswith("INSERT INTO schema_migrations"):
            self.rows.append((int(args[0]), str(args[1]), str(args[2])))
        return "OK"

    async def fetch(self, query: str, *args: object) -> list[object]:
        return list(self.rows)

    @asynccontextmanager
    async def transaction(self):
        yield self


@pytest.mark.asyncio
async def test_apply_migrations_records_each_hash_with_its_sql() -> None:
    conn = _FakeConnection()
    first = _migration(1, "0001_first.sql", "SELECT 1;")
    second = _migration(2, "0002_second.sql", "SELECT 2;")
    await apply_migrations(conn, (first, second))
    assert [row[0] for row in conn.rows] == [1, 2]
    assert conn.rows[0][2] == first.checksum
    assert conn.rows[1][2] == second.checksum
    assert any(sql == first.sql for sql, _ in conn.statements)
    assert any(sql == second.sql for sql, _ in conn.statements)


@pytest.mark.asyncio
async def test_apply_migrations_is_idempotent_for_an_unchanged_history() -> None:
    conn = _FakeConnection()
    migration = _migration(1, "0001_first.sql", "SELECT 1;")
    await apply_migrations(conn, (migration,))
    count = len(conn.statements)
    await apply_migrations(conn, (migration,))
    assert len(conn.rows) == 1
    assert len(conn.statements) == count + 1


def test_bundled_schema_migrations_are_contiguous_and_current() -> None:
    root = Path(__file__).parents[1] / "artex" / "persistence" / "sql"
    if not root.joinpath("schema.sql").exists():
        pytest.skip("upstream PostgreSQL schema has not been materialized in this local workspace")
    migrations = load_migrations(root / "migrations")
    assert len(migrations) == 49
    assert migrations[0].name == "0001_llm_records.sql"
    assert migrations[-1].name == "0049_drop_unused_indexes.sql"
    assert [item.version for item in migrations] == list(range(1, 50))
    assert (root / "schema.sql").stat().st_size > 100_000
