"""Checksum-pinned PostgreSQL migration discovery and application."""

from __future__ import annotations

import hashlib
import re
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

_MIGRATION_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str
    checksum: str


class MigrationError(RuntimeError):
    """Raised when the migration set or database history is unsafe to apply."""


class _MigrationConnection(Protocol):
    async def execute(self, query: str, *args: object) -> str: ...
    async def fetch(self, query: str, *args: object) -> list[object]: ...
    def transaction(self) -> AbstractAsyncContextManager[object]: ...


def load_migrations(directory: str | Path) -> tuple[Migration, ...]:
    """Load SQL migrations in version order, rejecting ambiguous or malformed files."""
    root = Path(directory)
    try:
        entries = sorted(root.iterdir(), key=lambda path: path.name)
    except OSError as exc:
        raise MigrationError(f"read migrations: {exc}") from exc

    output: list[Migration] = []
    seen: dict[int, str] = {}
    for path in entries:
        if path.is_dir() or path.suffix != ".sql":
            continue
        match = _MIGRATION_NAME.fullmatch(path.name)
        if match is None:
            raise MigrationError(
                f"migration file {path.name}: name must be NNNN_slug.sql"
            )
        version = int(match.group(1))
        if version == 0:
            raise MigrationError(f"migration file {path.name}: version must be > 0")
        previous = seen.get(version)
        if previous is not None:
            raise MigrationError(
                f"migration version {version:04d} is used by both {previous} and {path.name}"
            )
        seen[version] = path.name
        try:
            raw = path.read_bytes()
            sql = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise MigrationError(f"read migration {path.name}: {exc}") from exc
        output.append(
            Migration(
                version=version,
                name=path.name,
                sql=sql,
                checksum=hashlib.sha256(raw).hexdigest(),
            )
        )
    return tuple(sorted(output, key=lambda item: item.version))


def validate_migration_history(
    migrations: tuple[Migration, ...], applied_rows: list[object]
) -> tuple[Migration, ...]:
    """Validate applied migration identity and return only the safe pending suffix.

    Applied rows may be asyncpg Records, mappings, or tuple-like test records.
    The SQL query always returns (version, name, checksum) in version order.
    """
    available = {item.version: item for item in migrations}
    applied: dict[int, tuple[str, str]] = {}
    for row in applied_rows:
        try:
            if hasattr(row, "keys"):
                version = int(row["version"])
                name = str(row["name"] or "")
                checksum = str(row["checksum"] or "")
            else:
                version, name, checksum = row  # type: ignore[misc]
                version, name, checksum = int(version), str(name or ""), str(checksum or "")
        except (KeyError, TypeError, ValueError) as exc:
            raise MigrationError(f"invalid schema_migrations row: {exc}") from exc
        if version in applied:
            raise MigrationError(f"database contains duplicate migration version {version:04d}")
        applied[version] = (name, checksum)

    for version in sorted(applied):
        name, checksum = applied[version]
        migration = available.get(version)
        if migration is None:
            raise MigrationError(
                f"migration {version:04d} ({name}) is applied in the database but missing from this binary"
            )
        if name != migration.name:
            raise MigrationError(
                f"migration {version:04d}: database records file {name} but this binary has {migration.name}"
            )
        if checksum != migration.checksum:
            raise MigrationError(
                f"migration {version:04d} ({migration.name}): checksum changed since it was applied; "
                "published migrations must not be edited"
            )

    if applied:
        newest = max(applied)
        for migration in migrations:
            if migration.version not in applied and migration.version < newest:
                newest_name = applied[newest][0]
                raise MigrationError(
                    f"migration {migration.name} ({migration.version:04d}) is older than the "
                    f"applied migration {newest_name} ({newest:04d}); migrations must be appended, never inserted"
                )
    return tuple(item for item in migrations if item.version not in applied)


async def apply_migrations(
    connection: _MigrationConnection,
    migrations: tuple[Migration, ...],
) -> None:
    """Apply pending migrations atomically with their checksum records."""
    await connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT,
            checksum TEXT,
            applied_at TIMESTAMPTZ DEFAULT now()
        )
        """
    )
    rows = await connection.fetch(
        "SELECT version, COALESCE(name, '') AS name, COALESCE(checksum, '') AS checksum "
        "FROM schema_migrations ORDER BY version"
    )
    pending = validate_migration_history(migrations, rows)
    for migration in pending:
        async with connection.transaction():
            await connection.execute(migration.sql)
            await connection.execute(
                "INSERT INTO schema_migrations(version, name, checksum) VALUES ($1, $2, $3)",
                migration.version,
                migration.name,
                migration.checksum,
            )
