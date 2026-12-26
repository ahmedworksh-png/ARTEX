"""Async PostgreSQL pool and startup schema/migration coordination."""

from __future__ import annotations

import asyncio
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, AsyncIterator, Protocol
from urllib.parse import unquote, urlsplit, urlunsplit

try:  # Runtime dependency; import remains optional for migration tooling and tests.
    import asyncpg
except ModuleNotFoundError:  # pragma: no cover - exercised only without runtime extras
    asyncpg = None  # type: ignore[assignment]

from artex.persistence.migrations import Migration, apply_migrations, load_migrations

SCHEMA_MIGRATION_LOCK_KEY = 7_337_741_001
MAX_OPEN_CONNECTIONS = 32
SCHEMA_DEADLOCK_RETRY_DELAYS = (0.1, 0.25, 0.5, 1.0)
DEFAULT_CONNECT_TIMEOUT_SECONDS = 15.0
MAX_CONNECT_TIMEOUT_SECONDS = 24 * 60 * 60.0


class _Connection(Protocol):
    async def execute(self, query: str, *args: object) -> str: ...


class DatabaseOpenError(RuntimeError):
    """Raised when the database cannot be opened or its schema is unsafe."""


class Database:
    """Bounded PostgreSQL pool with Go-compatible schema startup semantics.

    The pool uses MVCC and does not introduce a process-wide write mutex. Schema
    setup is serialized across application instances by a PostgreSQL *session*
    advisory lock pinned to one acquired connection. Each numbered migration
    runs in its own transaction, with the history row committed atomically.
    """

    def __init__(self, pool: Any, migrations: tuple[Migration, ...]) -> None:
        self.pool = pool
        self.migrations = migrations
        self.secret_box: Any | None = None
        self.traffic_trace_key: bytes | None = None
        self._decoy_traffic_checker: Any | None = None

    def set_decoy_traffic_checker(self, checker: Any | None) -> None:
        """Register the traffic-backed decoy checker used by goal revalidation."""
        if checker is not None and not callable(checker):
            raise TypeError("decoy traffic checker must be callable or None")
        self._decoy_traffic_checker = checker

    def decoy_traffic_checker(self) -> Any | None:
        """Return the currently registered decoy checker, if one is configured."""
        return self._decoy_traffic_checker

    @classmethod
    async def open(
        cls,
        dsn: str,
        *,
        schema_path: str | Path | None = None,
        migrations_path: str | Path | None = None,
        initialize: bool = True,
        min_size: int = 1,
        max_size: int = MAX_OPEN_CONNECTIONS,
        connect_timeout: float | None = None,
    ) -> Database:
        if asyncpg is None:
            raise DatabaseOpenError(
                "asyncpg is required; install the ARTEX PostgreSQL runtime dependency"
            )
        if not dsn.strip():
            raise ValueError("PostgreSQL DSN cannot be empty")
        if min_size < 1 or max_size < min_size or max_size > MAX_OPEN_CONNECTIONS:
            raise ValueError(
                f"pool bounds must satisfy 1 <= min_size <= max_size <= {MAX_OPEN_CONNECTIONS}"
            )

        timeout = _connect_timeout(connect_timeout)
        package_root = Path(__file__).resolve().parent
        schema_file = (
            Path(schema_path) if schema_path else package_root / "sql" / "schema.sql"
        )
        migration_dir = (
            Path(migrations_path)
            if migrations_path
            else package_root / "sql" / "migrations"
        )
        try:
            schema_sql = schema_file.read_text(encoding="utf-8")
            migrations = load_migrations(migration_dir)
        except (OSError, UnicodeDecodeError, RuntimeError) as exc:
            raise DatabaseOpenError(f"load database schema/migrations: {exc}") from exc

        pool: Any | None = None
        try:
            provisioning_error = await _ensure_database_exists(dsn, timeout)
            if provisioning_error:
                raise DatabaseOpenError(
                    f"automatic database creation failed for {_safe_dsn(dsn)}: "
                    f"{provisioning_error}"
                )
            pool = await asyncpg.create_pool(
                dsn=dsn,
                min_size=min_size,
                max_size=max_size,
                timeout=timeout,
                max_inactive_connection_lifetime=300.0,
            )
            database = cls(pool, migrations)
            if initialize:
                await database.initialize(schema_sql)
            return database
        except Exception as exc:
            if pool is not None:
                await pool.close()
            if isinstance(exc, (ValueError, DatabaseOpenError)):
                raise
            raise DatabaseOpenError(
                f"open PostgreSQL ({_safe_dsn(dsn)}): {exc}"
            ) from exc

    async def initialize(self, schema_sql: str | None = None) -> None:
        """Apply the idempotent base schema and checksum-verified migrations."""
        if schema_sql is None:
            schema_sql = (
                Path(__file__).resolve().parent / "sql" / "schema.sql"
            ).read_text(encoding="utf-8")

        async with self.pool.acquire() as connection:
            locked = False
            try:
                await connection.execute(
                    "SELECT pg_advisory_lock($1)", SCHEMA_MIGRATION_LOCK_KEY
                )
                locked = True
                await _apply_schema_with_retry(connection, schema_sql)
                await apply_migrations(connection, self.migrations)
            finally:
                if locked:
                    # Keep unlock on the same PostgreSQL session as lock + DDL.
                    await asyncio.shield(
                        connection.execute(
                            "SELECT pg_advisory_unlock($1)", SCHEMA_MIGRATION_LOCK_KEY
                        )
                    )

    async def init_secrets(
        self,
        key_dir: str | Path,
        *,
        environment: dict[str, str] | None = None,
    ) -> int:
        """Initialize at-rest encryption and idempotently backfill legacy secrets."""
        from artex.persistence.secrets import initialize_secrets

        return await initialize_secrets(self, key_dir, environment=environment)

    async def create_exploration(self, description: str, goal: str) -> int:
        """Create an exploration root and return its generated identifier."""
        async with self.acquire() as connection:
            value = await connection.fetchval(
                "INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id",
                description,
                goal,
            )
        return int(value)

    def exploration(self, exploration_id: int) -> Any:
        """Return an exploration-scoped repository handle."""
        from artex.persistence.exploration_extended import ExplorationStore

        return ExplorationStore(self, exploration_id)

    def egress_store(self) -> Any:
        """Return the operator-approved egress snapshot repository."""
        from artex.persistence.egress import TaskEgressStore

        return TaskEgressStore(self)

    def finding_traffic_store(self) -> Any:
        """Return the transactionally locked repository for finding traffic evidence."""
        from artex.persistence.traffic_evidence import FindingTrafficStore

        return FindingTrafficStore(self)

    def finding_store(self) -> Any:
        """Return the PostgreSQL repository for standalone findings."""
        from artex.persistence.findings import FindingStore
        return FindingStore(self)

    def task_scope_store(self) -> Any:
        """Return coverage-only task scope storage; it does not grant network egress."""
        from artex.persistence.task_scope import TaskScopeStore

        return TaskScopeStore(self)

    def lesson_store(self) -> Any:
        """Return task-scoped RSI lesson retrieval, rendering and usage logging."""
        from artex.persistence.lesson_store import LessonStore

        return LessonStore(self)

    def finding_retest_store(self) -> Any:
        """Return the transactional finding retest lifecycle repository."""
        from artex.persistence.finding_retests import FindingRetestStore

        return FindingRetestStore(self)

    def activity_outbox_store(self, exploration_id: int) -> Any:
        """Return the durable worker-activity replay queue for an exploration."""
        from artex.persistence.activity_outbox import ActivityOutboxStore

        return ActivityOutboxStore(self, exploration_id)

    @asynccontextmanager
    async def acquire(self) -> AsyncIterator[Any]:
        """Acquire a pooled connection for one operation."""
        async with self.pool.acquire() as connection:
            yield connection

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[Any]:
        """Acquire a connection and expose an explicit transaction boundary."""
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                yield connection

    async def close(self) -> None:
        await self.pool.close()

    async def __aenter__(self) -> Database:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.close()


def _connect_timeout(override: float | None) -> float:
    if override is not None:
        value = float(override)
        if not 0 < value <= MAX_CONNECT_TIMEOUT_SECONDS:
            raise ValueError("PostgreSQL connect timeout must be > 0 and <= 24 hours")
        return value

    raw = os.getenv("ARTEX_PG_CONNECT_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_CONNECT_TIMEOUT_SECONDS
    try:
        value = _parse_go_duration(raw)
    except ValueError:
        return DEFAULT_CONNECT_TIMEOUT_SECONDS
    if not 0 < value <= MAX_CONNECT_TIMEOUT_SECONDS:
        return DEFAULT_CONNECT_TIMEOUT_SECONDS
    return value


def _parse_go_duration(raw: str) -> float:
    """Parse the duration forms accepted by Go time.ParseDuration or seconds."""
    if re.fullmatch(r"[0-9]+", raw):
        return float(raw)
    units = {
        "ns": 1e-9,
        "us": 1e-6,
        "µs": 1e-6,
        "ms": 1e-3,
        "s": 1.0,
        "m": 60.0,
        "h": 3600.0,
    }
    token = re.compile(r"([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)")
    position = 0
    total = 0.0
    for match in token.finditer(raw):
        if match.start() != position:
            raise ValueError("invalid Go duration")
        total += float(match.group(1)) * units[match.group(2)]
        position = match.end()
    if position != len(raw) or position == 0:
        raise ValueError("invalid Go duration")
    return total


async def _ensure_database_exists(dsn: str, timeout: float) -> str | None:
    """Best-effort maintenance-database provisioning before opening the target.

    Failure to reach the maintenance database is not treated as proof that the
    target database is unusable. Once the maintenance connection succeeds,
    however, a failed CREATE DATABASE is a real provisioning error. Identifiers
    are quoted by doubling embedded quotes; they are never interpolated raw.
    """
    if asyncpg is None:
        return None
    try:
        parsed = urlsplit(dsn)
        if parsed.scheme not in ("postgres", "postgresql"):
            return None
        database_name = unquote(parsed.path.lstrip("/"))
        if not database_name or database_name == "postgres":
            return None
    except ValueError:
        return None

    maintenance_dsn = urlunsplit(
        (parsed.scheme, parsed.netloc, "/postgres", parsed.query, "")
    )
    try:
        connection = await asyncpg.connect(dsn=maintenance_dsn, timeout=timeout)
    except Exception:
        # A maintenance-database connection is best effort. The target connection
        # below remains authoritative for whether ARTEX can start.
        return None

    try:
        exists = await connection.fetchval(
            "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
            database_name,
        )
        if not exists:
            identifier = '"' + database_name.replace('"', '""') + '"'
            await connection.execute(f"CREATE DATABASE {identifier}")
        return None
    except Exception as exc:
        return str(exc)
    finally:
        await connection.close()


async def _apply_schema_with_retry(
    connection: _Connection, schema_sql: str
) -> None:
    for attempt in range(len(SCHEMA_DEADLOCK_RETRY_DELAYS) + 1):
        try:
            await connection.execute(schema_sql)
            return
        except Exception as exc:
            if (
                getattr(exc, "sqlstate", None) != "40P01"
                or attempt >= len(SCHEMA_DEADLOCK_RETRY_DELAYS)
            ):
                raise
            await asyncio.sleep(SCHEMA_DEADLOCK_RETRY_DELAYS[attempt])


def _safe_dsn(dsn: str) -> str:
    from artex.config.redact import redact

    return redact(dsn)
