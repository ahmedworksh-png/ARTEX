"""PostgreSQL persistence infrastructure and migration contracts."""

from artex.persistence.database import (
    Database,
    DatabaseOpenError,
    MAX_OPEN_CONNECTIONS,
    SCHEMA_MIGRATION_LOCK_KEY,
)
from artex.persistence.migrations import (
    Migration,
    MigrationError,
    apply_migrations,
    load_migrations,
    validate_migration_history,
)

__all__ = [
    "Database",
    "DatabaseOpenError",
    "MAX_OPEN_CONNECTIONS",
    "Migration",
    "MigrationError",
    "SCHEMA_MIGRATION_LOCK_KEY",
    "apply_migrations",
    "load_migrations",
    "validate_migration_history",
]
