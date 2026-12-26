"""Database-backed initialization and backfill for encrypted ARTEX columns."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from artex.config.secrets import (
    SECRET_PREFIX,
    SEALED_JSON_KEY,
    SecretBox,
    SecretColumn,
    SecretError,
    load_secret_key,
    seal_secret,
)
from artex.persistence.database import SCHEMA_MIGRATION_LOCK_KEY

TRAFFIC_TRACE_DOMAIN = b"artex-traffic-trace"
_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]*$")


@dataclass(frozen=True, slots=True)
class SecretTableColumn:
    column: SecretColumn
    id_column: str = "id"
    row_filter: str = ""

    def __post_init__(self) -> None:
        for identifier in (
            self.column.table,
            self.column.column,
            self.id_column,
        ):
            if not _IDENTIFIER.fullmatch(identifier):
                raise ValueError(f"unsafe SQL identifier: {identifier}")


_SECRET_SETTING_KEYS = (
    "dnslog_config",
    "brave_search_api_key",
    "tavily_search_api_key",
    "keenable_search_api_key",
    "web_search_proxy",
    "global_proxy",
    "proxy_check_url",
)

SECRET_COLUMNS: tuple[SecretTableColumn, ...] = (
    SecretTableColumn(SecretColumn("llm_profiles", "api_key")),
    SecretTableColumn(SecretColumn("llm_profiles", "proxy")),
    SecretTableColumn(SecretColumn("llm_profiles", "custom_headers")),
    SecretTableColumn(SecretColumn("mcp_servers", "env", json_value=True)),
    SecretTableColumn(SecretColumn("task_credentials", "password")),
    SecretTableColumn(SecretColumn("notification_channels", "config", json_value=True)),
    SecretTableColumn(SecretColumn("chat_bridges", "config", json_value=True)),
    SecretTableColumn(
        SecretColumn("tools", "exec", json_value=True),
        id_column="key",
        row_filter=" AND system=false",
    ),
    SecretTableColumn(SecretColumn("traffic_evidence_snapshots", "req_head")),
    SecretTableColumn(SecretColumn("traffic_evidence_snapshots", "resp_head")),
    SecretTableColumn(SecretColumn("traffic_rewrite_rules", "matchers", json_value=True)),
    SecretTableColumn(SecretColumn("traffic_rewrite_rules", "actions", json_value=True)),
    SecretTableColumn(SecretColumn("traffic_tamper_hooks", "matchers", json_value=True)),
    SecretTableColumn(SecretColumn("traffic_tamper_hooks", "source")),
    SecretTableColumn(
        SecretColumn("traffic_tamper_hook_versions", "matchers", json_value=True)
    ),
    SecretTableColumn(SecretColumn("traffic_tamper_hook_versions", "source")),
    SecretTableColumn(SecretColumn("proxy_pool", "address")),
    *(
        SecretTableColumn(
            SecretColumn("settings", "value", setting=key),
            id_column="key",
            row_filter=f" AND key='{key}'",
        )
        for key in _SECRET_SETTING_KEYS
    ),
)


def _value_expression(spec: SecretTableColumn) -> str:
    column = spec.column.column
    if spec.column.json_value:
        return f"{column}->>'{SEALED_JSON_KEY}'"
    return column


def _encrypted_value_query(spec: SecretTableColumn) -> str:
    expression = _value_expression(spec)
    return (
        f"SELECT {expression} FROM {spec.column.table} "
        f"WHERE {expression} LIKE '{SECRET_PREFIX}%'"
        f"{spec.row_filter}"
    )


def _is_sealed(spec: SecretTableColumn, value: str) -> bool:
    if not spec.column.json_value:
        return value.startswith(SECRET_PREFIX)
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return False
    return (
        isinstance(parsed, dict)
        and set(parsed) == {SEALED_JSON_KEY}
        and isinstance(parsed[SEALED_JSON_KEY], str)
        and parsed[SEALED_JSON_KEY].startswith(SECRET_PREFIX)
    )


async def _encrypted_value_count(connection: Any) -> int:
    expressions = [
        f"(SELECT count(*) FROM {spec.column.table} "
        f"WHERE {_value_expression(spec)} LIKE '{SECRET_PREFIX}%'{spec.row_filter})"
        for spec in SECRET_COLUMNS
    ]
    sql = "SELECT " + " + ".join(expressions)
    return int(await connection.fetchval(sql))


async def _check_secret_key(connection: Any, box: SecretBox) -> None:
    """Authenticate every ciphertext; sampling only one row can miss mixed keys."""
    for spec in SECRET_COLUMNS:
        rows = await connection.fetch(_encrypted_value_query(spec))
        for row in rows:
            try:
                box.decrypt(spec.column.aad, str(row[0]))
            except SecretError as exc:
                raise SecretError(
                    f"secret key check {spec.column.aad}: {exc}"
                ) from exc


def _affected_rows(result: str) -> int:
    try:
        return int(result.rsplit(" ", 1)[-1])
    except (ValueError, IndexError):
        return 0


async def _backfill_plaintext(connection: Any, box: SecretBox) -> int:
    total = 0
    for spec in SECRET_COLUMNS:
        table = spec.column.table
        column = spec.column.column
        records = await connection.fetch(
            f"SELECT {spec.id_column}, {column}::text "
            f"FROM {table} WHERE {column} IS NOT NULL{spec.row_filter}"
        )
        for row in records:
            row_id = row[0]
            old_value = str(row[1])
            if _is_sealed(spec, old_value):
                continue
            new_value = seal_secret(spec.column, old_value, box)
            if not _is_sealed(spec, new_value):
                # Empty text, JSON null and {} carry no secret material.
                continue
            cast = "::jsonb" if spec.column.json_value else ""
            result = await connection.execute(
                f"UPDATE {table} SET {column}=$1{cast} "
                f"WHERE {spec.id_column}=$2 AND {column}::text=$3",
                new_value,
                row_id,
                old_value,
            )
            total += _affected_rows(result)
    return total


async def initialize_secrets(
    database: Any,
    key_dir: str | Path,
    *,
    environment: dict[str, str] | None = None,
) -> int:
    """Lock schema initialization, validate the key, backfill, then publish the box."""
    async with database.acquire() as connection:
        locked = False
        try:
            await connection.execute(
                "SELECT pg_advisory_lock($1)", SCHEMA_MIGRATION_LOCK_KEY
            )
            locked = True
            encrypted_count = await _encrypted_value_count(connection)
            key = load_secret_key(
                key_dir,
                environment=environment,
                encrypted_values_exist=encrypted_count > 0,
            )
            box = SecretBox(key)
            await _check_secret_key(connection, box)
            backfilled = await _backfill_plaintext(connection, box)

            # Publish only after every existing ciphertext authenticated and the
            # plaintext backfill finished. A key mismatch never leaves a half-ready DB.
            database.secret_box = box
            database.traffic_trace_key = hmac.new(
                key, TRAFFIC_TRACE_DOMAIN, hashlib.sha256
            ).digest()
            return backfilled
        finally:
            if locked:
                # The lock is session-scoped; unlock the same pooled connection.
                await asyncio.shield(
                    connection.execute(
                        "SELECT pg_advisory_unlock($1)", SCHEMA_MIGRATION_LOCK_KEY
                    )
                )
