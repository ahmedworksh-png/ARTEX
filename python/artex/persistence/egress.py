"""Operator-approved network egress snapshots and task grant resolution.

Only operator-approved, unexpanded task scope rows grant direct egress. Company
grants are frozen into task_scope_egress at approval time; current company
inventory, agent-written scope rows, and asset inventory are never consulted
to widen a previous approval.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class ScopeEgress:
    kind: str
    value: str


class EgressError(RuntimeError):
    """Raised when an egress snapshot cannot be safely materialized."""


class _Connection(Protocol):
    async def execute(self, query: str, *args: object) -> str: ...
    async def fetch(self, query: str, *args: object) -> list[Any]: ...


_SNAPSHOT_COMPANY_EGRESS_SQL = """
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT $1, e.kind, e.value, e.company_id
FROM (
    SELECT 'domain' AS kind, lower(trim(cs.domain)) AS value, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
      AND cs.approved_by_operator = TRUE
    UNION ALL
    SELECT 'cidr', cs.net::text, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
      AND cs.approved_by_operator = TRUE
) e
WHERE e.value <> ''
ON CONFLICT DO NOTHING
"""


def _normalize_value(kind: str, raw: str) -> str:
    value = raw.strip()
    if kind in {"domain", "exact_host"}:
        value = value.lower()
        if value.startswith("*."):
            value = value[2:]
        if value.startswith("."):
            value = value[1:]
        if value.endswith("."):
            value = value[:-1]
    return value


class TaskEgressStore:
    """Build the exact operator-authorized egress set for one task."""

    def __init__(self, database: Any) -> None:
        self.database = database

    async def snapshot_company_egress(
        self,
        connection: _Connection,
        task_id: int,
        company_ids: tuple[int, ...] | list[int],
    ) -> None:
        """Freeze current operator-approved company scope into task egress.

        This operation must only be called from a committed operator-approval
        path. Passing an existing transaction connection lets callers commit
        the company grant and its egress snapshot atomically.
        """
        if task_id <= 0 or not company_ids:
            return
        if any(isinstance(value, bool) or int(value) <= 0 for value in company_ids):
            raise ValueError("company IDs must be positive integers")
        await connection.execute(
            _SNAPSHOT_COMPANY_EGRESS_SQL,
            task_id,
            [int(value) for value in company_ids],
        )

    async def company_egress_for_task(
        self, task_id: int, company_id: int
    ) -> tuple[ScopeEgress, ...]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT kind, value FROM task_scope_egress
                   WHERE task_id=$1 AND company_id=$2
                   ORDER BY kind, value""",
                task_id,
                company_id,
            )
        return tuple(
            ScopeEgress(kind=str(row[0]), value=str(row[1]))
            for row in rows
        )

    async def task_egress_grants(self, task_id: int) -> tuple[ScopeEgress, ...]:
        """Return deduplicated operator-approved task and frozen-company egress."""
        if task_id <= 0:
            return ()

        seen_domain: set[str] = set()
        seen_exact: set[str] = set()
        seen_cidr: set[str] = set()
        company_ids: list[int] = []
        seen_company: set[int] = set()
        output: list[ScopeEgress] = []

        def add(kind: str, raw: str) -> None:
            value = _normalize_value(kind, raw)
            if not value:
                return
            if kind == "domain":
                seen = seen_domain
            elif kind == "exact_host":
                seen = seen_exact
            elif kind == "cidr":
                seen = seen_cidr
            else:
                return
            if value not in seen:
                seen.add(value)
                output.append(ScopeEgress(kind=kind, value=value))

        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT kind, COALESCE(domain,''), COALESCE(net::text,''),
                          COALESCE(value,''), COALESCE(company_id,0)
                   FROM task_scope
                   WHERE task_id=$1 AND approved_by_operator=true
                     AND COALESCE(expanded,false)=false""",
                task_id,
            )

        for row in rows:
            kind = str(row[0])
            domain, net_value, value = str(row[1]), str(row[2]), str(row[3])
            company_id = int(row[4] or 0)
            if kind == "company":
                if company_id > 0 and company_id not in seen_company:
                    seen_company.add(company_id)
                    company_ids.append(company_id)
            elif kind in {"domain", "root_domain", "subdomain"}:
                add("domain", domain or value)
            elif kind == "exact_host":
                add("exact_host", domain or value)
            elif kind in {"cidr", "ip", "ip_range"}:
                add("cidr", net_value or value)

        for company_id in company_ids:
            entries = await self.company_egress_for_task(task_id, company_id)
            for entry in entries:
                add(entry.kind, entry.value)
        return tuple(output)
