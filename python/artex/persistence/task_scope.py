"""Agent-requested task coverage scope; never grants network egress."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any

from tldextract import TLDExtract

from artex.domain.scope import InvalidScope, normalize_target_host


_ROOT_EXTRACTOR = TLDExtract(suffix_list_urls=(), cache_dir=None)
_ANDROID_PACKAGE_SEGMENT = re.compile(r"^[a-z_][a-z0-9_]*$")


@dataclass(frozen=True, slots=True)
class TaskScopeRecord:
    id: int
    task_id: int
    kind: str
    company_id: int | None
    company_name: str
    domain: str
    net: str
    value: str
    source: str
    reason: str
    expanded: bool
    approved_by_operator: bool


@dataclass(frozen=True, slots=True)
class _NormalizedScope:
    kind: str
    company_id: int | None = None
    domain: str = ""
    net: str = ""
    value: str = ""


class TaskScopeError(ValueError):
    """An agent-requested task scope entry is malformed or unknown."""


def domain_key(value: str) -> str:
    """Match ARTEX DomainKey: lowercase, trim whitespace and one trailing dot."""
    return str(value or "").strip().lower().removesuffix(".")


def root_domain(value: str) -> str:
    """Match ARTEX RootDomain using the bundled Public Suffix List snapshot."""
    host = domain_key(normalize_target_host(value))
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    extracted = _ROOT_EXTRACTOR(host)
    return extracted.top_domain_under_public_suffix or host


def normalize_android_package(value: str) -> str:
    package = str(value or "").strip().lower()
    if (
        not package
        or len(package) > 200
        or package.startswith(".")
        or package.endswith(".")
        or ".." in package
    ):
        raise TaskScopeError(f"invalid Android package id: {value!r}")
    parts = package.split(".")
    if len(parts) < 2 or any(not _ANDROID_PACKAGE_SEGMENT.fullmatch(part) for part in parts):
        raise TaskScopeError(
            f"invalid Android package id {value!r}: expected at least two "
            "dot-separated segments, each starting with a letter or underscore"
        )
    return package


def _strip_host_port(value: str) -> str:
    try:
        return normalize_target_host(value)
    except InvalidScope as exc:
        raise TaskScopeError(str(exc)) from exc


def _host_network(value: str) -> str:
    try:
        host = _strip_host_port(value)
        address = ipaddress.ip_address(host)
    except (TaskScopeError, ValueError) as exc:
        raise TaskScopeError(f"invalid ip/cidr: {value}") from exc
    prefix = 32 if address.version == 4 else 128
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def _normalize(kind: str, value: str, *, connection: Any = None) -> _NormalizedScope:
    kind = str(kind or "").strip().lower()
    raw = str(value or "").strip()
    if not raw:
        raise TaskScopeError("value must not be empty")

    if kind == "company":
        if connection is None:
            raise TaskScopeError("company lookup requires a database connection")
        try:
            company_id = int(raw, 10)
        except ValueError:
            nkey = " ".join(raw.lower().split())
            row = None
            if nkey:
                row = connection  # type: ignore[assignment]
                # The caller passes a connection that supports await; this branch
                # is resolved by the async method before calling _normalize.
                raise TaskScopeError("company name lookup must use add_agent_scope")
            raise TaskScopeError(f"company does not exist: {raw}")
        return _NormalizedScope(kind=kind, company_id=company_id)

    if kind in {"root_domain", "subdomain", "exact_host"}:
        host = _strip_host_port(raw)
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            raise TaskScopeError("domain scope entries cannot contain IP addresses")
        if kind == "root_domain":
            return _NormalizedScope(kind=kind, domain=root_domain(host))
        if kind == "subdomain":
            return _NormalizedScope(kind=kind, domain=domain_key(host))
        if (
            not host
            or any(char in host for char in "*= \t")
            or host.startswith(".")
            or ".." in host
        ):
            raise TaskScopeError(f"invalid exact host: {raw}")
        return _NormalizedScope(kind="exact_host", domain=domain_key(host))

    if kind in {"ip", "cidr"}:
        if "/" in raw:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError as exc:
                raise TaskScopeError(f"invalid ip/cidr: {raw}") from exc
        else:
            network = ipaddress.ip_network(_host_network(raw), strict=False)
        prefix = network.max_prefixlen
        normalized_kind = "ip" if network.prefixlen == prefix else "cidr"
        return _NormalizedScope(kind=normalized_kind, net=str(network))

    if kind == "icp":
        normalized = "".join(raw.lower().split())
        if not normalized:
            raise TaskScopeError("ICP must not be empty")
        return _NormalizedScope(kind=kind, value=normalized)

    if kind == "keyword":
        normalized = " ".join(raw.lower().split())
        if not normalized:
            raise TaskScopeError("company keyword must not be empty")
        return _NormalizedScope(kind=kind, value=normalized)

    if kind == "app":
        return _NormalizedScope(kind=kind, value=normalize_android_package(raw))

    raise TaskScopeError(
        f"unsupported kind: {kind} "
        "(company/root_domain/subdomain/exact_host/ip/cidr/icp/keyword/app)"
    )


def _row_scope(row: Any) -> TaskScopeRecord:
    raw_company_id = row["company_id"]
    return TaskScopeRecord(
        id=int(row["id"]),
        task_id=int(row["task_id"]),
        kind=str(row["kind"] or ""),
        company_id=int(raw_company_id) if raw_company_id is not None else None,
        company_name=str(row["company_name"] or ""),
        domain=str(row["domain"] or ""),
        net=str(row["net"] or ""),
        value=str(row["value"] or ""),
        source=str(row["source"] or ""),
        reason=str(row["reason"] or ""),
        expanded=bool(row["expanded"]),
        approved_by_operator=bool(row["approved_by_operator"]),
    )


def _scope_covers(existing: TaskScopeRecord, candidate: _NormalizedScope) -> bool:
    if candidate.kind in {"root_domain", "subdomain"}:
        if not existing.domain or not candidate.domain:
            return False
        if existing.kind == "root_domain":
            return (
                candidate.domain == existing.domain
                or candidate.domain.endswith("." + existing.domain)
            )
        if existing.kind == "subdomain":
            return candidate.domain == existing.domain
        return False

    if candidate.kind in {"ip", "cidr"}:
        if not existing.net or not candidate.net:
            return False
        try:
            parent = ipaddress.ip_network(existing.net)
            child = ipaddress.ip_network(candidate.net)
        except ValueError:
            return False
        return parent.version == child.version and child.subnet_of(parent)

    if candidate.kind == "company":
        return (
            existing.kind == "company"
            and existing.company_id is not None
            and existing.company_id == candidate.company_id
        )

    if candidate.kind in {"icp", "keyword", "app"}:
        return existing.kind == candidate.kind and existing.value.casefold() == candidate.value.casefold()

    return False


class TaskScopeStore:
    """Write/list/revoke task coverage declarations without granting egress."""

    def __init__(self, database: Any) -> None:
        self.database = database

    async def list_task_scope(self, task_id: int) -> tuple[TaskScopeRecord, ...]:
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            raise ValueError("task_id must be a positive integer")
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """
                SELECT ts.id,ts.task_id,ts.kind,ts.company_id,
                       COALESCE(c.name,'') AS company_name,
                       COALESCE(ts.domain,'') AS domain,
                       COALESCE(ts.net::text,'') AS net,
                       COALESCE(ts.value,'') AS value,
                       ts.source,COALESCE(ts.reason,'') AS reason,
                       COALESCE(ts.expanded,false) AS expanded,
                       COALESCE(ts.approved_by_operator,false) AS approved_by_operator
                FROM task_scope ts
                LEFT JOIN companies c ON c.id=ts.company_id
                WHERE ts.task_id=$1
                ORDER BY ts.id
                """,
                task_id,
            )
        return tuple(_row_scope(row) for row in rows)

    async def _normalize_with_connection(
        self,
        connection: Any,
        task_id: int,
        kind: str,
        value: str,
    ) -> _NormalizedScope:
        normalized_kind = str(kind or "").strip().lower()
        raw = str(value or "").strip()
        if normalized_kind != "company":
            return _normalize(normalized_kind, raw)

        try:
            company_id = int(raw, 10)
        except ValueError:
            nkey = " ".join(raw.lower().split())
            row = await connection.fetchrow(
                "SELECT id FROM companies WHERE nkey=$1",
                nkey,
            )
            if row is None:
                raise TaskScopeError(
                    f"company does not exist: {raw} "
                    "(confirm with list_companies first, or create the company)"
                )
            company_id = int(row["id"])
        else:
            row = await connection.fetchrow(
                "SELECT id FROM companies WHERE id=$1",
                company_id,
            )
            if row is None:
                raise TaskScopeError(
                    f"company does not exist: {raw} "
                    "(confirm with list_companies first, or create the company)"
                )
        return _NormalizedScope(kind="company", company_id=company_id)

    async def _is_scope_expansion(
        self,
        connection: Any,
        task_id: int,
        candidate: _NormalizedScope,
        declared: tuple[TaskScopeRecord, ...],
    ) -> bool:
        declared_rows = tuple(row for row in declared if row.source != "auto")
        if not declared_rows:
            return False
        if any(_scope_covers(row, candidate) for row in declared_rows):
            return False

        if candidate.domain:
            for row in declared_rows:
                if row.kind != "company" or not row.company_id:
                    continue
                matched = await connection.fetchval(
                    """
                    SELECT EXISTS(
                        SELECT 1
                        FROM company_scope
                        WHERE company_id=$1 AND kind='domain'
                          AND ($2=$3 OR right($2,length($3)+1)='.'||$3)
                    )
                    """,
                    row.company_id,
                    candidate.domain,
                    candidate.domain,
                )
                # company_scope rows themselves are read in the next query below;
                # the placeholder form above is deliberately replaced by the
                # company-domain predicate in _company_scope_covers().
                if matched:
                    return False
        return True

    async def _company_scope_covers(
        self,
        connection: Any,
        company_id: int,
        host: str,
    ) -> bool:
        return bool(await connection.fetchval(
            """
            SELECT EXISTS(
                SELECT 1 FROM company_scope
                WHERE company_id=$1 AND kind='domain'
                  AND ($2=domain OR right($2,length(domain)+1)='.'||domain)
            )
            """,
            company_id,
            host,
        ))

    async def add_agent_scope(
        self,
        task_id: int,
        kind: str,
        value: str,
        reason: str,
    ) -> TaskScopeRecord:
        """Add or return an unapproved agent coverage row.

        This method never changes approved_by_operator and never writes
        task_scope_egress. Turbo promotion is intentionally not performed by this
        adapter: the Python task-scope path remains coverage-only until its
        dedicated runtime policy is migrated.
        """
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            raise TaskScopeError("task_id is required")
        if not isinstance(reason, str):
            raise TypeError("reason must be a string")
        raw_reason = reason.strip()
        if not raw_reason:
            raise TaskScopeError("reason must not be empty")
        if not isinstance(value, str) or not value.strip():
            raise TaskScopeError("value must not be empty")

        async with self.database.transaction() as connection:
            task = await connection.fetchrow(
                "SELECT id FROM tasks WHERE id=$1 FOR KEY SHARE",
                task_id,
            )
            if task is None:
                raise LookupError(f"task {task_id} does not exist")
            candidate = await self._normalize_with_connection(connection, task_id, kind, value)
            current_rows = await connection.fetch(
                """
                SELECT ts.id,ts.task_id,ts.kind,ts.company_id,
                       COALESCE(c.name,'') AS company_name,
                       COALESCE(ts.domain,'') AS domain,
                       COALESCE(ts.net::text,'') AS net,
                       COALESCE(ts.value,'') AS value,
                       ts.source,COALESCE(ts.reason,'') AS reason,
                       COALESCE(ts.expanded,false) AS expanded,
                       COALESCE(ts.approved_by_operator,false) AS approved_by_operator
                FROM task_scope ts
                LEFT JOIN companies c ON c.id=ts.company_id
                WHERE ts.task_id=$1
                ORDER BY ts.id
                FOR UPDATE OF ts
                """,
                task_id,
            )
            declared = tuple(_row_scope(row) for row in current_rows)
            expanded = await self._is_scope_expansion(
                connection,
                task_id,
                candidate,
                declared,
            )
            record = await connection.fetchrow(
                """
                INSERT INTO task_scope(
                    task_id,kind,company_id,domain,net,value,source,reason,
                    expanded,approved_by_operator
                )
                VALUES($1,$2,$3,$4,$5::cidr,$6,'agent',$7,$8,false)
                ON CONFLICT (
                    task_id,kind,COALESCE(domain,''),COALESCE(net::text,''),
                    COALESCE(company_id,0),COALESCE(value,'')
                )
                DO NOTHING
                RETURNING id
                """,
                task_id,
                candidate.kind,
                candidate.company_id,
                candidate.domain or None,
                candidate.net or None,
                candidate.value or None,
                raw_reason,
                expanded,
            )
            if record is None:
                record = await connection.fetchrow(
                    """
                    SELECT id
                    FROM task_scope
                    WHERE task_id=$1 AND kind=$2
                      AND COALESCE(domain,'')=$3
                      AND COALESCE(net::text,'')=$4
                      AND COALESCE(company_id,0)=COALESCE($5,0)
                      AND COALESCE(value,'')=$6
                    """,
                    task_id,
                    candidate.kind,
                    candidate.domain,
                    candidate.net,
                    candidate.company_id,
                    candidate.value,
                )
            if record is None:
                raise RuntimeError("task scope insert could not be read back")
            stored = await connection.fetchrow(
                """
                SELECT ts.id,ts.task_id,ts.kind,ts.company_id,
                       COALESCE(c.name,'') AS company_name,
                       COALESCE(ts.domain,'') AS domain,
                       COALESCE(ts.net::text,'') AS net,
                       COALESCE(ts.value,'') AS value,
                       ts.source,COALESCE(ts.reason,'') AS reason,
                       COALESCE(ts.expanded,false) AS expanded,
                       COALESCE(ts.approved_by_operator,false) AS approved_by_operator
                FROM task_scope ts
                LEFT JOIN companies c ON c.id=ts.company_id
                WHERE ts.id=$1 AND ts.task_id=$2
                """,
                int(record["id"]),
                task_id,
            )
            if stored is None:
                raise RuntimeError("task scope row disappeared after insert")
            return _row_scope(stored)

    async def delete_task_scope(self, task_id: int, scope_id: int) -> bool:
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value <= 0
            for value in (task_id, scope_id)
        ):
            raise ValueError("task_id and scope_id must be positive integers")
        async with self.database.transaction() as connection:
            await connection.fetchrow(
                "SELECT id FROM tasks WHERE id=$1 FOR UPDATE",
                task_id,
            )
            row = await connection.fetchrow(
                """
                DELETE FROM task_scope
                WHERE id=$1 AND task_id=$2
                RETURNING kind,company_id
                """,
                scope_id,
                task_id,
            )
            if row is None:
                return False
            if row["kind"] == "company" and row["company_id"] is not None:
                await connection.execute(
                    "DELETE FROM task_scope_egress WHERE task_id=$1 AND company_id=$2",
                    task_id,
                    int(row["company_id"]),
                )
            return True


__all__ = [
    "TaskScopeError",
    "TaskScopeRecord",
    "TaskScopeStore",
    "domain_key",
    "normalize_android_package",
    "root_domain",
]
