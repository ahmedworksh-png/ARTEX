"""Transactional reads of immutable finding-to-traffic evidence bindings."""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass, replace
import asyncio
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any
import inspect

from artex.evidence.store import EvidenceBlobStore
from artex.domain.traffic import (
    TrafficRef,
    explicit_proof_traffic_role,
    normalize_traffic_refs,
    proof_bearing_traffic_role,
    proof_selection_tier,
    valid_traffic_role,
)
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.traffic_locks import (
    EvidenceVersionConflict,
    bump_finding_evidence_version_tx,
    lock_finding_evidence_tx,
)
from artex.config.secrets import (
    TRAFFIC_REQUEST_HEAD,
    TRAFFIC_RESPONSE_HEAD,
    SecretError,
    SecretError,
    open_secret,
)

FINDING_EVIDENCE_LOCK_KEY = 7_337_741_004


class FindingTrafficError(RuntimeError):
    """Evidence metadata could not be read without violating consistency."""


class FindingTrafficNotFound(FindingTrafficError):
    """The standalone finding does not exist."""


class EvidenceBindingNotFoundError(FindingTrafficError):
    """The requested traffic binding is not attached to this finding."""


class FindingOwnerMismatchError(FindingTrafficError):
    """The finding is not owned by the requested task."""


class FindingWithoutTaskError(FindingTrafficError):
    """The finding has no task owner and cannot use task-scoped traffic."""


@dataclass(frozen=True, slots=True)
class TrafficEvidenceSnapshot:
    id: str
    source_traffic_id: str
    captured_at: int
    url: str
    method: str
    status: int
    content_type: str
    req_head: str
    resp_head: str
    req_hash: str
    resp_hash: str
    req_len: int
    resp_len: int
    created_at: datetime
    rewritten: bool = False
    rewrite_rule_ids: tuple[int, ...] = ()


    def normalize(self) -> "TrafficEvidenceSnapshot":
        """Return the Go-compatible normalized form used before snapshot hashing."""
        from artex.evidence.snapshot import normalize_snapshot

        return normalize_snapshot(self)


@dataclass(frozen=True, slots=True)
class FindingTrafficBinding:
    id: int
    finding_id: int
    snapshot_id: str
    role: str
    note: str
    position: int
    created_at: datetime
    snapshot: TrafficEvidenceSnapshot


@dataclass(frozen=True, slots=True)
class PreparedTrafficEvidence:
    ref: TrafficRef
    snapshot: TrafficEvidenceSnapshot


@dataclass(frozen=True, slots=True)
class FindingTraffic:
    finding_id: int
    version: int
    report_version: int
    bindings: tuple[FindingTrafficBinding, ...]


def _mapping_value(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return default


def _snapshot(row: Any, secret_box: Any) -> TrafficEvidenceSnapshot:
    request_head = str(_mapping_value(row, "req_head", "") or "")
    response_head = str(_mapping_value(row, "resp_head", "") or "")
    try:
        request_head = open_secret(TRAFFIC_REQUEST_HEAD, request_head, secret_box)
        response_head = open_secret(TRAFFIC_RESPONSE_HEAD, response_head, secret_box)
    except SecretError as exc:
        raise FindingTrafficError(
            "unable to decrypt finding traffic headers; refusing to expose ciphertext"
        ) from exc

    rule_ids = _mapping_value(row, "rewrite_rule_ids", ()) or ()
    if isinstance(rule_ids, str):
        # asyncpg normally returns BIGINT[] as a Python list. This fallback is
        # for a JSON-decoded metadata result supplied by external repositories.
        import json

        try:
            rule_ids = json.loads(rule_ids)
        except json.JSONDecodeError as exc:
            raise FindingTrafficError("invalid rewrite_rule_ids metadata") from exc
    if not isinstance(rule_ids, (list, tuple)):
        raise FindingTrafficError("invalid rewrite_rule_ids metadata")

    return TrafficEvidenceSnapshot(
        id=str(_mapping_value(row, "snapshot_id", _mapping_value(row, "id", ""))),
        source_traffic_id=str(_mapping_value(row, "source_traffic_id", "") or ""),
        captured_at=int(_mapping_value(row, "captured_at", 0) or 0),
        url=str(_mapping_value(row, "url", "") or ""),
        method=str(_mapping_value(row, "method", "") or ""),
        status=int(_mapping_value(row, "status", 0) or 0),
        content_type=str(_mapping_value(row, "content_type", "") or ""),
        req_head=request_head,
        resp_head=response_head,
        req_hash=str(_mapping_value(row, "req_hash", "") or ""),
        resp_hash=str(_mapping_value(row, "resp_hash", "") or ""),
        req_len=int(_mapping_value(row, "req_len", 0) or 0),
        resp_len=int(_mapping_value(row, "resp_len", 0) or 0),
        created_at=_mapping_value(row, "snapshot_created_at", _mapping_value(row, "created_at")),
        rewritten=bool(_mapping_value(row, "rewritten", False)),
        rewrite_rule_ids=tuple(int(item) for item in rule_ids),
    )




def _finding_id(finding: Any) -> int:
    if isinstance(finding, Mapping):
        value = finding.get("id")
    else:
        value = getattr(finding, "id", None)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("each finding must have a positive integer id")
    return value


def _finding_payload(finding: Any) -> dict[str, Any]:
    if isinstance(finding, Mapping):
        return dict(finding)
    if is_dataclass(finding):
        return {item.name: getattr(finding, item.name) for item in fields(finding)}
    try:
        return dict(vars(finding))
    except TypeError as exc:
        raise TypeError("findings must be mappings, dataclasses or objects with __dict__") from exc


def _enriched_finding(
    finding: Any,
    traffic: FindingTraffic,
    report: str,
) -> Any:
    payload = _finding_payload(finding)
    payload.update(
        traffic_bindings=traffic.bindings,
        traffic_count=len(traffic.bindings),
        evidence_version=traffic.version,
        report_evidence_version=traffic.report_version,
        report=report,
    )
    return SimpleNamespace(**payload)


async def _revalidate_goals(
    connection: Any,
    node_id: int,
    database: Any,
    override: Any = None,
) -> None:
    """Run goal revalidation in the binding mutation's current transaction."""
    if override is not None:
        result = override(connection, node_id)
        if inspect.isawaitable(result):
            await result
        return
    from artex.persistence.goal_revalidation import reopen_goals_proved_by_node_tx

    checker = database.decoy_traffic_checker() if hasattr(database, "decoy_traffic_checker") else None
    await reopen_goals_proved_by_node_tx(connection, node_id, checker)


def _affected_rows(status: str) -> int:
    try:
        return int(status.rsplit(" ", 1)[-1])
    except (AttributeError, ValueError, IndexError):
        return 0


async def _finding_traffic_tx(
    connection: Any,
    database: Any,
    finding_id: int,
) -> FindingTraffic:
    version = await connection.fetchrow(
        "SELECT evidence_version, report_evidence_version "
        "FROM findings WHERE id=$1",
        finding_id,
    )
    if version is None:
        raise FindingTrafficNotFound(f"finding {finding_id} does not exist")
    rows = await connection.fetch(
        """
        SELECT
            b.id AS binding_id,
            b.finding_id,
            b.snapshot_id,
            b.role,
            b.note,
            b.position,
            b.created_at AS binding_created_at,
            s.source_traffic_id,
            s.captured_at,
            s.url,
            s.method,
            s.status,
            s.content_type,
            s.req_head,
            s.resp_head,
            s.req_hash,
            s.resp_hash,
            s.req_len,
            s.resp_len,
            s.created_at AS snapshot_created_at,
            s.rewritten,
            s.rewrite_rule_ids
        FROM finding_traffic_bindings AS b
        JOIN traffic_evidence_snapshots AS s ON s.id=b.snapshot_id
        WHERE b.finding_id=$1
        ORDER BY b.position,b.id
        """,
        finding_id,
    )
    bindings: list[FindingTrafficBinding] = []
    for row in rows:
        snapshot = _snapshot(row, database.secret_box)
        bindings.append(
            FindingTrafficBinding(
                id=int(_mapping_value(row, "binding_id", 0)),
                finding_id=int(_mapping_value(row, "finding_id", finding_id)),
                snapshot_id=str(_mapping_value(row, "snapshot_id", "")),
                role=str(_mapping_value(row, "role", "") or ""),
                note=str(_mapping_value(row, "note", "") or ""),
                position=int(_mapping_value(row, "position", 0) or 0),
                created_at=_mapping_value(row, "binding_created_at"),
                snapshot=snapshot,
            )
        )
    return FindingTraffic(
        finding_id=finding_id,
        version=int(_mapping_value(version, "evidence_version", 0) or 0),
        report_version=int(
            _mapping_value(version, "report_evidence_version", 0) or 0
        ),
        bindings=tuple(bindings),
    )


async def _insert_prepared_traffic_tx(
    connection: Any,
    database: Any,
    finding_id: int,
    prepared: Sequence[PreparedTrafficEvidence],
) -> tuple[bool, bool]:
    """Insert immutable snapshots and bindings. Caller owns all evidence locks."""
    if not prepared:
        return False, False
    if any(not isinstance(item, PreparedTrafficEvidence) for item in prepared):
        raise TypeError("prepared must contain PreparedTrafficEvidence values")
    normalized_refs = normalize_traffic_refs(tuple(item.ref for item in prepared))
    if len(normalized_refs) != len(prepared):
        raise ValueError("prepared traffic refs must already be normalized")
    next_position = int(
        await connection.fetchval(
            "SELECT COALESCE(MAX(position)+1,0) "
            "FROM finding_traffic_bindings WHERE finding_id=$1",
            finding_id,
        )
        or 0
    )
    changed = False
    added_explicit_proof = False
    for item in prepared:
        if not valid_traffic_role(item.ref.role):
            raise ValueError("invalid traffic role")
        if item.ref.traffic_id != item.snapshot.source_traffic_id.strip():
            raise ValueError(
                "prepared reference does not match snapshot source_traffic_id"
            )
        snapshot = item.snapshot
        if traffic_snapshot_id(snapshot) != snapshot.id:
            raise ValueError("evidence snapshot metadata hash mismatch")
        normalized = snapshot.normalize()
        created_at = normalized.created_at
        if created_at is None or (
            created_at.year == 1 and created_at.month == 1
            and created_at.day == 1
        ):
            normalized = replace(
                normalized,
                created_at=datetime.now(timezone.utc),
            )
        if database.secret_box is None:
            raise SecretError("secrets at rest: key not initialized")
        request_head = database.secret_box.seal_text(
            TRAFFIC_REQUEST_HEAD,
            normalized.req_head,
        )
        response_head = database.secret_box.seal_text(
            TRAFFIC_RESPONSE_HEAD,
            normalized.resp_head,
        )
        await connection.execute(
            """
            INSERT INTO traffic_evidence_snapshots
            (id,source_traffic_id,captured_at,url,method,status,content_type,
             req_head,resp_head,req_hash,resp_hash,req_len,resp_len,
             created_at,rewritten,rewrite_rule_ids)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
            ON CONFLICT(id) DO NOTHING
            """,
            normalized.id,
            normalized.source_traffic_id,
            normalized.captured_at,
            normalized.url,
            normalized.method,
            normalized.status,
            normalized.content_type,
            request_head,
            response_head,
            normalized.req_hash,
            normalized.resp_hash,
            normalized.req_len,
            normalized.resp_len,
            normalized.created_at,
            normalized.rewritten,
            list(normalized.rewrite_rule_ids),
        )
        await connection.execute(
            "UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1",
            normalized.id,
        )
        inserted = await connection.fetchval(
            """
            INSERT INTO finding_traffic_bindings
                (finding_id,snapshot_id,role,note,position)
            VALUES($1,$2,$3,$4,$5)
            ON CONFLICT(finding_id,snapshot_id) DO NOTHING
            RETURNING id
            """,
            finding_id,
            normalized.id,
            item.ref.role,
            item.ref.note,
            next_position,
        )
        if inserted is not None:
            changed = True
            next_position += 1
            added_explicit_proof = (
                added_explicit_proof
                or explicit_proof_traffic_role(item.ref.role)
            )
    if changed:
        await bump_finding_evidence_version_tx(connection, finding_id)
    return changed, added_explicit_proof


class FindingTrafficStore:
    """Read finding traffic metadata using ARTEX's evidence advisory transaction lock."""

    def __init__(self, database: Any) -> None:
        self.database = database

    async def bind_refs(
        self,
        finding_id: int,
        expected_version: int,
        refs: Sequence[TrafficRef],
        preparer: Any,
        *,
        caller_task_id: int | None = None,
        allow_unowned: bool = False,
        goal_revalidator: Any = None,
    ) -> bool:
        """Prepare and bind live capture exchanges with owner/version rechecks.

        The preliminary transaction validates the finding owner and captures
        the current evidence version before any body is copied. The final
        add_bindings transaction re-checks both the version and owner together
        with the archive state, so a racing edit/archive cannot attach stale
        evidence. Any staged-but-unreferenced bodies are left for grace-period GC.
        """
        if caller_task_id is not None and (
            isinstance(caller_task_id, bool)
            or not isinstance(caller_task_id, int)
            or caller_task_id <= 0
        ):
            raise ValueError("caller_task_id must be a positive integer or None")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            await lock_finding_evidence_tx(
                connection,
                finding_id,
                expected_version,
            )
            owner = await connection.fetchrow(
                "SELECT task_id FROM findings WHERE id=$1",
                finding_id,
            )
            actual_task_id = int(_mapping_value(owner, "task_id", 0) or 0)
            if actual_task_id == 0 and not allow_unowned:
                raise FindingWithoutTaskError(
                    "finding has no owning task; use the authorized unowned-evidence path"
                )
            if caller_task_id is not None and caller_task_id != actual_task_id:
                raise FindingOwnerMismatchError("the finding belongs to another task")

        prepare = getattr(preparer, "prepare", None)
        if not callable(prepare):
            raise TypeError("preparer must provide an async prepare(task_id, refs) method")
        prepared = prepare(
            actual_task_id,
            tuple(refs),
            allow_unowned=allow_unowned,
        )
        if inspect.isawaitable(prepared):
            prepared = await prepared
        return await self.add_bindings(
            finding_id,
            expected_version,
            prepared,
            expected_task_id=actual_task_id,
            goal_revalidator=goal_revalidator,
        )

    async def bind_better_refs(
        self,
        task_id: int,
        finding_id: int,
        refs: Sequence[TrafficRef],
        preparer: Any,
        evidence: str,
        *,
        expected_version: int | None = None,
    ) -> tuple[FindingTraffic, tuple[str, ...]]:
        """Atomically bind duplicate-report traffic and merge materially better proof."""
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            raise ValueError("binding for a task needs the task")
        normalized_refs = normalize_traffic_refs(tuple(refs))
        traffic_ids = tuple(ref.traffic_id for ref in normalized_refs)

        checker = (
            self.database.decoy_traffic_checker()
            if hasattr(self.database, "decoy_traffic_checker")
            else None
        )
        if checker is not None and traffic_ids:
            suspected = checker(task_id, traffic_ids)
            if inspect.isawaitable(suspected):
                suspected = await suspected
            if suspected:
                raise FindingTrafficError("the traffic is suspected to come from a decoy")

        prepare = getattr(preparer, "prepare", None)
        if not callable(prepare):
            raise TypeError("preparer must provide prepare(task_id, refs)")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            await lock_finding_evidence_tx(
                connection,
                finding_id,
                expected_version,
            )
            owner = await connection.fetchrow(
                "SELECT task_id FROM findings WHERE id=$1",
                finding_id,
            )
            owner_task_id = int(_mapping_value(owner, "task_id", 0) or 0)
            if owner_task_id != task_id:
                raise FindingOwnerMismatchError(
                    "the finding belongs to another task or has no owning task"
                )

            before = await _finding_traffic_tx(
                connection,
                self.database,
                finding_id,
            )
            prepared = prepare(task_id, normalized_refs, allow_unowned=False)
            if inspect.isawaitable(prepared):
                prepared = await prepared
            changed, added_explicit = await _insert_prepared_traffic_tx(
                connection,
                self.database,
                finding_id,
                prepared,
            )
            if not changed:
                return before, ()

            if added_explicit:
                node_id = await connection.fetchval(
                    "SELECT node_id FROM findings WHERE id=$1",
                    finding_id,
                )
                if node_id is not None:
                    await _revalidate_goals(
                        connection,
                        int(node_id),
                        self.database,
                    )

            after = await _finding_traffic_tx(
                connection,
                self.database,
                finding_id,
            )
            from artex.persistence.better_proof import improve_finding_proof_tx

            better = await improve_finding_proof_tx(
                connection,
                finding_id,
                before.bindings,
                after.bindings,
                evidence,
            )
            return after, better

    async def add_bindings(
        self,
        finding_id: int,
        expected_version: int,
        prepared: Sequence[PreparedTrafficEvidence],
        *,
        expected_task_id: int | None = None,
        goal_revalidator: Any = None,
    ) -> bool:
        """Append prepared traffic evidence under task/archive and version locks.

        The goal revalidator receives (connection, finding_node_id) and must
        perform its work inside the current transaction. If an explicit proof
        is inserted but no revalidator is supplied, this transaction rolls back.
        """
        if not prepared:
            return False
        if any(not isinstance(item, PreparedTrafficEvidence) for item in prepared):
            raise TypeError("prepared must contain PreparedTrafficEvidence values")
        normalized_refs = normalize_traffic_refs(tuple(item.ref for item in prepared))
        if len(normalized_refs) != len(prepared):
            raise ValueError("prepared traffic refs must already be normalized")
        for item in prepared:
            if not valid_traffic_role(item.ref.role):
                raise ValueError("invalid traffic role")
            if item.ref.traffic_id != item.snapshot.source_traffic_id.strip():
                raise ValueError("prepared reference does not match snapshot source_traffic_id")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            await lock_finding_evidence_tx(connection, finding_id, expected_version)
            if expected_task_id is not None:
                if isinstance(expected_task_id, bool) or not isinstance(expected_task_id, int) or expected_task_id < 0:
                    raise ValueError("expected_task_id must be a non-negative integer")
                owner = await connection.fetchrow(
                    "SELECT task_id FROM findings WHERE id=$1",
                    finding_id,
                )
                actual_task_id = int(_mapping_value(owner, "task_id", 0) or 0)
                if actual_task_id != expected_task_id:
                    raise FindingOwnerMismatchError(
                        "finding ownership changed while traffic evidence was being prepared"
                    )
            next_position = int(
                await connection.fetchval(
                    "SELECT COALESCE(MAX(position)+1,0) "
                    "FROM finding_traffic_bindings WHERE finding_id=$1",
                    finding_id,
                )
                or 0
            )
            changed = False
            added_explicit_proof = False

            for item in prepared:
                snapshot = item.snapshot
                if traffic_snapshot_id(snapshot) != snapshot.id:
                    raise ValueError("evidence snapshot metadata hash mismatch")
                normalized = snapshot.normalize()
                created_at = normalized.created_at
                if created_at is None or (
                    created_at.year == 1 and created_at.month == 1
                    and created_at.day == 1
                ):
                    normalized = replace(normalized, created_at=datetime.now(timezone.utc))
                if self.database.secret_box is None:
                    raise SecretError("secrets at rest: key not initialized")
                request_head = self.database.secret_box.seal_text(
                    TRAFFIC_REQUEST_HEAD,
                    normalized.req_head,
                )
                response_head = self.database.secret_box.seal_text(
                    TRAFFIC_RESPONSE_HEAD,
                    normalized.resp_head,
                )
                await connection.execute(
                    """
                    INSERT INTO traffic_evidence_snapshots
                    (id,source_traffic_id,captured_at,url,method,status,content_type,
                     req_head,resp_head,req_hash,resp_hash,req_len,resp_len,
                     created_at,rewritten,rewrite_rule_ids)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
                    ON CONFLICT(id) DO NOTHING
                    """,
                    normalized.id,
                    normalized.source_traffic_id,
                    normalized.captured_at,
                    normalized.url,
                    normalized.method,
                    normalized.status,
                    normalized.content_type,
                    request_head,
                    response_head,
                    normalized.req_hash,
                    normalized.resp_hash,
                    normalized.req_len,
                    normalized.resp_len,
                    normalized.created_at,
                    normalized.rewritten,
                    list(normalized.rewrite_rule_ids),
                )
                await connection.execute(
                    "UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1",
                    normalized.id,
                )
                inserted = await connection.fetchval(
                    """
                    INSERT INTO finding_traffic_bindings
                        (finding_id,snapshot_id,role,note,position)
                    VALUES($1,$2,$3,$4,$5)
                    ON CONFLICT(finding_id,snapshot_id) DO NOTHING
                    RETURNING id
                    """,
                    finding_id,
                    normalized.id,
                    item.ref.role,
                    item.ref.note,
                    next_position,
                )
                if inserted is not None:
                    changed = True
                    next_position += 1
                    added_explicit_proof = (
                        added_explicit_proof
                        or explicit_proof_traffic_role(item.ref.role)
                    )

            if not changed:
                return False
            await bump_finding_evidence_version_tx(connection, finding_id)
            if added_explicit_proof:
                node_id = await connection.fetchval(
                    "SELECT node_id FROM findings WHERE id=$1",
                    finding_id,
                )
                if node_id is not None:
                    await _revalidate_goals(
                        connection,
                        int(node_id),
                        self.database,
                        goal_revalidator,
                    )
            return True

    async def edit_binding(
        self,
        finding_id: int,
        binding_id: int,
        expected_version: int,
        *,
        role: str | None = None,
        note: str | None = None,
        remove: bool = False,
        order: Sequence[int] | None = None,
        goal_revalidator: Any = None,
    ) -> None:
        """Edit, remove or reorder bindings with optimistic concurrency."""
        if order is None and (
            isinstance(binding_id, bool)
            or not isinstance(binding_id, int)
            or binding_id <= 0
        ):
            raise ValueError("binding_id must be a positive integer")
        if role is not None and not valid_traffic_role(role):
            raise ValueError("invalid traffic role")
        if note is not None and not isinstance(note, str):
            raise TypeError("note must be a string or None")
        if remove and (role is not None or note is not None or order is not None):
            raise ValueError("remove cannot be combined with role, note or order")
        if order is not None and (role is not None or note is not None or remove):
            raise ValueError("order cannot be combined with a binding edit")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            await lock_finding_evidence_tx(connection, finding_id, expected_version)
            withdraws_proof = False

            if order is not None:
                rows = await connection.fetch(
                    "SELECT id FROM finding_traffic_bindings "
                    "WHERE finding_id=$1 ORDER BY position,id",
                    finding_id,
                )
                existing = [
                    int(_mapping_value(row, "id", 0))
                    for row in rows
                ]
                requested = list(order)
                if (
                    len(requested) != len(existing)
                    or len(set(requested)) != len(requested)
                    or set(requested) != set(existing)
                    or any(
                        isinstance(value, bool)
                        or not isinstance(value, int)
                        or value <= 0
                        for value in requested
                    )
                ):
                    raise EvidenceVersionConflict(
                        "traffic evidence order does not match current bindings"
                    )
                for position, current_id in enumerate(requested):
                    await connection.execute(
                        "UPDATE finding_traffic_bindings SET position=$1 "
                        "WHERE finding_id=$2 AND id=$3",
                        position,
                        finding_id,
                        current_id,
                    )
            else:
                row = await connection.fetchrow(
                    "SELECT role FROM finding_traffic_bindings "
                    "WHERE finding_id=$1 AND id=$2",
                    finding_id,
                    binding_id,
                )
                if row is None:
                    raise EvidenceBindingNotFoundError("traffic evidence does not exist")
                old_role = str(_mapping_value(row, "role", "") or "")
                withdraws_proof = (
                    (remove and proof_bearing_traffic_role(old_role))
                    or (
                        role is not None
                        and proof_selection_tier(old_role) != proof_selection_tier(role)
                        and (
                            proof_bearing_traffic_role(old_role)
                            or explicit_proof_traffic_role(role)
                        )
                    )
                )
                if remove:
                    changed = await connection.fetchval(
                        "DELETE FROM finding_traffic_bindings "
                        "WHERE finding_id=$1 AND id=$2 RETURNING id",
                        finding_id,
                        binding_id,
                    )
                else:
                    changed = await connection.fetchval(
                        """
                        UPDATE finding_traffic_bindings
                        SET role=COALESCE($3,role),note=COALESCE($4,note)
                        WHERE finding_id=$1 AND id=$2
                        RETURNING id
                        """,
                        finding_id,
                        binding_id,
                        role,
                        note,
                    )
                if changed is None:
                    raise EvidenceBindingNotFoundError("traffic evidence does not exist")

            await bump_finding_evidence_version_tx(connection, finding_id)
            if order is not None or not withdraws_proof:
                return
            node_id = await connection.fetchval(
                "SELECT node_id FROM findings WHERE id=$1",
                finding_id,
            )
            if node_id is None:
                return
            await _revalidate_goals(
                connection,
                int(node_id),
                self.database,
                goal_revalidator,
            )

    async def collect_evidence(
        self,
        blob_store: EvidenceBlobStore,
        *,
        now: datetime | None = None,
        grace: timedelta = timedelta(hours=24),
    ) -> dict[str, int]:
        """Mark and reap unreferenced snapshots/blobs under the global evidence lock.

        Snapshot rows are first marked. Only rows older than the grace window
        and still lacking bindings are deleted. The referenced blob hash set is
        then read from the remaining snapshots, and old unreferenced body files
        are removed before the same transaction releases its advisory lock.
        """
        if grace.total_seconds() <= 0:
            raise ValueError("evidence GC grace period must be positive")
        instant = now or datetime.now(timezone.utc)
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=timezone.utc)
        instant = instant.astimezone(timezone.utc)
        cutoff = instant - grace

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            marked_status = await connection.execute(
                """
                UPDATE traffic_evidence_snapshots AS s
                SET unreferenced_at=$1
                WHERE unreferenced_at IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM finding_traffic_bindings AS b
                      WHERE b.snapshot_id=s.id
                  )
                """,
                instant,
            )
            deleted_status = await connection.execute(
                """
                DELETE FROM traffic_evidence_snapshots AS s
                WHERE unreferenced_at < $1
                  AND NOT EXISTS (
                      SELECT 1 FROM finding_traffic_bindings AS b
                      WHERE b.snapshot_id=s.id
                  )
                """,
                cutoff,
            )
            rows = await connection.fetch(
                """
                SELECT req_hash AS hash FROM traffic_evidence_snapshots
                UNION
                SELECT resp_hash AS hash FROM traffic_evidence_snapshots
                """
            )
            referenced = {
                str(_mapping_value(row, "hash", "") or "")
                for row in rows
                if str(_mapping_value(row, "hash", "") or "")
            }
            removed = await asyncio.to_thread(
                blob_store.collect_unreferenced,
                referenced,
                older_than=cutoff.timestamp(),
            )

        return {
            "snapshots_marked": _affected_rows(marked_status),
            "snapshots_deleted": _affected_rows(deleted_status),
            "body_files_deleted": len(removed),
        }

    async def get_binding(
        self,
        finding_id: int,
        binding_id: int,
    ) -> FindingTrafficBinding:
        """Resolve one binding under the evidence lock, then release the lock."""
        if isinstance(binding_id, bool) or not isinstance(binding_id, int) or binding_id <= 0:
            raise ValueError("binding_id must be a positive integer")
        traffic = await self.get(finding_id)
        for binding in traffic.bindings:
            if binding.id == binding_id:
                return binding
        raise EvidenceBindingNotFoundError("traffic evidence does not exist")

    async def open_binding_body(
        self,
        finding_id: int,
        binding_id: int,
        side: str,
        blob_store: EvidenceBlobStore,
    ) -> tuple[Any, int]:
        """Open a verified body after releasing the DB evidence lock.

        Metadata resolution is protected by the transaction advisory lock. The
        blob is content-addressed and GC retains unreferenced bodies for the
        grace period, so a slow download never holds the global evidence lock.
        """
        binding = await self.get_binding(finding_id, binding_id)
        try:
            return await asyncio.to_thread(
                blob_store.open_body,
                binding.snapshot,
                side,
            )
        except (OSError, ValueError) as exc:
            raise FindingTrafficError(f"open finding traffic body: {exc}") from exc

    async def install_snapshots(
        self,
        snapshots: Sequence[TrafficEvidenceSnapshot],
        source_store: EvidenceBlobStore,
        destination_store: EvidenceBlobStore,
        restore_metadata: Any,
    ) -> Any:
        """Install verified body blobs and restore metadata under one evidence lock.

        restore_metadata(connection, snapshots) must insert snapshot/binding rows
        using the already-open transaction. It must not acquire another evidence
        advisory lock. If the callback fails, SQL rolls back and the copied blobs
        remain unreferenced until the grace-period collector removes them.
        """
        if not callable(restore_metadata):
            raise TypeError("restore_metadata must be callable")
        items = tuple(snapshots)
        seen: set[str] = set()
        for snapshot in items:
            if not isinstance(snapshot, TrafficEvidenceSnapshot):
                raise TypeError("snapshots must contain TrafficEvidenceSnapshot values")
            if traffic_snapshot_id(snapshot) != snapshot.id:
                raise ValueError("archived evidence snapshot metadata hash mismatch")
            if snapshot.id in seen:
                raise ValueError("archive contains duplicate evidence snapshot IDs")
            seen.add(snapshot.id)

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            if items:
                await asyncio.to_thread(
                    source_store.copy_snapshots,
                    items,
                    destination_store.root,
                )
            result = restore_metadata(connection, items)
            return await result if inspect.isawaitable(result) else result

    async def get(self, finding_id: int) -> FindingTraffic:
        if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id <= 0:
            raise ValueError("finding_id must be a positive integer")

        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            version = await connection.fetchrow(
                "SELECT evidence_version, report_evidence_version "
                "FROM findings WHERE id=$1",
                finding_id,
            )
            if version is None:
                raise FindingTrafficNotFound(f"finding {finding_id} does not exist")

            rows = await connection.fetch(
                """
                SELECT
                    b.id AS binding_id,
                    b.finding_id,
                    b.snapshot_id,
                    b.role,
                    b.note,
                    b.position,
                    b.created_at AS binding_created_at,
                    s.source_traffic_id,
                    s.captured_at,
                    s.url,
                    s.method,
                    s.status,
                    s.content_type,
                    s.req_head,
                    s.resp_head,
                    s.req_hash,
                    s.resp_hash,
                    s.req_len,
                    s.resp_len,
                    s.created_at AS snapshot_created_at,
                    s.rewritten,
                    s.rewrite_rule_ids
                FROM finding_traffic_bindings AS b
                JOIN traffic_evidence_snapshots AS s ON s.id=b.snapshot_id
                WHERE b.finding_id=$1
                ORDER BY b.position,b.id
                """,
                finding_id,
            )

            bindings: list[FindingTrafficBinding] = []
            for row in rows:
                snapshot = _snapshot(row, self.database.secret_box)
                bindings.append(
                    FindingTrafficBinding(
                        id=int(_mapping_value(row, "binding_id", 0)),
                        finding_id=int(_mapping_value(row, "finding_id", finding_id)),
                        snapshot_id=str(_mapping_value(row, "snapshot_id", "")),
                        role=str(_mapping_value(row, "role", "") or ""),
                        note=str(_mapping_value(row, "note", "") or ""),
                        position=int(_mapping_value(row, "position", 0) or 0),
                        created_at=_mapping_value(row, "binding_created_at"),
                        snapshot=snapshot,
                    )
                )

            return FindingTraffic(
                finding_id=finding_id,
                version=int(_mapping_value(version, "evidence_version", 0) or 0),
                report_version=int(
                    _mapping_value(version, "report_evidence_version", 0) or 0
                ),
                bindings=tuple(bindings),
            )


    async def stage_findings_export(
        self,
        findings: Sequence[Any],
        source_store: EvidenceBlobStore,
        destination: str,
        *,
        copy_bodies: bool = True,
    ) -> tuple[Any, ...]:
        """Freeze finding metadata and optionally copy body blobs under evidence lock.

        The database evidence transaction and the filesystem copy intentionally
        share the same lock lifetime. This prevents concurrent binding removal
        and evidence GC from invalidating bodies while an export is staged.
        """
        if not findings:
            return ()
        ids = tuple(_finding_id(finding) for finding in findings)
        if len(set(ids)) != len(ids):
            raise ValueError("finding ids in an export must be unique")

        staged: list[dict[str, Any]] = []
        snapshots: list[TrafficEvidenceSnapshot] = []
        async with self.database.transaction() as connection:
            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            for finding, finding_id in zip(findings, ids, strict=True):
                version = await connection.fetchrow(
                    "SELECT evidence_version, report_evidence_version, "
                    "COALESCE(report,'') AS report "
                    "FROM findings WHERE id=$1",
                    finding_id,
                )
                if version is None:
                    raise FindingTrafficNotFound(f"finding {finding_id} does not exist")
                rows = await connection.fetch(
                    """
                    SELECT
                        b.id AS binding_id,
                        b.finding_id,
                        b.snapshot_id,
                        b.role,
                        b.note,
                        b.position,
                        b.created_at AS binding_created_at,
                        s.source_traffic_id,
                        s.captured_at,
                        s.url,
                        s.method,
                        s.status,
                        s.content_type,
                        s.req_head,
                        s.resp_head,
                        s.req_hash,
                        s.resp_hash,
                        s.req_len,
                        s.resp_len,
                        s.created_at AS snapshot_created_at,
                        s.rewritten,
                        s.rewrite_rule_ids
                    FROM finding_traffic_bindings AS b
                    JOIN traffic_evidence_snapshots AS s ON s.id=b.snapshot_id
                    WHERE b.finding_id=$1
                    ORDER BY b.position,b.id
                    """,
                    finding_id,
                )

                bindings: list[FindingTrafficBinding] = []
                for row in rows:
                    snapshot = _snapshot(row, self.database.secret_box)
                    snapshots.append(snapshot)
                    bindings.append(
                        FindingTrafficBinding(
                            id=int(_mapping_value(row, "binding_id", 0)),
                            finding_id=int(_mapping_value(row, "finding_id", finding_id)),
                            snapshot_id=str(_mapping_value(row, "snapshot_id", "")),
                            role=str(_mapping_value(row, "role", "") or ""),
                            note=str(_mapping_value(row, "note", "") or ""),
                            position=int(_mapping_value(row, "position", 0) or 0),
                            created_at=_mapping_value(row, "binding_created_at"),
                            snapshot=snapshot,
                        )
                    )
                traffic = FindingTraffic(
                    finding_id=finding_id,
                    version=int(_mapping_value(version, "evidence_version", 0) or 0),
                    report_version=int(
                        _mapping_value(version, "report_evidence_version", 0) or 0
                    ),
                    bindings=tuple(bindings),
                )
                staged.append(
                    _enriched_finding(
                        finding,
                        traffic,
                        str(_mapping_value(version, "report", "") or ""),
                    )
                )

            if copy_bodies and snapshots:
                await asyncio.to_thread(
                    source_store.copy_snapshots,
                    snapshots,
                    destination,
                )

        return tuple(staged)


    async def export_findings_zip(
        self,
        findings: Sequence[Any],
        source_store: EvidenceBlobStore,
        destination: str,
        generated_at: datetime,
    ) -> bytes:
        """Build a standalone ZIP from one locked metadata/body snapshot."""
        staged = await self.stage_findings_export(
            findings,
            source_store,
            destination,
            copy_bodies=True,
        )
        from artex.reporting.archive import findings_evidence_zip

        export_store = EvidenceBlobStore(destination)
        return await asyncio.to_thread(
            findings_evidence_zip,
            staged,
            destination,
            generated_at,
            body_opener=export_store.zip_body_opener,
        )
