"""Transactional reads of immutable finding-to-traffic evidence bindings."""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
import asyncio
from collections.abc import Mapping, Sequence
from datetime import datetime
from types import SimpleNamespace
from typing import Any

from artex.evidence.store import EvidenceBlobStore
from artex.config.secrets import (
    TRAFFIC_REQUEST_HEAD,
    TRAFFIC_RESPONSE_HEAD,
    SecretError,
    open_secret,
)

FINDING_EVIDENCE_LOCK_KEY = 7_337_741_004


class FindingTrafficError(RuntimeError):
    """Evidence metadata could not be read without violating consistency."""


class FindingTrafficNotFound(FindingTrafficError):
    """The standalone finding does not exist."""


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


class FindingTrafficStore:
    """Read finding traffic metadata using ARTEX's evidence advisory transaction lock."""

    def __init__(self, database: Any) -> None:
        self.database = database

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
