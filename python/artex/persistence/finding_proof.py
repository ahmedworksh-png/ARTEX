"""Version-fenced verification of finding traffic before a goal can be marked met."""
from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from artex.domain.traffic import (
    explicit_proof_traffic_role,
    proof_bearing_traffic_role,
)
from artex.domain.findings import (
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_IGNORED,
)

REL_PROVES = "proves"
KIND_GOAL = "goal"
INVALID_GOAL_FINDING_STATUSES = frozenset({
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_IGNORED,
})


class FindingProofVerificationError(RuntimeError):
    """The capture-side proof check could not be performed safely."""


@dataclass(frozen=True, slots=True)
class FindingProofCheck:
    proven: bool
    finding_id: int = 0
    evidence_version: int = 0
    matched_traffic_ids: tuple[str, ...] = ()
    proof_traffic_ids: tuple[str, ...] = ()
    reason: str = ""


@dataclass(frozen=True, slots=True)
class FindingProofFence:
    finding_id: int
    evidence_version: int


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


def _json_array(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", "strict")
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _asset_hosts(asset_rows: Sequence[Any]) -> tuple[set[str], set[str]]:
    hosts: set[str] = set()
    roots: set[str] = set()

    def add(value: str) -> None:
        normalized = value.strip().lower().rstrip(".")
        if normalized:
            hosts.add(normalized)

    for asset in asset_rows:
        kind = str(_value(asset, "type", "") or "")
        domain = str(_value(asset, "domain", "") or "")
        if kind == "root_domain" and domain.strip():
            roots.add(domain.strip().lower().rstrip("."))
        add(domain)
        add(str(_value(asset, "ip", "") or ""))
        for bound_domain in _json_array(_value(asset, "bound_domains", ())):
            if isinstance(bound_domain, str):
                add(bound_domain)
        raw_url = str(_value(asset, "url", "") or "").strip()
        if raw_url:
            try:
                add(urlsplit(raw_url).hostname or "")
            except ValueError:
                pass
    return hosts, roots


def _url_host(raw_url: str) -> str:
    try:
        host = urlsplit(raw_url.strip()).hostname or ""
    except ValueError:
        return ""
    return host.strip().lower().rstrip(".")


def _matches_asset(host: str, hosts: set[str], roots: set[str]) -> bool:
    if not host:
        return False
    if host in hosts:
        return True
    return any(host == root or host.endswith("." + root) for root in roots)


async def _exchange_exists(checker: Any, traffic_id: str) -> bool:
    if checker is None or not callable(checker):
        raise FindingProofVerificationError(
            "traffic capture verification is unavailable"
        )
    try:
        result = checker(traffic_id)
        if inspect.isawaitable(result):
            result = await result
        return bool(result)
    except Exception as exc:
        raise FindingProofVerificationError(
            f"traffic capture lookup failed for {traffic_id!r}: {exc}"
        ) from exc


async def verify_finding_proof_for_node(
    database: Any,
    node_id: int,
    exchange_exists: Any,
) -> FindingProofCheck:
    """Recompute proof eligibility from current bound traffic and task assets.

    The evidence version is read before bindings. Any mutation after this read
    must make the subsequent FindingProofFence fail when the caller attempts
    to link the finding to a goal.
    """
    if isinstance(node_id, bool) or not isinstance(node_id, int) or node_id <= 0:
        raise ValueError("node_id must be a positive integer")

    async with database.acquire() as connection:
        finding = await connection.fetchrow(
            """
            SELECT id,evidence_version,COALESCE(asset_ids,'[]'::jsonb) AS asset_ids
            FROM findings
            WHERE node_id=$1
            """,
            node_id,
        )
        if finding is None:
            return FindingProofCheck(
                proven=False,
                reason="no finding record or bound traffic evidence exists for this node",
            )
        finding_id = int(_value(finding, "id", 0) or 0)
        version = int(_value(finding, "evidence_version", 0) or 0)
        asset_ids = [
            int(item)
            for item in _json_array(_value(finding, "asset_ids", ()))
            if isinstance(item, int) and not isinstance(item, bool)
        ]

        bindings = await connection.fetch(
            """
            SELECT
                COALESCE(s.source_traffic_id,'') AS source_traffic_id,
                COALESCE(s.url,'') AS url,
                COALESCE(b.role,'') AS role
            FROM finding_traffic_bindings AS b
            JOIN traffic_evidence_snapshots AS s ON s.id=b.snapshot_id
            WHERE b.finding_id=$1
            ORDER BY b.position,b.id
            """,
            finding_id,
        )
        if not bindings:
            return FindingProofCheck(
                proven=False,
                finding_id=finding_id,
                evidence_version=version,
                reason="finding has no bound traffic_ref",
            )
        if not asset_ids:
            return FindingProofCheck(
                proven=False,
                finding_id=finding_id,
                evidence_version=version,
                reason=(
                    "finding has no linked asset (asset_ids is empty), "
                    "so its bound traffic cannot be matched to a target"
                ),
            )
        assets = await connection.fetch(
            """
            SELECT id,type,domain,ip,bound_domains,url
            FROM assets
            WHERE id=ANY($1::bigint[])
            """,
            asset_ids,
        )

    hosts, roots = _asset_hosts(assets)
    if not hosts and not roots:
        return FindingProofCheck(
            proven=False,
            finding_id=finding_id,
            evidence_version=version,
            reason=(
                "finding's linked assets have no host to match its bound traffic against"
            ),
        )

    has_explicit = any(
        explicit_proof_traffic_role(str(_value(row, "role", "") or ""))
        for row in bindings
    )
    matched: list[str] = []
    missing_in_capture = False
    host_mismatch = False
    saw_proof_bearing = False
    for row in bindings:
        role = str(_value(row, "role", "") or "")
        if has_explicit:
            selected = explicit_proof_traffic_role(role)
        else:
            selected = proof_bearing_traffic_role(role)
        if not selected:
            continue
        saw_proof_bearing = True
        traffic_id = str(_value(row, "source_traffic_id", "") or "").strip()
        if not traffic_id:
            missing_in_capture = True
            continue
        if not await _exchange_exists(exchange_exists, traffic_id):
            missing_in_capture = True
            continue
        host = _url_host(str(_value(row, "url", "") or ""))
        if not _matches_asset(host, hosts, roots):
            host_mismatch = True
            continue
        matched.append(traffic_id)

    if matched:
        values = tuple(matched)
        return FindingProofCheck(
            proven=True,
            finding_id=finding_id,
            evidence_version=version,
            matched_traffic_ids=values,
            proof_traffic_ids=values,
        )

    reason = "finding has no verified bound traffic_ref"
    if not saw_proof_bearing:
        reason = (
            "finding has only baseline or non-proof traffic bound "
            "(baseline is the normal control exchange); bind proof, "
            "verification or supporting traffic to prove it"
        )
    elif host_mismatch and not missing_in_capture:
        reason = "bound traffic host does not match any asset of the finding"
    elif missing_in_capture:
        reason = "bound traffic_ref does not exist in this task's capture"
    return FindingProofCheck(
        proven=False,
        finding_id=finding_id,
        evidence_version=version,
        reason=reason,
    )


class _MissingGoal(Exception):
    pass


async def link_and_mark_goal_met(
    database: Any,
    exploration_id: int,
    evidence_node_id: int,
    goal_id: int,
    fence: FindingProofFence | None = None,
) -> bool:
    """Atomically add a proves edge and mark the goal met under the evidence lock."""
    for label, value in (
        ("exploration_id", exploration_id),
        ("evidence_node_id", evidence_node_id),
        ("goal_id", goal_id),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{label} must be a positive integer")
    if fence is not None:
        if (
            isinstance(fence.finding_id, bool)
            or not isinstance(fence.finding_id, int)
            or fence.finding_id <= 0
            or isinstance(fence.evidence_version, bool)
            or not isinstance(fence.evidence_version, int)
            or fence.evidence_version < 0
        ):
            raise ValueError("finding proof fence values are invalid")

    try:
        async with database.transaction() as connection:
            from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY

            await connection.execute(
                "SELECT pg_advisory_xact_lock($1)",
                FINDING_EVIDENCE_LOCK_KEY,
            )
            if fence is not None:
                finding = await connection.fetchrow(
                    """
                    SELECT evidence_version,COALESCE(status,'') AS status
                    FROM findings
                    WHERE id=$1
                    FOR UPDATE
                    """,
                    fence.finding_id,
                )
                if finding is None:
                    return False
                current_version = int(_value(finding, "evidence_version", 0) or 0)
                status = str(_value(finding, "status", "") or "").strip().lower()
                if (
                    current_version != fence.evidence_version
                    or status in INVALID_GOAL_FINDING_STATUSES
                ):
                    return False

            await connection.execute(
                """
                INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
                VALUES($1,$2,$3,$4)
                ON CONFLICT (exploration_id,src_id,rel,dst_id) DO NOTHING
                """,
                exploration_id,
                evidence_node_id,
                REL_PROVES,
                goal_id,
            )
            updated = await connection.fetchval(
                """
                UPDATE exploration_nodes
                SET state='met',blocked_reason=NULL,
                    content_version=content_version+1
                WHERE id=$1 AND exploration_id=$2 AND kind=$3
                RETURNING id
                """,
                goal_id,
                exploration_id,
                KIND_GOAL,
            )
            if updated is None:
                raise _MissingGoal()
            return True
    except _MissingGoal:
        return False


__all__ = [
    "FindingProofCheck",
    "FindingProofFence",
    "FindingProofVerificationError",
    "link_and_mark_goal_met",
    "verify_finding_proof_for_node",
]
