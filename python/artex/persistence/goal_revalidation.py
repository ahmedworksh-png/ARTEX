"""Transactional revalidation of exploration goals after finding-proof changes."""
from __future__ import annotations

import inspect
import json
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

from artex.domain.findings import (
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_IGNORED,
)

KIND_GOAL = "goal"
KIND_INTENT = "intent"
KIND_FACT = "fact"
KIND_FINDING = "finding"
REL_PROVES = "proves"
FACT_SUBTYPE_CAPABILITY = "capability"
GOAL_INVALIDATING_FINDING_STATUSES = frozenset({
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_IGNORED,
})
_INT_RE = re.compile(r"^[0-9]{1,18}$")


class TrafficExchangeNotFound(LookupError):
    """A traffic body/record was pruned; the recorded snapshot stays authoritative."""


DecoyTrafficChecker = Callable[[int, Sequence[str]], Any]


def _row_id(row: Any) -> int:
    if isinstance(row, int) and not isinstance(row, bool):
        return row
    return int(_value(row, "id", row[0] if not isinstance(row, Mapping) else 0))


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8", "strict")
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _json_array(value: Any) -> list[Any]:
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


def _int_array(values: Any) -> tuple[int, ...]:
    result: list[int] = []
    for item in _json_array(values):
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            result.append(item)
        elif isinstance(item, str) and _INT_RE.fullmatch(item):
            result.append(int(item))
    return tuple(result)


def _host(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    candidate = value if "://" in value else "//" + value
    try:
        host = urlsplit(candidate).hostname or ""
    except ValueError:
        return ""
    return host.rstrip(".").lower()


def _asset_matches_host(snapshot_host: str, asset: Any) -> bool:
    if not snapshot_host:
        return False
    domain = str(_value(asset, "domain", "") or "").strip().rstrip(".").lower()
    ip = str(_value(asset, "ip", "") or "").strip().rstrip(".").lower()
    if domain and snapshot_host == domain:
        return True
    if ip and snapshot_host == ip:
        return True
    bound_domains = _value(asset, "bound_domains", ()) or ()
    if isinstance(bound_domains, str):
        bound_domains = (bound_domains,)
    if any(snapshot_host == str(item).strip().rstrip(".").lower() for item in bound_domains):
        return True
    asset_host = _host(str(_value(asset, "url", "") or ""))
    if asset_host and snapshot_host == asset_host:
        return True
    if str(_value(asset, "type", "") or "") == "root_domain" and domain:
        if snapshot_host.endswith("." + domain):
            return True
    return False


def _evidence_lines(value: str) -> tuple[str, ...]:
    # Go strings.Fields trims the Unicode whitespace set recognized by
    # strings.TrimSpace; Python str.strip covers the same commonly used set.
    lines = tuple(dict.fromkeys(line.strip() for line in value.split("\n") if line.strip()))
    if not 1 <= len(lines) <= 20:
        return ()
    return lines


def _line_present(line: str, text: str) -> bool:
    if len(line) >= 12:
        return line in text
    return line in {candidate.strip() for candidate in text.splitlines()}


def _normalized_space(value: str) -> str:
    return " ".join(value.casefold().split())


async def _observed_fact_eligible(
    connection: Any,
    exploration_id: int,
    payload: Mapping[str, Any],
) -> bool:
    if str(payload.get("confidence", "")).strip().lower() != "observed":
        return False
    subtype = str(payload.get("subtype", "") or "")
    if subtype == FACT_SUBTYPE_CAPABILITY:
        return False
    raw_activity_id = str(payload.get("provenance_activity_id", "") or "")
    if not _INT_RE.fullmatch(raw_activity_id):
        return False
    activity = await connection.fetchrow(
        """
        SELECT id, exploration_id, kind, worker, tool, summary, detail, metadata
        FROM activity
        WHERE id=$1 AND exploration_id=$2
        """,
        int(raw_activity_id),
        exploration_id,
    )
    if activity is None:
        return False
    metadata = _json_object(_value(activity, "metadata", {}))
    source = str(payload.get("source", "") or "").strip().lower()
    provenance = str(payload.get("provenance", "") or "").strip().lower()
    evidence = payload.get("evidence")
    if not isinstance(evidence, str):
        return False

    if source == "tool_output" and provenance == "recorded_activity":
        if (
            str(_value(activity, "kind", "")) != "tool_result"
            or str(_value(activity, "worker", "") or "") == "dnslog"
            or str(metadata.get("source", "") or "") == "target_response"
            or str(metadata.get("oob_callback", "") or "").lower() == "true"
            or str(metadata.get("kind", "") or "") in {"oob_callback", "dnslog_oob_callback"}
        ):
            return False
        tool = str(_value(activity, "tool", "") or "")
        summary = str(_value(activity, "summary", "") or "")
        detail = str(_value(activity, "detail", "") or "")
        if tool == "dnslog" and (
            summary.startswith("OOB DNSLog callback ")
            or "dnslog_oob " in detail
            or "dnslog_oob_callback" in detail
        ):
            return False
        lines = _evidence_lines(evidence)
        if not lines:
            return False
        return all(_line_present(line, detail) for line in lines) or all(
            _line_present(line, summary) for line in lines
        )

    if source == "operator_input" and provenance == "operator_input":
        summary = payload.get("summary")
        if (
            not isinstance(summary, str)
            or str(_value(activity, "worker", "") or "") != "user"
            or str(_value(activity, "kind", "") or "") != "user"
        ):
            return False
        normalized_summary = _normalized_space(summary)
        return bool(normalized_summary) and normalized_summary in _normalized_space(evidence)

    return False


async def _finding_eligibility(
    connection: Any,
    node_ids: Sequence[int],
    decoy_checker: DecoyTrafficChecker | None,
) -> set[int]:
    if not node_ids:
        return set()
    finding_rows = await connection.fetch(
        """
        SELECT id, node_id, task_id, status, asset_ids
        FROM findings
        WHERE node_id = ANY($1::bigint[])
        """,
        list(node_ids),
    )
    if not finding_rows:
        return set()
    by_id: dict[int, dict[str, Any]] = {}
    all_asset_ids: set[int] = set()
    for row in finding_rows:
        node_id = int(_value(row, "node_id", 0) or 0)
        asset_ids = _int_array(_value(row, "asset_ids", []))
        by_id[node_id] = {
            "id": int(_value(row, "id", 0) or 0),
            "task_id": int(_value(row, "task_id", 0) or 0),
            "status": str(_value(row, "status", "") or "").strip().lower(),
            "asset_ids": asset_ids,
        }
        all_asset_ids.update(asset_ids)
    if not by_id:
        return set()

    asset_rows = await connection.fetch(
        """
        SELECT id, url, domain, ip, bound_domains, type
        FROM assets
        WHERE id = ANY($1::bigint[])
        """,
        sorted(all_asset_ids),
    ) if all_asset_ids else []
    assets: dict[int, Any] = {
        int(_value(row, "id", 0)): row for row in asset_rows
    }

    binding_rows = await connection.fetch(
        """
        SELECT f.node_id, b.role, s.source_traffic_id, s.url
        FROM findings f
        JOIN finding_traffic_bindings b ON b.finding_id=f.id
        JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
        WHERE f.node_id = ANY($1::bigint[])
        ORDER BY f.node_id,b.position,b.id
        """,
        list(node_ids),
    )
    by_finding: dict[int, list[Any]] = defaultdict(list)
    for row in binding_rows:
        by_finding[int(_value(row, "node_id", 0) or 0)].append(row)

    eligible: set[int] = set()
    for node_id, finding in by_id.items():
        if finding["status"] in GOAL_INVALIDATING_FINDING_STATUSES:
            continue
        bindings = by_finding.get(node_id, [])
        has_explicit = any(
            str(_value(binding, "role", "") or "").strip().lower()
            in {"proof", "verification"}
            for binding in bindings
        )
        selected = []
        for binding in bindings:
            role = str(_value(binding, "role", "") or "").strip().lower()
            if has_explicit:
                keep = role in {"proof", "verification"}
            else:
                keep = role == "supporting"
            traffic_id = str(_value(binding, "source_traffic_id", "") or "").strip()
            snapshot_host = _host(str(_value(binding, "url", "") or ""))
            if not keep or not traffic_id or not snapshot_host:
                continue
            if any(
                _asset_matches_host(snapshot_host, assets[asset_id])
                for asset_id in finding["asset_ids"]
                if asset_id in assets
            ):
                selected.append(traffic_id)
        if not selected:
            continue

        selected = list(dict.fromkeys(selected))
        if decoy_checker is not None and finding["task_id"] > 0:
            try:
                suspected = decoy_checker(finding["task_id"], selected)
                if inspect.isawaitable(suspected):
                    suspected = await suspected
            except TrafficExchangeNotFound:
                # A retention-pruned exchange remains authoritative, matching
                # the Go lifecycle contract.
                eligible.add(node_id)
                continue
            if not isinstance(suspected, Mapping):
                raise TypeError("decoy traffic checker must return a mapping")
            if all(str(suspected.get(traffic_id, "") or "") for traffic_id in selected):
                continue
        eligible.add(node_id)
    return eligible


async def reopen_goals_proved_by_node_tx(
    connection: Any,
    node_id: int,
    decoy_checker: DecoyTrafficChecker | None = None,
) -> tuple[int, ...]:
    """Re-open met goals whose only remaining proof source is now ineligible.

    Candidate goals are locked in ascending id order. Finding proof selection,
    task-asset host binding, observed facts and verified capability facts are
    re-evaluated using the same state semantics as ARTEX's Go implementation.
    The caller must already hold the global evidence transaction lock and the
    finding/task row locks.
    """
    if isinstance(node_id, bool) or not isinstance(node_id, int) or node_id <= 0:
        raise ValueError("node_id must be a positive integer")

    candidate_rows = await connection.fetch(
        """
        SELECT g.id
        FROM exploration_nodes g
        WHERE g.id IN (
            SELECT DISTINCT gg.id
            FROM exploration_nodes gg
            JOIN exploration_edges e ON e.dst_id=gg.id AND e.rel=$2
            JOIN exploration_nodes src ON src.id=e.src_id
            WHERE gg.kind=$3
              AND gg.state='met'
              AND src.exploration_id=gg.exploration_id
              AND EXISTS (
                  SELECT 1 FROM exploration_nodes withdrawn
                  WHERE withdrawn.id=$1
                    AND withdrawn.exploration_id=gg.exploration_id
              )
              AND (
                  src.id=$1
                  OR (
                      src.kind=$4
                      AND src.payload->>'subtype'=$5
                      AND jsonb_typeof(src.payload->'proving_ids')='array'
                      AND src.payload->'proving_ids' @> to_jsonb($1)
                  )
              )
        )
        ORDER BY g.id
        FOR UPDATE
        """,
        node_id,
        REL_PROVES,
        KIND_GOAL,
        KIND_FACT,
        FACT_SUBTYPE_CAPABILITY,
    )
    candidate_ids = [_row_id(row) for row in candidate_rows]
    if not candidate_ids:
        return ()

    universe_rows = await connection.fetch(
        """
        WITH candidates AS (
            SELECT id, exploration_id
            FROM exploration_nodes
            WHERE id=ANY($1::bigint[]) AND kind=$3 AND state='met'
        ),
        proof_sources AS (
            SELECT e.dst_id AS goal_id,c.exploration_id,src.id,src.kind,src.payload,true AS direct
            FROM exploration_edges e
            JOIN candidates c ON c.id=e.dst_id
            JOIN exploration_nodes src
              ON src.id=e.src_id AND src.exploration_id=c.exploration_id
            WHERE e.rel=$2
        ),
        universe AS (
            SELECT goal_id,exploration_id,id,kind,payload,direct
            FROM proof_sources
            UNION
            SELECT cap.goal_id,cap.exploration_id,pn.id,pn.kind,pn.payload,false
            FROM proof_sources cap
            JOIN exploration_nodes pn
              ON pn.id IN (
                  SELECT elem::bigint
                  FROM jsonb_array_elements_text(
                      CASE
                          WHEN jsonb_typeof(cap.payload->'proving_ids')='array'
                          THEN cap.payload->'proving_ids'
                          ELSE '[]'::jsonb
                      END
                  ) elem
                  WHERE elem ~ '^[0-9]+$'
              )
             AND pn.exploration_id=cap.exploration_id
            WHERE cap.kind=$5
              AND cap.payload->>'subtype'=$6
        )
        SELECT goal_id,exploration_id,id,kind,payload,direct
        FROM universe
        ORDER BY goal_id,id
        """,
        candidate_ids,
        REL_PROVES,
        KIND_GOAL,
        KIND_FINDING,
        KIND_FACT,
        FACT_SUBTYPE_CAPABILITY,
    )
    if not universe_rows:
        await connection.fetch(
            """
            UPDATE exploration_nodes
            SET state='open',blocked_reason=NULL,content_version=content_version+1
            WHERE id=ANY($1::bigint[]) AND kind=$2 AND state='met'
            RETURNING id
            """,
            candidate_ids,
            KIND_GOAL,
        )
        return tuple(candidate_ids)

    goal_universe: dict[int, list[dict[str, Any]]] = defaultdict(list)
    finding_ids: set[int] = set()
    for row in universe_rows:
        goal_id = int(_value(row, "goal_id", 0))
        source_id = int(_value(row, "id", 0))
        kind = str(_value(row, "kind", "") or "")
        payload = _json_object(_value(row, "payload", {}))
        direct = bool(_value(row, "direct", False))
        goal_universe[goal_id].append({
            "id": source_id,
            "kind": kind,
            "payload": payload,
            "direct": direct,
            "exploration_id": int(_value(row, "exploration_id", 0) or 0),
        })
        if kind == KIND_FINDING:
            finding_ids.add(source_id)

    eligible_base: dict[int, set[int]] = defaultdict(set)
    eligible_finding_nodes = await _finding_eligibility(
        connection,
        sorted(finding_ids),
        decoy_checker,
    )
    for goal_id, sources in goal_universe.items():
        for source in sources:
            if source["kind"] == KIND_FINDING and source["id"] in eligible_finding_nodes:
                eligible_base[goal_id].add(source["id"])
            elif source["kind"] == KIND_FACT:
                if await _observed_fact_eligible(
                    connection,
                    source["exploration_id"],
                    source["payload"],
                ):
                    eligible_base[goal_id].add(source["id"])

    eligible_capabilities: dict[int, set[int]] = defaultdict(set)
    for goal_id, sources in goal_universe.items():
        base_ids = eligible_base.get(goal_id, set())
        for source in sources:
            payload = source["payload"]
            if (
                not source["direct"]
                or source["kind"] != KIND_FACT
                or str(payload.get("subtype", "") or "") != FACT_SUBTYPE_CAPABILITY
                or str(payload.get("status", "") or "") not in {"", "held"}
                or payload.get("verified") is not True
            ):
                continue
            proving_ids = _int_array(payload.get("proving_ids", []))
            if any(identifier in base_ids for identifier in proving_ids):
                eligible_capabilities[goal_id].add(source["id"])

    goals_to_reopen: list[int] = []
    for goal_id, sources in goal_universe.items():
        still_proved = any(
            source["direct"]
            and (
                source["id"] in eligible_base.get(goal_id, set())
                or source["id"] in eligible_capabilities.get(goal_id, set())
            )
            for source in sources
        )
        if not still_proved:
            goals_to_reopen.append(goal_id)

    if not goals_to_reopen:
        return ()
    updated = await connection.fetch(
        """
        UPDATE exploration_nodes
        SET state='open',blocked_reason=NULL,content_version=content_version+1
        WHERE id=ANY($1::bigint[])
          AND kind=$2
          AND state='met'
        RETURNING id
        """,
        sorted(goals_to_reopen),
        KIND_GOAL,
    )
    return tuple(sorted(_row_id(row) for row in updated))


__all__ = [
    "DecoyTrafficChecker",
    "TrafficExchangeNotFound",
    "reopen_goals_proved_by_node_tx",
]
