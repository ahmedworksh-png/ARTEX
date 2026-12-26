"""Transactional merging of materially better duplicate-finding evidence."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from artex.domain.cors import is_cors_finding, validate_cors_proof_heads
from artex.domain.findings import (
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_FIXED,
    FINDING_IGNORED,
    FINDING_RESOLVED,
)
from artex.domain.traffic import callback_receipt, response_status
from artex.evidence.snapshot import utf8_clean
from artex.persistence.traffic_evidence import (
    FindingTrafficBinding,
    TrafficEvidenceSnapshot,
)

BETTER_PROOF_TRAFFIC = "proof_traffic"
BETTER_CONTROL_TRAFFIC = "control_traffic"
BETTER_PROOF_EVIDENCE_RUNES = 8_000

_EVIDENCE_URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)
_CLOSED_FINDING_STATUSES = frozenset({
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_IGNORED,
    FINDING_FIXED,
    FINDING_RESOLVED,
})


def evidence_url_host(raw_url: str) -> str:
    """Return a normalized hostname without userinfo, port or trailing dot."""
    try:
        host = urlsplit(raw_url.strip()).hostname or ""
    except ValueError:
        return ""
    return host.strip().lower().rstrip(".")


def _host_matches(host: str, hosts: Mapping[str, bool] | set[str]) -> bool:
    for name in hosts:
        if host == name:
            return True
        if name.startswith(".") and host.endswith(name):
            return True
    return False


def answered_by_host(
    snapshot: TrafficEvidenceSnapshot,
    hosts: Mapping[str, bool] | set[str],
) -> bool:
    """A proof exchange must receive a response, not a callback receipt."""
    status = response_status(snapshot.status, snapshot.resp_head)
    if status == 0 or callback_receipt(snapshot.url, status):
        return False
    host = evidence_url_host(snapshot.url)
    return bool(host) and _host_matches(host, hosts)


def qualifying_proof(
    binding: FindingTrafficBinding,
    *,
    cors: bool,
    hosts: Mapping[str, bool] | set[str],
) -> bool:
    if binding.role.strip().lower() not in {"proof", "verification"}:
        return False
    if not answered_by_host(binding.snapshot, hosts):
        return False
    if cors:
        try:
            validate_cors_proof_heads(
                binding.snapshot.req_head,
                binding.snapshot.resp_head,
            )
        except ValueError:
            return False
    return True


def repeats_proof(
    control: FindingTrafficBinding,
    all_bindings: Sequence[FindingTrafficBinding],
    *,
    cors: bool,
    hosts: Mapping[str, bool] | set[str],
) -> bool:
    """A control repeats the proof request or comes from a host with no proof."""
    same_host = False
    for binding in all_bindings:
        if not qualifying_proof(binding, cors=cors, hosts=hosts):
            continue
        proof = binding.snapshot
        control_snapshot = control.snapshot
        if (
            proof.method == control_snapshot.method
            and proof.url == control_snapshot.url
            and proof.req_hash == control_snapshot.req_hash
            and proof.req_head == control_snapshot.req_head
        ):
            return True
        same_host = (
            same_host
            or evidence_url_host(proof.url) == evidence_url_host(control_snapshot.url)
        )
    return not same_host


def better_proof(
    before: Sequence[FindingTrafficBinding],
    after: Sequence[FindingTrafficBinding],
    *,
    cors: bool,
    hosts: Mapping[str, bool] | set[str],
) -> tuple[tuple[str, ...], tuple[FindingTrafficBinding, ...]]:
    """Determine whether new bindings add a valid proof and/or distinct control."""
    had_proof = any(
        qualifying_proof(binding, cors=cors, hosts=hosts)
        for binding in before
    )
    had_control = any(
        binding.role == "baseline"
        and answered_by_host(binding.snapshot, hosts)
        and not repeats_proof(
            binding,
            after,
            cors=cors,
            hosts=hosts,
        )
        for binding in before
    )

    better: list[str] = []
    added: list[FindingTrafficBinding] = []
    if not had_proof:
        for binding in after:
            if qualifying_proof(binding, cors=cors, hosts=hosts):
                added.append(binding)
        if not added:
            return (), ()
        better.append(BETTER_PROOF_TRAFFIC)

    if had_control:
        return tuple(better), tuple(added)

    for binding in after:
        if (
            binding.role != "baseline"
            or not answered_by_host(binding.snapshot, hosts)
            or repeats_proof(binding, after, cors=cors, hosts=hosts)
        ):
            continue
        better.append(BETTER_CONTROL_TRAFFIC)
        added.append(binding)
        return tuple(better), tuple(added)

    return tuple(better), tuple(added)


def merge_better_evidence(
    current: str,
    evidence: str,
    added: Sequence[FindingTrafficBinding],
    *,
    now: datetime | None = None,
) -> str:
    """Append a dated traffic manifest and bounded, UTF-8-clean duplicate report."""
    moment = now or datetime.now(timezone.utc)
    current_clean = current.strip()
    out: list[str] = []
    if current_clean:
        out.append(current_clean)
        out.append("")
    out.append(f"### Better proof from a later report ({moment.date().isoformat()})")
    for binding in added:
        snapshot = binding.snapshot
        out.append(
            f"- {binding.role}: {snapshot.method} {snapshot.url}, "
            f"HTTP {response_status(snapshot.status, snapshot.resp_head)} "
            f"(traffic {snapshot.source_traffic_id})"
        )
    cleaned = utf8_clean(evidence or "")
    cleaned = cleaned[:BETTER_PROOF_EVIDENCE_RUNES]
    if cleaned and cleaned not in current:
        out.append("")
        out.append(cleaned)
    return "\n".join(out).strip()


def _json_list(value: Any) -> list[Any]:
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
            result = json.loads(value)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return []
        return result if isinstance(result, list) else []
    return []


async def finding_hosts_tx(
    connection: Any,
    finding_id: int,
    before: Sequence[FindingTrafficBinding],
    text: str,
) -> dict[str, bool]:
    """Collect the hosts named by linked assets, earlier evidence and finding text."""
    hosts: dict[str, bool] = {}

    def add(host: str) -> None:
        normalized = (host or "").strip().lower().rstrip(".")
        if normalized:
            hosts[normalized] = True

    rows = await connection.fetch(
        """
        SELECT a.type,
               COALESCE(a.domain,'') AS domain,
               COALESCE(a.ip,'') AS ip,
               COALESCE(a.url,'') AS url,
               to_jsonb(a.bound_domains) AS bound_domains
        FROM findings AS f
        JOIN assets AS a
          ON f.asset_ids @> to_jsonb(ARRAY[a.id])
        WHERE f.id=$1
        """,
        finding_id,
    )
    for row in rows:
        domain = str(_value(row, "domain", "") or "")
        kind = str(_value(row, "type", "") or "")
        add(domain)
        add(str(_value(row, "ip", "") or ""))
        add(evidence_url_host(str(_value(row, "url", "") or "")))
        if kind == "root_domain" and domain.strip():
            add("." + domain.strip())
        for bound in _json_list(_value(row, "bound_domains", [])):
            add(str(bound))

    for binding in before:
        add(evidence_url_host(binding.snapshot.url))
    for raw_url in _EVIDENCE_URL_RE.findall(text or ""):
        add(evidence_url_host(raw_url))
    return hosts


def _value(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    try:
        return row[key]
    except (KeyError, TypeError, IndexError):
        return getattr(row, key, default)


async def improve_finding_proof_tx(
    connection: Any,
    finding_id: int,
    before: Sequence[FindingTrafficBinding],
    after: Sequence[FindingTrafficBinding],
    evidence: str,
    *,
    now: datetime | None = None,
) -> tuple[str, ...]:
    """Merge better evidence while keeping status, verification and severity intact.

    Caller must already hold the global evidence advisory lock and the owning
    task/finding row locks. Updates to the findings table and graph POC payload
    commit or roll back with the newly attached bindings.
    """
    row = await connection.fetchrow(
        """
        SELECT status, vulnclass, summary, evidence, node_id
        FROM findings
        WHERE id=$1
        FOR UPDATE
        """,
        finding_id,
    )
    if row is None:
        raise LookupError("finding does not exist")
    status = str(_value(row, "status", "") or "").strip().lower()
    if status in _CLOSED_FINDING_STATUSES:
        return ()

    vuln_class = str(_value(row, "vulnclass", "") or "")
    summary = str(_value(row, "summary", "") or "")
    current = str(_value(row, "evidence", "") or "")
    node_id = _value(row, "node_id")
    hosts = await finding_hosts_tx(
        connection,
        finding_id,
        before,
        summary + "\n" + current,
    )
    better, added = better_proof(
        before,
        after,
        cors=is_cors_finding(vuln_class),
        hosts=hosts,
    )
    if not better:
        return ()

    merged = merge_better_evidence(
        current,
        evidence,
        added,
        now=now,
    )
    await connection.execute(
        "UPDATE findings SET evidence=$2 WHERE id=$1",
        finding_id,
        merged,
    )
    if node_id is not None:
        await connection.execute(
            """
            UPDATE exploration_nodes
            SET payload=jsonb_set(payload,'{evidence,poc}',to_jsonb($2::text))
            WHERE id=$1
              AND jsonb_typeof(payload->'evidence')='object'
            """,
            int(node_id),
            merged,
        )
    return better


__all__ = [
    "BETTER_CONTROL_TRAFFIC",
    "BETTER_PROOF_EVIDENCE_RUNES",
    "BETTER_PROOF_TRAFFIC",
    "answered_by_host",
    "better_proof",
    "evidence_url_host",
    "finding_hosts_tx",
    "improve_finding_proof_tx",
    "merge_better_evidence",
    "qualifying_proof",
    "repeats_proof",
]
