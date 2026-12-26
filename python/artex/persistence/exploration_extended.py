"""Additional graph mutations and reads on top of the scoped exploration store."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from secrets import token_hex
from typing import Any


INTENT_CLAIM_TTL_SECONDS = 90
INTENT_CLAIM_HEARTBEAT_SECONDS = 15


class IntentClaimLost(RuntimeError):
    """The lease token is no longer current; this worker must stop."""


class IntentStateConflict(RuntimeError):
    """The token is current, but the intent has moved out of running state."""


_INTENT_READY_SQL = """(
    NOT (payload ? 'not_before') OR
    (jsonb_typeof(payload->'not_before_unix') = 'number'
     AND payload->'not_before_unix' <= to_jsonb(extract(epoch FROM now())))
)"""

from artex.persistence.exploration import (
    ExplorationStore as _ExplorationStore,
    Node,
    _NODE_COLUMNS,
    _affected_rows,
    _node_from_row,
    _json_object,
)




@dataclass(frozen=True, slots=True)
class Edge:
    source_id: int
    relation: str
    destination_id: int




_RFC3339_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def normalize_intent_schedule(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize not_before while retaining nanosecond precision from Go inputs."""
    normalized = dict(payload)
    normalized.pop("not_before_unix", None)
    if "not_before" not in payload:
        return normalized
    raw = payload["not_before"]
    if not isinstance(raw, str):
        raise ValueError("not_before must be an RFC3339 timestamp with timezone")
    match = _RFC3339_TIMESTAMP.fullmatch(raw)
    if match is None:
        raise ValueError("not_before must be an RFC3339 timestamp with timezone")
    _base, fraction, _zone = match.groups()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            "not_before must be an RFC3339 timestamp with timezone"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("not_before must be an RFC3339 timestamp with timezone")
    parsed_utc = parsed.astimezone(timezone.utc)
    normalized["not_before"] = (
        parsed_utc.strftime("%Y-%m-%dT%H:%M:%S")
        + (("." + fraction.rstrip("0")) if fraction and fraction.rstrip("0") else "")
        + "Z"
    )
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = parsed_utc - epoch
    whole_seconds = delta.days * 86_400 + delta.seconds
    normalized["not_before_unix"] = whole_seconds + int(
        bool(fraction and any(digit != "0" for digit in fraction))
    )
    return normalized


def collect_kind_pages(fetch: Any) -> tuple[Node, ...]:
    """Collect all newest-first pages while refusing a non-advancing cursor."""
    output: list[Node] = []
    before = 0
    while True:
        page, more = fetch(before)
        output.extend(page)
        if not more or not page:
            return tuple(output)
        next_before = page[-1].id
        if next_before <= 0 or (before > 0 and next_before >= before):
            return tuple(output)
        before = next_before



@dataclass(slots=True)
class TokenUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: TokenUsage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens


@dataclass(frozen=True, slots=True)
class TokenUsageBucket:
    day: datetime
    usage: TokenUsage


@dataclass(slots=True)
class IntentCleanup:
    intents: int = 0
    facts: int = 0
    findings: int = 0
    activities: int = 0



def _token_rollup(rows: list[Any]) -> tuple[TokenUsageBucket, ...]:
    """Preserve cumulative usage frames as exactly-once terminal daily rollups."""
    by_day: dict[datetime, TokenUsage] = {}

    def add(at: datetime, usage: TokenUsage) -> None:
        if not any((
            usage.input_tokens,
            usage.output_tokens,
            usage.cache_read_tokens,
            usage.cache_write_tokens,
        )):
            return
        utc = at.astimezone(timezone.utc)
        day = datetime(utc.year, utc.month, utc.day, tzinfo=timezone.utc)
        total = by_day.setdefault(day, TokenUsage())
        total.add(usage)

    pending = TokenUsage()
    pending_at: datetime | None = None
    has_pending = False
    for row in rows:
        kind = str(row[0])
        values = (row[1], row[2], row[3], row[4])
        created_at = row[5]
        current = TokenUsage(*(int(value or 0) for value in values))
        has_current = any(value is not None for value in values)
        if kind == "usage":
            if has_current:
                pending, pending_at, has_pending = current, created_at, True
            continue

        if has_current:
            if has_pending:
                current = TokenUsage(
                    input_tokens=current.input_tokens if values[0] is not None else pending.input_tokens,
                    output_tokens=current.output_tokens if values[1] is not None else pending.output_tokens,
                    cache_read_tokens=current.cache_read_tokens if values[2] is not None else pending.cache_read_tokens,
                    cache_write_tokens=current.cache_write_tokens if values[3] is not None else pending.cache_write_tokens,
                )
            add(created_at, current)
        elif has_pending:
            add(created_at, pending)
        pending, pending_at, has_pending = TokenUsage(), None, False

    if has_pending and pending_at is not None:
        add(pending_at, pending)

    return tuple(
        TokenUsageBucket(day=day, usage=usage)
        for day, usage in sorted(by_day.items(), key=lambda item: item[0])
    )




@dataclass(frozen=True, slots=True)
class TaskSource:
    task_id: int
    exploration_id: int
    description: str
    goal: str
    status: str


@dataclass(frozen=True, slots=True)
class DirectSourceStore:
    task: TaskSource
    store: Any


@dataclass(frozen=True, slots=True)
class SourcedNode:
    node: Node
    source_task_id: int | None = None
    inherited: bool = False


def _inherited_intent_terminal(state: str) -> bool:
    return state in {"done", "blocked", "exhausted", "stopped"}

class ExplorationStore(_ExplorationStore):
    """Exploration store with atomic node/anchor/edge writes and graph reads."""

    async def activity_matches_provenance(
        self,
        activity_id: int,
        *,
        want_operator: bool,
    ) -> bool:
        """Check a human turn or authoritative tool result in this exploration."""
        if isinstance(activity_id, bool) or not isinstance(activity_id, int) or activity_id <= 0:
            return False
        if want_operator:
            query = """
                SELECT EXISTS(
                    SELECT 1 FROM activity
                    WHERE exploration_id=$1 AND id=$2
                      AND worker='user' AND kind='user'
                )
            """
        else:
            query = """
                SELECT EXISTS(
                    SELECT 1 FROM activity
                    WHERE exploration_id=$1 AND id=$2
                      AND kind='tool_result'
                      AND COALESCE(worker,'')<>'dnslog'
                      AND COALESCE(metadata->>'source','')<>'target_response'
                      AND COALESCE(metadata->>'oob_callback','')<>'true'
                      AND COALESCE(metadata->>'kind','') NOT IN
                          ('oob_callback','dnslog_oob_callback')
                      AND NOT (
                          COALESCE(tool,'')='dnslog'
                          AND (
                              COALESCE(summary,'') LIKE 'OOB DNSLog callback %'
                              OR strpos(COALESCE(detail,''),'dnslog_oob ')>0
                              OR strpos(COALESCE(detail,''),'dnslog_oob_callback')>0
                          )
                      )
                )
            """
        async with self.database.acquire() as connection:
            value = await connection.fetchval(query, self.exploration_id, activity_id)
        return bool(value)

    async def tool_result_contains_quoted_lines(
        self,
        activity_id: int,
        quoted: tuple[str, ...] | list[str],
    ) -> bool:
        """Require every evidence line in one authoritative tool result."""
        if isinstance(activity_id, bool) or not isinstance(activity_id, int) or activity_id <= 0:
            return False
        from artex.domain.provenance import evidence_lines_in

        async with self.database.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT COALESCE(summary,'') AS summary,
                       COALESCE(detail,'') AS detail
                FROM activity
                WHERE exploration_id=$1 AND id=$2
                  AND kind='tool_result'
                  AND COALESCE(worker,'')<>'dnslog'
                  AND COALESCE(metadata->>'source','')<>'target_response'
                  AND COALESCE(metadata->>'oob_callback','')<>'true'
                  AND COALESCE(metadata->>'kind','') NOT IN
                      ('oob_callback','dnslog_oob_callback')
                  AND NOT (
                      COALESCE(tool,'')='dnslog'
                      AND (
                          COALESCE(summary,'') LIKE 'OOB DNSLog callback %'
                          OR strpos(COALESCE(detail,''),'dnslog_oob ')>0
                          OR strpos(COALESCE(detail,''),'dnslog_oob_callback')>0
                      )
                  )
                """,
                self.exploration_id,
                activity_id,
            )
        if row is None:
            return False
        return evidence_lines_in(str(row["detail"] or ""), quoted) or evidence_lines_in(
            str(row["summary"] or ""),
            quoted,
        )

    async def operator_activity_containing_quote(
        self,
        node_id: int,
        quote: str,
    ) -> int:
        """Find a quoted human message attached to this intent in this task."""
        if (
            isinstance(node_id, bool)
            or not isinstance(node_id, int)
            or node_id <= 0
            or not isinstance(quote, str)
            or not quote
        ):
            return 0
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """
                SELECT id
                FROM activity
                WHERE exploration_id=$1 AND node_id=$2
                  AND worker='user' AND kind='user'
                  AND (
                      strpos(COALESCE(summary,''),$3)>0
                      OR strpos(COALESCE(detail,''),$3)>0
                  )
                ORDER BY id DESC
                LIMIT 1
                """,
                self.exploration_id,
                node_id,
                quote,
            )
        return int(value or 0)

    async def verify_finding_proof_for_node(
        self,
        node_id: int,
        exchange_exists: Any,
    ) -> Any:
        """Verify current bound capture evidence for a finding graph node."""
        from artex.persistence.finding_proof import verify_finding_proof_for_node

        return await verify_finding_proof_for_node(
            self.database,
            node_id,
            exchange_exists,
        )

    async def link_and_mark_goal_met(
        self,
        evidence_node_id: int,
        goal_id: int,
        *,
        fence: Any = None,
    ) -> bool:
        """Link proof and mark a local goal met under the shared evidence lock."""
        from artex.persistence.finding_proof import link_and_mark_goal_met

        return await link_and_mark_goal_met(
            self.database,
            self.exploration_id,
            evidence_node_id,
            goal_id,
            fence,
        )

    async def verify_and_link_finding_proof(
        self,
        node_id: int,
        goal_id: int,
        exchange_exists: Any,
    ) -> tuple[Any, bool]:
        """Verify a finding, then fence the goal write to that exact evidence version."""
        from artex.persistence.finding_proof import (
            FindingProofFence,
            link_and_mark_goal_met,
            verify_finding_proof_for_node,
        )

        check = await verify_finding_proof_for_node(
            self.database,
            node_id,
            exchange_exists,
        )
        if not check.proven:
            return check, False
        fence = FindingProofFence(
            finding_id=check.finding_id,
            evidence_version=check.evidence_version,
        )
        marked = await link_and_mark_goal_met(
            self.database,
            self.exploration_id,
            node_id,
            goal_id,
            fence,
        )
        return check, marked

    async def append_finding_counterevidence_for_task(
        self,
        task_id: int,
        finding_id: int,
        note: str,
    ) -> bool:
        """Append a non-duplicate counterevidence note for the owning task."""
        from artex.persistence.counterevidence import (
            append_finding_counterevidence_for_task,
        )

        return await append_finding_counterevidence_for_task(
            self.database,
            task_id,
            finding_id,
            note,
        )

    async def record_finding(
        self,
        item: Any,
        *,
        refs: tuple[Any, ...] | list[Any] = (),
        preparer: Any = None,
        prepared: tuple[Any, ...] | list[Any] | None = None,
    ) -> Any:
        """Atomically record a graph finding, anchors, intent edge and traffic."""
        from artex.persistence.recording import FindingRecorder, RecordFindingInput

        if not isinstance(item, RecordFindingInput):
            raise TypeError("item must be RecordFindingInput")
        if item.exploration_id not in (0, self.exploration_id):
            raise ValueError("record input exploration_id does not match this store")
        return await FindingRecorder(self.database, self.exploration_id).record(
            item,
            refs=refs,
            preparer=preparer,
            prepared=prepared,
        )

    async def root(self) -> tuple[str, str]:
        async with self.database.acquire() as connection:
            row = await connection.fetchrow(
                "SELECT description, goal FROM explorations WHERE id=$1",
                self.exploration_id,
            )
        if row is None:
            raise LookupError("exploration does not exist")
        return str(row[0] or ""), str(row[1] or "")

    async def add_node(
        self,
        kind: str,
        payload: dict[str, Any],
        priority: int,
        state: str,
        origin: str,
        anchors: tuple[int, ...] | list[int] = (),
        links: tuple[tuple[int, str], ...] | list[tuple[int, str]] = (),
    ) -> int:
        """Insert a node and its asset anchors/lineage links in one transaction."""
        raw_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        async with self.database.transaction() as connection:
            if kind == "goal":
                await connection.fetch(
                    "SELECT id FROM tasks WHERE exploration_id=$1 ORDER BY id FOR SHARE",
                    self.exploration_id,
                )
            anchor_ids = tuple(int(value) for value in anchors)
            if anchor_ids:
                rows = await connection.fetch(
                    "SELECT id FROM assets WHERE id = ANY($1::bigint[]) "
                    "ORDER BY id FOR KEY SHARE",
                    list(anchor_ids),
                )
                found = {int(row[0]) for row in rows}
                missing = list(dict.fromkeys(value for value in anchor_ids if value not in found))
                if missing:
                    raise ValueError(
                        f"asset IDs do not exist: {missing}; use existing IDs or register the assets first"
                    )
            node_id = int(await connection.fetchval(
                """INSERT INTO exploration_nodes(
                       exploration_id, kind, payload, priority, state, origin
                   ) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id""",
                self.exploration_id, kind, raw_payload, priority, state, origin,
            ))
            for asset_id in anchor_ids:
                await connection.execute(
                    "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) "
                    "ON CONFLICT DO NOTHING",
                    node_id, asset_id,
                )
            for source_id, relation in links:
                if source_id <= 0 or not relation:
                    raise ValueError("node link requires a source node and relation")
                source_exists = await connection.fetchval(
                    "SELECT EXISTS(SELECT 1 FROM exploration_nodes "
                    "WHERE id=$1 AND exploration_id=$2)",
                    source_id, self.exploration_id,
                )
                if not source_exists:
                    raise ValueError(
                        f"node link source {source_id} is not in exploration {self.exploration_id}"
                    )
                await connection.execute(
                    """INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
                       VALUES ($1,$2,$3,$4)
                       ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
                    self.exploration_id, source_id, relation, node_id,
                )
        return node_id

    async def origin_fact_id(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT id FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='fact' AND state='origin'
                   ORDER BY id LIMIT 1""",
                self.exploration_id,
            )
        return int(value) if value is not None else 0

    async def anchor(self, node_id: int, asset_id: int) -> None:
        if node_id <= 0 or asset_id <= 0:
            return
        async with self.database.acquire() as connection:
            await connection.execute(
                "INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) "
                "ON CONFLICT DO NOTHING",
                node_id, asset_id,
            )

    async def link(self, source_id: int, relation: str, destination_id: int) -> None:
        async with self.database.acquire() as connection:
            await connection.execute(
                """INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
                   VALUES ($1,$2,$3,$4)
                   ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING""",
                self.exploration_id, source_id, relation, destination_id,
            )

    async def set_node_state(self, node_id: int, state: str) -> None:
        async with self.database.acquire() as connection:
            await connection.execute(
                """UPDATE exploration_nodes
                   SET state=$1, blocked_reason=NULL, content_version=content_version+1
                   WHERE id=$2 AND exploration_id=$3""",
                state, node_id, self.exploration_id,
            )

    async def update_goal_payload(self, node_id: int, text: str, vulnclass: str = "") -> None:
        payload: dict[str, str] = {"text": text}
        if vulnclass:
            payload["vulnclass"] = vulnclass
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """UPDATE exploration_nodes SET payload=$1
                   WHERE id=$2 AND exploration_id=$3 AND kind='goal' AND state='open'""",
                raw, node_id, self.exploration_id,
            )
        if _affected_rows(status) == 0:
            raise LookupError("open goal does not exist")

    async def list_by_kind(self, kind: str, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 500
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND kind=$2 ORDER BY id DESC LIMIT $3",
                self.exploration_id, kind, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def list_by_kind_page(
        self, kind: str, before: int = 0, limit: int = 0
    ) -> tuple[tuple[Node, ...], bool]:
        if limit <= 0:
            limit = 300
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND kind=$2 AND ($3 <= 0 OR id < $3) "
                "ORDER BY id DESC LIMIT $4",
                self.exploration_id, kind, before, limit + 1,
            )
        has_more = len(rows) > limit
        return tuple(_node_from_row(row) for row in rows[:limit]), has_more

    async def count_finished_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT COUNT(*) FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='intent'
                     AND state IN ('done','blocked','exhausted')""",
                self.exploration_id,
            )
        return int(value or 0)

    async def count_open_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT COUNT(*) FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='intent' AND state='open'""",
                self.exploration_id,
            )
        return int(value or 0)

    async def get_node(self, node_id: int) -> Node | None:
        async with self.database.acquire() as connection:
            row = await connection.fetchrow(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes WHERE id=$1 AND exploration_id=$2",
                node_id, self.exploration_id,
            )
        return _node_from_row(row) if row is not None else None

    async def nodes(self, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 2000
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 ORDER BY id LIMIT $2",
                self.exploration_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def nodes_by_ids(self, ids: tuple[int, ...] | list[int]) -> tuple[Node, ...]:
        if not ids:
            return ()
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"SELECT {_NODE_COLUMNS} FROM exploration_nodes "
                "WHERE exploration_id=$1 AND id = ANY($2::bigint[]) ORDER BY id",
                self.exploration_id, list(ids),
            )
        return tuple(_node_from_row(row) for row in rows)

    async def edges_touching(
        self, ids: tuple[int, ...] | list[int]
    ) -> tuple[Edge, ...]:
        if not ids:
            return ()
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT src_id, rel, dst_id FROM exploration_edges
                   WHERE exploration_id=$1
                     AND (src_id = ANY($2::bigint[]) OR dst_id = ANY($2::bigint[]))""",
                self.exploration_id, list(ids),
            )
        return tuple(
            Edge(source_id=int(row[0]), relation=str(row[1]), destination_id=int(row[2]))
            for row in rows
        )

    async def edges(self, limit: int = 0) -> tuple[Edge, ...]:
        if limit <= 0:
            limit = 5000
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT src_id, rel, dst_id FROM exploration_edges
                   WHERE exploration_id=$1 LIMIT $2""",
                self.exploration_id, limit,
            )
        return tuple(
            Edge(source_id=int(row[0]), relation=str(row[1]), destination_id=int(row[2]))
            for row in rows
        )

    async def facts_yielded(self, intent_id: int) -> tuple[int, ...]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT node.id
                   FROM exploration_edges AS edge
                   JOIN exploration_nodes AS node
                     ON node.id=edge.dst_id
                    AND node.exploration_id=edge.exploration_id
                   WHERE edge.exploration_id=$1
                     AND edge.src_id=$2
                     AND edge.rel='yields'
                     AND node.kind='fact'
                   ORDER BY node.id""",
                self.exploration_id, intent_id,
            )
        return tuple(int(row[0]) for row in rows)

    async def reset_running_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """WITH reclaimed AS (
                     UPDATE exploration_nodes
                     SET state='open', completed_at=NULL, blocked_reason=NULL,
                         unclaim_token=NULL
                     WHERE exploration_id=$1 AND kind='intent' AND state='running'
                       AND (last_heartbeat_at IS NULL OR
                            last_heartbeat_at < now() - $2 * INTERVAL '1 second')
                     RETURNING id
                   ), released AS (
                     UPDATE coverage_frontier
                     SET state='untested', updated_at=now()
                     WHERE task_id=(SELECT id FROM tasks WHERE exploration_id=$1)
                       AND state='running'
                       AND intent_id IN (SELECT id FROM reclaimed)
                   )
                   SELECT count(*) FROM reclaimed""",
                self.exploration_id, INTENT_CLAIM_TTL_SECONDS,
            )
        return int(value or 0)

    async def reopen_intent(self, intent_id: int) -> bool:
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """UPDATE exploration_nodes
                   SET state='open', completed_at=NULL, blocked_reason=NULL
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'
                     AND state IN ('blocked','exhausted','stopped')""",
                intent_id, self.exploration_id,
            )
        return _affected_rows(status) > 0

    async def reopen_blocked_intents(self) -> int:
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """UPDATE exploration_nodes
                   SET state='open', completed_at=NULL, blocked_reason=NULL
                   WHERE exploration_id=$1 AND kind='intent' AND state='blocked'""",
                self.exploration_id,
            )
        return _affected_rows(status)

    async def set_intent_state(self, intent_id: int, state: str) -> None:
        terminal = state in {"done", "blocked", "exhausted", "stopped"}
        async with self.database.acquire() as connection:
            await connection.execute(
                """UPDATE exploration_nodes
                   SET state=$1, blocked_reason=NULL,
                       content_version=content_version+1,
                       completed_at=CASE WHEN $4 THEN now() ELSE NULL END
                   WHERE id=$2 AND exploration_id=$3 AND kind='intent'""",
                state, intent_id, self.exploration_id, terminal,
            )

    async def compare_and_set_intent_state(
        self, intent_id: int, expected: str, state: str
    ) -> bool:
        terminal = state in {"done", "blocked", "exhausted", "stopped"}
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """UPDATE exploration_nodes
                   SET state=$1, blocked_reason=NULL,
                       content_version=content_version+1,
                       completed_at=CASE WHEN $5 THEN now() ELSE NULL END
                   WHERE id=$2 AND exploration_id=$3 AND kind='intent' AND state=$4""",
                state, intent_id, self.exploration_id, expected, terminal,
            )
        return _affected_rows(status) == 1

    async def claim_intent(self, intent_id: int, owner: str) -> bool:
        return await self.claim_intent_token(intent_id, owner) is not None

    async def claim_intent_token(self, intent_id: int, owner: str) -> str | None:
        token = token_hex(16)
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                f"""UPDATE exploration_nodes
                    SET state='running', owner=$1, unclaim_token=$4, last_heartbeat_at=now()
                    WHERE id=$2 AND exploration_id=$3 AND kind='intent'
                      AND state='open' AND {_INTENT_READY_SQL}
                    RETURNING unclaim_token""",
                owner, intent_id, self.exploration_id, token,
            )
        return str(value) if value else None

    async def claim_paused_intent_token(self, intent_id: int) -> str | None:
        token = token_hex(16)
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """UPDATE exploration_nodes
                   SET state='running', blocked_reason=NULL,
                       content_version=content_version+1, completed_at=NULL,
                       unclaim_token=$3, last_heartbeat_at=now()
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='paused'
                   RETURNING unclaim_token""",
                intent_id, self.exploration_id, token,
            )
        return str(value) if value else None

    async def heartbeat_intent_claim(self, intent_id: int, token: str) -> None:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """UPDATE exploration_nodes SET last_heartbeat_at=now()
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'
                     AND state='running' AND unclaim_token=$3
                   RETURNING id""",
                intent_id, self.exploration_id, token,
            )
        if value is None:
            raise IntentClaimLost(f"heartbeat for intent {intent_id} rejected")

    async def settle_intent_claim(self, intent_id: int, token: str, state: str) -> None:
        terminal = state in {"done", "blocked", "exhausted", "stopped"}
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """UPDATE exploration_nodes
                   SET state=$1, blocked_reason=NULL,
                       content_version=content_version+1,
                       completed_at=CASE WHEN $5 THEN now() ELSE NULL END,
                       unclaim_token=NULL
                   WHERE id=$2 AND exploration_id=$3 AND kind='intent'
                     AND state='running' AND unclaim_token=$4
                   RETURNING id""",
                state, intent_id, self.exploration_id, token, terminal,
            )
            if value is not None:
                return
            current = await connection.fetchval(
                """SELECT unclaim_token FROM exploration_nodes
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'""",
                intent_id, self.exploration_id,
            )
        if current == token:
            raise IntentStateConflict(
                f"intent {intent_id} is no longer in the running state"
            )
        raise IntentClaimLost(f"result write for intent {intent_id} rejected")

    async def settle_intent_claim_blocked(
        self, intent_id: int, token: str, reason: str
    ) -> None:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """UPDATE exploration_nodes
                   SET state='blocked', blocked_reason=NULLIF($1,''),
                       completed_at=now(), unclaim_token=NULL
                   WHERE id=$2 AND exploration_id=$3 AND kind='intent'
                     AND state='running' AND unclaim_token=$4
                   RETURNING id""",
                reason, intent_id, self.exploration_id, token,
            )
            if value is not None:
                return
            current = await connection.fetchval(
                """SELECT unclaim_token FROM exploration_nodes
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'""",
                intent_id, self.exploration_id,
            )
        if current == token:
            raise IntentStateConflict(
                f"intent {intent_id} is no longer in the running state"
            )
        raise IntentClaimLost(f"blocked result write for intent {intent_id} rejected")
    async def add_intent(
        self,
        payload: dict[str, Any],
        priority: int,
        anchors: tuple[int, ...] | list[int] = (),
        origin: str = "",
    ) -> int:
        normalized = normalize_intent_schedule(payload)
        return await self.add_node(
            "intent", normalized, priority, "open", origin or "planner", anchors
        )

    async def add_goal(self, payload: dict[str, Any], origin: str = "") -> int:
        return await self.add_node("goal", payload, 0, "open", origin)

    async def origin_fact_id(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT id FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='fact' AND state='origin'
                   ORDER BY id LIMIT 1""",
                self.exploration_id,
            )
        return int(value) if value is not None else 0

    async def has_active_intent(self) -> bool:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT EXISTS(SELECT 1 FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='intent'
                     AND state IN ('open','running','paused'))""",
                self.exploration_id,
            )
        return bool(value)

    async def has_open_goal(self) -> bool:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT EXISTS(SELECT 1 FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='goal' AND state='open')""",
                self.exploration_id,
            )
        return bool(value)

    async def open_goal_fingerprint(self) -> str:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT id FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='goal' AND state='open'
                   ORDER BY id""",
                self.exploration_id,
            )
        return ",".join(str(int(row[0])) for row in rows)

    async def frontier(self, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 50
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"""SELECT {_NODE_COLUMNS} FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent' AND state='open'
                    ORDER BY priority DESC, id ASC LIMIT $2""",
                self.exploration_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def frontier_after(
        self, after_priority: int, after_id: int, limit: int = 0
    ) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 50
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"""SELECT {_NODE_COLUMNS} FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent' AND state='open'
                      AND (priority < $2 OR (priority = $2 AND id > $3))
                    ORDER BY priority DESC, id ASC LIMIT $4""",
                self.exploration_id, after_priority, after_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def ready_frontier(self, limit: int = 0) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 50
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"""SELECT {_NODE_COLUMNS} FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent' AND state='open'
                      AND {_INTENT_READY_SQL}
                    ORDER BY priority DESC, id ASC LIMIT $2""",
                self.exploration_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def ready_frontier_after(
        self, after_priority: int, after_id: int, limit: int = 0
    ) -> tuple[Node, ...]:
        if limit <= 0:
            limit = 50
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                f"""SELECT {_NODE_COLUMNS} FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent' AND state='open'
                      AND {_INTENT_READY_SQL}
                      AND (priority < $2 OR (priority = $2 AND id > $3))
                    ORDER BY priority DESC, id ASC LIMIT $4""",
                self.exploration_id, after_priority, after_id, limit,
            )
        return tuple(_node_from_row(row) for row in rows)

    async def count_ready_intents(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                f"""SELECT count(*) FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent' AND state='open'
                      AND {_INTENT_READY_SQL}""",
                self.exploration_id,
            )
        return int(value or 0)

    async def has_runnable_or_running_intent(self) -> bool:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                f"""SELECT EXISTS(SELECT 1 FROM exploration_nodes
                    WHERE exploration_id=$1 AND kind='intent'
                      AND (state='running' OR
                           (state='open' AND {_INTENT_READY_SQL})))""",
                self.exploration_id,
            )
        return bool(value)

    async def list_all_by_kind(self, kind: str, page_size: int = 0) -> tuple[Node, ...]:
        if page_size <= 0:
            page_size = 300

        async def fetch(before: int) -> tuple[tuple[Node, ...], bool]:
            return await self.list_by_kind_page(kind, before=before, limit=page_size)

        collected: list[Node] = []
        before = 0
        while True:
            page, more = await fetch(before)
            collected.extend(page)
            if not more or not page:
                return tuple(collected)
            next_before = page[-1].id
            if next_before <= 0 or (before > 0 and next_before >= before):
                return tuple(collected)
            before = next_before
    async def waive_goal(self, goal_id: int, reason: str, actor: str = "") -> str:
        """Atomically abandon an open goal and persist the operator sign-off."""
        patch: dict[str, Any] = {
            "waived_by_operator": True,
            "waiver_reason": reason,
            "waived_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
                "+00:00", "Z"
            ),
        }
        if actor:
            patch["waived_by"] = actor
        raw = json.dumps(patch, ensure_ascii=False, separators=(",", ":"))
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """UPDATE exploration_nodes
                   SET payload=payload || $1::jsonb,
                       state='abandoned',
                       content_version=content_version+1
                   WHERE id=$2 AND exploration_id=$3
                     AND kind='goal' AND state='open'
                   RETURNING COALESCE(payload->>'text', '')""",
                raw, goal_id, self.exploration_id,
            )
        if value is None:
            raise LookupError("open goal does not exist")
        return str(value)

    async def count_abandoned_goals(self) -> int:
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                """SELECT COUNT(*) FROM exploration_nodes
                   WHERE exploration_id=$1 AND kind='goal' AND state='abandoned'""",
                self.exploration_id,
            )
        return int(value or 0)

    async def delete_goal(self, goal_id: int) -> None:
        async with self.database.acquire() as connection:
            status = await connection.execute(
                """DELETE FROM exploration_nodes
                   WHERE id=$1 AND exploration_id=$2 AND kind='goal'""",
                goal_id, self.exploration_id,
            )
        if _affected_rows(status) == 0:
            raise LookupError("goal does not exist")

    async def stats(self) -> dict[str, int]:
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT kind, count(*) FROM exploration_nodes
                   WHERE exploration_id=$1 GROUP BY kind""",
                self.exploration_id,
            )
        return {str(row[0]): int(row[1]) for row in rows}

    async def soft_delete_intent(self, intent_id: int, reason: str) -> str:
        """Soft-delete an open/running/paused intent without removing its lineage."""
        async with self.database.transaction() as connection:
            row = await connection.fetchrow(
                """SELECT state, payload FROM exploration_nodes
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'
                   FOR UPDATE""",
                intent_id, self.exploration_id,
            )
            if row is None:
                raise LookupError("intent not found")
            state = str(row[0])
            if state not in {"running", "paused", "open"}:
                raise IntentStateConflict(
                    f"intent state {state} cannot be deleted"
                )
            await connection.execute(
                """UPDATE exploration_nodes
                   SET state='deleted', delete_reason=$3, blocked_reason=NULL,
                       content_version=content_version+1, completed_at=now()
                   WHERE id=$1 AND exploration_id=$2""",
                intent_id, self.exploration_id, reason,
            )
            await connection.execute(
                "DELETE FROM side_question_sessions WHERE intent_id=$1",
                intent_id,
            )
            payload = _json_object(row[1])
            summary = payload.get("summary", "")
            return summary if isinstance(summary, str) else ""

    async def cancel_intent(self, intent_id: int) -> IntentCleanup:
        """Delete an intent and only those descendants exclusively owned by it.

        Goals and origin facts are protected. Descendants are discovered through
        yields/derived_from edges, and a candidate is removed only when every
        incoming parent of that candidate is already in the deletion set.
        Token usage is rolled up before activity deletion; findings rows are
        deleted before their graph nodes. All operations share one transaction.
        """
        cleanup = IntentCleanup()
        async with self.database.transaction() as connection:
            exists = await connection.fetchval(
                """SELECT 1 FROM exploration_nodes
                   WHERE id=$1 AND exploration_id=$2 AND kind='intent'
                   FOR UPDATE""",
                intent_id, self.exploration_id,
            )
            if exists is None:
                raise LookupError("intent not found")

            node_rows = await connection.fetch(
                """SELECT id, kind, state FROM exploration_nodes
                   WHERE exploration_id=$1""",
                self.exploration_id,
            )
            kinds: dict[int, str] = {}
            protected: set[int] = set()
            for row in node_rows:
                node_id, kind, state = int(row[0]), str(row[1]), str(row[2])
                kinds[node_id] = kind
                if kind == "goal" or (kind == "fact" and state == "origin"):
                    protected.add(node_id)

            edge_rows = await connection.fetch(
                """SELECT src_id, rel, dst_id FROM exploration_edges
                   WHERE exploration_id=$1""",
                self.exploration_id,
            )
            parents_of: dict[int, list[int]] = {}
            down_of: dict[int, list[int]] = {}
            for row in edge_rows:
                source, relation, destination = int(row[0]), str(row[1]), int(row[2])
                parents_of.setdefault(destination, []).append(source)
                if relation in {"yields", "derived_from"}:
                    down_of.setdefault(source, []).append(destination)

            delete_set = {intent_id}
            changed = True
            while changed:
                changed = False
                for source in tuple(delete_set):
                    for destination in down_of.get(source, ()):
                        if destination in delete_set or destination in protected:
                            continue
                        if all(parent in delete_set for parent in parents_of.get(destination, ())):
                            delete_set.add(destination)
                            changed = True

            ids = sorted(delete_set)
            intent_ids: list[int] = []
            finding_ids: list[int] = []
            for node_id in ids:
                kind = kinds.get(node_id)
                if kind == "intent":
                    intent_ids.append(node_id)
                    cleanup.intents += 1
                elif kind == "fact":
                    cleanup.facts += 1
                elif kind == "finding":
                    finding_ids.append(node_id)
                    cleanup.findings += 1

            for deleted_intent_id in intent_ids:
                rows = await connection.fetch(
                    """SELECT kind, input_tokens, output_tokens, cache_read_tokens,
                              cache_write_tokens, created_at
                       FROM activity
                       WHERE exploration_id=$1 AND node_id=$2 AND kind IN ('usage','result')
                       ORDER BY id""",
                    self.exploration_id, deleted_intent_id,
                )
                buckets = _token_rollup(rows)
                activity_status = await connection.execute(
                    "DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2",
                    self.exploration_id, deleted_intent_id,
                )
                cleanup.activities += _affected_rows(activity_status)
                for bucket in buckets:
                    metadata = json.dumps(
                        {
                            "cancelled_intent_id": deleted_intent_id,
                            "token_day": bucket.day.date().isoformat(),
                            "token_rollup": True,
                        },
                        separators=(",", ":"),
                    )
                    usage = bucket.usage
                    await connection.execute(
                        """INSERT INTO activity(
                               exploration_id, worker, kind, summary, metadata,
                               input_tokens, output_tokens, cache_read_tokens,
                               cache_write_tokens, created_at
                           ) VALUES ($1,'token-ledger','result',$2,$3,$4,$5,$6,$7,$8)""",
                        self.exploration_id,
                        f"Token metering for cancelled intent #{deleted_intent_id}",
                        metadata,
                        usage.input_tokens,
                        usage.output_tokens,
                        usage.cache_read_tokens,
                        usage.cache_write_tokens,
                        bucket.day,
                    )
                await connection.execute(
                    "DELETE FROM side_question_sessions WHERE intent_id=$1",
                    deleted_intent_id,
                )

            for finding_id in finding_ids:
                await connection.execute(
                    "DELETE FROM findings WHERE node_id=$1", finding_id
                )

            removed = 0
            for node_id in ids:
                status = await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2",
                    node_id, self.exploration_id,
                )
                removed += _affected_rows(status)
            if removed != len(ids):
                raise RuntimeError("intent cleanup changed concurrently")

        return cleanup

    async def direct_source_stores(self) -> tuple[DirectSourceStore, ...]:
        """Resolve live direct task sources only; never recursively expand them."""
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                """SELECT source.id, source.exploration_id, source.description,
                          source.goal, source.status
                   FROM tasks AS owner
                   JOIN task_relations AS relation ON relation.task_id=owner.id
                   JOIN tasks AS source
                     ON source.id=relation.source_task_id AND source.deleted_at IS NULL
                   WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
                   ORDER BY relation.created_at, source.id""",
                self.exploration_id,
            )
        return tuple(
            DirectSourceStore(
                task=TaskSource(
                    task_id=int(row[0]),
                    exploration_id=int(row[1]),
                    description=str(row[2] or ""),
                    goal=str(row[3] or ""),
                    status=str(row[4] or ""),
                ),
                store=type(self)(self.database, int(row[1])),
            )
            for row in rows
        )

    async def task_id(self) -> int:
        """Return the non-deleted task bound to this exploration, or zero."""
        async with self.database.acquire() as connection:
            value = await connection.fetchval(
                "SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL",
                self.exploration_id,
            )
        return int(value) if value is not None else 0

    async def list_by_kind_with_sources(
        self, kind: str, limit: int = 0
    ) -> tuple[SourcedNode, ...]:
        """Return local nodes plus nodes from each direct source in relation order.

        Limits apply independently to each exploration. Inherited in-flight intents
        are excluded: source intent data is exposed only after a terminal outcome.
        """
        local_nodes = await self.list_by_kind(kind, limit)
        output = [SourcedNode(node=node) for node in local_nodes]
        for source in await self.direct_source_stores():
            nodes = await source.store.list_by_kind(kind, limit)
            for node in nodes:
                if kind == "intent" and not _inherited_intent_terminal(node.state):
                    continue
                output.append(
                    SourcedNode(
                        node=node,
                        source_task_id=source.task.task_id,
                        inherited=True,
                    )
                )
        return tuple(output)

    async def get_node_with_sources(self, node_id: int) -> SourcedNode | None:
        """Resolve a node locally first, then in direct source explorations."""
        local = await self.get_node(node_id)
        if local is not None:
            return SourcedNode(node=local)
        for source in await self.direct_source_stores():
            node = await source.store.get_node(node_id)
            if node is None:
                continue
            if node.kind == "intent" and not _inherited_intent_terminal(node.state):
                continue
            return SourcedNode(
                node=node,
                source_task_id=source.task.task_id,
                inherited=True,
            )
        return None

