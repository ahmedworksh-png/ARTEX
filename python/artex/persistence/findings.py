"""PostgreSQL repository for standalone ARTEX findings and report quality."""
from __future__ import annotations
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable
from artex.domain.findings import REPORT_STATES, VERIFICATION_STATUSES, normalize_severity, resolve_finding_name
from artex.persistence.exploration import _affected_rows

@dataclass(frozen=True, slots=True)
class FindingRecord:
    id:int; task_id:int|None; node_id:int|None; vulnclass:str; name:str; severity:str
    summary:str; evidence:str; worker:str; asset_ids:tuple[int,...]; status:str; report_state:str
    created_at:datetime; task_description:str; evidence_version:int; report_evidence_version:int
    poe_level:int; verification_status:str; verification_note:str; counterevidence:str
    confidence_rationale:str; traffic_count:int; report:str=""
    @property
    def report_stale(self)->bool:
        return bool(self.report) and self.evidence_version != self.report_evidence_version

@dataclass(frozen=True, slots=True)
class FindingMeta:
    id:int; status:str; asset_ids:tuple[int,...]; traffic_count:int

@dataclass(frozen=True, slots=True)
class FindingQuality:
    meta:FindingMeta; poe_level:int; verification_status:str; verification_note:str
    counterevidence:str; confidence_rationale:str; report:str
    evidence_version:int; report_evidence_version:int
    @property
    def report_stale(self)->bool:
        return bool(self.report) and self.evidence_version != self.report_evidence_version

@dataclass(frozen=True, slots=True)
class FindingBatchResult:
    id:int; previous:str=""; found:bool=False; changed:bool=False; notified:bool=False

_SELECT="""SELECT f.id,f.task_id,f.node_id,f.vulnclass,COALESCE(f.name,'') AS name,
f.severity,f.summary,f.evidence,f.worker,f.asset_ids,COALESCE(f.status,'pending') AS status,
COALESCE(f.report_state,'none') AS report_state,f.created_at,COALESCE(t.description,'') AS task_description,
f.evidence_version,f.report_evidence_version,f.poe_level,
COALESCE(f.verification_status,'unverified') AS verification_status,
COALESCE(f.verification_note,'') AS verification_note,f.counterevidence,f.confidence_rationale,
(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) AS traffic_count,
COALESCE(f.report,'') AS report FROM findings f LEFT JOIN tasks t ON f.task_id=t.id"""

@dataclass(frozen=True, slots=True)
class FindingFilter:
    """Filters supported by the global list, excluding unresolved asset/company scopes."""
    severity: str = ""
    status: str = ""
    report_state: str = ""
    verification_status: str = ""
    vulnclass: str = ""
    task_id: str | int = ""
    query: str = ""
    sort: str = "time"


@dataclass(frozen=True, slots=True)
class FindingPage:
    items: tuple[FindingRecord, ...]
    total: int
    page: int
    page_size: int


@dataclass(frozen=True, slots=True)
class FindingGroup:
    task_id: int | None
    task_name: str
    task_description: str
    task_status: str
    count: int
    critical: int
    high: int
    medium: int
    low: int
    last_found_at: datetime


@dataclass(frozen=True, slots=True)
class FindingGroupPage:
    groups: tuple[FindingGroup, ...]
    total_groups: int
    total_findings: int
    page: int
    page_size: int


@dataclass(frozen=True, slots=True)
class FindingTaskOption:
    id: int
    name: str
    description: str
    count: int


@dataclass(frozen=True, slots=True)
class FindingStats:
    total: int
    pending: int
    submitted: int
    accepted: int
    critical: int
    high: int
    medium: int
    low: int
    vuln_classes: tuple[str, ...]
    tasks: tuple[FindingTaskOption, ...]


class FindingStore:
    """Task-aware finding repository. Triage side effects are deliberately not bypassed."""
    def __init__(self,database:Any)->None: self.database=database

    async def add_finding(self,task_id:int,node_id:int,vulnclass:str,name:str,severity:str,
                          summary:str,evidence:str,worker:str,asset_ids:Iterable[int]|None=None)->int:
        ids=_asset_ids(asset_ids)
        async with self.database.acquire() as c:
            value=await c.fetchval("""INSERT INTO findings(task_id,node_id,vulnclass,name,severity,
            summary,evidence,worker,asset_ids) VALUES(NULLIF($1,0),NULLIF($2,0),$3,$4,$5,$6,$7,$8,$9::jsonb)
            RETURNING id""",task_id,node_id,vulnclass,resolve_finding_name(name,summary,vulnclass),
            normalize_severity(severity),summary,evidence,worker,json.dumps(ids))
        return int(value)

    async def get_finding(self,finding_id:int)->FindingRecord|None:
        async with self.database.acquire() as c: row=await c.fetchrow(_SELECT+" WHERE f.id=$1",finding_id)
        return _record(row) if row is not None else None

    async def extract_lessons_for_task(self, task_id: int) -> int:
        """Rebuild evidence-gated RSI lessons for one task."""
        from artex.persistence.lessons import extract_lessons_for_task_tx

        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            raise ValueError("task_id must be a positive integer")
        async with self.database.transaction() as connection:
            return await extract_lessons_for_task_tx(connection, task_id)

    async def set_status_with_notify(
        self,
        finding_id: int,
        status: str,
    ) -> FindingBatchResult:
        """Set one finding's triage status with graph/goal/notification effects."""
        from artex.persistence.triage import set_finding_statuses_with_notify

        results = await set_finding_statuses_with_notify(
            self.database,
            (finding_id,),
            status,
        )
        return results[0]

    async def set_statuses_with_notify(
        self,
        finding_ids: Iterable[int],
        status: str,
    ) -> tuple[FindingBatchResult, ...]:
        """Set several triage statuses in one transaction."""
        from artex.persistence.triage import set_finding_statuses_with_notify

        return await set_finding_statuses_with_notify(
            self.database,
            finding_ids,
            status,
        )

    async def set_statuses_with_notify_for_tasks(
        self,
        finding_ids: Iterable[int],
        status: str,
        task_ids: Iterable[int],
    ) -> tuple[FindingBatchResult, ...]:
        """Task-bound triage path; any foreign finding rolls back the entire batch."""
        from artex.persistence.triage import set_finding_statuses_with_notify

        return await set_finding_statuses_with_notify(
            self.database,
            finding_ids,
            status,
            task_ids=task_ids,
        )

    async def set_verification(self,finding_id:int,status:str,poe_level:int,note:str)->None:
        if status not in VERIFICATION_STATUSES: raise ValueError(f"invalid verification status {status!r}")
        if not 0<=poe_level<=4: raise ValueError(f"invalid POE level {poe_level} (want 0-4)")
        async with self.database.acquire() as c:
            result=await c.execute("UPDATE findings SET verification_status=$2,poe_level=$3,verification_note=$4 WHERE id=$1",finding_id,status,poe_level,note)
        if _affected(result)==0: raise LookupError(f"finding {finding_id} does not exist")

    async def set_report_state(self,finding_id:int,state:str)->FindingBatchResult:
        return (await self.set_report_states([finding_id],state))[0]

    async def set_report_states(self,finding_ids:Iterable[int],state:str)->tuple[FindingBatchResult,...]:
        if state not in REPORT_STATES: raise ValueError(f"invalid report state {state!r}")
        ids=tuple(_positive(x,"finding_id") for x in finding_ids); out=[]
        async with self.database.transaction() as c:
            for fid in ids:
                row=await c.fetchrow("SELECT COALESCE(report_state,'none'),node_id FROM findings WHERE id=$1 FOR UPDATE",fid)
                if row is None: out.append(FindingBatchResult(fid)); continue
                old=str(row[0] or "none")
                if old==state: out.append(FindingBatchResult(fid,old,True,False)); continue
                await c.execute("UPDATE findings SET report_state=$2 WHERE id=$1",fid,state)
                if row[1] is not None: await _mirror(c,int(row[1]),"report_state",state)
                out.append(FindingBatchResult(fid,old,True,True))
        return tuple(out)

    async def patch_fields(self,finding_id:int,*,report_state:str|None=None,severity:str|None=None,
                           name:str|None=None,vulnclass:str|None=None)->tuple[str,bool]:
        fields=[]
        if report_state is not None:
            if report_state not in REPORT_STATES: raise ValueError(f"invalid report state {report_state!r}")
            fields.append(("report_state",report_state))
        if severity is not None: fields.append(("severity",normalize_severity(severity)))
        if name is not None: fields.append(("name",name))
        if vulnclass is not None: fields.append(("vulnclass",vulnclass))
        if not fields:
            async with self.database.acquire() as c:
                return "",bool(await c.fetchval("SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)",finding_id))
        async with self.database.transaction() as c:
            row=await c.fetchrow("SELECT COALESCE(status,'pending'),node_id FROM findings WHERE id=$1 FOR UPDATE",finding_id)
            if row is None:return "",False
            for col,val in fields:
                await c.execute(f"UPDATE findings SET {col}=$2 WHERE id=$1",finding_id,val)
                if row[1] is not None: await _mirror(c,int(row[1]),col,val)
            return str(row[0]),True

    async def update_report_with_verification(
        self,
        task_id: int,
        node_id: int,
        report: str,
        poe_level: int,
        evidence_quotes: Iterable[str],
        blob_store: Any,
        *,
        max_attempts: int = 3,
        clean_room_enabled: bool | None = None,
    ) -> Any:
        """Save a task-owned report and POE verification against one evidence version."""
        from artex.persistence.report_verification import (
            update_finding_report_with_verification,
        )

        return await update_finding_report_with_verification(
            self.database,
            task_id,
            node_id,
            report,
            poe_level,
            tuple(evidence_quotes),
            blob_store,
            max_attempts=max_attempts,
            clean_room_enabled=clean_room_enabled,
        )

    async def set_report_by_node_id(self,node_id:int,report:str)->int:
        _positive(node_id,"node_id")
        async with self.database.transaction() as c:
            row=await c.fetchrow("SELECT id FROM findings WHERE node_id=$1 FOR UPDATE",node_id)
            if row is None:return 0
            await c.execute("UPDATE findings SET report=$2,report_evidence_version=evidence_version WHERE id=$1",int(row[0]),report)
        return 1

    async def finding_meta_by_node_id(self,task_id:int)->dict[int,FindingMeta]:
        if task_id<=0:return {}
        async with self.database.acquire() as c:
            rows=await c.fetch("""SELECT node_id,id,COALESCE(status,'pending'),asset_ids,
            (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id)
            FROM findings WHERE task_id=$1 AND node_id IS NOT NULL""",task_id)
        return {int(r[0]):FindingMeta(int(r[1]),str(r[2]),_decode_ids(r[3]),int(r[4])) for r in rows}

    async def finding_quality_by_node_id(self,task_id:int)->dict[int,FindingQuality]:
        if task_id<=0:return {}
        async with self.database.acquire() as c:
            rows=await c.fetch("""SELECT node_id,id,COALESCE(status,'pending'),asset_ids,
            (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id),
            COALESCE(poe_level,0),COALESCE(verification_status,'unverified'),
            COALESCE(verification_note,''),COALESCE(counterevidence,''),COALESCE(confidence_rationale,''),
            evidence_version,report_evidence_version,COALESCE(report,'')
            FROM findings WHERE task_id=$1 AND node_id IS NOT NULL""",task_id)
        out={}
        for r in rows:
            meta=FindingMeta(int(r[1]),str(r[2]),_decode_ids(r[3]),int(r[4]))
            out[int(r[0])]=FindingQuality(meta,int(r[5]),str(r[6]),str(r[7]),str(r[8]),str(r[9]),str(r[12]),int(r[10]),int(r[11]))
        return out




    async def stats(self, filters: FindingFilter | None = None) -> FindingStats:
        """Return live finding dashboard counts and filters from one DB snapshot.

        Archived-task aggregates and company attribution are omitted until the
        corresponding archive and asset/company repositories are ported.
        """
        selected = filters or FindingFilter()
        where, args = _finding_where(selected)
        from_clause = " FROM findings f LEFT JOIN tasks t ON f.task_id=t.id"
        and_clause = (where + " AND ") if where else " WHERE "
        async with self.database.transaction() as connection:
            await connection.execute(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
            )
            counts = await connection.fetchrow(
                "SELECT count(*), "
                "count(*) FILTER (WHERE f.status='pending'), "
                "count(*) FILTER (WHERE f.report_state='submitted'), "
                "count(*) FILTER (WHERE f.report_state='accepted'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='critical'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='high'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='medium'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='low')"
                + from_clause + where,
                *args,
            )
            class_rows = await connection.fetch(
                "SELECT DISTINCT f.vulnclass" + from_clause + and_clause
                + "f.vulnclass <> '' ORDER BY f.vulnclass",
                *args,
            )
            task_rows = await connection.fetch(
                "SELECT f.task_id, COALESCE(t.name,''), COALESCE(t.description,''), count(*)"
                + from_clause + and_clause
                + "f.task_id IS NOT NULL GROUP BY f.task_id,t.name,t.description "
                "ORDER BY max(f.created_at) DESC",
                *args,
            )
        return FindingStats(
            total=int(counts[0] or 0),
            pending=int(counts[1] or 0),
            submitted=int(counts[2] or 0),
            accepted=int(counts[3] or 0),
            critical=int(counts[4] or 0),
            high=int(counts[5] or 0),
            medium=int(counts[6] or 0),
            low=int(counts[7] or 0),
            vuln_classes=tuple(str(row[0]) for row in class_rows),
            tasks=tuple(
                FindingTaskOption(
                    id=int(row[0]), name=str(row[1]), description=str(row[2]),
                    count=int(row[3]),
                )
                for row in task_rows
            ),
        )

    async def group_page(self, filters: FindingFilter | None = None, *, page: int = 1,
                         page_size: int = 10) -> FindingGroupPage:
        """Aggregate findings by live task (and one unassigned/deleted-task bucket).

        Aggregates intentionally cover the live findings table only. Archived-task
        summaries are not merged until the archive repository is ported.
        """
        selected = filters or FindingFilter()
        page = page if isinstance(page, int) and not isinstance(page, bool) and page > 0 else 1
        page_size = page_size if isinstance(page_size, int) and not isinstance(page_size, bool) and page_size > 0 else 10
        where, args = _finding_where(selected)
        grouped_from = (
            " FROM findings f LEFT JOIN tasks t ON f.task_id=t.id" + where +
            " GROUP BY t.id,t.name,t.description,t.status,t.paused,t.queued"
        )
        async with self.database.acquire() as connection:
            totals = await connection.fetchrow(
                "SELECT count(*), COALESCE(sum(finding_count),0) FROM "
                "(SELECT count(*) AS finding_count" + grouped_from + ") grouped_findings",
                *args,
            )
            total_groups, total_findings = int(totals[0] or 0), int(totals[1] or 0)
            if total_groups == 0 or page > (total_groups - 1) // page_size + 1:
                return FindingGroupPage((), total_groups, total_findings, page, page_size)

            if selected.sort == "severity":
                order = (
                    f"MAX(CASE {_NORMALIZED_FINDING_SEVERITY} "
                    "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
                    "WHEN 'medium' THEN 2 WHEN 'moderate' THEN 2 "
                    "WHEN 'low' THEN 1 ELSE 0 END) DESC, "
                    "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
                )
            else:
                order = "MAX(f.created_at) DESC, t.id DESC NULLS LAST"

            query = (
                "SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), "
                "COALESCE(CASE WHEN t.status IN ('done','failed','timeout') THEN t.status "
                "WHEN t.queued THEN 'queued' WHEN t.paused THEN 'paused' ELSE t.status END,''), "
                "count(*), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='critical'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='high'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='medium'), "
                f"count(*) FILTER (WHERE {_NORMALIZED_FINDING_SEVERITY}='low'), "
                "max(f.created_at)" + grouped_from + f" ORDER BY {order} "
                f"LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}"
            )
            rows = await connection.fetch(
                query, *args, page_size, (page - 1) * page_size
            )

        groups = tuple(
            FindingGroup(
                task_id=int(row[0]) if row[0] is not None else None,
                task_name=str(row[1]),
                task_description=str(row[2]),
                task_status=str(row[3]),
                count=int(row[4]),
                critical=int(row[5]),
                high=int(row[6]),
                medium=int(row[7]),
                low=int(row[8]),
                last_found_at=row[9],
            )
            for row in rows
        )
        return FindingGroupPage(groups, total_groups, total_findings, page, page_size)

    async def list_page(self, filters: FindingFilter | None = None, *, page: int = 1,
                        page_size: int = 20) -> FindingPage:
        """List one page with exact count and stable ordering."""
        selected = filters or FindingFilter()
        page = page if isinstance(page, int) and not isinstance(page, bool) and page > 0 else 1
        page_size = page_size if isinstance(page_size, int) and not isinstance(page_size, bool) and page_size > 0 else 20
        where, args = _finding_where(selected)
        order = _finding_order(selected.sort)
        async with self.database.acquire() as connection:
            total = int(await connection.fetchval(
                "SELECT count(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id" + where,
                *args,
            ) or 0)
            if total == 0 or page > (total - 1) // page_size + 1:
                return FindingPage((), total, page, page_size)
            rows = await connection.fetch(
                _SELECT + where + f" ORDER BY {order} LIMIT ${len(args) + 1} OFFSET ${len(args) + 2}",
                *args, page_size, (page - 1) * page_size,
            )
        return FindingPage(tuple(_record(row) for row in rows), total, page, page_size)

    async def list_filtered(self, filters: FindingFilter | None = None, *,
                            limit: int = 500) -> tuple[FindingRecord, ...]:
        """List matching findings without a separate count query."""
        selected = filters or FindingFilter()
        limit = limit if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else 500
        where, args = _finding_where(selected)
        order = _finding_order(selected.sort)
        async with self.database.acquire() as connection:
            rows = await connection.fetch(
                _SELECT + where + f" ORDER BY {order} LIMIT ${len(args) + 1}",
                *args, limit,
            )
        return tuple(_record(row) for row in rows)


_NORMALIZED_FINDING_SEVERITY = (
    "lower(regexp_replace(f.severity, '^[[:space:]]+|[[:space:]]+$', '', 'g'))"
)


def _finding_order(sort: str) -> str:
    if sort == "severity":
        return (
            f"CASE {_NORMALIZED_FINDING_SEVERITY} "
            "WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
            "WHEN 'medium' THEN 2 WHEN 'moderate' THEN 2 "
            "WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC"
        )
    return "f.created_at DESC, f.id DESC"


def _finding_where(filters: FindingFilter) -> tuple[str, tuple[object, ...]]:
    """Build safe SQL for filters that do not require asset-tree resolution."""
    conditions: list[str] = []
    args: list[object] = []

    def equal(column: str, value: str) -> None:
        if value:
            args.append(value)
            conditions.append("f." + column + " = $" + str(len(args)))

    if filters.severity:
        value = normalize_severity(filters.severity)
        if value:
            args.append(value)
            conditions.append(
                "CASE " + _NORMALIZED_FINDING_SEVERITY +
                " WHEN 'moderate' THEN 'medium' ELSE " +
                _NORMALIZED_FINDING_SEVERITY + " END = $" + str(len(args))
            )
        else:
            conditions.append("FALSE")

    equal("status", filters.status)
    equal("report_state", filters.report_state)
    equal("verification_status", filters.verification_status)
    equal("vulnclass", filters.vulnclass)

    task_id = filters.task_id
    if task_id == "__unassigned__":
        conditions.append("(f.task_id IS NULL OR t.id IS NULL)")
    else:
        parsed_task = 0
        if isinstance(task_id, int) and not isinstance(task_id, bool):
            parsed_task = task_id
        elif isinstance(task_id, str):
            digits = task_id[1:] if task_id[:1] in {"+", "-"} else task_id
            if digits and all("0" <= char <= "9" for char in digits):
                parsed_task = int(task_id)
        if parsed_task > 0:
            args.append(parsed_task)
            conditions.append("f.task_id = $" + str(len(args)))

    query = filters.query.strip()
    if query:
        # Keep user-supplied LIKE metacharacters literal.
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        args.append("%" + escaped + "%")
        placeholder = "$" + str(len(args))
        escape_clause = " ESCAPE E'\\\\'"
        conditions.append(
            "(COALESCE(f.name,'') ILIKE " + placeholder + escape_clause + " OR "
            "f.vulnclass ILIKE " + placeholder + escape_clause + " OR "
            "f.summary ILIKE " + placeholder + escape_clause + " OR "
            "f.evidence ILIKE " + placeholder + escape_clause + " OR "
            "COALESCE(f.report,'') ILIKE " + placeholder + escape_clause + ")"
        )
    return (" WHERE " + " AND ".join(conditions) if conditions else ""), tuple(args)


async def _mirror(c:Any,node_id:int,key:str,value:str)->None:
    await c.execute("UPDATE exploration_nodes SET payload=jsonb_set(payload,ARRAY[$2]::text[],to_jsonb($3::text),true) WHERE id=$1",node_id,key,value)

def _positive(value:int,field:str)->int:
    if isinstance(value,bool) or not isinstance(value,int) or value<=0: raise ValueError(f"{field} must be a positive integer")
    return value

def _asset_ids(values:Iterable[int]|None)->list[int]:
    out=[]
    for value in values or ():
        if isinstance(value,bool) or not isinstance(value,int): raise TypeError("asset_ids must contain integers")
        out.append(value)
    return out

def _decode_ids(raw:Any)->tuple[int,...]:
    if isinstance(raw,(str,bytes,bytearray)):raw=json.loads(raw)
    if raw is None:return ()
    if not isinstance(raw,list) or any(isinstance(x,bool) or not isinstance(x,int) for x in raw):raise ValueError("finding asset_ids must be an integer array")
    return tuple(raw)

def _record(r:Any)->FindingRecord:
    return FindingRecord(int(r["id"]),int(r["task_id"]) if r["task_id"] is not None else None,
    int(r["node_id"]) if r["node_id"] is not None else None,str(r["vulnclass"] or ""),
    resolve_finding_name(str(r["name"] or ""),str(r["summary"] or ""),str(r["vulnclass"] or "")),
    str(r["severity"] or ""),str(r["summary"] or ""),str(r["evidence"] or ""),str(r["worker"] or ""),
    _decode_ids(r["asset_ids"]),str(r["status"]),str(r["report_state"]),r["created_at"],
    str(r["task_description"]),int(r["evidence_version"]),int(r["report_evidence_version"]),
    int(r["poe_level"]),str(r["verification_status"]),str(r["verification_note"]),
    str(r["counterevidence"] or ""),str(r["confidence_rationale"] or ""),int(r["traffic_count"]),str(r["report"]))

def _affected(status:str)->int:
    try:return int(status.rsplit(" ",1)[1])
    except (AttributeError,ValueError,IndexError):return 0
