from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone

import pytest

from artex.config.secrets import SecretBox
from artex.domain.traffic import TrafficRef
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.better_proof import BETTER_PROOF_TRAFFIC
from artex.persistence.traffic_evidence import (
    FINDING_EVIDENCE_LOCK_KEY,
    FindingTrafficStore,
    PreparedTrafficEvidence,
    TrafficEvidenceSnapshot,
)


class BetterProofConnection:
    def __init__(self, prepared):
        self.prepared = prepared
        self.calls = []
        self.version = 4
        self.owner_task_id = 9
        self.node_id = 123
        self.binding_rows = []
        self.snapshot_insert_args = []
        self.binding_insert_args = []
        self.updates = []
        self.next_binding_id = 81
        self.finding_status = "confirmed"
        self.finding_evidence = "original proof"
        self.asset_rows = [{
            "type": "http_service",
            "domain": "target.local",
            "ip": "",
            "url": "https://target.local/",
            "bound_domains": [],
        }]

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO traffic_evidence_snapshots" in query:
            self.snapshot_insert_args.append(args)
        if "UPDATE findings SET evidence_version" in query:
            self.version += 1
        if "UPDATE findings SET evidence=$2" in query:
            self.finding_evidence = args[1]
            self.updates.append(("finding", args))
        if "jsonb_set(payload" in query:
            self.updates.append(("node", args))
        return "UPDATE 1"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "SELECT task_id FROM findings" in query:
            return {"task_id": self.owner_task_id}
        if "SELECT deleted_at FROM tasks" in query:
            return {"deleted_at": None}
        if "SELECT state FROM task_archives" in query:
            return None
        if "SELECT evidence_version FROM findings" in query and "FOR UPDATE" in query:
            return {"evidence_version": self.version}
        if "SELECT evidence_version, report_evidence_version" in query:
            return {
                "evidence_version": self.version,
                "report_evidence_version": 0,
            }
        if "SELECT status, vulnclass, summary, evidence, node_id" in query:
            return {
                "status": self.finding_status,
                "vulnclass": "idor",
                "summary": "Issue at https://target.local/orders/7",
                "evidence": self.finding_evidence,
                "node_id": self.node_id,
            }
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "COALESCE(MAX(position)+1" in query:
            return len(self.binding_rows)
        if "INSERT INTO finding_traffic_bindings" in query:
            self.binding_insert_args.append(args)
            item = self.prepared
            snapshot = item.snapshot
            self.binding_rows.append({
                "binding_id": self.next_binding_id,
                "finding_id": args[0],
                "snapshot_id": args[1],
                "role": args[2],
                "note": args[3],
                "position": args[4],
                "binding_created_at": datetime(2026, 12, 26, tzinfo=timezone.utc),
                "source_traffic_id": snapshot.source_traffic_id,
                "captured_at": snapshot.captured_at,
                "url": snapshot.url,
                "method": snapshot.method,
                "status": snapshot.status,
                "content_type": snapshot.content_type,
                "req_head": snapshot.req_head,
                "resp_head": snapshot.resp_head,
                "req_hash": snapshot.req_hash,
                "resp_hash": snapshot.resp_hash,
                "req_len": snapshot.req_len,
                "resp_len": snapshot.resp_len,
                "snapshot_created_at": snapshot.created_at,
                "rewritten": snapshot.rewritten,
                "rewrite_rule_ids": list(snapshot.rewrite_rule_ids),
            })
            return self.next_binding_id
        if "SELECT node_id FROM findings" in query:
            return self.node_id
        raise AssertionError(f"unexpected fetchval: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "SELECT g.id" in query and "FOR UPDATE" in query:
            return []
        if "FROM finding_traffic_bindings AS b" in query:
            return tuple(self.binding_rows)
        if "JOIN assets AS a" in query:
            return tuple(self.asset_rows)
        raise AssertionError(f"unexpected fetch: {query}")


class BetterProofDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.secret_box = SecretBox(b"b" * 32)
        self.committed = False
        self.rolled_back = False

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        else:
            self.committed = True

    def decoy_traffic_checker(self):
        return None


class PreparedStub:
    def __init__(self, prepared):
        self.prepared = prepared

    async def prepare(self, task_id, refs, *, allow_unowned=False):
        assert task_id == 9
        assert allow_unowned is False
        assert tuple(refs) == (self.prepared.ref,)
        return (self.prepared,)


def _prepared(role="proof"):
    snapshot = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id="traffic-proof",
        captured_at=1700000000,
        url="https://target.local/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\n",
        resp_head="HTTP/1.1 200 OK\r\n",
        req_hash="a" * 64,
        resp_hash="b" * 64,
        req_len=12,
        resp_len=22,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    snapshot = TrafficEvidenceSnapshot(
        **{
            field: getattr(snapshot, field)
            for field in snapshot.__dataclass_fields__
            if field != "id"
        },
        id=traffic_snapshot_id(snapshot),
    )
    return PreparedTrafficEvidence(
        TrafficRef("traffic-proof", role, "duplicate report"),
        snapshot,
    )


@pytest.mark.asyncio
async def test_bind_better_refs_commits_binding_and_better_proof_text_together():
    prepared = _prepared("proof")
    connection = BetterProofConnection(prepared)
    database = BetterProofDatabase(connection)
    store = FindingTrafficStore(database)

    after, better = await store.bind_better_refs(
        9,
        7,
        (prepared.ref,),
        PreparedStub(prepared),
        "reproduced the issue with another account",
        expected_version=4,
    )

    assert database.committed and not database.rolled_back
    assert after.version == 5
    assert len(after.bindings) == 1
    assert better == (BETTER_PROOF_TRAFFIC,)
    assert connection.finding_evidence.startswith(
        "original proof\n\n### Better proof from a later report"
    )
    assert "traffic traffic-proof" in connection.finding_evidence
    assert connection.finding_evidence.endswith(
        "reproduced the issue with another account"
    )
    assert connection.updates[0][0] == "finding"
    assert connection.updates[1][0] == "node"
    assert connection.updates[1][1] == (123, connection.finding_evidence)
    assert connection.calls[0][0] == "execute"
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)


@pytest.mark.asyncio
async def test_bind_better_refs_preserves_closed_finding_text_but_keeps_binding():
    prepared = _prepared("proof")
    connection = BetterProofConnection(prepared)
    connection.finding_status = "fixed"
    database = BetterProofDatabase(connection)
    after, better = await FindingTrafficStore(database).bind_better_refs(
        9,
        7,
        (prepared.ref,),
        PreparedStub(prepared),
        "new proof",
    )

    assert database.committed
    assert len(after.bindings) == 1
    assert better == ()
    assert connection.finding_evidence == "original proof"
    assert not any(kind == "finding" for kind, _ in connection.updates)


@pytest.mark.asyncio
async def test_bind_better_refs_rejects_owner_mismatch_and_decoy_before_writing():
    prepared = _prepared()
    connection = BetterProofConnection(prepared)
    connection.owner_task_id = 10
    database = BetterProofDatabase(connection)
    with pytest.raises(Exception, match="another task"):
        await FindingTrafficStore(database).bind_better_refs(
            9, 7, (prepared.ref,), PreparedStub(prepared), "new"
        )
    assert database.rolled_back
    assert not connection.snapshot_insert_args

    connection = BetterProofConnection(prepared)
    database = BetterProofDatabase(connection)
    database.decoy_traffic_checker = lambda _task, _ids: {
        "traffic-proof": "suspected"
    }
    with pytest.raises(Exception, match="decoy"):
        await FindingTrafficStore(database).bind_better_refs(
            9, 7, (prepared.ref,), PreparedStub(prepared), "new"
        )
    assert connection.calls == []
