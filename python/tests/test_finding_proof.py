from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from artex.persistence.finding_proof import (
    FindingProofFence,
    FindingProofVerificationError,
    link_and_mark_goal_met,
    verify_finding_proof_for_node,
)
from artex.persistence.exploration_extended import ExplorationStore
from artex.persistence.traffic_evidence import FINDING_EVIDENCE_LOCK_KEY


class ProofConnection:
    def __init__(
        self,
        *,
        finding=None,
        bindings=(),
        assets=(),
        goal_exists=True,
    ):
        self.finding = finding
        self.bindings = tuple(bindings)
        self.assets = tuple(assets)
        self.goal_exists = goal_exists
        self.calls = []
        self.edges = []
        self.goal_updates = []
        self.fail_edge = False

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        if "INSERT INTO exploration_edges" in query:
            if self.fail_edge:
                raise RuntimeError("edge insert failed")
            self.edges.append(args)
        return "OK"

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "FROM findings" in query and "WHERE node_id=$1" in query:
            return self.finding
        if "FROM findings" in query and "WHERE id=$1" in query and "FOR UPDATE" in query:
            return self.finding
        raise AssertionError(f"unexpected fetchrow: {query}")

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM finding_traffic_bindings AS b" in query:
            return self.bindings
        if "FROM assets" in query:
            return self.assets
        raise AssertionError(f"unexpected fetch: {query}")

    async def fetchval(self, query, *args):
        self.calls.append(("fetchval", query, args))
        if "UPDATE exploration_nodes" in query and "state='met'" in query:
            self.goal_updates.append(args)
            return 900 if self.goal_exists else None
        raise AssertionError(f"unexpected fetchval: {query}")


class ProofDatabase:
    def __init__(self, connection):
        self.connection = connection
        self.committed = False
        self.rolled_back = False
        self.released = False

    @asynccontextmanager
    async def acquire(self):
        try:
            yield self.connection
        finally:
            self.released = True

    @asynccontextmanager
    async def transaction(self):
        try:
            yield self.connection
        except BaseException:
            self.rolled_back = True
            raise
        else:
            self.committed = True


def _finding(*, assets=(10,), version=6, status="confirmed"):
    return {
        "id": 77,
        "evidence_version": version,
        "asset_ids": list(assets),
        "status": status,
    }


def _binding(
    *,
    role="proof",
    traffic_id="capture-1",
    url="https://api.target.example/orders/7",
):
    return {
        "source_traffic_id": traffic_id,
        "url": url,
        "role": role,
    }


def _asset(
    *,
    id=10,
    type="http_service",
    domain="api.target.example",
    ip="",
    bound_domains=(),
    url="",
):
    return {
        "id": id,
        "type": type,
        "domain": domain,
        "ip": ip,
        "bound_domains": list(bound_domains),
        "url": url,
    }


@pytest.mark.asyncio
async def test_verify_finding_proof_matches_task_asset_and_capture_exchange():
    connection = ProofConnection(
        finding=_finding(),
        bindings=(_binding(),),
        assets=(_asset(),),
    )
    database = ProofDatabase(connection)
    seen = []

    async def exchange_exists(traffic_id):
        seen.append(traffic_id)
        return traffic_id == "capture-1"

    result = await verify_finding_proof_for_node(
        database,
        123,
        exchange_exists,
    )

    assert result.proven is True
    assert result.finding_id == 77
    assert result.evidence_version == 6
    assert result.matched_traffic_ids == ("capture-1",)
    assert result.proof_traffic_ids == ("capture-1",)
    assert seen == ["capture-1"]
    assert database.released


@pytest.mark.asyncio
async def test_verify_finding_proof_allows_supporting_only_as_fallback():
    connection = ProofConnection(
        finding=_finding(),
        bindings=(
            _binding(role="supporting", traffic_id="support-1"),
            _binding(role="baseline", traffic_id="baseline-1"),
        ),
        assets=(_asset(),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(connection),
        123,
        lambda traffic_id: True,
    )
    assert result.proven is True
    assert result.matched_traffic_ids == ("support-1",)


@pytest.mark.asyncio
async def test_explicit_proof_never_falls_back_to_matching_supporting_when_filtered():
    connection = ProofConnection(
        finding=_finding(),
        bindings=(
            _binding(role="proof", traffic_id="explicit", url="https://foreign.example/"),
            _binding(role="supporting", traffic_id="support", url="https://api.target.example/"),
        ),
        assets=(_asset(),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(connection),
        123,
        lambda traffic_id: True,
    )
    assert result.proven is False
    assert result.matched_traffic_ids == ()
    assert "host does not match" in result.reason


@pytest.mark.asyncio
async def test_baseline_only_never_proves_and_missing_capture_is_not_proven():
    baseline = ProofConnection(
        finding=_finding(),
        bindings=(_binding(role="baseline"),),
        assets=(_asset(),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(baseline),
        123,
        lambda _: True,
    )
    assert result.proven is False
    assert "only baseline" in result.reason

    missing = ProofConnection(
        finding=_finding(),
        bindings=(_binding(),),
        assets=(_asset(),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(missing),
        123,
        lambda _: False,
    )
    assert result.proven is False
    assert "does not exist" in result.reason


@pytest.mark.asyncio
async def test_verify_finding_proof_fails_closed_when_capture_checker_missing_or_errors():
    connection = ProofConnection(
        finding=_finding(),
        bindings=(_binding(),),
        assets=(_asset(),),
    )
    with pytest.raises(FindingProofVerificationError, match="unavailable"):
        await verify_finding_proof_for_node(
            ProofDatabase(connection),
            123,
            None,
        )

    async def broken(_traffic_id):
        raise RuntimeError("capture backend offline")

    with pytest.raises(FindingProofVerificationError, match="capture lookup failed"):
        await verify_finding_proof_for_node(
            ProofDatabase(connection),
            123,
            broken,
        )


@pytest.mark.asyncio
async def test_verify_finding_proof_requires_linked_assets_and_asset_hosts():
    no_assets = ProofConnection(
        finding=_finding(assets=()),
        bindings=(_binding(),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(no_assets),
        123,
        lambda _: True,
    )
    assert result.proven is False
    assert "asset_ids is empty" in result.reason

    no_hosts = ProofConnection(
        finding=_finding(),
        bindings=(_binding(),),
        assets=(_asset(domain="", ip="", url="", bound_domains=()),),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(no_hosts),
        123,
        lambda _: True,
    )
    assert result.proven is False
    assert "no host" in result.reason


@pytest.mark.asyncio
async def test_verify_finding_proof_accepts_root_domain_subdomain_and_bound_domain():
    root = ProofConnection(
        finding=_finding(),
        bindings=(_binding(url="https://api.child.corp.example/orders/1"),),
        assets=(
            _asset(type="root_domain", domain="corp.example"),
        ),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(root),
        123,
        lambda _: True,
    )
    assert result.proven is True

    bound = ProofConnection(
        finding=_finding(),
        bindings=(_binding(url="https://legacy.example.net/orders/1"),),
        assets=(
            _asset(domain="", bound_domains=("legacy.example.net",)),
        ),
    )
    result = await verify_finding_proof_for_node(
        ProofDatabase(bound),
        123,
        lambda _: True,
    )
    assert result.proven is True


@pytest.mark.asyncio
async def test_verify_finding_proof_reports_missing_node_finding_without_capture_lookup():
    connection = ProofConnection(finding=None)
    called = []

    def checker(_traffic_id):
        called.append(True)
        return True

    result = await verify_finding_proof_for_node(
        ProofDatabase(connection),
        123,
        checker,
    )
    assert result.proven is False
    assert result.finding_id == 0
    assert called == []


@pytest.mark.asyncio
async def test_link_and_mark_goal_met_inserts_proves_edge_and_uses_fence():
    connection = ProofConnection(finding={
        "evidence_version": 6,
        "status": "confirmed",
    })
    database = ProofDatabase(connection)

    marked = await link_and_mark_goal_met(
        database,
        77,
        123,
        900,
        FindingProofFence(77, 6),
    )

    assert marked is True
    assert database.committed and not database.rolled_back
    assert connection.calls[0][2] == (FINDING_EVIDENCE_LOCK_KEY,)
    assert connection.edges == [(77, 123, "proves", 900)]
    assert connection.goal_updates == [(900, 77, "goal")]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "finding, fence, reason",
    (
        (None, FindingProofFence(77, 6), "missing"),
        ({"evidence_version": 7, "status": "confirmed"}, FindingProofFence(77, 6), "stale"),
        ({"evidence_version": 6, "status": "false_positive"}, FindingProofFence(77, 6), "triaged"),
        ({"evidence_version": 6, "status": "duplicate"}, FindingProofFence(77, 6), "duplicate"),
        ({"evidence_version": 6, "status": "ignored"}, FindingProofFence(77, 6), "ignored"),
    ),
)
async def test_link_and_mark_goal_met_refuses_missing_stale_or_invalidated_fence(
    finding,
    fence,
    reason,
):
    connection = ProofConnection(finding=finding)
    database = ProofDatabase(connection)

    marked = await link_and_mark_goal_met(database, 77, 123, 900, fence)

    assert marked is False, reason
    assert database.committed and not database.rolled_back
    assert connection.edges == []
    assert connection.goal_updates == []


@pytest.mark.asyncio
async def test_link_and_mark_goal_met_rolls_back_edge_if_goal_is_missing():
    connection = ProofConnection(finding=None, goal_exists=False)
    database = ProofDatabase(connection)

    marked = await link_and_mark_goal_met(database, 77, 123, 900)

    assert marked is False
    assert database.rolled_back
    assert not database.committed
    assert connection.edges == [(77, 123, "proves", 900)]
    assert connection.goal_updates == [(900, 77, "goal")]


@pytest.mark.asyncio
async def test_exploration_store_verify_and_link_passes_evidence_version_fence():
    connection = ProofConnection(
        finding=_finding(version=13),
        bindings=(_binding(),),
        assets=(_asset(),),
    )
    database = ProofDatabase(connection)
    store = ExplorationStore(database, 77)

    check, marked = await store.verify_and_link_finding_proof(
        123,
        900,
        lambda _traffic_id: True,
    )

    assert check.proven is True
    assert check.evidence_version == 13
    assert marked is True
    assert connection.edges == [(77, 123, "proves", 900)]
    fence_row = next(
        call for call in connection.calls
        if call[0] == "fetchrow" and "FOR UPDATE" in call[1]
    )
    assert fence_row[2] == (check.finding_id,)


def test_proof_fence_rejects_boolean_and_invalid_values():
    database = ProofDatabase(ProofConnection())
    for bad in (
        FindingProofFence(True, 1),
        FindingProofFence(1, True),
        FindingProofFence(0, 1),
        FindingProofFence(1, -1),
    ):
        with pytest.raises(ValueError):
            import asyncio
            asyncio.run(link_and_mark_goal_met(database, 1, 1, 1, bad))


@pytest.mark.asyncio
async def test_postgres_finding_proof_verification_and_goal_fence(tmp_path):
    import hashlib
    import os
    import uuid
    from datetime import datetime, timezone

    from artex.persistence import (
        Database,
        FindingProofFence,
        PreparedTrafficEvidence,
        RecordFindingInput,
        TrafficEvidenceSnapshot,
    )
    from artex.domain.traffic import TrafficRef
    from artex.evidence.snapshot import traffic_snapshot_id

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=5)
    await database.init_secrets(tmp_path / "test-secret-keys", environment={"ARTEX_SECRET_KEY": (b"t" * 32).hex()})
    exploration_id = task_id = intent_id = finding_id = node_id = goal_id = stale_goal_id = asset_id = 0
    try:
        suffix = uuid.uuid4().hex[:12]
        host = f"proof-{suffix}.example.test"
        exploration_id = await database.create_exploration(
            f"finding-proof-{suffix}",
            "prove traffic evidence before closing a goal",
        )
        async with database.acquire() as connection:
            task_id = int(await connection.fetchval(
                """
                INSERT INTO tasks(name,description,goal,exploration_id)
                VALUES($1,'proof integration fixture','verify proof',$2)
                RETURNING id
                """,
                f"finding-proof-task-{suffix}",
                exploration_id,
            ))
            asset_id = int(await connection.fetchval(
                """
                INSERT INTO assets(type,task_ids,domain,url,service_type)
                VALUES('service',ARRAY[$1]::bigint[],$2,$3,'http')
                RETURNING id
                """,
                task_id,
                host,
                f"https://{host}/",
            ))

        store = database.exploration(exploration_id)
        goal_id = await store.add_node(
            "goal",
            {"text": "prove cross-account order access"},
            5,
            "open",
            "goals",
        )
        stale_goal_id = await store.add_node(
            "goal",
            {"text": "must not close using stale proof"},
            5,
            "open",
            "goals",
        )
        intent_id = await store.add_node(
            "intent",
            {"summary": "inspect order ownership"},
            5,
            "open",
            "planner",
        )
        request = b"GET /orders/7 HTTP/1.1\r\nHost: " + host.encode() + b"\r\n"
        response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}"
        snapshot = TrafficEvidenceSnapshot(
            id="",
            source_traffic_id=f"capture-{suffix}-proof",
            captured_at=1700000000,
            url=f"https://{host}/orders/7",
            method="GET",
            status=200,
            content_type="application/json",
            req_head=f"GET /orders/7 HTTP/1.1\r\nHost: {host}\r\n",
            resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            req_hash=hashlib.sha256(request).hexdigest(),
            resp_hash=hashlib.sha256(response).hexdigest(),
            req_len=len(request),
            resp_len=len(response),
            created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        )
        snapshot = TrafficEvidenceSnapshot(
            **{
                key: getattr(snapshot, key)
                for key in snapshot.__dataclass_fields__
                if key != "id"
            },
            id=traffic_snapshot_id(snapshot),
        )
        prepared = PreparedTrafficEvidence(
            TrafficRef(snapshot.source_traffic_id, "proof", "verified proof"),
            snapshot,
        )
        recorded = await store.record_finding(
            RecordFindingInput(
                task_id=task_id,
                exploration_id=exploration_id,
                intent_id=intent_id,
                vuln_class="idor",
                name="Cross-account order access",
                severity="high",
                summary="The API returned another account's order.",
                evidence="The victim order was returned to a second account.",
                worker="proof-integration",
                asset_ids=(asset_id,),
            ),
            prepared=(prepared,),
        )
        finding_id = recorded.finding_id
        node_id = recorded.node_id

        check = await store.verify_finding_proof_for_node(
            node_id,
            lambda traffic_id: traffic_id == snapshot.source_traffic_id,
        )
        assert check.proven is True
        assert check.finding_id == finding_id
        assert check.evidence_version == recorded.traffic.version
        assert check.proof_traffic_ids == (snapshot.source_traffic_id,)

        marked = await store.link_and_mark_goal_met(
            node_id,
            goal_id,
            fence=FindingProofFence(check.finding_id, check.evidence_version),
        )
        assert marked is True
        goal = await store.get_node(goal_id)
        assert goal is not None and goal.state == "met"

        # A new binding changes the version. The old proof check must no longer
        # authorize another goal closure.
        baseline_snapshot = TrafficEvidenceSnapshot(
            id="",
            source_traffic_id=f"capture-{suffix}-baseline",
            captured_at=1700000001,
            url=f"https://{host}/orders/7",
            method="GET",
            status=200,
            content_type="application/json",
            req_head=f"GET /orders/7 HTTP/1.1\r\nHost: {host}\r\n",
            resp_head="HTTP/1.1 200 OK\r\n",
            req_hash=hashlib.sha256(request).hexdigest(),
            resp_hash=hashlib.sha256(response).hexdigest(),
            req_len=len(request),
            resp_len=len(response),
            created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        )
        baseline_snapshot = TrafficEvidenceSnapshot(
            **{
                key: getattr(baseline_snapshot, key)
                for key in baseline_snapshot.__dataclass_fields__
                if key != "id"
            },
            id=traffic_snapshot_id(baseline_snapshot),
        )
        baseline = PreparedTrafficEvidence(
            TrafficRef(baseline_snapshot.source_traffic_id, "baseline", "control"),
            baseline_snapshot,
        )
        await database.finding_traffic_store().add_bindings(
            finding_id,
            check.evidence_version,
            (baseline,),
        )

        stale_mark = await store.link_and_mark_goal_met(
            node_id,
            stale_goal_id,
            fence=FindingProofFence(check.finding_id, check.evidence_version),
        )
        assert stale_mark is False
        latest_goal = await store.get_node(goal_id)
        stale_goal = await store.get_node(stale_goal_id)
        assert latest_goal is not None and latest_goal.state == "met"
        assert stale_goal is not None and stale_goal.state == "open"
    finally:
        async with database.acquire() as connection:
            if finding_id:
                await connection.execute(
                    "DELETE FROM notification_events WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM finding_traffic_bindings WHERE finding_id=$1",
                    finding_id,
                )
                await connection.execute(
                    "DELETE FROM findings WHERE id=$1",
                    finding_id,
                )
            if node_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    node_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_anchors WHERE node_id=$1",
                    node_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    node_id,
                )
            for cleanup_goal_id in (goal_id, stale_goal_id):
                if cleanup_goal_id:
                    await connection.execute(
                        "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                        cleanup_goal_id,
                    )
                    await connection.execute(
                        "DELETE FROM exploration_nodes WHERE id=$1",
                        cleanup_goal_id,
                    )
            if intent_id:
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE src_id=$1 OR dst_id=$1",
                    intent_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE id=$1",
                    intent_id,
                )
            if asset_id:
                await connection.execute("DELETE FROM assets WHERE id=$1", asset_id)
            if task_id:
                await connection.execute("DELETE FROM tasks WHERE id=$1", task_id)
            if exploration_id:
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
