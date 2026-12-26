from __future__ import annotations

from collections import defaultdict

import pytest

from artex.persistence.goal_revalidation import (
    TrafficExchangeNotFound,
    reopen_goals_proved_by_node_tx,
)


class GoalConnection:
    def __init__(
        self,
        *,
        candidates=(500,),
        universe=(),
        findings=(),
        assets=(),
        bindings=(),
        activity=None,
        updated=(500,),
    ):
        self.candidates = list(candidates)
        self.universe = list(universe)
        self.findings = list(findings)
        self.assets = list(assets)
        self.bindings = list(bindings)
        self.activity = activity
        self.updated = list(updated)
        self.calls = []

    async def fetch(self, query, *args):
        self.calls.append((query, args))
        if "SELECT g.id" in query and "FOR UPDATE" in query:
            return self.candidates
        if "WITH candidates AS" in query and "proof_sources AS" in query:
            return self.universe
        if "SELECT id, node_id, task_id, status, asset_ids" in query:
            return self.findings
        if "SELECT id, url, domain, ip, bound_domains, type" in query:
            return self.assets
        if "SELECT f.node_id, b.role, s.source_traffic_id, s.url" in query:
            return self.bindings
        if query.lstrip().startswith("UPDATE exploration_nodes"):
            return self.updated
        raise AssertionError(f"unexpected fetch: {query}")

    async def fetchrow(self, query, *args):
        self.calls.append((query, args))
        if "FROM activity" in query:
            return self.activity
        raise AssertionError(f"unexpected fetchrow: {query}")


def _universe_row(
    *,
    goal=500,
    node=100,
    kind="finding",
    payload=None,
    direct=True,
    exploration=20,
):
    return {
        "goal_id": goal,
        "exploration_id": exploration,
        "id": node,
        "kind": kind,
        "payload": payload or {},
        "direct": direct,
    }


def _finding(*, node=100, task=7, status="confirmed", assets=(10,)):
    return {
        "id": 70,
        "node_id": node,
        "task_id": task,
        "status": status,
        "asset_ids": list(assets),
    }


def _asset(
    *,
    id=10,
    url="https://api.example.test/",
    domain="api.example.test",
    ip="",
    bound_domains=(),
    type="http_service",
):
    return {
        "id": id,
        "url": url,
        "domain": domain,
        "ip": ip,
        "bound_domains": list(bound_domains),
        "type": type,
    }


def _binding(*, role="proof", traffic_id="tx-1", url="https://api.example.test/orders/1", node=100):
    return {
        "node_id": node,
        "role": role,
        "source_traffic_id": traffic_id,
        "url": url,
    }


@pytest.mark.asyncio
async def test_no_candidate_goals_returns_without_loading_the_proof_universe():
    connection = GoalConnection(candidates=())
    assert await reopen_goals_proved_by_node_tx(connection, 100) == ()
    assert len(connection.calls) == 1
    assert "ORDER BY g.id" in connection.calls[0][0]


@pytest.mark.asyncio
async def test_clean_proof_bound_to_an_exact_task_asset_keeps_goal_met():
    connection = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(),),
        bindings=(_binding(),),
        updated=(),
    )
    assert await reopen_goals_proved_by_node_tx(connection, 100) == ()
    assert not any(q.lstrip().startswith("UPDATE exploration_nodes") for q, _ in connection.calls)


@pytest.mark.asyncio
async def test_wrong_host_proof_reopens_goal_and_subdomain_matches_root_domain():
    foreign = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(),),
        bindings=(_binding(url="https://evil.example.test/.env"),),
    )
    assert await reopen_goals_proved_by_node_tx(foreign, 100) == (500,)
    update = next(q for q, _ in foreign.calls if q.lstrip().startswith("UPDATE exploration_nodes"))
    assert "state='open'" in update
    assert "blocked_reason=NULL" in update
    assert "content_version=content_version+1" in update

    root = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(domain="example.test", type="root_domain"),),
        bindings=(_binding(url="https://api.example.test/orders/1"),),
        updated=(),
    )
    assert await reopen_goals_proved_by_node_tx(root, 100) == ()


@pytest.mark.asyncio
async def test_explicit_proof_displaces_supporting_fallback_even_if_supporting_matches():
    connection = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(),),
        bindings=(
            _binding(role="supporting", traffic_id="clean", url="https://api.example.test/"),
            _binding(role="proof", traffic_id="foreign", url="https://other.example.test/"),
        ),
    )
    assert await reopen_goals_proved_by_node_tx(connection, 100) == (500,)


@pytest.mark.asyncio
async def test_invalid_triage_and_decoy_only_proofs_cannot_keep_goal_met():
    invalid = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(status="false_positive"),),
        assets=(_asset(),),
        bindings=(_binding(),),
    )
    assert await reopen_goals_proved_by_node_tx(invalid, 100) == (500,)

    decoy = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(),),
        bindings=(
            _binding(traffic_id="tx-a"),
            _binding(traffic_id="tx-b", url="https://api.example.test/other"),
        ),
    )

    async def all_decoys(task_id, traffic_ids):
        assert task_id == 7
        assert traffic_ids == ["tx-a", "tx-b"]
        return {"tx-a": "suspected", "tx-b": "suspected"}

    assert await reopen_goals_proved_by_node_tx(decoy, 100, all_decoys) == (500,)


@pytest.mark.asyncio
async def test_alternative_clean_finding_preserves_goal_after_first_proof_is_withdrawn():
    connection = GoalConnection(
        universe=(
            _universe_row(node=100),
            _universe_row(node=101),
        ),
        findings=(
            _finding(node=100),
            _finding(node=101),
        ),
        assets=(_asset(),),
        bindings=(
            _binding(node=100, traffic_id="foreign", url="https://foreign.example.test"),
            _binding(node=101, traffic_id="clean", url="https://api.example.test/clean"),
        ),
        updated=(),
    )
    assert await reopen_goals_proved_by_node_tx(connection, 100) == ()


@pytest.mark.asyncio
async def test_verified_capability_keeps_goal_only_while_a_proving_id_is_eligible():
    capability = _universe_row(
        node=200,
        kind="fact",
        payload={
            "subtype": "capability",
            "status": "held",
            "verified": True,
            "proving_ids": [100],
        },
        direct=True,
    )
    base_finding = _universe_row(node=100, kind="finding", direct=False)
    clean = GoalConnection(
        universe=(capability, base_finding),
        findings=(_finding(node=100),),
        assets=(_asset(),),
        bindings=(_binding(node=100),),
        updated=(),
    )
    assert await reopen_goals_proved_by_node_tx(clean, 100) == ()

    unverified_capability = dict(capability)
    unverified_capability["payload"] = {**capability["payload"], "verified": False}
    unverified = GoalConnection(
        universe=(unverified_capability, base_finding),
        findings=(_finding(node=100, status="false_positive"),),
        assets=(_asset(),),
        bindings=(_binding(node=100),),
    )
    assert await reopen_goals_proved_by_node_tx(unverified, 100) == (500,)


@pytest.mark.asyncio
async def test_observed_tool_output_fact_requires_linked_non_oob_recorded_activity():
    fact = _universe_row(
        node=300,
        kind="fact",
        payload={
            "confidence": "observed",
            "subtype": "http_behavior",
            "source": "tool_output",
            "provenance": "recorded_activity",
            "provenance_activity_id": "555",
            "evidence": "Account A received order 7",
        },
    )
    activity = {
        "id": 555,
        "exploration_id": 20,
        "kind": "tool_result",
        "worker": "worker-1",
        "tool": "curl",
        "summary": "Account A received order 7",
        "detail": "",
        "metadata": {},
    }
    connection = GoalConnection(universe=(fact,), activity=activity, updated=())
    assert await reopen_goals_proved_by_node_tx(connection, 100) == ()

    blocked = GoalConnection(
        universe=(fact,),
        activity={**activity, "metadata": {"oob_callback": "true"}},
    )
    assert await reopen_goals_proved_by_node_tx(blocked, 100) == (500,)


@pytest.mark.asyncio
async def test_operator_input_fact_requires_provenance_and_summary_within_evidence():
    fact = _universe_row(
        node=301,
        kind="fact",
        payload={
            "confidence": "observed",
            "source": "operator_input",
            "provenance": "operator_input",
            "provenance_activity_id": "556",
            "summary": "The order endpoint is accessible",
            "evidence": "The order endpoint is accessible with a second account.",
        },
    )
    activity = {
        "id": 556,
        "exploration_id": 20,
        "kind": "user",
        "worker": "user",
        "tool": "",
        "summary": "",
        "detail": "",
        "metadata": {},
    }
    connection = GoalConnection(universe=(fact,), activity=activity, updated=())
    assert await reopen_goals_proved_by_node_tx(connection, 100) == ()

    blocked = GoalConnection(
        universe=(fact,),
        activity={**activity, "worker": "planner"},
    )
    assert await reopen_goals_proved_by_node_tx(blocked, 100) == (500,)


@pytest.mark.asyncio
async def test_decoy_checker_missing_exchange_is_authoritative_but_other_errors_fail_closed():
    connection = GoalConnection(
        universe=(_universe_row(),),
        findings=(_finding(),),
        assets=(_asset(),),
        bindings=(_binding(),),
        updated=(),
    )

    async def pruned(task_id, traffic_ids):
        raise TrafficExchangeNotFound("exchange no longer exists")

    assert await reopen_goals_proved_by_node_tx(connection, 100, pruned) == ()

    async def failed(task_id, traffic_ids):
        raise RuntimeError("decoy service unavailable")

    with pytest.raises(RuntimeError, match="decoy service unavailable"):
        await reopen_goals_proved_by_node_tx(connection, 100, failed)
