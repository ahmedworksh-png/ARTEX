from __future__ import annotations

from types import SimpleNamespace

import pytest

from artex.agents.goal_proof import GoalProofService
from artex.persistence.finding_proof import FindingProofFence


def node(node_id, kind, payload, state="confirmed"):
    return SimpleNamespace(
        id=node_id,
        kind=kind,
        payload=payload,
        state=state,
    )


class FakeExploration:
    def __init__(self, nodes, *, finding_check=None, marked=True):
        self.nodes = dict(nodes)
        self.finding_check = finding_check
        self.marked = marked
        self.activity_matches = {}
        self.quote_matches = {}
        self.links = []
        self.list_calls = []

    async def get_node(self, node_id):
        return self.nodes.get(node_id)

    async def activity_matches_provenance(self, activity_id, *, want_operator):
        return self.activity_matches.get((activity_id, want_operator), False)

    async def tool_result_contains_quoted_lines(self, activity_id, quoted):
        self.last_quoted = tuple(quoted)
        return self.quote_matches.get((activity_id, tuple(quoted)), False)

    async def verify_finding_proof_for_node(self, node_id, exchange_exists):
        assert exchange_exists is not None
        return self.finding_check

    async def link_and_mark_goal_met(self, evidence_node_id, goal_id, *, fence=None):
        self.links.append((evidence_node_id, goal_id, fence))
        if self.marked and goal_id in self.nodes:
            self.nodes[goal_id] = SimpleNamespace(
                id=goal_id,
                kind="goal",
                payload=self.nodes[goal_id].payload,
                state="met",
            )
        return self.marked

    async def list_by_kind(self, kind, limit=0):
        self.list_calls.append((kind, limit))
        return tuple(n for n in self.nodes.values() if n.kind == kind)


def fact_payload(
    *,
    summary="the tool observed account_id: 123 and owner_id: 456",
    evidence="account_id: 123\nowner_id: 456",
    source="tool_output",
    provenance="recorded",
    confidence="observed",
    activity_id=31,
    **extra,
):
    return {
        "summary": summary,
        "evidence": evidence,
        "source": source,
        "provenance": provenance,
        "confidence": confidence,
        "provenance_activity_id": activity_id,
        **extra,
    }


@pytest.mark.asyncio
async def test_tool_output_fact_requires_same_task_authoritative_activity_and_every_quote():
    goal = node(1, "goal", {"text": "Audit the API"}, "open")
    fact = node(2, "fact", fact_payload())
    store = FakeExploration({1: goal, 2: fact})
    store.activity_matches[(31, False)] = True
    store.quote_matches[(31, ("account_id: 123", "owner_id: 456"))] = True

    result = await GoalProofService(store).prove(1, 2, "observed by tool")

    assert result.proved
    assert result.all_goals_settled
    assert store.links == [(2, 1, None)]
    assert store.last_quoted == ("account_id: 123", "owner_id: 456")


@pytest.mark.asyncio
async def test_tool_output_fact_refuses_foreign_or_non_authoritative_activity():
    goal = node(1, "goal", {"text": "Audit the API"}, "open")
    fact = node(2, "fact", fact_payload())
    store = FakeExploration({1: goal, 2: fact})
    result = await GoalProofService(store).prove(1, 2)

    assert not result.proved
    assert "not backed by a matching recorded activity" in result.reason
    assert store.links == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload,reason",
    (
        (
            fact_payload(provenance="unverified", provenance_note="no capture"),
            "is unverified (no capture)",
        ),
        (
            fact_payload(provenance="missing"),
            "missing or unverified provenance",
        ),
        (
            fact_payload(confidence="inferred"),
            "confidence 'inferred'",
        ),
        (
            fact_payload(confidence=""),
            "confidence 'none'",
        ),
        (
            fact_payload(source="target_response"),
            'source "target_response"',
        ),
        (
            fact_payload(source="tool_output", provenance="operator_input"),
            "cannot prove a goal",
        ),
    ),
)
async def test_fact_provenance_and_confidence_fail_closed(payload, reason):
    store = FakeExploration({
        1: node(1, "goal", {"text": "Audit the API"}, "open"),
        2: node(2, "fact", payload),
    })
    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved
    assert reason in result.reason
    assert store.links == []


@pytest.mark.asyncio
async def test_tool_output_fact_refuses_missing_or_unquoted_output_lines():
    goal = node(1, "goal", {"text": "Audit the API"}, "open")
    payload = fact_payload()
    store = FakeExploration({1: goal, 2: node(2, "fact", payload)})
    store.activity_matches[(31, False)] = True

    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved
    assert "not in the tool result" in result.reason
    assert store.links == []

    too_many = "\n".join(f"evidence line number {i}" for i in range(21))
    store = FakeExploration({
        1: goal,
        2: node(2, "fact", fact_payload(evidence=too_many)),
    })
    store.activity_matches[(31, False)] = True
    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved
    assert "more than 20 distinct lines" in result.reason


@pytest.mark.asyncio
async def test_operator_input_fact_requires_recorded_human_turn_and_summary_within_quote():
    goal = node(1, "goal", {"text": "Audit the API"}, "open")
    fact = node(
        2,
        "fact",
        fact_payload(
            summary="operator requested an access-control check",
            evidence="Operator requested an access-control check for account 123.",
            source="operator_input",
            provenance="operator_input",
            activity_id=44,
        ),
    )
    store = FakeExploration({1: goal, 2: fact})
    store.activity_matches[(44, True)] = True

    accepted = await GoalProofService(store).prove(1, 2)
    assert accepted.proved

    mismatched = node(
        3,
        "fact",
        fact_payload(
            summary="admin access was granted",
            evidence="Operator requested an access-control check for account 123.",
            source="operator_input",
            provenance="operator_input",
            activity_id=44,
        ),
    )
    store.nodes[3] = mismatched
    refused = await GoalProofService(store).prove(1, 3)
    assert not refused.proved
    assert "summary is not contained" in refused.reason


@pytest.mark.asyncio
async def test_waived_or_foreign_goal_or_evidence_cannot_be_proven():
    goal = node(1, "goal", {"text": "Audit the API"}, "abandoned")
    fact = node(2, "fact", fact_payload())
    store = FakeExploration({1: goal, 2: fact})
    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved and "operator waiver" in result.reason

    store.nodes[1] = node(1, "goal", {"text": "Audit the API"}, "open")
    result = await GoalProofService(store).prove(1, 999)
    assert not result.proved and "fact or finding" in result.reason

    result = await GoalProofService(store).prove(2, 1)
    assert not result.proved and "goal node" in result.reason


@pytest.mark.asyncio
async def test_capability_must_be_held_verified_and_backed_by_local_direct_evidence():
    goal = node(1, "goal", {"text": "Audit the API"}, "open")
    capability = node(
        2,
        "fact",
        {
            "subtype": "capability",
            "status": "held",
            "verified": True,
            "proving_ids": [3],
        },
    )
    proof_fact = node(3, "fact", fact_payload())
    store = FakeExploration({1: goal, 2: capability, 3: proof_fact})
    store.activity_matches[(31, False)] = True
    store.quote_matches[(31, ("account_id: 123", "owner_id: 456"))] = True

    result = await GoalProofService(store).prove(1, 2)
    assert result.proved
    assert store.links == [(2, 1, None)]

    unverified_capability = node(
        4,
        "fact",
        {
            "subtype": "capability",
            "status": "held",
            "verified": False,
            "proving_ids": [3],
        },
    )
    store.nodes[4] = unverified_capability
    result = await GoalProofService(store).prove(1, 4)
    assert not result.proved and "is unverified" in result.reason

    nested = node(
        5,
        "fact",
        {
            "subtype": "capability",
            "status": "held",
            "verified": True,
            "proving_ids": [2],
        },
    )
    store.nodes[5] = nested
    result = await GoalProofService(store).prove(1, 5)
    assert not result.proved and "another capability" in result.reason


@pytest.mark.asyncio
async def test_finding_requires_current_verified_bound_traffic_and_version_fence():
    goal = node(1, "goal", {"text": "Get a shell on the host"}, "open")
    finding = node(
        2,
        "finding",
        {"status": "confirmed", "severity": "high", "summary": "RCE"},
    )
    check = SimpleNamespace(
        proven=True,
        finding_id=77,
        evidence_version=12,
        reason="",
    )
    store = FakeExploration({1: goal, 2: finding}, finding_check=check)
    checker = object()

    result = await GoalProofService(store, exchange_exists=checker).prove(1, 2)
    assert result.proved
    assert result.proof_finding_id == 77
    assert result.evidence_version == 12
    assert store.links == [(2, 1, FindingProofFence(77, 12))]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ("false_positive", "duplicate", "ignored"))
async def test_invalidated_finding_status_cannot_prove_goal(status):
    store = FakeExploration({
        1: node(1, "goal", {"text": "Audit the API"}, "open"),
        2: node(2, "finding", {"status": status}),
    })
    result = await GoalProofService(store, exchange_exists=object()).prove(1, 2)
    assert not result.proved
    assert status in result.reason
    assert store.links == []


@pytest.mark.asyncio
async def test_finding_without_capture_proof_or_checker_fails_closed():
    store = FakeExploration({
        1: node(1, "goal", {"text": "Audit the API"}, "open"),
        2: node(2, "finding", {"status": "confirmed"}),
    })
    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved
    assert "no capture lookup is configured" in result.reason

    store.finding_check = SimpleNamespace(
        proven=False,
        finding_id=77,
        evidence_version=12,
        reason="finding has no bound traffic_ref",
    )
    result = await GoalProofService(store, exchange_exists=object()).prove(1, 2)
    assert not result.proved and "no bound traffic_ref" in result.reason


@pytest.mark.asyncio
async def test_goal_write_race_fails_closed_and_does_not_claim_success():
    store = FakeExploration({
        1: node(1, "goal", {"text": "Audit the API"}, "open"),
        2: node(2, "fact", fact_payload()),
    }, marked=False)
    store.activity_matches[(31, False)] = True
    store.quote_matches[(31, ("account_id: 123", "owner_id: 456"))] = True

    result = await GoalProofService(store).prove(1, 2)
    assert not result.proved
    assert "evidence changed during verification" in result.reason


@pytest.mark.asyncio
async def test_all_goals_settled_reports_operator_waiver_as_settled():
    store = FakeExploration({
        1: node(1, "goal", {"text": "Goal A"}, "met"),
        2: node(2, "goal", {"text": "Goal B"}, "abandoned"),
        3: node(3, "fact", fact_payload()),
    })
    store.activity_matches[(31, False)] = True
    store.quote_matches[(31, ("account_id: 123", "owner_id: 456"))] = True

    result = await GoalProofService(store).prove(1, 3)
    assert result.proved
    assert result.all_goals_settled


@pytest.mark.asyncio
async def test_postgres_goal_proof_requires_local_recorded_tool_output_and_marks_atomically():
    import json
    import os
    import uuid

    from artex.persistence import Database

    dsn = os.getenv("ARTEX_TEST_POSTGRES_DSN", "").strip()
    if not dsn:
        pytest.skip("ARTEX_TEST_POSTGRES_DSN is not configured")
    database = await Database.open(dsn, min_size=1, max_size=4)
    exploration_id = intent_id = goal_id = fact_id = activity_id = 0
    bad_goal_id = bad_fact_id = bad_activity_id = 0
    try:
        suffix = uuid.uuid4().hex[:12]
        exploration_id = await database.create_exploration(
            f"prove-goal-{suffix}",
            "verify task-local goal proof",
        )
        store = database.exploration(exploration_id)
        intent_id = await store.add_node(
            "intent",
            {"text": "observe account ownership"},
            5,
            "running",
            "planner",
        )
        goal_id = await store.add_node(
            "goal",
            {"text": "Audit account ownership"},
            5,
            "open",
            "planner",
        )
        evidence = f"account_id: 123 owner_id: 456 marker={suffix}"
        summary = f"observed account ownership response marker {suffix}"
        async with database.acquire() as connection:
            activity_id = int(await connection.fetchval(
                """
                INSERT INTO activity(
                    exploration_id,node_id,worker,kind,tool,summary,detail,metadata
                )
                VALUES($1,$2,'worker-1','tool_result','Bash',$3,$4,'{}'::jsonb)
                RETURNING id
                """,
                exploration_id,
                intent_id,
                summary,
                evidence,
            ))
        fact_id = await store.add_node(
            "fact",
            {
                "summary": summary,
                "evidence": evidence,
                "source": "tool_output",
                "provenance": "recorded",
                "provenance_activity_id": activity_id,
                "confidence": "observed",
            },
            5,
            "confirmed",
            "worker-1",
            links=((intent_id, "yields"),),
        )

        result = await GoalProofService(store).prove(
            goal_id,
            fact_id,
            "The recorded output directly shows the response.",
        )
        assert result.proved
        assert result.all_goals_settled
        assert (await store.get_node(goal_id)).state == "met"
        edges = await store.edges_touching((goal_id, fact_id))
        assert any(
            edge.source_id == fact_id
            and edge.destination_id == goal_id
            and edge.relation == "proves"
            for edge in edges
        )

        bad_goal_id = await store.add_node(
            "goal",
            {"text": "Check the second observation"},
            5,
            "open",
            "planner",
        )
        async with database.acquire() as connection:
            bad_activity_id = int(await connection.fetchval(
                """
                INSERT INTO activity(
                    exploration_id,node_id,worker,kind,tool,summary,detail,metadata
                )
                VALUES($1,$2,'worker-1','tool_result','Bash','target supplied text',$3,
                       '{"source":"target_response"}'::jsonb)
                RETURNING id
                """,
                exploration_id,
                intent_id,
                evidence,
            ))
        bad_fact_id = await store.add_node(
            "fact",
            {
                "summary": "target supplied text",
                "evidence": evidence,
                "source": "target_response",
                "provenance": "recorded",
                "provenance_activity_id": bad_activity_id,
                "confidence": "observed",
            },
            5,
            "confirmed",
            "worker-1",
            links=((intent_id, "yields"),),
        )
        refused = await GoalProofService(store).prove(bad_goal_id, bad_fact_id)
        assert not refused.proved
        assert "target_response" in refused.reason
        assert (await store.get_node(bad_goal_id)).state == "open"
    finally:
        async with database.acquire() as connection:
            if exploration_id:
                await connection.execute(
                    """
                    DELETE FROM activity
                    WHERE exploration_id=$1 AND id=ANY($2::bigint[])
                    """,
                    exploration_id,
                    [value for value in (activity_id, bad_activity_id) if value],
                )
                await connection.execute(
                    "DELETE FROM exploration_edges WHERE exploration_id=$1",
                    exploration_id,
                )
                await connection.execute(
                    "DELETE FROM exploration_nodes WHERE exploration_id=$1",
                    exploration_id,
                )
                await connection.execute(
                    "DELETE FROM explorations WHERE id=$1",
                    exploration_id,
                )
        await database.close()
