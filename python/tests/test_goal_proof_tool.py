from __future__ import annotations

from types import SimpleNamespace

import pytest

from artex.agents.goal_proof import GoalProofService
from artex.agents.goal_tools import (
    PROVE_GOAL_DESCRIPTION,
    create_prove_goal_tool,
)
from artex.authorization.permission import PermissionContext
from artex.tools.contracts import ToolContext, ToolRegistry, ToolResult
from artex.tools.schema import validate_tool_input


class GoalToolStore:
    def __init__(self, marked=True):
        self.nodes = {
            1: SimpleNamespace(
                id=1,
                kind="goal",
                payload={"text": "Audit the API"},
                state="open",
            ),
            2: SimpleNamespace(
                id=2,
                kind="fact",
                payload={
                    "summary": "the tool observed account_id: 123",
                    "evidence": "account_id: 123",
                    "source": "tool_output",
                    "provenance": "recorded",
                    "provenance_activity_id": 31,
                    "confidence": "observed",
                },
                state="confirmed",
            ),
        }
        self.marked = marked
        self.activity = {(31, False): True}
        self.quotes = {(31, ("account_id: 123",)): True}

    async def get_node(self, node_id):
        return self.nodes.get(node_id)

    async def activity_matches_provenance(self, activity_id, *, want_operator):
        return self.activity.get((activity_id, want_operator), False)

    async def tool_result_contains_quoted_lines(self, activity_id, quoted):
        return self.quotes.get((activity_id, tuple(quoted)), False)

    async def link_and_mark_goal_met(self, evidence_node_id, goal_id, *, fence=None):
        if self.marked:
            self.nodes[goal_id].state = "met"
        return self.marked

    async def list_by_kind(self, kind, limit=0):
        return tuple(node for node in self.nodes.values() if node.kind == kind)


@pytest.mark.asyncio
async def test_prove_goal_tool_registers_schema_and_executes_atomic_service():
    store = GoalToolStore()
    service = GoalProofService(store)
    tool = create_prove_goal_tool(service)
    registry = ToolRegistry([tool])

    assert registry.get("prove_goal") is tool
    assert tool.name() == "prove_goal"
    assert "task-local" in tool.description()
    assert "authoritative tool_result" in tool.description()
    assert tool.is_read_only({"goal_id": 1, "evidence_id": 2}) is False
    assert tool.is_concurrency_safe({"goal_id": 1, "evidence_id": 2}) is False

    schema = tool.input_schema()
    parsed = validate_tool_input(
        schema,
        {"goal_id": 1, "evidence_id": 2, "reason": "the output is recorded"},
    )
    result = await tool.call(parsed, ToolContext(agent_id="planner"))

    assert isinstance(result, ToolResult)
    assert not result.is_error
    assert "goal 1 marked met" in result.flatten()
    assert "all goals" in result.flatten()
    assert store.nodes[1].state == "met"


@pytest.mark.asyncio
async def test_prove_goal_tool_returns_refusal_as_tool_error_and_does_not_close_goal():
    store = GoalToolStore(marked=False)
    tool = create_prove_goal_tool(GoalProofService(store))

    result = await tool.call(
        {"goal_id": 1, "evidence_id": 2, "reason": "test"},
        ToolContext(agent_id="planner"),
    )

    assert result.is_error
    assert "evidence changed during verification" in result.flatten()
    assert store.nodes[1].state == "open"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value,error",
    (
        ([], "input must be an object"),
        ({"goal_id": True, "evidence_id": 2}, "goal_id must be a positive integer"),
        ({"goal_id": 1, "evidence_id": 0}, "evidence_id must be a positive integer"),
        ({"goal_id": 1, "evidence_id": 2, "reason": 7}, "reason must be a string"),
    ),
)
async def test_prove_goal_tool_rejects_malformed_input(value, error):
    tool = create_prove_goal_tool(GoalProofService(GoalToolStore()))
    result = await tool.call(value, ToolContext())
    assert result.is_error
    assert error in result.flatten()


def test_prove_goal_tool_uses_approval_by_default_and_accepts_injected_permission_policy():
    from artex.authorization.permission import PermissionDecision

    tool = create_prove_goal_tool(GoalProofService(GoalToolStore()))
    decision = tool.check_permissions({}, PermissionContext())
    assert decision.kind.value == "ask_user"

    custom = create_prove_goal_tool(
        GoalProofService(GoalToolStore()),
        permissions=lambda _value, _context: PermissionDecision.allow("agent policy"),
    )
    custom_decision = custom.check_permissions({}, PermissionContext())
    assert custom_decision.kind.value == "allow"
    assert "agent policy" in custom_decision.reason
