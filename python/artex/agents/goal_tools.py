"""Norma-compatible prove_goal tool backed by GoalProofService."""
from __future__ import annotations

from typing import Any

from artex.agents.goal_proof import GoalProofService
from artex.authorization.permission import PermissionCheck
from artex.tools.contracts import BuiltTool, ToolContext, ToolResult, ToolSpec


PROVE_GOAL_DESCRIPTION = (
    "Mark a task-local goal met only when a task-local fact or finding independently "
    "proves it. Facts require observed confidence and server-verified provenance from "
    "a recorded human message or authoritative tool_result; each tool-output evidence "
    "line must be present verbatim in that result and target_response/OOB callbacks "
    "cannot corroborate it. Findings require server-verified bound proof traffic whose "
    "host matches a linked asset. false_positive, duplicate and ignored findings are "
    "refused. Operator-waived goals cannot be relabeled met. The proof edge and goal "
    "state change are committed atomically; stale finding evidence fails closed."
)


def create_prove_goal_tool(
    service: GoalProofService,
    *,
    permissions: PermissionCheck | None = None,
) -> BuiltTool:
    """Build a write-capable prove_goal tool for registration in ToolRegistry."""
    if not isinstance(service, GoalProofService):
        raise TypeError("service must be a GoalProofService")

    async def run(value: Any, context: ToolContext) -> ToolResult:
        if not isinstance(value, dict):
            return ToolResult.error("input must be an object")
        goal_id = value.get("goal_id")
        evidence_id = value.get("evidence_id")
        reason = value.get("reason", "")
        for label, identifier in (("goal_id", goal_id), ("evidence_id", evidence_id)):
            if isinstance(identifier, bool) or not isinstance(identifier, int) or identifier <= 0:
                return ToolResult.error(f"{label} must be a positive integer")
        if not isinstance(reason, str):
            return ToolResult.error("reason must be a string")

        result = await service.prove(goal_id, evidence_id, reason)
        if not result.proved:
            return ToolResult.error(result.reason)
        message = f"goal {result.goal_id} marked met"
        if result.all_goals_settled:
            message += "; all goals of this task are now settled"
        if result.proof_finding_id:
            message += (
                f"; proof finding #{result.proof_finding_id} was checked at "
                f"evidence version {result.evidence_version}"
            )
        return ToolResult.text(message)

    return BuiltTool(
        ToolSpec(
            name="prove_goal",
            description=PROVE_GOAL_DESCRIPTION,
            schema={
                "type": "object",
                "properties": {
                    "goal_id": {
                        "type": "integer",
                        "description": "the goal node id in this task",
                    },
                    "evidence_id": {
                        "type": "integer",
                        "description": "the task-local fact or finding node id proving the goal",
                    },
                    "reason": {
                        "type": "string",
                        "description": "why this evidence satisfies the goal",
                    },
                },
                "required": ["goal_id", "evidence_id"],
            },
            run=run,
            prompt=(
                "Call only after reviewing the task-local evidence. Do not use linked-task "
                "evidence, model inference, target_response text, or unverified facts. "
                "A refusal leaves the goal open."
            ),
            read_only=lambda _value: False,
            concurrency_safe=lambda _value: False,
            permissions=permissions,
        )
    )


__all__ = ["PROVE_GOAL_DESCRIPTION", "create_prove_goal_tool"]
