"""Fail-closed goal proof service over task-local exploration evidence."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from artex.domain.goal_gate import capability_goal_refusal
from artex.domain.provenance import (
    fact_quoted_lines,
    normalize_operator_match_text,
)
from artex.domain.findings import (
    FINDING_DUPLICATE,
    FINDING_FALSE_POSITIVE,
    FINDING_IGNORED,
)
from artex.persistence.finding_proof import FindingProofFence

PROVENANCE_OPERATOR = "operator_input"
PROVENANCE_RECORDED = "recorded"
PROVENANCE_UNVERIFIED = "unverified"
SOURCE_OPERATOR_INPUT = "operator_input"
SOURCE_TOOL_OUTPUT = "tool_output"
SOURCE_TARGET_RESPONSE = "target_response"

_BLOCKED_FINDING_STATUSES = frozenset({
    FINDING_FALSE_POSITIVE,
    FINDING_DUPLICATE,
    FINDING_IGNORED,
})


@dataclass(frozen=True, slots=True)
class GoalProofResult:
    proved: bool
    goal_id: int
    evidence_id: int
    reason: str = ""
    proof_finding_id: int = 0
    evidence_version: int = 0
    all_goals_settled: bool = False


def _value(node: Any, name: str, default: Any = None) -> Any:
    if node is None:
        return default
    if isinstance(node, dict):
        return node.get(name, default)
    return getattr(node, name, default)


def _payload(node: Any) -> dict[str, Any]:
    raw = _value(node, "payload", {})
    return raw if isinstance(raw, dict) else {}


def _node_id(node: Any) -> int:
    value = _value(node, "id", 0)
    return int(value) if isinstance(value, int) and not isinstance(value, bool) else 0


def _integer_id(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value if value > 0 else 0
    if isinstance(value, float) and value.is_integer() and value > 0:
        return int(value)
    return 0


class GoalProofService:
    """Validate task-local fact/finding proofs before closing a graph goal.

    The service deliberately does not mark the whole task complete. That belongs
    to ARTEX's Planner/ToolSet runtime, which is not yet part of this Python
    migration slice. It does return whether all local goals are already settled.
    """

    def __init__(
        self,
        exploration: Any,
        *,
        exchange_exists: Any = None,
        ctf_mode: bool = False,
    ) -> None:
        self.exploration = exploration
        self.exchange_exists = exchange_exists
        self.ctf_mode = bool(ctf_mode)

    async def _refuse(
        self,
        goal_id: int,
        evidence_id: int,
        reason: str,
    ) -> GoalProofResult:
        return GoalProofResult(
            proved=False,
            goal_id=goal_id,
            evidence_id=evidence_id,
            reason=reason,
        )

    async def _validate_fact(self, goal: Any, fact: Any) -> tuple[str, FindingProofFence | None]:
        payload = _payload(fact)
        fact_id = _node_id(fact)
        provenance_raw = payload.get("provenance", "")
        provenance = (
            provenance_raw.strip().lower()
            if isinstance(provenance_raw, str)
            else ""
        )

        if provenance == PROVENANCE_UNVERIFIED:
            note = payload.get("provenance_note", "")
            note = note.strip() if isinstance(note, str) else ""
            if not note:
                note = "its evidence is not tied to a recorded activity"
            return (
                f"prove_goal refused: fact {fact_id} is unverified ({note}). "
                "Goal stays open: use verified finding evidence or a task-scoped observed fact.",
                None,
            )
        if provenance not in {PROVENANCE_OPERATOR, PROVENANCE_RECORDED}:
            return (
                f"prove_goal refused (fail-closed): fact {fact_id} has missing or "
                f"unverified provenance {provenance_raw!r}.",
                None,
            )

        confidence_raw = payload.get("confidence", "")
        confidence = (
            confidence_raw.strip().lower()
            if isinstance(confidence_raw, str)
            else ""
        )
        if confidence != "observed":
            if not confidence:
                confidence = "none"
            return (
                f"prove_goal refused: fact {fact_id} has confidence {confidence!r}; "
                'a fact proves a goal only when confidence is "observed".',
                None,
            )

        source_raw = payload.get("source", "")
        source = source_raw.strip().lower() if isinstance(source_raw, str) else ""
        if source == SOURCE_TARGET_RESPONSE:
            return (
                f"prove_goal refused: fact {fact_id} has source "
                '"target_response", which is content returned by the target and '
                "cannot prove a goal by itself.",
                None,
            )

        if source == SOURCE_OPERATOR_INPUT and provenance == PROVENANCE_OPERATOR:
            want_operator = True
        elif source == SOURCE_TOOL_OUTPUT and provenance == PROVENANCE_RECORDED:
            want_operator = False
        else:
            return (
                f"prove_goal refused (fail-closed): fact {fact_id} source "
                f"{source_raw!r} with provenance {provenance_raw!r} cannot prove a goal.",
                None,
            )

        activity_id = _integer_id(payload.get("provenance_activity_id"))
        if activity_id <= 0:
            return (
                f"prove_goal refused (fail-closed): fact {fact_id} has no valid "
                "provenance_activity_id.",
                None,
            )
        try:
            matched_activity = await self.exploration.activity_matches_provenance(
                activity_id,
                want_operator=want_operator,
            )
        except Exception as exc:
            return (
                f"prove_goal refused (fail-closed): fact {fact_id} activity "
                f"verification is unavailable ({exc}).",
                None,
            )
        if not matched_activity:
            return (
                f"prove_goal refused (fail-closed): fact {fact_id} is not backed "
                "by a matching recorded activity in this task.",
                None,
            )

        evidence_raw = payload.get("evidence", "")
        evidence = evidence_raw if isinstance(evidence_raw, str) else ""
        if not want_operator:
            quoted, fits = fact_quoted_lines(evidence)
            if not fits:
                return (
                    f"prove_goal refused (fail-closed): fact {fact_id} evidence has "
                    "more than 20 distinct lines; quote only the few proving lines.",
                    None,
                )
            if not quoted:
                return (
                    f"prove_goal refused (fail-closed): fact {fact_id} has no "
                    "substantive quoted evidence lines.",
                    None,
                )
            try:
                holds = await self.exploration.tool_result_contains_quoted_lines(
                    activity_id,
                    quoted,
                )
            except Exception as exc:
                return (
                    f"prove_goal refused (fail-closed): fact {fact_id} evidence "
                    f"verification is unavailable ({exc}).",
                    None,
                )
            if not holds:
                return (
                    f"prove_goal refused (fail-closed): a line of fact {fact_id}'s "
                    "evidence is not in the tool result it is tied to. Every evidence "
                    "line must quote that tool output verbatim.",
                    None,
                )
        else:
            summary_raw = payload.get("summary", "")
            summary = summary_raw if isinstance(summary_raw, str) else ""
            normalized_summary = normalize_operator_match_text(summary)
            normalized_evidence = normalize_operator_match_text(evidence)
            if (
                not normalized_summary
                or not normalized_evidence
                or normalized_summary not in normalized_evidence
            ):
                return (
                    f"prove_goal refused (fail-closed): operator_input fact {fact_id} "
                    "summary is not contained in its verified operator evidence quote.",
                    None,
                )
        return "", None

    async def _validate_evidence(
        self,
        goal: Any,
        evidence: Any,
    ) -> tuple[str, FindingProofFence | None]:
        kind = _value(evidence, "kind", "")
        evidence_id = _node_id(evidence)
        if kind == "fact":
            reason, fence = await self._validate_fact(goal, evidence)
            if reason:
                return reason, None
        elif kind == "finding":
            status_raw = _payload(evidence).get("status", "")
            status = status_raw.strip().lower() if isinstance(status_raw, str) else ""
            if status in _BLOCKED_FINDING_STATUSES:
                return (
                    f"prove_goal refused: finding {evidence_id} has status {status!r}; "
                    "false_positive, duplicate and ignored findings cannot prove a goal.",
                    None,
                )
            if self.exchange_exists is None:
                return (
                    f"prove_goal refused (fail-closed): finding {evidence_id} proof "
                    "verification is unavailable because no capture lookup is configured.",
                    None,
                )
            try:
                check = await self.exploration.verify_finding_proof_for_node(
                    evidence_id,
                    self.exchange_exists,
                )
            except Exception as exc:
                return (
                    f"prove_goal refused (fail-closed): finding {evidence_id} proof "
                    f"verification is unavailable ({exc}).",
                    None,
                )
            if not check.proven:
                if self.ctf_mode:
                    detail = (
                        f"finding {evidence_id} cannot close this goal ({check.reason}); "
                        "attach verified traffic to the same finding or prove it with "
                        "an observed task-scoped tool_output fact."
                    )
                else:
                    detail = (
                        f"finding {evidence_id} cannot close this goal ({check.reason}); "
                        "the finding remains visible, but at least one server-verified "
                        "bound traffic reference matching its asset is required."
                    )
                return "prove_goal refused: " + detail, None
            fence = FindingProofFence(
                finding_id=check.finding_id,
                evidence_version=check.evidence_version,
            )
        else:
            return (
                "prove_goal refused: evidence_id must identify a fact or finding "
                "node in this task.",
                None,
            )

        refusal = capability_goal_refusal(goal, evidence)
        if refusal:
            return refusal, None
        return "", fence

    async def _all_goals_settled(self) -> bool:
        try:
            goals = await self.exploration.list_by_kind("goal", 1000)
        except Exception:
            return False
        return bool(goals) and all(
            _value(goal, "state", "") in {"met", "abandoned"}
            for goal in goals
        )

    async def prove(
        self,
        goal_id: int,
        evidence_id: int,
        reason: str = "",
    ) -> GoalProofResult:
        """Validate a local proof and atomically mark the local goal as met."""
        for label, value in (("goal_id", goal_id), ("evidence_id", evidence_id)):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{label} must be a positive integer")
        if not isinstance(reason, str):
            raise TypeError("reason must be a string")

        try:
            goal = await self.exploration.get_node(goal_id)
        except Exception as exc:
            return await self._refuse(
                goal_id,
                evidence_id,
                f"prove_goal refused (fail-closed): goal lookup failed ({exc}).",
            )
        if goal is None or _value(goal, "kind", "") != "goal":
            return await self._refuse(
                goal_id,
                evidence_id,
                "goal_id must identify a goal node in this task; linked-task goals are read-only.",
            )
        if _value(goal, "state", "") == "abandoned":
            return await self._refuse(
                goal_id,
                evidence_id,
                f"prove_goal refused: goal {goal_id} was settled by an operator waiver and cannot be marked met.",
            )

        try:
            evidence = await self.exploration.get_node(evidence_id)
        except Exception as exc:
            return await self._refuse(
                goal_id,
                evidence_id,
                f"prove_goal refused (fail-closed): evidence lookup failed ({exc}).",
            )
        if evidence is None or _value(evidence, "kind", "") not in {"fact", "finding"}:
            return await self._refuse(
                goal_id,
                evidence_id,
                "evidence_id must identify a fact or finding node in this task; linked-task evidence cannot close this task's goals.",
            )

        payload = _payload(evidence)
        is_capability = (
            _value(evidence, "kind", "") == "fact"
            and payload.get("subtype") == "capability"
        )
        proof_node = evidence
        fence: FindingProofFence | None = None

        if is_capability:
            status = str(payload.get("status", "held") or "held").strip().lower()
            if payload.get("verified") is not True or status != "held":
                return await self._refuse(
                    goal_id,
                    evidence_id,
                    f"prove_goal refused: capability #{evidence_id} is unverified; it requires a proving finding, fact or traffic reference.",
                )
            proving_raw = payload.get("proving_ids", [])
            if not isinstance(proving_raw, list):
                proving_raw = []
            last_reason = ""
            accepted = False
            for raw_id in proving_raw:
                proving_id = _integer_id(raw_id)
                if proving_id <= 0:
                    last_reason = "a proving id is invalid"
                    continue
                try:
                    proving_node = await self.exploration.get_node(proving_id)
                except Exception as exc:
                    last_reason = f"proving node {proving_id} could not be read ({exc})"
                    continue
                if proving_node is None or _value(proving_node, "kind", "") not in {"fact", "finding"}:
                    last_reason = f"proving node {proving_id} is not a local fact or finding"
                    continue
                proving_payload = _payload(proving_node)
                if proving_payload.get("subtype") == "capability":
                    last_reason = f"proving node {proving_id} is another capability, not a direct fact or finding"
                    continue
                refusal, proof_fence = await self._validate_evidence(goal, proving_node)
                if refusal:
                    last_reason = refusal
                    continue
                fence = proof_fence
                accepted = True
                break
            if not accepted:
                if not last_reason:
                    last_reason = "capability has no proving finding or fact in this task"
                return await self._refuse(
                    goal_id,
                    evidence_id,
                    f"prove_goal refused: capability #{evidence_id} cannot close goal {goal_id} ({last_reason}).",
                )
        else:
            refusal, fence = await self._validate_evidence(goal, evidence)
            if refusal:
                return await self._refuse(goal_id, evidence_id, refusal)

        try:
            marked = await self.exploration.link_and_mark_goal_met(
                evidence_id,
                goal_id,
                fence=fence,
            )
        except Exception as exc:
            return await self._refuse(
                goal_id,
                evidence_id,
                f"prove_goal refused (fail-closed): goal {goal_id} could not be marked met ({exc}).",
            )
        if not marked:
            return await self._refuse(
                goal_id,
                evidence_id,
                "prove_goal refused: evidence changed during verification, so the proof no longer holds. Re-check and prove the goal again.",
            )
        return GoalProofResult(
            proved=True,
            goal_id=goal_id,
            evidence_id=evidence_id,
            reason=reason.strip(),
            proof_finding_id=fence.finding_id if fence else 0,
            evidence_version=fence.evidence_version if fence else 0,
            all_goals_settled=await self._all_goals_settled(),
        )


__all__ = ["GoalProofResult", "GoalProofService"]
