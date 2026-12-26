"""Task goal decomposition through the shared async provider and ToolRegistry."""
from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from artex.agents.events import AgentEvent, EventKind, TerminalReason
from artex.agents.harness import AgentSession, HarnessOptions
from artex.authorization.permission import PermissionMode
from artex.llm.provider import CompletionProvider
from artex.persistence.exploration_extended import ExplorationStore
from artex.tools.contracts import BuiltTool, ToolContext, ToolRegistry, ToolResult, ToolSpec


class GoalDecompositionError(RuntimeError):
    """Base class for task goal decomposition failures."""


class GoalDecompositionContractError(GoalDecompositionError):
    """The model did not persist any valid goal through the structured tool."""


class GoalDecompositionEmptyInput(GoalDecompositionError):
    """The task goal is empty."""


class GoalDecompositionNoProvider(GoalDecompositionError):
    """No configured completion provider was supplied."""


class GoalDecompositionTaskUnavailable(GoalDecompositionError):
    """The task does not exist, is deleted, or has already been archived."""


class GoalDecompositionModeUnsupported(GoalDecompositionError):
    """The requested provider execution mode is not available in this harness."""


class AssetScopeWriter(Protocol):
    """Adapter over AssetStore.AddAgentScope; never operator-approves a row."""

    def __call__(
        self,
        task_id: int,
        kind: str,
        value: str,
        reason: str,
    ) -> Any: ...


class AssetScopeGuard(Protocol):
    """Runtime check for platform-owned endpoints that must not enter scope."""

    def __call__(self, task_id: int, value: str) -> str | None: ...


@dataclass(frozen=True, slots=True)
class GoalSpec:
    text: str
    vulnclass: str = ""


@dataclass(frozen=True, slots=True)
class GoalDecompositionResult:
    goals: tuple[GoalSpec, ...]
    attempts: int
    final_text: str


GOALS_SYSTEM_PROMPT = """You are a penetration-testing goal decomposer. Your job is to identify the final results to achieve from the user's input, not to plan attack steps.

Step one (before decomposing goals): extract operation constraints from the task goal and description, and register each explicit rule using set_constraints:
- type=deny: forbidden operations (for example, no port scanning, no writes/deletes on production, no brute forcing, or do not touch a named subdomain).
- type=allow: an explicitly permitted or bounded scope (for example, passive recon only, or only against a named domain).
- A constraint is neither a goal nor an attack step: it is a rule about operational boundaries.
- Constraints must be self-contained. Replace deictic words such as "current target", "current port", "this site", and "current IP" with concrete values explicitly present in the task goal or description.
- Only register constraints explicitly written or emphasized by the operator. Never invent constraints. When the type is unclear, use deny as the conservative choice.
- If there are no explicit operation constraints, do not call set_constraints.

A goal is a final deliverable or independently verifiable result.

The following are NOT goals and must not be emitted as sub-goals:
- Information gathering, reconnaissance, endpoint scanning, or asset enumeration.
- Vulnerability analysis, verification processes, or result verification steps.
- Attack steps, exploitation means, or implementation details.

Decomposition principles:
- If the user's described final goal is one result, output one goal.
- Split multiple mutually independent final deliverables into separate goals.
- Annotate vulnclass only when a goal maps to a clear vulnerability class; leave it empty for information-gathering or business-logic goals.
- Never invent goals the user did not mention.
- Submit goals only by invoking the structured set_goals tool. Do not print JSON or tool names as plain text.

Call set_constraints first when applicable, then call set_goals with at least one non-empty, independently verifiable final goal."""

GOALS_SCOPE_TAIL = """

Extra duty: register the explicitly stated test asset scope using add_task_scope:
- Register only the one target the operator explicitly named. Never enlarge scope.
- A URL or host-bearing address with a subdomain (for example, https://app.example.test/path) means the full hostname as kind=subdomain. Never shrink it to the root domain.
- Only a bare root domain (example.test) or an explicit request for the whole site/all subdomains means kind=root_domain.
- A bare IP or network range means kind=ip or cidr.
- Do not register company scope during decomposition.
- Only register scope explicitly present in the goal or description. Do not infer unmentioned domains or IPs.
- Give an auditable reason stating which operator text supports the entry.
- If no explicit asset target is present, do not call add_task_scope.

The add_task_scope tool is enabled only when the task runtime supplies its AssetStore adapter. It records agent-requested coverage scope; it does not approve network egress or grant network access."""

GOALS_STRICT_RETRY_PROMPT = (
    "You did not submit any goals through a structured tool call. "
    "Do not write set_goals or JSON as plain text. Invoke the structured "
    "set_goals tool now with at least one non-empty goal."
)


def _tool_json(value: Mapping[str, Any]) -> ToolResult:
    return ToolResult.text(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _nonempty_string(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


class GoalsDecomposer:
    """One-shot decomposition session; retries once using the same session/provider."""

    def __init__(
        self,
        provider: CompletionProvider | None,
        exploration: ExplorationStore,
        *,
        task_id: int = 0,
        scope_writer: AssetScopeWriter | None = None,
        scope_guard: AssetScopeGuard | None = None,
        max_tokens: int = 0,
        verification_guidance: str = "",
        emit: Callable[[AgentEvent], None] | None = None,
    ) -> None:
        if exploration is None:
            raise ValueError("exploration store is required")
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id < 0:
            raise ValueError("task_id must be a non-negative integer")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 0:
            raise ValueError("max_tokens must be a non-negative integer")
        if scope_writer is not None and scope_guard is None:
            raise ValueError("scope_writer requires an explicit scope_guard")
        self.provider = provider
        self.exploration = exploration
        self.task_id = task_id
        self.scope_writer = scope_writer
        self.scope_guard = scope_guard
        self.max_tokens = max_tokens
        self.verification_guidance = verification_guidance.strip()
        self.emit = emit
        self._bound_task_goal = ""
        self._bound_task_description = ""

    @classmethod
    async def for_task(
        cls,
        provider: CompletionProvider | None,
        database: Any,
        task_id: int,
        *,
        scope_writer: AssetScopeWriter | None = None,
        scope_guard: AssetScopeGuard | None = None,
        max_tokens: int = 0,
        verification_guidance: str = "",
        emit: Callable[[AgentEvent], None] | None = None,
    ) -> GoalsDecomposer:
        """Bind a decomposer to the exploration graph owned by a live task."""
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            raise ValueError("task_id must be a positive integer")
        if database is None or not callable(getattr(database, "acquire", None)):
            raise TypeError("database must provide async acquire()")
        async with database.acquire() as connection:
            row = await connection.fetchrow(
                """
                SELECT exploration_id,goal,description
                FROM tasks
                WHERE id=$1
                  AND deleted_at IS NULL
                  AND archived_at IS NULL
                """,
                task_id,
            )
        if row is None:
            raise GoalDecompositionTaskUnavailable(
                f"task {task_id} does not exist, is deleted, or is archived"
            )
        exploration_id = int(row["exploration_id"])
        if exploration_id <= 0:
            raise GoalDecompositionTaskUnavailable(
                f"task {task_id} has no valid exploration"
            )
        if scope_guard is not None and scope_writer is None:
            scope_store_factory = getattr(database, "task_scope_store", None)
            if not callable(scope_store_factory):
                raise TypeError(
                    "database does not expose task_scope_store() for guarded scope registration"
                )
            scope_writer = scope_store_factory().add_agent_scope

        decomposer = cls(
            provider,
            database.exploration(exploration_id),
            task_id=task_id,
            scope_writer=scope_writer,
            scope_guard=scope_guard,
            max_tokens=max_tokens,
            verification_guidance=verification_guidance,
            emit=emit,
        )
        decomposer._bound_task_goal = str(row["goal"] or "")
        decomposer._bound_task_description = str(row["description"] or "")
        return decomposer

    async def decompose_task(self, *, non_streaming: bool = False) -> GoalDecompositionResult:
        """Decompose the goal and description already stored on the bound task."""
        if not self.task_id or not self._bound_task_goal.strip():
            raise GoalDecompositionEmptyInput(
                "decompose_task requires a GoalsDecomposer created with for_task() "
                "and a non-empty persisted task goal"
            )
        return await self.decompose(
            self._bound_task_goal,
            self._bound_task_description,
            non_streaming=non_streaming,
        )

    def _goal_tool(self) -> BuiltTool:
        async def add_one(item: Any) -> tuple[int, str | None, str]:
            if not isinstance(item, dict):
                return 0, "goal entry must be an object", ""
            text = _nonempty_string(item.get("text"))
            if not text:
                return 0, "text must not be empty", ""
            vulnclass = _nonempty_string(item.get("vulnclass"))
            payload: dict[str, Any] = {"text": text}
            if vulnclass:
                payload["vulnclass"] = vulnclass
            try:
                node_id = await self.exploration.add_goal(payload, origin="goals")
                origin_fact = await self.exploration.origin_fact_id()
                if origin_fact > 0 and node_id > 0:
                    try:
                        await self.exploration.link(origin_fact, "spawns", node_id)
                    except Exception:
                        # Match Go's best-effort task-root edge: the goal itself is
                        # already persisted, and a missing convenience edge must not
                        # turn a successful structured submission into a false error.
                        pass
                return node_id, None, text
            except Exception as exc:
                return 0, str(exc), ""

        async def run(value: Any, _context: ToolContext) -> ToolResult:
            if not isinstance(value, dict):
                return ToolResult.error("input must be an object")
            batch_value = value.get("goals")
            is_batch = isinstance(batch_value, list) and len(batch_value) > 0
            items = batch_value if is_batch else [value]
            ids: list[int] = []
            errors: dict[str, str] = {}
            for index, item in enumerate(items):
                node_id, error, _text = await add_one(item)
                ids.append(node_id)
                if error:
                    errors[str(index)] = error
            if not is_batch:
                if errors:
                    return ToolResult.error(errors["0"])
                return ToolResult.text(f"goal added: {ids[0]}")
            result: dict[str, Any] = {"ids": ids}
            if errors:
                result["errors"] = errors
            return _tool_json(result)

        return BuiltTool(
            ToolSpec(
                name="set_goals",
                description=(
                    "Add final, independently verifiable goals to this task. A goal is "
                    "a final deliverable, not an attack step or recon action. Prefer "
                    "the goals array for multiple goals. vulnclass is optional."
                ),
                schema={
                    "type": "object",
                    "properties": {
                        "goals": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "text": {"type": "string"},
                                    "vulnclass": {"type": "string"},
                                },
                                "required": ["text"],
                            },
                        },
                        "text": {"type": "string"},
                        "vulnclass": {"type": "string"},
                    },
                },
                run=run,
                prompt=(
                    "Submit goals only through this structured tool. Add only final "
                    "results named by the operator; do not add reconnaissance or exploit steps."
                ),
                read_only=lambda _value: False,
                concurrency_safe=lambda _value: False,
            )
        )

    def _constraints_tool(self) -> BuiltTool:
        async def add_one(item: Any) -> tuple[int, str | None]:
            if not isinstance(item, dict):
                return 0, "constraint entry must be an object"
            text = _nonempty_string(item.get("text"))
            if not text:
                return 0, "text must not be empty"
            kind = _nonempty_string(item.get("type")).lower() or "deny"
            if kind not in {"allow", "deny"}:
                return 0, "type must be allow or deny"
            try:
                return await self.exploration.add_constraint(kind, text, "goals"), None
            except Exception as exc:
                return 0, str(exc)

        async def run(value: Any, _context: ToolContext) -> ToolResult:
            if not isinstance(value, dict):
                return ToolResult.error("input must be an object")
            batch_value = value.get("constraints")
            is_batch = isinstance(batch_value, list) and len(batch_value) > 0
            items = batch_value if is_batch else [value]
            ids: list[int] = []
            errors: dict[str, str] = {}
            for index, item in enumerate(items):
                constraint_id, error = await add_one(item)
                ids.append(constraint_id)
                if error:
                    errors[str(index)] = error
            if not is_batch:
                if errors:
                    return ToolResult.error(errors["0"])
                return ToolResult.text(f"constraint added: {ids[0]}")
            result: dict[str, Any] = {"ids": ids}
            if errors:
                result["errors"] = errors
            return _tool_json(result)

        return BuiltTool(
            ToolSpec(
                name="set_constraints",
                description=(
                    "Add explicit operator-stated operation boundaries to this task. "
                    "type=allow means permitted; type=deny means forbidden. If the type "
                    "is missing, deny is the conservative default. Never invent constraints."
                ),
                schema={
                    "type": "object",
                    "properties": {
                        "constraints": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "text": {"type": "string"},
                                    "type": {"type": "string"},
                                },
                                "required": ["text"],
                            },
                        },
                        "text": {"type": "string"},
                        "type": {"type": "string"},
                    },
                },
                run=run,
                prompt=(
                    "Only persist allow/deny constraints explicitly stated in the task "
                    "goal or description. Do not infer or invent additional restrictions."
                ),
                read_only=lambda _value: False,
                concurrency_safe=lambda _value: False,
            )
        )

    def _scope_tool(self) -> BuiltTool | None:
        writer = self.scope_writer
        guard = self.scope_guard
        if writer is None or guard is None or self.task_id <= 0:
            return None

        async def add_one(item: Any, reason: str) -> tuple[dict[str, Any] | None, str | None]:
            if not isinstance(item, dict):
                return None, "scope entry must be an object"
            kind = _nonempty_string(item.get("kind"))
            value = _nonempty_string(item.get("value"))
            if kind not in {
                "root_domain", "subdomain", "ip", "cidr", "icp", "keyword", "app"
            }:
                return None, "unsupported scope kind"
            if not value:
                return None, "value must not be empty"
            if not reason:
                return None, "reason must not be empty"
            try:
                guard_result = guard(self.task_id, value)
                if inspect.isawaitable(guard_result):
                    guard_result = await guard_result
                if guard_result:
                    return None, str(guard_result)
                result = writer(self.task_id, kind, value, reason)
                if inspect.isawaitable(result):
                    result = await result
                if isinstance(result, Mapping):
                    data = dict(result)
                else:
                    data = {
                        "kind": getattr(result, "kind", kind),
                        "domain": getattr(result, "domain", ""),
                        "net": getattr(result, "net", ""),
                        "value": getattr(result, "value", value),
                        "source": getattr(result, "source", "agent"),
                        "reason": getattr(result, "reason", reason),
                        "expanded": bool(getattr(result, "expanded", False)),
                    }
                return data, None
            except Exception as exc:
                return None, str(exc)

        async def run(value: Any, _context: ToolContext) -> ToolResult:
            if not isinstance(value, dict):
                return ToolResult.error("input must be an object")
            reason = _nonempty_string(value.get("reason"))
            entries = value.get("entries")
            is_batch = isinstance(entries, list) and len(entries) > 0
            items = entries if is_batch else [value]
            added: list[dict[str, Any]] = []
            errors: dict[str, str] = {}
            for index, item in enumerate(items):
                result, error = await add_one(item, reason)
                if error:
                    errors[str(index)] = error
                elif result is not None:
                    added.append(result)
            response: dict[str, Any] = {"added": added}
            if errors:
                response["errors"] = errors
            return _tool_json(response)

        return BuiltTool(
            ToolSpec(
                name="add_task_scope",
                description=(
                    "Register only explicitly stated target scope for this task. "
                    "This changes the coverage denominator, not network permissions. "
                    "It never operator-approves scope or grants egress. Give an auditable reason."
                ),
                schema={
                    "type": "object",
                    "properties": {
                        "entries": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "kind": {"type": "string"},
                                    "value": {"type": "string"},
                                },
                                "required": ["kind", "value"],
                            },
                        },
                        "kind": {"type": "string"},
                        "value": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                    "required": ["reason"],
                },
                run=run,
                prompt=(
                    "Register the minimum explicit scope only. Keep a subdomain as that "
                    "full subdomain; never widen it to a root domain. A root domain is "
                    "allowed only when the operator explicitly named it as the root."
                ),
                read_only=lambda _value: False,
                concurrency_safe=lambda _value: False,
            )
        )

    async def _existing_goal_ids(self) -> set[int]:
        nodes = await self.exploration.list_by_kind("goal", 10000)
        return {int(node.id) for node in nodes}

    async def _new_goals(self, before: set[int]) -> tuple[GoalSpec, ...]:
        nodes = await self.exploration.list_by_kind("goal", 10000)
        found: list[GoalSpec] = []
        for node in nodes:
            if int(node.id) in before:
                continue
            payload = node.payload if isinstance(node.payload, dict) else {}
            text = _nonempty_string(payload.get("text"))
            if not text:
                continue
            found.append(
                GoalSpec(
                    text=text,
                    vulnclass=_nonempty_string(payload.get("vulnclass")),
                )
            )
        return tuple(found)

    async def _run_turn(self, session: AgentSession, prompt: str) -> str:
        final_text = ""
        terminal = None
        async for event in session.prompt(prompt):
            if self.emit is not None:
                self.emit(event)
            if event.kind is EventKind.TEXT:
                final_text += event.text
            elif event.kind is EventKind.RESULT:
                terminal = event.terminal
                if terminal is not None:
                    final_text = terminal.text or final_text
        if terminal is None:
            raise GoalDecompositionError("goal decomposition session ended without a terminal result")
        if terminal.reason is not TerminalReason.COMPLETED:
            if terminal.error is not None:
                raise GoalDecompositionError(
                    f"goal decomposition failed ({terminal.reason.value}): {terminal.error}"
                ) from terminal.error
            raise GoalDecompositionError(
                f"goal decomposition failed ({terminal.reason.value})"
            )
        return final_text

    async def decompose(
        self,
        goal_text: str,
        description: str = "",
        *,
        non_streaming: bool = False,
    ) -> GoalDecompositionResult:
        if self.provider is None:
            raise GoalDecompositionNoProvider("goal decomposition failed: no LLM provider configured")
        trimmed_goal = _nonempty_string(goal_text)
        if not trimmed_goal:
            raise GoalDecompositionEmptyInput("goal decomposition requires a non-empty task goal")

        before = await self._existing_goal_ids()
        system = GOALS_SYSTEM_PROMPT
        if self.scope_writer is not None and self.scope_guard is not None and self.task_id > 0:
            system += GOALS_SCOPE_TAIL
        if self.verification_guidance:
            system += "\n\n" + self.verification_guidance
        tools = [self._goal_tool(), self._constraints_tool()]
        scope_tool = self._scope_tool()
        if scope_tool is not None:
            tools.append(scope_tool)

        user_message = "Task goal:\n" + trimmed_goal
        trimmed_description = _nonempty_string(description)
        if trimmed_description:
            user_message += (
                "\n\nTask description (background information, may include target scope, "
                "flag count, or engagement notes; for reference only — do not invent "
                "anything it does not mention):\n"
                + trimmed_description
            )

        session = AgentSession(
            self.provider,
            ToolRegistry(tools),
            HarnessOptions(
                system=(system,),
                permission_mode=PermissionMode.BYPASS,
                max_turns=8,
                max_tokens=self.max_tokens,
                non_streaming=non_streaming,
            ),
        )
        final_text = await self._run_turn(session, user_message)
        goals = await self._new_goals(before)
        if goals:
            return GoalDecompositionResult(goals=goals, attempts=1, final_text=final_text)

        final_text = await self._run_turn(session, GOALS_STRICT_RETRY_PROMPT)
        goals = await self._new_goals(before)
        if goals:
            return GoalDecompositionResult(goals=goals, attempts=2, final_text=final_text)

        suffix = (
            " after retry (model returned plain text instead of a structured tool call)"
            if final_text.strip()
            else " after retry"
        )
        raise GoalDecompositionContractError(
            "goal decomposition did not produce a structured set_goals tool call" + suffix
        )


__all__ = [
    "AssetScopeGuard",
    "AssetScopeWriter",
    "GoalDecompositionTaskUnavailable",
    "GOALS_SCOPE_TAIL",
    "GOALS_STRICT_RETRY_PROMPT",
    "GOALS_SYSTEM_PROMPT",
    "GoalDecompositionContractError",
    "GoalDecompositionEmptyInput",
    "GoalDecompositionError",
    "GoalDecompositionModeUnsupported",
    "GoalDecompositionNoProvider",
    "GoalDecompositionResult",
    "GoalSpec",
    "GoalsDecomposer",
]
