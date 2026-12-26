"""Port of Norma's four-stage permission evaluator with deny-priority semantics."""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Awaitable, Callable


class PermissionBehavior(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


class PermissionMode(StrEnum):
    DEFAULT = "default"
    ACCEPT_EDITS = "acceptEdits"
    BYPASS = "bypassPermissions"
    PLAN = "plan"
    DONT_ASK = "dontAsk"
    AUTO = "auto"


@dataclass(frozen=True, slots=True)
class PermissionUpdate:
    type: str
    rule: str


@dataclass(frozen=True, slots=True)
class PermissionDecision:
    behavior: PermissionBehavior | str = ""
    updated_input: Any = None
    message: str = ""
    suggestions: tuple[PermissionUpdate, ...] = ()

    @classmethod
    def allowed(cls) -> PermissionDecision:
        return cls(behavior=PermissionBehavior.ALLOW)

    @classmethod
    def denied(cls, message: str) -> PermissionDecision:
        return cls(behavior=PermissionBehavior.DENY, message=message)

    @classmethod
    def ask_user(cls, message: str) -> PermissionDecision:
        return cls(behavior=PermissionBehavior.ASK, message=message)


@dataclass(frozen=True, slots=True)
class PermissionContext:
    mode: PermissionMode = PermissionMode.DEFAULT
    working_dir: str = ""
    allowed: tuple[str, ...] = ()
    disallowed: tuple[str, ...] = ()


ApprovalCallback = Callable[
    [str, Any, PermissionContext],
    PermissionDecision | Awaitable[PermissionDecision],
]


@dataclass(frozen=True, slots=True)
class PermissionRequest:
    tool_name: str
    input: Any = None
    is_read_only: bool = False
    tool_decision: PermissionDecision = field(default_factory=PermissionDecision)
    context: PermissionContext = field(default_factory=PermissionContext)
    ask: ApprovalCallback | None = None


_EDIT_TOOLS = frozenset({"Write", "Edit", "NotebookEdit"})


def match_rule(rules: tuple[str, ...], tool_name: str) -> bool:
    """Match bare names, wildcard, or the name prefix in forms such as Bash(git:*)."""
    for raw_rule in rules:
        rule = raw_rule.strip()
        if rule in ("*", tool_name):
            return True
        opening = rule.find("(")
        if opening > 0 and rule[:opening] == tool_name:
            return True
    return False


async def evaluate_permission(request: PermissionRequest) -> PermissionDecision:
    """Run the ordered permission pipeline; explicit denies always override modes."""
    ctx = request.context
    own = request.tool_decision

    # Stage 1: policy deny rules and a tool's own hard-deny are absolute.
    if match_rule(ctx.disallowed, request.tool_name):
        return PermissionDecision.denied(
            f"denied: tool '{request.tool_name}' is disallowed by policy"
        )
    if own.behavior == PermissionBehavior.DENY:
        return own

    # Stage 2: mode short-circuits.
    if ctx.mode is PermissionMode.BYPASS:
        return PermissionDecision.allowed()
    if ctx.mode is PermissionMode.PLAN:
        if not request.is_read_only:
            return PermissionDecision.denied("denied: plan mode permits read-only tools only")
        return PermissionDecision.allowed()

    # Stage 3: explicit allows and safe mode-based auto-allows.
    if match_rule(ctx.allowed, request.tool_name):
        return PermissionDecision.allowed()
    if ctx.mode is PermissionMode.ACCEPT_EDITS and request.tool_name in _EDIT_TOOLS:
        return PermissionDecision.allowed()
    if request.is_read_only:
        return PermissionDecision.allowed()
    if own.behavior == PermissionBehavior.ALLOW:
        return own

    # Stage 4: only prompting modes may consult the host callback.
    if ctx.mode is PermissionMode.DONT_ASK:
        return PermissionDecision.denied(
            f"denied: '{request.tool_name}' requires approval but mode is dontAsk"
        )
    if ctx.mode is PermissionMode.AUTO:
        return PermissionDecision.denied(
            f"denied: '{request.tool_name}' not permitted by rules in auto mode"
        )
    if request.ask is not None:
        decision = request.ask(request.tool_name, request.input, ctx)
        if inspect.isawaitable(decision):
            decision = await decision
        if not decision.behavior:
            return PermissionDecision.denied("denied by approval callback")
        return decision
    return PermissionDecision.denied(
        f"denied: no approval handler configured for '{request.tool_name}'"
    )
