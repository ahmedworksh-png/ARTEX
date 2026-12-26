import asyncio

from artex.authorization.permission import (
    PermissionBehavior, PermissionContext, PermissionDecision, PermissionMode,
    PermissionRequest, evaluate_permission, match_rule,
)


def run(request: PermissionRequest) -> PermissionDecision:
    return asyncio.run(evaluate_permission(request))


def test_deny_rule_beats_bypass() -> None:
    decision = run(PermissionRequest(
        tool_name="Bash",
        context=PermissionContext(mode=PermissionMode.BYPASS, disallowed=("Bash",)),
    ))
    assert decision.behavior is PermissionBehavior.DENY


def test_tool_hard_deny_beats_bypass() -> None:
    decision = run(PermissionRequest(
        tool_name="Bash",
        tool_decision=PermissionDecision.denied("bad target"),
        context=PermissionContext(mode=PermissionMode.BYPASS),
    ))
    assert decision.message == "bad target"


def test_read_only_auto_allow_and_plan_write_denial() -> None:
    assert run(PermissionRequest(
        tool_name="Read", is_read_only=True,
        context=PermissionContext(mode=PermissionMode.DEFAULT),
    )).behavior is PermissionBehavior.ALLOW
    assert run(PermissionRequest(
        tool_name="Write", context=PermissionContext(mode=PermissionMode.PLAN),
    )).behavior is PermissionBehavior.DENY


def test_accept_edits_allows_only_named_edit_tools() -> None:
    context = PermissionContext(mode=PermissionMode.ACCEPT_EDITS)
    assert run(PermissionRequest(tool_name="Edit", context=context)).behavior is PermissionBehavior.ALLOW
    assert run(PermissionRequest(tool_name="Bash", context=context)).behavior is PermissionBehavior.DENY


def test_allow_pattern_and_host_callback() -> None:
    assert match_rule(("Bash(git:*)",), "Bash")
    called = False

    def ask(name, input_value, context):
        nonlocal called
        called = name == "Bash" and input_value == {"cmd": "git status"}
        return PermissionDecision.allowed()

    decision = run(PermissionRequest(
        tool_name="Bash", input={"cmd": "git status"}, ask=ask,
        context=PermissionContext(mode=PermissionMode.DEFAULT),
    ))
    assert called and decision.behavior is PermissionBehavior.ALLOW


def test_dont_ask_and_auto_never_prompt() -> None:
    def unexpected(*_args):
        raise AssertionError("approval callback must not be called")

    for mode in (PermissionMode.DONT_ASK, PermissionMode.AUTO):
        result = run(PermissionRequest(
            tool_name="Bash", ask=unexpected, context=PermissionContext(mode=mode),
        ))
        assert result.behavior is PermissionBehavior.DENY
