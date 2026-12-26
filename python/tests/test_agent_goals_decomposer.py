from __future__ import annotations

import asyncio
import json

import pytest

from artex.agents.events import EventKind
from artex.agents.goals import (
    GOALS_SCOPE_TAIL,
    GOALS_STRICT_RETRY_PROMPT,
    GoalDecompositionContractError,
    GoalDecompositionEmptyInput,
    GoalDecompositionModeUnsupported,
    GoalDecompositionNoProvider,
    GoalsDecomposer,
)
from artex.llm.models import (
    BlockType,
    ContentBlock,
    Message,
    MessageRole,
    ProviderCompletion,
    StreamEvent,
    StreamEventType,
    Usage,
)


class ScriptedProvider:
    def __init__(self, turns):
        self.turns = list(turns)
        self.calls = 0
        self.requests = []

    async def stream(self, request):
        self.requests.append(request)
        if not self.turns:
            raise AssertionError("provider received more turns than expected")
        events = self.turns.pop(0)
        self.calls += 1
        for event in events:
            yield event

    async def complete(self, _request):
        raise NotImplementedError


def text_turn(text):
    return [
        StreamEvent(type=StreamEventType.TEXT_DELTA, text=text),
        StreamEvent(type=StreamEventType.MESSAGE_DELTA, stop_reason="end_turn"),
        StreamEvent(type=StreamEventType.MESSAGE_STOP),
    ]


def tool_turn(*calls):
    events = []
    for index, (call_id, name, value) in enumerate(calls):
        events.extend([
            StreamEvent(
                type=StreamEventType.TOOL_USE_START,
                tool_id=call_id,
                tool_name=name,
                tool_index=index,
            ),
            StreamEvent(
                type=StreamEventType.TOOL_INPUT_DELTA,
                text=json.dumps(value, ensure_ascii=False),
            ),
        ])
    events.extend([
        StreamEvent(
            type=StreamEventType.MESSAGE_DELTA,
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=4),
        ),
        StreamEvent(type=StreamEventType.MESSAGE_STOP),
    ])
    return events


class FakeExploration:
    def __init__(self, existing=()):
        self.nodes = {}
        for node in existing:
            self.nodes[node.id] = node
        self.next_id = max(self.nodes, default=0) + 1
        self.constraints = []
        self.links = []
        self.list_calls = []

    async def list_by_kind(self, kind, limit=0):
        self.list_calls.append((kind, limit))
        values = [node for node in self.nodes.values() if node.kind == kind]
        return tuple(values[:limit] if limit else values)

    async def add_goal(self, payload, origin=""):
        if not isinstance(payload, dict) or not str(payload.get("text", "")).strip():
            raise ValueError("text must not be empty")
        node_id = self.next_id
        self.next_id += 1
        self.nodes[node_id] = type("Node", (), {
            "id": node_id,
            "kind": "goal",
            "payload": dict(payload),
            "state": "open",
            "origin": origin,
        })()
        return node_id

    async def origin_fact_id(self):
        return 1 if 1 in self.nodes and self.nodes[1].kind == "fact" else 0

    async def link(self, source_id, relation, destination_id):
        self.links.append((source_id, relation, destination_id))

    async def add_constraint(self, kind, text, origin=""):
        if kind not in {"allow", "deny"}:
            raise ValueError("kind must be allow or deny")
        if not text.strip():
            raise ValueError("text must not be empty")
        constraint_id = len(self.constraints) + 1
        self.constraints.append({
            "id": constraint_id,
            "kind": kind,
            "text": text,
            "origin": origin,
        })
        return constraint_id


def run(coro):
    return asyncio.run(coro)


def test_decomposes_goals_and_registers_explicit_constraints_with_same_provider():
    existing_fact = type("Node", (), {
        "id": 1,
        "kind": "fact",
        "payload": {"summary": "task root"},
        "state": "origin",
    })()
    store = FakeExploration(existing=(existing_fact,))
    provider = ScriptedProvider([
        tool_turn(
            (
                "c1",
                "set_constraints",
                {
                    "constraints": [
                        {"type": "allow", "text": "Only test api.example.test"},
                        {"type": "deny", "text": "Do not perform destructive writes"},
                    ]
                },
            ),
            (
                "c2",
                "set_goals",
                {
                    "goals": [
                        {"text": "Demonstrate cross-account invoice access", "vulnclass": "IDOR"},
                        {"text": "Retrieve the explicitly named CTF flag"},
                    ]
                },
            ),
        ),
        text_turn("The two final deliverables are registered."),
    ])
    events = []
    decomposer = GoalsDecomposer(
        provider,
        store,
        task_id=44,
        verification_guidance="Use only the configured permitted destinations.",
        emit=events.append,
        max_tokens=600,
    )

    result = run(decomposer.decompose(
        "Demonstrate IDOR and retrieve the CTF flag.",
        "Only test api.example.test; no destructive writes.",
    ))

    assert [goal.text for goal in result.goals] == [
        "Demonstrate cross-account invoice access",
        "Retrieve the explicitly named CTF flag",
    ]
    assert [goal.vulnclass for goal in result.goals] == ["IDOR", ""]
    assert result.attempts == 1
    assert store.constraints == [
        {
            "id": 1,
            "kind": "allow",
            "text": "Only test api.example.test",
            "origin": "goals",
        },
        {
            "id": 2,
            "kind": "deny",
            "text": "Do not perform destructive writes",
            "origin": "goals",
        },
    ]
    assert [node.payload["text"] for node in store.nodes.values() if node.kind == "goal"] == [
        "Demonstrate cross-account invoice access",
        "Retrieve the explicitly named CTF flag",
    ]
    assert all(node.origin == "goals" for node in store.nodes.values() if node.kind == "goal")
    assert store.links == [(1, "spawns", 2), (1, "spawns", 3)]
    assert len(provider.requests) == 2
    assert provider.requests[0].max_tokens == 600
    assert "Only register constraints explicitly" in provider.requests[0].system[0]
    assert "Use only the configured permitted destinations." in provider.requests[0].system[0]
    assert provider.requests[0].messages[0].text().startswith("Task goal:\n")
    assert "Task description (background information" in provider.requests[0].messages[0].text()
    assert any(event.kind is EventKind.TOOL_RESULT for event in events)
    assert events[-1].kind is EventKind.RESULT


def test_strict_retry_uses_same_session_and_accepts_only_persisted_structured_goal():
    store = FakeExploration()
    provider = ScriptedProvider([
        text_turn("I think the final goal is to test the API."),
        tool_turn((
            "c2",
            "set_goals",
            {"goals": [{"text": "Demonstrate authenticated IDOR"}]},
        )),
        text_turn("The structured goal has been added."),
    ])
    result = run(GoalsDecomposer(provider, store).decompose(
        "Demonstrate authenticated IDOR."
    ))

    assert result.attempts == 2
    assert result.goals == (
        type(result.goals[0])("Demonstrate authenticated IDOR", ""),
    )
    assert len(provider.requests) == 3
    assert provider.requests[1].messages[-1].text() == GOALS_STRICT_RETRY_PROMPT
    assert provider.requests[1].messages[0].text() == "Task goal:\nDemonstrate authenticated IDOR."


def test_plain_text_without_structured_goal_fails_after_exactly_one_retry():
    store = FakeExploration()
    provider = ScriptedProvider([
        text_turn("Goal one: identify the API."),
        text_turn("The API should be tested for vulnerabilities."),
    ])

    with pytest.raises(GoalDecompositionContractError, match="after retry"):
        run(GoalsDecomposer(provider, store).decompose("Test the API."))

    assert provider.calls == 2
    assert not any(node.kind == "goal" for node in store.nodes.values())


def test_existing_goals_do_not_satisfy_the_new_decomposition_contract():
    old = type("Node", (), {
        "id": 8,
        "kind": "goal",
        "payload": {"text": "Earlier goal"},
        "state": "open",
    })()
    store = FakeExploration(existing=(old,))
    provider = ScriptedProvider([
        text_turn("No structured goals on the first try."),
        text_turn("Still no structured goals."),
    ])
    with pytest.raises(GoalDecompositionContractError):
        run(GoalsDecomposer(provider, store).decompose("New goal."))

    assert provider.calls == 2
    assert store.nodes[8].payload["text"] == "Earlier goal"


def test_batch_goal_tool_keeps_id_order_and_reports_per_item_errors():
    store = FakeExploration()
    provider = ScriptedProvider([
        tool_turn((
            "c1",
            "set_goals",
            {
                "goals": [
                    {"text": "First final result"},
                    {"text": "   "},
                    {"text": "Third final result", "vulnclass": "XSS"},
                ]
            },
        )),
        text_turn("Two goals were accepted."),
    ])
    result = run(GoalsDecomposer(provider, store).decompose("Two independent results."))

    assert result.goals == (
        type(result.goals[0])("First final result", ""),
        type(result.goals[0])("Third final result", "XSS"),
    )
    assert [node_id for node_id in store.nodes if node_id > 0] == [1, 2]
    tool_result = next(
        block
        for message in provider.requests[1].messages
        for block in message.content
        if block.type.value == "tool_result"
    )
    output = json.loads(tool_result.content[0].text)
    assert output["ids"] == [1, 0, 2]
    assert output["errors"] == {"1": "text must not be empty"}


def test_scope_tool_and_scope_prompt_are_absent_without_assetstore_adapter():
    store = FakeExploration()
    provider = ScriptedProvider([
        tool_turn(("c1", "set_goals", {"text": "Verify the named endpoint"})),
        text_turn("The goal was added."),
    ])
    run(GoalsDecomposer(provider, store, task_id=123).decompose(
        "Verify https://app.example.test/login."
    ))

    request = provider.requests[0]
    tool_names = [tool.name for tool in request.tools]
    assert "add_task_scope" not in tool_names
    assert "Extra duty: register the explicitly stated test asset scope" not in request.system[0]
    assert GOALS_SCOPE_TAIL not in request.system[0]


def test_scope_tool_is_opt_in_and_delegates_to_agent_scope_writer_only():
    store = FakeExploration()
    calls = []

    async def scope_writer(task_id, kind, value, reason):
        calls.append((task_id, kind, value, reason))
        return {
            "kind": kind,
            "value": value,
            "source": "agent",
            "approved_by_operator": False,
        }

    provider = ScriptedProvider([
        tool_turn(
            (
                "c1",
                "add_task_scope",
                {
                    "entries": [
                        {"kind": "subdomain", "value": "app.example.test"},
                    ],
                    "reason": "The operator named https://app.example.test/login.",
                },
            ),
            ("c2", "set_goals", {"text": "Verify app.example.test login access control"}),
        ),
        text_turn("Scope and goal recorded."),
    ])

    run(GoalsDecomposer(
        provider,
        store,
        task_id=55,
        scope_writer=scope_writer,
    ).decompose("Verify https://app.example.test/login."))

    assert calls == [(
        55,
        "subdomain",
        "app.example.test",
        "The operator named https://app.example.test/login.",
    )]
    assert "add_task_scope" in [tool.name for tool in provider.requests[0].tools]
    assert "Extra duty: register the explicitly stated test asset scope" in provider.requests[0].system[0]


def test_scope_writer_is_not_operator_approval_and_errors_are_returned_per_entry():
    store = FakeExploration()
    calls = []

    def writer(task_id, kind, value, reason):
        calls.append((task_id, kind, value, reason))
        if value == "bad.example.test":
            raise ValueError("scope expansion rejected")
        return {"kind": kind, "value": value, "source": "agent", "approved_by_operator": False}

    provider = ScriptedProvider([
        tool_turn(
            (
                "c1",
                "add_task_scope",
                {
                    "entries": [
                        {"kind": "subdomain", "value": "good.example.test"},
                        {"kind": "root_domain", "value": "bad.example.test"},
                    ],
                    "reason": "explicit user target",
                },
            ),
            ("c2", "set_goals", {"text": "Test the explicit target."}),
        ),
        text_turn("Goal recorded."),
    ])
    run(GoalsDecomposer(provider, store, task_id=4, scope_writer=writer).decompose("Test the explicit target."))

    assert [item[1] for item in calls] == ["subdomain", "root_domain"]
    result_block = next(
        block
        for message in provider.requests[1].messages
        for block in message.content
        if block.type.value == "tool_result"
        and block.tool_use_id == "c1"
    )
    result = json.loads(result_block.content[0].text)
    assert result["added"][0]["approved_by_operator"] is False
    assert result["errors"] == {"1": "scope expansion rejected"}


class CompleteScriptedProvider:
    def __init__(self, completions):
        self.completions = list(completions)
        self.calls = 0
        self.requests = []

    async def stream(self, _request):
        raise AssertionError("stream() must not be used in non-streaming mode")
        yield

    async def complete(self, request):
        self.requests.append(request)
        self.calls += 1
        if not self.completions:
            raise AssertionError("provider received more turns than expected")
        return self.completions.pop(0)


def complete_tool_turn(*calls):
    return ProviderCompletion(
        message=Message(
            role=MessageRole.ASSISTANT,
            content=tuple(
                ContentBlock(
                    type=BlockType.TOOL_USE,
                    id=call_id,
                    name=name,
                    input=value,
                )
                for call_id, name, value in calls
            ),
        ),
        stop_reason="tool_use",
        usage=Usage(input_tokens=6, output_tokens=3),
    )


def complete_text_turn(text):
    return ProviderCompletion(
        message=Message(
            role=MessageRole.ASSISTANT,
            content=(ContentBlock.text_block(text),),
        ),
        stop_reason="end_turn",
        usage=Usage(input_tokens=2, output_tokens=1),
    )


def test_validation_errors_and_non_streaming_mode_are_explicitly_supported():
    with pytest.raises(GoalDecompositionNoProvider):
        run(GoalsDecomposer(None, FakeExploration()).decompose("a goal"))
    with pytest.raises(GoalDecompositionEmptyInput):
        run(GoalsDecomposer(ScriptedProvider([]), FakeExploration()).decompose("  "))

    store = FakeExploration()
    provider = CompleteScriptedProvider([
        complete_tool_turn((
            "c1",
            "set_goals",
            {"goals": [{"text": "Demonstrate broken object ownership"}]},
        )),
        complete_text_turn("The structured result is recorded."),
    ])
    result = run(GoalsDecomposer(provider, store).decompose(
        "Demonstrate broken object ownership.",
        non_streaming=True,
    ))
    assert result.goals == (
        type(result.goals[0])("Demonstrate broken object ownership", ""),
    )
    assert result.attempts == 1
    assert provider.calls == 2
    assert all(request.tools for request in provider.requests)
