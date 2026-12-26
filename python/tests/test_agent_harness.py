import asyncio

from artex.agents.events import EventKind, TerminalReason
from artex.agents.harness import AgentSession, HarnessOptions
from artex.authorization.permission import PermissionMode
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
from artex.tools.contracts import BuiltTool, ToolRegistry, ToolResult, ToolSpec


class ScriptedProvider:
    def __init__(self, turns):
        self.turns = turns
        self.calls = 0
        self.requests = []

    async def stream(self, request):
        self.requests.append(request)
        events = self.turns[self.calls]
        self.calls += 1
        for event in events:
            yield event

    async def complete(self, request):
        raise NotImplementedError


def text_turn(text, usage=None):
    return [
        StreamEvent(type=StreamEventType.TEXT_DELTA, text=text),
        StreamEvent(type=StreamEventType.MESSAGE_DELTA, stop_reason="end_turn", usage=usage or Usage()),
        StreamEvent(type=StreamEventType.MESSAGE_STOP),
    ]


def tool_turn(*calls):
    events = []
    for index, (call_id, name, raw_input) in enumerate(calls):
        events.extend([
            StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id=call_id, tool_name=name, tool_index=index),
            StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text=raw_input),
        ])
    events.extend([
        StreamEvent(type=StreamEventType.MESSAGE_DELTA, stop_reason="tool_use",
                    usage=Usage(input_tokens=10, output_tokens=4)),
        StreamEvent(type=StreamEventType.MESSAGE_STOP),
    ])
    return events


def test_text_completion_emits_text_usage_and_terminal():
    async def run():
        provider = ScriptedProvider([text_turn("hello", Usage(input_tokens=5, output_tokens=2))])
        events = [event async for event in AgentSession(provider, ToolRegistry()).prompt("hello")]
        assert [event.text for event in events if event.kind is EventKind.TEXT] == ["hello"]
        assert events[-1].terminal.reason is TerminalReason.COMPLETED
        assert events[-1].terminal.usage == Usage(input_tokens=5, output_tokens=2)
    asyncio.run(run())


def test_read_only_tool_executes_and_result_is_threaded_back():
    async def run():
        seen = []

        def read(value, _context):
            seen.append(value)
            return ToolResult.text("contents")

        tool = BuiltTool(ToolSpec(
            name="Read", description="read a file",
            schema={"type": "object", "required": ["path"],
                    "properties": {"path": {"type": "string"}}},
            run=read, read_only=lambda _value: True, concurrency_safe=lambda _value: True,
        ))
        provider = ScriptedProvider([
            tool_turn(("c1", "Read", '{"path":"README.md"}')),
            text_turn("done"),
        ])
        events = [event async for event in AgentSession(provider, ToolRegistry([tool])).prompt("read")]
        assert seen == [{"path": "README.md"}]
        result_msg = provider.requests[1].messages[-1]
        assert result_msg.content[0].tool_use_id == "c1"
        assert result_msg.content[0].content[0].text == "contents"
        assert any(event.kind is EventKind.TOOL_RESULT for event in events)
    asyncio.run(run())


def test_deny_rule_beats_bypass_and_prevents_tool_execution():
    async def run():
        called = False

        def mutate(_value, _context):
            nonlocal called
            called = True
            return ToolResult.text("should not run")

        tool = BuiltTool(ToolSpec(
            name="Bash", description="shell", schema={"type": "object"}, run=mutate,
        ))
        provider = ScriptedProvider([
            tool_turn(("c1", "Bash", '{"cmd":"id"}')),
            text_turn("blocked"),
        ])
        options = HarnessOptions(permission_mode=PermissionMode.BYPASS, disallowed_tools=("Bash",))
        events = [event async for event in AgentSession(
            provider, ToolRegistry([tool]), options
        ).prompt("run")]
        result = next(event.tool_result for event in events if event.kind is EventKind.TOOL_RESULT)
        assert not called and result.is_error
        assert "disallowed by policy" in result.content[0].text
    asyncio.run(run())


def test_invalid_schema_is_rejected_before_tool_call():
    async def run():
        called = False

        def write(_value, _context):
            nonlocal called
            called = True
            return ToolResult.text("written")

        tool = BuiltTool(ToolSpec(
            name="Write", description="write", run=write,
            schema={"type": "object", "required": ["path"],
                    "properties": {"path": {"type": "string"}}},
        ))
        provider = ScriptedProvider([
            tool_turn(("c1", "Write", '{"other":true}')),
            text_turn("bad args handled"),
        ])
        events = [event async for event in AgentSession(provider, ToolRegistry([tool])).prompt("write")]
        result = next(event.tool_result for event in events if event.kind is EventKind.TOOL_RESULT)
        assert not called and "missing required property" in result.content[0].text
    asyncio.run(run())


def test_concurrency_safe_tools_are_run_in_parallel():
    async def run():
        active = high_water = 0
        lock = asyncio.Lock()

        async def read(_value, _context):
            nonlocal active, high_water
            async with lock:
                active += 1
                high_water = max(high_water, active)
            await asyncio.sleep(0.02)
            async with lock:
                active -= 1
            return ToolResult.text("ok")

        tool = BuiltTool(ToolSpec(
            name="SafeRead", description="safe", schema={"type": "object"}, run=read,
            read_only=lambda _value: True, concurrency_safe=lambda _value: True,
        ))
        provider = ScriptedProvider([
            tool_turn(("a", "SafeRead", "{}"), ("b", "SafeRead", "{}")),
            text_turn("complete"),
        ])
        await collect(AgentSession(
            provider, ToolRegistry([tool]), HarnessOptions(max_concurrency=2)
        ).prompt("read"))
        assert high_water == 2
    asyncio.run(run())


def test_untrusted_tool_result_is_bounded_and_framed():
    async def run():
        def read(_value, _context):
            return ToolResult.text("X" * 100)

        tool = BuiltTool(ToolSpec(
            name="Read", description="read", schema={"type": "object"}, run=read,
            read_only=lambda _value: True,
        ))
        provider = ScriptedProvider([
            tool_turn(("a", "Read", "{}")),
            text_turn("handled"),
        ])
        options = HarnessOptions(max_tool_output_chars=40, untrusted_output_boundary=True)
        await collect(AgentSession(provider, ToolRegistry([tool]), options).prompt("read"))
        output = provider.requests[1].messages[-1].content[0].content[0].text
        assert output.startswith("<<<UNTRUSTED_OUTPUT ")
        assert "Output truncated to" in output
        assert "<<<END_UNTRUSTED_OUTPUT " in output
        assert any("[untrusted-output-boundary]" in segment for segment in provider.requests[1].system)
    asyncio.run(run())


def test_max_duration_interrupts_a_stalled_provider():
    class StallingProvider(ScriptedProvider):
        async def stream(self, request):
            await asyncio.sleep(0.2)
            yield StreamEvent(type=StreamEventType.TEXT_DELTA, text="late")

    async def run():
        events = await collect(AgentSession(
            StallingProvider([]), ToolRegistry(), HarnessOptions(max_duration_seconds=0.02)
        ).prompt("wait"))
        assert events[-1].terminal.reason is TerminalReason.TIMEOUT
    asyncio.run(run())


async def collect(stream):
    return [event async for event in stream]


def test_non_streaming_provider_completion_runs_the_same_tool_loop_and_usage():
    class CompleteProvider:
        def __init__(self):
            self.calls = 0
            self.requests = []

        async def stream(self, _request):
            raise AssertionError("stream() must not be called in non-streaming mode")
            yield

        async def complete(self, request):
            self.requests.append(request)
            self.calls += 1
            if self.calls == 1:
                return ProviderCompletion(
                    message=Message(
                        role=MessageRole.ASSISTANT,
                        content=(
                            ContentBlock.text_block("Preparing the write."),
                            ContentBlock(
                                type=BlockType.TOOL_USE,
                                id="complete-1",
                                name="Write",
                                input={"path": "out.txt"},
                            ),
                        ),
                    ),
                    stop_reason="tool_use",
                    usage=Usage(input_tokens=7, output_tokens=3),
                )
            return ProviderCompletion(
                message=Message(
                    role=MessageRole.ASSISTANT,
                    content=(ContentBlock.text_block("Write completed."),),
                ),
                stop_reason="end_turn",
                usage=Usage(input_tokens=2, output_tokens=2),
            )

    async def run():
        seen = []

        def write(value, _context):
            seen.append(value)
            return ToolResult.text("saved")

        tool = BuiltTool(ToolSpec(
            name="Write",
            description="write a file",
            schema={
                "type": "object",
                "required": ["path"],
                "properties": {"path": {"type": "string"}},
            },
            run=write,
            read_only=lambda _value: False,
            concurrency_safe=lambda _value: False,
        ))
        provider = CompleteProvider()
        events = await collect(
            AgentSession(
                provider,
                ToolRegistry([tool]),
                HarnessOptions(non_streaming=True, permission_mode=PermissionMode.BYPASS),
            ).prompt("write a file")
        )

        assert seen == [{"path": "out.txt"}]
        assert provider.calls == 2
        assert provider.requests[1].messages[-1].content[0].tool_use_id == "complete-1"
        assert provider.requests[1].messages[-1].content[0].content[0].text == "saved"
        assert [event.text for event in events if event.kind is EventKind.TEXT] == [
            "Preparing the write.",
            "Write completed.",
        ]
        assert any(event.kind is EventKind.TOOL_USE for event in events)
        assert any(event.kind is EventKind.TOOL_RESULT for event in events)
        assert events[-1].terminal.reason is TerminalReason.COMPLETED
        assert events[-1].terminal.usage == Usage(input_tokens=9, output_tokens=5)

    asyncio.run(run())


def test_non_streaming_provider_respects_max_duration():
    class StallingCompleteProvider:
        async def stream(self, _request):
            raise AssertionError("stream() must not be called")
            yield

        async def complete(self, _request):
            await asyncio.sleep(0.2)
            return ProviderCompletion(
                message=Message.user_text("late"),
                stop_reason="end_turn",
            )

    async def run():
        events = await collect(
            AgentSession(
                StallingCompleteProvider(),
                ToolRegistry(),
                HarnessOptions(non_streaming=True, max_duration_seconds=0.02),
            ).prompt("wait")
        )
        assert events[-1].terminal.reason is TerminalReason.TIMEOUT

    asyncio.run(run())
