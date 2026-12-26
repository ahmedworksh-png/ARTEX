from __future__ import annotations

import asyncio

from artex.agents.events import EventKind
from artex.agents.harness import HarnessOptions
from artex.agents.persistent import PersistentAgentSession
from artex.llm.models import ContentBlock, Message, StreamEvent, StreamEventType, Usage
from artex.tools.contracts import BuiltTool, ToolRegistry, ToolResult, ToolSpec
from artex.transcripts import Store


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

    async def complete(self, _request):
        raise NotImplementedError


def answer(text: str, usage: Usage) -> list[StreamEvent]:
    return [
        StreamEvent(type=StreamEventType.TEXT_DELTA, text=text),
        StreamEvent(type=StreamEventType.MESSAGE_DELTA, stop_reason="end_turn", usage=usage),
        StreamEvent(type=StreamEventType.MESSAGE_STOP),
    ]


def test_persistent_session_checkpoints_messages_and_resumes_parent_chain(tmp_path):
    async def run():
        store = Store(tmp_path)
        provider = ScriptedProvider([answer("first", Usage(input_tokens=11, output_tokens=3))])
        session = PersistentAgentSession.create(provider, ToolRegistry(), store)
        events = [event async for event in session.prompt("hello")]
        assert events[-1].kind is EventKind.RESULT

        records = store.load(store.main_path(session.session_id))
        assert len(records) == 2
        assert records[0].message.text() == "hello"
        assert records[1].message.text() == "first"
        assert records[1].usage == Usage(input_tokens=11, output_tokens=3)
        assert records[1].parent_uuid == records[0].uuid

        next_provider = ScriptedProvider([answer("second", Usage(input_tokens=7, output_tokens=2))])
        resumed = PersistentAgentSession.resume(
            next_provider, ToolRegistry(), store, session.session_id, HarnessOptions()
        )
        assert resumed.session.messages == session.session.messages
        assert resumed.session.usage == session.session.usage
        await collect(resumed.prompt("continue"))
        updated = store.load(store.main_path(session.session_id))
        assert len(updated) == 4
        assert updated[-2].message.text() == "continue"
        assert updated[-1].message.text() == "second"
        assert updated[-1].parent_uuid == updated[-2].uuid
        assert resumed.transcript_error is None

    asyncio.run(run())


def test_persistent_wrapper_does_not_rewrite_existing_records_on_resume(tmp_path):
    async def run():
        store = Store(tmp_path)
        session = PersistentAgentSession.create(
            ScriptedProvider([answer("saved", Usage(input_tokens=3, output_tokens=1))]),
            ToolRegistry(), store
        )
        await collect(session.prompt("save"))
        before = store.load(store.main_path(session.session_id))
        resumed = PersistentAgentSession.resume(
            ScriptedProvider([answer("again", Usage(input_tokens=2, output_tokens=1))]),
            ToolRegistry(), store, session.session_id
        )
        assert resumed._message_cursor == len(before)
        assert resumed.writer.last_uuid == before[-1].uuid
        await collect(resumed.prompt("resume"))
        after = store.load(store.main_path(session.session_id))
        assert len(after) == len(before) + 2
        assert after[len(before)].parent_uuid == before[-1].uuid

    asyncio.run(run())


def test_persistent_session_orders_tool_results_before_extra_messages(tmp_path):
    async def run():
        store = Store(tmp_path)
        extra = Message.user_text("Use this skill instruction.")
        tool = BuiltTool(ToolSpec(
            name="Skill", description="load skill", schema={"type": "object"},
            run=lambda _value, _context: ToolResult(
                content=(ContentBlock.text_block("loaded"),), extra=(extra,)
            ),
            read_only=lambda _value: True,
        ))
        provider = ScriptedProvider([
            [
                StreamEvent(type=StreamEventType.TOOL_USE_START, tool_id="s1", tool_name="Skill"),
                StreamEvent(type=StreamEventType.TOOL_INPUT_DELTA, text="{}"),
                StreamEvent(type=StreamEventType.MESSAGE_DELTA, stop_reason="tool_use"),
                StreamEvent(type=StreamEventType.MESSAGE_STOP),
            ],
            answer("done", Usage(input_tokens=2, output_tokens=1)),
        ])
        session = PersistentAgentSession.create(provider, ToolRegistry([tool]), store)
        await collect(session.prompt("load skill"))
        sent = provider.requests[1].messages
        assert sent[-2].content[0].tool_use_id == "s1"
        assert sent[-1].text() == "Use this skill instruction."
        records = store.load(store.main_path(session.session_id))
        assert records[-3].message.content[0].tool_use_id == "s1"
        assert records[-2].message.text() == "Use this skill instruction."

    asyncio.run(run())


async def collect(stream):
    return [event async for event in stream]
