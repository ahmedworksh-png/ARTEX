"""Transcript-backed wrapper for resumable async agent sessions.

The wrapper composes the core AgentSession rather than duplicating its execution
state machine. It snapshots newly appended conversation messages after each
observable event and persists assistant-turn token usage with the corresponding
assistant message. The transcript is append-only; restoration uses the last UUID
as the parent of the next record.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass, field, replace

from artex.agents.events import AgentEvent
from artex.agents.harness import AgentSession, HarnessOptions
from artex.authorization.permission import ApprovalCallback
from artex.llm.models import (
    BlockType,
    CompletionRequest,
    Message,
    MessageRole,
    ProviderCompletion,
    StreamEvent,
    Usage,
)
from artex.llm.provider import CompletionProvider
from artex.tools.contracts import ToolRegistry
from artex.transcripts import Store as TranscriptStore, Writer as TranscriptWriter


def _contains_tool_result(message: Message) -> bool:
    return any(block.type is BlockType.TOOL_RESULT for block in message.content)


def _canonicalize_user_message_runs(messages: tuple[Message, ...]) -> tuple[Message, ...]:
    """Put structured tool results before privileged extra user messages.

    Norma appends a tool-result message first and tool-provided extra messages
    (such as skill instructions) afterwards. The first Python harness draft
    appended those two categories in the opposite order. Normalize each adjacent
    user-message run at the provider boundary and in the persisted conversation.
    """
    output: list[Message] = []
    index = 0
    while index < len(messages):
        if messages[index].role is not MessageRole.USER:
            output.append(messages[index])
            index += 1
            continue
        end = index
        while end < len(messages) and messages[end].role is MessageRole.USER:
            end += 1
        run = list(messages[index:end])
        output.extend(item for item in run if _contains_tool_result(item))
        output.extend(item for item in run if not _contains_tool_result(item))
        index = end
    return tuple(output)


class _MessageOrderProvider:
    """Provider adapter that normalizes message order before every model call."""

    def __init__(self, inner: CompletionProvider) -> None:
        self._inner = inner

    async def stream(self, request: CompletionRequest) -> AsyncIterator[StreamEvent]:
        normalized = replace(
            request, messages=_canonicalize_user_message_runs(request.messages)
        )
        async for event in self._inner.stream(normalized):
            yield event

    async def complete(self, request: CompletionRequest) -> ProviderCompletion:
        normalized = replace(
            request, messages=_canonicalize_user_message_runs(request.messages)
        )
        return await self._inner.complete(normalized)


@dataclass(slots=True)
class PersistentAgentSession:
    """Persist every conversation message emitted by an AgentSession."""

    session: AgentSession
    store: TranscriptStore
    writer: TranscriptWriter
    _message_cursor: int = 0
    _recorded_usage: Usage = field(default_factory=Usage)

    @classmethod
    def create(
        cls,
        provider: CompletionProvider,
        tools: ToolRegistry,
        store: TranscriptStore,
        options: HarnessOptions | None = None,
        approval: ApprovalCallback | None = None,
    ) -> PersistentAgentSession:
        session = AgentSession(
            provider=_MessageOrderProvider(provider),
            tools=tools,
            options=options or HarnessOptions(),
            approval=approval,
        )
        return cls(
            session=session,
            store=store,
            writer=store.new_writer(session.session_id),
        )

    @classmethod
    def resume(
        cls,
        provider: CompletionProvider,
        tools: ToolRegistry,
        store: TranscriptStore,
        session_id: str,
        options: HarnessOptions | None = None,
        approval: ApprovalCallback | None = None,
    ) -> PersistentAgentSession:
        records = store.load(store.main_path(session_id))
        messages: list[Message] = []
        usage = Usage()
        for record in records:
            if record.type == "message" and record.message is not None:
                messages.append(record.message)
            if record.usage is not None:
                usage.add(record.usage)
        session = AgentSession(
            provider=_MessageOrderProvider(provider),
            tools=tools,
            options=options or HarnessOptions(),
            approval=approval,
            messages=messages,
            usage=usage,
            session_id=session_id,
        )
        writer = (
            store.resume_writer(session_id, records[-1].uuid)
            if records else store.new_writer(session_id)
        )
        return cls(
            session=session,
            store=store,
            writer=writer,
            _message_cursor=len(messages),
            _recorded_usage=Usage(
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cache_read_tokens=usage.cache_read_tokens,
                cache_write_tokens=usage.cache_write_tokens,
            ),
        )

    @property
    def session_id(self) -> str:
        return self.session.session_id

    @property
    def transcript_error(self) -> OSError | None:
        return self.writer.error

    async def prompt(self, text: str) -> AsyncIterator[AgentEvent]:
        """Stream the underlying run while checkpointing each newly appended message."""
        async for event in self.session.prompt(text):
            self._sync_messages()
            yield event
        self._sync_messages()

    def _sync_messages(self) -> None:
        # The harness may have appended extra messages before the tool-result turn.
        # Reorder only the unsaved tail so cursor and parent-link history remain stable.
        saved = tuple(self.session.messages[:self._message_cursor])
        pending = tuple(self.session.messages[self._message_cursor:])
        if pending:
            self.session.messages[:] = [
                *saved, *_canonicalize_user_message_runs(pending)
            ]
        while self._message_cursor < len(self.session.messages):
            message = self.session.messages[self._message_cursor]
            usage_delta: Usage | None = None
            if message.role.value == "assistant":
                current = self.session.usage
                usage_delta = Usage(
                    input_tokens=max(0, current.input_tokens - self._recorded_usage.input_tokens),
                    output_tokens=max(0, current.output_tokens - self._recorded_usage.output_tokens),
                    cache_read_tokens=max(
                        0, current.cache_read_tokens - self._recorded_usage.cache_read_tokens
                    ),
                    cache_write_tokens=max(
                        0, current.cache_write_tokens - self._recorded_usage.cache_write_tokens
                    ),
                )
                self._recorded_usage = Usage(
                    input_tokens=current.input_tokens,
                    output_tokens=current.output_tokens,
                    cache_read_tokens=current.cache_read_tokens,
                    cache_write_tokens=current.cache_write_tokens,
                )
            self.writer.record_message(message, usage_delta)
            self._message_cursor += 1
