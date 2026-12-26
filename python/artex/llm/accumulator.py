"""Reassemble normalized provider stream events into one assistant message."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from artex.llm.models import (
    BlockType, ContentBlock, Message, MessageRole, StreamEvent,
    StreamEventType, Usage,
)


@dataclass(slots=True)
class StreamAccumulator:
    """Faithful Python counterpart of Norma's normalized stream accumulator."""

    _blocks: list[ContentBlock] = field(default_factory=list)
    _tool_inputs: list[list[str]] = field(default_factory=list)
    _tool_signatures: list[str] = field(default_factory=list)
    _tool_positions: dict[int, int] = field(default_factory=dict)
    _text: list[str] | None = None
    _thinking: list[str] | None = None
    _thinking_signature: str = ""
    stop_reason: str = ""
    usage: Usage = field(default_factory=Usage)

    def add(self, event: StreamEvent) -> None:
        kind = event.type
        if kind is StreamEventType.MESSAGE_START:
            self.usage.add(event.usage)
        elif kind is StreamEventType.TEXT_DELTA:
            if self._text is None:
                self._flush_thinking()
                self._text = []
            self._text.append(event.text)
        elif kind is StreamEventType.THINKING_DELTA:
            if self._thinking is None:
                self._flush_text()
                self._thinking = []
            self._thinking.append(event.text)
        elif kind is StreamEventType.THINKING_SIGNATURE:
            if self._thinking is None:
                self._flush_text()
                self._thinking = []
            self._thinking_signature = event.text
        elif kind is StreamEventType.REDACTED_THINKING:
            self._flush_text()
            self._flush_thinking()
            self._blocks.append(ContentBlock(type=BlockType.REDACTED_THINKING, data=event.text))
        elif kind is StreamEventType.TOOL_USE_START:
            self._flush_text()
            self._flush_thinking()
            self._blocks.append(
                ContentBlock(type=BlockType.TOOL_USE, id=event.tool_id, name=event.tool_name)
            )
            self._tool_inputs.append([])
            self._tool_signatures.append("")
            self._tool_positions[event.tool_index] = len(self._tool_signatures) - 1
        elif kind is StreamEventType.TOOL_INPUT_DELTA:
            if self._tool_inputs:
                self._tool_inputs[-1].append(event.text)
        elif kind is StreamEventType.TOOL_USE_SIGNATURE:
            position = self._tool_positions.get(event.tool_index)
            if position is None and self._tool_signatures:
                position = len(self._tool_signatures) - 1
            if position is not None:
                self._tool_signatures[position] = event.text
        elif kind is StreamEventType.MESSAGE_DELTA:
            if event.stop_reason:
                self.stop_reason = event.stop_reason
            self.usage.merge_echo(event.usage)
        elif kind is StreamEventType.MESSAGE_STOP:
            self._flush_text()
            self._flush_thinking()

    def message(self) -> Message:
        self._flush_text()
        self._flush_thinking()
        output: list[ContentBlock] = []
        tool_position = 0
        for block in self._blocks:
            if block.type is not BlockType.TOOL_USE:
                output.append(block)
                continue
            raw = "".join(self._tool_inputs[tool_position]).strip()
            try:
                parsed = json.loads(raw) if raw else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                parsed = {}
            output.append(
                ContentBlock(
                    type=block.type,
                    id=block.id,
                    name=block.name,
                    input=parsed,
                    thought_signature=self._tool_signatures[tool_position],
                )
            )
            tool_position += 1
        return Message(role=MessageRole.ASSISTANT, content=tuple(output))

    def _flush_text(self) -> None:
        if self._text is not None:
            value = "".join(self._text)
            if value:
                self._blocks.append(ContentBlock.text_block(value))
            self._text = None

    def _flush_thinking(self) -> None:
        if self._thinking is not None:
            value = "".join(self._thinking)
            if value or self._thinking_signature:
                self._blocks.append(
                    ContentBlock(
                        type=BlockType.THINKING,
                        thinking=value,
                        signature=self._thinking_signature,
                    )
                )
            self._thinking = None
            self._thinking_signature = ""
