"""Provider-neutral message and streaming types ported from Norma's Go contracts."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class MessageRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"


class BlockType(StrEnum):
    TEXT = "text"
    THINKING = "thinking"
    TOOL_USE = "tool_use"
    TOOL_RESULT = "tool_result"
    REDACTED_THINKING = "redacted_thinking"


@dataclass(frozen=True, slots=True)
class ContentBlock:
    type: BlockType
    text: str = ""
    thinking: str = ""
    signature: str = ""
    data: str = ""
    id: str = ""
    name: str = ""
    input: Any = None
    thought_signature: str = ""
    tool_use_id: str = ""
    content: tuple[ContentBlock, ...] = ()
    is_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize like the Go union, including the mandatory thinking field."""
        result: dict[str, Any] = {"type": self.type.value}
        if self.type is BlockType.THINKING:
            result["thinking"] = self.thinking
            if self.signature:
                result["signature"] = self.signature
            return result
        for key, value in (
            ("text", self.text), ("data", self.data), ("id", self.id),
            ("name", self.name), ("thought_signature", self.thought_signature),
            ("tool_use_id", self.tool_use_id),
        ):
            if value:
                result[key] = value
        if self.input is not None:
            result["input"] = self.input
        if self.content:
            result["content"] = [block.to_dict() for block in self.content]
        if self.is_error:
            result["is_error"] = True
        return result

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> ContentBlock:
        return cls(
            type=BlockType(value["type"]),
            text=value.get("text", ""),
            thinking=value.get("thinking", ""),
            signature=value.get("signature", ""),
            data=value.get("data", ""),
            id=value.get("id", ""),
            name=value.get("name", ""),
            input=value.get("input"),
            thought_signature=value.get("thought_signature", ""),
            tool_use_id=value.get("tool_use_id", ""),
            content=tuple(cls.from_dict(item) for item in value.get("content", [])),
            is_error=bool(value.get("is_error", False)),
        )

    @classmethod
    def text_block(cls, text: str) -> ContentBlock:
        return cls(type=BlockType.TEXT, text=text)

    @classmethod
    def tool_result_text(
        cls, tool_use_id: str, text: str, is_error: bool = False
    ) -> ContentBlock:
        return cls(
            type=BlockType.TOOL_RESULT,
            tool_use_id=tool_use_id,
            content=(cls.text_block(text),),
            is_error=is_error,
        )


@dataclass(frozen=True, slots=True)
class Message:
    role: MessageRole
    content: tuple[ContentBlock, ...]

    @classmethod
    def user_text(cls, text: str) -> Message:
        return cls(role=MessageRole.USER, content=(ContentBlock.text_block(text),))

    def tool_uses(self) -> tuple[ContentBlock, ...]:
        return tuple(block for block in self.content if block.type is BlockType.TOOL_USE)

    def text(self) -> str:
        return "".join(
            block.text for block in self.content if block.type is BlockType.TEXT
        )

    def to_dict(self) -> dict[str, Any]:
        return {"role": self.role.value, "content": [item.to_dict() for item in self.content]}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Message:
        return cls(
            role=MessageRole(value["role"]),
            content=tuple(ContentBlock.from_dict(item) for item in value.get("content", [])),
        )


@dataclass(slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def add(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens

    def merge_echo(self, other: Usage) -> None:
        """Merge provider events that echo prompt usage while output accumulates."""
        self.output_tokens += other.output_tokens
        self.input_tokens = max(self.input_tokens, other.input_tokens)
        self.cache_read_tokens = max(self.cache_read_tokens, other.cache_read_tokens)
        self.cache_write_tokens = max(self.cache_write_tokens, other.cache_write_tokens)

    def to_dict(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
        }


@dataclass(frozen=True, slots=True)
class ToolSchema:
    name: str
    description: str
    input_schema: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


@dataclass(frozen=True, slots=True)
class CompletionRequest:
    system: tuple[str, ...]
    messages: tuple[Message, ...]
    tools: tuple[ToolSchema, ...] = ()
    max_tokens: int = 0
    temperature: float | None = None
    stop: tuple[str, ...] = ()
    prompt_cache_key: str = ""
    dynamic_boundary: int = 0
    thinking: str = ""
    no_auto_cache: bool = False


@dataclass(frozen=True, slots=True)
class ProviderCompletion:
    message: Message
    stop_reason: str
    usage: Usage = field(default_factory=Usage)


class StreamEventType(StrEnum):
    MESSAGE_START = "message_start"
    TEXT_DELTA = "text_delta"
    THINKING_DELTA = "thinking_delta"
    THINKING_SIGNATURE = "thinking_signature"
    TOOL_USE_START = "tool_use_start"
    TOOL_INPUT_DELTA = "tool_input_delta"
    TOOL_USE_SIGNATURE = "tool_use_signature"
    MESSAGE_DELTA = "message_delta"
    MESSAGE_STOP = "message_stop"
    REDACTED_THINKING = "redacted_thinking"


@dataclass(frozen=True, slots=True)
class StreamEvent:
    type: StreamEventType
    text: str = ""
    tool_id: str = ""
    tool_name: str = ""
    stop_reason: str = ""
    tool_index: int = 0
    usage: Usage = field(default_factory=Usage)
