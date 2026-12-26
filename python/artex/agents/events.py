"""Typed public events emitted by the asynchronous agent harness."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from artex.llm.models import ContentBlock, Message, Usage


class EventKind(StrEnum):
    TEXT = "text"
    THINKING = "thinking"
    TOOL_USE = "tool_use"
    TOOL_RESULT = "tool_result"
    PROGRESS = "progress"
    USAGE = "usage"
    RESULT = "result"


class TerminalReason(StrEnum):
    COMPLETED = "completed"
    BLOCKING_LIMIT = "blocking_limit"
    IMAGE_ERROR = "image_error"
    MODEL_ERROR = "model_error"
    ABORTED_STREAMING = "aborted_streaming"
    ABORTED_TOOLS = "aborted_tools"
    PROMPT_TOO_LONG = "prompt_too_long"
    STOP_HOOK_PREVENTED = "stop_hook_prevented"
    HOOK_STOPPED = "hook_stopped"
    MAX_TURNS = "max_turns"
    TIMEOUT = "timeout"


@dataclass(frozen=True, slots=True)
class Terminal:
    reason: TerminalReason
    usage: Usage = field(default_factory=Usage)
    turns: int = 0
    messages: tuple[Message, ...] = ()
    text: str = ""
    error: BaseException | None = None


@dataclass(frozen=True, slots=True)
class AgentEvent:
    kind: EventKind
    text: str = ""
    tool_use: ContentBlock | None = None
    tool_result: ContentBlock | None = None
    terminal: Terminal | None = None
    usage: Usage | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
