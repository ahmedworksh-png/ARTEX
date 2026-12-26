"""Typed Python tool contracts with fail-closed defaults."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from artex.authorization.permission import (
    PermissionContext, PermissionDecision,
)
from artex.llm.models import ContentBlock, Message, ToolSchema


@dataclass(frozen=True, slots=True)
class ProgressInfo:
    message: str


@dataclass(slots=True)
class ToolContext:
    working_dir: str = ""
    agent_id: str = ""
    tool_use_id: str = ""
    max_output_chars: int = 0
    output_dir: str = ""
    emit: Callable[[ProgressInfo], None] | None = None
    env: tuple[str, ...] = ()

    def progress(self, message: str) -> None:
        if self.emit is not None:
            self.emit(ProgressInfo(message))


@dataclass(frozen=True, slots=True)
class ToolResult:
    content: tuple[ContentBlock, ...]
    is_error: bool = False
    extra: tuple[Message, ...] = ()

    @classmethod
    def text(cls, value: str) -> ToolResult:
        return cls(content=(ContentBlock.text_block(value),))

    @classmethod
    def error(cls, value: str) -> ToolResult:
        return cls(content=(ContentBlock.text_block(value),), is_error=True)

    def flatten(self) -> str:
        return "".join(item.text for item in self.content if item.type.value == "text")


class Tool(Protocol):
    def name(self) -> str: ...
    def description(self) -> str: ...
    def prompt(self) -> str: ...
    def input_schema(self) -> dict[str, Any]: ...
    def is_read_only(self, input_value: Any) -> bool: ...
    def is_concurrency_safe(self, input_value: Any) -> bool: ...
    def check_permissions(
        self, input_value: Any, context: PermissionContext
    ) -> PermissionDecision | Awaitable[PermissionDecision]: ...
    async def call(self, input_value: Any, context: ToolContext) -> ToolResult: ...


PermissionCheck = Callable[[Any, PermissionContext], PermissionDecision]
RunTool = Callable[[Any, ToolContext], ToolResult | Awaitable[ToolResult]]
InputPredicate = Callable[[Any], bool]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    description: str
    schema: dict[str, Any]
    run: RunTool | None
    prompt: str = ""
    read_only: InputPredicate | None = None
    concurrency_safe: InputPredicate | None = None
    permissions: PermissionCheck | None = None
    raw_input: bool = False


class BuiltTool:
    """Tool adapter that preserves Norma's fail-closed behavioral defaults."""

    def __init__(self, spec: ToolSpec) -> None:
        self.spec = spec

    def name(self) -> str:
        return self.spec.name

    def description(self) -> str:
        return self.spec.description

    def prompt(self) -> str:
        return self.spec.prompt

    def input_schema(self) -> dict[str, Any]:
        return self.spec.schema

    def accepts_raw_input(self) -> bool:
        return self.spec.raw_input

    def is_read_only(self, input_value: Any) -> bool:
        return bool(self.spec.read_only(input_value)) if self.spec.read_only else False

    def is_concurrency_safe(self, input_value: Any) -> bool:
        return (
            bool(self.spec.concurrency_safe(input_value))
            if self.spec.concurrency_safe else False
        )

    def check_permissions(
        self, input_value: Any, context: PermissionContext
    ) -> PermissionDecision:
        if self.spec.permissions is None:
            return PermissionDecision.ask_user(f"approve {self.spec.name}?")
        return self.spec.permissions(input_value, context)

    async def call(self, input_value: Any, context: ToolContext) -> ToolResult:
        if self.spec.run is None:
            raise RuntimeError(f"tool {self.spec.name!r} has no implementation")
        result = self.spec.run(input_value, context)
        if inspect.isawaitable(result):
            result = await result
        return result


class ToolRegistry:
    """Ordered registry; re-registering a name replaces its implementation in place."""

    def __init__(self, tools: tuple[Tool, ...] | list[Tool] = ()) -> None:
        self._order: list[str] = []
        self._by_name: dict[str, Tool] = {}
        for item in tools:
            self.add(item)

    def add(self, item: Tool) -> None:
        name = item.name()
        if not name.strip():
            raise ValueError("tool name cannot be empty")
        if name not in self._by_name:
            self._order.append(name)
        self._by_name[name] = item

    def get(self, name: str) -> Tool | None:
        return self._by_name.get(name)

    def list(self) -> tuple[Tool, ...]:
        return tuple(self._by_name[name] for name in self._order)

    def schemas(self) -> tuple[ToolSchema, ...]:
        result = []
        for item in self.list():
            description = item.description()
            if item.prompt():
                description += "\n\n" + item.prompt()
            result.append(ToolSchema(
                name=item.name(),
                description=description,
                input_schema=item.input_schema(),
            ))
        return tuple(result)
