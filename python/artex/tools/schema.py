"""The small JSON-Schema subset used by Norma's tool input gate."""

from __future__ import annotations

import json
from typing import Any


class ToolInputError(ValueError):
    """A tool invocation failed its schema validation gate."""


def validate_tool_input(schema: dict[str, Any] | None, raw: bytes | str | Any) -> Any:
    """Validate an object/primitive schema and return parsed JSON-compatible input.

    Unknown object properties are tolerated, matching the Go implementation.
    A None schema disables validation. Empty input is treated as an empty object.
    """
    if schema is None:
        return raw
    if raw is None or raw == b"" or raw == "":
        value: Any = {}
    elif isinstance(raw, (bytes, str)):
        try:
            value = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ToolInputError(f"input is not valid JSON: {exc}") from exc
    else:
        value = raw
    _validate_value(schema, value, "")
    return value


def _validate_value(schema: dict[str, Any], value: Any, path: str) -> None:
    expected = schema.get("type", "")
    if expected in ("object", ""):
        if not isinstance(value, dict):
            if expected == "":
                return
            raise ToolInputError(f"{_at(path)}: expected object")
        for required in _as_strings(schema.get("required")):
            if required not in value:
                raise ToolInputError(f"{_at(path)}: missing required property {required!r}")
        props = schema.get("properties", {})
        if not isinstance(props, dict):
            props = {}
        for key, item in value.items():
            child_schema = props.get(key)
            if isinstance(child_schema, dict):
                _validate_value(child_schema, item, _join(path, key))
        return

    if expected == "string":
        if not isinstance(value, str):
            raise ToolInputError(f"{_at(path)}: expected string")
    elif expected == "integer":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
            raise ToolInputError(f"{_at(path)}: expected integer")
    elif expected == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ToolInputError(f"{_at(path)}: expected number")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise ToolInputError(f"{_at(path)}: expected boolean")
    elif expected == "array":
        if not isinstance(value, list):
            raise ToolInputError(f"{_at(path)}: expected array")
        items = schema.get("items")
        if isinstance(items, dict):
            for index, item in enumerate(value):
                _validate_value(items, item, f"{path}[{index}]")


def _as_strings(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))


def _join(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _at(path: str) -> str:
    return path or "input"
