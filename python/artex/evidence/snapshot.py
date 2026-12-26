"""Go-compatible identity hashing for ARTEX traffic evidence snapshots."""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import fields, is_dataclass, replace
from typing import Any

_ZERO_TIME = "0001-01-01T00:00:00Z"


def utf8_clean(value: str) -> str:
    """Mirror Go strings.ToValidUTF8 after dropping NUL bytes."""
    if not isinstance(value, str):
        raise TypeError("snapshot text values must be strings")
    value = value.replace("\x00", "")
    out: list[str] = []
    index = 0
    while index < len(value):
        code = ord(value[index])
        if 0xD800 <= code <= 0xDBFF and index + 1 < len(value):
            low = ord(value[index + 1])
            if 0xDC00 <= low <= 0xDFFF:
                out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                index += 2
                continue
        if 0xD800 <= code <= 0xDFFF:
            while index + 1 < len(value) and 0xD800 <= ord(value[index + 1]) <= 0xDFFF:
                index += 1
            out.append("\ufffd")
        else:
            out.append(value[index])
        index += 1
    return "".join(out)


def _get(snapshot: Any, name: str, default: Any = None) -> Any:
    if isinstance(snapshot, Mapping):
        return snapshot.get(name, default)
    return getattr(snapshot, name, default)


def normalize_snapshot(snapshot: Any) -> Any:
    """Return a normalized copy of a snapshot without changing its identity fields."""
    values = {
        "source_traffic_id": utf8_clean(str(_get(snapshot, "source_traffic_id", ""))),
        "url": utf8_clean(str(_get(snapshot, "url", ""))),
        "method": utf8_clean(str(_get(snapshot, "method", ""))),
        "content_type": utf8_clean(str(_get(snapshot, "content_type", ""))),
        "req_head": utf8_clean(str(_get(snapshot, "req_head", ""))),
        "resp_head": utf8_clean(str(_get(snapshot, "resp_head", ""))),
    }
    if is_dataclass(snapshot):
        return replace(
            snapshot,
            source_traffic_id=values["source_traffic_id"],
            url=values["url"],
            method=values["method"],
            content_type=values["content_type"],
            req_head=values["req_head"],
            resp_head=values["resp_head"],
        )
    if isinstance(snapshot, Mapping):
        return {**snapshot, **values}
    result = dict(vars(snapshot))
    result.update(values)
    return type("NormalizedTrafficSnapshot", (), result)()


def _go_json_string(value: str) -> str:
    rendered = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return (
        rendered.replace("&", r"\u0026")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("\u2028", r"\u2028")
        .replace("\u2029", r"\u2029")
    )


def _go_json_snapshot(snapshot: Any) -> bytes:
    """Marshal the exact Go struct field order and omitempty rules used for IDs."""
    normalized = normalize_snapshot(snapshot)
    values: list[tuple[str, Any]] = [
        ("id", ""),
        ("source_traffic_id", _get(normalized, "source_traffic_id", "")),
        ("captured_at", int(_get(normalized, "captured_at", 0) or 0)),
        ("url", _get(normalized, "url", "")),
        ("method", _get(normalized, "method", "")),
        ("status", int(_get(normalized, "status", 0) or 0)),
        ("content_type", _get(normalized, "content_type", "")),
    ]
    request_head = _get(normalized, "req_head", "")
    response_head = _get(normalized, "resp_head", "")
    if request_head:
        values.append(("req_head", request_head))
    if response_head:
        values.append(("resp_head", response_head))
    values.extend(
        (
            ("req_hash", _get(normalized, "req_hash", "")),
            ("resp_hash", _get(normalized, "resp_hash", "")),
            ("req_len", int(_get(normalized, "req_len", 0) or 0)),
            ("resp_len", int(_get(normalized, "resp_len", 0) or 0)),
            ("created_at", _ZERO_TIME),
        )
    )
    # Rewritten and RewriteRuleIDs intentionally do not participate in IDs.
    fields_json: list[str] = []
    for key, value in values:
        if isinstance(value, str):
            encoded = _go_json_string(value)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            encoded = str(value)
        else:
            raise TypeError(f"unsupported snapshot field {key}: {type(value).__name__}")
        fields_json.append(_go_json_string(key) + ":" + encoded)
    return ("{" + ",".join(fields_json) + "}").encode("utf-8")


def traffic_snapshot_id(snapshot: Any) -> str:
    """Return SHA-256 of Go's json.Marshal of the normalized identity projection."""
    return hashlib.sha256(_go_json_snapshot(snapshot)).hexdigest()


def verify_snapshot_id(snapshot: Any) -> None:
    """Raise ValueError if an imported snapshot ID does not match its metadata."""
    claimed = str(_get(snapshot, "id", "") or "")
    actual = traffic_snapshot_id(snapshot)
    if claimed != actual:
        raise ValueError("evidence snapshot metadata hash mismatch")


__all__ = [
    "normalize_snapshot",
    "traffic_snapshot_id",
    "utf8_clean",
    "verify_snapshot_id",
]
