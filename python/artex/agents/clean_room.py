"""Clean-room agent isolation helpers."""
from __future__ import annotations


import inspect
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from artex.tools.contracts import Tool, ToolRegistry, ToolResult

CLEAN_ROOM_TOOLS = frozenset({
    "get_finding_retest_context", "record_finding_retest_result",
    "Bash", "WebFetch", "RawHTTP", "RaceHTTP", "dnslog", "Sleep",
    "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "Skill",
})
CLEAN_ROOM_SCRIPTING_BROWSER_FRAGMENTS = ("evaluate", "run_code", "init_script")
CLEAN_ROOM_NAV_TOOLS = frozenset({"browser_navigate", "browser_navigate_back", "browser_tabs"})
CLEAN_ROOM_CONSOLE_TOOL = "browser_console_messages"
CLEAN_ROOM_HEAD_BYTES = 8 * 1024
CLEAN_ROOM_BODY_BYTES = 16 * 1024

ReplayProbe = Callable[[str, str, str, datetime], bool | Awaitable[bool]]


@dataclass(frozen=True, slots=True)
class CleanRoomJudgement:
    confirmed: bool
    detail: str
    replayed: bool = False
    browser_marker_seen: bool | None = None
    unchecked: tuple[str, ...] = ()


def new_clean_room_marker() -> str:
    return "cr" + secrets.token_hex(10)


def finding_runs_in_browser(vuln_class: str, summary: str) -> bool:
    claim = f" {vuln_class or ''} {summary or ''} ".lower()
    claim = re.sub(r"[\W_]+", " ", claim, flags=re.UNICODE)
    return bool(
        re.search(r"\b(?:xss|cross site scripting)\b", claim)
        or re.search(r"\bcwe\s*0*79\b", claim)
    )


def clean_room_browser_page_url(output: str) -> str | None:
    in_fence = False
    in_page = False
    normalized = (output or "").replace("\r\n", "\n").replace("\r", "\n")
    for line in normalized.split("\n"):
        trimmed = line.strip()
        if trimmed.startswith(chr(96) * 3):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if line.startswith("### "):
            title = line[4:].strip()
            if title in {"Page", "Page state"}:
                in_page = True
                continue
            if in_page or title == "Snapshot" or title.startswith("Snapshot "):
                return None
            continue
        if in_page:
            prefix = "- Page URL:"
            if trimmed.startswith(prefix):
                value = trimmed[len(prefix):].strip()
                return value or None
            return None
    return None


def _host(raw_url: str) -> str:
    try:
        parsed = urlsplit(raw_url.strip())
        if parsed.scheme.lower() not in {"http", "https"}:
            return ""
        return (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def clean_room_runs_script(name: str) -> bool:
    lowered = (name or "").lower()
    return any(fragment in lowered for fragment in CLEAN_ROOM_SCRIPTING_BROWSER_FRAGMENTS)


