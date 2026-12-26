"""Clean-room agent isolation helpers."""
from __future__ import annotations


import inspect
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable
from threading import RLock
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from artex.authorization.permission import PermissionDecision
from artex.tools.contracts import BuiltTool, Tool, ToolRegistry, ToolResult, ToolSpec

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



class _BrowserTool:
    """Transparent browser adapter that records page/marker observations."""

    def __init__(self, inner: Tool, room: CleanRoomRun, suffix: str) -> None:
        self._inner = inner
        self._room = room
        self._suffix = suffix

    def name(self) -> str:
        return self._inner.name()

    def description(self) -> str:
        return self._inner.description()

    def prompt(self) -> str:
        return self._inner.prompt()

    def input_schema(self) -> dict[str, Any]:
        return self._inner.input_schema()

    def accepts_raw_input(self) -> bool:
        method = getattr(self._inner, "accepts_raw_input", None)
        return bool(method()) if callable(method) else False

    def is_read_only(self, value: Any) -> bool:
        return self._inner.is_read_only(value)

    def is_concurrency_safe(self, value: Any) -> bool:
        return self._inner.is_concurrency_safe(value)

    def check_permissions(self, value: Any, context: Any) -> Any:
        return self._inner.check_permissions(value, context)

    async def call(self, value: Any, context: Any) -> ToolResult:
        self._room.opening(self._suffix, value)
        result = await self._inner.call(value, context)
        if not result.is_error:
            self._room.observe(self._suffix, result.flatten())
        return result


@dataclass(slots=True)
class CleanRoomRun:
    """In-memory server state scoped to one clean-room retest session."""

    proof_exchanges: tuple[Any, ...]
    hosts: frozenset[str]
    in_browser: bool = False
    meta_error: str = ""
    marker: str = field(default_factory=new_clean_room_marker)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    browser_available: bool = False
    on_target: bool = False
    seen: bool = False
    _lock: Any = field(default_factory=RLock, repr=False, compare=False)

    @classmethod
    def from_bindings(
        cls,
        bindings: Iterable[Any],
        *,
        vuln_class: str = "",
        summary: str = "",
        max_exchanges: int = 3,
        meta_error: str = "",
        now: datetime | None = None,
    ) -> CleanRoomRun:
        if isinstance(max_exchanges, bool) or not isinstance(max_exchanges, int) or max_exchanges < 1:
            raise ValueError("max_exchanges must be a positive integer")
        hosts: set[str] = set()
        proofs = []
        for binding in bindings:
            snapshot = binding.snapshot
            hostname = _host(str(snapshot.url or ""))
            if hostname:
                hosts.add(hostname)
            if getattr(binding, "role", "") in {"proof", "verification"} and len(proofs) < max_exchanges:
                proofs.append(binding)
        return cls(
            proof_exchanges=tuple(proofs),
            hosts=frozenset(hosts),
            in_browser=finding_runs_in_browser(vuln_class, summary),
            meta_error=meta_error,
            started_at=now or datetime.now(timezone.utc),
        )

    def filter_tools(
        self,
        tools: ToolRegistry,
        *,
        browser_mcp_name: str,
    ) -> ToolRegistry:
        """Build the exact clean-room allowlist and wrap browser observers."""
        if not isinstance(browser_mcp_name, str) or not browser_mcp_name.strip():
            raise ValueError("browser_mcp_name must be non-empty")
        prefix = f"mcp__{browser_mcp_name}__"
        filtered = ToolRegistry()
        browser_available = False
        for tool in tools.list():
            name = tool.name()
            if name.startswith(prefix):
                suffix = name[len(prefix):]
                if clean_room_runs_script(suffix):
                    continue
                browser_available = True
                filtered.add(_BrowserTool(tool, self, suffix))
            elif name in CLEAN_ROOM_TOOLS:
                filtered.add(tool)
        with self._lock:
            self.browser_available = browser_available
        return filtered

    def browser_check(self) -> dict[str, Any]:
        if not self.in_browser:
            return {}
        with self._lock:
            browser_available = self.browser_available
        if not browser_available:
            return {
                "available": False,
                "note": (
                    "No browser is configured, so whether the response runs script "
                    "cannot be checked here. Reproduce the exchange and say so in the evidence."
                ),
            }
        return {
            "available": True,
            "marker": self.marker,
            "note": (
                "The exchange has to run script in a page. Put this marker in the "
                f"script part of the request, as console.log('{self.marker}') or "
                f"alert('{self.marker}'), open the page of the target with "
                "browser_navigate, then call browser_console_messages, or read the "
                "dialog. The server looks for the marker itself; without it the "
                "finding is not confirmed."
            ),
        }


    def opening(self, name: str, tool_input: Any) -> None:
        if name not in CLEAN_ROOM_NAV_TOOLS:
            return
        if isinstance(tool_input, str):
            try:
                tool_input = json.loads(tool_input)
            except json.JSONDecodeError:
                tool_input = {}
        raw = str(tool_input.get("url", "") if isinstance(tool_input, dict) else "").strip()
        if raw:
            parsed = urlsplit(raw)
            if not parsed.scheme:
                parsed = urlsplit("https://" + raw)
            if parsed.scheme.lower() not in {"http", "https"}:
                raise ValueError("a clean-room session opens http and https pages only")
        with self._lock:
            self.on_target = False

    def url_on_target(self, raw_url: str) -> bool:
        hostname = _host(raw_url)
        return bool(hostname and hostname in self.hosts)

    def observe(self, name: str, output: str) -> None:
        update_target = False
        on_target = False
        if name != CLEAN_ROOM_CONSOLE_TOOL:
            page_url = clean_room_browser_page_url(output)
            if page_url is not None:
                update_target = True
                on_target = self.url_on_target(page_url)
            elif name in CLEAN_ROOM_NAV_TOOLS:
                update_target = True
        marker = re.escape(self.marker)
        if name == CLEAN_ROOM_CONSOLE_TOOL:
            pattern = rf"(?m)^\[LOG\] {marker} @ "
        else:
            pattern = (
                rf'(?m)^- \["(?:alert|confirm|prompt)" dialog with message '
                rf'"{marker}"\]: can be handled by '
            )
        hit = re.search(pattern, output or "") is not None
        with self._lock:
            if update_target:
                self.on_target = on_target
            if hit and self.on_target:
                self.seen = True


    async def judge(
        self,
        *,
        status: str,
        verdict: str,
        summary: str,
        error: str = "",
        traffic_enabled: bool,
        replay_probe: ReplayProbe | None,
        owner: str,
        timed_out: bool = False,
    ) -> CleanRoomJudgement:
        """Check the agent verdict against server-observed replay/browser signals."""
        if timed_out:
            return CleanRoomJudgement(False, "clean-room retest timed out")
        if self.meta_error:
            return CleanRoomJudgement(False, self.meta_error)
        if status != "completed":
            return CleanRoomJudgement(False, error or f"retest ended with status {status}")
        if verdict != "reproduced":
            return CleanRoomJudgement(False, f"{verdict}: {summary}".strip(": "))
        if not self.proof_exchanges:
            return CleanRoomJudgement(
                False,
                "no recorded exchange to reproduce; record the verdict inconclusive",
            )

        with self._lock:
            browser_available = self.browser_available
            marker_seen_state = self.seen
        unchecked: list[str] = []
        replayed = False
        if not traffic_enabled:
            unchecked.append("traffic capture was off, so the request was not looked up")
        else:
            if replay_probe is None:
                return CleanRoomJudgement(
                    False,
                    "traffic capture is enabled but session replay attribution is unavailable",
                )
            for binding in self.proof_exchanges:
                snapshot = binding.snapshot
                try:
                    result = replay_probe(
                        snapshot.method,
                        snapshot.url,
                        owner,
                        self.started_at,
                    )
                    replayed = bool(await result) if inspect.isawaitable(result) else bool(result)
                except Exception as exc:
                    return CleanRoomJudgement(
                        False,
                        "the recorded traffic could not be read: " + str(exc),
                    )
                if replayed:
                    break
            if not replayed:
                return CleanRoomJudgement(
                    False,
                    "the session reported a reproduction, but no such request was recorded while it ran",
                )

        marker_seen: bool | None = None
        if self.in_browser:
            if not browser_available:
                unchecked.append("no browser was available to see the script run")
            elif not marker_seen_state:
                return CleanRoomJudgement(
                    False,
                    "the session reported a reproduction, but its marker was not seen running in the browser",
                    replayed=replayed,
                    browser_marker_seen=False,
                    unchecked=tuple(unchecked),
                )
            else:
                marker_seen = True

        return CleanRoomJudgement(
            True,
            "; ".join(unchecked),
            replayed=replayed,
            browser_marker_seen=marker_seen,
            unchecked=tuple(unchecked),
        )

    async def settle(
        self,
        retest_store: Any,
        retest_id: int,
        judgement: CleanRoomJudgement,
    ) -> bool:
        """Persist the server's judgement, never the agent's verdict by itself."""
        return await retest_store.settle_clean_room(
            retest_id,
            judgement.confirmed,
            judgement.detail,
        )


class CleanRoomSessionRegistry:
    """Binds in-memory browser/replay observations to one active conversation."""

    def __init__(self) -> None:
        self._runs: dict[int, CleanRoomRun] = {}
        self._lock = RLock()

    def register(self, conversation_id: int, run: CleanRoomRun) -> None:
        if isinstance(conversation_id, bool) or not isinstance(conversation_id, int) or conversation_id <= 0:
            raise ValueError("conversation_id must be a positive integer")
        if not isinstance(run, CleanRoomRun):
            raise TypeError("run must be CleanRoomRun")
        with self._lock:
            if conversation_id in self._runs:
                raise ValueError(f"clean-room conversation {conversation_id} is already active")
            self._runs[conversation_id] = run

    def get(self, conversation_id: int) -> CleanRoomRun | None:
        with self._lock:
            return self._runs.get(conversation_id)

    def unregister(self, conversation_id: int) -> CleanRoomRun | None:
        with self._lock:
            return self._runs.pop(conversation_id, None)

    def bind_retest_tools(
        self,
        conversation_id: int,
        tools: ToolRegistry,
        retest_store: Any,
        blob_store: Any,
        *,
        browser_mcp_name: str,
        traffic_store: Any = None,
    ) -> ToolRegistry:
        """Bind the two retest tools to this active conversation, not agent input."""
        run = self.get(conversation_id)
        if run is None:
            raise PermissionError("this clean-room session is not running")

        filtered = run.filter_tools(tools, browser_mcp_name=browser_mcp_name)

        async def read_context(_value: Any, _tool_context: Any) -> ToolResult:
            try:
                result = await self.context_for_conversation(
                    conversation_id,
                    retest_store,
                    blob_store,
                    traffic_store=traffic_store,
                )
            except Exception as exc:
                return ToolResult.error(str(exc))
            return ToolResult.text(json.dumps(result, ensure_ascii=False, separators=(",", ":")))

        async def record_result(value: Any, _tool_context: Any) -> ToolResult:
            if not isinstance(value, dict):
                return ToolResult.error("tool input must be an object")
            unexpected = set(value) - {
                "verdict", "summary", "evidence", "negative_control"
            }
            if unexpected:
                return ToolResult.error(
                    "unexpected tool input fields: " + ", ".join(sorted(unexpected))
                )
            verdict = value.get("verdict")
            summary = value.get("summary")
            evidence = value.get("evidence")
            negative_control = value.get("negative_control", "")
            if not isinstance(verdict, str) or not isinstance(summary, str) or not isinstance(evidence, str):
                return ToolResult.error("verdict, summary and evidence must be strings")
            if not isinstance(negative_control, str):
                return ToolResult.error("negative_control must be a string")
            if len(negative_control) > 4000:
                return ToolResult.error("negative_control exceeds maximum length of 4000 characters")
            try:
                await retest_store.record_result(
                    conversation_id,
                    verdict,
                    summary,
                    evidence,
                    negative_control,
                )
            except Exception as exc:
                return ToolResult.error(str(exc))
            return ToolResult.text(json.dumps({
                "saved": True,
                "verdict": verdict,
                "negative_control_recorded": bool(negative_control.strip()),
            }, ensure_ascii=False, separators=(",", ":")))

        filtered.add(BuiltTool(ToolSpec(
            name="get_finding_retest_context",
            description=(
                "Read the evidence snapshot, retest status, supplementary notes and "
                "current task constraints associated with the current retest session. "
                "No parameters; only the current session can be read."
            ),
            schema={"type": "object", "properties": {}, "additionalProperties": False},
            run=read_context,
            read_only=lambda _value: True,
            concurrency_safe=lambda _value: True,
            permissions=lambda _value, _context: PermissionDecision.allowed(),
        )))
        filtered.add(BuiltTool(ToolSpec(
            name="record_finding_retest_result",
            description=(
                "Save the single conclusion for the current retest session. Evidence "
                "from the actual check is required. A reproduced or fixed verdict "
                "requires an equivalent negative_control; use inconclusive if no "
                "control could be run. The original finding status and report stay unchanged."
            ),
            schema={
                "type": "object",
                "properties": {
                    "verdict": {
                        "type": "string",
                        "enum": ["reproduced", "fixed", "inconclusive"],
                    },
                    "summary": {"type": "string", "description": "summary of this retest conclusion"},
                    "evidence": {
                        "type": "string",
                        "description": "actual steps, observations, comparisons and basis for the conclusion",
                    },
                    "negative_control": {
                        "type": "string",
                        "maxLength": 4000,
                        "description": "equivalent benign or baseline request/command and its observed output",
                    },
                },
                "required": ["verdict", "summary", "evidence"],
                "additionalProperties": False,
            },
            run=record_result,
            read_only=lambda _value: False,
            concurrency_safe=lambda _value: False,
            permissions=lambda _value, _context: PermissionDecision.allowed(),
        )))
        return filtered

    async def context_for_conversation(
        self,
        conversation_id: int,
        retest_store: Any,
        blob_store: Any,
        *,
        traffic_store: Any = None,
    ) -> dict[str, Any] | None:
        run = self.get(conversation_id)
        if run is None:
            raise PermissionError("this clean-room session is not running")
        if run.meta_error:
            raise RuntimeError(run.meta_error)
        return await retest_store.clean_room_context_for_conversation(
            conversation_id,
            blob_store,
            traffic_store=traffic_store,
            browser_check=run.browser_check(),
        )

    async def finish(
        self,
        conversation_id: int,
        retest_store: Any,
        *,
        traffic_enabled: bool,
        replay_probe: ReplayProbe | None,
        timed_out: bool = False,
    ) -> CleanRoomJudgement | None:
        run = self.get(conversation_id)
        if run is None:
            return None
        try:
            retest = await retest_store.for_conversation(conversation_id)
            if retest is None:
                judgement = CleanRoomJudgement(
                    False,
                    "the clean-room retest could not be read",
                )
                return judgement
            judgement = await run.judge(
                status=retest.status,
                verdict=retest.verdict,
                summary=retest.summary,
                error=retest.error,
                traffic_enabled=traffic_enabled,
                replay_probe=replay_probe,
                owner=f"retest-{conversation_id}",
                timed_out=timed_out,
            )
            await run.settle(retest_store, retest.id, judgement)
            return judgement
        finally:
            self.unregister(conversation_id)




__all__ = [
    "CLEAN_ROOM_BODY_BYTES",
    "CLEAN_ROOM_HEAD_BYTES",
    "CLEAN_ROOM_TOOLS",
    "CleanRoomJudgement",
    "CleanRoomRun",
    "CleanRoomSessionRegistry",
    "clean_room_browser_page_url",
    "clean_room_runs_script",
    "finding_runs_in_browser",
    "new_clean_room_marker",
]
