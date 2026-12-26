"""Executable clean-room retest runner built on the persistent agent harness."""
from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from artex.agents.clean_room import (
    CleanRoomJudgement,
    CleanRoomRun,
    CleanRoomSessionRegistry,
    ReplayProbe,
)
from artex.agents.events import AgentEvent, EventKind, Terminal, TerminalReason
from artex.agents.harness import HarnessOptions
from artex.agents.persistent import PersistentAgentSession
from artex.authorization.permission import ApprovalCallback
from artex.llm.provider import CompletionProvider
from artex.tools.contracts import ToolRegistry
from artex.transcripts import Store as TranscriptStore


EventCallback = Callable[[AgentEvent], Any | Awaitable[Any]]
SessionFactory = Callable[..., Any]
ToolScope = Callable[
    [ToolRegistry, int, str],
    ToolRegistry | Awaitable[ToolRegistry],
]


@dataclass(frozen=True, slots=True)
class CleanRoomExecution:
    conversation_id: int
    retest_id: int
    finding_id: int
    session_id: str
    terminal: Terminal | None
    judgement: CleanRoomJudgement | None
    events: tuple[AgentEvent, ...]


class CleanRoomRetestRunner:
    """Runs one reserved retest; the agent cannot select its finding or session."""

    def __init__(
        self,
        database: Any,
        provider: CompletionProvider,
        tools: ToolRegistry,
        transcripts: TranscriptStore,
        blob_store: Any,
        *,
        browser_mcp_name: str,
        registry: CleanRoomSessionRegistry | None = None,
        options: HarnessOptions | None = None,
        approval: ApprovalCallback | None = None,
        replay_probe: ReplayProbe | None = None,
        replay_store: Any = None,
        traffic_enabled: bool = False,
        on_event: EventCallback | None = None,
        session_factory: SessionFactory | None = None,
        scope_tools: ToolScope | None = None,
    ) -> None:
        if not isinstance(browser_mcp_name, str) or not browser_mcp_name.strip():
            raise ValueError("browser_mcp_name must be non-empty")
        if not callable(scope_tools):
            raise ValueError(
                "scope_tools is required: clean-room network tools must inherit "
                "the source task's operator-approved egress and sandbox policy"
            )
        self.database = database
        self.provider = provider
        self.tools = tools
        self.transcripts = transcripts
        self.blob_store = blob_store
        self.browser_mcp_name = browser_mcp_name
        self.registry = registry or CleanRoomSessionRegistry()
        self.options = options or HarnessOptions(untrusted_output_boundary=True)
        self.approval = approval
        if replay_probe is not None:
            self.replay_probe = replay_probe
        elif replay_store is not None:
            probe = getattr(replay_store, "probe", None)
            if not callable(probe):
                raise TypeError("replay_store must expose an async probe method")
            self.replay_probe = probe
        else:
            self.replay_probe = None
        self.traffic_enabled = bool(traffic_enabled)
        self.on_event = on_event
        self.session_factory = session_factory or PersistentAgentSession.create
        self.scope_tools = scope_tools

    async def _emit(self, event: AgentEvent) -> None:
        if self.on_event is None:
            return
        result = self.on_event(event)
        if inspect.isawaitable(result):
            await result

    async def run(self, conversation_id: int) -> CleanRoomExecution:
        if (
            isinstance(conversation_id, bool)
            or not isinstance(conversation_id, int)
            or conversation_id <= 0
        ):
            raise ValueError("conversation_id must be a positive integer")

        retest_store = self.database.finding_retest_store()
        retest = await retest_store.for_conversation(conversation_id)
        if retest is None:
            raise LookupError(
                f"conversation {conversation_id} is not associated with a finding retest"
            )
        record = retest.clean_room()
        if record is None:
            raise ValueError("conversation is not an automatically reserved clean-room retest")
        if retest.status != "pending":
            raise RuntimeError(
                f"clean-room retest {retest.id} cannot start from status {retest.status!r}"
            )

        finding_store = self.database.finding_store()
        finding = None
        meta_error = ""
        try:
            finding = await finding_store.get_finding(retest.finding_id)
            if finding is None:
                meta_error = "the finding could not be found"
        except Exception as exc:
            meta_error = "the finding metadata could not be read: " + str(exc)

        raw_task_id = getattr(finding, "task_id", None) if finding is not None else None
        if (
            isinstance(raw_task_id, bool)
            or not isinstance(raw_task_id, int)
            or raw_task_id <= 0
        ):
            meta_error = meta_error or (
                "the source finding has no valid task ownership; refusing to start a clean-room session"
            )

        traffic_store = self.database.finding_traffic_store()
        bindings = ()
        try:
            traffic = await traffic_store.get(retest.finding_id)
            bindings = traffic.bindings
        except Exception as exc:
            meta_error = meta_error or ("traffic evidence could not be read: " + str(exc))

        room = CleanRoomRun.from_bindings(
            bindings,
            vuln_class=getattr(finding, "vulnclass", "") if finding else "",
            summary=getattr(finding, "summary", "") if finding else "",
            meta_error=meta_error,
        )

        if not await retest_store.start(retest.id):
            raise RuntimeError(
                f"clean-room retest {retest.id} was already started by another runner"
            )

        registered = False
        session_id = ""
        terminal: Terminal | None = None
        judgement: CleanRoomJudgement | None = None
        events: list[AgentEvent] = []
        finish_status = "failed"
        finish_reason = "clean-room runner ended without a terminal event"

        try:
            self.registry.register(conversation_id, room)
            registered = True
            if meta_error:
                await retest_store.finish(retest.id, "failed", meta_error)
                judgement = await self.registry.finish(
                    conversation_id,
                    retest_store,
                    traffic_enabled=self.traffic_enabled,
                    replay_probe=self.replay_probe,
                )
                registered = False
                terminal = Terminal(
                    reason=TerminalReason.MODEL_ERROR,
                    text="clean-room retest refused before agent start",
                    error=RuntimeError(meta_error),
                )
                event = AgentEvent(kind=EventKind.RESULT, terminal=terminal)
                events.append(event)
                await self._emit(event)
                return CleanRoomExecution(
                    conversation_id=conversation_id,
                    retest_id=retest.id,
                    finding_id=retest.finding_id,
                    session_id="",
                    terminal=terminal,
                    judgement=judgement,
                    events=tuple(events),
                )

            scoped_tools = self.scope_tools(
                self.tools,
                raw_task_id,
                f"retest-{conversation_id}",
            )
            if inspect.isawaitable(scoped_tools):
                scoped_tools = await scoped_tools
            if not isinstance(scoped_tools, ToolRegistry):
                raise TypeError("scope_tools must return ToolRegistry")
            bound_tools = self.registry.bind_retest_tools(
                conversation_id,
                scoped_tools,
                retest_store,
                self.blob_store,
                browser_mcp_name=self.browser_mcp_name,
                traffic_store=traffic_store,
            )
            session = self.session_factory(
                provider=self.provider,
                tools=bound_tools,
                store=self.transcripts,
                options=self.options,
                approval=self.approval,
            )
            session_id = session.session_id

            async for event in session.prompt(retest.initial_message()):
                events.append(event)
                await self._emit(event)
                if event.kind is EventKind.RESULT and event.terminal is not None:
                    terminal = event.terminal

            if terminal is None:
                finish_status = "failed"
                finish_reason = "agent session ended without a terminal result"
            elif terminal.reason is TerminalReason.COMPLETED:
                finish_status = "completed"
                finish_reason = ""
            elif terminal.reason in {
                TerminalReason.TIMEOUT,
                TerminalReason.ABORTED_TOOLS,
                TerminalReason.ABORTED_STREAMING,
            }:
                finish_status = "stopped"
                finish_reason = terminal.reason.value
            else:
                finish_status = "failed"
                finish_reason = (
                    str(terminal.error)
                    if terminal.error is not None
                    else terminal.reason.value
                )

            await retest_store.finish(retest.id, finish_status, finish_reason)
            judgement = await self.registry.finish(
                conversation_id,
                retest_store,
                traffic_enabled=self.traffic_enabled,
                replay_probe=self.replay_probe,
                timed_out=(
                    terminal is not None
                    and terminal.reason is TerminalReason.TIMEOUT
                ),
            )
            registered = False
            return CleanRoomExecution(
                conversation_id=conversation_id,
                retest_id=retest.id,
                finding_id=retest.finding_id,
                session_id=session_id,
                terminal=terminal,
                judgement=judgement,
                events=tuple(events),
            )
        except asyncio.CancelledError:
            try:
                await retest_store.finish(retest.id, "stopped", "runner task was cancelled")
                if registered:
                    judgement = await self.registry.finish(
                        conversation_id,
                        retest_store,
                        traffic_enabled=self.traffic_enabled,
                        replay_probe=self.replay_probe,
                    )
                    registered = False
            finally:
                if registered:
                    self.registry.unregister(conversation_id)
            raise
        except Exception as exc:
            try:
                await retest_store.finish(retest.id, "failed", str(exc))
                if registered:
                    await self.registry.finish(
                        conversation_id,
                        retest_store,
                        traffic_enabled=self.traffic_enabled,
                        replay_probe=self.replay_probe,
                    )
                    registered = False
            finally:
                if registered:
                    self.registry.unregister(conversation_id)
            raise


__all__ = [
    "CleanRoomExecution",
    "CleanRoomRetestRunner",
]
