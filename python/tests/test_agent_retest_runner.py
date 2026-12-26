from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.agents.events import AgentEvent, EventKind, Terminal, TerminalReason
from artex.agents.retest_runner import CleanRoomRetestRunner
from artex.authorization.permission import PermissionDecision
from artex.persistence.finding_retests import CleanRoomRecord
from artex.tools.contracts import ToolContext, ToolRegistry


class FakeRetest:
    def __init__(self):
        self.id = 72
        self.finding_id = 77
        self.conversation_id = 51
        self.status = "pending"
        self.verdict = ""
        self.summary = ""
        self.evidence = ""
        self.error = ""
        self.notes = "verify the exchange"
        self._record = CleanRoomRecord(
            evidence_version=4,
            poe_level=3,
            quotes=("owner_id: 99",),
        )

    def clean_room(self):
        return self._record

    def initial_message(self):
        return "Please reproduce one HTTP exchange in isolation (clean-room verification)."


class FakeRetestStore:
    def __init__(self, retest):
        self.retest = retest
        self.started = []
        self.finished = []
        self.settlements = []

    async def for_conversation(self, conversation_id):
        return self.retest if conversation_id == self.retest.conversation_id else None

    async def start(self, retest_id):
        if retest_id != self.retest.id or self.retest.status != "pending":
            return False
        self.retest.status = "running"
        self.started.append(retest_id)
        return True

    async def record_result(
        self,
        conversation_id,
        verdict,
        summary,
        evidence,
        negative_control="",
    ):
        assert conversation_id == self.retest.conversation_id
        self.retest.verdict = verdict
        self.retest.summary = summary
        self.retest.evidence = evidence

    async def finish(self, retest_id, status, reason=""):
        assert retest_id == self.retest.id
        if status == "completed" and not self.retest.verdict:
            status = "failed"
            reason = "agent did not save a conclusion"
        self.retest.status = status
        self.retest.error = reason
        self.finished.append((retest_id, status, reason))

    async def clean_room_context_for_conversation(
        self,
        conversation_id,
        blob_store,
        *,
        traffic_store=None,
        browser_check=None,
    ):
        assert conversation_id == self.retest.conversation_id
        return {
            "clean_room": True,
            "expected": {"response_contains": list(self.retest.clean_room().quotes)},
            "browser_check": browser_check,
        }

    async def settle_clean_room(self, retest_id, passed, detail):
        self.settlements.append((retest_id, passed, detail))
        if detail:
            self.retest._record = CleanRoomRecord(
                evidence_version=4,
                poe_level=3,
                quotes=("owner_id: 99",),
                outcome=detail,
            )
        else:
            self.retest._record = CleanRoomRecord(
                evidence_version=4,
                poe_level=3,
                quotes=("owner_id: 99",),
                outcome="passed" if passed else "did not confirm",
            )
        return passed


class FakeDatabase:
    def __init__(self, retest, bindings):
        self.retest_store = FakeRetestStore(retest)
        self.bindings = tuple(bindings)

    def finding_retest_store(self):
        return self.retest_store

    def finding_store(self):
        return self

    async def get_finding(self, finding_id):
        assert finding_id == 77
        return SimpleNamespace(
            id=77,
            vulnclass="idor",
            summary="The API returned an invoice to a second account.",
            task_id=9,
        )

    def finding_traffic_store(self):
        return self

    async def get(self, finding_id):
        assert finding_id == 77
        return SimpleNamespace(bindings=self.bindings)


class FakeSession:
    def __init__(self, tools, verdict="inconclusive"):
        self.tools = tools
        self.verdict = verdict
        self.session_id = "transcript-session-51"
        self.prompt_text = ""

    async def prompt(self, text):
        self.prompt_text = text
        tool = self.tools.get("record_finding_retest_result")
        assert tool is not None
        values = {
            "verdict": self.verdict,
            "summary": "The result of this independent check.",
            "evidence": "The original exchange was attempted in the separate session.",
        }
        if self.verdict in {"reproduced", "fixed"}:
            values["negative_control"] = "The equivalent benign request returned 403."
        result = await tool.call(values, ToolContext())
        yield AgentEvent(
            kind=EventKind.PROGRESS,
            text="saved" if not result.is_error else result.flatten(),
        )
        yield AgentEvent(
            kind=EventKind.RESULT,
            terminal=Terminal(
                reason=TerminalReason.COMPLETED,
                text="session completed",
            ),
        )


def _binding(role="proof"):
    return SimpleNamespace(
        role=role,
        snapshot=SimpleNamespace(
            url="https://api.example.test/invoices/7",
            method="GET",
        ),
    )


@pytest.mark.asyncio
async def test_runner_executes_conversation_bound_clean_room_session_and_settles_inconclusive():
    retest = FakeRetest()
    database = FakeDatabase(retest, (_binding(),))
    emitted = []
    sessions = []

    def session_factory(**kwargs):
        session = FakeSession(kwargs["tools"], verdict="inconclusive")
        sessions.append(session)
        return session

    runner = CleanRoomRetestRunner(
        database,
        provider=object(),
        tools=ToolRegistry(),
        transcripts=object(),
        blob_store=object(),
        browser_mcp_name="playwright",
        traffic_enabled=False,
        on_event=emitted.append,
        session_factory=session_factory,
        scope_tools=lambda tools, task_id, owner: tools,
    )

    result = await runner.run(51)

    assert result.conversation_id == 51
    assert result.retest_id == 72
    assert result.finding_id == 77
    assert result.session_id == "transcript-session-51"
    assert result.terminal is not None
    assert result.terminal.reason is TerminalReason.COMPLETED
    assert result.judgement is not None
    assert result.judgement.confirmed is False
    assert database.retest_store.started == [72]
    assert database.retest_store.finished == [(72, "completed", "")]
    assert database.retest_store.settlements == [(
        72,
        False,
        "inconclusive: The result of this independent check.",
    )]
    assert retest.status == "completed"
    assert retest.verdict == "inconclusive"
    assert len(emitted) == 2
    assert sessions[0].prompt_text == retest.initial_message()


@pytest.mark.asyncio
async def test_runner_rejects_second_start_and_agent_completion_without_verdict():
    retest = FakeRetest()
    retest.status = "running"
    database = FakeDatabase(retest, (_binding(),))
    runner = CleanRoomRetestRunner(
        database,
        provider=object(),
        tools=ToolRegistry(),
        transcripts=object(),
        blob_store=object(),
        browser_mcp_name="playwright",
        session_factory=lambda **kwargs: FakeSession(kwargs["tools"]),
        scope_tools=lambda tools, task_id, owner: tools,
    )
    with pytest.raises(RuntimeError, match="cannot start from status"):
        await runner.run(51)

    retest.status = "pending"

    class EmptyVerdictSession:
        session_id = "session-empty"

        async def prompt(self, text):
            yield AgentEvent(
                kind=EventKind.RESULT,
                terminal=Terminal(reason=TerminalReason.COMPLETED),
            )

    runner.session_factory = lambda **kwargs: EmptyVerdictSession()
    result = await runner.run(51)

    assert result.terminal is not None
    assert result.judgement is not None
    assert result.judgement.confirmed is False
    assert database.retest_store.finished[-1][1] == "failed"
    assert retest.status == "failed"
    assert database.retest_store.settlements[-1][1] is False


@pytest.mark.asyncio
async def test_runner_fails_closed_when_source_finding_cannot_be_loaded():
    retest = FakeRetest()
    database = FakeDatabase(retest, (_binding(),))

    async def missing(_finding_id):
        return None

    database.get_finding = missing
    runner = CleanRoomRetestRunner(
        database,
        provider=object(),
        tools=ToolRegistry(),
        transcripts=object(),
        blob_store=object(),
        browser_mcp_name="playwright",
        traffic_enabled=False,
        session_factory=lambda **kwargs: FakeSession(
            kwargs["tools"],
            verdict="reproduced",
        ),
        scope_tools=lambda tools, task_id, owner: tools,
    )

    result = await runner.run(51)

    assert result.judgement is not None
    assert result.judgement.confirmed is False
    assert "finding could not be found" in result.judgement.detail
    assert database.retest_store.settlements[-1][1] is False


def test_runner_requires_source_task_scope_adapter():
    retest = FakeRetest()
    database = FakeDatabase(retest, (_binding(),))
    with pytest.raises(ValueError, match="scope_tools is required"):
        CleanRoomRetestRunner(
            database,
            provider=object(),
            tools=ToolRegistry(),
            transcripts=object(),
            blob_store=object(),
            browser_mcp_name="playwright",
        )


@pytest.mark.asyncio
async def test_runner_refuses_to_start_agent_when_finding_metadata_is_missing():
    retest = FakeRetest()
    database = FakeDatabase(retest, (_binding(),))

    async def missing(_finding_id):
        return None

    database.get_finding = missing
    sessions = []

    def should_not_start(**kwargs):
        sessions.append(kwargs)
        raise AssertionError("agent must not start without source finding metadata")

    runner = CleanRoomRetestRunner(
        database,
        provider=object(),
        tools=ToolRegistry(),
        transcripts=object(),
        blob_store=object(),
        browser_mcp_name="playwright",
        traffic_enabled=False,
        session_factory=should_not_start,
        scope_tools=lambda tools, task_id, owner: tools,
    )

    result = await runner.run(51)

    assert result.session_id == ""
    assert result.terminal is not None
    assert result.terminal.reason is TerminalReason.MODEL_ERROR
    assert "finding could not be found" in str(result.terminal.error)
    assert result.judgement is not None
    assert not result.judgement.confirmed
    assert sessions == []
    assert database.retest_store.started == [72]
    assert database.retest_store.finished[-1][1] == "failed"
    assert database.retest_store.settlements[-1][1] is False


@pytest.mark.asyncio
async def test_runner_uses_replay_store_owner_attribution_before_clean_room_confirmation(tmp_path):
    import sqlite3
    import time

    from artex.traffic import ReplayCapturedStore

    path = tmp_path / "traffic.db"
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE exchanges (
            id TEXT PRIMARY KEY,
            ts INTEGER NOT NULL,
            method TEXT NOT NULL,
            url TEXT NOT NULL,
            task_id TEXT NOT NULL DEFAULT '',
            incomplete INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    connection.execute(
        """
        INSERT INTO exchanges(id,ts,method,url,task_id,incomplete)
        VALUES(?,?,?,?,?,?)
        """,
        (
            "clean-room-replay",
            int(time.time()) + 2,
            "GET",
            "https://api.example.test/invoices/7",
            "retest-51",
            0,
        ),
    )
    connection.commit()
    connection.close()

    retest = FakeRetest()
    database = FakeDatabase(retest, (_binding(),))
    runner = CleanRoomRetestRunner(
        database,
        provider=object(),
        tools=ToolRegistry(),
        transcripts=object(),
        blob_store=object(),
        browser_mcp_name="playwright",
        traffic_enabled=True,
        replay_store=ReplayCapturedStore(path),
        session_factory=lambda **kwargs: FakeSession(
            kwargs["tools"],
            verdict="reproduced",
        ),
        scope_tools=lambda tools, task_id, owner: tools,
    )

    result = await runner.run(51)

    assert result.judgement is not None
    assert result.judgement.confirmed is True
    assert result.judgement.replayed is True
    assert database.retest_store.settlements[-1] == (72, True, "")
