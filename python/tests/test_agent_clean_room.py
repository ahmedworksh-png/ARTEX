from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.agents.clean_room import (
    CleanRoomRun,
    CleanRoomSessionRegistry,
    clean_room_browser_page_url,
    clean_room_runs_script,
    finding_runs_in_browser,
)
from artex.tools.contracts import ToolContext, ToolRegistry, ToolResult


class DummyTool:
    def __init__(self, name, output="ok"):
        self._name = name
        self.output = output

    def name(self):
        return self._name

    def description(self):
        return "test tool"

    def prompt(self):
        return ""

    def input_schema(self):
        return {"type": "object"}

    def is_read_only(self, value):
        return True

    def is_concurrency_safe(self, value):
        return True

    def check_permissions(self, value, context):
        return None

    async def call(self, value, context):
        output = self.output(value) if callable(self.output) else self.output
        return ToolResult.text(output)


def _binding(role, url):
    return SimpleNamespace(
        role=role,
        snapshot=SimpleNamespace(url=url, method="GET"),
    )


def test_finding_runs_in_browser_matches_xss_and_cwe79_only():
    assert finding_runs_in_browser("Stored XSS", "")
    assert finding_runs_in_browser("cross-site scripting", "")
    assert finding_runs_in_browser("CWE-079", "")
    assert finding_runs_in_browser("Injection", "DOM XSS in profile")
    assert not finding_runs_in_browser("SQLi", "SQL injection")
    assert not finding_runs_in_browser("CWE-89", "SQL injection")
    assert not finding_runs_in_browser("", "")


def test_page_url_parser_ignores_fenced_code_and_page_snapshot_content():
    assert clean_room_browser_page_url(
        "### Page\n- Page URL: https://target.example.test/home\n### Snapshot\nignored"
    ) == "https://target.example.test/home"
    fence = chr(96) * 3
    assert clean_room_browser_page_url(
        fence + "text\n### Page\n- Page URL: https://evil.example\n" + fence
    ) is None
    assert clean_room_browser_page_url(
        "### Page\nordinary page text\n- Page URL: https://target.example.test"
    ) is None
    assert clean_room_browser_page_url(
        "### Page state\n- Page URL: https://target.example.test"
    ) == "https://target.example.test"


def test_clean_room_registry_keeps_only_allowlisted_tools_and_safe_browser():
    room = CleanRoomRun.from_bindings((), vuln_class="stored xss")
    registry = ToolRegistry([
        DummyTool("Read"),
        DummyTool("Bash"),
        DummyTool("get_finding_retest_context"),
        DummyTool("record_finding_retest_result"),
        DummyTool("DeleteFinding"),
        DummyTool("mcp__playwright__browser_navigate"),
        DummyTool("mcp__playwright__browser_console_messages"),
        DummyTool("mcp__playwright__browser_evaluate"),
        DummyTool("mcp__playwright__browser_run_code"),
        DummyTool("mcp__playwright__browser_init_script"),
        DummyTool("mcp__playwright__browser_snapshot"),
    ])

    filtered = room.filter_tools(registry, browser_mcp_name="playwright")
    names = {tool.name() for tool in filtered.list()}

    assert names == {
        "Read",
        "Bash",
        "get_finding_retest_context",
        "record_finding_retest_result",
        "mcp__playwright__browser_navigate",
        "mcp__playwright__browser_console_messages",
        "mcp__playwright__browser_snapshot",
    }
    assert room.browser_available is True
    assert "DeleteFinding" not in names
    assert "mcp__playwright__browser_evaluate" not in names
    assert clean_room_runs_script("browser_run_code")
    assert clean_room_runs_script("browser_evaluate")
    assert clean_room_runs_script("browser_init_script")


@pytest.mark.asyncio
async def test_browser_marker_is_counted_only_from_console_on_original_host():
    room = CleanRoomRun.from_bindings(
        (_binding("proof", "https://Target.Example.test/api/orders"),),
        vuln_class="stored xss",
    )
    marker = room.marker
    registry = ToolRegistry([
        DummyTool(
            "mcp__playwright__browser_navigate",
            "### Page\n- Page URL: https://target.example.test/profile",
        ),
        DummyTool(
            "mcp__playwright__browser_console_messages",
            lambda _value: f"[LOG] {marker} @ https://target.example.test/profile",
        ),
        DummyTool("mcp__playwright__browser_evaluate"),
    ])
    filtered = room.filter_tools(registry, browser_mcp_name="playwright")

    navigate = filtered.get("mcp__playwright__browser_navigate")
    console = filtered.get("mcp__playwright__browser_console_messages")
    assert navigate is not None and console is not None

    await navigate.call({"url": "https://target.example.test/profile"}, ToolContext())
    assert room.on_target is True
    assert room.seen is False
    await console.call({}, ToolContext())
    assert room.seen is True

    check = room.browser_check()
    assert check["available"] is True
    assert check["marker"] == marker


@pytest.mark.asyncio
async def test_browser_marker_from_other_host_or_page_content_is_not_accepted():
    room = CleanRoomRun.from_bindings(
        (_binding("proof", "https://target.example.test/a"),),
        vuln_class="XSS",
    )
    registry = ToolRegistry([
        DummyTool(
            "mcp__browser__browser_navigate",
            "### Page\n- Page URL: https://evil.example/a",
        ),
        DummyTool(
            "mcp__browser__browser_console_messages",
            lambda _value: f"[LOG] {room.marker} @ https://evil.example/a",
        ),
    ])
    filtered = room.filter_tools(registry, browser_mcp_name="browser")
    await filtered.get("mcp__browser__browser_navigate").call(
        {"url": "https://evil.example/a"}, ToolContext()
    )
    await filtered.get("mcp__browser__browser_console_messages").call(
        {}, ToolContext()
    )
    assert room.on_target is False
    assert room.seen is False

    room.observe(
        "browser_snapshot",
        f"### Snapshot\npage contains {room.marker}\n",
    )
    assert room.seen is False


def test_browser_navigation_rejects_non_http_schemes():
    room = CleanRoomRun.from_bindings(())
    with pytest.raises(ValueError, match="http and https"):
        room.opening("browser_navigate", {"url": "file:///etc/passwd"})
    with pytest.raises(ValueError, match="http and https"):
        room.opening("browser_navigate", {"url": "javascript:alert(1)"})


def test_from_bindings_uses_only_proof_roles_and_caps_exchanges():
    bindings = (
        _binding("baseline", "https://base.example"),
        _binding("proof", "https://one.example/a"),
        _binding("verification", "https://two.example/b"),
        _binding("proof", "https://three.example/c"),
        _binding("proof", "https://four.example/d"),
    )
    room = CleanRoomRun.from_bindings(bindings, max_exchanges=2)
    assert len(room.proof_exchanges) == 2
    assert room.hosts == frozenset({
        "base.example",
        "one.example",
        "two.example",
        "three.example",
        "four.example",
    })
    assert room.started_at.tzinfo is not None


@pytest.mark.asyncio
async def test_judge_requires_server_replay_and_browser_marker():
    room = CleanRoomRun.from_bindings(
        (_binding("proof", "https://target.example/a"),),
        vuln_class="XSS",
    )
    room.browser_available = True
    room.on_target = True
    room.seen = True

    failed = await room.judge(
        status="completed",
        verdict="reproduced",
        summary="it worked",
        traffic_enabled=True,
        replay_probe=None,
        owner="retest-51",
    )
    assert not failed.confirmed
    assert "replay attribution" in failed.detail

    observed = []

    async def replay(method, url, owner, started_at):
        observed.append((method, url, owner, started_at))
        return True

    passed = await room.judge(
        status="completed",
        verdict="reproduced",
        summary="it worked",
        traffic_enabled=True,
        replay_probe=replay,
        owner="retest-51",
    )
    assert passed.confirmed
    assert passed.replayed is True
    assert passed.browser_marker_seen is True
    assert observed[0][:3] == (
        "GET",
        "https://target.example/a",
        "retest-51",
    )


@pytest.mark.asyncio
async def test_judge_rejects_unrecorded_replay_or_missing_browser_marker():
    room = CleanRoomRun.from_bindings(
        (_binding("proof", "https://target.example/a"),),
        vuln_class="XSS",
    )
    room.browser_available = True

    async def no_replay(*_args):
        return False

    no_send = await room.judge(
        status="completed",
        verdict="reproduced",
        summary="reported",
        traffic_enabled=True,
        replay_probe=no_replay,
        owner="retest-10",
    )
    assert not no_send.confirmed
    assert "no such request was recorded" in no_send.detail

    async def replay(*_args):
        return True

    no_marker = await room.judge(
        status="completed",
        verdict="reproduced",
        summary="reported",
        traffic_enabled=True,
        replay_probe=replay,
        owner="retest-10",
    )
    assert not no_marker.confirmed
    assert no_marker.browser_marker_seen is False


@pytest.mark.asyncio
async def test_judge_reports_unchecked_signals_when_capture_or_browser_is_unavailable():
    room = CleanRoomRun.from_bindings(
        (_binding("proof", "https://target.example/a"),),
        vuln_class="XSS",
    )
    judgement = await room.judge(
        status="completed",
        verdict="reproduced",
        summary="reported",
        traffic_enabled=False,
        replay_probe=None,
        owner="retest-10",
    )
    assert judgement.confirmed
    assert not judgement.replayed
    assert "traffic capture was off" in judgement.detail
    assert "no browser was available" in judgement.detail


class FakeRetestStore:
    def __init__(self, retest):
        self.retest = retest
        self.context_calls = []
        self.settlements = []

    async def clean_room_context_for_conversation(
        self,
        conversation_id,
        blob_store,
        *,
        traffic_store=None,
        browser_check=None,
    ):
        self.context_calls.append((conversation_id, blob_store, traffic_store, browser_check))
        return {"clean_room": True, "browser_check": browser_check}

    async def for_conversation(self, conversation_id):
        return self.retest if conversation_id == self.retest.conversation_id else None

    async def settle_clean_room(self, retest_id, passed, detail):
        self.settlements.append((retest_id, passed, detail))
        return passed


@pytest.mark.asyncio
async def test_registry_requires_active_conversation_and_attaches_browser_check():
    registry = CleanRoomSessionRegistry()
    store = FakeRetestStore(
        SimpleNamespace(
            id=72,
            conversation_id=51,
            status="running",
            verdict="",
            summary="",
            error="",
        )
    )
    with pytest.raises(PermissionError, match="not running"):
        await registry.context_for_conversation(51, store, object())

    room = CleanRoomRun.from_bindings((), vuln_class="XSS")
    room.browser_available = True
    registry.register(51, room)
    context = await registry.context_for_conversation(51, store, object())
    assert context["clean_room"] is True
    assert context["browser_check"]["available"] is True
    assert context["browser_check"]["marker"] == room.marker

    with pytest.raises(ValueError, match="already active"):
        registry.register(51, room)


@pytest.mark.asyncio
async def test_registry_finish_judges_replay_settles_and_unregisters():
    registry = CleanRoomSessionRegistry()
    retest = SimpleNamespace(
        id=72,
        conversation_id=51,
        status="completed",
        verdict="reproduced",
        summary="the expected output appeared",
        error="",
    )
    store = FakeRetestStore(retest)
    binding = _binding("proof", "https://target.example/orders/7")
    room = CleanRoomRun.from_bindings((binding,))
    registry.register(51, room)

    async def replay(method, url, owner, started_at):
        return (
            method == "GET"
            and url == "https://target.example/orders/7"
            and owner == "retest-51"
        )

    judgement = await registry.finish(
        51,
        store,
        traffic_enabled=True,
        replay_probe=replay,
    )
    assert judgement is not None and judgement.confirmed
    assert judgement.replayed
    assert store.settlements == [(72, True, "")]
    assert registry.get(51) is None
    assert await registry.finish(
        51,
        store,
        traffic_enabled=True,
        replay_probe=replay,
    ) is None


@pytest.mark.asyncio
async def test_registry_failure_or_timeout_never_settles_as_confirmed():
    registry = CleanRoomSessionRegistry()
    retest = SimpleNamespace(
        id=73,
        conversation_id=52,
        status="completed",
        verdict="reproduced",
        summary="claimed",
        error="",
    )
    store = FakeRetestStore(retest)
    room = CleanRoomRun.from_bindings((_binding("proof", "https://target.example/a"),))
    registry.register(52, room)

    judgement = await registry.finish(
        52,
        store,
        traffic_enabled=True,
        replay_probe=None,
        timed_out=True,
    )
    assert judgement is not None and not judgement.confirmed
    assert "timed out" in judgement.detail
    assert store.settlements == [(73, False, "clean-room retest timed out")]
    assert registry.get(52) is None


@pytest.mark.asyncio
async def test_bound_retest_tools_hide_finding_and_conversation_ids_from_agent():
    registry = CleanRoomSessionRegistry()
    room = CleanRoomRun.from_bindings((_binding("proof", "https://target.example/a"),))
    registry.register(51, room)
    recorded = []

    class RetestStore:
        async def clean_room_context_for_conversation(
            self,
            conversation_id,
            blob_store,
            *,
            traffic_store=None,
            browser_check=None,
        ):
            assert conversation_id == 51
            return {
                "clean_room": True,
                "constraints": [],
                "browser_check": browser_check,
            }

        async def record_result(
            self,
            conversation_id,
            verdict,
            summary,
            evidence,
            negative_control,
        ):
            recorded.append((
                conversation_id,
                verdict,
                summary,
                evidence,
                negative_control,
            ))

    tools = registry.bind_retest_tools(
        51,
        ToolRegistry([DummyTool("Read"), DummyTool("DeleteFinding")]),
        RetestStore(),
        object(),
        browser_mcp_name="browser",
    )
    context_tool = tools.get("get_finding_retest_context")
    result_tool = tools.get("record_finding_retest_result")
    assert context_tool is not None and result_tool is not None

    context_schema = context_tool.input_schema()
    result_schema = result_tool.input_schema()
    assert context_schema["properties"] == {}
    assert "finding_id" not in result_schema["properties"]
    assert "conversation_id" not in result_schema["properties"]
    assert result_schema["required"] == ["verdict", "summary", "evidence"]

    context_result = await context_tool.call({}, ToolContext())
    assert context_result.is_error is False
    assert '"clean_room":true' in context_result.flatten()

    saved = await result_tool.call(
        {
            "verdict": "reproduced",
            "summary": "The same private invoice was returned.",
            "evidence": "Repeated the request as a second account.",
            "negative_control": "The equivalent benign request returned 403.",
        },
        ToolContext(),
    )
    assert saved.is_error is False
    assert recorded == [(
        51,
        "reproduced",
        "The same private invoice was returned.",
        "Repeated the request as a second account.",
        "The equivalent benign request returned 403.",
    )]

    rejected = await result_tool.call(
        {
            "conversation_id": 99,
            "finding_id": 88,
            "verdict": "fixed",
            "summary": "wrong conversation",
            "evidence": "wrong target",
            "negative_control": "control",
        },
        ToolContext(),
    )
    assert rejected.is_error is True
    assert len(recorded) == 1


@pytest.mark.asyncio
async def test_bound_retest_tools_are_unavailable_after_session_unregister():
    registry = CleanRoomSessionRegistry()
    room = CleanRoomRun.from_bindings(())
    registry.register(51, room)
    registry.unregister(51)

    with pytest.raises(PermissionError, match="not running"):
        registry.bind_retest_tools(
            51,
            ToolRegistry(),
            FakeRetestStore(None),
            object(),
            browser_mcp_name="browser",
        )
