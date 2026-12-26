from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.agents.clean_room import (
    CleanRoomRun,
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
