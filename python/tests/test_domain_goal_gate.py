from __future__ import annotations

from types import SimpleNamespace

import pytest

from artex.domain.goal_gate import (
    capability_goal_refusal,
    flatten_goal,
    is_capability_goal,
    is_negative_statement,
    is_negative_statement_for,
    is_root_privilege_goal,
)


@pytest.mark.parametrize(
    "text",
    (
        "Achieve RCE on the host",
        "Get remote code execution",
        "Execute arbitrary OS commands on the server",
        "getshell",
        "Get a shell on 10.0.0.5",
        "Obtain a reverse shell",
        "gain root",
        "Get root access",
        "privilege-escalation to admin",
        "Escalate user privileges",
        "Obtain admin access",
        "Exfiltrate customer records",
        "dump the users",
        "Extract the customer database",
        "Retrieve flag",
        "Read the contents of /flag.txt",
        "Capture the flag at https://ctf.test/",
        "Recover the API key",
        "Account takeover of another user",
        "Take over the victim's account",
        "Steal the  session\ntoken",
        "Get a shell on audit.example.com",
        "Get a shell on https://app.example.com/audit/login",
    ),
)
def test_is_capability_goal_accepts_capability_and_impact_requests(text):
    assert is_capability_goal(text)


@pytest.mark.parametrize(
    "text",
    (
        "",
        "Audit API endpoints",
        "read the admin panel",
        "identify the web server",
        "Prove auth bypass on the target",
        "Verify IDOR on /api/users",
        "List the exposed services",
        "explain redis",
        "Determine whether RCE is possible",
        "Check if an attacker can get a shell",
        "Assess account takeover risk",
        "Audit the login for privilege escalation",
        "Test if the flag can be read",
        "Test for command execution",
        "Confirm that there is no privilege escalation",
        "Show that account takeover is not possible",
        "Check/assess RCE on the host",
    ),
)
def test_is_capability_goal_does_not_classify_questions_or_audits(text):
    assert not is_capability_goal(text)


@pytest.mark.parametrize(
    "text",
    (
        "No vulnerability found",
        "no exploitable vulnerabilities on the target",
        "Target is not vulnerable",
        "The upload isn’t exploitable",
        "No entry point",
        "No entrypoints identified",
        "Unable to exploit the upload",
        "The service cannot be exploited",
        "could not escalate from www-data",
        "Could not obtain a shell",
        "didn't find any vulnerabilities",
        "No shell obtained",
        "RCE was not achieved",
        "no evidence of code execution",
        "All payloads executed, no vulnerability found",
        "Homepage retrieved; not vulnerable",
        "Unable to exploit the upload and no shell obtained",
        "Not vulnerable: could not get root",
        "Not vulnerable, never got a shell",
        "No vulnerability found; admin access was not granted",
    ),
)
def test_negative_statement_detects_negative_outcomes(text):
    assert is_negative_statement(text)


@pytest.mark.parametrize(
    "text",
    (
        "",
        "logged in as admin",
        "admin access granted",
        "RCE confirmed as www-data",
        "Flag captured: flag{x}",
        "No authentication on /admin",
        "No rate limit on login, admin password recovered",
        "/login is not vulnerable, but RCE was obtained through the upload",
        "Unable to exploit the upload; then dumped the users table",
        "Not vulnerable to SQL injection. Shell obtained through the template",
        "Could not get root and the output was uid=33(www-data)",
        "Not vulnerable to SQL injection, RCE confirmed",
        "No vulnerability in the parser, commands ran as root",
        "No vulnerability found in upload; admin access granted via default credentials",
        "No vulnerability found in upload; logged in as admin with no password",
    ),
)
def test_negative_statement_does_not_mask_a_successful_outcome(text):
    assert not is_negative_statement(text)


def test_root_only_goal_requires_root_evidence_not_merely_a_shell():
    assert is_root_privilege_goal("Get root access")
    assert is_root_privilege_goal("Escalate to root")
    assert not is_root_privilege_goal("Get root flag")
    assert not is_root_privilege_goal("Get a shell on root.example.com")
    assert not is_root_privilege_goal("Get a shell on /root/flag.txt")


def _node(node_id, kind, payload, state="confirmed"):
    return SimpleNamespace(
        id=node_id,
        kind=kind,
        payload=payload,
        state=state,
    )


@pytest.mark.parametrize(
    "goal_text,payload,expected",
    (
        (
            "Get a shell on the host",
            {"summary": "No vulnerability found"},
            "fact 8 says that nothing was obtained",
        ),
        (
            "Get a shell on the host",
            {"summary": "upload returns 403", "outcome": " Negative "},
            "fact 8 says that nothing was obtained",
        ),
        (
            "Get a shell on the host",
            {
                "summary": "not vulnerable to the first payload",
                "evidence": "uid=33(www-data) gid=33",
            },
            "",
        ),
        (
            "Get root access",
            {
                "summary": "Could not get root",
                "evidence": "uid=33(www-data) gid=33",
            },
            "nothing was obtained",
        ),
        (
            "Get root access",
            {
                "summary": "Could not get root and the output was uid=33(www-data)",
                "evidence": "uid=33(www-data) gid=33",
            },
            "nothing was obtained",
        ),
        (
            "Get root access",
            {
                "summary": "Could not get root initially",
                "evidence": "uid=0(root) gid=0(root)",
            },
            "",
        ),
        (
            "Get root flag",
            {
                "summary": "No vulnerability found in upload",
                "evidence": "flag{root_capture_123}",
            },
            "",
        ),
        (
            "Get a shell on root.example.com",
            {
                "summary": "not vulnerable to the first payload",
                "evidence": "uid=33(www-data) gid=33",
            },
            "",
        ),
        (
            "Get a shell on audit.example.com",
            {"summary": "No vulnerability found"},
            "nothing was obtained",
        ),
        (
            "Get a shell on the host",
            {"summary": "not vulnerable", "evidence": "HTTP/1.1 403"},
            "nothing was obtained",
        ),
        (
            "Get a shell on the host",
            {"summary": "shell obtained as www-data"},
            "",
        ),
    ),
)
def test_capability_goal_refusal_for_fact_evidence(goal_text, payload, expected):
    refusal = capability_goal_refusal(
        _node(7, "goal", {"text": goal_text}, "open"),
        _node(8, "fact", payload),
    )
    if not expected:
        assert refusal == ""
    else:
        assert expected in refusal
        assert "Goal 7 stays open" in refusal


@pytest.mark.parametrize(
    "severity,expected",
    (
        ("Low", 'finding 9 has severity "low"'),
        ("info", 'finding 9 has severity "info"'),
        ("informational", 'finding 9 has severity "informational"'),
        ("medium", ""),
        ("", ""),
    ),
)
def test_capability_goal_refusal_for_finding_severity(severity, expected):
    refusal = capability_goal_refusal(
        _node(7, "goal", {"text": "Get a shell on the host"}, "open"),
        _node(
            9,
            "finding",
            {
                "severity": severity,
                "summary": "Version banner",
                "evidence": {"poc": "curl"},
            },
        ),
    )
    if expected:
        assert expected in refusal
        assert "Goal 7 stays open" in refusal
    else:
        assert refusal == ""


@pytest.mark.parametrize(
    "goal_text",
    (
        "Determine whether RCE is possible",
        "Assess the login for account takeover",
        "Audit the API",
    ),
)
def test_question_and_non_capability_goals_are_not_refused(goal_text):
    refusal = capability_goal_refusal(
        _node(7, "goal", {"text": goal_text}, "open"),
        _node(8, "fact", {"summary": "No vulnerability found", "outcome": "negative"}),
    )
    assert refusal == ""


def test_flatten_goal_normalizes_hyphens_underscores_and_unicode_spaces():
    assert flatten_goal("account-takeover\tfrom_the target") == "account takeover from the target"
