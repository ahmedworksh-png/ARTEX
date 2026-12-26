from __future__ import annotations

from datetime import datetime, timezone

import pytest

from artex.persistence.better_proof import (
    BETTER_CONTROL_TRAFFIC,
    BETTER_PROOF_TRAFFIC,
    answered_by_host,
    better_proof,
    evidence_url_host,
    finding_hosts_tx,
    improve_finding_proof_tx,
    merge_better_evidence,
    repeats_proof,
)
from artex.persistence.traffic_evidence import (
    FindingTrafficBinding,
    TrafficEvidenceSnapshot,
)


def _binding(
    identifier: str,
    role: str,
    *,
    method: str = "GET",
    url: str = "https://target.local/a?id=1",
    status: int = 200,
    request_hash: str = "request-hash",
    request_head: str = "GET /a HTTP/1.1\nHost: target.local\n",
    response_head: str = "HTTP/1.1 200 OK\n",
    source_id: str | None = None,
):
    snapshot = TrafficEvidenceSnapshot(
        id=identifier,
        source_traffic_id=source_id or f"traffic-{identifier}",
        captured_at=1700000000,
        url=url,
        method=method,
        status=status,
        content_type="text/plain",
        req_head=request_head,
        resp_head=response_head,
        req_hash=request_hash,
        resp_hash="response-hash",
        req_len=10,
        resp_len=20,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    return FindingTrafficBinding(
        id=abs(hash(identifier)) % 100000 + 1,
        finding_id=7,
        snapshot_id=identifier,
        role=role,
        note="",
        position=0,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        snapshot=snapshot,
    )


def _valid_cors_binding(identifier="cors-proof", role="proof", url="https://target.local/api"):
    return _binding(
        identifier,
        role,
        url=url,
        request_head=(
            "GET /api HTTP/1.1\n"
            "Host: target.local\n"
            "Origin: https://evil.example\n"
        ),
        response_head=(
            "HTTP/1.1 200 OK\n"
            "Access-Control-Allow-Origin: https://evil.example\n"
            "Access-Control-Allow-Credentials: true\n"
        ),
    )


def test_evidence_url_host_normalizes_case_and_port():
    assert evidence_url_host("HTTPS://Target.Local.:8443/path") == "target.local"
    assert evidence_url_host("https://user:pass@TARGET.local/a") == "target.local"
    assert evidence_url_host("not a URL") == ""


def test_answered_by_host_requires_response_and_rejects_callback_receipts():
    hosts = {"target.local": True, ".corp.test": True}
    assert answered_by_host(_binding("p", "proof").snapshot, hosts)
    assert answered_by_host(
        _binding("sub", "proof", url="https://api.corp.test/a").snapshot,
        hosts,
    )
    assert not answered_by_host(
        _binding("wrong", "proof", url="https://xtarget.local/a").snapshot,
        hosts,
    )
    assert not answered_by_host(
        _binding(
            "no-response",
            "proof",
            status=0,
            response_head="not an HTTP status line\\n",
        ).snapshot,
        hosts,
    )
    assert not answered_by_host(
        _binding(
            "callback",
            "proof",
            method="POST",
            url="https://target.local/callback",
            status=202,
        ).snapshot,
        hosts,
    )


def test_qualifying_proof_roles_are_explicit_only_and_controls_are_distinct():
    proof = _binding("proof", "proof")
    verification = _binding("verification", "verification")
    supporting = _binding("support", "supporting")
    baseline = _binding("base", "baseline")
    hosts = {"target.local": True}

    result, added = better_proof(
        (),
        (supporting, baseline),
        cors=False,
        hosts=hosts,
    )
    assert result == ()
    assert added == ()

    result, added = better_proof(
        (),
        (proof,),
        cors=False,
        hosts=hosts,
    )
    assert result == (BETTER_PROOF_TRAFFIC,)
    assert added == (proof,)

    result, added = better_proof(
        (),
        (verification,),
        cors=False,
        hosts=hosts,
    )
    assert result == (BETTER_PROOF_TRAFFIC,)
    assert added == (verification,)

    result, added = better_proof(
        (),
        (proof, _binding("control", "baseline", url="https://target.local/control")),
        cors=False,
        hosts=hosts,
    )
    assert result == (BETTER_PROOF_TRAFFIC, BETTER_CONTROL_TRAFFIC)
    assert len(added) == 2


def test_better_proof_adds_control_only_if_same_host_and_request_differs():
    proof = _binding("proof", "proof")
    exact_replay = _binding(
        "same-request",
        "baseline",
        method=proof.snapshot.method,
        url=proof.snapshot.url,
        request_hash=proof.snapshot.req_hash,
        request_head=proof.snapshot.req_head,
    )
    other_host = _binding(
        "other-host",
        "baseline",
        url="https://elsewhere.local/control",
    )
    different_request = _binding(
        "distinct-control",
        "baseline",
        url="https://target.local/control",
        request_hash="another-hash",
        request_head="GET /control HTTP/1.1\nHost: target.local\n",
    )
    hosts = {"target.local": True}

    result, added = better_proof((), (proof, exact_replay), cors=False, hosts=hosts)
    assert result == (BETTER_PROOF_TRAFFIC,)
    assert added == (proof,)

    result, added = better_proof((), (proof, other_host), cors=False, hosts=hosts)
    assert result == (BETTER_PROOF_TRAFFIC,)
    assert added == (proof,)

    result, added = better_proof(
        (proof,),
        (proof, different_request),
        cors=False,
        hosts=hosts,
    )
    assert result == (BETTER_CONTROL_TRAFFIC,)
    assert added == (different_request,)


def test_better_proof_does_not_repeat_existing_proof_or_control():
    proof = _binding("proof", "proof")
    control = _binding(
        "control",
        "baseline",
        url="https://target.local/control",
        request_hash="control-hash",
    )
    hosts = {"target.local": True}
    result, added = better_proof(
        (proof, control),
        (proof, control, _binding("extra", "proof", url="https://target.local/extra")),
        cors=False,
        hosts=hosts,
    )
    assert result == ()
    assert added == ()

    assert repeats_proof(
        _binding(
            "repeat",
            "baseline",
            method=proof.snapshot.method,
            url=proof.snapshot.url,
            request_hash=proof.snapshot.req_hash,
            request_head=proof.snapshot.req_head,
        ),
        (proof,),
        cors=False,
        hosts=hosts,
    )
    assert repeats_proof(
        _binding("different-host-control", "baseline", url="https://elsewhere.local/"),
        (proof,),
        cors=False,
        hosts=hosts,
    )


def test_cors_findings_require_valid_browser_cors_headers_for_proof():
    hosts = {"target.local": True}
    invalid = _binding("invalid-cors", "proof")
    valid = _valid_cors_binding()
    baseline = _binding("base", "baseline", url="https://target.local/control")

    result, added = better_proof(
        (),
        (invalid, baseline),
        cors=True,
        hosts=hosts,
    )
    assert result == ()
    assert added == ()

    result, added = better_proof(
        (),
        (valid,),
        cors=True,
        hosts=hosts,
    )
    assert result == (BETTER_PROOF_TRAFFIC,)
    assert added == (valid,)

    result, added = better_proof(
        (),
        (valid, baseline),
        cors=True,
        hosts=hosts,
    )
    assert result == (BETTER_PROOF_TRAFFIC, BETTER_CONTROL_TRAFFIC)
    assert added == (valid, baseline)


@pytest.mark.parametrize(
    "vuln_class",
    ("CORS", "cors misconfiguration", "cors_misconfiguration"),
)
def test_better_proof_cors_detection_is_exact_token_based(vuln_class):
    from artex.domain.cors import is_cors_finding

    assert is_cors_finding(vuln_class)
    assert not is_cors_finding("course injection")


def test_merge_better_evidence_keeps_old_text_and_avoids_duplicate_report():
    proof = _binding("proof", "proof", source_id="traffic-proof")
    now = datetime(2026, 12, 24, 23, 0, tzinfo=timezone.utc)
    merged = merge_better_evidence(
        "  original evidence  ",
        "second proof",
        (proof,),
        now=now,
    )
    assert merged.startswith(
        "original evidence\n\n"
        "### Better proof from a later report (2026-12-24)\n"
    )
    assert (
        "- proof: GET https://target.local/a?id=1, HTTP 200 "
        "(traffic traffic-proof)"
    ) in merged
    assert merged.endswith("second proof")

    repeated = merge_better_evidence(
        "original evidence\nsecond proof",
        "second proof",
        (proof,),
        now=now,
    )
    assert repeated.count("second proof") == 1


def test_merge_better_evidence_cleans_nul_and_caps_new_report_at_8000_runes():
    proof = _binding("proof", "proof")
    merged = merge_better_evidence(
        "old",
        "new\x00" + "x" * 9000,
        (proof,),
        now=datetime(2026, 12, 24, tzinfo=timezone.utc),
    )
    assert "\x00" not in merged
    added_text = merged.split("\n\n")[-1]
    assert len(added_text) == 8000


class BetterProofConnection:
    def __init__(self, *, finding, assets=()):
        self.finding = finding
        self.assets = tuple(assets)
        self.calls = []

    async def fetchrow(self, query, *args):
        self.calls.append(("fetchrow", query, args))
        if "FROM findings" in query:
            return self.finding
        return None

    async def fetch(self, query, *args):
        self.calls.append(("fetch", query, args))
        if "FROM findings AS f" in query or "FROM findings f" in query:
            return self.assets
        return []

    async def execute(self, query, *args):
        self.calls.append(("execute", query, args))
        return "UPDATE 1"


@pytest.mark.asyncio
async def test_finding_hosts_uses_assets_previous_traffic_and_report_urls():
    before = (
        _binding("old", "proof", url="https://prior.local/a"),
    )
    connection = BetterProofConnection(
        finding=None,
        assets=(
            {
                "type": "root_domain",
                "domain": "corp.test",
                "ip": "",
                "url": "",
                "bound_domains": '["bound.test"]',
            },
        ),
    )
    hosts = await finding_hosts_tx(
        connection,
        7,
        before,
        "Observed https://report.local/path and https://second.local/",
    )
    assert hosts == {
        ".corp.test": True,
        "corp.test": True,
        "bound.test": True,
        "prior.local": True,
        "report.local": True,
        "second.local": True,
    }


@pytest.mark.asyncio
async def test_improve_finding_proof_updates_evidence_and_graph_payload_atomically():
    old = _binding("old", "supporting")
    proof = _binding("new", "proof", url="https://target.local/payload")
    control = _binding(
        "control",
        "baseline",
        url="https://target.local/control",
        request_hash="control-hash",
    )
    connection = BetterProofConnection(
        finding={
            "status": "confirmed",
            "vulnclass": "idor",
            "summary": "Issue at https://target.local/summary",
            "evidence": "original evidence",
            "node_id": 123,
        },
        assets=(
            {
                "type": "http_service",
                "domain": "target.local",
                "ip": "",
                "url": "https://target.local/",
                "bound_domains": [],
            },
        ),
    )
    result = await improve_finding_proof_tx(
        connection,
        7,
        (old,),
        (old, proof, control),
        "additional reproduction",
        now=datetime(2026, 12, 24, tzinfo=timezone.utc),
    )
    assert result == (BETTER_PROOF_TRAFFIC, BETTER_CONTROL_TRAFFIC)
    finding_update = next(
        call for call in connection.calls
        if call[0] == "execute" and "UPDATE findings SET evidence" in call[1]
    )
    graph_update = next(
        call for call in connection.calls
        if call[0] == "execute" and "jsonb_set(payload" in call[1]
    )
    assert finding_update[2][0] == 7
    assert "original evidence" in finding_update[2][1]
    assert "additional reproduction" in finding_update[2][1]
    assert graph_update[2] == (123, finding_update[2][1])


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ("false_positive", "duplicate", "ignored", "fixed", "resolved"))
async def test_improve_finding_proof_does_not_change_closed_findings(status):
    connection = BetterProofConnection(
        finding={
            "status": status,
            "vulnclass": "idor",
            "summary": "",
            "evidence": "original",
            "node_id": 123,
        }
    )
    proof = _binding("proof", "proof")
    result = await improve_finding_proof_tx(
        connection,
        7,
        (),
        (proof,),
        "new",
    )
    assert result == ()
    assert not any(
        call[0] == "execute" and (
            "UPDATE findings SET evidence" in call[1]
            or "jsonb_set(payload" in call[1]
        )
        for call in connection.calls
    )


@pytest.mark.asyncio
async def test_improve_finding_proof_without_materially_better_binding_is_noop():
    connection = BetterProofConnection(
        finding={
            "status": "confirmed",
            "vulnclass": "idor",
            "summary": "",
            "evidence": "original",
            "node_id": 123,
        },
        assets=(
            {
                "type": "http_service",
                "domain": "target.local",
                "ip": "",
                "url": "https://target.local/",
                "bound_domains": [],
            },
        ),
    )
    supporting = _binding("support", "supporting")
    result = await improve_finding_proof_tx(
        connection,
        7,
        (),
        (supporting,),
        "new",
    )
    assert result == ()
    assert not any(
        call[0] == "execute" and "UPDATE findings SET evidence" in call[1]
        for call in connection.calls
    )
