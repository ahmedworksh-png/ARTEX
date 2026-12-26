from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

from artex.evidence.snapshot import (
    normalize_snapshot,
    traffic_snapshot_id,
    utf8_clean,
    verify_snapshot_id,
)
from artex.persistence.traffic_evidence import TrafficEvidenceSnapshot


def _go_fixture():
    return TrafficEvidenceSnapshot(
        id="ignored",
        source_traffic_id="tr-100",
        captured_at=1700000000,
        url="https://target.example/login",
        method="POST",
        status=200,
        content_type="application/json",
        req_head="POST /login HTTP/1.1\nHost: target.example\n",
        resp_head="HTTP 200\nContent-Type: application/json\n",
        req_hash="a" * 64,
        resp_hash="b" * 64,
        req_len=42,
        resp_len=128,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )


def test_snapshot_id_matches_go_encoding_json_golden():
    # Produced by encoding/json + sha256.Sum256 in the upstream Go layout.
    assert traffic_snapshot_id(_go_fixture()) == (
        "f7707857d8a91acbc844192313db3bddfedf864c1118656b54d8a00e73443f8b"
    )


def test_snapshot_id_ignores_generated_id_created_at_and_rewrite_provenance():
    base = _go_fixture()
    changed = replace(
        base,
        id="another-id",
        created_at=datetime(2024, 1, 1, tzinfo=timezone.utc),
        rewritten=True,
        rewrite_rule_ids=(99, 42, 7),
    )
    assert traffic_snapshot_id(changed) == traffic_snapshot_id(base)


def test_snapshot_id_cleans_nul_and_surrogates_and_matches_go_golden():
    raw = replace(
        _go_fixture(),
        id="",
        source_traffic_id="tr-\x00-1",
        url="https://a.test/?q=<x>&u=\u2028",
        method="GET",
        status=302,
        content_type="text/html",
        req_head="a\x00\udcff",
        resp_head="b",
        req_hash="rh",
        resp_hash="sh",
        req_len=0,
        resp_len=1,
    )
    assert normalize_snapshot(raw).req_head == "a\ufffd"
    assert utf8_clean("left\x00right\ud800middle\udbff\udfff") == (
        "leftright\ufffdmiddle\U0010ffff"
    )
    assert traffic_snapshot_id(raw) == (
        "19c592771b9abcbca0d33ce38b98edbbeb8e03ab7897cff6fa311105e5b7a157"
    )


def test_snapshot_id_uses_go_html_and_line_separator_escaping():
    snap = replace(
        _go_fixture(),
        url="https://target.test/?q=<a>&b=\u2028\u2029",
    )
    from artex.evidence.snapshot import _go_json_snapshot

    encoded = _go_json_snapshot(snap)
    assert b"\\u003c" in encoded
    assert b"\\u003e" in encoded
    assert b"\\u0026" in encoded
    assert b"\\u2028" in encoded
    assert b"\\u2029" in encoded
    assert b"<a>" not in encoded


def test_verify_snapshot_id_rejects_tampered_metadata():
    snap = _go_fixture()
    snap = replace(snap, id=traffic_snapshot_id(snap))
    verify_snapshot_id(snap)
    tampered = replace(snap, status=500)
    try:
        verify_snapshot_id(tampered)
    except ValueError as exc:
        assert "metadata hash mismatch" in str(exc)
    else:
        raise AssertionError("modified snapshot was accepted")
