from __future__ import annotations

import gzip
import hashlib
import io
import zlib
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.domain.findings import (
    VERIFICATION_NOT_ASSESSED,
    VERIFICATION_UNVERIFIED,
    VERIFICATION_VERIFIED,
)
from artex.domain.verification import (
    BoundResponse,
    VERIFICATION_MIN_POE,
    VERIFICATION_MIN_QUOTE_RUNES,
    VERIFICATION_READ_CAP,
    _classify_claim,
    _content_encoding,
    _decompress_limited,
    _quote_in_head,
    assess_bound_quotes,
    assess_finding_verification,
    normalize_evidence_text,
    read_bound_response,
    short_verification_quote,
    validate_verification_binding,
)
from artex.evidence.snapshot import traffic_snapshot_id
from artex.persistence.traffic_evidence import (
    FindingTraffic,
    FindingTrafficBinding,
    TrafficEvidenceSnapshot,
)


class MemoryBlobStore:
    def __init__(self, bodies=None, errors=None):
        self.bodies = bodies or {}
        self.errors = errors or {}

    def open_body(self, snapshot, side):
        key = (snapshot.id, side)
        if key in self.errors:
            raise self.errors[key]
        return io.BytesIO(self.bodies[key]), len(self.bodies[key])


def _snapshot(
    body=b"account owner_id: 99 order_id: 7",
    *,
    url="https://api.example.test/orders/7",
    status=200,
    req_head="GET /orders/7 HTTP/1.1\r\nHost: api.example.test\r\n",
    resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
    content_type="application/json",
    rewrite=False,
    rule_ids=(),
):
    snapshot = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id="traffic-1",
        captured_at=1700000000,
        url=url,
        method="GET",
        status=status,
        content_type=content_type,
        req_head=req_head,
        resp_head=resp_head,
        req_hash="a" * 64,
        resp_hash=hashlib.sha256(body).hexdigest(),
        req_len=0,
        resp_len=len(body),
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        rewritten=rewrite,
        rewrite_rule_ids=tuple(rule_ids),
    )
    return TrafficEvidenceSnapshot(
        **{
            field: getattr(snapshot, field)
            for field in snapshot.__dataclass_fields__
            if field != "id"
        },
        id=traffic_snapshot_id(snapshot),
    ), body


def _binding(snapshot, role="proof"):
    return FindingTrafficBinding(
        id=4,
        finding_id=7,
        snapshot_id=snapshot.id,
        role=role,
        note="",
        position=0,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        snapshot=snapshot,
    )


@pytest.mark.parametrize(
    "raw,expected",
    (
        ("  user\tadmin:\r\n x7  ", "user admin: x7"),
        ("Admin  User", "Admin User"),
        ("", ""),
        (" \u00a0A\u2003B\u00a0 ", "A B"),
    ),
)
def test_normalize_evidence_text_collapses_unicode_whitespace(raw, expected):
    assert normalize_evidence_text(raw) == expected


def test_short_verification_quote_caps_and_redacts_cookie_values():
    long = "é" * 100
    assert len(short_verification_quote(long)) == 60
    assert short_verification_quote("Cookie: session=secret; csrf=other") == "Cookie: session=..."


def test_assess_bound_quotes_requires_every_quote_to_match():
    body = BoundResponse(
        status=200,
        reason="OK",
        headers=(),
        raw_text="user admin order 99",
        text="user admin order 99",
    )
    assert assess_bound_quotes(("user admin", "order 99"), [body]) == (
        VERIFICATION_VERIFIED,
        "",
    )
    assert assess_bound_quotes(("user admin", "missing quote"), [body])[0] == VERIFICATION_UNVERIFIED


def test_assess_bound_quotes_status_line_alone_is_not_proof():
    body = BoundResponse(
        status=200,
        reason="OK",
        headers=("Content-Type: application/json",),
        raw_text="",
        text="",
    )
    assert _quote_in_head("HTTP/1.1 200 OK", body) is False
    assert assess_bound_quotes(("HTTP/1.1 200 OK",), [body]) == (
        VERIFICATION_UNVERIFIED,
        "quote not found in bound evidence: HTTP/1.1 200 OK",
    )


def test_quote_in_head_requires_complete_matching_header_line():
    body = BoundResponse(
        status=200,
        reason="OK",
        headers=("Set-Cookie: session=secret; HttpOnly; Secure",),
        raw_text="",
        text="",
    )
    assert _quote_in_head(
        "Set-Cookie: session=secret; HttpOnly; Secure",
        body,
    )
    assert not _quote_in_head("Set-Cookie: session=secret", body)
    assert not _quote_in_head("HTTP/1.1 404 Not Found", body)


def test_callback_receipt_is_claim_only_and_mixed_callback_only_accepts_output():
    snapshot, _ = _snapshot(
        body=b'{"received":true,"output":"owner_id: 99"}',
        url="https://api.example.test/callback",
        status=202,
    )
    body = BoundResponse(
        status=202,
        reason="Accepted",
        headers=(),
        raw_text='{"received":true,"output":"owner_id: 99"}',
        text='{"received":true,"output":"owner_id: 99"}',
    )
    claim = _classify_claim(snapshot, body)
    assert claim.claim_only
    assert assess_bound_quotes(("owner_id: 99",), [claim])[0] == VERIFICATION_UNVERIFIED

    normal_ack_snapshot, _ = _snapshot(
        body=b'{"received":true,"output":"owner_id: 99"}',
        url="https://api.example.test/callback/webhook",
        status=200,
    )
    output_body = BoundResponse(
        status=200,
        reason="OK",
        headers=(),
        raw_text='{"received":true,"output":"owner_id: 99"}',
        text='{"received":true,"output":"owner_id: 99"}',
    )
    mixed = _classify_claim(normal_ack_snapshot, output_body)
    assert mixed.restrict_output
    assert assess_bound_quotes(("owner_id: 99",), [mixed])[0] == VERIFICATION_VERIFIED


def test_beacon_acknowledgement_does_not_prove_target_execution():
    snapshot, _ = _snapshot(
        body=b'{"host":"worker","user":"tester","cwd":"/tmp","cmd":"curl"}',
        url="https://api.example.test/orders/7",
    )
    body = BoundResponse(
        status=200,
        reason="OK",
        headers=(),
        raw_text='{"host":"worker","user":"tester","cwd":"/tmp","cmd":"curl"}',
        text='{"host":"worker","user":"tester","cwd":"/tmp","cmd":"curl"}',
    )
    claim = _classify_claim(snapshot, body)
    assert "telemetry beacon" in claim.claim_only
    assert assess_bound_quotes(("worker",), [claim])[0] == VERIFICATION_UNVERIFIED


def test_nontext_and_truncated_bodies_fail_closed():
    nontext = BoundResponse(
        status=200,
        reason="OK",
        headers=(),
        raw_text="",
        text="",
        non_text=True,
    )
    assert assess_bound_quotes(("wanted quote",), [nontext])[0] == VERIFICATION_NOT_ASSESSED

    truncated = BoundResponse(
        status=200,
        reason="OK",
        headers=(),
        raw_text="partial",
        text="partial",
        truncated=True,
    )
    assert assess_bound_quotes(("not present",), [truncated])[0] == VERIFICATION_NOT_ASSESSED


def test_content_encoding_rejects_unsupported_and_multiple_layers():
    assert _content_encoding("HTTP/1.1 200 OK\r\nContent-Encoding: GZip\r\n") == "gzip"
    with pytest.raises(ValueError, match="unsupported content-encoding"):
        _content_encoding("HTTP/1.1 200 OK\r\nContent-Encoding: compress\r\n")
    with pytest.raises(ValueError, match="more than one compressed layer"):
        _content_encoding("HTTP/1.1 200 OK\r\nContent-Encoding: gzip, br\r\n")


def test_gzip_deflate_and_brotli_decoding_respect_the_decoded_cap():
    plain = b"owner_id: 99"
    gzip_data = gzip.compress(plain)
    decoded, truncated = _decompress_limited(io.BytesIO(gzip_data), "gzip", 100)
    assert decoded == plain and not truncated

    zlib_data = zlib.compress(plain)
    decoded, truncated = _decompress_limited(io.BytesIO(zlib_data), "deflate", 100)
    assert decoded == plain and not truncated

    raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw_data = raw_deflate.compress(plain) + raw_deflate.flush()
    decoded, truncated = _decompress_limited(io.BytesIO(raw_data), "deflate", 100)
    assert decoded == plain and not truncated

    import brotli
    br_data = brotli.compress(plain)
    decoded, truncated = _decompress_limited(io.BytesIO(br_data), "br", 100)
    assert decoded == plain and not truncated

    decoded, truncated = _decompress_limited(
        io.BytesIO(gzip.compress(b"x" * 256)),
        "gzip",
        32,
    )
    assert decoded == b"x" * 32 and truncated


@pytest.mark.asyncio
async def test_read_bound_response_reads_verified_blob_decodes_and_marks_binary():
    snapshot, body = _snapshot(
        body=gzip.compress(b"owner_id: 99"),
        resp_head="HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n",
    )
    blobs = MemoryBlobStore({(snapshot.id, "response"): gzip.compress(b"owner_id: 99")})
    result = await read_bound_response(blobs, snapshot)
    assert result.text == "owner_id: 99"
    assert not result.truncated and not result.non_text

    binary_snapshot, binary_body = _snapshot(body=b"\x00\x01\x02")
    binary_blobs = MemoryBlobStore({(binary_snapshot.id, "response"): binary_body})
    result = await read_bound_response(binary_blobs, binary_snapshot)
    assert result.non_text


def test_validate_verification_binding_checks_snapshot_provenance():
    snapshot, _ = _snapshot()
    binding = _binding(snapshot)
    validate_verification_binding(binding)

    with pytest.raises(ValueError, match="role"):
        validate_verification_binding(SimpleNamespace(
            role="baseline",
            snapshot=snapshot,
            snapshot_id=snapshot.id,
        ))
    with pytest.raises(ValueError, match="identities differ"):
        validate_verification_binding(SimpleNamespace(
            role="proof",
            snapshot=snapshot,
            snapshot_id="different",
        ))


class FakeFindingStore:
    def __init__(self, finding):
        self.finding = finding

    async def get_finding(self, finding_id):
        assert finding_id == self.finding.id
        return self.finding


class FakeTrafficStore:
    def __init__(self, traffic=None, error=None):
        self.traffic = traffic
        self.error = error

    async def get(self, finding_id):
        if self.error:
            raise self.error
        return self.traffic


class FakeDatabase:
    def __init__(self, finding, traffic=None, error=None):
        self._findings = FakeFindingStore(finding)
        self._traffic = FakeTrafficStore(traffic, error)

    def finding_store(self):
        return self._findings

    def finding_traffic_store(self):
        return self._traffic


@pytest.mark.asyncio
async def test_assess_finding_verification_no_binding_poe_short_and_success():
    snapshot, body = _snapshot()
    binding = _binding(snapshot)
    finding = SimpleNamespace(
        id=7,
        vulnclass="idor",
        evidence_version=5,
    )
    empty = FindingTraffic(7, 5, 0, ())
    no_binding = await assess_finding_verification(
        FakeDatabase(finding, empty),
        7,
        4,
        ("owner_id: 99",),
        MemoryBlobStore(),
    )
    assert no_binding.status == VERIFICATION_UNVERIFIED
    assert no_binding.note == "no proof traffic bound"
    assert no_binding.evidence_version == 5

    traffic = FindingTraffic(7, 6, 0, (binding,))
    low_poe = await assess_finding_verification(
        FakeDatabase(finding, traffic),
        7,
        2,
        ("owner_id: 99",),
        MemoryBlobStore(),
    )
    assert low_poe.status == VERIFICATION_UNVERIFIED
    assert low_poe.note == "POE L2 below L3"
    assert low_poe.evidence_version == 6

    short_quote = await assess_finding_verification(
        FakeDatabase(finding, traffic),
        7,
        3,
        ("id: 7",),
        MemoryBlobStore({(snapshot.id, "response"): body}),
    )
    assert short_quote.note == "evidence quote too short"

    verified = await assess_finding_verification(
        FakeDatabase(finding, traffic),
        7,
        3,
        ("owner_id: 99",),
        MemoryBlobStore({(snapshot.id, "response"): body}),
    )
    assert verified.status == VERIFICATION_VERIFIED
    assert verified.evidence_version == 6
    assert verified.has_version


@pytest.mark.asyncio
async def test_assess_finding_verification_unreadable_binding_and_cors_fail_closed():
    snapshot, body = _snapshot()
    binding = _binding(snapshot)
    finding = SimpleNamespace(id=7, vulnclass="idor", evidence_version=1)
    unreadable = await assess_finding_verification(
        FakeDatabase(finding, FindingTraffic(7, 4, 0, (binding,))),
        7,
        3,
        ("owner_id: 99",),
        MemoryBlobStore(errors={(snapshot.id, "response"): OSError("missing body")}),
    )
    assert unreadable.status == VERIFICATION_NOT_ASSESSED
    assert unreadable.note.startswith("evidence body unreadable")

    cors_snapshot, cors_body = _snapshot(
        body=b'{"owner_id":99}',
        req_head="GET / HTTP/1.1\r\nHost: api.example.test\r\nOrigin: https://evil.example\r\n",
        resp_head="HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://other.example\r\n",
    )
    cors_binding = _binding(cors_snapshot)
    cors_finding = SimpleNamespace(id=8, vulnclass="cors misconfiguration", evidence_version=2)
    result = await assess_finding_verification(
        FakeDatabase(cors_finding, FindingTraffic(8, 3, 0, (cors_binding,))),
        8,
        3,
        ("owner_id:99",),
        MemoryBlobStore({(cors_snapshot.id, "response"): cors_body}),
    )
    assert result.status == VERIFICATION_UNVERIFIED
    assert result.note.startswith("CORS proof validation failed")


@pytest.mark.asyncio
async def test_assess_finding_verification_capture_read_failure_is_not_assessed():
    finding = SimpleNamespace(id=7, vulnclass="idor", evidence_version=3)
    result = await assess_finding_verification(
        FakeDatabase(finding, error=OSError("db offline")),
        7,
        3,
        ("owner_id:99",),
        MemoryBlobStore(),
    )
    assert result.status == VERIFICATION_NOT_ASSESSED
    assert result.note.startswith("binding read error")


def test_invalid_poe_and_non_string_quotes_are_rejected():
    snapshot, body = _snapshot()
    finding = SimpleNamespace(id=7, vulnclass="idor", evidence_version=3)
    database = FakeDatabase(finding, FindingTraffic(7, 3, 0, ()))
    import asyncio

    with pytest.raises(ValueError, match="invalid poe_level"):
        asyncio.run(assess_finding_verification(database, 7, 5, (), MemoryBlobStore()))
    with pytest.raises(TypeError, match="evidence quotes"):
        asyncio.run(assess_finding_verification(database, 7, 3, (True,), MemoryBlobStore()))
