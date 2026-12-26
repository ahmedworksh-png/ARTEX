from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.reporting.archive import (
    build_findings_evidence_zip,
    findings_evidence_zip,
)


def _finding(id: int, *, name: str = "BOLA", bindings=()):
    return SimpleNamespace(
        id=id,
        severity="high",
        name=name,
        vulnclass="cwe-639",
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
        status="confirmed",
        report_state="submitted",
        task_description="Test task",
        summary="Cross-account read",
        evidence="HTTP evidence",
        poe_level=3,
        verification_status="verified",
        verification_note="reproduced",
        confidence_rationale="victim record returned",
        counterevidence="none",
        traffic_count=len(bindings),
        traffic_bindings=bindings,
        report="## Overview\n\nA test report.",
        evidence_version=5,
        report_evidence_version=5,
    )


def _binding(id: int = 8):
    return SimpleNamespace(
        id=id,
        finding_id=7,
        snapshot=SimpleNamespace(
            id="snapshot-abc",
            url="https://api.example.test/orders/7",
            method="POST",
            status=200,
            req_head="POST /orders/7 HTTP/1.1\r\nHost: api.example.test\r\n",
            resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
            req_hash="a" * 64,
            resp_hash="b" * 64,
            req_len=11,
            resp_len=13,
        ),
        role="proof",
        note="confirmed",
        position=0,
        created_at=datetime(2026, 12, 26, tzinfo=timezone.utc),
    )


def test_findings_zip_contains_markdown_manifest_and_both_body_forms():
    binding = _binding()
    finding = _finding(7, bindings=(binding,))
    bodies = {
        ("request", "stage-x"): b'{"order_id":7}',
        ("response", "stage-x"): b'{"owner_id":99}',
    }
    calls = []

    def open_body(snapshot, side, stage):
        calls.append((snapshot.id, side, stage))
        return io.BytesIO(bodies[(side, stage)])

    raw = findings_evidence_zip(
        [finding],
        "stage-x",
        datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
        body_opener=open_body,
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = set(archive.namelist())
        assert "high_BOLA_7.md" in names
        assert "evidence/7/8/manifest.json" in names
        assert "evidence/7/8/request.http" in names
        assert "evidence/7/8/response.http" in names
        assert "evidence/7/8/request.bin" in names
        assert "evidence/7/8/response.bin" in names

        markdown = archive.read("high_BOLA_7.md").decode("utf-8")
        assert "[Request message](evidence/7/8/request.http)" in markdown
        manifest = json.loads(archive.read("evidence/7/8/manifest.json"))
        assert manifest["id"] == "8"
        assert manifest["finding_id"] == "7"
        assert manifest["role"] == "proof"
        request_http = archive.read("evidence/7/8/request.http")
        assert request_http.startswith(
            b"POST /orders/7 HTTP/1.1\r\nHost: api.example.test\n\n"
        )
        assert request_http.endswith(b'{"order_id":7}')
        assert archive.read("evidence/7/8/request.bin") == b'{"order_id":7}'
        response_http = archive.read("evidence/7/8/response.http")
        assert response_http.startswith(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\n\n")
        assert response_http.endswith(b'{"owner_id":99}')
        assert archive.read("evidence/7/8/response.bin") == b'{"owner_id":99}'
        assert archive.testzip() is None

    assert calls == [
        ("snapshot-abc", "request", "stage-x"),
        ("snapshot-abc", "request", "stage-x"),
        ("snapshot-abc", "response", "stage-x"),
        ("snapshot-abc", "response", "stage-x"),
    ]


def test_findings_zip_requires_body_opener_when_bindings_exist():
    with pytest.raises(ValueError, match="no evidence body opener"):
        findings_evidence_zip(
            [_finding(7, bindings=(_binding(),))],
            "evidence-stage",
            datetime(2026, 12, 26, tzinfo=timezone.utc),
        )


def test_findings_zip_handles_empty_findings_and_duplicate_filenames():
    now = datetime(2026, 12, 26, tzinfo=timezone.utc)
    empty = findings_evidence_zip([], "stage", now)
    with zipfile.ZipFile(io.BytesIO(empty)) as archive:
        assert archive.namelist() == []

    findings = [_finding(1), _finding(2)]
    raw = findings_evidence_zip(findings, "stage", now)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        assert names == ["high_BOLA_1.md", "high_BOLA_2.md"]


def test_build_findings_zip_uses_exclusive_private_file_and_checks_crc(tmp_path):
    path = tmp_path / "findings.zip"
    build_findings_evidence_zip(
        path,
        [_finding(1)],
        "stage",
        datetime(2026, 12, 26, tzinfo=timezone.utc),
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
        assert "high_BOLA_1.md" in archive.namelist()

    with pytest.raises(FileExistsError):
        build_findings_evidence_zip(
            path,
            [_finding(2)],
            "stage",
            datetime(2026, 12, 26, tzinfo=timezone.utc),
        )


def test_findings_zip_rejects_non_binary_evidence_streams():
    finding = _finding(7, bindings=(_binding(),))

    def broken(snapshot, side, stage):
        return io.StringIO("not binary")

    with pytest.raises(TypeError, match="must return bytes"):
        findings_evidence_zip(
            [finding], "stage", datetime(2026, 12, 26, tzinfo=timezone.utc),
            body_opener=broken,
        )
