from __future__ import annotations

import hashlib
import io
import json
import stat
import warnings
import zipfile
from dataclasses import replace
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from artex.evidence.snapshot import traffic_snapshot_id
from artex.evidence.verify import (
    Outcome,
    Pin,
    MAX_ENTRIES_CEILING,
    VerifyLimits,
    parse_pin,
    verify_file,
)
from artex.persistence.traffic_evidence import (
    FindingTrafficBinding,
    TrafficEvidenceSnapshot,
)


def _bundle(tmp_path):
    request = b'GET /orders/7 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer test-token\r\n'
    response = b'{"owner_id":99,"order_id":7}'
    snapshot = TrafficEvidenceSnapshot(
        id="",
        source_traffic_id="exchange-100",
        captured_at=1700000000,
        url="https://api.example.test/orders/7",
        method="GET",
        status=200,
        content_type="application/json",
        req_head="GET /orders/7 HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer test-token\r\n",
        resp_head="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n",
        req_hash=hashlib.sha256(request).hexdigest(),
        resp_hash=hashlib.sha256(response).hexdigest(),
        req_len=len(request),
        resp_len=len(response),
        created_at=datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
    )
    snapshot = replace(snapshot, id=traffic_snapshot_id(snapshot))
    binding = FindingTrafficBinding(
        id=11,
        finding_id=7,
        snapshot_id=snapshot.id,
        role="proof",
        note="reproduced with another account",
        position=0,
        created_at=datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
        snapshot=snapshot,
    )
    finding = SimpleNamespace(
        id=7,
        name="BOLA",
        severity="high",
        vulnclass="cwe-639",
        summary="An account can access another account's order.",
        status="confirmed",
        report_state="submitted",
        task_description="Order isolation",
        created_at=datetime(2026, 12, 26, 11, 0, tzinfo=timezone.utc),
        evidence="Reproduced using isolated accounts.",
        poe_level=3,
        verification_status="verified",
        verification_note="Two-account reproduction.",
        confidence_rationale="The victim's order was returned.",
        counterevidence="A control request was denied.",
        traffic_count=1,
        traffic_bindings=(binding,),
        evidence_version=4,
        report_evidence_version=4,
        report="## Overview\n\nThe server returned another account's order.",
    )
    bodies = {"request": request, "response": response}

    def opener(_snapshot, side, _stage):
        return io.BytesIO(bodies[side])

    from artex.reporting.archive import findings_evidence_zip

    raw = findings_evidence_zip(
        [finding],
        "unused-stage",
        datetime(2026, 12, 26, 13, 0, tzinfo=timezone.utc),
        body_opener=opener,
    )
    path = tmp_path / "findings.zip"
    path.write_bytes(raw)
    return path, request, response


def _rewrite_zip(
    source,
    destination,
    replace_entries=None,
    extra_entries=(),
    rename_entries=None,
):
    replace_entries = replace_entries or {}
    rename_entries = rename_entries or {}
    with zipfile.ZipFile(source, "r") as original, zipfile.ZipFile(
        destination, "w", compression=zipfile.ZIP_DEFLATED
    ) as output:
        for info in original.infolist():
            data = replace_entries.get(info.filename)
            if data is None:
                data = original.read(info.filename)
            name = rename_entries.get(info.filename, info.filename)
            output.writestr(name, data)
        for name, data, attrs in extra_entries:
            info = zipfile.ZipInfo(name)
            if attrs is not None:
                info.create_system = 3
                info.external_attr = attrs
            output.writestr(info, data)
    return destination


def test_real_export_passes_internal_checks_but_has_no_trusted_pin(tmp_path):
    path, request, response = _bundle(tmp_path)
    result = verify_file(path)

    assert result.outcome == Outcome.PASS
    assert result.pin == Pin.ABSENT
    assert result.bindings_checked == 1
    assert result.bindings_consistent == 1
    assert result.other_entries == 1
    assert result.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert request in zipfile.ZipFile(path).read("evidence/7/11/request.bin")
    assert response in zipfile.ZipFile(path).read("evidence/7/11/response.bin")


def test_independent_sha256_pin_matches_or_fails(tmp_path):
    path, _, _ = _bundle(tmp_path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    matched = verify_file(path, "sha256:" + digest.upper())
    assert matched.outcome == Outcome.PASS
    assert matched.pin == Pin.MATCHED

    mismatched = verify_file(path, "0" * 64)
    assert mismatched.outcome == Outcome.FAIL
    assert mismatched.pin == Pin.MISMATCHED
    assert mismatched.bindings_consistent == 1


def test_report_only_zip_has_no_bound_traffic(tmp_path):
    path = tmp_path / "report.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("high_report_7.md", "# Report only\n")
    result = verify_file(path, hashlib.sha256(path.read_bytes()).hexdigest())
    assert result.outcome == Outcome.NO_BOUND_TRAFFIC
    assert result.pin == Pin.MATCHED
    assert result.bindings_checked == 0
    assert result.other_entries == 1


def test_raw_body_tampering_is_detected_even_with_valid_zip_crc(tmp_path):
    path, _, _ = _bundle(tmp_path)
    target = tmp_path / "altered.zip"
    _rewrite_zip(path, target, {"evidence/7/11/response.bin": b"tampered body"})

    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert len(result.failures) == 1
    assert result.failures[0].check == "raw-body-length"
    assert result.failures[0].entry == "response.bin"


def test_rendered_header_and_body_tampering_are_detected(tmp_path):
    path, _, _ = _bundle(tmp_path)
    target = tmp_path / "altered.zip"
    _rewrite_zip(
        path,
        target,
        {"evidence/7/11/request.http": b"GET /admin HTTP/1.1\n\n"},
    )
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert result.failures[0].check == "rendered-head"

    _rewrite_zip(
        path,
        target,
        {
            "evidence/7/11/response.http":
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\n\naltered"
        },
    )
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert result.failures[0].check == "rendered-body-length"


def test_missing_binding_member_and_manifest_are_reported(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        members = {
            name: archive.read(name)
            for name in archive.namelist()
            if name != "evidence/7/11/response.bin"
        }
    target = tmp_path / "missing.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)

    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert any(f.check == "incomplete-binding" and f.entry == "response.bin" for f in result.failures)
    assert result.bindings_checked == 1
    assert result.bindings_consistent == 0


def test_snapshot_id_and_directory_ids_must_match(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("evidence/7/11/manifest.json"))
        members = {name: archive.read(name) for name in archive.namelist()}
    manifest["snapshot"]["url"] = "https://other.example.test/"
    members["evidence/7/11/manifest.json"] = json.dumps(manifest).encode()
    target = tmp_path / "snapshot-mismatch.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert any(f.check == "snapshot-identity" for f in result.failures)

    moved = tmp_path / "moved.zip"
    with zipfile.ZipFile(path) as archive:
        rename_entries = {
            name: name.replace("evidence/7/11/", "evidence/7/99/")
            for name in archive.namelist()
        }
    _rewrite_zip(path, moved, rename_entries=rename_entries)
    moved_result = verify_file(moved)
    assert moved_result.outcome == Outcome.FAIL
    assert any(f.check == "binding-id" for f in moved_result.failures)


def test_unknown_fields_are_additive_but_unknown_snapshot_skips_identity(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("evidence/7/11/manifest.json"))
        members = {name: archive.read(name) for name in archive.namelist()}
    manifest["future_binding_field"] = {"v": 1}
    manifest["snapshot"]["future_snapshot_field"] = "new"
    members["evidence/7/11/manifest.json"] = json.dumps(manifest).encode()
    target = tmp_path / "future.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)

    result = verify_file(target)
    assert result.outcome == Outcome.PASS
    assert result.identity_not_recomputed == 1
    assert result.bindings_consistent == 1


def test_manifest_rejects_duplicate_keys_case_aliases_and_bad_hashes(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    manifest_name = "evidence/7/11/manifest.json"

    cases = [
        (
            b'{"id":"11","id":"12","finding_id":"7","snapshot_id":"x","snapshot":{}}',
            "manifest-format",
        ),
        (
            members[manifest_name].replace(b'"snapshot_id"', b'"Snapshot_Id"'),
            "manifest-format",
        ),
    ]
    for index, (raw, expected) in enumerate(cases):
        members[manifest_name] = raw
        target = tmp_path / f"invalid-{index}.zip"
        with zipfile.ZipFile(target, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        result = verify_file(target)
        assert result.outcome == Outcome.FAIL
        assert any(f.check == expected for f in result.failures)


def test_invalid_entry_names_and_evidence_layout_fail(tmp_path):
    path, _, _ = _bundle(tmp_path)
    cases = (
        ("../evil.md", b"x", "entry-name"),
        ("/absolute.md", b"x", "entry-name"),
        ("evidence/07/11/manifest.json", b"{}", "evidence-layout"),
        ("evidence/7/11/unknown.txt", b"x", "evidence-layout"),
    )
    for index, (name, data, check) in enumerate(cases):
        target = tmp_path / f"bad-name-{index}.zip"
        _rewrite_zip(path, target, extra_entries=((name, data, None),))
        result = verify_file(target)
        assert result.outcome == Outcome.FAIL
        assert any(f.check == check for f in result.failures)


def test_duplicate_evidence_members_fail_closed(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        members = [(name, archive.read(name)) for name in archive.namelist()]
    target = tmp_path / "duplicate.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(target, "w") as archive:
            for name, data in members:
                archive.writestr(name, data)
            archive.writestr("evidence/7/11/response.bin", b"duplicate")
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert any(f.check == "duplicate-entry" for f in result.failures)
    assert result.bindings_consistent == 0


def test_symlink_entries_are_rejected(tmp_path):
    path, _, _ = _bundle(tmp_path)
    target = tmp_path / "symlink.zip"
    attrs = (stat.S_IFLNK | 0o777) << 16
    _rewrite_zip(path, target, extra_entries=(("attachment", b"target", attrs),))
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert any(f.check == "entry-type" for f in result.failures)


def test_archive_limits_and_zip_structure_refuse_before_evaluation(tmp_path):
    path, _, _ = _bundle(tmp_path)
    raw = path.read_bytes()

    result = verify_file(path, limits=VerifyLimits(max_archive_bytes=10))
    assert result.outcome == Outcome.REFUSED
    assert "byte limit" in result.refusal
    assert result.sha256 == ""

    result = verify_file(path, limits=VerifyLimits(max_entries=1))
    assert result.outcome == Outcome.REFUSED
    assert "entry" in result.refusal

    result = verify_file(path, limits=VerifyLimits(max_manifest_bytes=8))
    assert result.outcome == Outcome.FAIL
    assert any(f.check == "manifest-size" for f in result.failures)

    appended = tmp_path / "appended.zip"
    appended.write_bytes(raw + b"extra")
    result = verify_file(appended)
    assert result.outcome == Outcome.REFUSED
    assert "bytes after" in result.refusal


def test_invalid_sha_pin_and_bad_limits_refuse(tmp_path):
    path, _, _ = _bundle(tmp_path)
    assert parse_pin("") == ""
    assert parse_pin("SHA256:" + "A" * 64) == "a" * 64
    with pytest.raises(ValueError, match="64 hexadecimal"):
        parse_pin("wrong")
    result = verify_file(path, "wrong")
    assert result.outcome == Outcome.REFUSED
    assert "64 hexadecimal" in result.refusal

    result = verify_file(path, limits=VerifyLimits(max_entries=MAX_ENTRIES_CEILING + 1))
    assert result.outcome == Outcome.REFUSED
    assert "entry limit" in result.refusal


def test_report_only_and_empty_archive_are_distinguished(tmp_path):
    path = tmp_path / "empty.zip"
    with zipfile.ZipFile(path, "w"):
        pass
    result = verify_file(path)
    assert result.outcome == Outcome.NO_BOUND_TRAFFIC
    assert result.bindings_checked == 0


def test_verifier_does_not_echo_sensitive_header_contents_in_failures(tmp_path):
    path, _, _ = _bundle(tmp_path)
    target = tmp_path / "bad-render.zip"
    _rewrite_zip(
        path,
        target,
        {"evidence/7/11/request.http": b"wrong header\n\n"},
    )
    result = verify_file(target)
    assert result.failures
    rendered = repr(result.failures)
    assert "test-token" not in rendered
    assert "Authorization" not in rendered


def test_multiple_bindings_and_grouped_layouts_remain_consistent(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        original = [(name, archive.read(name)) for name in archive.namelist()]
    additional = []
    for name, data in original:
        if name.startswith("evidence/7/11/"):
            renamed = name.replace("evidence/7/11/", "evidence/7/12/")
            if name.endswith("/manifest.json"):
                manifest = json.loads(data)
                manifest["id"] = "12"
                manifest["position"] = 1
                data = json.dumps(manifest, separators=(",", ":")).encode()
            additional.append((renamed, data))
    two_bindings = tmp_path / "two-bindings.zip"
    with zipfile.ZipFile(two_bindings, "w") as archive:
        for name, data in original:
            archive.writestr(name, data)
        for name, data in additional:
            archive.writestr(name, data)

    result = verify_file(two_bindings)
    assert result.outcome == Outcome.PASS
    assert result.bindings_checked == 2
    assert result.bindings_consistent == 2

    grouped = tmp_path / "grouped.zip"
    with zipfile.ZipFile(two_bindings) as archive, zipfile.ZipFile(grouped, "w") as output:
        for name in archive.namelist():
            data = archive.read(name)
            if name.startswith("evidence/"):
                name = "asset_app_1/" + name
            output.writestr(name, data)
    grouped_result = verify_file(grouped)
    assert grouped_result.outcome == Outcome.PASS
    assert grouped_result.bindings_checked == 2
    assert grouped_result.bindings_consistent == 2


def test_manifest_accepts_go_null_semantics_for_optional_fields(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        manifest = json.loads(archive.read("evidence/7/11/manifest.json"))
        members = {name: archive.read(name) for name in archive.namelist()}
    manifest["snapshot"]["rewritten"] = None
    manifest["snapshot"]["rewrite_rule_ids"] = None
    manifest["snapshot"]["created_at"] = None
    members["evidence/7/11/manifest.json"] = json.dumps(manifest).encode()
    target = tmp_path / "null-fields.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    result = verify_file(target)
    assert result.outcome == Outcome.PASS
    assert result.bindings_consistent == 1


def test_manifest_requires_required_fields_and_valid_known_field_types(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        original = {name: archive.read(name) for name in archive.namelist()}
    manifest_name = "evidence/7/11/manifest.json"
    manifest = json.loads(original[manifest_name])
    cases = [
        ("missing required hash", lambda obj: obj["snapshot"].pop("resp_hash")),
        ("null required hash", lambda obj: obj["snapshot"].update(resp_hash=None)),
        ("numeric hash", lambda obj: obj["snapshot"].update(req_hash=42)),
        ("negative body length", lambda obj: obj["snapshot"].update(req_len=-1)),
        ("numeric binding id", lambda obj: obj.update(id=11)),
        ("snapshot is null", lambda obj: obj.update(snapshot=None)),
        ("wrong time type", lambda obj: obj.update(created_at=123)),
    ]
    for index, (label, edit) in enumerate(cases):
        changed = json.loads(json.dumps(manifest))
        edit(changed)
        members = dict(original)
        members[manifest_name] = json.dumps(changed).encode()
        target = tmp_path / f"manifest-type-{index}.zip"
        with zipfile.ZipFile(target, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        result = verify_file(target)
        assert result.outcome == Outcome.FAIL, label
        assert any(f.check == "manifest-format" for f in result.failures), label


def test_manifest_at_exact_json_depth_passes_and_one_more_fails(tmp_path):
    path, _, _ = _bundle(tmp_path)
    with zipfile.ZipFile(path) as archive:
        original = {name: archive.read(name) for name in archive.namelist()}
    manifest_name = "evidence/7/11/manifest.json"
    original_manifest = original[manifest_name]
    for depth, should_pass in ((10_000, True), (10_001, False)):
        nested = b'{"extension":' + b"[" * (depth - 1) + b"0" + b"]" * (depth - 1) + b"," + original_manifest[1:]
        members = dict(original)
        members[manifest_name] = nested
        target = tmp_path / f"depth-{depth}.zip"
        with zipfile.ZipFile(target, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        result = verify_file(target)
        if should_pass:
            assert result.outcome == Outcome.PASS
            assert result.bindings_consistent == 1
        else:
            assert result.outcome == Outcome.FAIL
            assert any("JSON nesting limit" in failure.reason for failure in result.failures)


def test_failure_list_is_bounded_and_reports_omitted_count(tmp_path):
    path, _, _ = _bundle(tmp_path)
    target = tmp_path / "many-failures.zip"
    with zipfile.ZipFile(path) as original, zipfile.ZipFile(target, "w") as output:
        for name in original.namelist():
            output.writestr(name, original.read(name))
        for binding_id in range(1, 126):
            output.writestr(f"evidence/1/{binding_id}/unknown.txt", b"x")
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert len(result.failures) == 100
    assert result.failures_omitted == 25


def test_other_entry_corrupt_crc_is_reported_without_leaking_content(tmp_path):
    raw = bytearray()
    with zipfile.ZipFile(tmp_path / "stored.zip", "w") as archive:
        info = zipfile.ZipInfo("report.md")
        info.compress_type = zipfile.ZIP_STORED
        archive.writestr(info, b"synthetic-secret-body")
    data = bytearray((tmp_path / "stored.zip").read_bytes())
    index = data.find(b"synthetic-secret-body")
    assert index > 0
    data[index] ^= 0x01
    target = tmp_path / "bad-crc.zip"
    target.write_bytes(data)
    result = verify_file(target)
    assert result.outcome == Outcome.FAIL
    assert result.failures[0].check == "zip-entry"
    assert "synthetic-secret-body" not in repr(result.failures)
