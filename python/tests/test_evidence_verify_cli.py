from __future__ import annotations

import hashlib
import json
import zipfile

import pytest

from artex.evidence.verify_cli import main


def _report_archive(path):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("report.md", "# Report only\n")
    return path


def test_cli_reports_no_bound_traffic_and_accepts_trusted_pin(tmp_path, capsys):
    path = _report_archive(tmp_path / "report.zip")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    assert main([str(path)]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["outcome"] == "no-bound-traffic"
    assert result["pin"] == "absent"
    assert result["bindings_checked"] == 0

    assert main([str(path), "--expected-sha256", "sha256:" + digest, "--pretty"]) == 3
    output = capsys.readouterr().out
    assert "\n  \"outcome\"" in output
    result = json.loads(output)
    assert result["pin"] == "matched"


def test_cli_distinguishes_failure_from_refusal(tmp_path, capsys):
    bad_zip = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(bad_zip, "w") as archive:
        archive.writestr("../escape.txt", "bad")
    assert main([str(bad_zip)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["outcome"] == "fail"
    assert result["failures"][0]["check"] == "entry-name"

    not_zip = tmp_path / "not.zip"
    not_zip.write_bytes(b"not a zip")
    assert main([str(not_zip)]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["outcome"] == "refused"
    assert result["sha256"]


def test_cli_accepts_limits_and_rejects_non_positive_values(tmp_path, capsys):
    path = _report_archive(tmp_path / "report.zip")
    assert main([
        str(path),
        "--max-archive-bytes", "100000",
        "--max-entries", "5",
        "--max-manifest-bytes", "1000",
        "--max-expanded-bytes", "10000",
    ]) == 3
    capsys.readouterr()

    with pytest.raises(SystemExit) as exc:
        main([str(path), "--max-entries", "0"])
    assert exc.value.code == 2
