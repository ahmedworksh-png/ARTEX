"""Safe ZIP construction for finding Markdown and linked HTTP evidence."""
from __future__ import annotations

import dataclasses
import io
import json
import os
import zipfile
from collections.abc import Callable, Mapping, Sequence
from datetime import date, datetime
from enum import Enum
from typing import Any, BinaryIO

from artex.reporting.exports import finding_filename
from artex.reporting.finding_markdown import single_finding_markdown


BodyOpener = Callable[[Any, str, str], bytes | bytearray | BinaryIO]


def _get(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


def _json_value(value: Any) -> Any:
    if dataclasses.is_dataclass(value):
        return _json_value(dataclasses.asdict(value))
    if isinstance(value, Mapping):
        return {
            str(key): (
                str(item) if str(key) in {"id", "finding_id"}
                and isinstance(item, int) and not isinstance(item, bool)
                else _json_value(item)
            )
            for key, item in value.items()
        }
    if hasattr(value, "__dict__"):
        return _json_value(vars(value))
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _bindings(finding: Any) -> tuple[Any, ...]:
    return tuple(_get(finding, "traffic_bindings", ()) or ())


def _copy_opened_body(
    archive: zipfile.ZipFile,
    path: str,
    snapshot: Any,
    side: str,
    stage: str,
    opener: BodyOpener,
    *,
    head: bool,
) -> None:
    body = opener(snapshot, side, stage)
    close = getattr(body, "close", None)
    try:
        with archive.open(path, "w") as destination:
            if head:
                header = _get(snapshot, "req_head" if side == "request" else "resp_head", "") or ""
                if isinstance(header, bytes):
                    header = header.decode("utf-8", errors="replace")
                destination.write(str(header).rstrip("\r\n").encode("utf-8") + b"\n\n")
            if isinstance(body, (bytes, bytearray)):
                destination.write(body)
            elif hasattr(body, "read"):
                while chunk := body.read(64 * 1024):
                    if not isinstance(chunk, (bytes, bytearray)):
                        raise TypeError("evidence body streams must return bytes")
                    destination.write(chunk)
            else:
                raise TypeError("body_opener must return bytes or a binary stream")
    finally:
        if callable(close):
            close()


def _unique_markdown_name(base: str, used: dict[str, int]) -> str:
    count = used.get(base, 0)
    used[base] = count + 1
    if count == 0:
        return base
    stem = base[:-3] if base.endswith(".md") else base
    return f"{stem}-{count + 1}.md"


def findings_evidence_zip(
    findings: Sequence[Any],
    stage: str,
    generated_at: datetime,
    *,
    body_opener: BodyOpener | None = None,
) -> bytes:
    """Create an in-memory findings ZIP with Markdown and evidence files.

    body_opener(snapshot, side, stage) must return immutable raw body bytes or a
    binary stream for the named request/response side. A missing opener is an
    error when a finding has traffic bindings; evidence is never silently omitted.
    """
    output = io.BytesIO()
    used: dict[str, int] = {}
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for finding in findings:
            base = finding_filename(finding)
            markdown_name = _unique_markdown_name(base, used)
            archive.writestr(
                markdown_name,
                single_finding_markdown(finding, generated_at).encode("utf-8"),
            )
            bindings = _bindings(finding)
            if bindings and body_opener is None:
                raise ValueError(
                    f"finding {int(_get(finding, 'id', 0) or 0)} has traffic bindings "
                    "but no evidence body opener was supplied"
                )
            finding_id = int(_get(finding, "id", 0) or 0)
            for binding in bindings:
                binding_id = int(_get(binding, "id", 0) or 0)
                prefix = f"evidence/{finding_id}/{binding_id}/"
                snapshot = _get(binding, "snapshot", {}) or {}
                manifest = _json_value(binding)
                archive.writestr(
                    prefix + "manifest.json",
                    (json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"),
                )
                assert body_opener is not None
                for side in ("request", "response"):
                    _copy_opened_body(
                        archive, prefix + side + ".http", snapshot, side, stage,
                        body_opener, head=True,
                    )
                    _copy_opened_body(
                        archive, prefix + side + ".bin", snapshot, side, stage,
                        body_opener, head=False,
                    )

    data = output.getvalue()
    with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
        bad_member = archive.testzip()
        if bad_member is not None:
            raise zipfile.BadZipFile(f"CRC verification failed for {bad_member}")
        for member in archive.infolist():
            with archive.open(member, "r") as stream:
                while stream.read(64 * 1024):
                    pass
    return data


def build_findings_evidence_zip(
    path: str | os.PathLike[str],
    findings: Sequence[Any],
    stage: str,
    generated_at: datetime,
    *,
    body_opener: BodyOpener | None = None,
) -> None:
    """Create an exclusive 0600 archive, fsync it, and verify every ZIP member."""
    data = findings_evidence_zip(
        findings, stage, generated_at, body_opener=body_opener
    )
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    descriptor = os.open(os.fspath(path), flags, 0o600)
    with os.fdopen(descriptor, "wb", closefd=True) as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())

    with zipfile.ZipFile(path, "r") as archive:
        bad_member = archive.testzip()
        if bad_member is not None:
            raise zipfile.BadZipFile(f"CRC verification failed for {bad_member}")
        for member in archive.infolist():
            with archive.open(member, "r") as stream:
                while stream.read(64 * 1024):
                    pass
