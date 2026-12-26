"""Offline verifier for ARTEX finding evidence ZIPs.

A pass means only that the bindings present in the archive are internally
consistent. Authenticity requires a SHA-256 obtained through an independent,
trusted channel; without it the pin is reported as absent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import struct
import sys
import threading
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from json.scanner import py_make_scanner
from typing import Any, BinaryIO

from artex.evidence.snapshot import traffic_snapshot_id

MAX_ENTRIES_CEILING = 65_534
MAX_FAILURES = 100
MAX_JSON_DEPTH = 10_000
_JSON_PARSE_LOCK = threading.RLock()
DIR_BYTES_PER_ENTRY = 512
EVIDENCE_FILES = (
    "manifest.json",
    "request.http",
    "request.bin",
    "response.http",
    "response.bin",
)
_SNAPSHOT_KEYS = (
    "id", "source_traffic_id", "captured_at", "url", "method", "status",
    "content_type", "req_head", "resp_head", "req_hash", "resp_hash",
    "req_len", "resp_len", "rewritten", "rewrite_rule_ids", "created_at",
)
_SNAPSHOT_REQUIRED = ("id", "req_hash", "resp_hash", "req_len", "resp_len")
_MANIFEST_KEYS = (
    "id", "finding_id", "snapshot_id", "role", "note", "position",
    "created_at", "snapshot",
)
_MANIFEST_REQUIRED = ("id", "finding_id", "snapshot_id", "snapshot")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[1-9][0-9]*$")


@dataclass(frozen=True, slots=True)
class VerifyLimits:
    max_archive_bytes: int = 1 << 30
    max_entries: int = 20_000
    max_manifest_bytes: int = 4 << 20
    max_expanded_bytes: int = 4 << 30

    def validate(self) -> None:
        if self.max_archive_bytes <= 0 or self.max_archive_bytes > (1 << 32) - 2:
            raise ValueError("archive size limit is outside the classic ZIP bounds")
        if self.max_entries <= 0 or self.max_entries > MAX_ENTRIES_CEILING:
            raise ValueError(f"entry limit must be between 1 and {MAX_ENTRIES_CEILING}")
        if self.max_manifest_bytes <= 0:
            raise ValueError("manifest size limit must be positive")
        if self.max_expanded_bytes <= 0:
            raise ValueError("expanded size limit must be positive")


class Pin(str, Enum):
    MATCHED = "matched"
    MISMATCHED = "mismatched"
    ABSENT = "absent"


class Outcome(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NO_BOUND_TRAFFIC = "no-bound-traffic"
    REFUSED = "refused"


@dataclass(frozen=True, slots=True)
class VerifyFailure:
    finding_id: str = ""
    binding_id: str = ""
    entry: str = ""
    check: str = ""
    reason: str = ""


@dataclass(slots=True)
class VerifyResult:
    outcome: Outcome = Outcome.REFUSED
    refusal: str = ""
    sha256: str = ""
    archive_bytes: int = 0
    pin: Pin = Pin.ABSENT
    entries: int = 0
    other_entries: int = 0
    bindings_checked: int = 0
    bindings_consistent: int = 0
    identity_not_recomputed: int = 0
    failures: list[VerifyFailure] = field(default_factory=list)
    failures_omitted: int = 0

    def fail(self, failure: VerifyFailure) -> None:
        if len(self.failures) >= MAX_FAILURES:
            self.failures_omitted += 1
        else:
            self.failures.append(failure)


@dataclass(slots=True)
class _Group:
    directory: str
    finding_id: str
    binding_id: str
    files: dict[str, zipfile.ZipInfo] = field(default_factory=dict)
    duplicate: bool = False


class _DuplicateJSONKey(ValueError):
    pass


def parse_pin(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if value[:7].lower() == "sha256:":
        value = value[7:]
    value = value.lower()
    if not _SHA256_RE.fullmatch(value):
        raise ValueError("expected SHA-256 must be 64 hexadecimal digits")
    return value


def _quote(value: str) -> str:
    raw = value.encode("utf-8", "replace")
    if len(raw) > 200:
        raw = raw[:200]
        value = raw.decode("utf-8", "ignore") + "..."
    return json.dumps(value, ensure_ascii=True)


def _safe_entry_name(name: str, utf8_flag: bool) -> str:
    if not name:
        return "entry name is empty, absolute or uses a backslash"
    if not utf8_flag and any(ord(char) > 0x7F for char in name):
        return "entry name is not valid UTF-8"
    if name.startswith("/") or "\\" in name:
        return "entry name is empty, absolute or uses a backslash"
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in name):
        return "entry name contains a control character"
    trimmed = name[:-1] if name.endswith("/") else name
    if not trimmed:
        return "entry name has an empty, '.' or '..' path segment"
    if any(segment in ("", ".", "..") for segment in trimmed.split("/")):
        return "entry name has an empty, '.' or '..' path segment"
    return ""


def _positive_id(value: str) -> bool:
    if not _ID_RE.fullmatch(value):
        return False
    try:
        number = int(value)
    except ValueError:
        return False
    return number <= (1 << 63) - 1 and str(number) == value


def _is_evidence_path(segments: list[str]) -> bool:
    return (
        len(segments) >= 4
        and segments[-4] == "evidence"
        and _positive_id(segments[-3])
        and _positive_id(segments[-2])
        and segments[-1] in EVIDENCE_FILES
    )


def _preflight(file: BinaryIO, size: int, limits: VerifyLimits) -> None:
    eocd_len = 22
    if size < eocd_len:
        raise ValueError("not a ZIP archive: too short")
    tail_length = min(size, eocd_len + 65_535)
    file.seek(size - tail_length)
    tail = file.read(tail_length)
    signature = b"PK\x05\x06"
    at = tail.rfind(signature)
    if at < 0 or at + eocd_len > len(tail):
        raise ValueError("not a ZIP archive: no end-of-central-directory record")
    record = tail[at:]
    comment_length = struct.unpack_from("<H", record, 20)[0]
    if comment_length + eocd_len != len(record):
        raise ValueError("unsupported ZIP: bytes after the end-of-central-directory record")

    disk_no, dir_disk, disk_entries, records, directory_size, directory_offset = struct.unpack_from(
        "<HHHHII", record, 4
    )
    has_zip64_locator = (
        at >= 20 and tail[at - 20:at - 16] == b"PK\x06\x07"
    )
    if (
        has_zip64_locator
        or records == 0xFFFF
        or directory_size == 0xFFFFFFFF
        or directory_offset == 0xFFFFFFFF
    ):
        raise ValueError("unsupported ZIP: ZIP64 archives are outside the verifier's bounds")
    if disk_no != 0 or dir_disk != 0 or disk_entries != records:
        raise ValueError("unsupported ZIP: multi-disk archive")
    if records > limits.max_entries:
        raise ValueError(
            f"archive declares {records} entries, over the {limits.max_entries} entry limit"
        )
    eocd_offset = size - len(record)
    if directory_offset + directory_size != eocd_offset:
        raise ValueError(
            "unsupported ZIP: central directory does not end at the end-of-central-directory record"
        )
    if directory_size > records * DIR_BYTES_PER_ENTRY:
        raise ValueError(
            f"unsupported ZIP: central directory is larger than {DIR_BYTES_PER_ENTRY} bytes per entry"
        )
    file.seek(0)


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateJSONKey(f"manifest repeats the key {_quote(key)}")
        out[key] = value
    return out


def _json_depth(raw: bytes) -> int:
    depth = 0
    maximum = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            maximum = max(maximum, depth)
        elif byte in (0x7D, 0x5D):
            depth -= 1
    return maximum


def _classify_keys(
    obj: dict[str, Any],
    known: tuple[str, ...],
    required: tuple[str, ...],
    what: str,
) -> int:
    unknown = 0
    for key in obj:
        exact = key in known
        for expected in known:
            if key != expected and key.casefold() == expected.casefold():
                raise ValueError(
                    f"{what} field {_quote(key)} is ambiguous; expected {expected}"
                )
        if not exact:
            unknown += 1
    for key in required:
        if key not in obj or obj[key] is None:
            raise ValueError(f"{what} is missing required field {key}")
    return unknown


def _require_string(obj: dict[str, Any], key: str, *, default: str = "") -> str:
    value = obj.get(key, default)
    if not isinstance(value, str):
        raise ValueError(f"snapshot field {key} must be a string")
    return value


def _require_int(obj: dict[str, Any], key: str, *, default: int = 0) -> int:
    value = obj.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"snapshot field {key} must be an integer")
    if value < -(1 << 63) or value > (1 << 63) - 1:
        raise ValueError(f"snapshot field {key} is outside int64")
    return value


def _validate_time_field(obj: dict[str, Any], key: str) -> None:
    value = obj.get(key)
    if value is None:
        return
    if not isinstance(value, str):
        raise ValueError(f"manifest field {key} must be a timestamp string")
    # Go time.Time.UnmarshalJSON accepts RFC3339 timestamps, including offsets.
    try:
        from datetime import datetime

        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"manifest field {key} must be an RFC3339 timestamp") from exc


def _loads_bounded_json(raw: bytes) -> Any:
    """Decode JSON with the same 10,000-level bound as Go's encoding/json."""
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("manifest is not valid JSON") from exc

    def reject_constant(value: str) -> Any:
        raise ValueError(f"manifest is not valid JSON: invalid constant {value}")

    with _JSON_PARSE_LOCK:
        previous_limit = sys.getrecursionlimit()
        try:
            # The stdlib C scanner has a fixed ~1,000-level recursion ceiling.
            # Its pure-Python scanner respects the interpreter's configured
            # limit, so we can safely match Go's 10,000-level contract here.
            if previous_limit < MAX_JSON_DEPTH * 3 + 100:
                sys.setrecursionlimit(MAX_JSON_DEPTH * 3 + 100)
            decoder = json.JSONDecoder(
                object_pairs_hook=_object_pairs,
                parse_constant=reject_constant,
            )
            decoder.scan_once = py_make_scanner(decoder)
            value, end = decoder.raw_decode(source)
            if source[end:].strip():
                raise ValueError("manifest has data after the JSON object")
            return value
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise ValueError("manifest is not valid JSON") from exc
        finally:
            if sys.getrecursionlimit() != previous_limit:
                sys.setrecursionlimit(previous_limit)


def _parse_manifest(raw: bytes) -> tuple[dict[str, Any], dict[str, Any], bool]:
    if _json_depth(raw) > MAX_JSON_DEPTH:
        raise ValueError(f"manifest exceeds the JSON nesting limit of {MAX_JSON_DEPTH}")
    try:
        top = _loads_bounded_json(raw)
    except _DuplicateJSONKey:
        raise
    if not isinstance(top, dict):
        raise ValueError("manifest is not a JSON object")
    _classify_keys(top, _MANIFEST_KEYS, _MANIFEST_REQUIRED, "manifest")

    for key in ("id", "finding_id", "snapshot_id"):
        if not isinstance(top[key], str):
            raise ValueError(f"manifest field {key} must be a string")
    for key in ("role", "note"):
        if key in top and top[key] is not None and not isinstance(top[key], str):
            raise ValueError(f"manifest field {key} must be a string")
    if "position" in top and top["position"] is not None:
        value = top["position"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("manifest field position must be an integer")
    _validate_time_field(top, "created_at")

    snap = top["snapshot"]
    if not isinstance(snap, dict):
        raise ValueError("manifest field snapshot must be an object")
    unknown = _classify_keys(snap, _SNAPSHOT_KEYS, _SNAPSHOT_REQUIRED, "snapshot")
    # Match encoding/json struct decoding: every known field supplied must have
    # the field's declared type, even when unknown additive fields are present.
    for key in (
        "id", "source_traffic_id", "url", "method", "content_type",
        "req_head", "resp_head", "req_hash", "resp_hash",
    ):
        if key in snap and snap[key] is not None and not isinstance(snap[key], str):
            raise ValueError(f"snapshot field {key} must be a string")
    for key in ("captured_at", "status", "req_len", "resp_len"):
        if key in snap:
            value = snap[key]
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"snapshot field {key} must be an integer")
            if value < -(1 << 63) or value > (1 << 63) - 1:
                raise ValueError(f"snapshot field {key} is outside int64")
    if "rewritten" in snap and snap["rewritten"] is not None and not isinstance(snap["rewritten"], bool):
        raise ValueError("snapshot field rewritten must be a boolean")
    if "rewrite_rule_ids" in snap and snap["rewrite_rule_ids"] is not None:
        ids = snap["rewrite_rule_ids"]
        if not isinstance(ids, list) or any(
            isinstance(item, bool) or not isinstance(item, int)
            or item < -(1 << 63) or item > (1 << 63) - 1
            for item in ids
        ):
            raise ValueError("snapshot field rewrite_rule_ids must be an int64 array")
    _validate_time_field(snap, "created_at")

    for key in ("id", "req_hash", "resp_hash"):
        if not isinstance(snap.get(key), str) or not _SHA256_RE.fullmatch(snap[key]):
            raise ValueError(
                "snapshot id must be 64 lowercase hexadecimal digits"
                if key == "id"
                else "snapshot body hashes must be 64 lowercase hexadecimal digits"
            )
    snapshot_id = top["snapshot_id"]
    if not _SHA256_RE.fullmatch(snapshot_id):
        raise ValueError("snapshot id must be 64 lowercase hexadecimal digits")
    for key in ("req_len", "resp_len"):
        value = snap.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("snapshot body lengths must not be negative")
    return top, snap, unknown == 0


def _entry_type_ok(info: zipfile.ZipInfo, is_directory: bool) -> bool:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    file_type = stat.S_IFMT(unix_mode)
    if is_directory:
        return file_type == stat.S_IFDIR
    return file_type in (0, stat.S_IFREG)


def _read_stream(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    collect: bool = False,
) -> tuple[int, str, bytes | None]:
    digest = hashlib.sha256()
    total = 0
    pieces: list[bytes] | None = [] if collect else None
    with archive.open(info, "r") as stream:
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            if pieces is not None:
                pieces.append(chunk)
    return total, digest.hexdigest(), b"".join(pieces) if pieces is not None else None


def _read_prefix_and_hash(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    prefix: bytes,
) -> tuple[bool, int, str, str | None]:
    digest = hashlib.sha256()
    total = 0
    with archive.open(info, "r") as stream:
        got = bytearray()
        while len(got) < len(prefix):
            chunk = stream.read(len(prefix) - len(got))
            if not chunk:
                break
            got.extend(chunk)
        head_ok = bytes(got) == prefix
        while True:
            chunk = stream.read(64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    return head_ok, total, digest.hexdigest(), None


def _read_reason(exc: BaseException) -> str:
    text = str(exc)
    if "CRC" in text or "checksum" in text.lower():
        return "ZIP CRC-32 does not match the entry data"
    if isinstance(exc, NotImplementedError):
        return "unsupported ZIP compression method"
    return "entry cannot be read: " + text


def _check_group(
    archive: zipfile.ZipFile,
    group: _Group,
    limits: VerifyLimits,
    result: VerifyResult,
) -> None:
    def fail(entry: str, check: str, reason: str) -> None:
        result.fail(
            VerifyFailure(
                finding_id=group.finding_id,
                binding_id=group.binding_id,
                entry=entry,
                check=check,
                reason=reason,
            )
        )

    complete = True
    for name in EVIDENCE_FILES:
        if name not in group.files:
            complete = False
            fail(
                name,
                "incomplete-binding",
                f"missing from the binding directory {_quote(group.directory)}",
            )

    manifest_info = group.files.get("manifest.json")
    if manifest_info is None:
        return
    if manifest_info.file_size > limits.max_manifest_bytes:
        fail(
            "manifest.json",
            "manifest-size",
            f"manifest is {manifest_info.file_size} bytes, over the {limits.max_manifest_bytes} byte limit",
        )
        return

    try:
        _, _, raw = _read_stream(archive, manifest_info, collect=True)
        assert raw is not None
        top, snapshot, recognized = _parse_manifest(raw)
    except (OSError, EOFError, zipfile.BadZipFile, NotImplementedError, ValueError) as exc:
        check = "manifest-format" if isinstance(exc, ValueError) else "zip-entry"
        fail("manifest.json", check, str(exc) if check == "manifest-format" else _read_reason(exc))
        return

    if top["id"] != group.binding_id:
        fail(
            "manifest.json",
            "binding-id",
            f"manifest id {_quote(top['id'])} does not match the binding directory",
        )
    if top["finding_id"] != group.finding_id:
        fail(
            "manifest.json",
            "finding-id",
            f"manifest finding_id {_quote(top['finding_id'])} does not match the finding directory",
        )
    if top["snapshot_id"] != snapshot["id"]:
        fail(
            "manifest.json",
            "snapshot-id",
            "snapshot_id does not match the nested snapshot id",
        )
    if not recognized:
        result.identity_not_recomputed += 1
    else:
        try:
            recomputed = traffic_snapshot_id(snapshot)
        except (TypeError, ValueError, OverflowError) as exc:
            fail("manifest.json", "manifest-format", f"snapshot identity cannot be computed: {exc}")
        else:
            if recomputed != snapshot["id"]:
                fail(
                    "manifest.json",
                    "snapshot-identity",
                    f"snapshot id is not the identity of the recorded metadata (recomputed {recomputed})",
                )

    if not complete:
        return

    for side in ("request", "response"):
        head = snapshot.get("req_head" if side == "request" else "resp_head", "") or ""
        expected_hash = snapshot["req_hash" if side == "request" else "resp_hash"]
        expected_length = snapshot["req_len" if side == "request" else "resp_len"]
        binary_name = side + ".bin"
        try:
            body_length, body_hash, _ = _read_stream(archive, group.files[binary_name])
        except (OSError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
            fail(binary_name, "zip-entry", _read_reason(exc))
        else:
            if body_length != expected_length:
                fail(
                    binary_name,
                    "raw-body-length",
                    f"raw body is {body_length} bytes, manifest records {expected_length}",
                )
            elif body_hash != expected_hash:
                fail(
                    binary_name,
                    "raw-body-sha256",
                    f"raw body SHA-256 {body_hash} does not match the manifest",
                )

        rendered_name = side + ".http"
        prefix = head.rstrip("\r\n").encode("utf-8") + b"\n\n"
        try:
            head_ok, rendered_length, rendered_hash, _ = _read_prefix_and_hash(
                archive, group.files[rendered_name], prefix
            )
        except (OSError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
            fail(rendered_name, "zip-entry", _read_reason(exc))
        else:
            if not head_ok:
                fail(
                    rendered_name,
                    "rendered-head",
                    f"rendered header block differs from the manifest (expected {len(prefix)} bytes)",
                )
            elif rendered_length != expected_length:
                fail(
                    rendered_name,
                    "rendered-body-length",
                    f"rendered body is {rendered_length} bytes, manifest records {expected_length}",
                )
            elif rendered_hash != expected_hash:
                fail(
                    rendered_name,
                    "rendered-body-sha256",
                    f"rendered body SHA-256 {rendered_hash} does not match the manifest",
                )


def verify_file(
    path: str | os.PathLike[str],
    expected_sha256: str = "",
    limits: VerifyLimits | None = None,
) -> VerifyResult:
    result = VerifyResult()
    actual_limits = limits or VerifyLimits()

    def refuse(message: str) -> VerifyResult:
        result.outcome = Outcome.REFUSED
        result.refusal = message
        return result

    try:
        actual_limits.validate()
        pin = parse_pin(expected_sha256)
    except ValueError as exc:
        return refuse(str(exc))

    try:
        file = open(path, "rb")
    except OSError as exc:
        return refuse(f"cannot open archive: {exc}")
    with file:
        try:
            info = os.fstat(file.fileno())
        except OSError as exc:
            return refuse(f"cannot stat archive: {exc}")
        if not stat.S_ISREG(info.st_mode):
            return refuse("archive must be a regular file")
        if info.st_size > actual_limits.max_archive_bytes:
            return refuse(
                f"archive is {info.st_size} bytes, over the {actual_limits.max_archive_bytes} byte limit"
            )

        digest = hashlib.sha256()
        size = 0
        try:
            while chunk := file.read(64 * 1024):
                size += len(chunk)
                if size > actual_limits.max_archive_bytes:
                    return refuse(
                        f"archive grew past the {actual_limits.max_archive_bytes} byte limit while it was read"
                    )
                digest.update(chunk)
        except OSError as exc:
            return refuse(f"cannot read archive: {exc}")
        result.archive_bytes = size
        result.sha256 = digest.hexdigest()
        if pin:
            result.pin = Pin.MATCHED if pin == result.sha256 else Pin.MISMATCHED

        try:
            _preflight(file, size, actual_limits)
            with zipfile.ZipFile(file, "r") as archive:
                infos = archive.infolist()
                if len(infos) > actual_limits.max_entries:
                    return refuse(
                        f"archive has {len(infos)} entries, over the {actual_limits.max_entries} entry limit"
                    )
                result.entries = len(infos)
                expanded = 0
                for member in infos:
                    expanded += member.file_size
                    if member.file_size < 0 or expanded > actual_limits.max_expanded_bytes:
                        return refuse(
                            f"entries expand past the {actual_limits.max_expanded_bytes} byte limit"
                        )
                _check_entries(archive, infos, actual_limits, result)
        except (OSError, EOFError, zipfile.BadZipFile, ValueError, NotImplementedError) as exc:
            return refuse(f"not a readable ZIP archive: {exc}")

    if result.failures or result.pin == Pin.MISMATCHED:
        result.outcome = Outcome.FAIL
    elif result.bindings_checked == 0:
        result.outcome = Outcome.NO_BOUND_TRAFFIC
    else:
        result.outcome = Outcome.PASS
    return result


def _check_entries(
    archive: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
    limits: VerifyLimits,
    result: VerifyResult,
) -> None:
    seen: set[str] = set()
    groups: dict[str, _Group] = {}
    order: list[_Group] = []

    for info in infos:
        raw_name = info.filename
        name = raw_name[:-1] if raw_name.endswith("/") else raw_name
        utf8_flag = bool(info.flag_bits & 0x800)
        bad_name = _safe_entry_name(raw_name, utf8_flag)
        if bad_name:
            result.fail(
                VerifyFailure(entry=_quote(raw_name), check="entry-name", reason=bad_name)
            )
            continue
        if name in seen:
            failure = VerifyFailure(
                entry=_quote(raw_name),
                check="duplicate-entry",
                reason="duplicate archive member; readers disagree on which copy counts",
            )
            segments = name.split("/")
            if _is_evidence_path(segments):
                directory = "/".join(segments[:-1])
                group = groups.get(directory)
                if group is not None:
                    failure = VerifyFailure(
                        finding_id=group.finding_id,
                        binding_id=group.binding_id,
                        entry=segments[-1],
                        check="duplicate-entry",
                        reason="duplicate archive member; readers disagree on which copy counts",
                    )
                    group.duplicate = True
            result.fail(failure)
            continue
        seen.add(name)

        is_directory = raw_name.endswith("/")
        if not _entry_type_ok(info, is_directory):
            result.fail(
                VerifyFailure(
                    entry=_quote(raw_name),
                    check="entry-type",
                    reason="only regular files and directory records are allowed",
                )
            )
            continue

        segments = name.split("/")
        in_evidence = "evidence" in segments
        if is_directory:
            result.other_entries += 1
            if info.file_size != 0:
                result.fail(
                    VerifyFailure(
                        entry=_quote(raw_name),
                        check="entry-name",
                        reason="directory entry carries data",
                    )
                )
            continue
        if not in_evidence:
            result.other_entries += 1
            try:
                _read_stream(archive, info)
            except (OSError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
                result.fail(
                    VerifyFailure(
                        entry=_quote(raw_name),
                        check="zip-entry",
                        reason=_read_reason(exc),
                    )
                )
            continue
        if not _is_evidence_path(segments):
            result.fail(
                VerifyFailure(
                    entry=_quote(raw_name),
                    check="evidence-layout",
                    reason=(
                        "unsupported evidence layout; expected "
                        "evidence/<finding_id>/<binding_id>/ with manifest.json, "
                        "request.http, request.bin, response.http, response.bin"
                    ),
                )
            )
            continue

        directory = "/".join(segments[:-1])
        group = groups.get(directory)
        if group is None:
            group = _Group(
                directory=directory,
                finding_id=segments[-3],
                binding_id=segments[-2],
            )
            groups[directory] = group
            order.append(group)
        group.files[segments[-1]] = info

    for group in order:
        result.bindings_checked += 1
        before = len(result.failures) + result.failures_omitted
        _check_group(archive, group, limits, result)
        if (
            len(result.failures) + result.failures_omitted == before
            and not group.duplicate
        ):
            result.bindings_consistent += 1


__all__ = [
    "Outcome",
    "Pin",
    "VerifyFailure",
    "VerifyLimits",
    "VerifyResult",
    "parse_pin",
    "verify_file",
]
