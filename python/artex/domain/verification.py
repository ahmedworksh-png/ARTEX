"""POE/quote verification against immutable bound HTTP response evidence."""
from __future__ import annotations

import asyncio
import gzip
import json
import re
import zlib
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, BinaryIO
from urllib.parse import urlsplit

from artex.domain.cors import CORSProofError, validate_cors_proof_heads
from artex.domain.findings import (
    VERIFICATION_NOT_ASSESSED,
    VERIFICATION_UNVERIFIED,
    VERIFICATION_VERIFIED,
)
from artex.domain.traffic import (
    callback_path,
    callback_receipt,
    response_status,
)
from artex.evidence.snapshot import traffic_snapshot_id

VERIFICATION_MIN_POE = 3
VERIFICATION_MIN_QUOTE_RUNES = 8
VERIFICATION_READ_CAP = 4 << 20
VERIFICATION_NOTE_QUOTE_RUNES = 60

_STATUS_LINE_RE = re.compile(r"^HTTP(?:/[0-9](?:\.[0-9])?)?\s+")
_COOKIE_VALUE_RE = re.compile(r"(?is)(cookie[^=]*=).*")


@dataclass(frozen=True, slots=True)
class VerificationAssessment:
    status: str
    note: str
    evidence_version: int
    has_version: bool


@dataclass(frozen=True, slots=True)
class BoundResponse:
    status: int
    reason: str
    headers: tuple[str, ...]
    raw_text: str
    text: str
    truncated: bool = False
    non_text: bool = False
    claim_only: str = ""
    outputs: tuple[str, ...] = ()
    restrict_output: bool = False


def normalize_evidence_text(value: str) -> str:
    """Trim/collapse Unicode whitespace without changing case."""
    return " ".join((value or "").split())


def short_verification_quote(value: str) -> str:
    """Bound clear-text notes and remove Cookie values."""
    cleaned = _COOKIE_VALUE_RE.sub(r"\1...", (value or "").strip())
    return "".join(list(cleaned)[:VERIFICATION_NOTE_QUOTE_RUNES])


def validate_verification_binding(binding: Any) -> None:
    """Require a canonical, internally consistent immutable proof snapshot."""
    if str(getattr(binding, "role", "") or "") not in {"proof", "verification"}:
        raise ValueError("role is not proof evidence")
    snapshot = binding.snapshot
    if not str(snapshot.source_traffic_id or "").strip():
        raise ValueError("traffic source is missing")
    if not binding.snapshot_id or not snapshot.id:
        raise ValueError("traffic snapshot identity is missing")
    if binding.snapshot_id != snapshot.id:
        raise ValueError("binding and traffic snapshot identities differ")
    if traffic_snapshot_id(snapshot) != snapshot.id:
        raise ValueError("traffic snapshot identity does not match its contents")
    if not snapshot.rewritten and snapshot.rewrite_rule_ids:
        raise ValueError("unrewritten traffic carries rewrite provenance")


def _content_encoding(response_head: str) -> str:
    codings: list[str] = []
    for line in (response_head or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        if name.strip().casefold() != "content-encoding":
            continue
        for item in value.split(","):
            coding = item.strip().casefold()
            if coding in {"", "identity", "none"}:
                continue
            if coding not in {"gzip", "deflate", "br"}:
                raise ValueError(f"unsupported content-encoding: {coding!r}")
            codings.append(coding)
    if len(codings) > 1:
        raise ValueError("unsupported content-encoding: more than one compressed layer")
    return codings[0] if codings else ""


def _read_limited(reader: BinaryIO, limit: int) -> tuple[bytes, bool]:
    raw = reader.read(limit + 1)
    if len(raw) > limit:
        return raw[:limit], True
    return raw, False


def _decompress_limited(
    reader: BinaryIO,
    coding: str,
    limit: int,
) -> tuple[bytes, bool]:
    if not coding:
        return _read_limited(reader, limit)
    if coding == "br":
        try:
            import brotli
        except ImportError as exc:
            raise ValueError("brotli decoder is unavailable") from exc
        decoder = brotli.Decompressor()
        output = bytearray()
        while True:
            chunk = reader.read(1024)
            if not chunk:
                if not decoder.is_finished():
                    raise ValueError("brotli body: incomplete stream")
                break
            part = decoder.process(chunk)
            output.extend(part)
            if len(output) > limit:
                return bytes(output[:limit]), True
        return bytes(output), False

    if coding == "gzip":
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif coding == "deflate":
        # HTTP deflate is usually zlib-wrapped, but Go also accepts raw DEFLATE.
        decoder = None
    else:
        raise ValueError(f"unsupported content-encoding: {coding!r}")

    if coding == "deflate":
        # Peek a small prefix without depending on seekable streams.
        prefix = reader.read(2)
        if (
            len(prefix) == 2
            and prefix[0] & 0x0F == 8
            and prefix[0] >> 4 <= 7
            and ((prefix[0] << 8) | prefix[1]) % 31 == 0
        ):
            decoder = zlib.decompressobj(zlib.MAX_WBITS)
        else:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
        chunks = (prefix,)

        def iter_chunks():
            yield from chunks
            while True:
                chunk = reader.read(64 * 1024)
                if not chunk:
                    break
                yield chunk
    else:
        def iter_chunks():
            while True:
                chunk = reader.read(64 * 1024)
                if not chunk:
                    break
                yield chunk

    output = bytearray()
    for chunk in iter_chunks():
        if not chunk:
            continue
        remaining = limit + 1 - len(output)
        if remaining <= 0:
            return bytes(output[:limit]), True
        try:
            output.extend(decoder.decompress(chunk, remaining))
        except zlib.error as exc:
            raise ValueError(f"{coding} body: {exc}") from exc
        if len(output) > limit:
            return bytes(output[:limit]), True
        if decoder.unconsumed_tail:
            return bytes(output[:limit]), True
    if not decoder.eof:
        raise ValueError(f"{coding} body: incomplete stream")
    return bytes(output), False


def _head_lines(head: str) -> tuple[str, ...]:
    out: list[str] = []
    for raw_line in (head or "").split("\n"):
        line = normalize_evidence_text(raw_line)
        if line and out and raw_line[:1] in {" ", "\t"}:
            out[-1] += " " + line
        else:
            out.append(line)
    return tuple(out)


def _status_line(line: str) -> tuple[str, str]:
    parts = line.split(" ", 2)
    if len(parts) < 2:
        return "", ""
    return parts[1], parts[2] if len(parts) > 2 else ""


def _header_field(line: str) -> tuple[str, str]:
    if ":" not in line:
        return "", ""
    name, value = line.split(":", 1)
    return name.strip().lower(), value.strip()


def _read_response_head(snapshot: Any) -> tuple[int, str, tuple[str, ...]]:
    lines = list(_head_lines(snapshot.resp_head))
    if not lines or not _STATUS_LINE_RE.match(lines[0]):
        raise ValueError("recorded response head has no HTTP status line")
    _, reason = _status_line(lines[0])
    header_lines = []
    for line in lines[1:]:
        if not line:
            break
        header_lines.append(line)
    return (
        response_status(snapshot.status, snapshot.resp_head),
        reason,
        tuple(header_lines),
    )


async def read_bound_response(blob_store: Any, snapshot: Any) -> BoundResponse:
    """Read/decode one immutable response body with the Go 4MiB decoded cap."""
    stream, _ = await asyncio.to_thread(
        blob_store.open_body,
        snapshot,
        "response",
    )
    try:
        raw, truncated = await asyncio.to_thread(
            _decompress_limited,
            stream,
            _content_encoding(snapshot.resp_head),
            VERIFICATION_READ_CAP,
        )
    finally:
        await asyncio.to_thread(stream.close)

    status, reason, headers = _read_response_head(snapshot)
    if b"\x00" in raw:
        return BoundResponse(
            status=status,
            reason=reason,
            headers=headers,
            raw_text="",
            text="",
            truncated=truncated,
            non_text=True,
        )
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return BoundResponse(
            status=status,
            reason=reason,
            headers=headers,
            raw_text="",
            text="",
            truncated=truncated,
            non_text=True,
        )
    return BoundResponse(
        status=status,
        reason=reason,
        headers=headers,
        raw_text=text,
        text=normalize_evidence_text(text),
        truncated=truncated,
    )


def _quote_in_head(quote: str, body: BoundResponse) -> bool:
    proven = False
    for line in _head_lines(quote):
        if not line:
            continue
        if _STATUS_LINE_RE.match(line):
            code, reason = _status_line(line)
            usual = HTTPStatus(body.status).phrase if body.status in HTTPStatus._value2member_map_ else f"status code {code}"
            if (
                code != str(body.status)
                or (
                    reason
                    and reason != body.reason
                    and reason.casefold() != usual.casefold()
                )
            ):
                return False
            continue
        name, value = _header_field(line)
        if not any(_header_field(recorded) == (name, value) for recorded in body.headers):
            return False
        if name not in {
            "content-encoding",
            "content-length",
            "content-type",
            "transfer-encoding",
            "connection",
            "keep-alive",
            "date",
        }:
            proven = proven or bool(value)
    return proven


def _acknowledgement_object(value: dict[str, Any]) -> bool:
    for key, item in value.items():
        if key.casefold() in {"received", "accepted", "acknowledged"} and item is True:
            return True
        if key.casefold() == "status" and isinstance(item, str):
            if item.casefold() in {"received", "accepted", "acknowledged"}:
                return True
    return False


def _beacon_object(value: dict[str, Any]) -> bool:
    host = identity = location = signal = False
    for key in value:
        match key.casefold():
            case "host" | "hostname":
                host = True
            case "user" | "username":
                identity = True
            case "cwd" | "pwd" | "workdir":
                location = True
            case "parents" | "parent" | "ppid" | "cmd":
                signal = True
            case "env" | "env_names" | "environment":
                continue
            case _:
                return False
    return host and identity and location and signal


def _classify_claim(snapshot: Any, body: BoundResponse) -> BoundResponse:
    if (
        callback_receipt(snapshot.url, body.status)
        or (
            not body.text
            and body.status // 100 == 2
            and callback_path(snapshot.url)
        )
    ):
        return BoundResponse(**{**body.__dict__, "claim_only": "a callback acknowledgement is receipt, not execution"})
    if body.non_text:
        return body
    try:
        parsed = json.loads(body.raw_text)
    except (json.JSONDecodeError, TypeError):
        if callback_path(snapshot.url) and body.raw_text.lstrip().startswith("{"):
            return BoundResponse(**{
                **body.__dict__,
                "claim_only": "callback response is an unreadable JSON object, not corroboration",
            })
        return body
    if not isinstance(parsed, dict) or not parsed:
        return body
    if _beacon_object(parsed):
        return BoundResponse(**{
            **body.__dict__,
            "claim_only": "a callback telemetry beacon identifies the operator, not target execution",
        })
    if not callback_path(snapshot.url) or not _acknowledgement_object(parsed):
        return body

    fragments = []
    ack_fields = {
        "received", "accepted", "acknowledged", "status", "ok", "success",
        "message", "msg", "id", "code", "timestamp", "time",
    }
    for key, value in parsed.items():
        if key.casefold() in ack_fields or value is None:
            continue
        fragments.append(normalize_evidence_text(json.dumps({key: value}, ensure_ascii=False)))
    return BoundResponse(**{
        **body.__dict__,
        "claim_only": "a callback acknowledgement is receipt, not execution",
        "outputs": tuple(fragments),
        "restrict_output": bool(fragments),
    })


def _quote_in_bodies(quote: str, bodies: list[BoundResponse]) -> bool:
    for body in bodies:
        if body.non_text or body.claim_only and not body.restrict_output:
            continue
        if body.restrict_output:
            if any(quote in item for item in body.outputs):
                return True
            continue
        if quote in body.text:
            return True
    return False


def assess_bound_quotes(
    quotes: tuple[str, ...],
    bodies: list[BoundResponse],
) -> tuple[str, str]:
    for quote in quotes:
        normalized = normalize_evidence_text(quote)
        if not normalized:
            return VERIFICATION_UNVERIFIED, "evidence quote is empty"
        if _quote_in_bodies(normalized, bodies) or any(
            body.claim_only == "" and _quote_in_head(quote, body)
            for body in bodies
        ):
            continue
        for body in bodies:
            if (
                not body.truncated
                and not body.non_text
                and body.claim_only
                and (normalized in body.text or _quote_in_head(quote, body))
            ):
                return VERIFICATION_UNVERIFIED, body.claim_only
        if any(body.non_text for body in bodies):
            return VERIFICATION_NOT_ASSESSED, "non-text evidence"
        if any(body.truncated for body in bodies):
            return (
                VERIFICATION_NOT_ASSESSED,
                "evidence read incomplete: quote not found within read cap of bound evidence",
            )
        return (
            VERIFICATION_UNVERIFIED,
            "quote not found in bound evidence: " + short_verification_quote(quote),
        )
    return VERIFICATION_VERIFIED, ""


async def assess_finding_verification(
    database: Any,
    finding_id: int,
    poe_level: int,
    quotes: list[str] | tuple[str, ...],
    blob_store: Any,
) -> VerificationAssessment:
    """Assess the S1 verification receipt from current proof-bound response bodies."""
    if isinstance(finding_id, bool) or not isinstance(finding_id, int) or finding_id <= 0:
        raise ValueError("finding_id must be a positive integer")
    if isinstance(poe_level, bool) or not isinstance(poe_level, int) or not 0 <= poe_level <= 4:
        raise ValueError(f"invalid poe_level {poe_level!r}")
    if any(not isinstance(quote, str) for quote in quotes):
        raise TypeError("evidence quotes must be strings")

    finding_store = database.finding_store()
    finding = await finding_store.get_finding(finding_id)
    if finding is None:
        return VerificationAssessment(
            VERIFICATION_NOT_ASSESSED,
            "finding not found",
            0,
            False,
        )
    version = int(finding.evidence_version)
    traffic_store = database.finding_traffic_store()
    try:
        traffic = await traffic_store.get(finding_id)
    except Exception as exc:
        return VerificationAssessment(
            VERIFICATION_NOT_ASSESSED,
            f"binding read error: {exc}",
            0,
            False,
        )

    proofs = [
        binding for binding in traffic.bindings
        if binding.role in {"proof", "verification"}
    ]
    if not proofs:
        return VerificationAssessment(
            VERIFICATION_UNVERIFIED,
            "no proof traffic bound",
            version,
            True,
        )
    if is_cors_finding(finding.vulnclass):
        for binding in proofs:
            try:
                validate_cors_proof_heads(
                    binding.snapshot.req_head,
                    binding.snapshot.resp_head,
                )
            except CORSProofError as exc:
                return VerificationAssessment(
                    VERIFICATION_UNVERIFIED,
                    f"CORS proof validation failed: {exc}",
                    version,
                    True,
                )
    if poe_level < VERIFICATION_MIN_POE:
        return VerificationAssessment(
            VERIFICATION_UNVERIFIED,
            f"POE L{poe_level} below L3",
            version,
            True,
        )
    if not quotes:
        return VerificationAssessment(
            VERIFICATION_UNVERIFIED,
            "no evidence quotes provided",
            version,
            True,
        )
    checked = [
        quote for quote in quotes
        if len(normalize_evidence_text(quote)) >= VERIFICATION_MIN_QUOTE_RUNES
    ]
    if not checked:
        return VerificationAssessment(
            VERIFICATION_UNVERIFIED,
            "evidence quote too short",
            version,
            True,
        )

    bodies: list[BoundResponse] = []
    for binding in proofs:
        try:
            validate_verification_binding(binding)
            body = await read_bound_response(blob_store, binding.snapshot)
        except Exception as exc:
            return VerificationAssessment(
                VERIFICATION_NOT_ASSESSED,
                f"evidence body unreadable: {exc}",
                version,
                True,
            )
        bodies.append(_classify_claim(binding.snapshot, body))

    status, note = assess_bound_quotes(tuple(checked), bodies)
    return VerificationAssessment(status, note, version, True)


__all__ = [
    "BoundResponse",
    "VERIFICATION_MIN_POE",
    "VERIFICATION_MIN_QUOTE_RUNES",
    "VERIFICATION_NOTE_QUOTE_RUNES",
    "VERIFICATION_READ_CAP",
    "VerificationAssessment",
    "assess_bound_quotes",
    "assess_finding_verification",
    "decode_evidence_body",
    "normalize_evidence_text",
    "read_bound_response",
    "short_verification_quote",
    "validate_verification_binding",
]
