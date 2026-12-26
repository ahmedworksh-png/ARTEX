"""Strict parsing and validation of CORS proof evidence headers."""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence

_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_\x60|~0-9A-Za-z]+$")
_NUMERIC_LABEL_RE = re.compile(r"^[0-9]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


class CORSProofError(ValueError):
    """A recorded CORS exchange does not prove browser-readable cross-origin access."""


def is_cors_finding(vuln_class: str) -> bool:
    """Match Go IsCORSFinding: tokenized class contains the exact token 'cors'."""
    tokens = re.split(r"[^a-z]+", (vuln_class or "").strip().lower())
    return "cors" in tokens


def _default_port(scheme: str) -> str:
    return {
        "http": "80",
        "ws": "80",
        "https": "443",
        "wss": "443",
        "ftp": "21",
    }.get(scheme, "")


def _validate_host(host: str) -> None:
    if not host:
        raise CORSProofError("origin host is empty")
    if ":" in host:
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise CORSProofError("origin IPv6 host is not canonical") from exc
        if address.compressed.lower() != host:
            raise CORSProofError("origin IPv6 host is not canonical")
        return

    labels = host.split(".")
    if not labels:
        raise CORSProofError("origin host is not a serialized domain")
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise CORSProofError("origin IPv4 host is not canonical") from exc
        if str(address) != host:
            raise CORSProofError("origin IPv4 host is not canonical")
        return
    for label in labels:
        if not _DOMAIN_LABEL_RE.fullmatch(label):
            raise CORSProofError("origin host is not a serialized domain")


def validate_browser_origin(raw: str) -> None:
    """Validate RFC 6454/Fetch serialized browser Origin syntax."""
    if raw == "":
        raise CORSProofError("origin is empty")
    if raw == "null":
        return
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in raw):
        raise CORSProofError("origin contains a non-ASCII or whitespace byte")
    separator = raw.find("://")
    if separator <= 0:
        raise CORSProofError("origin must be a serialized origin")
    scheme = raw[:separator]
    if not _SCHEME_RE.fullmatch(scheme):
        raise CORSProofError("origin scheme is not a lowercase serialized scheme")

    authority = raw[separator + 3 :]
    if not authority:
        raise CORSProofError("origin host is empty")
    has_port = False
    port = ""
    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            raise CORSProofError("origin IPv6 host is not bracketed")
        host = authority[1:close]
        rest = authority[close + 1 :]
        if rest and not rest.startswith(":"):
            raise CORSProofError("origin has an invalid authority")
        if rest:
            has_port = True
            port = rest[1:]
    else:
        if any(char in authority for char in "[]/@\\/?#"):
            raise CORSProofError("origin authority contains an invalid character")
        if ":" in authority:
            host, port = authority.split(":", 1)
            has_port = True
        else:
            host = authority
    _validate_host(host)

    if has_port:
        if (
            not port
            or len(port) > 5
            or (len(port) > 1 and port[0] == "0")
            or not port.isascii()
            or not port.isdigit()
        ):
            raise CORSProofError("origin port is not a serialized port")
        number = int(port, 10)
        if number > 65535:
            raise CORSProofError("origin port is out of range")
        if port == _default_port(scheme):
            raise CORSProofError("origin must omit the default port")


def parse_stored_headers(raw: str) -> dict[str, list[str]]:
    """Parse the start-line-prefixed raw HTTP header block like Go ReadMIMEHeader."""
    if not isinstance(raw, str):
        raise TypeError("stored HTTP heads must be strings")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    line_end = normalized.find("\n")
    if line_end < 0:
        raise CORSProofError("missing HTTP start line")
    lines = normalized[line_end + 1 :].split("\n")
    headers: dict[str, list[str]] = defaultdict(list)
    previous_name: str | None = None
    for line in lines:
        if line == "":
            break
        if line.startswith((" ", "\t")):
            if previous_name is None or not headers[previous_name]:
                raise CORSProofError("malformed folded HTTP header")
            headers[previous_name][-1] += " " + line.strip(" \t")
            continue
        if ":" not in line:
            raise CORSProofError("malformed HTTP header line")
        name, value = line.split(":", 1)
        if not _HEADER_NAME_RE.fullmatch(name):
            raise CORSProofError("malformed HTTP header name")
        normalized_name = name.lower()
        headers[normalized_name].append(value.strip(" \t"))
        previous_name = normalized_name
    return dict(headers)


def _single_header(
    headers: Mapping[str, Sequence[str]],
    name: str,
    *,
    optional: bool = False,
) -> str:
    values: list[str] = []
    for key, current in headers.items():
        if key.casefold() == name.casefold():
            values.extend(current)
    if not values:
        if optional:
            return ""
        raise CORSProofError(f"{name} header is missing")
    if len(values) != 1:
        raise CORSProofError(f"{name} header has multiple values")
    return str(values[0])


def validate_cors_proof(
    request_headers: Mapping[str, Sequence[str]],
    response_headers: Mapping[str, Sequence[str]],
) -> None:
    origin = _single_header(request_headers, "Origin")
    try:
        validate_browser_origin(origin)
    except CORSProofError as exc:
        raise CORSProofError(f"invalid Origin header: {exc}") from exc

    acao = _single_header(response_headers, "Access-Control-Allow-Origin").strip()
    if not acao:
        raise CORSProofError("Access-Control-Allow-Origin is empty")
    acac = _single_header(
        response_headers,
        "Access-Control-Allow-Credentials",
        optional=True,
    )
    if acao == "*" and acac.strip().casefold() == "true":
        raise CORSProofError(
            "wildcard Access-Control-Allow-Origin is invalid with credentials"
        )
    if acao != "*" and acao != origin:
        raise CORSProofError(
            f"Access-Control-Allow-Origin {acao!r} does not match Origin {origin!r}"
        )


def validate_cors_proof_heads(req_head: str, resp_head: str) -> None:
    try:
        request_headers = parse_stored_headers(req_head)
    except CORSProofError as exc:
        raise CORSProofError(f"invalid request head: {exc}") from exc
    try:
        response_headers = parse_stored_headers(resp_head)
    except CORSProofError as exc:
        raise CORSProofError(f"invalid response head: {exc}") from exc
    validate_cors_proof(request_headers, response_headers)


__all__ = [
    "CORSProofError",
    "is_cors_finding",
    "parse_stored_headers",
    "validate_browser_origin",
    "validate_cors_proof",
    "validate_cors_proof_heads",
]
