"""Validated task-specific assessment User-Agent identities and origin matching."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

_ASSESSMENT_USER_AGENT = "ARTEX-Assessment/1.0"
_REFERENCE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")
_DNS_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MAX_TASK_ID = (1 << 63) - 1


class AssessmentConfigError(ValueError):
    """Raised when task assessment identity configuration is unsafe or invalid."""


def assessment_origin_key(raw_url: str) -> str:
    """Return a canonical HTTP(S) origin key or an empty string when invalid.

    Only exact ASCII DNS/IP hosts and canonical ports are accepted. The caller
    may pass a full URL for matching; path/query are intentionally ignored here.
    """
    if not isinstance(raw_url, str) or not raw_url:
        return ""
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    if parts.username is not None or parts.password is not None:
        return ""
    if parts.netloc.endswith(":"):
        return ""
    try:
        port = parts.port
    except ValueError:
        return ""
    authority = parts.netloc.rsplit("@", 1)[-1]
    bracketed = authority.startswith("[")
    raw_port = ""
    if bracketed:
        closing = authority.find("]")
        if closing < 0:
            return ""
        raw_host = authority[1:closing]
        suffix = authority[closing + 1:]
        if suffix:
            if not suffix.startswith(":"):
                return ""
            raw_port = suffix[1:]
    else:
        if authority.count(":") > 1:
            return ""
        if ":" in authority:
            raw_host, raw_port = authority.rsplit(":", 1)
        else:
            raw_host = authority
    raw_scheme = raw_url.split(":", 1)[0]
    if raw_scheme not in ("http", "https"):
        return ""
    default_port = 80 if parts.scheme == "http" else 443
    if port is None:
        if raw_port:
            return ""
        port_text = str(default_port)
    else:
        if not raw_port.isascii() or not raw_port.isdigit():
            return ""
        if raw_port != str(port) or not 1 <= port <= 65535:
            return ""
        port_text = str(port)

    host = raw_host
    if not host or not host.isascii():
        return ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if bracketed or not host.isascii() or len(host) > 253:
            return ""
        labels = host.split(".")
        if any(not _DNS_LABEL.fullmatch(label) for label in labels):
            return ""
        normalized_host = host.lower()
    else:
        if address.version == 6:
            if not bracketed or address.scope_id is not None:
                return ""
            normalized_host = f"[{address.compressed}]"
        else:
            if bracketed:
                return ""
            normalized_host = address.compressed
    return f"{parts.scheme}://{normalized_host}:{port_text}"


def same_assessment_origin(first: str, second: str) -> bool:
    """Compare two absolute URLs by their canonical assessment origins."""
    a = assessment_origin_key(first)
    return bool(a) and a == assessment_origin_key(second)


@dataclass(frozen=True, slots=True)
class AssessmentIdentity:
    user_agent: str = ""
    origins: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_dict(cls, value: object) -> AssessmentIdentity:
        if not isinstance(value, dict):
            raise AssessmentConfigError("each task identity must be an object")
        if "origins" not in value or not isinstance(value["origins"], list) or not value["origins"]:
            raise AssessmentConfigError("each task requires a nonempty origins list")
        user_agent = _ASSESSMENT_USER_AGENT
        if "reference" in value:
            reference = value["reference"]
            if not isinstance(reference, str) or not _REFERENCE.fullmatch(reference):
                raise AssessmentConfigError(
                    "reference must be an empty string or contain 1 to 64 characters from "
                    "A-Z, a-z, 0-9, dot, underscore and hyphen"
                )
            if reference:
                user_agent += f" (engagement={reference})"
        origins: set[str] = set()
        for index, raw in enumerate(value["origins"], start=1):
            if not isinstance(raw, str):
                raise AssessmentConfigError(f"origins entry {index} must be a string")
            try:
                parsed = urlsplit(raw)
            except ValueError as exc:
                raise AssessmentConfigError(
                    f"origins entry {index} must be an exact HTTP(S) origin without credentials, path, query or fragment"
                ) from exc
            if (
                parsed.username is not None
                or parsed.password is not None
                or parsed.path not in ("", "/")
                or parsed.query
                or "?" in raw
                or "#" in raw
            ):
                raise AssessmentConfigError(
                    f"origins entry {index} must be an exact HTTP(S) origin without credentials, path, query or fragment"
                )
            key = assessment_origin_key(raw)
            if not key:
                raise AssessmentConfigError(
                    f"origins entry {index} requires HTTP(S), an ASCII DNS name or IP address, and a valid port"
                )
            origins.add(key)
        return cls(user_agent=user_agent, origins=frozenset(origins))

    def allows_origin(self, url: str) -> bool:
        key = assessment_origin_key(url)
        return bool(key) and key in self.origins


@dataclass(frozen=True, slots=True)
class TaskUserAgents:
    entries: dict[str, AssessmentIdentity] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: object) -> TaskUserAgents:
        if value is None:
            return cls()
        if not isinstance(value, dict):
            raise AssessmentConfigError("task_user_agents must be an object")
        entries: dict[str, AssessmentIdentity] = {}
        for task_id, raw_identity in value.items():
            if (
                not isinstance(task_id, str)
                or not task_id.isascii()
                or not task_id.isdigit()
                or task_id.startswith("0")
                or len(task_id) > 19
                or not 1 <= int(task_id) <= _MAX_TASK_ID
            ):
                raise AssessmentConfigError(
                    "task_user_agents task IDs must be positive integers written without a sign or leading zeroes"
                )
            entries[task_id] = AssessmentIdentity.from_dict(raw_identity)
        return cls(entries=entries)

    def get(self, task_id: str | int) -> AssessmentIdentity:
        return self.entries.get(str(task_id), AssessmentIdentity())
