"""Pure traffic-evidence role, reference and callback semantics."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

TRAFFIC_ROLES = frozenset({"baseline", "proof", "verification", "supporting"})
DEFAULT_TRAFFIC_ROLE = "supporting"
_CALLBACK_PATH_PARTS = frozenset({"callback", "callbacks", "beacon", "telemetry"})
_RECEIPT_STATUSES = frozenset({201, 202, 204})


class TrafficReferenceError(ValueError):
    """A traffic reference is malformed or carries an unsupported role."""


@dataclass(frozen=True, slots=True)
class TrafficRef:
    traffic_id: str
    role: str = DEFAULT_TRAFFIC_ROLE
    note: str = ""


def valid_traffic_role(role: str) -> bool:
    """Match Go ValidTrafficRole: exact, case-sensitive role names."""
    return isinstance(role, str) and role in TRAFFIC_ROLES


def explicit_proof_traffic_role(role: str) -> bool:
    """Roles that supersede fallback supporting proof."""
    return isinstance(role, str) and role.strip().lower() in {
        "proof",
        "verification",
    }


def proof_selection_tier(role: str) -> int:
    """Explicit proof/verification=2, supporting fallback=1, otherwise=0."""
    if not isinstance(role, str):
        return 0
    normalized = role.strip().lower()
    if normalized in {"proof", "verification"}:
        return 2
    if normalized == "supporting":
        return 1
    return 0


def proof_bearing_traffic_role(role: str) -> bool:
    """Baseline and unknown roles cannot prove a finding."""
    return proof_selection_tier(role) > 0


def normalize_traffic_refs(refs: list[TrafficRef] | tuple[TrafficRef, ...]) -> tuple[TrafficRef, ...]:
    """Trim IDs, default empty roles and preserve the first occurrence per ID.

    This intentionally does not case-fold IDs or role names. It mirrors Go's
    NormalizeTrafficRefs: the first reference wins, including its note and role.
    """
    output: list[TrafficRef] = []
    seen: set[str] = set()
    for ref in refs:
        if not isinstance(ref, TrafficRef):
            raise TypeError("refs must contain TrafficRef values")
        traffic_id = ref.traffic_id.strip()
        if not traffic_id:
            raise TrafficReferenceError("traffic_id must not be empty")
        role = DEFAULT_TRAFFIC_ROLE if ref.role == "" else ref.role
        if not valid_traffic_role(role):
            raise TrafficReferenceError(f"invalid traffic role {role!r}")
        if traffic_id not in seen:
            output.append(TrafficRef(traffic_id=traffic_id, role=role, note=ref.note))
            seen.add(traffic_id)
    return tuple(output)


def response_status(status: int, response_head: str) -> int:
    """Use captured status when nonzero; otherwise parse the first HTTP status line."""
    if isinstance(status, bool) or not isinstance(status, int):
        raise TypeError("status must be an integer")
    if status != 0:
        return status
    first_line = response_head.split("\n", 1)[0]
    fields = first_line.split()
    if len(fields) < 2:
        return 0
    try:
        return int(fields[1], 10)
    except ValueError:
        return 0


def callback_path(raw_url: str) -> bool:
    """True only when a URL path segment is callback/beacon/telemetry."""
    try:
        parsed = urlsplit(raw_url)
    except (ValueError, UnicodeError):
        return False
    if not parsed.scheme and not parsed.netloc and not raw_url.startswith("/"):
        # Go url.Parse accepts many relative references; a relative path still
        # has a URL path, so only reject strings that cannot be parsed at all.
        pass
    return any(
        segment.lower() in _CALLBACK_PATH_PARTS
        for segment in parsed.path.split("/")
    )


def callback_receipt(raw_url: str, status: int) -> bool:
    """201/202/204 on callback-like paths are delivery receipts, not execution."""
    return (
        isinstance(status, int)
        and not isinstance(status, bool)
        and status in _RECEIPT_STATUSES
        and callback_path(raw_url)
    )


def sorted_unique_int64(values: list[int] | tuple[int, ...]) -> tuple[int, ...]:
    """Return sorted, deduplicated signed-int64 values, like the Go helper."""
    normalized: set[int] = set()
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("IDs must be integers")
        if value < -(1 << 63) or value > (1 << 63) - 1:
            raise ValueError("ID is outside int64")
        normalized.add(value)
    return tuple(sorted(normalized))


def format_bigint_array(values: list[int] | tuple[int, ...]) -> str:
    """Render the PostgreSQL bigint-array literal used by the Go repository."""
    values = sorted_unique_int64(values)
    if not values:
        return "{}"
    return "{" + ",".join(str(value) for value in values) + "}"


__all__ = [
    "DEFAULT_TRAFFIC_ROLE",
    "TRAFFIC_ROLES",
    "TrafficRef",
    "TrafficReferenceError",
    "callback_path",
    "callback_receipt",
    "explicit_proof_traffic_role",
    "format_bigint_array",
    "normalize_traffic_refs",
    "proof_bearing_traffic_role",
    "proof_selection_tier",
    "response_status",
    "sorted_unique_int64",
    "valid_traffic_role",
]
