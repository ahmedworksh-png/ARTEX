"""Conservative, deterministic target-scope authorization primitives.

This is a first-layer policy check, not a replacement for ARTEX's full dial-time
DNS pinning, redirect checks, proxy identity, approval history, or egress policy.
Those layers must be migrated independently and remain mandatory.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from artex.domain.models import ConstraintEffect, OperationConstraint, ScopeEntry, ScopeKind

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class InvalidScope(ValueError):
    """Raised when an operator scope declaration is malformed or ambiguous."""


def normalize_target_host(target: str) -> str:
    """Extract and canonicalize a target host without performing DNS resolution."""
    value = target.strip()
    if not value:
        raise InvalidScope("target is empty")

    if "://" in value:
        parsed = urlsplit(value)
        if parsed.username is not None or parsed.password is not None:
            raise InvalidScope("target URLs containing user information are not accepted")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise InvalidScope("target URL contains an invalid port") from exc
        host = parsed.hostname
    else:
        if any(char in value for char in "/\\\\?#@"):
            raise InvalidScope("target must be a hostname, IP, or absolute URL")
        if value.startswith("[") and "]" in value:
            closing = value.index("]")
            host = value[1:closing]
            remainder = value[closing + 1:]
            if remainder:
                if not remainder.startswith(":") or not remainder[1:].isdigit():
                    raise InvalidScope("target contains an invalid port")
                port = int(remainder[1:])
                if not 1 <= port <= 65535:
                    raise InvalidScope("target port is outside the valid range")
        else:
            try:
                ipaddress.ip_address(value)
                host = value
            except ValueError:
                if value.count(":") == 1:
                    host, port_text = value.rsplit(":", 1)
                    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
                        raise InvalidScope("target contains an invalid port")
                else:
                    host = value

    if not host:
        raise InvalidScope("target URL has no hostname")

    candidate = host.rstrip(".").lower()
    try:
        return ipaddress.ip_address(candidate).compressed
    except ValueError:
        pass

    try:
        ascii_host = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidScope("hostname is not valid IDNA") from exc

    if len(ascii_host) > 253 or not ascii_host:
        raise InvalidScope("hostname length is invalid")
    labels = ascii_host.split(".")
    if any(not label or not _LABEL.fullmatch(label) for label in labels):
        raise InvalidScope("hostname contains an invalid DNS label")
    return ascii_host


def normalize_scope_entry(entry: ScopeEntry) -> ScopeEntry:
    """Return a validated immutable scope entry with a canonical value."""
    raw = entry.value.strip()
    if not raw:
        raise InvalidScope("scope entry is empty")

    if entry.kind is ScopeKind.CIDR:
        try:
            value = str(ipaddress.ip_network(raw, strict=False))
        except ValueError as exc:
            raise InvalidScope(f"invalid CIDR scope entry: {raw}") from exc
    else:
        value = normalize_target_host(raw)
        is_ip = _is_ip(value)
        if entry.kind is ScopeKind.IP and not is_ip:
            raise InvalidScope("IP scope entries must be IP addresses")
        if entry.kind in (ScopeKind.ROOT_DOMAIN, ScopeKind.SUBDOMAIN) and is_ip:
            raise InvalidScope("domain scope entries cannot contain IP addresses")

    return ScopeEntry(kind=entry.kind, value=value, source=entry.source, entry_id=entry.entry_id)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _entry_matches(entry: ScopeEntry, host: str) -> bool:
    if entry.kind is ScopeKind.SUBDOMAIN:
        return host == entry.value
    if entry.kind is ScopeKind.ROOT_DOMAIN:
        return host == entry.value or host.endswith(f".{entry.value}")
    if entry.kind is ScopeKind.IP:
        return host == entry.value
    if entry.kind is ScopeKind.CIDR:
        try:
            address = ipaddress.ip_address(host)
            network = ipaddress.ip_network(entry.value)
        except ValueError:
            return False
        return address.version == network.version and address in network
    return False


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    target: str
    operation: str
    reason: str
    matched_entry: ScopeEntry | None = None
    matched_constraint: OperationConstraint | None = None


class ScopePolicy:
    """Default-deny target policy with explicit deny precedence.

    Root-domain entries cover the apex and DNS subdomains. Subdomain entries
    cover exactly the declared hostname. IP and CIDR entries are address-based.
    Operation constraints further restrict an in-scope target; deny constraints
    always win. These local semantics are conservative and still require the
    full network enforcement layers described in the migration ledger.
    """

    def __init__(
        self,
        entries: tuple[ScopeEntry, ...] | list[ScopeEntry],
        constraints: tuple[OperationConstraint, ...] | list[OperationConstraint] = (),
    ) -> None:
        self._entries = tuple(normalize_scope_entry(item) for item in entries)
        self._constraints = tuple(constraints)
        self._validate_constraints()

    @property
    def entries(self) -> tuple[ScopeEntry, ...]:
        return self._entries

    @property
    def constraints(self) -> tuple[OperationConstraint, ...]:
        return self._constraints

    def authorize(self, target: str, operation: str) -> ScopeDecision:
        """Authorize an operation on a target; return an auditable decision."""
        if not operation.strip():
            return ScopeDecision(False, target, operation, "operation is required")

        try:
            host = normalize_target_host(target)
        except InvalidScope as exc:
            return ScopeDecision(False, target, operation, f"invalid target: {exc}")

        matched = next((entry for entry in self._entries if _entry_matches(entry, host)), None)
        if matched is None:
            return ScopeDecision(False, host, operation, "target is not explicitly in scope")

        op = operation.strip().lower()
        matching = [
            item for item in self._constraints
            if item.operation.lower() in ("*", op)
            and (item.target is None or _constraint_target_matches(item.target, host))
        ]
        denied = next((item for item in matching if item.effect is ConstraintEffect.DENY), None)
        if denied is not None:
            return ScopeDecision(
                False, host, op, denied.reason or "operation denied by explicit constraint",
                matched, denied,
            )

        allow_rules = [item for item in matching if item.effect is ConstraintEffect.ALLOW]
        has_any_allow_rules = any(
            item.effect is ConstraintEffect.ALLOW for item in self._constraints
        )
        if has_any_allow_rules and not allow_rules:
            return ScopeDecision(
                False, host, op, "operation is outside explicit allow constraints", matched
            )

        return ScopeDecision(True, host, op, "target and operation are in scope", matched)

    def _validate_constraints(self) -> None:
        for item in self._constraints:
            if not item.operation.strip():
                raise InvalidScope("operation constraint requires an operation or '*'")
            if item.target is not None:
                normalize_target_host(item.target)


def _constraint_target_matches(rule_target: str, host: str) -> bool:
    try:
        return normalize_target_host(rule_target) == host
    except InvalidScope:
        return False
