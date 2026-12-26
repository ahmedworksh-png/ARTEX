"""Task scope target guards for platform-owned sandbox and ADB endpoints."""
from __future__ import annotations

import ipaddress
import os
import re
import threading
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from artex.domain.scope import InvalidScope, normalize_target_host

ADB_ENDPOINTS_ENV = "ARTEX_ADB_ENDPOINTS"

_SCHEME_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "socks5": 1080,
    "socks5h": 1080,
}
_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_MANAGEMENT_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
)
_METADATA_IPS = frozenset({
    "100.100.100.200",
    "168.63.129.16",
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
})


def _valid_endpoint_host(host: str) -> str | None:
    try:
        normalized = normalize_target_host(host)
    except InvalidScope:
        return None
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError:
        return normalized

    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if (
        address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or str(address) in _METADATA_IPS
        or (
            isinstance(address, ipaddress.IPv4Address)
            and address in ipaddress.ip_network("0.0.0.0/8")
        )
        or any(address.version == network.version and address in network for network in _MANAGEMENT_NETWORKS)
    ):
        return None
    # Loopback is explicitly permitted for local emulators. RFC1918/private
    # addresses are also permitted; only platform-reserved ranges are dropped.
    return address.compressed


def _split_host_port(raw: str, *, allow_tcp_prefix: bool = True) -> tuple[str, int] | None:
    value = (raw or "").strip()
    if not value:
        return None
    lowered = value.lower()
    if allow_tcp_prefix:
        if lowered.startswith("tcp://"):
            value = value[6:]
        elif lowered.startswith("tcp:"):
            value = value[4:]

    if any(char in value for char in "/?#@"):
        return None
    try:
        parsed = urlsplit("//" + value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or port is None or not 1 <= port <= 65535:
        return None
    normalized = _valid_endpoint_host(host)
    if normalized is None:
        return None
    return normalized, port


def _configured_adb_key(raw: str) -> tuple[str, int] | None:
    return _split_host_port(raw)


def parse_adb_endpoints(raw: str) -> tuple[tuple[str, int], ...]:
    """Parse exact ARTEX_ADB_ENDPOINTS entries; ignore malformed or unsafe ones."""
    seen: set[tuple[str, int]] = set()
    result: list[tuple[str, int]] = []
    for item in re.split(r"[, \t\r\n]+", raw or ""):
        if not item:
            continue
        key = _configured_adb_key(item)
        if key is not None and key not in seen:
            seen.add(key)
            result.append(key)
    return tuple(result)


def _candidate_adb_key(raw: str) -> tuple[str, int] | None:
    strict = _split_host_port(raw)
    if strict is not None:
        return strict

    # IsADBEndpoint also accepts a URL or other NormalizeTarget form with an
    # explicit/default port, even though configured entries remain host:port.
    value = (raw or "").strip()
    if not value or "://" not in value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.username is not None or parsed.password is not None:
            # The upstream target parser discards userinfo when resolving its
            # authority. Do the same, but never match a path as part of the key.
            pass
        host = parsed.hostname
        port = parsed.port or _SCHEME_DEFAULT_PORTS.get(parsed.scheme.lower(), 0)
    except ValueError:
        return None
    if not host or not 1 <= port <= 65535:
        return None
    normalized = _valid_endpoint_host(host)
    return (normalized, port) if normalized is not None else None


def is_adb_endpoint(
    raw: str,
    configured: tuple[tuple[str, int], ...] | None = None,
) -> bool:
    endpoints = (
        parse_adb_endpoints(os.getenv(ADB_ENDPOINTS_ENV, ""))
        if configured is None
        else configured
    )
    candidate = _candidate_adb_key(raw)
    return candidate is not None and candidate in endpoints


def _sandbox_proxy_key(raw: str) -> str | None:
    value = (raw or "").strip()
    if not value:
        return None
    # A /32 or /128 is an address identity, not a broader network declaration.
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        network = None
    if network is not None:
        if network.prefixlen != network.max_prefixlen:
            return None
        return network.network_address.compressed
    try:
        return normalize_target_host(value)
    except InvalidScope:
        return None


@dataclass(slots=True)
class _SandboxProxyEntry:
    name: str = ""
    addresses: set[str] = field(default_factory=set)
    revision: int = 0


class SandboxProxyRegistry:
    """Thread-safe mirror of the task sandbox proxy identity reported by a runner.

    The stable proxy name survives address rotation. Address reports replace
    the prior set and are revision-ordered so a late response cannot resurrect
    a retired address. Retest sandbox identities are not recorded because
    callers must provide a positive integer task ID.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[int, _SandboxProxyEntry] = {}

    def record_name(self, task_id: int, name: str) -> None:
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            return
        key = _sandbox_proxy_key(name)
        if key is None:
            return
        with self._lock:
            entry = self._entries.setdefault(task_id, _SandboxProxyEntry())
            entry.name = key

    def record_addresses(
        self,
        task_id: int,
        revision: int,
        *hosts: str,
    ) -> None:
        if (
            isinstance(task_id, bool)
            or not isinstance(task_id, int)
            or task_id <= 0
            or isinstance(revision, bool)
            or not isinstance(revision, int)
            or revision < 0
            or not hosts
        ):
            return
        addresses = {
            key
            for host in hosts
            if (key := _sandbox_proxy_key(host)) is not None
        }
        with self._lock:
            entry = self._entries.setdefault(task_id, _SandboxProxyEntry())
            if revision < entry.revision:
                return
            entry.revision = revision
            entry.addresses = addresses

    def is_proxy(self, task_id: int, raw: str) -> bool:
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            return False
        key = _sandbox_proxy_key(raw)
        if key is None:
            return False
        with self._lock:
            entry = self._entries.get(task_id)
            if entry is None:
                return False
            return key == entry.name or key in entry.addresses

    def hosts(self, task_id: int) -> tuple[str, ...]:
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            return ()
        with self._lock:
            entry = self._entries.get(task_id)
            return tuple(sorted(entry.addresses)) if entry else ()

    def forget(self, task_id: int) -> None:
        if isinstance(task_id, bool) or not isinstance(task_id, int) or task_id <= 0:
            return
        with self._lock:
            self._entries.pop(task_id, None)


@dataclass(frozen=True, slots=True)
class TaskScopeTargetGuard:
    """Drop-in GoalsDecomposer scope guard matching ARTEX's proxy/ADB exclusions."""

    sandbox_proxies: SandboxProxyRegistry
    adb_endpoints: tuple[tuple[str, int], ...] | None = None

    def __call__(self, task_id: int, value: str) -> str | None:
        if self.sandbox_proxies.is_proxy(task_id, value):
            return f"{value} is this task's own sandbox egress proxy, not a target"
        if is_adb_endpoint(value, self.adb_endpoints):
            return f"{value} is a configured ADB platform endpoint, not a target"
        return None


def task_scope_target_guard(
    sandbox_proxies: SandboxProxyRegistry,
    *,
    adb_endpoints: tuple[tuple[str, int], ...] | None = None,
) -> TaskScopeTargetGuard:
    """Build a task scope guard; by default ADB endpoints are read from env per call."""
    if not isinstance(sandbox_proxies, SandboxProxyRegistry):
        raise TypeError("sandbox_proxies must be a SandboxProxyRegistry")
    return TaskScopeTargetGuard(sandbox_proxies, adb_endpoints)


__all__ = [
    "ADB_ENDPOINTS_ENV",
    "SandboxProxyRegistry",
    "TaskScopeTargetGuard",
    "is_adb_endpoint",
    "parse_adb_endpoints",
    "task_scope_target_guard",
]
