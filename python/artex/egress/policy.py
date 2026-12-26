"""Pure host/address egress policy matching ARTEX's sandbox policy.

This module evaluates grants and block rules. It deliberately does not resolve
DNS, open sockets, pin a dial, or re-check HTTP redirects. Those are separate
runtime enforcement layers and must still be used by a production worker.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, Sequence
from urllib.parse import urlsplit

_DOMAIN_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
_DENY_DOMAIN_ALLOWED = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-._")

NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")

# Default-denied destinations need an explicit task CIDR. An explicit CIDR may
# open these ranges except for the immutable NEVER ranges below.
DEFAULT_DENIED_PREFIXES = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "100.100.100.200/32",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.192/32",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "fd00:ec2::254/128",
    "fd00:ec2::23/128",
    "fd20:ce::254/128",
    "fd00:c1::a9fe:a9fe/128",
    "fd00:42::42/128",
    "fd00:a9fe:a9fe::1/128",
    "fd00:100::100:200/128",
    "2001::/23",
    "2001:db8::/32",
    "3fff::/20",
    "2002::/16",
))

# NEVER cannot be overridden by a task CIDR. This includes management
# overlays, cloud metadata, loopback/unspecified/link-local and transition
# encodings of metadata/management destinations.
NEVER_PREFIXES = tuple(ipaddress.ip_network(value) for value in (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "fe80::/10",
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
    "64:ff9b:1::/48",
    "fd00:ec2::/32",
))
_METADATA_IPV4 = tuple(ipaddress.ip_address(value) for value in (
    "100.100.100.200",
    "168.63.129.16",
    "169.254.169.254",
    "192.0.0.192",
))
_METADATA_IPV6 = tuple(ipaddress.ip_address(value) for value in (
    "fd00:ec2::254",
    "fd00:ec2::23",
    "fd20:ce::254",
    "fd00:c1::a9fe:a9fe",
    "fd00:42::42",
    "fd00:a9fe:a9fe::1",
    "fd00:100::100:200",
))
_MANAGEMENT_PREFIXES = tuple(ipaddress.ip_network(value) for value in (
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
    "64:ff9b::6440:0/106",
    "2002:6440::/26",
))
_IPV6_GLOBAL = ipaddress.ip_network("2000::/3")


class EgressPolicyError(RuntimeError):
    """A target was refused by the task's egress policy."""


class EgressResolutionError(RuntimeError):
    """An in-scope hostname could not be resolved to a usable address."""


@dataclass(frozen=True, slots=True)
class DenyRule:
    kind: str
    pattern: str


@dataclass(frozen=True, slots=True)
class EgressDecision:
    allowed: bool
    host: str
    reason: str
    resolved_ip: str = ""
    rule: DenyRule | None = None
    requires_resolution: bool = False


@dataclass(frozen=True, slots=True)
class _ParsedDeny:
    kind: str
    pattern: str
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None


def _idna_ascii(value: str) -> str:
    """Match Go idna.Lookup's ASCII spelling using Python's IDNA codec."""
    try:
        return value.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        return value


def _canonical_domain(value: str) -> str:
    return _idna_ascii(value.strip().lower().rstrip("."))


def _scope_domain_spellings(value: str) -> tuple[str, ...]:
    raw = value.strip().lower().rstrip(".")
    if not raw:
        return ()
    ascii_value = _idna_ascii(raw)
    if ascii_value != raw:
        try:
            ipaddress.ip_address(ascii_value)
        except ValueError:
            if ascii_value and not ascii_value.startswith(".") and ".." not in ascii_value:
                return raw, ascii_value
    return (raw,)


def _valid_domain(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        pass
    labels = value.split(".")
    return all(label and _DOMAIN_LABEL.fullmatch(label) for label in labels)


def _parse_host(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ValueError("target is empty")
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("target URLs containing user information are not accepted")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("target URL contains an invalid port") from exc
        host = parsed.hostname
    else:
        if any(char in value for char in "/\\?#@"):
            raise ValueError("target must be a hostname, IP, or absolute URL")
        if value.startswith("[") and "]" in value:
            end = value.index("]")
            host = value[1:end]
            remainder = value[end + 1:]
            if remainder:
                if not remainder.startswith(":") or not remainder[1:].isdigit():
                    raise ValueError("target contains an invalid port")
                port = int(remainder[1:])
                if not 1 <= port <= 65535:
                    raise ValueError("target port is outside the valid range")
        else:
            try:
                address = ipaddress.ip_address(value)
                host = str(address)
            except ValueError:
                if value.count(":") == 1:
                    host, port_text = value.rsplit(":", 1)
                    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
                        raise ValueError("target contains an invalid port")
                else:
                    host = value
    if not host:
        raise ValueError("target URL has no hostname")
    canonical = host.rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(canonical))
    except ValueError:
        pass
    ascii_host = _idna_ascii(canonical)
    if not _valid_domain(ascii_host):
        raise ValueError("hostname contains an invalid DNS label")
    return ascii_host


def _prefix(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid scope CIDR {raw!r}") from exc


def _unmap_network(network):
    address = network.network_address
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None and network.prefixlen >= 96:
        return ipaddress.ip_network(
            f"{address.ipv4_mapped}/{network.prefixlen - 96}",
            strict=False,
        )
    return network


def _clean_address(address):
    normalized = ipaddress.ip_address(str(address).split("%", 1)[0])
    if isinstance(normalized, ipaddress.IPv6Address) and normalized.ipv4_mapped is not None:
        return normalized.ipv4_mapped
    return normalized


def translated_ipv4(address):
    """Extract the embedded IPv4 from IPv4-mapped, RFC6052 NAT64 or 6to4."""
    address = _clean_address(address)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return address.ipv4_mapped
        if address in NAT64_WELL_KNOWN:
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        if address in ipaddress.ip_network("2002::/16"):
            return ipaddress.IPv4Address(int(address) >> 80 & 0xFFFFFFFF)
    return None


def _metadata_or_management(address) -> bool:
    address = _clean_address(address)
    address = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped else address
    extracted = translated_ipv4(address)
    if extracted is not None:
        address = extracted
    if address in _METADATA_IPV4 or address in _METADATA_IPV6:
        return True
    return any(address in prefix for prefix in _MANAGEMENT_PREFIXES)


def _default_denied(address) -> bool:
    address = _clean_address(address)
    extracted = translated_ipv4(address)
    if extracted is not None:
        address = extracted
    if isinstance(address, ipaddress.IPv6Address):
        if address not in _IPV6_GLOBAL:
            return True
    return any(address in prefix for prefix in DEFAULT_DENIED_PREFIXES)


def _never_denied(address, extra_never) -> bool:
    address = _clean_address(address)
    if _metadata_or_management(address):
        return True
    if address in NAT64_LOCAL_USE:
        return True
    extracted = translated_ipv4(address)
    if extracted is not None and _metadata_or_management(extracted):
        return True
    if any(address in prefix for prefix in NEVER_PREFIXES):
        return True
    return any(address in prefix for prefix in extra_never)


def _canonical_deny_domain(pattern: str, kind: str) -> str:
    value = pattern.strip().lower()
    if kind == "domain_suffix":
        if value.startswith("*."):
            value = value[2:]
        elif value.startswith("."):
            value = value[1:]
    return _canonical_domain(value)


def _parse_deny_rule(rule: DenyRule) -> _ParsedDeny:
    if not isinstance(rule.kind, str) or not 1 <= len(rule.kind.encode("utf-8")) <= 32:
        raise ValueError("deny rule kind must be 1-32 bytes")
    if not isinstance(rule.pattern, str):
        raise TypeError("deny rule pattern must be a string")
    pattern = rule.pattern.strip()
    if not pattern:
        raise ValueError(f"deny rule {rule.kind!r} has an empty pattern")
    if len(pattern.encode("utf-8")) > 512:
        raise ValueError(f"deny rule {rule.kind!r} pattern exceeds 512 bytes")
    if "\x00" in pattern:
        raise ValueError(f"deny rule {rule.kind!r} pattern contains a NUL byte")

    if rule.kind in {"exact_domain", "domain_suffix", "fuzzy_domain"}:
        normalized = _canonical_deny_domain(pattern, rule.kind)
        if not normalized:
            raise ValueError(f"deny rule {rule.kind!r} has an empty domain pattern")
        for character in normalized:
            if character not in _DENY_DOMAIN_ALLOWED and ord(character) <= 127:
                raise ValueError(
                    f"deny rule {rule.kind!r} pattern contains {character!r}, which cannot appear in a host name"
                )
        return _ParsedDeny(rule.kind, normalized)
    if rule.kind == "exact_ip":
        try:
            address = ipaddress.ip_address(pattern.split("%", 1)[0])
        except ValueError as exc:
            raise ValueError(f"invalid deny IP {pattern!r}") from exc
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        return _ParsedDeny(rule.kind, str(address), address=address)
    if rule.kind == "cidr":
        network = _unmap_network(_prefix(pattern))
        return _ParsedDeny(rule.kind, str(network), network=network)
    raise ValueError(f"unsupported deny rule kind {rule.kind!r}")


def _deny_matches(rule: _ParsedDeny, host: str, address=None) -> bool:
    if rule.kind == "exact_domain":
        return address is None and host == rule.pattern
    if rule.kind == "domain_suffix":
        return address is None and (host == rule.pattern or host.endswith("." + rule.pattern))
    if rule.kind == "fuzzy_domain":
        return address is None and rule.pattern in host
    if rule.kind == "exact_ip":
        return address is not None and address == rule.address
    if rule.kind == "cidr":
        return address is not None and address in rule.network
    return False


class EgressPolicy:
    """Default-deny host policy with explicit deny precedence and hard denies.

    This is the policy decision layer only. Use it together with an independent
    dial-time resolver/pinner and redirect checker; it does not enforce either.
    """

    def __init__(
        self,
        domains: Sequence[str] = (),
        cidrs: Sequence[str] = (),
        *,
        deny_rules: Sequence[DenyRule] = (),
        never: Sequence[str] = (),
        local_addresses: Iterable[str] = (),
    ) -> None:
        self.domains: tuple[str, ...] = ()
        self.exact_hosts: frozenset[str] = frozenset()
        self.cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(_prefix(x) for x in cidrs if x.strip())
        self.extra_never = tuple(_prefix(x) for x in never)
        self.local_addresses = frozenset(
            ipaddress.ip_address(str(x).split("%", 1)[0])
            for x in local_addresses
        )
        suffixes: list[str] = []
        exacts: set[str] = set()
        for item in domains:
            if not isinstance(item, str):
                raise TypeError("scope domain grants must be strings")
            value = item.strip().lower()
            exact = value.startswith("=")
            if exact:
                value = value[1:]
                if not value or "=" in value or value.startswith(("*.",".")):
                    continue
            value = value.removeprefix("*.").removeprefix(".").rstrip(".")
            if not value:
                continue
            spellings = _scope_domain_spellings(value)
            for spelling in spellings:
                if exact:
                    exacts.add(spelling)
                else:
                    suffixes.append(spelling)
        self.domains = tuple(suffixes)
        self.exact_hosts = frozenset(exacts)
        self._set_deny(deny_rules)

    @classmethod
    def from_grants(
        cls,
        grants: Iterable[object],
        *,
        deny_rules: Sequence[DenyRule] = (),
        never: Sequence[str] = (),
        local_addresses: Iterable[str] = (),
    ) -> EgressPolicy:
        domains: list[str] = []
        cidrs: list[str] = []
        for grant in grants:
            kind = str(getattr(grant, "kind", ""))
            value = str(getattr(grant, "value", ""))
            if kind in {"domain", "root_domain", "subdomain"}:
                domains.append(value)
            elif kind == "exact_host":
                domains.append("=" + value)
            elif kind in {"cidr", "ip", "ip_range"}:
                cidrs.append(value)
        return cls(
            domains,
            cidrs,
            deny_rules=deny_rules,
            never=never,
            local_addresses=local_addresses,
        )

    def _set_deny(self, rules: Sequence[DenyRule]) -> None:
        parsed = tuple(_parse_deny_rule(rule) for rule in rules)
        # Replace only after every rule validates, matching SetDeny's atomicity.
        self.deny_rules = tuple(
            DenyRule(item.kind, item.pattern) for item in parsed
        )
        self._parsed_deny_rules = parsed

    def set_deny(self, rules: Sequence[DenyRule]) -> None:
        self._set_deny(rules)

    def _denied_domain(self, host: str) -> _ParsedDeny | None:
        normalized = _canonical_domain(host)
        return next(
            (rule for rule in self._parsed_deny_rules if _deny_matches(rule, normalized)),
            None,
        )

    def _denied_address(self, address):
        address = ipaddress.ip_address(str(address).split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        extracted = translated_ipv4(address)
        candidates = (address, extracted) if extracted is not None else (address,)
        for candidate in candidates:
            for rule in self._parsed_deny_rules:
                if _deny_matches(rule, "", candidate):
                    return rule
        return None

    def domain_allowed(self, host: str) -> bool:
        normalized = _canonical_domain(host)
        if not normalized:
            return False
        if normalized in self.exact_hosts:
            return True
        for spelling in _scope_domain_spellings(host):
            if spelling in self.exact_hosts:
                return True
            for suffix in self.domains:
                if spelling == suffix or spelling.endswith("." + suffix):
                    return True
        return False

    def host_in_scope(self, target: str) -> bool:
        try:
            host = _parse_host(target)
        except ValueError:
            return False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return self._denied_domain(host) is None and self.domain_allowed(host)
        if self._denied_address(address) is not None or _never_denied(address, self.extra_never):
            return False
        return any(address in network for network in self.cidrs)

    def _ip_in_scope_cidr(self, address) -> bool:
        address = ipaddress.ip_address(str(address).split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if _never_denied(address, self.extra_never):
            return False
        extracted = translated_ipv4(address)
        if extracted is not None:
            if _never_denied(extracted, self.extra_never) or _needs_scope_cidr(extracted, self.local_addresses):
                return False
        return any(address in network for network in self.cidrs)

    def resolve_and_check(
        self,
        host: str,
        resolved_addresses: Sequence[str],
    ) -> EgressDecision:
        try:
            normalized = _parse_host(host)
        except ValueError as exc:
            return EgressDecision(False, host, f"invalid target: {exc}")
        try:
            literal = ipaddress.ip_address(normalized)
        except ValueError:
            if self._denied_domain(normalized) is not None:
                rule = self._denied_domain(normalized)
                return EgressDecision(False, normalized, f"domain is blocked by {rule.kind} rule {rule.pattern!r}")
            if not self.domain_allowed(normalized):
                return EgressDecision(False, normalized, "domain is not in task scope")
            if not resolved_addresses:
                raise EgressResolutionError(f"{normalized!r} is in task scope but DNS returned no addresses")
            addresses = []
            for raw in resolved_addresses:
                try:
                    address = ipaddress.ip_address(str(raw).split("%", 1)[0])
                except ValueError as exc:
                    raise EgressResolutionError(f"invalid DNS address {raw!r}") from exc
                addresses.append(address)
            for address in addresses:
                rule = self._denied_address(address)
                if rule is not None:
                    return EgressDecision(False, normalized, f"resolved address {address} is blocked by {rule.kind} rule {rule.pattern!r}")
            management_blocked = False
            candidates = []
            for raw, address in zip(resolved_addresses, addresses):
                if _metadata_or_management(address):
                    management_blocked = True
                    continue
                allowed = (
                    ("%" not in str(raw) and self._ip_in_scope_cidr(address))
                    or (
                        not _needs_scope_cidr(address, self.local_addresses)
                        and not _never_denied(address, self.extra_never)
                    )
                )
                if allowed:
                    candidates.append(address)
            if candidates:
                # ARTEX prefers IPv4 to work with IPv4-only worker networks.
                candidates.sort(key=lambda item: (item.version != 4, item.packed))
                return EgressDecision(True, normalized, "target and resolved address are in scope", str(candidates[0]))
            if management_blocked:
                return EgressDecision(False, normalized, "resolved address belongs to a protected management or metadata network")
            return EgressDecision(False, normalized, "name resolved only to disallowed, private or non-public addresses")

        rule = self._denied_address(literal)
        if rule is not None:
            return EgressDecision(False, normalized, f"IP is blocked by {rule.kind} rule {rule.pattern!r}", str(literal), self._as_public_rule(rule))
        if _never_denied(literal, self.extra_never):
            return EgressDecision(False, normalized, "IP is in a protected NEVER network", str(literal))
        if not self._ip_in_scope_cidr(literal):
            return EgressDecision(False, normalized, "IP is not in task scope CIDRs", str(literal))
        return EgressDecision(True, normalized, "literal IP is covered by an operator CIDR", str(literal))

    @staticmethod
    def _as_public_rule(rule: _ParsedDeny) -> DenyRule:
        return DenyRule(rule.kind, rule.pattern)

    def check_url(
        self,
        raw_url: str,
        *,
        resolved_addresses: Sequence[str] | None = None,
    ) -> EgressDecision:
        try:
            parsed = urlsplit(raw_url.strip())
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https", "ws", "wss"}:
                raise ValueError(f"scheme {scheme!r} is not allowed in sandbox mode")
            if not parsed.hostname:
                raise ValueError("URL has no host")
            _ = parsed.port
        except (ValueError, AttributeError) as exc:
            return EgressDecision(False, raw_url, f"invalid URL: {exc}")
        host = parsed.hostname
        try:
            address = ipaddress.ip_address(host.split("%", 1)[0])
        except ValueError:
            if resolved_addresses is None:
                if self._denied_domain(host) is not None:
                    rule = self._denied_domain(host)
                    return EgressDecision(False, host, f"domain is blocked by {rule.kind} rule {rule.pattern!r}")
                if not self.domain_allowed(host):
                    return EgressDecision(False, host, "domain is not in task scope")
                return EgressDecision(
                    False,
                    host,
                    "domain is in task scope but DNS validation is required before connecting",
                    requires_resolution=True,
                )
            return self.resolve_and_check(host, resolved_addresses)
        return self.resolve_and_check(host, ())

def _needs_scope_cidr(address, local_addresses: Iterable) -> bool:
    address = _clean_address(address)
    if _default_denied(address):
        return True
    address = ipaddress.ip_address(str(address).split("%", 1)[0])
    extracted = translated_ipv4(address)
    if extracted is not None and _default_denied(extracted):
        return True
    return address in local_addresses or (extracted is not None and extracted in local_addresses)


__all__ = [
    "DEFAULT_DENIED_PREFIXES",
    "DenyRule",
    "EgressDecision",
    "EgressPolicy",
    "EgressPolicyError",
    "EgressResolutionError",
    "NAT64_LOCAL_USE",
    "NAT64_WELL_KNOWN",
    "NEVER_PREFIXES",
    "translated_ipv4",
]
