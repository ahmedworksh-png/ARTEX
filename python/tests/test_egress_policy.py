from __future__ import annotations

import ipaddress

import pytest

from artex.egress.policy import (
    DEFAULT_DENIED_PREFIXES,
    DenyRule,
    EgressPolicy,
    EgressResolutionError,
    NAT64_LOCAL_USE,
    NAT64_WELL_KNOWN,
    NEVER_PREFIXES,
    translated_ipv4,
)


def test_exact_host_grant_does_not_widen_to_parent_sibling_or_child():
    policy = EgressPolicy(domains=("=a.example.test",))

    assert policy.host_in_scope("a.example.test")
    assert policy.host_in_scope("A.EXAMPLE.TEST.")
    assert not policy.host_in_scope("b.example.test")
    assert not policy.host_in_scope("example.test")
    assert not policy.host_in_scope("www.a.example.test")

    suffix = EgressPolicy(domains=("example.test",))
    assert suffix.host_in_scope("example.test")
    assert suffix.host_in_scope("a.example.test")
    assert suffix.host_in_scope("www.a.example.test")
    assert not suffix.host_in_scope("badexample.test")


def test_scope_grants_normalize_idna_and_exact_host_does_not_widen():
    suffix = EgressPolicy(domains=("bücher.example",))

    assert suffix.host_in_scope("xn--bcher-kva.example")
    assert suffix.host_in_scope("www.xn--bcher-kva.example")

    exact = EgressPolicy(domains=("=shop.bücher.example",))
    assert exact.host_in_scope("shop.bücher.example")
    assert exact.host_in_scope("shop.xn--bcher-kva.example")
    assert not exact.host_in_scope("other.shop.bücher.example")


@pytest.mark.parametrize(
    "pattern,denied",
    (
        ("admin.example.com", "admin.example.com"),
        ("*.blocked.example.com", "a.blocked.example.com"),
        (".blocked.example.com", "blocked.example.com"),
        ("EVIL", "not-evil.example.com"),
    ),
)
def test_domain_deny_rules_override_scope_allowlist(pattern, denied):
    kind = (
        "fuzzy_domain"
        if pattern == "EVIL"
        else "exact_domain"
        if pattern == "admin.example.com"
        else "domain_suffix"
    )
    policy = EgressPolicy(
        domains=("example.com",),
        deny_rules=(DenyRule(kind, pattern),),
    )
    assert not policy.host_in_scope(denied)
    assert policy.host_in_scope("www.example.com")


def test_deny_rules_are_atomic_and_invalid_rules_fail_closed():
    policy = EgressPolicy(
        domains=("example.com",),
        deny_rules=(DenyRule("exact_domain", "secret.example.com"),),
    )

    with pytest.raises(ValueError, match="unsupported deny rule kind"):
        policy.set_deny((
            DenyRule("exact_domain", "new.example.com"),
            DenyRule("exact_url", "https://example.com/admin"),
        ))

    assert not policy.host_in_scope("secret.example.com")
    assert policy.host_in_scope("www.example.com")
    # The failed replacement must leave the original deny policy intact;
    # the broad example.com suffix grant still admits the unrelated new host.
    assert policy.host_in_scope("new.example.com")


@pytest.mark.parametrize(
    "rule",
    (
        DenyRule("exact_domain", ""),
        DenyRule("domain_suffix", "https://example.com/a"),
        DenyRule("exact_domain", "host:8443"),
        DenyRule("exact_ip", "not-an-ip"),
        DenyRule("cidr", "not-a-cidr"),
        DenyRule("cidr", ""),
    ),
)
def test_invalid_deny_patterns_are_rejected(rule):
    with pytest.raises(ValueError):
        EgressPolicy(deny_rules=(rule,))


def test_block_rules_support_idna_exact_domain_and_suffix():
    policy = EgressPolicy(
        domains=("example",),
        deny_rules=(
            DenyRule("exact_domain", "bücher.example"),
            DenyRule("domain_suffix", "blocked.example"),
        ),
    )
    assert not policy.host_in_scope("xn--bcher-kva.example")
    assert not policy.host_in_scope("a.blocked.example")
    assert policy.host_in_scope("safe.example")


def test_private_ip_requires_explicit_cidr_but_operator_cidr_can_open_it():
    closed = EgressPolicy(domains=("example.test",))
    assert not closed.host_in_scope("10.1.2.3")
    assert not closed.host_in_scope("192.168.1.4")

    opened = EgressPolicy(
        domains=("example.test",),
        cidrs=("10.0.0.0/8", "192.168.1.0/24"),
    )
    assert opened.host_in_scope("10.1.2.3")
    assert opened.host_in_scope("192.168.1.4")
    assert not opened.host_in_scope("192.168.2.4")


def test_never_networks_cannot_be_opened_by_broad_task_cidrs():
    policy = EgressPolicy(
        domains=("example.test",),
        cidrs=("0.0.0.0/0", "::/0"),
    )
    for address in (
        "0.1.2.3",
        "127.0.0.1",
        "169.254.1.1",
        "::",
        "::1",
        "fe80::1",
        "100.64.1.1",
        "fd7a:115c:a1e0::1",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fd20:ce::254",
        "fd00:c1::a9fe:a9fe",
        "fd00:42::42",
        "fd00:a9fe:a9fe::1",
        "fd00:100::100:200",
    ):
        assert not policy.host_in_scope(address), address


def test_default_denied_private_ranges_can_be_opened_only_by_specific_cidr():
    policy = EgressPolicy(
        cidrs=(
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
        )
    )
    assert policy.host_in_scope("10.12.0.5")
    assert policy.host_in_scope("172.20.1.1")
    assert policy.host_in_scope("192.168.10.2")
    assert policy.host_in_scope("fd12:3456::1")
    assert not policy.host_in_scope("10.12.0.5/32")
    assert not policy.host_in_scope("11.12.0.5")


def test_ip_deny_rules_override_cidr_allowlist_including_mapped_forms():
    policy = EgressPolicy(
        cidrs=("203.0.113.0/24", "2001:db8:1::/48"),
        deny_rules=(
            DenyRule("exact_ip", "203.0.113.9"),
            DenyRule("cidr", "203.0.113.128/25"),
            DenyRule("exact_ip", "2001:db8:1::9"),
            DenyRule("cidr", "2001:db8:1:ff00::/56"),
        ),
    )
    for address in (
        "203.0.113.9",
        "203.0.113.200",
        "::ffff:203.0.113.9",
        "::ffff:203.0.113.200",
        "2001:db8:1::9",
        "2001:db8:1:ff01::1",
    ):
        assert not policy.host_in_scope(address), address
    for address in ("203.0.113.10", "203.0.113.127", "2001:db8:1::10"):
        assert policy.host_in_scope(address), address


def test_cidr_rules_normalize_ipv4_mapped_prefixes():
    policy = EgressPolicy(
        cidrs=("198.51.100.0/24",),
        deny_rules=(DenyRule("cidr", "::ffff:198.51.100.0/120"),),
    )
    assert not policy.host_in_scope("198.51.100.5")
    assert not policy.host_in_scope("::ffff:198.51.100.200")
    assert not policy.host_in_scope("198.51.100.255")
    assert policy.host_in_scope("198.51.101.5") is False


def test_nat64_and_6to4_translations_are_classified_before_scope():
    assert translated_ipv4(ipaddress.ip_address("64:ff9b::a9fe:a9fe")) == ipaddress.ip_address("169.254.169.254")
    assert translated_ipv4(ipaddress.ip_address("2002:a9fe:a9fe::")) == ipaddress.ip_address("169.254.169.254")

    policy = EgressPolicy(
        cidrs=("64:ff9b::/96", "2002::/16"),
    )
    assert not policy.host_in_scope("64:ff9b::a9fe:a9fe")
    assert not policy.host_in_scope("2002:a9fe:a9fe::")


def test_nat64_public_address_requires_explicit_translation_cidr():
    public_v4 = ipaddress.ip_address("93.184.216.34")
    nat64 = ipaddress.IPv6Address(int(NAT64_WELL_KNOWN.network_address) | int(public_v4))

    no_translation = EgressPolicy(domains=("example.test",))
    assert not no_translation.host_in_scope(str(nat64))

    explicit = EgressPolicy(cidrs=("64:ff9b::/96",))
    assert explicit.host_in_scope(str(nat64))


def test_local_interface_address_requires_explicit_cidr():
    address = "93.184.216.34"
    policy = EgressPolicy(
        domains=("example.test",),
        local_addresses=(address,),
    )
    assert not policy.host_in_scope(address)
    explicit = EgressPolicy(
        cidrs=("93.184.216.34/32",),
        local_addresses=(address,),
    )
    assert explicit.host_in_scope(address)


def test_domain_resolution_refuses_any_blocked_answer_even_if_other_answer_is_allowed():
    policy = EgressPolicy(
        domains=("example.test",),
        cidrs=("203.0.113.0/24", "198.51.100.0/24"),
        deny_rules=(DenyRule("exact_ip", "198.51.100.7"),),
    )

    decision = policy.resolve_and_check(
        "mixed.example.test",
        ("203.0.113.5", "198.51.100.7"),
    )
    assert not decision.allowed
    assert "blocked by exact_ip" in decision.reason

    good = policy.resolve_and_check(
        "mixed.example.test",
        ("203.0.113.5",),
    )
    assert good.allowed
    assert good.resolved_ip == "203.0.113.5"


def test_domain_resolution_prefers_ipv4_and_requires_scope_for_private_answers():
    policy = EgressPolicy(domains=("example.test",))
    result = policy.resolve_and_check(
        "www.example.test",
        ("2001:4860:4860::8888", "93.184.216.34"),
    )
    assert result.allowed and result.resolved_ip == "93.184.216.34"

    private = policy.resolve_and_check("private.example.test", ("10.1.2.3",))
    assert not private.allowed

    private_cidr = EgressPolicy(
        domains=("example.test",),
        cidrs=("10.0.0.0/8",),
    )
    opened = private_cidr.resolve_and_check("private.example.test", ("10.1.2.3",))
    assert opened.allowed and opened.resolved_ip == "10.1.2.3"


def test_in_scope_domain_with_no_addresses_is_a_resolution_failure_not_scope_denial():
    policy = EgressPolicy(domains=("example.test",))
    with pytest.raises(EgressResolutionError, match="DNS returned no addresses"):
        policy.resolve_and_check("www.example.test", ())


def test_check_url_requires_dns_validation_before_allowing_connection():
    policy = EgressPolicy(domains=("example.test",))

    unresolved = policy.check_url("https://www.example.test/path")
    assert not unresolved.allowed
    assert unresolved.requires_resolution

    resolved = policy.check_url(
        "https://www.example.test/path",
        resolved_addresses=("93.184.216.34",),
    )
    assert resolved.allowed
    assert resolved.resolved_ip == "93.184.216.34"


def test_check_url_rejects_invalid_schemes_and_hosts():
    policy = EgressPolicy(domains=("example.test",))
    assert not policy.check_url("file:///etc/passwd").allowed
    assert not policy.check_url("javascript:alert(1)").allowed
    assert not policy.check_url("https:///path").allowed
    assert not policy.check_url("https://not-in-scope.test/").allowed


def test_from_grants_accepts_task_egress_grant_shapes():
    grants = (
        type("Grant", (), {"kind": "domain", "value": "example.test"})(),
        type("Grant", (), {"kind": "exact_host", "value": "api.example.test"})(),
        type("Grant", (), {"kind": "cidr", "value": "203.0.113.0/24"})(),
    )
    policy = EgressPolicy.from_grants(grants)
    assert policy.host_in_scope("www.example.test")
    assert policy.host_in_scope("api.example.test")
    assert policy.host_in_scope("sub.api.example.test")  # covered by the root-domain grant
    exact_only = EgressPolicy.from_grants((
        type("Grant", (), {"kind": "exact_host", "value": "api.example.test"})(),
    ))
    assert exact_only.host_in_scope("api.example.test")
    assert not exact_only.host_in_scope("sub.api.example.test")
    assert policy.host_in_scope("203.0.113.7")


def test_prefix_constants_include_private_defaults_and_hard_denies():
    assert ipaddress.ip_network("10.0.0.0/8") in DEFAULT_DENIED_PREFIXES
    assert ipaddress.ip_network("169.254.0.0/16") in DEFAULT_DENIED_PREFIXES
    assert ipaddress.ip_network("127.0.0.0/8") in NEVER_PREFIXES
    assert NAT64_LOCAL_USE in NEVER_PREFIXES
