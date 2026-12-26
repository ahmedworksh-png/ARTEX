from __future__ import annotations

import pytest

from artex.domain.models import ConstraintEffect, OperationConstraint, ScopeEntry, ScopeKind
from artex.domain.scope import InvalidScope, ScopePolicy, normalize_target_host


def test_normalize_target_host_accepts_url_host_and_canonicalizes() -> None:
    assert normalize_target_host("HTTPS://Api.Example.COM:8443/path?q=1") == "api.example.com"
    assert normalize_target_host("EXAMPLE.com.") == "example.com"
    assert normalize_target_host("192.0.2.10") == "192.0.2.10"


def test_normalize_target_host_rejects_userinfo_and_malformed_host() -> None:
    with pytest.raises(InvalidScope):
        normalize_target_host("https://user:pass@example.com/")
    with pytest.raises(InvalidScope):
        normalize_target_host("https://")
    with pytest.raises(InvalidScope):
        normalize_target_host("bad..example.com")
    with pytest.raises(InvalidScope):
        normalize_target_host("example.com:not-a-port")


def test_subdomain_entry_is_exact_not_a_suffix_match() -> None:
    policy = ScopePolicy([ScopeEntry(ScopeKind.SUBDOMAIN, "api.example.com")])
    assert policy.authorize("api.example.com", "http_get").allowed
    assert not policy.authorize("v2.api.example.com", "http_get").allowed
    assert not policy.authorize("notapi.example.com", "http_get").allowed


def test_root_domain_entry_covers_apex_and_subdomains_only() -> None:
    policy = ScopePolicy([ScopeEntry(ScopeKind.ROOT_DOMAIN, "example.com")])
    assert policy.authorize("example.com", "http_get").allowed
    assert policy.authorize("api.example.com", "http_get").allowed
    assert not policy.authorize("example.com.attacker.test", "http_get").allowed


def test_cidr_and_ip_entries_are_address_based() -> None:
    policy = ScopePolicy([
        ScopeEntry(ScopeKind.CIDR, "192.0.2.0/28"),
        ScopeEntry(ScopeKind.IP, "2001:db8::1"),
    ])
    assert policy.authorize("192.0.2.7", "tcp_connect").allowed
    assert not policy.authorize("192.0.2.32", "tcp_connect").allowed
    assert policy.authorize("2001:db8::1", "tcp_connect").allowed


def test_scope_is_default_deny_and_deny_constraint_wins() -> None:
    policy = ScopePolicy(
        [ScopeEntry(ScopeKind.ROOT_DOMAIN, "example.com")],
        [OperationConstraint(ConstraintEffect.DENY, "http_post", reason="writes prohibited")],
    )
    assert not policy.authorize("elsewhere.test", "http_get").allowed
    decision = policy.authorize("api.example.com", "http_post")
    assert not decision.allowed
    assert decision.reason == "writes prohibited"


def test_allow_constraints_restrict_the_operation() -> None:
    policy = ScopePolicy(
        [ScopeEntry(ScopeKind.ROOT_DOMAIN, "example.com")],
        [OperationConstraint(ConstraintEffect.ALLOW, "http_get")],
    )
    assert policy.authorize("api.example.com", "http_get").allowed
    assert not policy.authorize("api.example.com", "http_post").allowed


def test_invalid_scope_entries_fail_closed() -> None:
    with pytest.raises(InvalidScope):
        ScopePolicy([ScopeEntry(ScopeKind.CIDR, "not-a-cidr")])
    with pytest.raises(InvalidScope):
        ScopePolicy([ScopeEntry(ScopeKind.IP, "example.com")])
