from __future__ import annotations

import pytest

from artex.egress.scope_guard import (
    SandboxProxyRegistry,
    TaskScopeTargetGuard,
    is_adb_endpoint,
    parse_adb_endpoints,
    task_scope_target_guard,
)


def test_parse_adb_endpoints_accepts_exact_private_and_loopback_host_port_only():
    parsed = parse_adb_endpoints(
        "tcp:127.0.0.1:5555, 192.168.1.50:5555\n[::1]:5555 "
        "10.0.0.5:5037 10.0.0.5:5037"
    )
    assert parsed == (
        ("127.0.0.1", 5555),
        ("192.168.1.50", 5555),
        ("::1", 5555),
        ("10.0.0.5", 5037),
    )


@pytest.mark.parametrize(
    "value",
    (
        "192.168.1.50",
        "192.168.1.0/24",
        "emulator.local:5555",
        "169.254.169.254:80",
        "169.254.10.1:80",
        "100.100.100.200:80",
        "100.64.0.1:5555",
        "0.0.0.0:5555",
        "224.0.0.1:5555",
        "192.168.1.50:0",
        "192.168.1.50:70000",
        "192.168.1.50:5555/path",
        "user@192.168.1.50:5555",
    ),
)
def test_parse_adb_endpoints_drops_bare_hosts_cidrs_and_reserved_addresses(value):
    assert parse_adb_endpoints(value) == ()


def test_adb_endpoint_matching_is_exact_host_and_port_and_accepts_tcp_or_url(monkeypatch):
    monkeypatch.setenv(
        "ARTEX_ADB_ENDPOINTS",
        "tcp:127.0.0.1:5555, 192.168.1.50:5555",
    )

    assert is_adb_endpoint("127.0.0.1:5555")
    assert is_adb_endpoint("tcp://127.0.0.1:5555")
    assert is_adb_endpoint("http://127.0.0.1:5555/adb")
    assert is_adb_endpoint("192.168.1.50:5555")
    assert not is_adb_endpoint("192.168.1.50")
    assert not is_adb_endpoint("192.168.1.50:5556")
    assert not is_adb_endpoint("192.168.1.51:5555")
    assert not is_adb_endpoint("192.168.1.50/32")


def test_sandbox_proxy_registry_records_stable_name_and_runner_addresses():
    registry = SandboxProxyRegistry()
    registry.record_name(9000, "artex-egress-9000:3128")
    registry.record_addresses(9000, 1, "172.29.0.2", "172.29.0.3/32")

    assert registry.is_proxy(9000, "artex-egress-9000")
    assert registry.is_proxy(9000, "artex-egress-9000:3128")
    assert registry.is_proxy(9000, "172.29.0.2")
    assert registry.is_proxy(9000, "172.29.0.3/32")
    assert registry.hosts(9000) == ("172.29.0.2", "172.29.0.3")

    assert not registry.is_proxy(9001, "artex-egress-9000")
    assert not registry.is_proxy(9000, "172.29.0.4")


def test_proxy_rotation_replaces_addresses_and_ignores_stale_revisions():
    registry = SandboxProxyRegistry()
    registry.record_name(9001, "artex-egress-9001:3128")
    registry.record_addresses(9001, 3, "192.0.2.30")

    registry.record_addresses(9001, 4, "192.0.2.31")
    assert registry.is_proxy(9001, "192.0.2.31")
    assert not registry.is_proxy(9001, "192.0.2.30")

    registry.record_addresses(9001, 2, "192.0.2.32")
    assert registry.hosts(9001) == ("192.0.2.31",)
    assert not registry.is_proxy(9001, "192.0.2.32")

    # Equal revisions describe the same proxy instance; the last inspection
    # replaces its address list, while the stable name remains registered.
    registry.record_addresses(9001, 4, "192.0.2.33")
    assert registry.hosts(9001) == ("192.0.2.33",)
    assert registry.is_proxy(9001, "artex-egress-9001:3128")


def test_retest_or_non_numeric_sandbox_ids_are_never_recorded():
    registry = SandboxProxyRegistry()
    registry.record_name(0, "retest-proxy")
    registry.record_addresses(-1, 1, "192.0.2.80")
    assert not registry.is_proxy(0, "retest-proxy")
    assert registry.hosts(-1) == ()


def test_task_scope_guard_rejects_own_proxy_and_configured_adb_only():
    registry = SandboxProxyRegistry()
    registry.record_name(55, "artex-egress-55:3128")
    registry.record_addresses(55, 1, "172.29.0.5")
    guard = task_scope_target_guard(
        registry,
        adb_endpoints=(("127.0.0.1", 5555),),
    )

    assert "sandbox egress proxy" in guard(55, "172.29.0.5")
    assert "sandbox egress proxy" in guard(55, "artex-egress-55:3128")
    assert "ADB platform endpoint" in guard(55, "tcp://127.0.0.1:5555")
    assert guard(55, "app.example.test") is None
    assert guard(55, "192.0.2.99") is None
    assert guard(56, "172.29.0.5") is None


def test_task_scope_guard_uses_adb_environment_when_no_snapshot_is_injected(monkeypatch):
    monkeypatch.setenv("ARTEX_ADB_ENDPOINTS", "127.0.0.1:5037")
    guard = TaskScopeTargetGuard(SandboxProxyRegistry())
    assert "ADB platform endpoint" in guard(7, "127.0.0.1:5037")
    assert guard(7, "127.0.0.1:5038") is None


def test_task_scope_guard_factory_requires_registry():
    with pytest.raises(TypeError, match="SandboxProxyRegistry"):
        task_scope_target_guard(object())
