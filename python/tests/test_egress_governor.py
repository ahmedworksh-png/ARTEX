from __future__ import annotations

import asyncio
import os
import time

import pytest

from artex.egress.governor import (
    MAX_JITTER_SECONDS,
    MAX_SHARED_BODY_BYTES,
    PROFILES,
    GovernedResponse,
    Governor,
    Profile,
    current_governor,
    current_profile,
    host_key,
    profile_by_name,
    profile_from_env,
    set_profile,
)


def test_profiles_match_artx_go_values_exactly():
    assert PROFILES["quiet"] == Profile(
        "quiet", 2, 4, 1, 8, 0.5, 60.0, 3, 2.0, 60.0
    )
    assert PROFILES["balanced"] == Profile(
        "balanced", 5, 10, 2, 16, 0.2, 30.0, 3, 1.0, 30.0
    )
    assert PROFILES["aggressive"] == Profile(
        "aggressive", 20, 40, 4, 32, 0.1, 10.0, 2, 0.5, 10.0
    )
    assert MAX_JITTER_SECONDS == 0.250
    assert MAX_SHARED_BODY_BYTES == 2 << 20


def test_profile_lookup_off_unknown_and_user_agent_validation(monkeypatch):
    profile, ok = profile_by_name(" OFF ")
    assert ok and profile.name == "off" and profile.rps == 0

    profile, ok = profile_by_name("BaLaNcEd", user_agent=" ARTEX-Test/1.0 ")
    assert ok and profile.name == "balanced"
    assert profile.user_agent == "ARTEX-Test/1.0"

    profile, ok = profile_by_name("quiet", user_agent="bad\r\nheader")
    assert ok and profile.user_agent == ""

    profile, ok = profile_by_name("unknown")
    assert not ok and profile.name == "off"

    monkeypatch.setenv("ARTEX_NOISE_PROFILE", "aggressive")
    assert profile_from_env() == PROFILES["aggressive"]

    monkeypatch.setenv("ARTEX_NOISE_PROFILE", "not-a-profile")
    assert profile_from_env().name == "off"


def test_host_key_normalizes_scheme_default_port_idna_and_ip_literals():
    assert host_key("https://api.example.test:443/path") == "api.example.test"
    assert host_key("HTTPS://API.EXAMPLE.TEST./path") == "api.example.test"
    assert host_key("http://api.example.test:80/path") == "api.example.test"
    assert host_key("http://api.example.test:443/path") == "api.example.test:443"
    assert host_key("https://bücher.example/path") == "xn--bcher-kva.example"
    assert host_key("https://[2001:db8::1]:443/path") == "2001:db8::1"
    assert host_key("https://[::ffff:192.0.2.9]:8443/path") == "192.0.2.9:8443"
    assert host_key("https://[fe80::1%25eth0]:443/path") == "fe80::1%eth0"


@pytest.mark.asyncio
async def test_off_profile_is_strict_passthrough_and_does_not_retry_or_add_user_agent():
    governor = Governor(Profile(name="off", user_agent="must-not-be-added"))
    calls = []

    async def send(request):
        calls.append(request)
        return GovernedResponse(
            status_code=429,
            headers={"Retry-After": "0"},
            body=b"rate-limited",
            url=request.url,
        )

    response = await governor.request(
        "GET",
        "https://api.example.test/a",
        send,
        headers={"X-Test": "1"},
        task_key="task-1",
    )

    assert response.status_code == 429
    assert len(calls) == 1
    assert calls[0].headers == {"X-Test": "1"}
    assert await governor.snapshot() == ()


@pytest.mark.asyncio
async def test_user_agent_is_added_only_when_profile_active_and_not_overridden():
    governor = Governor(Profile("test", 100, 10, 2, 2, 0, 0, 0, 0, 0, "ARTEX-Test/1"))
    seen = []

    async def send(request):
        seen.append(dict(request.headers))
        return GovernedResponse(200, {}, b"ok")

    await governor.request("GET", "https://api.example.test/a", send)
    await governor.request(
        "GET",
        "https://api.example.test/b",
        send,
        headers={"user-agent": "caller-agent"},
    )

    assert seen[0]["User-Agent"] == "ARTEX-Test/1"
    assert seen[1] == {"user-agent": "caller-agent"}


@pytest.mark.asyncio
async def test_token_bucket_paces_sequential_requests_after_initial_burst():
    governor = Governor(
        Profile(
            name="test",
            rps=80,
            burst=1,
            max_per_host=1,
            max_global=2,
            jitter=0,
        ),
    )

    start = time.monotonic()
    for _ in range(5):
        await governor.wait("api.example.test")
    elapsed = time.monotonic() - start

    assert elapsed >= 0.035
    snapshot = await governor.snapshot()
    assert len(snapshot) == 1
    assert snapshot[0].rpm == 5
    assert snapshot[0].inflight == 0
    assert snapshot[0].peak_inflight == 0


@pytest.mark.asyncio
async def test_host_and_global_concurrency_limits_are_enforced():
    host_governor = Governor(
        Profile("host", 10000, 100, 2, 20, 0, 0, 0, 0, 0)
    )
    host_active = 0
    host_peak = 0
    guard = asyncio.Lock()

    async def slow_send(_request):
        nonlocal host_active, host_peak
        async with guard:
            host_active += 1
            host_peak = max(host_peak, host_active)
        await asyncio.sleep(0.015)
        async with guard:
            host_active -= 1
        return GovernedResponse(200, {}, b"ok")

    await asyncio.gather(*(
        host_governor.request("GET", "https://api.example.test/x", slow_send)
        for _ in range(8)
    ))
    assert host_peak <= 2

    global_governor = Governor(
        Profile("global", 10000, 100, 10, 2, 0, 0, 0, 0, 0)
    )
    active = 0
    peak = 0

    async def global_send(request):
        nonlocal active, peak
        async with guard:
            active += 1
            peak = max(peak, active)
        await asyncio.sleep(0.015)
        async with guard:
            active -= 1
        return GovernedResponse(200, {}, b"ok")

    urls = [f"https://host-{i}.example.test/x" for i in range(8)]
    await asyncio.gather(*(
        global_governor.request("GET", url, global_send)
        for url in urls
    ))
    assert peak <= 2


@pytest.mark.asyncio
async def test_concurrent_gets_coalesce_per_task_namespace_url_and_headers():
    governor = Governor(
        Profile("test", 1000, 100, 10, 20, 0, 0, 0, 0, 0)
    )
    calls = 0
    entered = asyncio.Event()
    release = asyncio.Event()

    async def send(request):
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        return GovernedResponse(200, {"Content-Type": "text/plain"}, b"shared")

    tasks = [
        asyncio.create_task(governor.request(
            "GET",
            "https://api.example.test/items",
            send,
            headers={"Accept": "application/json"},
            task_key="task-1",
            namespace="webfetch",
        ))
        for _ in range(12)
    ]
    await entered.wait()
    await asyncio.sleep(0)
    release.set()
    responses = await asyncio.gather(*tasks)

    assert calls == 1
    assert all(response.body == b"shared" for response in responses)
    snapshot = await governor.snapshot()
    assert snapshot[0].duplicates_avoided == 11


@pytest.mark.asyncio
async def test_get_cache_is_task_and_namespace_scoped_and_respects_ttl():
    governor = Governor(
        Profile("test", 1000, 100, 10, 20, 0, 30.0, 0, 0, 0)
    )
    calls = []

    async def send(request):
        calls.append((request.task_key, request.namespace))
        return GovernedResponse(200, {}, f"{request.task_key}:{request.namespace}".encode())

    args = ("GET", "https://api.example.test/items", send)
    first = await governor.request(*args, task_key="task-1", namespace="one")
    second = await governor.request(*args, task_key="task-1", namespace="one")
    other_task = await governor.request(*args, task_key="task-2", namespace="one")
    other_namespace = await governor.request(*args, task_key="task-1", namespace="two")
    assert first.body == second.body == b"task-1:one"
    assert other_task.body == b"task-2:one"
    assert other_namespace.body == b"task-1:two"
    assert calls == [("task-1", "one"), ("task-2", "one"), ("task-1", "two")]


@pytest.mark.asyncio
async def test_get_does_not_share_different_headers_and_only_cacheable_statuses():
    governor = Governor(
        Profile("test", 1000, 100, 10, 20, 0, 30.0, 0, 0, 0)
    )
    calls = 0

    async def send(_request):
        nonlocal calls
        calls += 1
        return GovernedResponse(503 if calls == 1 else 200, {}, b"body")

    one = await governor.request(
        "GET",
        "https://api.example.test/items",
        send,
        headers={"Authorization": "one"},
        task_key="task-1",
    )
    retry = await governor.request(
        "GET",
        "https://api.example.test/items",
        send,
        headers={"Authorization": "one"},
        task_key="task-1",
    )
    different = await governor.request(
        "GET",
        "https://api.example.test/items",
        send,
        headers={"Authorization": "two"},
        task_key="task-1",
    )

    assert one.status_code == 503
    assert retry.status_code == 200
    assert different.status_code == 200
    assert calls == 3


@pytest.mark.asyncio
async def test_large_get_response_is_not_cached_or_shared():
    governor = Governor(
        Profile("test", 1000, 100, 10, 20, 0, 30.0, 0, 0, 0)
    )
    calls = 0

    async def send(_request):
        nonlocal calls
        calls += 1
        return GovernedResponse(200, {}, b"x" * (MAX_SHARED_BODY_BYTES + 1))

    first = await governor.request(
        "GET", "https://api.example.test/large", send, task_key="task-1"
    )
    second = await governor.request(
        "GET", "https://api.example.test/large", send, task_key="task-1"
    )
    assert len(first.body) == len(second.body) == MAX_SHARED_BODY_BYTES + 1
    assert calls == 2


@pytest.mark.asyncio
async def test_retry_after_zero_retries_idempotent_get_but_never_post():
    profile = Profile("test", 1000, 100, 4, 8, 0, 0, 2, 0, 0)
    governor = Governor(profile)
    get_calls = 0

    async def get_send(request):
        nonlocal get_calls
        get_calls += 1
        return GovernedResponse(
            429 if get_calls == 1 else 200,
            {"Retry-After": "0"},
            b"get",
        )

    response = await governor.request("GET", "https://api.example.test/get", get_send)
    assert response.status_code == 200
    assert get_calls == 2

    post_calls = 0

    async def post_send(_request):
        nonlocal post_calls
        post_calls += 1
        return GovernedResponse(429, {"Retry-After": "0"}, b"post")

    response = await governor.request(
        "POST",
        "https://api.example.test/post",
        post_send,
        body=b"state change",
    )
    assert response.status_code == 429
    assert post_calls == 1


@pytest.mark.asyncio
async def test_retry_after_beyond_max_delay_pauses_but_does_not_retry():
    governor = Governor(
        Profile("test", 1000, 10, 2, 4, 0, 0, 3, 0, 0.01)
    )
    calls = 0

    async def send(_request):
        nonlocal calls
        calls += 1
        return GovernedResponse(429, {"Retry-After": "5"}, b"rate")

    response = await governor.request("GET", "https://api.example.test/x", send)
    assert response.status_code == 429
    assert calls == 1
    state = governor._hosts["api.example.test"]
    assert state.not_before - governor._clock() > 0


@pytest.mark.asyncio
async def test_acquire_cancellation_releases_host_slot_and_refunds_latest_reservation():
    governor = Governor(
        Profile("test", 0.1, 1, 1, 1, 0, 0, 0, 0, 0)
    )
    await governor.wait("api.example.test")
    state = governor._hosts["api.example.test"]
    assert state.tokens == 0

    task = asyncio.create_task(governor.acquire("api.example.test"))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert state.slots._value == 1
    # Refunding the cancelled latest reservation restores the balance that
    # existed before reservation (approximately zero, not a fresh burst token).
    assert state.tokens >= 0
    assert state.tokens < 0.01


@pytest.mark.asyncio
async def test_report_and_snapshot_track_sent_inflight_and_duplicates():
    governor = Governor(
        Profile("test", 1000, 10, 2, 4, 0, 5, 0, 0, 0)
    )
    async def send(_request):
        return GovernedResponse(200, {}, b"ok")

    await governor.request(
        "GET", "https://api.example.test/x", send, task_key="task-1"
    )
    await governor.request(
        "GET", "https://api.example.test/x", send, task_key="task-1"
    )

    snapshot = await governor.snapshot()
    assert snapshot == (snapshot[0],)
    assert snapshot[0].rpm == 1
    assert snapshot[0].duplicates_avoided == 1
    assert snapshot[0].inflight == 0

    report = await governor.report()
    assert len(report) == 1
    assert "duplicates_avoided=1" in report[0]
    snapshot = await governor.snapshot()
    assert snapshot[0].rpm == 0
    assert snapshot[0].duplicates_avoided == 0


def test_global_governor_can_be_replaced_without_mutating_previous_instances(monkeypatch):
    original = set_profile(Profile("off"))
    assert current_governor() is original
    assert current_profile().name == "off"

    replacement = set_profile(Profile("quiet", 2, 4, 1, 8, 0, 1, 0, 0, 0))
    assert replacement is current_governor()
    assert replacement is not original
    assert original.profile.name == "off"
