"""Per-host pacing, concurrency, retry and task-scoped GET coalescing.

The governor controls request timing. It is not an egress scope check and does
not replace a target gate, DNS pinning, redirect validation or a sandbox.
"""
from __future__ import annotations

import asyncio
import email.utils
import inspect
import os
import random
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit
from threading import RLock

MAX_JITTER_SECONDS = 0.250
MAX_SHARED_BODY_BYTES = 2 << 20
SHARED_NOT_AVAILABLE = object()


@dataclass(frozen=True, slots=True)
class Profile:
    name: str = "off"
    rps: float = 0.0
    burst: int = 0
    max_per_host: int = 1
    max_global: int = 1
    jitter: float = 0.0
    cache_ttl: float = 0.0
    max_retries: int = 0
    base_delay: float = 0.0
    max_delay: float = 0.0
    user_agent: str = ""


PROFILES: dict[str, Profile] = {
    "quiet": Profile("quiet", 2, 4, 1, 8, 0.5, 60.0, 3, 2.0, 60.0),
    "balanced": Profile("balanced", 5, 10, 2, 16, 0.2, 30.0, 3, 1.0, 30.0),
    "aggressive": Profile("aggressive", 20, 40, 4, 32, 0.1, 10.0, 2, 0.5, 10.0),
}


@dataclass(frozen=True, slots=True)
class GovernedRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes | None = None
    task_key: str = ""
    namespace: str = "default"


@dataclass(frozen=True, slots=True)
class GovernedResponse:
    status_code: int
    headers: Mapping[str, str]
    body: bytes
    url: str = ""
    raw: Any = field(default=None, compare=False, repr=False)

    def clone(self) -> GovernedResponse:
        return GovernedResponse(
            status_code=self.status_code,
            headers=dict(self.headers),
            body=bytes(self.body),
            url=self.url,
            raw=self.raw,
        )


@dataclass(frozen=True, slots=True)
class HostNoise:
    host: str
    rpm: int
    peak_rpm: int
    peak_inflight: int
    inflight: int
    duplicates_avoided: int


@dataclass(slots=True)
class _HostState:
    slots: asyncio.Semaphore
    tokens: float
    last: float
    reserved: int = 0
    not_before: float = 0.0
    paused: float = 0.0
    sent: int = 0
    dupes: int = 0
    inflight: int = 0
    peak_inflight: int = 0
    peak_rpm: int = 0


@dataclass(slots=True)
class _Flight:
    future: asyncio.Future
    expires_at: float = 0.0


@dataclass(frozen=True, slots=True)
class _SharedResult:
    response: GovernedResponse | None = None
    error: BaseException | None = None
    not_shared: bool = False


def profile_by_name(name: str, *, user_agent: str | None = None) -> tuple[Profile, bool]:
    normalized = (name or "").strip().lower()
    if normalized == "off":
        return Profile(name="off"), True
    profile = PROFILES.get(normalized)
    if profile is None:
        return Profile(name="off"), False
    if user_agent is None:
        user_agent = os.getenv("ARTEX_TARGET_USER_AGENT", "")
    user_agent = user_agent.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in user_agent):
        user_agent = ""
    values = {
        field_name: getattr(profile, field_name)
        for field_name in profile.__dataclass_fields__
    }
    values["user_agent"] = user_agent
    return Profile(**values), True


def profile_from_env() -> Profile:
    name = os.getenv("ARTEX_NOISE_PROFILE", "").strip()
    profile, ok = profile_by_name(name)
    if not ok:
        return Profile(name="off")
    return profile


def host_key(raw_url: str) -> str:
    parsed = urlsplit(raw_url)
    if not parsed.hostname:
        raise ValueError("governor URL must contain a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("governor URL contains an invalid port") from exc
    hostname = unquote(parsed.hostname).rstrip(".")
    try:
        import ipaddress

        address = ipaddress.ip_address(hostname.split("%", 1)[0])
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        hostname = str(address) + (
            "%" + hostname.split("%", 1)[1] if "%" in hostname else ""
        )
    except ValueError:
        try:
            hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            hostname = hostname.lower().rstrip(".")
    scheme = parsed.scheme.lower()
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return hostname
    if ":" in hostname and not hostname.startswith("["):
        return f"[{hostname}]:{port}"
    return f"{hostname}:{port}"


def _retry_after(headers: Mapping[str, str], attempt: int, profile: Profile, *, now: float | None = None) -> tuple[float, bool]:
    value = ""
    for key, item in headers.items():
        if key.casefold() == "retry-after":
            value = str(item).strip()
            break
    now = time.time() if now is None else now
    if value:
        try:
            seconds = int(value, 10)
        except ValueError:
            seconds = None
        if seconds is not None and seconds >= 0:
            if seconds > profile.max_delay:
                return max(profile.max_delay, 0.0), False
            return float(seconds), True
        try:
            parsed = email.utils.parsedate_to_datetime(value)
            if parsed is not None:
                if parsed.tzinfo is None:
                    from datetime import timezone
                    parsed = parsed.replace(tzinfo=timezone.utc)
                delay = max(parsed.timestamp() - now, 0.0)
                if delay > profile.max_delay:
                    return max(profile.max_delay, 0.0), False
                return delay, True
        except (TypeError, ValueError, OverflowError):
            pass
    delay = profile.base_delay * (2 ** max(attempt, 0))
    if delay <= 0 or delay > profile.max_delay:
        delay = max(profile.max_delay, 0.0)
    return delay, True


async def _maybe_await(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value


class _Lease:
    def __init__(self, governor: Governor, host: str, state: _HostState, *, held_global: bool):
        self._governor = governor
        self._host = host
        self._state = state
        self._held_global = held_global
        self._released = False

    async def release(self) -> None:
        if self._released:
            return
        self._released = True
        await self._governor._release(self._host, self._state, self._held_global)


class Governor:
    """Async governor for requests sent by one ARTEX process/task runner."""

    def __init__(
        self,
        profile: Profile | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        rng: Callable[[float, float], float] = random.uniform,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.profile = profile or Profile(name="off")
        self._clock = clock
        self._sleep = sleeper
        self._rng = rng
        self._wall_clock = wall_clock
        self._global = asyncio.Semaphore(max(self.profile.max_global, 1))
        self._lock = asyncio.Lock()
        self._hosts: dict[str, _HostState] = {}
        self._share_lock = asyncio.Lock()
        self._flights: dict[str, _Flight] = {}

    @property
    def off(self) -> bool:
        return self.profile.rps <= 0

    def _state_locked(self, key: str) -> _HostState:
        state = self._hosts.get(key)
        if state is None:
            state = _HostState(
                slots=asyncio.Semaphore(max(self.profile.max_per_host, 1)),
                tokens=float(max(self.profile.burst, 0)),
                last=self._clock(),
            )
            self._hosts[key] = state
        return state

    def _refill_locked(self, state: _HostState) -> None:
        now = self._clock()
        elapsed = max(0.0, now - state.last)
        state.tokens = min(
            float(max(self.profile.burst, 0)),
            state.tokens + elapsed * self.profile.rps,
        )
        state.last = now

    def _reserve_locked(self, state: _HostState) -> tuple[float, float, int]:
        self._refill_locked(state)
        state.tokens -= 1.0
        state.reserved += 1
        turn = state.last + (-state.tokens / self.profile.rps) - state.paused
        wait = max(
            turn + state.paused - self._clock(),
            state.not_before - self._clock(),
            0.0,
        )
        return wait, turn, state.reserved

    def _until_turn_locked(self, state: _HostState, turn: float) -> float:
        now = self._clock()
        return max(turn + state.paused - now, state.not_before - now, 0.0)

    def _jitter(self) -> float:
        if self.profile.rps <= 0:
            return 0.0
        upper = min(self.profile.jitter / self.profile.rps, MAX_JITTER_SECONDS)
        return self._rng(0.0, upper) if upper > 0 else 0.0

    async def acquire(self, host: str) -> _Lease:
        """Take host and global slots after pacing; cancellation returns a safe token."""
        if self.off:
            return _Lease(self, host, _HostState(asyncio.Semaphore(1), 0, self._clock()), held_global=False)

        async with self._lock:
            state = self._state_locked(host)
        await state.slots.acquire()
        async with self._lock:
            wait, turn, reservation = self._reserve_locked(state)

        held_global = False
        try:
            while True:
                await self._sleep(max(wait + self._jitter(), 0.0))
                await self._global.acquire()
                held_global = True
                async with self._lock:
                    wait = self._until_turn_locked(state, turn)
                    if wait <= 0:
                        state.sent += 1
                        state.inflight += 1
                        state.peak_inflight = max(state.peak_inflight, state.inflight)
                        return _Lease(self, host, state, held_global=True)
                self._global.release()
                held_global = False
        except BaseException:
            async with self._lock:
                if state.reserved == reservation:
                    state.tokens += 1.0
            if held_global:
                self._global.release()
            state.slots.release()
            raise

    async def _release(self, host: str, state: _HostState, held_global: bool) -> None:
        if held_global:
            async with self._lock:
                state.inflight = max(0, state.inflight - 1)
            self._global.release()
            state.slots.release()

    async def wait(self, host: str) -> None:
        """Pace and count a request without taking an in-flight slot.

        This mirrors the Go Governor.Wait path used by transports that own
        their concurrency separately. A cancelled wait remains counted and
        keeps its reservation so later requests do not jump ahead of it.
        """
        if self.off:
            return
        async with self._lock:
            state = self._state_locked(host)
            wait, _, _ = self._reserve_locked(state)
        try:
            await self._sleep(max(wait + self._jitter(), 0.0))
        finally:
            async with self._lock:
                state.sent += 1

    async def do(self, url: str, operation: Callable[[], Awaitable[Any] | Any]) -> Any:
        """Govern one send for wrappers such as WebFetch that hide the response."""
        if self.off:
            return await _maybe_await(operation())
        lease = await self.acquire(host_key(url))
        try:
            return await _maybe_await(operation())
        finally:
            await lease.release()

    async def pause(self, host: str, delay: float) -> None:
        if self.off or delay <= 0:
            return
        async with self._lock:
            state = self._state_locked(host)
            self._refill_locked(state)
            from_time = max(state.last, state.not_before)
            until = state.last + delay
            added = until - from_time
            if added > 0:
                state.not_before = until
                state.paused += added
                state.tokens -= added * self.profile.rps

    async def snapshot(self) -> tuple[HostNoise, ...]:
        async with self._lock:
            result = []
            for key, state in self._hosts.items():
                if not (
                    state.sent or state.dupes or state.inflight or state.peak_rpm
                ):
                    continue
                result.append(
                    HostNoise(
                        host=key,
                        rpm=state.sent,
                        peak_rpm=max(state.peak_rpm, state.sent),
                        peak_inflight=state.peak_inflight,
                        inflight=state.inflight,
                        duplicates_avoided=state.dupes,
                    )
                )
        return tuple(sorted(result, key=lambda row: row.host))

    async def report(self) -> tuple[str, ...]:
        async with self._lock:
            rows = []
            for key, state in self._hosts.items():
                if not (state.sent or state.dupes):
                    continue
                state.peak_rpm = max(state.peak_rpm, state.sent)
                rows.append(
                    f"[egress] noise profile={self.profile.name} host={key} "
                    f"rpm={state.sent} peak_rpm={state.peak_rpm} "
                    f"peak_inflight={state.peak_inflight} "
                    f"duplicates_avoided={state.dupes}"
                )
                state.sent = 0
                state.dupes = 0
                state.peak_inflight = state.inflight
            return tuple(sorted(rows))

    async def request(
        self,
        method: str,
        url: str,
        send: Callable[[GovernedRequest], Awaitable[Any] | Any],
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        task_key: str = "",
        namespace: str = "default",
    ) -> GovernedResponse:
        """Send one request with retry/backoff and safe task-scoped GET sharing.

        The send callback receives a GovernedRequest and must perform exactly
        one HTTP attempt. Its return can be GovernedResponse or an HTTP response
        exposing status_code, headers and content/aread().
        """
        request_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        if not self.off and self.profile.user_agent and not any(
            key.casefold() == "user-agent" for key in request_headers
        ):
            request_headers["User-Agent"] = self.profile.user_agent
        request = GovernedRequest(
            method=method.upper(),
            url=url,
            headers=request_headers,
            body=body,
            task_key=task_key,
            namespace=namespace,
        )
        if self.off:
            return await self._send_one(request, send, allow_profile=False)

        eligible = (
            request.method == "GET"
            and (request.body is None or request.body == b"")
            and bool(request.task_key)
        )
        if eligible:
            key = self._share_key(request)
            return await self._share(
                key,
                host_key(url),
                lambda: self._send_one(request, send, allow_profile=True),
            )
        return await self._send_one(request, send, allow_profile=True)

    def _share_key(self, request: GovernedRequest) -> str:
        normalized_headers = tuple(
            sorted((key.casefold(), value) for key, value in request.headers.items())
        )
        return repr((
            request.namespace,
            request.task_key,
            "GET",
            request.url,
            normalized_headers,
        ))

    async def _share(
        self,
        key: str,
        host: str,
        operation: Callable[[], Awaitable[GovernedResponse]],
    ) -> GovernedResponse:
        now = self._clock()
        loop = asyncio.get_running_loop()
        async with self._share_lock:
            flight = self._flights.get(key)
            if flight is not None and flight.expires_at and now > flight.expires_at:
                self._flights.pop(key, None)
                flight = None
            leader = flight is None
            if leader:
                flight = _Flight(loop.create_future())
                self._flights[key] = flight

        assert flight is not None
        if not leader:
            outcome: _SharedResult = await asyncio.shield(flight.future)
            if outcome.not_shared:
                return await operation()
            if outcome.error is not None:
                raise outcome.error
            assert outcome.response is not None
            async with self._lock:
                state = self._state_locked(host)
                state.dupes += 1
            return outcome.response.clone()

        try:
            response = await operation()
            shareable = len(response.body) <= MAX_SHARED_BODY_BYTES
            cache_ttl = self.profile.cache_ttl
            if response.status_code == 429 or response.status_code >= 500:
                cache_ttl = 0.0
            outcome = _SharedResult(
                response=response.clone() if shareable else None,
                not_shared=not shareable,
            )
            async with self._share_lock:
                if not shareable or cache_ttl <= 0:
                    if self._flights.get(key) is flight:
                        self._flights.pop(key, None)
                elif self._flights.get(key) is flight:
                    flight.expires_at = self._clock() + cache_ttl
                if not flight.future.done():
                    flight.future.set_result(outcome)
            return response
        except asyncio.CancelledError:
            async with self._share_lock:
                if self._flights.get(key) is flight:
                    self._flights.pop(key, None)
                if not flight.future.done():
                    flight.future.set_result(_SharedResult(not_shared=True))
            raise
        except BaseException as exc:
            async with self._share_lock:
                if self._flights.get(key) is flight:
                    self._flights.pop(key, None)
                if not flight.future.done():
                    flight.future.set_result(_SharedResult(error=exc))
            raise

    async def _send_one(
        self,
        request: GovernedRequest,
        send: Callable[[GovernedRequest], Awaitable[Any] | Any],
        *,
        allow_profile: bool,
    ) -> GovernedResponse:
        host = host_key(request.url)
        attempt = 0
        while True:
            if allow_profile:
                lease = await self.acquire(host)
            else:
                lease = None
            try:
                raw = await _maybe_await(send(request))
                response = await _normalize_response(raw, request.url)
            finally:
                if lease is not None:
                    await lease.release()

            if not allow_profile or response.status_code not in {429, 503}:
                return response

            delay, within_max = _retry_after(
                response.headers,
                attempt,
                self.profile,
                now=self._wall_clock(),
            )
            await self.pause(host, delay)
            bodyless = request.body is None or request.body == b""
            idempotent = request.method in {"GET", "HEAD", "OPTIONS"}
            if (
                not within_max
                or not idempotent
                or not bodyless
                or attempt >= self.profile.max_retries
            ):
                return response
            attempt += 1

    @staticmethod
    def profile_by_name(name: str, *, user_agent: str | None = None):
        return profile_by_name(name, user_agent=user_agent)


async def _normalize_response(raw: Any, url: str) -> GovernedResponse:
    if isinstance(raw, GovernedResponse):
        return raw
    status = getattr(raw, "status_code", getattr(raw, "status", None))
    if not isinstance(status, int):
        raise TypeError("HTTP send callback must return a response with an integer status_code")
    headers_obj = getattr(raw, "headers", {})
    headers = {str(key): str(value) for key, value in headers_obj.items()}
    reader = getattr(raw, "aread", None)
    if callable(reader):
        body = await reader()
    else:
        body = getattr(raw, "content", None)
        if body is None:
            reader = getattr(raw, "read", None)
            if callable(reader):
                body = await _maybe_await(reader())
    if not isinstance(body, (bytes, bytearray, memoryview)):
        raise TypeError("HTTP response body must be bytes or expose aread()/content")
    return GovernedResponse(
        status_code=status,
        headers=headers,
        body=bytes(body),
        url=str(getattr(raw, "url", url)),
        raw=raw,
    )


EgressGovernor = Governor

_current_lock = RLock()
_current_governor: Governor | None = None


def current_governor() -> Governor:
    """Return the process governor, initialized lazily from ARTEX_NOISE_PROFILE."""
    global _current_governor
    with _current_lock:
        if _current_governor is None:
            _current_governor = Governor(profile_from_env())
        return _current_governor


def current_profile() -> Profile:
    return current_governor().profile


def set_profile(profile: Profile) -> Governor:
    """Publish a new governor; already-running requests keep their old instance."""
    if not isinstance(profile, Profile):
        raise TypeError("profile must be a Profile")
    global _current_governor
    replacement = Governor(profile)
    with _current_lock:
        _current_governor = replacement
    return replacement



__all__ = [
    "MAX_JITTER_SECONDS",
    "MAX_SHARED_BODY_BYTES",
    "PROFILES",
    "EgressGovernor",
    "GovernedRequest",
    "GovernedResponse",
    "Governor",
    "HostNoise",
    "Profile",
    "current_governor",
    "current_profile",
    "host_key",
    "profile_by_name",
    "profile_from_env",
    "set_profile",
]
