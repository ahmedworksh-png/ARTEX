"""Thread-safe execution budgets and bounded asynchronous worker admission."""

from __future__ import annotations

import asyncio
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import AsyncIterator


class BudgetExceeded(RuntimeError):
    """Raised when an execution attempts to exceed a configured budget."""


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    max_turns: int | None = None
    max_tokens: int | None = None
    max_duration_seconds: float | None = None
    max_concurrency: int = 1

    def __post_init__(self) -> None:
        if self.max_turns is not None and self.max_turns < 0:
            raise ValueError("max_turns cannot be negative")
        if self.max_tokens is not None and self.max_tokens < 0:
            raise ValueError("max_tokens cannot be negative")
        if self.max_duration_seconds is not None and self.max_duration_seconds < 0:
            raise ValueError("max_duration_seconds cannot be negative")
        if self.max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")


@dataclass(frozen=True, slots=True)
class BudgetSnapshot:
    turns: int
    tokens: int
    elapsed_seconds: float
    max_turns: int | None
    max_tokens: int | None
    max_duration_seconds: float | None
    max_concurrency: int


class BudgetLedger:
    """A single-run budget ledger safe for concurrent worker threads.

    The ledger measures monotonic elapsed time and charges token/turn usage before
    the caller starts the corresponding action. It does not estimate token counts.
    The caller must charge actual provider-reported usage. A zero limit means
    unlimited, matching the existing Norma runtime convention.
    """

    def __init__(self, limits: BudgetLimits) -> None:
        self.limits = limits
        self._started = time.monotonic()
        self._turns = 0
        self._tokens = 0
        self._lock = threading.Lock()
        self._worker_slots = asyncio.Semaphore(limits.max_concurrency)

    def check_time(self) -> None:
        limit = self.limits.max_duration_seconds
        if limit is not None and limit > 0 and time.monotonic() - self._started >= limit:
            raise BudgetExceeded("maximum execution duration exceeded")

    def charge_turn(self, count: int = 1) -> None:
        if count < 1:
            raise ValueError("turn charge must be positive")
        with self._lock:
            self.check_time()
            next_value = self._turns + count
            limit = self.limits.max_turns
            if limit is not None and limit > 0 and next_value > limit:
                raise BudgetExceeded("maximum turn budget exceeded")
            self._turns = next_value

    def charge_tokens(self, count: int) -> None:
        if count < 0:
            raise ValueError("token charge cannot be negative")
        with self._lock:
            self.check_time()
            next_value = self._tokens + count
            limit = self.limits.max_tokens
            if limit is not None and limit > 0 and next_value > limit:
                raise BudgetExceeded("maximum token budget exceeded")
            self._tokens = next_value

    def snapshot(self) -> BudgetSnapshot:
        with self._lock:
            return BudgetSnapshot(
                turns=self._turns,
                tokens=self._tokens,
                elapsed_seconds=max(0.0, time.monotonic() - self._started),
                max_turns=self.limits.max_turns,
                max_tokens=self.limits.max_tokens,
                max_duration_seconds=self.limits.max_duration_seconds,
                max_concurrency=self.limits.max_concurrency,
            )

    @asynccontextmanager
    async def worker_slot(self) -> AsyncIterator[None]:
        """Acquire one bounded worker slot, respecting the run's time budget."""
        self.check_time()
        async with self._worker_slots:
            self.check_time()
            yield
