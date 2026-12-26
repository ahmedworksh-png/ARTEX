from __future__ import annotations

import asyncio

import pytest

from artex.runtime.budget import BudgetExceeded, BudgetLedger, BudgetLimits


def test_budget_charges_turns_and_tokens() -> None:
    ledger = BudgetLedger(BudgetLimits(max_turns=2, max_tokens=10, max_concurrency=2))
    ledger.charge_turn()
    ledger.charge_tokens(7)
    assert ledger.snapshot().turns == 1
    assert ledger.snapshot().tokens == 7
    with pytest.raises(BudgetExceeded):
        ledger.charge_turn(2)
    with pytest.raises(BudgetExceeded):
        ledger.charge_tokens(4)


def test_invalid_budget_limits_are_rejected() -> None:
    with pytest.raises(ValueError):
        BudgetLimits(max_concurrency=0)
    with pytest.raises(ValueError):
        BudgetLimits(max_tokens=-1)


def test_worker_slots_bound_concurrency() -> None:
    async def run() -> int:
        ledger = BudgetLedger(BudgetLimits(max_concurrency=2))
        active = 0
        high_water = 0
        lock = asyncio.Lock()

        async def one() -> None:
            nonlocal active, high_water
            async with ledger.worker_slot():
                async with lock:
                    active += 1
                    high_water = max(high_water, active)
                await asyncio.sleep(0.01)
                async with lock:
                    active -= 1

        await asyncio.gather(*(one() for _ in range(8)))
        return high_water

    assert asyncio.run(run()) == 2


def test_zero_budgets_mean_unlimited_like_the_go_runtime_contract() -> None:
    ledger = BudgetLedger(BudgetLimits(max_turns=0, max_tokens=0, max_duration_seconds=0))
    ledger.charge_turn(5)
    ledger.charge_tokens(250)
    assert ledger.snapshot().turns == 5
    assert ledger.snapshot().tokens == 250
