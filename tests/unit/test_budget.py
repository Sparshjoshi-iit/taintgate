"""Unit tests: budget accounting, budget config, and clock behaviour."""

from __future__ import annotations

import pytest

from taintgate.harness import Budget, BudgetExceeded, BudgetTracker


def test_budget_rejects_invalid_config():
    with pytest.raises(ValueError):
        Budget(max_steps=0)
    with pytest.raises(ValueError):
        Budget(max_tool_calls=-1)
    with pytest.raises(ValueError):
        Budget(max_wallclock_s=0)


def test_tracker_counts_and_resets():
    t = BudgetTracker(Budget(max_steps=5, max_tool_calls=5, max_tokens=100))
    t.start()
    t.consume_step()
    t.consume_tool_call()
    t.add_tokens(10)
    assert t.snapshot() == {"steps": 1, "tool_calls": 1, "tokens": 10}
    t.start()
    assert t.snapshot() == {"steps": 0, "tool_calls": 0, "tokens": 0}


def test_max_steps_enforced():
    t = BudgetTracker(Budget(max_steps=2))
    t.start()
    t.consume_step()
    t.consume_step()
    with pytest.raises(BudgetExceeded):
        t.before_step()


def test_max_tool_calls_enforced():
    t = BudgetTracker(Budget(max_tool_calls=1))
    t.start()
    t.consume_tool_call()
    with pytest.raises(BudgetExceeded):
        t.before_tool_call()


def test_max_tokens_enforced():
    t = BudgetTracker(Budget(max_tokens=5))
    t.start()
    t.add_tokens(5)
    with pytest.raises(BudgetExceeded):
        t.add_tokens(1)
    with pytest.raises(ValueError):
        t.add_tokens(-1)


def test_wallclock_enforced_with_injected_clock():
    now = {"t": 0.0}
    t = BudgetTracker(Budget(max_wallclock_s=1.0), clock=lambda: now["t"])
    t.start()
    now["t"] = 0.5
    t.check_wallclock()  # within limit
    now["t"] = 1.5
    with pytest.raises(BudgetExceeded):
        t.check_wallclock()
