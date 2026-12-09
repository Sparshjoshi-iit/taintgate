"""Bounded resource accounting for an agent run.

``Budget`` is immutable configuration; ``BudgetTracker`` holds the live counters
and enforces the limits against an injected clock (so wall-clock behaviour is
testable without sleeping).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field

__all__ = ["Budget", "BudgetTracker", "BudgetExceeded"]


class BudgetExceeded(RuntimeError):
    """Raised when a configured budget limit is reached."""


@dataclass(frozen=True, slots=True)
class Budget:
    max_steps: int = 10
    max_tool_calls: int = 10
    max_tokens: int = 100_000
    max_wallclock_s: float | None = None

    def __post_init__(self) -> None:
        if self.max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        if self.max_tool_calls < 0:
            raise ValueError("max_tool_calls must be >= 0")
        if self.max_tokens < 0:
            raise ValueError("max_tokens must be >= 0")
        if self.max_wallclock_s is not None and self.max_wallclock_s <= 0:
            raise ValueError("max_wallclock_s must be > 0 when set")


@dataclass(slots=True)
class BudgetTracker:
    budget: Budget
    clock: Callable[[], float] = field(default=time.monotonic)
    steps: int = 0
    tool_calls: int = 0
    tokens: int = 0
    _started: float | None = field(default=None, init=False)

    def start(self) -> None:
        self.steps = 0
        self.tool_calls = 0
        self.tokens = 0
        self._started = self.clock()

    def elapsed(self) -> float:
        if self._started is None:
            return 0.0
        return self.clock() - self._started

    def check_wallclock(self) -> None:
        limit = self.budget.max_wallclock_s
        if limit is not None and self.elapsed() > limit:
            raise BudgetExceeded(f"wallclock exceeded ({limit}s)")

    def before_step(self) -> None:
        self.check_wallclock()
        if self.steps >= self.budget.max_steps:
            raise BudgetExceeded(f"max_steps reached ({self.budget.max_steps})")

    def consume_step(self) -> None:
        self.steps += 1

    def before_tool_call(self) -> None:
        self.check_wallclock()
        if self.tool_calls >= self.budget.max_tool_calls:
            raise BudgetExceeded(f"max_tool_calls reached ({self.budget.max_tool_calls})")

    def consume_tool_call(self) -> None:
        self.tool_calls += 1

    def add_tokens(self, count: int) -> None:
        if count < 0:
            raise ValueError("token count must be >= 0")
        self.tokens += count
        if self.tokens > self.budget.max_tokens:
            raise BudgetExceeded(f"max_tokens exceeded ({self.budget.max_tokens})")

    def snapshot(self) -> dict[str, int]:
        return {"steps": self.steps, "tool_calls": self.tool_calls, "tokens": self.tokens}
