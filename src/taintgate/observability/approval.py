"""Approval queue: surfaced REQUIRE_APPROVAL decisions (C-4/C-12)."""

from __future__ import annotations

from collections import deque

from taintgate.enforcement import DecisionRecord

__all__ = ["ApprovalQueue"]


class ApprovalQueue:
    """Collects decisions that need human approval."""

    def __init__(self) -> None:
        self._queue: deque[DecisionRecord] = deque()

    def submit(self, record: DecisionRecord) -> None:
        if not isinstance(record, DecisionRecord):
            raise TypeError("record must be a DecisionRecord")
        if record.decision == "REQUIRE_APPROVAL":
            self._queue.append(record)

    def pop(self) -> DecisionRecord | None:
        return self._queue.popleft() if self._queue else None

    def __len__(self) -> int:
        return len(self._queue)
