"""Runtime enforcement boundary guard (C2).

Only the currently-authorizing gateway invocation may call a managed tool. Any
other invocation — a direct call, a stale wrapper, a retry inside a tool — raises
:class:`BoundaryViolation`.
"""

from __future__ import annotations

import contextvars

from .errors import BoundaryViolation

__all__ = ["ACTIVE_BOUNDARY", "boundary"]

# Holds the Gateway instance that is *currently* executing a request. Only that
# exact instance may invoke the tool adapter.
ACTIVE_BOUNDARY: contextvars.ContextVar[object | None] = contextvars.ContextVar(
    "taintgate_active_enforcement_boundary", default=None
)


class boundary:
    """Context manager: mark ``owner`` as the active enforcement boundary."""

    __slots__ = ("_owner", "_token")

    def __init__(self, owner: object) -> None:
        self._owner = owner
        self._token: contextvars.Token | None = None

    def __enter__(self) -> "boundary":
        if ACTIVE_BOUNDARY.get() is not None:
            raise BoundaryViolation("an enforcement boundary is already active (no nesting)")
        self._token = ACTIVE_BOUNDARY.set(self._owner)
        return self

    def __exit__(self, *exc: object) -> None:
        if self._token is not None:
            ACTIVE_BOUNDARY.reset(self._token)
            self._token = None
