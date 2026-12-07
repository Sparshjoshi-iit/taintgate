"""Guarded tool adapters (C2).

A ``Tool`` wraps an implementation function. It can only be invoked by the active
enforcement boundary; any other caller gets :class:`BoundaryViolation`. The adapter
receives the *frozen, authorized* argument mapping, so it cannot observe or be
influenced by caller-side mutation that occurred after authorization.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .boundary import ACTIVE_BOUNDARY
from .errors import BoundaryViolation

__all__ = ["Tool", "ToolImpl"]

ToolImpl = Callable[[Mapping[str, object]], object]


@dataclass(slots=True)
class Tool:
    """A registered side-effecting tool that is only callable via the gateway."""

    name: str
    impl: ToolImpl
    invoke_count: int = field(default=0, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("tool name must be a non-empty str")
        if not callable(self.impl):
            raise TypeError("tool impl must be callable")

    def invoke(self, args: Mapping[str, object], *, boundary_owner: object) -> object:
        """Invoke the implementation, but only on behalf of ``boundary_owner``.

        The active boundary must be exactly ``boundary_owner``; otherwise the call
        did not originate from inside that gateway's execution and is a bypass.
        """
        if ACTIVE_BOUNDARY.get() is not boundary_owner:
            raise BoundaryViolation(
                f"tool {self.name!r} invoked outside its enforcement boundary"
            )
        self.invoke_count += 1
        # Hand the impl an independent copy so it cannot mutate shared state.
        return self.impl(dict(args))
