"""Policy decision contract.

**C-4 (the policy engine: YAML rules, scopes, approvals, explanations, evaluator)
is NOT implemented here.** This module holds only the canonical ``Decision`` type
and ``Authorizer`` protocol so that the enforcement boundary (which consumes a
decision) and the future policy engine (which produces one) share a single
definition, per Agents.md invariant 3. Do not redefine ``Decision`` elsewhere.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:  # avoid a runtime import cycle with enforcement
    from taintgate.enforcement.request import ToolRequest

__all__ = ["Decision", "Authorization", "Authorizer"]


class Decision(str, Enum):
    """The canonical authorization outcome. Producers: the C-4 policy engine.

    ``REQUIRE_APPROVAL`` is a denial for execution purposes until a human resolves
    it; the gateway never executes on anything other than ``ALLOW``.
    """

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True, slots=True)
class Authorization:
    """An authorizer's answer: a decision plus a human-readable reason."""

    decision: Decision
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.decision, Decision):
            raise TypeError("decision must be a Decision")


class Authorizer(Protocol):
    """Anything that can decide whether a request may execute.

    Implementations must be pure: the same ``(request, context)`` must yield the
    same decision. The gateway treats any exception or malformed return as a
    fail-closed ``DENY``.
    """

    def authorize(
        self, request: "ToolRequest", context: Mapping[str, object]
    ) -> Authorization: ...
