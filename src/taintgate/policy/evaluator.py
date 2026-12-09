"""Deterministic policy evaluator (C-4) — implements the ``Authorizer`` protocol.

``PolicyEvaluator.authorize(request, context)`` is a pure function: same
(request, context, policy) always yields the same ``Authorization``. There is no
I/O, clock, randomness or mutable global state. This is the property the gateway
relies on to bind a decision to a frozen request (C-2/C-3).

Evaluation is default-deny and first-match-wins:
  * iterate rules in policy order;
  * a rule matches when its tool matches and all its ``when`` constraints hold;
  * the first matching rule's decision is returned (with its rule id as reason);
  * if nothing matches -> DENY (default deny).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from taintgate.policy.decision import Authorization, Decision
from taintgate.policy.model import Policy

__all__ = ["PolicyEvaluator", "Evaluation"]


@dataclass(frozen=True, slots=True)
class Evaluation(Authorization):
    """An ``Authorization`` that also carries the deciding rule id.

    It *is* an ``Authorization`` (same type the gateway consumes verbatim, per
    Agents.md invariant 3) with one extra field for the audit trace.
    """

    rule_id: str | None = None


class PolicyEvaluator:
    """Deterministic, side-effect-free ``Authorizer`` over a frozen :class:`Policy`."""

    def __init__(self, policy: Policy) -> None:
        if not isinstance(policy, Policy):
            raise TypeError("PolicyEvaluator requires a Policy")
        self._policy = policy

    @property
    def policy(self) -> Policy:
        return self._policy

    def authorize(self, request, context: Mapping[str, object]) -> Authorization:  # type: ignore[override]
        args = request.args()
        ctx = dict(context) if context is not None else {}
        tool = request.tool
        # Trusted provenance channel from the frozen request (genuine labels only).
        provenance = getattr(request, "provenance", None)

        for rule in self._policy.rules:
            if rule.matches(tool, args, ctx, provenance):
                return Evaluation(
                    decision=rule.decision,
                    reason=rule.reason or f"rule {rule.id}",
                    rule_id=rule.id,
                )

        return Evaluation(
            decision=Decision.DENY,
            reason=f"default deny: no rule matched tool {tool!r}",
            rule_id=None,
        )
