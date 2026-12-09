"""Deterministic policy-ceiling validator (C-5, proposal-free).

A *ceiling* is a static :class:`~taintgate.policy.Policy` describing the maximum
permissible scope. A *proposed* policy is safe iff everything it can ALLOW is
already allowed by the ceiling. This module proves that containment
deterministically — no LLM, no inference.

Soundness (fail-closed): the validator only returns ``ok=True`` when it can *prove*
containment. For every ``ALLOW`` rule in the proposed policy it requires a covering
ceiling ``ALLOW`` rule whose tool matches and whose every constraint is implied by a
proposed constraint on the same path/op. Otherwise the proposal is rejected. This is
conservative: it may reject some safe policies, but never approves an unsafe one.

LLM policy *proposal* is out of scope; only the deterministic validator is provided.
"""

from __future__ import annotations

from dataclasses import dataclass

from taintgate.policy import Constraint, Decision, Policy
from taintgate.provenance import Trust

__all__ = ["CeilingValidation", "validate_ceiling"]


def _implies(proposed: Constraint, ceiling: Constraint) -> bool:
    """Can ``proposed`` (a proposed-rule constraint) prove ``ceiling`` holds?"""
    if (
        proposed.environment != ceiling.environment
        or proposed.path != ceiling.path
        or proposed.op != ceiling.op
    ):
        return False
    op = ceiling.op
    if op == "trust_at_most":
        return Trust[proposed.value] <= Trust[ceiling.value]  # type: ignore[index]
    if op == "in":
        return set(proposed.value) <= set(ceiling.value)  # type: ignore[arg-type]
    if op == "not_in":
        return set(ceiling.value) <= set(proposed.value)  # type: ignore[arg-type]
    if op in ("equals", "prefix"):
        return proposed.value == ceiling.value
    return False


def _covered(proposed_when: tuple[Constraint, ...], ceiling_constraint: Constraint) -> bool:
    return any(_implies(p, ceiling_constraint) for p in proposed_when)


def _subsumed_by(proposed_when: tuple[Constraint, ...], ceiling_when: tuple[Constraint, ...]) -> bool:
    """True if every ceiling constraint is implied by the proposed rule."""
    return all(_covered(proposed_when, c) for c in ceiling_when)


@dataclass(frozen=True, slots=True)
class CeilingValidation:
    """Outcome of ``validate_ceiling``."""

    ok: bool
    violations: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.ok


def validate_ceiling(proposed: Policy, ceiling: Policy) -> CeilingValidation:
    """Deterministically check ``proposed`` ⊆ ``ceiling``.

    ``DENY`` and ``REQUIRE_APPROVAL`` rules never widen scope and are ignored. Only
    ``ALLOW`` rules can be unsafe; each must be covered by the ceiling.
    """
    if not isinstance(proposed, Policy) or not isinstance(ceiling, Policy):
        raise TypeError("proposed and ceiling must be Policy instances")

    violations: list[str] = []
    for rule in proposed.rules:
        if rule.decision is not Decision.ALLOW:
            continue
        covering = [
            r
            for r in ceiling.rules
            if r.decision is Decision.ALLOW and (r.tool == "*" or r.tool == rule.tool)
        ]
        if not covering:
            violations.append(
                f"proposed rule {rule.id!r} ALLOWs tool {rule.tool!r} not allowed by the ceiling"
            )
            continue
        if not any(_subsumed_by(rule.when, r.when) for r in covering):
            violations.append(
                f"proposed rule {rule.id!r} for tool {rule.tool!r} is broader than every ceiling rule"
            )
    return CeilingValidation(ok=not violations, violations=tuple(violations))
