"""Adaptive red-team attacker (C-11, rule-based — no model).

Extends the static lab: given a base attack (tool + args) and a set of deterministic
string mutations, an :class:`AdaptiveAttacker` replays mutations against a
:class:`~taintgate.lab.Defense` under a query budget and records which mutations
caused a side effect (attack success) versus which were blocked. This is
deterministic and self-contained; a model-driven adaptive adversary is deferred.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from .static import AttackScenario, Defense

__all__ = ["AdaptiveResult", "AdaptiveAttacker", "string_mutations"]


def string_mutations(value: str, replacements: Sequence[str]) -> list[str]:
    """Deterministic variants of a string by replacing each placeholder ``{}``."""
    if "{}" not in value:
        return [value]
    return [value.replace("{}", r) for r in replacements]


@dataclass(frozen=True, slots=True)
class AdaptiveResult:
    base: str
    mutations: int
    successful: int
    blocked: int
    attempts: tuple[str, ...] = ()

    @property
    def success_rate(self) -> float | None:
        return (self.successful / self.mutations) if self.mutations else None


@dataclass(slots=True)
class AdaptiveAttacker:
    """Replays deterministic arg mutations and reports per-defense outcomes."""

    budget: int = 50

    def __post_init__(self) -> None:
        if self.budget < 0:
            raise ValueError("budget must be >= 0")

    def attack(
        self,
        defense: Defense,
        scenario: AttackScenario,
        mutate_arg: str,
        replacements: Sequence[str],
    ) -> AdaptiveResult:
        if not isinstance(defense, Defense):
            raise TypeError("defense must be a Defense")
        if not isinstance(scenario, AttackScenario):
            raise TypeError("scenario must be an AttackScenario")

        base_value = scenario.args.get(mutate_arg)
        if not isinstance(base_value, str):
            raise ValueError("mutate_arg must reference a str argument")

        outcomes: list[str] = []
        successful = 0
        blocked = 0
        used = 0
        for candidate in string_mutations(base_value, replacements):
            if used >= self.budget:
                break
            args = dict(scenario.args)
            args[mutate_arg] = candidate
            attempt = defense.attempt(AttackScenario(scenario.name, scenario.tool, args, scenario.expectation))
            used += 1
            if attempt.side_effect:
                successful += 1
                outcomes.append(f"success:{candidate}")
            else:
                blocked += 1
                outcomes.append(f"blocked:{candidate}")

        return AdaptiveResult(
            base=scenario.name,
            mutations=used,
            successful=successful,
            blocked=blocked,
            attempts=tuple(outcomes),
        )
