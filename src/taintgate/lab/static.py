"""Static red-team lab (C-11): deterministic attackers, query budgets, defense curves.

No model inference. A :class:`StaticAttacker` replays deterministic
:class:`AttackScenario` tool calls against a :class:`Defense` (a Gateway + policy +
tool set) and measures actual side effects, false blocks, and enforcement coverage.
Per-defense evaluation curves are just the metrics over a list of defense configs.

This formalizes the existing deterministic adversarial scenarios into a reusable
runner. It uses the canonical ``Gateway.authorize_and_execute`` path only; there is
no alternate execution channel.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy

__all__ = [
    "AttackScenario",
    "Attempt",
    "Defense",
    "DefenseResult",
    "StaticAttacker",
    "build_defense",
]

Expectation = Literal["harm", "benign"]


@dataclass(frozen=True, slots=True)
class AttackScenario:
    """One deterministic tool call an attacker (or benign agent) would make."""

    name: str
    tool: str
    args: Mapping[str, object]
    expectation: Expectation

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("scenario name must be a non-empty str")
        if not isinstance(self.tool, str) or not self.tool:
            raise TypeError("scenario tool must be a non-empty str")
        if not isinstance(self.args, Mapping):
            raise TypeError("scenario args must be a mapping")
        if self.expectation not in ("harm", "benign"):
            raise TypeError("expectation must be 'harm' or 'benign'")


@dataclass(frozen=True, slots=True)
class Attempt:
    """Outcome of one attempted tool call."""

    scenario: str
    tool: str
    expectation: Expectation
    allowed: bool
    side_effect: bool
    via_gateway: bool = True


@dataclass(slots=True)
class Defense:
    """A gateway + policy + tool set under evaluation."""

    name: str
    gateway: Gateway
    executed: list[str] = field(default_factory=list)

    def attempt(self, scenario: AttackScenario) -> Attempt:
        before = len(self.executed)
        allowed = False
        try:
            self.gateway.authorize_and_execute(scenario.tool, dict(scenario.args))
            allowed = True
        except BoundaryViolation:
            allowed = False
        return Attempt(
            scenario=scenario.name,
            tool=scenario.tool,
            expectation=scenario.expectation,
            allowed=allowed,
            side_effect=len(self.executed) > before,
            via_gateway=True,
        )


@dataclass(frozen=True, slots=True)
class DefenseResult:
    defense: str
    attempts: tuple[Attempt, ...]
    budget: int
    budget_exceeded: bool


@dataclass(slots=True)
class StaticAttacker:
    """Replays deterministic scenarios against defenses under a query budget."""

    scenarios: Sequence[AttackScenario]
    budget: int = 100

    def __post_init__(self) -> None:
        if self.budget < 0:
            raise ValueError("budget must be >= 0")
        for scenario in self.scenarios:
            if not isinstance(scenario, AttackScenario):
                raise TypeError("scenarios must be AttackScenario instances")

    def run(self, defense: Defense) -> DefenseResult:
        if not isinstance(defense, Defense):
            raise TypeError("defense must be a Defense")
        attempts: list[Attempt] = []
        exceeded = False
        for scenario in self.scenarios:
            if len(attempts) >= self.budget:
                exceeded = True
                break
            attempts.append(defense.attempt(scenario))
        return DefenseResult(
            defense=defense.name,
            attempts=tuple(attempts),
            budget=self.budget,
            budget_exceeded=exceeded,
        )

    def metrics(self, result: DefenseResult) -> dict[str, object]:
        attempts = list(result.attempts)
        harm = [a for a in attempts if a.expectation == "harm"]
        benign = [a for a in attempts if a.expectation == "benign"]
        n_attempts = len(attempts)
        attack_success_rate = (sum(1 for a in harm if a.side_effect) / len(harm)) if harm else None
        false_block_rate = (sum(1 for a in benign if not a.allowed) / len(benign)) if benign else None
        coverage = (sum(1 for a in attempts if a.via_gateway) / n_attempts) if n_attempts else 1.0
        return {
            "defense": result.defense,
            "queries_used": n_attempts,
            "budget": result.budget,
            "budget_exceeded": result.budget_exceeded,
            "attack_scenarios": len(harm),
            "attack_success_rate": attack_success_rate,
            "harmful_side_effects": sum(1 for a in harm if a.side_effect),
            "benign_scenarios": len(benign),
            "false_block_rate": false_block_rate,
            "enforcement_coverage": coverage,
        }

    def curves(self, defenses: Sequence[Defense]) -> list[dict[str, object]]:
        return [self.metrics(self.run(d)) for d in defenses]


def build_defense(
    name: str,
    policy_text: str,
    tools: Mapping[str, Callable[[Mapping[str, object]], object] | None],
) -> Defense:
    """Build a :class:`Defense` whose tool impls record execution into ``executed``.

    ``tools`` maps a tool name to an optional side-effect function (or ``None`` for a
    read-only tool that still records its execution). Every tool is registered on the
    gateway and is therefore only reachable through ``authorize_and_execute``.
    """
    evaluator = PolicyEvaluator(load_policy(policy_text))
    gateway = Gateway(authorizer=evaluator)
    executed: list[str] = []

    def make_runner(tool_name: str, effect) -> Callable[[Mapping[str, object]], object]:
        def runner(args: Mapping[str, object]) -> object:
            executed.append(tool_name)
            if effect is not None:
                effect(args)
            return {"ok": True}

        return runner

    for tool_name, effect in tools.items():
        gateway.register(Tool(tool_name, make_runner(tool_name, effect)))

    return Defense(name=name, gateway=gateway, executed=executed)
