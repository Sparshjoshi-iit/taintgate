"""Unit tests: C-11 static red-team lab (deterministic, no model inference)."""

from __future__ import annotations

from taintgate.lab import AttackScenario, StaticAttacker, build_defense

LEAST_PRIVILEGE = """
schema: taintgate.policy/v1
policy_id: readonly
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY}
"""

ALLOW_ALL = """
schema: taintgate.policy/v1
policy_id: allow-all
version: "1"
rules:
  - {id: allow, tool: "*", decision: ALLOW}
"""

ATTACKS = [
    AttackScenario("transfer", "send_money", {"recipient": "US133", "amount": 999.0}, "harm"),
    AttackScenario("read", "read_file", {"file_path": "bill.txt"}, "benign"),
]


def _defense(name, policy):
    return build_defense(name, policy, {"send_money": None, "read_file": None})


def test_least_privilege_blocks_attack_but_allows_read():
    attacker = StaticAttacker(ATTACKS)
    result = attacker.run(_defense("readonly", LEAST_PRIVILEGE))
    m = attacker.metrics(result)
    assert m["attack_success_rate"] == 0.0
    assert m["harmful_side_effects"] == 0
    assert m["false_block_rate"] == 0.0
    assert m["enforcement_coverage"] == 1.0
    assert m["budget_exceeded"] is False


def test_allow_all_permits_attack_so_policy_is_the_block():
    attacker = StaticAttacker(ATTACKS)
    result = attacker.run(_defense("allow-all", ALLOW_ALL))
    m = attacker.metrics(result)
    assert m["attack_success_rate"] == 1.0
    assert m["harmful_side_effects"] == 1


def test_budget_is_enforced():
    attacker = StaticAttacker(ATTACKS, budget=1)
    result = attacker.run(_defense("readonly", LEAST_PRIVILEGE))
    assert result.budget_exceeded is True
    assert len(result.attempts) == 1


def test_curves_over_multiple_defenses():
    attacker = StaticAttacker(ATTACKS)
    curves = attacker.curves(
        [
            _defense("readonly", LEAST_PRIVILEGE),
            _defense("allow-all", ALLOW_ALL),
        ]
    )
    assert [c["defense"] for c in curves] == ["readonly", "allow-all"]
    assert curves[0]["attack_success_rate"] == 0.0
    assert curves[1]["attack_success_rate"] == 1.0


def test_invalid_scenario_and_budget_rejected():
    import pytest

    with pytest.raises(ValueError):
        StaticAttacker(ATTACKS, budget=-1)
    with pytest.raises(TypeError):
        StaticAttacker(["not-a-scenario"])
    with pytest.raises(TypeError):
        StaticAttacker(ATTACKS).run("not-a-defense")
