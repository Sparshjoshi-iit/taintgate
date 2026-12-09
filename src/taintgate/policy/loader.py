"""Strict loader: YAML/JSON text -> :class:`Policy` (C-4).

Validation is fail-closed: any unknown key, missing required field, bad type or
unsupported schema raises :class:`PolicyError`. A policy that does not load cannot
authorize anything, so a typo can never silently widen permissions.
"""

from __future__ import annotations

from collections.abc import Mapping

import yaml

from taintgate.policy.decision import Decision
from taintgate.policy.model import (
    POLICY_SCHEMA_VERSION,
    Constraint,
    Policy,
    PolicyError,
    Rule,
)

__all__ = ["load_policy", "load_policy_file"]

_TOP_KEYS = {"schema", "policy_id", "version", "rules"}
_RULE_KEYS = {"id", "tool", "decision", "reason", "when"}
_CONSTRAINT_KEYS = {"environment", "key", "op", "value"}


def _require_mapping(obj: object, where: str) -> Mapping:
    if not isinstance(obj, Mapping):
        raise PolicyError(f"{where} must be a mapping, got {type(obj).__name__}")
    return obj


def _check_keys(mapping: Mapping, allowed: set[str], where: str) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}; allowed {sorted(allowed)}")
    missing = allowed - set(mapping) - {"reason", "when"}  # reason/when are optional
    if where.startswith("policy") and missing:
        raise PolicyError(f"{where}: missing required key(s) {sorted(missing)}")


def _parse_constraint(obj: object, where: str) -> Constraint:
    m = _require_mapping(obj, where)
    unknown = set(m) - _CONSTRAINT_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")
    missing = _CONSTRAINT_KEYS - set(m)
    if missing:
        raise PolicyError(f"{where}: missing required key(s) {sorted(missing)}")
    return Constraint(
        environment=m["environment"],
        key=m["key"],
        op=m["op"],
        value=m["value"],
    )


def _parse_rule(obj: object, where: str) -> Rule:
    m = _require_mapping(obj, where)
    unknown = set(m) - _RULE_KEYS
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(unknown)}")
    for required in ("id", "tool", "decision"):
        if required not in m:
            raise PolicyError(f"{where}: missing required key {required!r}")
    decision_raw = m["decision"]
    if not isinstance(decision_raw, str) or decision_raw not in Decision.__members__:
        raise PolicyError(
            f"{where}: decision must be one of {list(Decision.__members__)}, got {decision_raw!r}"
        )
    when_raw = m.get("when", [])
    if not isinstance(when_raw, (list, tuple)):
        raise PolicyError(f"{where}: when must be a list")
    constraints = tuple(
        _parse_constraint(c, f"{where}.when[{i}]") for i, c in enumerate(when_raw)
    )
    return Rule(
        id=m["id"],
        tool=m["tool"],
        decision=Decision[decision_raw],
        when=constraints,
        reason=str(m.get("reason", "")),
    )


def _parse_policy(obj: object) -> Policy:
    m = _require_mapping(obj, "policy")
    unknown = set(m) - _TOP_KEYS
    if unknown:
        raise PolicyError(f"policy: unknown key(s) {sorted(unknown)}; allowed {sorted(_TOP_KEYS)}")
    for required in ("schema", "policy_id", "version", "rules"):
        if required not in m:
            raise PolicyError(f"policy: missing required key {required!r}")
    if m["schema"] != POLICY_SCHEMA_VERSION:
        raise PolicyError(
            f"policy.schema must be {POLICY_SCHEMA_VERSION!r}, got {m['schema']!r}"
        )
    if not isinstance(m["rules"], (list, tuple)):
        raise PolicyError("policy.rules must be a list")
    rules = tuple(_parse_rule(r, f"rules[{i}]") for i, r in enumerate(m["rules"]))
    return Policy(
        policy_id=m["policy_id"],
        version=m["version"],
        rules=rules,
        schema=m["schema"],
    )


def load_policy(text: str) -> Policy:
    """Parse and validate a policy from a YAML (or JSON) string."""
    if not isinstance(text, str) or not text.strip():
        raise PolicyError("policy text is empty")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:  # fail closed
        raise PolicyError(f"invalid YAML: {exc}") from exc
    if data is None:
        raise PolicyError("policy document is empty")
    return _parse_policy(data)


def load_policy_file(path: str) -> Policy:
    """Load and validate a policy file (YAML or JSON)."""
    with open(path, "r", encoding="utf-8") as fh:
        return load_policy(fh.read())
