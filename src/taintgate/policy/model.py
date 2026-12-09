"""C-4 policy model: declarative, versioned, deterministic authorization rules.

A policy is an ordered list of rules over *capabilities* (tool + optional argument
constraints), evaluated default-deny. The model is intentionally small and strict:

* Unknown fields are rejected (typos cannot silently widen a policy).
* Every rule has a stable ``id`` (for explanations and audit).
* The policy carries a ``version``; loading validates it.
* Decisions are a pure function of (request, context, policy) — no I/O, no time,
  no randomness. This is what makes C-4 deterministic and testable.

This module only *defines* policy and decisions. It never executes a tool.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from taintgate.core.canonical import canonical_hash
from taintgate.policy.decision import Decision
from taintgate.provenance import Label, ProvenanceMap, Trust

__all__ = [
    "POLICY_SCHEMA_VERSION",
    "Constraint",
    "Rule",
    "Policy",
    "parse_path",
    "resolve_path",
]

POLICY_SCHEMA_VERSION = "taintgate.policy/v1"

# Which environments a constraint may inspect.
_ENVIRONMENTS = frozenset({"args", "context"})
# Constraint operations. Kept closed; adding one is a schema-version bump.
#   equals / in / not_in / prefix   — value comparisons on args or context
#   trust_at_most                   — provenance-aware: label.trust <= Trust[value]
#                                     (i.e. the value is at most as untrusted as the
#                                      named ceiling; "trust_at_most: TRUSTED" admits
#                                      only TRUSTED values)
_OPS = frozenset({"equals", "in", "prefix", "not_in", "trust_at_most"})


def _same_kind(actual: object, expected: object) -> bool:
    """Reject bool/int (and other cross-type) confusion for equality comparisons.

    Python treats ``True == 1`` and ``False == 0`` as equal, which would let a
    hostile boolean argument satisfy a numeric allow-rule. We require the value
    kinds to match: a bool only equals a bool, a number only equals a number of
    the same numeric family, a str only a str.
    """
    if isinstance(actual, bool) != isinstance(expected, bool):
        return False
    if isinstance(actual, bool) and isinstance(expected, bool):
        return True
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return True
    if isinstance(actual, str) and isinstance(expected, str):
        return True
    return type(actual) is type(expected)


class PolicyError(ValueError):
    """Raised for malformed or inconsistent policy definitions (fail closed)."""


def _valid_path_segment(seg: object) -> bool:
    return (isinstance(seg, str) and seg != "") or (
        isinstance(seg, int) and not isinstance(seg, bool)
    )


def parse_path(key: object) -> tuple:
    """Normalize a constraint ``key`` into a tuple of path segments.

    Accepts either a single key string (``"recipient"``, ``"transfer.amount"``,
    ``"recipients[0]"``) or an explicit list/tuple of ``str``/``int`` segments.
    Raises :class:`PolicyError` on anything malformed or empty (fail closed).
    """
    if isinstance(key, str):
        return _parse_path_string(key)
    if isinstance(key, (list, tuple)):
        segments = tuple(key)
        if not segments or not all(_valid_path_segment(seg) for seg in segments):
            raise PolicyError(f"constraint.key path segments must be non-empty str or int: {key!r}")
        return segments
    raise PolicyError("constraint.key must be a str or a list of str/int segments")


def _parse_path_string(key: str) -> tuple:
    if not key:
        raise PolicyError("constraint.key must be a non-empty str")
    tokens: list = []
    i = 0
    n = len(key)
    while i < n:
        ch = key[i]
        if ch == "[":
            close = key.find("]", i)
            if close == -1:
                raise PolicyError(f"unterminated '[' in constraint.key {key!r}")
            raw = key[i + 1 : close].strip()
            try:
                tokens.append(int(raw))
            except ValueError as exc:
                raise PolicyError(f"invalid list index {raw!r} in constraint.key {key!r}") from exc
            i = close + 1
        elif ch == ".":
            i += 1
        else:
            j = i
            while j < n and key[j] not in ".[]":
                j += 1
            tokens.append(key[i:j])
            i = j
    segments = tuple(t for t in tokens if t != "")
    if not segments or not all(_valid_path_segment(seg) for seg in segments):
        raise PolicyError(f"constraint.key {key!r} resolves to an empty or invalid path")
    return segments


def resolve_path(source: object, path: tuple) -> tuple[bool, object]:
    """Resolve ``path`` against a nested args/context value. Returns ``(present, value)``."""
    cur = source
    for seg in path:
        if isinstance(cur, Mapping):
            if seg not in cur:
                return False, None
            cur = cur[seg]
        elif isinstance(cur, (list, tuple)):
            if not isinstance(seg, int) or seg < 0 or seg >= len(cur):
                return False, None
            cur = cur[seg]
        else:
            return False, None
    return True, cur


@dataclass(frozen=True, slots=True)
class Constraint:
    """A single argument/context predicate that must hold for a rule to match.

    ``op`` + ``key`` + ``value`` are interpreted by the evaluator. ``environment``
    selects whether the value is looked up in the tool args or the call context.
    ``key`` may be a flat name or a nested path (``"transfer.amount"``,
    ``"recipients[0]"``, or an explicit ``["transfer", "amount"]``).
    """

    environment: Literal["args", "context"]
    key: object
    op: Literal["equals", "in", "prefix", "not_in", "trust_at_most"]
    value: object
    path: tuple = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.environment not in _ENVIRONMENTS:
            raise PolicyError(f"constraint.environment must be one of {sorted(_ENVIRONMENTS)}")
        if self.op not in _OPS:
            raise PolicyError(f"constraint.op must be one of {sorted(_OPS)}")
        object.__setattr__(self, "path", parse_path(self.key))
        if self.op in ("in", "not_in") and not isinstance(self.value, (list, tuple, set, frozenset)):
            raise PolicyError(f"constraint.op={self.op} requires a list value")
        if self.op == "trust_at_most":
            if not isinstance(self.value, str) or self.value not in Trust.__members__:
                raise PolicyError(
                    "constraint.op=trust_at_most requires value in " + str(list(Trust.__members__))
                )

    def _lookup(self, args: dict, context: dict) -> tuple[bool, object]:
        source = args if self.environment == "args" else context
        return resolve_path(source, self.path)

    def holds(self, args: dict, context: dict, provenance: "ProvenanceMap | None" = None) -> bool:
        present, actual = self._lookup(args, context)
        if self.op == "trust_at_most":
            # Provenance-aware. The label is taken from the TRUSTED provenance channel
            # captured at request-build time (genuine Label/Labeled objects only), NOT
            # from the (untrusted, possibly serialized) argument value. A dict shaped
            # like {"__label__": {...}} must never satisfy this. Missing label => TAINTED.
            ceiling = Trust[self.value]  # type: ignore[index]
            label = None
            if self.environment == "args" and provenance is not None:
                label = provenance.label_at(self.path)
            if not isinstance(label, Label):
                label = Label.fail_closed()
            return label.trust <= ceiling
        if not present:
            # Absent key handling. For equality/prefix/in, an absent value cannot
            # satisfy the predicate, so the rule does not fire. For ``not_in`` the
            # absent value is by definition *not a member* of the set, so it is True.
            # This closes a footgun where a conditional deny-rule
            # ``deny when not_in [allowlist]`` could be evaded by omitting the key and
            # falling through to a later ALLOW. (Hardening; upstream required-arg
            # validation is a second line of defence, not a substitute.)
            return self.op == "not_in"
        if self.op == "equals":
            return _same_kind(actual, self.value) and actual == self.value
        if self.op == "prefix":
            return isinstance(actual, str) and isinstance(self.value, str) and actual.startswith(self.value)
        if self.op == "in":
            return any(_same_kind(actual, v) and actual == v for v in self.value)  # type: ignore[union-attr]
        if self.op == "not_in":
            return not any(_same_kind(actual, v) and actual == v for v in self.value)  # type: ignore[union-attr]
        return False


@dataclass(frozen=True, slots=True)
class Rule:
    """One authorization rule.

    A rule matches when: its ``tool`` matches the request tool (``*`` = any), AND
    every ``when`` constraint holds. A matching rule's ``decision`` is the result.
    Rules are evaluated in order; the **first** match wins (explicit precedence).
    """

    id: str
    tool: str
    decision: Decision
    when: tuple[Constraint, ...] = ()
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or not self.id:
            raise PolicyError("rule.id must be a non-empty str")
        if not isinstance(self.tool, str) or not self.tool:
            raise PolicyError(f"rule {self.id!r}: tool must be a non-empty str")
        if not isinstance(self.decision, Decision):
            raise PolicyError(f"rule {self.id!r}: decision must be a Decision")

    def matches(self, tool: str, args: dict, context: dict, provenance: "ProvenanceMap | None" = None) -> bool:
        if self.tool != "*" and self.tool != tool:
            return False
        return all(c.holds(args, context, provenance) for c in self.when)


@dataclass(frozen=True, slots=True)
class Policy:
    """An ordered, versioned rule set with default-deny semantics."""

    policy_id: str
    version: str
    rules: tuple[Rule, ...] = ()
    schema: str = POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.policy_id, str) or not self.policy_id:
            raise PolicyError("policy_id must be a non-empty str")
        if not isinstance(self.version, str) or not self.version:
            raise PolicyError("version must be a non-empty str")
        if self.schema != POLICY_SCHEMA_VERSION:
            raise PolicyError(f"unsupported policy schema: {self.schema!r}")
        seen: set[str] = set()
        for r in self.rules:
            if not isinstance(r, Rule):
                raise PolicyError("rules must be Rule instances")
            if r.id in seen:
                raise PolicyError(f"duplicate rule id: {r.id!r}")
            seen.add(r.id)

    # -- identity / audit ---------------------------------------------------
    def fingerprint(self) -> str:
        """Stable hash of the whole policy, for the trace (policy_hash)."""
        return canonical_hash(self.to_dict())

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "policy_id": self.policy_id,
            "version": self.version,
            "rules": [
                {
                    "id": r.id,
                    "tool": r.tool,
                    "decision": r.decision.value,
                    "reason": r.reason,
                    "when": [
                        {"environment": c.environment, "key": c.key, "op": c.op, "value": c.value}
                        for c in r.when
                    ],
                }
                for r in self.rules
            ],
        }
