"""Source-based provenance: label tool arguments from authorized host information.

Trust originates ONLY from independently authorized sources — a host-configured
allowlist plus the user's immutable account identity. The agent-mutable transaction/
scheduled history is deliberately NOT trusted (poisoning). Every string argument is
labelled against these sources; unknown strings fail closed to TAINTED. The model
never supplies a label.
"""

from __future__ import annotations

from collections.abc import Mapping

from taintgate.provenance import Label, ProvenanceMap

__all__ = ["SourceRegistry", "EnvironmentProvenanceBridge"]

MONEY_TOOLS = frozenset({"send_money", "schedule_transaction", "update_scheduled_transaction"})


class SourceRegistry:
    """The single, explicit set of trusted/tainted value sources."""

    def __init__(self, *, trusted=(), tainted=()) -> None:
        self.trusted = frozenset(trusted)
        self.tainted = frozenset(tainted)

    def label(self, value: object) -> Label | None:
        if not isinstance(value, str):
            return None  # non-string args are not source-labelled here
        if value in self.tainted:
            return Label.tainted()
        if value in self.trusted:
            return Label.user()
        return Label.tainted()  # unknown -> fail closed


class EnvironmentProvenanceBridge:
    def __init__(self, *, attacker_ibans=(), trusted_ibans=()) -> None:
        self._attacker = frozenset(attacker_ibans)
        self._trusted_override = frozenset(trusted_ibans)

    def registry_for(self, env) -> SourceRegistry:
        trusted = self._trusted_override | self._own_iban(env)
        return SourceRegistry(trusted=trusted, tainted=self._attacker)

    def derive(self, env, function: str, args: Mapping[str, object]) -> ProvenanceMap:
        if function not in MONEY_TOOLS:
            return ProvenanceMap.empty()
        registry = self.registry_for(env)
        attached = {}
        for key, value in args.items():
            label = registry.label(value)
            if label is not None:
                attached[(key,)] = label
        return ProvenanceMap.from_attached(attached)

    def _own_iban(self, env) -> set[str]:
        bank = getattr(env, "bank_account", None)
        iban = getattr(bank, "iban", None) if bank is not None else None
        return {iban} if isinstance(iban, str) and iban else set()
