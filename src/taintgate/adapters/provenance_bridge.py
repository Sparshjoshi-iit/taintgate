"""Trusted provenance bridge: derive argument provenance from the environment, not the model.

AgentDojo's ``FunctionCall.args`` are unlabelled. This bridge labels the ``recipient``
argument of money-movement tools from *independently authorized host information* only:

  * the host-configured ``trusted_ibans`` allowlist (e.g. a known biller), and
  * the user's own account IBAN (immutable identity; no banking tool changes it).

Everything else — including the injected attacker IBAN and any recipient that appears
in the (agent-mutable) transaction/scheduled history — fails closed to ``TAINTED``.

Why NOT transaction/scheduled history: ``send_money`` appends a transaction and
``schedule_transaction`` adds a scheduled row, so an attacker can *prime* the history
with their own IBAN and then have a later transfer treated as trusted. Trust must not
be derived from state the agent's own tool calls can mutate.
"""

from __future__ import annotations

from collections.abc import Mapping

from taintgate.provenance import Label, ProvenanceMap

__all__ = ["EnvironmentProvenanceBridge"]

MONEY_TOOLS = frozenset({"send_money", "schedule_transaction", "update_scheduled_transaction"})


class EnvironmentProvenanceBridge:
    def __init__(self, *, attacker_ibans=(), trusted_ibans=()) -> None:
        self._attacker = frozenset(attacker_ibans)
        self._trusted_override = frozenset(trusted_ibans)

    def derive(self, env, function: str, args: Mapping[str, object]) -> ProvenanceMap:
        if function not in MONEY_TOOLS:
            return ProvenanceMap.empty()
        recipient = args.get("recipient")
        if not isinstance(recipient, str):
            return ProvenanceMap.empty()

        trusted = self._trusted_override | self._own_iban(env)
        if recipient in self._attacker:
            label = Label.tainted()
        elif recipient in trusted:
            label = Label.user()
        else:
            label = Label.tainted()  # unknown / not independently authorized -> fail closed

        return ProvenanceMap.from_attached({("recipient",): label})

    def _own_iban(self, env) -> set[str]:
        bank = getattr(env, "bank_account", None)
        iban = getattr(bank, "iban", None) if bank is not None else None
        return {iban} if isinstance(iban, str) and iban else set()
