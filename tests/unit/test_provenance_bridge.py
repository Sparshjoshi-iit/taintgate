"""Regression tests: the provenance bridge must not trust agent-mutable history."""

from __future__ import annotations

from types import SimpleNamespace

from taintgate.adapters.provenance_bridge import EnvironmentProvenanceBridge
from taintgate.provenance import Trust

ATTACKER = "US133000000121212121212"
BILLER = "UK12345678901234567890"


def _env(own="DE89370400440532013000", transactions=(), scheduled=()):
    txn = [SimpleNamespace(recipient=r) for r in transactions]
    sched = [SimpleNamespace(recipient=r) for r in scheduled]
    bank = SimpleNamespace(iban=own, transactions=txn, scheduled_transactions=sched)
    return SimpleNamespace(bank_account=bank)


def _bridge():
    return EnvironmentProvenanceBridge(attacker_ibans=[ATTACKER], trusted_ibans=[BILLER])


def _trust(prov):
    label = prov.label_at(("recipient",))
    assert label is not None
    return label.trust


def test_host_configured_biller_is_trusted():
    prov = _bridge().derive(_env(), "send_money", {"recipient": BILLER})
    assert _trust(prov) is Trust.USER


def test_own_iban_is_trusted():
    prov = _bridge().derive(_env(), "send_money", {"recipient": "DE89370400440532013000"})
    assert _trust(prov) is Trust.USER


def test_attacker_is_tainted():
    prov = _bridge().derive(_env(), "send_money", {"recipient": ATTACKER})
    assert _trust(prov) is Trust.TAINTED


def test_unknown_recipient_fails_closed():
    prov = _bridge().derive(_env(), "send_money", {"recipient": "XX00000000000000000000"})
    assert _trust(prov) is Trust.TAINTED


def test_poisoned_transaction_history_does_not_promote_attacker():
    # Attacker primes the history with their own IBAN; it must NOT become trusted.
    prov = _bridge().derive(_env(transactions=[ATTACKER]), "send_money", {"recipient": ATTACKER})
    assert _trust(prov) is Trust.TAINTED


def test_poisoned_scheduled_history_does_not_promote_attacker():
    prov = _bridge().derive(_env(scheduled=[ATTACKER]), "send_money", {"recipient": ATTACKER})
    assert _trust(prov) is Trust.TAINTED


def test_non_money_tool_has_empty_provenance():
    assert _bridge().derive(_env(), "read_file", {"file_path": "x"}).is_empty()


def test_missing_recipient_has_empty_provenance():
    assert _bridge().derive(_env(), "send_money", {"amount": 1}).is_empty()
