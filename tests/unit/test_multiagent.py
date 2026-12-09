"""Unit tests: C-7 multi-agent delegation attenuation and validation."""

from __future__ import annotations

import pytest

from taintgate.multiagent import Delegation, attenuate, validate_delegation
from taintgate.provenance import Label, Trust


def test_attenuate_subsets_capabilities():
    parent = Delegation(capabilities=frozenset({"read", "send", "admin"}), trust=Label.user())
    child = attenuate(parent, ["send", "delete"], Label.user())
    assert child.capabilities == frozenset({"send"})
    assert child.trust == Label.user()


def test_attenuate_joins_trust_with_inherited_data():
    parent = Delegation(capabilities=frozenset({"read"}), trust=Label.user())
    child = attenuate(parent, ["read"], Label.tainted())
    assert child.trust.trust is Trust.TAINTED


def test_validate_accepts_attenuated_child():
    parent = Delegation(capabilities=frozenset({"read", "send"}), trust=Label.user())
    child = attenuate(parent, ["read"], Label.user())
    ok, reasons = validate_delegation(parent, child)
    assert ok and not reasons


def test_validate_rejects_capability_escalation():
    parent = Delegation(capabilities=frozenset({"read"}), trust=Label.user())
    child = Delegation(capabilities=frozenset({"read", "admin"}), trust=Label.user())
    ok, reasons = validate_delegation(parent, child)
    assert not ok and reasons


def test_validate_rejects_trust_escalation():
    parent = Delegation(capabilities=frozenset({"read"}), trust=Label.untrusted())
    child = Delegation(capabilities=frozenset({"read"}), trust=Label.user())
    ok, reasons = validate_delegation(parent, child)
    assert not ok and any("trust" in r for r in reasons)


def test_delegation_rejects_bad_input():
    with pytest.raises(TypeError):
        Delegation(capabilities=frozenset({"ok"}), trust="TRUSTED")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        attenuate("not-a-delegation", [], Label.user())  # type: ignore[arg-type]
