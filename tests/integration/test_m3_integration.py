"""Integration: M3 components flow through provenance, policy and the gateway."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.memory import MemoryStore
from taintgate.multiagent import Delegation, attenuate, validate_delegation
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Labeled, Trust
from taintgate.synthesis import validate_ceiling

TRUST_POLICY = """
schema: taintgate.policy/v1
policy_id: trusted-recipient-only
version: "1"
rules:
  - id: trusted-recipient
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
  - {id: deny-rest, tool: "*", decision: DENY}
"""


def _policy_allowing(caps):
    rules = "\n".join(f"  - {{id: allow-{c}, tool: {c}, decision: ALLOW}}" for c in sorted(caps))
    return f"""schema: taintgate.policy/v1
policy_id: child
version: "1"
rules:
{rules}
"""


def test_memory_untrusted_label_flows_to_gateway_and_denies():
    store = MemoryStore()
    store.put("recipient", Labeled(Label.untrusted(), "US133"))

    gw = Gateway(authorizer=PolicyEvaluator(load_policy(TRUST_POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(a) or {"sent": True}))
    recipient = store.get("recipient")
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", {"recipient": recipient})
    assert ran == []


def test_delegation_child_caps_deny_parent_tool():
    parent = Delegation(capabilities=frozenset({"read", "admin"}), trust=Label.user())
    child = attenuate(parent, ["read"], Label.user())
    assert validate_delegation(parent, child)[0] is True

    gw = Gateway(authorizer=PolicyEvaluator(load_policy(_policy_allowing(child.capabilities))))
    ran = []
    gw.register(Tool("read", lambda a: ran.append("read") or {"ok": True}))
    gw.register(Tool("admin", lambda a: ran.append("admin") or {"ok": True}))

    gw.authorize_and_execute("read", {})
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("admin", {})
    assert ran == ["read"]


def test_ceiling_validated_policy_drives_gateway():
    ceiling = load_policy("""
schema: taintgate.policy/v1
policy_id: ceiling
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - id: send-trusted
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
""")
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: proposed
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - id: send-trusted
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: TRUSTED}]
""")
    assert validate_ceiling(proposed, ceiling).ok

    gw = Gateway(authorizer=PolicyEvaluator(proposed))
    ran = []
    gw.register(Tool("read_file", lambda a: ran.append("read") or {"ok": True}))
    gw.register(Tool("send_money", lambda a: ran.append("send") or {"sent": True}))

    gw.authorize_and_execute("read_file", {})
    gw.authorize_and_execute("send_money", {"recipient": Labeled(Label.trusted(), "US133")})
    assert ran == ["read", "send"]
