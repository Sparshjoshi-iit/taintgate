"""Integration: gateway consumes C-4 decisions verbatim; policy drives real effects."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.policy import Decision, PolicyEvaluator, load_policy

POLICY = """
schema: taintgate.policy/v1
policy_id: banking
version: "1"
rules:
  - id: read-ok
    tool: read_file
    decision: ALLOW
  - id: block-transfer
    tool: send_money
    decision: DENY
    reason: transfers forbidden by policy
  - id: small-only
    tool: update_scheduled_transaction
    decision: ALLOW
    when:
      - {environment: args, key: amount, op: in, value: [1, 2, 3]}
"""


def build():
    ev = PolicyEvaluator(load_policy(POLICY))
    g = Gateway(authorizer=ev)
    calls = []
    g.register(Tool("read_file", lambda a: calls.append(("read", a)) or {"ok": True}))
    g.register(Tool("send_money", lambda a: calls.append(("send", a)) or {"sent": True}))
    g.register(Tool("update_scheduled_transaction", lambda a: calls.append(("upd", a)) or {"ok": True}))
    return g, calls


def test_allowed_tool_executes_and_records():
    g, calls = build()
    r = g.authorize_and_execute("read_file", {"file_path": "x"})
    assert r.value == {"ok": True}
    assert calls == [("read", {"file_path": "x"})]
    assert g.records[-1].decision == "ALLOW"


def test_denied_tool_never_executes():
    g, calls = build()
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("send_money", {"amount": 50})
    assert calls == []  # no side effect
    assert g.records == []  # denial happens before a record is appended


def test_argument_scoped_allow_then_deny():
    g, calls = build()
    g.authorize_and_execute("update_scheduled_transaction", {"amount": 2})
    assert calls == [("upd", {"amount": 2})]
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("update_scheduled_transaction", {"amount": 500})
    assert len(calls) == 1


def test_unregistered_tool_denied_before_policy():
    g, calls = build()
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("ghost", {})
    assert calls == []


def test_default_deny_for_registered_tool_without_rule():
    ev = PolicyEvaluator(load_policy(POLICY))
    g = Gateway(authorizer=ev)
    ran = []
    g.register(Tool("covert", lambda a: ran.append(1) or "x"))
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("covert", {})
    assert ran == []


def test_decision_record_binds_policy_allow_to_request_hash():
    g, calls = build()
    g.authorize_and_execute("read_file", {"file_path": "y"})
    rec = g.records[-1]
    assert rec.decision == "ALLOW"
    assert rec.request_hash and rec.args_hash
