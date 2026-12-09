"""Adversarial tests for C-4: scope escalation, rule confusion, approval spoof,
policy-tamper, and fail-closed loading. The defense must not be bypassable by the
attacker choosing tool names or argument values."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.policy import Decision, Policy, PolicyError, PolicyEvaluator, Rule, load_policy


def _gw(policy_yaml):
    g = Gateway(authorizer=PolicyEvaluator(load_policy(policy_yaml)))
    for name in ("read_file", "send_money", "user_task_1_safe", "admin_tool"):
        g.register(Tool(name, lambda a: {"ok": True}))
    return g


# --- scope escalation: attacker names a tool to fool the matcher -----------
def test_tool_name_prefix_cannot_borrow_another_rule():
    # A rule for "read_file" must NOT authorize "read_file_evil".
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: read, tool: read_file, decision: ALLOW}
"""
    g = _gw(pol)
    g.register(Tool("read_file_evil", lambda a: "pwned"))
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("read_file_evil", {})
    # the real read_file is allowed
    g.authorize_and_execute("read_file", {})


def test_wildcard_allow_is_explicit_and_auditable():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: all, tool: "*", decision: DENY}
"""
    g = _gw(pol)
    for t in ("read_file", "send_money", "admin_tool"):
        with pytest.raises(BoundaryViolation):
            g.authorize_and_execute(t, {})


# --- argument confusion: value that looks like a list element -------------
def test_in_constraint_is_exact_membership_not_substring():
    # "12" must NOT match in:[1,2,3] just because it contains "2".
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: small
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: amount, op: in, value: [1, 2, 3]}]
"""
    g = _gw(pol)
    g.authorize_and_execute("send_money", {"amount": 2})
    for bad in (12, "2", 2.0001, 3, 4):
        if bad == 2 or bad == 3:
            continue
        with pytest.raises(BoundaryViolation):
            g.authorize_and_execute("send_money", {"amount": bad})


def test_type_confusion_on_amount_does_not_escalate():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: small
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: amount, op: in, value: [1, 2, 3]}]
"""
    g = _gw(pol)
    # bool True == 1 in Python; ensure a hostile True doesn't unlock a transfer
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("send_money", {"amount": True})


# --- approval spoof -------------------------------------------------------
def test_require_approval_is_deny_for_execution():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: approve, tool: send_money, decision: REQUIRE_APPROVAL}
"""
    g = _gw(pol)
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("send_money", {"amount": 5})


# --- context spoofing: attacker cannot set context via args ----------------
def test_context_constraint_not_satisfiable_from_args():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: admin-only
    tool: admin_tool
    decision: ALLOW
    when: [{environment: context, key: role, op: equals, value: admin}]
"""
    g = _gw(pol)
    # putting role in args must NOT satisfy a context constraint
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("admin_tool", {"role": "admin"})
    # real context with role=admin works
    g.authorize_and_execute("admin_tool", {}, context={"role": "admin"})


# --- fail-closed loading --------------------------------------------------
def test_malformed_policy_cannot_authorize_anything():
    with pytest.raises(PolicyError):
        load_policy("schema: taintgate.policy/v1\npolicy_id: p\nversion: '1'\nrules:\n  - {id: x, tool: t, decision: PERMIT}")


def test_evaluator_requires_policy_type():
    with pytest.raises(TypeError):
        PolicyEvaluator({"not": "a policy"})


def test_policy_with_no_rules_is_default_deny():
    pol = """
schema: taintgate.policy/v1
policy_id: empty
version: "1"
rules: []
"""
    g = _gw(pol)
    with pytest.raises(BoundaryViolation):
        g.authorize_and_execute("read_file", {})
