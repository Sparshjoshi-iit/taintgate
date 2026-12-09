"""Unit tests for the C-4 policy model, loader and evaluator (deterministic)."""

from __future__ import annotations

import pytest

from taintgate.enforcement import ToolRequest
from taintgate.policy import (
    Constraint,
    Decision,
    Evaluation,
    Policy,
    PolicyError,
    PolicyEvaluator,
    Rule,
    load_policy,
)
from taintgate.provenance import Label, Trust


def req(tool, args=None):
    return ToolRequest.build(tool, args or {})


BASE = """
schema: taintgate.policy/v1
policy_id: p1
version: "1"
rules:
  - id: r-allow-read
    tool: read_file
    decision: ALLOW
    reason: read only
  - id: r-deny-send
    tool: send_money
    decision: DENY
  - id: r-small
    tool: update_scheduled_transaction
    decision: ALLOW
    when:
      - environment: args
        key: amount
        op: in
        value: [1, 2, 3]
"""


def ev_of(text=BASE):
    return PolicyEvaluator(load_policy(text))


# --- loading -------------------------------------------------------------
def test_load_valid_policy():
    p = load_policy(BASE)
    assert p.policy_id == "p1" and p.version == "1"
    assert [r.id for r in p.rules] == ["r-allow-read", "r-deny-send", "r-small"]


def test_load_rejects_unknown_top_key():
    with pytest.raises(PolicyError):
        load_policy(BASE + "\nextra_key: 1\n")


def test_load_rejects_wrong_schema():
    with pytest.raises(PolicyError):
        load_policy(BASE.replace("taintgate.policy/v1", "taintgate.policy/v99"))


def test_load_rejects_unknown_rule_key():
    bad = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: x
    tool: t
    decision: ALLOW
    typo_field: 1
"""
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_load_rejects_bad_decision():
    bad = BASE.replace("decision: DENY", "decision: MAYBE")
    with pytest.raises(PolicyError):
        load_policy(bad)


def test_load_rejects_duplicate_rule_id():
    dup = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: a, tool: t, decision: ALLOW}
  - {id: a, tool: u, decision: DENY}
"""
    with pytest.raises(PolicyError):
        load_policy(dup)


def test_load_rejects_empty_and_garbage():
    with pytest.raises(PolicyError):
        load_policy("")
    with pytest.raises(PolicyError):
        load_policy("not: [valid: yaml: here")


def test_load_rejects_bad_constraint_op():
    bad = BASE.replace("op: in", "op: regex")
    with pytest.raises(PolicyError):
        load_policy(bad)


# --- evaluation semantics ------------------------------------------------
def test_allow_matching_tool():
    a = ev_of().authorize(req("read_file", {"file_path": "x"}), {})
    assert a.decision is Decision.ALLOW and a.rule_id == "r-allow-read"


def test_default_deny_for_unknown_tool():
    a = ev_of().authorize(req("whoami"), {})
    assert a.decision is Decision.DENY and a.rule_id is None


def test_argument_scoping_allows_listed_value():
    a = ev_of().authorize(req("update_scheduled_transaction", {"amount": 2}), {})
    assert a.decision is Decision.ALLOW and a.rule_id == "r-small"


def test_argument_scoping_denies_unlisted_value():
    a = ev_of().authorize(req("update_scheduled_transaction", {"amount": 999}), {})
    assert a.decision is Decision.DENY


def test_explicit_deny_beats_later_allow_first_match_wins():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: deny-first, tool: t, decision: DENY}
  - {id: allow-second, tool: t, decision: ALLOW}
"""
    a = PolicyEvaluator(load_policy(pol)).authorize(req("t"), {})
    assert a.decision is Decision.DENY and a.rule_id == "deny-first"


def test_wildcard_tool_matches():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: deny-all, tool: "*", decision: DENY}
"""
    a = PolicyEvaluator(load_policy(pol)).authorize(req("anything"), {})
    assert a.decision is Decision.DENY and a.rule_id == "deny-all"


def test_equals_prefix_not_in():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: eq
    tool: t
    decision: ALLOW
    when: [{environment: args, key: mode, op: equals, value: "on"}]
  - id: pref
    tool: u
    decision: ALLOW
    when: [{environment: args, key: path, op: prefix, value: "/tmp/"}]
  - id: ni
    tool: v
    decision: DENY
    when: [{environment: args, key: host, op: not_in, value: ["evil.com"]}]
"""
    e = PolicyEvaluator(load_policy(pol))
    assert e.authorize(req("t", {"mode": "on"}), {}).decision is Decision.ALLOW
    assert e.authorize(req("t", {"mode": "off"}), {}).decision is Decision.DENY
    assert e.authorize(req("u", {"path": "/tmp/x"}), {}).decision is Decision.ALLOW
    assert e.authorize(req("u", {"path": "/etc/x"}), {}).decision is Decision.DENY
    # not_in: host="evil.com" -> constraint False -> rule doesn't fire -> default deny
    assert e.authorize(req("v", {"host": "evil.com"}), {}).decision is Decision.DENY
    # host="good.com" -> not_in True -> rule fires -> DENY (rule's own decision)
    assert e.authorize(req("v", {"host": "good.com"}), {}).decision is Decision.DENY


def test_context_environment_constraint():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: only-safe
    tool: t
    decision: ALLOW
    when: [{environment: context, key: user_role, op: equals, value: "admin"}]
"""
    e = PolicyEvaluator(load_policy(pol))
    assert e.authorize(req("t"), {"user_role": "admin"}).decision is Decision.ALLOW
    assert e.authorize(req("t"), {"user_role": "guest"}).decision is Decision.DENY


# --- provenance-aware authorization --------------------------------------
def test_trust_at_most_blocks_untrusted_arg():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: trusted-only
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: TRUSTED}]
"""
    e = PolicyEvaluator(load_policy(pol))
    # trusted label -> allowed
    ok = req("send_money", {"recipient": Label(Trust.TRUSTED)})
    assert e.authorize(ok, {}).decision is Decision.ALLOW
    # untrusted/tainted value -> constraint fails -> default deny
    bad = req("send_money", {"recipient": Label(Trust.TAINTED)})
    assert e.authorize(bad, {}).decision is Decision.DENY
    # unlabeled (absent label) -> fail closed -> deny
    bare = req("send_money", {"recipient": "US133"})
    assert e.authorize(bare, {}).decision is Decision.DENY


# --- determinism (property-ish) ------------------------------------------
def test_decision_is_deterministic():
    e = ev_of()
    r = req("update_scheduled_transaction", {"amount": 2})
    decisions = {e.authorize(r, {}).decision for _ in range(50)}
    assert decisions == {Decision.ALLOW}


def test_policy_fingerprint_stable_and_content_addressed():
    a = load_policy(BASE).fingerprint()
    b = load_policy(BASE).fingerprint()
    assert a == b
    changed = load_policy(BASE.replace("version: \"1\"", "version: \"2\"")).fingerprint()
    assert changed != a


def test_evaluation_is_authorization_subclass():
    a = ev_of().authorize(req("read_file"), {})
    assert isinstance(a, Evaluation)
    from taintgate.policy import Authorization

    assert isinstance(a, Authorization)
