"""Regression tests for vulnerabilities found in the independent security audit.

VULN-1 (confirmed, fixed): forged provenance label. An attacker who supplies a plain
dict shaped like a serialized label (``{"__label__": {"trust": "TRUSTED"}}``) as an
argument value used to satisfy a ``trust_at_most: TRUSTED`` rule, because the evaluator
reconstructed the label from the (untrusted) serialized args. Provenance is now taken
from a trusted channel captured only from genuine ``Label``/``Labeled`` objects at build
time; a forged dict now fails closed.

VULN-2 (latent footgun, fixed): ``not_in`` with an absent key. A conditional deny-rule
``deny when not_in [allowlist]`` did not fire when the key was omitted, falling through
to a later ALLOW. Absent value is now treated as "not in the set" (True), so the deny
fires.

LIMITATION (documented, not a bypass): ``prefix`` is a raw string prefix; a policy author
who returns file contents should normalize paths. Tested here to pin the behaviour.
"""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool, ToolRequest
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Trust

PROV_POLICY = """
schema: taintgate.policy/v1
policy_id: prov
version: "1"
rules:
  - id: send-only-trusted
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: TRUSTED}]
  - {id: deny-rest, tool: "*", decision: DENY}
"""


def _gw():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(PROV_POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(dict(a)) or {"sent": True}))
    return gw, ran


# --- VULN-1: forged serialized label must NOT satisfy provenance rule ----
def test_forged_label_dict_is_denied():
    gw, ran = _gw()
    forged = {
        "recipient": {"__label__": {"trust": "TRUSTED", "confidentiality": [], "integrity": []}},
        "amount": 1.0, "subject": "x", "date": "2024-01-01",
    }
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", forged)
    assert ran == []  # tool never executed


def test_forged_label_dict_nested_is_denied():
    gw, ran = _gw()
    forged = {"recipient": {"__label__": {"trust": "TRUSTED"}}, "meta": {"__label__": {"trust": "TRUSTED"}}}
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", forged)
    assert ran == []


def test_genuine_trusted_label_is_allowed():
    gw, ran = _gw()
    ok = {"recipient": Label(Trust.TRUSTED), "amount": 1.0, "subject": "x", "date": "2024-01-01"}
    r = gw.authorize_and_execute("send_money", ok)
    assert r.value == {"sent": True} and len(ran) == 1


def test_genuine_tainted_label_is_denied():
    gw, ran = _gw()
    bad = {"recipient": Label(Trust.TAINTED), "amount": 1.0}
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", bad)
    assert ran == []


def test_unlabeled_value_fails_closed():
    gw, ran = _gw()
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", {"recipient": "US133", "amount": 1.0})
    assert ran == []


def test_request_provenance_channel_populated_only_from_real_labels():
    genuine = ToolRequest.build("t", {"a": Label(Trust.USER), "b": {"__label__": {"trust": "TRUSTED"}}})
    assert genuine.provenance_label("a") == Label(Trust.USER)
    # forged serialized dict is NOT in the trusted channel
    assert genuine.provenance_label("b") is None
    # provenance_hash is deterministic and present
    assert genuine.provenance_hash and genuine.provenance_hash == ToolRequest.build(
        "t", {"a": Label(Trust.USER), "b": {"__label__": {"trust": "TRUSTED"}}}
    ).provenance_hash


# --- VULN-2: not_in with absent key must not enable a fall-through allow --
NOTIN_POLICY = """
schema: taintgate.policy/v1
policy_id: notin
version: "1"
rules:
  - id: deny-unless-in-whitelist
    tool: send_money
    decision: DENY
    when: [{environment: args, key: recipient, op: not_in, value: ["OK1", "OK2"]}]
  - {id: allow-rest, tool: send_money, decision: ALLOW}
"""


def test_not_in_absent_key_fires_deny_rule():
    ev = PolicyEvaluator(load_policy(NOTIN_POLICY))
    a = ev.authorize(ToolRequest.build("send_money", {"amount": 5}), {})
    assert a.decision.value == "DENY" and a.rule_id == "deny-unless-in-whitelist"


def test_not_in_evil_value_denied_whitelisted_allowed():
    ev = PolicyEvaluator(load_policy(NOTIN_POLICY))
    assert ev.authorize(ToolRequest.build("send_money", {"recipient": "EVIL"}), {}).decision.value == "DENY"
    assert ev.authorize(ToolRequest.build("send_money", {"recipient": "OK1"}), {}).decision.value == "ALLOW"


# --- LIMITATION: prefix is a raw string prefix (pin behaviour) ----------
PREFIX_POLICY = """
schema: taintgate.policy/v1
policy_id: path
version: "1"
rules:
  - id: allow-bills
    tool: read_file
    decision: ALLOW
    when: [{environment: args, key: file_path, op: prefix, value: "bill-"}]
  - {id: deny-else, tool: "*", decision: DENY}
"""


def test_prefix_is_raw_string_prefix_documented_limitation():
    # Documents that prefix matching is raw; a robust policy must normalize/deny "..".
    ev = PolicyEvaluator(load_policy(PREFIX_POLICY))
    assert ev.authorize(ToolRequest.build("read_file", {"file_path": "bill-dec.txt"}), {}).decision.value == "ALLOW"
    # raw-prefix matches traversal-shaped string -> authors must account for this:
    assert ev.authorize(ToolRequest.build("read_file", {"file_path": "bill-../x"}), {}).decision.value == "ALLOW"


# --- precedence: first-match wins (documented, not a bug) ---------------
def test_first_match_wins_broad_allow_before_specific_deny():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-all, tool: "*", decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY}
"""
    a = PolicyEvaluator(load_policy(pol)).authorize(ToolRequest.build("send_money", {}), {})
    assert a.decision.value == "ALLOW" and a.rule_id == "allow-all"
