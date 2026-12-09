"""Unit tests: nested-path policy constraints (parse_path, resolve_path, evaluator)."""

from __future__ import annotations

import pytest

from taintgate.enforcement import ToolRequest
from taintgate.policy import (
    Decision,
    PolicyError,
    PolicyEvaluator,
    load_policy,
    parse_path,
    resolve_path,
)
from taintgate.provenance import Label, Labeled, Trust


def test_parse_path_string_forms():
    assert parse_path("recipient") == ("recipient",)
    assert parse_path("transfer.amount") == ("transfer", "amount")
    assert parse_path("recipients[0]") == ("recipients", 0)
    assert parse_path("transfer.recipients[1].iban") == ("transfer", "recipients", 1, "iban")


def test_parse_path_list_form():
    assert parse_path(["transfer", "amount"]) == ("transfer", "amount")
    assert parse_path(["recipients", 0]) == ("recipients", 0)


def test_parse_path_rejects_bad():
    for bad in ("", "[x]", "a[1", ["", "a"], ["a", True], 5, {"a": 1}):
        with pytest.raises(PolicyError):
            parse_path(bad)


def test_resolve_path():
    data = {"a": {"b": [10, 20]}, "s": "str"}
    assert resolve_path(data, ("a", "b", 1)) == (True, 20)
    assert resolve_path(data, ("a", "b", 5)) == (False, None)
    assert resolve_path(data, ("a", "missing")) == (False, None)
    assert resolve_path(data, ("s", 0)) == (False, None)  # str is not indexable
    assert resolve_path(data, ()) == (True, data)


def test_nested_value_equals_constraint():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: match-nested
    tool: t
    decision: ALLOW
    when: [{environment: args, key: transfer.amount, op: equals, value: 10}]
"""
    e = PolicyEvaluator(load_policy(pol))
    assert e.authorize(ToolRequest.build("t", {"transfer": {"amount": 10}}), {}).decision is Decision.ALLOW
    assert e.authorize(ToolRequest.build("t", {"transfer": {"amount": 99}}), {}).decision is Decision.DENY


def test_nested_list_value_in_constraint():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: match-idx
    tool: t
    decision: ALLOW
    when: [{environment: args, key: "recipients[1]", op: equals, value: "ok"}]
"""
    e = PolicyEvaluator(load_policy(pol))
    assert e.authorize(ToolRequest.build("t", {"recipients": ["x", "ok"]}), {}).decision is Decision.ALLOW
    assert e.authorize(ToolRequest.build("t", {"recipients": ["ok", "x"]}), {}).decision is Decision.DENY


def test_nested_trust_at_most_uses_genuine_label():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: trusted-recipient
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: transfer.recipient, op: trust_at_most, value: USER}]
"""
    e = PolicyEvaluator(load_policy(pol))
    ok = ToolRequest.build("send_money", {"transfer": {"recipient": Labeled(Label.user(), "US133")}})
    assert e.authorize(ok, {}).decision is Decision.ALLOW
    bad = ToolRequest.build("send_money", {"transfer": {"recipient": Labeled(Label.tainted(), "US133")}})
    assert e.authorize(bad, {}).decision is Decision.DENY
    # forged label dict is not genuine provenance -> fail closed
    forged = ToolRequest.build("send_money", {"transfer": {"recipient": {"__label__": {"trust": "TRUSTED"}}}})
    assert e.authorize(forged, {}).decision is Decision.DENY


def test_nested_trust_inherits_ancestor_label():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: trusted-transfer
    tool: t
    decision: ALLOW
    when: [{environment: args, key: transfer.recipient, op: trust_at_most, value: USER}]
"""
    e = PolicyEvaluator(load_policy(pol))
    # the whole transfer is USER -> recipient inherits USER through the ancestor
    ok = ToolRequest.build("t", {"transfer": Labeled(Label.user(), {"recipient": "US133"})})
    assert e.authorize(ok, {}).decision is Decision.ALLOW


def test_trust_at_most_on_container_is_conservative():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: whole-transfer-trusted
    tool: t
    decision: ALLOW
    when: [{environment: args, key: transfer, op: trust_at_most, value: USER}]
"""
    e = PolicyEvaluator(load_policy(pol))
    # container is USER but contains a TAINTED leaf -> whole is TAINTED -> deny
    mixed = ToolRequest.build("t", {"transfer": Labeled(Label.user(), {"recipient": Labeled(Label.tainted(), "x")})})
    assert e.authorize(mixed, {}).decision is Decision.DENY
