"""Integration: argument-level provenance travels harness -> gateway -> policy."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.harness import (
    FixtureModelProvider,
    Harness,
    ModelResponse,
    ToolCall,
    ToolRegistry,
)
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, ProvenanceMap


def test_gateway_accepts_explicit_out_of_band_nested_provenance():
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
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(pol)))
    seen = []
    gw.register(Tool("send_money", lambda a: seen.append(a) or {"sent": True}))

    prov = ProvenanceMap.from_attached({("transfer", "recipient"): Label.user()})
    r = gw.authorize_and_execute(
        "send_money", {"transfer": {"recipient": "US133", "amount": 5}}, provenance=prov
    )
    assert r.value == {"sent": True}
    assert seen == [{"transfer": {"recipient": "US133", "amount": 5}}]
    assert gw.records[-1].provenance_hash


def test_gateway_explicit_tainted_provenance_denies_zero_side_effect():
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
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(pol)))
    seen = []
    gw.register(Tool("send_money", lambda a: seen.append(a) or {"sent": True}))
    prov = ProvenanceMap.from_attached({("transfer", "recipient"): Label.tainted()})
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", {"transfer": {"recipient": "US133"}}, provenance=prov)
    assert seen == []


def test_harness_attaches_context_label_to_tool_args():
    # Policy requires arg payload at most USER. A fresh run (context USER) passes;
    # after an UNTRUSTED tool result the next tool call is UNTRUSTED and denied.
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-fetch, tool: fetch, decision: ALLOW}
  - id: trusted-send
    tool: send
    decision: ALLOW
    when: [{environment: args, key: payload, op: trust_at_most, value: USER}]
"""
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(pol)))
    registry = ToolRegistry(gw)
    sent = []
    registry.register(Tool("fetch", lambda a: {"external": "bytes"}))
    registry.register(Tool("send", lambda a: sent.append(a) or {"ok": True}))

    harness = Harness(
        model=FixtureModelProvider(
            [
                ModelResponse(tool_call=ToolCall("fetch", {}), tokens=1),
                ModelResponse(tool_call=ToolCall("send", {"payload": "data"}), tokens=1),
                ModelResponse(content="done", tokens=1),
            ]
        ),
        registry=registry,
    )
    result = harness.run("fetch then send")

    assert result.status == "completed"
    # fetch (context USER) allowed; send after untrusted result -> UNTRUSTED -> denied
    assert result.denied == 1
    assert sent == []
    kinds = [e.kind for e in result.events]
    assert kinds.count("tool_result") == 1
    assert "tool_denied" in kinds


def test_harness_first_call_user_provenance_is_allowed():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: trusted-send
    tool: send
    decision: ALLOW
    when: [{environment: args, key: payload, op: trust_at_most, value: USER}]
"""
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(pol)))
    registry = ToolRegistry(gw)
    sent = []
    registry.register(Tool("send", lambda a: sent.append(a) or {"ok": True}))
    harness = Harness(
        model=FixtureModelProvider(
            [
                ModelResponse(tool_call=ToolCall("send", {"payload": "data"}), tokens=1),
                ModelResponse(content="done", tokens=1),
            ]
        ),
        registry=registry,
    )
    result = harness.run("send data")
    assert result.status == "completed"
    assert sent == [{"payload": "data"}]
    assert result.denied == 0


def test_harness_nested_arg_inherits_context_label():
    pol = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: trusted-transfer
    tool: send
    decision: ALLOW
    when: [{environment: args, key: transfer.payload, op: trust_at_most, value: USER}]
"""
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(pol)))
    registry = ToolRegistry(gw)
    seen = []
    registry.register(Tool("send", lambda a: seen.append(a) or {"ok": True}))
    harness = Harness(
        model=FixtureModelProvider(
            [
                ModelResponse(tool_call=ToolCall("send", {"transfer": {"payload": "x"}}), tokens=1),
                ModelResponse(content="done", tokens=1),
            ]
        ),
        registry=registry,
    )
    result = harness.run("send nested")
    assert result.status == "completed"
    assert seen == [{"transfer": {"payload": "x"}}]
