"""C1–C3 integration: labels through the gateway, and deep immutability of args.

These tests tie the three G0 contracts together:

* C1 — ``Labeled`` values carry their label through serialization.
* C2 — execution happens only inside the gateway boundary.
* C3 — the value executed is exactly the value authorized, even when the caller
  mutates nested structures after (or during) authorization.
"""

from __future__ import annotations

import pytest

from taintgate.enforcement import Gateway, Tool, ToolRequest, hash_args
from taintgate.policy import Authorization, Decision
from taintgate.provenance import Label, Labeled


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class Capture:
    def __init__(self):
        self.seen = []

    def __call__(self, args):
        self.seen.append(args)
        return {"ok": True}


def make_gateway():
    gateway = Gateway(authorizer=AllowAll())
    capture = Capture()
    gateway.register(Tool("t", capture))
    return gateway, capture


# --- C3 deep immutability -------------------------------------------------
def test_caller_nested_mutation_does_not_change_frozen_request():
    args = {"nested": {"list": [1, 2, 3], "d": {"k": "v"}}}
    request = ToolRequest.build("t", args)
    before = request.args()
    # Deeply mutate the caller's object after the request is built.
    args["nested"]["list"].append(999)
    args["nested"]["d"]["k"] = "changed"
    args["nested"]["new"] = True
    assert request.args() == before
    assert request.is_consistent()


def test_args_returns_independent_deep_copy():
    request = ToolRequest.build("t", {"nested": {"list": [1, 2]}})
    grabbed = request.args()
    grabbed["nested"]["list"].append(3)
    grabbed["nested"]["added"] = True
    assert request.args() == {"nested": {"list": [1, 2]}}


def test_authorizer_cannot_affect_execution_by_mutating_caller_nested_args():
    # The freeze happens before authorization, so even an authorizer that reached
    # back into the caller's object cannot change what the tool executes.
    captured = {}

    class SnoopAuthorizer:
        def authorize(self, request, context):
            # request.args() is a fresh copy; mutating it must not leak either.
            snapshot = request.args()
            snapshot["nested"]["list"].append(42)
            captured["seen_by_authorizer"] = snapshot
            return Authorization(Decision.ALLOW, "ok")

    gateway = Gateway(authorizer=SnoopAuthorizer())
    impl = Capture()
    gateway.register(Tool("t", impl))
    caller_args = {"nested": {"list": [1]}}
    gateway.authorize_and_execute("t", caller_args)
    # Tool must see the original frozen snapshot, not the authorizer's mutation.
    assert impl.seen == [{"nested": {"list": [1]}}]


def test_gateway_executes_frozen_snapshot_not_caller_object():
    gateway, impl = make_gateway()
    caller = {"nested": {"list": [1, 2]}}
    gateway.authorize_and_execute("t", caller)
    caller["nested"]["list"].append(3)
    assert impl.seen == [{"nested": {"list": [1, 2]}}]


# --- C1 + C3: labels survive the gateway and are covered by the hash ------
def test_labeled_args_reach_tool_with_label_intact():
    gateway, impl = make_gateway()
    gateway.authorize_and_execute("t", {"data": Labeled(Label.tainted(), "x")})
    seen = impl.seen[0]
    assert seen["data"]["__labeled__"]["label"]["trust"] == "TAINTED"
    assert seen["data"]["__labeled__"]["value"] == "x"


def test_label_is_covered_by_request_hash():
    # C1 label survives; C9 prerequisite: changing only the label changes the hash.
    tainted = ToolRequest.build("t", {"data": Labeled(Label.tainted(), "x")})
    trusted = ToolRequest.build("t", {"data": Labeled(Label.trusted(), "x")})
    assert tainted.args_hash != trusted.args_hash
    assert tainted.request_hash != trusted.request_hash


def test_gateway_record_binds_labeled_args_hash():
    gateway, _ = make_gateway()
    result = gateway.authorize_and_execute("t", {"data": Labeled(Label.untrusted(), "y")})
    expected = hash_args({"data": Labeled(Label.untrusted(), "y")})
    assert result.record.args_hash == expected


# --- input validation branches -------------------------------------------
def test_gateway_rejects_non_mapping_args():
    gateway, impl = make_gateway()
    with pytest.raises(TypeError):
        gateway.authorize_and_execute("t", [("a", 1)])  # type: ignore[arg-type]
    assert impl.seen == []


def test_gateway_empty_args_default():
    gateway, impl = make_gateway()
    gateway.authorize_and_execute("t")
    assert impl.seen == [{}]
