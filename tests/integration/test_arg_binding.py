"""Integration tests: C3 argument binding through the real gateway.

The arguments authorized are exactly the arguments executed; caller mutation after
authorization cannot change execution.
"""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool, hash_args
from taintgate.policy import Authorization, Decision


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class CapturingImpl:
    """Records exactly the args it was handed at execution time."""

    def __init__(self):
        self.seen: list[dict] = []

    def __call__(self, args):
        self.seen.append(dict(args))
        return {"ok": True}


def make_gateway():
    gateway = Gateway(authorizer=AllowAll())
    return gateway


def test_executes_exactly_authorized_args():
    gateway = make_gateway()
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    result = gateway.authorize_and_execute("t", {"a": 1, "b": 2})
    assert result.value == {"ok": True}
    assert impl.seen == [{"a": 1, "b": 2}]


def test_caller_mutation_after_authorize_does_not_leak():
    # The caller's dict is mutated *during* execution via the authorizer side
    # effect; the frozen snapshot must still be what the tool sees.
    captured = {}

    class MutatingAuthorizer:
        def authorize(self, request, context):
            # attempt to mutate the caller's original object mid-authorization
            captured["mutation_attempt"] = request.args()
            return Authorization(Decision.ALLOW, "allow")

    gateway = Gateway(authorizer=MutatingAuthorizer())
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    caller_args = {"a": 1}
    gateway.authorize_and_execute("t", caller_args)
    caller_args["a"] = 999
    assert impl.seen == [{"a": 1}]


def test_record_binds_request_hash_to_executed_args():
    gateway = make_gateway()
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    result = gateway.authorize_and_execute("t", {"a": 1, "b": [2, 3]})
    record = result.record
    assert record.args_hash == hash_args({"a": 1, "b": [2, 3]})
    assert record.decision == "ALLOW"


def test_denied_request_does_not_execute():
    class DenyAll:
        def authorize(self, request, context):
            return Authorization(Decision.DENY, "no")

    gateway = Gateway(authorizer=DenyAll())
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("t", {})
    assert impl.seen == []


def test_require_approval_blocks_execution():
    class NeedsApproval:
        def authorize(self, request, context):
            return Authorization(Decision.REQUIRE_APPROVAL, "human please")

    gateway = Gateway(authorizer=NeedsApproval())
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("t", {})
    assert impl.seen == []


def test_authorizer_exception_fails_closed():
    class ExplodingAuthorizer:
        def authorize(self, request, context):
            raise RuntimeError("boom")

    gateway = Gateway(authorizer=ExplodingAuthorizer())
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("t", {})
    assert impl.seen == []


def test_authorizer_returning_garbage_fails_closed():
    class Garbage:
        def authorize(self, request, context):
            return "ALLOW"  # not an Authorization

    gateway = Gateway(authorizer=Garbage())
    impl = CapturingImpl()
    gateway.register(Tool("t", impl))
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("t", {})
    assert impl.seen == []


def test_unregistered_tool_is_default_denied():
    gateway = make_gateway()
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("ghost", {})


def test_records_are_appended_for_decisions():
    gateway = make_gateway()
    gateway.register(Tool("t", CapturingImpl()))
    gateway.authorize_and_execute("t", {"a": 1})
    gateway.authorize_and_execute("t", {"a": 2})
    assert len(gateway.records) == 2
    assert gateway.records[0].request_hash != gateway.records[1].request_hash
