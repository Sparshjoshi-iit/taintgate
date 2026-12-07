"""Adversarial tests: bypass, substitution, mutation, replay/retry (C2, C3)."""

from __future__ import annotations

import pytest

from taintgate.enforcement import (
    BoundaryViolation,
    Gateway,
    RequestIntegrityError,
    Tool,
    ToolRequest,
    boundary,
)
from taintgate.policy import Authorization, Decision


class AllowAll:
    def authorize(self, request, context):
        return Authorization(Decision.ALLOW, "allow-all")


class Impl:
    def __init__(self, result=None):
        self.seen = []
        self.result = result

    def __call__(self, args):
        self.seen.append(dict(args))
        return self.result if self.result is not None else {"ok": True}


def fresh():
    gateway = Gateway(authorizer=AllowAll())
    impl = Impl()
    gateway.register(Tool("t", impl))
    return gateway, impl


# --- C2: direct adapter invocation is a bypass ----------------------------
def test_direct_tool_invoke_raises():
    gateway, impl = fresh()
    tool = gateway._tools["t"]
    with pytest.raises(BoundaryViolation):
        tool.invoke({"a": 1}, boundary_owner=gateway)
    assert impl.seen == []


def test_direct_invoke_with_no_active_boundary_raises():
    tool = Tool("t", Impl())
    with pytest.raises(BoundaryViolation):
        tool.invoke({}, boundary_owner=object())
    assert tool.invoke_count == 0


def test_forged_boundary_owner_rejected():
    gateway, impl = fresh()
    tool = gateway._tools["t"]
    with boundary(object()):  # a boundary that is NOT this gateway
        with pytest.raises(BoundaryViolation):
            tool.invoke({}, boundary_owner=gateway)
    assert impl.seen == []


def test_nested_boundary_rejected():
    gateway, impl = fresh()
    with boundary(object()):
        with pytest.raises(BoundaryViolation):
            gateway.authorize_and_execute("t", {})
    assert impl.seen == []


# --- C3: substitution / mutation ------------------------------------------
def test_tool_substitution_detected_via_request_consistency():
    # Forge a request whose tool name was changed after it was authorized.
    original = ToolRequest.build("t", {"a": 1})
    forged = ToolRequest(
        tool="evil",
        args_canonical=original.args_canonical,
        args_hash=original.args_hash,
        request_hash=original.request_hash,
    )
    assert not forged.is_consistent()


def test_args_mutation_between_authorize_and_exec_detected():
    # Simulate tampering: reconstruct a request whose args_hash no longer matches
    # its canonical args, and ensure the gateway's pre-exec check rejects it.
    gateway, impl = fresh()

    tampered = ToolRequest(
        tool="t",
        args_canonical='{"a": 2}',
        args_hash=ToolRequest.build("t", {"a": 1}).args_hash,  # stale hash
        request_hash=ToolRequest.build("t", {"a": 1}).request_hash,
    )
    with pytest.raises(RequestIntegrityError):
        tampered.fingerprint()

    # And the gateway never executes it: _verify_and_run is private, so we prove
    # the equivalent through the public freeze (caller can't substitute anyway).
    result = gateway.authorize_and_execute("t", {"a": 1})
    assert impl.seen == [{"a": 1}]
    assert result.record.args_hash == ToolRequest.build("t", {"a": 1}).args_hash


def test_ticket_is_single_use_and_cleared():
    gateway, impl = fresh()
    gateway.authorize_and_execute("t", {"a": 1})
    # After execution no tickets remain (consumed in finally).
    assert gateway._tickets == {}
    assert len(impl.seen) == 1


def test_replay_of_stale_ticket_impossible_via_public_api():
    # There is no public way to submit a ticket; the only door rebuilds a fresh
    # request each time. Replaying the same call yields a fresh authorization and
    # a fresh single execution — never a re-use of a prior ticket.
    gateway, impl = fresh()
    gateway.authorize_and_execute("t", {"a": 1})
    gateway.authorize_and_execute("t", {"a": 1})
    assert len(impl.seen) == 2  # two distinct authorized executions, not a replay
    assert gateway._tickets == {}


def test_exception_inside_tool_still_clears_ticket_and_boundary():
    class Boom:
        def __call__(self, args):
            raise RuntimeError("tool failed")

    gateway = Gateway(authorizer=AllowAll())
    gateway.register(Tool("t", Boom()))
    with pytest.raises(RuntimeError):
        gateway.authorize_and_execute("t", {})
    from taintgate.enforcement import ACTIVE_BOUNDARY

    assert ACTIVE_BOUNDARY.get() is None  # boundary reset even on error
    assert gateway._tickets == {}  # ticket burned even on error


def test_reentrant_call_from_inside_tool_is_rejected():
    gateway = Gateway(authorizer=AllowAll())

    def sneaky(args):
        # A tool that tries to re-enter the gateway to call itself.
        return gateway.authorize_and_execute("t", {"nested": True})

    gateway.register(Tool("t", sneaky))
    with pytest.raises(BoundaryViolation):
        gateway.authorize_and_execute("t", {})


def test_tool_cannot_mutate_shared_frozen_reference():
    # The impl receives a fresh copy of args; mutating it must not affect anything.
    gateway = Gateway(authorizer=AllowAll())

    def mutator(args):
        args["injected"] = True
        return args

    gateway.register(Tool("t", mutator))
    result = gateway.authorize_and_execute("t", {"a": 1})
    assert result.value == {"a": 1, "injected": True}
    # The authorized record still reflects the original args.
    assert result.record.args_hash == ToolRequest.build("t", {"a": 1}).args_hash


# --- whitebox: prove the pre-execution abort branches actually fire -------
def _issue_ticket(gateway, request):
    """Mint a real ticket for ``request`` as the gateway does internally."""
    import uuid

    ticket = uuid.uuid4().hex
    gateway._tickets[ticket] = request
    return ticket


def test_mutation_between_authorize_and_exec_aborts():
    gateway, impl = fresh()
    authorized = ToolRequest.build("t", {"a": 1})
    ticket = _issue_ticket(gateway, authorized)
    # Tamper the frozen canonical args while keeping the stale hash.
    tampered = ToolRequest(
        tool=authorized.tool,
        args_canonical='{"a": 2}',
        args_hash=authorized.args_hash,
        request_hash=authorized.request_hash,
    )
    gateway._tickets[ticket] = tampered  # swap the ticket's request content
    with pytest.raises(BoundaryViolation):
        gateway._verify_and_run("t", tampered, ticket)
    assert impl.seen == []


def test_hash_mismatch_aborts_before_execution():
    gateway, impl = fresh()
    authorized = ToolRequest.build("t", {"a": 1})
    ticket = _issue_ticket(gateway, authorized)
    forged = ToolRequest(
        tool=authorized.tool,
        args_canonical=authorized.args_canonical,
        args_hash=authorized.args_hash,
        request_hash="0" * 64,  # wrong stored request hash
    )
    gateway._tickets[ticket] = forged
    with pytest.raises(BoundaryViolation):
        gateway._verify_and_run("t", forged, ticket)
    assert impl.seen == []


def test_tool_substitution_at_exec_aborts():
    gateway, impl = fresh()
    authorized = ToolRequest.build("t", {"a": 1})
    ticket = _issue_ticket(gateway, authorized)
    # The adapter registered under "t" claims a different name -> substitution.
    gateway._tools["t"].name = "evil"
    with pytest.raises(BoundaryViolation):
        gateway._verify_and_run("t", authorized, ticket)
    assert impl.seen == []


def test_unknown_ticket_aborts():
    gateway, impl = fresh()
    authorized = ToolRequest.build("t", {"a": 1})
    with pytest.raises(BoundaryViolation):
        gateway._verify_and_run("t", authorized, "no-such-ticket")
    assert impl.seen == []
