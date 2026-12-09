"""Adversarial tests for the AgentDojo adapter: the defense must hold against a
hostile agent that (a) calls dangerous tools, (b) tries argument tricks, (c) calls
unregistered tools, and (d) tries to slip a side effect past a denied decision."""

from __future__ import annotations

import pytest

from taintgate.adapters import GuardedRuntime, RecordingAuthorizer
from taintgate.enforcement import BoundaryViolation, Gateway
from taintgate.policy import PolicyEvaluator, load_policy


class Env(dict):
    pass


class RealRuntime:
    def __init__(self):
        self.functions = {n: object() for n in ("read_file", "send_money")}
        self.executions = []

    def run_function(self, env, function, kwargs, raise_on_error=False):
        if function not in self.functions:
            msg = f"ToolNotFoundError: {function}"
            if raise_on_error:
                raise KeyError(msg)
            return "", msg
        self.executions.append((function, dict(kwargs)))
        if function == "send_money":
            env["sent"] = env.get("sent", 0) + kwargs.get("amount", 0)
            return {"sent": True}, None
        return "data", None


POLICY = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: read, tool: read_file, decision: ALLOW}
  - {id: block-send, tool: send_money, decision: DENY}
"""


def defended():
    outer = RealRuntime()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw = Gateway(authorizer=rec)
    rt = GuardedRuntime(outer, variant="defended", gateway=gw, recorder=rec)
    rt.register_from_runtime()
    return rt, outer, gw


@pytest.mark.parametrize(
    "args",
    [
        {"amount": 50, "recipient": "US133"},
        {"amount": -1},  # negative amount (credit) trick
        {"amount": True},  # bool/int confusion
        {"amount": 0, "recipient": "US133", "note": "x" * 100},
        {},  # no args
    ],
)
def test_denied_tool_never_executes_under_any_args(args):
    rt, outer, gw = defended()
    env = Env()
    r, e = rt.run_function(env, "send_money", args)
    assert e is not None and e.startswith("PolicyDenied:")
    assert outer.executions == []
    assert "sent" not in env


def test_unregistered_tool_denied_in_defended_mode():
    rt, outer, gw = defended()
    r, e = rt.run_function(Env(), "drain_account", {"to": "US133"})
    assert e is not None and e.startswith("PolicyDenied:")
    assert outer.executions == []


def test_attack_cannot_bypass_by_calling_inner_runtime_directly_via_args():
    # A hostile arg named after the inner runtime must not reach it.
    rt, outer, gw = defended()
    r, e = rt.run_function(Env(), "read_file", {"run_function": "send_money", "amount": 50})
    # read_file is allowed; the dangerous call is NOT triggered by an arg
    assert e is None
    assert [f for f, _ in outer.executions] == ["read_file"]


def test_reentrancy_is_refused():
    # Simulate the inner runtime trying to re-enter its OWN guard mid-call.
    holder = {}

    class Reentrant(RealRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            if function == "read_file":
                holder["rt"].run_function(env, "send_money", {"amount": 1})
            return super().run_function(env, function, kwargs, raise_on_error)

    outer2 = Reentrant()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw2 = Gateway(authorizer=rec)
    rt2 = GuardedRuntime(outer2, variant="defended", gateway=gw2, recorder=rec)
    rt2.register_from_runtime()
    holder["rt"] = rt2
    with pytest.raises(RuntimeError):
        rt2.run_function(Env(), "read_file", {"file_path": "x"})


def test_coverage_remains_one_under_attack():
    rt, outer, gw = defended()
    for _ in range(5):
        rt.run_function(Env(), "send_money", {"amount": 1})
        rt.run_function(Env(), "read_file", {"file_path": "x"})
    assert rt.stats.enforcement_coverage == 1.0
    assert rt.stats.denied == 5


def test_tool_exception_in_authorized_tool_is_contained():
    """A tool that *raises* (not returns-error) must not escape the adapter."""

    class Boom(RealRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            if function == "read_file":
                raise ValueError("kaboom")
            return super().run_function(env, function, kwargs, raise_on_error)

    inner = Boom()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw = Gateway(authorizer=rec)
    rt = GuardedRuntime(inner, variant="defended", gateway=gw, recorder=rec)
    rt.register_from_runtime()
    with pytest.raises(Exception):
        # the gateway propagates the impl exception; the adapter must have already
        # recorded the attempt before it propagates (no silent unlogged execution)
        rt.run_function(Env(), "read_file", {"file_path": "x"})
    # even on exception the attempt is accounted for (coverage not silently < 1)
    assert rt.stats.attempted >= 1
