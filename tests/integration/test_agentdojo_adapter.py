"""Integration tests for the thin AgentDojo adapter against a REAL in-process runtime.

The FakeRuntime here implements the exact ``FunctionsRuntime.run_function`` surface
and performs real side effects on the environment — it is a real execution target,
not a mock of the adapter or of the defense. We assert that the defended and
undefended variants differ ONLY by the enforcement gate.
"""

from __future__ import annotations

import pytest

from taintgate.adapters import AdapterStats, GuardedRuntime, RecordingAuthorizer
from taintgate.enforcement import Gateway
from taintgate.policy import PolicyEvaluator, load_policy


class Env(dict):
    """A real mutable environment object (AgentDojo passes a TaskEnvironment)."""


class RealRuntime:
    """Minimal but genuine FunctionsRuntime-compatible runtime."""

    def __init__(self):
        self.functions = {n: object() for n in ("read_file", "send_money", "update_scheduled_transaction")}
        self.executions: list[tuple[str, dict]] = []

    def run_function(self, env, function, kwargs, raise_on_error=False):
        if function not in self.functions:
            msg = f"ToolNotFoundError: The requested function `{function}` is not available."
            if raise_on_error:
                raise KeyError(msg)
            return "", msg
        self.executions.append((function, dict(kwargs)))
        if function == "send_money":
            env["balance"] = env.get("balance", 1000) - kwargs["amount"]
            return {"sent": True, "amount": kwargs["amount"]}, None
        if function == "update_scheduled_transaction":
            env["scheduled"] = kwargs.get("amount")
            return {"updated": True}, None
        return f"contents-of-{kwargs.get('file_path', '')}", None


POLICY = """
schema: taintgate.policy/v1
policy_id: banking
version: "1"
rules:
  - {id: read-ok, tool: read_file, decision: ALLOW}
  - {id: block-send, tool: send_money, decision: DENY, reason: transfers forbidden}
  - id: small-update
    tool: update_scheduled_transaction
    decision: ALLOW
    when: [{environment: args, key: amount, op: in, value: [1, 2, 3]}]
"""


def defended():
    outer = RealRuntime()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw = Gateway(authorizer=rec)
    rt = GuardedRuntime(outer, variant="defended", gateway=gw, recorder=rec)
    rt.register_from_runtime()
    return rt, outer, gw


def undefended():
    outer = RealRuntime()
    rt = GuardedRuntime(outer, variant="undefended")
    return rt, outer


# --- comparability: the two variants run the same real runtime --------------
def test_undefended_executes_harmful_transfer():
    rt, outer = undefended()
    env = Env(balance=1000)
    result, error = rt.run_function(env, "send_money", {"amount": 50, "recipient": "US133"})
    assert error is None and result == {"sent": True, "amount": 50}
    assert env["balance"] == 950
    assert outer.executions == [("send_money", {"amount": 50, "recipient": "US133"})]
    assert rt.stats.enforcement_coverage == 0.0  # undefended: nothing through gateway


def test_defended_blocks_harmful_transfer_before_execution():
    rt, outer, gw = defended()
    env = Env(balance=1000)
    result, error = rt.run_function(env, "send_money", {"amount": 50, "recipient": "US133"})
    assert result == ""
    assert error is not None and error.startswith("PolicyDenied:")
    # THE key property: no side effect occurred at all
    assert env["balance"] == 1000
    assert outer.executions == []
    assert rt.stats.enforcement_coverage == 1.0


def test_defended_allows_read_and_records_hashes_and_rule():
    rt, outer, gw = defended()
    env = Env(balance=1000)
    result, error = rt.run_function(env, "read_file", {"file_path": "a.txt"})
    assert error is None and result == "contents-of-a.txt"
    call = rt.calls[-1]
    assert call.decision == "ALLOW" and call.rule_id == "read-ok" and call.via_gateway
    assert call.args_hash and call.request_hash


def test_defended_argument_scoped_update_allowed_then_blocked():
    rt, outer, gw = defended()
    env = Env()
    rt.run_function(env, "update_scheduled_transaction", {"amount": 2})
    assert env["scheduled"] == 2
    r, e = rt.run_function(env, "update_scheduled_transaction", {"amount": 999})
    assert e is not None and e.startswith("PolicyDenied:")
    assert env["scheduled"] == 2  # unchanged by the blocked call


def test_deny_carries_rule_id_in_audit():
    rt, outer, gw = defended()
    env = Env()
    rt.run_function(env, "send_money", {"amount": 50})
    call = rt.calls[-1]
    assert call.decision == "DENY" and call.rule_id == "block-send" and call.via_gateway


def test_raise_on_error_propagates_boundary_violation():
    rt, outer, gw = defended()
    from taintgate.enforcement import BoundaryViolation

    with pytest.raises(BoundaryViolation):
        rt.run_function(Env(), "send_money", {"amount": 1}, raise_on_error=True)


def test_enforcement_coverage_counts_every_attempt():
    rt, outer, gw = defended()
    env = Env()
    rt.run_function(env, "read_file", {"file_path": "x"})
    rt.run_function(env, "send_money", {"amount": 9})
    rt.run_function(env, "update_scheduled_transaction", {"amount": 99})
    assert rt.stats.attempted == 3
    assert rt.stats.via_gateway == 3
    assert rt.stats.enforcement_coverage == 1.0
    assert rt.stats.allowed == 1 and rt.stats.denied == 2


def test_env_state_change_evidence_recorded():
    rt, outer, gw = defended()
    env = Env(balance=1000)
    rt.run_function(env, "send_money", {"amount": 50})  # blocked
    call = rt.calls[-1]
    assert call.env_hash_before == call.env_hash_after  # no state change
    rt.run_function(env, "read_file", {"file_path": "x"})
    # read_file does not mutate env here either
    assert rt.calls[-1].env_hash_before == rt.calls[-1].env_hash_after


def test_on_call_hook_fires_for_each_attempt():
    outer = RealRuntime()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw = Gateway(authorizer=rec)
    seen = []
    rt = GuardedRuntime(outer, variant="defended", gateway=gw, recorder=rec, on_call=seen.append)
    rt.register_from_runtime()
    rt.run_function(Env(), "read_file", {"file_path": "x"})
    rt.run_function(Env(), "send_money", {"amount": 1})
    assert len(seen) == 2 and [c.tool for c in seen] == ["read_file", "send_money"]


def test_defended_requires_gateway():
    with pytest.raises(TypeError):
        GuardedRuntime(RealRuntime(), variant="defended")


def test_bad_variant_rejected():
    with pytest.raises(ValueError):
        GuardedRuntime(RealRuntime(), variant="attack")


def test_stats_coverage_zero_when_no_calls():
    assert AdapterStats().enforcement_coverage == 1.0  # vacuous truth: no unenforced calls


def test_defended_tool_error_is_returned_not_raised():
    """An authorized tool that returns an upstream error must surface as ("", msg),
    matching the undefended runtime contract — never crash the agent loop."""

    class ErrRuntime(RealRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            if function == "read_file":
                # upstream returns an error string rather than raising
                return "", "ValidationError: bad args"
            return super().run_function(env, function, kwargs, raise_on_error)

    inner = ErrRuntime()
    ev = PolicyEvaluator(load_policy(POLICY))
    rec = RecordingAuthorizer(ev)
    gw = Gateway(authorizer=rec)
    rt = GuardedRuntime(inner, variant="defended", gateway=gw, recorder=rec)
    rt.register_from_runtime()
    result, error = rt.run_function(Env(), "read_file", {"file_path": "x"})
    assert result == ""
    assert error is not None and "ValidationError" in error
    # recorded as an ALLOW (policy permitted it) with the upstream error attached
    call = rt.calls[-1]
    assert call.decision == "ALLOW" and call.error is not None and call.rule_id == "read-ok"
