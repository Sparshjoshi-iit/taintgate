"""In-process tests for GuardedRuntimeMixin (py3.13, no AgentDojo needed).

The mixin is the AgentDojo-independent core of ``make_guarded_runtime_class``. We
compose it with a minimal stand-in base that mimics just the upstream attributes the
mixin relies on (``functions`` dict + an unbound ``run_function``), and exercise the
enforcement path deterministically. This complements the real-AgentDojo external tests
(which run only in the py3.10 benchmark env).
"""

from __future__ import annotations

import pytest

from taintgate.adapters import RecordingAuthorizer, ToolExecutionError
from taintgate.adapters.runtime_binding import GuardedRuntimeMixin
from taintgate.enforcement import BoundaryViolation, Gateway
from taintgate.policy import PolicyEvaluator, load_policy


class _FakeFunctionsRuntime:
    """Just enough of the upstream runtime surface for the mixin."""

    def __init__(self, functions=()):
        names = [getattr(f, "name", f) for f in functions]
        self.functions = {n: n for n in names}
        self.executed: list[tuple[str, dict]] = []

    def run_function(self, env, function, kwargs, raise_on_error=False):
        if function not in self.functions:
            msg = f"ToolNotFoundError: The requested function `{function}` is not available."
            if raise_on_error:
                raise KeyError(msg)
            return "", msg
        if function == "send_money" and "amount" not in kwargs:
            return "", "ValidationError: amount required"
        self.executed.append((function, dict(kwargs)))
        if function == "send_money":
            env["sent"] = env.get("sent", 0) + kwargs["amount"]
        return {"ok": True}, None


def make_class(policy_text, collect=None):
    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(policy_text)))
    gw = Gateway(authorizer=rec)

    class Guarded(GuardedRuntimeMixin, _FakeFunctionsRuntime):
        _tg_gateway = gw
        _tg_recorder = rec
        _tg_on_call = collect
        _tg_upstream_run = _FakeFunctionsRuntime.run_function
        _tg_active = None
        _tg_busy = False

        def __init__(self, functions=()):
            super().__init__(functions)
            self._tg_init()

    return Guarded, gw


ALLOW = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-all, tool: "*", decision: ALLOW}
"""
DENY_SEND = """
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-other, tool: read_file, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY, reason: no transfers}
"""


def test_inherits_functions_mapping():
    G, gw = make_class(ALLOW)
    rt = G(["read_file", "send_money"])
    assert set(rt.functions) == {"read_file", "send_money"}


def test_unknown_tool_refused_before_gateway():
    G, gw = make_class(ALLOW)
    rt = G(["read_file"])
    result, error = rt.run_function({}, "nonexistent", {})
    assert result == "" and "ToolNotFoundError" in error
    assert rt.tg_stats.via_gateway == 0
    assert gw.registered("nonexistent") is False


def test_allowed_executes_via_gateway():
    G, gw = make_class(ALLOW)
    rt = G(["send_money"])
    env = {}
    result, error = rt.run_function(env, "send_money", {"amount": 5})
    assert error is None and env["sent"] == 5
    assert rt.tg_stats.enforcement_coverage == 1.0
    assert rt.tg_calls[-1].decision == "ALLOW"


def test_denied_zero_side_effect():
    G, gw = make_class(DENY_SEND)
    rt = G(["read_file", "send_money"])
    env = {}
    result, error = rt.run_function(env, "send_money", {"amount": 5})
    assert result == "" and error is not None and error.startswith("PolicyDenied:")
    assert "sent" not in env  # zero side effect
    assert rt.tg_calls[-1].decision == "DENY" and rt.tg_calls[-1].rule_id == "deny-send"


def test_denied_raise_on_error_propagates():
    G, gw = make_class(DENY_SEND)
    rt = G(["send_money"])
    with pytest.raises(BoundaryViolation):
        rt.run_function({}, "send_money", {"amount": 5}, raise_on_error=True)


def test_tool_error_surfaces_as_tuple():
    G, gw = make_class(ALLOW)
    rt = G(["send_money"])
    result, error = rt.run_function({}, "send_money", {})  # missing amount
    assert result == "" and "ValidationError" in error
    assert rt.tg_calls[-1].decision == "ALLOW" and rt.tg_calls[-1].error


def test_reentrancy_refused():
    G, gw = make_class(ALLOW)
    holder = {}

    class Reentrant(_FakeFunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):
            # attempt to re-enter THIS guard mid-call
            holder["rt"].run_function(env, "read_file", {})
            return super().run_function(env, function, kwargs, raise_on_error)

    class G2(GuardedRuntimeMixin, Reentrant):
        _tg_gateway = gw
        _tg_recorder = None
        _tg_on_call = None
        _tg_upstream_run = Reentrant.run_function
        _tg_active = None
        _tg_busy = False

        def __init__(self, functions=()):
            super().__init__(functions)
            self._tg_init()

    rt2 = G2(["read_file"])
    holder["rt"] = rt2
    with pytest.raises(RuntimeError):
        rt2.run_function({}, "read_file", {})


def test_coverage_counts_only_known_tools_through_gateway():
    calls = []
    G, gw = make_class(ALLOW, collect=calls.append)
    rt = G(["read_file", "send_money"])
    rt.run_function({}, "read_file", {})
    rt.run_function({}, "send_money", {"amount": 1})
    rt.run_function({}, "ghost", {})  # refused pre-gateway
    assert rt.tg_stats.attempted == 3
    assert rt.tg_stats.via_gateway == 2  # ghost never reached the gateway
