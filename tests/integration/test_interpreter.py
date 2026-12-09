"""CaMeL-style interpreter: per-value provenance, fail-closed, gateway enforcement."""

from __future__ import annotations

import pytest

from taintgate.codemode import Interpreter, InterpreterError, InterpreterRunner, PendingToolCall
from taintgate.enforcement import Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Trust

POLICY = """
schema: taintgate.policy/v1
policy_id: trust
version: "1"
rules:
  - id: trusted-send
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
  - {id: deny-rest, tool: "*", decision: DENY}
"""


def test_arithmetic_and_assignment_are_trusted():
    result = Interpreter().run("x = 1\ny = x + 2\nz = y * 3\nz\n")
    assert result.final is not None
    assert result.final.value == 9
    assert result.final.label.trust is Trust.TRUSTED


def test_untrusted_builtin_downgrades_trust():
    result = Interpreter().run("data = untrusted('US133')\ndata\n")
    assert result.final.value == "US133"
    assert result.final.label.trust is Trust.UNTRUSTED


def test_derived_value_inherits_conservative_label():
    result = Interpreter().run("data = untrusted('US133')\ncombined = data + '-suffix'\ncombined\n")
    assert result.final.value == "US133-suffix"
    assert result.final.label.trust is Trust.UNTRUSTED


def test_no_trust_upgrade_path_exists():
    # There is no builtin that raises trust; a tainted value stays tainted through ops.
    result = Interpreter().run("x = tainted(1)\ny = x + 0\ny\n")
    assert result.final.label.trust is Trust.TAINTED


def test_tool_call_emits_per_value_provenance():
    result = Interpreter().run('tool("send_money", {"recipient": untrusted("US133"), "amount": 1})\n')
    assert len(result.calls) == 1
    call = result.calls[0]
    assert isinstance(call, PendingToolCall)
    assert call.tool == "send_money"
    assert call.args == {"recipient": "US133", "amount": 1}
    assert call.provenance.label_at(("recipient",)) == Label(Trust.UNTRUSTED)
    assert call.provenance.label_at(("amount",)) == Label(Trust.TRUSTED)


def test_unsupported_syntax_fails_closed():
    for bad in (
        "import os\n",
        "x = lambda: 1\n",
        "while True:\n    pass\n",
        "def f():\n    return 1\n",
        "x = (1).__class__\n",
    ):
        with pytest.raises(InterpreterError):
            Interpreter().run(bad)


def test_malformed_and_undefined_fail_closed():
    with pytest.raises(InterpreterError):
        Interpreter().run("x = \n")
    with pytest.raises(InterpreterError):
        Interpreter().run("undefined_name\n")


def test_interpreter_runner_enforces_through_gateway():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(a) or {"sent": True}))

    # trusted literal -> allowed
    _, outcomes_ok = InterpreterRunner(gw).run('tool("send_money", {"recipient": "US133"})\n')
    assert outcomes_ok[0]["decision"] == "ALLOW" and len(ran) == 1

    # untrusted data -> denied, zero side effect
    _, outcomes_bad = InterpreterRunner(gw).run(
        'tool("send_money", {"recipient": untrusted("US133")})\n'
    )
    assert outcomes_bad[0]["decision"] == "DENY"
    assert len(ran) == 1
