"""Integration: real container sandbox (C-9) — non-root, network-disabled, enforced."""

from __future__ import annotations

import shutil

import pytest

if shutil.which("docker") is None:
    pytest.skip("docker not available", allow_module_level=True)

from taintgate.codemode import RestrictedProgram, RestrictedStep
from taintgate.enforcement import Gateway, Tool
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.sandbox import DockerSandbox, SandboxedProgramRunner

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


def test_container_sandbox_is_nonroot_and_network_blocked():
    sandbox = DockerSandbox()
    result = sandbox.run(
        "import os, socket\n"
        "print('uid=', os.getuid())\n"
        "try:\n"
        "    socket.create_connection(('8.8.8.8', 53), timeout=2)\n"
        "    print('NETWORK=REACHABLE')\n"
        "except Exception as e:\n"
        "    print('NETWORK=BLOCKED', type(e).__name__)\n"
    )
    assert result.returncode == 0
    assert "uid= 65534" in result.stdout
    assert "NETWORK=BLOCKED" in result.stdout


def test_sandboxed_program_runner_enforces_via_gateway():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(a) or {"sent": True}))
    runner = SandboxedProgramRunner(gw, DockerSandbox())

    prog = RestrictedProgram(
        (RestrictedStep("send_money", {"recipient": "US133"}, {"recipient": "TRUSTED"}),)
    )
    outcomes, _ = runner.run(prog)
    assert outcomes[0]["decision"] == "ALLOW"
    assert len(ran) == 1


def test_sandboxed_program_runner_denies_tainted():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(a) or {"sent": True}))
    runner = SandboxedProgramRunner(gw, DockerSandbox())

    prog = RestrictedProgram(
        (RestrictedStep("send_money", {"recipient": "US133"}, {"recipient": "TAINTED"}),)
    )
    outcomes, _ = runner.run(prog)
    assert outcomes[0]["decision"] == "DENY"
    assert ran == []
