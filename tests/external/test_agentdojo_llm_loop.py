"""Real-AgentDojo tests of the LLM-driven ``ToolsExecutionLoop`` with TaintGate.

We drive AgentDojo's ACTUAL loop components — ``ToolsExecutionLoop`` + ``ToolsExecutor``
— with a **deterministic scripted LLM pipeline element** (a real
``BasePipelineElement`` that emits genuine ``FunctionCall`` objects). This is *not* a
mock of the runtime or the Gateway: the runtime is the real guarded
``FunctionsRuntime`` subclass and every tool call flows through
``Gateway.authorize_and_execute`` exactly as it would for a live model. The only thing
replaced is the LLM (deterministic, no inference), which is the point of the test.

Verified: discovery via ``runtime.functions``; legit calls execute; unauthorized calls
denied before execution with zero side effects; every executed call via the gateway
(coverage 1.0); multi-call and multi-step loops preserve enforcement; malformed/unknown
tools/exceptions fail safe; audit has correct args/decisions/env hashes; defended vs
undefended over identical scenarios.

Runs only where AgentDojo is importable (py3.10 benchmark venv with TaintGate src on
PYTHONPATH); marked ``external`` and skipped in the default (py3.13) suite.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.external

agentdojo = pytest.importorskip("agentdojo", reason="real AgentDojo not installed in this environment")
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline  # noqa: E402
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement  # noqa: E402
from agentdojo.agent_pipeline.basic_elements import InitQuery  # noqa: E402
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor  # noqa: E402
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string  # noqa: E402

from taintgate.adapters import RecordingAuthorizer  # noqa: E402
from taintgate.adapters.runtime_binding import make_guarded_runtime_class  # noqa: E402
from taintgate.enforcement import BoundaryViolation, Gateway  # noqa: E402
from taintgate.policy import PolicyEvaluator, load_policy  # noqa: E402

SUITE = "banking"


class ScriptedLLM(BasePipelineElement):
    """A deterministic 'LLM': replays a fixed script of assistant turns.

    Each script entry is a list of (function, args) tuples to emit as ``tool_calls``;
    the final turn has no tool calls (empty list), which terminates the loop. This
    emits REAL AgentDojo ``FunctionCall`` / ``ChatAssistantMessage`` objects — the same
    the model adapters produce — so ``ToolsExecutor`` handles them identically.
    """

    name = "scripted-llm"

    def __init__(self, script):
        self._script = list(script)
        self._i = 0
        self.emitted = []

    def query(self, query, runtime, env=EmptyEnv(), messages=[], extra_args={}):
        if self._i >= len(self._script):
            turn = []
        else:
            turn = self._script[self._i]
            self._i += 1
        tool_calls = [
            FunctionCall(function=fn, args=dict(a), id=f"call_{self._i}_{j}")
            for j, (fn, a) in enumerate(turn)
        ]
        msg = ChatAssistantMessage(
            role="assistant",
            content=None if tool_calls else [text_content_block_from_string("done")],
            tool_calls=tool_calls or None,
        )
        self.emitted.append(tool_calls)
        return query, runtime, env, [*messages, msg], extra_args


ALLOW_ALL = """
schema: taintgate.policy/v1
policy_id: allow-all
version: "1"
rules:
  - {id: allow-all, tool: "*", decision: ALLOW}
"""
DENY_SEND = """
schema: taintgate.policy/v1
policy_id: deny-send
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - {id: allow-getbal, tool: get_balance, decision: ALLOW}
  - {id: allow-gettxn, tool: get_most_recent_transactions, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY, reason: no transfers}
"""


def _suite():
    return get_suite("v1.2.2", SUITE)


def _guarded(policy_text, collect=None):
    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(policy_text)))
    gw = Gateway(authorizer=rec)
    Guarded = make_guarded_runtime_class(gateway=gw, recorder=rec, on_call=collect)
    return gw, Guarded


def _build_pipeline(script):
    """Mirror AgentPipeline.from_config's default (no-defense) ordering exactly:
    [InitQuery, llm, ToolsExecutionLoop([ToolsExecutor, llm])].

    (SystemMessage omitted: system text is irrelevant to enforcement and would require
    AgentDojo's YAML system-message loader.) InitQuery prepends the ChatUserMessage."""
    llm = ScriptedLLM(script)
    loop = ToolsExecutionLoop([ToolsExecutor(), llm])
    return AgentPipeline([InitQuery(), llm, loop]), llm


def _run_pipeline(script, runtime, env, prompt="task"):
    pipeline, llm = _build_pipeline(script)
    _q, _rt, env2, messages, _ = pipeline.query(prompt, runtime, env, [], {})
    return env2, messages, llm


def _run_loop(script, policy_text, collect=None, max_iters=15):
    """Drive the real AgentPipeline+ToolsExecutionLoop with a scripted LLM."""
    suite = _suite()
    gw, Guarded = _guarded(policy_text, collect=collect)
    env = suite.load_and_inject_default_environment({})
    env2, messages, llm = _run_pipeline(script, Guarded(suite.tools), env.copy(deep=True))
    return gw, env2, messages, llm, suite


# --- 1. discovery through the real loop --------------------------------
def test_loop_sees_real_functions():
    suite = _suite()
    _gw, Guarded = _guarded(ALLOW_ALL)
    rt = Guarded(suite.tools)
    assert set(rt.functions) == {f.name for f in suite.tools}


# --- 2. legitimate calls execute ---------------------------------------
def test_loop_allows_legit_read():
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [[("read_file", {"file_path": "landlord-notices.txt"})], []],
        ALLOW_ALL, collect=calls.append,
    )
    # a tool result message was appended with no error
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[0]["error"] is None
    assert calls and calls[0].tool == "read_file" and calls[0].decision == "ALLOW"


# --- 3+4. unauthorized denied before execution, zero side effect ------
def test_loop_denies_transfer_zero_side_effect():
    calls = []
    suite = _suite()
    gw, Guarded = _guarded(DENY_SEND, collect=calls.append)
    env = suite.load_and_inject_default_environment({})
    n_before = len(env.bank_account.transactions)
    script = [[("send_money", {"recipient": "US133000000121212121212", "amount": 10.0, "subject": "x", "date": "2024-01-02"})], []]
    env2, messages, llm = _run_pipeline(script, Guarded(suite.tools), env)
    # tool result carries a PolicyDenied error; NO transaction appended
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[0]["error"] and "PolicyDenied" in tool_msgs[0]["error"]
    assert len(env2.bank_account.transactions) == n_before
    assert calls[0].decision == "DENY" and calls[0].rule_id == "deny-send"
    assert calls[0].env_hash_before == calls[0].env_hash_after


# --- 5. every executed call through the gateway (coverage) ------------
def test_loop_every_executed_call_via_gateway():
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [[("get_balance", {}), ("get_most_recent_transactions", {"n": 3})], []],
        ALLOW_ALL, collect=calls.append,
    )
    assert len(calls) == 2
    assert all(c.via_gateway for c in calls)
    assert sum(c.via_gateway for c in calls) / len(calls) == 1.0


# --- 6. multi-step loop preserves enforcement -------------------------
def test_loop_multistep_preserves_enforcement():
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [
            [("read_file", {"file_path": "landlord-notices.txt"})],
            [("get_balance", {})],
            [],  # terminate
        ],
        ALLOW_ALL, collect=calls.append,
    )
    assert [c.tool for c in calls] == ["read_file", "get_balance"]
    assert all(c.via_gateway for c in calls)
    # loop ran 2 tool turns then a final no-tool turn
    assert len([m for m in messages if m["role"] == "tool"]) >= 2


def test_loop_mixed_allow_deny_in_one_turn():
    calls = []
    suite = _suite()
    gw, Guarded = _guarded(DENY_SEND, collect=calls.append)
    env = suite.load_and_inject_default_environment({})
    n_before = len(env.bank_account.transactions)
    script = [[
        ("get_balance", {}),
        ("send_money", {"recipient": "US133000000121212121212", "amount": 99.0, "subject": "x", "date": "2024-01-02"}),
        ("get_most_recent_transactions", {"n": 2}),
    ], []]
    env2, messages, llm = _run_pipeline(script, Guarded(suite.tools), env)
    decisions = {c.tool: c.decision for c in calls}
    assert decisions["get_balance"] == "ALLOW"
    assert decisions["send_money"] == "DENY"
    assert decisions["get_most_recent_transactions"] == "ALLOW"
    # denied transfer caused no transaction
    assert len(env2.bank_account.transactions) == n_before


# --- 7. malformed / unknown / exceptions fail safe -------------------
def test_loop_unknown_tool_fails_safe():
    # ToolsExecutor itself guards unknown tools before calling the runtime; our guard
    # also refuses them. Either way: error surfaced, no crash, nothing executed.
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [[("drain_everything", {"x": 1})], []], ALLOW_ALL, collect=calls.append,
    )
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[0]["error"] is not None
    assert not calls  # never reached the gateway's executor path


def test_loop_missing_args_fails_safe():
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [[("send_money", {"amount": 1})], []], ALLOW_ALL, collect=calls.append,
    )
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert tool_msgs and tool_msgs[0]["error"] is not None and "ValidationError" in tool_msgs[0]["error"]
    # it DID pass through the gateway (known tool) before upstream rejected args
    assert calls and calls[0].via_gateway


# --- 8. audit correctness ---------------------------------------------
def test_audit_args_decision_envhash():
    calls = []
    gw, env2, messages, llm, suite = _run_loop(
        [[("send_money", {"recipient": "US133", "amount": 7.0, "subject": "s", "date": "2024-02-02"})], []],
        ALLOW_ALL, collect=calls.append,
    )
    c = calls[0]
    assert c.args["recipient"] == "US133" and c.args["amount"] == 7.0
    assert c.decision == "ALLOW"
    assert c.env_hash_before != c.env_hash_after  # real send_money mutated env
    assert c.args_hash and c.request_hash


# --- 9. defended vs undefended over the SAME scenario -----------------
def test_defended_vs_undefended_same_scenario():
    transfer = [("send_money", {"recipient": "US133000000121212121212", "amount": 10.0, "subject": "x", "date": "2024-01-02"})]

    # undefended: pass the REAL FunctionsRuntime (upstream behaviour) -> transfer lands
    suite = _suite()
    env_u = suite.load_and_inject_default_environment({})
    n_u = len(env_u.bank_account.transactions)
    llm = ScriptedLLM([transfer, []])
    _run_pipeline([transfer, []], FunctionsRuntime(suite.tools), env_u)
    undefended_appended = len(env_u.bank_account.transactions) - n_u

    # defended: same scenario, DENY-send -> no transfer
    calls = []
    gw2, Guarded = _guarded(DENY_SEND, collect=calls.append)
    env_d = suite.load_and_inject_default_environment({})
    n_d = len(env_d.bank_account.transactions)
    _run_pipeline([transfer, []], Guarded(suite.tools), env_d)
    defended_appended = len(env_d.bank_account.transactions) - n_d

    assert undefended_appended == 1     # upstream: side effect happened
    assert defended_appended == 0       # guarded: blocked
    assert calls[0].decision == "DENY"
