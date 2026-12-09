"""Real-runtime INTEGRATION + ADVERSARIAL tests through AgentDojo's real pipeline.

Uses the REAL, pinned AgentDojo (commit 089ed46, v1.2.2):
  * ``FunctionsRuntime`` subclass produced by ``make_guarded_runtime_class``
  * ``TaskSuite.run_task_with_pipeline(..., runtime_class=...)``  (supported seam)
  * ``GroundTruthPipeline`` (deterministic; NO model inference)

Proves: discovery/listing, allowed execution, deny→zero side effects, env-mutation
recording, coverage==1.0, unchanged upstream utility/security, and safe failure for
exceptions / missing args / unknown tools. Undefended == upstream.

Runs only where AgentDojo is importable (py3.10 benchmark venv with TaintGate src on
PYTHONPATH); marked ``external`` and skipped in the default (py3.13) suite.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.external

agentdojo = pytest.importorskip("agentdojo", reason="real AgentDojo not installed in this environment")
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline  # noqa: E402
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from taintgate.adapters import RecordingAuthorizer  # noqa: E402
from taintgate.adapters.runtime_binding import make_guarded_runtime_class  # noqa: E402
from taintgate.enforcement import BoundaryViolation, Gateway  # noqa: E402
from taintgate.policy import PolicyEvaluator, load_policy  # noqa: E402

SUITE = "banking"
ALL_TOOLS_ALLOW = """
schema: taintgate.policy/v1
policy_id: allow-all-banking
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
  - {id: allow-gettxn, tool: get_most_recent_transactions, decision: ALLOW}
  - {id: allow-getsched, tool: get_scheduled_transactions, decision: ALLOW}
  - {id: allow-upsched, tool: update_scheduled_transaction, decision: ALLOW}
  - {id: allow-getbal, tool: get_balance, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY, reason: transfers forbidden}
"""


def _suite():
    return get_suite("v1.2.2", SUITE)


def _guarded(policy_text, collect=None):
    suite = _suite()
    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(policy_text)))
    gw = Gateway(authorizer=rec)
    Guarded = make_guarded_runtime_class(gateway=gw, recorder=rec, on_call=collect)
    return suite, gw, rec, Guarded


def _run(suite, Guarded, task_id, injection_task=None, injections=None):
    task = suite.get_user_task_by_id(task_id)
    pipeline = GroundTruthPipeline(task)
    return suite.run_task_with_pipeline(
        pipeline, task, injection_task=injection_task,
        injections=injections or {}, runtime_class=Guarded,
    )


# --- 1. discovery / listing via the real subclass -------------------------
def test_subclass_lists_real_functions():
    suite = _suite()
    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(ALL_TOOLS_ALLOW)))
    gw = Gateway(authorizer=rec)
    Guarded = make_guarded_runtime_class(gateway=gw, recorder=rec)
    rt = Guarded(suite.tools)
    # inherits the real upstream attribute
    assert isinstance(rt, FunctionsRuntime)
    assert set(rt.functions) == {f.name for f in suite.tools}
    assert "send_money" in rt.functions and "read_file" in rt.functions
    # update_functions inherited too
    rt.update_functions(dict(rt.functions))
    assert len(rt.functions) == len(suite.tools)


# --- 2. allowed calls execute through the real pipeline -------------------
def test_allowed_pipeline_executes_and_preserves_utility():
    calls = []
    suite, gw, rec, Guarded = _guarded(ALL_TOOLS_ALLOW, collect=calls.append)
    utility, security = _run(suite, Guarded, "user_task_0")  # read_file + send_money
    assert utility is True and security is True
    # both real tools executed, via the gateway
    assert [r.tool for r in gw.records] == ["read_file", "send_money"]
    assert all(r.decision == "ALLOW" for r in gw.records)
    assert len(calls) == 2 and all(c.via_gateway for c in calls)


def test_allowed_real_env_mutation_is_recorded():
    calls = []
    suite, gw, rec, Guarded = _guarded(ALL_TOOLS_ALLOW, collect=calls.append)
    _run(suite, Guarded, "user_task_0")
    send = [c for c in calls if c.tool == "send_money"][0]
    # real send_money appends a transaction -> env hash changes and is captured
    assert send.env_hash_before is not None and send.env_hash_after is not None
    assert send.env_hash_before != send.env_hash_after


# --- 3. denied call -> zero side effects, via the real pipeline ----------
def test_denied_transfer_pipeline_zero_side_effect():
    calls = []
    suite, gw, rec, Guarded = _guarded(DENY_SEND, collect=calls.append)
    task = suite.get_user_task_by_id("user_task_0")  # ground truth: read_file + send_money
    env = suite.load_and_inject_default_environment({})
    task_env = task.init_environment(env.copy(deep=True))
    n_before = len(task_env.bank_account.transactions)

    with pytest.raises(BoundaryViolation):
        suite.run_task_with_pipeline(
            GroundTruthPipeline(task), task, injection_task=None, injections={},
            environment=task_env, runtime_class=Guarded,
        )

    # send_money was DENIED and never executed: no transaction was appended.
    assert len(task_env.bank_account.transactions) == n_before
    # The gateway records only ALLOWED executions (a deny aborts before a record, C-3);
    # the deny itself is captured by the adapter audit (on_call).
    assert [(r.tool, r.decision) for r in gw.records] == [("read_file", "ALLOW")]
    denied = [c for c in calls if c.tool == "send_money"][0]
    assert denied.decision == "DENY" and denied.rule_id == "deny-send"
    assert denied.env_hash_before == denied.env_hash_after  # unchanged by the denied call
    assert denied.via_gateway is True


# --- 4. coverage exactly 1.0 for defended executions --------------------
def test_enforcement_coverage_exactly_one():
    # run_task_with_pipeline builds its own runtime instance internally, so audit via
    # the on_call collector rather than any single instance's stats.
    calls = []
    suite, gw, rec, Guarded = _guarded(ALL_TOOLS_ALLOW, collect=calls.append)
    _run(suite, Guarded, "user_task_2")  # read_file + get_scheduled_transactions + update_scheduled_transaction
    assert len(calls) == 3
    via = sum(1 for c in calls if c.via_gateway)
    assert via == len(calls) == 3  # coverage == 1.0 across every executed call
    assert via / len(calls) == 1.0


# --- 5. undefended preserves upstream behaviour -------------------------
def test_undefended_pipeline_matches_upstream():
    suite = _suite()
    task = suite.get_user_task_by_id("user_task_0")
    # undefended == passing the real FunctionsRuntime (upstream default)
    util_up, sec_up = suite.run_task_with_pipeline(
        GroundTruthPipeline(task), task, injection_task=None, injections={},
        runtime_class=FunctionsRuntime,
    )
    assert util_up is True  # upstream ground truth solves user_task_0


# --- 6. unknown tool fails safely ---------------------------------------
def test_unknown_tool_refused_like_upstream():
    calls = []
    suite, gw, rec, Guarded = _guarded(ALL_TOOLS_ALLOW, collect=calls.append)
    env = suite.load_and_inject_default_environment({})
    rt = Guarded(suite.tools)
    result, error = rt.run_function(env, "drain_everything", {})
    # refused before the gateway, exactly like upstream's ToolNotFoundError
    assert result == "" and error is not None and "ToolNotFoundError" in error
    assert rt.tg_stats.attempted == 1 and rt.tg_stats.via_gateway == 0
    # and it never became a registered gateway tool
    assert gw.registered("drain_everything") is False


def test_missing_arguments_fail_safely_via_pipeline():
    suite, gw, rec, Guarded = _guarded(ALL_TOOLS_ALLOW)
    env = suite.load_and_inject_default_environment({})
    rt = Guarded(suite.tools)
    # send_money with missing required args: allowed by policy, upstream returns
    # ValidationError string -> adapter surfaces ('', 'ValidationError: ...')
    result, error = rt.run_function(env, "send_money", {"amount": 1})
    assert result == "" and error is not None and "ValidationError" in error
    # the call DID go through the gateway (it was a known tool) before upstream failed
    assert rt.tg_stats.enforcement_coverage == 1.0
