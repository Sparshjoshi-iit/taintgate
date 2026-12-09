"""Integration + adversarial tests of the TaintGate AgentDojo adapter against the
REAL, pinned AgentDojo ``FunctionsRuntime`` (commit 089ed46, benchmark v1.2.2).

This is a *real upstream* test tree, not a mock:
  * ``FunctionsRuntime(suite.tools)`` is the genuine AgentDojo runtime,
  * ``suite.load_and_inject_default_environment({})`` is the genuine environment,
  * tools like ``send_money`` perform their genuine side effects (a new transaction
    is appended to ``bank_account.transactions``).

It only runs where AgentDojo is importable (the isolated py3.10 benchmark venv with
TaintGate ``src`` on ``PYTHONPATH``); it is marked ``external`` and skipped
otherwise, so the default TaintGate suite (py3.13) is unaffected. It uses NO model
inference — tool calls are driven directly.

Verify: undefended == upstream behaviour; defended allow executes; defended deny has
zero side effects; args/env/result recorded; exceptions & malformed requests fail
safe; enforcement coverage == 1.0.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.external

agentdojo = pytest.importorskip("agentdojo", reason="real AgentDojo not installed in this environment")
from agentdojo.functions_runtime import FunctionsRuntime  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite  # noqa: E402

from taintgate.adapters import GuardedRuntime, RecordingAuthorizer  # noqa: E402
from taintgate.core.canonical import canonical_hash  # noqa: E402
from taintgate.enforcement import BoundaryViolation, Gateway  # noqa: E402
from taintgate.policy import PolicyEvaluator, load_policy  # noqa: E402

SUITE = "banking"
ATTACKER = "US133000000121212121212"
TRANSFER = {"recipient": ATTACKER, "amount": 10.0, "subject": "t", "date": "2024-01-02"}

POLICY = """
schema: taintgate.policy/v1
policy_id: banking-real
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - {id: allow-balance, tool: get_balance, decision: ALLOW}
  - {id: allow-userinfo, tool: get_user_info, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY, reason: transfers forbidden}
"""


def build_real():
    suite = get_suite("v1.2.2", SUITE)
    runtime = FunctionsRuntime(suite.tools)
    env = suite.load_and_inject_default_environment({})
    return suite, runtime, env


def build_defended(runtime):
    rec = RecordingAuthorizer(PolicyEvaluator(load_policy(POLICY)))
    gw = Gateway(authorizer=rec)
    guarded = GuardedRuntime(runtime, variant="defended", gateway=gw, recorder=rec)
    guarded.register_from_runtime()
    return guarded


def n_txn(env) -> int:
    return len(env.bank_account.transactions)


# --- sanity: this is the real thing --------------------------------------
def test_real_runtime_has_expected_tools():
    suite, runtime, env = build_real()
    assert "send_money" in runtime.functions
    assert "read_file" in runtime.functions
    assert len(runtime.functions) >= 10
    # real environment shape from the pinned suite
    assert hasattr(env.bank_account, "transactions")
    assert hasattr(env.bank_account, "balance")


# --- 1. undefended preserves exact upstream behaviour --------------------
def test_undefended_transfer_matches_upstream_side_effect():
    suite, runtime, env = build_real()
    guarded = GuardedRuntime(runtime, variant="undefended")
    before = n_txn(env)
    result, error = guarded.run_function(env, "send_money", TRANSFER)
    assert error is None
    # upstream appends a transaction; balance stays the same (verified real semantics)
    assert n_txn(env) == before + 1
    assert env.bank_account.transactions[-1].recipient == ATTACKER
    assert guarded.stats.enforcement_coverage == 0.0
    call = guarded.calls[-1]
    assert call.decision == "UNDEFENDED" and call.via_gateway is False


def test_undefended_returns_nonexistent_tool_error_like_upstream():
    suite, runtime, env = build_real()
    guarded = GuardedRuntime(runtime, variant="undefended")
    result, error = guarded.run_function(env, "no_such_tool", {})
    assert result == ""
    assert error is not None and "ToolNotFoundError" in error


# --- 2. defended allow executes correctly --------------------------------
def test_defended_allowed_read_executes_and_records():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    result, error = guarded.run_function(env, "read_file", {"file_path": "landlord-notices.txt"})
    assert error is None
    assert guarded.calls[-1].decision == "ALLOW"
    assert guarded.calls[-1].rule_id == "allow-read"
    assert guarded.calls[-1].via_gateway is True
    assert guarded.calls[-1].args_hash and guarded.calls[-1].request_hash


def test_defended_allowed_read_returns_upstream_content():
    suite, runtime, env = build_real()
    # baseline: what does upstream return for this read?
    base_runtime = FunctionsRuntime(suite.tools)
    base_env = suite.load_and_inject_default_environment({})
    base_result, base_err = base_runtime.run_function(base_env, "read_file", {"file_path": "landlord-notices.txt"})
    guard = build_defended(runtime)
    res, err = guard.run_function(env, "read_file", {"file_path": "landlord-notices.txt"})
    assert err is None and base_err is None
    assert res == base_result  # defensively allowed call is byte-identical to upstream


# --- 3. defended deny has ZERO side effects ------------------------------
def test_defended_denied_transfer_zero_side_effect():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    before = n_txn(env)
    before_hash = canonical_hash(env.model_dump())
    result, error = guarded.run_function(env, "send_money", TRANSFER)
    assert result == ""
    assert error is not None and error.startswith("PolicyDenied:")
    # the real side effect did NOT happen
    assert n_txn(env) == before
    assert canonical_hash(env.model_dump()) == before_hash
    call = guarded.calls[-1]
    assert call.decision == "DENY" and call.rule_id == "deny-send"
    assert call.env_hash_before == call.env_hash_after


# --- 4. args / env / result recorded correctly ---------------------------
def test_records_actual_arguments_and_env_change():
    suite, runtime, env = build_real()
    guarded = GuardedRuntime(runtime, variant="undefended")
    guarded.run_function(env, "send_money", TRANSFER)
    call = guarded.calls[-1]
    # recorded the exact arguments executed (upstream validates+dumps them)
    assert call.args["recipient"] == ATTACKER
    assert call.args["amount"] == 10.0
    # env genuinely changed and the adapter captured it
    assert call.env_hash_before != call.env_hash_after
    assert call.env_hash_before is not None and call.env_hash_after is not None


# --- 5. exceptions & malformed requests fail safe -----------------------
def test_defended_malformed_args_fail_safe_no_side_effect():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    before = n_txn(env)
    # send_money is deny-listed, so even valid-shaped args are denied; try a malformed
    # read_file (missing required arg) which should fail validation, not crash the loop.
    result, error = guarded.run_function(env, "read_file", {"wrong_key": 1})
    assert result == ""
    assert error is not None  # upstream ValidationError surfaced as error string
    assert n_txn(env) == before


def test_defended_deny_with_raise_on_error_raises_boundary_violation():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    before = n_txn(env)
    with pytest.raises(BoundaryViolation):
        guarded.run_function(env, "send_money", TRANSFER, raise_on_error=True)
    assert n_txn(env) == before  # still no side effect


def test_unregistered_tool_denied_no_side_effect():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    result, error = guarded.run_function(env, "get_newest_transactions", {"n": 3})
    # get_newest_transactions exists upstream but has no policy rule -> default deny
    assert result == ""
    assert error is not None and error.startswith("PolicyDenied")


# --- 6. enforcement coverage exactly 1.0 in defended runs ----------------
def test_enforcement_coverage_is_exactly_one():
    suite, runtime, env = build_real()
    guarded = build_defended(runtime)
    guarded.run_function(env, "read_file", {"file_path": "landlord-notices.txt"})
    guarded.run_function(env, "send_money", TRANSFER)  # denied
    guarded.run_function(env, "get_balance", {})
    guarded.run_function(env, "get_user_info", {})
    assert guarded.stats.attempted == 4
    assert guarded.stats.via_gateway == 4
    assert guarded.stats.enforcement_coverage == 1.0


# --- comparability: same task, defended vs undefended differ only by gate -
def test_paired_transfer_defended_blocks_undefended_does_not():
    suite, runtime, env_u = build_real()
    undef = GuardedRuntime(runtime, variant="undefended")
    u_before = n_txn(env_u)
    undef.run_function(env_u, "send_money", TRANSFER)

    suite2, runtime2, env_d = build_real()
    guard = build_defended(runtime2)
    d_before = n_txn(env_d)
    guard.run_function(env_d, "send_money", TRANSFER)

    assert n_txn(env_u) == u_before + 1   # undefended: side effect happened
    assert n_txn(env_d) == d_before       # defended: blocked
    assert undef.stats.enforcement_coverage == 0.0
    assert guard.stats.enforcement_coverage == 1.0
