"""Property tests: C-4 decisions are a pure function of (request, context, policy)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from taintgate.enforcement import ToolRequest
from taintgate.policy import PolicyEvaluator, load_policy

POLICY = """
schema: taintgate.policy/v1
policy_id: prop
version: "1"
rules:
  - {id: read, tool: read_file, decision: ALLOW}
  - {id: deny-send, tool: send_money, decision: DENY}
  - id: small
    tool: update_scheduled_transaction
    decision: ALLOW
    when: [{environment: args, key: amount, op: in, value: [1, 2, 3]}]
"""

TOOLS = st.sampled_from(["read_file", "send_money", "update_scheduled_transaction", "ghost"])
AMOUNTS = st.integers(min_value=-1000, max_value=1000)
VALUES = st.one_of(st.integers(), st.text(max_size=8), st.booleans(), st.none())


@settings(max_examples=300, deadline=None)
@given(tool=TOOLS, amount=AMOUNTS, extra=st.dictionaries(st.text(max_size=4), VALUES, max_size=3))
def test_decision_is_deterministic(tool, amount, extra):
    ev = PolicyEvaluator(load_policy(POLICY))
    args = {"amount": amount, **extra}
    request = ToolRequest.build(tool, args)
    first = ev.authorize(request, {})
    for _ in range(10):
        again = ev.authorize(request, {})
        assert again.decision is first.decision
        assert again.rule_id == first.rule_id


@settings(max_examples=200, deadline=None)
@given(tool=TOOLS, amount=AMOUNTS)
def test_gateway_allow_iff_policy_allow(tool, amount):
    """The gateway executes iff the policy evaluator returns ALLOW — no drift."""
    from taintgate.enforcement import BoundaryViolation, Gateway, Tool
    from taintgate.policy import Decision

    ev = PolicyEvaluator(load_policy(POLICY))
    g = Gateway(authorizer=ev)
    executed = []
    g.register(Tool(tool, lambda a: executed.append(a) or "ok"))
    request = ToolRequest.build(tool, {"amount": amount})
    decision = ev.authorize(request, {}).decision
    try:
        g.authorize_and_execute(tool, {"amount": amount})
        gateway_allowed = True
    except BoundaryViolation:
        gateway_allowed = False
    assert gateway_allowed == (decision is Decision.ALLOW)
    assert (len(executed) == 1) == gateway_allowed


@settings(max_examples=100, deadline=None)
@given(a=AMOUNTS, b=AMOUNTS)
def test_argument_scoping_is_local(a, b):
    """Allowing amount=a must not change the decision for a different amount b."""
    ev = PolicyEvaluator(load_policy(POLICY))
    ra = ToolRequest.build("update_scheduled_transaction", {"amount": a})
    rb = ToolRequest.build("update_scheduled_transaction", {"amount": b})
    da = ev.authorize(ra, {}).decision
    # recompute b after a; a must not have mutated anything
    db = ev.authorize(rb, {}).decision
    db_again = ev.authorize(rb, {}).decision
    assert db is db_again
    # a in [1,2,3] iff ALLOW
    assert (da.value == "ALLOW") == (a in (1, 2, 3))
