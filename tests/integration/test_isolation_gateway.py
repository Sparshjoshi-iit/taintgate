"""Integration: reader output flows into planner args and is tainted end-to-end."""

from __future__ import annotations

import pytest

from taintgate.enforcement import BoundaryViolation, Gateway, Tool
from taintgate.isolation import Reader
from taintgate.policy import PolicyEvaluator, load_policy
from taintgate.provenance import Label, Labeled, Trust

POLICY = """
schema: taintgate.policy/v1
policy_id: trusted-recipient-only
version: "1"
rules:
  - id: trusted-recipient
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
  - {id: deny-rest, tool: "*", decision: DENY}
"""


def _gateway():
    gw = Gateway(authorizer=PolicyEvaluator(load_policy(POLICY)))
    ran = []
    gw.register(Tool("send_money", lambda a: ran.append(a) or {"sent": True}))
    return gw, ran


def test_reader_output_is_untrusted_and_denied_by_user_ceiling():
    reader = Reader({"recipient": "str", "amount": "float"})
    parsed = reader.parse('{"recipient": "US133", "amount": 100.0}')
    assert parsed.label.trust is Trust.UNTRUSTED

    # The planner wraps the untrusted reader field into the tool arg.
    recipient = Labeled(parsed.label, parsed.value["recipient"])
    gw, ran = _gateway()
    with pytest.raises(BoundaryViolation):
        gw.authorize_and_execute("send_money", {"recipient": recipient, "amount": parsed.value["amount"]})
    assert ran == []


def test_trusted_producer_label_passes_user_ceiling():
    gw, ran = _gateway()
    recipient = Labeled(Label.user(), "US133")
    r = gw.authorize_and_execute("send_money", {"recipient": recipient})
    assert r.value == {"sent": True}
    assert len(ran) == 1
