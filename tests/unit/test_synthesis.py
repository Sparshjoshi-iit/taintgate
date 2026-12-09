"""Unit tests: C-5 deterministic policy-ceiling validator."""

from __future__ import annotations

import pytest

from taintgate.policy import load_policy
from taintgate.synthesis import validate_ceiling

CEILING = """
schema: taintgate.policy/v1
policy_id: ceiling
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - id: send-trusted-only
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: USER}]
"""


def test_narrower_proposal_is_valid():
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-read, tool: read_file, decision: ALLOW}
  - id: send-trusted-only
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: TRUSTED}]
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert result.ok and not result.violations


def test_tool_not_in_ceiling_is_rejected():
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-admin, tool: admin_tool, decision: ALLOW}
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert not result.ok and result.violations


def test_broader_trust_ceiling_is_rejected():
    # proposed allows trust <= TAINTED on recipient; ceiling only allows <= USER.
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - id: send-loose
    tool: send_money
    decision: ALLOW
    when: [{environment: args, key: recipient, op: trust_at_most, value: TAINTED}]
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert not result.ok


def test_removed_restriction_is_rejected():
    # proposed drops the trust_at_most restriction entirely -> broader than ceiling
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: send-any, tool: send_money, decision: ALLOW}
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert not result.ok


def test_deny_rules_are_ignored():
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: deny-everything, tool: "*", decision: DENY}
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert result.ok


def test_wildcard_allow_requires_wildcard_ceiling():
    proposed = load_policy("""
schema: taintgate.policy/v1
policy_id: p
version: "1"
rules:
  - {id: allow-all, tool: "*", decision: ALLOW}
""")
    result = validate_ceiling(proposed, load_policy(CEILING))
    assert not result.ok


def test_validator_rejects_non_policy():
    with pytest.raises(TypeError):
        validate_ceiling("nope", load_policy(CEILING))
