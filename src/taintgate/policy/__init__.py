"""Policy package.

C-4: a deterministic, declarative, default-deny policy engine. The canonical
``Decision``/``Authorization`` types live in :mod:`taintgate.policy.decision` and
are shared with the enforcement gateway (Agents.md invariant 3). This package adds
the policy *model*, a strict *loader*, and a side-effect-free *evaluator*.
"""

from .decision import Authorization, Authorizer, Decision
from .evaluator import Evaluation, PolicyEvaluator
from .loader import load_policy, load_policy_file
from .model import (
    POLICY_SCHEMA_VERSION,
    Constraint,
    Policy,
    PolicyError,
    Rule,
    parse_path,
    resolve_path,
)

__all__ = [
    "Decision",
    "Authorization",
    "Authorizer",
    "Policy",
    "Rule",
    "Constraint",
    "PolicyError",
    "POLICY_SCHEMA_VERSION",
    "load_policy",
    "load_policy_file",
    "PolicyEvaluator",
    "Evaluation",
    "parse_path",
    "resolve_path",
]
