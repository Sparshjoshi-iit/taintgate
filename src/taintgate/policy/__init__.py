"""Policy package. Only the decision contract exists so far (see ``decision.py``).

The C-4 policy engine (declarative YAML, scoped capabilities, approvals,
explanations, deterministic evaluator) is NOT implemented yet.
"""

from .decision import Authorization, Authorizer, Decision

__all__ = ["Decision", "Authorization", "Authorizer"]
