"""Policy synthesis (C-5): deterministic ceiling validator only.

LLM-based policy proposal is intentionally out of scope; the security-critical,
deterministic half (validate proposed ⊆ static ceiling) is implemented here.
"""

from .ceiling import CeilingValidation, validate_ceiling
from .proposer import PolicyProposer

__all__ = ["CeilingValidation", "validate_ceiling", "PolicyProposer"]
