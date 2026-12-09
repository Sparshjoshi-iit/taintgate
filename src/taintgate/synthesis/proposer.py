"""LLM policy proposer (C-5) with mandatory deterministic ceiling validation.

The proposer asks a configured :class:`~taintgate.llm.TextModel` to draft a
YAML policy from the trusted request, then ALWAYS passes the draft through
:func:`validate_ceiling`. It returns a policy only when the validator proves it is
within the static ceiling. Without a model it returns ``None`` (no proposal is
fabricated); the validator remains the security authority.
"""

from __future__ import annotations

from taintgate.llm import TextModel
from taintgate.policy import Policy, PolicyError, load_policy
from taintgate.synthesis import validate_ceiling

__all__ = ["PolicyProposer"]

_PROMPT = (
    "Produce a minimal taintgate.policy/v1 YAML policy for this trusted task. "
    "Return ONLY the YAML, no commentary:\n\n"
)


class PolicyProposer:
    def __init__(self, model: TextModel | None = None) -> None:
        if model is not None and not callable(getattr(model, "generate", None)):
            raise TypeError("model must provide generate(prompt) -> str")
        self._model = model

    def propose(self, task: str, ceiling: Policy) -> Policy | None:
        """Return a ceiling-validated proposed policy, or ``None`` if not possible."""
        if not isinstance(ceiling, Policy):
            raise TypeError("ceiling must be a Policy")
        if self._model is None:
            return None
        draft_text = self._model.generate(_PROMPT + task)
        try:
            draft = load_policy(draft_text)
        except PolicyError:
            return None
        validation = validate_ceiling(draft, ceiling)
        return draft if validation.ok else None
