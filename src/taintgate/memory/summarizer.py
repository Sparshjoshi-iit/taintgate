"""Model-based memory summarization with strict provenance preservation (C-6).

The summary label is ALWAYS the conservative join of the source labels, regardless
of the summarizer. If a model is configured, it produces the summary *text* (label
still the join); otherwise (or if the model returns nothing) the deterministic
:class:`~taintgate.memory.Compactor` is the fallback.
"""

from __future__ import annotations

from collections.abc import Sequence

from taintgate.llm import TextModel
from taintgate.memory import Compactor
from taintgate.provenance import Labeled, join

__all__ = ["ModelSummarizer"]

_PROMPT = "Summarize these values into one concise line, preserving key facts:\n"


class ModelSummarizer:
    def __init__(self, model: TextModel | None = None, fallback: Compactor | None = None) -> None:
        if model is not None and not callable(getattr(model, "generate", None)):
            raise TypeError("model must provide generate(prompt) -> str")
        self._model = model
        self._fallback = fallback or Compactor()

    def summarize(self, items: Sequence[Labeled]) -> Labeled[str]:
        if not items:
            return Labeled(join(), "")
        label = join(*(item.label for item in items))

        text = ""
        if self._model is not None:
            joined = "\n".join(repr(item.value) for item in items)
            text = (self._model.generate(_PROMPT + joined)).strip()

        if not text:
            return self._fallback.summarize(items)
        return Labeled(label, text)
