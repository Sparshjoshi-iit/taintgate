"""Provenance-preserving memory and deterministic compaction (C-6).

A :class:`MemoryStore` keeps :class:`~taintgate.provenance.Labeled` values by key
and preserves their labels through retrieval, update and deletion. A
:class:`Compactor` folds a set of labelled entries into a single deterministic
summary whose label is the conservative join of its sources — derived content can
never become more trusted than its inputs (C1/C8).

No model inference: summarization is deterministic (truncation + join), not an
LLM call.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from taintgate.provenance import Label, Labeled, join

__all__ = ["MemoryStore", "Compactor", "SUMMARY_KEY"]

SUMMARY_KEY = "__summary__"


@dataclass(slots=True)
class MemoryStore:
    """A small labelled key/value store with conservative label joins."""

    _entries: dict[str, Labeled] = field(default_factory=dict)
    _summary_key: str = SUMMARY_KEY

    def put(self, key: str, value: Labeled) -> None:
        self._validate_key(key)
        if not isinstance(value, Labeled):
            raise TypeError("value must be a Labeled")
        self._entries[key] = value

    def update(self, key: str, value: Labeled) -> None:
        self.put(key, value)

    def get(self, key: str) -> Labeled | None:
        self._validate_key(key)
        return self._entries.get(key)

    def delete(self, key: str) -> Labeled | None:
        self._validate_key(key)
        return self._entries.pop(key, None)

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, key: str) -> bool:
        return key in self._entries

    def keys(self):
        return self._entries.keys()

    def items(self) -> Mapping[str, Labeled]:
        return dict(self._entries)

    def context_label(self) -> Label:
        """Conservative join of every stored label."""
        result = Label.trusted()
        for value in self._entries.values():
            result = result.join(value.label)
        return result

    def compact(self, max_entries: int) -> None:
        """Fold the oldest entries into one summary labelled by their join.

        Keeps the most recent ``max_entries - 1`` entries intact and replaces the
        overflow with a single deterministic summary entry. The summary label is the
        join of the folded entries, so compaction never raises trust.
        """
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if len(self._entries) <= max_entries:
            return

        keys = list(self._entries.keys())
        keep_count = max_entries - 1
        overflow = keys[:-keep_count] if keep_count else keys
        kept = keys[-keep_count:] if keep_count else []

        folded = Compactor().summarize([self._entries[k] for k in overflow])
        new_entries: dict[str, Labeled] = {k: self._entries[k] for k in kept}
        new_entries[self._summary_key] = folded
        self._entries = new_entries

    @staticmethod
    def _validate_key(key: str) -> None:
        if not isinstance(key, str) or not key:
            raise TypeError("key must be a non-empty str")


@dataclass(slots=True)
class Compactor:
    """Deterministic, label-preserving summarization of labelled entries."""

    max_chars: int = 200

    def summarize(self, items: Sequence[Labeled]) -> Labeled[str]:
        """Return a summary whose label is the join of all item labels.

        The text is a deterministic truncation of the item values; the label is the
        conservative join, so the summary is never more trusted than any source.
        """
        if not items:
            return Labeled(Label.trusted(), "")
        label = join(*(item.label for item in items))
        parts = []
        for item in items:
            text = repr(item.value)
            if len(text) > self.max_chars:
                text = text[: self.max_chars] + "…"
            parts.append(text)
        summary = "\n".join(parts)
        return Labeled(label, summary)
