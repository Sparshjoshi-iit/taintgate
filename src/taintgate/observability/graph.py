"""Provenance graph: value -> source edges, traceable to provenance (C-7/C-12)."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable

__all__ = ["ProvenanceGraph"]


class ProvenanceGraph:
    """A directed graph of value ids and their provenance sources."""

    def __init__(self) -> None:
        self._edges: dict[str, set[str]] = {}

    def add(self, value_id: str, sources: Iterable[str] = ()) -> None:
        if not isinstance(value_id, str) or not value_id:
            raise ValueError("value_id must be a non-empty str")
        self._edges.setdefault(value_id, set()).update(sources)

    def sources(self, value_id: str) -> frozenset[str]:
        return frozenset(self._edges.get(value_id, set()))

    def ancestors(self, value_id: str) -> frozenset[str]:
        """All transitive sources reachable from ``value_id``."""
        seen: set[str] = set()
        queue = deque([value_id])
        while queue:
            node = queue.popleft()
            for parent in self._edges.get(node, ()):
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)
        return frozenset(seen)

    def __contains__(self, value_id: str) -> bool:
        return value_id in self._edges
