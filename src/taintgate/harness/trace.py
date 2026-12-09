"""JSONL execution traces.

Records are written as one JSON object per line so a run can be replayed and
audited line by line. The tracer is explicit about labels: every event that
carries a value also carries its provenance label.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from typing import IO

__all__ = ["TraceEvent", "Tracer"]


class TraceEvent:
    __slots__ = ("kind", "data")

    def __init__(self, kind: str, data: dict[str, object]) -> None:
        if not isinstance(kind, str) or not kind:
            raise ValueError("event kind must be a non-empty str")
        self.kind = kind
        self.data = data

    def to_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "data": self.data}


class Tracer:
    """Collects trace events and can stream them to a JSONL sink."""

    def __init__(self, sink: IO[str] | None = None) -> None:
        self._events: list[TraceEvent] = []
        self._sink = sink

    @property
    def events(self) -> Sequence[TraceEvent]:
        return tuple(self._events)

    def emit(self, kind: str, **data: object) -> TraceEvent:
        event = TraceEvent(kind, data)
        self._events.append(event)
        if self._sink is not None:
            self._sink.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
            self._sink.flush()
        return event

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(e.to_dict(), sort_keys=True) for e in self._events)

    def write(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            for event in self._events:
                handle.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
