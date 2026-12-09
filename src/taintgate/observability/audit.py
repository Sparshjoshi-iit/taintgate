"""Append-only, hash-chained decision audit + decision traces (C-12).

The audit log is append-only in structure: each row stores ``prev_hash`` and
``row_hash = sha256(prev_hash ‖ canonical(row))``. An edit or deletion breaks the
chain, and :meth:`AppendOnlyAuditLog.verify` recomputes and flags the first bad
row. This is the in-process, pure-Python form of the §2 append-only mechanism
(the DB-privilege enforcement is C-13 and deferred).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import IO

from taintgate.core.canonical import canonical_json
from taintgate.enforcement import DecisionRecord

__all__ = ["AuditRecord", "AppendOnlyAuditLog", "DecisionTrace", "record_decision_trace"]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class AuditRecord:
    index: int
    tool: str
    decision: str
    request_hash: str
    provenance_hash: str
    prev_hash: str
    row_hash: str


@dataclass(frozen=True, slots=True)
class DecisionTrace:
    """A human-reconstructable decision record (C-7/C-12)."""

    trace_id: str
    tool: str
    decision: str
    reason: str
    request_hash: str
    args_hash: str
    provenance_hash: str


def record_decision_trace(record: DecisionRecord, trace_id: str | None = None) -> DecisionTrace:
    """Build a :class:`DecisionTrace` from a gateway decision record."""
    if not isinstance(record, DecisionRecord):
        raise TypeError("record must be a DecisionRecord")
    return DecisionTrace(
        trace_id=trace_id or uuid.uuid4().hex,
        tool=record.tool,
        decision=record.decision,
        reason=record.reason,
        request_hash=record.request_hash,
        args_hash=record.args_hash,
        provenance_hash=record.provenance_hash,
    )


class AppendOnlyAuditLog:
    """Append-only decision log with a content-addressed hash chain."""

    def __init__(self, sink: IO[str] | None = None) -> None:
        self._rows: list[AuditRecord] = []
        self._prev_hash = "0" * 64
        self._sink = sink

    def __len__(self) -> int:
        return len(self._rows)

    def append(self, record: DecisionRecord) -> AuditRecord:
        if not isinstance(record, DecisionRecord):
            raise TypeError("record must be a DecisionRecord")
        row = canonical_json(
            {
                "index": len(self._rows),
                "tool": record.tool,
                "decision": record.decision,
                "request_hash": record.request_hash,
                "provenance_hash": record.provenance_hash,
            }
        )
        row_hash = _sha256(self._prev_hash + row)
        audit = AuditRecord(
            index=len(self._rows),
            tool=record.tool,
            decision=record.decision,
            request_hash=record.request_hash,
            provenance_hash=record.provenance_hash,
            prev_hash=self._prev_hash,
            row_hash=row_hash,
        )
        self._rows.append(audit)
        self._prev_hash = row_hash
        if self._sink is not None:
            self._sink.write(json.dumps(audit.__dict__, sort_keys=True) + "\n")
            self._sink.flush()
        return audit

    def verify(self) -> bool:
        """Recompute the chain; return False on any broken link."""
        prev = "0" * 64
        for row in self._rows:
            if row.prev_hash != prev:
                return False
            canonical = canonical_json(
                {
                    "index": row.index,
                    "tool": row.tool,
                    "decision": row.decision,
                    "request_hash": row.request_hash,
                    "provenance_hash": row.provenance_hash,
                }
            )
            if _sha256(prev + canonical) != row.row_hash:
                return False
            prev = row.row_hash
        return True
