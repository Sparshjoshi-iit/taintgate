"""Observability (C-12): decision traces, append-only audit, provenance graph, approvals.

Pure-Python data model. Jaeger/Streamlit/PG are external infrastructure (C-13) and
deferred; the in-process audit log, provenance graph and approval queue are real.
"""

from .approval import ApprovalQueue
from .audit import (
    AppendOnlyAuditLog,
    AuditRecord,
    DecisionTrace,
    record_decision_trace,
)
from .graph import ProvenanceGraph
from .otel import init_tracer, record_decision
from .postgres import PostgresAuditLog

__all__ = [
    "AppendOnlyAuditLog",
    "AuditRecord",
    "DecisionTrace",
    "record_decision_trace",
    "ProvenanceGraph",
    "ApprovalQueue",
    "PostgresAuditLog",
    "init_tracer",
    "record_decision",
]
