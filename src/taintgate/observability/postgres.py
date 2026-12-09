"""PostgreSQL-backed append-only audit (C-12), real integration path.

Requires ``psycopg[binary]`` and a running Postgres with the ``audit_events`` schema
(``deploy/init-audit.sql``). Mirrors the in-process hash chain; the runtime role is
expected to have INSERT + SELECT only (no UPDATE/DELETE), enforced by DB privileges
and the trigger. Imported lazily so the rest of TaintGate needs no driver.
"""

from __future__ import annotations

from typing import Any

from taintgate.enforcement import DecisionRecord
from taintgate.observability.audit import _sha256, canonical_json

__all__ = ["PostgresAuditLog"]


class PostgresAuditLog:
    def __init__(self, dsn: str) -> None:
        if not isinstance(dsn, str) or not dsn:
            raise ValueError("dsn must be a non-empty str")
        self._dsn = dsn
        self._conn: Any = None

    def _ensure_conn(self) -> None:
        if self._conn is not None:
            return
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:
            raise RuntimeError("PostgresAuditLog requires 'psycopg[binary]'") from exc
        self._conn = psycopg.connect(self._dsn)

    def append(self, record: DecisionRecord) -> None:
        self._ensure_conn()
        index = self._next_index()
        prev = self._prev_hash(index)
        row = canonical_json(
            {
                "index": index,
                "tool": record.tool,
                "decision": record.decision,
                "request_hash": record.request_hash,
                "provenance_hash": record.provenance_hash,
            }
        )
        row_hash = _sha256(prev + row)
        with self._conn.cursor() as cur:
            cur.execute(
                "INSERT INTO audit_events"
                "(index_in_chain, tool, decision, request_hash, provenance_hash, prev_hash, row_hash)"
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (index, record.tool, record.decision, record.request_hash,
                 record.provenance_hash, prev, row_hash),
            )
        self._conn.commit()

    def verify(self) -> bool:
        self._ensure_conn()
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT prev_hash, row_hash, index_in_chain, tool, decision, "
                "request_hash, provenance_hash FROM audit_events ORDER BY index_in_chain"
            )
            rows = cur.fetchall()
        prev = "0" * 64
        for r in rows:
            prev_hash, row_hash, index, tool, decision, request_hash, provenance_hash = r
            if prev_hash != prev:
                return False
            canonical = canonical_json(
                {
                    "index": index,
                    "tool": tool,
                    "decision": decision,
                    "request_hash": request_hash,
                    "provenance_hash": provenance_hash,
                }
            )
            if _sha256(prev + canonical) != row_hash:
                return False
            prev = row_hash
        return True

    def _next_index(self) -> int:
        with self._conn.cursor() as cur:
            cur.execute("SELECT COALESCE(MAX(index_in_chain), 0) + 1 FROM audit_events")
            return cur.fetchone()[0]

    def _prev_hash(self, index: int) -> str:
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT row_hash FROM audit_events WHERE index_in_chain = %s",
                (index - 1,),
            )
            row = cur.fetchone()
            return row[0] if row else "0" * 64
