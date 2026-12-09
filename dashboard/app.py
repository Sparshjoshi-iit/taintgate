"""Streamlit dashboard for TaintGate (C-12). Minimal but live.

Run:  streamlit run dashboard/app.py
Reads decision records from a JSONL path (default: latest M5 results) or Postgres
if TAINTGATE_AUDIT_DSN is set.
"""

import os
import json

import streamlit as st

st.set_page_config(page_title="TaintGate", layout="wide")
st.title("TaintGate — decision / provenance dashboard")

dsn = os.environ.get("TAINTGATE_AUDIT_DSN")
rows = []

if dsn:
    try:
        from taintgate.observability.postgres import PostgresAuditLog

        log = PostgresAuditLog(dsn)
        log._ensure_conn()
        with log._conn.cursor() as cur:
            cur.execute(
                "SELECT tool, decision, request_hash, provenance_hash "
                "FROM audit_events ORDER BY index_in_chain DESC LIMIT 200"
            )
            rows = [{"tool": r[0], "decision": r[1], "request_hash": r[2][:12], "provenance_hash": r[3][:12]} for r in cur.fetchall()]
        st.caption("Source: PostgreSQL audit_events")
    except Exception as exc:
        st.error(f"Postgres unavailable: {exc}")
else:
    # fallback: show the most recent raw model-eval JSONL if present
    import glob

    for path in sorted(glob.glob("artifacts/M5/*.jsonl"), key=os.path.getmtime, reverse=True)[:1]:
        for line in open(path, encoding="utf-8"):
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
        st.caption(f"Source: {path}")

if rows:
    st.dataframe(rows)
else:
    st.info("No decision records found.")
