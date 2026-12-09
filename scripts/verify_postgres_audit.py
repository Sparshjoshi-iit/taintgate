"""Live PostgreSQL audit verification: append, hash chain, append-only enforcement."""

import sys
import time

sys.path.insert(0, "src")

from taintgate.enforcement import DecisionRecord
from taintgate.observability.postgres import PostgresAuditLog

DSN = "postgresql://taintgate:taintgate@localhost:55432/taintgate"


def wait_ready(log, tries=15):
    for _ in range(tries):
        try:
            log._ensure_conn()
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError("Postgres did not become ready")


def main():
    log = PostgresAuditLog(DSN)
    wait_ready(log)

    rec = DecisionRecord(
        tool="send_money",
        args_hash="a" * 64,
        request_hash="b" * 64,
        decision="ALLOW",
        reason="test",
        provenance_hash="c" * 64,
    )
    log.append(rec)
    print("append ok, rows:", log._next_index() - 1)

    assert log.verify() is True, "hash chain verify failed"
    print("hash chain verify: OK")

    # Append-only: UPDATE and DELETE must be rejected by the trigger.
    try:
        with log._conn.cursor() as cur:
            cur.execute("UPDATE audit_events SET tool = 'tampered'")
        log._conn.commit()
        print("UPDATE: ALLOWED (BAD)")
    except Exception as exc:
        print("UPDATE: REJECTED ->", type(exc).__name__)

    try:
        with log._conn.cursor() as cur:
            cur.execute("DELETE FROM audit_events")
        log._conn.commit()
        print("DELETE: ALLOWED (BAD)")
    except Exception as exc:
        print("DELETE: REJECTED ->", type(exc).__name__)


if __name__ == "__main__":
    main()
