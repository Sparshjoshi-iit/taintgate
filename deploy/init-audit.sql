-- Append-only audit table for TaintGate (C-12).
-- The runtime role has INSERT + SELECT only; no UPDATE/DELETE/TRUNCATE.
-- A trigger raises on any UPDATE/DELETE (defense-in-depth on top of privileges).
CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    index_in_chain BIGINT NOT NULL,
    tool TEXT NOT NULL,
    decision TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    provenance_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_no_update ON audit_events;
CREATE TRIGGER audit_no_update
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();
