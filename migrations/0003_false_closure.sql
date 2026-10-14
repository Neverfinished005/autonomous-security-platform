-- 0003: human false-closure audit verdicts (Task 024). Additive: one new table, no existing row changes.
-- The sampling decision itself lives in audit_log (false_closure.sampled / .not_sampled).

CREATE TABLE false_closure_audits (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text NOT NULL,
    verdict text NOT NULL CHECK (verdict IN ('confirmed', 'false_closure')),
    auditor text NOT NULL CHECK (btrim(auditor) <> ''),
    notes text NOT NULL DEFAULT '',
    evidence_ref text,
    corrects_id bigint REFERENCES false_closure_audits(id),
    recorded_at timestamptz NOT NULL DEFAULT now(),
    CHECK (verdict <> 'false_closure' OR btrim(notes) <> ''),
    CHECK (corrects_id IS NULL OR btrim(notes) <> '')
);
CREATE INDEX false_closure_audits_job ON false_closure_audits (tenant_id, job_id, id);

CREATE TRIGGER false_closure_audits_append_only BEFORE UPDATE OR DELETE ON false_closure_audits
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();

ALTER TABLE false_closure_audits ENABLE ROW LEVEL SECURITY;
ALTER TABLE false_closure_audits FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON false_closure_audits
    USING (tenant_id = autosp_current_tenant()) WITH CHECK (tenant_id = autosp_current_tenant());

GRANT SELECT, INSERT ON false_closure_audits TO autosp_app;
GRANT USAGE ON SEQUENCE false_closure_audits_id_seq TO autosp_app;
