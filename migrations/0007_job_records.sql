-- 0007: per-job results (Task 049). The findings row is shared across assessments and overwritten by
-- each, so a job could lose the evidence it depends on. Each row here is a full snapshot of one
-- job's result; a job can have several, and the latest (highest id) is its current result.
-- Append-only, like audit_log and merge_approvals. No existing table or row is touched. History is
-- filled separately by `autosp backfill-records`, which needs the local report files.

CREATE TABLE job_records (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text NOT NULL,
    finding_status text,
    verification_record jsonb,
    patch_ref text,
    cost_to_close double precision CHECK (cost_to_close IS NULL OR cost_to_close >= 0),
    record_source text NOT NULL CHECK (record_source IN
        ('live', 'report-file', 'finding-row-hash', 'none-needed', 'not-recoverable')),
    note text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX job_records_latest ON job_records (tenant_id, job_id, id DESC);
ALTER TABLE job_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON job_records
    USING (tenant_id = autosp_current_tenant()) WITH CHECK (tenant_id = autosp_current_tenant());
CREATE TRIGGER job_records_append_only BEFORE UPDATE OR DELETE ON job_records
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();
GRANT SELECT, INSERT ON job_records TO autosp_app;
GRANT USAGE ON SEQUENCE job_records_id_seq TO autosp_app;
