-- 0006: root-cause groups (Task 046, Phase A3). Each member keeps its own job; this table only says
-- which jobs shared one fix attempt. Append-only: `member` when the group forms, then at most one of
-- `left` (no reproduction, took no part in the fix) or `split` (took part, was not verified by it).
-- No existing table or row is touched.

CREATE TABLE job_groups (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    group_id text NOT NULL,
    job_id text NOT NULL,
    finding_id text NOT NULL,
    role text NOT NULL CHECK (role IN ('member', 'left', 'split')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, group_id, job_id, role)
);
CREATE INDEX job_groups_job ON job_groups (tenant_id, job_id);
ALTER TABLE job_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON job_groups
    USING (tenant_id = autosp_current_tenant()) WITH CHECK (tenant_id = autosp_current_tenant());
CREATE TRIGGER job_groups_append_only BEFORE UPDATE OR DELETE ON job_groups
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();
GRANT SELECT, INSERT ON job_groups TO autosp_app;
