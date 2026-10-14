-- 0004: link findings to every assessment that reported them (Task 028). Additive: a new table and
-- inserted link rows; no existing row is updated or deleted. Idempotent (ON CONFLICT DO NOTHING).
-- findings.assessment_id keeps its meaning: the FIRST assessment that reported the finding.

-- The backfill reads every tenant's rows. Under FORCE ROW LEVEL SECURITY a role that does not
-- bypass RLS would see none and silently link nothing, so refuse to run as such a role.
DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION '0004 must run as a role that bypasses row-level security (the database owner)';
    END IF;
END
$$;

CREATE TABLE finding_assessments (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    finding_id text NOT NULL,
    assessment_id text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, finding_id, assessment_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings(tenant_id, finding_id),
    FOREIGN KEY (tenant_id, assessment_id) REFERENCES assessments(tenant_id, assessment_id)
);
CREATE INDEX finding_assessments_assessment ON finding_assessments (tenant_id, assessment_id);

-- Backfill (a): each finding's first assessment, exact.
INSERT INTO finding_assessments (tenant_id, finding_id, assessment_id, first_seen_at)
SELECT f.tenant_id, f.finding_id, f.assessment_id, f.created_at
FROM findings f
JOIN assessments a ON a.tenant_id = f.tenant_id AND a.assessment_id = f.assessment_id
ON CONFLICT DO NOTHING;

-- Backfill (b): post-023 jobs, whose id is exactly 'job-' || assessment_id || '-' || finding_id.
-- Legacy 'job-f-...' rows carry no assessment and get nothing beyond (a).
INSERT INTO finding_assessments (tenant_id, finding_id, assessment_id, first_seen_at)
SELECT j.tenant_id, j.finding_id, a.assessment_id, a.created_at
FROM jobs j
JOIN assessments a ON a.tenant_id = j.tenant_id
    AND j.job_id = 'job-' || a.assessment_id || '-' || j.finding_id
JOIN findings f ON f.tenant_id = j.tenant_id AND f.finding_id = j.finding_id
ON CONFLICT DO NOTHING;

CREATE TRIGGER finding_assessments_append_only BEFORE UPDATE OR DELETE ON finding_assessments
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();

ALTER TABLE finding_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_assessments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON finding_assessments
    USING (tenant_id = autosp_current_tenant()) WITH CHECK (tenant_id = autosp_current_tenant());

GRANT SELECT, INSERT ON finding_assessments TO autosp_app;
