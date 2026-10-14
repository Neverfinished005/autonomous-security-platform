-- 0005: record which assessment each triage decision belongs to (Task 029).
-- Adds one nullable column. The backfill (a Python post-step in migrate.py) fills it only where the
-- audit log proves the assessment, and only from NULL; no other column or row is touched.

DO $$
BEGIN
    IF NOT (SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user) THEN
        RAISE EXCEPTION '0005 must run as a role that bypasses row-level security (the database owner)';
    END IF;
END
$$;

ALTER TABLE triage_decisions ADD COLUMN assessment_id text;
ALTER TABLE triage_decisions ADD CONSTRAINT triage_decisions_assessment_fk
    FOREIGN KEY (tenant_id, assessment_id) REFERENCES assessments(tenant_id, assessment_id);
CREATE INDEX triage_decisions_assessment ON triage_decisions (tenant_id, assessment_id);
