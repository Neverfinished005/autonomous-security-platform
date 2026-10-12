-- 0001_init: core schema with tenant isolation (RLS) and an append-only audit log (Task 011).
-- Applied by src/autosp/db/migrate.py as the database owner. The application never connects as the
-- owner for normal work: it switches to role autosp_app, which is subject to row-level security.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'autosp_app') THEN
        CREATE ROLE autosp_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    END IF;
END
$$;

CREATE FUNCTION autosp_current_tenant() RETURNS uuid
    LANGUAGE sql STABLE
    AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE projects (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    project_id text NOT NULL,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, project_id)
);

CREATE TABLE assessments (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    assessment_id text NOT NULL,
    project_id text NOT NULL,
    scope jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, assessment_id),
    FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, project_id)
);

CREATE TABLE raw_reports (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    sha256 text NOT NULL,
    source_tool text,
    size_bytes bigint NOT NULL,
    s3_key text,  -- filled once S3 upload exists; raw bytes are never stored in Postgres
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, sha256)
);

CREATE TABLE findings (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    finding_id text NOT NULL,
    assessment_id text NOT NULL,
    source_tool text NOT NULL,
    category text NOT NULL,
    location text NOT NULL,
    severity text NOT NULL,
    confidence double precision NOT NULL,
    status text NOT NULL,
    suppression_reason text,
    cost_to_close double precision CHECK (cost_to_close IS NULL OR cost_to_close >= 0),
    data jsonb NOT NULL,  -- full Finding record (evidence refs, provenance, verification record)
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, finding_id),
    CHECK (status <> 'suppressed' OR coalesce(btrim(suppression_reason), '') <> '')
);

CREATE TABLE jobs (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text,
    state text NOT NULL,
    verification text,
    remediation_attempts integer NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, job_id)
);

CREATE TABLE job_transitions (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    from_state text NOT NULL,
    to_state text NOT NULL,
    at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE triage_decisions (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    finding_id text NOT NULL,
    rule text NOT NULL,
    reason text NOT NULL,
    proceed boolean NOT NULL,
    decided_at timestamptz NOT NULL
);

CREATE TABLE usage_events (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text NOT NULL,
    kind text NOT NULL,
    event jsonb NOT NULL,
    at timestamptz NOT NULL
);

CREATE TABLE cost_entries (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text NOT NULL,
    kind text NOT NULL,
    stage text NOT NULL,
    usd double precision,  -- NULL = unpriced (never stored as 0)
    detail text NOT NULL,
    at timestamptz NOT NULL
);

CREATE TABLE merge_approvals (
    id bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    job_id text NOT NULL,
    finding_id text NOT NULL,
    approver text NOT NULL CHECK (btrim(approver) <> ''),
    source text NOT NULL,  -- e.g. "github:pull_request_review:<id>"
    patch_sha256 text NOT NULL,
    approved_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    seq bigserial PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    at timestamptz NOT NULL,
    kind text NOT NULL,
    entry jsonb NOT NULL,
    prev_hash text NOT NULL,
    hash text NOT NULL UNIQUE
);
CREATE INDEX audit_log_tenant_seq ON audit_log (tenant_id, seq);

-- Append-only: no UPDATE or DELETE, for anyone, while the trigger is enabled.
CREATE FUNCTION autosp_append_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$ BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();
CREATE TRIGGER merge_approvals_append_only BEFORE UPDATE OR DELETE ON merge_approvals
    FOR EACH ROW EXECUTE FUNCTION autosp_append_only();

-- Row-level security on every tenant-owned table.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants
    USING (id = autosp_current_tenant()) WITH CHECK (id = autosp_current_tenant());

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['projects', 'assessments', 'raw_reports', 'findings', 'jobs',
        'job_transitions', 'triage_decisions', 'usage_events', 'cost_entries',
        'merge_approvals', 'audit_log']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I USING (tenant_id = autosp_current_tenant()) '
            'WITH CHECK (tenant_id = autosp_current_tenant())', t);
    END LOOP;
END
$$;

-- Privileges for the application role. Immutable tables get SELECT/INSERT only.
GRANT USAGE ON SCHEMA public TO autosp_app;
GRANT SELECT, INSERT, UPDATE ON tenants, projects, assessments, raw_reports, findings, jobs
    TO autosp_app;
GRANT SELECT, INSERT ON job_transitions, triage_decisions, usage_events, cost_entries,
    merge_approvals, audit_log TO autosp_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO autosp_app;
GRANT EXECUTE ON FUNCTION autosp_current_tenant() TO autosp_app;
