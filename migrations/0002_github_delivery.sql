-- 0002: GitHub delivery state for the webhook service (Task 019).

-- Routing: which tenant owns a GitHub App installation. Holds ids only. Written by an operator
-- (database owner); the application role can only read it.
CREATE TABLE github_installations (
    installation_id bigint PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON github_installations TO autosp_app;

-- Persistent replay protection: a delivery id is accepted once, across restarts.
CREATE TABLE webhook_deliveries (
    delivery_id text PRIMARY KEY,
    event text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON webhook_deliveries TO autosp_app;

-- Pull requests autosp opened, so events map back to exactly one job.
CREATE TABLE pull_requests (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    repo text NOT NULL,
    number integer NOT NULL,
    job_id text NOT NULL,
    finding_id text NOT NULL,
    url text NOT NULL,
    branch text NOT NULL,
    head_sha text NOT NULL,
    patch_sha256 text NOT NULL,
    check_run_id bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, repo, number)
);
ALTER TABLE pull_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE pull_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON pull_requests
    USING (tenant_id = autosp_current_tenant()) WITH CHECK (tenant_id = autosp_current_tenant());
GRANT SELECT, INSERT ON pull_requests TO autosp_app;
