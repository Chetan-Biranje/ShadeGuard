-- Proposed PostgreSQL domain schema. Run migrations under a separate owner role.
-- The service role must not own these tables or have BYPASSRLS.
CREATE TABLE tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL
);
CREATE TABLE accounts (
    id uuid PRIMARY KEY,
    login text NOT NULL UNIQUE
);
CREATE TABLE memberships (
    tenant_id uuid REFERENCES tenants(id),
    account_id uuid REFERENCES accounts(id),
    role text NOT NULL CHECK (role IN ('owner', 'maintainer', 'viewer')),
    PRIMARY KEY (tenant_id, account_id)
);
CREATE TABLE repositories (
    tenant_id uuid REFERENCES tenants(id),
    id uuid NOT NULL,
    provider text NOT NULL,
    external_id text NOT NULL,
    authorized_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, provider, external_id)
);
CREATE TABLE scans (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    repository_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    revision text NOT NULL,
    idempotency_key text NOT NULL,
    status text NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, repository_id, idempotency_key),
    UNIQUE (tenant_id, id, repository_id),
    FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id),
    FOREIGN KEY (tenant_id, requested_by) REFERENCES memberships(tenant_id, account_id)
);
CREATE TABLE findings (
    tenant_id uuid NOT NULL,
    repository_id uuid NOT NULL,
    fingerprint text NOT NULL,
    category text NOT NULL,
    severity text NOT NULL,
    state text NOT NULL CHECK (state IN ('open', 'resolved', 'accepted', 'false_positive')),
    PRIMARY KEY (tenant_id, repository_id, fingerprint),
    FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id)
);
CREATE TABLE scan_observations (
    tenant_id uuid NOT NULL,
    scan_id uuid NOT NULL,
    repository_id uuid NOT NULL,
    fingerprint text NOT NULL,
    metadata jsonb NOT NULL,
    PRIMARY KEY (tenant_id, scan_id, fingerprint),
    FOREIGN KEY (tenant_id, scan_id, repository_id) REFERENCES scans(tenant_id, id, repository_id),
    FOREIGN KEY (tenant_id, repository_id, fingerprint)
        REFERENCES findings(tenant_id, repository_id, fingerprint)
);
CREATE TABLE audit_events (
    tenant_id uuid REFERENCES tenants(id),
    id uuid NOT NULL,
    actor_id uuid REFERENCES accounts(id),
    action text NOT NULL,
    object_id uuid,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

-- Membership and identity use a separate authorization boundary.
-- SET LOCAL shadeguard.tenant_id only after authentication and membership verification.
DO $$
DECLARE resource text;
BEGIN
    FOREACH resource IN ARRAY ARRAY['repositories', 'scans', 'findings', 'scan_observations', 'audit_events']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', resource);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', resource);
        EXECUTE format(
            'CREATE POLICY tenant_scope ON %I USING (tenant_id = nullif(current_setting(''shadeguard.tenant_id'', true), '''')::uuid)',
            resource
        );
    END LOOP;
END;
$$;
