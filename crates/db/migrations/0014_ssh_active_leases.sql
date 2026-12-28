-- Durable SSH lease tracking for restart-safe monitoring and uncapped revocation
-- delivery across offline windows and forever/TTL-extended durable PTYs (P1-2, P1-4, P1-5).
CREATE TABLE IF NOT EXISTS ssh_active_leases (
    grant_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    lease_json JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    revoke_reason TEXT,
    until_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ssh_active_leases_tenant_agent_status
    ON ssh_active_leases (tenant_id, agent_id, status);

CREATE INDEX IF NOT EXISTS idx_ssh_active_leases_status_until
    ON ssh_active_leases (status, until_at);
