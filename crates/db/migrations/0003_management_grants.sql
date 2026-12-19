-- New authorizations are isolated from overlay policies and legacy tenant settings.
-- No rows are implicitly enrolled. Replaying the migration never changes a policy.
CREATE TABLE IF NOT EXISTS management_grants (
    tenant_id TEXT PRIMARY KEY,
    revision BIGINT NOT NULL CHECK (revision > 0),
    policy JSONB NOT NULL CHECK (jsonb_typeof(policy) = 'object'),
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS management_grants_history (
    tenant_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    policy JSONB NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, revision)
);
-- A code is exchanged atomically for an unrelated browser credential. Neither
-- plaintext value is stored. An old policy never revives a pairing.
CREATE TABLE IF NOT EXISTS management_pairings (
    digest TEXT PRIMARY KEY,
    pending BOOLEAN NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    user_rev BIGINT,
    member_id TEXT NOT NULL,
    member_rev BIGINT,
    agent_id TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    token_gen BIGINT NOT NULL,
    exposure_epoch BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS management_pairings_expiry ON management_pairings (expires_at);
-- Cross-pod service claims may arrive after either pairing or grant revocation.
CREATE TABLE IF NOT EXISTS management_claims (
    tenant_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    request_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    origin_id TEXT,
    origin_machine TEXT,
    origin_generation BIGINT,
    origin_epoch BIGINT,
    browser_digest TEXT,
    revision BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, target_id, capability, request_id),
    CHECK ((origin_id IS NULL) <> (browser_digest IS NULL)),
    CHECK (origin_id IS NULL OR (origin_machine IS NOT NULL AND origin_generation IS NOT NULL AND origin_epoch IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS management_claims_expiry ON management_claims (expires_at);
