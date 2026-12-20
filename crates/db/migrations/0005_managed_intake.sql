-- A voluntary request has no permissions. Only a successful invitation
-- redemption transaction can leave a consumed record for a given invite.
CREATE TABLE IF NOT EXISTS managed_intake_requests (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{24}$'),
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[0-9a-f]{24}$'),
    operator_id TEXT NOT NULL CHECK (operator_id ~ '^[0-9a-f]{24}$'),
    revision TEXT NOT NULL CHECK (revision ~ '^[0-9a-f]{64}$'),
    device_name TEXT NOT NULL CHECK (char_length(device_name) BETWEEN 1 AND 64),
    device_os TEXT NOT NULL CHECK (device_os IN ('windows','macos','linux')),
    client_hash TEXT CHECK (client_hash ~ '^[0-9a-f]{64}$'),
    proof_digest TEXT NOT NULL CHECK (proof_digest ~ '^[0-9a-f]{64}$'),
    state TEXT NOT NULL CHECK (state IN ('waiting','approved','rejected','expired','cancelled','consumed')),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    activation_digest TEXT UNIQUE CHECK (activation_digest ~ '^[0-9a-f]{64}$'),
    activation_expires_at TIMESTAMPTZ,
    invite_id TEXT UNIQUE CHECK (invite_id ~ '^[0-9a-f]{24}$'),
    consumed_at TIMESTAMPTZ,
    CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '600 seconds'),
    CHECK ((activation_digest IS NULL) = (activation_expires_at IS NULL)),
    CHECK (activation_digest IS NULL OR (state = 'approved' AND activation_expires_at <= expires_at)),
    CHECK (state NOT IN ('approved','rejected','consumed') OR decided_at IS NOT NULL),
    CHECK ((state = 'consumed') = (invite_id IS NOT NULL)),
    CHECK ((state = 'consumed') = (consumed_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_managed_intake_expiry
    ON managed_intake_requests (expires_at) WHERE state <> 'consumed';
CREATE INDEX IF NOT EXISTS idx_managed_intake_active
    ON managed_intake_requests (expires_at, client_hash) WHERE state IN ('waiting','approved');
