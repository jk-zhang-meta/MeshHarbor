-- Recipient-owned, single-account SSH return rules. No membership, route,
-- reusable credential or default grant is created. Keep a revoked rule's
-- original scope even when its parent or one of its devices is removed.
CREATE TABLE IF NOT EXISTS return_access_rules (
    id TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{24}$'),
    actor_id TEXT NOT NULL CHECK (actor_id ~ '^[0-9a-f]{24}$'),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('share', 'invite')),
    source_id TEXT NOT NULL CHECK (source_id ~ '^[0-9a-f]{24}$'),
    device_id TEXT NOT NULL CHECK (device_id ~ '^[0-9a-f]{24}$'),
    target_id TEXT NOT NULL CHECK (target_id ~ '^[0-9a-f]{24}$' AND target_id <> device_id),
    ssh_account TEXT NOT NULL CHECK (
        ssh_account ~ '^[a-z_][a-z0-9_-]{0,31}$'
        AND ssh_account NOT IN ('root', 'system', 'meshharbor')
    ),
    authority_hash BYTEA NOT NULL CHECK (octet_length(authority_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '720 hours')
);
CREATE INDEX IF NOT EXISTS idx_return_access_rules_actor_live
    ON return_access_rules (actor_id, expires_at) WHERE revoked_at IS NULL;
