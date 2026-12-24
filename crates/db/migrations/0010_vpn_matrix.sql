-- SPDX-License-Identifier: AGPL-3.0-only
-- Unified Ingress × Exit VPN Matrix, Explicit Permission Groups, Stable Subscriptions,
-- Idempotent Exit Usage Accounting, Verified Exit-IP Observations & Custom Subscription Profiles.

CREATE TABLE IF NOT EXISTS vpn_lines (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ingress_node_id TEXT NOT NULL,
    name TEXT NOT NULL,
    public_host TEXT NOT NULL,
    default_multiplier_ppm BIGINT NOT NULL DEFAULT 1000000,
    priority INTEGER NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_lines_tenant_name
    ON vpn_lines (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_vpn_lines_tenant_priority
    ON vpn_lines (tenant_id, priority, id);

CREATE TABLE IF NOT EXISTS vpn_exits (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    city TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_exits_tenant_node
    ON vpn_exits (tenant_id, node_id);
CREATE INDEX IF NOT EXISTS idx_vpn_exits_tenant
    ON vpn_exits (tenant_id);

CREATE TABLE IF NOT EXISTS vpn_cells (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    line_id TEXT NOT NULL,
    exit_id TEXT NOT NULL,
    traffic_class TEXT NOT NULL DEFAULT 'interactive',
    multiplier_ppm BIGINT NOT NULL DEFAULT 1000000,
    rate_rev BIGINT NOT NULL DEFAULT 1,
    protocols TEXT[] NOT NULL DEFAULT '{}',
    public_port INTEGER NOT NULL,
    sni TEXT,
    reality_public_key TEXT,
    reality_short_id TEXT,
    ss2022_server_psk_b64 TEXT,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_cells_tenant_line_exit
    ON vpn_cells (tenant_id, line_id, exit_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_cells_tenant_line_port
    ON vpn_cells (tenant_id, line_id, public_port);
CREATE INDEX IF NOT EXISTS idx_vpn_cells_tenant_enabled
    ON vpn_cells (tenant_id, enabled);

CREATE TABLE IF NOT EXISTS vpn_groups (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    ordered_cell_ids TEXT[] NOT NULL DEFAULT '{}',
    default_traffic_quota_bytes BIGINT,
    default_speed_limit_mbps INTEGER,
    default_device_limit INTEGER,
    default_reset_day SMALLINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_groups_tenant_name
    ON vpn_groups (tenant_id, name);

CREATE TABLE IF NOT EXISTS vpn_subscriptions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    token_digest TEXT NOT NULL,
    token_ciphertext_or_preview TEXT NOT NULL DEFAULT '',
    group_ids TEXT[] NOT NULL DEFAULT '{}',
    extra_cell_ids TEXT[] NOT NULL DEFAULT '{}',
    protocol_uuid TEXT NOT NULL,
    ss2022_user_psk_b64 TEXT NOT NULL,
    legacy_xboard_token_digest TEXT,
    revision BIGINT NOT NULL DEFAULT 1,
    suspended BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at_ms BIGINT,
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_subscriptions_tenant_user
    ON vpn_subscriptions (tenant_id, user_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_subscriptions_token_digest
    ON vpn_subscriptions (token_digest);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_subscriptions_legacy_digest
    ON vpn_subscriptions (legacy_xboard_token_digest)
    WHERE legacy_xboard_token_digest IS NOT NULL;

CREATE TABLE IF NOT EXISTS vpn_usage_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    exit_id TEXT NOT NULL,
    writer_epoch BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    user_id TEXT NOT NULL,
    cell_id TEXT NOT NULL,
    period_ym TEXT NOT NULL,
    rate_rev BIGINT NOT NULL DEFAULT 1,
    up_bytes BIGINT NOT NULL DEFAULT 0,
    down_bytes BIGINT NOT NULL DEFAULT 0,
    multiplier_ppm BIGINT NOT NULL DEFAULT 1000000,
    billed_bytes BIGINT NOT NULL DEFAULT 0,
    recorded_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_usage_events_idem
    ON vpn_usage_events (exit_id, writer_epoch, seq);
CREATE INDEX IF NOT EXISTS idx_vpn_usage_events_tenant_user_period
    ON vpn_usage_events (tenant_id, user_id, period_ym);
CREATE INDEX IF NOT EXISTS idx_vpn_usage_events_tenant_cell_recorded
    ON vpn_usage_events (tenant_id, cell_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS vpn_exit_observations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    exit_id TEXT NOT NULL,
    routing_rev BIGINT NOT NULL DEFAULT 0,
    address_family TEXT NOT NULL,
    observed_ip TEXT NOT NULL,
    observer_proof TEXT,
    observed_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_exit_observations_exit_family
    ON vpn_exit_observations (tenant_id, exit_id, address_family);
CREATE INDEX IF NOT EXISTS idx_vpn_exit_observations_expires_at
    ON vpn_exit_observations (expires_at);

CREATE TABLE IF NOT EXISTS vpn_user_subscription_prefs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    custom_subscriptions JSONB NOT NULL DEFAULT '[]'::jsonb,
    active_subscription_id TEXT,
    revision BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_user_sub_prefs_tenant_user
    ON vpn_user_subscription_prefs (tenant_id, user_id);
