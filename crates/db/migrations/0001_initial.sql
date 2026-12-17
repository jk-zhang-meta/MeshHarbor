-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 G ROX EOOD
-- MeshHarbor PostgreSQL 17 Initial Schema (Wave 0 — Hybrid Relational + JSONB)
--
-- Design invariants:
-- 1. All DDL statements are idempotent (IF NOT EXISTS).
-- 2. Primary keys are TEXT; no 24-hex CHECK on tables using JTI/composite string PKs.
-- 3. `security_rev` columns are `BIGINT NULL` with NO default (missing != 1).
-- 4. Hot-heartbeat tables (`agents`, `overlay_nodes`, `gpu_snapshot`) use `fillfactor = 80`
--    and avoid full-table indexes on heartbeat timestamps so PG 17 HOT updates succeed.
-- 5. `overlay_node_retired_keys` keeps full history with NO ON DELETE CASCADE.
-- 6. `uq_overlay_blocks_single_assigned` is managed at runtime by
--    `Database::ensure_multi_block_index(multi_block)` (not unconditionally created here).

-- ============================================================================
-- 1. Core Identity, Tenants, RBAC, Sharing, Sessions, Infrastructure
-- ============================================================================

CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    description TEXT,
    icon TEXT,
    owner_id TEXT NOT NULL,
    security_rev BIGINT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    features JSONB NOT NULL DEFAULT '[]'::jsonb,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    billing JSONB NOT NULL DEFAULT '{}'::jsonb,
    integrations JSONB,
    is_archived BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenants_slug ON tenants (slug);
CREATE INDEX IF NOT EXISTS idx_tenants_owner_id ON tenants (owner_id);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    security_rev BIGINT NULL,
    email TEXT NOT NULL,
    email_identity TEXT NOT NULL,
    unverified_email TEXT,
    username TEXT NOT NULL,
    display_name TEXT NOT NULL,
    avatar TEXT,
    bio TEXT,
    password_hash TEXT,
    status JSONB NOT NULL DEFAULT '{}'::jsonb,
    presence TEXT NOT NULL DEFAULT 'offline',
    locale TEXT NOT NULL DEFAULT 'en-US',
    timezone TEXT NOT NULL DEFAULT 'UTC',
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    account_approval JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_active_at TIMESTAMPTZ,
    oauth_providers JSONB NOT NULL DEFAULT '[]'::jsonb,
    notification_preferences JSONB NOT NULL DEFAULT '{}'::jsonb,
    tutorial JSONB NOT NULL DEFAULT '{}'::jsonb,
    signup_attribution JSONB,
    pending_email_change_request_id TEXT NULL,
    pending_email_change JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email ON users (email);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email_identity ON users (email_identity);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username ON users (username);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_pending_email_change_req_id
    ON users (pending_email_change_request_id)
    WHERE pending_email_change_request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_users_created_at ON users (created_at);
CREATE INDEX IF NOT EXISTS idx_users_search_tsv
    ON users USING GIN (to_tsvector('simple', coalesce(display_name, '') || ' ' || coalesce(username, '')));
CREATE INDEX IF NOT EXISTS idx_users_oauth_providers
    ON users USING GIN (oauth_providers jsonb_path_ops);

CREATE TABLE IF NOT EXISTS tenant_members (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    security_rev BIGINT NULL,
    nickname TEXT,
    role_ids TEXT[] NOT NULL DEFAULT '{}',
    joined_at TIMESTAMPTZ NOT NULL,
    is_pending BOOLEAN NOT NULL DEFAULT FALSE,
    is_muted BOOLEAN NOT NULL DEFAULT FALSE,
    notification_override TEXT,
    invited_by TEXT,
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_members_tenant_user
    ON tenant_members (tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_tenant_members_user_id ON tenant_members (user_id);

CREATE TABLE IF NOT EXISTS roles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    color INTEGER,
    position INTEGER NOT NULL DEFAULT 0,
    permissions BIGINT NOT NULL DEFAULT 0,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    is_managed BOOLEAN NOT NULL DEFAULT FALSE,
    is_mentionable BOOLEAN NOT NULL DEFAULT FALSE,
    is_hoisted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_tenant_name ON roles (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_roles_tenant_position ON roles (tenant_id, position);

CREATE TABLE IF NOT EXISTS role_reconcile_audit (
    id TEXT PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL,
    version TEXT NOT NULL,
    role TEXT NOT NULL,
    rows BIGINT NOT NULL,
    stored BIGINT NOT NULL,
    granted BIGINT NOT NULL,
    gained BIGINT NOT NULL,
    gained_names TEXT[] NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_role_reconcile_audit_at ON role_reconcile_audit (at DESC);

CREATE TABLE IF NOT EXISTS invites (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT,
    code TEXT NOT NULL,
    inviter_id TEXT NOT NULL,
    target_email TEXT,
    target_user_id TEXT,
    max_uses INTEGER,
    use_count INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    assign_role_ids TEXT[] NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_invites_code ON invites (code);
CREATE INDEX IF NOT EXISTS idx_invites_tenant_status ON invites (tenant_id, status);

CREATE TABLE IF NOT EXISTS device_share_grants (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    recipient_user_id TEXT NOT NULL,
    permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
    tcp_ports INTEGER[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revision INTEGER NOT NULL DEFAULT 0,
    ssh_account TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_share_grants_recipient_device
    ON device_share_grants (recipient_user_id, device_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_device_share_grants_owner_created
    ON device_share_grants (owner_user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_device_share_grants_recipient_created
    ON device_share_grants (recipient_user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_device_share_grants_device
    ON device_share_grants (device_id);

CREATE TABLE IF NOT EXISTS background_tasks (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    task_type TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    params JSONB NOT NULL DEFAULT '{}'::jsonb,
    logs TEXT[] NOT NULL DEFAULT '{}',
    progress SMALLINT NOT NULL DEFAULT 0,
    file_path TEXT,
    file_name TEXT,
    error TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_background_tasks_tenant_user_status
    ON background_tasks (tenant_id, user_id, status);
CREATE INDEX IF NOT EXISTS idx_background_tasks_expires_at
    ON background_tasks (expires_at);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    notification_type TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    link TEXT,
    source JSONB NOT NULL DEFAULT '{"entity_type":"","entity_id":"000000000000000000000000","actor_id":null}'::jsonb,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    read_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_user_read_created
    ON notifications (user_id, is_read, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_tenant_user
    ON notifications (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    keys JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user_id
    ON push_subscriptions (user_id);
CREATE INDEX IF NOT EXISTS idx_push_subscriptions_user_endpoint
    ON push_subscriptions (user_id, endpoint);

CREATE TABLE IF NOT EXISTS activation_codes (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token TEXT NOT NULL,
    valid_to TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_activation_codes_user_id ON activation_codes (user_id);
CREATE INDEX IF NOT EXISTS idx_activation_codes_token ON activation_codes (token);
CREATE INDEX IF NOT EXISTS idx_activation_codes_valid_to ON activation_codes (valid_to);

-- String PK = token JTI (not 24-hex ObjectId)
CREATE TABLE IF NOT EXISTS used_tokens (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    used_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_used_tokens_used_at ON used_tokens (used_at);

CREATE TABLE IF NOT EXISTS native_user_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    security_revision BIGINT NOT NULL,
    approval_revision INTEGER NOT NULL,
    trusted_frontend_origin_prefix TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_native_user_sessions_user_revoked
    ON native_user_sessions (user_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_native_user_sessions_expires_at
    ON native_user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS native_handoff_tickets (
    id TEXT PRIMARY KEY,
    ticket_hash TEXT NOT NULL,
    native_sid TEXT NOT NULL,
    user_id TEXT NOT NULL,
    form_origin TEXT NOT NULL,
    purpose TEXT NOT NULL,
    tenant_id TEXT,
    agent_id TEXT,
    share_id TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_handoff_tickets_hash
    ON native_handoff_tickets (ticket_hash);
CREATE INDEX IF NOT EXISTS idx_native_handoff_tickets_native_sid
    ON native_handoff_tickets (native_sid);
CREATE INDEX IF NOT EXISTS idx_native_handoff_tickets_expires_at
    ON native_handoff_tickets (expires_at);

-- String PK = "{kind}:{tenant_id}:{device_id}"
CREATE TABLE IF NOT EXISTS business_device_roles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_kind TEXT NOT NULL,
    identity JSONB NOT NULL,
    role TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL,
    revision BIGINT NOT NULL,
    reason TEXT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_business_device_roles_tenant_device
    ON business_device_roles (tenant_id, device_id);

-- String PK = "{kind}:{tenant_id}:{device_id}:{connection_id}"
CREATE TABLE IF NOT EXISTS business_connection_observations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    device_kind TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    identity JSONB NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ,
    transport_peer_ip TEXT,
    client_ip TEXT,
    origin_source TEXT NOT NULL,
    country_code TEXT,
    zone TEXT,
    dataset JSONB,
    role_at_capture TEXT NOT NULL,
    role_revision_at_capture BIGINT
);
CREATE INDEX IF NOT EXISTS idx_business_conn_obs_expires_at
    ON business_connection_observations (expires_at);
CREATE INDEX IF NOT EXISTS idx_business_conn_obs_tenant_device
    ON business_connection_observations (tenant_id, device_id, closed_at);

-- String PK = lease name (e.g. "startup_maintenance")
CREATE TABLE IF NOT EXISTS locks (
    id TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    owner TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_locks_expires_at ON locks (expires_at);

-- ============================================================================
-- 2. Fleet Module Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    personal_access_owner_id TEXT,
    enrolled_by TEXT,
    machine_id TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT,
    name_admin_set BOOLEAN NOT NULL DEFAULT FALSE,
    name_sync_revision BIGINT NOT NULL DEFAULT 0,
    name_sync_event_seq BIGINT NOT NULL DEFAULT 0,
    name_sync JSONB,
    tags TEXT[] NOT NULL DEFAULT '{}',
    ephemeral BOOLEAN NOT NULL DEFAULT FALSE,
    ephemeral_ttl_secs BIGINT,
    enroll_key_id TEXT,
    enrolled_with_jti TEXT,
    os TEXT NOT NULL,
    arch TEXT,
    arch_emulated BOOLEAN NOT NULL DEFAULT FALSE,
    agent_version TEXT NOT NULL,
    companion_version TEXT,
    ssh_host_pubkey TEXT NOT NULL DEFAULT '',
    peer_auth_key TEXT NOT NULL DEFAULT '',
    agent_token_hash TEXT NOT NULL,
    token_gen BIGINT NOT NULL DEFAULT 0,
    token_exp TIMESTAMPTZ,
    access_policy_rev BIGINT,
    peer_relay_revision BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    last_presence TEXT,
    warm_relay_endpoint TEXT,
    connect_code TEXT,
    connect_code_rotated_at TIMESTAMPTZ,
    public_ip TEXT,
    physical_public_ip TEXT,
    physical_seen_at TIMESTAMPTZ,
    last_clean_zone_id TEXT,
    last_clean_zone_at TIMESTAMPTZ,
    pinned_zone_id TEXT,
    relay_home TEXT,
    gpu_server BOOLEAN NOT NULL DEFAULT FALSE,
    keep_busy JSONB,
    displays JSONB NOT NULL DEFAULT '[]'::jsonb,
    capabilities JSONB NOT NULL DEFAULT '{}'::jsonb,
    access_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    exec_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    exec_anchor JSONB,
    ssh_service JSONB,
    install JSONB,
    ssh_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    peer_relay_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    external_access_policy JSONB NOT NULL DEFAULT '{}'::jsonb,
    desired_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    config_report JSONB,
    key_rotation JSONB,
    key_rotation_report JSONB,
    overlay_identity JSONB,
    routes TEXT[] NOT NULL DEFAULT '{}',
    advertised_routes TEXT[] NOT NULL DEFAULT '{}',
    relay_rtt JSONB,
    gpu_inventory JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
) WITH (fillfactor = 80);

CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_tenant_machine
    ON agents (tenant_id, machine_id);
-- Tombstones deliberately retain their connect_code forever (not scoped to deleted_at IS NULL).
CREATE UNIQUE INDEX IF NOT EXISTS uq_agents_connect_code
    ON agents (connect_code)
    WHERE connect_code IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_agents_tenant_status ON agents (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_agents_owner_user_id ON agents (owner_user_id);
-- Keep last_seen_at out of ALL indexes on agents so heartbeat updates stay 100% HOT.
-- PostgreSQL checks HOT eligibility against every index key column regardless of partial
-- predicates; indexing (tenant_id) WHERE ephemeral = TRUE AND deleted_at IS NULL lets the
-- ephemeral reaper scan only live ephemeral rows without touching last_seen_at.
CREATE INDEX IF NOT EXISTS idx_agents_ephemeral_reap
    ON agents (tenant_id)
    WHERE ephemeral = TRUE AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agents_gpu_server_live
    ON agents (gpu_server, deleted_at)
    WHERE gpu_server = TRUE AND deleted_at IS NULL;
-- Partial indexes eliminating find_presence_scan_set sequential scans.
CREATE INDEX IF NOT EXISTS idx_agents_live_status
    ON agents (deleted_at, status)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agents_live_last_presence
    ON agents (deleted_at, last_presence)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agents_tenant_live
    ON agents (tenant_id)
    WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS consent_requests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    controller_user_id TEXT NOT NULL,
    controller_name TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    token TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_consent_requests_token ON consent_requests (token);
CREATE INDEX IF NOT EXISTS idx_consent_requests_session_id ON consent_requests (session_id);
CREATE INDEX IF NOT EXISTS idx_consent_requests_expires_at ON consent_requests (expires_at);

CREATE TABLE IF NOT EXISTS agent_crashes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    reported_at TIMESTAMPTZ NOT NULL,
    crashed_at_unix BIGINT NOT NULL,
    reason TEXT NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agent_crashes_tenant_agent_crashed
    ON agent_crashes (tenant_id, agent_id, crashed_at_unix DESC);
CREATE INDEX IF NOT EXISTS idx_agent_crashes_reported_at
    ON agent_crashes (reported_at);

CREATE TABLE IF NOT EXISTS enrollment_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    jti TEXT NOT NULL,
    label TEXT NOT NULL,
    created_by TEXT NOT NULL,
    max_uses BIGINT NOT NULL,
    uses BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    ephemeral_ttl_secs BIGINT,
    gpu_server BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_enrollment_keys_jti ON enrollment_keys (jti);
CREATE INDEX IF NOT EXISTS idx_enrollment_keys_tenant_created
    ON enrollment_keys (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS enrollment_key_uses (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    machine_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    removed_at TIMESTAMPTZ,
    removal TEXT
);
CREATE INDEX IF NOT EXISTS idx_enrollment_key_uses_tenant_key_created
    ON enrollment_key_uses (tenant_id, key_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_enrollment_key_uses_agent_id
    ON enrollment_key_uses (agent_id);
CREATE INDEX IF NOT EXISTS idx_enrollment_key_uses_created_at
    ON enrollment_key_uses (created_at);

-- String PK = token JTI
CREATE TABLE IF NOT EXISTS enroll_token_issued (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    kind TEXT NOT NULL DEFAULT 'standard',
    redeemed_at TIMESTAMPTZ,
    agent_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_enroll_token_issued_issued_tenant
    ON enroll_token_issued (issued_at, tenant_id);

CREATE TABLE IF NOT EXISTS setup_diagnostics (
    id TEXT PRIMARY KEY,
    run TEXT NOT NULL,
    step TEXT NOT NULL,
    outcome TEXT NOT NULL,
    elapsed_ms BIGINT NOT NULL,
    error_code TEXT,
    os TEXT NOT NULL,
    wizard_version TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_setup_diagnostics_run ON setup_diagnostics (run);
CREATE INDEX IF NOT EXISTS idx_setup_diagnostics_ts ON setup_diagnostics (ts);

CREATE TABLE IF NOT EXISTS external_rc_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    user_id TEXT,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_external_rc_audit_tenant_at
    ON external_rc_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_external_rc_audit_agent_at
    ON external_rc_audit (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_external_rc_audit_tenant_user_at
    ON external_rc_audit (tenant_id, user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_external_rc_audit_at ON external_rc_audit (at);

CREATE TABLE IF NOT EXISTS exec_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exec_audit_tenant_at ON exec_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_exec_audit_agent_at ON exec_audit (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_exec_audit_tenant_user_at
    ON exec_audit (tenant_id, user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_exec_audit_at ON exec_audit (at);

CREATE TABLE IF NOT EXISTS exec_pending (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    shell TEXT NOT NULL,
    command TEXT NOT NULL,
    timeout_ms BIGINT NOT NULL,
    max_output_bytes BIGINT NOT NULL,
    cwd TEXT,
    caller TEXT NOT NULL,
    run_as TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    claim_by TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    outcome JSONB
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_exec_pending_request_id ON exec_pending (request_id);
CREATE INDEX IF NOT EXISTS idx_exec_pending_expires_at ON exec_pending (expires_at);

CREATE TABLE IF NOT EXISTS config_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    requested JSONB NOT NULL,
    denied TEXT
);
CREATE INDEX IF NOT EXISTS idx_config_audit_tenant_at ON config_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_config_audit_agent_at ON config_audit (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_config_audit_tenant_user_at
    ON config_audit (tenant_id, user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_config_audit_at ON config_audit (at);

CREATE TABLE IF NOT EXISTS device_move_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_device_move_audit_tenant_created
    ON device_move_audit (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_move_audit_agent_created
    ON device_move_audit (agent_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_logs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    source TEXT NOT NULL,
    agent_id TEXT,
    user_id TEXT,
    session_id TEXT,
    host_id_hash TEXT,
    agent_version TEXT,
    line_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    lines JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_agent_logs_tenant_agent_created
    ON agent_logs (tenant_id, agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_logs_tenant_user_created
    ON agent_logs (tenant_id, user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_logs_tenant_source_created
    ON agent_logs (tenant_id, source, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_agent_logs_tenant_session
    ON agent_logs (tenant_id, session_id);
CREATE INDEX IF NOT EXISTS idx_agent_logs_created_at ON agent_logs (created_at);

CREATE TABLE IF NOT EXISTS keep_busy_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_keep_busy_events_tenant_at
    ON keep_busy_events (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_keep_busy_events_tenant_agent_at
    ON keep_busy_events (tenant_id, agent_id, at DESC);

CREATE TABLE IF NOT EXISTS device_login_requests (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL DEFAULT 'enrollment',
    user_code_hash TEXT NOT NULL,
    device_code_hash TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    device_name TEXT NOT NULL,
    device_os TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    client_display TEXT NOT NULL,
    state TEXT NOT NULL,
    tenant_id TEXT,
    approved_by TEXT,
    enrollment_jti TEXT,
    moved_agent_id TEXT,
    polls INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    browser_closed_at TIMESTAMPTZ,
    browser_oauth_until TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_device_login_user_code_hash
    ON device_login_requests (user_code_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_device_login_device_code_hash
    ON device_login_requests (device_code_hash);
CREATE INDEX IF NOT EXISTS idx_device_login_enrollment_jti
    ON device_login_requests (enrollment_jti);
CREATE INDEX IF NOT EXISTS idx_device_login_client_state
    ON device_login_requests (client_hash, state);
CREATE INDEX IF NOT EXISTS idx_device_login_expires_at
    ON device_login_requests (expires_at);

CREATE TABLE IF NOT EXISTS device_invites (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    inviter_user_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    allow_role_ids TEXT[] NOT NULL DEFAULT '{}',
    features JSONB,
    features_revision INTEGER NOT NULL DEFAULT 0,
    revocation_pending BOOLEAN NOT NULL DEFAULT FALSE,
    activation_pending BOOLEAN NOT NULL DEFAULT FALSE,
    code_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    access_until TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    redeemed_at TIMESTAMPTZ,
    token_jti TEXT,
    agent_id TEXT,
    device_name TEXT,
    device_os TEXT,
    ended_at TIMESTAMPTZ,
    end_reason TEXT,
    ended_by TEXT,
    renewals JSONB NOT NULL DEFAULT '[]'::jsonb,
    converted BOOLEAN NOT NULL DEFAULT FALSE,
    attached BOOLEAN NOT NULL DEFAULT FALSE,
    device_proof_hash TEXT,
    hosts JSONB NOT NULL DEFAULT '[]'::jsonb,
    removal_pending BOOLEAN NOT NULL DEFAULT FALSE,
    gpu_server BOOLEAN NOT NULL DEFAULT FALSE,
    staged_agent_id TEXT,
    projection_sync_pending BOOLEAN NOT NULL DEFAULT FALSE,
    projection_sync_gen BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_device_invites_open_code_hash
    ON device_invites (code_hash)
    WHERE state = 'open';
CREATE INDEX IF NOT EXISTS idx_device_invites_token_jti ON device_invites (token_jti);
CREATE INDEX IF NOT EXISTS idx_device_invites_agent_state ON device_invites (agent_id, state);
CREATE INDEX IF NOT EXISTS idx_device_invites_tenant_created
    ON device_invites (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_invites_state_access_until
    ON device_invites (state, access_until);
CREATE INDEX IF NOT EXISTS idx_device_invites_hosts_gin
    ON device_invites USING GIN (hosts jsonb_path_ops);
CREATE INDEX IF NOT EXISTS idx_device_invites_removal_pending
    ON device_invites (id)
    WHERE removal_pending = TRUE;
CREATE INDEX IF NOT EXISTS idx_device_invites_revocation_pending
    ON device_invites (id)
    WHERE revocation_pending = TRUE;
CREATE INDEX IF NOT EXISTS idx_device_invites_projection_sync_pending
    ON device_invites (id)
    WHERE projection_sync_pending = TRUE;
CREATE INDEX IF NOT EXISTS idx_device_invites_activation_pending
    ON device_invites (id)
    WHERE activation_pending = TRUE;
CREATE INDEX IF NOT EXISTS idx_device_invites_device_proof_hash
    ON device_invites (device_proof_hash)
    WHERE device_proof_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS rc_resume_scope (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target_id TEXT NULL,
    note TEXT,
    by TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_rc_resume_scope_kind_target UNIQUE NULLS NOT DISTINCT (kind, target_id)
);

CREATE TABLE IF NOT EXISTS gpu_snapshot (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    report JSONB NOT NULL,
    offline_alerted_at TIMESTAMPTZ
) WITH (fillfactor = 80);
CREATE INDEX IF NOT EXISTS idx_gpu_snapshot_tenant_id ON gpu_snapshot (tenant_id);

CREATE TABLE IF NOT EXISTS gpu_alert_rules (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    free_gpus_min SMALLINT,
    free_min_mem_gb INTEGER,
    held_idle_alert BOOLEAN NOT NULL DEFAULT TRUE,
    fault_alert BOOLEAN NOT NULL DEFAULT TRUE,
    machine_alert BOOLEAN NOT NULL DEFAULT TRUE,
    lang TEXT NOT NULL DEFAULT 'en',
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_gpu_alert_rules_tenant_user
    ON gpu_alert_rules (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS gpu_alert_channels (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    secret TEXT,
    include_users BOOLEAN NOT NULL DEFAULT TRUE,
    lang TEXT NOT NULL DEFAULT 'en',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_error TEXT,
    last_sent_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gpu_alert_channels_tenant_user_created
    ON gpu_alert_channels (tenant_id, user_id, created_at DESC);

-- ============================================================================
-- 3. Remote Module Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS remote_sessions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    controller_user_id TEXT NOT NULL,
    watchers TEXT[] NOT NULL DEFAULT '{}',
    permissions JSONB NOT NULL,
    phase TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    end_reason TEXT,
    recording_url TEXT,
    stats JSONB NOT NULL DEFAULT '{}'::jsonb,
    carrier TEXT,
    attach_seq INTEGER NOT NULL DEFAULT 0,
    detached_at TIMESTAMPTZ,
    resume_by TIMESTAMPTZ,
    stats_at TIMESTAMPTZ,
    end_source TEXT,
    external BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_agent_created
    ON remote_sessions (agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_controller_created
    ON remote_sessions (controller_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_tenant_phase
    ON remote_sessions (tenant_id, phase);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_tenant_created
    ON remote_sessions (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_agent_phase_created
    ON remote_sessions (agent_id, phase, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_phase_created
    ON remote_sessions (phase, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_remote_sessions_created_at
    ON remote_sessions (created_at);

CREATE TABLE IF NOT EXISTS remote_audit (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    event JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remote_audit_session_at ON remote_audit (session_id, at ASC);
CREATE INDEX IF NOT EXISTS idx_remote_audit_tenant_at ON remote_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_remote_audit_at ON remote_audit (at);

CREATE TABLE IF NOT EXISTS recording_activity (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recording_activity_tenant_agent_at
    ON recording_activity (tenant_id, agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_recording_activity_session_at
    ON recording_activity (session_id, at ASC);
CREATE INDEX IF NOT EXISTS idx_recording_activity_at ON recording_activity (at);

CREATE TABLE IF NOT EXISTS transfer_activity (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transfer_activity_tenant_agent_at
    ON transfer_activity (tenant_id, agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_transfer_activity_session_at
    ON transfer_activity (session_id, at ASC);
CREATE INDEX IF NOT EXISTS idx_transfer_activity_at ON transfer_activity (at);

CREATE TABLE IF NOT EXISTS privacy_activity (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_privacy_activity_tenant_agent_at
    ON privacy_activity (tenant_id, agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_privacy_activity_session_at
    ON privacy_activity (session_id, at ASC);
CREATE INDEX IF NOT EXISTS idx_privacy_activity_at ON privacy_activity (at);

CREATE TABLE IF NOT EXISTS session_feedback (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    rating TEXT NOT NULL,
    reasons TEXT[] NOT NULL DEFAULT '{}',
    ts TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_session_feedback_session_user
    ON session_feedback (session_id, user_id);
CREATE INDEX IF NOT EXISTS idx_session_feedback_tenant_ts
    ON session_feedback (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_session_feedback_user_id ON session_feedback (user_id);
CREATE INDEX IF NOT EXISTS idx_session_feedback_ts ON session_feedback (ts);

CREATE TABLE IF NOT EXISTS touch_presets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    controls JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_touch_presets_tenant_name
    ON touch_presets (tenant_id, name);

-- ============================================================================
-- 4. Network Module Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS tunnel_clients (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    name TEXT NOT NULL,
    display_name TEXT,
    tags TEXT[] NOT NULL DEFAULT '{}',
    name_admin_set BOOLEAN NOT NULL DEFAULT FALSE,
    machine_id TEXT NOT NULL,
    os TEXT NOT NULL,
    client_version TEXT NOT NULL,
    status TEXT NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ,
    token_gen BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_tunnel_clients_tenant_machine
    ON tunnel_clients (tenant_id, machine_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_clients_tenant_status
    ON tunnel_clients (tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnel_clients_owner_user_id
    ON tunnel_clients (owner_user_id);

CREATE TABLE IF NOT EXISTS overlay_networks (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    cidr TEXT NOT NULL,
    next_host BIGINT NOT NULL DEFAULT 1,
    max_host BIGINT,
    free_hosts BIGINT[] NOT NULL DEFAULT '{}',
    mtu SMALLINT NOT NULL DEFAULT 1280,
    acl_mode TEXT NOT NULL DEFAULT 'off',
    peer_relay_mode TEXT NOT NULL DEFAULT 'off',
    server_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    auth_revision BIGINT NOT NULL DEFAULT 0,
    zones JSONB NOT NULL DEFAULT '[]'::jsonb,
    zone_revision BIGINT NOT NULL DEFAULT 0,
    magic_dns JSONB NOT NULL DEFAULT '{}'::jsonb,
    meta JSONB NOT NULL DEFAULT '{}'::jsonb,
    vpn_auth_secret TEXT,
    vpn_revision BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_networks_tenant_id
    ON overlay_networks (tenant_id);

CREATE TABLE IF NOT EXISTS overlay_blocks (
    id TEXT PRIMARY KEY,
    slot INTEGER NOT NULL,
    slots INTEGER NOT NULL,
    end_slot INTEGER NOT NULL,
    cidr TEXT NOT NULL,
    seq INTEGER NOT NULL DEFAULT 0,
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'assigned',
    released_reason TEXT,
    released_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_blocks_slot ON overlay_blocks (slot);
CREATE INDEX IF NOT EXISTS idx_overlay_blocks_end_slot ON overlay_blocks (end_slot DESC);
CREATE INDEX IF NOT EXISTS idx_overlay_blocks_tenant_id ON overlay_blocks (tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_blocks_network_seq_assigned
    ON overlay_blocks (network_id, seq)
    WHERE state = 'assigned';
CREATE INDEX IF NOT EXISTS idx_overlay_blocks_network_seq
    ON overlay_blocks (network_id, seq);

CREATE TABLE IF NOT EXISTS overlay_nodes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    node_ref_kind TEXT NOT NULL,
    node_ref_id TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    overlay_ip TEXT NOT NULL,
    wg_public_key TEXT NOT NULL,
    key_epoch BIGINT NOT NULL DEFAULT 0,
    key_issued_at TIMESTAMPTZ,
    key_ttl_secs BIGINT,
    key_expires_at TIMESTAMPTZ,
    key_revoked_at TIMESTAMPTZ,
    reauth_required BOOLEAN NOT NULL DEFAULT FALSE,
    applied_auth_revision BIGINT NOT NULL DEFAULT 0,
    applied_netmap_epoch BIGINT NOT NULL DEFAULT 0,
    applied_auth_at TIMESTAMPTZ,
    connection_seq BIGINT NOT NULL DEFAULT 0,
    name_sync_revision BIGINT,
    access_projection_revision BIGINT,
    access_connection_id TEXT,
    access_connection_origin TEXT,
    access_process_instance TEXT,
    access_sent_auth_revision BIGINT,
    access_sent_epoch BIGINT,
    access_applied_connection_id TEXT,
    access_applied_origin TEXT,
    access_applied_auth_revision BIGINT,
    access_applied_epoch BIGINT,
    netmap_delivered_connection_id TEXT,
    netmap_delivered_origin TEXT,
    endpoints TEXT[] NOT NULL DEFAULT '{}',
    lan_endpoints TEXT[] NOT NULL DEFAULT '{}',
    srflx_endpoints TEXT[] NOT NULL DEFAULT '{}',
    srflx_nat TEXT,
    caps JSONB,
    caps_measured_at TIMESTAMPTZ,
    udp_dialer_ok BOOLEAN,
    relay_home TEXT,
    warm_relay_endpoint TEXT,
    supports_quic BOOLEAN NOT NULL DEFAULT FALSE,
    supports_relay_single BOOLEAN NOT NULL DEFAULT FALSE,
    supports_derp BOOLEAN NOT NULL DEFAULT FALSE,
    supports_forced_derp BOOLEAN NOT NULL DEFAULT FALSE,
    supports_server_relay_strategy BOOLEAN NOT NULL DEFAULT FALSE,
    supports_derp_floor BOOLEAN NOT NULL DEFAULT FALSE,
    supports_overlay_echo BOOLEAN NOT NULL DEFAULT FALSE,
    supports_p2pctl BOOLEAN NOT NULL DEFAULT FALSE,
    supports_org_relay BOOLEAN NOT NULL DEFAULT FALSE,
    supports_invite_deadlines BOOLEAN NOT NULL DEFAULT FALSE,
    supports_relay_denied BOOLEAN NOT NULL DEFAULT FALSE,
    personal_access_owner_id TEXT,
    advertised_routes TEXT[] NOT NULL DEFAULT '{}',
    approved_routes TEXT[] NOT NULL DEFAULT '{}',
    routes_zone TEXT,
    is_exit_node BOOLEAN NOT NULL DEFAULT FALSE,
    route_offer_withheld TEXT,
    vpn_role TEXT NOT NULL DEFAULT 'none',
    vpn_region TEXT,
    vpn_region_label TEXT,
    vpn_public_host TEXT,
    vpn_flow_port INTEGER,
    vpn_endpoints JSONB NOT NULL DEFAULT '[]'::jsonb,
    vpn_node_secret_config JSONB,
    vpn_traffic_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    status TEXT NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    temporary JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
) WITH (fillfactor = 80);

CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_nodes_live_machine
    ON overlay_nodes (tenant_id, machine_id)
    WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_nodes_live_ip
    ON overlay_nodes (tenant_id, network_id, overlay_ip)
    WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_nodes_live_name
    ON overlay_nodes (tenant_id, network_id, name)
    WHERE deleted_at IS NULL AND name <> '';
CREATE INDEX IF NOT EXISTS idx_overlay_nodes_tenant_net_live
    ON overlay_nodes (tenant_id, network_id)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_overlay_nodes_tenant_noderef
    ON overlay_nodes (tenant_id, node_ref_id);
CREATE INDEX IF NOT EXISTS idx_overlay_nodes_noderef_live
    ON overlay_nodes (node_ref_id, node_ref_kind)
    WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_overlay_nodes_net_wg_key
    ON overlay_nodes (network_id, wg_public_key);
CREATE INDEX IF NOT EXISTS idx_overlay_nodes_net_key_exp_live
    ON overlay_nodes (network_id, key_expires_at)
    WHERE deleted_at IS NULL AND key_expires_at IS NOT NULL;

-- Full retired WireGuard key history (NO ON DELETE CASCADE: replay protection outlives node rows).
CREATE TABLE IF NOT EXISTS overlay_node_retired_keys (
    node_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    key_epoch BIGINT NOT NULL,
    retired_at TIMESTAMPTZ NOT NULL,
    reason TEXT,
    PRIMARY KEY (node_id, public_key, key_epoch)
);
CREATE INDEX IF NOT EXISTS idx_overlay_node_retired_keys_net_pk
    ON overlay_node_retired_keys (network_id, public_key);
CREATE INDEX IF NOT EXISTS idx_overlay_node_retired_keys_node_epoch
    ON overlay_node_retired_keys (node_id, key_epoch DESC);

CREATE TABLE IF NOT EXISTS overlay_policies (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_overlay_policies_tenant_deleted
    ON overlay_policies (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS overlay_services (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    name TEXT NOT NULL,
    vip_v4 TEXT NOT NULL,
    listen_port INTEGER NOT NULL,
    proto TEXT NOT NULL,
    backends JSONB NOT NULL DEFAULT '[]'::jsonb,
    revision BIGINT NOT NULL DEFAULT 1,
    ingress_managed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE overlay_services
    ADD COLUMN IF NOT EXISTS ingress_managed BOOLEAN NOT NULL DEFAULT FALSE;
CREATE UNIQUE INDEX IF NOT EXISTS uq_overlay_services_tenant_name
    ON overlay_services (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_overlay_services_tenant_vip
    ON overlay_services (tenant_id, vip_v4);

CREATE TABLE IF NOT EXISTS public_ingress_routes (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    service_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    slug TEXT NOT NULL,
    custom_domain TEXT,
    edge_agent_id TEXT NOT NULL,
    edge_node_id TEXT NOT NULL,
    upstream_scheme TEXT NOT NULL DEFAULT 'http',
    strip_prefix BOOLEAN NOT NULL DEFAULT TRUE,
    access_mode TEXT NOT NULL DEFAULT 'public',
    password_hash TEXT,
    ip_allowlist JSONB NOT NULL DEFAULT '[]'::jsonb,
    rate_limit_rpm INTEGER NOT NULL DEFAULT 600,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ,
    requests_total BIGINT NOT NULL DEFAULT 0,
    bytes_in BIGINT NOT NULL DEFAULT 0,
    bytes_out BIGINT NOT NULL DEFAULT 0,
    active_connections INTEGER NOT NULL DEFAULT 0,
    last_access_at TIMESTAMPTZ,
    revision BIGINT NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'fk_public_ingress_service'
          AND conrelid = 'public_ingress_routes'::regclass
    ) THEN
        ALTER TABLE public_ingress_routes
            ADD CONSTRAINT fk_public_ingress_service
            FOREIGN KEY (service_id)
            REFERENCES overlay_services(id)
            ON DELETE RESTRICT;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS uq_public_ingress_slug
    ON public_ingress_routes (slug);
CREATE UNIQUE INDEX IF NOT EXISTS uq_public_ingress_domain
    ON public_ingress_routes (custom_domain)
    WHERE custom_domain IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_public_ingress_tenant
    ON public_ingress_routes (tenant_id);
CREATE INDEX IF NOT EXISTS idx_public_ingress_edge
    ON public_ingress_routes (edge_agent_id);
CREATE INDEX IF NOT EXISTS idx_public_ingress_service
    ON public_ingress_routes (service_id);

CREATE TABLE IF NOT EXISTS tunnel_policies (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_tunnel_policies_tenant_deleted
    ON tunnel_policies (tenant_id, deleted_at);
CREATE INDEX IF NOT EXISTS idx_tunnel_policies_tenant_name
    ON tunnel_policies (tenant_id, name);

CREATE TABLE IF NOT EXISTS tunnel_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    tunnel_session_id TEXT NOT NULL,
    user_id TEXT,
    dst_host TEXT,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_session_at ON tunnel_audit (tunnel_session_id, at ASC);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_tenant_dst_at
    ON tunnel_audit (tenant_id, dst_host, at DESC);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_tenant_at ON tunnel_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_user_at ON tunnel_audit (user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_tunnel_audit_at ON tunnel_audit (at);

CREATE TABLE IF NOT EXISTS key_rotation_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_key_rotation_audit_tenant_at
    ON key_rotation_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_key_rotation_audit_agent_at
    ON key_rotation_audit (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_key_rotation_audit_at ON key_rotation_audit (at);

CREATE TABLE IF NOT EXISTS peer_relay_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT,
    requester_node_id TEXT,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_peer_relay_audit_tenant_at
    ON peer_relay_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_peer_relay_audit_tenant_agent_at
    ON peer_relay_audit (tenant_id, agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_peer_relay_audit_tenant_requester_at
    ON peer_relay_audit (tenant_id, requester_node_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_peer_relay_audit_at ON peer_relay_audit (at);

CREATE TABLE IF NOT EXISTS ssh_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ssh_audit_tenant_at ON ssh_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_audit_agent_at ON ssh_audit (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_audit_tenant_user_at
    ON ssh_audit (tenant_id, user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_audit_at ON ssh_audit (at);

CREATE TABLE IF NOT EXISTS ssh_activity (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    grant_id TEXT,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ssh_activity_tenant_at ON ssh_activity (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_activity_agent_at ON ssh_activity (agent_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_activity_tenant_grant_at
    ON ssh_activity (tenant_id, grant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_activity_at ON ssh_activity (at);

CREATE TABLE IF NOT EXISTS ssh_pending (
    id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    caller TEXT NOT NULL,
    account_mode TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    session_secs BIGINT NOT NULL,
    consent_mode TEXT,
    one_command BOOLEAN NOT NULL DEFAULT FALSE,
    state TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    claim_by TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_ssh_pending_grant_id ON ssh_pending (grant_id);
CREATE INDEX IF NOT EXISTS idx_ssh_pending_expires_at ON ssh_pending (expires_at);

CREATE TABLE IF NOT EXISTS native_ssh_authorizations (
    id TEXT PRIMARY KEY,
    authorization_id TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    client_slot INTEGER NOT NULL,
    share_hash TEXT,
    share_slot INTEGER,
    share_grant_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    user_code_hash TEXT NOT NULL,
    device_code_hash TEXT NOT NULL,
    session_secs BIGINT NOT NULL,
    state TEXT NOT NULL,
    polls INTEGER NOT NULL DEFAULT 0,
    scope JSONB,
    preview_scope JSONB,
    preview_revision_hash TEXT,
    grant_hash TEXT,
    grant_expires_at TIMESTAMPTZ,
    used_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_ssh_auth_authorization_id
    ON native_ssh_authorizations (authorization_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_ssh_auth_device_code_hash
    ON native_ssh_authorizations (device_code_hash);
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_ssh_auth_client_slot
    ON native_ssh_authorizations (client_hash, client_slot);
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_ssh_auth_share_slot
    ON native_ssh_authorizations (share_hash, share_slot)
    WHERE share_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_native_ssh_auth_grant_hash
    ON native_ssh_authorizations (grant_hash)
    WHERE grant_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_native_ssh_auth_expires_at
    ON native_ssh_authorizations (expires_at);

CREATE TABLE IF NOT EXISTS native_ssh_audit (
    id TEXT PRIMARY KEY,
    authorization_id TEXT,
    share_grant_id TEXT,
    tenant_id TEXT,
    device_id TEXT,
    owner_user_id TEXT,
    recipient_user_id TEXT,
    grant_id TEXT,
    public_key_fingerprint TEXT,
    session_id TEXT,
    ssh_account TEXT,
    session_secs BIGINT,
    stage TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_auth_at
    ON native_ssh_audit (authorization_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_share_at
    ON native_ssh_audit (share_grant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_tenant_at
    ON native_ssh_audit (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_device_at
    ON native_ssh_audit (device_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_recipient_at
    ON native_ssh_audit (recipient_user_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_native_ssh_audit_at ON native_ssh_audit (at);

CREATE TABLE IF NOT EXISTS managed_forwards (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    revision BIGINT NOT NULL,
    spec JSONB NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ,
    applied JSONB
);
CREATE INDEX IF NOT EXISTS idx_managed_forwards_tenant_deleted
    ON managed_forwards (tenant_id, deleted_at);

CREATE TABLE IF NOT EXISTS managed_forward_audit (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    forward_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_managed_forward_audit_tenant_fwd_at
    ON managed_forward_audit (tenant_id, forward_id, at DESC);

CREATE TABLE IF NOT EXISTS node_net_inventory (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    retired_boots TEXT[] NOT NULL DEFAULT '{}',
    received_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    observed_at_ms BIGINT NOT NULL,
    inventory JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_node_net_inventory_tenant_received
    ON node_net_inventory (tenant_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_node_net_inventory_expires_at
    ON node_net_inventory (expires_at);

-- ============================================================================
-- 5. Unified Smart Mesh VPN Tables
-- ============================================================================

CREATE TABLE IF NOT EXISTS vpn_user_grants (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    allowed_exit_node_ids TEXT[] NOT NULL DEFAULT '{}',
    allowed_entry_node_ids TEXT[] NOT NULL DEFAULT '{}',
    allow_direct_exit BOOLEAN NOT NULL DEFAULT FALSE,
    credential_rev BIGINT NOT NULL DEFAULT 0,
    speed_limit_mbps INTEGER,
    traffic_quota_bytes BIGINT,
    traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
    traffic_reset_day SMALLINT NOT NULL DEFAULT 1,
    traffic_period_start_ms BIGINT NOT NULL DEFAULT 0,
    device_limit INTEGER,
    max_concurrent_flows INTEGER,
    expires_at_ms BIGINT,
    suspended BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_user_grants_tenant_user
    ON vpn_user_grants (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS vpn_transit_policies (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_exit_node_id TEXT NULL,
    target_user_id TEXT NULL,
    mode TEXT NOT NULL DEFAULT 'auto',
    pinned_entry_node_ids TEXT[] NOT NULL DEFAULT '{}',
    protocol_order TEXT[] NOT NULL DEFAULT '{}',
    forbid_direct_udp BOOLEAN NOT NULL DEFAULT FALSE,
    transit_chains JSONB NOT NULL DEFAULT '[]'::jsonb,
    fallback_to_auto BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_vpn_transit_policies_target
        UNIQUE NULLS NOT DISTINCT (tenant_id, target_exit_node_id, target_user_id)
);
CREATE INDEX IF NOT EXISTS idx_vpn_transit_policies_tenant_id
    ON vpn_transit_policies (tenant_id);

CREATE TABLE IF NOT EXISTS vpn_user_profiles (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    route_mode TEXT NOT NULL DEFAULT 'rule',
    template_preset TEXT NOT NULL DEFAULT 'xboard',
    group_selections JSONB NOT NULL DEFAULT '{}'::jsonb,
    custom_rules TEXT[] NOT NULL DEFAULT '{}',
    adblock_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cn_bypass BOOLEAN NOT NULL DEFAULT TRUE,
    ipv6_policy TEXT NOT NULL DEFAULT 'prefer_ipv4',
    revision BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_user_profiles_tenant_user
    ON vpn_user_profiles (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS vpn_gateway_configs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    desired_rev BIGINT NOT NULL DEFAULT 0,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    gateway_mode TEXT NOT NULL DEFAULT 'off',
    route_mode TEXT NOT NULL DEFAULT 'rule',
    template_preset TEXT NOT NULL DEFAULT 'xboard',
    group_selections JSONB NOT NULL DEFAULT '{}'::jsonb,
    custom_rules TEXT[] NOT NULL DEFAULT '{}',
    lan_fail_policy TEXT NOT NULL DEFAULT 'availability_first',
    cn_bypass BOOLEAN NOT NULL DEFAULT TRUE,
    ipv6_redir BOOLEAN NOT NULL DEFAULT FALSE,
    adblock_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    dns_port INTEGER NOT NULL DEFAULT 5353,
    allow_lan_proxy BOOLEAN NOT NULL DEFAULT FALSE,
    entitlement_user_id TEXT NOT NULL,
    allowed_exit_node_ids TEXT[] NOT NULL DEFAULT '{}',
    applied_rev BIGINT NOT NULL DEFAULT 0,
    apply_state TEXT NOT NULL DEFAULT 'pending',
    apply_error TEXT,
    applied_at TIMESTAMPTZ,
    active_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    live_caps JSONB,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE vpn_gateway_configs
    ADD COLUMN IF NOT EXISTS allowed_exit_node_ids TEXT[] NOT NULL DEFAULT '{}';
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_gateway_configs_tenant_agent
    ON vpn_gateway_configs (tenant_id, agent_id);
CREATE INDEX IF NOT EXISTS idx_vpn_gateway_configs_tenant_entitlement
    ON vpn_gateway_configs (tenant_id, entitlement_user_id);

CREATE TABLE IF NOT EXISTS vpn_templates (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    template_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    raw_yaml TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    group_count INTEGER NOT NULL DEFAULT 0,
    rule_count INTEGER NOT NULL DEFAULT 0,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_templates_tenant_template
    ON vpn_templates (tenant_id, template_id);

-- ============================================================================
-- 6. Observability, Analytics & GPU Telemetry Tables (Deterministic String PKs)
-- ============================================================================

CREATE TABLE IF NOT EXISTS stats_relay (
    id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    healthy BOOLEAN NOT NULL DEFAULT FALSE,
    poll_rtt_ms BIGINT,
    cpus DOUBLE PRECISION,
    load1 DOUBLE PRECISION,
    load5 DOUBLE PRECISION,
    mem_total_kb DOUBLE PRECISION,
    mem_available_kb DOUBLE PRECISION,
    rx_mbps DOUBLE PRECISION,
    tx_mbps DOUBLE PRECISION,
    allocations DOUBLE PRECISION,
    coturn_sessions DOUBLE PRECISION,
    derp_registrations DOUBLE PRECISION,
    uptime_s DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS idx_stats_relay_region_ts ON stats_relay (region, ts);
CREATE INDEX IF NOT EXISTS idx_stats_relay_ts ON stats_relay (ts);

CREATE TABLE IF NOT EXISTS stats_relay_1h (
    id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    sample_count BIGINT NOT NULL DEFAULT 0,
    healthy_count BIGINT NOT NULL DEFAULT 0,
    poll_rtt_ms DOUBLE PRECISION,
    load1 DOUBLE PRECISION,
    load5_max DOUBLE PRECISION,
    cpus DOUBLE PRECISION,
    mem_available_pct DOUBLE PRECISION,
    rx_mbps DOUBLE PRECISION,
    rx_mbps_max DOUBLE PRECISION,
    tx_mbps DOUBLE PRECISION,
    tx_mbps_max DOUBLE PRECISION,
    allocations DOUBLE PRECISION,
    allocations_max DOUBLE PRECISION,
    coturn_sessions DOUBLE PRECISION,
    derp_registrations DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS idx_stats_relay_1h_region_ts ON stats_relay_1h (region, ts);
CREATE INDEX IF NOT EXISTS idx_stats_relay_1h_ts ON stats_relay_1h (ts);

CREATE TABLE IF NOT EXISTS stats_relay_1d (
    id TEXT PRIMARY KEY,
    region TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    sample_count BIGINT NOT NULL DEFAULT 0,
    healthy_count BIGINT NOT NULL DEFAULT 0,
    poll_rtt_ms DOUBLE PRECISION,
    load1 DOUBLE PRECISION,
    load5_max DOUBLE PRECISION,
    cpus DOUBLE PRECISION,
    mem_available_pct DOUBLE PRECISION,
    rx_mbps DOUBLE PRECISION,
    rx_mbps_max DOUBLE PRECISION,
    tx_mbps DOUBLE PRECISION,
    tx_mbps_max DOUBLE PRECISION,
    allocations DOUBLE PRECISION,
    allocations_max DOUBLE PRECISION,
    coturn_sessions DOUBLE PRECISION,
    derp_registrations DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS idx_stats_relay_1d_region_ts ON stats_relay_1d (region, ts);
CREATE INDEX IF NOT EXISTS idx_stats_relay_1d_ts ON stats_relay_1d (ts);

CREATE TABLE IF NOT EXISTS stats_usage (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    meter TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    value BIGINT NOT NULL DEFAULT 0,
    bucket_count BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_stats_usage_tenant_meter_ts
    ON stats_usage (tenant_id, meter, ts);
CREATE INDEX IF NOT EXISTS idx_stats_usage_ts ON stats_usage (ts);

CREATE TABLE IF NOT EXISTS stats_usage_1h (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    meter TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    value BIGINT NOT NULL DEFAULT 0,
    bucket_count BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1h_tenant_ts ON stats_usage_1h (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1h_tenant_meter_ts
    ON stats_usage_1h (tenant_id, meter, ts);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1h_ts ON stats_usage_1h (ts);

CREATE TABLE IF NOT EXISTS stats_usage_1d (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    meter TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    value BIGINT NOT NULL DEFAULT 0,
    bucket_count BIGINT NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1d_tenant_ts ON stats_usage_1d (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1d_tenant_meter_ts
    ON stats_usage_1d (tenant_id, meter, ts);
CREATE INDEX IF NOT EXISTS idx_stats_usage_1d_ts ON stats_usage_1d (ts);

CREATE TABLE IF NOT EXISTS stats_machine (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    online BOOLEAN NOT NULL DEFAULT TRUE,
    active_sessions INTEGER NOT NULL DEFAULT 0,
    sys JSONB
);
CREATE INDEX IF NOT EXISTS idx_stats_machine_tenant_ts ON stats_machine (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_tenant_agent_ts
    ON stats_machine (tenant_id, agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_ts ON stats_machine (ts);

CREATE TABLE IF NOT EXISTS stats_machine_1h (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    sample_count BIGINT NOT NULL DEFAULT 0,
    online_minutes BIGINT NOT NULL DEFAULT 0,
    active_sessions_max INTEGER NOT NULL DEFAULT 0,
    metrics JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1h_tenant_ts ON stats_machine_1h (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1h_tenant_agent_ts
    ON stats_machine_1h (tenant_id, agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1h_ts ON stats_machine_1h (ts);

CREATE TABLE IF NOT EXISTS stats_machine_1d (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    sample_count BIGINT NOT NULL DEFAULT 0,
    online_minutes BIGINT NOT NULL DEFAULT 0,
    active_sessions_max INTEGER NOT NULL DEFAULT 0,
    metrics JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1d_tenant_ts ON stats_machine_1d (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1d_tenant_agent_ts
    ON stats_machine_1d (tenant_id, agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_machine_1d_ts ON stats_machine_1d (ts);

CREATE TABLE IF NOT EXISTS stats_gpu (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    uuid TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    samples INTEGER NOT NULL DEFAULT 0,
    util_samples INTEGER NOT NULL DEFAULT 0,
    util_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_wsum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_secs BIGINT NOT NULL DEFAULT 0,
    util_max SMALLINT NOT NULL DEFAULT 0,
    mem_samples INTEGER NOT NULL DEFAULT 0,
    mem_used_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_max INTEGER NOT NULL DEFAULT 0,
    mem_total_mb INTEGER,
    temp_max SMALLINT,
    power_samples INTEGER NOT NULL DEFAULT 0,
    power_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    free_samples INTEGER NOT NULL DEFAULT 0,
    held_idle_samples INTEGER NOT NULL DEFAULT 0,
    free_secs BIGINT NOT NULL DEFAULT 0,
    held_idle_secs BIGINT NOT NULL DEFAULT 0,
    sample_secs BIGINT NOT NULL DEFAULT 0,
    users JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_stats_gpu_key
    ON stats_gpu (tenant_id, agent_id, uuid, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_tenant_ts ON stats_gpu (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_ts ON stats_gpu (ts);

CREATE TABLE IF NOT EXISTS stats_gpu_1h (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    uuid TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    samples INTEGER NOT NULL DEFAULT 0,
    util_samples INTEGER NOT NULL DEFAULT 0,
    util_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_wsum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_secs BIGINT NOT NULL DEFAULT 0,
    util_max SMALLINT NOT NULL DEFAULT 0,
    mem_samples INTEGER NOT NULL DEFAULT 0,
    mem_used_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_max INTEGER NOT NULL DEFAULT 0,
    mem_total_mb INTEGER,
    temp_max SMALLINT,
    power_samples INTEGER NOT NULL DEFAULT 0,
    power_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    free_samples INTEGER NOT NULL DEFAULT 0,
    held_idle_samples INTEGER NOT NULL DEFAULT 0,
    free_secs BIGINT NOT NULL DEFAULT 0,
    held_idle_secs BIGINT NOT NULL DEFAULT 0,
    sample_secs BIGINT NOT NULL DEFAULT 0,
    users JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_stats_gpu_1h_key
    ON stats_gpu_1h (tenant_id, agent_id, uuid, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_1h_tenant_ts ON stats_gpu_1h (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_1h_ts ON stats_gpu_1h (ts);

CREATE TABLE IF NOT EXISTS stats_gpu_1d (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    uuid TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    samples INTEGER NOT NULL DEFAULT 0,
    util_samples INTEGER NOT NULL DEFAULT 0,
    util_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_wsum DOUBLE PRECISION NOT NULL DEFAULT 0,
    util_secs BIGINT NOT NULL DEFAULT 0,
    util_max SMALLINT NOT NULL DEFAULT 0,
    mem_samples INTEGER NOT NULL DEFAULT 0,
    mem_used_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    mem_used_max INTEGER NOT NULL DEFAULT 0,
    mem_total_mb INTEGER,
    temp_max SMALLINT,
    power_samples INTEGER NOT NULL DEFAULT 0,
    power_sum DOUBLE PRECISION NOT NULL DEFAULT 0,
    free_samples INTEGER NOT NULL DEFAULT 0,
    held_idle_samples INTEGER NOT NULL DEFAULT 0,
    free_secs BIGINT NOT NULL DEFAULT 0,
    held_idle_secs BIGINT NOT NULL DEFAULT 0,
    sample_secs BIGINT NOT NULL DEFAULT 0,
    users JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_stats_gpu_1d_key
    ON stats_gpu_1d (tenant_id, agent_id, uuid, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_1d_tenant_ts ON stats_gpu_1d (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_gpu_1d_ts ON stats_gpu_1d (ts);

CREATE TABLE IF NOT EXISTS stats_mesh (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    links JSONB NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_mesh_tenant_ts ON stats_mesh (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_stats_mesh_ts ON stats_mesh (ts);

CREATE TABLE IF NOT EXISTS stats_events (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    presence TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stats_events_tenant_agent_ts
    ON stats_events (tenant_id, agent_id, ts ASC);
CREATE INDEX IF NOT EXISTS idx_stats_events_ts ON stats_events (ts);

CREATE TABLE IF NOT EXISTS stats_meta (
    id TEXT PRIMARY KEY,
    watermark_ms BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    tenant_id TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    duration_s DOUBLE PRECISION,
    browser TEXT NOT NULL DEFAULT 'unknown',
    platform TEXT NOT NULL DEFAULT 'unknown',
    country TEXT NOT NULL DEFAULT 'unknown',
    pod TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_started_at_desc ON ws_sessions (started_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_tenant_started
    ON ws_sessions (tenant_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_user_started
    ON ws_sessions (user_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_ended_at ON ws_sessions (ended_at);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_started_at ON ws_sessions (started_at);

CREATE TABLE IF NOT EXISTS page_views (
    id TEXT PRIMARY KEY,
    tenant_id TEXT,
    user_id TEXT,
    path TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_page_views_ts_desc ON page_views (ts DESC);
CREATE INDEX IF NOT EXISTS idx_page_views_tenant_ts ON page_views (tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_page_views_path_ts ON page_views (path, ts DESC);
CREATE INDEX IF NOT EXISTS idx_page_views_ts ON page_views (ts);

-- Call stats & sessions (retained for StatsDao / stats_rollup parity)
CREATE TABLE IF NOT EXISTS call_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    started_by TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    ended_at TIMESTAMPTZ,
    end_reason TEXT,
    peak_participants INTEGER NOT NULL DEFAULT 0,
    participant_seconds BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_call_sessions_tenant_started
    ON call_sessions (tenant_id, started_at DESC);

CREATE TABLE IF NOT EXISTS stats_call (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_call_tenant_ts ON stats_call (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_ts ON stats_call (ts);

CREATE TABLE IF NOT EXISTS stats_call_1h (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_call_1h_tenant_ts ON stats_call_1h (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_1h_ts ON stats_call_1h (ts);

CREATE TABLE IF NOT EXISTS stats_call_1d (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_call_1d_tenant_ts ON stats_call_1d (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_1d_ts ON stats_call_1d (ts);

CREATE TABLE IF NOT EXISTS stats_call_user (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    room_id TEXT NOT NULL,
    call_id TEXT,
    user_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    up_bps DOUBLE PRECISION NOT NULL DEFAULT 0,
    down_bps DOUBLE PRECISION NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_tenant_ts ON stats_call_user (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_user_ts ON stats_call_user (user_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_ts ON stats_call_user (ts);

CREATE TABLE IF NOT EXISTS stats_call_user_1h (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_1h_tenant_ts ON stats_call_user_1h (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_1h_ts ON stats_call_user_1h (ts);

CREATE TABLE IF NOT EXISTS stats_call_user_1d (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_1d_tenant_ts ON stats_call_user_1d (tenant_id, ts);
CREATE INDEX IF NOT EXISTS idx_stats_call_user_1d_ts ON stats_call_user_1d (ts);
