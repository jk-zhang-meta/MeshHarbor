-- MeshHarbor Next-Gen SSH Session Control Plane Directory, Atomic 5-Table PG
-- Quota Accounting, Metadata Idempotency Cutoff, and Deduplicated Alert Ledger.
-- Zero recording blob bytes are ever stored in PostgreSQL.

-- Per-agent single-domain reconciliation publisher sequence and omitted-live-session
-- backfill tracking (fixed-size columns on existing agents row, zero extra rows).
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS active_publisher_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS active_publisher_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS unprojected_live_sessions INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS needs_projection_backfill BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_agents_ssh_projection_backfill
    ON agents (tenant_id, id)
    WHERE deleted_at IS NULL AND (unprojected_live_sessions > 0 OR needs_projection_backfill = TRUE);

-- Atomic per-tenant usage & dedup eviction cutoff row locked with SELECT ... FOR UPDATE
-- inside the exact same PG transaction as every mutation across all 5 session tables.
CREATE TABLE IF NOT EXISTS ssh_tenant_metadata_usage (
    tenant_id TEXT PRIMARY KEY,
    accounted_bytes BIGINT NOT NULL DEFAULT 0 CHECK (accounted_bytes >= 0),
    live_sessions INTEGER NOT NULL DEFAULT 0 CHECK (live_sessions >= 0),
    pinned_sessions INTEGER NOT NULL DEFAULT 0 CHECK (pinned_sessions >= 0),
    total_sessions INTEGER NOT NULL DEFAULT 0 CHECK (total_sessions >= 0),
    metadata_quota_degraded BOOLEAN NOT NULL DEFAULT FALSE,
    dedup_evicted_cutoff_unix_ms BIGINT NOT NULL DEFAULT 0 CHECK (dedup_evicted_cutoff_unix_ms >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Table 1 of 5: Reconciled session directory projection with 4 orthogonal state axes
-- and strictly byte-bounded variable columns (max 960 B variable + 512 B fixed = 1,472 B).
CREATE TABLE IF NOT EXISTS ssh_sessions (
    session_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    host_incarnation UUID NOT NULL,
    owner_principal_id TEXT NOT NULL,
    process_state TEXT NOT NULL CHECK (process_state IN ('starting', 'running', 'exited', 'lost', 'unknown')),
    connectivity_state TEXT NOT NULL CHECK (connectivity_state IN ('online', 'offline')),
    attachment_state TEXT NOT NULL CHECK (attachment_state IN ('detached', 'attached', 'handoff_pending', 'quiescing')),
    recording_state TEXT NOT NULL CHECK (recording_state IN ('active', 'compacted', 'complete', 'interrupted', 'disabled', 'unavailable')),
    name TEXT NOT NULL DEFAULT '' CHECK (octet_length(name) <= 64),
    tags_serialized TEXT NOT NULL DEFAULT '' CHECK (octet_length(tags_serialized) <= 256),
    cwd TEXT NOT NULL DEFAULT '' CHECK (octet_length(cwd) <= 256),
    fg_process TEXT NOT NULL DEFAULT '' CHECK (octet_length(fg_process) <= 64),
    writer_device TEXT NOT NULL DEFAULT '' CHECK (octet_length(writer_device) <= 64),
    persistence_caps_json TEXT NOT NULL DEFAULT '{}' CHECK (octet_length(persistence_caps_json) <= 256),
    metadata_revision BIGINT NOT NULL DEFAULT 1,
    pinned BOOLEAN NOT NULL DEFAULT FALSE,
    exit_code INTEGER,
    attached_viewers INTEGER NOT NULL DEFAULT 0,
    writer_gen BIGINT NOT NULL DEFAULT 0 CHECK (writer_gen >= 0),
    binding_gen BIGINT NOT NULL DEFAULT 0 CHECK (binding_gen >= 0),
    notify_min_secs INTEGER CHECK (notify_min_secs IS NULL OR notify_min_secs >= 0),
    notify_on_nonzero BOOLEAN,
    notify_disabled BOOLEAN NOT NULL DEFAULT FALSE,
    last_activity_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    exited_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE ssh_sessions
    ADD COLUMN IF NOT EXISTS notify_disabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_ssh_sessions_tenant_activity
    ON ssh_sessions (tenant_id, last_activity_at DESC, created_at DESC, session_id DESC);

CREATE INDEX IF NOT EXISTS idx_ssh_sessions_tenant_agent
    ON ssh_sessions (tenant_id, agent_id, process_state);

CREATE INDEX IF NOT EXISTS idx_ssh_sessions_reclaim
    ON ssh_sessions (tenant_id, last_activity_at ASC, session_id ASC)
    WHERE NOT pinned AND process_state IN ('exited', 'lost');

-- Table 2 of 5: Bounded session lifecycle events (<= 100/session, payload <= 256 B),
-- deduplicated by (agent_id, host_incarnation, event_id).
CREATE TABLE IF NOT EXISTS ssh_session_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id UUID NOT NULL REFERENCES ssh_sessions (session_id) ON DELETE CASCADE,
    host_incarnation UUID NOT NULL,
    event_id UUID NOT NULL,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}' CHECK (octet_length(payload_json) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (agent_id, host_incarnation, event_id)
);

CREATE INDEX IF NOT EXISTS idx_ssh_session_events_session_created
    ON ssh_session_events (session_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_ssh_session_events_tenant_created
    ON ssh_session_events (tenant_id, created_at ASC, id ASC);

-- Table 3 of 5: Provenance-tagged command blocks (<= 100/session, text/cwd <= 256 B).
CREATE TABLE IF NOT EXISTS ssh_session_commands (
    command_block_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    session_id UUID NOT NULL REFERENCES ssh_sessions (session_id) ON DELETE CASCADE,
    host_incarnation UUID NOT NULL,
    provenance TEXT NOT NULL CHECK (provenance IN ('shell_reported', 'terminal_marker_derived', 'process_transition_estimate')),
    confidence TEXT NOT NULL CHECK (confidence IN ('high', 'medium', 'low')),
    command_text TEXT CHECK (command_text IS NULL OR octet_length(command_text) <= 256),
    exit_code INTEGER,
    cwd TEXT CHECK (cwd IS NULL OR octet_length(cwd) <= 256),
    duration_ms BIGINT,
    ts_rel_ms BIGINT NOT NULL DEFAULT 0,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ssh_session_commands_session_started
    ON ssh_session_commands (session_id, started_at ASC, command_block_id ASC);

CREATE INDEX IF NOT EXISTS idx_ssh_session_commands_tenant_started
    ON ssh_session_commands (tenant_id, started_at ASC, command_block_id ASC);

-- Table 4 of 5: Recording manifests & references ONLY — strictly ZERO blob bytes!
-- tail_excerpt <= 2 KiB UTF-8, manifest_json <= 4 KiB.
CREATE TABLE IF NOT EXISTS ssh_recording_manifests (
    session_id UUID PRIMARY KEY REFERENCES ssh_sessions (session_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    host_incarnation UUID NOT NULL,
    tail_excerpt TEXT NOT NULL DEFAULT '' CHECK (octet_length(tail_excerpt) <= 2048),
    manifest_json TEXT NOT NULL DEFAULT '{}' CHECK (octet_length(manifest_json) <= 4096),
    completeness TEXT NOT NULL CHECK (completeness IN ('complete', 'compacted', 'interrupted', 'unavailable')),
    total_compressed_bytes BIGINT NOT NULL DEFAULT 0 CHECK (total_compressed_bytes >= 0),
    sha256 TEXT NOT NULL DEFAULT '',
    pinned BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ssh_recording_manifests_tenant_updated
    ON ssh_recording_manifests (tenant_id, updated_at ASC, session_id ASC);

-- Table 5 of 5: Metadata mutation idempotency ledger (response_json <= 256 B, 24h TTL).
-- Pruning atomically advances ssh_tenant_metadata_usage.dedup_evicted_cutoff_unix_ms.
CREATE TABLE IF NOT EXISTS ssh_metadata_dedup (
    tenant_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    request_id UUID NOT NULL,
    request_digest BYTEA NOT NULL,
    issued_at_unix_ms BIGINT NOT NULL,
    expires_at_unix_ms BIGINT NOT NULL,
    response_json TEXT NOT NULL DEFAULT '{}' CHECK (octet_length(response_json) <= 256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, principal_id, request_id)
);

CREATE INDEX IF NOT EXISTS idx_ssh_metadata_dedup_tenant_expires
    ON ssh_metadata_dedup (tenant_id, expires_at_unix_ms ASC);

-- Deduplication ledger for long-task (>= 60s) and non-zero exit SSH alerts.
CREATE TABLE IF NOT EXISTS ssh_alert_dedup (
    agent_id TEXT NOT NULL,
    host_incarnation UUID NOT NULL,
    source_event_id UUID NOT NULL,
    tenant_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, host_incarnation, source_event_id)
);

CREATE INDEX IF NOT EXISTS idx_ssh_alert_dedup_tenant_created
    ON ssh_alert_dedup (tenant_id, created_at DESC);

-- Durable alert intent outbox persisted transactionally with DirectoryEnvelope application
-- so failed alert writes are never lost or permanently suppressed.
CREATE TABLE IF NOT EXISTS ssh_alert_outbox (
    agent_id TEXT NOT NULL,
    host_incarnation UUID NOT NULL,
    source_event_id UUID NOT NULL,
    tenant_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    owner_principal_id TEXT NOT NULL,
    command_text TEXT,
    exit_code INTEGER,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    is_session_exit BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, host_incarnation, source_event_id)
);

CREATE INDEX IF NOT EXISTS idx_ssh_alert_outbox_created
    ON ssh_alert_outbox (created_at ASC);
