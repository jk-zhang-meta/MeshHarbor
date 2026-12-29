-- Unified Durable Fleet Exec Job Orchestrator, Typed Snippets, Transactional
-- Attempt Outbox, Tagged Output Chunks, Short-Lived Encrypted Attempt Secrets,
-- and Atomic Dispatch Idempotency Cutoff Ledger.

-- Link existing audit and Windows SYSTEM pending rows to unified `attempt_id`.
ALTER TABLE exec_audit
    ADD COLUMN IF NOT EXISTS attempt_id UUID;

CREATE INDEX IF NOT EXISTS idx_exec_audit_attempt_id
    ON exec_audit (attempt_id)
    WHERE attempt_id IS NOT NULL;

ALTER TABLE exec_pending
    ADD COLUMN IF NOT EXISTS attempt_id UUID;

CREATE INDEX IF NOT EXISTS idx_exec_pending_attempt_id
    ON exec_pending (attempt_id)
    WHERE attempt_id IS NOT NULL;

-- Reusable typed fleet exec snippets with monotonic `snippet_version`.
CREATE TABLE IF NOT EXISTS exec_snippets (
    snippet_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    owner_user_id TEXT NOT NULL,
    name TEXT NOT NULL CHECK (octet_length(name) > 0 AND octet_length(name) <= 128),
    snippet_version INTEGER NOT NULL DEFAULT 1 CHECK (snippet_version >= 1),
    category TEXT NOT NULL DEFAULT '' CHECK (octet_length(category) <= 64),
    description TEXT NOT NULL DEFAULT '' CHECK (octet_length(description) <= 1024),
    execution_mode TEXT NOT NULL CHECK (execution_mode IN ('argv', 'shell_typed', 'raw_shell_template')),
    program TEXT NOT NULL DEFAULT '',
    args_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    shell TEXT NOT NULL DEFAULT '',
    script TEXT NOT NULL DEFAULT '',
    params_schema_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_targets_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    tags_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    os_filter TEXT NOT NULL DEFAULT 'any' CHECK (os_filter IN ('any', 'linux', 'macos', 'windows', 'unix')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_exec_snippets_tenant_updated
    ON exec_snippets (tenant_id, updated_at DESC, snippet_id DESC);

-- Atomic per-tenant dispatch idempotency cutoff row locked with SELECT ... FOR UPDATE
-- in the exact same transaction as `exec_dispatch_dedup` checks, inserts, and prunes.
CREATE TABLE IF NOT EXISTS exec_dispatch_dedup_state (
    tenant_id TEXT PRIMARY KEY,
    dedup_evicted_cutoff_unix_ms BIGINT NOT NULL DEFAULT 0 CHECK (dedup_evicted_cutoff_unix_ms >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Frozen durable fleet exec job definition. Status counts are ALWAYS derived
-- from `exec_job_runs`, never stored as competing mutable integer counters.
CREATE TABLE IF NOT EXISTS exec_jobs (
    job_id UUID PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    created_by_user_id TEXT NOT NULL,
    request_id UUID NOT NULL,
    request_digest BYTEA NOT NULL,
    issued_at_unix_ms BIGINT NOT NULL CHECK (issued_at_unix_ms >= 0),
    expires_at_unix_ms BIGINT NOT NULL CHECK (expires_at_unix_ms >= issued_at_unix_ms),
    target_selector TEXT NOT NULL DEFAULT '',
    frozen_target_agent_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    snippet_id UUID REFERENCES exec_snippets (snippet_id) ON DELETE SET NULL,
    snippet_version INTEGER,
    execution_mode TEXT NOT NULL CHECK (execution_mode IN ('argv', 'shell_typed', 'raw_shell_template')),
    command_display TEXT NOT NULL DEFAULT '',
    frozen_spec_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    public_params_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    shell TEXT NOT NULL DEFAULT '',
    timeout_secs INTEGER NOT NULL DEFAULT 60 CHECK (timeout_secs >= 1),
    parallelism INTEGER NOT NULL DEFAULT 8 CHECK (parallelism >= 1),
    fail_fast BOOLEAN NOT NULL DEFAULT FALSE,
    has_guest_target BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    UNIQUE (tenant_id, request_id)
);

CREATE INDEX IF NOT EXISTS idx_exec_jobs_tenant_created
    ON exec_jobs (tenant_id, created_at DESC, job_id DESC);

-- Dispatch idempotency ledger paired atomically with `exec_dispatch_dedup_state`.
CREATE TABLE IF NOT EXISTS exec_dispatch_dedup (
    tenant_id TEXT NOT NULL,
    request_id UUID NOT NULL,
    request_digest BYTEA NOT NULL,
    issued_at_unix_ms BIGINT NOT NULL CHECK (issued_at_unix_ms >= 0),
    expires_at_unix_ms BIGINT NOT NULL CHECK (expires_at_unix_ms >= issued_at_unix_ms),
    job_id UUID NOT NULL REFERENCES exec_jobs (job_id) ON DELETE CASCADE,
    response_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, request_id)
);

CREATE INDEX IF NOT EXISTS idx_exec_dispatch_dedup_tenant_expires
    ON exec_dispatch_dedup (tenant_id, expires_at_unix_ms ASC);

-- Per-target run state for one fleet exec job. All status/result updates MUST
-- execute conditionally with `WHERE active_attempt_id = $attempt_id`.
CREATE TABLE IF NOT EXISTS exec_job_runs (
    run_id UUID PRIMARY KEY,
    job_id UUID NOT NULL REFERENCES exec_jobs (job_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL DEFAULT '',
    active_attempt_id UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'queued',
        'dispatching',
        'running',
        'succeeded',
        'failed',
        'timed_out',
        'cancel_requested',
        'cancelled',
        'unreachable',
        'skipped',
        'unknown',
        'secret_expired'
    )),
    cancel_requested_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (job_id, agent_id)
);

CREATE INDEX IF NOT EXISTS idx_exec_job_runs_job_status
    ON exec_job_runs (job_id, status);

CREATE INDEX IF NOT EXISTS idx_exec_job_runs_tenant_agent
    ON exec_job_runs (tenant_id, agent_id, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_exec_job_runs_active_attempt
    ON exec_job_runs (active_attempt_id);

-- Transactional outbox attempt row persisted BEFORE dispatch across both online
-- RPC and Windows SYSTEM claim paths.
CREATE TABLE IF NOT EXISTS exec_job_attempts (
    attempt_id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES exec_job_runs (run_id) ON DELETE CASCADE,
    job_id UUID NOT NULL REFERENCES exec_jobs (job_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    attempt_no INTEGER NOT NULL CHECK (attempt_no >= 1),
    dispatch_channel TEXT NOT NULL CHECK (dispatch_channel IN ('online_rpc', 'windows_system_claim')),
    requires_secrets BOOLEAN NOT NULL DEFAULT FALSE,
    redelivery_expires_at TIMESTAMPTZ NOT NULL,
    process_outcome TEXT NOT NULL DEFAULT 'pending' CHECK (process_outcome IN (
        'pending',
        'exited',
        'timed_out',
        'killed',
        'unknown',
        'cancelled_before_start',
        'secret_expired'
    )),
    exit_code INTEGER,
    containment_status TEXT NOT NULL DEFAULT 'pending' CHECK (containment_status IN (
        'pending',
        'confirmed_clean',
        'best_effort_pgid',
        'unconfirmed'
    )),
    output_drain_status TEXT NOT NULL DEFAULT 'pending' CHECK (output_drain_status IN (
        'pending',
        'complete',
        'incomplete_inherited_fd',
        'truncated'
    )),
    truncated_stdout_bytes BIGINT NOT NULL DEFAULT 0 CHECK (truncated_stdout_bytes >= 0),
    truncated_stderr_bytes BIGINT NOT NULL DEFAULT 0 CHECK (truncated_stderr_bytes >= 0),
    cancel_tombstone BOOLEAN NOT NULL DEFAULT FALSE,
    audit_id TEXT,
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, attempt_no)
);

CREATE INDEX IF NOT EXISTS idx_exec_job_attempts_job_agent
    ON exec_job_attempts (job_id, agent_id, attempt_no DESC);

CREATE INDEX IF NOT EXISTS idx_exec_job_attempts_tenant_created
    ON exec_job_attempts (tenant_id, created_at DESC);

-- Tagged stdout/stderr output chunks with independent monotonic stream offsets.
CREATE TABLE IF NOT EXISTS exec_attempt_output_chunks (
    attempt_id UUID NOT NULL REFERENCES exec_job_attempts (attempt_id) ON DELETE CASCADE,
    stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
    stream_offset BIGINT NOT NULL CHECK (stream_offset >= 0),
    data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (attempt_id, stream, stream_offset)
);

CREATE INDEX IF NOT EXISTS idx_exec_attempt_output_chunks_attempt_created
    ON exec_attempt_output_chunks (attempt_id, created_at ASC, stream_offset ASC);

-- Short-lived AES-256-GCM encrypted secret envelope per attempt (default 15m TTL),
-- zeroized immediately upon terminal attempt completion or TTL expiry.
CREATE TABLE IF NOT EXISTS exec_attempt_secrets (
    attempt_id UUID PRIMARY KEY REFERENCES exec_job_attempts (attempt_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    ciphertext BYTEA NOT NULL,
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    key_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_or_zeroized BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_exec_attempt_secrets_expires
    ON exec_attempt_secrets (expires_at ASC)
    WHERE NOT consumed_or_zeroized;
