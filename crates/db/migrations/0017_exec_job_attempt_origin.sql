-- SPDX-License-Identifier: AGPL-3.0-only
-- Preserve per-attempt caller identity and verified management-grant origin
-- proof metadata (non-secret lookup digests only) on `exec_job_attempts` so
-- background outbox dispatch and reruns revalidate the live daemon origin or
-- browser/platform pairing against `management_grants` and record accurate
-- audit attribution.
ALTER TABLE exec_job_attempts
    ADD COLUMN IF NOT EXISTS caller_user_id TEXT;

ALTER TABLE exec_job_attempts
    ADD COLUMN IF NOT EXISTS origin_agent_id TEXT;

ALTER TABLE exec_job_attempts
    ADD COLUMN IF NOT EXISTS origin_proof_json JSONB;
