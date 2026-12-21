-- SPDX-License-Identifier: AGPL-3.0-only
-- Fresh-device auto-guest enrollment columns and rate-limit budget ledger.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS is_guest BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS guest_enroll_nonce_hash TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS guest_enroll_nonce_expires_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_agents_guest_active
    ON agents (tenant_id, machine_id) WHERE is_guest AND deleted_at IS NULL;
CREATE TABLE IF NOT EXISTS guest_enrollment_budget (
    client_hash TEXT NOT NULL CHECK (client_hash ~ '^[0-9a-f]{64}$'),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_guest_enrollment_budget_expires
    ON guest_enrollment_budget (expires_at);
