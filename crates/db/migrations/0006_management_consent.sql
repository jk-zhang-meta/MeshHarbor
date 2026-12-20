-- SPDX-License-Identifier: AGPL-3.0-only
-- No backfill. An enrollment, installation, or old invitation is never consent.
-- Keep the withdrawal fence after deletion so a late service request cannot
-- acquire a new authorization simply because the original device disappeared.
CREATE TABLE IF NOT EXISTS device_management_consents (
    agent_id TEXT PRIMARY KEY CHECK (agent_id ~ '^[0-9a-f]{24}$'),
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[0-9a-f]{24}$'),
    operator_id TEXT NOT NULL CHECK (operator_id ~ '^[0-9a-f]{24}$'),
    operator_label TEXT NOT NULL,
    invite_id TEXT UNIQUE CHECK (invite_id ~ '^[0-9a-f]{24}$'),
    enrollment TEXT NOT NULL CHECK (enrollment ~ '^[0-9a-f]{64}$'),
    binding TEXT NOT NULL CHECK (binding ~ '^[0-9a-f]{64}$'),
    revision BIGINT NOT NULL CHECK (revision > 0),
    enabled BOOLEAN NOT NULL,
    closing_revision TEXT CHECK (closing_revision ~ '^[0-9a-f]{64}$'),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (NOT enabled OR closing_revision IS NULL)
);
