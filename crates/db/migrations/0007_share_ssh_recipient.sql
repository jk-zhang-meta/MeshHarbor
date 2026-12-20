-- SPDX-License-Identifier: AGPL-3.0-only
-- An existing share is never retroactively approved. Old writers also default to false.
ALTER TABLE device_share_grants
    ADD COLUMN IF NOT EXISTS ssh_recipient_authorized BOOLEAN NOT NULL DEFAULT FALSE
    CHECK (NOT ssh_recipient_authorized OR (
        owner_user_id <> recipient_user_id
        AND ssh_account IS NOT NULL AND ssh_account ~ '^[a-z_][a-z0-9_-]{0,31}$'
        AND created_at < expires_at AND expires_at < TIMESTAMPTZ '9999-12-31 23:59:59+00'
        AND cardinality(tcp_ports) = 0
        AND permissions = '{"ssh":true,"files_read":false,"files_write":false,"desktop_view":false,"desktop_control":false}'::jsonb
    ));
