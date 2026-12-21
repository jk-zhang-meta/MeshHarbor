-- SPDX-License-Identifier: AGPL-3.0-only
-- Explicit owner-authorized trusted share: preserves the device's active
-- infrastructure roles (relay/VPN/router) and does not engage ReceiveOnly
-- containment. Existing rows and old writers default to false.
ALTER TABLE device_share_grants
    ADD COLUMN IF NOT EXISTS trusted_share BOOLEAN NOT NULL DEFAULT FALSE
    CHECK (NOT trusted_share OR owner_user_id <> recipient_user_id);
