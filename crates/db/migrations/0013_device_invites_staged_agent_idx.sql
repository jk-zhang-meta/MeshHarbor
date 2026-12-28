-- Add missing index on device_invites.staged_agent_id so containment queries
-- (`EXPOSED_MACHINE_IDS`, `ACTIVE_INVITE_EXPOSURE_SQL`, host-family discovery)
-- can use indexed lookups across all three invite link columns.
CREATE INDEX IF NOT EXISTS idx_device_invites_staged_agent_id
    ON device_invites (staged_agent_id)
    WHERE staged_agent_id IS NOT NULL;
