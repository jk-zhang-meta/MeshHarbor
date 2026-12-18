-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 G ROX EOOD
-- MeshHarbor External-Access Zero-Trust Containment (`DeviceTrust::ReceiveOnly`)
--
-- Design invariants:
-- 1. Idempotent DDL outside the once-only backfill guard; the historical
--    backfill executes EXACTLY ONCE per schema (recorded atomically in
--    `schema_migrations`), so subsequent server restarts NEVER reverse an
--    owner's explicit `restore-trust` or re-enabled `can_originate` policy.
-- 2. Keeps `last_seen_at` out of all new indexes so PG 17 HOT heartbeat updates
--    remain unaffected.
-- 3. Any device exposed via `device_share_grants` or `device_invites` (including
--    `agent_id`, `staged_agent_id`, and `hosts` array entries) — plus all sibling
--    enrollments sharing its non-empty `machine_id` — persistently enters
--    `external_contained = TRUE` with `can_originate = false` on both SSH and Exec.

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS external_contained BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS external_contained_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS external_contained_reason TEXT,
    ADD COLUMN IF NOT EXISTS external_exposure_epoch BIGINT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_agents_external_contained
    ON agents (tenant_id)
    WHERE external_contained = TRUE AND deleted_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_agents_machine_id
    ON agents (machine_id)
    WHERE machine_id <> '' AND deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS schema_migrations (
    id TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Execute historical backfill strictly once per schema so restarting the API
-- never re-contains devices whose trust was explicitly restored after a
-- revoked share or ended invitation.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM schema_migrations
        WHERE id = '0002_external_containment_backfill'
    ) THEN
        -- Backfill agents directly exposed via `device_share_grants` or `device_invites`.
        WITH exposed AS (
            SELECT device_id AS id, 'device_share_backfill'::text AS reason
            FROM device_share_grants
            UNION
            SELECT agent_id AS id, 'device_invite_backfill'::text AS reason
            FROM device_invites
            WHERE agent_id IS NOT NULL
            UNION
            SELECT staged_agent_id AS id, 'device_invite_backfill'::text AS reason
            FROM device_invites
            WHERE staged_agent_id IS NOT NULL
            UNION
            SELECT (h->>'agent_id') AS id, 'device_invite_backfill'::text AS reason
            FROM device_invites,
                 LATERAL jsonb_array_elements(
                     CASE WHEN jsonb_typeof(hosts) = 'array' THEN hosts ELSE '[]'::jsonb END
                 ) AS h
            WHERE h->>'agent_id' IS NOT NULL
        ),
        dedup AS (
            SELECT id, MIN(reason) AS reason
            FROM exposed
            GROUP BY id
        )
        UPDATE agents a
        SET external_contained = TRUE,
            external_contained_at = COALESCE(a.external_contained_at, NOW()),
            external_contained_reason = COALESCE(a.external_contained_reason, d.reason),
            external_exposure_epoch = GREATEST(a.external_exposure_epoch, 1),
            ssh_policy = jsonb_set(COALESCE(a.ssh_policy, '{}'::jsonb), '{can_originate}', 'false'::jsonb, true),
            exec_policy = jsonb_set(COALESCE(a.exec_policy, '{}'::jsonb), '{can_originate}', 'false'::jsonb, true),
            updated_at = NOW()
        FROM dedup d
        WHERE a.id = d.id
          AND a.external_contained = FALSE;

        -- Host-family sibling backfill: any enrollment sharing a non-empty `machine_id`
        -- with a contained agent also persistently enters containment.
        UPDATE agents a
        SET external_contained = TRUE,
            external_contained_at = COALESCE(a.external_contained_at, NOW()),
            external_contained_reason = COALESCE(a.external_contained_reason, 'host_family_backfill'),
            external_exposure_epoch = GREATEST(a.external_exposure_epoch, 1),
            ssh_policy = jsonb_set(COALESCE(a.ssh_policy, '{}'::jsonb), '{can_originate}', 'false'::jsonb, true),
            exec_policy = jsonb_set(COALESCE(a.exec_policy, '{}'::jsonb), '{can_originate}', 'false'::jsonb, true),
            updated_at = NOW()
        WHERE a.external_contained = FALSE
          AND a.machine_id <> ''
          AND EXISTS (
              SELECT 1
              FROM agents s
              WHERE s.external_contained = TRUE
                AND s.machine_id = a.machine_id
          );

        INSERT INTO schema_migrations (id)
        VALUES ('0002_external_containment_backfill');
    END IF;
END $$;
