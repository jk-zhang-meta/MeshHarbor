-- SPDX-License-Identifier: AGPL-3.0-only
-- Designated external MeshHarbor accounts allowed to access an Account-mode
-- Public Ingress route directly via their own MeshHarbor login.
ALTER TABLE public_ingress_routes
    ADD COLUMN IF NOT EXISTS allowed_user_ids JSONB NOT NULL DEFAULT '[]'::jsonb;
