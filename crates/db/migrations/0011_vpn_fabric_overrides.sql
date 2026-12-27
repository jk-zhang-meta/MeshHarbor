-- SPDX-License-Identifier: AGPL-3.0-only
-- HarborFabric optional per-exit and per-cell multi-hop exit node & target address overrides.

ALTER TABLE vpn_exits ADD COLUMN IF NOT EXISTS fabric_exit_node TEXT;
ALTER TABLE vpn_exits ADD COLUMN IF NOT EXISTS fabric_target_addr TEXT;
ALTER TABLE vpn_cells ADD COLUMN IF NOT EXISTS fabric_exit_node TEXT;
ALTER TABLE vpn_cells ADD COLUMN IF NOT EXISTS fabric_target_addr TEXT;
