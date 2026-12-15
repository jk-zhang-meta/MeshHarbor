// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    sqlx::{self, Row},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    BlockList, NetworkZone, OverlayAclMode, OverlayNetwork, PeerRelayMode, ServerLink,
    cidr_max_host,
};

use super::base::{DaoError, DaoResult, PgDaoHelpers, map_pg_err};
use super::overlay_block::OverlayBlockDao;

const SELECT_COLS: &str = "id, tenant_id, cidr, next_host, free_hosts, mtu, acl_mode, \
                           peer_relay_mode, server_links, auth_revision, zones, zone_revision, \
                           vpn_auth_secret, vpn_revision, created_at, updated_at";

fn acl_mode_to_str(mode: OverlayAclMode) -> &'static str {
    match mode {
        OverlayAclMode::Off => "off",
        OverlayAclMode::Warn => "warn",
        OverlayAclMode::Enforce => "enforce",
    }
}

fn str_to_acl_mode(raw: &str) -> DaoResult<OverlayAclMode> {
    match raw {
        "off" => Ok(OverlayAclMode::Off),
        "warn" => Ok(OverlayAclMode::Warn),
        "enforce" => Ok(OverlayAclMode::Enforce),
        other => Err(DaoError::Other(format!(
            "unknown overlay_networks.acl_mode value: {other:?}"
        ))),
    }
}

fn peer_relay_mode_to_str(mode: PeerRelayMode) -> &'static str {
    match mode {
        PeerRelayMode::Off => "off",
        PeerRelayMode::Warn => "warn",
        PeerRelayMode::On => "on",
        PeerRelayMode::Auto => "auto",
    }
}

fn str_to_peer_relay_mode(raw: &str) -> DaoResult<PeerRelayMode> {
    match raw {
        "off" => Ok(PeerRelayMode::Off),
        "warn" => Ok(PeerRelayMode::Warn),
        "on" => Ok(PeerRelayMode::On),
        "auto" => Ok(PeerRelayMode::Auto),
        other => Err(DaoError::Other(format!(
            "unknown overlay_networks.peer_relay_mode value: {other:?}"
        ))),
    }
}

fn row_to_network(row: &sqlx::postgres::PgRow) -> DaoResult<OverlayNetwork> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let cidr: String = row.try_get("cidr").map_err(map_pg_err)?;
    let next_host_i64: i64 = row.try_get("next_host").map_err(map_pg_err)?;
    let free_hosts_i64: Vec<i64> = row.try_get("free_hosts").map_err(map_pg_err)?;
    let mtu_i16: i16 = row.try_get("mtu").map_err(map_pg_err)?;
    let acl_mode_raw: String = row.try_get("acl_mode").map_err(map_pg_err)?;
    let peer_relay_mode_raw: String = row.try_get("peer_relay_mode").map_err(map_pg_err)?;
    let server_links_val: serde_json::Value = row.try_get("server_links").map_err(map_pg_err)?;
    let auth_revision_i64: i64 = row.try_get("auth_revision").map_err(map_pg_err)?;
    let zones_val: serde_json::Value = row.try_get("zones").map_err(map_pg_err)?;
    let zone_revision_i64: i64 = row.try_get("zone_revision").map_err(map_pg_err)?;
    let vpn_auth_secret: Option<String> = row.try_get("vpn_auth_secret").map_err(map_pg_err)?;
    let vpn_revision_i64: i64 = row.try_get("vpn_revision").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;

    let server_links: Vec<ServerLink> = PgDaoHelpers::from_jsonb(server_links_val)?;
    let zones: Vec<NetworkZone> = PgDaoHelpers::from_jsonb(zones_val)?;

    Ok(OverlayNetwork {
        id: Some(id),
        tenant_id,
        cidr,
        next_host: u32::try_from(next_host_i64).unwrap_or(1),
        free_hosts: free_hosts_i64
            .into_iter()
            .filter_map(|v| u32::try_from(v).ok())
            .collect(),
        mtu: u16::try_from(mtu_i16).unwrap_or(OverlayNetwork::DEFAULT_MTU),
        acl_mode: str_to_acl_mode(&acl_mode_raw)?,
        peer_relay_mode: str_to_peer_relay_mode(&peer_relay_mode_raw)?,
        server_links,
        auth_revision: u64::try_from(auth_revision_i64).unwrap_or(0),
        zones,
        zone_revision: u64::try_from(zone_revision_i64).unwrap_or(0),
        vpn_auth_secret,
        vpn_revision: u64::try_from(vpn_revision_i64).unwrap_or(0),
        created_at,
        updated_at,
    })
}

/// IPAM authority for tenant overlay networks. One row per tenant; the
/// host cursor (`next_host`) and recycled pool (`free_hosts`) are serialized
/// inside a PostgreSQL row-locked transaction so concurrent joins never collide
/// on an overlay IP.
#[derive(Clone)]
pub struct OverlayNetworkDao {
    db: Database,
    /// P2b — the global block registry. Owned here (not injected) because
    /// carving a block is part of creating a network: every caller of
    /// `get_or_create` must get a network whose CIDR already matches the
    /// registry, or the two authorities drift.
    blocks: OverlayBlockDao,
    /// P2b — when set, a NEWLY created network is carved a block of this
    /// prefix instead of sharing the legacy `100.64.0.0/10`.
    block_prefix: Option<u8>,
}

impl OverlayNetworkDao {
    pub fn new(db: &Database) -> Self {
        Self {
            db: db.clone(),
            blocks: OverlayBlockDao::new(db),
            block_prefix: None,
        }
    }

    /// P2b — enable tenant-block carving for networks created from here on.
    /// Existing networks are NOT migrated: that is the explicit, admin-driven
    /// renumber endpoint's job (it has to cycle every node's WS).
    pub fn with_block_prefix(mut self, prefix: Option<u8>) -> Self {
        self.block_prefix = prefix;
        self
    }

    /// The block registry, for callers that need to read or retire a block
    /// (the renumber endpoint).
    pub fn blocks(&self) -> &OverlayBlockDao {
        &self.blocks
    }

    /// FR-47 P5b — a network's address space as a [`BlockList`].
    pub async fn block_list(&self, net: &OverlayNetwork) -> BlockList {
        let Some(network_id) = net.id else {
            return BlockList::single(&net.cidr);
        };
        match self
            .blocks
            .find_assigned_for_network_ordered(network_id)
            .await
        {
            Ok(blocks) if !blocks.is_empty() => BlockList::new(blocks.into_iter().map(|b| b.cidr)),
            Ok(_) => BlockList::single(&net.cidr),
            Err(e) => {
                tracing::warn!(%network_id, %e, "overlay: block list read failed; using the network cidr");
                BlockList::single(&net.cidr)
            }
        }
    }

    /// P2b — the prefix new networks are carved at, when carving is on.
    pub fn block_prefix(&self) -> Option<u8> {
        self.block_prefix
    }

    pub async fn find_by_id(&self, network_id: ObjectId) -> DaoResult<OverlayNetwork> {
        let sql = format!("SELECT {SELECT_COLS} FROM overlay_networks WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(network_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_network(&row)
    }

    /// List every overlay network across all tenants (used by global block
    /// administration routes).
    pub async fn list_all(&self) -> DaoResult<Vec<OverlayNetwork>> {
        let sql = format!("SELECT {SELECT_COLS} FROM overlay_networks");
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_network).collect()
    }

    /// The tenant's network if it HAS one, without creating it.
    pub async fn find_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Option<OverlayNetwork>> {
        let sql = format!("SELECT {SELECT_COLS} FROM overlay_networks WHERE tenant_id = $1");
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_network).transpose()
    }

    /// FR-134 — every overlay network that has at least one logical zone configured,
    /// used at startup to warn about legacy zones that predate the non-empty gateway rule.
    pub async fn list_with_zones(&self) -> DaoResult<Vec<OverlayNetwork>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_networks \
             WHERE jsonb_array_length(zones) > 0"
        );
        let rows = sqlx::query(&sql)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_network).collect()
    }

    /// Fetch the tenant's overlay network, creating it with the default
    /// CIDR/MTU on first use. Race-safe via `ON CONFLICT (tenant_id) DO NOTHING`:
    /// a losing concurrent insert re-reads the winner's row.
    pub async fn get_or_create(&self, tenant_id: ObjectId) -> DaoResult<OverlayNetwork> {
        if let Some(mut net) = self.find_for_tenant(tenant_id).await? {
            if net.auth_revision == 0 {
                if let Some(id) = net.id {
                    let _ = sqlx::query(
                        "UPDATE overlay_networks \
                         SET auth_revision = 1 \
                         WHERE id = $1 AND auth_revision < 1",
                    )
                    .bind(id)
                    .execute(self.db.pool())
                    .await;
                }
                net.auth_revision = 1;
            }
            return self.ensure_block(net).await;
        }

        let id = ObjectId::new();
        let now = now_ms_truncated();
        let default_max_host = cidr_max_host(OverlayNetwork::DEFAULT_CIDR).map(i64::from);
        let empty_free: Vec<i64> = Vec::new();
        let empty_arr = serde_json::json!([]);

        let sql = format!(
            "INSERT INTO overlay_networks \
                 (id, tenant_id, cidr, next_host, max_host, free_hosts, mtu, acl_mode, \
                  peer_relay_mode, server_links, auth_revision, zones, zone_revision, \
                  vpn_auth_secret, vpn_revision, created_at, updated_at) \
             VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8, $9, 1, $9, 0, NULL, 0, $10, $10) \
             ON CONFLICT (tenant_id) DO NOTHING \
             RETURNING {SELECT_COLS}"
        );
        let inserted = sqlx::query(&sql)
            .bind(id)
            .bind(tenant_id)
            .bind(OverlayNetwork::DEFAULT_CIDR)
            .bind(default_max_host)
            .bind(&empty_free)
            .bind(OverlayNetwork::DEFAULT_MTU as i16)
            .bind(acl_mode_to_str(OverlayAclMode::default()))
            .bind(peer_relay_mode_to_str(PeerRelayMode::default()))
            .bind(&empty_arr)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;

        let created = match inserted {
            Some(row) => row_to_network(&row)?,
            // Lost the create race — the winner's row is now committed; read it back.
            None => self
                .find_for_tenant(tenant_id)
                .await?
                .ok_or(DaoError::NotFound)?,
        };
        self.ensure_block(created).await
    }

    /// P2b — give a VIRGIN network its own block out of the global registry.
    async fn ensure_block(&self, net: OverlayNetwork) -> DaoResult<OverlayNetwork> {
        let Some(prefix) = self.block_prefix else {
            return Ok(net);
        };
        let virgin = net.cidr == OverlayNetwork::DEFAULT_CIDR
            && net.next_host <= 1
            && net.free_hosts.is_empty();
        let Some(network_id) = net.id.filter(|_| virgin) else {
            return Ok(net);
        };

        // A block from an interrupted carve (row inserted, CIDR write lost)
        // is reused rather than leaking a second one.
        let block = match self.blocks.find_assigned_for_network(network_id).await? {
            Some(b) => b,
            None => match self
                .blocks
                .allocate(net.tenant_id, network_id, prefix, 0)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(
                        tenant_id = %net.tenant_id, %network_id, %e,
                        alert = "overlay_block_carve_failed",
                        "overlay blocks: carve FAILED; tenant falls back to the shared \
                         100.64.0.0/10 and will now OVERLAP every other tenant that did \
                         the same — allocate registry space or a wider prefix"
                    );
                    return Ok(net);
                }
            },
        };

        let now = now_ms_truncated();
        let max_host = cidr_max_host(&block.cidr).map(i64::from);
        sqlx::query(
            "UPDATE overlay_networks \
             SET cidr = $2, max_host = $3, updated_at = $4 \
             WHERE id = $1",
        )
        .bind(network_id)
        .bind(&block.cidr)
        .bind(max_host)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        tracing::info!(
            tenant_id = %net.tenant_id, %network_id, cidr = %block.cidr, slot = block.slot,
            "overlay blocks: carved a tenant block"
        );
        let mut net = net;
        net.cidr = block.cidr;
        Ok(net)
    }

    /// P2b — commit a renumber: re-base the network on `new_cidr` and reset
    /// the IPAM cursor to match the freshly-written node addresses.
    pub async fn apply_renumber(
        &self,
        network_id: ObjectId,
        new_cidr: &str,
        next_host: u32,
    ) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let max_host = cidr_max_host(new_cidr).map(i64::from);
        let empty_free: Vec<i64> = Vec::new();
        let res = sqlx::query(
            "UPDATE overlay_networks \
             SET cidr = $2, \
                 next_host = $3, \
                 max_host = $4, \
                 free_hosts = $5, \
                 updated_at = $6 \
             WHERE id = $1",
        )
        .bind(network_id)
        .bind(new_cidr)
        .bind(i64::from(next_host))
        .bind(max_host)
        .bind(&empty_free)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Add, enable or disable the server link between agents `x` and `y`
    /// (replacing any row for the pair), or remove it (`enabled: None`).
    pub async fn set_server_link(
        &self,
        tenant_id: ObjectId,
        x: ObjectId,
        y: ObjectId,
        enabled: Option<bool>,
    ) -> DaoResult<bool> {
        let (a, b) = ServerLink::ordered(x, y);
        self.get_or_create(tenant_id).await?;

        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let row = sqlx::query(
            "SELECT server_links FROM overlay_networks WHERE tenant_id = $1 FOR UPDATE",
        )
        .bind(tenant_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Ok(false);
        };

        let existing_val: serde_json::Value = row.try_get("server_links").map_err(map_pg_err)?;
        let mut links: Vec<ServerLink> = PgDaoHelpers::from_jsonb(existing_val)?;
        links.retain(|link| !(link.a == a && link.b == b));
        if let Some(enabled) = enabled {
            links.push(ServerLink { a, b, enabled });
        }

        let updated_val = PgDaoHelpers::to_jsonb(&links)?;
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_networks \
             SET server_links = $2, \
                 auth_revision = auth_revision + 1, \
                 updated_at = $3 \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(updated_val)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// B3 — atomically increment and return the tenant's `auth_revision`.
    pub async fn bump_auth_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        self.get_or_create(tenant_id).await?;
        let now = now_ms_truncated();
        let rev: i64 = sqlx::query_scalar(
            "UPDATE overlay_networks \
             SET auth_revision = auth_revision + 1, \
                 updated_at = $2 \
             WHERE tenant_id = $1 \
             RETURNING auth_revision",
        )
        .bind(tenant_id)
        .bind(now)
        .fetch_optional(self.db.pool())
        .await
        .map_err(map_pg_err)?
        .ok_or(DaoError::NotFound)?;
        Ok(u64::try_from(rev).unwrap_or(1).max(1))
    }

    /// B3 — read the tenant's current `auth_revision` (1 for a fresh network).
    pub async fn current_auth_revision(&self, tenant_id: ObjectId) -> DaoResult<u64> {
        let net = self.get_or_create(tenant_id).await?;
        Ok(net.auth_revision.max(1))
    }

    /// Atomically persist the tenant's logical `NetworkZone` list and bump both
    /// `zone_revision` and `auth_revision`.
    pub async fn set_network_zones(
        &self,
        tenant_id: ObjectId,
        zones: &[NetworkZone],
    ) -> DaoResult<OverlayNetwork> {
        self.get_or_create(tenant_id).await?;
        let zones_val = PgDaoHelpers::to_jsonb(&zones)?;
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE overlay_networks \
             SET zones = $2, \
                 zone_revision = zone_revision + 1, \
                 auth_revision = auth_revision + 1, \
                 updated_at = $3 \
             WHERE tenant_id = $1 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(zones_val)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_network(&row)
    }

    /// Atomically bump `zone_revision` (and `auth_revision`) on a device
    /// `pinned_zone_id` or gateway mutation so derived region/netmap pushes
    /// carry a strictly newer monotonic revision.
    pub async fn bump_zone_revision(&self, tenant_id: ObjectId) -> DaoResult<OverlayNetwork> {
        self.get_or_create(tenant_id).await?;
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE overlay_networks \
             SET zone_revision = zone_revision + 1, \
                 auth_revision = auth_revision + 1, \
                 updated_at = $2 \
             WHERE tenant_id = $1 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?
            .ok_or(DaoError::NotFound)?;
        row_to_network(&row)
    }

    /// Atomically advance ONLY `zone_revision` (never `auth_revision`) for
    /// dynamic relay backbone endpoint refreshes using a compare-and-swap on
    /// `expected_zone_revision`.
    pub async fn advance_backbone_generation_if_current(
        &self,
        tenant_id: ObjectId,
        expected_zone_revision: u64,
    ) -> DaoResult<Option<OverlayNetwork>> {
        let expected_i64 = i64::try_from(expected_zone_revision)
            .map_err(|_| DaoError::Validation("zone_revision overflow".to_string()))?;
        let now = now_ms_truncated();
        let sql = format!(
            "UPDATE overlay_networks \
             SET zone_revision = zone_revision + 1, \
                 updated_at = $3 \
             WHERE tenant_id = $1 AND zone_revision = $2 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&sql)
            .bind(tenant_id)
            .bind(expected_i64)
            .bind(now)
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_network).transpose()
    }

    pub async fn set_acl_mode(&self, tenant_id: ObjectId, mode: OverlayAclMode) -> DaoResult<bool> {
        self.get_or_create(tenant_id).await?;
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_networks \
             SET acl_mode = $2, \
                 auth_revision = auth_revision + 1, \
                 updated_at = $3 \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(acl_mode_to_str(mode))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// FR-47 P5c — claim a host ordinal, **growing the address space** rather
    /// than refusing when it is full.
    pub async fn allocate_host_or_grow(&self, net: &OverlayNetwork, prefix: u8) -> DaoResult<u32> {
        let Some(network_id) = net.id else {
            return Err(DaoError::NotFound);
        };
        let blocks = self.block_list(net).await;
        match self.allocate_host(network_id, blocks.capacity()).await {
            Ok(h) => return Ok(h),
            // Only exhaustion is worth growing for. A store fault must
            // propagate: carving a block because Postgres hiccuped would spend a
            // globally-unique range on a retryable error.
            Err(DaoError::Validation(_)) => {}
            Err(e) => return Err(e),
        }

        let assigned = self
            .blocks
            .find_assigned_for_network_ordered(network_id)
            .await?;
        if assigned.is_empty() {
            // Legacy network — report exhaustion as-is.
            return self.allocate_host(network_id, blocks.capacity()).await;
        }
        let seq = assigned.len() as u32;
        let block = self
            .blocks
            .allocate(net.tenant_id, network_id, prefix, seq)
            .await?;
        tracing::warn!(
            tenant_id = %net.tenant_id, %network_id, cidr = %block.cidr, seq,
            alert = "overlay_block_grown",
            "overlay blocks: address space GREW — the network filled its previous \
             block(s) and was appended a new range; no existing device changed address"
        );

        let grown = self.block_list(net).await;
        self.allocate_host(network_id, grown.capacity()).await
    }

    /// FR-19 gate 1 — set the tenant's peer-relay posture (`off` | `warn` |
    /// `on` | `auto`).
    pub async fn set_peer_relay_mode(
        &self,
        tenant_id: ObjectId,
        mode: PeerRelayMode,
    ) -> DaoResult<bool> {
        self.get_or_create(tenant_id).await?;
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_networks \
             SET peer_relay_mode = $2, \
                 auth_revision = auth_revision + 1, \
                 updated_at = $3 \
             WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .bind(peer_relay_mode_to_str(mode))
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Claim a host number for `network_id` inside a PostgreSQL row-locked
    /// transaction (`SELECT ... FOR UPDATE`). Prefers a RECYCLED host from
    /// `free_hosts` (FIFO — `free_hosts[1]` first); falls back to incrementing
    /// `next_host <= max_host` when the pool has no eligible entry.
    pub async fn allocate_host(&self, network_id: ObjectId, max_host: u32) -> DaoResult<u32> {
        let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
        let row = sqlx::query(
            "SELECT next_host, max_host, free_hosts \
             FROM overlay_networks \
             WHERE id = $1 \
             FOR UPDATE",
        )
        .bind(network_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let Some(row) = row else {
            return Err(DaoError::NotFound);
        };

        let next_host_i64: i64 = row.try_get("next_host").map_err(map_pg_err)?;
        let _stored_max_host: Option<i64> = row.try_get("max_host").map_err(map_pg_err)?;
        let mut remaining: Vec<i64> = row.try_get("free_hosts").map_err(map_pg_err)?;

        let now = now_ms_truncated();
        let mut pool_changed = false;

        // 1) FIFO pop from `free_hosts` (PostgreSQL `free_hosts[1]`), discarding
        //    any entry above `max_host` (a since-shrunk CIDR).
        while !remaining.is_empty() {
            let candidate = remaining.remove(0);
            pool_changed = true;
            if let Ok(host) = u32::try_from(candidate)
                && host > 0
                && host <= max_host
            {
                sqlx::query(
                    "UPDATE overlay_networks \
                     SET free_hosts = $2, updated_at = $3 \
                     WHERE id = $1",
                )
                .bind(network_id)
                .bind(&remaining)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;
                tx.commit().await.map_err(map_pg_err)?;
                return Ok(host);
            }
            tracing::warn!(
                %network_id,
                host = candidate,
                max_host,
                "overlay ipam: discarding pooled host above the block ceiling \
                 (CIDR shrank since it was released)"
            );
        }

        // 2) Pool empty — bump the monotonic cursor while `next_host <= max_host`.
        if next_host_i64 <= i64::from(max_host) {
            let allocated = u32::try_from(next_host_i64).map_err(|_| {
                DaoError::Validation(format!(
                    "overlay network {network_id} has invalid next_host cursor {next_host_i64}"
                ))
            })?;
            sqlx::query(
                "UPDATE overlay_networks \
                 SET next_host = next_host + 1, \
                     free_hosts = $2, \
                     updated_at = $3 \
                 WHERE id = $1",
            )
            .bind(network_id)
            .bind(&remaining)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(allocated);
        }

        if pool_changed {
            sqlx::query(
                "UPDATE overlay_networks \
                 SET free_hosts = $2, updated_at = $3 \
                 WHERE id = $1",
            )
            .bind(network_id)
            .bind(&remaining)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
            tx.commit().await.map_err(map_pg_err)?;
        }

        Err(DaoError::Validation(format!(
            "overlay network {network_id} exhausted: every host \
             ordinal up to {max_host} is leased (grow the tenant's \
             block or release unused devices)"
        )))
    }

    /// Return a host number to the tenant's free pool so a future join can
    /// recycle it. `true` when the pool actually accepted it.
    pub async fn release_host(&self, network_id: ObjectId, host: u32) -> DaoResult<bool> {
        // Host 0 is the network address and was never issued.
        if host == 0 {
            return Ok(false);
        }
        let max_free_hosts = i32::try_from(OverlayNetwork::MAX_FREE_HOSTS).unwrap_or(i32::MAX);
        let res = sqlx::query(
            "UPDATE overlay_networks \
             SET free_hosts = array_append(free_hosts, $2), \
                 updated_at = NOW() \
             WHERE id = $1 \
               AND next_host > $2 \
               AND cardinality(free_hosts) < $3 \
               AND NOT ($2 = ANY(free_hosts))",
        )
        .bind(network_id)
        .bind(i64::from(host))
        .bind(max_free_hosts)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }
}
