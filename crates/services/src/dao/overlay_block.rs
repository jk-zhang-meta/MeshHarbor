// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use chrono::{DateTime, Utc};
use meshharbor_db::{
    Database,
    connection::OVERLAY_BLOCKS_SINGLE_ASSIGNED_INDEX,
    sqlx::{self, Postgres, Row, Transaction},
};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_remote_control::models::{
    OVERLAY_BLOCK_FIRST_SLOT, OVERLAY_BLOCK_SLOT_COUNT, OVERLAY_KWG_RESERVED_END_SLOT,
    OVERLAY_KWG_RESERVED_FIRST_SLOT, OverlayBlock, OverlayBlockState, block_cidr_for_slot,
    block_next_allocatable_slot, block_slots_for_prefix,
};

use super::base::{DaoError, DaoResult, map_pg_err};

const SELECT_COLS: &str = "id, slot, slots, end_slot, cidr, seq, tenant_id, network_id, state, \
                           released_reason, released_at, created_at, updated_at";

fn state_to_str(state: OverlayBlockState) -> &'static str {
    match state {
        OverlayBlockState::Assigned => "assigned",
        OverlayBlockState::Quarantined => "quarantined",
        OverlayBlockState::Reclaimed => "reclaimed",
    }
}

fn str_to_state(raw: &str) -> DaoResult<OverlayBlockState> {
    match raw {
        "assigned" => Ok(OverlayBlockState::Assigned),
        "quarantined" => Ok(OverlayBlockState::Quarantined),
        "reclaimed" => Ok(OverlayBlockState::Reclaimed),
        other => Err(DaoError::Other(format!(
            "unknown overlay_blocks.state value: {other:?}"
        ))),
    }
}

fn row_to_block(row: &sqlx::postgres::PgRow) -> DaoResult<OverlayBlock> {
    let id: ObjectId = row.try_get("id").map_err(map_pg_err)?;
    let slot_i32: i32 = row.try_get("slot").map_err(map_pg_err)?;
    let slots_i32: i32 = row.try_get("slots").map_err(map_pg_err)?;
    let end_slot_i32: i32 = row.try_get("end_slot").map_err(map_pg_err)?;
    let cidr: String = row.try_get("cidr").map_err(map_pg_err)?;
    let seq_i32: i32 = row.try_get("seq").map_err(map_pg_err)?;
    let tenant_id: ObjectId = row.try_get("tenant_id").map_err(map_pg_err)?;
    let network_id: ObjectId = row.try_get("network_id").map_err(map_pg_err)?;
    let state_raw: String = row.try_get("state").map_err(map_pg_err)?;
    let state = str_to_state(&state_raw)?;
    let released_reason: Option<String> = row.try_get("released_reason").map_err(map_pg_err)?;
    let released_at: Option<DateTime<Utc>> = row.try_get("released_at").map_err(map_pg_err)?;
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(map_pg_err)?;
    let updated_at: DateTime<Utc> = row.try_get("updated_at").map_err(map_pg_err)?;

    Ok(OverlayBlock {
        id: Some(id),
        slot: u32::try_from(slot_i32).unwrap_or(0),
        slots: u32::try_from(slots_i32).unwrap_or(0),
        end_slot: u32::try_from(end_slot_i32).unwrap_or(0),
        cidr,
        seq: u32::try_from(seq_i32).unwrap_or(0),
        tenant_id,
        network_id,
        state,
        released_reason,
        released_at,
        created_at,
        updated_at,
    })
}

/// Fleet-wide slot accounting — see [`OverlayBlockDao::headroom`].
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct BlockHeadroom {
    /// Slots the allocator may ever hand out (the `/10` minus the legacy
    /// `/16` reservation).
    pub total: u32,
    /// Slots below the allocation cursor. Monotonic: never goes down.
    pub used: u32,
    /// Slots inside quarantined blocks — spent and, unless an operator
    /// reclaims them, never re-issued.
    pub burned: u32,
    /// Slots an operator HAS reclaimed. Available again, but only as the
    /// allocator's exhaustion fallback.
    pub reclaimed: u32,
}

/// Fraction of the slot space above which a fresh carve warns.
const REGISTRY_PRESSURE_WARN_PCT: u32 = 80;

/// WARN once the monotonic cursor crosses [`REGISTRY_PRESSURE_WARN_PCT`].
fn warn_if_registry_is_filling(end_slot: u32) {
    let (used, total, pct) = registry_pressure(end_slot);
    if pct >= REGISTRY_PRESSURE_WARN_PCT {
        tracing::warn!(
            used,
            total,
            pct,
            alert = "overlay_block_registry_pressure",
            "overlay blocks: the slot registry is {pct}% consumed; when it is full, new \
             tenants fall back to the shared 100.64.0.0/10 and begin overlapping each \
             other — reclaim quarantined ranges or widen the /10 policy"
        );
    }
}

/// `(used, total, percent)` for a cursor sitting at `end_slot`.
fn registry_pressure(end_slot: u32) -> (u32, u32, u32) {
    let total = OVERLAY_BLOCK_SLOT_COUNT - OVERLAY_BLOCK_FIRST_SLOT;
    let used = end_slot.saturating_sub(OVERLAY_BLOCK_FIRST_SLOT);
    let pct = used.saturating_mul(100) / total.max(1);
    (used, total, pct)
}

/// Multi-org P2b — the GLOBAL registry of overlay address blocks.
///
/// One row per carved range. Unlike every other DAO here this table is
/// deliberately NOT tenant-scoped: its job is to guarantee that two tenants
/// can never be handed overlapping slices of `100.64.0.0/10`, and that
/// guarantee only holds if the uniqueness is global.
#[derive(Clone)]
pub struct OverlayBlockDao {
    db: Database,
}

impl OverlayBlockDao {
    pub fn new(db: &Database) -> Self {
        Self { db: db.clone() }
    }

    /// The first assigned block currently backing `network_id`, if it has one.
    /// Legacy networks (still on the shared `100.64.0.0/10`) have none.
    pub async fn find_assigned_for_network(
        &self,
        network_id: ObjectId,
    ) -> DaoResult<Option<OverlayBlock>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_blocks \
             WHERE network_id = $1 AND state = $2 \
             ORDER BY seq ASC \
             LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(network_id)
            .bind(state_to_str(OverlayBlockState::Assigned))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_block).transpose()
    }

    /// Locate the assigned block for an exact `(network_id, seq)` pair.
    pub async fn find_assigned_for_network_and_seq(
        &self,
        network_id: ObjectId,
        seq: u32,
    ) -> DaoResult<Option<OverlayBlock>> {
        let seq_i32 = i32::try_from(seq)
            .map_err(|_| DaoError::Validation(format!("overlay block seq overflow: {seq}")))?;
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_blocks \
             WHERE network_id = $1 AND seq = $2 AND state = $3 \
             LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(network_id)
            .bind(seq_i32)
            .bind(state_to_str(OverlayBlockState::Assigned))
            .fetch_optional(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_block).transpose()
    }

    /// FR-47 P5b — every ASSIGNED block backing `network_id`, in allocation
    /// order (`seq` ascending). This is the network's address space.
    ///
    /// ⚠️ Sorted on `seq`, never on `slot` or `created_at`.
    pub async fn find_assigned_for_network_ordered(
        &self,
        network_id: ObjectId,
    ) -> DaoResult<Vec<OverlayBlock>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_blocks \
             WHERE network_id = $1 AND state = $2 \
             ORDER BY seq ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(network_id)
            .bind(state_to_str(OverlayBlockState::Assigned))
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_block).collect()
    }

    /// Every block ever carved for a tenant, newest first — the assigned one
    /// plus its quarantined predecessors (the renumber trail).
    pub async fn list_for_tenant(&self, tenant_id: ObjectId) -> DaoResult<Vec<OverlayBlock>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_blocks \
             WHERE tenant_id = $1 \
             ORDER BY slot DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(tenant_id)
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_block).collect()
    }

    /// Carve a fresh block of `prefix` for `(tenant_id, network_id)` at sequence
    /// position `seq`.
    ///
    /// Global slot carving is serialized across pods via PostgreSQL
    /// transaction-scoped advisory lock `pg_advisory_xact_lock(hashtext('overlay_block_carve'))`.
    /// Duplicate-key recovery strictly checks `(network_id, seq)` (never returning
    /// an already-assigned block for a different `seq` under `multi_block=true`).
    pub async fn allocate(
        &self,
        tenant_id: ObjectId,
        network_id: ObjectId,
        prefix: u8,
        seq: u32,
    ) -> DaoResult<OverlayBlock> {
        let slots = block_slots_for_prefix(prefix).ok_or_else(|| {
            DaoError::Validation(format!(
                "unsupported overlay block prefix /{prefix} (supported: /16 … /22)"
            ))
        })?;
        let seq_i32 = i32::try_from(seq)
            .map_err(|_| DaoError::Validation(format!("overlay block seq overflow: {seq}")))?;

        const ATTEMPTS: usize = 8;
        for attempt in 1..=ATTEMPTS {
            let mut tx = self.db.pool().begin().await.map_err(map_pg_err)?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext('overlay_block_carve'))")
                .execute(&mut *tx)
                .await
                .map_err(map_pg_err)?;

            // Idempotent race check under the carve lock: if another pod already
            // assigned `(network_id, seq)`, return that exact block without
            // burning a second slot.
            let existing_sql = format!(
                "SELECT {SELECT_COLS} FROM overlay_blocks \
                 WHERE network_id = $1 AND seq = $2 AND state = $3 \
                 LIMIT 1"
            );
            if let Some(existing) = sqlx::query(&existing_sql)
                .bind(network_id)
                .bind(seq_i32)
                .bind(state_to_str(OverlayBlockState::Assigned))
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_pg_err)?
            {
                tx.commit().await.map_err(map_pg_err)?;
                return row_to_block(&existing);
            }

            let highest_end: i32 =
                sqlx::query_scalar("SELECT COALESCE(MAX(end_slot), 0) FROM overlay_blocks")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_pg_err)?;
            let after = u32::try_from(highest_end)
                .unwrap_or(0)
                .max(OVERLAY_BLOCK_FIRST_SLOT);
            let slot = block_next_allocatable_slot(after, slots);
            let cidr = match block_cidr_for_slot(slot, slots) {
                Some(c) => c,
                // Monotonic space is gone. THIS is the only situation that
                // justifies re-issuing a range an operator has reclaimed —
                // the alternative is handing the tenant no address at all.
                None => {
                    if let Some(b) = self
                        .take_reclaimed_in_tx(&mut tx, tenant_id, network_id, slots, seq_i32)
                        .await?
                    {
                        tx.commit().await.map_err(map_pg_err)?;
                        tracing::warn!(
                            %tenant_id, cidr = %b.cidr, slot = b.slot,
                            "overlay blocks: monotonic space exhausted; re-issued a \
                             RECLAIMED range"
                        );
                        return Ok(b);
                    }
                    return Err(DaoError::Validation(format!(
                        "overlay block space exhausted: no aligned /{prefix} left below \
                         slot {OVERLAY_BLOCK_SLOT_COUNT} (highest allocated end {after}), \
                         and no reclaimed range of that size is available"
                    )));
                }
            };

            let id = ObjectId::new();
            let now = now_ms_truncated();
            let end_slot = slot + slots;
            let insert_sql = format!(
                "INSERT INTO overlay_blocks \
                     (id, slot, slots, end_slot, cidr, seq, tenant_id, network_id, state, \
                      released_reason, released_at, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, NULL, $10, $10) \
                 RETURNING {SELECT_COLS}"
            );
            let insert_res = sqlx::query(&insert_sql)
                .bind(id)
                .bind(slot as i32)
                .bind(slots as i32)
                .bind(end_slot as i32)
                .bind(&cidr)
                .bind(seq_i32)
                .bind(tenant_id)
                .bind(network_id)
                .bind(state_to_str(OverlayBlockState::Assigned))
                .bind(now)
                .fetch_one(&mut *tx)
                .await;

            match insert_res {
                Ok(row) => {
                    tx.commit().await.map_err(map_pg_err)?;
                    warn_if_registry_is_filling(end_slot);
                    return row_to_block(&row);
                }
                Err(err) => {
                    let dao_err = map_pg_err(err);
                    // Drop the aborted TX before any recovery read or retry.
                    drop(tx);
                    if dao_err.is_duplicate_key() && attempt < ATTEMPTS {
                        // CodexDesign-1 P0.6: recover ONLY by `(network_id, seq)` or
                        // retry carving on a slot collision; NEVER return an already-
                        // assigned block for a different `seq` under `multi_block=true`.
                        if let Some(existing) = self
                            .find_assigned_for_network_and_seq(network_id, seq)
                            .await?
                        {
                            return Ok(existing);
                        }
                        if dao_err.is_duplicate_key_on(OVERLAY_BLOCKS_SINGLE_ASSIGNED_INDEX) {
                            if seq == 0
                                && let Some(existing) =
                                    self.find_assigned_for_network(network_id).await?
                            {
                                return Ok(existing);
                            }
                            return Err(dao_err);
                        }
                        if dao_err.is_duplicate_key_on("uq_overlay_blocks_slot") {
                            tracing::debug!(
                                %tenant_id, slot, attempt, %dao_err,
                                "overlay block: slot taken; re-allocating"
                            );
                            continue;
                        }
                    }
                    return Err(dao_err);
                }
            }
        }
        Err(DaoError::Validation(
            "overlay block allocation lost too many races; try again".to_string(),
        ))
    }

    /// The range [`Self::allocate`] would hand out RIGHT NOW for `prefix`,
    /// without consuming it — the dry-run's view.
    pub async fn preview_next_cidr(&self, prefix: u8) -> DaoResult<String> {
        let slots = block_slots_for_prefix(prefix).ok_or_else(|| {
            DaoError::Validation(format!(
                "unsupported overlay block prefix /{prefix} (supported: /16 … /22)"
            ))
        })?;
        let after = self.highest_end_slot().await?.max(OVERLAY_BLOCK_FIRST_SLOT);
        let slot = block_next_allocatable_slot(after, slots);
        block_cidr_for_slot(slot, slots).ok_or_else(|| {
            DaoError::Validation(format!(
                "overlay block space exhausted: no aligned /{prefix} left below \
                 slot {OVERLAY_BLOCK_SLOT_COUNT} (highest allocated end {after})"
            ))
        })
    }

    /// Exhaustion fallback — take over a RECLAIMED row of exactly `slots`
    /// inside the caller's advisory-locked allocation transaction.
    async fn take_reclaimed_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: ObjectId,
        network_id: ObjectId,
        slots: u32,
        seq: i32,
    ) -> DaoResult<Option<OverlayBlock>> {
        let candidate_id: Option<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM overlay_blocks \
             WHERE state = $1 AND slots = $2 \
               AND NOT (slot < $3 AND end_slot > $4) \
             ORDER BY slot ASC \
             LIMIT 1 \
             FOR UPDATE",
        )
        .bind(state_to_str(OverlayBlockState::Reclaimed))
        .bind(slots as i32)
        .bind(OVERLAY_KWG_RESERVED_END_SLOT as i32)
        .bind(OVERLAY_KWG_RESERVED_FIRST_SLOT as i32)
        .fetch_optional(&mut **tx)
        .await
        .map_err(map_pg_err)?;

        let Some(id) = candidate_id else {
            return Ok(None);
        };

        let now = now_ms_truncated();
        let update_sql = format!(
            "UPDATE overlay_blocks \
             SET state = $2, \
                 tenant_id = $3, \
                 network_id = $4, \
                 released_reason = NULL, \
                 released_at = NULL, \
                 seq = $5, \
                 updated_at = $6 \
             WHERE id = $1 AND state = $7 \
             RETURNING {SELECT_COLS}"
        );
        let row = sqlx::query(&update_sql)
            .bind(id)
            .bind(state_to_str(OverlayBlockState::Assigned))
            .bind(tenant_id)
            .bind(network_id)
            .bind(seq)
            .bind(now)
            .bind(state_to_str(OverlayBlockState::Reclaimed))
            .fetch_optional(&mut **tx)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_block).transpose()
    }

    /// Mark a QUARANTINED block reclaimable — see
    /// [`OverlayBlockState::Reclaimed`]. Refuses anything not currently
    /// quarantined, so an assigned block can never be reclaimed by mistake.
    pub async fn reclaim(&self, block_id: ObjectId, reason: &str) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_blocks \
             SET state = $2, \
                 released_reason = $3, \
                 updated_at = $4 \
             WHERE id = $1 AND state = $5",
        )
        .bind(block_id)
        .bind(state_to_str(OverlayBlockState::Reclaimed))
        .bind(reason)
        .bind(now)
        .bind(state_to_str(OverlayBlockState::Quarantined))
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Every quarantined row, oldest release first — the reclaim candidate
    /// list, which the route then filters by age and live occupancy.
    pub async fn list_quarantined(&self) -> DaoResult<Vec<OverlayBlock>> {
        let sql = format!(
            "SELECT {SELECT_COLS} FROM overlay_blocks \
             WHERE state = $1 \
             ORDER BY released_at ASC NULLS FIRST"
        );
        let rows = sqlx::query(&sql)
            .bind(state_to_str(OverlayBlockState::Quarantined))
            .fetch_all(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_block).collect()
    }

    /// Retire a block: it stops backing its network and its slots are never
    /// handed out again. `reason` lands in the row for the audit trail.
    pub async fn quarantine(&self, block_id: ObjectId, reason: &str) -> DaoResult<bool> {
        let now = now_ms_truncated();
        let res = sqlx::query(
            "UPDATE overlay_blocks \
             SET state = $2, \
                 released_reason = $3, \
                 released_at = $4, \
                 updated_at = $4 \
             WHERE id = $1",
        )
        .bind(block_id)
        .bind(state_to_str(OverlayBlockState::Quarantined))
        .bind(reason)
        .bind(now)
        .execute(self.db.pool())
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    /// Fleet-wide slot accounting for the block space.
    pub async fn headroom(&self) -> DaoResult<BlockHeadroom> {
        let row = sqlx::query(
            "SELECT \
                 COALESCE(MAX(end_slot), 0)::bigint AS max_end_slot, \
                 COALESCE(SUM(CASE WHEN state = $1 THEN slots ELSE 0 END), 0)::bigint AS burned, \
                 COALESCE(SUM(CASE WHEN state = $2 THEN slots ELSE 0 END), 0)::bigint AS reclaimed \
             FROM overlay_blocks",
        )
        .bind(state_to_str(OverlayBlockState::Quarantined))
        .bind(state_to_str(OverlayBlockState::Reclaimed))
        .fetch_one(self.db.pool())
        .await
        .map_err(map_pg_err)?;

        let max_end_i64: i64 = row.try_get("max_end_slot").map_err(map_pg_err)?;
        let burned_i64: i64 = row.try_get("burned").map_err(map_pg_err)?;
        let reclaimed_i64: i64 = row.try_get("reclaimed").map_err(map_pg_err)?;
        let cursor = u32::try_from(max_end_i64)
            .unwrap_or(0)
            .max(OVERLAY_BLOCK_FIRST_SLOT);

        Ok(BlockHeadroom {
            total: OVERLAY_BLOCK_SLOT_COUNT - OVERLAY_BLOCK_FIRST_SLOT,
            used: cursor - OVERLAY_BLOCK_FIRST_SLOT,
            burned: u32::try_from(burned_i64).unwrap_or(u32::MAX),
            reclaimed: u32::try_from(reclaimed_i64).unwrap_or(u32::MAX),
        })
    }

    /// Highest `slot + slots` in the registry, or 0 when it is empty.
    async fn highest_end_slot(&self) -> DaoResult<u32> {
        let top: i32 = sqlx::query_scalar("SELECT COALESCE(MAX(end_slot), 0) FROM overlay_blocks")
            .fetch_one(self.db.pool())
            .await
            .map_err(map_pg_err)?;
        Ok(u32::try_from(top).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registry holds 4 032 slots above the legacy reserve, and the whole
    /// point of the warning is to fire BEFORE the fallback-to-shared-/10 path
    /// starts handing overlapping ranges out. Pin both ends of the threshold.
    #[test]
    fn registry_pressure_crosses_at_the_documented_threshold() {
        let total = OVERLAY_BLOCK_SLOT_COUNT - OVERLAY_BLOCK_FIRST_SLOT;
        assert_eq!(total, 4032, "the slot space these percentages describe");

        // An empty registry is 0%, and the first carve does not warn.
        assert_eq!(registry_pressure(OVERLAY_BLOCK_FIRST_SLOT).2, 0);
        assert!(registry_pressure(OVERLAY_BLOCK_FIRST_SLOT + 1).2 < REGISTRY_PRESSURE_WARN_PCT);

        let at = OVERLAY_BLOCK_FIRST_SLOT + (total * REGISTRY_PRESSURE_WARN_PCT).div_ceil(100);
        assert_eq!(registry_pressure(at - 1).2, REGISTRY_PRESSURE_WARN_PCT - 1);
        assert!(registry_pressure(at).2 >= REGISTRY_PRESSURE_WARN_PCT);
        assert_eq!(registry_pressure(OVERLAY_BLOCK_SLOT_COUNT).2, 100);
    }

    /// A cursor below the reserve (an empty registry reports 0, not 64) must
    /// not underflow into a bogus "100%" that cries wolf on a fresh install.
    #[test]
    fn registry_pressure_does_not_underflow_below_the_reserve() {
        assert_eq!(registry_pressure(0), (0, 4032, 0));
    }
}
