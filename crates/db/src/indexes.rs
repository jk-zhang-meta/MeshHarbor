// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use std::time::Duration;

use mongodb::{
    Database, IndexModel,
    options::{Collation, CollationStrength, IndexOptions},
};
use serde::Serialize;
use tracing::{debug, error, info};

/// The public account identity is case-insensitive email, including all writers.
pub fn email_identity_collation() -> Collation {
    Collation::builder()
        .locale("en")
        .strength(CollationStrength::Secondary)
        .build()
}

/// A pre-creation operation on a collection — applied before that
/// collection's indexes are created, in plan order.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IndexOp {
    /// `dropIndex`, tolerating both "index not found" (27) and "collection not
    /// found" (26); anything else is an error.
    DropIndexIfPresent {
        index: &'static str,
        /// Logged when applied — the one line a reader of the boot log needs.
        why: &'static str,
    },
    /// Verify via `listIndexes` that `index` is specifically a legacy single-field
    /// MongoDB text index (`key: { _fts: "text", _ftsx: 1 }`, `weights: { <field>: >0 }`)
    /// before dropping it; refuse loudly if an unrelated or non-text index carries
    /// that name. Tolerates missing collection (26) and missing index (27).
    DropTextIndexIfPresent {
        index: &'static str,
        field: &'static str,
        /// Logged when applied — the one line a reader of the boot log needs.
        why: &'static str,
    },
    /// Modify an existing single-field TTL index's `expireAfterSeconds` in
    /// place via `collMod`, tolerating a missing collection (26) or absent
    /// index cleanly, and failing explicitly if a non-TTL, differently named,
    /// custom-option, or unrecognized-TTL index occupies the same key.
    UpdateTtlIfPresent {
        /// Recognized legacy/default index name (e.g. `"created_at_1"`, `"ts_1"`, `"at_1"`).
        /// When non-empty, an existing index with a different name is refused.
        expected_name: &'static str,
        keys: bson::Document,
        /// Legacy `expireAfterSeconds` values explicitly permitted to migrate
        /// to `expire_after_secs`. Any other existing value (besides
        /// `expire_after_secs`, which skips idempotently) fails loudly before
        /// issuing `collMod`.
        expected_legacy_ttls_secs: &'static [u64],
        expire_after_secs: u64,
        /// Logged when applied — the one line a reader of the boot log needs.
        why: &'static str,
    },
}

/// One collection's index set.
#[derive(Debug, Clone, Serialize)]
pub struct IndexSet {
    pub collection: &'static str,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_ops: Vec<IndexOp>,
    pub indexes: Vec<IndexModel>,
}

/// Every index the app relies on, as data, in the order they are applied.
///
/// FR-69: this is what the composition baseline records and what
/// [`ensure_indexes`] applies — the two cannot drift, because the second is
/// defined in terms of the first. Modules contribute their own sets from P1
/// on; until then this one plan holds them all.
#[derive(Debug, Clone, Serialize)]
pub struct IndexPlan {
    pub multi_block: bool,
    pub sets: Vec<IndexSet>,
}

fn set(collection: &'static str, indexes: Vec<IndexModel>) -> IndexSet {
    IndexSet {
        collection,
        pre_ops: Vec::new(),
        indexes,
    }
}

/// Create every index the app relies on — [`index_plan`], applied in order.
///
/// `multi_block` (FR-47 P5c) selects between two mutually exclusive schemas
/// for `overlay_blocks`:
///
/// * `false` — the partial-unique index on `network_id` is created, enforcing
///   **one assigned block per network**. This is the shipped default and the
///   pre-P5c behaviour.
/// * `true` — that index is **dropped** if present and never created, because
///   it *is* the invariant multi-block removes.
///
/// ⚠️ Passing `true` is a one-way door in practice. Once a network holds two
/// assigned blocks, going back to `false` cannot recreate the index — Mongo
/// refuses it on the duplicate `network_id` — and the boot would fail loudly
/// rather than silently run without the guard. That is the intended failure:
/// a uniqueness guard that quietly gives up is worse than one that stops you.
pub async fn ensure_indexes(db: &Database, multi_block: bool) -> Result<(), mongodb::error::Error> {
    apply_index_sets(db, &index_plan(multi_block).sets).await?;
    info!("All indexes ensured");
    Ok(())
}

/// Apply index sets in order: each set's pre-ops, then its indexes.
///
/// FR-69 — the host calls this a second time with the module crates' sets
/// (`meshharbor_core::Module::indexes`), after the core plan above.
pub async fn apply_index_sets(
    db: &Database,
    sets: &[IndexSet],
) -> Result<(), mongodb::error::Error> {
    for entry in sets {
        for op in &entry.pre_ops {
            apply_op(db, entry.collection, op).await?;
        }
        create_indexes(db, entry.collection, entry.indexes.clone()).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TtlMigrationAction {
    SkipAbsent,
    SkipAlreadyMatches {
        name: String,
    },
    Update {
        name: String,
        current_secs: u64,
        target_secs: u64,
    },
}

fn bson_integer_value(v: &bson::Bson) -> Option<i64> {
    match v {
        bson::Bson::Int32(n) => Some(i64::from(*n)),
        bson::Bson::Int64(n) => Some(*n),
        bson::Bson::Double(f) if f.is_finite() && f.fract() == 0.0 => {
            if *f >= i64::MIN as f64 && *f <= i64::MAX as f64 {
                Some(*f as i64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn index_keys_equal(existing: &bson::Document, expected: &bson::Document) -> bool {
    if existing.len() != expected.len() {
        return false;
    }
    existing
        .iter()
        .zip(expected.iter())
        .all(|((k1, v1), (k2, v2))| {
            k1 == k2
                && (v1 == v2
                    || match (bson_integer_value(v1), bson_integer_value(v2)) {
                        (Some(a), Some(b)) => a == b,
                        _ => false,
                    })
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TextIndexDropAction {
    SkipAbsent,
    Drop { name: String },
}

fn plan_text_index_drop(
    collection: &str,
    existing: &[IndexModel],
    index: &str,
    expected_field: &str,
) -> Result<TextIndexDropAction, String> {
    let matching: Vec<&IndexModel> = existing
        .iter()
        .filter(|idx| idx.options.as_ref().and_then(|o| o.name.as_deref()) == Some(index))
        .collect();
    if matching.is_empty() {
        return Ok(TextIndexDropAction::SkipAbsent);
    }
    if matching.len() > 1 {
        return Err(format!(
            "cannot drop text index '{index}' on collection '{collection}': found {} indexes with that name",
            matching.len()
        ));
    }
    let idx = matching[0];
    let is_legacy_text_keys = idx.keys.len() == 2
        && idx.keys.get_str("_fts").ok() == Some("text")
        && idx.keys.get("_ftsx").and_then(bson_integer_value) == Some(1);
    if !is_legacy_text_keys {
        return Err(format!(
            "cannot drop index '{index}' on collection '{collection}': expected legacy text index keys {{ _fts: \"text\", _ftsx: 1 }}, observed {}; refusing to drop unrelated index",
            idx.keys
        ));
    }
    let Some(opts) = idx.options.as_ref() else {
        return Err(format!(
            "cannot drop index '{index}' on collection '{collection}': missing index options/weights; refusing to drop unrelated index"
        ));
    };
    if opts.unique == Some(true)
        || opts.partial_filter_expression.is_some()
        || opts.expire_after.is_some()
    {
        return Err(format!(
            "cannot drop index '{index}' on collection '{collection}': unexpected index options (unique/partialFilterExpression/expireAfterSeconds); refusing to drop unrelated index"
        ));
    }
    let Some(weights) = opts.weights.as_ref() else {
        return Err(format!(
            "cannot drop index '{index}' on collection '{collection}': missing text index weights for '{expected_field}'; refusing to drop unrelated index"
        ));
    };
    let has_expected_weight = weights.len() == 1
        && weights
            .get(expected_field)
            .and_then(bson_integer_value)
            .is_some_and(|w| w > 0);
    if !has_expected_weight {
        return Err(format!(
            "cannot drop index '{index}' on collection '{collection}': text index weights {weights} do not match expected field '{expected_field}'; refusing to drop unrelated index"
        ));
    }
    Ok(TextIndexDropAction::Drop {
        name: index.to_string(),
    })
}

fn plan_ttl_update(
    collection: &str,
    existing: &[IndexModel],
    expected_name: &str,
    keys: &bson::Document,
    expected_legacy_ttls_secs: &[u64],
    expire_after_secs: u64,
) -> Result<TtlMigrationAction, String> {
    if keys.len() != 1 {
        return Err(format!(
            "cannot update TTL on collection '{collection}': expected a single-field index key, got {keys}"
        ));
    }
    if i64::try_from(expire_after_secs).is_err() {
        return Err(format!(
            "cannot update TTL on collection '{collection}': expire_after_secs={expire_after_secs} exceeds i64::MAX"
        ));
    }

    let matching: Vec<&IndexModel> = existing
        .iter()
        .filter(|idx| index_keys_equal(&idx.keys, keys))
        .collect();

    if matching.is_empty() {
        if !expected_name.is_empty()
            && let Some(conflict) = existing.iter().find(|idx| {
                idx.options.as_ref().and_then(|o| o.name.as_deref()) == Some(expected_name)
            })
        {
            return Err(format!(
                "cannot update TTL on collection '{collection}': index named '{expected_name}' exists with unexpected keys {} instead of {keys}; refusing automatic migration",
                conflict.keys
            ));
        }
        return Ok(TtlMigrationAction::SkipAbsent);
    }
    if matching.len() > 1 {
        return Err(format!(
            "cannot update TTL on collection '{collection}' for key {keys}: found {} matching indexes; refusing ambiguous collMod",
            matching.len()
        ));
    }

    let idx = matching[0];
    let Some(opts) = idx.options.as_ref() else {
        return Err(format!(
            "cannot update TTL on collection '{collection}' for key {keys}: existing index has no options (not a TTL index); refusing destructive drop"
        ));
    };
    let Some(name) = opts.name.as_deref().filter(|n| !n.is_empty()) else {
        return Err(format!(
            "cannot update TTL on collection '{collection}' for key {keys}: existing index has no name"
        ));
    };
    if !expected_name.is_empty() && name != expected_name {
        return Err(format!(
            "cannot update TTL on collection '{collection}' for key {keys}: existing index name '{name}' does not match expected legacy name '{expected_name}'; refusing automatic migration"
        ));
    }

    let Some(current_ttl) = opts.expire_after else {
        return Err(format!(
            "cannot update TTL on collection '{collection}' index '{name}' (key {keys}): existing index is not a TTL index (missing expireAfterSeconds); refusing destructive drop"
        ));
    };

    if opts.unique == Some(true)
        || opts.sparse == Some(true)
        || opts.partial_filter_expression.is_some()
        || opts.collation.is_some()
        || opts.hidden == Some(true)
        || opts.weights.is_some()
    {
        return Err(format!(
            "cannot update TTL on collection '{collection}' index '{name}' (key {keys}): existing TTL index has unexpected options (unique/sparse/partialFilterExpression/collation/hidden/weights); refusing automatic migration"
        ));
    }

    let target = Duration::from_secs(expire_after_secs);
    if current_ttl == target {
        return Ok(TtlMigrationAction::SkipAlreadyMatches {
            name: name.to_string(),
        });
    }

    if current_ttl.subsec_nanos() != 0
        || !expected_legacy_ttls_secs.contains(&current_ttl.as_secs())
    {
        return Err(format!(
            "cannot update TTL on collection '{collection}' index '{name}' (key {keys}): \
             existing expireAfterSeconds={}s is neither the target ({expire_after_secs}s) \
             nor a recognized legacy TTL ({expected_legacy_ttls_secs:?}); refusing automatic \
             migration to avoid silently shortening or overwriting a custom retention policy",
            current_ttl.as_secs()
        ));
    }

    Ok(TtlMigrationAction::Update {
        name: name.to_string(),
        current_secs: current_ttl.as_secs(),
        target_secs: expire_after_secs,
    })
}

fn verify_ttl_updated(
    collection: &str,
    after: &[IndexModel],
    expected_name: &str,
    keys: &bson::Document,
    expire_after_secs: u64,
) -> Result<(), String> {
    let target = Duration::from_secs(expire_after_secs);
    let found = after.iter().find(|idx| {
        index_keys_equal(&idx.keys, keys)
            && idx
                .options
                .as_ref()
                .and_then(|o| o.name.as_deref())
                == Some(expected_name)
    });
    match found {
        Some(idx) => {
            let actual = idx.options.as_ref().and_then(|o| o.expire_after);
            if actual == Some(target) {
                Ok(())
            } else {
                Err(format!(
                    "TTL verification failed after collMod on collection '{collection}' index '{expected_name}': expected {expire_after_secs}s, observed {actual:?}"
                ))
            }
        }
        None => Err(format!(
            "TTL verification failed after collMod on collection '{collection}': index '{expected_name}' (key {keys}) not found in post-collMod listIndexes"
        )),
    }
}

async fn list_collection_indexes(
    db: &Database,
    collection: &str,
) -> Result<Vec<IndexModel>, mongodb::error::Error> {
    let coll = db.collection::<bson::Document>(collection);
    let mut cursor = match coll.list_indexes().await {
        Ok(c) => c,
        Err(e)
            if matches!(
                &*e.kind,
                mongodb::error::ErrorKind::Command(c) if c.code == 26
            ) =>
        {
            // NamespaceNotFound (26): fresh database / collection does not exist yet.
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    while cursor.advance().await? {
        out.push(cursor.deserialize_current()?);
    }
    Ok(out)
}

async fn apply_op(
    db: &Database,
    collection: &str,
    op: &IndexOp,
) -> Result<(), mongodb::error::Error> {
    match op {
        IndexOp::DropIndexIfPresent { index, why } => {
            // Two "nothing to drop" outcomes, and BOTH are normal — tolerating
            // only one of them is a bug this cost a test run to find:
            //
            //   * IndexNotFound (27)     — the collection exists without the
            //     index (a deployment that already ran with the op applied).
            //   * NamespaceNotFound (26) — the collection does not exist AT
            //     ALL, which is every fresh database, including every test
            //     database.
            //
            // 26 is the one that is easy to miss, because it never happens on
            // the deployment you are looking at while developing.
            if let Err(e) = db
                .collection::<bson::Document>(collection)
                .drop_index(*index)
                .await
                && !matches!(
                    &*e.kind,
                    mongodb::error::ErrorKind::Command(c) if c.code == 27 || c.code == 26
                )
            {
                return Err(e);
            }
            info!("{collection}: {why}");
            Ok(())
        }
        IndexOp::DropTextIndexIfPresent { index, field, why } => {
            let existing = list_collection_indexes(db, collection).await?;
            match plan_text_index_drop(collection, &existing, index, field)
                .map_err(mongodb::error::Error::custom)?
            {
                TextIndexDropAction::SkipAbsent => {
                    debug!(
                        collection,
                        index,
                        field,
                        "legacy text index not present; skipping drop"
                    );
                    Ok(())
                }
                TextIndexDropAction::Drop { name } => {
                    if let Err(e) = db
                        .collection::<bson::Document>(collection)
                        .drop_index(&name)
                        .await
                        && !matches!(
                            &*e.kind,
                            mongodb::error::ErrorKind::Command(c) if c.code == 27 || c.code == 26
                        )
                    {
                        return Err(e);
                    }
                    info!(collection, index = %name, field, "{collection}: {why}");
                    Ok(())
                }
            }
        }
        IndexOp::UpdateTtlIfPresent {
            expected_name,
            keys,
            expected_legacy_ttls_secs,
            expire_after_secs,
            why,
        } => {
            let existing = list_collection_indexes(db, collection).await?;
            match plan_ttl_update(
                collection,
                &existing,
                expected_name,
                keys,
                expected_legacy_ttls_secs,
                *expire_after_secs,
            )
            .map_err(mongodb::error::Error::custom)?
            {
                TtlMigrationAction::SkipAbsent => {
                    debug!(
                        collection,
                        %keys,
                        expire_after_secs,
                        "TTL index not yet present; skipping collMod (create_indexes will create it)"
                    );
                    Ok(())
                }
                TtlMigrationAction::SkipAlreadyMatches { name } => {
                    debug!(
                        collection,
                        index = %name,
                        expire_after_secs,
                        "TTL index already has target expireAfterSeconds; skipping collMod"
                    );
                    Ok(())
                }
                TtlMigrationAction::Update {
                    name,
                    current_secs,
                    target_secs,
                } => {
                    db.run_command(bson::doc! {
                        "collMod": collection,
                        "index": {
                            "name": &name,
                            "expireAfterSeconds": target_secs as i64,
                        }
                    })
                    .await?;
                    let after = list_collection_indexes(db, collection).await?;
                    verify_ttl_updated(collection, &after, &name, keys, target_secs)
                        .map_err(mongodb::error::Error::custom)?;
                    info!(
                        collection,
                        index = %name,
                        old_ttl_secs = current_secs,
                        new_ttl_secs = target_secs,
                        "{collection}: {why}"
                    );
                    Ok(())
                }
            }
        }
    }
}

/// The plan: every collection's index set, in application order.
pub fn index_plan(multi_block: bool) -> IndexPlan {
    let mut sets: Vec<IndexSet> = Vec::new();

    // Tenants
    sets.push(set(
        "tenants",
        vec![
            index_unique(bson::doc! { "slug": 1 }),
            index(bson::doc! { "owner_id": 1 }),
        ],
    ));

    // Users
    sets.push(set(
        "users",
        vec![
            index_unique(bson::doc! { "email": 1 }),
            IndexModel::builder()
                .keys(bson::doc! { "email": 1 })
                .options(
                    IndexOptions::builder()
                        .name("email_identity_ci".to_owned())
                        .unique(true)
                        .collation(email_identity_collation())
                        .build(),
                )
                .build(),
            // Expiry is checked in CAS. NEVER TTL-index user documents.
            IndexModel::builder()
                .keys(bson::doc! { "pending_email_change.request_id": 1 })
                .options(IndexOptions::builder().unique(true).sparse(true).build())
                .build(),
            index_unique(bson::doc! { "username": 1 }),
            index_text(bson::doc! { "display_name": "text", "username": "text" }),
            // FR-88 P1a — the activation view reads sign-ups by creation
            // window (`UserDao::signups_between`: a range on `created_at`,
            // sorted by it). Users are core, so the index is the core plan's.
            index(bson::doc! { "created_at": 1 }),
        ],
    ));

    // Explicit device-share ledger. Expiry is checked synchronously; do not TTL-delete audit history.
    sets.push(set(
        "device_share_grants",
        vec![
            index(bson::doc! {"recipient_user_id":1,"device_id":1,"revoked_at":1,"expires_at":1}),
            index(bson::doc! {"owner_user_id":1,"created_at":-1,"_id":-1}),
            index(bson::doc! {"recipient_user_id":1,"created_at":-1,"_id":-1}),
        ],
    ));

    // Tenant Members
    sets.push(set(
        "tenant_members",
        vec![
            index_unique(bson::doc! { "tenant_id": 1, "user_id": 1 }),
            index(bson::doc! { "user_id": 1 }),
        ],
    ));

    // Roles
    sets.push(set(
        "roles",
        vec![
            index_unique(bson::doc! { "tenant_id": 1, "name": 1 }),
            index(bson::doc! { "tenant_id": 1, "position": 1 }),
        ],
    ));

    // FR-69 P3 — `rooms`, `room_members`, `messages`, `reactions`, `files`
    // and `custom_emojis` are the `chat` module's: their sets live in
    // `meshharbor_mod_chat::ChatState::indexes`.

    // FR-69 P4 — `recordings` and `call_sessions` are the `conference`
    // module's: their sets live in `meshharbor_mod_conference::ConferenceState::indexes`.

    // Invites
    sets.push(set(
        "invites",
        vec![
            index_unique(bson::doc! { "code": 1 }),
            index(bson::doc! { "tenant_id": 1, "status": 1 }),
        ],
    ));

    // Consent requests (Phase 4 — owner email/push consent). Unique capability
    // token; lookup by session; TTL-swept at `expires_at` (expireAfterSeconds=0
    // ⇒ the doc's own date is the expiry).
    // FR-69 P5a — `consent_requests` is the `fleet` module's
    // (`meshharbor_mod_fleet::FleetState::indexes`).

    // Background Tasks
    sets.push(set(
        "background_tasks",
        vec![
            index(bson::doc! { "tenant_id": 1, "user_id": 1, "status": 1 }),
            index_ttl(bson::doc! { "expires_at": 1 }, 0),
        ],
    ));

    // Notifications
    sets.push(set(
        "notifications",
        vec![
            index(bson::doc! { "user_id": 1, "is_read": 1, "created_at": -1 }),
            index(bson::doc! { "tenant_id": 1, "user_id": 1 }),
        ],
    ));

    // FR-69 P2 — `subscribers`, `newsletter_issues` and `newsletter_sends`
    // are the `saas` module's: their sets live in
    // `meshharbor_mod_saas::SaasState::indexes` and the host applies them
    // after this plan.

    // Activation Codes
    sets.push(set(
        "activation_codes",
        vec![
            index(bson::doc! { "user_id": 1 }),
            // TTL: auto-expire when valid_to passes
            index_ttl(bson::doc! { "valid_to": 1 }, 0),
        ],
    ));

    // FR-69 P5a — `agents`, `agent_crashes`, `enrollment_keys`,
    // `enrollment_key_uses`, `exec_audit`, `config_audit` and `agent_logs` are
    // the `fleet` module's: their sets live in
    // `meshharbor_mod_fleet::FleetState::indexes`.
    // FR-69 P6 — `remote_sessions` (both sets) and `remote_audit` are the
    // `remote` module's: `meshharbor_mod_remote::RemoteState::indexes`.

    // Remote-control agent crash reports — 90-day TTL on
    // `reported_at` (server clock). Compound index drives the admin
    // UI query: "last N crashes for this agent in this tenant",
    // sorted by client-supplied `crashed_at_unix` desc. See
    // `meshharbor_remote_control::models::AgentCrashRecord` for the
    // shape (defined by the crash-report plan).

    // FR-69 P7a — `tunnel_clients`, `overlay_networks`, `overlay_blocks` (both
    // `multi_block` plans), `overlay_nodes`, `tunnel_policies`, `tunnel_audit`
    // (both sets), `key_rotation_audit`, `peer_relay_audit`, `ssh_audit` and
    // `ssh_activity` are the `network` module's: their sets live in
    // `meshharbor_mod_network::NetworkState::indexes_for`.

    // Single-use token ledger (`_id` = the token's jti, so uniqueness is the
    // primary key and a claim is one insert). Rows expire an hour after use —
    // past every 10-minute enrollment token's lifetime, so a replay always
    // finds its record, while the ledger stays bounded.
    sets.push(set(
        "used_tokens",
        vec![index_ttl(bson::doc! { "used_at": 1 }, 60 * 60)],
    ));

    sets.push(set(
        "native_user_sessions",
        vec![
            index(bson::doc! { "user_id": 1, "revoked_at": 1 }),
            index_ttl(bson::doc! { "expires_at": 1 }, 0),
        ],
    ));

    sets.push(set(
        "native_handoff_tickets",
        vec![
            index_unique(bson::doc! { "ticket_hash": 1 }),
            index(bson::doc! { "native_sid": 1 }),
            index_ttl(bson::doc! { "expires_at": 1 }, 0),
        ],
    ));

    // FR-51 P2 — reusable ephemeral enrollment keys. `jti` is the value the
    // atomic use-claim is keyed by; unique GLOBALLY (jtis are uuid4, and a
    // cross-tenant collision would let one org's claim decrement another's
    // ceiling). No TTL: a dead key is a record until pruning is decided
    // explicitly (P4).

    // Fleet-RPC audit log — 30-day retention (owned by `fleet` module). Every
    // exec ATTEMPT lands here, allowed or denied, so the (tenant_id, at) index
    // backs the org-wide "what ran on my fleet?" view, (agent_id, at) backs
    // per-device console history, and (tenant_id, user_id, at) answers "what
    // did this person run?" during an incident review.

    // Centralized log batches (rc.58) — 3-day TTL on `created_at` (owned by
    // `fleet` module). The compound tenant+agent+created_at index drives the
    // admin UI query "last N batches for this agent". The unused full-text
    // index on `lines.msg` is dropped via pre-op to reduce write amplification
    // and WiredTiger cache pressure.

    // ── Observability / analytics (stats PR-1) ────────────────────────────
    // Sample collections use deterministic string `_id`s ("{key}:{bucket}")
    // so every writer is an idempotent upsert — that, not a lease, is what
    // makes the 2-pod deployment race-free. Raw samples are short-TTL; the
    // rollup task compacts them into _1h (90 d) and _1d (730 d).

    // Relay-PoP samples, one per region per 30 s poll tick (both pods write
    // the same bucket id). `{region, ts}` backs the history queries.
    sets.push(set(
        "stats_relay",
        vec![
            index(bson::doc! { "region": 1, "ts": 1 }),
            index_ttl(bson::doc! { "ts": 1 }, 7 * 24 * 60 * 60),
        ],
    ));

    // FR-20 — the cost ledger. One bucket per (tenant, meter, minute), with a
    // deterministic `_id` so both pods `$inc` the same document.
    //
    // ⚠ 7-day raw retention like its siblings: the durable record is the
    // rollup (`_1h` 90 d, `_1d` 730 d), and billing reads those. Raw minute
    // buckets exist to be compacted, not to be the ledger of record.
    sets.push(set(
        "stats_usage",
        vec![
            index(bson::doc! { "tenant_id": 1, "meter": 1, "ts": 1 }),
            // ⚠ No separate `{ts: 1}` index: the TTL index below already IS
            // one, and declaring both is an IndexOptionsConflict (same key
            // pattern, different options) as well as a wasted WiredTiger file
            // per test database. The siblings above deliberately don't either.
            index_ttl(bson::doc! { "ts": 1 }, 7 * 24 * 60 * 60),
        ],
    ));

    // Per-agent minute buckets from the heartbeat handler (the agent's
    // owning pod is the single writer). 3-day raw TTL; hourly (90 d) and
    // daily (730 d) rollups retain long-term history.
    sets.push(IndexSet {
        collection: "stats_machine",
        pre_ops: vec![IndexOp::UpdateTtlIfPresent {
            expected_name: "ts_1",
            keys: bson::doc! { "ts": 1 },
            expected_legacy_ttls_secs: &[7 * 24 * 60 * 60],
            expire_after_secs: 3 * 24 * 60 * 60,
            why: "shorten stats_machine TTL from 7d to 3d via collMod",
        }],
        indexes: vec![
            index(bson::doc! { "tenant_id": 1, "ts": 1 }),
            index(bson::doc! { "tenant_id": 1, "agent_id": 1, "ts": 1 }),
            index_ttl(bson::doc! { "ts": 1 }, 3 * 24 * 60 * 60),
        ],
    });

    // Wave 2 — platform user analytics. Neither collection stores an IP
    // or a raw User-Agent: the address is resolved to a country at
    // connect time and dropped, and page paths are normalised before
    // insert. 90-day retention, which is plenty for usage trends and
    // short enough that stale behavioural data doesn't accumulate.
    sets.push(set(
        "ws_sessions",
        vec![
            index(bson::doc! { "started_at": -1 }),
            index(bson::doc! { "tenant_id": 1, "started_at": -1 }),
            index(bson::doc! { "user_id": 1, "started_at": -1 }),
            // The close path updates by _id + open-ness; this keeps the
            // "still open" scan (and the orphan sweep) cheap.
            index(bson::doc! { "ended_at": 1 }),
            index_ttl(bson::doc! { "started_at": 1 }, 90 * 24 * 60 * 60),
        ],
    ));
    sets.push(set(
        "page_views",
        vec![
            index(bson::doc! { "ts": -1 }),
            index(bson::doc! { "tenant_id": 1, "ts": -1 }),
            index(bson::doc! { "path": 1, "ts": -1 }),
            index_ttl(bson::doc! { "ts": 1 }, 90 * 24 * 60 * 60),
        ],
    ));

    // Wave 2 — per-agent overlay mesh snapshots (one row per agent,
    // replaced each heartbeat). TTL reaps the rows of agents that stop
    // reporting, so a decommissioned device leaves the graph on its own.
    sets.push(set(
        "stats_mesh",
        vec![
            index(bson::doc! { "tenant_id": 1, "ts": -1 }),
            index_ttl(bson::doc! { "ts": 1 }, 7 * 24 * 60 * 60),
        ],
    ));

    // Presence transition ledger (online|stale|offline), appended after the
    // `agents.last_presence` CAS — exactly-once across pods by construction.
    // Long TTL: transitions are rare and the 1-year uptime strips need them.
    sets.push(set(
        "stats_events",
        vec![
            index(bson::doc! { "tenant_id": 1, "agent_id": 1, "ts": 1 }),
            index_ttl(bson::doc! { "ts": 1 }, 730 * 24 * 60 * 60),
        ],
    ));

    // Hourly rollups (90 d) and daily rollups (730 d). The rollup task
    // whole-bucket-replaces via $merge on _id, so these are also upserts.
    for (coll, ttl_days) in [
        ("stats_usage_1h", 90u64),
        ("stats_relay_1h", 90),
        ("stats_machine_1h", 90),
        ("stats_usage_1d", 730),
        ("stats_relay_1d", 730),
        ("stats_machine_1d", 730),
    ] {
        let mut idx = vec![index_ttl(bson::doc! { "ts": 1 }, ttl_days * 24 * 60 * 60)];
        if coll.starts_with("stats_relay") {
            idx.push(index(bson::doc! { "region": 1, "ts": 1 }));
        } else {
            idx.push(index(bson::doc! { "tenant_id": 1, "ts": 1 }));
        }
        sets.push(set(coll, idx));
    }

    // Unified Smart Mesh VPN collections
    sets.push(set(
        "vpn_user_grants",
        vec![index_unique(bson::doc! { "tenant_id": 1, "user_id": 1 })],
    ));
    sets.push(set(
        "vpn_transit_policies",
        vec![
            index_unique(bson::doc! {
                "tenant_id": 1,
                "target_exit_node_id": 1,
                "target_user_id": 1,
            }),
            index(bson::doc! { "tenant_id": 1 }),
        ],
    ));
    sets.push(set(
        "vpn_user_profiles",
        vec![index_unique(bson::doc! { "tenant_id": 1, "user_id": 1 })],
    ));
    sets.push(set(
        "vpn_gateway_configs",
        vec![
            index_unique(bson::doc! { "tenant_id": 1, "agent_id": 1 }),
            index(bson::doc! { "tenant_id": 1, "entitlement_user_id": 1 }),
        ],
    ));

    IndexPlan { multi_block, sets }
}

pub fn index(keys: bson::Document) -> IndexModel {
    IndexModel::builder().keys(keys).build()
}

pub fn index_unique(keys: bson::Document) -> IndexModel {
    IndexModel::builder()
        .keys(keys)
        .options(IndexOptions::builder().unique(true).build())
        .build()
}

pub fn index_ttl(keys: bson::Document, expire_after_secs: u64) -> IndexModel {
    IndexModel::builder()
        .keys(keys)
        .options(
            IndexOptions::builder()
                .expire_after(std::time::Duration::from_secs(expire_after_secs))
                .build(),
        )
        .build()
}

pub fn index_text(keys: bson::Document) -> IndexModel {
    IndexModel::builder().keys(keys).build()
}

pub fn index_unique_sparse(keys: bson::Document) -> IndexModel {
    IndexModel::builder()
        .keys(keys)
        .options(IndexOptions::builder().unique(true).sparse(true).build())
        .build()
}

/// Unique index scoped by a partial filter — uniqueness is enforced only for
/// documents matching `filter` (e.g. non-empty `name`, so pre-Phase-0 rows with
/// an empty name don't collide).
pub fn index_unique_partial(keys: bson::Document, filter: bson::Document) -> IndexModel {
    IndexModel::builder()
        .keys(keys)
        .options(
            IndexOptions::builder()
                .unique(true)
                .partial_filter_expression(filter)
                .build(),
        )
        .build()
}

async fn create_indexes(
    db: &Database,
    collection: &str,
    indexes: Vec<IndexModel>,
) -> Result<(), mongodb::error::Error> {
    if indexes.is_empty() {
        return Ok(());
    }
    let coll = db.collection::<bson::Document>(collection);
    match coll.create_indexes(indexes).await {
        Ok(_) => {
            info!(collection, "Indexes created");
            Ok(())
        }
        Err(e) => {
            // IndexOptionsConflict (85) or IndexKeySpecsConflict (86): NEVER
            // recover by dropping all indexes on the collection (which would
            // wipe unrelated indexes and temporarily drop uniqueness guards).
            // Fail loudly so an explicit IndexOp pre-op migrates the conflict.
            if let mongodb::error::ErrorKind::Command(ref cmd_err) = *e.kind
                && (cmd_err.code == 85 || cmd_err.code == 86)
            {
                let msg = format!(
                    "index conflict on collection '{collection}' (MongoDB error {} {}): {}; \
                     refusing collection-wide drop_indexes() — declare an explicit IndexOp pre-op \
                     (such as UpdateTtlIfPresent or DropIndexIfPresent) to migrate existing indexes safely",
                    cmd_err.code, cmd_err.code_name, cmd_err.message
                );
                error!(
                    collection,
                    code = cmd_err.code,
                    code_name = %cmd_err.code_name,
                    message = %cmd_err.message,
                    "{msg}"
                );
                return Err(mongodb::error::Error::custom(msg));
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named_ttl_index(keys: bson::Document, name: &str, secs: u64) -> IndexModel {
        IndexModel::builder()
            .keys(keys)
            .options(
                IndexOptions::builder()
                    .name(name.to_string())
                    .expire_after(Duration::from_secs(secs))
                    .build(),
            )
            .build()
    }

    fn named_plain_index(keys: bson::Document, name: &str) -> IndexModel {
        IndexModel::builder()
            .keys(keys)
            .options(IndexOptions::builder().name(name.to_string()).build())
            .build()
    }

    fn named_text_index(name: &str, field: &str) -> IndexModel {
        IndexModel::builder()
            .keys(bson::doc! { "_fts": "text", "_ftsx": 1 })
            .options(
                IndexOptions::builder()
                    .name(name.to_string())
                    .weights(bson::doc! { field: 1 })
                    .build(),
            )
            .build()
    }

    #[test]
    fn update_ttl_op_serializes_cleanly_in_index_plan() {
        let op = IndexOp::UpdateTtlIfPresent {
            expected_name: "created_at_1",
            keys: bson::doc! { "created_at": 1 },
            expected_legacy_ttls_secs: &[7 * 24 * 60 * 60],
            expire_after_secs: 3 * 24 * 60 * 60,
            why: "shorten agent_logs TTL from 7d to 3d via collMod",
        };
        let val = serde_json::to_value(&op).expect("serialize UpdateTtlIfPresent");
        assert_eq!(val["op"], "update_ttl_if_present");
        assert_eq!(val["expected_name"], "created_at_1");
        assert_eq!(val["keys"]["created_at"], 1);
        assert_eq!(val["expected_legacy_ttls_secs"], serde_json::json!([604_800]));
        assert_eq!(val["expire_after_secs"], 259_200);
        assert_eq!(
            val["why"],
            "shorten agent_logs TTL from 7d to 3d via collMod"
        );
    }

    #[test]
    fn plan_ttl_update_skips_fresh_collection_and_unrelated_indexes() {
        let keys = bson::doc! { "ts": 1 };
        let legacy = &[7 * 24 * 60 * 60];
        assert_eq!(
            plan_ttl_update("stats_machine", &[], "ts_1", &keys, legacy, 259_200),
            Ok(TtlMigrationAction::SkipAbsent)
        );
        let unrelated = vec![
            named_plain_index(bson::doc! { "_id": 1 }, "_id_"),
            named_plain_index(bson::doc! { "tenant_id": 1, "ts": 1 }, "tenant_id_1_ts_1"),
            named_ttl_index(bson::doc! { "ts": -1 }, "ts_-1", 604_800),
        ];
        assert_eq!(
            plan_ttl_update("stats_machine", &unrelated, "ts_1", &keys, legacy, 259_200),
            Ok(TtlMigrationAction::SkipAbsent)
        );
    }

    #[test]
    fn plan_ttl_update_is_idempotent_when_already_matching() {
        let keys = bson::doc! { "ts": 1 };
        let legacy = &[7 * 24 * 60 * 60];
        let existing = vec![
            named_plain_index(bson::doc! { "_id": 1 }, "_id_"),
            named_ttl_index(bson::doc! { "ts": 1 }, "ts_1", 259_200),
        ];
        assert_eq!(
            plan_ttl_update("stats_machine", &existing, "ts_1", &keys, legacy, 259_200),
            Ok(TtlMigrationAction::SkipAlreadyMatches {
                name: "ts_1".to_string()
            })
        );
    }

    #[test]
    fn plan_ttl_update_targets_legacy_ttl_and_handles_bson_numeric_variants() {
        let keys = bson::doc! { "at": 1 };
        let legacy = &[90 * 24 * 60 * 60];
        // MongoDB indexes created via JS/mongosh can report key direction as Double(1.0).
        let existing = vec![
            named_plain_index(bson::doc! { "_id": 1 }, "_id_"),
            named_plain_index(bson::doc! { "tenant_id": 1, "at": -1 }, "tenant_id_1_at_-1"),
            named_ttl_index(bson::doc! { "at": 1.0_f64 }, "at_1", 90 * 24 * 60 * 60),
        ];
        assert_eq!(
            plan_ttl_update(
                "exec_audit",
                &existing,
                "at_1",
                &keys,
                legacy,
                30 * 24 * 60 * 60
            ),
            Ok(TtlMigrationAction::Update {
                name: "at_1".to_string(),
                current_secs: 7_776_000,
                target_secs: 2_592_000,
            })
        );
    }

    #[test]
    fn plan_ttl_update_rejects_unrecognized_custom_ttl_and_unexpected_name() {
        let keys = bson::doc! { "created_at": 1 };
        let legacy = &[7 * 24 * 60 * 60];

        // Operator customized agent_logs retention to 30 days -> must fail loudly before collMod.
        let custom_30d = vec![named_ttl_index(
            bson::doc! { "created_at": 1 },
            "created_at_1",
            30 * 24 * 60 * 60,
        )];
        let err = plan_ttl_update(
            "agent_logs",
            &custom_30d,
            "created_at_1",
            &keys,
            legacy,
            3 * 24 * 60 * 60,
        )
        .expect_err("unrecognized 30-day TTL must fail cleanly without mutating");
        assert!(
            err.contains("recognized legacy TTL") && err.contains("2592000s"),
            "unexpected error: {err}"
        );

        // Even with a 7-day TTL, a custom index name must not be mutated silently.
        let custom_name = vec![named_ttl_index(
            bson::doc! { "created_at": 1 },
            "custom_retention_ttl",
            7 * 24 * 60 * 60,
        )];
        let err = plan_ttl_update(
            "agent_logs",
            &custom_name,
            "created_at_1",
            &keys,
            legacy,
            3 * 24 * 60 * 60,
        )
        .expect_err("custom index name must fail cleanly without mutating");
        assert!(
            err.contains("does not match expected legacy name"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn plan_ttl_update_rejects_non_ttl_index_instead_of_dropping() {
        let keys = bson::doc! { "created_at": 1 };
        let legacy = &[7 * 24 * 60 * 60];
        let existing = vec![named_plain_index(
            bson::doc! { "created_at": 1 },
            "created_at_1",
        )];
        let err = plan_ttl_update(
            "agent_logs",
            &existing,
            "created_at_1",
            &keys,
            legacy,
            259_200,
        )
        .expect_err("non-TTL index on same key must fail clearly");
        assert!(
            err.contains("not a TTL index") && err.contains("created_at_1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn plan_ttl_update_rejects_unexpected_options_or_ambiguous_or_compound_keys() {
        let keys = bson::doc! { "ts": 1 };
        let legacy = &[7 * 24 * 60 * 60];
        let unique_ttl = IndexModel::builder()
            .keys(bson::doc! { "ts": 1 })
            .options(
                IndexOptions::builder()
                    .name("ts_1".to_string())
                    .unique(true)
                    .expire_after(Duration::from_secs(604_800))
                    .build(),
            )
            .build();
        let err = plan_ttl_update("stats_machine", &[unique_ttl], "ts_1", &keys, legacy, 259_200)
            .expect_err("unique TTL index must fail clearly");
        assert!(err.contains("unexpected options"), "got: {err}");

        let dup = vec![
            named_ttl_index(bson::doc! { "ts": 1 }, "ts_1_a", 604_800),
            named_ttl_index(bson::doc! { "ts": 1 }, "ts_1_b", 604_800),
        ];
        let err = plan_ttl_update("stats_machine", &dup, "ts_1", &keys, legacy, 259_200)
            .expect_err("multiple matching indexes must fail clearly");
        assert!(err.contains("ambiguous"), "got: {err}");

        let compound = bson::doc! { "tenant_id": 1, "ts": 1 };
        let err = plan_ttl_update("stats_machine", &[], "ts_1", &compound, legacy, 259_200)
            .expect_err("compound key must fail clearly");
        assert!(err.contains("single-field"), "got: {err}");
    }

    #[test]
    fn plan_text_index_drop_drops_verified_legacy_text_index_and_preserves_unrelated_indexes() {
        // Fresh / already-dropped collection -> SkipAbsent.
        assert_eq!(
            plan_text_index_drop("agent_logs", &[], "lines.msg_text", "lines.msg"),
            Ok(TextIndexDropAction::SkipAbsent)
        );

        // Verified legacy text index on `lines.msg` -> Drop.
        let legacy_text = vec![
            named_plain_index(bson::doc! { "_id": 1 }, "_id_"),
            named_text_index("lines.msg_text", "lines.msg"),
        ];
        assert_eq!(
            plan_text_index_drop("agent_logs", &legacy_text, "lines.msg_text", "lines.msg"),
            Ok(TextIndexDropAction::Drop {
                name: "lines.msg_text".to_string()
            })
        );

        // Unrelated non-text index carrying the same name -> refuse loudly!
        let unrelated_plain = vec![named_plain_index(
            bson::doc! { "tenant_id": 1, "created_at": -1 },
            "lines.msg_text",
        )];
        let err = plan_text_index_drop("agent_logs", &unrelated_plain, "lines.msg_text", "lines.msg")
            .expect_err("unrelated non-text index carrying target name must not be dropped");
        assert!(
            err.contains("refusing to drop unrelated index"),
            "unexpected error: {err}"
        );

        // Text index on a DIFFERENT field carrying the same name -> refuse loudly!
        let wrong_field_text = vec![named_text_index("lines.msg_text", "lines.other")];
        let err =
            plan_text_index_drop("agent_logs", &wrong_field_text, "lines.msg_text", "lines.msg")
                .expect_err("text index on different field must not be dropped");
        assert!(
            err.contains("weights") && err.contains("lines.msg"),
            "unexpected error: {err}"
        );

        // Compound text index carrying the same name -> refuse loudly!
        let compound_text = vec![
            IndexModel::builder()
                .keys(bson::doc! { "tenant_id": 1, "_fts": "text", "_ftsx": 1 })
                .options(
                    IndexOptions::builder()
                        .name("lines.msg_text".to_string())
                        .weights(bson::doc! { "lines.msg": 1 })
                        .build(),
                )
                .build(),
        ];
        let err = plan_text_index_drop("agent_logs", &compound_text, "lines.msg_text", "lines.msg")
            .expect_err("compound text index must not be dropped");
        assert!(
            err.contains("legacy text index keys"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn verify_ttl_updated_checks_re_read_indexes() {
        let keys = bson::doc! { "ts": 1 };
        let updated = vec![named_ttl_index(bson::doc! { "ts": 1 }, "ts_1", 259_200)];
        assert!(verify_ttl_updated("stats_machine", &updated, "ts_1", &keys, 259_200).is_ok());

        let stale = vec![named_ttl_index(bson::doc! { "ts": 1 }, "ts_1", 604_800)];
        let err = verify_ttl_updated("stats_machine", &stale, "ts_1", &keys, 259_200)
            .expect_err("unchanged TTL must fail verification");
        assert!(err.contains("verification failed"), "got: {err}");

        let err = verify_ttl_updated("stats_machine", &[], "ts_1", &keys, 259_200)
            .expect_err("missing index must fail verification");
        assert!(err.contains("not found"), "got: {err}");
    }

    #[test]
    fn stats_machine_plan_has_3d_ttl_and_collmod_pre_op() {
        for multi_block in [false, true] {
            let plan = index_plan(multi_block);
            let set = plan
                .sets
                .iter()
                .find(|s| s.collection == "stats_machine")
                .expect("stats_machine set must exist");
            assert_eq!(set.pre_ops.len(), 1);
            match &set.pre_ops[0] {
                IndexOp::UpdateTtlIfPresent {
                    expected_name,
                    keys,
                    expected_legacy_ttls_secs,
                    expire_after_secs,
                    ..
                } => {
                    assert_eq!(*expected_name, "ts_1");
                    assert_eq!(keys, &bson::doc! { "ts": 1 });
                    assert_eq!(*expected_legacy_ttls_secs, &[7 * 24 * 60 * 60]);
                    assert_eq!(*expire_after_secs, 3 * 24 * 60 * 60);
                }
                other => panic!("expected UpdateTtlIfPresent, got {other:?}"),
            }
            let ttl_idx = set
                .indexes
                .iter()
                .find(|i| i.keys == bson::doc! { "ts": 1 })
                .expect("stats_machine ts TTL index");
            assert_eq!(
                ttl_idx.options.as_ref().and_then(|o| o.expire_after),
                Some(Duration::from_secs(3 * 24 * 60 * 60))
            );
        }
    }
}
