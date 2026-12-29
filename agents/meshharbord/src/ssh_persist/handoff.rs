// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Zero-credential-on-argv `HandoffTransaction` manager for Native Terminal handoff.
//!
//! Lifecycle contract:
//! 1. `CreateHandoff`: mints a non-authorizing rendezvous UUID `handoff_id`, bound to
//!    `(account_epoch, principal_id, session_key, expected_writer_gen)` with
//!    `prepare_ttl = 30s` and `status_retention_ttl = 300s`.
//! 2. `ClaimHandoffRecipient`: independently authenticated local caller proves
//!    matching `(principal_id, account_epoch)`; atomically transitions
//!    `Pending -> Prepared { recipient_binding_id, recipient_pid }` with strict
//!    single consumption (`409 AlreadyClaimed` on second caller, `410 Expired` after
//!    `prepare_ttl`).
//! 3. `CommitHandoff`: commits on `pty-host` consuming that exact `recipient_binding_id`,
//!    transitioning `Prepared -> Committed { new_writer_gen }`.
//! 4. `QueryHandoffStatus`: retains terminal `Committed | Expired | Aborted` outcomes
//!    for `300s` (`HANDOFF_STATUS_RETENTION_TTL_MS`) so lost commit replies are always
//!    deterministically recoverable without blind writer-authority reclaim.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use meshharbor_node_core::session::{
    HANDOFF_STATUS_RETENTION_TTL_MS, HandoffState, HandoffTransaction, SessionKey, WriterLease,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use uuid::Uuid;

/// Hard cap on simultaneously tracked/retained local handoff records.
pub const MAX_TRACKED_HANDOFFS: usize = 1_024;

/// Authenticated local caller identity verified over OS-ACL-protected LocalAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCallerAuth {
    pub principal_id: String,
    pub account_epoch: u64,
}

/// Authoritative result returned by the target `ssh-pty-host` during async handoff commit (`Board A F2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCommitHandoffOutcome {
    Committed {
        new_writer_gen: u64,
    },
    /// Host parked ownership transfer behind an in-flight OS write; transaction stays
    /// tracked as pending-quiescence (NEVER reported as a terminal failure!) until
    /// reconciled via host query or promotion event.
    PendingQuiescence {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    /// Host authoritatively rejected the handoff commit (e.g. superseded writer_gen or exited session).
    Rejected {
        reason: String,
    },
    /// Host commit IPC outcome is uncertain (e.g. lost reply / timeout / transport error);
    /// transaction MUST remain in `PendingHostCommit` reconciliation mode until resolved.
    Uncertain {
        detail: String,
    },
}

/// Durable/in-memory tracking state for a handoff whose commit has been initiated
/// toward `ssh-pty-host` (`Board A F2`, `Board C #3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingHostCommitState {
    /// Recorded BEFORE invoking host IPC so any crash/timeout/lost reply keeps the
    /// transaction eligible for host reconciliation and prevents bogus `Expired` transitions.
    Submitted {
        session_key: SessionKey,
        recipient_binding_id: Uuid,
        submitted_at_unix_ms: u64,
    },
    /// Host confirmed handoff is parked behind an in-flight OS write awaiting quiescence.
    QuiescencePending {
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
    },
    /// Commit reply was lost or uncertain; MUST be reconciled via `query_session_handoff_outcome`.
    Uncertain {
        last_error: String,
        recorded_at_unix_ms: u64,
    },
}

/// Record of a pending/submitted host handoff invalidated by an account transition so the
/// caller can actively cancel/revoke any pending grant on `ssh-pty-host` (`Board A F7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisposedPendingHandoff {
    pub handoff_id: Uuid,
    pub session_key: SessionKey,
    pub principal_id: String,
    pub recipient_binding_id: Option<Uuid>,
}

/// Durable cancellation obligation retained until `ssh-pty-host` positively confirms
/// cancellation/revocation, reports `AlreadyCommitted`, OR the session is positively
/// confirmed exited (`Board A F2`, `Board A F7`, `Board C #1`, `R7-A2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHandoffCancellation {
    pub handoff_id: Uuid,
    pub session_key: SessionKey,
    pub reason: String,
    pub revoke_if_committed: bool,
    /// Account epoch that created this handoff transaction; cancellation retries MUST fence
    /// `AlreadyCommitted` lease adoption strictly against this epoch (`R7-A2`, `Board C #2`).
    pub originating_account_epoch: u64,
    /// Authenticated local principal that created this handoff transaction; cancellation
    /// retries MUST fence `AlreadyCommitted` lease adoption and transition upgrades against
    /// BOTH `(originating_account_epoch, originating_principal_id)` (`R8-A2`).
    pub originating_principal_id: String,
    /// Monotonic obligation revision incremented on creation and on every strength upgrade
    /// (e.g. `revoke_if_committed: false -> true` on account transition — `R7-A2`, `Board C #2`).
    pub obligation_gen: u64,
    pub queued_at_unix_ms: u64,
    pub attempts: u32,
}

/// Typed domain errors for [`HandoffManager`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandoffError {
    #[error("handoff transaction not found")]
    NotFound,
    #[error("unauthorized handoff caller: {0}")]
    Unauthorized(String),
    #[error("handoff transaction was already claimed")]
    AlreadyClaimed,
    #[error("handoff prepare TTL expired")]
    Expired,
    #[error("invalid handoff state: {0}")]
    InvalidState(String),
    #[error("too many active handoff transactions")]
    CapacityExceeded,
}

#[derive(Debug)]
struct HandoffStore {
    current_principal_id: String,
    current_account_epoch: u64,
    records: HashMap<Uuid, HandoffTransaction>,
    in_flight_commits: HashSet<Uuid>,
    /// Tracks every transaction whose commit was initiated toward `ssh-pty-host`
    /// (`Submitted`, `QuiescencePending`, or `Uncertain`) until authoritative resolution (`Board A F2`).
    pending_host_commits: HashMap<Uuid, PendingHostCommitState>,
    /// Retained committed lease details (`(lease, confirmed_input_offset)`) for 300s status recovery.
    committed_leases: HashMap<Uuid, (WriterLease, u64)>,
    /// Recently disposed handoff IDs aborted by an account transition (`Board A F7`) so late
    /// `QuiescencePromoted` events on the keepalive monitor trigger immediate host rollback.
    disposed_handoffs: HashMap<Uuid, u64>,
    /// Retained cancellation obligations retried until the target host positively confirms
    /// cancellation/revocation OR the target session is confirmed exited (`Board A F7`).
    pending_handoff_cancellations: HashMap<Uuid, PendingHandoffCancellation>,
    /// Monotonic generator for [`PendingHandoffCancellation::obligation_gen`] (`R7-A2`).
    next_obligation_gen: u64,
}

/// Local-daemon owner of transactional native-terminal handoffs.
#[derive(Debug)]
pub struct HandoffManager {
    inner: Mutex<HandoffStore>,
    cancel_notify: Arc<Notify>,
    cancel_worker_started: AtomicBool,
}

impl HandoffManager {
    pub fn new(principal_id: impl Into<String>, account_epoch: u64) -> Self {
        Self {
            inner: Mutex::new(HandoffStore {
                current_principal_id: principal_id.into(),
                current_account_epoch: account_epoch,
                records: HashMap::new(),
                in_flight_commits: HashSet::new(),
                pending_host_commits: HashMap::new(),
                committed_leases: HashMap::new(),
                disposed_handoffs: HashMap::new(),
                pending_handoff_cancellations: HashMap::new(),
                next_obligation_gen: 1,
            }),
            cancel_notify: Arc::new(Notify::new()),
            cancel_worker_started: AtomicBool::new(false),
        }
    }

    fn alloc_obligation_gen(store: &mut HandoffStore) -> u64 {
        let allocated = store.next_obligation_gen;
        store.next_obligation_gen = allocated.saturating_add(1);
        allocated
    }

    pub fn cancel_notifier(&self) -> Arc<Notify> {
        Arc::clone(&self.cancel_notify)
    }

    /// Claim the single background cancellation retry worker slot for this manager (`Board A F7`).
    pub fn claim_cancellation_worker_slot(&self) -> bool {
        !self.cancel_worker_started.swap(true, Ordering::AcqRel)
    }

    /// Current authenticated local `(principal_id, account_epoch)`.
    pub fn current_auth(&self) -> LocalCallerAuth {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        LocalCallerAuth {
            principal_id: guard.current_principal_id.clone(),
            account_epoch: guard.current_account_epoch,
        }
    }

    /// Advance local account epoch (e.g. account switch or logout), immediately aborting
    /// any in-flight `Pending`/`Prepared` handoffs from prior epochs, pruning all prior-epoch
    /// auxiliary maps (`committed_leases`, `pending_host_commits` — `Board A P2-E`), and
    /// returning any submitted/pending host handoffs so callers can actively cancel/revoke
    /// them on `ssh-pty-host` (`Board A F7`).
    pub fn set_active_account(
        &self,
        principal_id: impl Into<String>,
        account_epoch: u64,
        now_ms: u64,
    ) -> Vec<DisposedPendingHandoff> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let new_principal = principal_id.into();
        let changed = guard.current_account_epoch != account_epoch
            || guard.current_principal_id != new_principal;
        guard.current_principal_id = new_principal;
        guard.current_account_epoch = account_epoch;
        let mut disposed = Vec::new();
        let mut upgraded_existing_obligation = false;
        if changed {
            let current_principal_snapshot = guard.current_principal_id.clone();
            let prior_ids: Vec<Uuid> = guard
                .records
                .iter()
                .filter(|(_, tx)| {
                    tx.account_epoch != account_epoch
                        || tx.principal_id != current_principal_snapshot
                })
                .map(|(&id, _)| id)
                .collect();
            for id in &prior_ids {
                let had_pending_commit = guard.pending_host_commits.remove(id).is_some();
                let had_in_flight = guard.in_flight_commits.contains(id);
                guard.committed_leases.remove(id);
                let disposed_entry = if let Some(tx) = guard.records.get_mut(id) {
                    let tx_origin_epoch = tx.account_epoch;
                    let tx_origin_principal = tx.principal_id.clone();
                    let recipient_binding_id = match tx.state {
                        HandoffState::Prepared {
                            recipient_binding_id,
                            ..
                        } => Some(recipient_binding_id),
                        _ => None,
                    };
                    if matches!(tx.state, HandoffState::Pending | HandoffState::Prepared { .. }) {
                        tx.state = HandoffState::Aborted {
                            reason: "account_epoch_changed".to_string(),
                        };
                        tx.status_retention_until_unix_ms = tx
                            .status_retention_until_unix_ms
                            .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    }
                    if had_pending_commit || had_in_flight {
                        Some((
                            DisposedPendingHandoff {
                                handoff_id: *id,
                                session_key: tx.session_key,
                                principal_id: tx.principal_id.clone(),
                                recipient_binding_id,
                            },
                            tx_origin_epoch,
                            tx_origin_principal,
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((entry, tx_origin_epoch, tx_origin_principal)) = disposed_entry {
                    guard.disposed_handoffs.insert(
                        *id,
                        now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS),
                    );
                    let next_gen = Self::alloc_obligation_gen(&mut guard);
                    guard
                        .pending_handoff_cancellations
                        .entry(*id)
                        .and_modify(|existing| {
                            existing.reason = "account_epoch_changed".to_string();
                            existing.revoke_if_committed = true;
                            existing.obligation_gen = next_gen;
                        })
                        .or_insert_with(|| PendingHandoffCancellation {
                            handoff_id: *id,
                            session_key: entry.session_key,
                            reason: "account_epoch_changed".to_string(),
                            revoke_if_committed: true,
                            originating_account_epoch: tx_origin_epoch,
                            originating_principal_id: tx_origin_principal,
                            obligation_gen: next_gen,
                            queued_at_unix_ms: now_ms,
                            attempts: 0,
                        });
                    disposed.push(entry);
                }
            }
            // Upgrade ANY pre-existing non-revoking cancellation obligation from a prior epoch
            // OR prior principal (even if an epoch somehow matched) to `revoke_if_committed = true`
            // with a strictly incremented `obligation_gen` (`R7-A2`, `R8-A2`, `Board C #2`)!
            let upgrade_ids: Vec<Uuid> = guard
                .pending_handoff_cancellations
                .iter()
                .filter(|(_, item)| {
                    (item.originating_account_epoch != account_epoch
                        || item.originating_principal_id != current_principal_snapshot)
                        && !item.revoke_if_committed
                })
                .map(|(&id, _)| id)
                .collect();
            for id in upgrade_ids {
                let next_gen = Self::alloc_obligation_gen(&mut guard);
                guard.disposed_handoffs.insert(
                    id,
                    now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS),
                );
                if let Some(existing) = guard.pending_handoff_cancellations.get_mut(&id) {
                    existing.reason = "account_epoch_changed".to_string();
                    existing.revoke_if_committed = true;
                    existing.obligation_gen = next_gen;
                    upgraded_existing_obligation = true;
                }
            }
            // Prune any orphaned auxiliary entries belonging to prior epochs or principals (`Board A P2-E`, `R8-A2`).
            let drop_committed: Vec<Uuid> = guard
                .committed_leases
                .keys()
                .copied()
                .filter(|id| {
                    !guard.records.get(id).is_some_and(|tx| {
                        tx.account_epoch == account_epoch
                            && tx.principal_id == current_principal_snapshot
                    })
                })
                .collect();
            for id in drop_committed {
                guard.committed_leases.remove(&id);
            }
            let drop_pending: Vec<Uuid> = guard
                .pending_host_commits
                .keys()
                .copied()
                .filter(|id| {
                    !guard.records.get(id).is_some_and(|tx| {
                        tx.account_epoch == account_epoch
                            && tx.principal_id == current_principal_snapshot
                    })
                })
                .collect();
            for id in drop_pending {
                guard.pending_host_commits.remove(&id);
            }
            Self::gc_expired_retention(&mut guard, now_ms);
        }
        let notify = !disposed.is_empty() || upgraded_existing_obligation;
        drop(guard);
        if notify {
            self.cancel_notify.notify_one();
        }
        disposed
    }

    /// Enqueue a durable host-cancellation obligation with explicit `revoke_if_committed`
    /// policy (`false` for client `/abort` so a raced commit is adopted cleanly; `true` for
    /// account transitions so a disposed account's lease is always revoked — `Board A F2`, `F7`, `R7-A2`).
    ///
    /// Returns the stored monotonic `obligation_gen` for generation-fenced confirmation.
    pub fn enqueue_pending_cancellation_with_mode(
        &self,
        handoff_id: Uuid,
        session_key: SessionKey,
        reason: impl Into<String>,
        revoke_if_committed: bool,
        now_ms: u64,
    ) -> u64 {
        let reason_str = reason.into();
        let stored_gen = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if revoke_if_committed {
                guard.disposed_handoffs.insert(
                    handoff_id,
                    now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS),
                );
            }
            let (originating_account_epoch, originating_principal_id) =
                if let Some(tx) = guard.records.get_mut(&handoff_id) {
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    (tx.account_epoch, tx.principal_id.clone())
                } else {
                    (guard.current_account_epoch, guard.current_principal_id.clone())
                };
            let needs_new_gen = match guard.pending_handoff_cancellations.get(&handoff_id) {
                None => true,
                Some(existing) => !existing.revoke_if_committed && revoke_if_committed,
            };
            let allocated_gen = if needs_new_gen {
                Some(Self::alloc_obligation_gen(&mut guard))
            } else {
                None
            };
            let entry = guard
                .pending_handoff_cancellations
                .entry(handoff_id)
                .and_modify(|existing| {
                    if revoke_if_committed || !existing.revoke_if_committed {
                        existing.reason = reason_str.clone();
                    }
                    if !existing.revoke_if_committed && revoke_if_committed {
                        existing.revoke_if_committed = true;
                        if let Some(new_gen) = allocated_gen {
                            existing.obligation_gen = new_gen;
                        }
                    }
                    existing.session_key = session_key;
                })
                .or_insert_with(|| PendingHandoffCancellation {
                    handoff_id,
                    session_key,
                    reason: reason_str,
                    revoke_if_committed,
                    originating_account_epoch,
                    originating_principal_id,
                    obligation_gen: allocated_gen.unwrap_or(1),
                    queued_at_unix_ms: now_ms,
                    attempts: 0,
                });
            entry.obligation_gen
        };
        self.cancel_notify.notify_one();
        stored_gen
    }

    /// Enqueue a durable host-cancellation obligation (with `revoke_if_committed = true`,
    /// used on account transitions — `Board A F7`).
    pub fn enqueue_pending_cancellation(
        &self,
        handoff_id: Uuid,
        session_key: SessionKey,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> u64 {
        self.enqueue_pending_cancellation_with_mode(handoff_id, session_key, reason, true, now_ms)
    }

    pub fn is_cancellation_pending(&self, handoff_id: Uuid) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .pending_handoff_cancellations
            .contains_key(&handoff_id)
    }

    pub fn pending_cancellation_for(&self, handoff_id: Uuid) -> Option<PendingHandoffCancellation> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .pending_handoff_cancellations
            .get(&handoff_id)
            .cloned()
    }

    /// Validate caller & transaction ownership before invoking host-authoritative `/abort`
    /// WITHOUT mutating local state to `Aborted` prematurely (`Board A F2`, `Board C #1`).
    pub fn inspect_for_abort(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;
        let tx = guard
            .records
            .get(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;
        Ok(tx.clone())
    }

    /// Finalize `Aborted` and clear pending reconciliation + cancellation obligations once
    /// `ssh-pty-host` positively confirms `Cancelled` or `SessionExited` (`Board A F2`, `Board C #1`).
    pub fn confirm_aborted_from_host_cancellation(
        &self,
        handoff_id: Uuid,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Option<HandoffTransaction> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_handoff_cancellations.remove(&handoff_id);
        guard.pending_host_commits.remove(&handoff_id);
        let (out, remove_committed_lease) = {
            let tx = guard.records.get_mut(&handoff_id)?;
            if matches!(tx.state, HandoffState::Pending | HandoffState::Prepared { .. }) {
                tx.state = HandoffState::Aborted {
                    reason: reason.into(),
                };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                (tx.clone(), true)
            } else {
                (tx.clone(), false)
            }
        };
        if remove_committed_lease {
            guard.committed_leases.remove(&handoff_id);
        }
        Some(out)
    }

    /// Snapshot all currently unconfirmed host handoff cancellation obligations.
    pub fn pending_cancellations(&self) -> Vec<PendingHandoffCancellation> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_handoff_cancellations.values().cloned().collect()
    }

    pub fn pending_cancellation_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_handoff_cancellations.len()
    }

    /// Remove a pending cancellation obligation ONLY IF the currently stored
    /// `obligation_gen` matches `expected_obligation_gen` (`R7-A2`, `Board C #2`).
    ///
    /// If an account transition upgraded the obligation while host IPC was in flight
    /// (`current.obligation_gen > expected_obligation_gen`), this returns `false` and
    /// retains the stronger obligation queued for retry!
    pub fn mark_cancellation_confirmed_if_gen(
        &self,
        handoff_id: Uuid,
        expected_obligation_gen: u64,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let matches = guard
            .pending_handoff_cancellations
            .get(&handoff_id)
            .is_some_and(|entry| entry.obligation_gen == expected_obligation_gen);
        if matches {
            guard.pending_handoff_cancellations.remove(&handoff_id);
            true
        } else {
            false
        }
    }

    /// Remove a pending cancellation obligation ONLY after positive host-confirmed revocation
    /// or session exit (convenience helper for callers that already confirmed `revoke_if_committed = true`).
    pub fn mark_cancellation_confirmed(&self, handoff_id: Uuid) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .pending_handoff_cancellations
            .remove(&handoff_id)
            .is_some()
    }

    /// Clear pending cancellation obligations belonging to a session that has been
    /// positively confirmed exited/reaped.
    pub fn confirm_cancellations_for_exited_session(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
    ) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.pending_handoff_cancellations.len();
        guard.pending_handoff_cancellations.retain(|_, item| {
            !(item.session_key.session_id == session_id
                && item.session_key.host_incarnation == host_incarnation)
        });
        before.saturating_sub(guard.pending_handoff_cancellations.len())
    }

    /// Run one bounded retry sweep over all retained [`PendingHandoffCancellation`] items.
    ///
    /// `try_cancel` returns `Ok(true)` ONLY when the target host positively confirmed
    /// cancellation/revocation OR the session is positively confirmed exited. Any `Ok(false)`
    /// or `Err(_)` retains the obligation for future retries (NEVER discarded!).
    /// Removal is strictly fenced by `item.obligation_gen` via
    /// [`Self::mark_cancellation_confirmed_if_gen`] so an in-flight stale attempt can NEVER
    /// erase an obligation upgraded concurrently during an account transition (`R7-A2`, `Board C #2`)!
    /// Returns `(confirmed_count, still_pending_count)`.
    pub async fn drain_pending_cancellations_with<F, Fut>(&self, mut try_cancel: F) -> (usize, usize)
    where
        F: FnMut(PendingHandoffCancellation) -> Fut,
        Fut: Future<Output = Result<bool, String>>,
    {
        let items = self.pending_cancellations();
        let mut confirmed = 0usize;
        for item in items {
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.pending_handoff_cancellations.get_mut(&item.handoff_id) {
                    entry.attempts = entry.attempts.saturating_add(1);
                }
            }
            match try_cancel(item.clone()).await {
                Ok(true) => {
                    if self.mark_cancellation_confirmed_if_gen(item.handoff_id, item.obligation_gen)
                    {
                        confirmed += 1;
                    }
                }
                Ok(false) | Err(_) => {
                    // Retain obligation for subsequent retry sweeps!
                }
            }
        }
        (confirmed, self.pending_cancellation_count())
    }

    /// True if `handoff_id` was explicitly invalidated by an account transition (`Board A F7`).
    pub fn is_handoff_disposed_by_account_transition(&self, handoff_id: Uuid, now_ms: u64) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.disposed_handoffs.retain(|_, until| *until > now_ms);
        guard.disposed_handoffs.contains_key(&handoff_id)
    }

    /// Mark `handoff_id` as disposed by an account transition (used when epoch changes mid-IPC).
    pub fn mark_handoff_disposed(&self, handoff_id: Uuid, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_host_commits.remove(&handoff_id);
        guard.committed_leases.remove(&handoff_id);
        guard.disposed_handoffs.insert(
            handoff_id,
            now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS),
        );
    }

    /// Create a fresh `Pending` handoff transaction returning a non-authorizing UUID.
    pub fn create_handoff(
        &self,
        caller: &LocalCallerAuth,
        session_key: SessionKey,
        expected_writer_gen: u64,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;
        if guard.records.len() >= MAX_TRACKED_HANDOFFS {
            return Err(HandoffError::CapacityExceeded);
        }
        let tx = HandoffTransaction::new(
            caller.account_epoch,
            caller.principal_id.clone(),
            session_key,
            expected_writer_gen,
            now_ms,
        );
        guard.records.insert(tx.handoff_id, tx.clone());
        Ok(tx)
    }

    /// Single-consumption claim transitioning `Pending -> Prepared { recipient_binding_id, recipient_pid }`.
    pub fn claim_recipient(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_pid: u32,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Pending => {
                if tx.is_prepare_expired(now_ms) {
                    tx.state = HandoffState::Expired;
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    return Err(HandoffError::Expired);
                }
                tx.state = HandoffState::Prepared {
                    recipient_binding_id: Uuid::new_v4(),
                    recipient_pid,
                };
                Ok(tx.clone())
            }
            HandoffState::Prepared { .. } | HandoffState::Committed { .. } => {
                Err(HandoffError::AlreadyClaimed)
            }
            HandoffState::Expired => Err(HandoffError::Expired),
            HandoffState::Aborted { reason } => {
                Err(HandoffError::InvalidState(format!("aborted: {reason}")))
            }
        }
    }

    /// Commit a `Prepared` handoff consuming that exact `recipient_binding_id` on `pty-host`.
    ///
    /// `commit_on_host` receives `(session_key, expected_writer_gen, recipient_binding_id)`
    /// and returns the authoritative `new_writer_gen` minted by `pty-host`.
    pub fn commit_handoff<F>(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_binding_id: Uuid,
        now_ms: u64,
        commit_on_host: F,
    ) -> Result<HandoffTransaction, HandoffError>
    where
        F: FnOnce(SessionKey, u64, Uuid) -> Result<u64, String>,
    {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Prepared {
                recipient_binding_id: bound_id,
                ..
            } => {
                if *bound_id != recipient_binding_id {
                    return Err(HandoffError::InvalidState(
                        "recipient_binding_id mismatch".to_string(),
                    ));
                }
                if tx.is_prepare_expired(now_ms) {
                    tx.state = HandoffState::Expired;
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    return Err(HandoffError::Expired);
                }
                let new_writer_gen =
                    commit_on_host(tx.session_key, tx.expected_writer_gen, recipient_binding_id)
                        .map_err(HandoffError::InvalidState)?;
                tx.state = HandoffState::Committed { new_writer_gen };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                Ok(tx.clone())
            }
            HandoffState::Pending => Err(HandoffError::InvalidState(
                "handoff has not been claimed yet".to_string(),
            )),
            HandoffState::Committed { .. } => Err(HandoffError::InvalidState(
                "handoff already committed".to_string(),
            )),
            HandoffState::Expired => Err(HandoffError::Expired),
            HandoffState::Aborted { reason } => {
                Err(HandoffError::InvalidState(format!("aborted: {reason}")))
            }
        }
    }

    /// Async variant of [`Self::commit_handoff`] that validates state under the mutex,
    /// releases the mutex while executing the real IPC commit against `ssh-pty-host`
    /// (`SessionArbiter`), handles BOTH immediate commit AND `QuiescencePending` delayed
    /// promotion cleanly without reporting a bogus failure (`Board A F2`), and re-validates
    /// before finalizing `Committed { new_writer_gen }` with 300s status retention.
    pub async fn commit_handoff_async<F, Fut>(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        recipient_binding_id: Uuid,
        now_ms: u64,
        commit_on_host: F,
    ) -> Result<(HandoffTransaction, bool), HandoffError>
    where
        F: FnOnce(Uuid, SessionKey, u64, Uuid) -> Fut,
        Fut: Future<Output = Result<HostCommitHandoffOutcome, String>>,
    {
        let (session_key, expected_writer_gen) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::gc_expired_retention(&mut guard, now_ms);
            Self::verify_active_caller(&guard, caller)?;
            if guard.in_flight_commits.contains(&handoff_id) {
                return Err(HandoffError::InvalidState(
                    "handoff commit already in flight".to_string(),
                ));
            }
            let already_submitted = guard.pending_host_commits.contains_key(&handoff_id);
            let tx = guard
                .records
                .get_mut(&handoff_id)
                .ok_or(HandoffError::NotFound)?;
            Self::verify_tx_ownership(tx, caller)?;
            match &tx.state {
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                } => {
                    if *bound_id != recipient_binding_id {
                        return Err(HandoffError::InvalidState(
                            "recipient_binding_id mismatch".to_string(),
                        ));
                    }
                    // Allow retry/reconciliation of an already-submitted host commit even
                    // if the 30s prepare TTL ticked while waiting on OS write quiescence!
                    if !already_submitted && tx.is_prepare_expired(now_ms) {
                        tx.state = HandoffState::Expired;
                        tx.status_retention_until_unix_ms = tx
                            .status_retention_until_unix_ms
                            .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                        return Err(HandoffError::Expired);
                    }
                    let info = (tx.session_key, tx.expected_writer_gen);
                    // Record `PendingHostCommitState::Submitted` STRICTLY BEFORE invoking host IPC
                    // so ANY lost reply, IPC error, or `QuiescencePending` keeps this transaction
                    // in pending-reconciliation mode and NEVER expires as `Prepared` (`Board A F2`)!
                    tx.status_retention_until_unix_ms = tx
                        .status_retention_until_unix_ms
                        .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                    guard.in_flight_commits.insert(handoff_id);
                    guard.pending_host_commits.entry(handoff_id).or_insert(
                        PendingHostCommitState::Submitted {
                            session_key: info.0,
                            recipient_binding_id,
                            submitted_at_unix_ms: now_ms,
                        },
                    );
                    info
                }
                HandoffState::Pending => {
                    return Err(HandoffError::InvalidState(
                        "handoff has not been claimed yet".to_string(),
                    ));
                }
                HandoffState::Committed { .. } => {
                    return Ok((tx.clone(), false));
                }
                HandoffState::Expired => return Err(HandoffError::Expired),
                HandoffState::Aborted { reason } => {
                    return Err(HandoffError::InvalidState(format!("aborted: {reason}")));
                }
            }
        };

        struct InFlightGuard<'a> {
            mgr: &'a HandoffManager,
            id: Uuid,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                self.mgr
                    .inner
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .in_flight_commits
                    .remove(&self.id);
            }
        }
        let _in_flight = InFlightGuard {
            mgr: self,
            id: handoff_id,
        };

        let host_res =
            commit_on_host(handoff_id, session_key, expected_writer_gen, recipient_binding_id)
                .await;

        let host_outcome = match host_res {
            Ok(outcome) => outcome,
            Err(err_detail) => {
                // If account epoch changed, mark disposed and fail cleanly.
                if err_detail.contains("account_epoch_changed") {
                    self.mark_handoff_disposed(handoff_id, now_ms);
                    return Err(HandoffError::InvalidState(err_detail));
                }
                // Otherwise preserve `PendingHostCommitState::Uncertain` so `GET /handoff/{id}`
                // keeps reconciling against `ssh-pty-host` instead of falsely expiring (`Board A F2`)!
                HostCommitHandoffOutcome::Uncertain { detail: err_detail }
            }
        };
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::verify_active_caller(&guard, caller)?;
        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;
        match (&tx.state, host_outcome) {
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::Committed { new_writer_gen },
            ) if *bound_id == recipient_binding_id => {
                tx.state = HandoffState::Committed { new_writer_gen };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                let out = tx.clone();
                guard.pending_host_commits.remove(&handoff_id);
                Ok((out, false))
            }
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::PendingQuiescence {
                    writer_gen,
                    binding_gen,
                    blocked_since_ms,
                },
            ) if *bound_id == recipient_binding_id => {
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                let out = tx.clone();
                guard.pending_host_commits.insert(
                    handoff_id,
                    PendingHostCommitState::QuiescencePending {
                        writer_gen,
                        binding_gen,
                        blocked_since_ms,
                    },
                );
                Ok((out, true))
            }
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::Rejected { reason },
            ) if *bound_id == recipient_binding_id => {
                tx.state = HandoffState::Aborted {
                    reason: reason.clone(),
                };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                guard.pending_host_commits.remove(&handoff_id);
                Err(HandoffError::InvalidState(reason))
            }
            (
                HandoffState::Prepared {
                    recipient_binding_id: bound_id,
                    ..
                },
                HostCommitHandoffOutcome::Uncertain { detail },
            ) if *bound_id == recipient_binding_id => {
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                guard.pending_host_commits.insert(
                    handoff_id,
                    PendingHostCommitState::Uncertain {
                        last_error: detail.clone(),
                        recorded_at_unix_ms: now_ms,
                    },
                );
                Err(HandoffError::InvalidState(format!(
                    "handoff_commit_uncertain: {detail}"
                )))
            }
            (HandoffState::Committed { .. }, _) => {
                let out = tx.clone();
                guard.pending_host_commits.remove(&handoff_id);
                Ok((out, false))
            }
            (HandoffState::Expired, _) => {
                guard.pending_host_commits.remove(&handoff_id);
                Err(HandoffError::Expired)
            }
            (HandoffState::Aborted { reason }, _) => {
                let r = reason.clone();
                guard.pending_host_commits.remove(&handoff_id);
                Err(HandoffError::InvalidState(format!("aborted: {r}")))
            }
            _ => Err(HandoffError::InvalidState(
                "handoff state changed concurrently during commit".to_string(),
            )),
        }
    }

    /// Reconcile a `Prepared` or pending-host-commit transaction against the host's
    /// authoritative `handoff_id` outcome (called on status query AND quiescence promotion
    /// events so delayed promotion or lost host replies always resolve cleanly — `Board A F2`).
    pub fn apply_reconciled_host_outcome(
        &self,
        handoff_id: Uuid,
        now_ms: u64,
        committed_writer_gen: Option<u64>,
        rejected_reason: Option<String>,
    ) -> Option<HandoffTransaction> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.records.get_mut(&handoff_id)?;
        if !matches!(tx.state, HandoffState::Prepared { .. }) {
            let out = tx.clone();
            guard.pending_host_commits.remove(&handoff_id);
            return Some(out);
        }
        if let Some(new_writer_gen) = committed_writer_gen {
            tx.state = HandoffState::Committed { new_writer_gen };
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
            let out = tx.clone();
            guard.pending_host_commits.remove(&handoff_id);
            return Some(out);
        }
        if let Some(reason) = rejected_reason {
            tx.state = HandoffState::Aborted { reason };
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
            let out = tx.clone();
            guard.pending_host_commits.remove(&handoff_id);
            return Some(out);
        }
        Some(tx.clone())
    }

    /// Update a pending host commit to `QuiescencePending` when reconciliation discovers the
    /// host parked the handoff behind an in-flight OS write.
    pub fn record_reconciled_quiescence_pending(
        &self,
        handoff_id: Uuid,
        writer_gen: u64,
        binding_gen: u64,
        blocked_since_ms: u64,
        now_ms: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = guard.records.get_mut(&handoff_id)
            && matches!(tx.state, HandoffState::Prepared { .. })
        {
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
            guard.pending_host_commits.insert(
                handoff_id,
                PendingHostCommitState::QuiescencePending {
                    writer_gen,
                    binding_gen,
                    blocked_since_ms,
                },
            );
        }
    }

    /// Clear `pending_host_commits` when the host authoritatively confirms `Unknown`
    /// AND the transaction's prepare TTL has already expired (meaning commit never reached host).
    pub fn clear_uncertain_if_host_unknown_and_expired(&self, handoff_id: Uuid, now_ms: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(
            guard.pending_host_commits.get(&handoff_id),
            Some(PendingHostCommitState::Uncertain { .. })
        ) && guard
            .records
            .get(&handoff_id)
            .is_some_and(|tx| tx.is_prepare_expired(now_ms))
        {
            guard.pending_host_commits.remove(&handoff_id);
        }
    }

    /// Whether `handoff_id` requires host outcome reconciliation via `query_session_handoff_outcome`
    /// (`Submitted`, `QuiescencePending`, or `Uncertain` — `Board A F2`, `Board C #3`).
    pub fn needs_host_reconciliation(&self, handoff_id: Uuid) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_host_commits.contains_key(&handoff_id)
            || guard.in_flight_commits.contains(&handoff_id)
    }

    /// Whether `handoff_id` is currently waiting on host quiescence promotion.
    pub fn is_quiescence_pending(&self, handoff_id: Uuid) -> Option<(u64, u64, u64)> {
        match self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_host_commits
            .get(&handoff_id)
        {
            Some(PendingHostCommitState::QuiescencePending {
                writer_gen,
                binding_gen,
                blocked_since_ms,
            }) => Some((*writer_gen, *binding_gen, *blocked_since_ms)),
            _ => None,
        }
    }

    /// Record the committed [`WriterLease`] + `confirmed_input_offset` for `handoff_id`
    /// so `POST /commit` and `GET /handoff/{id}` return complete authoritative lease metadata.
    ///
    /// Ignores stale-epoch or disposed transactions so a late async completion can NEVER
    /// repopulate `committed_leases` after an account transition (`R7-A2`).
    pub fn record_committed_lease(
        &self,
        handoff_id: Uuid,
        lease: WriterLease,
        confirmed_input_offset: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.disposed_handoffs.contains_key(&handoff_id)
            || guard.records.get(&handoff_id).is_some_and(|tx| {
                tx.account_epoch != guard.current_account_epoch
                    || tx.principal_id != guard.current_principal_id
            })
        {
            return;
        }
        guard
            .committed_leases
            .insert(handoff_id, (lease, confirmed_input_offset));
    }

    /// Look up any retained committed [`WriterLease`] + `confirmed_input_offset` for `handoff_id`.
    pub fn committed_lease(&self, handoff_id: Uuid) -> Option<(WriterLease, u64)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.committed_leases.get(&handoff_id).cloned()
    }

    /// Abort a non-terminal handoff transaction and retain the terminal outcome for `300s`.
    pub fn abort_handoff(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        match &tx.state {
            HandoffState::Pending | HandoffState::Prepared { .. } => {
                tx.state = HandoffState::Aborted {
                    reason: reason.into(),
                };
                tx.status_retention_until_unix_ms = tx
                    .status_retention_until_unix_ms
                    .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
                let out = tx.clone();
                guard.pending_host_commits.remove(&handoff_id);
                guard.committed_leases.remove(&handoff_id);
                Ok(out)
            }
            HandoffState::Committed { .. } => Err(HandoffError::InvalidState(
                "cannot abort already-committed handoff".to_string(),
            )),
            HandoffState::Expired | HandoffState::Aborted { .. } => Ok(tx.clone()),
        }
    }

    /// Query current or retained terminal handoff status (retained `300s` for lost-reply recovery).
    pub fn query_status(
        &self,
        handoff_id: Uuid,
        caller: &LocalCallerAuth,
        now_ms: u64,
    ) -> Result<HandoffTransaction, HandoffError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::gc_expired_retention(&mut guard, now_ms);
        Self::verify_active_caller(&guard, caller)?;

        let is_pending_host_commit = guard.pending_host_commits.contains_key(&handoff_id);
        let is_pending_cancel = guard
            .pending_handoff_cancellations
            .contains_key(&handoff_id);
        let tx = guard
            .records
            .get_mut(&handoff_id)
            .ok_or(HandoffError::NotFound)?;
        Self::verify_tx_ownership(tx, caller)?;

        if matches!(tx.state, HandoffState::Pending | HandoffState::Prepared { .. })
            && !is_pending_host_commit
            && !is_pending_cancel
            && tx.is_prepare_expired(now_ms)
        {
            tx.state = HandoffState::Expired;
            tx.status_retention_until_unix_ms = tx
                .status_retention_until_unix_ms
                .max(now_ms.saturating_add(HANDOFF_STATUS_RETENTION_TTL_MS));
        }
        Ok(tx.clone())
    }

    fn verify_active_caller(
        store: &HandoffStore,
        caller: &LocalCallerAuth,
    ) -> Result<(), HandoffError> {
        if caller.account_epoch != store.current_account_epoch {
            return Err(HandoffError::Unauthorized(format!(
                "account_epoch mismatch: caller {}, active {}",
                caller.account_epoch, store.current_account_epoch
            )));
        }
        if caller.principal_id != store.current_principal_id {
            return Err(HandoffError::Unauthorized(format!(
                "principal_id mismatch: caller {}",
                caller.principal_id
            )));
        }
        Ok(())
    }

    fn verify_tx_ownership(
        tx: &HandoffTransaction,
        caller: &LocalCallerAuth,
    ) -> Result<(), HandoffError> {
        if tx.account_epoch != caller.account_epoch {
            return Err(HandoffError::Unauthorized(format!(
                "transaction account_epoch {} does not match caller {}",
                tx.account_epoch, caller.account_epoch
            )));
        }
        if tx.principal_id != caller.principal_id {
            return Err(HandoffError::Unauthorized(
                "transaction principal_id mismatch".to_string(),
            ));
        }
        Ok(())
    }

    fn gc_expired_retention(store: &mut HandoffStore, now_ms: u64) {
        let pending_commits = &store.pending_host_commits;
        let pending_cancels = &store.pending_handoff_cancellations;
        store.records.retain(|id, tx| {
            tx.is_status_retained(now_ms)
                || pending_commits.contains_key(id)
                || pending_cancels.contains_key(id)
        });
        let records = &store.records;
        store.committed_leases.retain(|id, _| records.contains_key(id));
        store
            .pending_host_commits
            .retain(|id, _| records.contains_key(id));
        store.disposed_handoffs.retain(|_, until| *until > now_ms);
    }
}

pub fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_id::ObjectId;
    use meshharbor_node_core::session::{
        ControlOutcome, HANDOFF_PREPARE_TTL_MS, SESSION_PROTOCOL_REVISION, SessionControlIntent,
        SessionControlRequest,
    };
    use std::sync::Arc;

    fn sample_key() -> SessionKey {
        SessionKey {
            agent_id: ObjectId::new(),
            session_id: Uuid::new_v4(),
            host_incarnation: Uuid::new_v4(),
        }
    }

    #[test]
    fn single_consumption_race_allows_exactly_one_claimer_and_returns_409_to_second() {
        let mgr = Arc::new(HandoffManager::new("user-alice", 42));
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 42,
        };
        let t0 = 1_000_000u64;
        let created = mgr.create_handoff(&auth, sample_key(), 3, t0).unwrap();
        assert_eq!(created.state, HandoffState::Pending);

        // Concurrent claim race from 8 competing callers: strictly 1 succeeds, 7 get AlreadyClaimed.
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for pid in 1000u32..1008 {
            let m = Arc::clone(&mgr);
            let b = Arc::clone(&barrier);
            let a = auth.clone();
            let id = created.handoff_id;
            handles.push(std::thread::spawn(move || {
                b.wait();
                m.claim_recipient(id, &a, pid, t0 + 500)
            }));
        }
        let mut successes = 0usize;
        let mut already_claimed = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(tx) => {
                    assert!(matches!(tx.state, HandoffState::Prepared { .. }));
                    successes += 1;
                }
                Err(HandoffError::AlreadyClaimed) => already_claimed += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(already_claimed, 7);
    }

    #[test]
    fn rejects_wrong_account_epoch_and_wrong_principal_id() {
        let mgr = HandoffManager::new("user-alice", 10);
        let alice = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 10,
        };
        let wrong_epoch = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 11,
        };
        let wrong_principal = LocalCallerAuth {
            principal_id: "user-bob".into(),
            account_epoch: 10,
        };
        let t0 = 2_000_000u64;
        let tx = mgr.create_handoff(&alice, sample_key(), 1, t0).unwrap();

        assert!(matches!(
            mgr.claim_recipient(tx.handoff_id, &wrong_epoch, 2001, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
        assert!(matches!(
            mgr.claim_recipient(tx.handoff_id, &wrong_principal, 2002, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
        assert!(matches!(
            mgr.query_status(tx.handoff_id, &wrong_principal, t0 + 100),
            Err(HandoffError::Unauthorized(_))
        ));
    }

    #[test]
    fn enforces_prepare_ttl_expiry_and_300s_lost_reply_status_recovery() {
        let mgr = HandoffManager::new("user-alice", 7);
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 7,
        };
        let t0 = 5_000_000u64;

        // 1. Prepare TTL (30s) expiry returns Expired (HTTP 410), while status stays retained for 300s!
        let exp_tx = mgr.create_handoff(&auth, sample_key(), 2, t0).unwrap();
        assert_eq!(
            mgr.claim_recipient(exp_tx.handoff_id, &auth, 3001, t0 + HANDOFF_PREPARE_TTL_MS),
            Err(HandoffError::Expired)
        );
        let status_after_200s = mgr
            .query_status(exp_tx.handoff_id, &auth, t0 + 200_000)
            .unwrap();
        assert_eq!(status_after_200s.state, HandoffState::Expired);

        // 2. Full commit integrated with live SessionArbiter + lost-reply recovery 250s later!
        let key = sample_key();
        let mut arbiter = crate::ssh_pty_host::arbiter::SessionArbiter::new(key, 120, 40);
        let caller_id = crate::ssh_pty_host::arbiter::CallerIdentity {
            principal_id: "user-alice".into(),
            device_label: Some("desktop".into()),
        };
        let attach_req = SessionControlRequest {
            protocol_revision: SESSION_PROTOCOL_REVISION,
            request_id: Uuid::new_v4(),
            issued_at_unix_ms: t0,
            expires_at_unix_ms: t0 + 60_000,
            request_digest: [0u8; 32],
            session: key,
            intent: SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            },
        }
        .with_computed_digest();
        let (out, _) = arbiter.handle_control(&attach_req, caller_id.clone(), t0);
        let initial_gen = match out {
            ControlOutcome::Granted { lease } => lease.writer_gen,
            other => panic!("expected Granted, got {other:?}"),
        };

        let tx = mgr
            .create_handoff(&auth, key, initial_gen, t0 + 1_000)
            .unwrap();
        let prepared = mgr
            .claim_recipient(tx.handoff_id, &auth, 4242, t0 + 2_000)
            .unwrap();
        let bound_id = match prepared.state {
            HandoffState::Prepared {
                recipient_binding_id,
                recipient_pid,
            } => {
                assert_eq!(recipient_pid, 4242);
                recipient_binding_id
            }
            other => panic!("expected Prepared, got {other:?}"),
        };

        // Wrong binding ID rejected before touching arbiter.
        assert!(matches!(
            mgr.commit_handoff(tx.handoff_id, &auth, Uuid::new_v4(), t0 + 3_000, |_, _, _| Ok(99)),
            Err(HandoffError::InvalidState(_))
        ));

        // Exact recipient_binding_id commits on SessionArbiter!
        let committed = mgr
            .commit_handoff(tx.handoff_id, &auth, bound_id, t0 + 3_000, |skey, exp_gen, rbid| {
                arbiter.register_handoff_recipient(
                    rbid,
                    crate::ssh_pty_host::arbiter::CallerIdentity {
                        principal_id: "user-alice".into(),
                        device_label: Some("native-terminal".into()),
                    },
                );
                let handoff_req = SessionControlRequest {
                    protocol_revision: SESSION_PROTOCOL_REVISION,
                    request_id: Uuid::new_v4(),
                    issued_at_unix_ms: t0 + 3_000,
                    expires_at_unix_ms: t0 + 63_000,
                    request_digest: [0u8; 32],
                    session: skey,
                    intent: SessionControlIntent::Handoff {
                        expected_writer_gen: exp_gen,
                        deadline_ms: 3_000,
                        recipient_binding_id: rbid,
                    },
                }
                .with_computed_digest();
                let (ho_out, _) =
                    arbiter.handle_control(&handoff_req, caller_id.clone(), t0 + 3_000);
                let pending_id = match ho_out {
                    ControlOutcome::HandoffPending { handoff_id, .. } => handoff_id,
                    other => return Err(format!("unexpected handoff initiate outcome: {other:?}")),
                };
                let Some((ack_out, _)) =
                    arbiter.acknowledge_handoff(pending_id, exp_gen, t0 + 3_100)
                else {
                    return Err("acknowledge_handoff returned None".into());
                };
                match ack_out {
                    ControlOutcome::HandoffCommitted { lease } => Ok(lease.writer_gen),
                    other => Err(format!("unexpected handoff commit outcome: {other:?}")),
                }
            })
            .unwrap();
        assert_eq!(
            committed.state,
            HandoffState::Committed {
                new_writer_gen: initial_gen + 1
            }
        );

        // Lost-reply recovery: Desktop queries 250s later (well past 30s prepare_ttl, within 300s retention!).
        let recovered = mgr
            .query_status(tx.handoff_id, &auth, t0 + 250_000)
            .unwrap();
        assert_eq!(
            recovered.state,
            HandoffState::Committed {
                new_writer_gen: initial_gen + 1
            }
        );

        // Past 300s status retention TTL -> purged cleanly (404 NotFound).
        assert_eq!(
            mgr.query_status(
                tx.handoff_id,
                &auth,
                t0 + 3_000 + HANDOFF_STATUS_RETENTION_TTL_MS + 1,
            ),
            Err(HandoffError::NotFound)
        );
    }

    #[tokio::test]
    async fn uncertain_commit_stays_reconcilable_past_prepare_ttl_and_prunes_auxiliary_maps() {
        let mgr = HandoffManager::new("user-alice", 1);
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 1,
        };
        let t0 = 10_000_000u64;
        let key = sample_key();

        let tx = mgr.create_handoff(&auth, key, 1, t0).unwrap();
        let prep = mgr.claim_recipient(tx.handoff_id, &auth, 777, t0 + 100).unwrap();
        let bound_id = match prep.state {
            HandoffState::Prepared {
                recipient_binding_id,
                ..
            } => recipient_binding_id,
            other => panic!("expected Prepared, got {other:?}"),
        };

        // Simulate IPC timeout / lost commit reply -> MUST stay in pending reconciliation mode!
        let err = mgr
            .commit_handoff_async(tx.handoff_id, &auth, bound_id, t0 + 200, |_, _, _, _| async {
                Err("ipc reply timed out".to_string())
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("handoff_commit_uncertain"));
        assert!(
            mgr.needs_host_reconciliation(tx.handoff_id),
            "uncertain commit must remain in pending_host_commits for reconciliation"
        );

        // Even well past 30s prepare_ttl, query_status MUST NOT falsely expire it as Prepared!
        let still_prep = mgr
            .query_status(tx.handoff_id, &auth, t0 + HANDOFF_PREPARE_TTL_MS + 5_000)
            .unwrap();
        assert!(matches!(still_prep.state, HandoffState::Prepared { .. }));

        // Once host reconciliation discovers Committed, transaction resolves cleanly!
        let resolved = mgr
            .apply_reconciled_host_outcome(
                tx.handoff_id,
                t0 + HANDOFF_PREPARE_TTL_MS + 6_000,
                Some(2),
                None,
            )
            .unwrap();
        assert_eq!(resolved.state, HandoffState::Committed { new_writer_gen: 2 });
        assert!(!mgr.needs_host_reconciliation(tx.handoff_id));

        // Record a committed lease, then verify account transition & GC prune auxiliary maps (`Board A P2-E`).
        let lease = WriterLease {
            writer_id: Uuid::new_v4(),
            writer_gen: 2,
            binding_gen: 1,
            binding_id: bound_id,
            principal_id: "user-alice".into(),
            device_label: None,
            input_stream_id: Uuid::new_v4(),
            capability_token: meshharbor_node_core::session::OpaqueRevocableToken::new("tok"),
        };
        mgr.record_committed_lease(tx.handoff_id, lease, 42);
        assert!(mgr.committed_lease(tx.handoff_id).is_some());

        // Pending commit in epoch 1 gets reported as disposed on account switch and all maps pruned!
        let tx2 = mgr.create_handoff(&auth, key, 2, t0 + 50_000).unwrap();
        let prep2 = mgr.claim_recipient(tx2.handoff_id, &auth, 778, t0 + 50_100).unwrap();
        let bid2 = match prep2.state {
            HandoffState::Prepared {
                recipient_binding_id,
                ..
            } => recipient_binding_id,
            _ => unreachable!(),
        };
        let _ = mgr
            .commit_handoff_async(tx2.handoff_id, &auth, bid2, t0 + 50_200, |_, _, _, _| async {
                Ok(HostCommitHandoffOutcome::PendingQuiescence {
                    writer_gen: 3,
                    binding_gen: 1,
                    blocked_since_ms: t0 + 50_200,
                })
            })
            .await
            .unwrap();
        let disposed = mgr.set_active_account("user-bob", 2, t0 + 51_000);
        assert_eq!(disposed.len(), 1);
        assert_eq!(disposed[0].handoff_id, tx2.handoff_id);
        assert!(mgr.committed_lease(tx.handoff_id).is_none());
        assert!(!mgr.needs_host_reconciliation(tx2.handoff_id));
        assert!(mgr.is_handoff_disposed_by_account_transition(tx2.handoff_id, t0 + 51_000));
        assert_eq!(
            mgr.pending_cancellation_count(),
            1,
            "account transition must retain durable cancellation obligation until host confirms"
        );
    }

    #[tokio::test]
    async fn transient_ipc_outage_retains_cancellation_obligation_and_retries_until_confirmed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mgr = HandoffManager::new("user-alice", 1);
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 1,
        };
        let t0 = 20_000_000u64;
        let key = sample_key();

        let tx = mgr.create_handoff(&auth, key, 1, t0).unwrap();
        let prep = mgr.claim_recipient(tx.handoff_id, &auth, 900, t0 + 100).unwrap();
        let bid = match prep.state {
            HandoffState::Prepared {
                recipient_binding_id,
                ..
            } => recipient_binding_id,
            _ => unreachable!(),
        };
        let _ = mgr
            .commit_handoff_async(tx.handoff_id, &auth, bid, t0 + 200, |_, _, _, _| async {
                Ok(HostCommitHandoffOutcome::PendingQuiescence {
                    writer_gen: 2,
                    binding_gen: 1,
                    blocked_since_ms: t0 + 200,
                })
            })
            .await
            .unwrap();

        // Account switch disposes the pending handoff and records cancellation obligation!
        let disposed = mgr.set_active_account("user-bob", 2, t0 + 300);
        assert_eq!(disposed.len(), 1);
        assert_eq!(mgr.pending_cancellation_count(), 1);

        // First two host IPC sweeps fail transiently -> obligation MUST stay queued!
        let attempts = Arc::new(AtomicUsize::new(0));
        let run_sweep = || {
            let att = Arc::clone(&attempts);
            mgr.drain_pending_cancellations_with(move |_item| {
                let n = att.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if n < 3 {
                        Err("transient host IPC outage".to_string())
                    } else {
                        Ok(true)
                    }
                }
            })
        };

        assert_eq!(run_sweep().await, (0, 1));
        assert_eq!(mgr.pending_cancellation_count(), 1);
        assert_eq!(run_sweep().await, (0, 1));
        assert_eq!(mgr.pending_cancellation_count(), 1);

        // Third sweep succeeds once host IPC recovers -> obligation cleared!
        assert_eq!(run_sweep().await, (1, 0));
        assert_eq!(mgr.pending_cancellation_count(), 0);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn upgraded_cancellation_obligation_bumps_gen_and_rejects_stale_confirmation() {
        let mgr = HandoffManager::new("user-alice", 1);
        let auth = LocalCallerAuth {
            principal_id: "user-alice".into(),
            account_epoch: 1,
        };
        let t0 = 30_000_000u64;
        let key = sample_key();

        let tx = mgr.create_handoff(&auth, key, 1, t0).unwrap();
        let _prep = mgr.claim_recipient(tx.handoff_id, &auth, 901, t0 + 100).unwrap();

        // Enqueue non-revoking `/abort` cancellation obligation in epoch 1.
        let gen1 = mgr.enqueue_pending_cancellation_with_mode(
            tx.handoff_id,
            key,
            "client_abort",
            false,
            t0 + 200,
        );
        let snap1 = mgr.pending_cancellation_for(tx.handoff_id).unwrap();
        assert_eq!(snap1.originating_account_epoch, 1);
        assert!(!snap1.revoke_if_committed);
        assert_eq!(snap1.obligation_gen, gen1);

        // Account transitions to epoch 2 -> upgrades stored obligation to `revoke_if_committed = true`
        // and monotonically increments `obligation_gen` while preserving `originating_account_epoch = 1`!
        let _ = mgr.set_active_account("user-bob", 2, t0 + 300);
        let snap2 = mgr.pending_cancellation_for(tx.handoff_id).unwrap();
        assert_eq!(snap2.originating_account_epoch, 1);
        assert!(snap2.revoke_if_committed);
        assert!(snap2.obligation_gen > gen1);

        // Stale gen1 confirmation MUST NOT remove the upgraded obligation!
        assert!(
            !mgr.mark_cancellation_confirmed_if_gen(tx.handoff_id, gen1),
            "stale obligation_gen must never clear an upgraded cancellation obligation"
        );
        assert!(mgr.is_cancellation_pending(tx.handoff_id));

        // Matching upgraded obligation_gen removes it cleanly!
        assert!(mgr.mark_cancellation_confirmed_if_gen(tx.handoff_id, snap2.obligation_gen));
        assert!(!mgr.is_cancellation_pending(tx.handoff_id));
    }
}
