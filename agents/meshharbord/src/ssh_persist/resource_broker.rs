// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Byte-allocated node-wide resource admission broker (`I12`).
//!
//! Enforces `NodeSessionResourceEnvelope` across all byte categories:
//! - VT terminal buffers (`max_vt_memory_per_session`, `aggregate_vt_memory_node`)
//! - Scrollback rings (`aggregate_scrollback_bytes`)
//! - Snapshot copies (`max_snapshot_bytes`, `max_concurrent_snapshot_copies_node`)
//! - Pending control requests (`max_request_payload_bytes`, `max_pending_requests_per_host`)
//! - Input queues (`max_input_queue_bytes_per_session`, `aggregate_input_queue_node`)
//! - Viewer output / transport queues (`per_viewer_output_queue_bytes`, `aggregate_transport_buf_bytes`)
//! - Session / viewer / connection / worker counts and local recording disk budget (`0` on `isvoro-hk`!)
//!
//! Persists lock-protected reservations across daemon restarts and reconciles on host adoption.
//! Implements the deterministic 5-stage pressure degradation ladder — NEVER dropping accepted
//! input or killing live tasks.

use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use meshharbor_node_core::session::NodeSessionResourceEnvelope;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

const RESERVATIONS_FILE_NAME: &str = "session-resource-reservations.json";

/// Explicit admission rejection error returned when any `NodeSessionResourceEnvelope` cap is hit.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResourceAdmissionError {
    #[error("session limit reached ({active}/{max})")]
    MaxSessionsReached { active: usize, max: usize },
    #[error("viewer limit reached for session ({active}/{max})")]
    MaxViewersPerSession { active: usize, max: usize },
    #[error("node-wide viewer limit reached ({active}/{max})")]
    MaxTotalViewersNode { active: usize, max: usize },
    #[error("node-wide transport connection limit reached ({active}/{max})")]
    MaxTransportConnsNode { active: usize, max: usize },
    #[error("geometry {cols}x{rows} exceeds envelope cap {max_cols}x{max_rows}")]
    GeometryExceeded {
        cols: u16,
        rows: u16,
        max_cols: u16,
        max_rows: u16,
    },
    #[error("category {category} budget exceeded (requested={requested}, limit={limit})")]
    CategoryBudgetExceeded {
        category: &'static str,
        requested: u64,
        limit: u64,
    },
    #[error("node session memory ceiling exceeded (projected={projected}, ceiling={ceiling})")]
    NodeMemoryCeilingExceeded { projected: u64, ceiling: u64 },
    #[error("local recording blob budget is zero (disk spooling disabled on this host)")]
    ZeroLocalBlobBudget,
    #[error("local recording disk budget exceeded (projected={projected}, budget={budget})")]
    RecordingDiskBudgetExceeded { projected: u64, budget: u64 },
    #[error("compression/search worker concurrency cap reached ({active}/{max})")]
    MaxWorkersReached { active: usize, max: usize },
    #[error("session {0} is not registered in resource broker")]
    SessionNotRegistered(Uuid),
}

/// Ordered deterministic pressure degradation ladder (`I12`).
///
/// By type construction, there is NO action to drop accepted input or kill live tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureDegradationAction {
    /// Stage 1: Pause background recording indexing / Tier 2 search workers.
    PauseSearchIndex,
    /// Stage 2: Compact or pause local recording streams.
    CompactRecording,
    /// Stage 3: Shed non-essential scrollback history.
    ShedScrollback,
    /// Stage 4: Switch slow viewers from raw output queues to viewport snapshots.
    SwitchSlowViewersToSnapshots,
    /// Stage 5: Apply producer backpressure on PTY reads while preserving accepted input & live tasks.
    ApplyPtyReadBackpressure,
}

/// Persisted per-session byte reservation record reconciled across daemon restarts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReservation {
    pub session_id: Uuid,
    pub vt_bytes: u64,
    pub scrollback_bytes: u64,
    pub snapshot_bytes: u64,
    pub active_snapshot_copies: usize,
    pub pending_request_bytes: u64,
    pub pending_request_count: usize,
    pub input_queue_bytes: u64,
    pub viewer_output_queues: BTreeMap<Uuid, u64>,
    pub recording_disk_bytes: u64,
}

impl SessionReservation {
    pub fn memory_bytes(&self) -> u64 {
        let transport: u64 = self.viewer_output_queues.values().copied().sum();
        self.vt_bytes
            .saturating_add(self.scrollback_bytes)
            .saturating_add(self.snapshot_bytes)
            .saturating_add(self.pending_request_bytes)
            .saturating_add(self.input_queue_bytes)
            .saturating_add(transport)
    }
}

/// Snapshot of current node-wide byte utilization across every envelope category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsageSnapshot {
    pub active_sessions: usize,
    pub total_viewers: usize,
    pub transport_conns: usize,
    pub active_snapshot_copies: usize,
    pub active_search_compression_workers: usize,
    pub vt_bytes: u64,
    pub scrollback_bytes: u64,
    pub snapshot_bytes: u64,
    pub pending_request_bytes: u64,
    pub input_queue_bytes: u64,
    pub transport_buf_bytes: u64,
    pub total_memory_bytes: u64,
    pub node_session_memory_ceiling: u64,
    pub recording_disk_bytes: u64,
    pub local_recording_blob_budget_bytes: u64,
}

/// Result of reconciling persisted reservations against surviving adopted hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationReconcileReport {
    pub retained_sessions: usize,
    pub released_orphan_sessions: usize,
    pub freed_memory_bytes: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedBrokerLedger {
    sessions: BTreeMap<Uuid, SessionReservation>,
}

#[derive(Debug, Default)]
struct BrokerState {
    sessions: BTreeMap<Uuid, SessionReservation>,
    transport_conns: usize,
    active_search_compression_workers: usize,
}

impl BrokerState {
    fn snapshot(&self, env: &NodeSessionResourceEnvelope) -> ResourceUsageSnapshot {
        let mut total_viewers = 0usize;
        let mut active_snapshot_copies = 0usize;
        let mut vt_bytes = 0u64;
        let mut scrollback_bytes = 0u64;
        let mut snapshot_bytes = 0u64;
        let mut pending_request_bytes = 0u64;
        let mut input_queue_bytes = 0u64;
        let mut transport_buf_bytes = 0u64;
        let mut recording_disk_bytes = 0u64;

        for s in self.sessions.values() {
            total_viewers = total_viewers.saturating_add(s.viewer_output_queues.len());
            active_snapshot_copies = active_snapshot_copies.saturating_add(s.active_snapshot_copies);
            vt_bytes = vt_bytes.saturating_add(s.vt_bytes);
            scrollback_bytes = scrollback_bytes.saturating_add(s.scrollback_bytes);
            snapshot_bytes = snapshot_bytes.saturating_add(s.snapshot_bytes);
            pending_request_bytes = pending_request_bytes.saturating_add(s.pending_request_bytes);
            input_queue_bytes = input_queue_bytes.saturating_add(s.input_queue_bytes);
            let viewer_sum: u64 = s.viewer_output_queues.values().copied().sum();
            transport_buf_bytes = transport_buf_bytes.saturating_add(viewer_sum);
            recording_disk_bytes = recording_disk_bytes.saturating_add(s.recording_disk_bytes);
        }

        let total_memory_bytes = vt_bytes
            .saturating_add(scrollback_bytes)
            .saturating_add(snapshot_bytes)
            .saturating_add(pending_request_bytes)
            .saturating_add(input_queue_bytes)
            .saturating_add(transport_buf_bytes);

        ResourceUsageSnapshot {
            active_sessions: self.sessions.len(),
            total_viewers,
            transport_conns: self.transport_conns,
            active_snapshot_copies,
            active_search_compression_workers: self.active_search_compression_workers,
            vt_bytes,
            scrollback_bytes,
            snapshot_bytes,
            pending_request_bytes,
            input_queue_bytes,
            transport_buf_bytes,
            total_memory_bytes,
            node_session_memory_ceiling: env.node_session_memory_ceiling,
            recording_disk_bytes,
            local_recording_blob_budget_bytes: env.local_recording_blob_budget_bytes,
        }
    }
}

/// Lock-protected byte-allocated node resource admission broker.
pub struct NodeResourceBroker {
    envelope: NodeSessionResourceEnvelope,
    ledger_path: Option<PathBuf>,
    state: Mutex<BrokerState>,
}

impl NodeResourceBroker {
    /// Open or initialize the broker, loading any persisted reservation ledger from `state_dir`.
    pub fn open(
        envelope: NodeSessionResourceEnvelope,
        state_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        let mut initial = BrokerState::default();
        let ledger_path = if let Some(dir) = state_dir {
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("create resource broker state dir failed: {e}"))?;
            let path = dir.join(RESERVATIONS_FILE_NAME);
            match std::fs::read(&path) {
                Ok(bytes) => {
                    if let Ok(parsed) = serde_json::from_slice::<PersistedBrokerLedger>(&bytes) {
                        initial.sessions = parsed.sessions;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("read resource broker ledger failed: {e}")),
            }
            Some(path)
        } else {
            None
        };

        Ok(Self {
            envelope,
            ledger_path,
            state: Mutex::new(initial),
        })
    }

    pub fn envelope(&self) -> &NodeSessionResourceEnvelope {
        &self.envelope
    }

    /// Maximum VT parse slice bytes per scheduler turn (`64 KiB` compact VPS / `128 KiB` workstation).
    pub fn vt_parse_slice_bytes(&self) -> usize {
        self.envelope.max_vt_parse_slice_bytes
    }

    pub fn usage_snapshot(&self) -> ResourceUsageSnapshot {
        let guard = self.state.lock().unwrap();
        guard.snapshot(&self.envelope)
    }

    fn persist_locked(&self, state: &BrokerState) {
        let Some(ref path) = self.ledger_path else {
            return;
        };
        let ledger = PersistedBrokerLedger {
            sessions: state.sessions.clone(),
        };
        let Ok(encoded) = serde_json::to_vec(&ledger) else {
            return;
        };
        let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
        let write_ok = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(&encoded)?;
                f.sync_all()
            })
            .is_ok();
        if write_ok {
            let _ = std::fs::rename(&tmp, path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Reconcile persisted reservations during daemon startup adoption:
    /// retain ONLY surviving adopted hosts and release reservations of dead hosts.
    pub fn reconcile_adopted_sessions(
        &self,
        adopted_session_ids: &HashSet<Uuid>,
    ) -> ReservationReconcileReport {
        let mut guard = self.state.lock().unwrap();
        let before_count = guard.sessions.len();
        let mut freed_memory_bytes = 0u64;
        guard.sessions.retain(|sid, res| {
            if adopted_session_ids.contains(sid) {
                // Transient snapshot copies / viewers / pending IPC requests do not survive daemon crash.
                res.snapshot_bytes = 0;
                res.active_snapshot_copies = 0;
                res.pending_request_bytes = 0;
                res.pending_request_count = 0;
                res.viewer_output_queues.clear();
                true
            } else {
                freed_memory_bytes = freed_memory_bytes.saturating_add(res.memory_bytes());
                false
            }
        });
        let retained_sessions = guard.sessions.len();
        let released_orphan_sessions = before_count.saturating_sub(retained_sessions);
        self.persist_locked(&guard);
        ReservationReconcileReport {
            retained_sessions,
            released_orphan_sessions,
            freed_memory_bytes,
        }
    }

    /// Validate requested terminal geometry against `max_cols x max_rows` (`512 x 256`).
    pub fn validate_geometry(&self, cols: u16, rows: u16) -> Result<(), ResourceAdmissionError> {
        if cols == 0 || rows == 0 || cols > self.envelope.max_cols || rows > self.envelope.max_rows {
            return Err(ResourceAdmissionError::GeometryExceeded {
                cols,
                rows,
                max_cols: self.envelope.max_cols,
                max_rows: self.envelope.max_rows,
            });
        }
        Ok(())
    }

    /// Admit a new session with initial VT and scrollback byte reservations.
    pub fn admit_session(
        &self,
        session_id: Uuid,
        vt_bytes: u64,
        scrollback_bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        let mut guard = self.state.lock().unwrap();
        if !guard.sessions.contains_key(&session_id)
            && guard.sessions.len() >= self.envelope.max_active_sessions
        {
            return Err(ResourceAdmissionError::MaxSessionsReached {
                active: guard.sessions.len(),
                max: self.envelope.max_active_sessions,
            });
        }
        if vt_bytes > self.envelope.max_vt_memory_per_session as u64 {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "vt_per_session",
                requested: vt_bytes,
                limit: self.envelope.max_vt_memory_per_session as u64,
            });
        }
        let snap = guard.snapshot(&self.envelope);
        let prev = guard.sessions.get(&session_id);
        let prev_vt = prev.map(|s| s.vt_bytes).unwrap_or(0);
        let prev_sb = prev.map(|s| s.scrollback_bytes).unwrap_or(0);

        let next_vt = snap.vt_bytes.saturating_sub(prev_vt).saturating_add(vt_bytes);
        if next_vt > self.envelope.aggregate_vt_memory_node {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "aggregate_vt_memory_node",
                requested: next_vt,
                limit: self.envelope.aggregate_vt_memory_node,
            });
        }
        let next_sb = snap
            .scrollback_bytes
            .saturating_sub(prev_sb)
            .saturating_add(scrollback_bytes);
        if next_sb > self.envelope.aggregate_scrollback_bytes {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "aggregate_scrollback_bytes",
                requested: next_sb,
                limit: self.envelope.aggregate_scrollback_bytes,
            });
        }
        let next_total = snap
            .total_memory_bytes
            .saturating_sub(prev_vt.saturating_add(prev_sb))
            .saturating_add(vt_bytes)
            .saturating_add(scrollback_bytes);
        if next_total > self.envelope.node_session_memory_ceiling {
            return Err(ResourceAdmissionError::NodeMemoryCeilingExceeded {
                projected: next_total,
                ceiling: self.envelope.node_session_memory_ceiling,
            });
        }

        let entry = guard
            .sessions
            .entry(session_id)
            .or_insert_with(|| SessionReservation {
                session_id,
                ..Default::default()
            });
        entry.vt_bytes = vt_bytes;
        entry.scrollback_bytes = scrollback_bytes;
        self.persist_locked(&guard);
        Ok(guard.snapshot(&self.envelope))
    }

    /// Release all reservations owned by a terminated session.
    pub fn release_session(&self, session_id: Uuid) -> ResourceUsageSnapshot {
        let mut guard = self.state.lock().unwrap();
        guard.sessions.remove(&session_id);
        self.persist_locked(&guard);
        guard.snapshot(&self.envelope)
    }

    /// Reserve one concurrent snapshot copy bounded by `max_snapshot_bytes`,
    /// `max_concurrent_snapshot_copies_node`, and `node_session_memory_ceiling`.
    pub fn reserve_snapshot_copy(
        &self,
        session_id: Uuid,
        snapshot_bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        if snapshot_bytes > self.envelope.max_snapshot_bytes as u64 {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_snapshot_bytes",
                requested: snapshot_bytes,
                limit: self.envelope.max_snapshot_bytes as u64,
            });
        }
        let mut guard = self.state.lock().unwrap();
        if !guard.sessions.contains_key(&session_id) {
            return Err(ResourceAdmissionError::SessionNotRegistered(session_id));
        }
        let snap = guard.snapshot(&self.envelope);
        if snap.active_snapshot_copies >= self.envelope.max_concurrent_snapshot_copies_node {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_concurrent_snapshot_copies_node",
                requested: (snap.active_snapshot_copies + 1) as u64,
                limit: self.envelope.max_concurrent_snapshot_copies_node as u64,
            });
        }
        let projected = snap.total_memory_bytes.saturating_add(snapshot_bytes);
        if projected > self.envelope.node_session_memory_ceiling {
            return Err(ResourceAdmissionError::NodeMemoryCeilingExceeded {
                projected,
                ceiling: self.envelope.node_session_memory_ceiling,
            });
        }
        let entry = guard.sessions.get_mut(&session_id).unwrap();
        entry.active_snapshot_copies += 1;
        entry.snapshot_bytes = entry.snapshot_bytes.saturating_add(snapshot_bytes);
        Ok(guard.snapshot(&self.envelope))
    }

    pub fn release_snapshot_copy(&self, session_id: Uuid, snapshot_bytes: u64) {
        let mut guard = self.state.lock().unwrap();
        if let Some(entry) = guard.sessions.get_mut(&session_id) {
            entry.active_snapshot_copies = entry.active_snapshot_copies.saturating_sub(1);
            entry.snapshot_bytes = entry.snapshot_bytes.saturating_sub(snapshot_bytes);
        }
    }

    /// Reserve one pending control request payload (`<= 64 KiB` and per-host/node cap).
    pub fn reserve_pending_request(
        &self,
        session_id: Uuid,
        payload_bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        if payload_bytes > self.envelope.max_request_payload_bytes as u64 {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_request_payload_bytes",
                requested: payload_bytes,
                limit: self.envelope.max_request_payload_bytes as u64,
            });
        }
        let mut guard = self.state.lock().unwrap();
        let snap = guard.snapshot(&self.envelope);
        let Some(entry) = guard.sessions.get(&session_id) else {
            return Err(ResourceAdmissionError::SessionNotRegistered(session_id));
        };
        if entry.pending_request_count >= self.envelope.max_pending_requests_per_host {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_pending_requests_per_host",
                requested: (entry.pending_request_count + 1) as u64,
                limit: self.envelope.max_pending_requests_per_host as u64,
            });
        }
        let agg_req_cap = (self.envelope.max_request_payload_bytes as u64)
            .saturating_mul(self.envelope.max_pending_requests_per_host as u64);
        let projected_req = snap.pending_request_bytes.saturating_add(payload_bytes);
        if projected_req > agg_req_cap {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "aggregate_pending_requests_node",
                requested: projected_req,
                limit: agg_req_cap,
            });
        }
        let projected = snap.total_memory_bytes.saturating_add(payload_bytes);
        if projected > self.envelope.node_session_memory_ceiling {
            return Err(ResourceAdmissionError::NodeMemoryCeilingExceeded {
                projected,
                ceiling: self.envelope.node_session_memory_ceiling,
            });
        }
        let entry = guard.sessions.get_mut(&session_id).unwrap();
        entry.pending_request_count += 1;
        entry.pending_request_bytes = entry.pending_request_bytes.saturating_add(payload_bytes);
        Ok(guard.snapshot(&self.envelope))
    }

    pub fn release_pending_request(&self, session_id: Uuid, payload_bytes: u64) {
        let mut guard = self.state.lock().unwrap();
        if let Some(entry) = guard.sessions.get_mut(&session_id) {
            entry.pending_request_count = entry.pending_request_count.saturating_sub(1);
            entry.pending_request_bytes = entry.pending_request_bytes.saturating_sub(payload_bytes);
        }
    }

    /// Reserve bytes in a session's fenced PTY input queue.
    pub fn reserve_input_queue(
        &self,
        session_id: Uuid,
        bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        let mut guard = self.state.lock().unwrap();
        let snap = guard.snapshot(&self.envelope);
        let Some(entry) = guard.sessions.get(&session_id) else {
            return Err(ResourceAdmissionError::SessionNotRegistered(session_id));
        };
        let next_session = entry.input_queue_bytes.saturating_add(bytes);
        if next_session > self.envelope.max_input_queue_bytes_per_session as u64 {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_input_queue_bytes_per_session",
                requested: next_session,
                limit: self.envelope.max_input_queue_bytes_per_session as u64,
            });
        }
        let next_node = snap.input_queue_bytes.saturating_add(bytes);
        if next_node > self.envelope.aggregate_input_queue_node {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "aggregate_input_queue_node",
                requested: next_node,
                limit: self.envelope.aggregate_input_queue_node,
            });
        }
        let projected = snap.total_memory_bytes.saturating_add(bytes);
        if projected > self.envelope.node_session_memory_ceiling {
            return Err(ResourceAdmissionError::NodeMemoryCeilingExceeded {
                projected,
                ceiling: self.envelope.node_session_memory_ceiling,
            });
        }
        guard
            .sessions
            .get_mut(&session_id)
            .unwrap()
            .input_queue_bytes = next_session;
        Ok(guard.snapshot(&self.envelope))
    }

    pub fn release_input_queue(&self, session_id: Uuid, bytes: u64) {
        let mut guard = self.state.lock().unwrap();
        if let Some(entry) = guard.sessions.get_mut(&session_id) {
            entry.input_queue_bytes = entry.input_queue_bytes.saturating_sub(bytes);
        }
    }

    /// Admit a viewer (writer or observer) with bounded per-viewer output queue bytes.
    pub fn admit_viewer(
        &self,
        session_id: Uuid,
        viewer_id: Uuid,
        output_queue_bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        if output_queue_bytes > self.envelope.per_viewer_output_queue_bytes as u64 {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "per_viewer_output_queue_bytes",
                requested: output_queue_bytes,
                limit: self.envelope.per_viewer_output_queue_bytes as u64,
            });
        }
        let mut guard = self.state.lock().unwrap();
        let snap = guard.snapshot(&self.envelope);
        let Some(entry) = guard.sessions.get(&session_id) else {
            return Err(ResourceAdmissionError::SessionNotRegistered(session_id));
        };
        let already_present = entry.viewer_output_queues.contains_key(&viewer_id);
        if !already_present {
            if entry.viewer_output_queues.len() >= self.envelope.max_viewers_per_session {
                return Err(ResourceAdmissionError::MaxViewersPerSession {
                    active: entry.viewer_output_queues.len(),
                    max: self.envelope.max_viewers_per_session,
                });
            }
            if snap.total_viewers >= self.envelope.max_total_viewers_node {
                return Err(ResourceAdmissionError::MaxTotalViewersNode {
                    active: snap.total_viewers,
                    max: self.envelope.max_total_viewers_node,
                });
            }
        }
        let prev = entry.viewer_output_queues.get(&viewer_id).copied().unwrap_or(0);
        let next_transport = snap
            .transport_buf_bytes
            .saturating_sub(prev)
            .saturating_add(output_queue_bytes);
        if next_transport > self.envelope.aggregate_transport_buf_bytes {
            return Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "aggregate_transport_buf_bytes",
                requested: next_transport,
                limit: self.envelope.aggregate_transport_buf_bytes,
            });
        }
        let projected = snap
            .total_memory_bytes
            .saturating_sub(prev)
            .saturating_add(output_queue_bytes);
        if projected > self.envelope.node_session_memory_ceiling {
            return Err(ResourceAdmissionError::NodeMemoryCeilingExceeded {
                projected,
                ceiling: self.envelope.node_session_memory_ceiling,
            });
        }
        guard
            .sessions
            .get_mut(&session_id)
            .unwrap()
            .viewer_output_queues
            .insert(viewer_id, output_queue_bytes);
        Ok(guard.snapshot(&self.envelope))
    }

    pub fn release_viewer(&self, session_id: Uuid, viewer_id: Uuid) {
        let mut guard = self.state.lock().unwrap();
        if let Some(entry) = guard.sessions.get_mut(&session_id) {
            entry.viewer_output_queues.remove(&viewer_id);
        }
    }

    pub fn reserve_transport_conn(&self) -> Result<usize, ResourceAdmissionError> {
        let mut guard = self.state.lock().unwrap();
        if guard.transport_conns >= self.envelope.max_transport_conns_node {
            return Err(ResourceAdmissionError::MaxTransportConnsNode {
                active: guard.transport_conns,
                max: self.envelope.max_transport_conns_node,
            });
        }
        guard.transport_conns += 1;
        Ok(guard.transport_conns)
    }

    pub fn release_transport_conn(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.transport_conns = guard.transport_conns.saturating_sub(1);
    }

    /// Enforce node-wide `local_recording_blob_budget_bytes` (strictly `0` on `isvoro-hk`!).
    pub fn set_session_recording_disk_bytes(
        &self,
        session_id: Uuid,
        disk_bytes: u64,
    ) -> Result<ResourceUsageSnapshot, ResourceAdmissionError> {
        if self.envelope.local_recording_blob_budget_bytes == 0 {
            if disk_bytes == 0 {
                return Ok(self.usage_snapshot());
            }
            return Err(ResourceAdmissionError::ZeroLocalBlobBudget);
        }
        let mut guard = self.state.lock().unwrap();
        let snap = guard.snapshot(&self.envelope);
        let Some(entry) = guard.sessions.get(&session_id) else {
            return Err(ResourceAdmissionError::SessionNotRegistered(session_id));
        };
        let projected = snap
            .recording_disk_bytes
            .saturating_sub(entry.recording_disk_bytes)
            .saturating_add(disk_bytes);
        if projected > self.envelope.local_recording_blob_budget_bytes {
            return Err(ResourceAdmissionError::RecordingDiskBudgetExceeded {
                projected,
                budget: self.envelope.local_recording_blob_budget_bytes,
            });
        }
        guard
            .sessions
            .get_mut(&session_id)
            .unwrap()
            .recording_disk_bytes = disk_bytes;
        self.persist_locked(&guard);
        Ok(guard.snapshot(&self.envelope))
    }

    pub fn acquire_search_compression_worker(&self) -> Result<usize, ResourceAdmissionError> {
        let mut guard = self.state.lock().unwrap();
        if guard.active_search_compression_workers
            >= self.envelope.max_concurrent_compression_search_workers
        {
            return Err(ResourceAdmissionError::MaxWorkersReached {
                active: guard.active_search_compression_workers,
                max: self.envelope.max_concurrent_compression_search_workers,
            });
        }
        guard.active_search_compression_workers += 1;
        Ok(guard.active_search_compression_workers)
    }

    pub fn release_search_compression_worker(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.active_search_compression_workers =
            guard.active_search_compression_workers.saturating_sub(1);
    }

    /// Evaluate the deterministic 5-stage pressure degradation ladder from current
    /// node memory and subsystem utilization.
    ///
    /// Order:
    /// 1. `PauseSearchIndex` (`>= 70%`)
    /// 2. `CompactRecording` (`>= 78%`)
    /// 3. `ShedScrollback` (`>= 85%`)
    /// 4. `SwitchSlowViewersToSnapshots` (`>= 92%`)
    /// 5. `ApplyPtyReadBackpressure` (`>= 98%`)
    pub fn evaluate_pressure_ladder(&self) -> Vec<PressureDegradationAction> {
        let snap = self.usage_snapshot();
        Self::pressure_ladder_for_snapshot(&self.envelope, &snap)
    }

    pub fn pressure_ladder_for_snapshot(
        env: &NodeSessionResourceEnvelope,
        snap: &ResourceUsageSnapshot,
    ) -> Vec<PressureDegradationAction> {
        let ceiling = env.node_session_memory_ceiling.max(1);
        let pct = (snap.total_memory_bytes.saturating_mul(100)) / ceiling;
        let mut actions = Vec::new();

        if pct >= 70
            || snap.active_search_compression_workers
                >= env.max_concurrent_compression_search_workers
        {
            actions.push(PressureDegradationAction::PauseSearchIndex);
        }
        if pct >= 78
            || (env.local_recording_blob_budget_bytes > 0
                && snap.recording_disk_bytes.saturating_mul(100)
                    / env.local_recording_blob_budget_bytes
                    >= 85)
        {
            actions.push(PressureDegradationAction::CompactRecording);
        }
        if pct >= 85
            || (env.aggregate_scrollback_bytes > 0
                && snap.scrollback_bytes.saturating_mul(100) / env.aggregate_scrollback_bytes >= 90)
        {
            actions.push(PressureDegradationAction::ShedScrollback);
        }
        if pct >= 92
            || (env.aggregate_transport_buf_bytes > 0
                && snap.transport_buf_bytes.saturating_mul(100)
                    / env.aggregate_transport_buf_bytes
                    >= 90)
        {
            actions.push(PressureDegradationAction::SwitchSlowViewersToSnapshots);
        }
        if pct >= 98 {
            actions.push(PressureDegradationAction::ApplyPtyReadBackpressure);
        }
        actions
    }

    /// Apply scrollback shedding across sessions (Stage 3 of the pressure ladder),
    /// returning total bytes shed without ever touching input queues or live tasks.
    pub fn shed_scrollback_bytes(&self, target_bytes_to_free: u64) -> u64 {
        let mut guard = self.state.lock().unwrap();
        let mut freed = 0u64;
        for entry in guard.sessions.values_mut() {
            if freed >= target_bytes_to_free {
                break;
            }
            let take = entry
                .scrollback_bytes
                .min(target_bytes_to_free.saturating_sub(freed));
            entry.scrollback_bytes = entry.scrollback_bytes.saturating_sub(take);
            freed = freed.saturating_add(take);
        }
        if freed > 0 {
            self.persist_locked(&guard);
        }
        freed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn broker_enforces_compact_vps_envelope_all_categories_and_zero_recording_budget() {
        let mut env = NodeSessionResourceEnvelope::compact_vps();
        env.local_recording_blob_budget_bytes = 0; // simulate isvoro-hk
        let broker = NodeResourceBroker::open(env.clone(), None).unwrap();
        assert_eq!(broker.vt_parse_slice_bytes(), 64 * 1024);

        // Geometry guard (<= 512 x 256)
        assert!(broker.validate_geometry(512, 256).is_ok());
        assert!(matches!(
            broker.validate_geometry(513, 256),
            Err(ResourceAdmissionError::GeometryExceeded { .. })
        ));

        let sid = Uuid::new_v4();
        broker.admit_session(sid, 2 * 1024 * 1024, 4 * 1024 * 1024).unwrap();

        // Zero recording disk budget strictly rejects any non-zero recording disk reservation!
        assert_eq!(
            broker.set_session_recording_disk_bytes(sid, 1),
            Err(ResourceAdmissionError::ZeroLocalBlobBudget)
        );
        assert!(broker.set_session_recording_disk_bytes(sid, 0).is_ok());

        // Snapshot caps (max_snapshot_bytes = 2 MiB, max_concurrent_snapshot_copies_node = 2)
        assert!(matches!(
            broker.reserve_snapshot_copy(sid, 2 * 1024 * 1024 + 1),
            Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_snapshot_bytes",
                ..
            })
        ));
        broker.reserve_snapshot_copy(sid, 1024 * 1024).unwrap();
        broker.reserve_snapshot_copy(sid, 1024 * 1024).unwrap();
        assert!(matches!(
            broker.reserve_snapshot_copy(sid, 1024),
            Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_concurrent_snapshot_copies_node",
                ..
            })
        ));
        broker.release_snapshot_copy(sid, 1024 * 1024);
        broker.release_snapshot_copy(sid, 1024 * 1024);

        // Input queue per-session cap (256 KiB)
        broker.reserve_input_queue(sid, 256 * 1024).unwrap();
        assert!(matches!(
            broker.reserve_input_queue(sid, 1),
            Err(ResourceAdmissionError::CategoryBudgetExceeded {
                category: "max_input_queue_bytes_per_session",
                ..
            })
        ));

        // Viewer caps (4 per session)
        for _ in 0..4 {
            broker.admit_viewer(sid, Uuid::new_v4(), 256 * 1024).unwrap();
        }
        assert!(matches!(
            broker.admit_viewer(sid, Uuid::new_v4(), 1024),
            Err(ResourceAdmissionError::MaxViewersPerSession { active: 4, max: 4 })
        ));
    }

    #[test]
    fn persisted_reservations_reconcile_across_restart_and_pressure_ladder_orders_deterministically() {
        let tmp = TempDir::new().unwrap();
        let env = NodeSessionResourceEnvelope::compact_vps();
        let s1 = Uuid::new_v4();
        let s2 = Uuid::new_v4();

        {
            let broker =
                NodeResourceBroker::open(env.clone(), Some(tmp.path().to_path_buf())).unwrap();
            broker.admit_session(s1, 2 * 1024 * 1024, 2 * 1024 * 1024).unwrap();
            broker.admit_session(s2, 2 * 1024 * 1024, 2 * 1024 * 1024).unwrap();
            broker.admit_viewer(s1, Uuid::new_v4(), 512 * 1024).unwrap();
        }

        // Simulate daemon restart: only s1 survived adoption; s2 died.
        let reloaded =
            NodeResourceBroker::open(env.clone(), Some(tmp.path().to_path_buf())).unwrap();
        let adopted: HashSet<Uuid> = [s1].into_iter().collect();
        let report = reloaded.reconcile_adopted_sessions(&adopted);
        assert_eq!(report.retained_sessions, 1);
        assert_eq!(report.released_orphan_sessions, 1);
        assert_eq!(report.freed_memory_bytes, 4 * 1024 * 1024);
        assert_eq!(reloaded.usage_snapshot().active_sessions, 1);
        assert_eq!(reloaded.usage_snapshot().total_viewers, 0);

        // Verify deterministic 5-stage pressure degradation ladder progression.
        let mut fake_snap = reloaded.usage_snapshot();
        fake_snap.total_memory_bytes = env.node_session_memory_ceiling * 99 / 100;
        let ladder = NodeResourceBroker::pressure_ladder_for_snapshot(&env, &fake_snap);
        assert_eq!(
            ladder,
            vec![
                PressureDegradationAction::PauseSearchIndex,
                PressureDegradationAction::CompactRecording,
                PressureDegradationAction::ShedScrollback,
                PressureDegradationAction::SwitchSlowViewersToSnapshots,
                PressureDegradationAction::ApplyPtyReadBackpressure,
            ]
        );
    }
}
