// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Target-node serialized Directory Publisher Actor (`I10`, single-domain reconciliation).
//!
//! Guarantees:
//! - One strictly monotonic `publisher_epoch` persisted across daemon restarts and incremented
//!   on every boot or Control Plane reconnect.
//! - Awaits `adoption_complete = true` before emitting ANY incremental delta.
//! - Captures a consistent point-in-time `InventorySnapshot` stamped with `snapshot_seq = S`
//!   (`publisher_seq = S`) inside the serialized actor, then assigns all subsequent deltas
//!   strictly `publisher_seq > S`.
//! - Handles incoming `RequestInventoryResync(E)` cleanly, ignoring stale epochs and emitting
//!   a fresh consistent cut `S' > last_seq`.

use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use meshharbor_id::ObjectId;
use meshharbor_node_core::session::{
    AttachmentState, CommandBlockRecord, DirectoryEnvelope, DirectoryPayload,
    DirectorySessionRecord, DirectoryStateDelta, DirectoryTombstone, ProcessState,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

const MAX_RETAINED_TOMBSTONES: usize = 256;
const MAX_PENDING_OUTBOUND_ENVELOPES: usize = 256;
const MAX_PENDING_COMMAND_BLOCKS: usize = 256;
const EPOCH_FILE_NAME: &str = "directory-publisher-epoch.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPublisherEpoch {
    publisher_epoch: u64,
}

fn load_and_bump_epoch(state_dir: Option<&Path>) -> Result<u64, String> {
    let Some(dir) = state_dir else {
        return Ok(1);
    };
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("create directory publisher state dir failed: {e}"))?;
    let path = dir.join(EPOCH_FILE_NAME);
    let prev = match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<PersistedPublisherEpoch>(&bytes)
            .map(|p| p.publisher_epoch)
            .unwrap_or(0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("read publisher epoch failed: {e}")),
    };
    let next = prev.saturating_add(1).max(1);
    persist_epoch(&path, next)?;
    Ok(next)
}

fn persist_epoch(path: &Path, epoch: u64) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
    let encoded = serde_json::to_vec(&PersistedPublisherEpoch {
        publisher_epoch: epoch,
    })
    .map_err(|e| format!("serialize publisher epoch failed: {e}"))?;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("create publisher epoch temp file failed: {e}"))?;
        f.write_all(&encoded)
            .map_err(|e| format!("write publisher epoch temp file failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync publisher epoch temp file failed: {e}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("rename publisher epoch temp file failed: {e}")
    })?;
    Ok(())
}

/// Core deterministic state machine owned exclusively by the single Directory Publisher Actor.
#[derive(Debug)]
pub struct DirectoryPublisherCore {
    agent_id: ObjectId,
    epoch_path: Option<PathBuf>,
    publisher_epoch: u64,
    next_seq: u64,
    adoption_complete: bool,
    snapshot_published_for_epoch: bool,
    live_sessions: BTreeMap<Uuid, DirectorySessionRecord>,
    tombstones: VecDeque<DirectoryTombstone>,
}

impl DirectoryPublisherCore {
    /// Create a new publisher core, optionally persisting `publisher_epoch` under `state_dir`.
    pub fn new(agent_id: ObjectId, state_dir: Option<PathBuf>) -> Result<Self, String> {
        let publisher_epoch = load_and_bump_epoch(state_dir.as_deref())?;
        let epoch_path = state_dir.map(|d| d.join(EPOCH_FILE_NAME));
        Ok(Self {
            agent_id,
            epoch_path,
            publisher_epoch,
            next_seq: 0,
            adoption_complete: false,
            snapshot_published_for_epoch: false,
            live_sessions: BTreeMap::new(),
            tombstones: VecDeque::new(),
        })
    }

    pub fn publisher_epoch(&self) -> u64 {
        self.publisher_epoch
    }

    pub fn last_emitted_seq(&self) -> u64 {
        self.next_seq
    }

    pub fn adoption_complete(&self) -> bool {
        self.adoption_complete
    }

    pub fn live_session_count(&self) -> usize {
        self.live_sessions.len()
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn build_snapshot_envelope(&mut self) -> DirectoryEnvelope {
        let seq = self.alloc_seq();
        let live_sessions: Vec<DirectorySessionRecord> =
            self.live_sessions.values().cloned().collect();
        let tombstones: Vec<DirectoryTombstone> = self.tombstones.iter().cloned().collect();
        self.snapshot_published_for_epoch = true;
        DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::InventorySnapshot {
                snapshot_seq: seq,
                adoption_complete: self.adoption_complete,
                live_sessions,
                tombstones,
            },
        }
    }

    fn push_tombstone(&mut self, tomb: DirectoryTombstone) {
        self.tombstones
            .retain(|t| !(t.session_id == tomb.session_id && t.host_incarnation == tomb.host_incarnation));
        if self.tombstones.len() >= MAX_RETAINED_TOMBSTONES {
            self.tombstones.pop_front();
        }
        self.tombstones.push_back(tomb);
    }

    /// Finalize local `ssh-pty-host` adoption (`adoption_complete = true`) and capture
    /// the initial point-in-time `InventorySnapshot` at cut `S`.
    ///
    /// Any sessions opened or exited while adoption was running are folded into the
    /// snapshot consistently so no pre-cut event can ever arrive with `seq > S` and
    /// no post-cut event can ever be missed.
    pub fn complete_adoption(
        &mut self,
        adopted_live: Vec<DirectorySessionRecord>,
        adopted_tombstones: Vec<DirectoryTombstone>,
    ) -> DirectoryEnvelope {
        for rec in adopted_live {
            self.live_sessions
                .entry(rec.session.session_id)
                .or_insert(rec);
        }
        for tomb in adopted_tombstones {
            if !self.live_sessions.contains_key(&tomb.session_id) {
                self.push_tombstone(tomb);
            }
        }
        self.adoption_complete = true;
        self.build_snapshot_envelope()
    }

    /// Handle Control Plane WebSocket reconnect: atomically advance `publisher_epoch`,
    /// reset `publisher_seq`, and emit a fresh `InventorySnapshot` iff adoption is complete.
    pub fn on_reconnect(&mut self) -> Result<Option<DirectoryEnvelope>, String> {
        let next_epoch = self.publisher_epoch.saturating_add(1);
        if let Some(ref path) = self.epoch_path {
            persist_epoch(path, next_epoch)?;
        }
        self.publisher_epoch = next_epoch;
        self.next_seq = 0;
        self.snapshot_published_for_epoch = false;
        if self.adoption_complete {
            Ok(Some(self.build_snapshot_envelope()))
        } else {
            Ok(None)
        }
    }

    /// Handle an incoming `RequestInventoryResync(requested_epoch)` from the Control Plane.
    ///
    /// Ignores stale epochs (`requested_epoch != self.publisher_epoch`) and suppresses
    /// resync before `adoption_complete == true`.
    pub fn handle_resync_request(&mut self, requested_epoch: u64) -> Option<DirectoryEnvelope> {
        if !self.adoption_complete || requested_epoch != self.publisher_epoch {
            return None;
        }
        Some(self.build_snapshot_envelope())
    }

    /// Record a newly opened session. Emits `SessionOpened` with `publisher_seq > S`
    /// strictly after adoption and initial snapshot publication.
    pub fn record_session_opened(
        &mut self,
        record: DirectorySessionRecord,
    ) -> Option<DirectoryEnvelope> {
        self.live_sessions
            .insert(record.session.session_id, record.clone());
        if !self.adoption_complete || !self.snapshot_published_for_epoch {
            return None;
        }
        let seq = self.alloc_seq();
        Some(DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::SessionOpened(record),
        })
    }

    /// Apply a live state delta to local truth and emit strictly after cut `S`.
    pub fn record_state_delta(&mut self, delta: DirectoryStateDelta) -> Option<DirectoryEnvelope> {
        if let Some(sess) = self.live_sessions.get_mut(&delta.session_id)
            && sess.session.host_incarnation == delta.host_incarnation
        {
            if let Some(ref cwd) = delta.cwd {
                sess.cwd = Some(cwd.clone());
            }
            if let Some(ref fg) = delta.fg_process {
                sess.fg_process = Some(fg.clone());
            }
            if let Some(att) = delta.attachment_state {
                sess.attachment_state = att;
            }
            if let Some(rec) = delta.recording_state {
                sess.recording_state = rec;
            }
            if let Some(ref dev) = delta.writer_device {
                sess.writer_device = Some(dev.clone());
            }
            sess.last_activity_unix_ms = sess.last_activity_unix_ms.max(delta.updated_at_unix_ms);
        }
        if !self.adoption_complete || !self.snapshot_published_for_epoch {
            return None;
        }
        let seq = self.alloc_seq();
        Some(DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::StateDelta(delta),
        })
    }

    /// Emit a provenance-tagged `CommandBlock` event strictly after cut `S`.
    pub fn record_command_block(&mut self, block: CommandBlockRecord) -> Option<DirectoryEnvelope> {
        if let Some(sess) = self.live_sessions.get_mut(&block.session_id)
            && sess.session.host_incarnation == block.host_incarnation
        {
            let ts = block.finished_at_unix_ms.unwrap_or(block.started_at_unix_ms);
            sess.last_activity_unix_ms = sess.last_activity_unix_ms.max(ts);
            if let Some(ref cwd) = block.cwd {
                sess.cwd = Some(cwd.clone());
            }
        }
        if !self.adoption_complete || !self.snapshot_published_for_epoch {
            return None;
        }
        let seq = self.alloc_seq();
        Some(DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::CommandBlock(block),
        })
    }

    /// Emit a `ViewerDelta` event strictly after cut `S`.
    pub fn record_viewer_delta(
        &mut self,
        session_id: Uuid,
        host_incarnation: Uuid,
        attached_viewers: u32,
        writer_device: Option<String>,
    ) -> Option<DirectoryEnvelope> {
        if let Some(sess) = self.live_sessions.get_mut(&session_id)
            && sess.session.host_incarnation == host_incarnation
        {
            sess.writer_device = writer_device.clone();
            sess.attachment_state = if writer_device.is_some() {
                AttachmentState::Attached
            } else {
                AttachmentState::Detached
            };
        }
        if !self.adoption_complete || !self.snapshot_published_for_epoch {
            return None;
        }
        let seq = self.alloc_seq();
        Some(DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::ViewerDelta {
                session_id,
                host_incarnation,
                attached_viewers,
                writer_device,
            },
        })
    }

    /// Move a live session into tombstones and emit `SessionExited` strictly after cut `S`.
    pub fn record_session_exited(
        &mut self,
        session_id: Uuid,
        host_incarnation: Uuid,
        exit_code: Option<i32>,
        exited_at_unix_ms: u64,
    ) -> Option<DirectoryEnvelope> {
        if let Some(existing) = self.live_sessions.get(&session_id)
            && existing.session.host_incarnation == host_incarnation
        {
            let mut removed = self.live_sessions.remove(&session_id).unwrap();
            removed.process_state = ProcessState::Exited;
            removed.exit_code = exit_code;
        }
        self.push_tombstone(DirectoryTombstone {
            session_id,
            host_incarnation,
            exit_code,
            ended_at_unix_ms: exited_at_unix_ms,
        });
        if !self.adoption_complete || !self.snapshot_published_for_epoch {
            return None;
        }
        let seq = self.alloc_seq();
        Some(DirectoryEnvelope {
            agent_id: self.agent_id,
            publisher_epoch: self.publisher_epoch,
            publisher_seq: seq,
            event_id: Uuid::new_v4(),
            payload: DirectoryPayload::SessionExited {
                session_id,
                host_incarnation,
                exit_code,
                exited_at_unix_ms,
            },
        })
    }
}

enum PublisherCommand {
    CompleteAdoption {
        live: Vec<DirectorySessionRecord>,
        tombstones: Vec<DirectoryTombstone>,
        reply: oneshot::Sender<u64>,
    },
    Reconnect {
        reply: oneshot::Sender<Result<u64, String>>,
    },
    RequestResync {
        publisher_epoch: u64,
        reply: oneshot::Sender<Option<u64>>,
    },
    SessionOpened(DirectorySessionRecord),
    StateDelta(DirectoryStateDelta),
    CommandBlock(CommandBlockRecord),
    ViewerDelta {
        session_id: Uuid,
        host_incarnation: Uuid,
        attached_viewers: u32,
        writer_device: Option<String>,
    },
    SessionExited {
        session_id: Uuid,
        host_incarnation: Uuid,
        exit_code: Option<i32>,
        exited_at_unix_ms: u64,
    },
}

/// Async handle to the single serialized [`DirectoryPublisherActor`].
#[derive(Clone)]
pub struct DirectoryPublisherHandle {
    tx: mpsc::Sender<PublisherCommand>,
}

impl DirectoryPublisherHandle {
    /// Spawn a dedicated serialized Directory Publisher Actor delivering ordered
    /// [`DirectoryEnvelope`] frames into `outbound_tx` without EVER blocking command
    /// acknowledgement (`on_reconnect`, `complete_adoption`, `handle_resync_request`)
    /// behind a full outbound channel (`Board A F3`, `Board B #3`).
    pub fn spawn(
        agent_id: ObjectId,
        state_dir: Option<PathBuf>,
        outbound_tx: mpsc::Sender<DirectoryEnvelope>,
    ) -> Result<Self, String> {
        let mut core = DirectoryPublisherCore::new(agent_id, state_dir)?;
        let (tx, mut rx) = mpsc::channel::<PublisherCommand>(512);

        tokio::spawn(async move {
            let mut pending_outbound: VecDeque<DirectoryEnvelope> = VecDeque::new();
            // Separate bounded ring for non-reconstructible `CommandBlock` events (`Board A P2-D`):
            // session/viewer delta overflow or reconnect snapshots NEVER drop pending command blocks!
            let mut pending_command_blocks: VecDeque<CommandBlockRecord> = VecDeque::new();
            let mut overflow_needs_snapshot = false;

            let enqueue_delta = |pending: &mut VecDeque<DirectoryEnvelope>,
                                 overflow: &mut bool,
                                 env: DirectoryEnvelope| {
                if *overflow {
                    // Already coalescing overflow into a fresh snapshot once capacity opens.
                    return;
                }
                if pending.len() >= MAX_PENDING_OUTBOUND_ENVELOPES {
                    // Replace stale queued session/inventory deltas with a pending fresh snapshot cut
                    // without dropping `pending_command_blocks` or blocking command acks.
                    pending.clear();
                    *overflow = true;
                } else {
                    pending.push_back(env);
                }
            };

            let enqueue_snapshot_replacing_stale =
                |pending: &mut VecDeque<DirectoryEnvelope>,
                 overflow: &mut bool,
                 env: DirectoryEnvelope| {
                    pending.clear();
                    *overflow = false;
                    pending.push_back(env);
                };

            let enqueue_command_block =
                |ring: &mut VecDeque<CommandBlockRecord>, block: CommandBlockRecord| {
                    while ring.len() >= MAX_PENDING_COMMAND_BLOCKS {
                        ring.pop_front();
                    }
                    ring.push_back(block);
                };

            loop {
                // If overflow coalescing was triggered and pending queue is drained,
                // materialize a fresh consistent snapshot from `core` ready to send.
                if overflow_needs_snapshot && pending_outbound.is_empty() && core.adoption_complete() {
                    let snap = core.build_snapshot_envelope();
                    pending_outbound.push_back(snap);
                    overflow_needs_snapshot = false;
                }

                let can_send_cmd_block = !overflow_needs_snapshot
                    && pending_outbound.is_empty()
                    && !pending_command_blocks.is_empty()
                    && core.adoption_complete()
                    && core.snapshot_published_for_epoch;
                let has_pending = !pending_outbound.is_empty() || can_send_cmd_block;
                tokio::select! {
                    biased;
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        match cmd {
                            PublisherCommand::CompleteAdoption {
                                live,
                                tombstones,
                                reply,
                            } => {
                                let env = core.complete_adoption(live, tombstones);
                                let seq = env.publisher_seq;
                                enqueue_snapshot_replacing_stale(
                                    &mut pending_outbound,
                                    &mut overflow_needs_snapshot,
                                    env,
                                );
                                let _ = reply.send(seq);
                            }
                            PublisherCommand::Reconnect { reply } => match core.on_reconnect() {
                                Ok(maybe_env) => {
                                    let epoch = core.publisher_epoch();
                                    // Drop superseded pre-reconnect session-state deltas and queue
                                    // the fresh epoch snapshot, while PRESERVING pending command blocks!
                                    pending_outbound.clear();
                                    overflow_needs_snapshot = false;
                                    if let Some(env) = maybe_env {
                                        pending_outbound.push_back(env);
                                    }
                                    let _ = reply.send(Ok(epoch));
                                }
                                Err(e) => {
                                    let _ = reply.send(Err(e));
                                }
                            },
                            PublisherCommand::RequestResync {
                                publisher_epoch,
                                reply,
                            } => {
                                let seq = if let Some(env) = core.handle_resync_request(publisher_epoch) {
                                    let s = env.publisher_seq;
                                    enqueue_snapshot_replacing_stale(
                                        &mut pending_outbound,
                                        &mut overflow_needs_snapshot,
                                        env,
                                    );
                                    Some(s)
                                } else {
                                    None
                                };
                                let _ = reply.send(seq);
                            }
                            PublisherCommand::SessionOpened(rec) => {
                                if let Some(env) = core.record_session_opened(rec) {
                                    enqueue_delta(&mut pending_outbound, &mut overflow_needs_snapshot, env);
                                }
                            }
                            PublisherCommand::StateDelta(delta) => {
                                if let Some(env) = core.record_state_delta(delta) {
                                    enqueue_delta(&mut pending_outbound, &mut overflow_needs_snapshot, env);
                                }
                            }
                            PublisherCommand::CommandBlock(block) => {
                                enqueue_command_block(&mut pending_command_blocks, block);
                            }
                            PublisherCommand::ViewerDelta {
                                session_id,
                                host_incarnation,
                                attached_viewers,
                                writer_device,
                            } => {
                                if let Some(env) = core.record_viewer_delta(
                                    session_id,
                                    host_incarnation,
                                    attached_viewers,
                                    writer_device,
                                ) {
                                    enqueue_delta(&mut pending_outbound, &mut overflow_needs_snapshot, env);
                                }
                            }
                            PublisherCommand::SessionExited {
                                session_id,
                                host_incarnation,
                                exit_code,
                                exited_at_unix_ms,
                            } => {
                                if let Some(env) = core.record_session_exited(
                                    session_id,
                                    host_incarnation,
                                    exit_code,
                                    exited_at_unix_ms,
                                ) {
                                    enqueue_delta(&mut pending_outbound, &mut overflow_needs_snapshot, env);
                                }
                            }
                        }
                    }
                    permit_res = outbound_tx.reserve(), if has_pending => {
                        match permit_res {
                            Ok(permit) => {
                                if let Some(env) = pending_outbound.pop_front() {
                                    permit.send(env);
                                } else if let Some(block) = pending_command_blocks.pop_front() {
                                    if let Some(env) = core.record_command_block(block) {
                                        permit.send(env);
                                    }
                                }
                            }
                            Err(_) => {
                                // Outbound receiver permanently closed; keep processing commands
                                // without hanging callers while dropping unsent envelopes.
                                pending_outbound.clear();
                                pending_command_blocks.clear();
                                overflow_needs_snapshot = false;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self { tx })
    }

    pub async fn complete_adoption(
        &self,
        live: Vec<DirectorySessionRecord>,
        tombstones: Vec<DirectoryTombstone>,
    ) -> Result<u64, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(PublisherCommand::CompleteAdoption {
                live,
                tombstones,
                reply,
            })
            .await
            .map_err(|_| "directory publisher actor stopped".to_string())?;
        rx.await
            .map_err(|_| "directory publisher actor dropped reply".to_string())
    }

    pub async fn on_reconnect(&self) -> Result<u64, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(PublisherCommand::Reconnect { reply })
            .await
            .map_err(|_| "directory publisher actor stopped".to_string())?;
        rx.await
            .map_err(|_| "directory publisher actor dropped reply".to_string())?
    }

    pub async fn handle_resync_request(&self, publisher_epoch: u64) -> Result<Option<u64>, String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(PublisherCommand::RequestResync {
                publisher_epoch,
                reply,
            })
            .await
            .map_err(|_| "directory publisher actor stopped".to_string())?;
        rx.await
            .map_err(|_| "directory publisher actor dropped reply".to_string())
    }

    pub async fn emit_session_opened(&self, record: DirectorySessionRecord) {
        let _ = self.tx.send(PublisherCommand::SessionOpened(record)).await;
    }

    pub async fn emit_state_delta(&self, delta: DirectoryStateDelta) {
        let _ = self.tx.send(PublisherCommand::StateDelta(delta)).await;
    }

    pub async fn emit_command_block(&self, block: CommandBlockRecord) {
        let _ = self.tx.send(PublisherCommand::CommandBlock(block)).await;
    }

    pub async fn emit_viewer_delta(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        attached_viewers: u32,
        writer_device: Option<String>,
    ) {
        let _ = self
            .tx
            .send(PublisherCommand::ViewerDelta {
                session_id,
                host_incarnation,
                attached_viewers,
                writer_device,
            })
            .await;
    }

    pub async fn emit_session_exited(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        exit_code: Option<i32>,
        exited_at_unix_ms: u64,
    ) {
        let _ = self
            .tx
            .send(PublisherCommand::SessionExited {
                session_id,
                host_incarnation,
                exit_code,
                exited_at_unix_ms,
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::session::{
        PersistenceCapabilities, RecordingState, SessionKey, SurvivalAxis,
    };
    use tempfile::TempDir;

    fn sample_session(agent_id: ObjectId, name: &str) -> DirectorySessionRecord {
        DirectorySessionRecord {
            session: SessionKey {
                agent_id,
                session_id: Uuid::new_v4(),
                host_incarnation: Uuid::new_v4(),
            },
            principal_id: ObjectId::new().to_hex(),
            name: Some(name.into()),
            tags: vec!["ops".into()],
            cwd: Some("/srv".into()),
            fg_process: Some("bash".into()),
            writer_device: None,
            process_state: ProcessState::Running,
            attachment_state: AttachmentState::Detached,
            recording_state: RecordingState::Active,
            persistence_caps: PersistenceCapabilities::new(
                SurvivalAxis::Verified,
                SurvivalAxis::Verified,
                SurvivalAxis::Verified,
            ),
            created_at_unix_ms: 10_000,
            last_activity_unix_ms: 10_000,
            exit_code: None,
        }
    }

    #[tokio::test]
    async fn publisher_actor_awaits_adoption_stamps_cut_s_and_orders_resync_cleanly() {
        let tmp = TempDir::new().unwrap();
        let agent_id = ObjectId::new();
        let (out_tx, mut out_rx) = mpsc::channel(32);

        let handle =
            DirectoryPublisherHandle::spawn(agent_id, Some(tmp.path().to_path_buf()), out_tx)
                .expect("spawn publisher");

        // Pre-adoption delta must NOT be emitted early, but MUST be folded into the cut-S snapshot!
        let pre_adopt = sample_session(agent_id, "pre-adopt");
        handle.emit_session_opened(pre_adopt.clone()).await;
        tokio::task::yield_now().await;
        assert!(
            out_rx.try_recv().is_err(),
            "no delta may emit before adoption_complete = true"
        );

        let adopted = sample_session(agent_id, "adopted");
        let cut_s = handle
            .complete_adoption(vec![adopted.clone()], Vec::new())
            .await
            .expect("complete adoption");
        assert_eq!(cut_s, 1);

        let snap = out_rx.recv().await.expect("initial snapshot");
        assert_eq!(snap.publisher_epoch, 1);
        assert_eq!(snap.publisher_seq, 1);
        match snap.payload {
            DirectoryPayload::InventorySnapshot {
                snapshot_seq,
                adoption_complete,
                live_sessions,
                ..
            } => {
                assert_eq!(snapshot_seq, 1);
                assert!(adoption_complete);
                assert_eq!(live_sessions.len(), 2);
            }
            other => panic!("expected InventorySnapshot, got {other:?}"),
        }

        // Post-cut delta receives strictly publisher_seq > S (2).
        let post_adopt = sample_session(agent_id, "post-adopt");
        handle.emit_session_opened(post_adopt.clone()).await;
        let delta_env = out_rx.recv().await.expect("post-cut delta");
        assert_eq!(delta_env.publisher_epoch, 1);
        assert_eq!(delta_env.publisher_seq, 2);

        // Stale resync epoch ignored.
        assert_eq!(handle.handle_resync_request(0).await.unwrap(), None);
        assert_eq!(handle.handle_resync_request(99).await.unwrap(), None);

        // Current epoch resync emits fresh snapshot at S' = 3 > 2 containing all 3 live sessions.
        let resync_seq = handle.handle_resync_request(1).await.unwrap();
        assert_eq!(resync_seq, Some(3));
        let resync_env = out_rx.recv().await.expect("resync snapshot");
        assert_eq!(resync_env.publisher_epoch, 1);
        assert_eq!(resync_env.publisher_seq, 3);
        match resync_env.payload {
            DirectoryPayload::InventorySnapshot {
                snapshot_seq,
                live_sessions,
                ..
            } => {
                assert_eq!(snapshot_seq, 3);
                assert_eq!(live_sessions.len(), 3);
            }
            other => panic!("expected resync InventorySnapshot, got {other:?}"),
        }

        // Reconnect increments persisted publisher_epoch to 2 and resets seq to 1.
        let new_epoch = handle.on_reconnect().await.expect("reconnect");
        assert_eq!(new_epoch, 2);
        let reconn_env = out_rx.recv().await.expect("reconnect snapshot");
        assert_eq!(reconn_env.publisher_epoch, 2);
        assert_eq!(reconn_env.publisher_seq, 1);

        // Restarting a fresh publisher against the same state_dir strictly advances epoch to 3!
        let restarted =
            DirectoryPublisherCore::new(agent_id, Some(tmp.path().to_path_buf())).unwrap();
        assert_eq!(restarted.publisher_epoch(), 3);
    }

    #[tokio::test]
    async fn reconnect_never_deadlocks_when_outbound_queue_is_completely_full_256_slots() {
        let tmp = TempDir::new().unwrap();
        let agent_id = ObjectId::new();
        // Production signaling channel capacity is 256.
        let (out_tx, mut out_rx) = mpsc::channel(256);

        let handle =
            DirectoryPublisherHandle::spawn(agent_id, Some(tmp.path().to_path_buf()), out_tx)
                .expect("spawn publisher");

        let _ = handle
            .complete_adoption(Vec::new(), Vec::new())
            .await
            .expect("complete adoption");

        // Fill ALL 256 outbound slots PLUS overflow deltas while consumer is offline!
        for i in 0..320usize {
            let rec = sample_session(agent_id, &format!("offline-{i}"));
            handle.emit_session_opened(rec).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        // Call `on_reconnect()` BEFORE draining `out_rx`: MUST acknowledge immediately!
        let reconn_epoch = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            handle.on_reconnect(),
        )
        .await
        .expect("on_reconnect must never deadlock behind a full 256-slot outbound queue")
        .expect("on_reconnect ok");
        assert_eq!(reconn_epoch, 2);

        // Drain stale epoch-1 messages and confirm the fresh epoch-2 InventorySnapshot arrives
        // with all 320 live sessions intact!
        let mut saw_epoch2_snapshot = false;
        while let Ok(Some(env)) =
            tokio::time::timeout(std::time::Duration::from_millis(300), out_rx.recv()).await
        {
            if env.publisher_epoch == 2 {
                match env.payload {
                    DirectoryPayload::InventorySnapshot {
                        snapshot_seq,
                        live_sessions,
                        ..
                    } => {
                        assert_eq!(snapshot_seq, 1);
                        assert_eq!(live_sessions.len(), 320);
                        saw_epoch2_snapshot = true;
                        break;
                    }
                    other => panic!("expected epoch-2 InventorySnapshot, got {other:?}"),
                }
            }
        }
        assert!(
            saw_epoch2_snapshot,
            "fresh epoch-2 InventorySnapshot must be delivered after draining full queue"
        );
    }

    #[tokio::test]
    async fn overflow_and_reconnect_preserve_pending_command_blocks_in_dedicated_ring() {
        use meshharbor_node_core::session::{CommandProvenance, ProvenanceConfidence};

        let tmp = TempDir::new().unwrap();
        let agent_id = ObjectId::new();
        // Tiny outbound channel so overflow coalescing definitely triggers while receiver pauses.
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let handle =
            DirectoryPublisherHandle::spawn(agent_id, Some(tmp.path().to_path_buf()), out_tx)
                .expect("spawn publisher");

        let _ = handle
            .complete_adoption(Vec::new(), Vec::new())
            .await
            .expect("complete adoption");

        // Emit 3 distinct non-reconstructible CommandBlock records while channel is stalled,
        // interleaved with 300 SessionOpened deltas that trigger overflow coalescing!
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let mut expected_block_ids = Vec::new();
        for idx in 0..3u64 {
            let block_id = Uuid::new_v4();
            expected_block_ids.push(block_id);
            handle
                .emit_command_block(CommandBlockRecord {
                    command_block_id: block_id,
                    session_id: sid,
                    host_incarnation: inc,
                    provenance: CommandProvenance::ShellReported,
                    confidence: ProvenanceConfidence::High,
                    command_text: Some(format!("cargo test #{idx}")),
                    cwd: Some("/work".into()),
                    started_at_unix_ms: 1_000 + idx,
                    finished_at_unix_ms: Some(1_500 + idx),
                    exit_code: Some(0),
                })
                .await;
        }
        for i in 0..300usize {
            let rec = sample_session(agent_id, &format!("flood-{i}"));
            handle.emit_session_opened(rec).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        // Trigger Reconnect on top of overflow!
        let epoch2 = handle.on_reconnect().await.expect("reconnect ok");
        assert_eq!(epoch2, 2);

        let mut saw_epoch2_snapshot = false;
        let mut delivered_blocks = Vec::new();
        let mut last_epoch2_seq = 0u64;
        while let Ok(Some(env)) =
            tokio::time::timeout(std::time::Duration::from_millis(300), out_rx.recv()).await
        {
            if env.publisher_epoch == 2 {
                assert!(
                    env.publisher_seq > last_epoch2_seq,
                    "epoch-2 sequence numbers must stay strictly monotonic"
                );
                last_epoch2_seq = env.publisher_seq;
                match env.payload {
                    DirectoryPayload::InventorySnapshot { .. } => {
                        saw_epoch2_snapshot = true;
                    }
                    DirectoryPayload::CommandBlock(blk) => {
                        assert!(
                            saw_epoch2_snapshot,
                            "command blocks must be delivered strictly after epoch snapshot"
                        );
                        delivered_blocks.push(blk.command_block_id);
                    }
                    _ => {}
                }
            }
            if delivered_blocks.len() == expected_block_ids.len() {
                break;
            }
        }
        assert!(saw_epoch2_snapshot);
        assert_eq!(
            delivered_blocks, expected_block_ids,
            "all pending CommandBlock records must survive delta overflow and reconnect"
        );
    }
}
