// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Destination-side `BulkProtocol::V3` Unique Transfer Owner engine for built-in
//! `meshharbord sftp-server` (`bulk-channel-v3@meshharbor.net`, §4.4–§4.6).
//!
//! Architectural invariants:
//! - Unique Transfer Owner per `(ActualFileIdentity, transfer_generation)`.
//! - NEVER holds `HandleIoSync` bulk range locks across persistent connections while
//!   waiting on a file barrier (zero circular deadlock).
//! - NEVER accesses `fabricd` directly; communicates exclusively with the revocable
//!   SSH parent broker via [`DestBrokerClient`].
//! - Enforces private staging isolation before arming uploads, out-of-order block
//!   acceptance with lowest-missing-block reservation (zero reorder deadlock),
//!   ordered `ring::digest::Context` SHA-256 hashing, draining/joining all blocking
//!   writes on freeze or cancel, and the exact §4.5 12-step atomic final commit.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use meshharbor_cli::cpcmd::cp::bulk_v3_wire::{
    AbortCode, AbortPayload, BIND_FLAG_ACK, BULK_V3_CHECKPOINT_INTERVAL,
    BULK_V3_CONSTRAINED_BLOCK_SIZE, BULK_V3_CONSTRAINED_REORDER_RAM_BYTES,
    BULK_V3_ESTABLISH_DEADLINE, BULK_V3_FIRST_PAYLOAD_DEADLINE, BULK_V3_IDLE_DEADLINE,
    BULK_V3_MAX_LANES, BULK_V3_MAX_REORDER_RAM_BYTES, BULK_V3_NORMAL_BLOCK_SIZE,
    BULK_V3_OP_DOWNLOAD, BULK_V3_OP_UPLOAD, BindPayload, BulkV3ArmReply, BulkV3ArmRequest,
    BulkV3ReorderWindow, BulkV3TransferState, DATA_FLAG_FINAL_BLOCK, DATA_FLAG_RETRY_REASSIGN,
    DRAIN_FLAG_ACK, DURABLE_FLAG_COMMITTED, DURABLE_FLAG_VERIFIED, DrainPayload, DurablePayload,
    END_FLAG_HAS_WHOLE_SHA256, END_FLAG_LANE_FAILOVER, EndPayload, FrameHeader, FrameType,
    HashSnapshotTracker, SenderWindowTracker, SplittableLaneStream, WrittenPayload,
    bulk_v3_buffer_pool_capacity, checkpoint_bytes_for_window, ct_eq_32, decode_hex_32,
    read_frame_into, window_bytes_for_lanes, write_frame,
};
use rand::RngCore;
use russh_sftp::protocol::StatusCode;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::bulk_v3_broker::{DestBrokerClient, DestBrokerCmd, DestBrokerResponse};

/// Actual filesystem identity preventing two concurrent V3 uploads from corrupting
/// the same staging inode through different handles or paths.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ActualFileIdentity {
    #[cfg(unix)]
    DevIno { dev: u64, ino: u64 },
    #[cfg(not(unix))]
    Path(PathBuf),
}

impl ActualFileIdentity {
    pub(crate) fn from_handle(file: &std::fs::File, path: &Path) -> Result<Self, StatusCode> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = path;
            let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
            if !meta.is_file() {
                return Err(StatusCode::PermissionDenied);
            }
            Ok(Self::DevIno {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(Self::Path(path.to_path_buf()))
        }
    }

    /// Resolve filesystem identity for an existing path without following symlinks (P0-2).
    pub(crate) fn from_path_no_follow(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.is_file() {
                return None;
            }
            Some(Self::DevIno {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.is_file() {
                return None;
            }
            Some(Self::Path(path.to_path_buf()))
        }
    }

    /// Canonical daemon-wide key used with `DestBrokerCmd::AcquireFileOwner` / `ReleaseFileOwner`
    /// so independent SFTP child sessions share exclusive staging inode ownership (P1-5).
    pub(crate) fn broker_key(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::DevIno { dev, ino } => format!("unix:{dev}:{ino}"),
            #[cfg(not(unix))]
            Self::Path(p) => format!("path:{}", p.to_string_lossy()),
        }
    }
}

#[derive(Clone)]
struct OwnerHandle {
    cancel: CancellationToken,
    done: Arc<Notify>,
    finished: Arc<AtomicBool>,
}

/// RAII finalizer guaranteeing `cancel_generation_and_wait` / `cancel_all_and_wait` are
/// unblocked ONLY AFTER all blocking disk writes have joined and daemon file ownership
/// has been released (even on error or panic).
pub(crate) struct OwnerCompletionGuard {
    registry: Arc<BulkV3OwnerRegistry>,
    identity: Option<ActualFileIdentity>,
    generation: u64,
    done: Arc<Notify>,
    finished: Arc<AtomicBool>,
}

impl Drop for OwnerCompletionGuard {
    fn drop(&mut self) {
        self.registry.release(self.identity.as_ref(), self.generation);
        self.finished.store(true, Ordering::Release);
        self.done.notify_waiters();
    }
}

/// Exclusive/shared Transfer Owner registry scoped to one SFTP session (paired with
/// daemon-coordinated cross-session ownership in `DestTrunkAcceptorHub`, P1-5).
pub(crate) struct BulkV3OwnerRegistry {
    next_generation: AtomicU64,
    active_writes: StdMutex<HashMap<ActualFileIdentity, u64>>,
    active_owners: StdMutex<HashMap<u64, OwnerHandle>>,
}

impl BulkV3OwnerRegistry {
    pub(crate) fn new() -> Self {
        Self {
            next_generation: AtomicU64::new(1),
            active_writes: StdMutex::new(HashMap::new()),
            active_owners: StdMutex::new(HashMap::new()),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn alloc_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn try_claim_write(
        self: &Arc<Self>,
        identity: ActualFileIdentity,
        generation: u64,
        cancel: CancellationToken,
    ) -> Result<OwnerCompletionGuard, StatusCode> {
        let mut writes = self.active_writes.lock().unwrap_or_else(|e| e.into_inner());
        if writes.contains_key(&identity) {
            return Err(StatusCode::PermissionDenied);
        }
        writes.insert(identity.clone(), generation);
        let done = Arc::new(Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        self.active_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                generation,
                OwnerHandle {
                    cancel,
                    done: Arc::clone(&done),
                    finished: Arc::clone(&finished),
                },
            );
        Ok(OwnerCompletionGuard {
            registry: Arc::clone(self),
            identity: Some(identity),
            generation,
            done,
            finished,
        })
    }

    pub(crate) fn register_read(
        self: &Arc<Self>,
        generation: u64,
        cancel: CancellationToken,
    ) -> OwnerCompletionGuard {
        let done = Arc::new(Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        self.active_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                generation,
                OwnerHandle {
                    cancel,
                    done: Arc::clone(&done),
                    finished: Arc::clone(&finished),
                },
            );
        OwnerCompletionGuard {
            registry: Arc::clone(self),
            identity: None,
            generation,
            done,
            finished,
        }
    }

    /// Returns `true` while `identity` is actively write-owned by a V3 transfer owner (P0-2),
    /// blocking ordinary SFTP mutating operations (`WRITE`, `SETSTAT`, `FSETSTAT`, `REMOVE`,
    /// `RENAME`, `COMMIT_HANDLE`, V1/V2 uploads) on the same inode.
    pub(crate) fn is_write_owned(&self, identity: &ActualFileIdentity) -> bool {
        self.active_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(identity)
    }

    pub(crate) fn release(&self, identity: Option<&ActualFileIdentity>, generation: u64) {
        if let Some(id) = identity {
            let mut writes = self.active_writes.lock().unwrap_or_else(|e| e.into_inner());
            if writes.get(id) == Some(&generation) {
                writes.remove(id);
            }
        }
        self.active_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&generation);
    }

    /// Cancel `generation` and AWAIT full drainage & join of all in-flight blocking writes
    /// plus daemon file-owner release before acknowledging cancellation (P1-2 / P1-5).
    /// Returns `Err(StatusCode::Failure)` if drainage does NOT complete within the deadline!
    pub(crate) async fn cancel_generation_and_wait(
        &self,
        generation: u64,
    ) -> Result<bool, StatusCode> {
        self.cancel_generation_and_wait_with_timeout(generation, Duration::from_secs(30))
            .await
    }

    pub(crate) async fn cancel_generation_and_wait_with_timeout(
        &self,
        generation: u64,
        timeout: Duration,
    ) -> Result<bool, StatusCode> {
        let handle = self
            .active_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&generation)
            .cloned();
        let Some(h) = handle else {
            return Ok(false);
        };
        h.cancel.cancel();
        let drained = tokio::time::timeout(timeout, async {
            loop {
                let notified = h.done.notified();
                if h.finished.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
            }
        })
        .await;
        if drained.is_ok() && h.finished.load(Ordering::Acquire) {
            Ok(true)
        } else {
            Err(StatusCode::Failure)
        }
    }

    /// Cancel all active transfers in this session and await full write drainage (P1-5).
    pub(crate) async fn cancel_all_and_wait(&self) {
        let handles: Vec<OwnerHandle> = self
            .active_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for h in &handles {
            h.cancel.cancel();
        }
        let _ = tokio::time::timeout(Duration::from_secs(30), async {
            for h in handles {
                loop {
                    let notified = h.done.notified();
                    if h.finished.load(Ordering::Acquire) {
                        break;
                    }
                    notified.await;
                }
            }
        })
        .await;
    }
}

/// Strictly verify private staging exclusivity for upload handles before arming V3 (§4.5).
/// Withholds V3 if the staging directory is not private (`0700` owned by current EUID on Unix)
/// or if the open file has `nlink != 1` / is not a regular file.
pub(crate) fn verify_private_staging_exclusivity(
    file: &std::fs::File,
    path: &Path,
) -> Result<(), StatusCode> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(StatusCode::PermissionDenied);
        }
        let stage_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or(StatusCode::PermissionDenied)?;
        let c_dir = CString::new(stage_dir.as_os_str().as_bytes()).map_err(|_| StatusCode::BadMessage)?;
        let fd = unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(StatusCode::PermissionDenied);
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(fd, &mut st) };
        unsafe {
            libc::close(fd);
        }
        if rc != 0 {
            return Err(StatusCode::PermissionDenied);
        }
        let my_uid = unsafe { libc::geteuid() };
        if st.st_uid != my_uid || (st.st_mode & 0o077) != 0 {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let meta = file.metadata().map_err(|_| StatusCode::Failure)?;
        if !meta.is_file() {
            return Err(StatusCode::PermissionDenied);
        }
        let _ = path;
        Ok(())
    }
}

const BULK_V3_ABORT_WRITE_DEADLINE: Duration = Duration::from_secs(3);

/// Check live authorization against the revocable parent broker before advertising
/// `bulk-channel-v3@meshharbor.net` or committing a transfer.
pub(crate) async fn check_broker_authorized(broker: &DestBrokerClient) -> Result<u8, (AbortCode, String)> {
    check_broker_authorized_with_lease(broker)
        .await
        .map(|(max_lanes, _)| max_lanes)
}

/// Check live authorization and return `(max_lanes, monotonic_deadline)` for
/// synchronous pre-rename deadline fencing inside the blocking commit thread (P0-3).
pub(crate) async fn check_broker_authorized_with_lease(
    broker: &DestBrokerClient,
) -> Result<(u8, Instant), (AbortCode, String)> {
    let requested_at = Instant::now();
    interpret_broker_auth_reply(broker.call(DestBrokerCmd::CheckAuth).await, requested_at)
}

/// Execute an authoritative server-side `rc:bulk_v3.revalidate` round-trip via the revocable
/// parent broker (mandatory on resume `is_resume = true` — P0-3).
pub(crate) async fn revalidate_broker_authorized(
    broker: &DestBrokerClient,
    is_resume: bool,
) -> Result<u8, (AbortCode, String)> {
    let requested_at = Instant::now();
    interpret_broker_auth_reply(
        broker
            .call(DestBrokerCmd::RevalidateAuth { is_resume })
            .await,
        requested_at,
    )
    .map(|(max_lanes, _)| max_lanes)
}

fn interpret_broker_auth_reply(
    res: std::io::Result<DestBrokerResponse>,
    requested_at: Instant,
) -> Result<(u8, Instant), (AbortCode, String)> {
    match res {
        Ok(DestBrokerResponse::Auth {
            authorized: true,
            max_lanes,
            remaining_lease_ms,
            ..
        }) => {
            // A relative lease cannot account for delayed delivery. Charge the entire
            // round trip and keep one absolute deadline through the blocking rename.
            let deadline = requested_at + Duration::from_millis(remaining_lease_ms.min(15_000));
            if deadline <= Instant::now() {
                return Err((
                    AbortCode::AuthorizationRevoked,
                    "broker lease exhausted before reply".into(),
                ));
            }
            Ok((max_lanes.clamp(1, BULK_V3_MAX_LANES), deadline))
        }
        Ok(DestBrokerResponse::Auth {
            authorized: false,
            code,
            reason,
            ..
        }) => {
            let ac = match code.as_deref() {
                Some("authorization_revoked") => AbortCode::AuthorizationRevoked,
                Some("carrier_policy_rejected") => AbortCode::CarrierPolicyRejected,
                Some("quota_exhausted") => AbortCode::QuotaExhausted,
                Some("trunk_unavailable")
                | Some("unsupported_capability")
                | Some("service_unavailable") => AbortCode::IoError,
                _ => AbortCode::AuthorizationRevoked,
            };
            Err((ac, reason.unwrap_or_else(|| "parent broker denied authorization".into())))
        }
        Ok(DestBrokerResponse::Error { code, message, .. }) => {
            let ac = if code == "authorization_revoked" {
                AbortCode::AuthorizationRevoked
            } else {
                AbortCode::ProtocolError
            };
            Err((ac, message))
        }
        Ok(_) => Err((AbortCode::ProtocolError, "unexpected broker auth reply".into())),
        Err(e) => Err((
            AbortCode::AuthorizationRevoked,
            format!("parent broker unreachable: {e}"),
        )),
    }
}

/// Distinguishes pre-rename revocation fence refusal, rename failure, and post-rename
/// parent-directory `fsync` failure so durability failures are NEVER misclassified (P0-1 / P0-3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum CommitError {
    /// Synchronous revocation/containment/lease-deadline fence tripped inside the blocking
    /// thread IMMEDIATELY before rename was attempted (rename did NOT run!).
    RevokedBeforeRename,
    /// Failure occurred before or during atomic rename (destination state uncertain).
    RenameFailed(StatusCode),
    /// Rename moved staging inode to destination, but post-rename destination parent `fsync`
    /// failed! Must NEVER be converted into `COMMITTED`.
    ParentSyncFailed(StatusCode),
}

/// Synchronous revocation + containment + monotonic lease-deadline fence invoked inside
/// the blocking commit thread IMMEDIATELY before `renameat` / `SetFileInformationByHandle` (P0-3).
pub(crate) type PreRenameSyncFence = dyn Fn() -> Result<(), StatusCode> + Send + Sync;

/// Callback invoked by the Upload Transfer Owner to perform handle-bound atomic commit
/// (`staging_file`, `staging_path`, `dest_path`, `pre_rename_sync_fence`).
pub(crate) type CommitAtomicFn = Arc<
    dyn Fn(std::fs::File, &Path, &Path, &PreRenameSyncFence) -> Result<(), CommitError>
        + Send
        + Sync,
>;

/// Context passed from `sftp_builtin` when arming a `BulkProtocol::V3` transfer.
pub(crate) struct ArmTransferContext {
    pub(crate) req: BulkV3ArmRequest,
    pub(crate) std_file: Arc<std::fs::File>,
    pub(crate) file_path: PathBuf,
    pub(crate) broker: DestBrokerClient,
    pub(crate) registry: Arc<BulkV3OwnerRegistry>,
    pub(crate) session_cancel: CancellationToken,
    pub(crate) constrained: bool,
    pub(crate) commit_fn: CommitAtomicFn,
}

/// Arm a unique Transfer Owner for either `BULK_V3_OP_UPLOAD` or `BULK_V3_OP_DOWNLOAD`.
///
/// Validates authorization with parent broker, checks private staging exclusivity on upload,
/// registers `bundle_id` in the parent broker's acceptor hub, and spawns the Transfer Owner task.
pub(crate) async fn arm_bulk_v3_transfer(ctx: ArmTransferContext) -> Result<BulkV3ArmReply, StatusCode> {
    if ctx.req.op != BULK_V3_OP_UPLOAD && ctx.req.op != BULK_V3_OP_DOWNLOAD {
        return Err(StatusCode::BadMessage);
    }
    if ctx.req.start_offset > ctx.req.total_size {
        return Err(StatusCode::BadMessage);
    }
    // P0-3: Resumed transfers (`start_offset > 0`) MUST obtain a fresh authoritative server-side
    // `rc:bulk_v3.revalidate { is_resume: true }` round-trip; fresh transfers verify opening expiry
    // (`<= 30s`), monotonic `<= 15s` active lease, and non-containment.
    let broker_max_lanes = if ctx.req.start_offset > 0 {
        revalidate_broker_authorized(&ctx.broker, true)
            .await
            .map_err(|(ac, _)| {
                if ac.is_hard_deny() {
                    StatusCode::PermissionDenied
                } else {
                    StatusCode::OpUnsupported
                }
            })?
    } else {
        check_broker_authorized(&ctx.broker)
            .await
            .map_err(|(ac, _)| {
                if ac.is_hard_deny() {
                    StatusCode::PermissionDenied
                } else {
                    StatusCode::OpUnsupported
                }
            })?
    };

    let identity = ActualFileIdentity::from_handle(&ctx.std_file, &ctx.file_path)?;
    let is_upload = ctx.req.op == BULK_V3_OP_UPLOAD;
    if is_upload {
        verify_private_staging_exclusivity(&ctx.std_file, &ctx.file_path)?;
        // P0-1: Check for any unrecovered prior commit-intent record in this staging dir
        // BEFORE accepting new writes so a modified destination fails closed (`OUTCOME_UNKNOWN`)!
        let stage_check = ctx.file_path.clone();
        let existing_intent_res =
            tokio::task::spawn_blocking(move || inspect_existing_commit_intent(&stage_check))
                .await
                .map_err(|_| StatusCode::Failure)?;
        match existing_intent_res {
            Ok(Some(IntentReconcileOutcome::OutcomeUnknown(_))) => {
                return Err(StatusCode::Failure);
            }
            Ok(Some(IntentReconcileOutcome::AlreadyCommitted)) => {
                // Prior uncertain rename actually succeeded; intent was cleaned up cleanly.
                return Err(StatusCode::Failure);
            }
            Ok(Some(IntentReconcileOutcome::SafeToCommit)) | Ok(None) => {}
            Err(_) => return Err(StatusCode::Failure),
        }
    }

    let remote_size = ctx
        .std_file
        .metadata()
        .map_err(|_| StatusCode::Failure)?
        .len();
    if ctx.req.op == BULK_V3_OP_DOWNLOAD && ctx.req.total_size > remote_size {
        return Err(StatusCode::BadMessage);
    }
    if is_upload && ctx.req.start_offset > remote_size {
        return Err(StatusCode::BadMessage);
    }

    let block_size = if ctx.constrained {
        BULK_V3_CONSTRAINED_BLOCK_SIZE
    } else {
        BULK_V3_NORMAL_BLOCK_SIZE
    };
    let granted_lanes = if ctx.constrained {
        1
    } else {
        ctx.req
            .requested_lanes
            .clamp(1, broker_max_lanes.min(BULK_V3_MAX_LANES))
    };
    let window_bytes = window_bytes_for_lanes(granted_lanes, ctx.constrained);

    // P1-5: Acquire daemon-coordinated exclusive write ownership (and daemon-wide monotonic
    // transfer_generation) BEFORE arming bundle so two separate SFTP sessions can NEVER own
    // the same staging inode concurrently!
    let file_key = identity.broker_key();
    let generation = match ctx
        .broker
        .call(DestBrokerCmd::AcquireFileOwner {
            file_key: file_key.clone(),
            write: is_upload,
        })
        .await
    {
        Ok(DestBrokerResponse::FileOwnerAcquired {
            ok: true,
            generation,
            ..
        }) => generation,
        Ok(DestBrokerResponse::FileOwnerAcquired { ok: false, .. }) => {
            return Err(StatusCode::PermissionDenied);
        }
        _ => return Err(StatusCode::PermissionDenied),
    };

    let mut bind_token = [0u8; 32];
    rand::rng().fill_bytes(&mut bind_token);

    let bundle_id_hex = hex::encode(ctx.req.bundle_id);
    let service_tag = match ctx
        .broker
        .call(DestBrokerCmd::ArmBundle {
            bundle_id: bundle_id_hex.clone(),
            expected_lanes: granted_lanes,
            transfer_generation: generation,
        })
        .await
    {
        Ok(DestBrokerResponse::Armed {
            ok: true,
            service_tag,
            ..
        }) => service_tag,
        Ok(DestBrokerResponse::Armed { ok: false, code, .. }) => {
            let _ = ctx
                .broker
                .call(DestBrokerCmd::ReleaseFileOwner {
                    file_key,
                    generation,
                })
                .await;
            return Err(match code.as_deref() {
                Some("trunk_unavailable" | "service_unavailable" | "unsupported_capability") => {
                    StatusCode::OpUnsupported
                }
                _ => StatusCode::PermissionDenied,
            });
        }
        Ok(DestBrokerResponse::Error { code, .. }) => {
            let _ = ctx
                .broker
                .call(DestBrokerCmd::ReleaseFileOwner {
                    file_key,
                    generation,
                })
                .await;
            return Err(match code.as_str() {
                "trunk_unavailable" | "service_unavailable" | "unsupported_capability" => {
                    StatusCode::OpUnsupported
                }
                _ => StatusCode::PermissionDenied,
            });
        }
        _ => {
            let _ = ctx
                .broker
                .call(DestBrokerCmd::ReleaseFileOwner {
                    file_key,
                    generation,
                })
                .await;
            return Err(StatusCode::PermissionDenied);
        }
    };

    let transfer_cancel = ctx.session_cancel.child_token();
    let owner_guard = if is_upload {
        match ctx
            .registry
            .try_claim_write(identity.clone(), generation, transfer_cancel.clone())
        {
            Ok(g) => g,
            Err(code) => {
                let _ = ctx
                    .broker
                    .call(DestBrokerCmd::DisarmBundle {
                        bundle_id: bundle_id_hex,
                    })
                    .await;
                let _ = ctx
                    .broker
                    .call(DestBrokerCmd::ReleaseFileOwner {
                        file_key,
                        generation,
                    })
                    .await;
                return Err(code);
            }
        }
    } else {
        ctx.registry
            .register_read(generation, transfer_cancel.clone())
    };

    // P1-1: Mandatory download durable-progress sidecar path creation BEFORE arming reply
    // (never swallow directory/path errors with `.ok()`!).
    let mandatory_dl_progress_path = if !is_upload {
        match download_progress_path(generation, &bundle_id_hex) {
            Ok(p) => Some(p),
            Err(_) => {
                let _ = ctx
                    .broker
                    .call(DestBrokerCmd::DisarmBundle {
                        bundle_id: bundle_id_hex,
                    })
                    .await;
                let _ = ctx
                    .broker
                    .call(DestBrokerCmd::ReleaseFileOwner {
                        file_key,
                        generation,
                    })
                    .await;
                return Err(StatusCode::Failure);
            }
        }
    } else {
        None
    };

    let reply = BulkV3ArmReply {
        transfer_generation: generation,
        bind_token,
        service_tag,
        block_size,
        granted_lanes,
        window_bytes,
        remote_size,
    };

    // Spawn the Transfer Owner supervisor accepting caller-initiated lanes via parent broker.
    tokio::spawn(async move {
        let _owner_guard = owner_guard;
        let mut active_flow_ids: Vec<String> = Vec::new();
        let mut accepted_lanes = Vec::new();
        let accept_deadline = Instant::now() + BULK_V3_ESTABLISH_DEADLINE;
        let mut accept_failed = false;

        while accepted_lanes.len() < usize::from(granted_lanes) {
            let rem = accept_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || transfer_cancel.is_cancelled() {
                accept_failed = true;
                break;
            }
            let lane_resp = tokio::select! {
                biased;
                _ = transfer_cancel.cancelled() => {
                    accept_failed = true;
                    break;
                }
                res = ctx.broker.call(DestBrokerCmd::AcceptLane {
                    bundle_id: bundle_id_hex.clone(),
                    wait_timeout_ms: rem.as_millis().clamp(250, 8_000) as u64,
                }) => res,
            };
            match lane_resp {
                Ok(DestBrokerResponse::Lane {
                    flow_id,
                    lane_index,
                    lane_count,
                    channel_binding_hex,
                    bridge_kind,
                    bridge_addr,
                    bridge_ticket,
                    attach_timeout_ms,
                }) => {
                    active_flow_ids.push(flow_id.clone());
                    let Some(cb_bytes) = decode_hex_32(&channel_binding_hex) else {
                        accept_failed = true;
                        break;
                    };
                    let conn_timeout =
                        Duration::from_millis(attach_timeout_ms.clamp(500, 10_000));
                    match DestBrokerClient::connect_bridge_lane(
                        &bridge_kind,
                        &bridge_addr,
                        &bridge_ticket,
                        conn_timeout,
                    )
                    .await
                    {
                        Ok(stream) => {
                            accepted_lanes.push(BoundLaneTransport {
                                expected_lane_index: lane_index,
                                expected_lane_count: lane_count,
                                expected_channel_binding: cb_bytes,
                                stream,
                            });
                        }
                        Err(_) => {
                            accept_failed = true;
                            break;
                        }
                    }
                }
                _ => {
                    accept_failed = true;
                    break;
                }
            }
        }

        if !accept_failed && !accepted_lanes.is_empty() {
            if is_upload {
                let commit_dest = (!ctx.req.commit_dest_path.is_empty())
                    .then(|| PathBuf::from(&ctx.req.commit_dest_path));
                let broker_auth_check = ctx.broker.clone();
                let auth_fn: AuthRevalidateFn = Arc::new(move || {
                    let b = broker_auth_check.clone();
                    Box::pin(async move {
                        check_broker_authorized_with_lease(&b)
                            .await
                            .map(|(_, deadline)| deadline)
                    })
                });
                let _ = run_upload_owner_on_streams(
                    UploadOwnerConfig {
                        transfer_id: bundle_id_hex.clone(),
                        transfer_generation: generation,
                        start_offset: ctx.req.start_offset,
                        total_size: ctx.req.total_size,
                        block_size,
                        window_bytes,
                        max_reorder_ram_bytes: if ctx.constrained {
                            BULK_V3_CONSTRAINED_REORDER_RAM_BYTES
                        } else {
                            BULK_V3_MAX_REORDER_RAM_BYTES
                        },
                        bind_token,
                        std_file: Arc::clone(&ctx.std_file),
                        staging_path: ctx.file_path.clone(),
                        commit_dest_path: commit_dest,
                        commit_mode: ctx.req.commit_mode,
                        commit_mtime_secs: ctx.req.commit_mtime_secs,
                        cancel: transfer_cancel.clone(),
                        revalidate_auth: auth_fn,
                        commit_fn: ctx.commit_fn,
                    },
                    accepted_lanes,
                )
                .await;
            } else {
                let broker_auth_check = ctx.broker.clone();
                let auth_fn: AuthRevalidateFn = Arc::new(move || {
                    let b = broker_auth_check.clone();
                    Box::pin(async move {
                        check_broker_authorized_with_lease(&b)
                            .await
                            .map(|(_, deadline)| deadline)
                    })
                });
                let _ = run_download_owner_on_streams(
                    DownloadOwnerConfig {
                        transfer_generation: generation,
                        start_offset: ctx.req.start_offset,
                        total_size: ctx.req.total_size,
                        block_size,
                        window_bytes,
                        bind_token,
                        std_file: Arc::clone(&ctx.std_file),
                        durable_progress_path: mandatory_dl_progress_path,
                        cancel: transfer_cancel.clone(),
                        revalidate_auth: auth_fn,
                    },
                    accepted_lanes,
                )
                .await;
            }
        }

        // Cleanup: disarm bundle, close any remaining flows, release daemon-wide file owner
        // ONLY AFTER all blocking writes have drained and joined; dropping `_owner_guard`
        // finally unblocks `cancel_generation_and_wait`!
        let _ = ctx
            .broker
            .call(DestBrokerCmd::DisarmBundle {
                bundle_id: bundle_id_hex,
            })
            .await;
        for fid in active_flow_ids {
            let _ = ctx
                .broker
                .call(DestBrokerCmd::CloseFlow { flow_id: fid })
                .await;
        }
        let _ = ctx
            .broker
            .call(DestBrokerCmd::ReleaseFileOwner {
                file_key,
                generation,
            })
            .await;
        drop(_owner_guard);
    });

    Ok(reply)
}

/// Abstract authenticated lane transport passed into the Transfer Owner (supports real
/// loopback broker bridges in production and `tokio::io::DuplexStream` in unit tests).
pub(crate) struct BoundLaneTransport<S> {
    pub(crate) expected_lane_index: u8,
    pub(crate) expected_lane_count: u8,
    pub(crate) expected_channel_binding: [u8; 32],
    pub(crate) stream: S,
}

pub(crate) type AuthRevalidateFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Instant, (AbortCode, String)>> + Send>,
>;
pub(crate) type AuthRevalidateFn = Arc<dyn Fn() -> AuthRevalidateFuture + Send + Sync>;

pub(crate) struct UploadOwnerConfig {
    pub(crate) transfer_id: String,
    pub(crate) transfer_generation: u64,
    pub(crate) start_offset: u64,
    pub(crate) total_size: u64,
    pub(crate) block_size: u32,
    pub(crate) window_bytes: u64,
    pub(crate) max_reorder_ram_bytes: usize,
    pub(crate) bind_token: [u8; 32],
    pub(crate) std_file: Arc<std::fs::File>,
    pub(crate) staging_path: PathBuf,
    pub(crate) commit_dest_path: Option<PathBuf>,
    pub(crate) commit_mode: u32,
    pub(crate) commit_mtime_secs: u64,
    pub(crate) cancel: CancellationToken,
    pub(crate) revalidate_auth: AuthRevalidateFn,
    pub(crate) commit_fn: CommitAtomicFn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UploadOwnerOutcome {
    pub(crate) state: BulkV3TransferState,
    pub(crate) whole_sha256: [u8; 32],
    pub(crate) committed: bool,
    pub(crate) durable_offset: u64,
}

/// Positioned blocking read on `std::fs::File` (safe cross-platform helper).
pub(crate) fn pread_exact_blocking(
    file: &std::fs::File,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.read_at(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short pread",
                ));
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "short seek_read",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// Positioned blocking write on `std::fs::File` (safe cross-platform helper).
pub(crate) fn pwrite_all_blocking(
    file: &std::fs::File,
    offset: u64,
    buf: &[u8],
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.write_at(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "zero-byte pwrite",
                ));
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0usize;
        while done < buf.len() {
            let n = file.seek_write(&buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "zero-byte seek_write",
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// Hash `[0..prefix_len)` from pinned open handle in order into `ring::digest::Context`.
async fn hash_resumed_prefix(
    std_file: Arc<std::fs::File>,
    prefix_len: u64,
) -> std::io::Result<ring::digest::Context> {
    tokio::task::spawn_blocking(move || {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = vec![0u8; 512 * 1024];
        let mut off = 0u64;
        while off < prefix_len {
            let want = (prefix_len - off).min(buf.len() as u64) as usize;
            pread_exact_blocking(&std_file, off, &mut buf[..want])?;
            ctx.update(&buf[..want]);
            off += want as u64;
        }
        Ok(ctx)
    })
    .await
    .map_err(|e| std::io::Error::other(format!("prefix hash task join error: {e}")))?
}

/// Apply handle-bound Unix mode and mtime directly on the pinned open staging FD (§4.5 step 6).
fn apply_handle_bound_attrs(
    file: &std::fs::File,
    commit_mode: u32,
    commit_mtime_secs: u64,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        if commit_mode != 0 {
            let safe_mode = (commit_mode & 0o7777) as libc::mode_t;
            if unsafe { libc::fchmod(fd, safe_mode) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        if commit_mtime_secs != 0 {
            let times = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: commit_mtime_secs as libc::time_t,
                    tv_nsec: 0,
                },
            ];
            if unsafe { libc::futimens(fd, times.as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, commit_mode, commit_mtime_secs);
        Ok(())
    }
}

/// Complete filesystem identity snapshot used in [`CommitIntentRecord`] (P0-1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FileIdentitySnapshot {
    pub(crate) existed: bool,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) size: u64,
    pub(crate) mtime_secs: i64,
    pub(crate) mtime_nanos: u32,
}

impl FileIdentitySnapshot {
    pub(crate) fn from_metadata(meta: &std::fs::Metadata) -> Self {
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs() as i64, d.subsec_nanos()));
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0u64, 0u64);
        Self {
            existed: true,
            dev,
            ino,
            size: meta.len(),
            mtime_secs,
            mtime_nanos,
        }
    }

    pub(crate) fn from_path(path: &Path) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Self::from_metadata(&meta)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self {
                existed: false,
                dev: 0,
                ino: 0,
                size: 0,
                mtime_secs: 0,
                mtime_nanos: 0,
            }),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn matches_inode(&self, other: &Self) -> bool {
        #[cfg(unix)]
        {
            self.existed && other.existed && self.dev == other.dev && self.ino == other.ino
        }
        #[cfg(not(unix))]
        {
            self.existed
                && other.existed
                && self.size == other.size
                && self.mtime_secs == other.mtime_secs
                && self.mtime_nanos == other.mtime_nanos
        }
    }
}

fn default_intent_status() -> String {
    "pending".to_owned()
}

/// Complete durable commit-intent record persisted and `sync_all()`-flushed inside the
/// private staging directory BEFORE atomic rename (§4.5 step 8 / P0-1), and atomically
/// transitioned to `status = "committed"` AFTER rename + destination parent-dir `fsync`
/// succeed (protecting against lost-ACK retries overwriting a subsequently updated destination).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CommitIntentRecord {
    pub(crate) transfer_id: String,
    pub(crate) transfer_generation: u64,
    #[serde(default = "default_intent_status")]
    pub(crate) status: String,
    pub(crate) staging_path: String,
    pub(crate) destination_path: String,
    pub(crate) original_dest: FileIdentitySnapshot,
    pub(crate) staging_identity: FileIdentitySnapshot,
    pub(crate) file_length: u64,
    pub(crate) whole_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IntentReconcileOutcome {
    /// Destination already holds the committed staging inode AND exact verified whole-file digest.
    AlreadyCommitted,
    /// Destination still matches `original_dest` identically; safe to execute/retry rename.
    SafeToCommit,
    /// Destination diverged concurrently to an unrelated identity/version (or matched inode/size
    /// with a corrupted digest); MUST fail closed!
    OutcomeUnknown(String),
}

pub(crate) fn commit_intent_path(staging_path: &Path) -> std::io::Result<PathBuf> {
    let stage_dir = staging_path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing staging dir for commit intent"))?;
    Ok(stage_dir.join(".mh-v3-commit.intent"))
}

fn receiver_checkpoint_path(staging_path: &Path, generation: u64) -> std::io::Result<PathBuf> {
    let stage_dir = staging_path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing staging dir for checkpoint"))?;
    Ok(stage_dir.join(format!(".mh-v3-ckpt-{generation}.json")))
}

/// Private owner-only sidecar path for persisting download-sender verified `DURABLE` progress (P1-1).
fn download_progress_path(generation: u64, bundle_id_hex: &str) -> std::io::Result<PathBuf> {
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    let dir = std::env::temp_dir().join(format!("meshharbor-v3-dl-ckpt-{uid}"));
    if !dir.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    let tag: String = bundle_id_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .collect();
    Ok(dir.join(format!("dl-{generation}-{tag}.json")))
}

/// Independently hash the COMPLETE frozen pinned staging FD (`[0..expected_len)`) using
/// `ring::digest::Context` and confirm `fstat` length did not change (P0-2).
pub(crate) fn hash_file_handle_exact_blocking(
    file: &std::fs::File,
    expected_len: u64,
) -> Result<[u8; 32], String> {
    let meta_before = file
        .metadata()
        .map_err(|e| format!("fstat frozen staging handle failed: {e}"))?;
    if meta_before.len() != expected_len {
        return Err(format!(
            "frozen staging file size mismatch before hash: actual={} expected={expected_len}",
            meta_before.len()
        ));
    }
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 512 * 1024];
    let mut off = 0u64;
    while off < expected_len {
        let want = (expected_len - off).min(buf.len() as u64) as usize;
        pread_exact_blocking(file, off, &mut buf[..want])
            .map_err(|e| format!("pread frozen staging handle failed at {off}: {e}"))?;
        ctx.update(&buf[..want]);
        off += want as u64;
    }
    let meta_after = file
        .metadata()
        .map_err(|e| format!("fstat frozen staging handle after hash failed: {e}"))?;
    if meta_after.len() != expected_len {
        return Err(format!(
            "frozen staging file size mutated during hash: actual={} expected={expected_len}",
            meta_after.len()
        ));
    }
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

fn fsync_dir_best_effort(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        match std::fs::File::open(dir) {
            Ok(d) => match d.sync_all() {
                Ok(()) => Ok(()),
                Err(e) => {
                    let raw = e.raw_os_error().unwrap_or(0);
                    if raw == libc::EINVAL
                        || raw == libc::EROFS
                        || raw == libc::EOPNOTSUPP
                        || raw == libc::ENOSYS
                    {
                        Ok(())
                    } else {
                        Err(e)
                    }
                }
            },
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Atomically write + `sync_all()` + rename a sidecar metadata file in `dir` and fsync `dir`.
fn write_atomic_durable_json(final_path: &Path, body: &[u8]) -> std::io::Result<()> {
    let dir = final_path
        .parent()
        .ok_or_else(|| std::io::Error::other("atomic json target missing parent dir"))?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        final_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("meta"),
        rand::random::<u64>()
    );
    let tmp_path = dir.join(tmp_name);
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        std::io::Write::write_all(&mut f, body)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    fsync_dir_best_effort(dir)?;
    Ok(())
}

/// Persist durable receiver checkpoint sidecar (`write -> sync_all -> rename`, P1-2) BEFORE
/// emitting `DURABLE` to the sender!
fn persist_receiver_checkpoint_atomic(
    staging_path: &Path,
    generation: u64,
    verified_offset: u64,
    sha256: &[u8; 32],
) -> std::io::Result<PathBuf> {
    let path = receiver_checkpoint_path(staging_path, generation)?;
    let body = serde_json::json!({
        "transfer_generation": generation,
        "verified_offset": verified_offset,
        "sha256": hex::encode(sha256),
    });
    let bytes = serde_json::to_vec(&body).map_err(std::io::Error::other)?;
    write_atomic_durable_json(&path, &bytes)?;
    Ok(path)
}

fn sha256_file_blocking(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut f = std::fs::File::open(path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}

/// Persist complete durable commit-intent record BEFORE rename (§4.5 step 8 / P0-1).
pub(crate) fn persist_commit_intent(
    staging_file: &std::fs::File,
    staging_path: &Path,
    transfer_id: &str,
    generation: u64,
    dest_path: &Path,
    file_length: u64,
    whole_sha256: &[u8; 32],
) -> std::io::Result<(PathBuf, CommitIntentRecord)> {
    let intent_path = commit_intent_path(staging_path)?;
    let original_dest = FileIdentitySnapshot::from_path(dest_path)?;
    let staging_meta = staging_file.metadata()?;
    let staging_identity = FileIdentitySnapshot::from_metadata(&staging_meta);
    let record = CommitIntentRecord {
        transfer_id: transfer_id.to_owned(),
        transfer_generation: generation,
        status: "pending".to_owned(),
        staging_path: staging_path.to_string_lossy().into_owned(),
        destination_path: dest_path.to_string_lossy().into_owned(),
        original_dest,
        staging_identity,
        file_length,
        whole_sha256: hex::encode(whole_sha256),
    };
    let bytes = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
    write_atomic_durable_json(&intent_path, &bytes)?;
    Ok((intent_path, record))
}

/// Atomically persist `intent.status = "committed"` AFTER rename + destination parent-dir
/// `fsync` both succeed (P0-1) so a lost final `DURABLE(COMMITTED)` ACK + retry can never
/// overwrite a subsequently modified destination.
fn mark_commit_intent_committed(
    intent_path: &Path,
    record: &CommitIntentRecord,
) -> std::io::Result<()> {
    let mut committed = record.clone();
    committed.status = "committed".to_owned();
    let bytes = serde_json::to_vec(&committed).map_err(std::io::Error::other)?;
    write_atomic_durable_json(intent_path, &bytes)
}

/// Reconcile an existing commit-intent record against the live destination path (P0-1).
/// ALWAYS verifies complete destination whole-file SHA-256 (never trusting inode+size alone!)
/// and respects durable `status == "committed"` outcomes so lost-ACK retries NEVER overwrite
/// a subsequently modified destination!
pub(crate) fn reconcile_commit_intent(
    intent: &CommitIntentRecord,
) -> std::io::Result<IntentReconcileOutcome> {
    let dest_path = Path::new(&intent.destination_path);
    let current_dest = FileIdentitySnapshot::from_path(dest_path)?;
    let expected_sha = decode_hex_32(&intent.whole_sha256);

    // Durable committed outcome: rename + parent-dir fsync already succeeded previously!
    // Require STRICT `(dev, ino, file_length, whole_sha256)` equality (P0-1) — NEVER accept
    // a different inode or return `SafeToCommit`!
    if intent.status == "committed" {
        if current_dest.existed
            && current_dest.matches_inode(&intent.staging_identity)
            && current_dest.size == intent.file_length
            && let Some(exp) = expected_sha
            && let Ok(dest_sha) = sha256_file_blocking(dest_path)
            && ct_eq_32(&dest_sha, &exp)
        {
            return Ok(IntentReconcileOutcome::AlreadyCommitted);
        }
        return Ok(IntentReconcileOutcome::OutcomeUnknown(format!(
            "prior transfer {} was already committed and destination {} no longer matches committed inode/length/SHA-256",
            intent.transfer_id, intent.destination_path
        )));
    }

    // Pending intent Case A (P0-1): Require STRICT `(dev, ino)` equality against
    // `intent.staging_identity` AND exact `file_length` AND full whole-file SHA-256 match!
    // NEVER allow a missing staging path to substitute for inode equality!
    if current_dest.existed
        && current_dest.matches_inode(&intent.staging_identity)
        && current_dest.size == intent.file_length
    {
        let dest_sha = sha256_file_blocking(dest_path)?;
        if let Some(exp) = expected_sha
            && ct_eq_32(&dest_sha, &exp)
        {
            return Ok(IntentReconcileOutcome::AlreadyCommitted);
        }
        return Ok(IntentReconcileOutcome::OutcomeUnknown(format!(
            "destination {} matched staging inode/length ({}) but whole-file SHA-256 diverged",
            intent.destination_path, intent.file_length
        )));
    }

    // Pending intent Case B: Destination still matches exact pre-commit snapshot -> safe to commit!
    if current_dest == intent.original_dest {
        return Ok(IntentReconcileOutcome::SafeToCommit);
    }

    // Case C: Destination changed to a different identity/version than recorded -> FAIL CLOSED!
    Ok(IntentReconcileOutcome::OutcomeUnknown(format!(
        "destination {} changed concurrently during uncertain rename (expected original {:?}, found {:?})",
        intent.destination_path, intent.original_dest, current_dest
    )))
}

/// Inspect any leftover `.mh-v3-commit.intent` in `staging_path`'s directory (P0-1 recovery).
/// Preserves the durable committed outcome record (updating `"pending"` -> `"committed"` ONLY
/// after destination parent-dir `fsync` succeeds) so subsequent retries remain fail-closed.
pub(crate) fn inspect_existing_commit_intent(
    staging_path: &Path,
) -> std::io::Result<Option<IntentReconcileOutcome>> {
    let intent_path = commit_intent_path(staging_path)?;
    let raw = match std::fs::read(&intent_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let intent: CommitIntentRecord = serde_json::from_slice(&raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let outcome = reconcile_commit_intent(&intent)?;
    if matches!(outcome, IntentReconcileOutcome::AlreadyCommitted) && intent.status != "committed" {
        if let Some(dest_dir) = Path::new(&intent.destination_path).parent() {
            fsync_dir_best_effort(dest_dir)?;
        }
        mark_commit_intent_committed(&intent_path, &intent)?;
    }
    Ok(Some(outcome))
}

/// Exclusive serialized ordered hash worker draining any backpressure-evicted ranges in strict
/// ascending offset order (P1-4). Lock hierarchy: `hash_coord` -> `win` (leaf lock, dropped
/// before blocking `pread`).
async fn drain_evicted_disk_rehash(
    hash_coord: &Mutex<()>,
    win: &Mutex<BulkV3ReorderWindow>,
    file: &Arc<std::fs::File>,
) -> Result<(), String> {
    let _guard = hash_coord.lock().await;
    loop {
        let next = win.lock().await.next_pending_rehash_range();
        let Some((re_off, re_len)) = next else {
            return Ok(());
        };
        let f_re = Arc::clone(file);
        let bytes = tokio::task::spawn_blocking(move || {
            let mut tmp = vec![0u8; re_len as usize];
            pread_exact_blocking(&f_re, re_off, &mut tmp)?;
            Ok::<Vec<u8>, std::io::Error>(tmp)
        })
        .await
        .map_err(|e| format!("disk rehash join failed: {e}"))?
        .map_err(|e| format!("disk rehash pread failed at {re_off}: {e}"))?;
        win.lock()
            .await
            .complete_pending_rehash_range(re_off, &bytes)?;
    }
}

async fn send_abort_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    generation: u64,
    code: AbortCode,
    reason: &str,
) {
    let payload = AbortPayload {
        code,
        reason: reason.to_owned(),
    }
    .encode();
    let hdr = FrameHeader::new(FrameType::Abort, 0, payload.len() as u32, generation, 0);
    // P1-5: Bound abort frame writes so stalled peers can never hang cancellation cleanup!
    let _ = tokio::time::timeout(BULK_V3_ABORT_WRITE_DEADLINE, async {
        write_frame(writer, &hdr, &payload).await?;
        writer
            .flush()
            .await
            .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
    })
    .await;
}

/// Bounded lock-free-friendly reusable block buffer pool eliminating per-block `mmap`/`munmap`
/// and kernel page faults on 1-vCPU receivers while keeping peak RAM strictly bounded.
struct ReusableBufPool {
    free: StdMutex<Vec<Vec<u8>>>,
    cap: usize,
    block_size: usize,
}

impl ReusableBufPool {
    fn new(cap: usize, block_size: usize) -> Self {
        let mut v = Vec::with_capacity(cap);
        for _ in 0..cap {
            v.push(vec![0u8; block_size]);
        }
        Self {
            free: StdMutex::new(v),
            cap,
            block_size,
        }
    }

    fn acquire(&self) -> Vec<u8> {
        if let Ok(mut g) = self.free.lock()
            && let Some(buf) = g.pop()
        {
            return buf;
        }
        vec![0u8; self.block_size]
    }

    fn recycle(&self, buf: Vec<u8>) {
        if buf.capacity() >= self.block_size
            && buf.capacity() <= self.block_size.saturating_mul(2)
            && let Ok(mut g) = self.free.lock()
            && g.len() < self.cap
        {
            g.push(buf);
        }
    }
}

enum ReceivedUploadFrame {
    Data {
        offset: u64,
        len: u32,
        is_retry: bool,
        buf: Vec<u8>,
    },
    End {
        flags: u8,
        payload: Vec<u8>,
    },
    Drain {
        payload: Vec<u8>,
    },
    Abort {
        payload: Vec<u8>,
    },
    LaneDropped {
        reason: String,
    },
    Fatal {
        code: AbortCode,
        reason: String,
        send_abort: bool,
    },
}

/// Execute the Upload Transfer Owner across caller-initiated lanes, including out-of-order
/// block acceptance, ordered `ring` SHA-256 hashing, pipelined socket-read + `pwrite`,
/// dedicated non-blocking async durable checkpoints, blocking-write join on freeze/cancel,
/// and the exact §4.5 12-step atomic final commit sequence.
pub(crate) async fn run_upload_owner_on_streams<S>(
    cfg: UploadOwnerConfig,
    lanes: Vec<BoundLaneTransport<S>>,
) -> Result<UploadOwnerOutcome, (AbortCode, String)>
where
    S: SplittableLaneStream,
{
    if lanes.is_empty() {
        return Err((AbortCode::ProtocolError, "no upload lanes supplied".into()));
    }
    let prefix_hasher = if cfg.start_offset > 0 {
        Some(
            hash_resumed_prefix(Arc::clone(&cfg.std_file), cfg.start_offset)
                .await
                .map_err(|e| (AbortCode::IoError, format!("prefix hash failed: {e}")))?,
        )
    } else {
        None
    };

    let window = Arc::new(Mutex::new(BulkV3ReorderWindow::new(
        cfg.transfer_generation,
        cfg.start_offset,
        cfg.total_size,
        cfg.block_size,
        cfg.window_bytes,
        cfg.max_reorder_ram_bytes,
        prefix_hasher,
    )));
    let checkpoint_bytes = checkpoint_bytes_for_window(cfg.window_bytes, cfg.block_size);
    // Strict lock hierarchy (P1-1 / P1-4):
    //   `hash_coord` -> `window` (leaf lock, NEVER awaited while held)
    //   dedicated `cp_task` -> `window` (leaf lock, released BEFORE `sync_data` + disk persist)
    let hash_coord = Arc::new(Mutex::new(()));
    let cp_notify = Arc::new(Notify::new());
    let sender_end_sha = Arc::new(Mutex::new(None::<[u8; 32]>));
    let seen_lane_indices = Arc::new(Mutex::new(HashSet::<u8>::new()));
    let confirmed_end_lanes = Arc::new(Mutex::new(HashSet::<u8>::new()));
    let failover_end_target = Arc::new(Mutex::new(None::<u32>));
    let active_rx_lanes = Arc::new(AtomicUsize::new(lanes.len()));
    let abort_reason: Arc<Mutex<Option<(AbortCode, String)>>> = Arc::new(Mutex::new(None));
    let owner_cancel = cfg.cancel.child_token();
    let owner_drop_guard = owner_cancel.clone().drop_guard();
    let cp_stop = owner_cancel.child_token();
    let staging_path_shared = Arc::new(cfg.staging_path.clone());

    let expected_lanes = lanes.len();
    let constrained = cfg.block_size <= BULK_V3_CONSTRAINED_BLOCK_SIZE;
    let buf_pool = Arc::new(ReusableBufPool::new(
        bulk_v3_buffer_pool_capacity(expected_lanes, constrained),
        cfg.block_size as usize,
    ));

    // Shared writer handles so the coordinator can emit periodic & final DURABLE / ABORT frames!
    type SharedLaneWriters<S> = Arc<Mutex<Vec<Arc<Mutex<<S as SplittableLaneStream>::WriteHalf>>>>>;
    let lane_writers: SharedLaneWriters<S> =
        Arc::new(Mutex::new(Vec::with_capacity(expected_lanes)));
    // Writers registered strictly AFTER `BIND_ACK` so periodic `DURABLE` never races `BIND_ACK`.
    let bound_writers: SharedLaneWriters<S> =
        Arc::new(Mutex::new(Vec::with_capacity(expected_lanes)));

    // Dedicated non-blocking async checkpoint coordinator: runs `sync_data` + atomic sidecar
    // persist + `DURABLE` emit completely off the receiver lanes' data path, and is cancelled
    // and JOINED cleanly before Step 3 Freeze / Step 5 verification / Step 7 `sync_all()`!
    let cp_task = {
        let cp_win = Arc::clone(&window);
        let cp_file = Arc::clone(&cfg.std_file);
        let cp_stage = Arc::clone(&staging_path_shared);
        let cp_writers = Arc::clone(&bound_writers);
        let cp_abort = Arc::clone(&abort_reason);
        let cp_owner_cancel = owner_cancel.clone();
        let cp_stop_c = cp_stop.clone();
        let cp_wake = Arc::clone(&cp_notify);
        let cp_gen = cfg.transfer_generation;
        let cp_total = cfg.total_size;
        tokio::spawn(async move {
            let mut last_cp = Instant::now();
            loop {
                if cp_stop_c.is_cancelled() {
                    return;
                }
                let notified = cp_wake.notified();
                tokio::select! {
                    biased;
                    _ = cp_stop_c.cancelled() => return,
                    _ = notified => {}
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
                if cp_stop_c.is_cancelled() {
                    return;
                }
                let frozen_snap = {
                    let w_guard = cp_win.lock().await;
                    let h_end = w_guard.hashed_end();
                    let d_end = w_guard.durable_offset();
                    let adv_bytes = h_end.saturating_sub(d_end);
                    if h_end > d_end
                        && h_end < cp_total
                        && w_guard.is_legal_checkpoint_offset(h_end)
                        && (adv_bytes >= checkpoint_bytes
                            || last_cp.elapsed() >= BULK_V3_CHECKPOINT_INTERVAL)
                    {
                        Some(w_guard.current_sha256_snapshot())
                    } else {
                        None
                    }
                };
                let Some((snap_off, snap_sha)) = frozen_snap else {
                    continue;
                };
                let f_sync = Arc::clone(&cp_file);
                let sp = Arc::clone(&cp_stage);
                let persist_res = tokio::task::spawn_blocking(move || {
                    f_sync.sync_data()?;
                    persist_receiver_checkpoint_atomic(&sp, cp_gen, snap_off, &snap_sha)?;
                    Ok::<(), std::io::Error>(())
                })
                .await;
                match persist_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        record_abort(
                            &cp_abort,
                            &cp_owner_cancel,
                            AbortCode::IoError,
                            &format!("durable checkpoint sync/persist failed: {e}"),
                        )
                        .await;
                        return;
                    }
                    Err(e) => {
                        record_abort(
                            &cp_abort,
                            &cp_owner_cancel,
                            AbortCode::IoError,
                            &format!("durable checkpoint task join failed: {e}"),
                        )
                        .await;
                        return;
                    }
                }
                let dp_res = cp_win
                    .lock()
                    .await
                    .mark_durable_snapshot(snap_off, snap_sha);
                last_cp = Instant::now();
                match dp_res {
                    Ok(dp) => {
                        if cp_stop_c.is_cancelled() || cp_owner_cancel.is_cancelled() {
                            return;
                        }
                        let writers_snap: Vec<_> = cp_writers.lock().await.clone();
                        if !writers_snap.is_empty() {
                            let dp_bytes = dp.encode();
                            let dh = FrameHeader::new(
                                FrameType::Durable,
                                0,
                                dp_bytes.len() as u32,
                                cp_gen,
                                dp.verified_offset,
                            );
                            let mut any_ok = false;
                            for wr in writers_snap {
                                let mut w = wr.lock().await;
                                // Never interrupt an in-progress `write_frame` on normal `cp_stop_c`
                                // (that would leave a partial frame before final `DURABLE`); only
                                // abort mid-write on global `cp_owner_cancel`!
                                let write_ok = tokio::select! {
                                    biased;
                                    _ = cp_owner_cancel.cancelled() => true,
                                    res = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                                        write_frame(&mut *w, &dh, &dp_bytes).await?;
                                        w.flush()
                                            .await
                                            .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
                                    }) => matches!(res, Ok(Ok(()))),
                                };
                                if write_ok {
                                    any_ok = true;
                                    break;
                                }
                            }
                            if !any_ok && !cp_owner_cancel.is_cancelled() {
                                record_abort(
                                    &cp_abort,
                                    &cp_owner_cancel,
                                    AbortCode::IoError,
                                    "failed sending DURABLE",
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        record_abort(&cp_abort, &cp_owner_cancel, AbortCode::ProtocolError, &e)
                            .await;
                        return;
                    }
                }
            }
        })
    };

    // Track all blocking disk writes across all lanes so freeze/abort ALWAYS joins them!
    let blocking_writes = Arc::new(Mutex::new(JoinSet::<Result<(), (AbortCode, String)>>::new()));

    let mut lane_tasks = JoinSet::new();

    for lane in lanes {
        let win = Arc::clone(&window);
        let h_coord = Arc::clone(&hash_coord);
        let cp_wake = Arc::clone(&cp_notify);
        let end_sha = Arc::clone(&sender_end_sha);
        let seen_idx = Arc::clone(&seen_lane_indices);
        let ended_idx = Arc::clone(&confirmed_end_lanes);
        let failover_target = Arc::clone(&failover_end_target);
        let active_lanes_rx = Arc::clone(&active_rx_lanes);
        let abort_slot = Arc::clone(&abort_reason);
        let cancel = owner_cancel.clone();
        let file = Arc::clone(&cfg.std_file);
        let writers_ref = Arc::clone(&lane_writers);
        let bound_writers_ref = Arc::clone(&bound_writers);
        let writes_set = Arc::clone(&blocking_writes);
        let pool = Arc::clone(&buf_pool);
        let generation = cfg.transfer_generation;
        let block_size = cfg.block_size;
        let bind_token = cfg.bind_token;

        lane_tasks.spawn(async move {
            // Lock-free split eliminating `BiLock` contention on Unix/TCP sockets!
            let (mut rd, wr_raw) = lane.stream.into_split_halves();
            let wr = Arc::new(Mutex::new(wr_raw));
            writers_ref.lock().await.push(Arc::clone(&wr));

            let mut bind_buf = Vec::with_capacity(256);

            // 1. Authenticate `BIND` frame within establish deadline.
            let bind_hdr = match tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = tokio::time::timeout(
                    BULK_V3_ESTABLISH_DEADLINE,
                    read_frame_into(&mut rd, block_size, &mut bind_buf),
                ) => res,
            } {
                Ok(Ok(h)) => h,
                _ => {
                    record_abort(&abort_slot, &cancel, AbortCode::ProtocolError, "BIND read failed/timed out").await;
                    return;
                }
            };
            if bind_hdr.frame_type != FrameType::Bind
                || bind_hdr.transfer_generation != generation
            {
                let mut w = wr.lock().await;
                send_abort_frame(&mut *w, generation, AbortCode::ProtocolError, "invalid BIND header").await;
                record_abort(&abort_slot, &cancel, AbortCode::ProtocolError, "invalid BIND header").await;
                return;
            }
            let bind = match BindPayload::decode(&bind_buf) {
                Ok(b) => b,
                Err(e) => {
                    let mut w = wr.lock().await;
                    send_abort_frame(&mut *w, generation, AbortCode::ProtocolError, &e.to_string()).await;
                    record_abort(&abort_slot, &cancel, AbortCode::ProtocolError, &e.to_string()).await;
                    return;
                }
            };
            if bind.op != BULK_V3_OP_UPLOAD
                || bind.block_size != block_size
                || bind.lane_index != lane.expected_lane_index
                || bind.lane_count != lane.expected_lane_count
                || !ct_eq_32(&bind.bind_token, &bind_token)
                || !ct_eq_32(&bind.channel_binding, &lane.expected_channel_binding)
            {
                let mut w = wr.lock().await;
                send_abort_frame(&mut *w, generation, AbortCode::AuthorizationRevoked, "BIND authentication/channel binding mismatch").await;
                record_abort(&abort_slot, &cancel, AbortCode::AuthorizationRevoked, "BIND authentication/channel binding mismatch").await;
                return;
            }
            {
                let mut seen = seen_idx.lock().await;
                if !seen.insert(bind.lane_index) {
                    let mut w = wr.lock().await;
                    send_abort_frame(&mut *w, generation, AbortCode::ReplayRejected, "duplicate lane_index BIND").await;
                    record_abort(&abort_slot, &cancel, AbortCode::ReplayRejected, "duplicate lane_index BIND").await;
                    return;
                }
            }
            // Reply `BIND(BIND_FLAG_ACK)`.
            {
                let ack_payload = bind.encode();
                let ack_hdr = FrameHeader::new(
                    FrameType::Bind,
                    BIND_FLAG_ACK,
                    ack_payload.len() as u32,
                    generation,
                    0,
                );
                let mut w = wr.lock().await;
                if write_frame(&mut *w, &ack_hdr, &ack_payload).await.is_err()
                    || w.flush().await.is_err()
                {
                    record_abort(&abort_slot, &cancel, AbortCode::IoError, "failed to write BIND ACK").await;
                    return;
                }
            }
            bound_writers_ref.lock().await.push(Arc::clone(&wr));

            // 2. Cancel-safe 2-slot pipelined socket reader -> disk pwrite + hash + WRITTEN consumer!
            //    Reader exclusively owns `rd` (never cancelled mid-frame except on global cancel),
            //    reading ahead 1–2 pooled 512 KiB blocks concurrently while `pwrite` runs on disk.
            let (frame_tx, mut frame_rx) = mpsc::channel::<ReceivedUploadFrame>(2);
            let rd_cancel = cancel.clone();
            let rd_pool = Arc::clone(&pool);
            let reader_handle = tokio::spawn(async move {
                let mut saw_first_frame = false;
                loop {
                    let timeout = if saw_first_frame {
                        BULK_V3_IDLE_DEADLINE
                    } else {
                        BULK_V3_FIRST_PAYLOAD_DEADLINE
                    };
                    let mut buf = rd_pool.acquire();
                    let frame_hdr = match tokio::select! {
                        biased;
                        _ = rd_cancel.cancelled() => {
                            rd_pool.recycle(buf);
                            return;
                        }
                        res = tokio::time::timeout(
                            timeout,
                            read_frame_into(&mut rd, block_size, &mut buf),
                        ) => res,
                    } {
                        Ok(Ok(h)) => h,
                        Ok(Err(e)) => {
                            rd_pool.recycle(buf);
                            let msg = match e {
                                meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Eof
                                | meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io(_) => {
                                    ReceivedUploadFrame::LaneDropped {
                                        reason: e.to_string(),
                                    }
                                }
                                other => ReceivedUploadFrame::Fatal {
                                    code: AbortCode::ProtocolError,
                                    reason: other.to_string(),
                                    send_abort: true,
                                },
                            };
                            tokio::select! {
                                biased;
                                _ = rd_cancel.cancelled() => {}
                                _ = frame_tx.send(msg) => {}
                            }
                            return;
                        }
                        Err(_) => {
                            rd_pool.recycle(buf);
                            tokio::select! {
                                biased;
                                _ = rd_cancel.cancelled() => {}
                                _ = frame_tx.send(ReceivedUploadFrame::LaneDropped {
                                    reason: "upload lane idle timeout".into(),
                                }) => {}
                            }
                            return;
                        }
                    };
                    saw_first_frame = true;

                    if frame_hdr.transfer_generation != generation {
                        rd_pool.recycle(buf);
                        tokio::select! {
                            biased;
                            _ = rd_cancel.cancelled() => {}
                            _ = frame_tx.send(ReceivedUploadFrame::Fatal {
                                code: AbortCode::StaleGeneration,
                                reason: "generation mismatch".into(),
                                send_abort: true,
                            }) => {}
                        }
                        return;
                    }

                    let (msg, stop_after) = match frame_hdr.frame_type {
                        FrameType::Data => (
                            ReceivedUploadFrame::Data {
                                offset: frame_hdr.file_offset,
                                len: frame_hdr.payload_length,
                                is_retry: (frame_hdr.flags & DATA_FLAG_RETRY_REASSIGN) != 0,
                                buf,
                            },
                            false,
                        ),
                        FrameType::End => (
                            ReceivedUploadFrame::End {
                                flags: frame_hdr.flags,
                                payload: buf,
                            },
                            true,
                        ),
                        FrameType::Drain => (ReceivedUploadFrame::Drain { payload: buf }, true),
                        FrameType::Abort => (ReceivedUploadFrame::Abort { payload: buf }, true),
                        _ => {
                            rd_pool.recycle(buf);
                            (
                                ReceivedUploadFrame::Fatal {
                                    code: AbortCode::ProtocolError,
                                    reason: "unexpected frame on upload lane".into(),
                                    send_abort: true,
                                },
                                true,
                            )
                        }
                    };
                    let sent = tokio::select! {
                        biased;
                        _ = rd_cancel.cancelled() => false,
                        res = frame_tx.send(msg) => res.is_ok(),
                    };
                    if !sent || stop_after {
                        return;
                    }
                }
            });

            let mut recycled_scratch: Vec<Vec<u8>> = Vec::with_capacity(8);
            loop {
                let maybe_frame = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    item = frame_rx.recv() => item,
                };
                let Some(frame) = maybe_frame else {
                    break;
                };
                match frame {
                    ReceivedUploadFrame::Data {
                        offset: off,
                        len: payload_len,
                        is_retry,
                        buf: data_owned,
                    } => {
                        let reserve_res = {
                            let mut w = win.lock().await;
                            if is_retry && w.is_already_written(off) {
                                Ok(true)
                            } else {
                                w.validate_and_reserve_block(generation, off, payload_len)
                                    .map(|()| false)
                            }
                        };
                        match reserve_res {
                            Ok(true) => {
                                // Idempotent failover re-send of a block already written before the
                                // failed lane dropped: reply WRITTEN without rewriting disk!
                                pool.recycle(data_owned);
                                let wp = WrittenPayload {
                                    block_len: payload_len,
                                }
                                .encode();
                                let wh = FrameHeader::new(
                                    FrameType::Written,
                                    0,
                                    wp.len() as u32,
                                    generation,
                                    off,
                                );
                                let mut w = wr.lock().await;
                                let _ = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                                    write_frame(&mut *w, &wh, &wp).await?;
                                    w.flush()
                                        .await
                                        .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
                                })
                                .await;
                                continue;
                            }
                            Ok(false) => {}
                            Err(rej) => {
                                pool.recycle(data_owned);
                                let msg = rej.to_string();
                                let mut w = wr.lock().await;
                                send_abort_frame(&mut *w, generation, AbortCode::ProtocolError, &msg).await;
                                record_abort(&abort_slot, &cancel, AbortCode::ProtocolError, &msg).await;
                                break;
                            }
                        }

                        // Tracked blocking `pwrite` overlaps with `reader_handle` reading next blocks!
                        // Continuously reap completed `JoinSet` entries (P1-8) so bookkeeping stays
                        // O(lane_count) even on multi-TiB transfers while preserving final drainage!
                        let file_w = Arc::clone(&file);
                        let write_res = {
                            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                            let handle_file = Arc::clone(&file_w);
                            let mut reaped_err: Option<(AbortCode, String)> = None;
                            {
                                let mut ws = writes_set.lock().await;
                                while let Some(done) = ws.try_join_next() {
                                    if let Ok(Err(e)) = done
                                        && reaped_err.is_none()
                                    {
                                        reaped_err = Some(e);
                                    }
                                }
                                ws.spawn(async move {
                                    let res = tokio::task::spawn_blocking(move || {
                                        pwrite_all_blocking(&handle_file, off, &data_owned)?;
                                        Ok::<Vec<u8>, std::io::Error>(data_owned)
                                    })
                                    .await;
                                    match res {
                                        Ok(Ok(ret_buf)) => {
                                            let _ = done_tx.send(Ok(ret_buf));
                                            Ok(())
                                        }
                                        Ok(Err(e)) => {
                                            let msg = format!("staging pwrite failed at {off}: {e}");
                                            let _ = done_tx.send(Err((AbortCode::IoError, msg.clone())));
                                            Err((AbortCode::IoError, msg))
                                        }
                                        Err(e) => {
                                            let msg = format!("staging pwrite task panicked: {e}");
                                            let _ = done_tx.send(Err((AbortCode::IoError, msg.clone())));
                                            Err((AbortCode::IoError, msg))
                                        }
                                    }
                                });
                            }
                            if let Some((code, msg)) = reaped_err {
                                record_abort(&abort_slot, &cancel, code, &msg).await;
                            }
                            done_rx.await
                        };

                        let written_buf = match write_res {
                            Ok(Ok(b)) => b,
                            Ok(Err((code, msg))) => {
                                win.lock().await.release_failed_block(off);
                                let mut w = wr.lock().await;
                                send_abort_frame(&mut *w, generation, code, &msg).await;
                                record_abort(&abort_slot, &cancel, code, &msg).await;
                                break;
                            }
                            Err(_) => {
                                win.lock().await.release_failed_block(off);
                                record_abort(&abort_slot, &cancel, AbortCode::Cancelled, "write cancelled").await;
                                break;
                            }
                        };

                        // Record written block, advance ordered `ring` SHA-256, & recycle resident buffers!
                        recycled_scratch.clear();
                        let advance = win.lock().await.record_written_block_with_recycle(
                            off,
                            written_buf,
                            &mut recycled_scratch,
                        );
                        for rb in recycled_scratch.drain(..) {
                            pool.recycle(rb);
                        }
                        if advance.pending_disk_rehash_count > 0
                            && let Err(e) = drain_evicted_disk_rehash(&h_coord, &win, &file).await
                        {
                            record_abort(&abort_slot, &cancel, AbortCode::IoError, &e).await;
                            break;
                        }

                        // Send `WRITTEN` window credit release immediately (P1-5: cancel-aware + bounded).
                        {
                            let wp = WrittenPayload {
                                block_len: payload_len,
                            }
                            .encode();
                            let wh = FrameHeader::new(
                                FrameType::Written,
                                0,
                                wp.len() as u32,
                                generation,
                                off,
                            );
                            let mut w = wr.lock().await;
                            let write_ok = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => false,
                                res = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                                    write_frame(&mut *w, &wh, &wp).await?;
                                    w.flush()
                                        .await
                                        .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
                                }) => matches!(res, Ok(Ok(()))),
                            };
                            if !write_ok {
                                if !cancel.is_cancelled() {
                                    // Per-lane failover tolerance: if surviving bound lanes
                                    // remain, let this dead lane exit cleanly so surviving
                                    // lanes can re-send and finish the transfer.
                                    let prev = active_lanes_rx.fetch_sub(1, Ordering::AcqRel);
                                    if prev <= 1 {
                                        record_abort(
                                            &abort_slot,
                                            &cancel,
                                            AbortCode::IoError,
                                            "failed sending WRITTEN",
                                        )
                                        .await;
                                    }
                                }
                                break;
                            }
                        }

                        // Wake background async checkpoint coordinator (ZERO blocking `fdatasync` on lane!).
                        cp_wake.notify_one();
                    }
                    ReceivedUploadFrame::Drain { payload } => {
                        let dp = DrainPayload::decode(&payload).unwrap_or(DrainPayload {
                            reason_code: DrainPayload::REASON_KTLS_EPOCH,
                        });
                        pool.recycle(payload);
                        let ack_bytes = dp.encode();
                        let ack_hdr = FrameHeader::new(
                            FrameType::Drain,
                            DRAIN_FLAG_ACK,
                            ack_bytes.len() as u32,
                            generation,
                            0,
                        );
                        let mut w = wr.lock().await;
                        let _ = tokio::time::timeout(BULK_V3_ABORT_WRITE_DEADLINE, async {
                            write_frame(&mut *w, &ack_hdr, &ack_bytes).await?;
                            w.flush()
                                .await
                                .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
                        })
                        .await;
                        break;
                    }
                    ReceivedUploadFrame::End { flags, payload } => {
                        if (flags & END_FLAG_HAS_WHOLE_SHA256) != 0 {
                            match EndPayload::decode(&payload) {
                                Ok(ep) => {
                                    if (flags & END_FLAG_LANE_FAILOVER) != 0
                                        && ep.total_lanes >= 1
                                        && (ep.total_lanes as usize) <= expected_lanes
                                    {
                                        *failover_target.lock().await = Some(ep.total_lanes);
                                    }
                                    let mut slot = end_sha.lock().await;
                                    if let Some(prev) = *slot {
                                        if !ct_eq_32(&prev, &ep.whole_sha256) {
                                            pool.recycle(payload);
                                            record_abort(
                                                &abort_slot,
                                                &cancel,
                                                AbortCode::HashMismatch,
                                                "conflicting END SHA-256 across lanes",
                                            )
                                            .await;
                                            break;
                                        }
                                    } else {
                                        *slot = Some(ep.whole_sha256);
                                    }
                                }
                                Err(e) => {
                                    pool.recycle(payload);
                                    record_abort(&abort_slot, &cancel, AbortCode::ProtocolError, &e.to_string()).await;
                                    break;
                                }
                            }
                        }
                        pool.recycle(payload);
                        ended_idx.lock().await.insert(bind.lane_index);
                        break;
                    }
                    ReceivedUploadFrame::Abort { payload } => {
                        let ap = AbortPayload::decode(&payload).unwrap_or(AbortPayload {
                            code: AbortCode::Cancelled,
                            reason: "peer aborted".into(),
                        });
                        pool.recycle(payload);
                        record_abort(&abort_slot, &cancel, ap.code, &ap.reason).await;
                        break;
                    }
                    ReceivedUploadFrame::LaneDropped { reason } => {
                        // Per-lane failover tolerance: if surviving bound lanes remain, allow
                        // this lane to exit cleanly without aborting the transfer so surviving
                        // lanes can finish all blocks and send `END(END_FLAG_LANE_FAILOVER)`.
                        // If NO surviving lanes remain, record abort immediately!
                        let prev = active_lanes_rx.fetch_sub(1, Ordering::AcqRel);
                        if prev <= 1 {
                            record_abort(&abort_slot, &cancel, AbortCode::IoError, &reason).await;
                        }
                        break;
                    }
                    ReceivedUploadFrame::Fatal {
                        code,
                        reason,
                        send_abort,
                    } => {
                        if send_abort {
                            let mut w = wr.lock().await;
                            send_abort_frame(&mut *w, generation, code, &reason).await;
                        }
                        record_abort(&abort_slot, &cancel, code, &reason).await;
                        break;
                    }
                }
            }
            drop(frame_rx);
            let _ = reader_handle.await;
        });
    }

    // Step 1: Wait for all lanes to receive END (or abort/cancel).
    while lane_tasks.join_next().await.is_some() {}

    // Stop & JOIN background checkpoint task completely BEFORE draining blocking writes,
    // Step 3 Freeze, Step 5 verification, and Step 7 `sync_all()`! Propagate any coordinator panic
    // as a mandatory durability failure (P1-4).
    cp_stop.cancel();
    if let Err(e) = cp_task.await {
        record_abort(
            &abort_reason,
            &owner_cancel,
            AbortCode::IoError,
            &format!("upload checkpoint coordinator failed: {e}"),
        )
        .await;
    }

    // Step 2: ALWAYS drain and join ALL in-flight blocking writes before freezing or aborting!
    {
        let mut writes = blocking_writes.lock().await;
        while let Some(res) = writes.join_next().await {
            if let Ok(Err((code, msg))) = res {
                record_abort(&abort_reason, &owner_cancel, code, &msg).await;
            }
        }
    }

    let recorded_abort = { abort_reason.lock().await.clone() };
    if let Some((code, msg)) = recorded_abort {
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        return Err((code, msg));
    }
    if owner_cancel.is_cancelled() {
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        return Err((AbortCode::Cancelled, "upload transfer cancelled".into()));
    }

    // Drain any residual evicted rehash ranges before verifying END & freezing (P1-4).
    if let Err(e) = drain_evicted_disk_rehash(&hash_coord, &window, &cfg.std_file).await {
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        return Err((AbortCode::IoError, e));
    }

    // P1-6: Require explicit confirmed `END` frames from EVERY bound lane (or from all
    // surviving lanes when sender explicitly executed clean per-lane failover with
    // `END_FLAG_LANE_FAILOVER` + `total_lanes == surviving_count`)!
    {
        let bound_set = seen_lane_indices.lock().await;
        let ended_set = confirmed_end_lanes.lock().await;
        let failover_k = *failover_end_target.lock().await;
        let end_ok = match failover_k {
            Some(k) if k >= 1 && (k as usize) <= expected_lanes => {
                ended_set.len() == k as usize && ended_set.is_subset(&bound_set)
            }
            _ => bound_set.len() == expected_lanes && *ended_set == *bound_set,
        };
        if !end_ok {
            let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
            return Err((
                AbortCode::ProtocolError,
                format!(
                    "missing confirmed END on upload lanes: bound={}/{} confirmed_end={}/{}",
                    bound_set.len(),
                    expected_lanes,
                    ended_set.len(),
                    expected_lanes
                ),
            ));
        }
    }

    // Step 3: Freeze generation (reject all further mutations).
    {
        let mut w = window.lock().await;
        if let Err(e) = w.transition_state(BulkV3TransferState::Frozen) {
            let _ = w.transition_state(BulkV3TransferState::Aborted);
            return Err((AbortCode::ProtocolError, e));
        }
        if !w.is_complete() || !w.is_fully_hashed() {
            let _ = w.transition_state(BulkV3TransferState::Aborted);
            return Err((
                AbortCode::IoError,
                format!(
                    "upload incomplete at END: contiguous={}/{} hashed={}/{}",
                    w.contiguous_written_end(),
                    cfg.total_size,
                    w.hashed_end(),
                    cfg.total_size
                ),
            ));
        }
    }

    // Step 4: Revalidate authorization and non-containment via parent broker BEFORE commit!
    if let Err((code, msg)) = (cfg.revalidate_auth)().await {
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        broadcast_abort(&lane_writers, cfg.transfer_generation, code, &msg).await;
        return Err((code, msg));
    }

    // Step 5 (P0-2): Independently verify actual frozen pinned staging FD size AND compute
    // complete whole-file SHA-256 directly from disk (`0..total_size`) via `ring::digest::Context`!
    // Never trust accumulated wire buffers alone before replacing the destination!
    let f_verify = Arc::clone(&cfg.std_file);
    let expected_total = cfg.total_size;
    let actual_disk_sha256 = tokio::task::spawn_blocking(move || {
        hash_file_handle_exact_blocking(&f_verify, expected_total)
    })
    .await
    .map_err(|e| (AbortCode::IoError, format!("frozen staging hash join error: {e}")))?
    .map_err(|msg| (AbortCode::HashMismatch, msg));
    let actual_disk_sha256 = match actual_disk_sha256 {
        Ok(d) => d,
        Err((code, msg)) => {
            let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
            broadcast_abort(&lane_writers, cfg.transfer_generation, code, &msg).await;
            return Err((code, msg));
        }
    };
    let (_, window_sha256) = window.lock().await.current_sha256_snapshot();
    if !ct_eq_32(&actual_disk_sha256, &window_sha256) {
        let msg = "frozen staging handle SHA-256 diverged from accumulated wire digest (staging mutated out-of-band)".to_owned();
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        broadcast_abort(&lane_writers, cfg.transfer_generation, AbortCode::HashMismatch, &msg).await;
        return Err((AbortCode::HashMismatch, msg));
    }
    let whole_sha256 = actual_disk_sha256;
    if let Some(expected_sha) = *sender_end_sha.lock().await
        && !ct_eq_32(&whole_sha256, &expected_sha)
    {
        let msg = "whole-file SHA-256 mismatch against sender END digest".to_owned();
        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
        broadcast_abort(&lane_writers, cfg.transfer_generation, AbortCode::HashMismatch, &msg).await;
        return Err((AbortCode::HashMismatch, msg));
    }
    {
        let mut w = window.lock().await;
        let _ = w.transition_state(BulkV3TransferState::Verified);
    }

    // Steps 6–12: Handle-bound attrs, staging `sync_all()`, durable commit intent,
    // FINAL PRE-RENAME REVOCATION FENCE (P0-3), pinned-FD atomic rename +
    // parent-dir `fsync` (NEVER converting `ParentSyncFailed` to `COMMITTED`!), and durable
    // `status = "committed"` persistence!
    let mut committed_atomic = false;
    if let Some(ref dest_path) = cfg.commit_dest_path {
        {
            let mut w = window.lock().await;
            let _ = w.transition_state(BulkV3TransferState::Committing);
        }
        let f_prep = Arc::clone(&cfg.std_file);
        let stage_p = cfg.staging_path.clone();
        let dest_p = dest_path.clone();
        let mode = cfg.commit_mode;
        let mtime = cfg.commit_mtime_secs;
        let tx_id = cfg.transfer_id.clone();
        let tx_gen = cfg.transfer_generation;
        let total_len = cfg.total_size;

        enum PreRenamePrep {
            AlreadyCommitted,
            Ready(Box<(PathBuf, CommitIntentRecord)>),
        }

        let prep_res = tokio::task::spawn_blocking(move || -> Result<PreRenamePrep, (AbortCode, String)> {
            // Reconcile any existing commit-intent record BEFORE mutating destination (P0-1)!
            if let Some(prior) = inspect_existing_commit_intent(&stage_p)
                .map_err(|e| (AbortCode::DeliveryUncertain, format!("commit intent recovery read failed: {e}")))?
            {
                match prior {
                    IntentReconcileOutcome::AlreadyCommitted => {
                        if let Ok(cp_path) = receiver_checkpoint_path(&stage_p, tx_gen) {
                            let _ = std::fs::remove_file(cp_path);
                        }
                        return Ok(PreRenamePrep::AlreadyCommitted);
                    }
                    IntentReconcileOutcome::OutcomeUnknown(detail) => {
                        return Err((AbortCode::DeliveryUncertain, detail));
                    }
                    IntentReconcileOutcome::SafeToCommit => {}
                }
            }

                // Step 6: Apply handle-bound attributes directly on pinned staging FD.
                apply_handle_bound_attrs(&f_prep, mode, mtime).map_err(|e| {
                    (
                        AbortCode::IoError,
                        format!("apply handle attrs failed: {e}"),
                    )
                })?;
                // Step 7: `sync_all()` on pinned staging FD BEFORE creating the pending commit-intent
                // record so a failed staging sync NEVER leaves an intent for unsynced bytes (§4.5 / P1-9).
                f_prep
                    .sync_all()
                    .map_err(|e| (AbortCode::IoError, format!("staging sync_all failed: {e}")))?;
                // Step 8: Persist complete `sync_all()`-flushed `"pending"` commit-intent BEFORE rename.
                let (intent_path, intent_rec) = persist_commit_intent(
                    &f_prep,
                    &stage_p,
                    &tx_id,
                    tx_gen,
                    &dest_p,
                    total_len,
                    &whole_sha256,
                )
                .map_err(|e| {
                    (
                        AbortCode::IoError,
                        format!("commit intent write failed: {e}"),
                    )
                })?;
                Ok(PreRenamePrep::Ready(Box::new((intent_path, intent_rec))))
            })
            .await
            .map_err(|e| {
                (
                    AbortCode::DeliveryUncertain,
                    format!("commit prep join error: {e}"),
                )
            })?;

        match prep_res {
            Err((code, msg)) => {
                let next_state = if code == AbortCode::DeliveryUncertain {
                    BulkV3TransferState::OutcomeUnknown
                } else {
                    BulkV3TransferState::Aborted
                };
                let _ = window.lock().await.transition_state(next_state);
                broadcast_abort(&lane_writers, cfg.transfer_generation, code, &msg).await;
                return Err((code, msg));
            }
            Ok(PreRenamePrep::AlreadyCommitted) => {
                committed_atomic = true;
            }
            Ok(PreRenamePrep::Ready(boxed)) => {
                let (intent_path, intent_rec) = *boxed;
                // P0-3 FINAL REVOCATION FENCE: Re-check live containment, cancellation, and
                // broker authorization/lease IMMEDIATELY before entering blocking commit AND
                // capture the exact monotonic lease deadline to re-check SYNCHRONOUSLY inside
                // the blocking thread immediately before `renameat`!
                let fence_res = if crate::bulk_v3_broker::is_bulk_v3_contained() {
                    Err((
                        AbortCode::AuthorizationRevoked,
                        "bulk v3 commit blocked: device entered receive-only containment before rename"
                            .to_owned(),
                    ))
                } else if owner_cancel.is_cancelled() {
                    Err((
                        AbortCode::Cancelled,
                        "bulk v3 commit blocked: transfer cancelled before rename".to_owned(),
                    ))
                } else {
                    (cfg.revalidate_auth)().await
                };
                let sync_deadline = match fence_res {
                    Ok(deadline) if deadline > Instant::now() => deadline,
                    Ok(_) => {
                        let ip = intent_path.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = std::fs::remove_file(&ip);
                            if let Some(dir) = ip.parent() {
                                let _ = fsync_dir_best_effort(dir);
                            }
                        })
                        .await;
                        let msg = "bulk v3 commit blocked: monotonic active lease exhausted before rename".to_owned();
                        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
                        broadcast_abort(&lane_writers, cfg.transfer_generation, AbortCode::AuthorizationRevoked, &msg).await;
                        return Err((AbortCode::AuthorizationRevoked, msg));
                    }
                    Err((code, msg)) => {
                        // Rename was NEVER attempted; clean up our just-written pending intent.
                        let ip = intent_path.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = std::fs::remove_file(&ip);
                            if let Some(dir) = ip.parent() {
                                let _ = fsync_dir_best_effort(dir);
                            }
                        })
                        .await;
                        let _ = window.lock().await.transition_state(BulkV3TransferState::Aborted);
                        broadcast_abort(&lane_writers, cfg.transfer_generation, code, &msg).await;
                        return Err((code, msg));
                    }
                };

                // Steps 9–10: Clone FD and perform pinned-FD atomic rename + destination parent
                // fsync, checking containment, cancellation, AND monotonic lease deadline
                // SYNCHRONOUSLY inside the blocking thread immediately before `renameat` (P0-3)!
                let f_commit = Arc::clone(&cfg.std_file);
                let stage_p2 = cfg.staging_path.clone();
                let dest_p2 = dest_path.clone();
                let commit_fn = Arc::clone(&cfg.commit_fn);
                let sync_cancel = owner_cancel.clone();
                let commit_res = tokio::task::spawn_blocking(move || -> Result<(), (AbortCode, String)> {
                    let sync_fence = move || -> Result<(), StatusCode> {
                        if crate::bulk_v3_broker::is_bulk_v3_contained()
                            || sync_cancel.is_cancelled()
                            || Instant::now() >= sync_deadline
                        {
                            return Err(StatusCode::PermissionDenied);
                        }
                        Ok(())
                    };
                    sync_fence().map_err(|_| {
                        let _ = std::fs::remove_file(&intent_path);
                        if let Some(dir) = intent_path.parent() {
                            let _ = fsync_dir_best_effort(dir);
                        }
                        (
                            AbortCode::AuthorizationRevoked,
                            "bulk v3 commit blocked by synchronous pre-rename revocation/lease fence"
                                .to_owned(),
                        )
                    })?;
                    let cloned_fd = f_commit
                        .try_clone()
                        .map_err(|e| (AbortCode::IoError, format!("clone staging fd failed: {e}")))?;
                    match (commit_fn)(cloned_fd, &stage_p2, &dest_p2, &sync_fence) {
                        Ok(()) => {
                            // P0-1: Persist durable `status = "committed"` outcome record AFTER
                            // rename + parent-dir fsync both succeed! Retain it until client
                            // cleans up staging dir after receiving `DURABLE(COMMITTED)`!
                            if let Ok(cp_path) = receiver_checkpoint_path(&stage_p2, tx_gen) {
                                let _ = std::fs::remove_file(cp_path);
                            }
                            mark_commit_intent_committed(&intent_path, &intent_rec).map_err(|e| {
                                (
                                    AbortCode::DeliveryUncertain,
                                    format!("failed persisting committed intent outcome: {e}"),
                                )
                            })?;
                            // Record durable Receiver B CommittedReceipt in TransferLedger for
                            // idempotent post-commit reconnect verification.
                            if let Ok(tid) =
                                meshharbor_node_core::transfer_v2::TransferId::from_hex(&intent_rec.transfer_id)
                                && let Ok(ledger) = crate::sftp_builtin::open_receiver_transfer_ledger()
                            {
                                let now_ms = std::time::SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_millis() as u64;
                                let _ = crate::sftp_builtin::record_receiver_committed(
                                    &ledger,
                                    tid,
                                    &dest_p2,
                                    whole_sha256,
                                    total_len,
                                    now_ms,
                                );
                            }
                            Ok(())
                        }
                        Err(CommitError::RevokedBeforeRename) => {
                            // Synchronous pre-rename fence tripped BEFORE rename ran!
                            let _ = std::fs::remove_file(&intent_path);
                            if let Some(dir) = intent_path.parent() {
                                let _ = fsync_dir_best_effort(dir);
                            }
                            Err((
                                AbortCode::AuthorizationRevoked,
                                "bulk v3 commit blocked synchronously immediately before rename"
                                    .to_owned(),
                            ))
                        }
                        Err(CommitError::ParentSyncFailed(code)) => {
                            // P0-1: NEVER convert post-rename parent-dir fsync failure into
                            // `AlreadyCommitted`/`COMMITTED`! Keep intent `"pending"` and fail!
                            Err((
                                AbortCode::DeliveryUncertain,
                                format!(
                                    "post-rename destination parent fsync failed ({code:?}); commit durability uncertain, intent preserved at {}",
                                    intent_path.display()
                                ),
                            ))
                        }
                        Err(CommitError::RenameFailed(code)) => {
                            // P0-1: NEVER delete commit-intent on rename failure! Reconcile live
                            // destination identity AND full whole-file SHA-256, and require
                            // explicit destination parent fsync before marking committed!
                            match reconcile_commit_intent(&intent_rec) {
                                Ok(IntentReconcileOutcome::AlreadyCommitted) => {
                                    if let Some(dest_dir) = dest_p2.parent() {
                                        fsync_dir_best_effort(dest_dir).map_err(|e| {
                                            (
                                                AbortCode::DeliveryUncertain,
                                                format!(
                                                    "destination matched after uncertain rename ({code:?}) but parent fsync failed: {e}"
                                                ),
                                            )
                                        })?;
                                    }
                                    if let Ok(cp_path) = receiver_checkpoint_path(&stage_p2, tx_gen) {
                                        let _ = std::fs::remove_file(cp_path);
                                    }
                                    mark_commit_intent_committed(&intent_path, &intent_rec).map_err(
                                        |e| {
                                            (
                                                AbortCode::DeliveryUncertain,
                                                format!(
                                                    "failed persisting reconciled committed intent: {e}"
                                                ),
                                            )
                                        },
                                    )?;
                                    Ok(())
                                }
                                Ok(IntentReconcileOutcome::OutcomeUnknown(detail)) => {
                                    Err((AbortCode::DeliveryUncertain, detail))
                                }
                                Ok(IntentReconcileOutcome::SafeToCommit) => Err((
                                    AbortCode::DeliveryUncertain,
                                    format!(
                                        "atomic commit rename failed ({code:?}); commit-intent preserved at {}",
                                        intent_path.display()
                                    ),
                                )),
                                Err(re_err) => Err((
                                    AbortCode::DeliveryUncertain,
                                    format!(
                                        "atomic commit failed ({code:?}) and recovery inspection failed: {re_err}"
                                    ),
                                )),
                            }
                        }
                    }
                })
                .await
                .map_err(|e| (AbortCode::DeliveryUncertain, format!("commit join error: {e}")))?;

                if let Err((code, msg)) = commit_res {
                    let next_state = if code == AbortCode::DeliveryUncertain {
                        BulkV3TransferState::OutcomeUnknown
                    } else {
                        BulkV3TransferState::Aborted
                    };
                    let _ = window.lock().await.transition_state(next_state);
                    broadcast_abort(&lane_writers, cfg.transfer_generation, code, &msg).await;
                    return Err((code, msg));
                }
                committed_atomic = true;
            }
        }
    } else {
        // Staged-only mode: sync_data so staged file is durable before caller verifies/commits.
        let f_sync = Arc::clone(&cfg.std_file);
        tokio::task::spawn_blocking(move || f_sync.sync_data())
            .await
            .map_err(|e| (AbortCode::IoError, format!("sync_data join error: {e}")))?
            .map_err(|e| (AbortCode::IoError, format!("sync_data failed: {e}")))?;
    }

    // Step 11–12: Mark COMMITTED and broadcast final DURABLE confirmation on ALL bound lanes
    // so every sender feedback reader receives `DURABLE(VERIFIED)` before EOF (P1-8)!
    let final_durable = {
        let mut w = window.lock().await;
        let dp = w
            .mark_durable(cfg.total_size)
            .map_err(|e| (AbortCode::IoError, e))?;
        let _ = w.transition_state(BulkV3TransferState::Committed);
        dp
    };
    let flags = if committed_atomic {
        DURABLE_FLAG_VERIFIED | DURABLE_FLAG_COMMITTED
    } else {
        DURABLE_FLAG_VERIFIED
    };
    let dp_bytes = final_durable.encode();
    let dh = FrameHeader::new(
        FrameType::Durable,
        flags,
        dp_bytes.len() as u32,
        cfg.transfer_generation,
        final_durable.verified_offset,
    );
    let writers_snapshot: Vec<_> = lane_writers.lock().await.clone();
    for wr in writers_snapshot {
        let mut w = wr.lock().await;
        // P1-5: Bound final DURABLE broadcast so a stalled peer socket never blocks owner exit!
        let _ = tokio::time::timeout(BULK_V3_ABORT_WRITE_DEADLINE, async {
            write_frame(&mut *w, &dh, &dp_bytes).await?;
            w.flush()
                .await
                .map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
        })
        .await;
    }

    owner_drop_guard.disarm();
    Ok(UploadOwnerOutcome {
        state: BulkV3TransferState::Committed,
        whole_sha256,
        committed: committed_atomic,
        durable_offset: cfg.total_size,
    })
}

async fn record_abort(
    slot: &Mutex<Option<(AbortCode, String)>>,
    cancel: &CancellationToken,
    code: AbortCode,
    reason: &str,
) {
    let mut g = slot.lock().await;
    if g.is_none() {
        *g = Some((code, reason.to_owned()));
    }
    cancel.cancel();
}

async fn broadcast_abort<W: AsyncWrite + Unpin>(
    writers: &Mutex<Vec<Arc<Mutex<W>>>>,
    generation: u64,
    code: AbortCode,
    reason: &str,
) {
    let list: Vec<_> = writers.lock().await.clone();
    for wr in list {
        let mut w = wr.lock().await;
        send_abort_frame(&mut *w, generation, code, reason).await;
    }
}

// ============================================================================
// Download Transfer Owner (Caller-Initiated Lanes -> Server Streams DATA)
// ============================================================================

pub(crate) struct DownloadOwnerConfig {
    pub(crate) transfer_generation: u64,
    pub(crate) start_offset: u64,
    pub(crate) total_size: u64,
    pub(crate) block_size: u32,
    pub(crate) window_bytes: u64,
    pub(crate) bind_token: [u8; 32],
    pub(crate) std_file: Arc<std::fs::File>,
    /// Optional durable progress sidecar path where every verified client `DURABLE`
    /// acknowledgment is atomically persisted (P1-1).
    pub(crate) durable_progress_path: Option<PathBuf>,
    pub(crate) cancel: CancellationToken,
    pub(crate) revalidate_auth: AuthRevalidateFn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DownloadOwnerOutcome {
    pub(crate) whole_sha256: [u8; 32],
    pub(crate) bytes_sent: u64,
}

struct ScheduledBlock {
    offset: u64,
    data: Vec<u8>,
    is_final: bool,
}

struct ReadAheadDownloadBlock {
    offset: u64,
    end_off: u64,
    data: Vec<u8>,
    snap_digest: [u8; 32],
    is_final: bool,
}

/// Execute the Download Transfer Owner over caller-initiated lanes:
/// dedicated blocking source reader + ordered `ring::digest::Context` whole-file SHA-256 ->
/// bounded reusable buffers -> dynamic ready-lane scheduler -> vectored `DATA` frames -> `END`.
pub(crate) async fn run_download_owner_on_streams<S>(
    cfg: DownloadOwnerConfig,
    lanes: Vec<BoundLaneTransport<S>>,
) -> Result<DownloadOwnerOutcome, (AbortCode, String)>
where
    S: SplittableLaneStream,
{
    run_download_owner_with_reader(cfg, lanes, pread_exact_blocking).await
}

async fn send_download_bind_ack(
    wr: &mut (impl AsyncWrite + Unpin),
    generation: u64,
    payload: &[u8],
) -> Result<(), (AbortCode, String)> {
    let header = FrameHeader::new(
        FrameType::Bind,
        BIND_FLAG_ACK,
        payload.len() as u32,
        generation,
        0,
    );
    write_frame(wr, &header, payload)
        .await
        .map_err(|e| (AbortCode::IoError, e.to_string()))?;
    wr.flush()
        .await
        .map_err(|e| (AbortCode::IoError, e.to_string()))
}

async fn run_download_owner_with_reader<S: SplittableLaneStream>(
    cfg: DownloadOwnerConfig,
    lanes: Vec<BoundLaneTransport<S>>,
    read_source: impl Fn(&std::fs::File, u64, &mut [u8]) -> std::io::Result<()> + Send + 'static,
) -> Result<DownloadOwnerOutcome, (AbortCode, String)> {
    if lanes.is_empty() {
        return Err((AbortCode::ProtocolError, "no download lanes supplied".into()));
    }
    let lane_count = lanes.len();
    let owner_cancel = cfg.cancel.child_token();
    let owner_drop_guard = owner_cancel.clone().drop_guard();
    let abort_reason: Arc<Mutex<Option<(AbortCode, String)>>> = Arc::new(Mutex::new(None));

    // Authenticate all caller-initiated lanes via `BIND(DOWNLOAD)` in PARALLEL!
    let mut bind_tasks = JoinSet::new();
    let seen_indices = Arc::new(Mutex::new(HashSet::<u8>::new()));
    let tx_gen = cfg.transfer_generation;
    let blk_sz = cfg.block_size;
    let bind_tok = cfg.bind_token;
    let resumed = cfg.start_offset > 0;
    let bind_deadline = tokio::time::Instant::now() + BULK_V3_ESTABLISH_DEADLINE;
    for lane in lanes {
        let cancel = owner_cancel.clone();
        let seen = Arc::clone(&seen_indices);
        bind_tasks.spawn(async move {
            let (mut rd, mut wr) = lane.stream.into_split_halves();
            let mut buf = Vec::with_capacity(256);
            let hdr = match tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err((AbortCode::Cancelled, "download cancelled".into())),
                res = tokio::time::timeout_at(
                    bind_deadline,
                    read_frame_into(&mut rd, blk_sz, &mut buf),
                ) => res,
            } {
                Ok(Ok(h)) => h,
                _ => return Err((AbortCode::ProtocolError, "download BIND timeout/error".into())),
            };
            if hdr.frame_type != FrameType::Bind || hdr.transfer_generation != tx_gen {
                send_abort_frame(&mut wr, tx_gen, AbortCode::ProtocolError, "bad BIND").await;
                return Err((AbortCode::ProtocolError, "invalid download BIND header".into()));
            }
            let bind = BindPayload::decode(&buf)
                .map_err(|e| (AbortCode::ProtocolError, e.to_string()))?;
            let dup = !seen.lock().await.insert(bind.lane_index);
            if bind.op != BULK_V3_OP_DOWNLOAD
                || bind.block_size != blk_sz
                || bind.lane_index != lane.expected_lane_index
                || bind.lane_count != lane.expected_lane_count
                || !ct_eq_32(&bind.bind_token, &bind_tok)
                || !ct_eq_32(&bind.channel_binding, &lane.expected_channel_binding)
                || dup
            {
                send_abort_frame(&mut wr, tx_gen, AbortCode::AuthorizationRevoked, "download BIND auth mismatch").await;
                return Err((AbortCode::AuthorizationRevoked, "download BIND auth mismatch".into()));
            }
            let ack_payload = bind.encode();
            if !resumed {
                send_download_bind_ack(&mut wr, tx_gen, &ack_payload).await?;
            }
            Ok((bind.lane_index, rd, wr, ack_payload))
        });
    }
    let mut bound_streams = Vec::with_capacity(lane_count);
    while let Some(res) = bind_tasks.join_next().await {
        match res {
            Ok(Ok(lane)) => bound_streams.push(lane),
            Ok(Err(e)) => {
                owner_cancel.cancel();
                bind_tasks.abort_all();
                return Err(e);
            }
            Err(e) => {
                owner_cancel.cancel();
                bind_tasks.abort_all();
                return Err((AbortCode::IoError, format!("download BIND join failed: {e}")));
            }
        }
    }

    // Shared aligned sender window tracker (P1-3 + P1-8 per-lane 32 MiB cap) + snapshot tracker.
    let window_tracker = Arc::new(Mutex::new(SenderWindowTracker::new(
        cfg.start_offset,
        cfg.window_bytes,
    )));
    let per_lane_check_bytes = {
        let lim = window_tracker.lock().await.per_lane_limit();
        u64::from(cfg.block_size).min(lim).max(1)
    };
    let credit_notify = Arc::new(Notify::new());
    let snapshots = Arc::new(Mutex::new(HashSnapshotTracker::new(cfg.start_offset)));
    let snapshot_notify = Arc::new(Notify::new());
    let final_durable_ok = Arc::new(AtomicBool::new(false));
    let dl_progress_path = cfg.durable_progress_path.clone().map(Arc::new);
    let dl_progress_lock = Arc::new(Mutex::new(0u64));

    // Bounded reusable buffer pool (`(P*4).clamp(4, 24)` normal, `(P*2).max(2)` constrained)
    // + dynamic ready-lane pull channel.
    let constrained = cfg.block_size <= BULK_V3_CONSTRAINED_BLOCK_SIZE;
    let pool_cap = bulk_v3_buffer_pool_capacity(lane_count, constrained);
    let (free_tx, mut free_rx) = mpsc::channel::<Vec<u8>>(pool_cap);
    for _ in 0..pool_cap {
        let _ = free_tx.try_send(vec![0u8; cfg.block_size as usize]);
    }
    let (work_tx, work_rx) = mpsc::channel::<ScheduledBlock>(pool_cap);
    let shared_work_rx = Arc::new(Mutex::new(work_rx));

    // Dedicated OS source reader thread (NOT Tokio's bounded 4-thread blocking pool! — P0-1):
    // performs `pread` + ordered `ring` SHA-256 + snapshot hashing without ever starving
    // Tokio `spawn_blocking` checkpoint/journal persistence across concurrent transfers!
    let read_ahead_cap = (pool_cap / 2).clamp(2, 8);
    let (read_tx, mut read_rx) =
        mpsc::channel::<Result<ReadAheadDownloadBlock, (AbortCode, String)>>(read_ahead_cap);
    let (prefix_ready, prefix_rx) = tokio::sync::oneshot::channel();
    let (reader_done_tx, mut reader_done_rx) =
        tokio::sync::oneshot::channel::<Result<[u8; 32], (AbortCode, String)>>();
    let start_offset = cfg.start_offset;
    let total_size = cfg.total_size;
    let block_size = cfg.block_size;
    let blk_reader_file = Arc::clone(&cfg.std_file);
    let blk_reader_cancel = owner_cancel.clone();
    std::thread::Builder::new()
        .name("mh-v3-dl-rd".to_owned())
        .spawn(move || {
            let outcome = (|| -> Result<[u8; 32], (AbortCode, String)> {
                let mut hasher = ring::digest::Context::new(&ring::digest::SHA256);
                if start_offset > 0 {
                    let mut rem = start_offset;
                    let mut off = 0u64;
                    let mut scratch = vec![0u8; 256 * 1024];
                    while rem > 0 {
                        if blk_reader_cancel.is_cancelled() {
                            return Err((
                                AbortCode::Cancelled,
                                "download prefix hash cancelled".into(),
                            ));
                        }
                        let take = rem.min(scratch.len() as u64) as usize;
                        read_source(&blk_reader_file, off, &mut scratch[..take]).map_err(|e| {
                            (
                                AbortCode::IoError,
                                format!("download prefix hash failed: {e}"),
                            )
                        })?;
                        hasher.update(&scratch[..take]);
                        off += take as u64;
                        rem -= take as u64;
                    }
                }
                let _ = prefix_ready.send(());
                let mut offset = start_offset;
                while offset < total_size {
                    if blk_reader_cancel.is_cancelled() {
                        return Err((AbortCode::Cancelled, "download reader cancelled".into()));
                    }
                    let Some(mut buf) = free_rx.blocking_recv() else {
                        return Err((AbortCode::Cancelled, "buffer pool closed".into()));
                    };
                    if blk_reader_cancel.is_cancelled() {
                        return Err((AbortCode::Cancelled, "download reader cancelled".into()));
                    }
                    let want = (total_size - offset).min(u64::from(block_size)) as usize;
                    if buf.len() >= want {
                        buf.truncate(want);
                    } else {
                        buf.resize(want, 0);
                    }
                    if let Err(e) = read_source(&blk_reader_file, offset, &mut buf) {
                        let err = (AbortCode::IoError, format!("download pread failed: {e}"));
                        let _ = read_tx.blocking_send(Err(err.clone()));
                        return Err(err);
                    }
                    hasher.update(&buf);
                    let end_off = offset + want as u64;
                    let snap_d = hasher.clone().finish();
                    let mut snap_digest = [0u8; 32];
                    snap_digest.copy_from_slice(snap_d.as_ref());
                    let is_final = end_off == total_size;
                    if read_tx
                        .blocking_send(Ok(ReadAheadDownloadBlock {
                            offset,
                            end_off,
                            data: buf,
                            snap_digest,
                            is_final,
                        }))
                        .is_err()
                    {
                        return Err((AbortCode::Cancelled, "download dispatcher closed".into()));
                    }
                    offset = end_off;
                }
                let final_d = hasher.finish();
                let mut out = [0u8; 32];
                out.copy_from_slice(final_d.as_ref());
                Ok(out)
            })();
            let _ = reader_done_tx.send(outcome);
        })
        .map_err(|e| {
            owner_cancel.cancel();
            (
                AbortCode::IoError,
                format!("failed to spawn download reader thread: {e}"),
            )
        })?;

    if resumed {
        // A BIND ACK starts the peer's 5s first-payload timer. Charge the
        // authenticated prefix scan to the original 8s BIND deadline instead.
        tokio::select! {
            biased;
            _ = owner_cancel.cancelled() => return Err((AbortCode::Cancelled, "download cancelled".into())),
            _ = tokio::time::sleep_until(bind_deadline) => return Err((AbortCode::IoError, "download resume BIND deadline exceeded".into())),
            result = async {
                if prefix_rx.await.is_err() {
                    return match (&mut reader_done_rx).await {
                        Ok(Err(error)) => Err(error),
                        _ => Err((AbortCode::IoError, "download prefix hash task stopped".into())),
                    };
                }
                for (_, _, wr, payload) in &mut bound_streams {
                    send_download_bind_ack(wr, tx_gen, payload).await?;
                }
                Ok(())
            } => result?,
        }
    }

    // Async window-enforcing dispatcher feeding dynamic ready-lane senders.
    let reader_cancel = owner_cancel.clone();
    let reader_abort = Arc::clone(&abort_reason);
    let reader_snaps = Arc::clone(&snapshots);
    let reader_snap_notify = Arc::clone(&snapshot_notify);
    let reader_win = Arc::clone(&window_tracker);
    let reader_credit_notify = Arc::clone(&credit_notify);
    let reader_auth = Arc::clone(&cfg.revalidate_auth);

    let reader_task: tokio::task::JoinHandle<Result<(), (AbortCode, String)>> = tokio::spawn(
        async move {
            let mut last_auth_check = Instant::now();
            while let Some(item) = tokio::select! {
                biased;
                _ = reader_cancel.cancelled() => None,
                it = read_rx.recv() => it,
            } {
                let blk = item?;
                if last_auth_check.elapsed() >= Duration::from_secs(10) {
                    (reader_auth)().await?;
                    last_auth_check = Instant::now();
                }
                let want = blk.data.len() as u64;
                // P1-3: Enforce BOTH outstanding in-flight credit `<= W` AND receiver reorder frontier
                // (`offset + want <= contiguous_acked_end + W`) + 512-snapshot cap!
                loop {
                    if reader_cancel.is_cancelled() {
                        return Err((AbortCode::Cancelled, "download reader cancelled".into()));
                    }
                    let credit_wait = reader_credit_notify.notified();
                    let snap_wait = reader_snap_notify.notified();
                    let can_send = reader_win.lock().await.can_dispatch(blk.offset, want);
                    let snaps_full = reader_snaps.lock().await.is_full();
                    if can_send && !snaps_full {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = reader_cancel.cancelled() => return Err((AbortCode::Cancelled, "download cancelled".into())),
                        _ = credit_wait => {}
                        _ = snap_wait => {}
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
                reader_snaps
                    .lock()
                    .await
                    .record_boundary(blk.end_off, blk.snap_digest)
                    .map_err(|e| (AbortCode::ProtocolError, e))?;
                reader_win.lock().await.on_dispatch(want);
                let enq_res = tokio::select! {
                    biased;
                    _ = reader_cancel.cancelled() => return Err((AbortCode::Cancelled, "download cancelled".into())),
                    res = work_tx.send(ScheduledBlock {
                        offset: blk.offset,
                        data: blk.data,
                        is_final: blk.is_final,
                    }) => res,
                };
                if enq_res.is_err() {
                    record_abort(
                        &reader_abort,
                        &reader_cancel,
                        AbortCode::IoError,
                        "all download lanes closed",
                    )
                    .await;
                    return Err((AbortCode::IoError, "all download lanes closed".into()));
                }
            }
            drop(work_tx);
            if reader_cancel.is_cancelled() {
                return Err((AbortCode::Cancelled, "download cancelled".into()));
            }
            Ok(())
        },
    );

    // Spawn dynamic ready-lane sender + feedback reader pairs.
    let mut lane_send_tasks = JoinSet::new();
    let mut lane_fb_tasks = JoinSet::new();
    let end_writers: Arc<Mutex<Vec<S::WriteHalf>>> =
        Arc::new(Mutex::new(Vec::with_capacity(lane_count)));

    for (lane_idx, mut rd, mut wr, _) in bound_streams {
        // Feedback reader (receives `WRITTEN`, `DURABLE`, `ABORT` from origin client).
        let fb_win = Arc::clone(&window_tracker);
        let fb_credit = Arc::clone(&credit_notify);
        let fb_snaps = Arc::clone(&snapshots);
        let fb_snap_notify = Arc::clone(&snapshot_notify);
        let fb_abort = Arc::clone(&abort_reason);
        let fb_cancel = owner_cancel.clone();
        let fb_final_ok = Arc::clone(&final_durable_ok);
        let fb_gen = cfg.transfer_generation;
        let fb_prog_path = dl_progress_path.clone();
        let fb_prog_lock = Arc::clone(&dl_progress_lock);

        lane_fb_tasks.spawn(async move {
            let mut fbuf = Vec::with_capacity(256);
            loop {
                let hdr = match tokio::select! {
                    biased;
                    _ = fb_cancel.cancelled() => return,
                    res = tokio::time::timeout(
                        BULK_V3_IDLE_DEADLINE,
                        read_frame_into(&mut rd, block_size, &mut fbuf),
                    ) => res,
                } {
                    Ok(Ok(h)) => h,
                    Ok(Err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Eof)) => {
                        // P1-8: Premature EOF before final `DURABLE` MUST cancel and wake producer!
                        if !fb_final_ok.load(Ordering::Acquire) && !fb_cancel.is_cancelled() {
                            record_abort(
                                &fb_abort,
                                &fb_cancel,
                                AbortCode::IoError,
                                "download feedback lane closed prematurely (EOF)",
                            )
                            .await;
                            fb_credit.notify_waiters();
                            fb_snap_notify.notify_waiters();
                        }
                        return;
                    }
                    Ok(Err(e)) => {
                        if !fb_final_ok.load(Ordering::Acquire) && !fb_cancel.is_cancelled() {
                            record_abort(
                                &fb_abort,
                                &fb_cancel,
                                AbortCode::ProtocolError,
                                &format!("download feedback read failed: {e}"),
                            )
                            .await;
                            fb_credit.notify_waiters();
                            fb_snap_notify.notify_waiters();
                        }
                        return;
                    }
                    Err(_) => {
                        if !fb_final_ok.load(Ordering::Acquire) && !fb_cancel.is_cancelled() {
                            record_abort(
                                &fb_abort,
                                &fb_cancel,
                                AbortCode::IoError,
                                "download feedback idle timeout",
                            )
                            .await;
                            fb_credit.notify_waiters();
                            fb_snap_notify.notify_waiters();
                        }
                        return;
                    }
                };
                if hdr.transfer_generation != fb_gen {
                    record_abort(&fb_abort, &fb_cancel, AbortCode::StaleGeneration, "feedback generation mismatch").await;
                    fb_credit.notify_waiters();
                    fb_snap_notify.notify_waiters();
                    return;
                }
                match hdr.frame_type {
                    FrameType::Written => {
                        if let Ok(wp) = WrittenPayload::decode(&fbuf) {
                            fb_win.lock().await.on_written(hdr.file_offset, wp.block_len);
                            fb_credit.notify_waiters();
                        }
                    }
                    FrameType::Durable => match DurablePayload::decode(&fbuf) {
                        Ok(dp) => {
                            // P1-1: Validate digest & legal boundary FIRST without mutating
                            // `HashSnapshotTracker`; advance & prune ONLY AFTER durable
                            // progress persistence returns `Ok(())`!
                            let is_newer = match fb_snaps.lock().await.check_durable(&dp) {
                                Ok(newer) => newer,
                                Err(e) => {
                                    record_abort(&fb_abort, &fb_cancel, AbortCode::HashMismatch, &e).await;
                                    fb_credit.notify_waiters();
                                    fb_snap_notify.notify_waiters();
                                    return;
                                }
                            };
                            if is_newer && let Some(ref prog_path) = fb_prog_path {
                                let mut last_persisted = fb_prog_lock.lock().await;
                                if dp.verified_offset > *last_persisted {
                                    let p_clone = (**prog_path).clone();
                                    let body = serde_json::json!({
                                        "transfer_generation": fb_gen,
                                        "verified_offset": dp.verified_offset,
                                        "sha256": hex::encode(dp.sha256),
                                    });
                                    let persist_res = tokio::task::spawn_blocking(move || {
                                        let bytes = serde_json::to_vec(&body)
                                            .map_err(std::io::Error::other)?;
                                        write_atomic_durable_json(&p_clone, &bytes)
                                    })
                                    .await;
                                    match persist_res {
                                        Ok(Ok(())) => {
                                            *last_persisted = dp.verified_offset;
                                        }
                                        Ok(Err(e)) => {
                                            record_abort(
                                                &fb_abort,
                                                &fb_cancel,
                                                AbortCode::IoError,
                                                &format!(
                                                    "download durable progress persistence failed: {e}"
                                                ),
                                            )
                                            .await;
                                            fb_credit.notify_waiters();
                                            fb_snap_notify.notify_waiters();
                                            return;
                                        }
                                        Err(e) => {
                                            record_abort(
                                                &fb_abort,
                                                &fb_cancel,
                                                AbortCode::IoError,
                                                &format!(
                                                    "download durable progress join failed: {e}"
                                                ),
                                            )
                                            .await;
                                            fb_credit.notify_waiters();
                                            fb_snap_notify.notify_waiters();
                                            return;
                                        }
                                    }
                                }
                            }
                            if is_newer {
                                fb_snaps.lock().await.commit_durable(dp.verified_offset);
                            }
                            fb_snap_notify.notify_waiters();
                            if dp.verified_offset == total_size {
                                fb_final_ok.store(true, Ordering::Release);
                                return;
                            }
                        }
                        Err(e) => {
                            record_abort(&fb_abort, &fb_cancel, AbortCode::ProtocolError, &e.to_string()).await;
                            fb_credit.notify_waiters();
                            fb_snap_notify.notify_waiters();
                            return;
                        }
                    },
                    FrameType::Abort => {
                        let ap = AbortPayload::decode(&fbuf).unwrap_or(AbortPayload {
                            code: AbortCode::Cancelled,
                            reason: "client aborted download".into(),
                        });
                        record_abort(&fb_abort, &fb_cancel, ap.code, &ap.reason).await;
                        fb_credit.notify_waiters();
                        fb_snap_notify.notify_waiters();
                        return;
                    }
                    _ => {}
                }
            }
        });

        // Ready-lane sender dynamically pulling next 512 KiB block whenever THIS lane is under
        // its independent 32 MiB per-lane outstanding cap (§4.3 / P1-8) AND socket is ready!
        let rx_shared = Arc::clone(&shared_work_rx);
        let pool_return = free_tx.clone();
        let send_cancel = owner_cancel.clone();
        let send_abort = Arc::clone(&abort_reason);
        let send_win = Arc::clone(&window_tracker);
        let send_credit = Arc::clone(&credit_notify);
        let writers_collect = Arc::clone(&end_writers);
        let send_gen = cfg.transfer_generation;

        lane_send_tasks.spawn(async move {
            loop {
                // P1-8: Enforce independent per-lane 32 MiB outstanding limit BEFORE pulling!
                let mut lane_cancelled = false;
                loop {
                    if send_cancel.is_cancelled() {
                        lane_cancelled = true;
                        break;
                    }
                    let wait_credit = send_credit.notified();
                    if send_win.lock().await.can_lane_take(lane_idx, per_lane_check_bytes) {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = send_cancel.cancelled() => {
                            lane_cancelled = true;
                            break;
                        }
                        _ = wait_credit => {}
                        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
                    }
                }
                if lane_cancelled {
                    break;
                }
                let maybe_blk = {
                    let mut rx = rx_shared.lock().await;
                    tokio::select! {
                        biased;
                        _ = send_cancel.cancelled() => None,
                        item = rx.recv() => item,
                    }
                };
                let Some(blk) = maybe_blk else {
                    break;
                };
                let flags = if blk.is_final {
                    DATA_FLAG_FINAL_BLOCK
                } else {
                    0
                };
                let hdr = FrameHeader::new(
                    FrameType::Data,
                    flags,
                    blk.data.len() as u32,
                    send_gen,
                    blk.offset,
                );
                let blk_len = blk.data.len() as u64;
                // Attribute block to `lane_idx` BEFORE writing so incoming `WRITTEN` always
                // finds and releases this lane's credit (P1-8).
                send_win
                    .lock()
                    .await
                    .on_lane_send(lane_idx, blk.offset, blk_len);
                let send_res = tokio::select! {
                    biased;
                    _ = send_cancel.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled")),
                    res = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, write_frame(&mut wr, &hdr, &blk.data)) => match res {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => Err(std::io::Error::other(e.to_string())),
                        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "download lane write timed out")),
                    },
                };
                let _ = pool_return.try_send(blk.data);
                if let Err(e) = send_res {
                    if !send_cancel.is_cancelled() {
                        record_abort(&send_abort, &send_cancel, AbortCode::IoError, &format!("lane write failed: {e}")).await;
                    }
                    return;
                }
            }
            writers_collect.lock().await.push(wr);
        });
    }

    // Drop main `free_tx` clone so `blocking_reader`'s `free_rx.blocking_recv()` wakes
    // immediately once `lane_send_tasks` exit!
    drop(free_tx);

    let dispatch_res = reader_task.await;
    if !matches!(dispatch_res, Ok(Ok(()))) {
        owner_cancel.cancel();
    }
    while lane_send_tasks.join_next().await.is_some() {}
    let blocking_res = reader_done_rx.await;

    // P0-2 + P1-7: NEVER hold `abort_reason` mutex across `lane_fb_tasks.join_next().await`,
    // and ALWAYS prefer the originating recorded `abort_reason` (e.g. durable-progress I/O
    // failure) over a cascade `AbortCode::Cancelled` returned by the cancelled dispatcher/reader!
    let has_recorded_abort = { abort_reason.lock().await.is_some() };
    if !matches!(dispatch_res, Ok(Ok(())))
        || !matches!(blocking_res, Ok(Ok(_)))
        || has_recorded_abort
    {
        owner_cancel.cancel();
        while lane_fb_tasks.join_next().await.is_some() {}
        let recorded_abort = { abort_reason.lock().await.clone() };
        if let Some((code, msg)) = recorded_abort {
            return Err((code, msg));
        }
        if let Err(e) = dispatch_res {
            return Err((AbortCode::IoError, format!("dispatcher task panicked: {e}")));
        }
        if let Ok(Err((code, msg))) = dispatch_res {
            return Err((code, msg));
        }
        match blocking_res {
            Ok(Ok(_)) => {
                return Err((AbortCode::Cancelled, "download transfer cancelled".into()));
            }
            Ok(Err((code, msg))) => return Err((code, msg)),
            Err(_) => {
                return Err((
                    AbortCode::IoError,
                    "reader thread exited unexpectedly".into(),
                ));
            }
        }
    }
    let whole_sha256 = blocking_res
        .expect("checked Ok above")
        .expect("checked Ok above");

    // Send `END(END_FLAG_HAS_WHOLE_SHA256)` on EVERY lane so origin verifies EOF + SHA-256.
    let end_payload = EndPayload {
        total_lanes: lane_count as u32,
        whole_sha256,
    }
    .encode();
    let end_hdr = FrameHeader::new(
        FrameType::End,
        END_FLAG_HAS_WHOLE_SHA256,
        end_payload.len() as u32,
        cfg.transfer_generation,
        total_size,
    );
    let mut writers = end_writers.lock().await;
    for wr in writers.iter_mut() {
        let _ = tokio::select! {
            biased;
            _ = owner_cancel.cancelled() => Ok(Ok(())),
            res = tokio::time::timeout(BULK_V3_IDLE_DEADLINE, async {
                write_frame(wr, &end_hdr, &end_payload).await?;
                wr.flush().await.map_err(meshharbor_cli::cpcmd::cp::bulk_v3_wire::BulkV3FrameError::Io)
            }) => res,
        };
    }
    drop(writers);

    // P1-8: Await client final DURABLE and REQUIRE `final_durable_ok == true`!
    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        while lane_fb_tasks.join_next().await.is_some() {}
    })
    .await;
    lane_fb_tasks.abort_all();

    let final_abort = { abort_reason.lock().await.clone() };
    if let Some((code, msg)) = final_abort {
        return Err((code, msg));
    }
    if !final_durable_ok.load(Ordering::Acquire) {
        return Err((
            AbortCode::IoError,
            "download client closed before confirming final DURABLE".into(),
        ));
    }
    if let Some(ref prog_path) = dl_progress_path {
        let p = (**prog_path).clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(&p);
        })
        .await;
    }

    owner_drop_guard.disarm();
    Ok(DownloadOwnerOutcome {
        whole_sha256,
        bytes_sent: total_size.saturating_sub(start_offset),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_cli::cpcmd::cp::bulk_v3_wire::{
        BULK_V3_CONSTRAINED_BLOCK_SIZE, DATA_FLAG_FINAL_BLOCK, FrameHeader, FrameType,
    };

    fn sha256(data: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    #[tokio::test]
    async fn upload_owner_handles_out_of_order_slow_lane_eviction_and_12_step_atomic_commit() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_file_path = stage_dir.join("file.part");
        let dest_path = dir.path().join("committed.bin");

        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_file_path)
                .unwrap(),
        );
        verify_private_staging_exclusivity(&std_file, &stage_file_path).unwrap();

        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        let total = u64::from(blk) * 4 + 777;
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(17) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let expected_sha = sha256(&payload);

        let bind_token = [0x33u8; 32];
        let cb0 = [0xA0u8; 32];
        let cb1 = [0xA1u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let (mut cli1, srv1) = tokio::io::duplex(256 * 1024);

        let cancel = CancellationToken::new();
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(
            |f: std::fs::File, src: &Path, dst: &Path, fence: &PreRenameSyncFence| -> Result<(), CommitError> {
                fence().map_err(|_| CommitError::RevokedBeforeRename)?;
                drop(f);
                std::fs::rename(src, dst)
                    .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
            },
        );

        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "0102030405060708090a0b0c0d0e0f10".into(),
                transfer_generation: 42,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 8,
                // Tiny reorder RAM cache (1 block) forces backpressure disk rehash!
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file: Arc::clone(&std_file),
                staging_path: stage_file_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o640,
                commit_mtime_secs: 1_750_000_000,
                cancel,
                revalidate_auth: auth_ok,
                commit_fn,
            },
            vec![
                BoundLaneTransport {
                    expected_lane_index: 0,
                    expected_lane_count: 2,
                    expected_channel_binding: cb0,
                    stream: srv0,
                },
                BoundLaneTransport {
                    expected_lane_index: 1,
                    expected_lane_count: 2,
                    expected_channel_binding: cb1,
                    stream: srv1,
                },
            ],
        ));

        // Authenticate both lanes via BIND
        for (idx, (cli, cb)) in [(&mut cli0, cb0), (&mut cli1, cb1)].into_iter().enumerate() {
            let bp = BindPayload {
                op: BULK_V3_OP_UPLOAD,
                lane_index: idx as u8,
                lane_count: 2,
                block_size: blk,
                bind_token,
                channel_binding: cb,
            }
            .encode();
            let bh = FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 42, 0);
            write_frame(cli, &bh, &bp).await.unwrap();
            cli.flush().await.unwrap();
            let mut rbuf = Vec::new();
            let ack = read_frame_into(cli, blk, &mut rbuf).await.unwrap();
            assert_eq!(ack.frame_type, FrameType::Bind);
            assert_eq!(ack.flags, BIND_FLAG_ACK);
        }

        // Fast lane 1 delivers blocks 1, 2, 3, 4 OUT OF ORDER BEFORE slow lane 0 sends block 0!
        for idx in [1u64, 2, 3, 4] {
            let off = idx * u64::from(blk);
            let end = (off + u64::from(blk)).min(total);
            let slice = &payload[off as usize..end as usize];
            let flags = if end == total { DATA_FLAG_FINAL_BLOCK } else { 0 };
            let dh = FrameHeader::new(FrameType::Data, flags, slice.len() as u32, 42, off);
            write_frame(&mut cli1, &dh, slice).await.unwrap();
            cli1.flush().await.unwrap();
            let mut rbuf = Vec::new();
            let wh = read_frame_into(&mut cli1, blk, &mut rbuf).await.unwrap();
            assert_eq!(wh.frame_type, FrameType::Written);
            assert_eq!(wh.file_offset, off);
        }

        // Slow lane 0 now delivers block 0 (must NOT deadlock!)
        let b0 = &payload[0..blk as usize];
        let dh0 = FrameHeader::new(FrameType::Data, 0, b0.len() as u32, 42, 0);
        write_frame(&mut cli0, &dh0, b0).await.unwrap();
        cli0.flush().await.unwrap();
        let mut rbuf = Vec::new();
        let wh0 = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        assert_eq!(wh0.frame_type, FrameType::Written);
        assert_eq!(wh0.file_offset, 0);

        // Send END on both lanes with whole-file SHA-256
        let ep = EndPayload {
            total_lanes: 2,
            whole_sha256: expected_sha,
        }
        .encode();
        let eh = FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 42, total);
        write_frame(&mut cli0, &eh, &ep).await.unwrap();
        cli0.flush().await.unwrap();
        write_frame(&mut cli1, &eh, &ep).await.unwrap();
        cli1.flush().await.unwrap();

        // Read final COMMITTED DURABLE confirmation on lane 0
        let final_hdr = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        assert_eq!(final_hdr.frame_type, FrameType::Durable);
        assert_eq!(final_hdr.flags, DURABLE_FLAG_VERIFIED | DURABLE_FLAG_COMMITTED);
        let dp = DurablePayload::decode(&rbuf).unwrap();
        assert_eq!(dp.verified_offset, total);
        assert_eq!(dp.sha256, expected_sha);

        let outcome = owner_task.await.unwrap().unwrap();
        assert_eq!(outcome.state, BulkV3TransferState::Committed);
        assert!(outcome.committed);
        assert_eq!(outcome.whole_sha256, expected_sha);
        assert_eq!(std::fs::read(&dest_path).unwrap(), payload);
        assert!(!stage_file_path.exists());
    }

    #[tokio::test]
    async fn upload_owner_refuses_commit_when_step4_authorization_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage");
        std::fs::create_dir(&stage_dir).unwrap();
        let stage_file_path = stage_dir.join("file.part");
        let dest_path = dir.path().join("must-not-exist.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_file_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x77u8; 4096];
        let expected_sha = sha256(&payload);
        let bind_token = [0x44u8; 32];
        let cb0 = [0xB0u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(64 * 1024);

        // Revoked right before Step 4 commit revalidation!
        let auth_revoked: AuthRevalidateFn = Arc::new(|| {
            Box::pin(async {
                Err((
                    AbortCode::AuthorizationRevoked,
                    "containment activated before commit".into(),
                ))
            })
        });
        let commit_fn: CommitAtomicFn = Arc::new(
            |f: std::fs::File, src: &Path, dst: &Path, fence: &PreRenameSyncFence| -> Result<(), CommitError> {
                fence().map_err(|_| CommitError::RevokedBeforeRename)?;
                drop(f);
                std::fs::rename(src, dst)
                    .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
            },
        );
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "1112131415161718191a1b1c1d1e1f20".into(),
                transfer_generation: 55,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file,
                staging_path: stage_file_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_revoked,
                commit_fn,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 55, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, payload.len() as u32, 55, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 55, payload.len() as u64),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let abort_hdr = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        assert_eq!(abort_hdr.frame_type, FrameType::Abort);
        let ap = AbortPayload::decode(&rbuf).unwrap();
        assert_eq!(ap.code, AbortCode::AuthorizationRevoked);

        let err = owner_task.await.unwrap().unwrap_err();
        assert_eq!(err.0, AbortCode::AuthorizationRevoked);
        assert!(!dest_path.exists(), "revoked upload MUST NOT commit destination file");
    }

    #[tokio::test]
    async fn download_owner_streams_multi_lane_and_validates_durable_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("source.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 3 + 512;
        let payload: Vec<u8> = (0..total as usize).map(|i| ((i * 13) & 0xFF) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();
        let expected_sha = sha256(&payload);

        let std_file = Arc::new(std::fs::File::open(&src_path).unwrap());
        let bind_token = [0x99u8; 32];
        let cb0 = [0xC0u8; 32];
        let cb1 = [0xC1u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let (mut cli1, srv1) = tokio::io::duplex(256 * 1024);
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));

        let owner_task = tokio::spawn(run_download_owner_on_streams(
            DownloadOwnerConfig {
                transfer_generation: 77,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 8,
                bind_token,
                std_file,
                durable_progress_path: None,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
            },
            vec![
                BoundLaneTransport {
                    expected_lane_index: 0,
                    expected_lane_count: 2,
                    expected_channel_binding: cb0,
                    stream: srv0,
                },
                BoundLaneTransport {
                    expected_lane_index: 1,
                    expected_lane_count: 2,
                    expected_channel_binding: cb1,
                    stream: srv1,
                },
            ],
        ));

        for (idx, (cli, cb)) in [(&mut cli0, cb0), (&mut cli1, cb1)].into_iter().enumerate() {
            let bp = BindPayload {
                op: BULK_V3_OP_DOWNLOAD,
                lane_index: idx as u8,
                lane_count: 2,
                block_size: blk,
                bind_token,
                channel_binding: cb,
            }
            .encode();
            write_frame(cli, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 77, 0), &bp)
                .await
                .unwrap();
            cli.flush().await.unwrap();
            let mut rbuf = Vec::new();
            let ack = read_frame_into(cli, blk, &mut rbuf).await.unwrap();
            assert_eq!(ack.frame_type, FrameType::Bind);
            assert_eq!(ack.flags, BIND_FLAG_ACK);
        }

        // Receive DATA + END across both caller-initiated lanes concurrently
        let out_buf = Arc::new(Mutex::new(vec![0u8; total as usize]));
        let mut recv_tasks = JoinSet::new();
        for mut cli in [cli0, cli1] {
            let out_c = Arc::clone(&out_buf);
            recv_tasks.spawn(async move {
                let mut rbuf = Vec::new();
                loop {
                    let hdr = read_frame_into(&mut cli, blk, &mut rbuf).await.unwrap();
                    match hdr.frame_type {
                        FrameType::Data => {
                            let off = hdr.file_offset as usize;
                            out_c.lock().await[off..off + rbuf.len()].copy_from_slice(&rbuf);
                            let wp = WrittenPayload {
                                block_len: rbuf.len() as u32,
                            }
                            .encode();
                            write_frame(
                                &mut cli,
                                &FrameHeader::new(FrameType::Written, 0, wp.len() as u32, 77, hdr.file_offset),
                                &wp,
                            )
                            .await
                            .unwrap();
                            cli.flush().await.unwrap();
                        }
                        FrameType::End => {
                            let ep = EndPayload::decode(&rbuf).unwrap();
                            assert_eq!(ep.whole_sha256, expected_sha);
                            let dp = DurablePayload {
                                verified_offset: total,
                                sha256: expected_sha,
                            }
                            .encode();
                            write_frame(
                                &mut cli,
                                &FrameHeader::new(FrameType::Durable, DURABLE_FLAG_VERIFIED, dp.len() as u32, 77, total),
                                &dp,
                            )
                            .await
                            .unwrap();
                            cli.flush().await.unwrap();
                            break;
                        }
                        other => panic!("unexpected download frame {other:?}"),
                    }
                }
            });
        }
        while recv_tasks.join_next().await.is_some() {}

        let outcome = owner_task.await.unwrap().unwrap();
        assert_eq!(outcome.whole_sha256, expected_sha);
        assert_eq!(outcome.bytes_sent, total);
        assert_eq!(*out_buf.lock().await, payload);
    }

    #[tokio::test]
    async fn cancel_during_in_flight_writes_joins_blocking_writes_and_aborts_without_commit() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage");
        std::fs::create_dir(&stage_dir).unwrap();
        let stage_path = stage_dir.join("cancel.part");
        let dest_path = dir.path().join("must-not-commit.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 8;
        let bind_token = [0x51u8; 32];
        let cb0 = [0xD0u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let cancel = CancellationToken::new();
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(
            |f: std::fs::File, src: &Path, dst: &Path, fence: &PreRenameSyncFence| -> Result<(), CommitError> {
                fence().map_err(|_| CommitError::RevokedBeforeRename)?;
                drop(f);
                std::fs::rename(src, dst)
                    .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
            },
        );

        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "2122232425262728292a2b2c2d2e2f30".into(),
                transfer_generation: 88,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 8,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token,
                std_file,
                staging_path: stage_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0,
                commit_mtime_secs: 0,
                cancel: cancel.clone(),
                revalidate_auth: auth_ok,
                commit_fn,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 88, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();

        // Send 2 blocks then cancel mid-transfer!
        let chunk = vec![0xABu8; blk as usize];
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Data, 0, blk, 88, 0), &chunk)
            .await
            .unwrap();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Data, 0, blk, 88, u64::from(blk)), &chunk)
            .await
            .unwrap();
        cli0.flush().await.unwrap();
        cancel.cancel();

        let err = owner_task.await.unwrap().unwrap_err();
        assert_eq!(err.0, AbortCode::Cancelled);
        assert!(!dest_path.exists(), "cancelled transfer must never commit destination");
    }

    #[tokio::test]
    async fn end_to_end_cli_and_sftp_4lane_upload_download_and_resumed_prefix_roundtrip() {
        use meshharbor_cli::cpcmd::cp::bulk_v3_client::{
            OpenedV3Lane, V3DownloadParams, V3UploadParams, run_v3_download_on_lanes,
            run_v3_upload_on_lanes,
        };
        use meshharbor_cli::cpcmd::cp::pipeline::FastSha256;

        let dir = tempfile::tempdir().unwrap();
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        let total = u64::from(blk) * 10 + 999; // 11 blocks across 4 parallel lanes
        let resume_at = u64::from(blk) * 3; // 3 blocks pre-staged for resume test!
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 5)) & 0xFF) as u8)
            .collect();
        let expected_sha = sha256(&payload);

        let src_path = dir.path().join("origin.bin");
        std::fs::write(&src_path, &payload).unwrap();

        // --- Part 1: Resumed 4-lane Upload (CLI <-> SFTP Transfer Owner + 12-step atomic commit) ---
        let stage_dir = dir.path().join(".mh-stage-up");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_up = stage_dir.join("up.part");
        // Pre-seed verified resumed prefix `[0..resume_at)` on remote staging file
        std::fs::write(&stage_up, &payload[..resume_at as usize]).unwrap();
        let dest_up = dir.path().join("uploaded.bin");

        let bind_token = [0x66u8; 32];
        let mut cli_lanes = Vec::new();
        let mut srv_lanes = Vec::new();
        for idx in 0..4u8 {
            let cb = [0xE0 + idx; 32];
            let (c, s) = tokio::io::duplex(256 * 1024);
            cli_lanes.push(OpenedV3Lane {
                flow_id: format!("up-{idx}"),
                lane_index: idx,
                lane_count: 4,
                channel_binding: cb,
                stream: c,
            });
            srv_lanes.push(BoundLaneTransport {
                expected_lane_index: idx,
                expected_lane_count: 4,
                expected_channel_binding: cb,
                stream: s,
            });
        }

        let srv_file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&stage_up)
                .unwrap(),
        );
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(
            |f: std::fs::File, src: &Path, dst: &Path, fence: &PreRenameSyncFence| -> Result<(), CommitError> {
                fence().map_err(|_| CommitError::RevokedBeforeRename)?;
                drop(f);
                std::fs::rename(src, dst)
                    .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
            },
        );
        let up_owner = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "3132333435363738393a3b3c3d3e3f40".into(),
                transfer_generation: 101,
                start_offset: resume_at,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 16,
                max_reorder_ram_bytes: blk as usize * 4,
                bind_token,
                std_file: srv_file,
                staging_path: stage_up.clone(),
                commit_dest_path: Some(dest_up.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: Arc::clone(&auth_ok),
                commit_fn,
            },
            srv_lanes,
        ));

        let mut prefix_hasher = FastSha256::new();
        prefix_hasher.update(&payload[..resume_at as usize]);
        let (cli_hasher, durable_up, cli_committed) = run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 101,
                start_offset: resume_at,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 16,
                bind_token,
                std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                hasher: prefix_hasher,
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            cli_lanes,
        )
        .await
        .ok()
        .expect("resumed 4-lane V3 upload succeeded");
        let up_outcome = up_owner.await.unwrap().unwrap();
        assert_eq!(durable_up, total);
        assert!(cli_committed);
        assert_eq!(cli_hasher.finalize(), expected_sha);
        assert_eq!(up_outcome.whole_sha256, expected_sha);
        assert!(up_outcome.committed);
        assert_eq!(std::fs::read(&dest_up).unwrap(), payload);

        // --- Part 2: Resumed 4-lane Download (CLI <-> SFTP Download Owner over caller-initiated lanes) ---
        let local_dl = dir.path().join("downloaded.part");
        std::fs::write(&local_dl, &payload[..resume_at as usize]).unwrap();

        let mut dcli_lanes = Vec::new();
        let mut dsrv_lanes = Vec::new();
        for idx in 0..4u8 {
            let cb = [0xF0 + idx; 32];
            let (c, s) = tokio::io::duplex(256 * 1024);
            dcli_lanes.push(OpenedV3Lane {
                flow_id: format!("dl-{idx}"),
                lane_index: idx,
                lane_count: 4,
                channel_binding: cb,
                stream: c,
            });
            dsrv_lanes.push(BoundLaneTransport {
                expected_lane_index: idx,
                expected_lane_count: 4,
                expected_channel_binding: cb,
                stream: s,
            });
        }

        // A slow prefix scan still fits within BIND, but would exhaust the
        // first-payload deadline if the receiver started that timer too early.
        let dl_owner = tokio::spawn(run_download_owner_with_reader(
            DownloadOwnerConfig {
                transfer_generation: 202,
                start_offset: resume_at,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 16,
                bind_token,
                std_file: Arc::new(std::fs::File::open(&dest_up).unwrap()),
                durable_progress_path: None,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
            },
            dsrv_lanes,
            |file, off, buf| {
                if off == 0 {
                    std::thread::sleep(BULK_V3_FIRST_PAYLOAD_DEADLINE + Duration::from_millis(300));
                }
                pread_exact_blocking(file, off, buf)
            },
        ));

        let mut dl_prefix_hasher = FastSha256::new();
        dl_prefix_hasher.update(&payload[..resume_at as usize]);
        let local_dl_file = Arc::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&local_dl)
                .unwrap(),
        );
        let (dl_offs, dl_hasher) = run_v3_download_on_lanes(
            V3DownloadParams {
                transfer_generation: 202,
                start_offset: resume_at,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 16,
                max_reorder_ram_bytes: blk as usize * 4,
                bind_token,
                std_file: local_dl_file,
                hasher: dl_prefix_hasher,
                progress_bytes: None,
                cancel: None,
                checkpoint_tx: None,
            },
            dcli_lanes,
        )
        .await
        .ok()
        .expect("resumed 4-lane V3 download succeeded");
        let dl_outcome = dl_owner.await.unwrap().unwrap();
        assert_eq!(dl_offs.durable_offset, total);
        assert_eq!(dl_hasher.finalize(), expected_sha);
        assert_eq!(dl_outcome.whole_sha256, expected_sha);
        assert_eq!(std::fs::read(&local_dl).unwrap(), payload);
    }

    #[test]
    fn four_download_owners_keep_the_blocking_pool_available_for_checkpoint_io() {
        use meshharbor_cli::cpcmd::cp::bulk_v3_client::{
            DownloadCheckpointMsg, OpenedV3Lane, V3DownloadParams, run_v3_download_on_lanes,
        };
        use meshharbor_cli::cpcmd::cp::pipeline::FastSha256;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let block = BULK_V3_CONSTRAINED_BLOCK_SIZE;
            let total = u64::from(block) * 64;
            let window = u64::from(block) * 4;
            let barrier = Arc::new(tokio::sync::Barrier::new(4));
            let mut transfers = JoinSet::new();
            for generation in 1..=4 {
                let barrier = Arc::clone(&barrier);
                transfers.spawn(async move {
                    let dir = tempfile::tempdir().unwrap();
                    let payload = vec![generation as u8; total as usize];
                    let expected = sha256(&payload);
                    let source = dir.path().join("source");
                    let progress = dir.path().join("durable.json");
                    std::fs::write(&source, &payload).unwrap();
                    let (rx, tx) = tokio::io::duplex(block as usize * 2);
                    let sidecar = progress.clone();
                    let owner = tokio::spawn(run_download_owner_with_reader(
                        DownloadOwnerConfig {
                            transfer_generation: generation,
                            start_offset: 0,
                            total_size: total,
                            block_size: block,
                            window_bytes: window,
                            bind_token: [1; 32],
                            std_file: Arc::new(std::fs::File::open(&source).unwrap()),
                            durable_progress_path: Some(progress.clone()),
                            cancel: CancellationToken::new(),
                            revalidate_auth: Arc::new(|| {
                                Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) })
                            }),
                        },
                        vec![BoundLaneTransport {
                            expected_lane_index: 0,
                            expected_lane_count: 1,
                            expected_channel_binding: [2; 32],
                            stream: tx,
                        }],
                        move |file, off, buf| {
                            // Require two distinct persisted checkpoints before EOF.
                            // Without backpressure the fastest reader can finish while
                            // its first callback is still waiting on the four-way barrier.
                            if off == window || off == window * 2 {
                                let limit = Instant::now() + Duration::from_secs(5);
                                loop {
                                    let durable = std::fs::read(&sidecar)
                                        .ok()
                                        .and_then(|b| {
                                            serde_json::from_slice::<serde_json::Value>(&b).ok()
                                        })
                                        .and_then(|v| v["verified_offset"].as_u64())
                                        .unwrap_or(0);
                                    if durable >= off - window / 2 {
                                        break;
                                    }
                                    if Instant::now() >= limit {
                                        return Err(std::io::Error::other(
                                            "no durable progress while reading",
                                        ));
                                    }
                                    std::thread::sleep(Duration::from_millis(2));
                                }
                            }
                            pread_exact_blocking(file, off, buf)
                        },
                    ));
                    let (cp_tx, mut cp_rx) = mpsc::channel::<DownloadCheckpointMsg>(2);
                    let target = Arc::new(tempfile::tempfile().unwrap());
                    let client = tokio::spawn(run_v3_download_on_lanes(
                        V3DownloadParams {
                            transfer_generation: generation,
                            start_offset: 0,
                            total_size: total,
                            block_size: block,
                            window_bytes: window,
                            max_reorder_ram_bytes: window as usize,
                            bind_token: [1; 32],
                            std_file: Arc::clone(&target),
                            hasher: FastSha256::new(),
                            progress_bytes: None,
                            cancel: None,
                            checkpoint_tx: Some(cp_tx),
                        },
                        vec![OpenedV3Lane {
                            flow_id: generation.to_string(),
                            lane_index: 0,
                            lane_count: 1,
                            channel_binding: [2; 32],
                            stream: rx,
                        }],
                    ));
                    let mut last = 0;
                    let mut intermediate = 0;
                    while let Some((off, digest, ack)) = cp_rx.recv().await {
                        if last == 0 {
                            barrier.wait().await;
                        }
                        assert!(off > last);
                        assert_eq!(digest, hex::encode(sha256(&payload[..off as usize])));
                        if off < total {
                            intermediate += 1;
                        }
                        last = off;
                        ack.send(Ok(())).unwrap();
                    }
                    assert!(intermediate >= 2);
                    assert_eq!(last, total);
                    let (offsets, hash) = client.await.unwrap().ok().unwrap();
                    assert_eq!(offsets.durable_offset, total);
                    assert_eq!(hash.finalize(), expected);
                    assert_eq!(
                        hash_file_handle_exact_blocking(&target, total).unwrap(),
                        expected
                    );
                    assert_eq!(owner.await.unwrap().unwrap().whole_sha256, expected);
                    assert!(!progress.exists());
                });
            }
            tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(res) = transfers.join_next().await {
                    res.unwrap();
                }
            })
            .await
            .expect("four source readers must leave capacity for disk writes and durable progress");
        });
    }

    #[tokio::test]
    async fn commit_intent_uncertain_rename_preserves_intent_refuses_modified_dest_and_recovers_idempotently()
    {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage-p0");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("data.part");
        let dest_path = dir.path().join("target.bin");
        std::fs::write(&dest_path, b"original-v1-content").unwrap();

        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x5Au8; 8192];
        let expected_sha = sha256(&payload);
        let bind_token = [0x11u8; 32];
        let cb0 = [0x22u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(64 * 1024);
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));

        // Case 1: Rename fails WITHOUT moving file -> intent MUST be preserved & return DeliveryUncertain!
        let failing_commit: CommitAtomicFn =
            Arc::new(|_f, _src, _dst, _fence| Err(CommitError::RenameFailed(StatusCode::Failure)));
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "aa".repeat(16),
                transfer_generation: 301,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file: Arc::clone(&std_file),
                staging_path: stage_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: Arc::clone(&auth_ok),
                commit_fn: failing_commit,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 301, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, payload.len() as u32, 301, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 301, payload.len() as u64),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task.await.unwrap().unwrap_err();
        assert_eq!(err.0, AbortCode::DeliveryUncertain);
        let intent_path = commit_intent_path(&stage_path).unwrap();
        assert!(intent_path.exists(), "commit-intent MUST be preserved on rename failure!");
        let intent: CommitIntentRecord =
            serde_json::from_slice(&std::fs::read(&intent_path).unwrap()).unwrap();
        assert_eq!(intent.transfer_id, "aa".repeat(16));
        assert_eq!(intent.transfer_generation, 301);
        assert_eq!(intent.file_length, payload.len() as u64);
        assert_eq!(intent.whole_sha256, hex::encode(expected_sha));
        assert!(intent.original_dest.existed);

        // Case 2: Another writer modifies destination concurrently -> recovery MUST fail closed
        // with `OutcomeUnknown` and preserve the intent file (never overwriting newer destination)!
        let dest_tmp = dir.path().join("newer.tmp");
        std::fs::write(&dest_tmp, b"concurrent-newer-writer-v2").unwrap();
        std::fs::rename(&dest_tmp, &dest_path).unwrap();
        let rec_modified = inspect_existing_commit_intent(&stage_path).unwrap().unwrap();
        assert!(
            matches!(rec_modified, IntentReconcileOutcome::OutcomeUnknown(_)),
            "modified destination must yield OutcomeUnknown, got {rec_modified:?}"
        );
        assert!(intent_path.exists(), "OutcomeUnknown must preserve commit-intent!");
        assert_eq!(std::fs::read(&dest_path).unwrap(), b"concurrent-newer-writer-v2");

        // Case 3: Post-rename parent-dir `fsync` failure (`CommitError::ParentSyncFailed`) MUST
        // NEVER be converted into `AlreadyCommitted` / `COMMITTED`! (P0-1)
        let stage_path2 = stage_dir.join("data2.part");
        let dest_path2 = dir.path().join("target2.bin");
        let std_file2 = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path2)
                .unwrap(),
        );
        let _ = std::fs::remove_file(&intent_path);
        let (mut cli1, srv1) = tokio::io::duplex(64 * 1024);
        let parent_fsync_fail: CommitAtomicFn = Arc::new(|f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            drop(f);
            std::fs::rename(src, dst)
                .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))?;
            // Simulate post-rename destination parent-dir `fsync` failure (EIO)!
            Err(CommitError::ParentSyncFailed(StatusCode::Failure))
        });
        let owner_task2 = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "bb".repeat(16),
                transfer_generation: 302,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file: std_file2,
                staging_path: stage_path2.clone(),
                commit_dest_path: Some(dest_path2.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: Arc::clone(&auth_ok),
                commit_fn: parent_fsync_fail,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv1,
            }],
        ));
        write_frame(&mut cli1, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 302, 0), &bp)
            .await
            .unwrap();
        let _ = read_frame_into(&mut cli1, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli1,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, payload.len() as u32, 302, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli1, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli1,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 302, payload.len() as u64),
            &ep,
        )
        .await
        .unwrap();
        cli1.flush().await.unwrap();

        let err_fsync = owner_task2
            .await
            .unwrap()
            .expect_err("ParentSyncFailed MUST return DeliveryUncertain, NEVER COMMITTED!");
        assert_eq!(err_fsync.0, AbortCode::DeliveryUncertain);
        assert!(
            commit_intent_path(&stage_path2).unwrap().exists(),
            "pending commit-intent MUST stay preserved after ParentSyncFailed"
        );
        // Now verify reconciliation: (a) if destination has same inode/size but CORRUPTED bytes,
        // whole-file SHA-256 reconciliation MUST reject with OutcomeUnknown!
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut corrupt = std::fs::OpenOptions::new()
                .write(true)
                .open(&dest_path2)
                .unwrap();
            corrupt.seek(SeekFrom::Start(0)).unwrap();
            corrupt.write_all(&[0xFFu8; 16]).unwrap();
            corrupt.sync_all().unwrap();
        }
        let bad_rec = inspect_existing_commit_intent(&stage_path2).unwrap().unwrap();
        assert!(
            matches!(bad_rec, IntentReconcileOutcome::OutcomeUnknown(_)),
            "same-inode/same-size corrupted destination MUST fail SHA-256 reconciliation, got {bad_rec:?}"
        );
        // (b) Restore exact payload bytes on same inode -> reconciliation succeeds & marks status=\"committed\"!
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut restore = std::fs::OpenOptions::new()
                .write(true)
                .open(&dest_path2)
                .unwrap();
            restore.seek(SeekFrom::Start(0)).unwrap();
            restore.write_all(&payload).unwrap();
            restore.sync_all().unwrap();
        }
        let ok_rec = inspect_existing_commit_intent(&stage_path2).unwrap().unwrap();
        assert_eq!(ok_rec, IntentReconcileOutcome::AlreadyCommitted);
        let committed_rec: CommitIntentRecord =
            serde_json::from_slice(&std::fs::read(commit_intent_path(&stage_path2).unwrap()).unwrap())
                .unwrap();
        assert_eq!(
            committed_rec.status, "committed",
            "reconciled commit-intent must persist status=\"committed\" until client cleans up!"
        );
        // (c) Lost final ACK + subsequent destination update -> committed intent protects newer destination!
        std::fs::write(&dest_path2, b"newer-post-commit-version").unwrap();
        let post_commit_rec = inspect_existing_commit_intent(&stage_path2).unwrap().unwrap();
        assert!(
            matches!(post_commit_rec, IntentReconcileOutcome::OutcomeUnknown(_)),
            "committed intent must NEVER allow retry to overwrite a subsequently updated destination!"
        );
        assert_eq!(std::fs::read(&dest_path2).unwrap(), b"newer-post-commit-version");
    }

    #[tokio::test]
    async fn multilane_4lane_concurrent_checkpoint_and_eviction_rehash_stress_no_deadlock() {
        use meshharbor_cli::cpcmd::cp::bulk_v3_client::{
            OpenedV3Lane, V3UploadParams, run_v3_upload_on_lanes,
        };
        use meshharbor_cli::cpcmd::cp::pipeline::FastSha256;

        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stress");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("stress.part");
        let dest_path = dir.path().join("stress.bin");
        let src_path = dir.path().join("src.bin");

        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        // 32 blocks (2 MiB) across 4 lanes with tiny reorder RAM (1 block = 64 KiB) AND
        // small window (4 blocks = 256 KiB -> checkpoint_bytes = 128 KiB), hammering BOTH
        // concurrent checkpoint triggers (P1-1/P1-2) AND concurrent evicted rehash (P1-4)!
        let total = u64::from(blk) * 32 + 111;
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(41) ^ (i >> 4)) & 0xFF) as u8)
            .collect();
        let expected_sha = sha256(&payload);
        std::fs::write(&src_path, &payload).unwrap();

        let srv_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let bind_token = [0x7Au8; 32];
        let mut cli_lanes = Vec::new();
        let mut srv_lanes = Vec::new();
        for idx in 0..4u8 {
            let cb = [0x80 + idx; 32];
            let (c, s) = tokio::io::duplex(512 * 1024);
            cli_lanes.push(OpenedV3Lane {
                flow_id: format!("st-{idx}"),
                lane_index: idx,
                lane_count: 4,
                channel_binding: cb,
                stream: c,
            });
            srv_lanes.push(BoundLaneTransport {
                expected_lane_index: idx,
                expected_lane_count: 4,
                expected_channel_binding: cb,
                stream: s,
            });
        }
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(|f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            drop(f);
            std::fs::rename(src, dst)
                .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "cc".repeat(16),
                transfer_generation: 404,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file: srv_file,
                staging_path: stage_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
                commit_fn,
            },
            srv_lanes,
        ));

        let res = tokio::time::timeout(
            Duration::from_secs(10),
            run_v3_upload_on_lanes(
                V3UploadParams {
                    transfer_generation: 404,
                    start_offset: 0,
                    total_size: total,
                    block_size: blk,
                    window_bytes: u64::from(blk) * 4,
                    bind_token,
                    std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                    hasher: FastSha256::new(),
                    pre_end_verify: None,
                    progress_bytes: None,
                    checkpoint_tx: None,
                },
                cli_lanes,
            ),
        )
        .await
        .expect("4-lane concurrent checkpoint + eviction rehash must NOT deadlock")
        .ok()
        .expect("4-lane stress upload must succeed");

        let outcome = owner_task.await.unwrap().unwrap();
        assert!(res.2, "upload must complete atomic commit");
        assert_eq!(res.0.finalize(), expected_sha);
        assert_eq!(outcome.whole_sha256, expected_sha);
        assert_eq!(std::fs::read(&dest_path).unwrap(), payload);
    }

    #[tokio::test]
    async fn missing_end_from_one_of_four_lanes_fails_upload_without_commit() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-end");
        std::fs::create_dir(&stage_dir).unwrap();
        let stage_path = stage_dir.join("noend.part");
        let dest_path = dir.path().join("must-not-commit-end.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x42u8; blk as usize];
        let expected_sha = sha256(&payload);
        let bind_token = [0x91u8; 32];
        let mut cli_lanes = Vec::new();
        let mut srv_lanes = Vec::new();
        for idx in 0..4u8 {
            let cb = [0x40 + idx; 32];
            let (c, s) = tokio::io::duplex(128 * 1024);
            cli_lanes.push((idx, cb, c));
            srv_lanes.push(BoundLaneTransport {
                expected_lane_index: idx,
                expected_lane_count: 4,
                expected_channel_binding: cb,
                stream: s,
            });
        }
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(|f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            drop(f);
            std::fs::rename(src, dst)
                .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "dd".repeat(16),
                transfer_generation: 505,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token,
                std_file,
                staging_path: stage_path,
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
                commit_fn,
            },
            srv_lanes,
        ));

        for (idx, cb, cli) in cli_lanes.iter_mut() {
            let bp = BindPayload {
                op: BULK_V3_OP_UPLOAD,
                lane_index: *idx,
                lane_count: 4,
                block_size: blk,
                bind_token,
                channel_binding: *cb,
            }
            .encode();
            write_frame(cli, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 505, 0), &bp)
                .await
                .unwrap();
            cli.flush().await.unwrap();
            let mut rbuf = Vec::new();
            let _ = read_frame_into(cli, blk, &mut rbuf).await.unwrap();
        }
        // Deliver full payload on lane 0
        write_frame(
            &mut cli_lanes[0].2,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, blk, 505, 0),
            &payload,
        )
        .await
        .unwrap();
        cli_lanes[0].2.flush().await.unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli_lanes[0].2, blk, &mut rbuf).await.unwrap();

        // Send END on lanes 0, 1, 2 ONLY — lane 3 drops (EOF) without sending END!
        let ep = EndPayload {
            total_lanes: 4,
            whole_sha256: expected_sha,
        }
        .encode();
        let eh = FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 505, blk as u64);
        for (_, _, cli) in cli_lanes.iter_mut().take(3) {
            write_frame(cli, &eh, &ep).await.unwrap();
            cli.flush().await.unwrap();
        }
        drop(cli_lanes); // Lane 3 closes without sending END!

        let err = owner_task.await.unwrap().unwrap_err();
        assert_eq!(err.0, AbortCode::ProtocolError);
        assert!(!dest_path.exists(), "missing END from lane 3 must NEVER commit destination");
    }

    #[tokio::test]
    async fn cancel_generation_and_wait_blocks_until_inflight_blocking_write_drains() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("drain.part");
        let f = std::fs::File::create(&p).unwrap();
        let id = ActualFileIdentity::from_handle(&f, &p).unwrap();
        let reg = Arc::new(BulkV3OwnerRegistry::new());
        let cancel = CancellationToken::new();
        let guard = reg.try_claim_write(id, 777, cancel.clone()).unwrap();

        let drained = Arc::new(AtomicBool::new(false));
        let drained_c = Arc::clone(&drained);
        let cancel_c = cancel.clone();
        tokio::spawn(async move {
            let _guard = guard;
            cancel_c.cancelled().await;
            // Simulate an in-flight blocking disk write taking 150ms to finish draining!
            tokio::time::sleep(Duration::from_millis(150)).await;
            drained_c.store(true, Ordering::Release);
            // `_guard` drops here -> unblocks `cancel_generation_and_wait`!
        });

        let ok = reg.cancel_generation_and_wait(777).await;
        assert_eq!(ok, Ok(true));
        assert!(
            drained.load(Ordering::Acquire),
            "CANCEL must NOT return until in-flight blocking write has finished draining"
        );
    }

    #[tokio::test]
    async fn download_owner_fails_when_client_closes_without_final_durable() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src-nodurable.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x3Cu8; blk as usize];
        std::fs::write(&src_path, &payload).unwrap();

        let bind_token = [0x88u8; 32];
        let cb0 = [0x55u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(128 * 1024);
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));

        let owner_task = tokio::spawn(run_download_owner_on_streams(
            DownloadOwnerConfig {
                transfer_generation: 808,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token,
                std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                durable_progress_path: None,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_DOWNLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 808, 0), &bp)
            .await
            .unwrap();
        cli0.flush().await.unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        // Read DATA + END then close WITHOUT sending final DURABLE!
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        drop(cli0);

        let err = owner_task
            .await
            .unwrap()
            .expect_err("download owner must fail if client closes without final DURABLE");
        assert_eq!(err.0, AbortCode::IoError);
    }

    #[tokio::test]
    async fn delayed_block0_2lane_sender_pauses_at_reorder_bound_and_resumes_without_window_reject() {
        use meshharbor_cli::cpcmd::cp::bulk_v3_client::{
            OpenedV3Lane, V3UploadParams, run_v3_upload_on_lanes,
        };
        use meshharbor_cli::cpcmd::cp::pipeline::FastSha256;
        use tokio::io::AsyncReadExt;

        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-delay0");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("d0.part");
        let dest_path = dir.path().join("d0.bin");
        let src_path = dir.path().join("src0.bin");

        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE; // 64 KiB
        // 8 blocks total with W = 4 blocks (256 KiB): lane 0 delays its first DATA frame (block 0)
        // by 180ms while lane 1 drains blocks 1..3 and receives WRITTEN acks back! Without P1-3's
        // reorder-frontier bound, sender would dispatch block 4 (>= 0 + 4*blk) and receiver would
        // reject OutsideWindow! With P1-3, sender pauses cleanly at 4*blk until block 0 lands!
        let total = u64::from(blk) * 8;
        let payload: Vec<u8> = (0..total as usize)
            .map(|i| ((i.wrapping_mul(53) + 11) & 0xFF) as u8)
            .collect();
        let expected_sha = sha256(&payload);
        std::fs::write(&src_path, &payload).unwrap();

        let srv_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let bind_token = [0x9Du8; 32];
        let cb0 = [0x90u8; 32];
        let cb1 = [0x91u8; 32];

        // Put a tiny delaying forwarder on lane 0 that holds the first DATA frame for 180ms
        // while forwarding BIND immediately and forwarding lane 1 with zero delay!
        let (cli0, mid0_a) = tokio::io::duplex(256 * 1024);
        let (mid0_b, srv0) = tokio::io::duplex(256 * 1024);
        let delay_proxy = tokio::spawn(async move {
            let (mut a_rd, mut a_wr) = tokio::io::split(mid0_a);
            let (mut b_rd, mut b_wr) = tokio::io::split(mid0_b);
            let c2s = tokio::spawn(async move {
                let mut hdr_buf = [0u8; 24];
                let mut delayed_once = false;
                while a_rd.read_exact(&mut hdr_buf).await.is_ok() {
                    let frame_type = hdr_buf[0];
                    let plen = u32::from_be_bytes([hdr_buf[4], hdr_buf[5], hdr_buf[6], hdr_buf[7]]) as usize;
                    let mut body = vec![0u8; plen];
                    if a_rd.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    if frame_type == FrameType::Data as u8 && !delayed_once {
                        delayed_once = true;
                        tokio::time::sleep(Duration::from_millis(180)).await;
                    }
                    if b_wr.write_all(&hdr_buf).await.is_err()
                        || b_wr.write_all(&body).await.is_err()
                        || b_wr.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
            let s2c = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut b_rd, &mut a_wr).await;
            });
            let _ = tokio::join!(c2s, s2c);
        });

        let (cli1, srv1) = tokio::io::duplex(256 * 1024);
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(|f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            drop(f);
            std::fs::rename(src, dst)
                .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "ee".repeat(16),
                transfer_generation: 909,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token,
                std_file: srv_file,
                staging_path: stage_path,
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
                commit_fn,
            },
            vec![
                BoundLaneTransport {
                    expected_lane_index: 0,
                    expected_lane_count: 2,
                    expected_channel_binding: cb0,
                    stream: srv0,
                },
                BoundLaneTransport {
                    expected_lane_index: 1,
                    expected_lane_count: 2,
                    expected_channel_binding: cb1,
                    stream: srv1,
                },
            ],
        ));

        let (h, dur, committed) = run_v3_upload_on_lanes(
            V3UploadParams {
                transfer_generation: 909,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token,
                std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                hasher: FastSha256::new(),
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            vec![
                OpenedV3Lane {
                    flow_id: "dl0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: cb0,
                    stream: cli0,
                },
                OpenedV3Lane {
                    flow_id: "dl1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: cb1,
                    stream: cli1,
                },
            ],
        )
        .await
        .ok()
        .expect("delayed block 0 must pause cleanly at reorder bound with ZERO OutsideWindow errors");
        let outcome = owner_task.await.unwrap().unwrap();
        delay_proxy.abort();
        assert_eq!(dur, total);
        assert!(committed);
        assert_eq!(h.finalize(), expected_sha);
        assert_eq!(outcome.whole_sha256, expected_sha);
        assert_eq!(std::fs::read(&dest_path).unwrap(), payload);
    }

    #[tokio::test]
    async fn upload_owner_catches_out_of_band_staging_mutation_before_rename() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage-p02");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("mutated.part");
        let dest_path = dir.path().join("must-not-commit-mutated.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x33u8; blk as usize];
        let expected_sha = sha256(&payload);
        let bind_token = [0x44u8; 32];
        let cb0 = [0x45u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);

        // Step 4 revalidation hook mutates 16 bytes in-place (preserving exact file length!)
        // right BEFORE Step 5's independent frozen-FD SHA-256 verification!
        let mutate_path = stage_path.clone();
        let auth_mutating: AuthRevalidateFn = Arc::new(move || {
            let p = mutate_path.clone();
            Box::pin(async move {
                use std::io::{Seek, SeekFrom, Write};
                let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
                f.seek(SeekFrom::Start(128)).unwrap();
                f.write_all(&[0xEEu8; 16]).unwrap();
                f.sync_all().unwrap();
                Ok(Instant::now() + Duration::from_secs(15))
            })
        });
        let commit_called = Arc::new(AtomicBool::new(false));
        let commit_called_c = Arc::clone(&commit_called);
        let commit_fn: CommitAtomicFn = Arc::new(move |f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            commit_called_c.store(true, Ordering::Release);
            drop(f);
            std::fs::rename(src, dst).map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });

        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "ab".repeat(16),
                transfer_generation: 951,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token,
                std_file,
                staging_path: stage_path,
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_mutating,
                commit_fn,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 951, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, blk, 951, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 951, blk as u64),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("out-of-band staging mutation MUST fail independent frozen-FD SHA-256 check!");
        assert_eq!(err.0, AbortCode::HashMismatch);
        assert!(
            !commit_called.load(Ordering::Acquire),
            "commit_fn MUST NEVER be invoked when frozen-FD hash fails"
        );
        assert!(!dest_path.exists());
    }

    #[tokio::test]
    async fn upload_owner_pre_rename_revocation_fence_blocks_commit() {
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage-p03");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("fence.part");
        let dest_path = dir.path().join("must-not-commit-revoked.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x66u8; 4096];
        let expected_sha = sha256(&payload);
        let bind_token = [0x46u8; 32];
        let cb0 = [0x47u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(64 * 1024);

        // Step 4 succeeds (call 1), then revocation arrives right BEFORE atomic rename (call 2)!
        let auth_calls = Arc::new(AtomicU64::new(0));
        let auth_calls_c = Arc::clone(&auth_calls);
        let auth_fence: AuthRevalidateFn = Arc::new(move || {
            let n = auth_calls_c.fetch_add(1, Ordering::AcqRel);
            Box::pin(async move {
                if n == 0 {
                    Ok(Instant::now() + Duration::from_secs(15))
                } else {
                    Err((
                        AbortCode::AuthorizationRevoked,
                        "lease expired right before atomic rename".into(),
                    ))
                }
            })
        });
        let commit_called = Arc::new(AtomicBool::new(false));
        let commit_called_c = Arc::clone(&commit_called);
        let commit_fn: CommitAtomicFn = Arc::new(move |f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            commit_called_c.store(true, Ordering::Release);
            drop(f);
            std::fs::rename(src, dst).map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });

        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "cd".repeat(16),
                transfer_generation: 952,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file,
                staging_path: stage_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_fence,
                commit_fn,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 952, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, payload.len() as u32, 952, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 952, payload.len() as u64),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("pre-rename revocation fence MUST block commit!");
        assert_eq!(err.0, AbortCode::AuthorizationRevoked);
        assert_eq!(auth_calls.load(Ordering::Acquire), 2);
        assert!(!commit_called.load(Ordering::Acquire));
        assert!(!dest_path.exists());
        assert!(
            !commit_intent_path(&stage_path).unwrap().exists(),
            "intent written before unattempted rename should be cleaned up on pre-rename fence abort"
        );
    }

    #[tokio::test]
    async fn cancel_generation_and_wait_timeout_returns_failure_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("stuck.part");
        let f = std::fs::File::create(&p).unwrap();
        let id = ActualFileIdentity::from_handle(&f, &p).unwrap();
        let reg = Arc::new(BulkV3OwnerRegistry::new());
        let cancel = CancellationToken::new();
        // Hold guard so simulated write does NOT drain before timeout!
        let _stuck_guard = reg.try_claim_write(id, 953, cancel.clone()).unwrap();

        let res = reg
            .cancel_generation_and_wait_with_timeout(953, Duration::from_millis(40))
            .await;
        assert_eq!(
            res,
            Err(StatusCode::Failure),
            "undrained cancel MUST return Err(StatusCode::Failure), NEVER SSH_FX_OK!"
        );
        assert!(cancel.is_cancelled());
    }

    #[tokio::test]
    async fn download_owner_persists_durable_progress_and_aborts_on_persist_error() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src-dl-prog.bin");
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x77u8; blk as usize];
        let expected_sha = sha256(&payload);
        std::fs::write(&src_path, &payload).unwrap();

        // Create a regular file as the "parent directory" of `durable_progress_path` so atomic
        // persistence deterministically fails with ENOTDIR/IO error!
        let blocker_file = dir.path().join("not-a-dir");
        std::fs::write(&blocker_file, b"x").unwrap();
        let bad_progress_path = blocker_file.join("dl-progress.json");

        let bind_token = [0x79u8; 32];
        let cb0 = [0x7Au8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(128 * 1024);
        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));

        let owner_task = tokio::spawn(run_download_owner_on_streams(
            DownloadOwnerConfig {
                transfer_generation: 954,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token,
                std_file: Arc::new(std::fs::File::open(&src_path).unwrap()),
                durable_progress_path: Some(bad_progress_path),
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_DOWNLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 954, 0), &bp)
            .await
            .unwrap();
        cli0.flush().await.unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap(); // DATA
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap(); // END
        let dp = DurablePayload {
            verified_offset: payload.len() as u64,
            sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Durable, DURABLE_FLAG_VERIFIED, dp.len() as u32, 954, payload.len() as u64),
            &dp,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("download durable progress persistence failure MUST abort instead of succeeding in memory");
        assert_eq!(err.0, AbortCode::IoError);
    }

    #[cfg(unix)]
    #[test]
    fn commit_intent_rejects_different_inode_even_when_staging_missing_in_pending_and_committed_states()
    {
        // P0-1: Even when the staging file has disappeared AND a different file at `dest_path`
        // happens to contain identical bytes/length/SHA-256, `reconcile_commit_intent` MUST
        // require exact `(dev, ino)` equality in BOTH `pending` and `committed` states!
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage-p01-ino");
        std::fs::create_dir(&stage_dir).unwrap();
        let stage_path = stage_dir.join("data.part");
        let dest_path = dir.path().join("dest.bin");
        let payload = b"identical-content-different-inode";
        let sha_hex = hex::encode(sha256(payload));

        // Create staging file to record its genuine `(dev, ino)`, then remove it to simulate
        // missing staging path while creating a SEPARATE file (different inode!) at `dest_path`.
        let sf = std::fs::File::create(&stage_path).unwrap();
        let stage_snap = FileIdentitySnapshot::from_metadata(&sf.metadata().unwrap());
        drop(sf);
        // Create `dest_path` BEFORE removing `stage_path` so inodes are guaranteed distinct!
        std::fs::write(&dest_path, payload).unwrap();
        let dest_snap = FileIdentitySnapshot::from_path(&dest_path).unwrap();
        assert_ne!(dest_snap.ino, stage_snap.ino, "test requires distinct inodes");
        std::fs::remove_file(&stage_path).unwrap();

        let intent_path = commit_intent_path(&stage_path).unwrap();
        for status in ["pending", "committed"] {
            let rec = CommitIntentRecord {
                status: status.into(),
                transfer_id: "ff".repeat(16),
                transfer_generation: 999,
                staging_path: stage_path.to_string_lossy().into_owned(),
                destination_path: dest_path.to_string_lossy().into_owned(),
                file_length: payload.len() as u64,
                whole_sha256: sha_hex.clone(),
                staging_identity: stage_snap.clone(),
                original_dest: FileIdentitySnapshot {
                    existed: false,
                    dev: 0,
                    ino: 0,
                    size: 0,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                },
            };
            write_atomic_durable_json(&intent_path, &serde_json::to_vec(&rec).unwrap()).unwrap();
            let outcome = inspect_existing_commit_intent(&stage_path).unwrap().unwrap();
            assert!(
                matches!(outcome, IntentReconcileOutcome::OutcomeUnknown(_)),
                "status={status}: different inode with missing staging file MUST yield OutcomeUnknown, got {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn upload_owner_blocking_sync_fence_tripped_immediately_before_rename_blocks_commit() {
        assert_commit_lease_fence(false).await;
    }

    #[tokio::test]
    async fn upload_owner_expired_broker_reply_never_renames() {
        assert_commit_lease_fence(true).await;
    }

    #[tokio::test]
    async fn zero_lease_reply_is_never_an_authorization() {
        let (broker, reply) = delayed_auth_broker(0, Duration::ZERO).await;
        assert!(matches!(
            check_broker_authorized_with_lease(&broker).await,
            Err((AbortCode::AuthorizationRevoked, _))
        ));
        reply.await.unwrap();
    }

    async fn delayed_auth_broker(
        remaining_lease_ms: u64,
        delay: Duration,
    ) -> (DestBrokerClient, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = DestBrokerClient::new(listener.local_addr().unwrap(), "test".into(), 1);
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            BufReader::new(&mut stream)
                .read_line(&mut String::new())
                .await
                .unwrap();
            let mut response = serde_json::to_vec(&DestBrokerResponse::Auth {
                authorized: true,
                max_lanes: 1,
                service_tag: "mh.cp.v3".into(),
                remaining_lease_ms,
                code: None,
                reason: None,
            })
            .unwrap();
            response.push(b'\n');
            tokio::time::sleep(delay).await;
            stream.write_all(&response).await.unwrap();
        });
        (client, task)
    }

    async fn assert_commit_lease_fence(slow_reply: bool) {
        // P0-3: Simulate the async-to-blocking scheduling gap where Step 4 async revalidation
        // succeeds with 60ms remaining on the monotonic lease, then the blocking thread runs
        // 90ms later and checks the synchronous `PreRenameSyncFence` right before `renameat`!
        let dir = tempfile::tempdir().unwrap();
        let stage_dir = dir.path().join(".mh-stage-p03-sync");
        std::fs::create_dir(&stage_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stage_path = stage_dir.join("sync-fence.part");
        let dest_path = dir.path().join("must-not-commit-sync-fence.bin");
        let std_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let payload = vec![0x69u8; 4096];
        let expected_sha = sha256(&payload);
        let bind_token = [0x61u8; 32];
        let cb0 = [0x62u8; 32];
        let (mut cli0, srv0) = tokio::io::duplex(64 * 1024);

        let (auth_short_lease, reply): (AuthRevalidateFn, _) = if slow_reply {
            let (broker, reply) = delayed_auth_broker(60, Duration::from_millis(90)).await;
            let first = AtomicBool::new(true);
            (
                Arc::new(move || {
                    if first.swap(false, Ordering::AcqRel) {
                        return Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) });
                    }
                    let broker = broker.clone();
                    Box::pin(async move {
                        check_broker_authorized_with_lease(&broker)
                            .await
                            .map(|(_, deadline)| deadline)
                    })
                }),
                Some(reply),
            )
        } else {
            (
                Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_millis(60)) })),
                None,
            )
        };
        let rename_called = Arc::new(AtomicBool::new(false));
        let rename_called_c = Arc::clone(&rename_called);
        let commit_fn: CommitAtomicFn = Arc::new(move |f, src, dst, fence| {
            // Simulate scheduling delay past the 60ms monotonic lease before rename syscall!
            if !slow_reply {
                std::thread::sleep(Duration::from_millis(90));
            }
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            rename_called_c.store(true, Ordering::Release);
            drop(f);
            std::fs::rename(src, dst).map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });

        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "de".repeat(16),
                transfer_generation: 955,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize,
                bind_token,
                std_file,
                staging_path: stage_path.clone(),
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_short_lease,
                commit_fn,
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(&mut cli0, &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 955, 0), &bp)
            .await
            .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Data, DATA_FLAG_FINAL_BLOCK, payload.len() as u32, 955, 0),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::End, END_FLAG_HAS_WHOLE_SHA256, ep.len() as u32, 955, payload.len() as u64),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("expired monotonic lease inside blocking commit fence MUST block rename!");
        if let Some(reply) = reply {
            reply.await.unwrap();
        }
        assert_eq!(err.0, AbortCode::AuthorizationRevoked);
        assert!(
            !rename_called.load(Ordering::Acquire),
            "rename MUST NEVER execute when synchronous pre-rename fence trips"
        );
        assert!(!dest_path.exists());
        assert!(
            !commit_intent_path(&stage_path).unwrap().exists(),
            "intent written for unattempted rename must be cleaned up on synchronous fence abort"
        );
    }

    #[tokio::test]
    async fn upload_owner_external_drop_stops_checkpoint_coordinator_and_releases_file() {
        let dir = tempfile::tempdir().unwrap();
        let stage_path = dir.path().join("drop-stage.part");
        let file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&stage_path)
                .unwrap(),
        );
        let weak_file = Arc::downgrade(&file);
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let bind_token = [0x61u8; 32];
        let cb0 = [0x62u8; 32];
        let blk = 64 * 1024u32;

        // Run owner inside a short timeout so the owner future is DROPPED externally mid-transfer!
        let noop_commit: CommitAtomicFn = Arc::new(|_f, _s, _d, _fence| Ok(()));
        let ok_auth: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let owner_fut = run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "tx-drop-1".into(),
                transfer_generation: 960,
                start_offset: 0,
                total_size: u64::from(blk) * 4,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: 1024 * 1024,
                bind_token,
                std_file: file,
                staging_path: stage_path.clone(),
                commit_dest_path: None,
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                commit_fn: noop_commit,
                revalidate_auth: ok_auth,
                cancel: CancellationToken::new(),
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        );
        let bind_task = tokio::spawn(async move {
            let bp = BindPayload {
                op: BULK_V3_OP_UPLOAD,
                lane_index: 0,
                lane_count: 1,
                block_size: blk,
                bind_token,
                channel_binding: cb0,
            }
            .encode();
            let _ = write_frame(
                &mut cli0,
                &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 960, 0),
                &bp,
            )
            .await;
            let _ = cli0.flush().await;
            let mut rbuf = Vec::new();
            let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await;
            // Keep cli0 open until dropped.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let res = tokio::time::timeout(Duration::from_millis(120), owner_fut).await;
        assert!(res.is_err(), "owner future should be dropped by timeout");

        // Owner's Drop guard MUST stop cp_task & lane tasks immediately, releasing the Arc<File>!
        let mut released = false;
        for _ in 0..40 {
            if weak_file.strong_count() == 0 {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            released,
            "dropping upload owner future MUST cancel checkpoint coordinator and release file handle (strong_count={})",
            weak_file.strong_count()
        );
        bind_task.abort();
    }

    #[tokio::test]
    async fn upload_owner_commit_intent_failure_after_sync_all_blocks_rename_and_preserves_dest() {
        let dir = tempfile::tempdir().unwrap();
        let stage_path = dir.path().join("intent-fail.part");
        let dest_path = dir.path().join("final.bin");
        std::fs::write(&dest_path, b"original-intact").unwrap();
        // The pinned file remains writable, but its original directory is gone.
        // Recovery sees no old intent. Creating the new one will fail after sync_all.
        let missing_path = dir.path().join("removed").join("intent-fail.part");
        let intent_p = commit_intent_path(&missing_path).unwrap();

        let payload = vec![0x5Au8; 64 * 1024];
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&payload);
        let mut expected_sha = [0u8; 32];
        expected_sha.copy_from_slice(ctx.finish().as_ref());

        let stage_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&stage_path)
                .unwrap(),
        );
        let rename_called = Arc::new(AtomicBool::new(false));
        let rename_called_cb = Arc::clone(&rename_called);
        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let bind_token = [0x71u8; 32];
        let cb0 = [0x72u8; 32];
        let blk = 64 * 1024u32;

        let commit_cb: CommitAtomicFn = Arc::new(move |_f, _s, _d, _fence| {
            rename_called_cb.store(true, Ordering::Release);
            Ok(())
        });
        let ok_auth: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let owner_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "tx-intent-fault".into(),
                transfer_generation: 961,
                start_offset: 0,
                total_size: payload.len() as u64,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: 1024 * 1024,
                bind_token,
                std_file: stage_file,
                staging_path: missing_path,
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                commit_fn: commit_cb,
                revalidate_auth: ok_auth,
                cancel: CancellationToken::new(),
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_UPLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 961, 0),
            &bp,
        )
        .await
        .unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        write_frame(
            &mut cli0,
            &FrameHeader::new(
                FrameType::Data,
                DATA_FLAG_FINAL_BLOCK,
                payload.len() as u32,
                961,
                0,
            ),
            &payload,
        )
        .await
        .unwrap();
        let _ = read_frame_into(&mut cli0, blk, &mut rbuf).await.unwrap();
        let ep = EndPayload {
            total_lanes: 1,
            whole_sha256: expected_sha,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(
                FrameType::End,
                END_FLAG_HAS_WHOLE_SHA256,
                ep.len() as u32,
                961,
                payload.len() as u64,
            ),
            &ep,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("intent write fault after sync_all MUST fail commit cleanly");
        assert_eq!(err.0, AbortCode::IoError);
        assert!(err.1.starts_with("commit intent write failed:"), "{err:?}");
        assert!(!intent_p.exists());
        assert_eq!(std::fs::read(&stage_path).unwrap(), payload);
        assert!(!rename_called.load(Ordering::Acquire));
        assert_eq!(std::fs::read(&dest_path).unwrap(), b"original-intact");
    }

    #[tokio::test]
    async fn download_owner_preserves_originating_checkpoint_io_error_over_dispatcher_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src.bin");
        let blk = 64 * 1024usize;
        let total = blk * 16; // 1 MiB
        let mut data = vec![0u8; total];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 29 + 7) & 0xff) as u8;
        }
        std::fs::write(&src_path, &data).unwrap();
        let src_file = Arc::new(std::fs::File::open(&src_path).unwrap());

        // Point `durable_progress_path` at a non-existent directory so feedback DURABLE persistence
        // fails with `AbortCode::IoError` while the dispatcher is still paused on window credit!
        let bad_prog_path = dir
            .path()
            .join("missing-dir-no-parent")
            .join("progress.json");

        let (mut cli0, srv0) = tokio::io::duplex(256 * 1024);
        let bind_token = [0x81u8; 32];
        let cb0 = [0x82u8; 32];

        let ok_auth: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let owner_task = tokio::spawn(run_download_owner_on_streams(
            DownloadOwnerConfig {
                transfer_generation: 962,
                start_offset: 0,
                total_size: total as u64,
                block_size: blk as u32,
                window_bytes: (blk * 2) as u64, // tight window so dispatcher pauses waiting for WRITTEN
                bind_token,
                std_file: src_file,
                durable_progress_path: Some(bad_prog_path),
                revalidate_auth: ok_auth,
                cancel: CancellationToken::new(),
            },
            vec![BoundLaneTransport {
                expected_lane_index: 0,
                expected_lane_count: 1,
                expected_channel_binding: cb0,
                stream: srv0,
            }],
        ));

        let bp = BindPayload {
            op: BULK_V3_OP_DOWNLOAD,
            lane_index: 0,
            lane_count: 1,
            block_size: blk as u32,
            bind_token,
            channel_binding: cb0,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Bind, 0, bp.len() as u32, 962, 0),
            &bp,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();
        let mut rbuf = Vec::new();
        let _ = read_frame_into(&mut cli0, blk as u32, &mut rbuf)
            .await
            .unwrap();

        // Read first block, compute valid SHA-256 snapshot for offset = blk, and send DURABLE
        // WITHOUT sending WRITTEN so the dispatcher stays suspended in the credit wait!
        let h1 = read_frame_into(&mut cli0, blk as u32, &mut rbuf)
            .await
            .unwrap();
        assert_eq!(h1.frame_type, FrameType::Data);
        assert_eq!(h1.file_offset, 0);
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        ctx.update(&rbuf);
        let mut sha1 = [0u8; 32];
        sha1.copy_from_slice(ctx.finish().as_ref());
        let dp = DurablePayload {
            verified_offset: blk as u64,
            sha256: sha1,
        }
        .encode();
        write_frame(
            &mut cli0,
            &FrameHeader::new(FrameType::Durable, 0, dp.len() as u32, 962, blk as u64),
            &dp,
        )
        .await
        .unwrap();
        cli0.flush().await.unwrap();

        let err = owner_task
            .await
            .unwrap()
            .expect_err("durable progress persistence failure MUST fail download owner");
        assert_eq!(
            err.0,
            AbortCode::IoError,
            "originating checkpoint persistence IoError MUST NOT be masked by dispatcher Cancelled (got {err:?})"
        );
    }

    #[tokio::test]
    async fn end_to_end_v3_per_lane_failover_drains_and_commits_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("src-failover.bin");
        let stage_dir = dir.path().join(".mh-stage-failover");
        std::fs::create_dir(&stage_dir).unwrap();
        let stage_path = stage_dir.join("data.part");
        let dest_path = dir.path().join("dst-failover.bin");

        let blk = BULK_V3_CONSTRAINED_BLOCK_SIZE;
        let total = u64::from(blk) * 6;
        let mut payload = vec![0u8; total as usize];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 37) % 251) as u8;
        }
        std::fs::write(&src_path, &payload).unwrap();
        let expected_sha = sha256(&payload);

        let dst_file = Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(true)
                .open(&stage_path)
                .unwrap(),
        );
        let bind_token = [0x88u8; 32];
        let (c1, s1) = tokio::io::duplex(128 * 1024);

        // Wrap lane 0 in a fault-injecting pipe that cuts lane 0 cleanly mid-transfer
        // (after ~80 KiB — right after BIND + mid-block-0!) while lane 1 stays healthy.
        let (c0_proxy, c0_inner) = tokio::io::duplex(128 * 1024);
        let (s0_inner, s0_proxy) = tokio::io::duplex(128 * 1024);
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut cr, mut cw) = tokio::io::split(c0_inner);
            let (mut sr, mut sw) = tokio::io::split(s0_inner);
            let up = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut forwarded = 0usize;
                while let Ok(n) = cr.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    forwarded += n;
                    if forwarded > 80 * 1024 {
                        break; // Simulate sudden mid-transfer TCP drop on lane 0!
                    }
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let dn = tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sr.read(&mut buf).await {
                    if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let _ = up.await;
            dn.abort();
        });

        let auth_ok: AuthRevalidateFn =
            Arc::new(|| Box::pin(async { Ok(Instant::now() + Duration::from_secs(15)) }));
        let commit_fn: CommitAtomicFn = Arc::new(|f, src, dst, fence| {
            fence().map_err(|_| CommitError::RevokedBeforeRename)?;
            drop(f);
            std::fs::rename(src, dst)
                .map_err(|_| CommitError::RenameFailed(StatusCode::Failure))
        });

        let srv_task = tokio::spawn(run_upload_owner_on_streams(
            UploadOwnerConfig {
                transfer_id: "aa".repeat(16),
                transfer_generation: 808,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                max_reorder_ram_bytes: blk as usize * 2,
                bind_token,
                std_file: dst_file,
                staging_path: stage_path,
                commit_dest_path: Some(dest_path.clone()),
                commit_mode: 0o644,
                commit_mtime_secs: 0,
                cancel: CancellationToken::new(),
                revalidate_auth: auth_ok,
                commit_fn,
            },
            vec![
                BoundLaneTransport {
                    expected_lane_index: 0,
                    expected_lane_count: 2,
                    expected_channel_binding: [0x20; 32],
                    stream: s0_proxy,
                },
                BoundLaneTransport {
                    expected_lane_index: 1,
                    expected_lane_count: 2,
                    expected_channel_binding: [0x21; 32],
                    stream: s1,
                },
            ],
        ));

        let src_file = Arc::new(std::fs::File::open(&src_path).unwrap());
        let cli_res = match meshharbor_cli::cpcmd::cp::bulk_v3_client::run_v3_upload_on_lanes(
            meshharbor_cli::cpcmd::cp::bulk_v3_client::V3UploadParams {
                transfer_generation: 808,
                start_offset: 0,
                total_size: total,
                block_size: blk,
                window_bytes: u64::from(blk) * 4,
                bind_token,
                std_file: src_file,
                hasher: meshharbor_cli::cpcmd::cp::pipeline::FastSha256::new(),
                pre_end_verify: None,
                progress_bytes: None,
                checkpoint_tx: None,
            },
            vec![
                meshharbor_cli::cpcmd::cp::bulk_v3_client::OpenedV3Lane {
                    flow_id: "e2e-l0".into(),
                    lane_index: 0,
                    lane_count: 2,
                    channel_binding: [0x20; 32],
                    stream: c0_proxy,
                },
                meshharbor_cli::cpcmd::cp::bulk_v3_client::OpenedV3Lane {
                    flow_id: "e2e-l1".into(),
                    lane_index: 1,
                    lane_count: 2,
                    channel_binding: [0x21; 32],
                    stream: c1,
                },
            ],
        )
        .await
        {
            Ok(v) => v,
            Err((_, _, e)) => {
                let srv_res = srv_task.await;
                panic!("client V3 failover upload must succeed cleanly: cli={e:?}, srv={srv_res:?}");
            }
        };

        let srv_out = srv_task
            .await
            .unwrap()
            .expect("server V3 upload owner must commit cleanly after single-lane failover");
        assert!(cli_res.2, "client must observe COMMITTED");
        assert!(srv_out.committed, "server must commit atomically");
        assert_eq!(srv_out.whole_sha256, expected_sha);
        assert_eq!(std::fs::read(&dest_path).unwrap(), payload);
    }
}
