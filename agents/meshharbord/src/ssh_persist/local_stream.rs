// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Dedicated binary streaming LocalAPI hub (`/api/local/session/stream`) and
//! E2EE browser-to-agent remote stream bridge.
//!
//! Guarantees:
//! - Strictly isolated from HTTP request/response `localapi_pool` retry connections.
//! - Dedicated cancel-safe IPC reader task per connection (`Board A F12`, `Board C #8`):
//!   `read_raw_frame` NEVER runs inside `tokio::select!`.
//! - Bounded pending input queue with monotonic byte offsets (`Board A F1`, `Board C #9`):
//!   serializes in-flight writes and retains/retries on `WriteInFlight`/`OutOfOrderGap`
//!   without ever dropping accepted input bytes; reserves bytes in `NodeResourceBroker`.
//! - Authoritative `PrepareReconnect` + `CommitReconnect` on `WriterOccupied` initializing
//!   input offset from the host's `confirmed_input_offset` (`Board A F13`).
//! - Targeted `SessionStreamControl::LeaseGrant` delivered ONLY to the stream owning the
//!   matching `recipient_binding_id` or pending quiescence grant (`Board A F2`, `F14`, `Board C #5`).
//! - Subscribe-before-snapshot ordering with overlap deduplication, explicit `OutputOverflow`
//!   recovery, and bounded final-output drain before `Close` (`Board A F9`).
//! - Epoch-fenced lease cache (`Board A F7`) preventing late async completions from mutating
//!   a newer account epoch's cache.
//! - End-to-end `P-256 ECDH + HKDF-SHA256 + AES-256-GCM` encryption on remote browser relay
//!   streams (`Board A F16`, `Board B #7`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use meshharbor_node_core::session::WriterLease;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tunnel_core::localapi::session_stream::{
    DEFAULT_INITIAL_CREDIT_BYTES, HostStreamFlowController, MAX_HOST_PENDING_OUTPUT_BYTES,
    SessionStreamControl, SessionStreamError, SessionStreamFrame, SessionStreamFrameKind,
    SessionStreamHello, SessionStreamReady, SessionStreamRole, SnapshotBarrierPayload,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Bounded grace period waiting for the client to replenish credits / ack a barrier
/// after PTY exit before explicitly failing final output delivery (`Board A F9`).
const FINAL_EXIT_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// Maximum buffered pending input bytes per stream when `NodeResourceBroker` cap is larger.
const DEFAULT_MAX_PENDING_INPUT_BYTES: usize = 256 * 1024;

/// Maximum server-verified remote session grants retained concurrently per target hub.
const MAX_REMOTE_SESSION_GRANTS: usize = 512;

/// Maximum used grant nonces tracked for replay prevention per target hub.
const MAX_USED_GRANT_NONCES: usize = 4_096;

/// Anti-replay retention window for signed active-stream migration nonces past the 60s
/// initial admission grant TTL (`Board A R7-A3`).
const MIGRATION_GRANT_NONCE_TTL_MS: u64 = 3_600_000;

/// Maximum concurrent active remote stream authorization records held per target hub (`Board A R7-A3`).
const MAX_ACTIVE_REMOTE_STREAM_AUTHS: usize = 2_048;

/// Maximum revoked grant IDs retained per target hub (`Board A R7-A3`).
const MAX_REVOKED_GRANTS: usize = 4_096;

/// Lifetime of an ephemeral Ed25519 keypair prepared by `POST /api/local/session/remote-grant/prepare`
/// awaiting binding with a user-authenticated server grant (`Board A N4`).
const PREPARED_OUTBOUND_GRANT_TTL_MS: u64 = 120_000;

/// Maximum concurrent prepared outbound grant keypairs held per daemon hub.
const MAX_PREPARED_OUTBOUND_GRANTS: usize = 256;

/// Canonical error detail emitted whenever host IPC reaches EOF or transport error
/// without delivering an authoritative `SessionHostEventPush::Exited` frame (`Board A F9`).
pub(crate) const IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL: &str =
    "incomplete_final_output_delivery: ipc_eof_without_exit_confirmation";

/// Classify whether terminal close on a session stream represents a verified clean exit
/// (`None`) or an incomplete/unconfirmed exit requiring an explicit `Error` frame (`Some(detail)`).
///
/// Guarantees (`Board A F9`):
/// - Clean `session_exited` is permitted ONLY when an authoritative `SessionHostEventPush::Exited`
///   arrived AND its `incomplete_drain` flag was `false`!
/// - IPC EOF or transport error without prior `Exited` ALWAYS returns
///   `Some(IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL)`.
pub(crate) const fn classify_terminal_exit(
    received_authoritative_exit: bool,
    host_incomplete_drain: bool,
) -> Option<&'static str> {
    if !received_authoritative_exit {
        Some(IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL)
    } else if host_incomplete_drain {
        Some("incomplete_final_output_delivery: host_drain_incomplete")
    } else {
        None
    }
}

/// Live stream telemetry signal fed into the daemon's `SessionCarrierSupervisor` (`P1 #7`, `F6`).
#[derive(Debug, Clone)]
pub enum CarrierStreamSignal {
    InputDispatched {
        session_id: Uuid,
        bytes: u64,
    },
    InputAcked {
        session_id: Uuid,
        written_offset: u64,
        rtt_ms: f64,
    },
    AppBackpressure {
        session_id: Uuid,
        credits_zero: bool,
        quiescence_pending: bool,
    },
}

pub type CarrierSignalHook = Arc<dyn Fn(CarrierStreamSignal) + Send + Sync>;

/// Events pushed into an active streaming client (used for explicit snapshot barriers
/// or synthetic hub injection in tests on top of a live session).
#[derive(Debug, Clone)]
pub enum LocalStreamBackendEvent {
    Output {
        start_offset: u64,
        bytes: Vec<u8>,
    },
    SnapshotBarrier(SnapshotBarrierPayload),
}

/// Handle returned to session producers / tests for feeding output & snapshot barriers
/// into one connected streaming client.
#[derive(Debug, Clone)]
pub struct LocalStreamProducerHandle {
    tx: mpsc::Sender<LocalStreamBackendEvent>,
}

impl LocalStreamProducerHandle {
    pub async fn send_output(&self, start_offset: u64, bytes: Vec<u8>) -> bool {
        self.tx
            .send(LocalStreamBackendEvent::Output {
                start_offset,
                bytes,
            })
            .await
            .is_ok()
    }

    pub fn try_send_output(&self, start_offset: u64, bytes: Vec<u8>) -> bool {
        self.tx
            .try_send(LocalStreamBackendEvent::Output {
                start_offset,
                bytes,
            })
            .is_ok()
    }

    pub async fn send_snapshot_barrier(&self, payload: SnapshotBarrierPayload) -> bool {
        self.tx
            .send(LocalStreamBackendEvent::SnapshotBarrier(payload))
            .await
            .is_ok()
    }
}

/// Server-authenticated overlay peer network-ACL record populated exclusively from
/// authoritative server-delivered netmap/ACL updates (`Board A N4`).
///
/// NOTE: Network reachability / overlay ACL is a necessary precondition, NOT sufficient for
/// interactive session authorization — every remote QUIC session RPC MUST ALSO present a
/// cryptographically signed proof of a server-delivered account-level [`RemoteSessionGrant`]!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedRemotePeer {
    pub tenant_id: meshharbor_id::ObjectId,
    pub peer_agent_id: meshharbor_id::ObjectId,
    /// Whether overlay ACL / netmap policy authorizes inbound SSH/session traffic from this peer.
    pub ssh_allowed: bool,
}

/// Server-delivered account-level SSH session grant registered on the target daemon when
/// `ServerMsg::SshGrant` is admitted (`Board A N4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSessionGrant {
    pub grant_id: String,
    pub tenant_id: meshharbor_id::ObjectId,
    /// Immutable server-verified account principal ID (NEVER derived from peer device ID).
    pub principal_id: String,
    /// Server-delivered OpenSSH `ssh-ed25519` public key bound to the controlling caller.
    pub public_key: String,
    pub expires_at_ms: u64,
    pub resume_allowed: bool,
    pub one_command: bool,
}

/// Cryptographic proof attached to every outbound remote QUIC session RPC (`Open`, `Control`,
/// `Stream`), proving possession of the ephemeral Ed25519 private key bound to `grant_id`
/// (`Board A N4`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RemoteSessionGrantProof {
    pub grant_id: String,
    pub grant_sig_b64: String,
    pub grant_nonce: String,
}

/// Target-side authorization record for an already-established remote QUIC session stream
/// that passed full server-delivered `RemoteSessionGrant` verification at initial stream open
/// (`Board A R7-A3`). Permits authenticated make-before-break carrier migration past the 60s
/// initial admission grant TTL while remaining immediately revocable on grant, principal,
/// tenant, overlay ACL, or session-exit teardown!
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRemoteStreamAuth {
    pub stream_id: Uuid,
    pub session_id: Uuid,
    pub tenant_id: meshharbor_id::ObjectId,
    pub peer_agent_id: meshharbor_id::ObjectId,
    pub grant_id: String,
    pub principal_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone)]
struct ActiveRemoteStreamAuthEntry {
    auth: ActiveRemoteStreamAuth,
    session_grant_id: Option<String>,
    auth_rev_seq: u64,
    active_holders: usize,
}

/// Stream-scoped authorized outbound grant captured when a remote proxied stream opens
/// (`Board A R7-A3`). Fenced strictly to `expected_account_epoch` and owned solely by that
/// live stream so automatic carrier migrations can sign migration proofs past the 60s initial
/// admission cache TTL; dropped and zeroized immediately on stream close or account transition!
#[derive(Clone)]
pub struct StreamOwnedOutboundGrant {
    expected_account_epoch: u64,
    tenant_id: meshharbor_id::ObjectId,
    local_agent_id: meshharbor_id::ObjectId,
    grant_id: String,
    pkcs8_der: Zeroizing<Vec<u8>>,
    expires_at_ms: u64,
}

impl StreamOwnedOutboundGrant {
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    pub fn expected_account_epoch(&self) -> u64 {
        self.expected_account_epoch
    }

    /// Sign a fresh anti-replay migration proof for `(stream_id, session_id)`, failing closed
    /// immediately if `hub.account_epoch()` has advanced past `expected_account_epoch`!
    pub fn sign_migration_proof(
        &self,
        hub: &LocalSessionStreamHub,
        stream_id: Uuid,
        session_id: Uuid,
    ) -> Result<RemoteSessionGrantProof, (&'static str, String)> {
        if hub.account_epoch() != self.expected_account_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before signing stream migration proof".to_string(),
            ));
        }
        let nonce = Uuid::new_v4().simple().to_string();
        sign_remote_stream_migration_proof(
            self.pkcs8_der.as_slice(),
            &self.grant_id,
            self.local_agent_id,
            self.tenant_id,
            stream_id,
            session_id,
            &nonce,
        )
        .map_err(|e| ("remote_grant_signing_failed", e))
    }

    /// Sign a standard unexpired `"stream"` admission proof for mixed-revision migration
    /// toward peers that have not advertised post-expiry migration proof support (`Board C P1-2`).
    pub fn sign_unexpired_stream_proof(
        &self,
        hub: &LocalSessionStreamHub,
        now_ms: u64,
    ) -> Result<RemoteSessionGrantProof, (&'static str, String)> {
        if hub.account_epoch() != self.expected_account_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before signing legacy stream proof".to_string(),
            ));
        }
        if now_ms >= self.expires_at_ms {
            return Err((
                "remote_session_grant_required",
                "legacy target requires an unexpired admission grant for stream migration"
                    .to_string(),
            ));
        }
        let nonce = Uuid::new_v4().simple().to_string();
        sign_remote_session_grant_proof(
            self.pkcs8_der.as_slice(),
            &self.grant_id,
            self.local_agent_id,
            self.tenant_id,
            "stream",
            &nonce,
        )
        .map_err(|e| ("remote_grant_signing_failed", e))
    }
}

#[derive(Clone)]
struct CachedOutboundSessionGrant {
    grant_id: String,
    pkcs8_der: Zeroizing<Vec<u8>>,
    expires_at_ms: u64,
}

#[derive(Clone)]
struct PreparedOutboundSessionGrant {
    account_epoch: u64,
    principal_id: String,
    pkcs8_der: Zeroizing<Vec<u8>>,
    expires_at_ms: u64,
}

/// Real-time revocation notice broadcast to every active remote QUIC session stream
/// so revoking a grant, principal, or tenant immediately tears down already-established
/// remote sessions (`Board A R6-A2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRevocationNotice {
    Grant {
        grant_id: String,
    },
    Principal {
        tenant_id: meshharbor_id::ObjectId,
        principal_id: String,
    },
    Tenant {
        tenant_id: meshharbor_id::ObjectId,
    },
}

impl GrantRevocationNotice {
    pub fn matches(
        &self,
        tenant_id: meshharbor_id::ObjectId,
        principal_id: &str,
        grant_id: &str,
    ) -> bool {
        match self {
            Self::Grant { grant_id: gid } => {
                !gid.is_empty() && gid.eq_ignore_ascii_case(grant_id.trim())
            }
            Self::Principal {
                tenant_id: tid,
                principal_id: pid,
            } => *tid == tenant_id && pid == principal_id.trim(),
            Self::Tenant { tenant_id: tid } => *tid == tenant_id,
        }
    }
}

/// Build the unambiguous canonical signing transcript for remote QUIC session grant proofs
/// (`Board A N4`):
/// `b"meshharbor-remote-session-grant:" || len_prefixed(grant_id, peer_agent_id, tenant_id, action, nonce)`.
pub fn build_remote_session_grant_transcript(
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    action: &str,
    nonce: &str,
) -> Vec<u8> {
    let peer_hex = peer_agent_id.to_hex();
    let tenant_hex = tenant_id.to_hex();
    let fields: [&[u8]; 5] = [
        grant_id.as_bytes(),
        peer_hex.as_bytes(),
        tenant_hex.as_bytes(),
        action.as_bytes(),
        nonce.as_bytes(),
    ];
    let prefix = b"meshharbor-remote-session-grant:";
    let total_len = prefix.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(prefix);
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Sign a canonical remote QUIC session grant transcript with the ephemeral Ed25519 PKCS#8
/// private key associated with `grant_id` (`Board A N4`).
pub fn sign_remote_session_grant_proof(
    pkcs8_der: &[u8],
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    action: &str,
    nonce: &str,
) -> Result<RemoteSessionGrantProof, String> {
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8_der)
        .map_err(|_| "invalid Ed25519 PKCS#8 keypair for remote session grant".to_string())?;
    let transcript =
        build_remote_session_grant_transcript(grant_id, peer_agent_id, tenant_id, action, nonce);
    let sig = kp.sign(&transcript);
    Ok(RemoteSessionGrantProof {
        grant_id: grant_id.to_string(),
        grant_sig_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        grant_nonce: nonce.to_string(),
    })
}

/// Verify an Ed25519 grant proof signature against the server-delivered OpenSSH `ssh-ed25519`
/// public key (`Board A N4`).
pub fn verify_remote_session_grant_signature(
    openssh_public_key: &str,
    grant_sig_b64: &str,
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    action: &str,
    nonce: &str,
) -> Result<(), String> {
    let raw_pub = crate::ssh_origin::parse_openssh_ed25519_public_key(openssh_public_key)?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(grant_sig_b64.trim())
        .map_err(|e| format!("invalid base64 grant signature: {e}"))?;
    if sig_bytes.len() != 64 {
        return Err(format!(
            "invalid Ed25519 signature length: expected 64, got {}",
            sig_bytes.len()
        ));
    }
    let transcript =
        build_remote_session_grant_transcript(grant_id, peer_agent_id, tenant_id, action, nonce);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &raw_pub)
        .verify(&transcript, &sig_bytes)
        .map_err(|_| "Ed25519 remote session grant signature verification failed".to_string())
}

/// Build the domain-separated canonical signing transcript for active-stream carrier migration
/// proofs (`Board A R7-A3`):
/// `b"meshharbor-remote-stream-migration:" || len_prefixed(grant_id, peer_agent_id, tenant_id, stream_id, session_id, nonce)`.
pub fn build_remote_stream_migration_transcript(
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    stream_id: Uuid,
    session_id: Uuid,
    nonce: &str,
) -> Vec<u8> {
    let peer_hex = peer_agent_id.to_hex();
    let tenant_hex = tenant_id.to_hex();
    let stream_str = stream_id.to_string();
    let session_str = session_id.to_string();
    let fields: [&[u8]; 6] = [
        grant_id.as_bytes(),
        peer_hex.as_bytes(),
        tenant_hex.as_bytes(),
        stream_str.as_bytes(),
        session_str.as_bytes(),
        nonce.as_bytes(),
    ];
    let prefix = b"meshharbor-remote-stream-migration:";
    let total_len = prefix.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(prefix);
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

/// Sign a canonical active-stream migration proof with the stream-owned ephemeral Ed25519
/// PKCS#8 private key (`Board A R7-A3`).
pub fn sign_remote_stream_migration_proof(
    pkcs8_der: &[u8],
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    stream_id: Uuid,
    session_id: Uuid,
    nonce: &str,
) -> Result<RemoteSessionGrantProof, String> {
    let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8_der)
        .map_err(|_| "invalid Ed25519 PKCS#8 keypair for stream migration".to_string())?;
    let transcript = build_remote_stream_migration_transcript(
        grant_id,
        peer_agent_id,
        tenant_id,
        stream_id,
        session_id,
        nonce,
    );
    let sig = kp.sign(&transcript);
    Ok(RemoteSessionGrantProof {
        grant_id: grant_id.to_string(),
        grant_sig_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        grant_nonce: nonce.to_string(),
    })
}

/// Verify an Ed25519 active-stream migration proof signature against the `ActiveRemoteStreamAuth`'s
/// server-delivered OpenSSH `ssh-ed25519` public key (`Board A R7-A3`).
#[allow(clippy::too_many_arguments)]
pub fn verify_remote_stream_migration_signature(
    openssh_public_key: &str,
    grant_sig_b64: &str,
    grant_id: &str,
    peer_agent_id: meshharbor_id::ObjectId,
    tenant_id: meshharbor_id::ObjectId,
    stream_id: Uuid,
    session_id: Uuid,
    nonce: &str,
) -> Result<(), String> {
    let raw_pub = crate::ssh_origin::parse_openssh_ed25519_public_key(openssh_public_key)?;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(grant_sig_b64.trim())
        .map_err(|e| format!("invalid base64 migration grant signature: {e}"))?;
    if sig_bytes.len() != 64 {
        return Err(format!(
            "invalid Ed25519 migration signature length: expected 64, got {}",
            sig_bytes.len()
        ));
    }
    let transcript = build_remote_stream_migration_transcript(
        grant_id,
        peer_agent_id,
        tenant_id,
        stream_id,
        session_id,
        nonce,
    );
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &raw_pub)
        .verify(&transcript, &sig_bytes)
        .map_err(|_| "Ed25519 remote stream migration signature verification failed".to_string())
}

struct SubscriberSlot {
    tx: mpsc::Sender<LocalStreamBackendEvent>,
    overflowed: Arc<AtomicBool>,
    overflow_notify: Arc<Notify>,
}

#[derive(Debug, Clone)]
struct PreparedHandoffBinding {
    session_id: Uuid,
    host_incarnation: Uuid,
    handoff_id: Uuid,
    recipient_binding_id: Uuid,
    bound_stream_id: Option<Uuid>,
}

#[derive(Debug)]
struct EpochFencedLeaseCache {
    epoch: u64,
    principal_id: String,
    leases: HashMap<(Uuid, Uuid), WriterLease>,
    prepared_handoff_bindings: Vec<PreparedHandoffBinding>,
}

/// Process-local hub coordinating dedicated binary `/api/local/session/stream` connections.
pub struct LocalSessionStreamHub {
    account_epoch: AtomicU64,
    epoch_tx: watch::Sender<u64>,
    active_streams: AtomicUsize,
    session_producers: Mutex<HashMap<Uuid, Vec<SubscriberSlot>>>,
    staged_events: Mutex<HashMap<Uuid, Vec<LocalStreamBackendEvent>>>,
    /// Epoch-fenced writer leases & single-claim prepared handoff recipient bindings (`Board A F7`, `F14`).
    lease_cache: Mutex<EpochFencedLeaseCache>,
    /// Remote peer writer leases cached strictly per `(session_id, host_incarnation, caller_principal_id)`
    /// for authoritative QUIC `PrepareReconnect` + `CommitReconnect` (`Board A F13`, `N4`).
    remote_leases: Mutex<HashMap<(Uuid, Uuid, String), WriterLease>>,
    carrier_hook: Mutex<Option<CarrierSignalHook>>,
    /// Enrolled local `agent_id` for remote target routing detection (`Board A F6`, `Board C #2`).
    local_agent_id: Mutex<Option<String>>,
    /// Enrolled local `tenant_id` for remote QUIC peer tenant verification (`Board A N4`).
    local_tenant_id: Mutex<Option<String>>,
    /// Active local principal ID (synchronized on startup and every account transition).
    active_principal_id: Mutex<String>,
    /// Whether this node permits inbound remote SSH/session management (`Board A N4`).
    remote_ssh_enabled: AtomicBool,
    /// Authoritative map of server-verified overlay peers keyed by `(tenant_id, peer_agent_id)`,
    /// populated exclusively from live server-delivered netmap/ACL updates (`Board A N4`).
    /// Strictly FAIL CLOSED when empty: unlisted peers are ALWAYS rejected (`403 Forbidden`).
    authorized_remote_peers:
        Mutex<HashMap<(meshharbor_id::ObjectId, meshharbor_id::ObjectId), AuthorizedRemotePeer>>,
    /// Server-verified account-level SSH grants delivered via `ServerMsg::SshGrant` keyed by
    /// `grant_id` (`Board A N4`). Strictly required for ALL inbound remote QUIC session RPCs!
    remote_session_grants: Mutex<HashMap<String, RemoteSessionGrant>>,
    /// Active established remote QUIC streams authorized past the 60s initial admission TTL
    /// solely for make-before-break migration of their own `(stream_id, session_id)`, keyed by
    /// `stream_id` and purged immediately on grant/principal/tenant revocation or exit (`Board A R7-A3`).
    active_remote_stream_auths: Mutex<HashMap<Uuid, ActiveRemoteStreamAuthEntry>>,
    /// Monotonic revocation sequence eliminating wall-clock ties between revocation and admission (`Board A R7-A3`).
    revocation_seq: AtomicU64,
    /// Explicitly revoked `grant_id`s mapped to revocation sequence (`Board A R7-A3`).
    revoked_grant_ids: Mutex<HashMap<String, u64>>,
    /// Explicitly revoked `(tenant_id, principal_id)`s mapped to revocation sequence (`Board A R7-A3`).
    revoked_principals: Mutex<HashMap<(meshharbor_id::ObjectId, String), u64>>,
    /// Explicitly torn-down `tenant_id`s mapped to revocation sequence (`Board A R7-A3`).
    revoked_tenants: Mutex<HashMap<meshharbor_id::ObjectId, u64>>,
    /// Replay-prevention table mapping `(grant_id, grant_nonce) -> expires_at_ms` (`Board A N4`).
    used_grant_nonces: Mutex<HashMap<(String, String), u64>>,
    /// Epoch-fenced ephemeral Ed25519 keypairs prepared via
    /// `POST /api/local/session/remote-grant/prepare` awaiting user-authenticated
    /// grant binding (`Board A N4`). Purged immediately on `set_account_epoch` / logout.
    prepared_outbound_grants: Mutex<HashMap<Uuid, PreparedOutboundSessionGrant>>,
    /// Outbound controlling-side grants bound STRICTLY to
    /// `(account_epoch, target_agent_id, principal_id)` via signed-in-account `prepare` + `bind`
    /// and purged immediately on every account transition (`Board A N4`, `F7`).
    outbound_session_grants: Mutex<HashMap<(u64, String, String), CachedOutboundSessionGrant>>,
    /// Real-time grant/principal/tenant revocation broadcast channel subscribed by every
    /// active remote QUIC stream (`Board A R6-A2`).
    grant_revocation_tx: broadcast::Sender<GrantRevocationNotice>,
}

impl std::fmt::Debug for LocalSessionStreamHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSessionStreamHub")
            .field("account_epoch", &self.account_epoch())
            .field("active_streams", &self.active_stream_count())
            .finish()
    }
}

impl LocalSessionStreamHub {
    pub fn new(initial_account_epoch: u64) -> Arc<Self> {
        let (epoch_tx, _) = watch::channel(initial_account_epoch);
        let (grant_revocation_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            account_epoch: AtomicU64::new(initial_account_epoch),
            epoch_tx,
            active_streams: AtomicUsize::new(0),
            session_producers: Mutex::new(HashMap::new()),
            staged_events: Mutex::new(HashMap::new()),
            lease_cache: Mutex::new(EpochFencedLeaseCache {
                epoch: initial_account_epoch,
                principal_id: String::new(),
                leases: HashMap::new(),
                prepared_handoff_bindings: Vec::new(),
            }),
            remote_leases: Mutex::new(HashMap::new()),
            carrier_hook: Mutex::new(None),
            local_agent_id: Mutex::new(None),
            local_tenant_id: Mutex::new(None),
            active_principal_id: Mutex::new(String::new()),
            remote_ssh_enabled: AtomicBool::new(true),
            authorized_remote_peers: Mutex::new(HashMap::new()),
            remote_session_grants: Mutex::new(HashMap::new()),
            active_remote_stream_auths: Mutex::new(HashMap::new()),
            revocation_seq: AtomicU64::new(0),
            revoked_grant_ids: Mutex::new(HashMap::new()),
            revoked_principals: Mutex::new(HashMap::new()),
            revoked_tenants: Mutex::new(HashMap::new()),
            used_grant_nonces: Mutex::new(HashMap::new()),
            prepared_outbound_grants: Mutex::new(HashMap::new()),
            outbound_session_grants: Mutex::new(HashMap::new()),
            grant_revocation_tx,
        })
    }

    /// Subscribe to real-time remote grant / principal / tenant revocations (`Board A R6-A2`).
    pub fn subscribe_grant_revocations(&self) -> broadcast::Receiver<GrantRevocationNotice> {
        self.grant_revocation_tx.subscribe()
    }

    /// Broadcast a real-time grant / principal / tenant revocation notice to all active
    /// remote QUIC session streams (`Board A R6-A2`).
    pub fn broadcast_grant_revocation(&self, notice: GrantRevocationNotice) {
        let _ = self.grant_revocation_tx.send(notice);
    }

    /// Check whether a server-delivered remote session grant is still present and unexpired
    /// (used as a fail-closed check if a broadcast receiver lags under heavy revocation bursts).
    pub fn is_remote_session_grant_still_active(
        &self,
        tenant_id: meshharbor_id::ObjectId,
        principal_id: &str,
        grant_id: &str,
        now_ms: u64,
    ) -> bool {
        let gid = grant_id.trim();
        let pid = principal_id.trim();
        if gid.is_empty() || pid.is_empty() {
            return false;
        }
        let grants = self
            .remote_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        grants.get(gid).is_some_and(|g| {
            g.tenant_id == tenant_id && g.principal_id == pid && g.expires_at_ms > now_ms
        })
    }

    pub fn set_local_tenant_id(&self, tenant_id: Option<String>) {
        let cleaned = tenant_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        *self
            .local_tenant_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = cleaned;
    }

    pub fn local_tenant_id(&self) -> Option<String> {
        self.local_tenant_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_active_principal_id(&self, principal_id: &str) {
        let cleaned = principal_id.trim().to_string();
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.principal_id = cleaned.clone();
        *self
            .active_principal_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = cleaned;
    }

    pub fn active_principal_id(&self) -> String {
        self.active_principal_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_remote_ssh_enabled(&self, enabled: bool) {
        self.remote_ssh_enabled.store(enabled, Ordering::Release);
    }

    pub fn remote_ssh_enabled(&self) -> bool {
        self.remote_ssh_enabled.load(Ordering::Acquire)
    }

    /// Atomically replace the authorized remote peer set for `tenant_id` from a live
    /// server-delivered overlay netmap/ACL snapshot (`Board A N4`).
    pub fn replace_authorized_remote_peers_for_tenant(
        &self,
        tenant_id: meshharbor_id::ObjectId,
        peers: Vec<AuthorizedRemotePeer>,
    ) {
        let mut guard = self
            .authorized_remote_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(tid, _), _| *tid != tenant_id);
        for peer in peers {
            if peer.tenant_id == tenant_id {
                guard.insert((peer.tenant_id, peer.peer_agent_id), peer);
            }
        }
    }

    /// Upsert a single server-authenticated remote peer authorization record (`Board A N4`).
    pub fn upsert_authorized_remote_peer(&self, peer: AuthorizedRemotePeer) {
        self.authorized_remote_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((peer.tenant_id, peer.peer_agent_id), peer);
    }

    /// Revoke all authorized remote peers for `tenant_id` (e.g. on receive-only containment,
    /// non-retryable join refusal, or overlay runtime teardown — `Board A N4`).
    pub fn clear_authorized_remote_peers_for_tenant(&self, tenant_id: meshharbor_id::ObjectId) {
        self.authorized_remote_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(tid, _), _| *tid != tenant_id);
    }

    /// Register a server-delivered account-level `SshGrant` on this target daemon (`Board A N4`).
    ///
    /// Rejects grants with empty `grant_id`, empty `principal_id`, or unparseable OpenSSH
    /// Ed25519 public key.
    pub fn register_remote_session_grant(&self, grant: RemoteSessionGrant) {
        let gid = grant.grant_id.trim();
        let pid = grant.principal_id.trim();
        if gid.is_empty() || pid.is_empty() {
            return;
        }
        if crate::ssh_origin::parse_openssh_ed25519_public_key(&grant.public_key).is_err() {
            return;
        }
        let mut grants = self
            .remote_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if grants.len() >= MAX_REMOTE_SESSION_GRANTS {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            grants.retain(|_, g| g.expires_at_ms > now_ms);
        }
        if grants.len() >= MAX_REMOTE_SESSION_GRANTS
            && let Some(oldest_key) = grants
                .iter()
                .min_by_key(|(_, g)| g.expires_at_ms)
                .map(|(k, _)| k.clone())
        {
            grants.remove(&oldest_key);
        }
        grants.insert(
            gid.to_string(),
            RemoteSessionGrant {
                grant_id: gid.to_string(),
                principal_id: pid.to_string(),
                ..grant
            },
        );
    }

    /// Check whether an already-established remote QUIC stream still holds an unrevoked
    /// authorization record (survives past the 60s initial admission TTL while failing closed
    /// immediately on grant, principal, or tenant revocation — `Board A R7-A3`).
    pub fn is_active_remote_stream_still_authorized(
        &self,
        stream_id: Uuid,
        session_id: Uuid,
        tenant_id: meshharbor_id::ObjectId,
        principal_id: &str,
        grant_id: &str,
        session_grant_id: Option<&str>,
    ) -> bool {
        let gid = grant_id.trim();
        let pid = principal_id.trim();
        if gid.is_empty() || pid.is_empty() {
            return false;
        }
        {
            let rev_g = self
                .revoked_grant_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if rev_g.contains_key(gid)
                || session_grant_id
                    .map(str::trim)
                    .is_some_and(|sg| !sg.is_empty() && rev_g.contains_key(sg))
            {
                return false;
            }
        }
        let active = self
            .active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = active.get(&stream_id) else {
            return false;
        };
        if entry.auth.session_id != session_id
            || entry.auth.tenant_id != tenant_id
            || entry.auth.principal_id != pid
            || !entry.auth.grant_id.eq_ignore_ascii_case(gid)
        {
            return false;
        }
        let rev_p = self
            .revoked_principals
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if rev_p
            .get(&(tenant_id, pid.to_string()))
            .is_some_and(|&seq| seq > entry.auth_rev_seq)
        {
            return false;
        }
        let rev_t = self
            .revoked_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if rev_t
            .get(&tenant_id)
            .is_some_and(|&seq| seq > entry.auth_rev_seq)
        {
            return false;
        }
        true
    }

    fn record_revoked_grant_id(&self, grant_id: &str, rev_seq: u64) {
        let gid = grant_id.trim();
        if gid.is_empty() {
            return;
        }
        let mut rev = self
            .revoked_grant_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if rev.len() >= MAX_REVOKED_GRANTS
            && let Some(oldest) = rev
                .iter()
                .min_by_key(|(_, seq)| **seq)
                .map(|(k, _)| k.clone())
        {
            rev.remove(&oldest);
        }
        rev.insert(gid.to_string(), rev_seq);
    }

    /// Revoke a single server-delivered `RemoteSessionGrant` by `grant_id`, immediately purge
    /// matching [`ActiveRemoteStreamAuth`] records, and broadcast teardown to every active
    /// remote QUIC stream using it (`Board A N4`, `R6-A2`, `R7-A3`).
    pub fn revoke_remote_session_grant(&self, grant_id: &str) {
        let gid = grant_id.trim();
        if gid.is_empty() {
            return;
        }
        let rev_seq = self.revocation_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.record_revoked_grant_id(gid, rev_seq);
        self.remote_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(gid);
        self.active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, entry| {
                !entry.auth.grant_id.eq_ignore_ascii_case(gid)
                    && !entry
                        .session_grant_id
                        .as_deref()
                        .is_some_and(|sg| sg.eq_ignore_ascii_case(gid))
            });
        self.used_grant_nonces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(g, _), _| g != gid);
        self.broadcast_grant_revocation(GrantRevocationNotice::Grant {
            grant_id: gid.to_string(),
        });
    }

    /// Revoke all server-delivered `RemoteSessionGrant` records belonging to `(tenant_id, principal_id)`,
    /// immediately purge matching [`ActiveRemoteStreamAuth`] records, and broadcast teardown to all
    /// active remote QUIC streams for that principal (`Board A R6-A2`, `R7-A3`).
    pub fn revoke_remote_session_grants_for_principal(
        &self,
        tenant_id: meshharbor_id::ObjectId,
        principal_id: &str,
    ) {
        let pid = principal_id.trim();
        if pid.is_empty() {
            return;
        }
        let rev_seq = self.revocation_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.revoked_principals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((tenant_id, pid.to_string()), rev_seq);
        let mut revoked_ids = Vec::new();
        {
            let mut grants = self
                .remote_session_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            grants.retain(|gid, g| {
                let remove = g.tenant_id == tenant_id && g.principal_id == pid;
                if remove {
                    revoked_ids.push(gid.clone());
                }
                !remove
            });
        }
        {
            let mut active = self
                .active_remote_stream_auths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.retain(|_, entry| {
                let remove = entry.auth.tenant_id == tenant_id && entry.auth.principal_id == pid;
                if remove {
                    revoked_ids.push(entry.auth.grant_id.clone());
                }
                !remove
            });
        }
        for gid in &revoked_ids {
            self.record_revoked_grant_id(gid, rev_seq);
        }
        if !revoked_ids.is_empty() {
            let mut nonces = self
                .used_grant_nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            nonces.retain(|(gid, _), _| !revoked_ids.iter().any(|r| r == gid));
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(_, _, p), _| p != pid);
        self.broadcast_grant_revocation(GrantRevocationNotice::Principal {
            tenant_id,
            principal_id: pid.to_string(),
        });
    }

    /// Clear all server-delivered `RemoteSessionGrant` records for `tenant_id` (e.g. on
    /// `drop_runtime_slot` or org-wide `ServerMsg::SshRevoke`), immediately purge every
    /// [`ActiveRemoteStreamAuth`] in that tenant, and broadcast immediate teardown to every
    /// active remote QUIC stream in that tenant (`Board A N4`, `R6-A2`, `R7-A3`).
    pub fn clear_remote_session_grants_for_tenant(&self, tenant_id: meshharbor_id::ObjectId) {
        let rev_seq = self.revocation_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.revoked_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tenant_id, rev_seq);
        let mut revoked_ids = Vec::new();
        {
            let mut grants = self
                .remote_session_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            grants.retain(|gid, g| {
                let remove = g.tenant_id == tenant_id;
                if remove {
                    revoked_ids.push(gid.clone());
                }
                !remove
            });
        }
        {
            let mut active = self
                .active_remote_stream_auths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.retain(|_, entry| {
                let remove = entry.auth.tenant_id == tenant_id;
                if remove {
                    revoked_ids.push(entry.auth.grant_id.clone());
                }
                !remove
            });
        }
        for gid in &revoked_ids {
            self.record_revoked_grant_id(gid, rev_seq);
        }
        if !revoked_ids.is_empty() {
            let mut nonces = self
                .used_grant_nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            nonces.retain(|(gid, _), _| !revoked_ids.iter().any(|r| r == gid));
        }
        self.broadcast_grant_revocation(GrantRevocationNotice::Tenant { tenant_id });
    }

    /// Generate an ephemeral Ed25519 keypair stored in the epoch-fenced `prepared_outbound_grants`
    /// map (120s TTL, purged on `set_account_epoch` / logout) and return `(prepare_id, openssh_public_key)`
    /// so the signed-in CLI/Desktop user can request a user-authenticated server SSH grant (`Board A N4`).
    pub fn prepare_outbound_session_grant(
        &self,
        expected_epoch: u64,
        principal_id: &str,
        now_ms: u64,
    ) -> Result<(Uuid, String), (&'static str, String)> {
        use ring::signature::KeyPair as _;

        let pid = principal_id.trim();
        if pid.is_empty() {
            return Err((
                "unauthorized",
                "remote-grant prepare requires an authenticated local principal_id".to_string(),
            ));
        }
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before preparing remote session grant".to_string(),
            ));
        }
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| {
            (
                "internal_error",
                "failed generating ephemeral Ed25519 keypair".to_string(),
            )
        })?;
        let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| {
            (
                "internal_error",
                "failed loading generated Ed25519 keypair".to_string(),
            )
        })?;
        let public_key =
            crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                .map_err(|e| ("internal_error", e))?;

        let prepare_id = Uuid::new_v4();
        let mut prepared = self
            .prepared_outbound_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed while preparing remote session grant".to_string(),
            ));
        }
        prepared.retain(|_, g| g.account_epoch == expected_epoch && g.expires_at_ms > now_ms);
        if prepared.len() >= MAX_PREPARED_OUTBOUND_GRANTS
            && let Some(oldest) = prepared
                .iter()
                .min_by_key(|(_, g)| g.expires_at_ms)
                .map(|(&k, _)| k)
        {
            prepared.remove(&oldest);
        }
        prepared.insert(
            prepare_id,
            PreparedOutboundSessionGrant {
                account_epoch: expected_epoch,
                principal_id: pid.to_string(),
                pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
                expires_at_ms: now_ms.saturating_add(PREPARED_OUTBOUND_GRANT_TTL_MS),
            },
        );
        Ok((prepare_id, public_key))
    }

    /// Consume a prepared ephemeral Ed25519 keypair for `(expected_epoch, principal_id)` and
    /// bind it to the user-authenticated server `grant_id` in `outbound_session_grants` keyed
    /// strictly by `(account_epoch, target_agent_id, principal_id)` (`Board A N4`).
    #[allow(clippy::too_many_arguments)]
    pub fn bind_prepared_outbound_session_grant(
        &self,
        expected_epoch: u64,
        principal_id: &str,
        prepare_id: Uuid,
        target_agent_id: &str,
        grant_id: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), (&'static str, String)> {
        let pid = principal_id.trim();
        let target = target_agent_id.trim();
        let gid = grant_id.trim();
        if pid.is_empty() {
            return Err((
                "unauthorized",
                "remote-grant bind requires an authenticated local principal_id".to_string(),
            ));
        }
        if target.is_empty() || gid.is_empty() {
            return Err((
                "remote_grant_invalid",
                "remote-grant bind requires non-empty target_agent_id and grant_id".to_string(),
            ));
        }
        if expires_at_ms <= now_ms {
            return Err((
                "remote_grant_expired",
                format!("remote session grant `{gid}` is already expired"),
            ));
        }
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before binding remote session grant".to_string(),
            ));
        }

        let entry = {
            let mut prepared = self
                .prepared_outbound_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            prepared.retain(|_, g| g.account_epoch == expected_epoch && g.expires_at_ms > now_ms);
            let Some(found) = prepared.get(&prepare_id) else {
                return Err((
                    "remote_grant_prepare_not_found",
                    format!("prepared remote grant keypair `{prepare_id}` is missing or expired"),
                ));
            };
            if found.account_epoch != expected_epoch || found.principal_id != pid {
                return Err((
                    "remote_grant_prepare_mismatch",
                    "prepared remote grant keypair does not match active caller account".to_string(),
                ));
            }
            prepared.remove(&prepare_id).unwrap()
        };

        let mut cache = self
            .outbound_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed while binding remote session grant".to_string(),
            ));
        }
        cache.retain(|(ep, _, _), g| *ep == expected_epoch && g.expires_at_ms > now_ms);
        cache.insert(
            (expected_epoch, target.to_string(), pid.to_string()),
            CachedOutboundSessionGrant {
                grant_id: gid.to_string(),
                pkcs8_der: entry.pkcs8_der,
                expires_at_ms,
            },
        );
        Ok(())
    }

    /// Cache an outbound controlling-side grant strictly scoped to
    /// `(account_epoch, target_agent_id, principal_id)`. Automatically discarded if
    /// `account_epoch` has already advanced (`Board A N4`, `F7`).
    pub fn cache_outbound_session_grant(
        &self,
        expected_epoch: u64,
        principal_id: &str,
        target_agent_id: &str,
        grant_id: String,
        pkcs8_der: Vec<u8>,
        expires_at_ms: u64,
    ) -> bool {
        let target = target_agent_id.trim();
        let pid = principal_id.trim();
        if target.is_empty() || pid.is_empty() || grant_id.trim().is_empty() {
            return false;
        }
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        let mut cache = self
            .outbound_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.account_epoch.load(Ordering::Acquire) != expected_epoch {
            return false;
        }
        cache.insert(
            (expected_epoch, target.to_string(), pid.to_string()),
            CachedOutboundSessionGrant {
                grant_id: grant_id.trim().to_string(),
                pkcs8_der: Zeroizing::new(pkcs8_der),
                expires_at_ms,
            },
        );
        true
    }

    /// Obtain a server-verified [`RemoteSessionGrantProof`] for an outbound remote QUIC RPC
    /// (`Open`, `Control`, or `Stream`) signed with a fresh unique nonce (`Board A N4`).
    ///
    /// STRICTLY FAIL CLOSED — NEVER falls back to daemon-owner `ClientMsg::SshRequest`!
    /// Order of resolution:
    /// 1. Explicit caller-supplied proof (`grant_id` + `grant_sig_b64` + `grant_nonce`).
    /// 2. Unexpired epoch-fenced bound grant for THIS EXACT `(account_epoch, target_agent_id, principal_id)`.
    /// 3. Otherwise fails closed with `("remote_session_grant_required", ...)`.
    pub fn acquire_and_sign_remote_grant_proof(
        &self,
        expected_epoch: u64,
        principal_id: &str,
        target_agent_id: &str,
        action: &str,
        explicit_proof: Option<RemoteSessionGrantProof>,
    ) -> Result<RemoteSessionGrantProof, (&'static str, String)> {
        if self.account_epoch() != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before signing remote session grant proof".to_string(),
            ));
        }
        if let Some(proof) = explicit_proof
            && !proof.grant_id.trim().is_empty()
            && !proof.grant_sig_b64.trim().is_empty()
            && !proof.grant_nonce.trim().is_empty()
        {
            return Ok(RemoteSessionGrantProof {
                grant_id: proof.grant_id.trim().to_string(),
                grant_sig_b64: proof.grant_sig_b64.trim().to_string(),
                grant_nonce: proof.grant_nonce.trim().to_string(),
            });
        }
        let target = target_agent_id.trim();
        let pid = principal_id.trim();
        if target.is_empty() || pid.is_empty() {
            return Err((
                "remote_session_grant_required",
                "signed-in account remote session grant is required before forwarding to a remote target"
                    .to_string(),
            ));
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let grant = {
            let mut cache = self
                .outbound_session_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.retain(|(ep, _, _), g| *ep == expected_epoch && g.expires_at_ms > now_ms + 2_000);
            cache
                .get(&(expected_epoch, target.to_string(), pid.to_string()))
                .cloned()
        };

        let Some(grant) = grant else {
            return Err((
                "remote_session_grant_required",
                format!(
                    "no active signed-in-account remote session grant bound for target `{target}` (principal `{pid}`, epoch {expected_epoch}); prepare and bind a user-authenticated server SSH grant first"
                ),
            ));
        };

        let tenant_hex = self.local_tenant_id().ok_or_else(|| {
            (
                "remote_grant_unavailable",
                "local tenant_id is unset".to_string(),
            )
        })?;
        let local_agent_hex = self.local_agent_id().ok_or_else(|| {
            (
                "remote_grant_unavailable",
                "local agent_id is unset".to_string(),
            )
        })?;
        let tenant_oid = meshharbor_id::ObjectId::parse_str(&tenant_hex).map_err(|_| {
            (
                "remote_grant_unavailable",
                "invalid local tenant_id".to_string(),
            )
        })?;
        let local_agent_oid =
            meshharbor_id::ObjectId::parse_str(&local_agent_hex).map_err(|_| {
                (
                    "remote_grant_unavailable",
                    "invalid local agent_id".to_string(),
                )
            })?;

        let nonce = Uuid::new_v4().simple().to_string();
        sign_remote_session_grant_proof(
            grant.pkcs8_der.as_slice(),
            &grant.grant_id,
            local_agent_oid,
            tenant_oid,
            action,
            &nonce,
        )
        .map_err(|e| ("remote_grant_signing_failed", e))
    }

    /// Acquire BOTH the initial `"stream"` admission proof AND a stream-owned
    /// [`StreamOwnedOutboundGrant`] fenced to `expected_epoch` (`Board A R7-A3`).
    ///
    /// Strictly requires an unexpired bound grant in `outbound_session_grants` at initial
    /// stream open. The returned [`StreamOwnedOutboundGrant`] is held ONLY for the lifetime
    /// of that one live proxied stream so automatic carrier migration can sign migration
    /// proofs past the 60s initial admission TTL, and is dropped immediately on stream close
    /// or account epoch transition!
    pub fn acquire_stream_outbound_grant_and_proof(
        &self,
        expected_epoch: u64,
        principal_id: &str,
        target_agent_id: &str,
    ) -> Result<(RemoteSessionGrantProof, StreamOwnedOutboundGrant), (&'static str, String)> {
        if self.account_epoch() != expected_epoch {
            return Err((
                "account_epoch_changed",
                "account epoch changed before acquiring outbound stream grant".to_string(),
            ));
        }
        let target = target_agent_id.trim();
        let pid = principal_id.trim();
        if target.is_empty() || pid.is_empty() {
            return Err((
                "remote_session_grant_required",
                "signed-in account remote session grant is required before opening a remote stream"
                    .to_string(),
            ));
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        let grant = {
            let mut cache = self
                .outbound_session_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.retain(|(ep, _, _), g| *ep == expected_epoch && g.expires_at_ms > now_ms + 2_000);
            cache
                .get(&(expected_epoch, target.to_string(), pid.to_string()))
                .cloned()
        };

        let Some(grant) = grant else {
            return Err((
                "remote_session_grant_required",
                format!(
                    "no active signed-in-account remote session grant bound for target `{target}` (principal `{pid}`, epoch {expected_epoch}); prepare and bind a user-authenticated server SSH grant first"
                ),
            ));
        };

        let tenant_hex = self.local_tenant_id().ok_or_else(|| {
            (
                "remote_grant_unavailable",
                "local tenant_id is unset".to_string(),
            )
        })?;
        let local_agent_hex = self.local_agent_id().ok_or_else(|| {
            (
                "remote_grant_unavailable",
                "local agent_id is unset".to_string(),
            )
        })?;
        let tenant_oid = meshharbor_id::ObjectId::parse_str(&tenant_hex).map_err(|_| {
            (
                "remote_grant_unavailable",
                "invalid local tenant_id".to_string(),
            )
        })?;
        let local_agent_oid =
            meshharbor_id::ObjectId::parse_str(&local_agent_hex).map_err(|_| {
                (
                    "remote_grant_unavailable",
                    "invalid local agent_id".to_string(),
                )
            })?;

        let nonce = Uuid::new_v4().simple().to_string();
        let proof = sign_remote_session_grant_proof(
            grant.pkcs8_der.as_slice(),
            &grant.grant_id,
            local_agent_oid,
            tenant_oid,
            "stream",
            &nonce,
        )
        .map_err(|e| ("remote_grant_signing_failed", e))?;

        let owned = StreamOwnedOutboundGrant {
            expected_account_epoch: expected_epoch,
            tenant_id: tenant_oid,
            local_agent_id: local_agent_oid,
            grant_id: grant.grant_id,
            pkcs8_der: grant.pkcs8_der,
            expires_at_ms: grant.expires_at_ms,
        };
        Ok((proof, owned))
    }

    /// Strictly verify and authorize an inbound remote QUIC session caller against BOTH
    /// overlay peer authentication AND a server-delivered account-level [`RemoteSessionGrant`]
    /// (`Board A N4`).
    ///
    /// Enforces ALL 5 fail-closed requirements:
    /// 1. `remote_ssh_enabled == true`.
    /// 2. Authenticated `ServiceUdpDemux` `PeerBinding` (`peer_tenant_id == local_tenant_id`,
    ///    peer listed with `ssh_allowed == true` in server-delivered overlay netmap/ACL).
    /// 3. Valid, unexpired server-delivered [`RemoteSessionGrant`] matching `grant_id` and
    ///    `tenant_id`, with `resume_allowed == true`, `one_command == false`, and non-empty
    ///    server-verified `grant.principal_id`.
    /// 4. Valid Ed25519 signature over the canonical transcript binding
    ///    `(grant_id, peer_agent_id, peer_tenant_id, action, grant_nonce)` verified against
    ///    `grant.public_key`, plus atomic replay-nonce deduplication.
    /// 5. Returns STRICTLY the server-verified `grant.principal_id` (NEVER derived from
    ///    `peer_agent_id` and NEVER trusting an unverified principal string from the RPC payload!).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_authorize_remote_session_grant(
        &self,
        local_tenant_id: meshharbor_id::ObjectId,
        peer_tenant_id: meshharbor_id::ObjectId,
        peer_agent_id: meshharbor_id::ObjectId,
        action: &str,
        grant_id: &str,
        grant_sig_b64: &str,
        grant_nonce: &str,
        now_ms: u64,
    ) -> Result<String, (&'static str, String)> {
        self.verify_and_authorize_remote_session_grant_details(
            local_tenant_id,
            peer_tenant_id,
            peer_agent_id,
            action,
            grant_id,
            grant_sig_b64,
            grant_nonce,
            now_ms,
        )
        .map(|(principal, _, _)| principal)
    }

    /// Same strict verification as [`Self::verify_and_authorize_remote_session_grant`], also
    /// returning `(verified_principal_id, grant_public_key, auth_rev_seq)` so freshly admitted
    /// remote QUIC streams can register an [`ActiveRemoteStreamAuth`] record (`Board A R7-A3`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_authorize_remote_session_grant_details(
        &self,
        local_tenant_id: meshharbor_id::ObjectId,
        peer_tenant_id: meshharbor_id::ObjectId,
        peer_agent_id: meshharbor_id::ObjectId,
        action: &str,
        grant_id: &str,
        grant_sig_b64: &str,
        grant_nonce: &str,
        now_ms: u64,
    ) -> Result<(String, String, u64), (&'static str, String)> {
        if !self.remote_ssh_enabled() {
            return Err((
                "remote_ssh_disabled",
                "remote SSH/session management is disabled on this target device".to_string(),
            ));
        }
        if peer_tenant_id != local_tenant_id {
            return Err((
                "remote_tenant_mismatch",
                "remote peer tenant does not match target daemon tenant".to_string(),
            ));
        }
        if let Some(local_tid) = self.local_tenant_id()
            && !local_tid.eq_ignore_ascii_case(&peer_tenant_id.to_hex())
        {
            return Err((
                "remote_tenant_mismatch",
                "remote peer tenant does not match target hub tenant".to_string(),
            ));
        }
        {
            let peers = self
                .authorized_remote_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(entry) = peers.get(&(peer_tenant_id, peer_agent_id)) else {
                return Err((
                    "remote_peer_unauthorized",
                    format!(
                        "authenticated overlay peer {}:{} is not authorized on overlay netmap",
                        peer_tenant_id.to_hex(),
                        peer_agent_id.to_hex()
                    ),
                ));
            };
            if !entry.ssh_allowed {
                return Err((
                    "remote_peer_ssh_forbidden",
                    format!(
                        "overlay peer {} is denied inbound SSH/session access by server ACL policy",
                        peer_agent_id.to_hex()
                    ),
                ));
            }
        }

        let gid = grant_id.trim();
        if gid.is_empty() {
            return Err((
                "remote_grant_required",
                "remote session RPC requires a server-verified SshGrant proof".to_string(),
            ));
        }
        let nonce = grant_nonce.trim();
        if nonce.is_empty() || nonce.len() > 128 {
            return Err((
                "remote_grant_nonce_required",
                "remote session RPC requires a non-empty grant_nonce (<= 128 bytes)".to_string(),
            ));
        }

        let (grant, auth_rev_seq) = {
            let mut grants = self
                .remote_session_grants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let seq = self.revocation_seq.load(Ordering::Acquire);
            let Some(found) = grants.get(gid).cloned() else {
                return Err((
                    "remote_grant_not_found",
                    format!("server-verified SSH grant `{gid}` is missing or revoked on target"),
                ));
            };
            if now_ms >= found.expires_at_ms {
                grants.remove(gid);
                return Err((
                    "remote_grant_expired",
                    format!("server-verified SSH grant `{gid}` has expired"),
                ));
            }
            (found, seq)
        };

        if grant.tenant_id != peer_tenant_id {
            return Err((
                "remote_grant_tenant_mismatch",
                "server SSH grant tenant does not match authenticated overlay peer tenant"
                    .to_string(),
            ));
        }
        if !grant.resume_allowed {
            return Err((
                "remote_grant_resume_forbidden",
                format!("server SSH grant `{gid}` does not authorize persistent session resume"),
            ));
        }
        if grant.one_command {
            return Err((
                "remote_grant_one_command_forbidden",
                format!(
                    "one-command SSH grant `{gid}` is forbidden for interactive remote sessions"
                ),
            ));
        }
        let verified_principal = grant.principal_id.trim();
        if verified_principal.is_empty() {
            return Err((
                "remote_grant_principal_missing",
                format!("server SSH grant `{gid}` has no verified account principal_id"),
            ));
        }

        verify_remote_session_grant_signature(
            &grant.public_key,
            grant_sig_b64,
            gid,
            peer_agent_id,
            peer_tenant_id,
            action,
            nonce,
        )
        .map_err(|detail| ("remote_grant_signature_invalid", detail))?;

        {
            let mut used = self
                .used_grant_nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            used.retain(|_, exp| *exp > now_ms);
            let nonce_key = (gid.to_string(), nonce.to_string());
            if used.contains_key(&nonce_key) {
                return Err((
                    "remote_grant_nonce_replayed",
                    format!("replayed remote session grant nonce for grant `{gid}`"),
                ));
            }
            if used.len() >= MAX_USED_GRANT_NONCES
                && let Some(oldest_k) = used
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
            {
                used.remove(&oldest_k);
            }
            used.insert(nonce_key, grant.expires_at_ms);
        }

        Ok((
            verified_principal.to_string(),
            grant.public_key,
            auth_rev_seq,
        ))
    }

    /// Register an [`ActiveRemoteStreamAuth`] ONLY AFTER a fresh stream has passed full
    /// server-delivered `RemoteSessionGrant` verification and session ownership checks (`Board A R7-A3`).
    pub fn register_active_remote_stream_auth(
        &self,
        auth: ActiveRemoteStreamAuth,
        session_grant_id: Option<String>,
        auth_rev_seq: u64,
    ) -> Result<(), (&'static str, String)> {
        let gid = auth.grant_id.trim();
        let pid = auth.principal_id.trim();
        if gid.is_empty() || pid.is_empty() {
            return Err((
                "remote_grant_invalid",
                "active stream auth requires non-empty grant_id and principal_id".to_string(),
            ));
        }
        {
            let rev_g = self
                .revoked_grant_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if rev_g.contains_key(gid)
                || session_grant_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|sg| !sg.is_empty() && rev_g.contains_key(sg))
            {
                return Err((
                    "session_grant_revoked",
                    format!("remote session grant `{gid}` was revoked before stream registration"),
                ));
            }
        }
        {
            let rev_p = self
                .revoked_principals
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if rev_p
                .get(&(auth.tenant_id, pid.to_string()))
                .is_some_and(|&seq| seq > auth_rev_seq)
            {
                return Err((
                    "session_grant_revoked",
                    "principal was revoked before stream registration".to_string(),
                ));
            }
        }
        {
            let rev_t = self
                .revoked_tenants
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if rev_t
                .get(&auth.tenant_id)
                .is_some_and(|&seq| seq > auth_rev_seq)
            {
                return Err((
                    "session_grant_revoked",
                    "tenant grants were revoked before stream registration".to_string(),
                ));
            }
        }

        let mut active = self
            .active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = active.get_mut(&auth.stream_id) {
            if existing.auth.session_id != auth.session_id
                || existing.auth.tenant_id != auth.tenant_id
                || existing.auth.peer_agent_id != auth.peer_agent_id
                || existing.auth.principal_id != auth.principal_id
            {
                return Err((
                    "remote_stream_id_conflict",
                    "active stream_id is already registered to a different remote stream"
                        .to_string(),
                ));
            }
            // Same verified `(stream_id, session_id, tenant_id, peer_agent_id, principal_id)`
            // reopening/migrating with a freshly verified unexpired admission grant (e.g.
            // mixed-revision legacy make-before-break migration): refresh bound grant metadata
            // and increment `active_holders` cleanly (`Board C P1-2`).
            existing.auth.grant_id = auth.grant_id;
            existing.auth.public_key = auth.public_key;
            existing.auth_rev_seq = existing.auth_rev_seq.max(auth_rev_seq);
            if existing.session_grant_id.is_none() {
                existing.session_grant_id = session_grant_id;
            }
            existing.active_holders = existing.active_holders.saturating_add(1);
            return Ok(());
        }
        if active.len() >= MAX_ACTIVE_REMOTE_STREAM_AUTHS {
            active.retain(|_, e| e.active_holders > 0);
        }
        if active.len() >= MAX_ACTIVE_REMOTE_STREAM_AUTHS {
            return Err((
                "remote_stream_capacity_exceeded",
                "too many active remote stream authorizations on target".to_string(),
            ));
        }
        active.insert(
            auth.stream_id,
            ActiveRemoteStreamAuthEntry {
                auth,
                session_grant_id,
                auth_rev_seq,
                active_holders: 1,
            },
        );
        Ok(())
    }

    /// Release one active stream holder for `stream_id`; removes the [`ActiveRemoteStreamAuth`]
    /// entry immediately once `active_holders` reaches `0` (i.e. after the stream ends with no
    /// overlapping make-before-break replacement holder — `Board A R7-A3`).
    pub fn release_active_remote_stream_auth(&self, stream_id: Uuid) {
        let mut active = self
            .active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = active.get_mut(&stream_id) {
            entry.active_holders = entry.active_holders.saturating_sub(1);
            if entry.active_holders == 0 {
                active.remove(&stream_id);
            }
        }
    }

    /// Immediately purge all [`ActiveRemoteStreamAuth`] records bound to `session_id`
    /// (called when the target session exits — `Board A R7-A3`).
    pub fn purge_active_remote_stream_auths_for_session(&self, session_id: Uuid) {
        self.active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, entry| entry.auth.session_id != session_id);
    }

    /// Authorize an inbound make-before-break `SessionQuicRpcRequest::Stream` carrier migration
    /// for an already-established `(stream_id, session_id)` even after the 60s initial admission
    /// `RemoteSessionGrant` has expired (`Board A R7-A3`).
    ///
    /// Strictly enforces ALL security invariants:
    /// 1. `remote_ssh_enabled == true`.
    /// 2. Authenticated `PeerBinding` matches `local_tenant_id`, overlay netmap ACL
    ///    `ssh_allowed == true`, AND `(active.tenant_id, active.peer_agent_id)`.
    /// 3. `active_remote_stream_auths` holds an unrevoked entry for `(stream_id, session_id, proof.grant_id)`.
    /// 4. Valid Ed25519 signature against `active.public_key` over the domain-separated canonical
    ///    migration transcript with fresh anti-replay `proof.grant_nonce`.
    /// 5. Atomically increments `active_holders` under lock after re-verifying non-revocation so
    ///    make-before-break teardown of the old stream preserves authorization for future migrations!
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_authorize_remote_stream_migration(
        &self,
        local_tenant_id: meshharbor_id::ObjectId,
        peer_tenant_id: meshharbor_id::ObjectId,
        peer_agent_id: meshharbor_id::ObjectId,
        stream_id: Uuid,
        session_id: Uuid,
        proof: &RemoteSessionGrantProof,
        now_ms: u64,
    ) -> Result<String, (&'static str, String)> {
        if !self.remote_ssh_enabled() {
            return Err((
                "remote_ssh_disabled",
                "remote SSH/session management is disabled on this target device".to_string(),
            ));
        }
        if peer_tenant_id != local_tenant_id {
            return Err((
                "remote_tenant_mismatch",
                "remote peer tenant does not match target daemon tenant".to_string(),
            ));
        }
        if let Some(local_tid) = self.local_tenant_id()
            && !local_tid.eq_ignore_ascii_case(&peer_tenant_id.to_hex())
        {
            return Err((
                "remote_tenant_mismatch",
                "remote peer tenant does not match target hub tenant".to_string(),
            ));
        }
        {
            let peers = self
                .authorized_remote_peers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(entry) = peers.get(&(peer_tenant_id, peer_agent_id)) else {
                return Err((
                    "remote_peer_unauthorized",
                    format!(
                        "authenticated overlay peer {}:{} is not authorized on overlay netmap",
                        peer_tenant_id.to_hex(),
                        peer_agent_id.to_hex()
                    ),
                ));
            };
            if !entry.ssh_allowed {
                return Err((
                    "remote_peer_ssh_forbidden",
                    format!(
                        "overlay peer {} is denied inbound SSH/session access by server ACL policy",
                        peer_agent_id.to_hex()
                    ),
                ));
            }
        }

        let gid = proof.grant_id.trim();
        if gid.is_empty() {
            return Err((
                "remote_grant_required",
                "remote stream migration requires grant_id".to_string(),
            ));
        }
        let nonce = proof.grant_nonce.trim();
        if nonce.is_empty() || nonce.len() > 128 {
            return Err((
                "remote_grant_nonce_required",
                "remote stream migration requires a non-empty grant_nonce (<= 128 bytes)"
                    .to_string(),
            ));
        }
        {
            let rev_g = self
                .revoked_grant_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if rev_g.contains_key(gid) {
                return Err((
                    "session_grant_revoked",
                    format!("remote session grant `{gid}` has been revoked"),
                ));
            }
        }

        let snapshot = {
            let active = self
                .active_remote_stream_auths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(entry) = active.get(&stream_id) else {
                return Err((
                    "remote_stream_migration_unauthorized",
                    format!("no active authorized stream `{stream_id}` eligible for migration"),
                ));
            };
            if entry.auth.session_id != session_id
                || entry.auth.tenant_id != peer_tenant_id
                || entry.auth.peer_agent_id != peer_agent_id
                || !entry.auth.grant_id.eq_ignore_ascii_case(gid)
            {
                return Err((
                    "remote_stream_migration_mismatch",
                    "stream migration proof does not match active stream binding".to_string(),
                ));
            }
            entry.clone()
        };

        if let Some(ref sg) = snapshot.session_grant_id
            && self
                .revoked_grant_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(sg.trim())
        {
            return Err((
                "session_grant_revoked",
                "underlying session grant has been revoked".to_string(),
            ));
        }
        if self
            .revoked_principals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(peer_tenant_id, snapshot.auth.principal_id.clone()))
            .is_some_and(|&seq| seq > snapshot.auth_rev_seq)
        {
            return Err((
                "session_grant_revoked",
                "principal has been revoked".to_string(),
            ));
        }
        if self
            .revoked_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer_tenant_id)
            .is_some_and(|&seq| seq > snapshot.auth_rev_seq)
        {
            return Err((
                "session_grant_revoked",
                "tenant grants have been cleared".to_string(),
            ));
        }

        verify_remote_stream_migration_signature(
            &snapshot.auth.public_key,
            &proof.grant_sig_b64,
            gid,
            peer_agent_id,
            peer_tenant_id,
            stream_id,
            session_id,
            nonce,
        )
        .map_err(|detail| ("remote_grant_signature_invalid", detail))?;

        {
            let mut used = self
                .used_grant_nonces
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            used.retain(|_, exp| *exp > now_ms);
            let nonce_key = (gid.to_string(), nonce.to_string());
            if used.contains_key(&nonce_key) {
                return Err((
                    "remote_grant_nonce_replayed",
                    format!("replayed remote stream migration nonce for grant `{gid}`"),
                ));
            }
            if used.len() >= MAX_USED_GRANT_NONCES
                && let Some(oldest_k) = used
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
            {
                used.remove(&oldest_k);
            }
            used.insert(
                nonce_key,
                now_ms.saturating_add(MIGRATION_GRANT_NONCE_TTL_MS),
            );
        }

        // Re-verify active entry + increment holder count atomically to eliminate TOCTOU races
        // with concurrent revocation or teardown!
        let mut active = self
            .active_remote_stream_auths
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(entry) = active.get_mut(&stream_id) else {
            return Err((
                "session_grant_revoked",
                format!("active stream `{stream_id}` was revoked or closed during migration"),
            ));
        };
        if entry.auth != snapshot.auth || entry.auth_rev_seq != snapshot.auth_rev_seq {
            return Err((
                "remote_stream_migration_mismatch",
                "active stream binding changed during migration".to_string(),
            ));
        }
        entry.active_holders = entry.active_holders.saturating_add(1);
        Ok(entry.auth.principal_id.clone())
    }

    /// Cache an authoritative writer lease for a remote peer principal (`Board A F13`).
    pub fn record_remote_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        principal_id: &str,
        lease: WriterLease,
    ) {
        let p = principal_id.trim();
        if p.is_empty() {
            return;
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((session_id, host_incarnation, p.to_string()), lease);
    }

    pub fn lookup_remote_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        principal_id: &str,
        expected_writer_gen: u64,
    ) -> Option<WriterLease> {
        let p = principal_id.trim();
        if p.is_empty() {
            return None;
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(session_id, host_incarnation, p.to_string()))
            .filter(|l| l.writer_gen == expected_writer_gen)
            .cloned()
    }

    pub fn clear_remote_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        principal_id: &str,
    ) {
        let p = principal_id.trim();
        if p.is_empty() {
            return;
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(session_id, host_incarnation, p.to_string()));
    }

    pub fn set_local_agent_id(&self, agent_id: Option<String>) {
        let cleaned = agent_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        *self
            .local_agent_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = cleaned;
    }

    pub fn local_agent_id(&self) -> Option<String> {
        self.local_agent_id
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns `true` when `requested_agent_id` is non-empty, this daemon knows its own
    /// enrolled `local_agent_id`, and the two differ (requiring authenticated remote routing).
    pub fn is_remote_target_agent(&self, requested_agent_id: &str) -> bool {
        let req = requested_agent_id.trim();
        if req.is_empty() {
            return false;
        }
        let Some(local) = self.local_agent_id() else {
            return false;
        };
        !local.eq_ignore_ascii_case(req)
    }

    pub fn account_epoch(&self) -> u64 {
        self.account_epoch.load(Ordering::Acquire)
    }

    pub fn subscribe_account_epoch(&self) -> watch::Receiver<u64> {
        self.epoch_tx.subscribe()
    }

    /// Atomically advance local `(principal_id, account_epoch)` under one lock, fencing the
    /// lease cache against BOTH epoch and principal, disconnecting all live streams from prior
    /// epochs, and purging cached leases, prepared bindings, and outbound grants (`Board A F7`, `R8-A2`).
    pub fn set_active_account(&self, principal_id: &str, new_epoch: u64) {
        let cleaned = principal_id.trim().to_string();
        {
            let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.epoch = new_epoch;
            cache.principal_id = cleaned.clone();
            cache.leases.clear();
            cache.prepared_handoff_bindings.clear();
            *self
                .active_principal_id
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = cleaned;
            self.account_epoch.store(new_epoch, Ordering::Release);
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.prepared_outbound_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.outbound_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let _ = self.epoch_tx.send_replace(new_epoch);
    }

    /// Advance local account epoch (e.g. account switch / logout), atomically fencing
    /// the lease cache, disconnecting all live streams from prior epochs, and purging
    /// cached leases & prepared handoff bindings (`Board A F7`).
    pub fn set_account_epoch(&self, new_epoch: u64) {
        {
            let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.epoch = new_epoch;
            cache.leases.clear();
            cache.prepared_handoff_bindings.clear();
            self.account_epoch.store(new_epoch, Ordering::Release);
        }
        self.remote_leases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.prepared_outbound_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.outbound_session_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        let _ = self.epoch_tx.send_replace(new_epoch);
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.load(Ordering::Acquire)
    }

    /// Install a callback forwarding live `InputDispatched` / `InputAck` & backpressure
    /// observations into the daemon's `SessionCarrierSupervisor` (`P1 #7`, `Board A F6`).
    pub fn set_carrier_hook(&self, hook: Option<CarrierSignalHook>) {
        *self.carrier_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    fn emit_carrier_signal(&self, signal: CarrierStreamSignal) {
        let hook = self
            .carrier_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = hook {
            cb(signal);
        }
    }

    /// Atomically record a `WriterLease` ONLY IF BOTH the active account epoch AND active
    /// principal still equal `(captured_epoch, captured_principal_id)` under the lease-cache
    /// lock (`R8-A2`).
    pub fn record_local_writer_lease_if_account_matches(
        &self,
        captured_epoch: u64,
        captured_principal_id: &str,
        session_id: Uuid,
        host_incarnation: Uuid,
        lease: WriterLease,
    ) -> bool {
        let expected_pid = captured_principal_id.trim();
        if expected_pid.is_empty() {
            return false;
        }
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch
            || self.account_epoch.load(Ordering::Acquire) != captured_epoch
            || cache.principal_id != expected_pid
        {
            return false;
        }
        cache
            .leases
            .insert((session_id, host_incarnation), lease);
        true
    }

    /// Atomically record a `WriterLease` ONLY IF the active account epoch still equals
    /// `captured_epoch` under the lease-cache lock (`Board A F7`).
    ///
    /// Returns `false` (without mutating the cache) if an account transition occurred while
    /// the caller was awaiting host IPC.
    pub fn record_local_writer_lease_if_epoch(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
        lease: WriterLease,
    ) -> bool {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch || self.account_epoch.load(Ordering::Acquire) != captured_epoch {
            return false;
        }
        cache
            .leases
            .insert((session_id, host_incarnation), lease);
        true
    }

    /// Record a `WriterLease` for the current account epoch (convenience wrapper).
    pub fn record_local_writer_lease(
        &self,
        session_id: Uuid,
        host_incarnation: Uuid,
        lease: WriterLease,
    ) {
        let epoch = self.account_epoch();
        let _ = self.record_local_writer_lease_if_epoch(epoch, session_id, host_incarnation, lease);
    }

    /// Clear any cached local `WriterLease` ONLY IF the active epoch still matches `captured_epoch`.
    pub fn clear_local_writer_lease_if_epoch(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
    ) -> bool {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch || self.account_epoch.load(Ordering::Acquire) != captured_epoch {
            return false;
        }
        cache.leases.remove(&(session_id, host_incarnation));
        true
    }

    /// Clear any cached local `WriterLease` for `(session_id, host_incarnation)`.
    pub fn clear_local_writer_lease(&self, session_id: Uuid, host_incarnation: Uuid) {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.leases.remove(&(session_id, host_incarnation));
    }

    pub(crate) fn lookup_local_writer_lease(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
        expected_writer_gen: u64,
    ) -> Option<WriterLease> {
        let cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch {
            return None;
        }
        cache
            .leases
            .get(&(session_id, host_incarnation))
            .filter(|l| l.writer_gen == expected_writer_gen)
            .cloned()
    }

    /// Register a claimed `Prepared` handoff recipient binding for single-stream association
    /// so ONLY the one recipient stream receives `SessionStreamControl::LeaseGrant` (`Board A F14`, `Board C #5`).
    pub fn register_prepared_handoff_binding(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
        handoff_id: Uuid,
        recipient_binding_id: Uuid,
    ) -> bool {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch || self.account_epoch.load(Ordering::Acquire) != captured_epoch {
            return false;
        }
        cache
            .prepared_handoff_bindings
            .retain(|b| b.handoff_id != handoff_id && b.recipient_binding_id != recipient_binding_id);
        if cache.prepared_handoff_bindings.len() >= 128 {
            cache.prepared_handoff_bindings.remove(0);
        }
        cache.prepared_handoff_bindings.push(PreparedHandoffBinding {
            session_id,
            host_incarnation,
            handoff_id,
            recipient_binding_id,
            bound_stream_id: None,
        });
        true
    }

    /// Single-claim binding of one newly attached `Writer` stream to a prepared handoff
    /// recipient slot for `(captured_epoch, session_id, host_incarnation)` (`Board A F14`).
    ///
    /// STRICTLY requires an explicit matching `handoff_binding_id` (from `SessionStreamHello.handoff_binding_id`
    /// or explicit upgrade query/header parameter) — NEVER falls back to an arbitrary oldest slot!
    pub(crate) fn claim_prepared_handoff_binding_for_stream(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
        stream_id: Uuid,
        explicit_handoff_binding_id: Option<Uuid>,
    ) -> Option<(Uuid, Uuid)> {
        let target_binding_id = explicit_handoff_binding_id?;
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch {
            return None;
        }
        if let Some(slot) = cache.prepared_handoff_bindings.iter_mut().find(|b| {
            b.session_id == session_id
                && b.host_incarnation == host_incarnation
                && b.recipient_binding_id == target_binding_id
                && (b.bound_stream_id.is_none() || b.bound_stream_id == Some(stream_id))
        }) {
            slot.bound_stream_id = Some(stream_id);
            return Some((slot.handoff_id, slot.recipient_binding_id));
        }
        None
    }

    /// Peek the `handoff_id` registered for an explicit prepared `recipient_binding_id`
    /// so the recipient stream can advertise both `(handoff_binding_id, handoff_id)` on its
    /// initial host IPC event subscription (`Board C #1`).
    pub(crate) fn lookup_prepared_handoff_id_for_binding(
        &self,
        captured_epoch: u64,
        session_id: Uuid,
        host_incarnation: Uuid,
        explicit_handoff_binding_id: Option<Uuid>,
    ) -> Option<Uuid> {
        let target_binding_id = explicit_handoff_binding_id?;
        let cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.epoch != captured_epoch {
            return None;
        }
        cache
            .prepared_handoff_bindings
            .iter()
            .find(|b| {
                b.session_id == session_id
                    && b.host_incarnation == host_incarnation
                    && b.recipient_binding_id == target_binding_id
            })
            .map(|b| b.handoff_id)
    }

    /// Remove any prepared handoff binding entry associated with `handoff_id` once aborted/cancelled.
    pub fn remove_prepared_handoff_binding(&self, handoff_id: Uuid) {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .prepared_handoff_bindings
            .retain(|b| b.handoff_id != handoff_id);
    }

    /// Release a prepared handoff stream binding when a stream disconnects or completes promotion.
    fn release_prepared_handoff_binding_for_stream(&self, stream_id: Uuid, consumed: bool) {
        let mut cache = self.lease_cache.lock().unwrap_or_else(|e| e.into_inner());
        if consumed {
            cache
                .prepared_handoff_bindings
                .retain(|b| b.bound_stream_id != Some(stream_id));
        } else {
            for b in &mut cache.prepared_handoff_bindings {
                if b.bound_stream_id == Some(stream_id) {
                    b.bound_stream_id = None;
                }
            }
        }
    }

    /// Stage an event to be delivered as soon as a viewer attaches to `session_id`,
    /// or push directly to already-connected viewers for `session_id`.
    ///
    /// Never silently drops live output on channel saturation: marks the subscriber
    /// `overflowed = true` and wakes it to issue an authoritative `SnapshotBarrier`
    /// (`output_generation += 1`) (`P1 #14`).
    pub fn publish_session_event(&self, session_id: Uuid, event: LocalStreamBackendEvent) {
        let targets: Vec<(
            mpsc::Sender<LocalStreamBackendEvent>,
            Arc<AtomicBool>,
            Arc<Notify>,
        )> = {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(list) = map.get_mut(&session_id) {
                list.retain(|slot| !slot.tx.is_closed());
                list.iter()
                    .map(|s| {
                        (
                            s.tx.clone(),
                            Arc::clone(&s.overflowed),
                            Arc::clone(&s.overflow_notify),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            }
        };
        if targets.is_empty() {
            let mut staged = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let q = staged.entry(session_id).or_default();
            if q.len() < 64 {
                q.push(event);
            }
        } else {
            for (tx, overflowed, notify) in targets {
                match tx.try_send(event.clone()) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        overflowed.store(true, Ordering::Release);
                        notify.notify_one();
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }
        }
    }

    /// Register one stream receiver for `session_id` and drain any staged events.
    fn subscribe_session(
        &self,
        session_id: Uuid,
    ) -> (
        mpsc::Receiver<LocalStreamBackendEvent>,
        Arc<AtomicBool>,
        Arc<Notify>,
    ) {
        let (tx, rx) = mpsc::channel(128);
        let overflowed = Arc::new(AtomicBool::new(false));
        let overflow_notify = Arc::new(Notify::new());
        let staged = {
            let mut map = self
                .staged_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&session_id).unwrap_or_default()
        };
        for ev in staged {
            if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ev) {
                overflowed.store(true, Ordering::Release);
            }
        }
        {
            let mut map = self
                .session_producers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let list = map.entry(session_id).or_default();
            list.retain(|existing| !existing.tx.is_closed());
            list.push(SubscriberSlot {
                tx,
                overflowed: Arc::clone(&overflowed),
                overflow_notify: Arc::clone(&overflow_notify),
            });
        }
        (rx, overflowed, overflow_notify)
    }
}

struct ActiveStreamGuard {
    hub: Arc<LocalSessionStreamHub>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.hub.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(feature = "ssh-server")]
struct ViewerBrokerGuard {
    session_id: Uuid,
    viewer_id: Uuid,
}

#[cfg(feature = "ssh-server")]
impl Drop for ViewerBrokerGuard {
    fn drop(&mut self) {
        crate::ssh_persist::resource_broker().release_viewer(self.session_id, self.viewer_id);
    }
}

/// Typed failure classifying input admission rejections so callers distinguish
/// permanent single-frame oversize (`OversizedPayload` -> fatal Error + Close) from
/// temporary local/shared broker pressure (`QueueFull` / `BrokerMemoryExhausted` ->
/// pause ingress and retry up to bounded grace window — `Board A R6-A1`)!
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingInputEnqueueError {
    OversizedPayload {
        payload_bytes: usize,
        max_bytes: usize,
        detail: String,
    },
    QueueFull {
        detail: String,
    },
    BrokerMemoryExhausted {
        detail: String,
    },
}

impl std::fmt::Display for PendingInputEnqueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OversizedPayload { detail, .. }
            | Self::QueueFull { detail }
            | Self::BrokerMemoryExhausted { detail } => f.write_str(detail),
        }
    }
}

/// Bounded per-stream pending input queue enforcing zero input loss under write
/// backpressure (`Board A F1`, `Board C #9`, `Board A F4`, `Board A F13`, `Board A R6-A1`).
///
/// - Assigns strictly monotonic byte offsets starting from the host's authoritative
///   `confirmed_input_offset`.
/// - Serializes at most ONE in-flight chunk toward `ssh-pty-host` at a time, retaining
///   all queued chunks in memory (reserved through `NodeResourceBroker`) until confirmed
///   by OS `InputAck`.
/// - On `WriteInFlight` or `OutOfOrderGap`, retains every unwritten byte and schedules
///   retransmission without ever dropping characters.
pub(crate) struct PendingInputQueue {
    session_id: Uuid,
    max_bytes: usize,
    confirmed_offset: u64,
    next_assign_offset: u64,
    in_flight: Option<(u64, Vec<u8>, Instant)>,
    queued: VecDeque<(u64, Vec<u8>, Instant)>,
    total_retained_bytes: usize,
    broker_reserved_bytes: u64,
}

impl PendingInputQueue {
    pub(crate) fn new(session_id: Uuid, initial_confirmed_offset: u64) -> Self {
        let broker_cap = crate::ssh_persist::resource_broker()
            .envelope()
            .max_input_queue_bytes_per_session;
        let max_bytes = broker_cap.clamp(16 * 1024, DEFAULT_MAX_PENDING_INPUT_BYTES);
        Self {
            session_id,
            max_bytes,
            confirmed_offset: initial_confirmed_offset,
            next_assign_offset: initial_confirmed_offset,
            in_flight: None,
            queued: VecDeque::new(),
            total_retained_bytes: 0,
            broker_reserved_bytes: 0,
        }
    }

    pub(crate) fn reset_for_lease(&mut self, confirmed_input_offset: u64) {
        self.release_all_broker_bytes();
        self.in_flight = None;
        self.queued.clear();
        self.total_retained_bytes = 0;
        self.confirmed_offset = confirmed_input_offset;
        self.next_assign_offset = confirmed_input_offset;
    }

    pub(crate) fn enqueue(
        &mut self,
        bytes: Vec<u8>,
        recv_at: Instant,
    ) -> Result<(), PendingInputEnqueueError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let len = bytes.len();
        let broker = crate::ssh_persist::resource_broker();
        let env = broker.envelope();
        let hard_single_cap = (self.max_bytes as u64)
            .min(env.max_input_queue_bytes_per_session as u64)
            .min(env.aggregate_input_queue_node)
            .min(env.node_session_memory_ceiling) as usize;
        if len > hard_single_cap {
            return Err(PendingInputEnqueueError::OversizedPayload {
                payload_bytes: len,
                max_bytes: hard_single_cap,
                detail: format!(
                    "input payload oversized ({len} > single-chunk cap {hard_single_cap} bytes)"
                ),
            });
        }
        if self.total_retained_bytes.saturating_add(len) > self.max_bytes {
            return Err(PendingInputEnqueueError::QueueFull {
                detail: format!(
                    "input queue full ({} + {} > {} bytes)",
                    self.total_retained_bytes, len, self.max_bytes
                ),
            });
        }
        match broker.reserve_input_queue(self.session_id, len as u64) {
            Ok(_) => {
                self.broker_reserved_bytes =
                    self.broker_reserved_bytes.saturating_add(len as u64);
            }
            Err(crate::ssh_persist::resource_broker::ResourceAdmissionError::SessionNotRegistered(
                _,
            )) => {}
            Err(e) => {
                // Single payload is within `hard_single_cap`, so exhaustion here reflects
                // temporary shared-memory pressure (e.g. an old migrated stream still releasing
                // its session input-queue reservation — `Board A R6-A1`)!
                return Err(PendingInputEnqueueError::BrokerMemoryExhausted {
                    detail: format!("input queue broker memory temporarily exhausted: {e}"),
                });
            }
        }
        let offset = self.next_assign_offset;
        self.next_assign_offset = self.next_assign_offset.saturating_add(len as u64);
        self.total_retained_bytes = self.total_retained_bytes.saturating_add(len);
        self.queued.push_back((offset, bytes, recv_at));
        Ok(())
    }

    pub(crate) fn has_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    pub(crate) fn has_queued(&self) -> bool {
        !self.queued.is_empty()
    }

    /// Pop the next queued chunk into `in_flight` if no write is currently outstanding.
    pub(crate) fn take_next_for_dispatch(&mut self) -> Option<(u64, Vec<u8>)> {
        if self.in_flight.is_some() {
            return None;
        }
        while let Some((mut offset, mut bytes, recv_at)) = self.queued.pop_front() {
            let end = offset.saturating_add(bytes.len() as u64);
            if end <= self.confirmed_offset {
                self.release_retained_bytes(bytes.len());
                continue;
            }
            if offset < self.confirmed_offset {
                let trim = (self.confirmed_offset - offset) as usize;
                bytes.drain(..trim);
                self.release_retained_bytes(trim);
                offset = self.confirmed_offset;
            }
            let send_copy = bytes.clone();
            self.in_flight = Some((offset, bytes, recv_at));
            return Some((offset, send_copy));
        }
        None
    }

    /// Process an OS-confirmed `InputAck { written_offset }`.
    /// Returns `(sent_at, fully_completed)` so the caller can dispatch the next queued chunk!
    pub(crate) fn on_ack(&mut self, written_offset: u64) -> Option<Instant> {
        if written_offset > self.confirmed_offset {
            self.confirmed_offset = written_offset;
        }
        let mut completed_at = None;
        if let Some((start, mut bytes, recv_at)) = self.in_flight.take() {
            let end = start.saturating_add(bytes.len() as u64);
            if self.confirmed_offset >= end {
                self.release_retained_bytes(bytes.len());
                completed_at = Some(recv_at);
            } else if self.confirmed_offset > start {
                let written_now = (self.confirmed_offset - start) as usize;
                bytes.drain(..written_now);
                self.release_retained_bytes(written_now);
                // Partial OS write: keep unwritten suffix at front of `queued` for immediate retry!
                self.queued.push_front((self.confirmed_offset, bytes, recv_at));
                completed_at = Some(recv_at);
            } else {
                // Stale/duplicate ack for an older offset; keep chunk in flight.
                self.in_flight = Some((start, bytes, recv_at));
            }
        }
        completed_at
    }

    /// Retain unwritten bytes when the host returns `WriteInFlight`, `OutOfOrderGap`,
    /// or `QuiescencePending` — NEVER dropping accepted input!
    pub(crate) fn on_retryable_reject(&mut self, authoritative_offset: u64, rebase_gap: bool) {
        if authoritative_offset > self.confirmed_offset {
            self.confirmed_offset = authoritative_offset;
        }
        if let Some((mut start, mut bytes, recv_at)) = self.in_flight.take() {
            let end = start.saturating_add(bytes.len() as u64);
            if end <= self.confirmed_offset {
                self.release_retained_bytes(bytes.len());
            } else {
                if start < self.confirmed_offset {
                    let trim = (self.confirmed_offset - start) as usize;
                    bytes.drain(..trim);
                    self.release_retained_bytes(trim);
                    start = self.confirmed_offset;
                }
                self.queued.push_front((start, bytes, recv_at));
            }
        }
        if rebase_gap {
            // Re-number all retained unwritten chunks contiguously from `authoritative_offset`
            // so zero bytes are lost even if an earlier offset diverged.
            let mut cursor = authoritative_offset;
            for (off, chunk, _) in &mut self.queued {
                *off = cursor;
                cursor = cursor.saturating_add(chunk.len() as u64);
            }
            self.confirmed_offset = authoritative_offset;
            self.next_assign_offset = cursor;
        }
    }

    fn release_retained_bytes(&mut self, count: usize) {
        self.total_retained_bytes = self.total_retained_bytes.saturating_sub(count);
        let release = (count as u64).min(self.broker_reserved_bytes);
        if release > 0 {
            self.broker_reserved_bytes -= release;
            crate::ssh_persist::resource_broker().release_input_queue(self.session_id, release);
        }
    }

    fn release_all_broker_bytes(&mut self) {
        if self.broker_reserved_bytes > 0 {
            let all = self.broker_reserved_bytes;
            self.broker_reserved_bytes = 0;
            crate::ssh_persist::resource_broker().release_input_queue(self.session_id, all);
        }
    }
}

impl Drop for PendingInputQueue {
    fn drop(&mut self) {
        self.release_all_broker_bytes();
    }
}

/// Strictly match whether an incoming host `QuiescencePromoted` / handoff commit event
/// belongs to THIS stream (`Board A F14`, `Board C #5`).
///
/// Unrelated observers and viewers NEVER match and NEVER adopt another stream's lease!
pub(crate) fn should_accept_promoted_lease(
    allow_write: bool,
    pending_promotion_binding_id: Option<Uuid>,
    pending_promotion_handoff_id: Option<Uuid>,
    pending_quiescence_target: Option<(u64, u64)>,
    lease: &WriterLease,
    handoff_id: Option<Uuid>,
) -> bool {
    if !allow_write {
        return false;
    }
    if let Some(expected_bid) = pending_promotion_binding_id
        && lease.binding_id == expected_bid
    {
        return true;
    }
    if let (Some(expected_hid), Some(ev_hid)) = (pending_promotion_handoff_id, handoff_id)
        && expected_hid == ev_hid
    {
        return true;
    }
    if let Some((exp_wg, exp_bg)) = pending_quiescence_target
        && lease.writer_gen == exp_wg
        && lease.binding_gen == exp_bg
    {
        return true;
    }
    false
}

/// Spawn a dedicated sequential IPC frame reader task feeding a bounded channel so
/// `tokio::select!` NEVER cancels a multi-`read_exact` `read_raw_frame` mid-frame (`Board A F12`, `Board C #8`).
#[cfg(feature = "ssh-server")]
pub(crate) fn spawn_ipc_frame_reader<R>(
    mut rd: R,
) -> (
    mpsc::Receiver<Result<Option<(u8, Vec<u8>)>, String>>,
    tokio::task::JoinHandle<()>,
)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::channel(128);
    let handle = tokio::spawn(async move {
        loop {
            match meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut rd).await {
                Ok(Some(frame)) => {
                    if tx.send(Ok(Some(frame))).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Ok(None)).await;
                    break;
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string())).await;
                    break;
                }
            }
        }
    });
    (rx, handle)
}

#[cfg(feature = "ssh-server")]
pub(crate) struct AbortHandleOnDrop(pub(crate) tokio::task::JoinHandle<()>);

#[cfg(feature = "ssh-server")]
impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(feature = "ssh-server")]
pub(crate) fn snapshot_frame_to_barrier_payload(
    snap: &meshharbor_node_core::session::SnapshotFrame,
) -> SnapshotBarrierPayload {
    SnapshotBarrierPayload {
        barrier_seq: 0,
        at_offset: snap.at_offset,
        resize_seq: snap.resize_seq,
        cols: snap.cols,
        rows: snap.rows,
        degraded: !snap.fidelity.is_exact(),
        state_b64: base64::engine::general_purpose::STANDARD.encode(snap.state.as_ref()),
        parser_carry_b64: base64::engine::general_purpose::STANDARD
            .encode(snap.parser_carry.as_bytes()),
    }
}

#[cfg(feature = "ssh-server")]
pub(crate) fn parse_process_signal(sig: &str) -> Option<meshharbor_node_core::session::ProcessSignal> {
    use meshharbor_node_core::session::ProcessSignal;
    match sig.trim().to_ascii_uppercase().as_str() {
        "INT" | "SIGINT" => Some(ProcessSignal::Int),
        "TERM" | "SIGTERM" => Some(ProcessSignal::Term),
        "HUP" | "SIGHUP" => Some(ProcessSignal::Hup),
        "KILL" | "SIGKILL" => Some(ProcessSignal::Kill),
        "QUIT" | "SIGQUIT" => Some(ProcessSignal::Quit),
        "WINCH" | "SIGWINCH" => Some(ProcessSignal::Winch),
        _ => None,
    }
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn send_ipc_control<W>(
    wr: &mut W,
    session: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
    intent: meshharbor_node_core::session::SessionControlIntent,
    include_snapshot: bool,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let now_ms = meshharbor_node_core::pty_resume::now_unix_ms();
    let req = meshharbor_node_core::session::SessionControlRequest {
        protocol_revision: meshharbor_node_core::session::SESSION_PROTOCOL_REVISION,
        request_id: Uuid::new_v4(),
        issued_at_unix_ms: now_ms,
        expires_at_unix_ms: now_ms.saturating_add(60_000),
        request_digest: [0u8; 32],
        session,
        intent,
    }
    .with_computed_digest();
    let ipc_req = crate::ssh_pty_host::SessionControlIpcRequest {
        request: req,
        principal_id: principal_id.to_string(),
        device_label: Some("local-stream".to_string()),
        include_snapshot,
    };
    let body = serde_json::to_vec(&ipc_req).map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        wr,
        crate::ssh_pty_host::IPC_SESSION_CONTROL_REQ,
        &body,
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn send_ipc_quiesce_cancel<W>(
    wr: &mut W,
    writer_gen: u64,
    binding_gen: u64,
    binding_id: Option<Uuid>,
    handoff_id: Option<Uuid>,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let body = serde_json::to_vec(&crate::ssh_pty_host::SessionQuiesceCancelIpcRequest {
        writer_gen,
        binding_gen,
        binding_id,
        handoff_id,
    })
    .map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        wr,
        crate::ssh_pty_host::IPC_SESSION_QUIESCE_CANCEL,
        &body,
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn send_ipc_handoff_cancel<W>(
    wr: &mut W,
    handoff_id: Uuid,
    reason: String,
    revoke_if_committed: bool,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let body = serde_json::to_vec(&crate::ssh_pty_host::SessionHandoffCancelIpcRequest {
        handoff_id,
        reason,
        revoke_if_committed,
    })
    .map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        wr,
        crate::ssh_pty_host::IPC_SESSION_HANDOFF_CANCEL,
        &body,
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn send_ipc_notify_policy<W>(
    wr: &mut W,
    min_duration_secs: u32,
    on_nonzero_exit: bool,
    disabled: bool,
) -> Result<(), String>
where
    W: AsyncWrite + Unpin,
{
    let policy = if disabled {
        meshharbor_node_core::session::NotifyPolicy::Never
    } else {
        meshharbor_node_core::session::NotifyPolicy::Custom {
            min_duration_secs: u64::from(min_duration_secs),
            on_nonzero_exit,
        }
    };
    let body = serde_json::to_vec(&crate::ssh_pty_host::SessionNotifyPolicyIpcRequest { policy })
        .map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        wr,
        crate::ssh_pty_host::IPC_SESSION_NOTIFY_POLICY,
        &body,
    )
    .await
    .map_err(|e| e.to_string())
}

#[cfg(feature = "ssh-server")]
pub(crate) fn build_lease_grant_frame(
    flow: &HostStreamFlowController,
    lease: &WriterLease,
    confirmed_input_offset: u64,
) -> Option<SessionStreamFrame> {
    let payload = serde_json::to_vec(&SessionStreamControl::LeaseGrant {
        writer_gen: lease.writer_gen,
        binding_gen: lease.binding_gen,
        binding_id: lease.binding_id,
        confirmed_input_offset,
    })
    .ok()?;
    Some(SessionStreamFrame::new(
        SessionStreamFrameKind::Control,
        flow.account_epoch(),
        flow.stream_id(),
        flow.output_generation(),
        payload,
    ))
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn dispatch_next_pending_input<W>(
    ipc_wr: &mut W,
    input_queue: &mut PendingInputQueue,
    lease: &WriterLease,
    session_key: meshharbor_node_core::session::SessionKey,
    hub: Option<&LocalSessionStreamHub>,
) -> Result<bool, String>
where
    W: AsyncWrite + Unpin,
{
    let Some((offset, bytes)) = input_queue.take_next_for_dispatch() else {
        return Ok(false);
    };
    let byte_len = bytes.len() as u64;
    let ipc_input = meshharbor_node_core::session::InputFrame {
        session: session_key,
        writer_gen: lease.writer_gen,
        binding_gen: lease.binding_gen,
        binding_id: lease.binding_id,
        input_stream_id: lease.input_stream_id,
        offset,
        bytes: bytes::Bytes::from(bytes),
    };
    let body = serde_json::to_vec(&ipc_input).map_err(|e| e.to_string())?;
    meshharbor_node_core::pty_resume::frame::write_raw_frame(
        ipc_wr,
        crate::ssh_pty_host::IPC_SESSION_INPUT_REQ,
        &body,
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(h) = hub {
        h.emit_carrier_signal(CarrierStreamSignal::InputDispatched {
            session_id: session_key.session_id,
            bytes: byte_len,
        });
    } else if let Some(ch) = crate::ssh_persist::session_transport::primary_carrier_hub() {
        ch.note_input_dispatched(byte_len);
    }
    Ok(true)
}

#[cfg(feature = "ssh-server")]
pub(crate) async fn wait_control_response_buffering_events(
    ipc_rx: &mut mpsc::Receiver<Result<Option<(u8, Vec<u8>)>, String>>,
    early_events: &mut Vec<crate::ssh_pty_host::SessionHostEventPush>,
    timeout: Duration,
) -> Result<crate::ssh_pty_host::SessionControlIpcResponse, String> {
    use crate::ssh_pty_host::{
        IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, SessionControlIpcResponse,
        SessionHostEventPush,
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("ssh-pty-host timed out during stream control handshake".into());
        }
        match tokio::time::timeout(rem, ipc_rx.recv()).await {
            Ok(Some(Ok(Some((IPC_SESSION_CONTROL_RESP, body))))) => {
                return crate::ssh_pty_host::decode_session_ipc_json::<SessionControlIpcResponse>(
                    &body,
                )
                .map_err(|e| format!("decode control response: {e}"));
            }
            Ok(Some(Ok(Some((IPC_SESSION_EVENT_PUSH, body))))) => {
                if let Ok(ev) =
                    crate::ssh_pty_host::decode_session_ipc_json::<SessionHostEventPush>(&body)
                    && early_events.len() < 256
                {
                    early_events.push(ev);
                }
            }
            Ok(Some(Ok(Some(_)))) => continue,
            Ok(Some(Ok(None))) | Ok(None) => {
                return Err("ssh-pty-host closed IPC during stream handshake".into());
            }
            Ok(Some(Err(e))) => return Err(format!("ssh-pty-host IPC read error: {e}")),
            Err(_) => return Err("ssh-pty-host timed out during stream control handshake".into()),
        }
    }
}

/// Serve one upgraded loopback binary WebSocket session stream (`/api/local/session/stream`).
pub async fn serve_local_session_stream<S>(
    ws: WebSocketStream<S>,
    hub: Arc<LocalSessionStreamHub>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_local_session_stream_with_handoff_binding(ws, hub, None).await;
}

/// Serve one upgraded loopback binary WebSocket session stream with an optional explicit
/// `handoff_binding_id` supplied via HTTP upgrade query/header parameter (`Board A F14`).
pub async fn serve_local_session_stream_with_handoff_binding<S>(
    mut ws: WebSocketStream<S>,
    hub: Arc<LocalSessionStreamHub>,
    upgrade_handoff_binding_id: Option<Uuid>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    hub.active_streams.fetch_add(1, Ordering::AcqRel);
    let _guard = ActiveStreamGuard {
        hub: Arc::clone(&hub),
    };
    let mut epoch_rx = hub.epoch_tx.subscribe();

    // 1. Expect initial binary `Hello` frame carrying `(account_epoch, stream_id, SessionStreamHello)`.
    let hello_frame = match ws.next().await {
        Some(Ok(Message::Binary(raw))) => match SessionStreamFrame::decode(&raw) {
            Ok(f) if f.kind == SessionStreamFrameKind::Hello => f,
            Ok(_) | Err(_) => {
                let _ = ws.close(None).await;
                return;
            }
        },
        _ => return,
    };

    let expected_epoch = hub.account_epoch();
    if hello_frame.account_epoch != expected_epoch {
        let err_payload = serde_json::to_vec(&SessionStreamError::AccountEpochMismatch {
            expected: expected_epoch,
            got: hello_frame.account_epoch,
        })
        .unwrap_or_default();
        let err_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Error,
            expected_epoch,
            hello_frame.stream_id,
            1,
            err_payload,
        );
        if let Ok(wire) = err_frame.encode() {
            let _ = ws.send(Message::Binary(wire.into())).await;
        }
        let _ = ws.close(None).await;
        return;
    }

    let hello: SessionStreamHello = match serde_json::from_slice(&hello_frame.payload) {
        Ok(h) => h,
        Err(_) => {
            let _ = ws.close(None).await;
            return;
        }
    };

    if let (Some(h_bid), Some(u_bid)) = (hello.handoff_binding_id, upgrade_handoff_binding_id)
        && h_bid != u_bid
    {
        let err_flow = HostStreamFlowController::new(expected_epoch, hello_frame.stream_id, 1);
        let _ = send_error_frame(
            &mut ws,
            &err_flow,
            &SessionStreamError::InvalidPayload {
                detail: "handoff_binding_id mismatch between Hello and upgrade parameter".into(),
            },
        )
        .await;
        return;
    }
    let explicit_handoff_binding_id = hello.handoff_binding_id.or(upgrade_handoff_binding_id);

    let initial_credits = if hello.initial_credit_bytes == 0 {
        DEFAULT_INITIAL_CREDIT_BYTES
    } else {
        hello.initial_credit_bytes
    };
    let mut flow = HostStreamFlowController::new(
        expected_epoch,
        hello_frame.stream_id,
        initial_credits,
    );

    // Remote target routing (`Board A F6`, `Board C #2`): if the requested `agent_id`
    // is NOT this daemon's own enrolled `agent_id`, route over the authenticated overlay
    // QUIC peer transport or fail closed — NEVER silently attach locally!
    if hub.is_remote_target_agent(&hello.agent_id) {
        #[cfg(feature = "ssh-server")]
        {
            if let Err(detail) = crate::ssh_persist::session_transport::proxy_local_ws_stream_to_remote_peer(
                &mut ws,
                &hello_frame,
                &hello,
                &hub,
                &mut epoch_rx,
            )
            .await
            {
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload { detail },
                )
                .await;
            }
            return;
        }
        #[cfg(not(feature = "ssh-server"))]
        {
            let _ = send_error_frame(
                &mut ws,
                &flow,
                &SessionStreamError::InvalidPayload {
                    detail: "remote_target_unreachable: ssh-server disabled".into(),
                },
            )
            .await;
            return;
        }
    }

    #[cfg(not(feature = "ssh-server"))]
    let _ = (&explicit_handoff_binding_id, &epoch_rx);
    #[cfg(not(feature = "ssh-server"))]
    {
        let _ = send_error_frame(
            &mut ws,
            &flow,
            &SessionStreamError::InvalidPayload {
                detail: "ssh-server feature is disabled on this daemon".into(),
            },
        )
        .await;
        return;
    }

    #[cfg(feature = "ssh-server")]
    {
        use meshharbor_node_core::pty_resume::frame::write_raw_frame;
        use meshharbor_node_core::session::{
            ControlOutcome, SessionControlIntent, SessionKey,
        };
        use crate::ssh_pty_host::{
            IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, IPC_SESSION_INPUT_ACK,
            IPC_SESSION_SUBSCRIBE_EVENTS, SessionControlIpcResponse, SessionHostEventPush,
            SessionInputIpcResponse, SessionSubscribeEventsRequest,
        };

        // 2. Connect directly to the live target `ssh-pty-host` verifying `host_incarnation` (`P1 #2`).
        let (entry, ipc_stream) =
            match crate::ssh_persist::connect_live_session_ipc(
                hello.session_id,
                hello.host_incarnation,
            )
            .await
            {
                Ok(pair) => pair,
                Err(detail) => {
                    let _ = send_error_frame(
                        &mut ws,
                        &flow,
                        &SessionStreamError::InvalidPayload { detail },
                    )
                    .await;
                    return;
                }
            };

        // 3. Enforce `NodeResourceBroker::admit_viewer` BEFORE streaming (`P1 #5`).
        let broker = crate::ssh_persist::resource_broker();
        let viewer_queue_bytes = (MAX_HOST_PENDING_OUTPUT_BYTES as u64)
            .min(broker.envelope().per_viewer_output_queue_bytes as u64);
        if let Err(err) =
            broker.admit_viewer(hello.session_id, hello_frame.stream_id, viewer_queue_bytes)
        {
            let _ = send_error_frame(
                &mut ws,
                &flow,
                &SessionStreamError::InvalidPayload {
                    detail: format!("viewer admission rejected: {err}"),
                },
            )
            .await;
            return;
        }
        let _viewer_guard = ViewerBrokerGuard {
            session_id: hello.session_id,
            viewer_id: hello_frame.stream_id,
        };

        let agent_oid = entry
            .descriptor
            .agent_id
            .parse::<meshharbor_id::ObjectId>()
            .or_else(|_| hello.agent_id.parse::<meshharbor_id::ObjectId>())
            .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
        let session_key = SessionKey {
            agent_id: agent_oid,
            session_id: hello.session_id,
            host_incarnation: entry.host_incarnation,
        };
        let principal_id = if entry.descriptor.principal.is_empty() {
            "local".to_string()
        } else {
            entry.descriptor.principal.clone()
        };

        let (ipc_rd, mut ipc_wr) = tokio::io::split(ipc_stream);
        // Dedicated cancel-safe IPC reader task (`Board A F12`, `Board C #8`)!
        let (mut ipc_rx, reader_handle) = spawn_ipc_frame_reader(ipc_rd);
        let _reader_abort = AbortHandleOnDrop(reader_handle);

        // 4. Subscribe to live PTY output events STRICTLY BEFORE capturing the initial
        //    snapshot (`Board A F9`) so zero bytes can be missed in the interval!
        //    Also advertise any prepared `handoff_binding_id` + `handoff_id` so `ssh-pty-host`
        //    associates parked `QuiescencePending` handoffs with this exact IPC connection (`Board C #1`).
        let initial_handoff_id = hub.lookup_prepared_handoff_id_for_binding(
            expected_epoch,
            hello.session_id,
            entry.host_incarnation,
            explicit_handoff_binding_id,
        );
        let sub_req = SessionSubscribeEventsRequest {
            include_output: true,
            include_snapshot: false,
            include_directory_events: false,
            handoff_binding_id: explicit_handoff_binding_id,
            handoff_id: initial_handoff_id,
        };
        if let Ok(sub_body) = serde_json::to_vec(&sub_req)
            && write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
                .await
                .is_err()
        {
            let _ = ws.close(None).await;
            return;
        }

        let mut early_events: Vec<SessionHostEventPush> = Vec::new();
        let allow_write = matches!(hello.role, SessionStreamRole::Writer);

        // 5. Attach (Writer) or Watch (Observer/Replay) through live `SessionArbiter`.
        let initial_intent = if allow_write {
            SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            }
        } else {
            SessionControlIntent::Watch
        };
        if let Err(detail) =
            send_ipc_control(&mut ipc_wr, session_key, &principal_id, initial_intent, true).await
        {
            let _ = send_error_frame(
                &mut ws,
                &flow,
                &SessionStreamError::InvalidPayload { detail },
            )
            .await;
            return;
        }

        let attach_resp = match wait_control_response_buffering_events(
            &mut ipc_rx,
            &mut early_events,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(r) => r,
            Err(detail) => {
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload { detail },
                )
                .await;
                return;
            }
        };

        let mut writer_lease: Option<WriterLease> = None;
        let mut owns_writer_lease = false;
        let mut quiescence_pending = false;
        let mut pending_promotion_binding_id: Option<Uuid> = None;
        let mut pending_promotion_handoff_id: Option<Uuid> = None;
        let mut pending_quiescence_target: Option<(u64, u64)> = None;
        let mut initial_confirmed_input_offset: u64 = attach_resp.confirmed_input_offset;
        let mut claimed_handoff_slot = false;

        match attach_resp.outcome {
            ControlOutcome::Granted { lease } | ControlOutcome::HandoffCommitted { lease } => {
                if allow_write {
                    let _ = hub.record_local_writer_lease_if_epoch(
                        expected_epoch,
                        hello.session_id,
                        entry.host_incarnation,
                        lease.clone(),
                    );
                    writer_lease = Some(lease);
                    owns_writer_lease = true;
                }
            }
            ControlOutcome::QuiescencePending {
                writer_gen,
                binding_gen,
                ..
            } => {
                quiescence_pending = true;
                pending_quiescence_target = Some((writer_gen, binding_gen));
                hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero: flow.remaining_credit_bytes() == 0,
                    quiescence_pending: true,
                });
            }
            ControlOutcome::WriterOccupied { writer_gen, .. } => {
                // First check whether this stream explicitly presents the exact
                // `handoff_binding_id` of a `Prepared` handoff slot (`Board A F14`, `Board C #5`).
                if allow_write
                    && let Some((hid, rbid)) = hub.claim_prepared_handoff_binding_for_stream(
                        expected_epoch,
                        hello.session_id,
                        entry.host_incarnation,
                        hello_frame.stream_id,
                        explicit_handoff_binding_id,
                    )
                {
                    claimed_handoff_slot = true;
                    pending_promotion_handoff_id = Some(hid);
                    pending_promotion_binding_id = Some(rbid);
                    if initial_handoff_id != Some(hid) {
                        let sub_update = SessionSubscribeEventsRequest {
                            include_output: true,
                            include_snapshot: false,
                            include_directory_events: false,
                            handoff_binding_id: Some(rbid),
                            handoff_id: Some(hid),
                        };
                        if let Ok(sub_body) = serde_json::to_vec(&sub_update) {
                            let _ = write_raw_frame(
                                &mut ipc_wr,
                                IPC_SESSION_SUBSCRIBE_EVENTS,
                                &sub_body,
                            )
                            .await;
                        }
                    }
                    let _ = send_ipc_control(
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                        SessionControlIntent::Watch,
                        false,
                    )
                    .await;
                    let _ = wait_control_response_buffering_events(
                        &mut ipc_rx,
                        &mut early_events,
                        Duration::from_secs(3),
                    )
                    .await;
                } else if allow_write
                    && let Some(cached) = hub.lookup_local_writer_lease(
                        expected_epoch,
                        hello.session_id,
                        entry.host_incarnation,
                        writer_gen,
                    )
                {
                    // Authoritative binding reconnect (`Board A F13`): NEVER clone a stale
                    // cached lease blindly at offset 0! Run `PrepareReconnect` + `CommitReconnect`
                    // and adopt the host's authoritative `confirmed_input_offset`!
                    let mut reconnected = false;
                    if send_ipc_control(
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                        SessionControlIntent::PrepareReconnect {
                            expected_writer_gen: cached.writer_gen,
                            current_binding_gen: cached.binding_gen,
                            current_binding_id: cached.binding_id,
                        },
                        false,
                    )
                    .await
                    .is_ok()
                        && let Ok(prep_resp) = wait_control_response_buffering_events(
                            &mut ipc_rx,
                            &mut early_events,
                            Duration::from_secs(3),
                        )
                        .await
                        && let ControlOutcome::PreparedReconnect {
                            writer_gen: prep_wg,
                            prepared_binding_id,
                            ..
                        } = prep_resp.outcome
                        && send_ipc_control(
                            &mut ipc_wr,
                            session_key,
                            &principal_id,
                            SessionControlIntent::CommitReconnect {
                                expected_writer_gen: prep_wg,
                                prepared_binding_id,
                                quiesce_wait_ms: 500,
                            },
                            false,
                        )
                        .await
                        .is_ok()
                        && let Ok(commit_resp) = wait_control_response_buffering_events(
                            &mut ipc_rx,
                            &mut early_events,
                            Duration::from_secs(5),
                        )
                        .await
                    {
                        match commit_resp.outcome {
                            ControlOutcome::Granted { lease } => {
                                initial_confirmed_input_offset = commit_resp.confirmed_input_offset;
                                let _ = hub.record_local_writer_lease_if_epoch(
                                    expected_epoch,
                                    hello.session_id,
                                    entry.host_incarnation,
                                    lease.clone(),
                                );
                                writer_lease = Some(lease);
                                owns_writer_lease = true;
                                reconnected = true;
                            }
                            ControlOutcome::QuiescencePending {
                                writer_gen: q_wg,
                                binding_gen: q_bg,
                                ..
                            } => {
                                quiescence_pending = true;
                                pending_promotion_binding_id = Some(prepared_binding_id);
                                pending_quiescence_target = Some((q_wg, q_bg));
                                reconnected = true;
                                hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                                    session_id: hello.session_id,
                                    credits_zero: flow.remaining_credit_bytes() == 0,
                                    quiescence_pending: true,
                                });
                            }
                            _ => {}
                        }
                    }
                    if !reconnected {
                        let _ = hub.clear_local_writer_lease_if_epoch(
                            expected_epoch,
                            hello.session_id,
                            entry.host_incarnation,
                        );
                        let _ = send_ipc_control(
                            &mut ipc_wr,
                            session_key,
                            &principal_id,
                            SessionControlIntent::Watch,
                            false,
                        )
                        .await;
                        let _ = wait_control_response_buffering_events(
                            &mut ipc_rx,
                            &mut early_events,
                            Duration::from_secs(3),
                        )
                        .await;
                    }
                } else {
                    // Register as observer so output streams while any `Input` stays rejected.
                    let _ = send_ipc_control(
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                        SessionControlIntent::Watch,
                        false,
                    )
                    .await;
                    let _ = wait_control_response_buffering_events(
                        &mut ipc_rx,
                        &mut early_events,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            }
            ControlOutcome::ObserverAttached { .. } | ControlOutcome::Ok => {}
            ControlOutcome::SessionExited { exit_code } => {
                let detail = format!("session exited ({exit_code:?})");
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload { detail },
                )
                .await;
                return;
            }
            other => {
                let _ = send_error_frame(
                    &mut ws,
                    &flow,
                    &SessionStreamError::InvalidPayload {
                        detail: format!("stream attach rejected: {other:?}"),
                    },
                )
                .await;
                return;
            }
        }

        let initial_offset = attach_resp
            .snapshot
            .as_ref()
            .map(|s| s.at_offset)
            .unwrap_or(0);
        let ready_payload = serde_json::to_vec(&SessionStreamReady {
            initial_offset,
            granted_credit_bytes: flow.remaining_credit_bytes() as u32,
        })
        .unwrap_or_default();
        let ready = SessionStreamFrame::new(
            SessionStreamFrameKind::Ready,
            flow.account_epoch(),
            flow.stream_id(),
            flow.output_generation(),
            ready_payload,
        );
        let Ok(ready_wire) = ready.encode() else {
            if claimed_handoff_slot {
                hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
            }
            return;
        };
        if ws.send(Message::Binary(ready_wire.into())).await.is_err() {
            if claimed_handoff_slot {
                hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
            }
            return;
        }

        // Push authoritative initial `LeaseGrant` if this stream already owns a writer lease!
        if let Some(ref lease) = writer_lease
            && let Some(grant_frame) =
                build_lease_grant_frame(&flow, lease, initial_confirmed_input_offset)
            && let Ok(wire) = grant_frame.encode()
            && ws.send(Message::Binary(wire.into())).await.is_err()
        {
            if claimed_handoff_slot {
                hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
            }
            return;
        }

        let mut input_queue =
            PendingInputQueue::new(hello.session_id, initial_confirmed_input_offset);
        let (mut backend_rx, overflowed_flag, overflow_notify) =
            hub.subscribe_session(hello.session_id);
        let mut expected_next_output_offset: Option<u64> = Some(initial_offset);
        let mut resync_pending = false;
        let mut resync_requested = false;
        let mut min_output_offset: u64 = initial_offset;
        let mut last_reported_credits_zero = false;
        let mut input_retry_deadline: Option<tokio::time::Instant> = None;
        let mut exit_drain_deadline: Option<tokio::time::Instant> = None;
        let mut host_exited = false;
        let mut received_authoritative_exit = false;
        let mut host_incomplete_drain = false;
        let mut ipc_eof = false;

        // Deliver authoritative initial SnapshotBarrier if output already exists.
        if let Some(snap) = attach_resp.snapshot
            && snap.at_offset > 0
        {
            let payload = snapshot_frame_to_barrier_payload(&snap);
            min_output_offset = snap.at_offset;
            expected_next_output_offset = Some(snap.at_offset);
            if !send_snapshot_barrier_frame(&mut ws, &mut flow, hello.session_id, payload).await {
                if claimed_handoff_slot {
                    hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
                }
                return;
            }
        }

        // Replay any output/overflow/promotion/exit events captured during the initial
        // snapshot handshake (`Board A F9`), discarding `end_offset <= initial_offset`!
        for ev in early_events {
            match ev {
                SessionHostEventPush::OutputChunk {
                    start_offset,
                    bytes,
                    ..
                } => {
                    if !ingest_live_output_chunk(
                        &mut ws,
                        &mut flow,
                        start_offset,
                        bytes,
                        &mut resync_pending,
                        &mut resync_requested,
                        min_output_offset,
                        &mut expected_next_output_offset,
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                    )
                    .await
                    {
                        if claimed_handoff_slot {
                            hub.release_prepared_handoff_binding_for_stream(
                                hello_frame.stream_id,
                                false,
                            );
                        }
                        return;
                    }
                }
                SessionHostEventPush::OutputOverflow { .. } => {
                    trigger_snapshot_resync(
                        &mut resync_pending,
                        &mut resync_requested,
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                    )
                    .await;
                }
                SessionHostEventPush::QuiescencePromoted {
                    lease,
                    handoff_id,
                    confirmed_input_offset,
                    ..
                } => {
                    if should_accept_promoted_lease(
                        allow_write,
                        pending_promotion_binding_id,
                        pending_promotion_handoff_id,
                        pending_quiescence_target,
                        &lease,
                        handoff_id,
                    ) {
                        quiescence_pending = false;
                        pending_promotion_binding_id = None;
                        pending_promotion_handoff_id = None;
                        pending_quiescence_target = None;
                        if claimed_handoff_slot {
                            hub.release_prepared_handoff_binding_for_stream(
                                hello_frame.stream_id,
                                true,
                            );
                            claimed_handoff_slot = false;
                        }
                        let _ = hub.record_local_writer_lease_if_epoch(
                            expected_epoch,
                            hello.session_id,
                            entry.host_incarnation,
                            lease.clone(),
                        );
                        input_queue.reset_for_lease(confirmed_input_offset);
                        if let Some(grant_frame) =
                            build_lease_grant_frame(&flow, &lease, confirmed_input_offset)
                            && let Ok(wire) = grant_frame.encode()
                            && ws.send(Message::Binary(wire.into())).await.is_err()
                        {
                            return;
                        }
                        writer_lease = Some(lease);
                        owns_writer_lease = true;
                    }
                }
                SessionHostEventPush::Exited {
                    incomplete_drain, ..
                } => {
                    received_authoritative_exit = true;
                    if incomplete_drain {
                        host_incomplete_drain = true;
                    }
                    host_exited = true;
                    exit_drain_deadline = Some(tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE);
                }
                _ => {}
            }
        }

        // Drain any staged hub events immediately respecting credits and resync fencing.
        while let Ok(ev) = backend_rx.try_recv() {
            if !handle_backend_event(
                &mut ws,
                &mut flow,
                hello.session_id,
                ev,
                &mut resync_pending,
                &mut resync_requested,
                &mut min_output_offset,
                &mut expected_next_output_offset,
                &mut ipc_wr,
                session_key,
                &principal_id,
            )
            .await
            {
                if claimed_handoff_slot {
                    hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
                }
                return;
            }
        }

        loop {
            // If host exited and all pending output/resyncs have completely drained, close (`Board A F9`).
            // Emit clean `session_exited` ONLY when an authoritative `Exited { incomplete_drain: false }`
            // arrived; on host incomplete drain OR unconfirmed IPC EOF, emit explicit Error BEFORE closing!
            if host_exited
                && !resync_pending
                && flow.pending_output_bytes() == 0
                && !flow.is_output_paused()
            {
                let close_reason: &[u8] = if let Some(err_detail) =
                    classify_terminal_exit(received_authoritative_exit, host_incomplete_drain)
                {
                    let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload {
                        detail: err_detail.into(),
                    })
                    .unwrap_or_default();
                    let err_frame = SessionStreamFrame::new(
                        SessionStreamFrameKind::Error,
                        flow.account_epoch(),
                        flow.stream_id(),
                        flow.output_generation(),
                        err_payload,
                    );
                    if let Ok(wire) = err_frame.encode() {
                        let _ = ws.send(Message::Binary(wire.into())).await;
                    }
                    b"incomplete_final_output_delivery"
                } else {
                    b"session_exited"
                };
                let close_frame = SessionStreamFrame::new(
                    SessionStreamFrameKind::Close,
                    flow.account_epoch(),
                    flow.stream_id(),
                    flow.output_generation(),
                    close_reason.to_vec(),
                );
                if let Ok(wire) = close_frame.encode() {
                    let _ = ws.send(Message::Binary(wire.into())).await;
                }
                let _ = ws.close(None).await;
                break;
            }

            // Check for any subscriber-channel overflow flagged by `publish_session_event`.
            if overflowed_flag.swap(false, Ordering::AcqRel) {
                trigger_snapshot_resync(
                    &mut resync_pending,
                    &mut resync_requested,
                    &mut ipc_wr,
                    session_key,
                    &principal_id,
                )
                .await;
            }

            let credits_zero = flow.remaining_credit_bytes() == 0;
            if credits_zero != last_reported_credits_zero {
                last_reported_credits_zero = credits_zero;
                hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                    session_id: hello.session_id,
                    credits_zero,
                    quiescence_pending,
                });
            }

            tokio::select! {
                biased;
                changed = epoch_rx.changed() => {
                    if changed.is_err() || *epoch_rx.borrow_and_update() != flow.account_epoch() {
                        let close_frame = SessionStreamFrame::new(
                            SessionStreamFrameKind::Close,
                            flow.account_epoch(),
                            flow.stream_id(),
                            flow.output_generation(),
                            b"account_epoch_changed".to_vec(),
                        );
                        if let Ok(wire) = close_frame.encode() {
                            let _ = ws.send(Message::Binary(wire.into())).await;
                        }
                        let _ = ws.close(None).await;
                        break;
                    }
                }
                _ = async {
                    match exit_drain_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if exit_drain_deadline.is_some() => {
                    // Client failed to replenish credits / ack snapshot barrier before grace
                    // expiry -> emit explicit Error rather than silently losing final output (`Board A F9`)!
                    let _ = send_error_frame(
                        &mut ws,
                        &flow,
                        &SessionStreamError::InvalidPayload {
                            detail: "incomplete_final_output_delivery: pending output undrained before exit".into(),
                        },
                    )
                    .await;
                    break;
                }
                _ = async {
                    match input_retry_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if input_retry_deadline.is_some() => {
                    input_retry_deadline = None;
                    if let Some(ref lease) = writer_lease
                        && !quiescence_pending
                        && dispatch_next_pending_input(
                            &mut ipc_wr,
                            &mut input_queue,
                            lease,
                            session_key,
                            Some(&hub),
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ = overflow_notify.notified() => {
                    if overflowed_flag.swap(false, Ordering::AcqRel) {
                        trigger_snapshot_resync(
                            &mut resync_pending,
                            &mut resync_requested,
                            &mut ipc_wr,
                            session_key,
                            &principal_id,
                        )
                        .await;
                    }
                }
                maybe_msg = ws.next() => {
                    let Some(Ok(msg)) = maybe_msg else {
                        break;
                    };
                    match msg {
                        Message::Binary(raw) => {
                            let t_recv = Instant::now();
                            let frame = match SessionStreamFrame::decode(&raw) {
                                Ok(f) => f,
                                Err(err) => {
                                    let _ = send_error_frame(&mut ws, &flow, &err).await;
                                    break;
                                }
                            };
                            if let Err(err) = flow.validate_inbound_fence(&frame) {
                                let _ = send_error_frame(&mut ws, &flow, &err).await;
                                break;
                            }
                            match frame.kind {
                                // Control & Input NEVER block when remaining_credit_bytes == 0!
                                SessionStreamFrameKind::Input => {
                                    let Some(ref lease) = writer_lease else {
                                        let detail = if quiescence_pending {
                                            "quiescence_pending: input fenced until prior OS write completes"
                                        } else {
                                            "input rejected: stream does not hold active writer lease"
                                        };
                                        let err_payload = serde_json::to_vec(
                                            &SessionStreamError::InvalidPayload {
                                                detail: detail.to_string(),
                                            },
                                        )
                                        .unwrap_or_default();
                                        let ef = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Error,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            err_payload,
                                        );
                                        if let Ok(wire) = ef.encode() {
                                            let _ = ws.send(Message::Binary(wire.into())).await;
                                        }
                                        continue;
                                    };
                                    if let Err(err) = input_queue.enqueue(frame.payload, t_recv) {
                                        let err_payload = serde_json::to_vec(
                                            &SessionStreamError::InvalidPayload {
                                                detail: err.to_string(),
                                            },
                                        )
                                        .unwrap_or_default();
                                        let ef = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Error,
                                            flow.account_epoch(),
                                            flow.stream_id(),
                                            flow.output_generation(),
                                            err_payload,
                                        );
                                        if let Ok(wire) = ef.encode() {
                                            let _ = ws.send(Message::Binary(wire.into())).await;
                                        }
                                        continue;
                                    }
                                    if dispatch_next_pending_input(
                                        &mut ipc_wr,
                                        &mut input_queue,
                                        lease,
                                        session_key,
                                        Some(&hub),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionStreamFrameKind::Control => {
                                    if let Ok(ctrl) =
                                        serde_json::from_slice::<SessionStreamControl>(&frame.payload)
                                    {
                                        match ctrl {
                                            SessionStreamControl::Ping { seq } => {
                                                let pong_payload =
                                                    serde_json::to_vec(&SessionStreamControl::Pong { seq })
                                                        .unwrap_or_default();
                                                let pong = SessionStreamFrame::new(
                                                    SessionStreamFrameKind::Control,
                                                    flow.account_epoch(),
                                                    flow.stream_id(),
                                                    flow.output_generation(),
                                                    pong_payload,
                                                );
                                                if let Ok(wire) = pong.encode()
                                                    && ws.send(Message::Binary(wire.into())).await.is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            SessionStreamControl::Resize {
                                                writer_gen,
                                                binding_gen,
                                                binding_id,
                                                resize_seq,
                                                cols,
                                                rows,
                                            } => {
                                                let (wg, bg, bid) = if let Some(ref l) = writer_lease {
                                                    (
                                                        if writer_gen == 0 { l.writer_gen } else { writer_gen },
                                                        if binding_gen == 0 { l.binding_gen } else { binding_gen },
                                                        if binding_id.is_nil() { l.binding_id } else { binding_id },
                                                    )
                                                } else {
                                                    (writer_gen, binding_gen, binding_id)
                                                };
                                                let _ = send_ipc_control(
                                                    &mut ipc_wr,
                                                    session_key,
                                                    &principal_id,
                                                    SessionControlIntent::Resize {
                                                        writer_gen: wg,
                                                        binding_gen: bg,
                                                        binding_id: bid,
                                                        resize_seq,
                                                        cols,
                                                        rows,
                                                    },
                                                    false,
                                                )
                                                .await;
                                            }
                                            SessionStreamControl::Signal { sig } => {
                                                if let Some(parsed) = parse_process_signal(&sig) {
                                                    let _ = send_ipc_control(
                                                        &mut ipc_wr,
                                                        session_key,
                                                        &principal_id,
                                                        SessionControlIntent::Signal { sig: parsed },
                                                        false,
                                                    )
                                                    .await;
                                                }
                                            }
                                            SessionStreamControl::NotifyPolicy {
                                                min_duration_secs,
                                                on_nonzero_exit,
                                                disabled,
                                            } => {
                                                let _ = send_ipc_notify_policy(
                                                    &mut ipc_wr,
                                                    min_duration_secs,
                                                    on_nonzero_exit,
                                                    disabled,
                                                )
                                                .await;
                                            }
                                            SessionStreamControl::Detach => {
                                                if let Some(lease) = writer_lease.take() {
                                                    let _ = hub.clear_local_writer_lease_if_epoch(
                                                        expected_epoch,
                                                        hello.session_id,
                                                        entry.host_incarnation,
                                                    );
                                                    let _ = send_ipc_control(
                                                        &mut ipc_wr,
                                                        session_key,
                                                        &principal_id,
                                                        SessionControlIntent::Detach {
                                                            writer_gen: lease.writer_gen,
                                                            binding_gen: lease.binding_gen,
                                                            binding_id: lease.binding_id,
                                                        },
                                                        false,
                                                    )
                                                    .await;
                                                    owns_writer_lease = false;
                                                }
                                                let _ = ws.close(None).await;
                                                break;
                                            }
                                            SessionStreamControl::Pong { .. }
                                            | SessionStreamControl::LatencyTelemetry { .. }
                                            | SessionStreamControl::LeaseGrant { .. } => {}
                                        }
                                    }
                                }
                                SessionStreamFrameKind::CreditReplenish => {
                                    if let Err(err) = flow.apply_credit_replenish(&frame) {
                                        let _ = send_error_frame(&mut ws, &flow, &err).await;
                                        break;
                                    }
                                    if !resync_pending && !flush_pending_output(&mut ws, &mut flow).await {
                                        break;
                                    }
                                }
                                SessionStreamFrameKind::SnapshotBarrierAck => {
                                    match flow.complete_snapshot_barrier(&frame) {
                                        Ok(_) => {
                                            if !resync_pending
                                                && !flush_pending_output(&mut ws, &mut flow).await
                                            {
                                                break;
                                            }
                                        }
                                        Err(err) => {
                                            let _ = send_error_frame(&mut ws, &flow, &err).await;
                                            break;
                                        }
                                    }
                                }
                                SessionStreamFrameKind::Close => {
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Message::Close(_) => break,
                        Message::Ping(p) => {
                            if ws.send(Message::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                ipc_raw = ipc_rx.recv(), if !ipc_eof => {
                    match ipc_raw {
                        Some(Ok(Some((IPC_SESSION_INPUT_ACK, body)))) => {
                            let Ok(ack_msg) = serde_json::from_slice::<SessionInputIpcResponse>(&body) else {
                                continue;
                            };
                            match ack_msg {
                                SessionInputIpcResponse::Ack { ack, pty_commit_ms } => {
                                    let sent_at = input_queue
                                        .on_ack(ack.written_offset)
                                        .unwrap_or_else(Instant::now);
                                    let total_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                    let sched_ms = (total_ms - pty_commit_ms).max(0.0);
                                    hub.emit_carrier_signal(CarrierStreamSignal::InputAcked {
                                        session_id: hello.session_id,
                                        written_offset: ack.written_offset,
                                        rtt_ms: total_ms,
                                    });
                                    let ack_frame = SessionStreamFrame::input_ack(
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        ack.written_offset,
                                        pty_commit_ms,
                                        sched_ms,
                                    );
                                    if let Ok(wire) = ack_frame.encode()
                                        && ws.send(Message::Binary(wire.into())).await.is_err()
                                    {
                                        break;
                                    }
                                    // Immediately dispatch the next queued input chunk if any!
                                    if let Some(ref lease) = writer_lease
                                        && !quiescence_pending
                                        && dispatch_next_pending_input(
                                            &mut ipc_wr,
                                            &mut input_queue,
                                            lease,
                                            session_key,
                                            Some(&hub),
                                        )
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputIpcResponse::QuiescencePending { .. } => {
                                    input_queue.on_retryable_reject(input_queue.confirmed_offset, false);
                                    quiescence_pending = true;
                                    hub.emit_carrier_signal(CarrierStreamSignal::AppBackpressure {
                                        session_id: hello.session_id,
                                        credits_zero: flow.remaining_credit_bytes() == 0,
                                        quiescence_pending: true,
                                    });
                                    let err_payload = serde_json::to_vec(
                                        &SessionStreamError::InvalidPayload {
                                            detail: "quiescence_pending".into(),
                                        },
                                    )
                                    .unwrap_or_default();
                                    let ef = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Error,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        err_payload,
                                    );
                                    if let Ok(wire) = ef.encode() {
                                        let _ = ws.send(Message::Binary(wire.into())).await;
                                    }
                                }
                                SessionInputIpcResponse::Fenced => {
                                    writer_lease = None;
                                    owns_writer_lease = false;
                                    let _ = hub.clear_local_writer_lease_if_epoch(
                                        expected_epoch,
                                        hello.session_id,
                                        entry.host_incarnation,
                                    );
                                    let close_frame = SessionStreamFrame::new(
                                        SessionStreamFrameKind::Close,
                                        flow.account_epoch(),
                                        flow.stream_id(),
                                        flow.output_generation(),
                                        b"writer_superseded".to_vec(),
                                    );
                                    if let Ok(wire) = close_frame.encode() {
                                        let _ = ws.send(Message::Binary(wire.into())).await;
                                    }
                                    let _ = ws.close(None).await;
                                    break;
                                }
                                SessionInputIpcResponse::WriteInFlight { written_offset } => {
                                    // Retain unwritten bytes and schedule non-dropping retry (`Board A F1`)!
                                    input_queue.on_retryable_reject(written_offset, false);
                                    input_retry_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_millis(5));
                                }
                                SessionInputIpcResponse::OutOfOrderGap { expected_offset, .. } => {
                                    // Rebase retained unwritten bytes onto authoritative offset & retry (`Board A F1`)!
                                    input_queue.on_retryable_reject(expected_offset, true);
                                    input_retry_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_millis(2));
                                }
                                SessionInputIpcResponse::Failed { detail, .. } => {
                                    let _ = send_error_frame(
                                        &mut ws,
                                        &flow,
                                        &SessionStreamError::InvalidPayload { detail },
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                        Some(Ok(Some((IPC_SESSION_CONTROL_RESP, body)))) => {
                            let Ok(resp) = crate::ssh_pty_host::decode_session_ipc_json::<
                                SessionControlIpcResponse,
                            >(&body) else {
                                continue;
                            };
                            if allow_write
                                && let ControlOutcome::Granted { lease }
                                | ControlOutcome::HandoffCommitted { lease } = resp.outcome
                            {
                                quiescence_pending = false;
                                input_queue.reset_for_lease(resp.confirmed_input_offset);
                                let _ = hub.record_local_writer_lease_if_epoch(
                                    expected_epoch,
                                    hello.session_id,
                                    entry.host_incarnation,
                                    lease.clone(),
                                );
                                if let Some(grant_frame) = build_lease_grant_frame(
                                    &flow,
                                    &lease,
                                    resp.confirmed_input_offset,
                                ) && let Ok(wire) = grant_frame.encode()
                                    && ws.send(Message::Binary(wire.into())).await.is_err()
                                {
                                    break;
                                }
                                writer_lease = Some(lease);
                                owns_writer_lease = true;
                            }
                            if let Some(snap) = resp.snapshot {
                                let payload = snapshot_frame_to_barrier_payload(&snap);
                                min_output_offset = snap.at_offset;
                                expected_next_output_offset = Some(snap.at_offset);
                                resync_pending = false;
                                resync_requested = false;
                                if !send_snapshot_barrier_frame(
                                    &mut ws,
                                    &mut flow,
                                    hello.session_id,
                                    payload,
                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                        Some(Ok(Some((IPC_SESSION_EVENT_PUSH, body)))) => {
                            let Ok(ev) = crate::ssh_pty_host::decode_session_ipc_json::<
                                SessionHostEventPush,
                            >(&body) else {
                                continue;
                            };
                            match ev {
                                SessionHostEventPush::OutputChunk {
                                    start_offset,
                                    bytes,
                                    ..
                                } => {
                                    if !ingest_live_output_chunk(
                                        &mut ws,
                                        &mut flow,
                                        start_offset,
                                        bytes,
                                        &mut resync_pending,
                                        &mut resync_requested,
                                        min_output_offset,
                                        &mut expected_next_output_offset,
                                        &mut ipc_wr,
                                        session_key,
                                        &principal_id,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                SessionHostEventPush::OutputOverflow { .. } => {
                                    // Explicit upstream IPC overflow -> immediate snapshot recovery (`Board A F9`)!
                                    trigger_snapshot_resync(
                                        &mut resync_pending,
                                        &mut resync_requested,
                                        &mut ipc_wr,
                                        session_key,
                                        &principal_id,
                                    )
                                    .await;
                                }
                                SessionHostEventPush::SnapshotReady(snap) => {
                                    let payload = snapshot_frame_to_barrier_payload(&snap);
                                    min_output_offset = snap.at_offset;
                                    expected_next_output_offset = Some(snap.at_offset);
                                    resync_pending = false;
                                    resync_requested = false;
                                    if !send_snapshot_barrier_frame(
                                        &mut ws,
                                        &mut flow,
                                        hello.session_id,
                                        payload,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                }
                                SessionHostEventPush::QuiescencePromoted {
                                    lease,
                                    handoff_id,
                                    confirmed_input_offset,
                                    ..
                                } => {
                                    // Apply ONLY to the stream owning this exact recipient_binding_id /
                                    // handoff_id / pending quiescence grant — NEVER unrelated viewers (`Board A F14`, `Board C #5`)!
                                    if should_accept_promoted_lease(
                                        allow_write,
                                        pending_promotion_binding_id,
                                        pending_promotion_handoff_id,
                                        pending_quiescence_target,
                                        &lease,
                                        handoff_id,
                                    ) {
                                        quiescence_pending = false;
                                        pending_promotion_binding_id = None;
                                        pending_promotion_handoff_id = None;
                                        pending_quiescence_target = None;
                                        if claimed_handoff_slot {
                                            hub.release_prepared_handoff_binding_for_stream(
                                                hello_frame.stream_id,
                                                true,
                                            );
                                            claimed_handoff_slot = false;
                                        }
                                        let _ = hub.record_local_writer_lease_if_epoch(
                                            expected_epoch,
                                            hello.session_id,
                                            entry.host_incarnation,
                                            lease.clone(),
                                        );
                                        input_queue.reset_for_lease(confirmed_input_offset);
                                        if let Some(grant_frame) = build_lease_grant_frame(
                                            &flow,
                                            &lease,
                                            confirmed_input_offset,
                                        ) && let Ok(wire) = grant_frame.encode()
                                            && ws.send(Message::Binary(wire.into())).await.is_err()
                                        {
                                            break;
                                        }
                                        writer_lease = Some(lease);
                                        owns_writer_lease = true;
                                        hub.emit_carrier_signal(
                                            CarrierStreamSignal::AppBackpressure {
                                                session_id: hello.session_id,
                                                credits_zero: flow.remaining_credit_bytes() == 0,
                                                quiescence_pending: false,
                                            },
                                        );
                                    }
                                }
                                SessionHostEventPush::Exited {
                                    incomplete_drain, ..
                                } => {
                                    received_authoritative_exit = true;
                                    if incomplete_drain {
                                        host_incomplete_drain = true;
                                    }
                                    if !resync_pending {
                                        let _ = flush_pending_output(&mut ws, &mut flow).await;
                                    }
                                    host_exited = true;
                                    exit_drain_deadline = Some(
                                        tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE,
                                    );
                                }
                                _ => {}
                            }
                        }
                        Some(Ok(Some(_))) => {}
                        Some(Ok(None)) | Some(Err(_)) | None => {
                            // Never abandon pending downstream output drain on upstream IPC EOF (`Board A F9`),
                            // AND NEVER treat an unconfirmed IPC EOF without prior authoritative `Exited`
                            // as a clean `session_exited`!
                            ipc_eof = true;
                            host_exited = true;
                            if !received_authoritative_exit {
                                host_incomplete_drain = true;
                            }
                            if resync_pending {
                                let _ = send_error_frame(
                                    &mut ws,
                                    &flow,
                                    &SessionStreamError::InvalidPayload {
                                        detail: "incomplete_final_output_delivery: host IPC closed before snapshot resync completed".into(),
                                    },
                                )
                                .await;
                                break;
                            }
                            if !flush_pending_output(&mut ws, &mut flow).await {
                                break;
                            }
                            if flow.pending_output_bytes() > 0 || flow.is_output_paused() {
                                exit_drain_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE
                                });
                            }
                        }
                    }
                }
                maybe_ev = backend_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        break;
                    };
                    if !handle_backend_event(
                        &mut ws,
                        &mut flow,
                        hello.session_id,
                        ev,
                        &mut resync_pending,
                        &mut resync_requested,
                        &mut min_output_offset,
                        &mut expected_next_output_offset,
                        &mut ipc_wr,
                        session_key,
                        &principal_id,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }

        if claimed_handoff_slot {
            hub.release_prepared_handoff_binding_for_stream(hello_frame.stream_id, false);
        }

        // 6. Clean disconnect notification to `SessionArbiter` if this stream owns a lease,
        //    or cancel any pending `QuiescencePending` / prepared-handoff promotion owned by
        //    this stream (`Board A F2`, `Board A F13`, `Board C #1`)!
        if owns_writer_lease && let Some(lease) = writer_lease.take() {
            let _ = send_ipc_control(
                &mut ipc_wr,
                session_key,
                &principal_id,
                SessionControlIntent::Disconnect {
                    writer_gen: lease.writer_gen,
                    binding_gen: lease.binding_gen,
                    binding_id: lease.binding_id,
                },
                false,
            )
            .await;
        } else if quiescence_pending
            && let Some((wg, bg)) = pending_quiescence_target.take()
        {
            let _ = send_ipc_quiesce_cancel(
                &mut ipc_wr,
                wg,
                bg,
                pending_promotion_binding_id,
                pending_promotion_handoff_id,
            )
            .await;
        } else if let Some(hid) = pending_promotion_handoff_id.take() {
            let sent_ok = send_ipc_handoff_cancel(
                &mut ipc_wr,
                hid,
                "recipient_stream_disconnected".to_string(),
                false,
            )
            .await
            .is_ok();
            let confirmed_on_ipc = if sent_ok {
                let dl = tokio::time::Instant::now() + Duration::from_secs(2);
                loop {
                    let rem = dl.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        break false;
                    }
                    match tokio::time::timeout(rem, ipc_rx.recv()).await {
                        Ok(Some(Ok(Some((
                            crate::ssh_pty_host::IPC_SESSION_HANDOFF_CANCEL_RESP,
                            _,
                        ))))) => break true,
                        Ok(Some(Ok(Some(_)))) => continue,
                        _ => break false,
                    }
                }
            } else {
                false
            };
            if !confirmed_on_ipc
                && let Some(primary) = crate::local_http_api::primary_hub()
            {
                let now_c = crate::ssh_persist::handoff::now_unix_ms();
                primary.handoff.enqueue_pending_cancellation_with_mode(
                    hid,
                    session_key,
                    "recipient_stream_disconnected",
                    false,
                    now_c,
                );
                primary.ensure_handoff_cancellation_retry_worker();
            }
        }
    }
}

#[cfg(feature = "ssh-server")]
async fn trigger_snapshot_resync<W>(
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) where
    W: AsyncWrite + Unpin,
{
    *resync_pending = true;
    if !*resync_requested {
        *resync_requested = true;
        let _ = send_ipc_control(
            ipc_wr,
            session_key,
            principal_id,
            meshharbor_node_core::session::SessionControlIntent::QueryStatus,
            true,
        )
        .await;
    }
}

#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
async fn ingest_live_output_chunk<S, W>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    mut start_offset: u64,
    mut bytes: Vec<u8>,
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    min_output_offset: u64,
    expected_next_output_offset: &mut Option<u64>,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    if bytes.is_empty() {
        return true;
    }
    if *resync_pending {
        // Fence off all post-gap live bytes on the stale `output_generation` until
        // the authoritative `SnapshotBarrier` arrives (`P1 #14`).
        return true;
    }
    let end_offset = start_offset.saturating_add(bytes.len() as u64);
    if end_offset <= min_output_offset {
        return true;
    }
    if start_offset < min_output_offset {
        let trim = (min_output_offset - start_offset) as usize;
        bytes.drain(..trim);
        start_offset = min_output_offset;
    }

    // Detect any upstream offset gap (e.g. IPC burst overflow) -> escalate immediately
    // to an authoritative `SnapshotBarrier` instead of delivering a silent hole (`P1 #14`).
    if let Some(expected) = *expected_next_output_offset
        && start_offset > expected
    {
        trigger_snapshot_resync(
            resync_pending,
            resync_requested,
            ipc_wr,
            session_key,
            principal_id,
        )
        .await;
        return true;
    }

    if !flow.enqueue_live_output(start_offset, bytes) {
        // Backpressure overflow: NEVER silently drop and continue emitting post-gap bytes
        // on the same `output_generation`! Escalate immediately to `SnapshotBarrier` (`P1 #14`).
        trigger_snapshot_resync(
            resync_pending,
            resync_requested,
            ipc_wr,
            session_key,
            principal_id,
        )
        .await;
        return true;
    }
    *expected_next_output_offset = Some(end_offset);
    flush_pending_output(ws, flow).await
}

#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
async fn handle_backend_event<S, W>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    session_id: Uuid,
    ev: LocalStreamBackendEvent,
    resync_pending: &mut bool,
    resync_requested: &mut bool,
    min_output_offset: &mut u64,
    expected_next_output_offset: &mut Option<u64>,
    ipc_wr: &mut W,
    session_key: meshharbor_node_core::session::SessionKey,
    principal_id: &str,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    match ev {
        LocalStreamBackendEvent::Output {
            start_offset,
            bytes,
        } => {
            ingest_live_output_chunk(
                ws,
                flow,
                start_offset,
                bytes,
                resync_pending,
                resync_requested,
                *min_output_offset,
                expected_next_output_offset,
                ipc_wr,
                session_key,
                principal_id,
            )
            .await
        }
        LocalStreamBackendEvent::SnapshotBarrier(payload) => {
            *min_output_offset = payload.at_offset;
            *expected_next_output_offset = Some(payload.at_offset);
            *resync_pending = false;
            *resync_requested = false;
            send_snapshot_barrier_frame(ws, flow, session_id, payload).await
        }
    }
}

#[cfg(feature = "ssh-server")]
async fn send_snapshot_barrier_frame<S>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
    session_id: Uuid,
    payload: SnapshotBarrierPayload,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let estimated_bytes =
        (payload.state_b64.len() + payload.parser_carry_b64.len()).max(64) as u64;
    let broker = crate::ssh_persist::resource_broker();
    let _snap_guard = match broker.try_reserve_snapshot_guard(session_id, estimated_bytes) {
        Ok(g) => Some(g),
        Err(crate::ssh_persist::resource_broker::ResourceAdmissionError::SessionNotRegistered(
            _,
        )) => None,
        Err(err) => {
            let _ = send_error_frame(
                ws,
                flow,
                &SessionStreamError::InvalidPayload {
                    detail: format!("snapshot_admission_rejected: {err}"),
                },
            )
            .await;
            return false;
        }
    };
    let Ok(frame) = flow.begin_snapshot_barrier(payload) else {
        return false;
    };
    let Ok(wire) = frame.encode() else {
        return false;
    };
    ws.send(Message::Binary(wire.into())).await.is_ok()
}

#[cfg(feature = "ssh-server")]
async fn flush_pending_output<S>(
    ws: &mut WebSocketStream<S>,
    flow: &mut HostStreamFlowController,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(frame) = flow.pop_outbound_output() {
        let Ok(wire) = frame.encode() else {
            return false;
        };
        if ws.send(Message::Binary(wire.into())).await.is_err() {
            return false;
        }
    }
    true
}

async fn send_error_frame<S>(
    ws: &mut WebSocketStream<S>,
    flow: &HostStreamFlowController,
    err: &SessionStreamError,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(err).unwrap_or_default();
    let frame = SessionStreamFrame::new(
        SessionStreamFrameKind::Error,
        flow.account_epoch(),
        flow.stream_id(),
        flow.output_generation(),
        payload,
    );
    if let Ok(wire) = frame.encode() {
        let _ = ws.send(Message::Binary(wire.into())).await;
    }
    let _ = ws.close(None).await;
    false
}

/// Bridge an authenticated control-plane browser WebSocket session stream directly to a
/// live local `ssh-pty-host` IPC session over the opaque E2EE signaling relay (`Board A F16`, `Board B #7`).
///
/// Enforces:
/// - Mandatory `CipherHandshake` (`P-256 ECDH + HKDF-SHA256 + AES-256-GCM`) BEFORE exchanging
///   ANY terminal output, snapshot barrier, input, control, or error frames!
/// - Zero plaintext terminal frames ever sent or accepted on the outer relay wire.
/// - Dedicated cancel-safe IPC reader task (`Board A F12`).
/// - Bounded non-dropping pending input queue with monotonic offsets (`Board A F1`).
/// - Subscribe-before-snapshot, explicit `OutputOverflow` recovery, and bounded final drain (`Board A F9`).
/// - Targeted `LeaseGrant` promotion strictly matching this stream (`Board A F14`).
/// - Strict read-only rejection for `"watch"` / `"replay"` modes on decrypted inner frames.
#[cfg(feature = "ssh-server")]
#[allow(clippy::too_many_arguments)]
pub async fn run_remote_bridge_stream(
    stream_id: Uuid,
    session_id: Uuid,
    mode: String,
    principal_id: String,
    initial_credits: u32,
    resume_lease: Option<(Uuid, u64, u64)>,
    mut inbound_rx: mpsc::Receiver<Vec<u8>>,
    outbound_tx: mpsc::Sender<meshharbor_remote_control::signaling::ClientMsg>,
    device_key: Option<Arc<crate::peer_auth::DeviceKey>>,
) {
    use meshharbor_node_core::pty_resume::frame::write_raw_frame;
    use meshharbor_node_core::session::{
        ControlOutcome, SessionControlIntent, SessionKey,
    };
    use meshharbor_remote_control::signaling::ClientMsg;

    use crate::ssh_persist::e2ee::SessionStreamE2eeAgent;
    use crate::ssh_pty_host::{
        IPC_SESSION_CONTROL_RESP, IPC_SESSION_EVENT_PUSH, IPC_SESSION_INPUT_ACK,
        IPC_SESSION_SUBSCRIBE_EVENTS, SessionControlIpcResponse, SessionHostEventPush,
        SessionInputIpcResponse, SessionSubscribeEventsRequest,
    };

    let stream_id_str = stream_id.to_string();
    let allow_write = mode.eq_ignore_ascii_case("attach");
    let effective_principal = if principal_id.trim().is_empty() {
        "remote-browser".to_string()
    } else {
        principal_id
    };

    let send_outer_frame = |tx: &mpsc::Sender<ClientMsg>, frame: &SessionStreamFrame| -> bool {
        let Ok(wire) = frame.encode() else {
            return false;
        };
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&wire);
        tx.try_send(ClientMsg::SshSessionStreamFrame {
            stream_id: stream_id_str.clone(),
            payload_b64,
        })
        .is_ok()
    };

    let send_encrypted_frame = |tx: &mpsc::Sender<ClientMsg>,
                                cipher: &mut SessionStreamE2eeAgent,
                                account_epoch: u64,
                                inner: &SessionStreamFrame|
     -> bool {
        let Ok(outer) = cipher.encrypt_agent_frame(inner, account_epoch) else {
            return false;
        };
        send_outer_frame(tx, &outer)
    };

    let notify_closed = |tx: &mpsc::Sender<ClientMsg>, reason: &str| {
        let _ = tx.try_send(ClientMsg::SshSessionStreamClosed {
            stream_id: stream_id_str.clone(),
            reason: reason.to_string(),
        });
    };

    // 1. Complete mandatory end-to-end `CipherHandshake` BEFORE sending ANY terminal data (`Board A F16`, `Board B #7`)!
    let mut e2ee = loop {
        match tokio::time::timeout(Duration::from_secs(10), inbound_rx.recv()).await {
            Ok(Some(raw)) => {
                let Ok(outer) = SessionStreamFrame::decode(&raw) else {
                    notify_closed(&outbound_tx, "invalid_e2ee_handshake_frame");
                    return;
                };
                if outer.stream_id != stream_id {
                    notify_closed(&outbound_tx, "stream_id_mismatch");
                    return;
                }
                match outer.kind {
                    SessionStreamFrameKind::CipherHandshake => {
                        let Ok(client_hs) = outer.decode_cipher_handshake() else {
                            notify_closed(&outbound_tx, "invalid_cipher_handshake_payload");
                            return;
                        };
                        match SessionStreamE2eeAgent::accept_client_handshake(
                            &client_hs,
                            stream_id,
                            session_id,
                            &mode,
                            device_key.as_deref(),
                        ) {
                            Ok((agent_cipher, agent_hs)) => {
                                let Ok(hs_frame) = SessionStreamFrame::cipher_handshake(
                                    outer.account_epoch,
                                    stream_id,
                                    &agent_hs,
                                ) else {
                                    notify_closed(&outbound_tx, "encode_agent_handshake_failed");
                                    return;
                                };
                                if !send_outer_frame(&outbound_tx, &hs_frame) {
                                    notify_closed(&outbound_tx, "outbound_closed");
                                    return;
                                }
                                break agent_cipher;
                            }
                            Err(e) => {
                                notify_closed(&outbound_tx, &format!("e2ee_handshake_failed: {e}"));
                                return;
                            }
                        }
                    }
                    SessionStreamFrameKind::Close => {
                        notify_closed(&outbound_tx, "client_close");
                        return;
                    }
                    SessionStreamFrameKind::CreditReplenish
                    | SessionStreamFrameKind::SnapshotBarrierAck => continue,
                    _ => {
                        // Fail closed: NEVER accept plaintext Input/Control before E2EE handshake!
                        notify_closed(&outbound_tx, "e2ee_handshake_required");
                        return;
                    }
                }
            }
            Ok(None) => {
                notify_closed(&outbound_tx, "upstream_closed_before_e2ee_handshake");
                return;
            }
            Err(_) => {
                notify_closed(&outbound_tx, "e2ee_handshake_timeout");
                return;
            }
        }
    };

    let Some(entry) = crate::ssh_persist::lookup_session_entry_by_uuid(session_id) else {
        notify_closed(&outbound_tx, "session_not_found");
        return;
    };

    let (entry, ipc_stream) =
        match crate::ssh_persist::connect_live_session_ipc(session_id, entry.host_incarnation).await
        {
            Ok(pair) => pair,
            Err(detail) => {
                notify_closed(&outbound_tx, &detail);
                return;
            }
        };

    let broker = crate::ssh_persist::resource_broker();
    let viewer_queue_bytes = (MAX_HOST_PENDING_OUTPUT_BYTES as u64)
        .min(broker.envelope().per_viewer_output_queue_bytes as u64);
    if let Err(err) = broker.admit_viewer(session_id, stream_id, viewer_queue_bytes) {
        notify_closed(&outbound_tx, &format!("viewer_admission_rejected: {err}"));
        return;
    }
    let _viewer_guard = ViewerBrokerGuard {
        session_id,
        viewer_id: stream_id,
    };

    let agent_oid = entry
        .descriptor
        .agent_id
        .parse::<meshharbor_id::ObjectId>()
        .unwrap_or_else(|_| meshharbor_id::ObjectId::new());
    let session_key = SessionKey {
        agent_id: agent_oid,
        session_id,
        host_incarnation: entry.host_incarnation,
    };
    let mut flow = HostStreamFlowController::new(1, stream_id, initial_credits);
    let (ipc_rd, mut ipc_wr) = tokio::io::split(ipc_stream);
    let (mut ipc_rx, reader_handle) = spawn_ipc_frame_reader(ipc_rd);
    let _reader_abort = AbortHandleOnDrop(reader_handle);

    // Subscribe STRICTLY BEFORE capturing initial snapshot (`Board A F9`)!
    let sub_req = SessionSubscribeEventsRequest {
        include_output: true,
        include_snapshot: false,
        include_directory_events: false,
        handoff_binding_id: None,
        handoff_id: None,
    };
    if let Ok(sub_body) = serde_json::to_vec(&sub_req)
        && write_raw_frame(&mut ipc_wr, IPC_SESSION_SUBSCRIBE_EVENTS, &sub_body)
            .await
            .is_err()
    {
        notify_closed(&outbound_tx, "ipc_subscribe_failed");
        return;
    }

    let mut early_events: Vec<SessionHostEventPush> = Vec::new();
    let mut writer_lease: Option<WriterLease> = None;
    let mut owns_writer_lease = false;
    let mut quiescence_pending = false;
    let mut pending_promotion_binding_id: Option<Uuid> = None;
    let mut pending_quiescence_target: Option<(u64, u64)> = None;
    let mut initial_confirmed_input_offset: u64 = 0;
    let mut initial_snapshot: Option<meshharbor_node_core::session::SnapshotFrame> = None;

    // When reconnecting after HTTP takeover/steal/handoff (`Board C #5`), bind the
    // HTTP-granted writer lease authoritatively via `PrepareReconnect` + `CommitReconnect`
    // so the replacement browser socket actually acquires writer authority!
    let mut bound_via_resume = false;
    if allow_write && let Some((res_bid, res_wg, res_bg)) = resume_lease {
        if send_ipc_control(
            &mut ipc_wr,
            session_key,
            &effective_principal,
            SessionControlIntent::PrepareReconnect {
                expected_writer_gen: res_wg,
                current_binding_gen: res_bg,
                current_binding_id: res_bid,
            },
            true,
        )
        .await
        .is_ok()
            && let Ok(prep_resp) = wait_control_response_buffering_events(
                &mut ipc_rx,
                &mut early_events,
                Duration::from_secs(5),
            )
            .await
        {
            if initial_snapshot.is_none() {
                initial_snapshot = prep_resp.snapshot;
            }
            if let ControlOutcome::PreparedReconnect {
                writer_gen: prep_wg,
                prepared_binding_id,
                ..
            } = prep_resp.outcome
                && send_ipc_control(
                    &mut ipc_wr,
                    session_key,
                    &effective_principal,
                    SessionControlIntent::CommitReconnect {
                        expected_writer_gen: prep_wg,
                        prepared_binding_id,
                        quiesce_wait_ms: 500,
                    },
                    true,
                )
                .await
                .is_ok()
                && let Ok(commit_resp) = wait_control_response_buffering_events(
                    &mut ipc_rx,
                    &mut early_events,
                    Duration::from_secs(5),
                )
                .await
            {
                if commit_resp.snapshot.is_some() {
                    initial_snapshot = commit_resp.snapshot;
                }
                match commit_resp.outcome {
                    ControlOutcome::Granted { lease }
                    | ControlOutcome::HandoffCommitted { lease } => {
                        initial_confirmed_input_offset = commit_resp.confirmed_input_offset;
                        writer_lease = Some(lease);
                        owns_writer_lease = true;
                        bound_via_resume = true;
                    }
                    ControlOutcome::QuiescencePending {
                        writer_gen: q_wg,
                        binding_gen: q_bg,
                        ..
                    } => {
                        quiescence_pending = true;
                        pending_promotion_binding_id = Some(prepared_binding_id);
                        pending_quiescence_target = Some((q_wg, q_bg));
                        initial_confirmed_input_offset = commit_resp.confirmed_input_offset;
                        bound_via_resume = true;
                    }
                    ControlOutcome::SessionExited { .. } => {
                        notify_closed(&outbound_tx, "session_exited");
                        return;
                    }
                    _ => {}
                }
            }
        }
    }

    if !bound_via_resume {
        let initial_intent = if allow_write {
            SessionControlIntent::Attach {
                quiesce_wait_ms: 500,
            }
        } else {
            SessionControlIntent::Watch
        };
        if let Err(detail) = send_ipc_control(
            &mut ipc_wr,
            session_key,
            &effective_principal,
            initial_intent,
            true,
        )
        .await
        {
            notify_closed(&outbound_tx, &detail);
            return;
        }

        let attach_resp = match wait_control_response_buffering_events(
            &mut ipc_rx,
            &mut early_events,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(r) => r,
            Err(detail) => {
                notify_closed(&outbound_tx, &detail);
                return;
            }
        };

        initial_confirmed_input_offset = attach_resp.confirmed_input_offset;
        initial_snapshot = attach_resp.snapshot;

        match attach_resp.outcome {
            ControlOutcome::Granted { lease } | ControlOutcome::HandoffCommitted { lease } => {
                if allow_write {
                    writer_lease = Some(lease);
                    owns_writer_lease = true;
                }
            }
            ControlOutcome::QuiescencePending {
                writer_gen,
                binding_gen,
                ..
            } => {
                quiescence_pending = true;
                pending_quiescence_target = Some((writer_gen, binding_gen));
            }
            ControlOutcome::WriterOccupied { .. } => {
                let _ = send_ipc_control(
                    &mut ipc_wr,
                    session_key,
                    &effective_principal,
                    SessionControlIntent::Watch,
                    false,
                )
                .await;
                let _ = wait_control_response_buffering_events(
                    &mut ipc_rx,
                    &mut early_events,
                    Duration::from_secs(3),
                )
                .await;
            }
            ControlOutcome::ObserverAttached { .. } | ControlOutcome::Ok => {}
            ControlOutcome::SessionExited { .. } => {
                notify_closed(&outbound_tx, "session_exited");
                return;
            }
            other => {
                notify_closed(&outbound_tx, &format!("attach_rejected: {other:?}"));
                return;
            }
        }
    }

    let mut input_queue = PendingInputQueue::new(session_id, initial_confirmed_input_offset);
    let initial_offset = initial_snapshot
        .as_ref()
        .map(|s| s.at_offset)
        .unwrap_or(0);
    let mut expected_next_output_offset: Option<u64> = Some(initial_offset);
    let mut resync_pending = false;
    let mut resync_requested = false;
    let mut min_output_offset: u64 = initial_offset;
    let mut close_reason = "stream_closed";
    let mut input_retry_deadline: Option<tokio::time::Instant> = None;
    let mut exit_drain_deadline: Option<tokio::time::Instant> = None;
    let mut host_exited = false;
    let mut received_authoritative_exit = false;
    let mut host_incomplete_drain = false;
    let mut ipc_eof = false;

    // Enforce `NodeResourceBroker::try_reserve_snapshot_guard` strictly on every browser
    // snapshot barrier (`Board A F4`) — NEVER ignore admission rejection!
    let try_emit_encrypted_snapshot =
        |snap: &meshharbor_node_core::session::SnapshotFrame,
         flow: &mut HostStreamFlowController,
         e2ee: &mut SessionStreamE2eeAgent|
         -> Result<(), &'static str> {
            let payload = snapshot_frame_to_barrier_payload(snap);
            let snap_bytes =
                (payload.state_b64.len() + payload.parser_carry_b64.len()).max(64) as u64;
            let _snap_guard = match broker.try_reserve_snapshot_guard(session_id, snap_bytes) {
                Ok(g) => Some(g),
                Err(crate::ssh_persist::resource_broker::ResourceAdmissionError::SessionNotRegistered(_)) => None,
                Err(err) => {
                    let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload {
                        detail: format!("snapshot_admission_rejected: {err}"),
                    })
                    .unwrap_or_default();
                    let ef = SessionStreamFrame::new(
                        SessionStreamFrameKind::Error,
                        flow.account_epoch(),
                        stream_id,
                        flow.output_generation(),
                        err_payload,
                    );
                    let _ = send_encrypted_frame(&outbound_tx, e2ee, flow.account_epoch(), &ef);
                    return Err("snapshot_admission_rejected");
                }
            };
            let Ok(frame) = flow.begin_snapshot_barrier(payload) else {
                return Err("snapshot_barrier_encode_failed");
            };
            if !send_encrypted_frame(&outbound_tx, e2ee, flow.account_epoch(), &frame) {
                return Err("outbound_closed");
            }
            Ok(())
        };

    // Push encrypted `LeaseGrant` if this remote attach already owns the writer lease!
    if let Some(ref lease) = writer_lease
        && let Some(grant_frame) =
            build_lease_grant_frame(&flow, lease, initial_confirmed_input_offset)
        && !send_encrypted_frame(&outbound_tx, &mut e2ee, flow.account_epoch(), &grant_frame)
    {
        close_reason = "outbound_closed";
    }

    if close_reason == "stream_closed"
        && let Some(snap) = initial_snapshot
        && snap.at_offset > 0
    {
        min_output_offset = snap.at_offset;
        expected_next_output_offset = Some(snap.at_offset);
        if let Err(reason) = try_emit_encrypted_snapshot(&snap, &mut flow, &mut e2ee) {
            close_reason = reason;
        }
    }

    // Replay events buffered during initial snapshot capture (`Board A F9`).
    if close_reason == "stream_closed" {
        for ev in early_events {
            match ev {
                SessionHostEventPush::OutputChunk {
                    mut start_offset,
                    mut bytes,
                    ..
                } => {
                    if bytes.is_empty() || resync_pending {
                        continue;
                    }
                    let end_offset = start_offset.saturating_add(bytes.len() as u64);
                    if end_offset <= min_output_offset {
                        continue;
                    }
                    if start_offset < min_output_offset {
                        let trim = (min_output_offset - start_offset) as usize;
                        bytes.drain(..trim);
                        start_offset = min_output_offset;
                    }
                    let gap = expected_next_output_offset.is_some_and(|exp| start_offset > exp);
                    if gap || !flow.enqueue_live_output(start_offset, bytes) {
                        trigger_snapshot_resync(
                            &mut resync_pending,
                            &mut resync_requested,
                            &mut ipc_wr,
                            session_key,
                            &effective_principal,
                        )
                        .await;
                        continue;
                    }
                    expected_next_output_offset = Some(end_offset);
                    while let Some(out_frame) = flow.pop_outbound_output() {
                        if !send_encrypted_frame(
                            &outbound_tx,
                            &mut e2ee,
                            flow.account_epoch(),
                            &out_frame,
                        ) {
                            close_reason = "outbound_closed";
                            break;
                        }
                    }
                }
                SessionHostEventPush::OutputOverflow { .. } => {
                    trigger_snapshot_resync(
                        &mut resync_pending,
                        &mut resync_requested,
                        &mut ipc_wr,
                        session_key,
                        &effective_principal,
                    )
                    .await;
                }
                SessionHostEventPush::QuiescencePromoted {
                    lease,
                    handoff_id,
                    confirmed_input_offset,
                    ..
                } => {
                    if should_accept_promoted_lease(
                        allow_write,
                        pending_promotion_binding_id,
                        None,
                        pending_quiescence_target,
                        &lease,
                        handoff_id,
                    ) {
                        quiescence_pending = false;
                        pending_promotion_binding_id = None;
                        pending_quiescence_target = None;
                        input_queue.reset_for_lease(confirmed_input_offset);
                        if let Some(grant_frame) =
                            build_lease_grant_frame(&flow, &lease, confirmed_input_offset)
                            && !send_encrypted_frame(
                                &outbound_tx,
                                &mut e2ee,
                                flow.account_epoch(),
                                &grant_frame,
                            )
                        {
                            close_reason = "outbound_closed";
                            break;
                        }
                        writer_lease = Some(lease);
                        owns_writer_lease = true;
                    }
                }
                SessionHostEventPush::Exited {
                    incomplete_drain, ..
                } => {
                    received_authoritative_exit = true;
                    if incomplete_drain {
                        host_incomplete_drain = true;
                    }
                    host_exited = true;
                    exit_drain_deadline =
                        Some(tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE);
                }
                _ => {}
            }
            if close_reason != "stream_closed" {
                break;
            }
        }
    }

    if close_reason == "stream_closed" {
        loop {
            if host_exited
                && !resync_pending
                && flow.pending_output_bytes() == 0
                && !flow.is_output_paused()
            {
                if let Some(err_detail) =
                    classify_terminal_exit(received_authoritative_exit, host_incomplete_drain)
                {
                    let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload {
                        detail: err_detail.into(),
                    })
                    .unwrap_or_default();
                    let ef = SessionStreamFrame::new(
                        SessionStreamFrameKind::Error,
                        flow.account_epoch(),
                        stream_id,
                        flow.output_generation(),
                        err_payload,
                    );
                    let _ = send_encrypted_frame(&outbound_tx, &mut e2ee, flow.account_epoch(), &ef);
                    close_reason = "incomplete_final_output_delivery";
                } else {
                    close_reason = "session_exited";
                }
                break;
            }

            tokio::select! {
                biased;
                _ = async {
                    match exit_drain_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if exit_drain_deadline.is_some() => {
                    let err_payload = serde_json::to_vec(&SessionStreamError::InvalidPayload {
                        detail: "incomplete_final_output_delivery: pending output undrained before exit".into(),
                    })
                    .unwrap_or_default();
                    let ef = SessionStreamFrame::new(
                        SessionStreamFrameKind::Error,
                        flow.account_epoch(),
                        stream_id,
                        flow.output_generation(),
                        err_payload,
                    );
                    let _ = send_encrypted_frame(&outbound_tx, &mut e2ee, flow.account_epoch(), &ef);
                    close_reason = "incomplete_final_output_delivery";
                    break;
                }
                _ = async {
                    match input_retry_deadline {
                        Some(dl) => tokio::time::sleep_until(dl).await,
                        None => std::future::pending::<()>().await,
                    }
                }, if input_retry_deadline.is_some() => {
                    input_retry_deadline = None;
                    if let Some(ref lease) = writer_lease
                        && !quiescence_pending
                        && dispatch_next_pending_input(
                            &mut ipc_wr,
                            &mut input_queue,
                            lease,
                            session_key,
                            None,
                        )
                        .await
                        .is_err()
                    {
                        close_reason = "ipc_write_failed";
                        break;
                    }
                }
                maybe_raw = inbound_rx.recv() => {
                    let Some(raw) = maybe_raw else {
                        close_reason = "upstream_closed";
                        break;
                    };
                    let Ok(outer) = SessionStreamFrame::decode(&raw) else {
                        close_reason = "invalid_inbound_frame";
                        break;
                    };
                    if outer.stream_id != stream_id {
                        close_reason = "stream_id_mismatch";
                        break;
                    }

                    // Outer metadata-only frames allowed unencrypted: CreditReplenish, SnapshotBarrierAck, & Close (`Board B #6`, `Board C #6`).
                    // ALL terminal content/control frames MUST arrive inside `CipherPayload` (`Board A F16`, `Board B #7`)!
                    let frame = match outer.kind {
                        SessionStreamFrameKind::CreditReplenish => {
                            if flow.apply_credit_replenish(&outer).is_err() {
                                close_reason = "invalid_credit_replenish";
                                break;
                            }
                            if !resync_pending {
                                while let Some(out_frame) = flow.pop_outbound_output() {
                                    if !send_encrypted_frame(
                                        &outbound_tx,
                                        &mut e2ee,
                                        flow.account_epoch(),
                                        &out_frame,
                                    ) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                if close_reason == "outbound_closed" {
                                    break;
                                }
                            }
                            continue;
                        }
                        SessionStreamFrameKind::SnapshotBarrierAck => {
                            if flow.complete_snapshot_barrier(&outer).is_err() {
                                close_reason = "invalid_snapshot_barrier_ack";
                                break;
                            }
                            if !resync_pending {
                                while let Some(out_frame) = flow.pop_outbound_output() {
                                    if !send_encrypted_frame(
                                        &outbound_tx,
                                        &mut e2ee,
                                        flow.account_epoch(),
                                        &out_frame,
                                    ) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                if close_reason == "outbound_closed" {
                                    break;
                                }
                            }
                            continue;
                        }
                        SessionStreamFrameKind::Close => {
                            close_reason = "client_close";
                            break;
                        }
                        SessionStreamFrameKind::CipherPayload => {
                            match e2ee.decrypt_client_frame(&outer) {
                                Ok(inner) => inner,
                                Err(_) => {
                                    close_reason = "e2ee_decrypt_failed";
                                    break;
                                }
                            }
                        }
                        _ => {
                            // Reject unencrypted plaintext frames on the opaque relay!
                            close_reason = "plaintext_frame_rejected";
                            break;
                        }
                    };

                    match frame.kind {
                        SessionStreamFrameKind::Input => {
                            if !allow_write {
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: "write input rejected in read-only mode".into(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &ef,
                                );
                                continue;
                            }
                            let Some(ref lease) = writer_lease else {
                                let detail = if quiescence_pending {
                                    "quiescence_pending: input fenced until prior OS write completes"
                                } else {
                                    "input rejected: remote bridge does not hold active writer lease"
                                };
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: detail.to_string(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &ef,
                                );
                                continue;
                            };
                            if let Err(err) = input_queue.enqueue(frame.payload, Instant::now()) {
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: err.to_string(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &ef,
                                );
                                continue;
                            }
                            if dispatch_next_pending_input(
                                &mut ipc_wr,
                                &mut input_queue,
                                lease,
                                session_key,
                                None,
                            )
                            .await
                            .is_err()
                            {
                                close_reason = "ipc_write_failed";
                                break;
                            }
                        }
                        SessionStreamFrameKind::Control => {
                            if let Ok(ctrl) = serde_json::from_slice::<SessionStreamControl>(&frame.payload) {
                                match ctrl {
                                    SessionStreamControl::Ping { seq } => {
                                        let pong_payload =
                                            serde_json::to_vec(&SessionStreamControl::Pong { seq })
                                                .unwrap_or_default();
                                        let pong = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Control,
                                            flow.account_epoch(),
                                            stream_id,
                                            flow.output_generation(),
                                            pong_payload,
                                        );
                                        if !send_encrypted_frame(
                                            &outbound_tx,
                                            &mut e2ee,
                                            flow.account_epoch(),
                                            &pong,
                                        ) {
                                            close_reason = "outbound_closed";
                                            break;
                                        }
                                    }
                                    SessionStreamControl::Resize {
                                        writer_gen,
                                        binding_gen,
                                        binding_id,
                                        resize_seq,
                                        cols,
                                        rows,
                                    } if allow_write => {
                                        let (wg, bg, bid) = if let Some(ref l) = writer_lease {
                                            (
                                                if writer_gen == 0 { l.writer_gen } else { writer_gen },
                                                if binding_gen == 0 { l.binding_gen } else { binding_gen },
                                                if binding_id.is_nil() { l.binding_id } else { binding_id },
                                            )
                                        } else {
                                            (writer_gen, binding_gen, binding_id)
                                        };
                                        let _ = send_ipc_control(
                                            &mut ipc_wr,
                                            session_key,
                                            &effective_principal,
                                            SessionControlIntent::Resize {
                                                writer_gen: wg,
                                                binding_gen: bg,
                                                binding_id: bid,
                                                resize_seq,
                                                cols,
                                                rows,
                                            },
                                            false,
                                        )
                                        .await;
                                    }
                                    SessionStreamControl::Signal { sig } if allow_write => {
                                        if let Some(parsed) = parse_process_signal(&sig) {
                                            let _ = send_ipc_control(
                                                &mut ipc_wr,
                                                session_key,
                                                &effective_principal,
                                                SessionControlIntent::Signal { sig: parsed },
                                                false,
                                            )
                                            .await;
                                        }
                                    }
                                    SessionStreamControl::NotifyPolicy {
                                        min_duration_secs,
                                        on_nonzero_exit,
                                        disabled,
                                    } if allow_write => {
                                        let _ = send_ipc_notify_policy(
                                            &mut ipc_wr,
                                            min_duration_secs,
                                            on_nonzero_exit,
                                            disabled,
                                        )
                                        .await;
                                    }
                                    SessionStreamControl::Detach if allow_write => {
                                        if let Some(lease) = writer_lease.take() {
                                            let _ = send_ipc_control(
                                                &mut ipc_wr,
                                                session_key,
                                                &effective_principal,
                                                SessionControlIntent::Detach {
                                                    writer_gen: lease.writer_gen,
                                                    binding_gen: lease.binding_gen,
                                                    binding_id: lease.binding_id,
                                                },
                                                false,
                                            )
                                            .await;
                                            owns_writer_lease = false;
                                        }
                                        close_reason = "detached";
                                        break;
                                    }
                                    SessionStreamControl::Resize { .. }
                                    | SessionStreamControl::Signal { .. }
                                    | SessionStreamControl::Detach
                                    | SessionStreamControl::NotifyPolicy { .. } => {
                                        // Explicitly reject write-affecting controls in Watch/Replay mode!
                                        let err_payload = serde_json::to_vec(
                                            &SessionStreamError::InvalidPayload {
                                                detail: "write control rejected in read-only mode".into(),
                                            },
                                        )
                                        .unwrap_or_default();
                                        let ef = SessionStreamFrame::new(
                                            SessionStreamFrameKind::Error,
                                            flow.account_epoch(),
                                            stream_id,
                                            flow.output_generation(),
                                            err_payload,
                                        );
                                        let _ = send_encrypted_frame(
                                            &outbound_tx,
                                            &mut e2ee,
                                            flow.account_epoch(),
                                            &ef,
                                        );
                                    }
                                    _ => {}
                                }
                            }
                        }
                        SessionStreamFrameKind::SnapshotBarrierAck => {
                            if flow.complete_snapshot_barrier(&frame).is_err() {
                                close_reason = "invalid_snapshot_barrier_ack";
                                break;
                            }
                            if !resync_pending {
                                while let Some(out_frame) = flow.pop_outbound_output() {
                                    if !send_encrypted_frame(
                                        &outbound_tx,
                                        &mut e2ee,
                                        flow.account_epoch(),
                                        &out_frame,
                                    ) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                }
                                if close_reason == "outbound_closed" {
                                    break;
                                }
                            }
                        }
                        SessionStreamFrameKind::Close => {
                            close_reason = "client_close";
                            break;
                        }
                        _ => {}
                    }
                }
                ipc_raw = ipc_rx.recv(), if !ipc_eof => {
                    match ipc_raw {
                        Some(Ok(Some((IPC_SESSION_INPUT_ACK, body)))) => {
                            let Ok(ack_msg) = serde_json::from_slice::<SessionInputIpcResponse>(&body) else {
                                continue;
                            };
                            match ack_msg {
                                SessionInputIpcResponse::Ack { ack, pty_commit_ms } => {
                                    let sent_at = input_queue
                                        .on_ack(ack.written_offset)
                                        .unwrap_or_else(Instant::now);
                                    let total_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                    let sched_ms = (total_ms - pty_commit_ms).max(0.0);
                                    if let Some(ch) =
                                        crate::ssh_persist::session_transport::primary_carrier_hub()
                                    {
                                        ch.observe_stream_signal(CarrierStreamSignal::InputAcked {
                                            session_id,
                                            written_offset: ack.written_offset,
                                            rtt_ms: total_ms,
                                        });
                                    }
                                    let ack_frame = SessionStreamFrame::input_ack(
                                        flow.account_epoch(),
                                        stream_id,
                                        flow.output_generation(),
                                        ack.written_offset,
                                        pty_commit_ms,
                                        sched_ms,
                                    );
                                    if !send_encrypted_frame(
                                        &outbound_tx,
                                        &mut e2ee,
                                        flow.account_epoch(),
                                        &ack_frame,
                                    ) {
                                        close_reason = "outbound_closed";
                                        break;
                                    }
                                    if let Some(ref lease) = writer_lease
                                        && !quiescence_pending
                                        && dispatch_next_pending_input(
                                            &mut ipc_wr,
                                            &mut input_queue,
                                            lease,
                                            session_key,
                                            None,
                                        )
                                        .await
                                        .is_err()
                                    {
                                        close_reason = "ipc_write_failed";
                                        break;
                                    }
                                }
                                SessionInputIpcResponse::QuiescencePending { .. } => {
                                    input_queue.on_retryable_reject(input_queue.confirmed_offset, false);
                                    quiescence_pending = true;
                                }
                                SessionInputIpcResponse::Fenced => {
                                    writer_lease = None;
                                    owns_writer_lease = false;
                                    close_reason = "writer_superseded";
                                    break;
                                }
                                SessionInputIpcResponse::WriteInFlight { written_offset } => {
                                    input_queue.on_retryable_reject(written_offset, false);
                                    input_retry_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_millis(5));
                                }
                                SessionInputIpcResponse::OutOfOrderGap { expected_offset, .. } => {
                                    input_queue.on_retryable_reject(expected_offset, true);
                                    input_retry_deadline =
                                        Some(tokio::time::Instant::now() + Duration::from_millis(2));
                                }
                                SessionInputIpcResponse::Failed { .. } => {
                                    close_reason = "ipc_input_failed";
                                    break;
                                }
                            }
                        }
                        Some(Ok(Some((IPC_SESSION_CONTROL_RESP, body)))) => {
                            let Ok(resp) = crate::ssh_pty_host::decode_session_ipc_json::<
                                SessionControlIpcResponse,
                            >(&body) else {
                                continue;
                            };
                            if allow_write
                                && let ControlOutcome::Granted { lease }
                                | ControlOutcome::HandoffCommitted { lease } = resp.outcome
                            {
                                quiescence_pending = false;
                                input_queue.reset_for_lease(resp.confirmed_input_offset);
                                if let Some(grant_frame) = build_lease_grant_frame(
                                    &flow,
                                    &lease,
                                    resp.confirmed_input_offset,
                                ) && !send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &grant_frame,
                                ) {
                                    close_reason = "outbound_closed";
                                    break;
                                }
                                writer_lease = Some(lease);
                                owns_writer_lease = true;
                            }
                            if let Some(snap) = resp.snapshot {
                                min_output_offset = snap.at_offset;
                                expected_next_output_offset = Some(snap.at_offset);
                                resync_pending = false;
                                resync_requested = false;
                                if let Err(reason) =
                                    try_emit_encrypted_snapshot(&snap, &mut flow, &mut e2ee)
                                {
                                    close_reason = reason;
                                    break;
                                }
                            }
                        }
                        Some(Ok(Some((IPC_SESSION_EVENT_PUSH, body)))) => {
                            let Ok(ev) = crate::ssh_pty_host::decode_session_ipc_json::<
                                SessionHostEventPush,
                            >(&body) else {
                                continue;
                            };
                            match ev {
                                SessionHostEventPush::OutputChunk {
                                    mut start_offset,
                                    mut bytes,
                                    ..
                                } => {
                                    if bytes.is_empty() || resync_pending {
                                        continue;
                                    }
                                    let end_offset = start_offset.saturating_add(bytes.len() as u64);
                                    if end_offset <= min_output_offset {
                                        continue;
                                    }
                                    if start_offset < min_output_offset {
                                        let trim = (min_output_offset - start_offset) as usize;
                                        bytes.drain(..trim);
                                        start_offset = min_output_offset;
                                    }
                                    let gap = expected_next_output_offset
                                        .is_some_and(|exp| start_offset > exp);
                                    if gap || !flow.enqueue_live_output(start_offset, bytes) {
                                        trigger_snapshot_resync(
                                            &mut resync_pending,
                                            &mut resync_requested,
                                            &mut ipc_wr,
                                            session_key,
                                            &effective_principal,
                                        )
                                        .await;
                                        continue;
                                    }
                                    expected_next_output_offset = Some(end_offset);
                                    while let Some(out_frame) = flow.pop_outbound_output() {
                                        if !send_encrypted_frame(
                                            &outbound_tx,
                                            &mut e2ee,
                                            flow.account_epoch(),
                                            &out_frame,
                                        ) {
                                            close_reason = "outbound_closed";
                                            break;
                                        }
                                    }
                                    if close_reason == "outbound_closed" {
                                        break;
                                    }
                                }
                                SessionHostEventPush::OutputOverflow { .. } => {
                                    trigger_snapshot_resync(
                                        &mut resync_pending,
                                        &mut resync_requested,
                                        &mut ipc_wr,
                                        session_key,
                                        &effective_principal,
                                    )
                                    .await;
                                }
                                SessionHostEventPush::SnapshotReady(snap) => {
                                    min_output_offset = snap.at_offset;
                                    expected_next_output_offset = Some(snap.at_offset);
                                    resync_pending = false;
                                    resync_requested = false;
                                    if let Err(reason) =
                                        try_emit_encrypted_snapshot(&snap, &mut flow, &mut e2ee)
                                    {
                                        close_reason = reason;
                                        break;
                                    }
                                }
                                SessionHostEventPush::QuiescencePromoted {
                                    lease,
                                    handoff_id,
                                    confirmed_input_offset,
                                    ..
                                } => {
                                    // ONLY adopt if this stream owns the exact pending quiescence grant (`Board A F14`, `Board C #5`)!
                                    if should_accept_promoted_lease(
                                        allow_write,
                                        pending_promotion_binding_id,
                                        None,
                                        pending_quiescence_target,
                                        &lease,
                                        handoff_id,
                                    ) {
                                        quiescence_pending = false;
                                        pending_promotion_binding_id = None;
                                        pending_quiescence_target = None;
                                        input_queue.reset_for_lease(confirmed_input_offset);
                                        if let Some(grant_frame) = build_lease_grant_frame(
                                            &flow,
                                            &lease,
                                            confirmed_input_offset,
                                        ) && !send_encrypted_frame(
                                            &outbound_tx,
                                            &mut e2ee,
                                            flow.account_epoch(),
                                            &grant_frame,
                                        ) {
                                            close_reason = "outbound_closed";
                                            break;
                                        }
                                        writer_lease = Some(lease);
                                        owns_writer_lease = true;
                                    }
                                }
                                SessionHostEventPush::Exited {
                                    incomplete_drain, ..
                                } => {
                                    received_authoritative_exit = true;
                                    if incomplete_drain {
                                        host_incomplete_drain = true;
                                    }
                                    if !resync_pending {
                                        while let Some(out_frame) = flow.pop_outbound_output() {
                                            let _ = send_encrypted_frame(
                                                &outbound_tx,
                                                &mut e2ee,
                                                flow.account_epoch(),
                                                &out_frame,
                                            );
                                        }
                                    }
                                    host_exited = true;
                                    exit_drain_deadline = Some(
                                        tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE,
                                    );
                                }
                                _ => {}
                            }
                        }
                        Some(Ok(Some(_))) => {}
                        Some(Ok(None)) | Some(Err(_)) | None => {
                            // Never abandon pending downstream output drain on upstream IPC EOF (`Board A F9`),
                            // AND NEVER report clean `session_exited` without an authoritative `Exited` frame!
                            ipc_eof = true;
                            host_exited = true;
                            if !received_authoritative_exit {
                                host_incomplete_drain = true;
                            }
                            if resync_pending {
                                let err_payload = serde_json::to_vec(
                                    &SessionStreamError::InvalidPayload {
                                        detail: "incomplete_final_output_delivery: host IPC closed before snapshot resync completed".into(),
                                    },
                                )
                                .unwrap_or_default();
                                let ef = SessionStreamFrame::new(
                                    SessionStreamFrameKind::Error,
                                    flow.account_epoch(),
                                    stream_id,
                                    flow.output_generation(),
                                    err_payload,
                                );
                                let _ = send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &ef,
                                );
                                close_reason = "incomplete_final_output_delivery";
                                break;
                            }
                            while let Some(out_frame) = flow.pop_outbound_output() {
                                if !send_encrypted_frame(
                                    &outbound_tx,
                                    &mut e2ee,
                                    flow.account_epoch(),
                                    &out_frame,
                                ) {
                                    close_reason = "outbound_closed";
                                    break;
                                }
                            }
                            if close_reason == "outbound_closed" {
                                break;
                            }
                            if flow.pending_output_bytes() > 0 || flow.is_output_paused() {
                                exit_drain_deadline.get_or_insert_with(|| {
                                    tokio::time::Instant::now() + FINAL_EXIT_DRAIN_GRACE
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    if owns_writer_lease && let Some(lease) = writer_lease.take() {
        let _ = send_ipc_control(
            &mut ipc_wr,
            session_key,
            &effective_principal,
            SessionControlIntent::Disconnect {
                writer_gen: lease.writer_gen,
                binding_gen: lease.binding_gen,
                binding_id: lease.binding_id,
            },
            false,
        )
        .await;
    } else if quiescence_pending
        && let Some((wg, bg)) = pending_quiescence_target.take()
    {
        let _ = send_ipc_quiesce_cancel(
            &mut ipc_wr,
            wg,
            bg,
            pending_promotion_binding_id,
            None,
        )
        .await;
    }

    notify_closed(&outbound_tx, close_reason);
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_node_core::session::OpaqueRevocableToken;

    fn sample_lease(writer_gen: u64, binding_gen: u64, binding_id: Uuid) -> WriterLease {
        WriterLease {
            writer_id: Uuid::new_v4(),
            writer_gen,
            binding_gen,
            binding_id,
            principal_id: "alice".into(),
            device_label: Some("cli".into()),
            input_stream_id: Uuid::new_v4(),
            capability_token: OpaqueRevocableToken::new("tok"),
        }
    }

    #[test]
    fn pending_input_queue_serializes_and_retains_bytes_across_write_in_flight_and_gap() {
        let sid = Uuid::new_v4();
        let mut q = PendingInputQueue::new(sid, 100);
        let t0 = Instant::now();

        q.enqueue(b"hello ".to_vec(), t0).unwrap();
        q.enqueue(b"world!".to_vec(), t0).unwrap();

        // Dispatch strictly one chunk at a time starting from authoritative offset 100.
        let (off1, b1) = q.take_next_for_dispatch().expect("first chunk");
        assert_eq!(off1, 100);
        assert_eq!(b1, b"hello ");
        assert!(q.take_next_for_dispatch().is_none(), "second chunk waits while first in flight");

        // Simulate WriteInFlight after partial 2 bytes written -> retains "llo " + "world!" with ZERO drops!
        q.on_retryable_reject(102, false);
        let (off_retry, b_retry) = q.take_next_for_dispatch().expect("unwritten suffix retained");
        assert_eq!(off_retry, 102);
        assert_eq!(b_retry, b"llo ");

        // Ack first chunk fully -> second chunk dispatches seamlessly at offset 106!
        assert!(q.on_ack(106).is_some());
        let (off2, b2) = q.take_next_for_dispatch().expect("second chunk");
        assert_eq!(off2, 106);
        assert_eq!(b2, b"world!");

        // Simulate OutOfOrderGap rebasing back to 106 -> retains "world!" without dropping!
        q.on_retryable_reject(106, true);
        let (off2_retry, b2_retry) = q.take_next_for_dispatch().expect("rebased chunk");
        assert_eq!(off2_retry, 106);
        assert_eq!(b2_retry, b"world!");
        assert!(q.on_ack(112).is_some());
        assert!(!q.has_in_flight() && !q.has_queued());
    }

    #[test]
    fn targeted_lease_promotion_rejects_observers_and_unrelated_writers() {
        let target_bid = Uuid::new_v4();
        let other_bid = Uuid::new_v4();
        let hid = Uuid::new_v4();
        let lease = sample_lease(3, 4, target_bid);

        // Observer NEVER receives promoted lease!
        assert!(!should_accept_promoted_lease(
            false,
            Some(target_bid),
            Some(hid),
            Some((3, 4)),
            &lease,
            Some(hid),
        ));
        // Unrelated writer without matching binding/handoff/quiesce target NEVER receives it!
        assert!(!should_accept_promoted_lease(
            true,
            Some(other_bid),
            None,
            None,
            &lease,
            Some(hid),
        ));
        assert!(!should_accept_promoted_lease(
            true,
            None,
            None,
            None,
            &lease,
            Some(hid),
        ));
        // Matching recipient binding ID succeeds!
        assert!(should_accept_promoted_lease(
            true,
            Some(target_bid),
            Some(hid),
            None,
            &lease,
            Some(hid),
        ));
    }

    #[test]
    fn epoch_fenced_lease_cache_rejects_stale_async_insertions_after_account_switch() {
        let hub = LocalSessionStreamHub::new(5);
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let lease = sample_lease(1, 1, Uuid::new_v4());

        assert!(hub.record_local_writer_lease_if_epoch(5, sid, inc, lease.clone()));
        hub.set_account_epoch(6);
        assert!(hub.lookup_local_writer_lease(6, sid, inc, 1).is_none());
        // Late completion from epoch 5 MUST be rejected atomically!
        assert!(!hub.record_local_writer_lease_if_epoch(5, sid, inc, lease));
        assert!(hub.lookup_local_writer_lease(6, sid, inc, 1).is_none());
    }

    #[cfg(feature = "ssh-server")]
    #[tokio::test]
    async fn dedicated_ipc_frame_reader_is_cancel_safe_across_select_preemption() {
        let (mut wr, rd) = tokio::io::duplex(64);
        let (mut rx, handle) = spawn_ipc_frame_reader(rd);

        let writer = tokio::spawn(async move {
            for i in 0..20u8 {
                let body = vec![i; 128];
                meshharbor_node_core::pty_resume::frame::write_raw_frame(&mut wr, 0x9A, &body)
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
        });

        let mut received = 0u8;
        let mut tick = tokio::time::interval(Duration::from_micros(50));
        while received < 20 {
            tokio::select! {
                _ = tick.tick() => {}
                item = rx.recv() => {
                    let (ty, body) = item.unwrap().unwrap().unwrap();
                    assert_eq!(ty, 0x9A);
                    assert_eq!(body.len(), 128);
                    assert!(body.iter().all(|&b| b == received));
                    received += 1;
                }
            }
        }
        writer.await.unwrap();
        handle.abort();
    }

    #[test]
    fn prepared_handoff_slot_requires_exact_handoff_binding_id_no_oldest_slot_fallback() {
        let hub = LocalSessionStreamHub::new(3);
        let sid = Uuid::new_v4();
        let inc = Uuid::new_v4();
        let hid = Uuid::new_v4();
        let recipient_bid = Uuid::new_v4();
        assert!(hub.register_prepared_handoff_binding(3, sid, inc, hid, recipient_bid));

        // Unrelated writer stream with NO handoff_binding_id MUST NOT claim the prepared slot (`Board A F14`)!
        let unrelated_stream_id = Uuid::new_v4();
        assert_eq!(
            hub.claim_prepared_handoff_binding_for_stream(3, sid, inc, unrelated_stream_id, None),
            None,
            "unrelated writer stream without explicit handoff_binding_id must never claim another tab's slot"
        );
        // Unrelated writer stream with WRONG handoff_binding_id MUST NOT claim the prepared slot!
        assert_eq!(
            hub.claim_prepared_handoff_binding_for_stream(
                3,
                sid,
                inc,
                unrelated_stream_id,
                Some(Uuid::new_v4()),
            ),
            None
        );
        // Intended recipient presenting exact `handoff_binding_id` claims it cleanly!
        let recipient_stream_id = Uuid::new_v4();
        assert_eq!(
            hub.claim_prepared_handoff_binding_for_stream(
                3,
                sid,
                inc,
                recipient_stream_id,
                Some(recipient_bid),
            ),
            Some((hid, recipient_bid))
        );
        // Second concurrent stream with same binding ID is rejected (single-claim)!
        assert_eq!(
            hub.claim_prepared_handoff_binding_for_stream(
                3,
                sid,
                inc,
                Uuid::new_v4(),
                Some(recipient_bid),
            ),
            None
        );
    }

    #[test]
    fn remote_session_grant_authorization_enforces_account_level_grants_signatures_and_nonces() {
        use ring::signature::KeyPair as _;

        let hub = LocalSessionStreamHub::new(1);
        let tenant = meshharbor_id::ObjectId::new();
        let other_tenant = meshharbor_id::ObjectId::new();
        let peer_a = meshharbor_id::ObjectId::new();
        let peer_b = meshharbor_id::ObjectId::new();
        hub.set_local_tenant_id(Some(tenant.to_hex()));
        hub.set_remote_ssh_enabled(true);

        let rng = ring::rand::SystemRandom::new();
        let gen_kp = || {
            let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let kp = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let pub_str =
                crate::ssh_origin::encode_openssh_ed25519_public_key(kp.public_key().as_ref())
                    .unwrap();
            (pkcs8.as_ref().to_vec(), pub_str)
        };
        let (alice_sk, alice_pk) = gen_kp();
        let (bob_sk, bob_pk) = gen_kp();
        let (attacker_sk, _) = gen_kp();
        let now_ms = 1_700_000_000_000u64;

        // 1. Default empty overlay peer table MUST FAIL CLOSED!
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", "g-alice", "sig", "n1", now_ms
            )
            .unwrap_err()
            .0,
            "remote_peer_unauthorized"
        );

        // 2. Populate overlay netmap ACL: peer_a reachable & ssh_allowed, peer_b ssh_allowed = false.
        hub.replace_authorized_remote_peers_for_tenant(
            tenant,
            vec![
                AuthorizedRemotePeer {
                    tenant_id: tenant,
                    peer_agent_id: peer_a,
                    ssh_allowed: true,
                },
                AuthorizedRemotePeer {
                    tenant_id: tenant,
                    peer_agent_id: peer_b,
                    ssh_allowed: false,
                },
            ],
        );

        // 3. Network-reachable peer_a WITHOUT a server-delivered SshGrant MUST BE REJECTED!
        let missing_sig = sign_remote_session_grant_proof(
            &alice_sk, "g-missing", peer_a, tenant, "open", "n-missing",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "open",
                &missing_sig.grant_id,
                &missing_sig.grant_sig_b64,
                &missing_sig.grant_nonce,
                now_ms,
            )
            .unwrap_err()
            .0,
            "remote_grant_not_found"
        );

        // 4. Register server-delivered grants for TWO DIFFERENT signed-in accounts on the SAME
        //    controlling device (`peer_a`), PLUS invalid policy grants!
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-alice".into(),
            tenant_id: tenant,
            principal_id: "acct-alice".into(),
            public_key: alice_pk.clone(),
            expires_at_ms: now_ms + 60_000,
            resume_allowed: true,
            one_command: false,
        });
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-bob".into(),
            tenant_id: tenant,
            principal_id: "acct-bob".into(),
            public_key: bob_pk,
            expires_at_ms: now_ms + 60_000,
            resume_allowed: true,
            one_command: false,
        });
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-expired".into(),
            tenant_id: tenant,
            principal_id: "acct-alice".into(),
            public_key: alice_pk.clone(),
            expires_at_ms: now_ms - 1,
            resume_allowed: true,
            one_command: false,
        });
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-no-resume".into(),
            tenant_id: tenant,
            principal_id: "acct-alice".into(),
            public_key: alice_pk.clone(),
            expires_at_ms: now_ms + 60_000,
            resume_allowed: false,
            one_command: false,
        });
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-one-cmd".into(),
            tenant_id: tenant,
            principal_id: "acct-alice".into(),
            public_key: alice_pk.clone(),
            expires_at_ms: now_ms + 60_000,
            resume_allowed: true,
            one_command: true,
        });
        hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-wrong-tenant".into(),
            tenant_id: other_tenant,
            principal_id: "acct-alice".into(),
            public_key: alice_pk,
            expires_at_ms: now_ms + 60_000,
            resume_allowed: true,
            one_command: false,
        });

        // 5. Reject expired, resume_allowed=false, one_command=true, wrong tenant, bad sig,
        //    wrong action, and peer_b ssh_allowed=false!
        let p_exp = sign_remote_session_grant_proof(
            &alice_sk, "g-expired", peer_a, tenant, "open", "n-exp",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", &p_exp.grant_id, &p_exp.grant_sig_b64, &p_exp.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_grant_expired"
        );
        let p_nores = sign_remote_session_grant_proof(
            &alice_sk, "g-no-resume", peer_a, tenant, "open", "n-nr",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", &p_nores.grant_id, &p_nores.grant_sig_b64, &p_nores.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_grant_resume_forbidden"
        );
        let p_one = sign_remote_session_grant_proof(
            &alice_sk, "g-one-cmd", peer_a, tenant, "open", "n-oc",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", &p_one.grant_id, &p_one.grant_sig_b64, &p_one.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_grant_one_command_forbidden"
        );
        let p_wt = sign_remote_session_grant_proof(
            &alice_sk, "g-wrong-tenant", peer_a, tenant, "open", "n-wt",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", &p_wt.grant_id, &p_wt.grant_sig_b64, &p_wt.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_grant_tenant_mismatch"
        );
        let p_badsig = sign_remote_session_grant_proof(
            &attacker_sk, "g-alice", peer_a, tenant, "open", "n-bad",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_a, "open", &p_badsig.grant_id, &p_badsig.grant_sig_b64, &p_badsig.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_grant_signature_invalid"
        );
        let p_peerb = sign_remote_session_grant_proof(
            &alice_sk, "g-alice", peer_b, tenant, "open", "n-pb",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant, tenant, peer_b, "open", &p_peerb.grant_id, &p_peerb.grant_sig_b64, &p_peerb.grant_nonce, now_ms
            )
            .unwrap_err()
            .0,
            "remote_peer_ssh_forbidden"
        );

        // 6. Two different signed-in accounts on the SAME controlling device (`peer_a`)
        //    resolve to completely independent server-verified account principals!
        let p_alice = sign_remote_session_grant_proof(
            &alice_sk, "g-alice", peer_a, tenant, "open", "nonce-a1",
        )
        .unwrap();
        let p_bob = sign_remote_session_grant_proof(
            &bob_sk, "g-bob", peer_a, tenant, "open", "nonce-b1",
        )
        .unwrap();
        let resolved_alice = hub
            .verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "open",
                &p_alice.grant_id,
                &p_alice.grant_sig_b64,
                &p_alice.grant_nonce,
                now_ms,
            )
            .unwrap();
        let resolved_bob = hub
            .verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "open",
                &p_bob.grant_id,
                &p_bob.grant_sig_b64,
                &p_bob.grant_nonce,
                now_ms,
            )
            .unwrap();
        assert_eq!(resolved_alice, "acct-alice");
        assert_eq!(resolved_bob, "acct-bob");
        assert_ne!(resolved_alice, resolved_bob);

        // 7. Replaying the same `(grant_id, nonce)` MUST BE REJECTED!
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "open",
                &p_alice.grant_id,
                &p_alice.grant_sig_b64,
                &p_alice.grant_nonce,
                now_ms,
            )
            .unwrap_err()
            .0,
            "remote_grant_nonce_replayed"
        );

        // 8. Revoking a grant or clearing tenant grants immediately invalidates it!
        hub.revoke_remote_session_grant("g-alice");
        let p_alice2 = sign_remote_session_grant_proof(
            &alice_sk, "g-alice", peer_a, tenant, "control", "nonce-a2",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "control",
                &p_alice2.grant_id,
                &p_alice2.grant_sig_b64,
                &p_alice2.grant_nonce,
                now_ms,
            )
            .unwrap_err()
            .0,
            "remote_grant_not_found"
        );
        hub.clear_remote_session_grants_for_tenant(tenant);
        let p_bob2 = sign_remote_session_grant_proof(
            &bob_sk, "g-bob", peer_a, tenant, "stream", "nonce-b2",
        )
        .unwrap();
        assert_eq!(
            hub.verify_and_authorize_remote_session_grant(
                tenant,
                tenant,
                peer_a,
                "stream",
                &p_bob2.grant_id,
                &p_bob2.grant_sig_b64,
                &p_bob2.grant_nonce,
                now_ms,
            )
            .unwrap_err()
            .0,
            "remote_grant_not_found"
        );
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn incomplete_drain_exit_emits_explicit_incomplete_delivery_error_before_close() {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;
        use tunnel_core::localapi::session_stream::{
            SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("mock-host-f9.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid_uuid = Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = Uuid::new_v4();

        // Register a mock live host in ssh_persist pointing at our local Unix listener.
        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: "org-f9".into(),
            agent_id: meshharbor_id::ObjectId::new().to_hex(),
            principal: "user-f9".into(),
            grant_id: None,
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        // Mock host IPC server: sends Hello, accepts Subscribe + Watch, emits OutputChunk + Exited { incomplete_drain: true }!
        let host_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                    ipc_min: 1,
                    ipc_max: 2,
                    build: "test".into(),
                    descriptor_json: serde_json::to_vec(&desc).unwrap(),
                    seal: [0u8; 32],
                    state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                    s2c_head: 0,
                    c2s_next: 0,
                    attached: false,
                    child_pid: None,
                    exit_status: None,
                    persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                    scope_unit: None,
                    job_name: None,
                    host_incarnation: Some(inc),
                    host_pid: Some(std::process::id()),
                },
            );
            hello.write_to(&mut sock).await.unwrap();
            // Read Subscribe + Watch control request.
            let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                .await
                .unwrap();
            let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                .await
                .unwrap();
            let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                outcome: meshharbor_node_core::session::ControlOutcome::ObserverAttached {
                    output_generation: 1,
                    head_offset: 0,
                },
                snapshot: None,
                host_incarnation: inc,
                confirmed_input_offset: 0,
                active_binding_id: None,
            };
            meshharbor_node_core::pty_resume::frame::write_raw_frame(
                &mut sock,
                crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                &serde_json::to_vec(&resp).unwrap(),
            )
            .await
            .unwrap();
            let out_ev = crate::ssh_pty_host::SessionHostEventPush::OutputChunk {
                start_offset: 0,
                bytes: b"final-partial-output".to_vec(),
                output_generation: 1,
            };
            meshharbor_node_core::pty_resume::frame::write_raw_frame(
                &mut sock,
                crate::ssh_pty_host::IPC_SESSION_EVENT_PUSH,
                &serde_json::to_vec(&out_ev).unwrap(),
            )
            .await
            .unwrap();
            let exit_ev = crate::ssh_pty_host::SessionHostEventPush::Exited {
                session_id: sid_uuid,
                host_incarnation: inc,
                exit_code: Some(137),
                exited_at_unix_ms: 999,
                incomplete_drain: true,
            };
            meshharbor_node_core::pty_resume::frame::write_raw_frame(
                &mut sock,
                crate::ssh_pty_host::IPC_SESSION_EVENT_PUSH,
                &serde_json::to_vec(&exit_ev).unwrap(),
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let (a, b) = tokio::io::duplex(64 * 1024);
        let mut client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            a,
            tokio_tungstenite::tungstenite::protocol::Role::Client,
            None,
        )
        .await;
        let server_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            b,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;

        let hub = LocalSessionStreamHub::new(1);
        hub.set_active_principal_id("user-f9");
        let hub_srv = Arc::clone(&hub);
        let srv_task = tokio::spawn(async move {
            serve_local_session_stream(server_ws, hub_srv).await;
        });

        let stream_id = Uuid::new_v4();
        let hello = SessionStreamHello {
            agent_id: String::new(),
            session_id: sid_uuid,
            host_incarnation: inc,
            role: SessionStreamRole::Observer,
            initial_credit_bytes: 65_536,
            handoff_binding_id: None,
        };
        let hello_frame = SessionStreamFrame::new(
            SessionStreamFrameKind::Hello,
            1,
            stream_id,
            1,
            serde_json::to_vec(&hello).unwrap(),
        );
        client_ws
            .send(Message::Binary(hello_frame.encode().unwrap().into()))
            .await
            .unwrap();

        let mut saw_output = false;
        let mut saw_incomplete_error = false;
        let mut saw_close_reason = None;
        while let Ok(Some(Ok(msg))) =
            tokio::time::timeout(Duration::from_secs(2), client_ws.next()).await
        {
            if let Message::Binary(raw) = msg {
                let frame = SessionStreamFrame::decode(&raw).unwrap();
                match frame.kind {
                    SessionStreamFrameKind::Output => {
                        let (_, data) = frame.decode_output().unwrap();
                        if data == b"final-partial-output" {
                            saw_output = true;
                        }
                    }
                    SessionStreamFrameKind::Error => {
                        let err: SessionStreamError =
                            serde_json::from_slice(&frame.payload).unwrap();
                        if let SessionStreamError::InvalidPayload { detail } = err
                            && detail == "incomplete_final_output_delivery: host_drain_incomplete"
                        {
                            saw_incomplete_error = true;
                        }
                    }
                    SessionStreamFrameKind::Close => {
                        saw_close_reason = Some(String::from_utf8_lossy(&frame.payload).into_owned());
                        break;
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_output, "buffered output must still drain before exit");
        assert!(
            saw_incomplete_error,
            "Exited {{ incomplete_drain: true }} MUST emit explicit Error(incomplete_final_output_delivery: host_drain_incomplete)"
        );
        assert_eq!(
            saw_close_reason.as_deref(),
            Some("incomplete_final_output_delivery"),
            "Close reason must reflect incomplete delivery, never clean session_exited"
        );

        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        let _ = srv_task.await;
        let _ = host_task.await;
    }

    #[cfg(all(unix, feature = "ssh-server"))]
    #[tokio::test]
    async fn ipc_eof_without_authoritative_exit_emits_explicit_error_on_local_ws_and_browser_e2ee()
    {
        use futures::{SinkExt, StreamExt};
        use meshharbor_remote_control::signaling::ClientMsg;
        use tokio_tungstenite::tungstenite::Message;
        use tunnel_core::localapi::session_stream::{
            SessionStreamError, SessionStreamFrame, SessionStreamFrameKind, SessionStreamHello,
            SessionStreamRole,
        };

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("mock-host-f9-eof.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sid_uuid = Uuid::new_v4();
        let sid = meshharbor_node_core::pty_resume::SessionId(*sid_uuid.as_bytes());
        let inc = Uuid::new_v4();

        let desc = meshharbor_node_core::pty_resume::SessionDescriptor {
            sid,
            org_id: "org-f9-eof".into(),
            agent_id: meshharbor_id::ObjectId::new().to_hex(),
            principal: "user-f9-eof".into(),
            grant_id: None,
            client_key_fp: "fp".into(),
            host_key_fp: "hfp".into(),
            run_as: meshharbor_node_core::pty_resume::RunAsDescriptor::Daemon,
            mode: meshharbor_node_core::pty_resume::SessionMode::Pty,
            cmd_digest: None,
            created_ms: 1,
            deadline_ms: u64::MAX,
            detach_ttl_ms: 60_000,
            orphan_ttl_ms: 60_000,
            two_factor_at_ms: None,
            offline_iat_ms: None,
            offline_exp_ms: None,
            via_service: false,
            key_list_auth: false,
            policy_digest: "p".into(),
            epoch: 1,
        };
        let broker = crate::ssh_persist::resource_broker();
        broker
            .admit_session(sid_uuid, 64 * 1024, 64 * 1024)
            .unwrap();
        crate::ssh_persist::insert_test_session_entry_for_stream(
            sid,
            inc,
            sock_path.to_string_lossy().into_owned(),
            desc.clone(),
        );

        // Mock host IPC server accepts 2 sequential connections (1: local WS, 2: browser E2EE),
        // sends OutputChunk and IMMEDIATELY drops the socket (IPC EOF) WITHOUT ever sending `Exited`!
        let host_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let hello = meshharbor_node_core::pty_resume::ipc::IpcFrame::HostHello(
                    meshharbor_node_core::pty_resume::ipc::HostHelloFrame {
                        ipc_min: 1,
                        ipc_max: 2,
                        build: "test".into(),
                        descriptor_json: serde_json::to_vec(&desc).unwrap(),
                        seal: [0u8; 32],
                        state: meshharbor_node_core::pty_resume::ipc::HostState::Running,
                        s2c_head: 0,
                        c2s_next: 0,
                        attached: false,
                        child_pid: None,
                        exit_status: None,
                        persist: meshharbor_node_core::pty_resume::PersistStatus::survives(),
                        scope_unit: None,
                        job_name: None,
                        host_incarnation: Some(inc),
                        host_pid: Some(std::process::id()),
                    },
                );
                hello.write_to(&mut sock).await.unwrap();
                let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                    .await
                    .unwrap();
                let _ = meshharbor_node_core::pty_resume::frame::read_raw_frame(&mut sock)
                    .await
                    .unwrap();
                let resp = crate::ssh_pty_host::SessionControlIpcResponse {
                    outcome: meshharbor_node_core::session::ControlOutcome::ObserverAttached {
                        output_generation: 1,
                        head_offset: 0,
                    },
                    snapshot: None,
                    host_incarnation: inc,
                    confirmed_input_offset: 0,
                    active_binding_id: None,
                };
                meshharbor_node_core::pty_resume::frame::write_raw_frame(
                    &mut sock,
                    crate::ssh_pty_host::IPC_SESSION_CONTROL_RESP,
                    &serde_json::to_vec(&resp).unwrap(),
                )
                .await
                .unwrap();
                let out_ev = crate::ssh_pty_host::SessionHostEventPush::OutputChunk {
                    start_offset: 0,
                    bytes: b"pre-eof-bytes".to_vec(),
                    output_generation: 1,
                };
                meshharbor_node_core::pty_resume::frame::write_raw_frame(
                    &mut sock,
                    crate::ssh_pty_host::IPC_SESSION_EVENT_PUSH,
                    &serde_json::to_vec(&out_ev).unwrap(),
                )
                .await
                .unwrap();
                // Abrupt IPC EOF WITHOUT sending `SessionHostEventPush::Exited` (`Board A F9`)!
                drop(sock);
            }
        });

        // Part 1: Local WebSocket adapter
        {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let mut client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                a,
                tokio_tungstenite::tungstenite::protocol::Role::Client,
                None,
            )
            .await;
            let server_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                b,
                tokio_tungstenite::tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            let hub = LocalSessionStreamHub::new(1);
            hub.set_active_principal_id("user-f9-eof");
            let hub_srv = Arc::clone(&hub);
            let srv_task = tokio::spawn(async move {
                serve_local_session_stream(server_ws, hub_srv).await;
            });

            let stream_id = Uuid::new_v4();
            let hello = SessionStreamHello {
                agent_id: String::new(),
                session_id: sid_uuid,
                host_incarnation: inc,
                role: SessionStreamRole::Observer,
                initial_credit_bytes: 65_536,
                handoff_binding_id: None,
            };
            let hello_frame = SessionStreamFrame::new(
                SessionStreamFrameKind::Hello,
                1,
                stream_id,
                1,
                serde_json::to_vec(&hello).unwrap(),
            );
            client_ws
                .send(Message::Binary(hello_frame.encode().unwrap().into()))
                .await
                .unwrap();

            let mut saw_eof_error = false;
            let mut saw_close_reason = None;
            while let Ok(Some(Ok(msg))) =
                tokio::time::timeout(Duration::from_secs(2), client_ws.next()).await
            {
                if let Message::Binary(raw) = msg {
                    let frame = SessionStreamFrame::decode(&raw).unwrap();
                    match frame.kind {
                        SessionStreamFrameKind::Error => {
                            let err: SessionStreamError =
                                serde_json::from_slice(&frame.payload).unwrap();
                            if let SessionStreamError::InvalidPayload { detail } = err
                                && detail == IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL
                            {
                                saw_eof_error = true;
                            }
                        }
                        SessionStreamFrameKind::Close => {
                            saw_close_reason =
                                Some(String::from_utf8_lossy(&frame.payload).into_owned());
                            break;
                        }
                        _ => {}
                    }
                }
            }
            assert!(
                saw_eof_error,
                "local WS IPC EOF without prior Exited MUST emit explicit Error({IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL})"
            );
            assert_eq!(
                saw_close_reason.as_deref(),
                Some("incomplete_final_output_delivery"),
                "local WS IPC EOF without Exited MUST NEVER emit clean session_exited"
            );
            let _ = srv_task.await;
        }

        // Part 2: Browser E2EE remote bridge adapter
        {
            let stream_id = Uuid::new_v4();
            let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(32);
            let (out_tx, mut out_rx) = mpsc::channel::<ClientMsg>(64);
            let bridge_task = tokio::spawn(async move {
                run_remote_bridge_stream(
                    stream_id,
                    sid_uuid,
                    "watch".into(),
                    "user-f9-eof".into(),
                    65_536,
                    None,
                    in_rx,
                    out_tx,
                    None,
                )
                .await;
            });

            // Complete E2EE handshake so we can decrypt server Error frames!
            let (cli_init, hs_payload) =
                crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::begin_handshake().unwrap();
            let hs_frame = SessionStreamFrame::cipher_handshake(1, stream_id, &hs_payload).unwrap();
            in_tx.send(hs_frame.encode().unwrap()).await.unwrap();

            let mut client_e2ee: Option<crate::ssh_persist::e2ee::TestSessionStreamE2eeClient> =
                None;
            let mut saw_encrypted_eof_error = false;
            let mut saw_closed_reason: Option<String> = None;
            let mut init_opt = Some(cli_init);
            while let Ok(Some(msg)) =
                tokio::time::timeout(Duration::from_secs(2), out_rx.recv()).await
            {
                match msg {
                    ClientMsg::SshSessionStreamFrame { payload_b64, .. } => {
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(payload_b64)
                            .unwrap();
                        let outer = SessionStreamFrame::decode(&raw).unwrap();
                        if outer.kind == SessionStreamFrameKind::CipherHandshake {
                            let agent_hs = outer.decode_cipher_handshake().unwrap();
                            client_e2ee = Some(
                                crate::ssh_persist::e2ee::TestSessionStreamE2eeClient::complete_handshake(
                                    init_opt.take().unwrap(),
                                    &agent_hs,
                                    stream_id,
                                    sid_uuid,
                                    "watch",
                                )
                                .unwrap(),
                            );
                            break;
                        }
                    }
                    ClientMsg::SshSessionStreamClosed { reason, .. } => {
                        saw_closed_reason = Some(reason);
                        break;
                    }
                    _ => {}
                }
            }
            let mut client_e2ee = client_e2ee.expect("E2EE handshake must complete");
            while saw_closed_reason.is_none()
                && let Ok(Some(msg)) =
                    tokio::time::timeout(Duration::from_secs(2), out_rx.recv()).await
            {
                match msg {
                    ClientMsg::SshSessionStreamFrame { payload_b64, .. } => {
                        let raw = base64::engine::general_purpose::STANDARD
                            .decode(payload_b64)
                            .unwrap();
                        let outer = SessionStreamFrame::decode(&raw).unwrap();
                        if outer.kind == SessionStreamFrameKind::CipherPayload {
                            let inner = client_e2ee.decrypt_agent_frame(&outer).unwrap();
                            if inner.kind == SessionStreamFrameKind::Error {
                                let err: SessionStreamError =
                                    serde_json::from_slice(&inner.payload).unwrap();
                                if let SessionStreamError::InvalidPayload { detail } = err
                                    && detail == IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL
                                {
                                    saw_encrypted_eof_error = true;
                                }
                            }
                        }
                    }
                    ClientMsg::SshSessionStreamClosed { reason, .. } => {
                        saw_closed_reason = Some(reason);
                        break;
                    }
                    _ => {}
                }
            }
            assert!(
                saw_encrypted_eof_error,
                "browser E2EE IPC EOF without prior Exited MUST emit encrypted Error({IPC_EOF_WITHOUT_EXIT_CONFIRMATION_DETAIL})"
            );
            assert_eq!(
                saw_closed_reason.as_deref(),
                Some("incomplete_final_output_delivery"),
                "browser E2EE IPC EOF without Exited MUST NEVER close as clean session_exited"
            );
            let _ = bridge_task.await;
        }

        crate::ssh_persist::remove_test_session_entry_for_stream(&sid);
        broker.release_session(sid_uuid);
        let _ = host_task.await;
    }

    #[test]
    fn active_remote_stream_migration_survives_past_60s_grant_and_fails_closed_on_revocation_or_fresh_rpc()
    {
        let origin_hub = LocalSessionStreamHub::new(5);
        let target_hub = LocalSessionStreamHub::new(1);
        let tenant = meshharbor_id::ObjectId::new();
        let origin_agent = meshharbor_id::ObjectId::new();
        let target_agent = meshharbor_id::ObjectId::new();
        origin_hub.set_local_tenant_id(Some(tenant.to_hex()));
        origin_hub.set_local_agent_id(Some(origin_agent.to_hex()));
        target_hub.set_local_tenant_id(Some(tenant.to_hex()));
        target_hub.set_remote_ssh_enabled(true);
        target_hub.upsert_authorized_remote_peer(AuthorizedRemotePeer {
            tenant_id: tenant,
            peer_agent_id: origin_agent,
            ssh_allowed: true,
        });

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1_700_000_000_000);
        let (prep_id, pub_key) = origin_hub
            .prepare_outbound_session_grant(5, "acct-alice", now_ms)
            .unwrap();
        let grant_expires_ms = now_ms + 60_000;
        origin_hub
            .bind_prepared_outbound_session_grant(
                5,
                "acct-alice",
                prep_id,
                &target_agent.to_hex(),
                "g-r7-a3-unit",
                grant_expires_ms,
                now_ms,
            )
            .unwrap();
        target_hub.register_remote_session_grant(RemoteSessionGrant {
            grant_id: "g-r7-a3-unit".into(),
            tenant_id: tenant,
            principal_id: "acct-alice".into(),
            public_key: pub_key,
            expires_at_ms: grant_expires_ms,
            resume_allowed: true,
            one_command: false,
        });

        let (initial_proof, owned_grant) = origin_hub
            .acquire_stream_outbound_grant_and_proof(5, "acct-alice", &target_agent.to_hex())
            .expect("initial stream grant acquisition must succeed within 60s TTL");
        let (principal, grant_pk, auth_rev_seq) = target_hub
            .verify_and_authorize_remote_session_grant_details(
                tenant,
                tenant,
                origin_agent,
                "stream",
                &initial_proof.grant_id,
                &initial_proof.grant_sig_b64,
                &initial_proof.grant_nonce,
                now_ms + 1_000,
            )
            .expect("fresh stream must pass initial 60s grant check");
        assert_eq!(principal, "acct-alice");

        let stream_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        target_hub
            .register_active_remote_stream_auth(
                ActiveRemoteStreamAuth {
                    stream_id,
                    session_id,
                    tenant_id: tenant,
                    peer_agent_id: origin_agent,
                    grant_id: "g-r7-a3-unit".into(),
                    principal_id: principal,
                    public_key: grant_pk,
                },
                None,
                auth_rev_seq,
            )
            .unwrap();

        // Advance past the 60s initial admission grant TTL!
        let after_60s = grant_expires_ms + 30_000;

        // 1. Fresh non-migration Open/Control/Stream MUST still fail closed after 60s!
        assert_eq!(
            target_hub
                .verify_and_authorize_remote_session_grant(
                    tenant,
                    tenant,
                    origin_agent,
                    "open",
                    &initial_proof.grant_id,
                    &initial_proof.grant_sig_b64,
                    "fresh-open-after-60s",
                    after_60s,
                )
                .unwrap_err()
                .0,
            "remote_grant_expired"
        );
        assert_eq!(
            target_hub
                .verify_and_authorize_remote_session_grant(
                    tenant,
                    tenant,
                    origin_agent,
                    "stream",
                    &initial_proof.grant_id,
                    &initial_proof.grant_sig_b64,
                    "fresh-stream-after-60s",
                    after_60s,
                )
                .unwrap_err()
                .0,
            "remote_grant_not_found"
        );

        // 2. Active-stream migration signed with `StreamOwnedOutboundGrant` SUCCEEDS past 60s!
        let mig_proof = owned_grant
            .sign_migration_proof(&origin_hub, stream_id, session_id)
            .unwrap();
        let migrated_principal = target_hub
            .verify_and_authorize_remote_stream_migration(
                tenant,
                tenant,
                origin_agent,
                stream_id,
                session_id,
                &mig_proof,
                after_60s,
            )
            .expect("active stream migration must succeed past 60s initial grant TTL");
        assert_eq!(migrated_principal, "acct-alice");

        // Replaying the same migration nonce MUST fail closed!
        assert_eq!(
            target_hub
                .verify_and_authorize_remote_stream_migration(
                    tenant,
                    tenant,
                    origin_agent,
                    stream_id,
                    session_id,
                    &mig_proof,
                    after_60s + 1,
                )
                .unwrap_err()
                .0,
            "remote_grant_nonce_replayed"
        );

        // Releasing old stream holder leaves replacement holder active for a 2nd migration!
        target_hub.release_active_remote_stream_auth(stream_id);
        let mig_proof_second = owned_grant
            .sign_migration_proof(&origin_hub, stream_id, session_id)
            .unwrap();
        assert_eq!(
            target_hub
                .verify_and_authorize_remote_stream_migration(
                    tenant,
                    tenant,
                    origin_agent,
                    stream_id,
                    session_id,
                    &mig_proof_second,
                    after_60s + 2_000,
                )
                .unwrap(),
            "acct-alice"
        );
        target_hub.release_active_remote_stream_auth(stream_id);

        // 3. Revoking grant immediately blocks migration AND marks active stream unauthorized!
        target_hub.revoke_remote_session_grant("g-r7-a3-unit");
        assert!(!target_hub.is_active_remote_stream_still_authorized(
            stream_id,
            session_id,
            tenant,
            "acct-alice",
            "g-r7-a3-unit",
            None,
        ));
        let mig_after_revoke = owned_grant
            .sign_migration_proof(&origin_hub, stream_id, session_id)
            .unwrap();
        assert_eq!(
            target_hub
                .verify_and_authorize_remote_stream_migration(
                    tenant,
                    tenant,
                    origin_agent,
                    stream_id,
                    session_id,
                    &mig_after_revoke,
                    after_60s + 3_000,
                )
                .unwrap_err()
                .0,
            "session_grant_revoked"
        );

        // 4. Account transition on origin immediately fences `StreamOwnedOutboundGrant`!
        origin_hub.set_account_epoch(6);
        assert_eq!(
            owned_grant
                .sign_migration_proof(&origin_hub, stream_id, session_id)
                .unwrap_err()
                .0,
            "account_epoch_changed"
        );
    }
}
