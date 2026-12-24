// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Origin LocalAPI broker and Destination revocable SSH parent broker for
//! MeshHarbor v7.9.0 `BulkProtocol::V3` over HarborFabric split-TCP trunk lanes.
//!
//! Security boundaries enforced here (§4.6):
//! - NEVER passes `fabricd` credentials or `BulkV3Grant.grant_token` to CLI or
//!   SFTP child processes.
//! - Enforces both-end `ReceiveOnly` containment BEFORE dialing/accepting AND
//!   continuously via a `<= 15s` active lease watchdog; containment immediately
//!   cancels all proxies/bridges, drops pending tickets, and calls
//!   `DELETE /v1/trunk/flows/{flow_id}` on every active flow.
//! - Uses `#![forbid(unsafe_code)]` throughout.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meshharbor_cli::cpcmd::cp::bulk_v3_wire::{
    BULK_V3_KTLS_EPOCH_BYTES, BULK_V3_MAX_LANES, BULK_V3_SERVICE_TAG, bulk_v3_enabled, ct_eq_32,
    decode_hex_32,
};
use meshharbor_remote_control::signaling::{BulkV3Grant, ClientMsg};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::vpn::fabric_client::{
    AcceptTrunkRequest, AcceptTrunkResponse, DialTrunkRequest, FabricClientConfig,
    FabricClientError, FabricClientHandle, PlanTrunkRequest, RegisterTrunkServiceRequest,
    TrafficClass, TrunkCipherDto, TrunkErrorCode, TrunkLocalTarget, TrunkProtectionMode,
    TrunkServiceHeartbeatRequest,
};

/// Sanitized env var carrying the per-session destination parent broker loopback address.
pub const ENV_BULK_V3_BROKER_ADDR: &str = "MESHHARBOR_SFTP_V3_BROKER_ADDR";
/// Sanitized env var carrying the ephemeral per-session 64-hex broker authentication secret.
/// NEVER a `fabricd` token and NEVER `BulkV3Grant.grant_token`.
pub const ENV_BULK_V3_BROKER_SECRET: &str = "MESHHARBOR_SFTP_V3_BROKER_SECRET";
/// Sanitized env var carrying the authorized maximum parallel V3 lane count (`1..=8`).
pub const ENV_BULK_V3_MAX_LANES: &str = "MESHHARBOR_SFTP_V3_MAX_LANES";
/// Dedicated HarborFabric business identity for MeshHarbor Bulk V3 Trunk so Bulk V3
/// never shares a `lease_id` or `allowed_peers` scope with `vpn/mod.rs` (`"meshharbord"`).
pub const BULK_V3_FABRIC_BUSINESS_ID: &str = "meshharbor-bulk-v3";
/// Human-readable display name registered with local `fabricd` for the Bulk V3 business.
pub const BULK_V3_FABRIC_DISPLAY_NAME: &str = "MeshHarbor Bulk V3 Trunk";

const MAX_ORIGIN_SESSIONS: usize = 64;
const BRIDGE_BUF_SIZE: usize = 512 * 1024;
const BRIDGE_ACCEPT_FALLBACK_MS: u64 = 5_000;
const DEST_SERVICE_TTL_SECS: u64 = 30;
const DEST_ACCEPT_POLL_MS: u64 = 3_000;
const REVALIDATE_RPC_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RENEWAL_INTERVAL_SECS: u64 = 7;
const TRUNK_CAPABLE_CACHE_TTL: Duration = Duration::from_secs(5);

static BULK_V3_CONTAINED: AtomicBool = AtomicBool::new(false);
static ORIGIN_BROKER: OnceLock<Arc<BulkV3OriginBroker>> = OnceLock::new();
static DEST_HUB: OnceLock<Arc<DestTrunkAcceptorHub>> = OnceLock::new();
static SHARED_BULK_V3_FABRIC: OnceLock<Mutex<Option<FabricClientHandle>>> = OnceLock::new();

/// Build the production HarborFabric client config for MeshHarbor Bulk V3 Trunk,
/// preserving `MESHHARBOR_FABRIC_TOKEN` / `MESHHARBOR_FABRIC_SOCKET` / `MESHHARBOR_FABRIC_DISABLED`
/// from the daemon environment while isolating `business_id` to [`BULK_V3_FABRIC_BUSINESS_ID`].
pub fn bulk_v3_fabric_client_config() -> FabricClientConfig {
    let mut cfg = FabricClientConfig::from_env();
    cfg.business_id = BULK_V3_FABRIC_BUSINESS_ID.to_owned();
    cfg.display_name = BULK_V3_FABRIC_DISPLAY_NAME.to_owned();
    cfg
}

/// Pure env-lookup variant of [`bulk_v3_fabric_client_config`] for deterministic unit tests.
pub fn bulk_v3_fabric_client_config_with<F>(lookup: F) -> FabricClientConfig
where
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = FabricClientConfig::from_env_lookup(lookup);
    cfg.business_id = BULK_V3_FABRIC_BUSINESS_ID.to_owned();
    cfg.display_name = BULK_V3_FABRIC_DISPLAY_NAME.to_owned();
    cfg
}

fn shared_bulk_v3_fabric_slot() -> &'static Mutex<Option<FabricClientHandle>> {
    SHARED_BULK_V3_FABRIC.get_or_init(|| Mutex::new(None))
}

async fn connect_shared_bulk_v3_fabric() -> Option<FabricClientHandle> {
    let mut slot = shared_bulk_v3_fabric_slot().lock().await;
    if let Some(ref handle) = *slot {
        return Some(handle.clone());
    }
    let connected =
        FabricClientHandle::detect_and_connect_with_config(bulk_v3_fabric_client_config()).await;
    if let Some(ref handle) = connected {
        handle.spawn_heartbeat_loop();
        *slot = Some(handle.clone());
    }
    connected
}

async fn drop_shared_bulk_v3_fabric() {
    let old = shared_bulk_v3_fabric_slot().lock().await.take();
    if let Some(handle) = old {
        handle.stop_heartbeat().await;
    }
}
type SignalingSinkMap = std::sync::Mutex<HashMap<String, (u64, mpsc::Sender<ClientMsg>)>>;
static SIGNALING_SINKS: OnceLock<SignalingSinkMap> = OnceLock::new();
static NEXT_SINK_GEN: AtomicU64 = AtomicU64::new(1);
static REVALIDATE_WAITERS: OnceLock<
    std::sync::Mutex<HashMap<String, oneshot::Sender<BulkV3RevalidateReply>>>,
> = OnceLock::new();

// Cancellation can interrupt both a full outbound queue and the reply wait.
struct RevalidationWaiter<'a>(&'a str);

impl Drop for RevalidationWaiter<'_> {
    fn drop(&mut self) {
        if let Some(waiters) = REVALIDATE_WAITERS.get() {
            waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(self.0);
        }
    }
}

/// Decoded payload from `ServerMsg::BulkV3RevalidateResult` delivered by `signaling.rs` (P0-3).
#[derive(Debug, Clone)]
pub struct BulkV3RevalidateReply {
    pub allowed: bool,
    pub policy_epoch: Option<u64>,
    pub lease_ttl_secs: Option<u64>,
    pub expires_at_unix: Option<i64>,
    pub grant: Option<BulkV3Grant>,
    pub reason: Option<String>,
}

/// RAII guard unregistering a control WS outbound sink for `tenant_id` on disconnect.
pub struct BulkV3SignalingSinkGuard {
    tenant_id: String,
    generation: u64,
}

impl Drop for BulkV3SignalingSinkGuard {
    fn drop(&mut self) {
        if let Some(map) = SIGNALING_SINKS.get() {
            let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
            if g.get(&self.tenant_id).is_some_and(|(gen_id, _)| *gen_id == self.generation) {
                g.remove(&self.tenant_id);
            }
        }
    }
}

/// Bind a live control WS outbound channel for `tenant_id` so both Origin and Destination
/// Bulk V3 brokers can execute authoritative `rc:bulk_v3.revalidate` round-trips (P0-3).
pub fn register_signaling_sink(
    tenant_id: &str,
    outbound_tx: mpsc::Sender<ClientMsg>,
) -> BulkV3SignalingSinkGuard {
    let generation = NEXT_SINK_GEN.fetch_add(1, Ordering::AcqRel);
    let map = SIGNALING_SINKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    map.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tenant_id.to_owned(), (generation, outbound_tx));
    BulkV3SignalingSinkGuard {
        tenant_id: tenant_id.to_owned(),
        generation,
    }
}

/// Deliver a `ServerMsg::BulkV3RevalidateResult` from `signaling.rs` to the parked caller.
pub fn deliver_revalidate_result(request_id: &str, reply: BulkV3RevalidateReply) {
    if let Some(waiters) = REVALIDATE_WAITERS.get()
        && let Some(tx) = waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(request_id)
    {
        let _ = tx.send(reply);
    }
}

/// Async authoritative grant revalidator function (production uses `revalidate_grant_over_signaling`;
/// unit tests can inject deterministic mock revalidators).
pub type RevalidateFuture = Pin<Box<dyn Future<Output = Result<BulkV3Grant, String>> + Send>>;
pub type RevalidateFn =
    Arc<dyn Fn(String, BulkV3Grant, bool) -> RevalidateFuture + Send + Sync>;

/// Classify whether a revalidation error string represents a transient control-WS drop
/// or RPC timeout (as opposed to an explicit policy/authorization revocation or containment).
fn is_transient_ws_reval_error(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("revoked")
        || lower.contains("denied")
        || lower.contains("containment")
        || lower.contains("receive-only")
        || lower.contains("mismatch")
        || lower.contains("downgrade")
        || lower.contains("missing ssh_grant_id")
    {
        return false;
    }
    lower.contains("websocket offline")
        || lower.contains("websocket closed")
        || lower.contains("control plane offline")
        || lower.contains("timed out")
        || lower.contains("channel dropped")
}

/// Production authoritative revalidator: sends `ClientMsg::BulkV3Revalidate` over the
/// tenant's live control WS, awaits `ServerMsg::BulkV3RevalidateResult` within 5s, and
/// strictly verifies grant bounds and identity/monotonic-policy-epoch binding (P0-3).
pub async fn revalidate_grant_over_signaling(
    ssh_grant_id: String,
    grant: BulkV3Grant,
    is_resume: bool,
) -> Result<BulkV3Grant, String> {
    if is_bulk_v3_contained() {
        return Err("local device is in receive-only containment".into());
    }
    if ssh_grant_id.trim().is_empty() {
        return Err("missing ssh_grant_id for Bulk V3 authoritative revalidation".into());
    }
    // Tolerate a brief control-WS reconnect blip (up to 3.5s within the 5s RPC budget)
    // before failing closed so transient 1-3s WS flaps never kill active bulk transfers.
    let sink_wait_deadline = Instant::now() + Duration::from_millis(3_500);
    let outbound_tx = loop {
        if is_bulk_v3_contained() {
            return Err("local device is in receive-only containment".into());
        }
        if let Some(tx) = SIGNALING_SINKS.get().and_then(|m| {
            m.lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&grant.tenant_id)
                .map(|(_, tx)| tx.clone())
        }) {
            break tx;
        }
        if Instant::now() >= sink_wait_deadline {
            return Err(
                "control signaling WebSocket offline; lease renewal failed closed".to_owned(),
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let request_id = random_hex_16();
    let (tx, rx) = oneshot::channel();
    let waiters = REVALIDATE_WAITERS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    waiters
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(request_id.clone(), tx);

    let _waiter = RevalidationWaiter(&request_id);
    outbound_tx
        .send(ClientMsg::BulkV3Revalidate {
            request_id: request_id.clone(),
            ssh_grant_id,
            grant_token: grant.grant_token.clone(),
            source_device_id: grant.source_device_id.clone(),
            destination_device_id: grant.destination_device_id.clone(),
            expected_policy_epoch: grant.policy_epoch,
            is_resume,
        })
        .await
        .map_err(|_| "control signaling WebSocket closed during Bulk V3 revalidation")?;
    let reply = tokio::time::timeout(REVALIDATE_RPC_TIMEOUT, rx)
        .await
        .map_err(|_| "Bulk V3 authoritative lease renewal timed out")?
        .map_err(|_| "Bulk V3 revalidation channel dropped")?;

    if !reply.allowed {
        return Err(reply
            .reason
            .unwrap_or_else(|| "Bulk V3 authorization revoked by control plane".to_owned()));
    }
    let Some(mut fresh_grant) = reply.grant else {
        return Err("Bulk V3 revalidation allowed=true without signed grant".into());
    };
    if let Some(ttl) = reply.lease_ttl_secs {
        fresh_grant.lease_ttl_secs = ttl.clamp(1, 15);
    }
    if let Some(exp) = reply.expires_at_unix {
        fresh_grant.expires_at_unix = exp;
    }
    // Benign managed-config `revision` / `policy_epoch` increments where the control plane
    // explicitly authorizes `reply.allowed == true` with a fresh signed grant advance cleanly
    // (monotonic `>=`); reject policy_epoch downgrades (`<`) strictly!
    if let Some(pe) = reply.policy_epoch {
        if pe < grant.policy_epoch {
            return Err(format!(
                "Bulk V3 policy_epoch downgrade during revalidation: expected >= {}, got {pe}",
                grant.policy_epoch
            ));
        }
        fresh_grant.policy_epoch = pe;
    }
    let now = now_unix_secs();
    fresh_grant
        .validate_bounds(now)
        .map_err(|e| format!("renewed BulkV3Grant failed bounds validation: {e}"))?;
    if fresh_grant.tenant_id != grant.tenant_id
        || fresh_grant.source_device_id != grant.source_device_id
        || fresh_grant.destination_device_id != grant.destination_device_id
        || fresh_grant.policy_epoch < grant.policy_epoch
    {
        return Err("renewed BulkV3Grant identity/epoch binding mismatch".into());
    }
    Ok(fresh_grant)
}

fn default_revalidator() -> RevalidateFn {
    Arc::new(|ssh_grant_id, grant, is_resume| {
        Box::pin(revalidate_grant_over_signaling(ssh_grant_id, grant, is_resume))
    })
}

fn compute_lease_deadline(lease_ttl_secs: u64) -> Instant {
    Instant::now() + Duration::from_secs(lease_ttl_secs.clamp(1, 15))
}

fn dest_auth_deadline(
    lease: Instant,
    session: Option<tokio::time::Instant>,
) -> tokio::time::Instant {
    let lease = tokio::time::Instant::from_std(lease);
    session.map_or(lease, |deadline| deadline.min(lease))
}

fn compute_renewal_interval(lease_ttl_secs: u64) -> Duration {
    Duration::from_secs((lease_ttl_secs.clamp(1, 15) / 2).clamp(1, MAX_RENEWAL_INTERVAL_SECS))
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn random_hex_16() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn random_hex_32() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

/// Returns `true` when this daemon is currently under `ReceiveOnly` containment.
pub fn is_bulk_v3_contained() -> bool {
    BULK_V3_CONTAINED.load(Ordering::Acquire)
}

/// Immediately engage `ReceiveOnly` containment for all Bulk V3 brokers (both origin
/// and destination), severing proxies/bridges and deleting every live trunk flow.
pub fn engage_receive_only_containment() {
    BULK_V3_CONTAINED.store(true, Ordering::Release);
    if let Some(origin) = ORIGIN_BROKER.get() {
        let origin = Arc::clone(origin);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                origin.revoke_all("receive_only_containment").await;
            });
        } else {
            origin.cancel_all_sync();
        }
    }
    if let Some(hub) = DEST_HUB.get() {
        let hub = Arc::clone(hub);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                hub.revoke_all("receive_only_containment").await;
            });
        } else {
            hub.cancel_all_sync();
        }
    }
}

/// Clear the process-wide Bulk V3 containment latch (only when normal enrollment
/// is restored or in isolated tests).
pub fn clear_receive_only_containment() {
    BULK_V3_CONTAINED.store(false, Ordering::Release);
}

#[cfg(test)]
pub(crate) async fn lock_test_containment() -> tokio::sync::MutexGuard<'static, ()> {
    static TEST_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    TEST_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

/// Global origin broker singleton backing LocalAPI `Request::BulkV3*`.
pub fn origin_broker() -> Arc<BulkV3OriginBroker> {
    Arc::clone(ORIGIN_BROKER.get_or_init(|| Arc::new(BulkV3OriginBroker::new_default())))
}

/// Global destination trunk acceptor hub singleton shared across SSH sessions.
pub fn dest_acceptor_hub() -> Arc<DestTrunkAcceptorHub> {
    Arc::clone(DEST_HUB.get_or_init(|| Arc::new(DestTrunkAcceptorHub::new_default())))
}

/// Determine whether a caller/child UID matches this daemon's effective UID safely
/// without `unsafe` FFI (uses `/proc/self` metadata on Linux; defaults to `false` on
/// other platforms so authenticated loopback proxying is always used safely).
fn same_uid_as_daemon(peer_uid: Option<u32>) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Some(p_uid), Ok(meta)) = (peer_uid, std::fs::metadata("/proc/self")) {
            return p_uid == meta.uid();
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = peer_uid;
        false
    }
}

/// Map a [`FabricClientError`] into a typed LocalAPI [`tunnel_core::localapi::Response::BulkV3Error`],
/// strictly preserving hard-deny vs authorized-fallback semantics.
pub fn fabric_err_to_localapi_response(err: &FabricClientError) -> tunnel_core::localapi::Response {
    if let Some(code) = err.trunk_error_code() {
        return tunnel_core::localapi::Response::BulkV3Error {
            code: code.as_str().to_owned(),
            hard_deny: code.is_hard_deny(),
            allows_fallback: code.allows_authorized_fallback(),
            message: err.to_string(),
        };
    }
    let allows_fallback = err.allows_trunk_authorized_fallback();
    let code = if allows_fallback {
        TrunkErrorCode::TrunkUnavailable.as_str()
    } else {
        TrunkErrorCode::DeliveryUncertain.as_str()
    };
    tunnel_core::localapi::Response::BulkV3Error {
        code: code.to_owned(),
        hard_deny: false,
        allows_fallback,
        message: err.to_string(),
    }
}

fn hard_deny_response(code: TrunkErrorCode, message: impl Into<String>) -> tunnel_core::localapi::Response {
    tunnel_core::localapi::Response::BulkV3Error {
        code: code.as_str().to_owned(),
        hard_deny: true,
        allows_fallback: false,
        message: message.into(),
    }
}

fn fallback_response(code: TrunkErrorCode, message: impl Into<String>) -> tunnel_core::localapi::Response {
    tunnel_core::localapi::Response::BulkV3Error {
        code: code.as_str().to_owned(),
        hard_deny: false,
        allows_fallback: true,
        message: message.into(),
    }
}

/// The session, bridge and containment watchdog share ownership of one flow.
/// Closing wakes the transport immediately. Only one successful DELETE is needed,
/// and a cancelled or failed RPC can be retried by another owner.
struct BrokerFlow {
    id: String,
    fabric: FabricClientHandle,
    cancel: CancellationToken,
    deleted: tokio::sync::OnceCell<()>,
}

impl BrokerFlow {
    fn new(id: &str, fabric: &FabricClientHandle, session: &CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            id: id.to_owned(),
            fabric: fabric.clone(),
            cancel: session.child_token(),
            deleted: tokio::sync::OnceCell::new(),
        })
    }

    async fn close(&self) {
        self.cancel.cancel();
        let _ = self
            .deleted
            .get_or_try_init(|| async { self.fabric.delete_trunk_flow(&self.id).await.map(|_| ()) })
            .await;
    }

    #[cfg(unix)]
    fn watch_direct_attach(self: &Arc<Self>) {
        let flow = Arc::clone(self);
        tokio::spawn(async move {
            flow.cancel.cancelled().await;
            flow.close().await;
        });
    }
}

type BrokerFlows = HashMap<String, Arc<BrokerFlow>>;

/// Spawn a single-accept `127.0.0.1:0` authenticated `HFT1-ATTACH` loopback proxy bridging
/// an already-attached `fabricd` Unix Domain Socket stream to a local non-root process.
#[cfg(unix)]
async fn spawn_uds_loopback_proxy(
    mut uds: tokio::net::UnixStream,
    accept_timeout: Duration,
    flow: Arc<BrokerFlow>,
) -> std::io::Result<(SocketAddr, String)> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let ticket = random_hex_32();
    let ticket_bytes = decode_hex_32(&ticket).expect("32-byte hex");

    tokio::spawn(async move {
        let accepted = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => None,
            res = tokio::time::timeout(accept_timeout, listener.accept()) => {
                res.ok().and_then(|r| r.ok()).map(|(s, _)| s)
            }
        };
        drop(listener);
        let Some(tcp) = accepted else {
            flow.close().await;
            return;
        };
        let _ = tcp.set_nodelay(true);
        let mut reader = BufReader::new(tcp);
        let mut line = String::new();
        let read_ok = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => false,
            res = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)) => {
                matches!(res, Ok(Ok(n)) if n > 0 && n <= 200)
            }
        };
        let mut tcp = reader.into_inner();
        let authenticated = read_ok
            && line
                .strip_prefix("HFT1-ATTACH ")
                .and_then(|rest| rest.strip_suffix('\n'))
                .and_then(decode_hex_32)
                .is_some_and(|got| ct_eq_32(&got, &ticket_bytes));
        if !authenticated {
            let _ = tcp.write_all(b"ERR unauthorized\n").await;
            flow.close().await;
            return;
        }
        if tcp.write_all(b"OK\n").await.is_err() || tcp.flush().await.is_err() {
            flow.close().await;
            return;
        }
        let cancelled = tokio::select! {
            biased;
            _ = flow.cancel.cancelled() => true,
            _ = tokio::io::copy_bidirectional_with_sizes(
                &mut tcp,
                &mut uds,
                BRIDGE_BUF_SIZE,
                BRIDGE_BUF_SIZE,
            ) => false,
        };
        if cancelled {
            flow.close().await;
        }
    });

    Ok((addr, ticket))
}

// ============================================================================
// Origin LocalAPI Broker (`meshharbord` origin side)
// ============================================================================

struct OriginSessionEntry {
    ssh_grant_id: String,
    grant: BulkV3Grant,
    dst_node_id: String,
    /// Strict monotonic active lease deadline (`<= Instant::now() + 15s`, NEVER self-refreshed!).
    lease_deadline: Instant,
    /// Enrollment/config generation observed at session registration (P0-3).
    enrollment_config_rev: u64,
    renewal_watchdog_started: bool,
    active_bundles: HashSet<String>,
    active_flows: BrokerFlows,
    cancel: CancellationToken,
}

/// Origin-side daemon broker managing authorized `BulkV3Grant` sessions for LocalAPI callers.
pub struct BulkV3OriginBroker {
    fabric_cfg_override: Option<FabricClientConfig>,
    fabric: Mutex<Option<FabricClientHandle>>,
    sessions: std::sync::Mutex<HashMap<String, OriginSessionEntry>>,
    revalidator: RevalidateFn,
}

impl BulkV3OriginBroker {
    pub fn new_default() -> Self {
        Self {
            fabric_cfg_override: None,
            fabric: Mutex::new(None),
            sessions: std::sync::Mutex::new(HashMap::new()),
            revalidator: default_revalidator(),
        }
    }

    /// Test constructor pinned to an explicit mock `fabricd` Unix socket.
    pub fn with_fabric_config(cfg: FabricClientConfig) -> Self {
        Self {
            fabric_cfg_override: Some(cfg),
            fabric: Mutex::new(None),
            sessions: std::sync::Mutex::new(HashMap::new()),
            revalidator: default_revalidator(),
        }
    }

    /// Test constructor injecting a custom authoritative revalidator (P0-3).
    #[cfg(test)]
    pub fn with_revalidator(
        fabric_cfg_override: Option<FabricClientConfig>,
        revalidator: RevalidateFn,
    ) -> Self {
        Self {
            fabric_cfg_override,
            fabric: Mutex::new(None),
            sessions: std::sync::Mutex::new(HashMap::new()),
            revalidator,
        }
    }

    async fn connect_fabric(&self) -> Option<FabricClientHandle> {
        let Some(ref cfg) = self.fabric_cfg_override else {
            return connect_shared_bulk_v3_fabric().await;
        };
        let mut slot = self.fabric.lock().await;
        if let Some(ref handle) = *slot {
            return Some(handle.clone());
        }
        let connected = FabricClientHandle::detect_and_connect_with_config(cfg.clone()).await;
        if let Some(ref handle) = connected {
            handle.spawn_heartbeat_loop();
            *slot = Some(handle.clone());
        }
        connected
    }

    async fn drop_cached_fabric(&self) {
        if self.fabric_cfg_override.is_some() {
            let old = self.fabric.lock().await.take();
            if let Some(handle) = old {
                handle.stop_heartbeat().await;
            }
        } else {
            drop_shared_bulk_v3_fabric().await;
        }
    }

    /// Register a server-issued `BulkV3Grant` from `ServerMsg::SshResponse` if and only if
    /// V3 is enabled, this host is NOT contained, and `grant.validate_bounds(now)` succeeds.
    ///
    /// Returns `(opaque_session_ref, authorized_max_lanes)` — NEVER exposes `grant_token`.
    pub fn register_session(
        &self,
        ssh_grant_id: String,
        grant: BulkV3Grant,
        fallback_dst_node: &str,
        is_receive_only_now: bool,
        enrollment_config_rev: u64,
    ) -> Option<(String, u8)> {
        if !bulk_v3_enabled()
            || is_receive_only_now
            || is_bulk_v3_contained()
            || ssh_grant_id.trim().is_empty()
        {
            return None;
        }
        let now = now_unix_secs();
        if grant.validate_bounds(now).is_err() {
            tracing::warn!("bulk_v3_broker: rejecting out-of-bounds BulkV3Grant on origin");
            return None;
        }
        let dst_node_id = grant
            .destination_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback_dst_node.trim())
            .to_owned();
        if dst_node_id.is_empty() {
            return None;
        }

        let max_lanes = grant.max_lanes.clamp(1, BULK_V3_MAX_LANES);
        let lease_deadline = compute_lease_deadline(grant.lease_ttl_secs);
        let session_ref = random_hex_16();

        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        // Prune expired idle sessions before inserting.
        let now_inst = Instant::now();
        sessions.retain(|_, entry| {
            !entry.cancel.is_cancelled()
                && entry.lease_deadline > now_inst
                && entry.grant.expires_at_unix > now
        });
        while sessions.len() >= MAX_ORIGIN_SESSIONS {
            if let Some(oldest_key) = sessions
                .iter()
                .min_by_key(|(_, v)| v.lease_deadline)
                .map(|(k, _)| k.clone())
            {
                if let Some(evicted) = sessions.remove(&oldest_key) {
                    evicted.cancel.cancel();
                }
            } else {
                break;
            }
        }
        sessions.insert(
            session_ref.clone(),
            OriginSessionEntry {
                ssh_grant_id,
                grant,
                dst_node_id,
                lease_deadline,
                enrollment_config_rev,
                renewal_watchdog_started: false,
                active_bundles: HashSet::new(),
                active_flows: HashMap::new(),
                cancel: CancellationToken::new(),
            },
        );
        Some((session_ref, max_lanes))
    }

    /// Spawn an authoritative active-lease renewal watchdog (`<= 7s` cadence, strict monotonic
    /// `<= 15s` deadline) for an active origin session (P0-3). Revokes session + deletes all
    /// flows in `fabricd` immediately on renewal failure, timeout, or deadline expiry!
    fn ensure_origin_lease_watchdog(self: &Arc<Self>, session_ref: &str) {
        let (session_cancel, renewal_interval) = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = sessions.get_mut(session_ref) else {
                return;
            };
            if entry.renewal_watchdog_started || entry.cancel.is_cancelled() {
                return;
            }
            entry.renewal_watchdog_started = true;
            (
                entry.cancel.clone(),
                compute_renewal_interval(entry.grant.lease_ttl_secs),
            )
        };

        let broker = Arc::clone(self);
        let sess_key = session_ref.to_owned();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(renewal_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // skip immediate tick at t=0
            loop {
                tokio::select! {
                    biased;
                    _ = session_cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        let snapshot = {
                            let sessions = broker.sessions.lock().unwrap_or_else(|e| e.into_inner());
                            sessions.get(&sess_key).map(|e| {
                                (
                                    e.ssh_grant_id.clone(),
                                    e.grant.clone(),
                                    e.lease_deadline,
                                    e.active_flows.is_empty(),
                                    e.cancel.is_cancelled(),
                                )
                            })
                        };
                        let Some((ssh_grant_id, grant, deadline, idle, cancelled)) = snapshot else {
                            break;
                        };
                        if cancelled || idle {
                            // No active flows; if expired, revoke cleanly and exit watchdog.
                            if Instant::now() >= deadline || now_unix_secs() >= grant.expires_at_unix {
                                broker.revoke_session(&sess_key, "origin_lease_expired").await;
                            }
                            if let Ok(mut s) = broker.sessions.lock()
                                && let Some(e) = s.get_mut(&sess_key)
                            {
                                e.renewal_watchdog_started = false;
                            }
                            break;
                        }
                        let rem_lease = deadline.saturating_duration_since(Instant::now());
                        if is_bulk_v3_contained() || !bulk_v3_enabled() || rem_lease.is_zero() {
                            broker.revoke_session(&sess_key, "origin_lease_expired_or_contained").await;
                            break;
                        }
                        // P0-3: Bound renewal RPC strictly by remaining monotonic lease deadline
                        // and reject any reply arriving at or after `deadline`, retrying transient
                        // control-WS blips inside the existing monotonic lease window!
                        let mut stopped_early = false;
                        let renew_res = loop {
                            let rem_now = deadline.saturating_duration_since(Instant::now());
                            if is_bulk_v3_contained() || !bulk_v3_enabled() || rem_now.is_zero() {
                                break Err(());
                            }
                            let attempt = tokio::select! {
                                biased;
                                _ = session_cancel.cancelled() => {
                                    stopped_early = true;
                                    break Err(());
                                }
                                r = tokio::time::timeout(
                                    rem_now,
                                    (broker.revalidator)(ssh_grant_id.clone(), grant.clone(), false),
                                ) => r.map_err(|_| ()),
                            };
                            match attempt {
                                Ok(Err(why))
                                    if is_transient_ws_reval_error(&why)
                                        && deadline.saturating_duration_since(Instant::now())
                                            > Duration::from_millis(200)
                                        && !is_bulk_v3_contained() =>
                                {
                                    let rem_after =
                                        deadline.saturating_duration_since(Instant::now());
                                    tracing::debug!(
                                        session = %sess_key,
                                        reason = %why,
                                        rem_ms = rem_after.as_millis() as u64,
                                        "bulk_v3_broker: transient control-WS error on origin lease renewal — retrying within monotonic deadline"
                                    );
                                    tokio::select! {
                                        biased;
                                        _ = session_cancel.cancelled() => {
                                            stopped_early = true;
                                            break Err(());
                                        }
                                        _ = tokio::time::sleep(
                                            Duration::from_millis(200).min(rem_after / 2),
                                        ) => {}
                                    }
                                    continue;
                                }
                                other => break other,
                            }
                        };
                        if stopped_early {
                            break;
                        }
                        match renew_res {
                            Ok(Ok(fresh_grant)) => {
                                if Instant::now() >= deadline {
                                    tracing::warn!(session = %sess_key, "bulk_v3_broker: origin lease renewal arrived past monotonic deadline — revoking");
                                    broker.revoke_session(&sess_key, "origin_lease_deadline_exceeded").await;
                                    break;
                                }
                                let new_deadline = compute_lease_deadline(fresh_grant.lease_ttl_secs);
                                let mut sessions = broker.sessions.lock().unwrap_or_else(|e| e.into_inner());
                                if let Some(entry) = sessions.get_mut(&sess_key) {
                                    if entry.cancel.is_cancelled() {
                                        break;
                                    }
                                    entry.grant = fresh_grant;
                                    entry.lease_deadline = new_deadline;
                                } else {
                                    break;
                                }
                            }
                            Ok(Err(why)) => {
                                tracing::warn!(session = %sess_key, reason = %why, "bulk_v3_broker: origin authoritative lease renewal denied — revoking active flows");
                                broker.revoke_session(&sess_key, "origin_lease_renewal_failed").await;
                                break;
                            }
                            Err(_) => {
                                tracing::warn!(session = %sess_key, "bulk_v3_broker: origin lease renewal timed out at monotonic deadline — revoking active flows");
                                broker.revoke_session(&sess_key, "origin_lease_renewal_deadline_timeout").await;
                                break;
                            }
                        }
                    }
                }
            }
        });
    }

    pub async fn revoke_session(&self, session_ref: &str, reason: &str) {
        let entry = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_ref);
        let Some(entry) = entry else { return };
        entry.cancel.cancel();
        let flows = entry.active_flows;
        if !flows.is_empty() {
            tracing::warn!(
                session = %session_ref,
                reason,
                flows = flows.len(),
                "bulk_v3_broker: revoking origin session trunk flows"
            );
            for flow in flows.into_values() {
                flow.close().await;
            }
        }
    }

    /// Force an authoritative revalidation when `current_config_rev != entry.enrollment_config_rev`
    /// or when `force_revalidate == true`, strictly enforcing opening expiry & monotonic `<= 15s` lease (P0-3).
    async fn verify_or_revalidate_origin_session(
        &self,
        session_ref: &str,
        current_config_rev: u64,
    ) -> Result<(BulkV3Grant, String, CancellationToken), String> {
        let (ssh_grant_id, grant, dst_node_id, session_cancel, lease_deadline, needs_reval) = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = sessions.get_mut(session_ref) else {
                return Err("unknown or revoked bulk v3 session_ref".into());
            };
            if entry.cancel.is_cancelled() {
                return Err("bulk v3 session was revoked".into());
            }
            let now = now_unix_secs();
            if now >= entry.grant.expires_at_unix {
                entry.cancel.cancel();
                return Err("bulk v3 capability grant expired (<= 30s opening window)".into());
            }
            if Instant::now() >= entry.lease_deadline {
                entry.cancel.cancel();
                return Err("bulk v3 active lease expired (<= 15s monotonic deadline)".into());
            }
            let needs_reval = current_config_rev != entry.enrollment_config_rev;
            (
                entry.ssh_grant_id.clone(),
                entry.grant.clone(),
                entry.dst_node_id.clone(),
                entry.cancel.child_token(),
                entry.lease_deadline,
                needs_reval,
            )
        };

        if needs_reval {
            let rem = lease_deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                self.revoke_session(session_ref, "origin_lease_expired_before_reval")
                    .await;
                return Err("bulk v3 active lease expired before revalidation".into());
            }
            let reval_res = tokio::time::timeout(
                rem,
                (self.revalidator)(ssh_grant_id, grant, false),
            )
            .await;
            match reval_res {
                Ok(Ok(fresh_grant)) => {
                    if Instant::now() >= lease_deadline {
                        self.revoke_session(session_ref, "origin_reval_past_deadline")
                            .await;
                        return Err(
                            "bulk v3 revalidation completed past monotonic lease deadline".into(),
                        );
                    }
                    let new_deadline = compute_lease_deadline(fresh_grant.lease_ttl_secs);
                    let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(entry) = sessions.get_mut(session_ref) else {
                        return Err("bulk v3 session removed during revalidation".into());
                    };
                    if entry.cancel.is_cancelled() {
                        return Err("bulk v3 session revoked during revalidation".into());
                    }
                    entry.grant = fresh_grant.clone();
                    entry.lease_deadline = new_deadline;
                    entry.enrollment_config_rev = current_config_rev;
                    Ok((fresh_grant, dst_node_id, entry.cancel.child_token()))
                }
                Ok(Err(why)) => {
                    self.revoke_session(session_ref, "config_rev_revalidation_denied")
                        .await;
                    Err(format!(
                        "bulk v3 revalidation failed after enrollment/config change: {why}"
                    ))
                }
                Err(_) => {
                    self.revoke_session(session_ref, "config_rev_revalidation_timeout")
                        .await;
                    Err("bulk v3 revalidation exceeded monotonic lease deadline".into())
                }
            }
        } else {
            Ok((grant, dst_node_id, session_cancel))
        }
    }

    /// Handle LocalAPI `Request::BulkV3Plan`.
    pub async fn plan(
        &self,
        session_ref: &str,
        requested_lanes: u8,
        is_receive_only_now: bool,
        is_primary_retired: bool,
        current_config_rev: u64,
    ) -> tunnel_core::localapi::Response {
        if is_receive_only_now || is_bulk_v3_contained() {
            self.revoke_all("receive_only_containment").await;
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                "bulk v3 refused: device is in receive-only containment",
            );
        }
        if is_primary_retired {
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                "bulk v3 refused: primary enrollment retired",
            );
        }
        if !bulk_v3_enabled() {
            return fallback_response(
                TrunkErrorCode::TrunkUnavailable,
                "bulk v3 disabled via MESHHARBOR_BULK_V3_ENABLED",
            );
        }

        let (grant, dst_node_id, _session_cancel) = match self
            .verify_or_revalidate_origin_session(session_ref, current_config_rev)
            .await
        {
            Ok(v) => v,
            Err(why) => {
                return hard_deny_response(TrunkErrorCode::AuthorizationRevoked, why);
            }
        };
        let tenant_id = grant.tenant_id;
        let service_tag = grant.service_tag;
        let grant_max_lanes = grant.max_lanes.clamp(1, BULK_V3_MAX_LANES);

        let Some(fabric) = self.connect_fabric().await else {
            return fallback_response(
                TrunkErrorCode::TrunkUnavailable,
                "local HarborFabric daemon is not available",
            );
        };

        let req = PlanTrunkRequest {
            business_id: String::new(),
            tenant_id: Some(tenant_id),
            dst_node_id,
            service_tag,
            mode: TrunkProtectionMode::E2eTls13,
            preferred_cipher: TrunkCipherDto::Auto,
            traffic_class: TrafficClass::Bulk,
            requested_lanes: requested_lanes.clamp(1, grant_max_lanes),
            allow_backup_only: false,
        };
        match fabric.plan_trunk(req).await {
            Ok(resp) => {
                if !resp.eligible {
                    if let Some(code) = resp.error_code {
                        return tunnel_core::localapi::Response::BulkV3Error {
                            code: code.as_str().to_owned(),
                            hard_deny: code.is_hard_deny(),
                            allows_fallback: code.allows_authorized_fallback(),
                            message: if resp.reason.is_empty() {
                                format!("trunk plan rejected ({})", code.as_str())
                            } else {
                                resp.reason
                            },
                        };
                    }
                    return fallback_response(
                        TrunkErrorCode::TrunkUnavailable,
                        if resp.reason.is_empty() {
                            "no eligible HarborFabric trunk path".into()
                        } else {
                            resp.reason
                        },
                    );
                }
                if let Some(sel) = resp.selected {
                    let max_lanes = sel.max_lanes.clamp(1, grant_max_lanes);
                    let recommended_lanes = sel.recommended_lanes.clamp(1, max_lanes);
                    tunnel_core::localapi::Response::BulkV3Plan {
                        eligible: true,
                        recommended_lanes,
                        max_lanes,
                        effective_chain: sel.effective_chain,
                        manifest_hash_hex: Some(sel.manifest_hash_hex),
                        error_code: None,
                        reason: if resp.reason.is_empty() {
                            None
                        } else {
                            Some(resp.reason)
                        },
                    }
                } else {
                    fallback_response(
                        TrunkErrorCode::TrunkUnavailable,
                        "trunk plan returned eligible=true without a selected path",
                    )
                }
            }
            Err(err) => {
                if matches!(err, FabricClientError::Io(_)) {
                    self.drop_cached_fabric().await;
                }
                fabric_err_to_localapi_response(&err)
            }
        }
    }

    /// Handle LocalAPI `Request::BulkV3OpenLane`.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_lane(
        self: &Arc<Self>,
        peer_uid: Option<u32>,
        session_ref: &str,
        bundle_id: &str,
        lane_index: u8,
        lane_count: u8,
        manifest_hash_hex: Option<&str>,
        bounded_transfer_bytes: Option<u64>,
        is_receive_only_now: bool,
        is_primary_retired: bool,
        current_config_rev: u64,
    ) -> tunnel_core::localapi::Response {
        if is_receive_only_now || is_bulk_v3_contained() {
            self.revoke_all("receive_only_containment").await;
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                "bulk v3 lane open refused: device is in receive-only containment",
            );
        }
        if is_primary_retired {
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                "bulk v3 lane open refused: primary enrollment retired",
            );
        }
        if !bulk_v3_enabled() {
            return fallback_response(
                TrunkErrorCode::TrunkUnavailable,
                "bulk v3 disabled via MESHHARBOR_BULK_V3_ENABLED",
            );
        }

        // P0-3: ALWAYS enforce opening expiry (`now < grant.expires_at_unix`, including for
        // existing bundles!) AND monotonic `<= 15s` active lease deadline (NO local self-refresh!).
        let (grant, dst_node_id, session_cancel) = match self
            .verify_or_revalidate_origin_session(session_ref, current_config_rev)
            .await
        {
            Ok(v) => v,
            Err(why) => {
                return hard_deny_response(TrunkErrorCode::AuthorizationRevoked, why);
            }
        };
        let max_lanes = grant.max_lanes.clamp(1, BULK_V3_MAX_LANES);
        if lane_count == 0 || lane_count > max_lanes || lane_index >= lane_count {
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                format!(
                    "requested lane {lane_index}/{lane_count} exceeds authorized max_lanes {max_lanes}"
                ),
            );
        }
        {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = sessions.get_mut(session_ref) {
                entry.active_bundles.insert(bundle_id.to_owned());
            } else {
                return hard_deny_response(
                    TrunkErrorCode::AuthorizationRevoked,
                    "bulk v3 session removed",
                );
            }
        }

        let Some(fabric) = self.connect_fabric().await else {
            return fallback_response(
                TrunkErrorCode::TrunkUnavailable,
                "local HarborFabric daemon is not available",
            );
        };

        let dial_req = DialTrunkRequest {
            business_id: String::new(),
            tenant_id: Some(grant.tenant_id.clone()),
            dst_node_id,
            service_tag: grant.service_tag.clone(),
            mode: TrunkProtectionMode::E2eTls13,
            cipher: TrunkCipherDto::Auto,
            traffic_class: TrafficClass::Bulk,
            bundle_id: bundle_id.to_owned(),
            lane_index,
            lane_count,
            authorization_ref: grant.grant_token.clone(),
            manifest_hash_hex: manifest_hash_hex.map(str::to_owned),
            allow_backup_only: false,
            bounded_transfer_bytes: bounded_transfer_bytes
                .map(|b| b.clamp(1, BULK_V3_KTLS_EPOCH_BYTES)),
        };

        let dial_resp = match fabric.dial_trunk(dial_req).await {
            Ok(r) => r,
            Err(err) => {
                if matches!(err, FabricClientError::Io(_)) {
                    self.drop_cached_fabric().await;
                }
                return fabric_err_to_localapi_response(&err);
            }
        };

        // Re-check live containment immediately after dialing so a race never leaks a ticket.
        if is_bulk_v3_contained() || session_cancel.is_cancelled() {
            let _ = fabric.delete_trunk_flow(&dial_resp.flow_id).await;
            return hard_deny_response(
                TrunkErrorCode::AuthorizationRevoked,
                "bulk v3 revoked during trunk dial",
            );
        }

        let validated_sock = match fabric.validate_trunk_attach_endpoint(&dial_resp.attach_endpoint)
        {
            Ok(p) => p,
            Err(err) => {
                let _ = fabric.delete_trunk_flow(&dial_resp.flow_id).await;
                return fallback_response(
                    TrunkErrorCode::TrunkUnavailable,
                    format!("invalid trunk attach_endpoint: {err}"),
                );
            }
        };

        let flow = BrokerFlow::new(&dial_resp.flow_id, &fabric, &session_cancel);
        let insert_err: Option<&'static str> = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = sessions.get_mut(session_ref) {
                if entry.cancel.is_cancelled() {
                    Some("bulk v3 session revoked")
                } else {
                    entry
                        .active_flows
                        .insert(dial_resp.flow_id.clone(), Arc::clone(&flow));
                    None
                }
            } else {
                Some("bulk v3 session removed")
            }
        };
        if let Some(reason) = insert_err {
            let _ = fabric.delete_trunk_flow(&dial_resp.flow_id).await;
            return hard_deny_response(TrunkErrorCode::AuthorizationRevoked, reason);
        }
        // Start the authoritative `<= 15s` active lease renewal watchdog now that a live flow exists!
        self.ensure_origin_lease_watchdog(session_ref);

        let attach_timeout =
            Duration::from_millis(dial_resp.attach_timeout_ms.clamp(500, 15_000));

        #[cfg(unix)]
        if same_uid_as_daemon(peer_uid) {
            // Same-UID direct attach (e.g. root CLI on VPS): zero proxy hop, while daemon
            // still tears down the flow in `fabricd` immediately if revoked!
            flow.watch_direct_attach();
            return tunnel_core::localapi::Response::BulkV3Lane {
                flow_id: dial_resp.flow_id,
                connect_kind: "unix_attach".into(),
                endpoint: validated_sock.to_string_lossy().into_owned(),
                attach_ticket: dial_resp.attach_ticket,
                channel_binding_hex: dial_resp.channel_binding_hex,
                attach_timeout_ms: dial_resp.attach_timeout_ms,
                route_generation: dial_resp.route_generation,
                effective_chain: dial_resp.effective_chain,
            };
        }

        // Cross-UID (`Scope::Person`) or non-Linux: attach `trunk-data.sock` inside daemon
        // and hand the caller a one-shot authenticated loopback bridge (`HFT1-ATTACH`).
        #[cfg(unix)]
        {
            let uds = match FabricClientHandle::attach_uds_trunk_stream(
                &validated_sock,
                &dial_resp.attach_ticket,
                attach_timeout,
            )
            .await
            {
                Ok(s) => s,
                Err(err) => {
                    self.close_flow(session_ref, &dial_resp.flow_id).await;
                    return fabric_err_to_localapi_response(&err);
                }
            };
            match spawn_uds_loopback_proxy(
                uds,
                attach_timeout.max(Duration::from_millis(BRIDGE_ACCEPT_FALLBACK_MS)),
                Arc::clone(&flow),
            )
            .await
            {
                Ok((proxy_addr, proxy_ticket)) => tunnel_core::localapi::Response::BulkV3Lane {
                    flow_id: dial_resp.flow_id,
                    connect_kind: "loopback_proxy".into(),
                    endpoint: proxy_addr.to_string(),
                    attach_ticket: proxy_ticket,
                    channel_binding_hex: dial_resp.channel_binding_hex,
                    attach_timeout_ms: dial_resp.attach_timeout_ms,
                    route_generation: dial_resp.route_generation,
                    effective_chain: dial_resp.effective_chain,
                },
                Err(io_err) => {
                    self.close_flow(session_ref, &dial_resp.flow_id).await;
                    fallback_response(
                        TrunkErrorCode::TrunkUnavailable,
                        format!("failed to bind origin bulk v3 proxy: {io_err}"),
                    )
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (peer_uid, validated_sock, attach_timeout);
            fallback_response(
                TrunkErrorCode::TrunkUnavailable,
                "HarborFabric Unix trunk data attachment is not supported on this platform",
            )
        }
    }

    /// Close/delete a specific active trunk flow for `session_ref`.
    pub async fn close_flow(&self, session_ref: &str, flow_id: &str) -> bool {
        let removed_flow = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions
                .get_mut(session_ref)
                .and_then(|entry| entry.active_flows.remove(flow_id))
        };
        if let Some(flow) = removed_flow {
            flow.close().await;
            true
        } else {
            false
        }
    }

    fn cancel_all_sync(&self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for (_, entry) in sessions.drain() {
            entry.cancel.cancel();
        }
    }

    /// Return `(tenant_id, source_device_id)` for a registered origin session so LocalAPI
    /// callers can verify the live daemon enrollment has not changed or retired (P0-3).
    pub fn session_enrollment_identity(&self, session_ref: &str) -> Option<(String, String)> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .get(session_ref)
            .map(|e| (e.grant.tenant_id.clone(), e.grant.source_device_id.clone()))
    }

    /// Immediately cancel all origin sessions/proxies and issue `DELETE /v1/trunk/flows/{id}`.
    pub async fn revoke_all(&self, reason: &str) {
        let flows = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            let mut flows = Vec::new();
            for (_, entry) in sessions.drain() {
                entry.cancel.cancel();
                flows.extend(entry.active_flows.into_values());
            }
            flows
        };
        if !flows.is_empty() {
            tracing::warn!(
                reason,
                flows = flows.len(),
                "bulk_v3_broker: revoking active origin trunk flows"
            );
            for flow in flows {
                flow.close().await;
            }
        }
    }
}

// ============================================================================
// Destination Revocable SSH Parent Broker + Shared `mh.cp.v3` Acceptor Hub
// ============================================================================

/// Wire requests between `sftp_builtin` child and `ssh.rs` parent broker (loopback TCP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestBrokerRequest {
    pub secret: String,
    pub cmd: DestBrokerCmd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DestBrokerCmd {
    /// Recheck live authorization, containment, opening expiry (`<= 30s`), and monotonic `<= 15s` active lease.
    CheckAuth,
    /// Execute a fresh authoritative server-side `rc:bulk_v3.revalidate` round-trip (mandatory on
    /// resume `is_resume = true` and available for explicit pre-commit revocation fencing — P0-3).
    RevalidateAuth {
        #[serde(default)]
        is_resume: bool,
    },
    /// Arm an incoming trunk transfer bundle so the hub routes flows matching this session's
    /// full grant binding (`bundle_id`, `origin_node_id`, `service_tag`, `expected_lanes`,
    /// `mode == E2eTls13`, `transfer_generation`) here (P1-4).
    ArmBundle {
        bundle_id: String,
        expected_lanes: u8,
        #[serde(default)]
        transfer_generation: u64,
    },
    /// Claim the next incoming caller-initiated trunk lane for `bundle_id`.
    AcceptLane {
        bundle_id: String,
        wait_timeout_ms: u64,
    },
    /// Explicitly tear down an active flow (on abort/error).
    CloseFlow {
        flow_id: String,
    },
    /// Acquire daemon-coordinated exclusive write ownership (or allocate monotonic read generation)
    /// for a staging/source file identity across ALL SFTP sessions (P1-5).
    AcquireFileOwner {
        file_key: String,
        write: bool,
    },
    /// Release daemon-coordinated file ownership AFTER all blocking writes have drained (P1-5).
    ReleaseFileOwner {
        file_key: String,
        generation: u64,
    },
    /// Query whether ANY SFTP session on this daemon currently holds exclusive V3 write
    /// ownership on `file_key` so ordinary SFTP mutations across independent sessions are
    /// excluded fail-closed (P0-2).
    IsFileWriteOwned {
        file_key: String,
    },
    /// Unregister `bundle_id` from the acceptor hub and cancel any leftover flows.
    DisarmBundle {
        bundle_id: String,
    },
}

fn default_bridge_kind() -> String {
    "loopback_proxy".to_owned()
}

/// Wire responses from `ssh.rs` parent broker to `sftp_builtin` child.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DestBrokerResponse {
    Auth {
        authorized: bool,
        max_lanes: u8,
        service_tag: String,
        /// Remaining monotonic active lease duration in milliseconds (`<= 15_000`) for
        /// synchronous pre-rename deadline fencing inside the blocking commit thread (P0-3).
        #[serde(default)]
        remaining_lease_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Armed {
        ok: bool,
        service_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Lane {
        flow_id: String,
        lane_index: u8,
        lane_count: u8,
        channel_binding_hex: String,
        #[serde(default = "default_bridge_kind")]
        bridge_kind: String,
        bridge_addr: String,
        bridge_ticket: String,
        attach_timeout_ms: u64,
    },
    FileOwnerAcquired {
        ok: bool,
        generation: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    FileWriteOwned {
        owned: bool,
    },
    Ok {
        ok: bool,
    },
    Error {
        code: String,
        hard_deny: bool,
        message: String,
    },
}

#[derive(Debug, Clone)]
enum BundleDelivery {
    Lane(AcceptTrunkResponse),
    HardDeny {
        code: TrunkErrorCode,
        message: String,
    },
}

type DestBundles = HashMap<String, Arc<RegisteredDestBundle>>;

struct RegisteredDestBundle {
    tx: mpsc::Sender<BundleDelivery>,
    rx: Mutex<mpsc::Receiver<BundleDelivery>>,
    cancel: CancellationToken,
    /// Expected service tag from session's signed `BulkV3Grant` (P1-4).
    service_tag: String,
    /// Expected non-empty origin node ID (`grant.source_node_id`) strictly enforced (P1-4).
    expected_source_node_id: String,
    /// Exact lane count negotiated during `ARM`, bounded by `grant.max_lanes` (P1-4).
    expected_lanes: u8,
    max_lanes: u8,
    /// Per-bundle session authorization reference (`grant_token`) (P1-4).
    authorization_ref: String,
    tenant_id: String,
    policy_epoch: u64,
    #[allow(dead_code)]
    transfer_generation: u64,
}

impl RegisteredDestBundle {
    /// Strictly verify an incoming `AcceptTrunkResponse` matches this bundle's authorized
    /// grant binding before routing it to the SFTP session (P1-4). Rejects empty or
    /// mismatched `origin_node_id`, wrong `service_tag`, non-`E2eTls13` mode, and wrong lanes.
    fn matches_accept(&self, acc: &AcceptTrunkResponse) -> Result<(), String> {
        if acc.service_tag != self.service_tag {
            return Err(format!(
                "service_tag mismatch: expected {}, got {}",
                self.service_tag, acc.service_tag
            ));
        }
        if acc.mode != TrunkProtectionMode::E2eTls13 {
            return Err(format!(
                "protection mode mismatch: expected e2e_tls13, got {:?}",
                acc.mode
            ));
        }
        if acc.lane_count == 0
            || acc.lane_count != self.expected_lanes
            || acc.lane_count > self.max_lanes
            || acc.lane_index >= acc.lane_count
        {
            return Err(format!(
                "lane geometry mismatch: got {}/{}, expected {}/max {}",
                acc.lane_index, acc.lane_count, self.expected_lanes, self.max_lanes
            ));
        }
        let expected_src = self.expected_source_node_id.trim();
        let actual_src = acc.origin_node_id.trim();
        if expected_src.is_empty()
            || actual_src.is_empty()
            || !actual_src.eq_ignore_ascii_case(expected_src)
        {
            return Err(format!(
                "origin_node_id mismatch: expected {:?}, got {:?}",
                expected_src, actual_src
            ));
        }
        Ok(())
    }
}

/// Shared daemon-level acceptor hub that registers `mh.cp.v3` (`AcceptPull`) ONCE with
/// local `fabricd` and demultiplexes incoming `AcceptTrunkResponse` flows by `bundle_id`
/// (with strict origin/service/mode/lane binding verification) to the owning SSH parent broker.
pub struct DestTrunkAcceptorHub {
    fabric_cfg_override: Option<FabricClientConfig>,
    fabric: Mutex<Option<FabricClientHandle>>,
    bundles: Arc<std::sync::Mutex<DestBundles>>,
    active_brokers: Arc<std::sync::Mutex<Vec<CancellationToken>>>,
    active_flows: Arc<std::sync::Mutex<BrokerFlows>>,
    /// Daemon-wide monotonic transfer generation counter across ALL SFTP sessions (P1-5).
    next_transfer_generation: AtomicU64,
    /// Daemon-wide exclusive staging file owner table keyed by canonical inode/path key (P1-5).
    active_file_owners: Arc<std::sync::Mutex<HashMap<String, u64>>>,
    /// Per-session `authorization_ref` map keyed by unique `broker_session_id` so concurrent
    /// sessions NEVER overwrite each other's grant tokens (P1-4).
    session_auth_refs: std::sync::Mutex<HashMap<String, String>>,
    /// Most recent typed hard denial from background `register_trunk_service` / `accept_trunk`
    /// so policy/quota/auth denials are preserved instead of flattened to `trunk_unavailable` (P1-3).
    last_hard_deny: std::sync::Mutex<Option<(TrunkErrorCode, String)>>,
    /// Authoritative grant revalidator for `<= 15s` lease renewal and resume revalidation (P0-3).
    revalidator: RevalidateFn,
    /// Briefly cached (`5s`) result of local `fabricd` `GET /v1/trunk/capabilities` (`trunk_enabled`)
    /// so `Packet::Init` never advertises `bulk-channel-v3@meshharbor.net` on non-Fabric or
    /// trunk-disabled hosts while staying sub-millisecond on Fabric VPSes.
    trunk_capable_cache: Mutex<Option<(Instant, bool)>>,
    #[cfg(test)]
    trunk_capable_override: Option<bool>,
    loop_started: AtomicBool,
}

impl DestTrunkAcceptorHub {
    pub fn new_default() -> Self {
        Self {
            fabric_cfg_override: None,
            fabric: Mutex::new(None),
            bundles: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_brokers: Arc::new(std::sync::Mutex::new(Vec::new())),
            active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_transfer_generation: AtomicU64::new(1),
            active_file_owners: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_auth_refs: std::sync::Mutex::new(HashMap::new()),
            last_hard_deny: std::sync::Mutex::new(None),
            revalidator: default_revalidator(),
            trunk_capable_cache: Mutex::new(None),
            #[cfg(test)]
            trunk_capable_override: None,
            loop_started: AtomicBool::new(false),
        }
    }

    pub fn with_fabric_config(cfg: FabricClientConfig) -> Self {
        Self {
            fabric_cfg_override: Some(cfg),
            fabric: Mutex::new(None),
            bundles: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_brokers: Arc::new(std::sync::Mutex::new(Vec::new())),
            active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_transfer_generation: AtomicU64::new(1),
            active_file_owners: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_auth_refs: std::sync::Mutex::new(HashMap::new()),
            last_hard_deny: std::sync::Mutex::new(None),
            revalidator: default_revalidator(),
            trunk_capable_cache: Mutex::new(None),
            #[cfg(test)]
            trunk_capable_override: None,
            loop_started: AtomicBool::new(false),
        }
    }

    /// Test constructor injecting custom `fabricd` config and authoritative revalidator (P0-3).
    #[cfg(test)]
    pub fn with_revalidator(
        fabric_cfg_override: Option<FabricClientConfig>,
        revalidator: RevalidateFn,
    ) -> Self {
        Self {
            fabric_cfg_override,
            fabric: Mutex::new(None),
            bundles: Arc::new(std::sync::Mutex::new(HashMap::new())),
            active_brokers: Arc::new(std::sync::Mutex::new(Vec::new())),
            active_flows: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_transfer_generation: AtomicU64::new(1),
            active_file_owners: Arc::new(std::sync::Mutex::new(HashMap::new())),
            session_auth_refs: std::sync::Mutex::new(HashMap::new()),
            last_hard_deny: std::sync::Mutex::new(None),
            revalidator,
            trunk_capable_cache: Mutex::new(None),
            trunk_capable_override: None,
            loop_started: AtomicBool::new(false),
        }
    }

    /// Test helper pinning `is_trunk_capable()` without starting a mock `fabricd` UDS server.
    #[cfg(test)]
    pub fn with_test_trunk_capable(mut self, capable: bool) -> Self {
        self.trunk_capable_override = Some(capable);
        self
    }

    async fn disarm_bundle(&self, id: &str, bundle: Arc<RegisteredDestBundle>) {
        {
            let mut registry = self.bundles.lock().unwrap_or_else(|e| e.into_inner());
            if registry
                .get(id)
                .is_some_and(|active| Arc::ptr_eq(active, &bundle))
            {
                registry.remove(id);
            }
        }
        bundle.cancel.cancel();
        // Close before draining. Concurrent dispatch either lands here or
        // observes a failed send and closes its own flow.
        let mut rx = bundle.rx.lock().await;
        rx.close();
        let mut unclaimed = Vec::new();
        while let Ok(delivery) = rx.try_recv() {
            if let BundleDelivery::Lane(lane) = delivery {
                unclaimed.push(lane.flow_id);
            }
        }
        drop(rx);
        if !unclaimed.is_empty()
            && let Some(fabric) = self.connect_fabric().await
        {
            for id in unclaimed {
                let _ = fabric.delete_trunk_flow(&id).await;
            }
        }
    }

    fn set_session_auth_ref(&self, session_id: &str, token: &str) {
        if !token.is_empty() {
            self.session_auth_refs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(session_id.to_owned(), token.to_owned());
        }
    }

    fn remove_session_auth_ref(&self, session_id: &str) {
        self.session_auth_refs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
    }

    fn pick_active_auth_ref(&self) -> Option<String> {
        if let Some(tok) = self
            .bundles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .find(|b| !b.cancel.is_cancelled() && !b.authorization_ref.is_empty())
            .map(|b| b.authorization_ref.clone())
        {
            return Some(tok);
        }
        self.session_auth_refs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .next()
            .cloned()
    }

    fn clear_hard_deny(&self) {
        *self.last_hard_deny.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn current_hard_deny(&self) -> Option<(TrunkErrorCode, String)> {
        self.last_hard_deny
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn broadcast_hard_deny(&self, code: TrunkErrorCode, message: String) {
        *self.last_hard_deny.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((code, message.clone()));
        let waiters: Vec<mpsc::Sender<BundleDelivery>> = self
            .bundles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|b| !b.cancel.is_cancelled())
            .map(|b| b.tx.clone())
            .collect();
        for tx in waiters {
            let _ = tx.try_send(BundleDelivery::HardDeny {
                code,
                message: message.clone(),
            });
        }
    }

    /// Daemon-wide query used by `sftp_builtin` across independent SFTP sessions so ordinary
    /// SFTP writes/mutations can NEVER touch an inode owned by an active V3 transfer (P0-2).
    pub fn is_file_write_owned(&self, file_key: &str) -> bool {
        self.active_file_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(file_key)
    }

    fn acquire_file_owner(&self, file_key: &str, write: bool) -> Result<u64, String> {
        let mut owners = self
            .active_file_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if write && owners.contains_key(file_key) {
            return Err(format!(
                "staging file {file_key} is already owned by another active Bulk V3 transfer"
            ));
        }
        let tx_gen = self.next_transfer_generation.fetch_add(1, Ordering::AcqRel);
        if write {
            owners.insert(file_key.to_owned(), tx_gen);
        }
        Ok(tx_gen)
    }

    fn release_file_owner(&self, file_key: &str, generation: u64) {
        let mut owners = self
            .active_file_owners
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if owners.get(file_key) == Some(&generation) {
            owners.remove(file_key);
        }
    }

    async fn connect_fabric(&self) -> Option<FabricClientHandle> {
        let Some(ref cfg) = self.fabric_cfg_override else {
            return connect_shared_bulk_v3_fabric().await;
        };
        let mut slot = self.fabric.lock().await;
        if let Some(ref handle) = *slot {
            return Some(handle.clone());
        }
        let connected = FabricClientHandle::detect_and_connect_with_config(cfg.clone()).await;
        if let Some(ref handle) = connected {
            handle.spawn_heartbeat_loop();
            *slot = Some(handle.clone());
        }
        connected
    }

    async fn drop_cached_fabric(&self) {
        if self.fabric_cfg_override.is_some() {
            let old = self.fabric.lock().await.take();
            if let Some(handle) = old {
                handle.stop_heartbeat().await;
            }
        } else {
            drop_shared_bulk_v3_fabric().await;
        }
    }

    /// Check whether local `fabricd` is reachable and reports `trunk_enabled == true`
    /// (cached for 5 seconds so `Packet::Init` remains sub-millisecond while withholding
    /// `bulk-channel-v3@meshharbor.net` on non-Fabric and trunk-disabled hosts).
    pub async fn is_trunk_capable(&self) -> bool {
        #[cfg(test)]
        if let Some(v) = self.trunk_capable_override {
            return v;
        }
        {
            let cache = self.trunk_capable_cache.lock().await;
            if let Some((at, capable)) = *cache
                && at.elapsed() < TRUNK_CAPABLE_CACHE_TTL
            {
                return capable;
            }
        }
        let capable = match self.connect_fabric().await {
            Some(fabric) => match fabric.trunk_capabilities().await {
                Ok(cap) => cap.trunk_enabled,
                Err(_) => {
                    self.drop_cached_fabric().await;
                    false
                }
            },
            None => false,
        };
        *self.trunk_capable_cache.lock().await = Some((Instant::now(), capable));
        capable
    }

    /// Ensure `mh.cp.v3` (`AcceptPull`) is registered with local `fabricd` and the
    /// background accept/heartbeat pump is running. Preserves typed [`TrunkErrorCode`]
    /// denials so policy/quota/auth rejections NEVER flatten into `trunk_unavailable` (P1-3)
    /// and binds `authorization_ref` on register, re-register, and accept (P1-4)!
    async fn ensure_service_and_loop(
        self: &Arc<Self>,
        broker_session_id: &str,
        tenant_id: &str,
        authorization_ref: &str,
    ) -> Result<FabricClientHandle, (TrunkErrorCode, String)> {
        self.set_session_auth_ref(broker_session_id, authorization_ref);
        let Some(fabric) = self.connect_fabric().await else {
            return Err((
                TrunkErrorCode::TrunkUnavailable,
                "local HarborFabric daemon is not available".into(),
            ));
        };
        if self.loop_started.swap(true, Ordering::AcqRel) {
            // If a previous background re-registration / accept hit a typed hard denial,
            // verify registration explicitly with THIS session's `authorization_ref` so
            // policy/quota/auth denials are never silently masked or flattened (P1-3).
            if self.current_hard_deny().is_some() {
                match fabric
                    .register_trunk_service(RegisterTrunkServiceRequest {
                        business_id: String::new(),
                        tenant_id: tenant_id.to_owned(),
                        service_tag: BULK_V3_SERVICE_TAG.to_owned(),
                        local_target: TrunkLocalTarget::AcceptPull,
                        permitted_modes: vec![TrunkProtectionMode::E2eTls13],
                        max_lanes: BULK_V3_MAX_LANES,
                        one_shot: false,
                        ttl_secs: DEST_SERVICE_TTL_SECS,
                        authorization_ref: (!authorization_ref.is_empty())
                            .then(|| authorization_ref.to_owned()),
                    })
                    .await
                {
                    Ok(_) => self.clear_hard_deny(),
                    Err(e) => {
                        let code = e
                            .trunk_error_code()
                            .unwrap_or(TrunkErrorCode::TrunkUnavailable);
                        let msg = format!("register mh.cp.v3 failed: {e}");
                        if code.is_hard_deny() && !e.needs_trunk_re_register(fabric.business_id()) {
                            self.broadcast_hard_deny(code, msg.clone());
                        }
                        return Err((code, msg));
                    }
                }
            }
            return Ok(fabric);
        }
        let reg = match fabric
            .register_trunk_service(RegisterTrunkServiceRequest {
                business_id: String::new(),
                tenant_id: tenant_id.to_owned(),
                service_tag: BULK_V3_SERVICE_TAG.to_owned(),
                local_target: TrunkLocalTarget::AcceptPull,
                permitted_modes: vec![TrunkProtectionMode::E2eTls13],
                max_lanes: BULK_V3_MAX_LANES,
                one_shot: false,
                ttl_secs: DEST_SERVICE_TTL_SECS,
                authorization_ref: (!authorization_ref.is_empty())
                    .then(|| authorization_ref.to_owned()),
            })
            .await
        {
            Ok(r) => {
                self.clear_hard_deny();
                r
            }
            Err(e) => {
                self.loop_started.store(false, Ordering::Release);
                let code = e
                    .trunk_error_code()
                    .unwrap_or(TrunkErrorCode::TrunkUnavailable);
                let msg = format!("register mh.cp.v3 failed: {e}");
                if code.is_hard_deny() && !e.needs_trunk_re_register(fabric.business_id()) {
                    self.broadcast_hard_deny(code, msg.clone());
                }
                return Err((code, msg));
            }
        };

        let hub = Arc::clone(self);
        let fabric_loop = fabric.clone();
        let tenant_owned = tenant_id.to_owned();
        tokio::spawn(async move {
            let mut service_id = reg.service_id;
            let mut service_gen = reg.service_mapping_generation;
            let mut last_hb = Instant::now();
            let mut force_reregister_service = false;
            loop {
                if is_bulk_v3_contained() || !bulk_v3_enabled() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                if !force_reregister_service
                    && last_hb.elapsed() >= Duration::from_secs(DEST_SERVICE_TTL_SECS / 3)
                {
                    match fabric_loop
                        .heartbeat_trunk_service(TrunkServiceHeartbeatRequest {
                            business_id: String::new(),
                            service_id: service_id.clone(),
                            service_tag: BULK_V3_SERVICE_TAG.to_owned(),
                            service_mapping_generation: service_gen,
                        })
                        .await
                    {
                        Ok(hb) => {
                            service_gen = hb.service_mapping_generation;
                            last_hb = Instant::now();
                        }
                        Err(e)
                            if e.is_trunk_hard_deny()
                                && !e.needs_trunk_re_register(fabric_loop.business_id()) =>
                        {
                            if let Some(code) = e.trunk_error_code() {
                                hub.broadcast_hard_deny(
                                    code,
                                    format!("mh.cp.v3 heartbeat denied: {e}"),
                                );
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                        Err(_) => force_reregister_service = true,
                    }
                }
                if force_reregister_service {
                    match fabric_loop
                        .register_trunk_service(RegisterTrunkServiceRequest {
                            business_id: String::new(),
                            tenant_id: tenant_owned.clone(),
                            service_tag: BULK_V3_SERVICE_TAG.to_owned(),
                            local_target: TrunkLocalTarget::AcceptPull,
                            permitted_modes: vec![TrunkProtectionMode::E2eTls13],
                            max_lanes: BULK_V3_MAX_LANES,
                            one_shot: false,
                            ttl_secs: DEST_SERVICE_TTL_SECS,
                            authorization_ref: hub.pick_active_auth_ref(),
                        })
                        .await
                    {
                        Ok(r) => {
                            hub.clear_hard_deny();
                            force_reregister_service = false;
                            service_id = r.service_id;
                            service_gen = r.service_mapping_generation;
                            last_hb = Instant::now();
                        }
                        Err(e) => {
                            if !e.needs_trunk_re_register(fabric_loop.business_id())
                                && let Some(code) = e.trunk_error_code()
                                && code.is_hard_deny()
                            {
                                hub.broadcast_hard_deny(
                                    code,
                                    format!("re-register mh.cp.v3 denied: {e}"),
                                );
                            }
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        }
                    }
                }

                let has_armed = !hub
                    .bundles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                if !has_armed {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }

                match fabric_loop
                    .accept_trunk(AcceptTrunkRequest {
                        business_id: String::new(),
                        tenant_id: Some(tenant_owned.clone()),
                        service_id: service_id.clone(),
                        service_tag: BULK_V3_SERVICE_TAG.to_owned(),
                        flow_id: None,
                        wait_timeout_ms: DEST_ACCEPT_POLL_MS,
                        authorization_ref: hub.pick_active_auth_ref(),
                    })
                    .await
                {
                    Ok(acc) => {
                        hub.clear_hard_deny();
                        if is_bulk_v3_contained() {
                            let _ = fabric_loop.delete_trunk_flow(&acc.flow_id).await;
                            continue;
                        }
                        // P1-4: Strictly match non-empty `origin_node_id`, `service_tag`, `mode`,
                        // and `lane_count` against the target session's signed `BulkV3Grant`!
                        let route_res: Result<mpsc::Sender<BundleDelivery>, Option<String>> = {
                            let bundles = hub.bundles.lock().unwrap_or_else(|e| e.into_inner());
                            match bundles
                                .get(&acc.bundle_id)
                                .filter(|b| !b.cancel.is_cancelled())
                            {
                                Some(b) => match b.matches_accept(&acc) {
                                    Ok(()) => Ok(b.tx.clone()),
                                    Err(why) => Err(Some(why)),
                                },
                                None => Err(None),
                            }
                        };
                        match route_res {
                            Ok(tx) => {
                                if tx.try_send(BundleDelivery::Lane(acc.clone())).is_err() {
                                    let _ = fabric_loop.delete_trunk_flow(&acc.flow_id).await;
                                }
                            }
                            Err(why) => {
                                if let Some(reason) = why {
                                    tracing::warn!(
                                        flow_id = %acc.flow_id,
                                        bundle_id = %acc.bundle_id,
                                        reason = %reason,
                                        "bulk_v3_broker: rejecting accepted trunk lane with mismatched grant binding"
                                    );
                                }
                                let _ = fabric_loop.delete_trunk_flow(&acc.flow_id).await;
                            }
                        }
                    }
                    Err(FabricClientError::Timeout(_)) => {}
                    Err(FabricClientError::Api { status: 408, .. }) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(e) if e.needs_trunk_re_register(fabric_loop.business_id()) => {
                        // Expired/evicted business lease (`401 unregistered` or
                        // `404 business_not_found`) MUST trigger immediate `mh.cp.v3`
                        // service re-registration BEFORE the generic 404 arm and
                        // WITHOUT poisoning `last_hard_deny`!
                        force_reregister_service = true;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    Err(FabricClientError::Api {
                        status: 404,
                        ref code,
                        ..
                    }) => {
                        if code == "service_unavailable" || code == "service_not_found" {
                            force_reregister_service = true;
                        } else {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                    Err(e) => {
                        if let Some(code) = e.trunk_error_code()
                            && code.is_hard_deny()
                        {
                            hub.broadcast_hard_deny(
                                code,
                                format!("accept_trunk denied: {e}"),
                            );
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });
        Ok(fabric)
    }

    fn track_broker(&self, cancel: CancellationToken) {
        let mut brokers = self.active_brokers.lock().unwrap_or_else(|e| e.into_inner());
        brokers.retain(|c| !c.is_cancelled());
        brokers.push(cancel);
    }

    fn track_flow(&self, flow: &Arc<BrokerFlow>) {
        self.active_flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(flow.id.clone(), Arc::clone(flow));
    }

    fn untrack_flow(&self, flow_id: &str) -> Option<Arc<BrokerFlow>> {
        self.active_flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(flow_id)
    }

    fn cancel_all_sync(&self) {
        for c in self
            .active_brokers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            c.cancel();
        }
        for (_, b) in self
            .bundles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
        {
            b.cancel.cancel();
        }
        for (_, fc) in self
            .active_flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
        {
            fc.cancel.cancel();
        }
    }

    pub async fn revoke_all(&self, reason: &str) {
        for c in self
            .active_brokers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            c.cancel();
        }
        for (_, b) in self
            .bundles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
        {
            b.cancel.cancel();
        }
        let flows: Vec<_> = self
            .active_flows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, flow)| flow)
            .collect();
        if !flows.is_empty() {
            tracing::warn!(
                reason,
                flows = flows.len(),
                "bulk_v3_broker: revoking active destination trunk flows"
            );
            for flow in flows {
                flow.close().await;
            }
        }
    }
}

/// Live handle to a per-SSH-session destination parent broker (`ssh.rs` owns this).
/// Dropping this handle immediately cancels the broker, severs all lane bridges,
/// disarms all bundles, and deletes active flows in `fabricd`.
pub struct DestParentBrokerHandle {
    pub addr: SocketAddr,
    pub secret: String,
    pub max_lanes: u8,
    cancel: CancellationToken,
    /// Set to `true` ONLY when the parent confirms the SFTP child process has exited/reaped
    /// (or failed to spawn) so daemon file claims are NEVER released prematurely (P1-2).
    child_exited: Arc<AtomicBool>,
    handle_dropped: Arc<AtomicBool>,
    child_exit_notify: Arc<Notify>,
}

impl Drop for DestParentBrokerHandle {
    fn drop(&mut self) {
        self.handle_dropped.store(true, Ordering::Release);
        self.cancel.cancel();
        self.child_exit_notify.notify_waiters();
    }
}

impl DestParentBrokerHandle {
    /// Explicitly revoke this SSH session's Bulk V3 parent broker.
    pub fn revoke(&self) {
        self.cancel.cancel();
    }

    /// Notify the parent broker that the SFTP child process has exited & been reaped (or
    /// failed to spawn), authorizing final cleanup of any leftover daemon file claims (P1-2).
    pub fn mark_child_exited(&self) {
        self.child_exited.store(true, Ordering::Release);
        self.child_exit_notify.notify_waiters();
    }
}

/// Spawn a revocable per-session destination parent broker for an authenticated SSH
/// session whose redeemed grant explicitly authorizes `BulkProtocol::V3` (defaults to
/// loopback proxy bridge mode `same_uid_child = false`).
///
/// Returns `Ok(None)` if V3 is disabled, not authorized by grant, or local host is contained.
pub async fn spawn_dest_parent_broker(
    hub: Arc<DestTrunkAcceptorHub>,
    ssh_grant_id: String,
    grant: BulkV3Grant,
    session_cancel: CancellationToken,
    session_deadline: Option<tokio::time::Instant>,
) -> std::io::Result<Option<DestParentBrokerHandle>> {
    spawn_dest_parent_broker_with_uid_mode(
        hub,
        ssh_grant_id,
        grant,
        session_cancel,
        session_deadline,
        false,
    )
    .await
}

/// Spawn a revocable per-session destination parent broker with authoritative parent-side
/// `same_uid_child` mode (`true` ONLY when `ssh.rs` confirms the SFTP child runs under the
/// exact same Unix UID as `meshharbord`, allowing zero-copy direct `unix_attach` to
/// `fabricd`'s `trunk-data.sock` without a loopback TCP middleman).
pub(crate) async fn spawn_dest_parent_broker_with_uid_mode(
    hub: Arc<DestTrunkAcceptorHub>,
    ssh_grant_id: String,
    grant: BulkV3Grant,
    session_cancel: CancellationToken,
    session_deadline: Option<tokio::time::Instant>,
    same_uid_child: bool,
) -> std::io::Result<Option<DestParentBrokerHandle>> {
    if !bulk_v3_enabled() || is_bulk_v3_contained() || ssh_grant_id.trim().is_empty() {
        return Ok(None);
    }
    let ssh_grant_id = Arc::new(ssh_grant_id);
    let now = now_unix_secs();
    if grant.validate_bounds(now).is_err() {
        tracing::warn!("bulk_v3_broker: destination refusing out-of-bounds BulkV3Grant");
        return Ok(None);
    }

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let secret = random_hex_32();
    let secret_bytes = decode_hex_32(&secret).expect("32-byte secret");
    let broker_session_id = Arc::new(random_hex_16());
    let max_lanes = grant.max_lanes.clamp(1, BULK_V3_MAX_LANES);
    let lease_check_interval = compute_renewal_interval(grant.lease_ttl_secs);
    let initial_lease_deadline = compute_lease_deadline(grant.lease_ttl_secs);
    let live_grant: Arc<Mutex<(BulkV3Grant, Instant)>> =
        Arc::new(Mutex::new((grant.clone(), initial_lease_deadline)));

    hub.set_session_auth_ref(&broker_session_id, &grant.grant_token);

    let broker_cancel = session_cancel.child_token();
    let teardown_done = CancellationToken::new();
    hub.track_broker(broker_cancel.clone());

    let owned_flows: Arc<Mutex<BrokerFlows>> = Arc::new(Mutex::new(HashMap::new()));
    let owned_bundles: Arc<Mutex<DestBundles>> = Arc::new(Mutex::new(HashMap::new()));
    let owned_files: Arc<Mutex<HashMap<String, u64>>> = Arc::new(Mutex::new(HashMap::new()));
    let child_exited = Arc::new(AtomicBool::new(false));
    let handle_dropped = Arc::new(AtomicBool::new(false));
    let child_exit_notify = Arc::new(Notify::new());

    // Watchdog enforcing authoritative `<= 15s` active lease renewal (`<= 7s` cadence,
    // strictly bounded by remaining monotonic deadline — P0-3), live containment, session
    // deadline, and child-lifecycle-confirmed file ownership teardown (P1-2).
    {
        let wd_cancel = broker_cancel.clone();
        let wd_session_cancel = session_cancel.clone();
        let wd_teardown_done = teardown_done.clone();
        let wd_hub = Arc::clone(&hub);
        let wd_session_id = Arc::clone(&broker_session_id);
        let wd_ssh_gid = Arc::clone(&ssh_grant_id);
        let wd_grant = Arc::clone(&live_grant);
        let wd_flows = Arc::clone(&owned_flows);
        let wd_bundles = Arc::clone(&owned_bundles);
        let wd_files = Arc::clone(&owned_files);
        let wd_child_exited = Arc::clone(&child_exited);
        let wd_handle_dropped = Arc::clone(&handle_dropped);
        let wd_notify = Arc::clone(&child_exit_notify);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(lease_check_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // skip immediate tick at t=0
            loop {
                let deadline = dest_auth_deadline(wd_grant.lock().await.1, session_deadline);
                tokio::select! {
                    biased;
                    _ = wd_cancel.cancelled() => break,
                    _ = tokio::time::sleep_until(deadline) => {
                        // A concurrent resume may have renewed the lease meanwhile.
                        if tokio::time::Instant::now() >= dest_auth_deadline(wd_grant.lock().await.1, session_deadline) {
                            wd_cancel.cancel();
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let (cur_grant, lease_dl) = {
                            let g = wd_grant.lock().await;
                            (g.0.clone(), g.1)
                        };
                        let now_unix = now_unix_secs();
                        let deadline = dest_auth_deadline(lease_dl, session_deadline);
                        let cap_expired = now_unix >= cur_grant.expires_at_unix;
                        if is_bulk_v3_contained()
                            || !bulk_v3_enabled()
                            || tokio::time::Instant::now() >= deadline
                        {
                            wd_cancel.cancel();
                            break;
                        }
                        let has_active_work = !wd_flows.lock().await.is_empty()
                            || !wd_bundles.lock().await.is_empty()
                            || !wd_files.lock().await.is_empty();
                        if has_active_work {
                            // P0-3: Bound renewal RPC strictly by remaining monotonic lease
                            // deadline and reject any reply arriving at or after `lease_dl`,
                            // retrying transient control-WS blips within the existing deadline!
                            let mut dest_stopped = false;
                            let renew_res = loop {
                                if is_bulk_v3_contained()
                                    || !bulk_v3_enabled()
                                    || tokio::time::Instant::now() >= deadline
                                {
                                    break Err(());
                                }
                                let attempt = tokio::select! {
                                    biased;
                                    _ = wd_cancel.cancelled() => {
                                        dest_stopped = true;
                                        break Err(());
                                    }
                                    res = tokio::time::timeout_at(
                                        deadline,
                                        (wd_hub.revalidator)(
                                            (*wd_ssh_gid).clone(),
                                            cur_grant.clone(),
                                            false,
                                        ),
                                    ) => res.map_err(|_| ()),
                                };
                                match attempt {
                                    Ok(Err(why))
                                        if is_transient_ws_reval_error(&why)
                                            && deadline.saturating_duration_since(
                                                tokio::time::Instant::now(),
                                            ) > Duration::from_millis(200)
                                            && !is_bulk_v3_contained() =>
                                    {
                                        let rem_after = deadline.saturating_duration_since(
                                            tokio::time::Instant::now(),
                                        );
                                        tracing::debug!(
                                            reason = %why,
                                            rem_ms = rem_after.as_millis() as u64,
                                            "bulk_v3_broker: transient control-WS error on destination lease renewal — retrying within monotonic deadline"
                                        );
                                        tokio::select! {
                                            biased;
                                            _ = wd_cancel.cancelled() => {
                                                dest_stopped = true;
                                                break Err(());
                                            }
                                            _ = tokio::time::sleep(
                                                Duration::from_millis(200).min(rem_after / 2),
                                            ) => {}
                                        }
                                        continue;
                                    }
                                    other => break other,
                                }
                            };
                            if dest_stopped {
                                break;
                            }
                            match renew_res {
                                Ok(Ok(fresh_grant)) => {
                                    let mut g = wd_grant.lock().await;
                                    if wd_cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
                                        tracing::warn!("bulk_v3_broker: destination lease renewal arrived past monotonic deadline — revoking session");
                                        wd_cancel.cancel();
                                        break;
                                    }
                                    let new_dl = compute_lease_deadline(fresh_grant.lease_ttl_secs);
                                    wd_hub.set_session_auth_ref(
                                        &wd_session_id,
                                        &fresh_grant.grant_token,
                                    );
                                    g.0 = fresh_grant;
                                    g.1 = new_dl;
                                }
                                Ok(Err(why)) => {
                                    tracing::warn!(reason = %why, "bulk_v3_broker: destination authoritative lease renewal failed — revoking session");
                                    wd_cancel.cancel();
                                    break;
                                }
                                Err(_) => {
                                    tracing::warn!("bulk_v3_broker: destination lease renewal exceeded monotonic deadline — revoking session");
                                    wd_cancel.cancel();
                                    break;
                                }
                            }
                        } else if cap_expired {
                            // Idle session past opening capability expiry -> revoke cleanly.
                            wd_cancel.cancel();
                            break;
                        }
                    }
                }
            }
            // Active teardown: immediately disarm bundles + cancel bridges + DELETE flows in fabricd!
            wd_hub.remove_session_auth_ref(&wd_session_id);
            let bundles = std::mem::take(&mut *wd_bundles.lock().await);
            for (id, bundle) in bundles {
                wd_hub.disarm_bundle(&id, bundle).await;
            }
            let flows = std::mem::take(&mut *wd_flows.lock().await);
            for (id, flow) in flows {
                wd_hub.untrack_flow(&id);
                flow.close().await;
            }
            // P1-2: NEVER release daemon-level `active_file_owners` before child drainage is
            // confirmed! Wait until EITHER the child explicitly releases every owned file via
            // `ReleaseFileOwner` OR the parent confirms the SFTP child process has exited &
            // been reaped via `mark_child_exited()`!
            loop {
                let notified = wd_notify.notified();
                if wd_files.lock().await.is_empty() || wd_child_exited.load(Ordering::Acquire) {
                    break;
                }
                notified.await;
            }
            let leftover_claims: Vec<(String, u64)> = wd_files.lock().await.drain().collect();
            for (fk, fgen) in leftover_claims {
                wd_hub.release_file_owner(&fk, fgen);
            }
            // Keep the IPC listener alive strictly for `IsFileWriteOwned` queries (all V3
            // auth/arm/accept/acquire commands are already rejected by `broker_cancel`!)
            // until the SFTP child exits, the SSH session closes, or the handle is dropped (P0-2).
            loop {
                let notified = wd_notify.notified();
                if wd_child_exited.load(Ordering::Acquire)
                    || wd_handle_dropped.load(Ordering::Acquire)
                    || wd_session_cancel.is_cancelled()
                {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = wd_session_cancel.cancelled() => break,
                    _ = notified => {}
                }
            }
            wd_teardown_done.cancel();
        });
    }

    // Per-session parent broker IPC listener: stays open strictly for `ReleaseFileOwner` /
    // `IsFileWriteOwned` after `broker_cancel` until `teardown_done` fires (P1-2), while
    // immediately denying all auth/arm/accept/acquire requests once `broker_cancel` is set!
    {
        let srv_cancel = broker_cancel.clone();
        let srv_teardown_done = teardown_done.clone();
        let srv_hub = Arc::clone(&hub);
        let srv_session_id = Arc::clone(&broker_session_id);
        let srv_ssh_gid = Arc::clone(&ssh_grant_id);
        let srv_grant = Arc::clone(&live_grant);
        let srv_flows = Arc::clone(&owned_flows);
        let srv_bundles = Arc::clone(&owned_bundles);
        let srv_files = Arc::clone(&owned_files);
        let srv_notify = Arc::clone(&child_exit_notify);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = srv_teardown_done.cancelled() => break,
                    res = listener.accept() => match res {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    }
                };
                let conn_cancel = srv_cancel.clone();
                let conn_teardown = srv_teardown_done.clone();
                let conn_hub = Arc::clone(&srv_hub);
                let conn_session_id = Arc::clone(&srv_session_id);
                let conn_ssh_gid = Arc::clone(&srv_ssh_gid);
                let conn_grant = Arc::clone(&srv_grant);
                let conn_flows = Arc::clone(&srv_flows);
                let conn_bundles = Arc::clone(&srv_bundles);
                let conn_files = Arc::clone(&srv_files);
                let conn_notify = Arc::clone(&srv_notify);
                tokio::spawn(async move {
                    serve_dest_broker_conn(
                        accepted,
                        secret_bytes,
                        conn_hub,
                        conn_session_id,
                        conn_ssh_gid,
                        conn_grant,
                        max_lanes,
                        session_deadline,
                        same_uid_child,
                        conn_cancel,
                        conn_teardown,
                        conn_flows,
                        conn_bundles,
                        conn_files,
                        conn_notify,
                    )
                    .await;
                });
            }
        });
    }

    Ok(Some(DestParentBrokerHandle {
        addr,
        secret,
        max_lanes,
        cancel: broker_cancel,
        child_exited,
        handle_dropped,
        child_exit_notify,
    }))
}

/// Spawn a minimal read-only parent file-guard broker for non-V3 (or contained) built-in
/// SFTP sessions (`max_lanes = 0`). It NEVER advertises or authorizes `BulkProtocol::V3`
/// and NEVER contacts `fabricd`, while allowing ordinary SFTP sessions to query daemon-wide
/// `DestBrokerCmd::IsFileWriteOwned` so Session B cannot mutate a staging inode actively
/// owned by a V3 transfer in Session A (P0-2).
pub async fn spawn_dest_file_guard_broker(
    hub: Arc<DestTrunkAcceptorHub>,
    session_cancel: CancellationToken,
) -> std::io::Result<DestParentBrokerHandle> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
    let addr = listener.local_addr()?;
    let secret = random_hex_32();
    let secret_bytes = decode_hex_32(&secret).expect("32-byte secret");
    let guard_cancel = session_cancel.child_token();
    let child_exited = Arc::new(AtomicBool::new(false));
    let handle_dropped = Arc::new(AtomicBool::new(false));
    let child_exit_notify = Arc::new(Notify::new());

    {
        let srv_cancel = guard_cancel.clone();
        let srv_hub = Arc::clone(&hub);
        let srv_exited = Arc::clone(&child_exited);
        let srv_dropped = Arc::clone(&handle_dropped);
        let srv_notify = Arc::clone(&child_exit_notify);
        tokio::spawn(async move {
            loop {
                if srv_exited.load(Ordering::Acquire) || srv_dropped.load(Ordering::Acquire) {
                    break;
                }
                let notified = srv_notify.notified();
                let accepted = tokio::select! {
                    biased;
                    _ = srv_cancel.cancelled() => break,
                    _ = notified => continue,
                    res = listener.accept() => match res {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    }
                };
                let conn_cancel = srv_cancel.clone();
                let conn_hub = Arc::clone(&srv_hub);
                tokio::spawn(async move {
                    let _ = accepted.set_nodelay(true);
                    let (rd, mut wr) = accepted.into_split();
                    let mut reader = BufReader::new(rd);
                    let mut line = String::new();
                    loop {
                        line.clear();
                        let n = tokio::select! {
                            biased;
                            _ = conn_cancel.cancelled() => break,
                            res = reader.read_line(&mut line) => match res {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            }
                        };
                        if n == 0 || line.len() > 64 * 1024 {
                            break;
                        }
                        let resp = match serde_json::from_str::<DestBrokerRequest>(line.trim()) {
                            Ok(req) => {
                                let ok_sec = decode_hex_32(&req.secret)
                                    .is_some_and(|b| ct_eq_32(&b, &secret_bytes));
                                if !ok_sec {
                                    DestBrokerResponse::Error {
                                        code: "authorization_revoked".into(),
                                        hard_deny: true,
                                        message: "invalid broker secret".into(),
                                    }
                                } else {
                                    match req.cmd {
                                        DestBrokerCmd::IsFileWriteOwned { file_key } => {
                                            DestBrokerResponse::FileWriteOwned {
                                                owned: conn_hub.is_file_write_owned(&file_key),
                                            }
                                        }
                                        DestBrokerCmd::CheckAuth
                                        | DestBrokerCmd::RevalidateAuth { .. } => {
                                            DestBrokerResponse::Auth {
                                                authorized: false,
                                                max_lanes: 0,
                                                service_tag: String::new(),
                                                remaining_lease_ms: 0,
                                                code: Some("unsupported_capability".into()),
                                                reason: Some(
                                                    "Bulk V3 not authorized for this session"
                                                        .into(),
                                                ),
                                            }
                                        }
                                        _ => DestBrokerResponse::Error {
                                            code: "unsupported_capability".into(),
                                            hard_deny: false,
                                            message: "Bulk V3 not authorized for this session"
                                                .into(),
                                        },
                                    }
                                }
                            }
                            Err(_) => DestBrokerResponse::Error {
                                code: "protocol_error".into(),
                                hard_deny: false,
                                message: "malformed broker request".into(),
                            },
                        };
                        if let Ok(mut out) = serde_json::to_vec(&resp) {
                            out.push(b'\n');
                            if wr.write_all(&out).await.is_err() || wr.flush().await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
    }

    Ok(DestParentBrokerHandle {
        addr,
        secret,
        max_lanes: 0,
        cancel: guard_cancel,
        child_exited,
        handle_dropped,
        child_exit_notify,
    })
}

#[allow(clippy::too_many_arguments)]
async fn serve_dest_broker_conn(
    stream: TcpStream,
    expected_secret: [u8; 32],
    hub: Arc<DestTrunkAcceptorHub>,
    broker_session_id: Arc<String>,
    ssh_grant_id: Arc<String>,
    live_grant: Arc<Mutex<(BulkV3Grant, Instant)>>,
    max_lanes: u8,
    session_deadline: Option<tokio::time::Instant>,
    same_uid_child: bool,
    broker_cancel: CancellationToken,
    teardown_done: CancellationToken,
    owned_flows: Arc<Mutex<BrokerFlows>>,
    owned_bundles: Arc<Mutex<DestBundles>>,
    owned_files: Arc<Mutex<HashMap<String, u64>>>,
    child_exit_notify: Arc<Notify>,
) {
    let _ = stream.set_nodelay(true);
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();
    loop {
        line.clear();
        let n = tokio::select! {
            biased;
            _ = teardown_done.cancelled() => break,
            res = reader.read_line(&mut line) => match res {
                Ok(n) => n,
                Err(_) => break,
            }
        };
        if n == 0 || n > 16 * 1024 {
            break;
        }
        let resp = match serde_json::from_str::<DestBrokerRequest>(line.trim()) {
            Err(e) => DestBrokerResponse::Error {
                code: "protocol_error".into(),
                hard_deny: false,
                message: format!("invalid broker request: {e}"),
            },
            Ok(req) => {
                let auth_ok = decode_hex_32(&req.secret)
                    .is_some_and(|got| ct_eq_32(&got, &expected_secret));
                if !auth_ok {
                    DestBrokerResponse::Error {
                        code: TrunkErrorCode::AuthorizationRevoked.as_str().into(),
                        hard_deny: true,
                        message: "invalid broker secret".into(),
                    }
                } else {
                    handle_dest_broker_cmd(
                        req.cmd,
                        &hub,
                        &broker_session_id,
                        &ssh_grant_id,
                        &live_grant,
                        max_lanes,
                        session_deadline,
                        same_uid_child,
                        &broker_cancel,
                        &owned_flows,
                        &owned_bundles,
                        &owned_files,
                        &child_exit_notify,
                    )
                    .await
                }
            }
        };
        let Ok(mut payload) = serde_json::to_vec(&resp) else {
            break;
        };
        payload.push(b'\n');
        if wr.write_all(&payload).await.is_err() || wr.flush().await.is_err() {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_dest_broker_cmd(
    cmd: DestBrokerCmd,
    hub: &Arc<DestTrunkAcceptorHub>,
    broker_session_id: &str,
    ssh_grant_id: &str,
    live_grant: &Arc<Mutex<(BulkV3Grant, Instant)>>,
    max_lanes: u8,
    session_deadline: Option<tokio::time::Instant>,
    same_uid_child: bool,
    broker_cancel: &CancellationToken,
    owned_flows: &Arc<Mutex<BrokerFlows>>,
    owned_bundles: &Arc<Mutex<DestBundles>>,
    owned_files: &Arc<Mutex<HashMap<String, u64>>>,
    child_exit_notify: &Arc<Notify>,
) -> DestBrokerResponse {
    let (cur_grant, lease_deadline) = {
        let g = live_grant.lock().await;
        (g.0.clone(), g.1)
    };
    let deadline = dest_auth_deadline(lease_deadline, session_deadline);
    let check_grant =
        |grant: &BulkV3Grant, valid_until: Instant| -> Result<u64, (&'static str, String)> {
            if broker_cancel.is_cancelled() {
                return Err((
                    "authorization_revoked",
                    "SSH session cancelled or revoked".into(),
                ));
            }
            if is_bulk_v3_contained() {
                return Err((
                    "authorization_revoked",
                    "destination device is in receive-only containment".into(),
                ));
            }
            if !bulk_v3_enabled() {
                return Err(("trunk_unavailable", "bulk v3 disabled".into()));
            }
            if session_deadline.is_some_and(|dl| tokio::time::Instant::now() >= dl) {
                return Err((
                    "authorization_revoked",
                    "SSH session deadline reached".into(),
                ));
            }
            if now_unix_secs() >= grant.expires_at_unix {
                return Err((
                    "authorization_revoked",
                    "bulk v3 capability grant expired (<= 30s)".into(),
                ));
            }
            let rem_ms = dest_auth_deadline(valid_until, session_deadline)
                .saturating_duration_since(tokio::time::Instant::now())
                .as_millis()
                .min(15_000) as u64;
            if rem_ms == 0 {
                return Err((
                    "authorization_revoked",
                    "bulk v3 active lease expired (<= 15s monotonic deadline)".into(),
                ));
            }
            Ok(rem_ms)
        };

    let check_live_auth = || check_grant(&cur_grant, lease_deadline);

    match cmd {
        DestBrokerCmd::CheckAuth => {
            let auth = async {
                check_live_auth()?;
                let capable = tokio::select! {
                    biased;
                    _ = broker_cancel.cancelled() => return Err(("authorization_revoked", "SSH session revoked".into())),
                    res = tokio::time::timeout_at(deadline, hub.is_trunk_capable()) =>
                        res.map_err(|_| ("authorization_revoked", "authorization expired during capability check".into()))?,
                };
                let remaining = check_live_auth()?;
                if !capable {
                    return Err(("trunk_unavailable", "local HarborFabric daemon is unavailable or trunk is disabled".into()));
                }
                Ok(remaining)
            }.await;
            match auth {
                Ok(remaining_lease_ms) => DestBrokerResponse::Auth {
                    authorized: true,
                    max_lanes,
                    service_tag: cur_grant.service_tag.clone(),
                    remaining_lease_ms,
                    code: None,
                    reason: None,
                },
                Err((code, reason)) => DestBrokerResponse::Auth {
                    authorized: false,
                    max_lanes: 0,
                    service_tag: cur_grant.service_tag.clone(),
                    remaining_lease_ms: 0,
                    code: Some(code.into()),
                    reason: Some(reason),
                },
            }
        }
        DestBrokerCmd::RevalidateAuth { is_resume } => {
            if let Err((code, reason)) = check_live_auth() {
                return DestBrokerResponse::Auth {
                    authorized: false,
                    max_lanes: 0,
                    service_tag: cur_grant.service_tag.clone(),
                    remaining_lease_ms: 0,
                    code: Some(code.into()),
                    reason: Some(reason),
                };
            }
            let reval_res = tokio::time::timeout_at(
                deadline,
                (hub.revalidator)(ssh_grant_id.to_owned(), cur_grant.clone(), is_resume),
            )
            .await;
            match reval_res {
                Ok(Ok(fresh_grant)) => {
                    let mut g = live_grant.lock().await;
                    if broker_cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
                        broker_cancel.cancel();
                        return DestBrokerResponse::Auth {
                            authorized: false,
                            max_lanes: 0,
                            service_tag: cur_grant.service_tag.clone(),
                            remaining_lease_ms: 0,
                            code: Some("authorization_revoked".into()),
                            reason: Some(
                                "revalidation reply arrived past monotonic lease deadline".into(),
                            ),
                        };
                    }
                    let new_dl = compute_lease_deadline(fresh_grant.lease_ttl_secs);
                    let remaining_lease_ms = dest_auth_deadline(new_dl, session_deadline)
                        .saturating_duration_since(tokio::time::Instant::now())
                        .as_millis()
                        .min(15_000) as u64;
                    let new_max = fresh_grant.max_lanes.clamp(1, max_lanes);
                    let svc_tag = fresh_grant.service_tag.clone();
                    hub.set_session_auth_ref(broker_session_id, &fresh_grant.grant_token);
                    g.0 = fresh_grant;
                    g.1 = new_dl;
                    DestBrokerResponse::Auth {
                        authorized: true,
                        max_lanes: new_max,
                        service_tag: svc_tag,
                        remaining_lease_ms,
                        code: None,
                        reason: None,
                    }
                }
                Ok(Err(why)) => {
                    broker_cancel.cancel();
                    DestBrokerResponse::Auth {
                        authorized: false,
                        max_lanes: 0,
                        service_tag: cur_grant.service_tag.clone(),
                        remaining_lease_ms: 0,
                        code: Some("authorization_revoked".into()),
                        reason: Some(why),
                    }
                }
                Err(_) => {
                    broker_cancel.cancel();
                    DestBrokerResponse::Auth {
                        authorized: false,
                        max_lanes: 0,
                        service_tag: cur_grant.service_tag.clone(),
                        remaining_lease_ms: 0,
                        code: Some("authorization_revoked".into()),
                        reason: Some("revalidation timed out at monotonic lease deadline".into()),
                    }
                }
            }
        }
        DestBrokerCmd::ArmBundle {
            bundle_id,
            expected_lanes,
            transfer_generation,
        } => {
            if let Err((code, reason)) = check_live_auth() {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some(code.into()),
                    reason: Some(reason),
                };
            }
            if expected_lanes == 0 || expected_lanes > max_lanes {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some("authorization_revoked".into()),
                    reason: Some(format!(
                        "requested lanes {expected_lanes} exceeds authorized {max_lanes}"
                    )),
                };
            }
            // P1-4: Require explicit non-empty `source_node_id` binding on every armed bundle!
            let Some(expected_source_node_id) = cur_grant
                .source_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            else {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some("authorization_revoked".into()),
                    reason: Some(
                        "BulkV3Grant missing mandatory source_node_id binding for origin admission"
                            .into(),
                    ),
                };
            };
            // P1-3 + P1-4: Pass per-session `authorization_ref` AND preserve typed `TrunkErrorCode` denials!
            if let Err((code, err)) = hub
                .ensure_service_and_loop(
                    broker_session_id,
                    &cur_grant.tenant_id,
                    &cur_grant.grant_token,
                )
                .await
            {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some(code.as_str().to_owned()),
                    reason: Some(err),
                };
            }
            let (tx, rx) = mpsc::channel(usize::from(max_lanes).saturating_mul(2).max(8));
            let mut owned = owned_bundles.lock().await;
            if let Err((code, reason)) = check_live_auth() {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some(code.into()),
                    reason: Some(reason),
                };
            }
            let mut reg = hub.bundles.lock().unwrap_or_else(|e| e.into_inner());
            if reg.contains_key(&bundle_id) {
                return DestBrokerResponse::Armed {
                    ok: false,
                    service_tag: cur_grant.service_tag.clone(),
                    code: Some("replay_rejected".into()),
                    reason: Some("duplicate active bundle_id".into()),
                };
            }
            let bundle = Arc::new(RegisteredDestBundle {
                tx,
                rx: Mutex::new(rx),
                cancel: broker_cancel.child_token(),
                service_tag: cur_grant.service_tag.clone(),
                expected_source_node_id,
                expected_lanes,
                max_lanes,
                authorization_ref: cur_grant.grant_token.clone(),
                tenant_id: cur_grant.tenant_id.clone(),
                policy_epoch: cur_grant.policy_epoch,
                transfer_generation,
            });
            reg.insert(bundle_id.clone(), Arc::clone(&bundle));
            owned.insert(bundle_id, bundle);
            DestBrokerResponse::Armed {
                ok: true,
                service_tag: cur_grant.service_tag.clone(),
                code: None,
                reason: None,
            }
        }
        DestBrokerCmd::AcceptLane {
            bundle_id,
            wait_timeout_ms,
        } => {
            if let Err((code, reason)) = check_live_auth() {
                return DestBrokerResponse::Error {
                    code: code.into(),
                    hard_deny: code == "authorization_revoked",
                    message: reason,
                };
            }
            let wait = Duration::from_millis(wait_timeout_ms.clamp(250, 30_000));
            let Some(bundle) = owned_bundles.lock().await.get(&bundle_id).cloned() else {
                return DestBrokerResponse::Error {
                    code: "stale_generation".into(),
                    hard_deny: false,
                    message: "bundle_id is not armed on this broker".into(),
                };
            };
            // Authorization can renew while this command is parked. Validate
            // the latest grant against the original bundle before transferring
            // ownership of any accepted flow to the child.
            let check_bundle_auth = async || {
                let live = live_grant.lock().await;
                let grant = &live.0;
                check_grant(grant, live.1)?;
                if bundle.cancel.is_cancelled() {
                    return Err((
                        "stale_generation",
                        "bundle was disarmed during accept".into(),
                    ));
                }
                if grant.tenant_id != bundle.tenant_id
                    || grant.policy_epoch != bundle.policy_epoch
                    || grant.service_tag != bundle.service_tag
                    || grant.max_lanes < bundle.expected_lanes
                    || !grant.source_node_id.as_deref().is_some_and(|id| {
                        id.trim()
                            .eq_ignore_ascii_case(&bundle.expected_source_node_id)
                    })
                {
                    return Err((
                        "authorization_revoked",
                        "renewed grant no longer permits this bundle".into(),
                    ));
                }
                Ok(())
            };
            // Serialize receives only within this bundle. A long accept must not
            // delay renewal, disarming, or other transfers on the same session.
            let received = tokio::select! {
                biased;
                _ = bundle.cancel.cancelled() => None,
                res = tokio::time::timeout(wait, async { bundle.rx.lock().await.recv().await }) => res.ok().flatten(),
            };
            let acc = match received {
                Some(BundleDelivery::Lane(acc)) => acc,
                Some(BundleDelivery::HardDeny { code, message }) => {
                    return DestBrokerResponse::Error {
                        code: code.as_str().to_owned(),
                        hard_deny: true,
                        message,
                    };
                }
                None => {
                    if let Err((code, reason)) = check_bundle_auth().await {
                        return DestBrokerResponse::Error {
                            code: code.into(),
                            hard_deny: code == "authorization_revoked",
                            message: reason,
                        };
                    }
                    // P1-3: Surface any typed hard denial recorded by background
                    // re-registration / `accept_trunk` instead of flattening to `trunk_unavailable`!
                    if let Some((code, msg)) = hub.current_hard_deny() {
                        return DestBrokerResponse::Error {
                            code: code.as_str().to_owned(),
                            hard_deny: true,
                            message: msg,
                        };
                    }
                    return DestBrokerResponse::Error {
                        code: "trunk_unavailable".into(),
                        hard_deny: false,
                        message: "timed out waiting for incoming trunk lane".into(),
                    };
                }
            };

            let Some(fabric) = hub.connect_fabric().await else {
                return DestBrokerResponse::Error {
                    code: "trunk_unavailable".into(),
                    hard_deny: false,
                    message: "fabricd disconnected".into(),
                };
            };
            if let Err((code, reason)) = check_bundle_auth().await {
                let _ = fabric.delete_trunk_flow(&acc.flow_id).await;
                return DestBrokerResponse::Error {
                    code: code.into(),
                    hard_deny: code == "authorization_revoked",
                    message: reason,
                };
            }
            let validated_sock = match fabric.validate_trunk_attach_endpoint(&acc.attach_endpoint) {
                Ok(p) => p,
                Err(e) => {
                    let _ = fabric.delete_trunk_flow(&acc.flow_id).await;
                    return DestBrokerResponse::Error {
                        code: "trunk_unavailable".into(),
                        hard_deny: false,
                        message: format!("invalid attach_endpoint: {e}"),
                    };
                }
            };
            let attach_timeout = Duration::from_millis(acc.attach_timeout_ms.clamp(500, 15_000));
            #[cfg(unix)]
            {
                let flow = BrokerFlow::new(&acc.flow_id, &fabric, broker_cancel);
                {
                    let mut owned = owned_flows.lock().await;
                    if let Err((code, reason)) = check_bundle_auth().await {
                        drop(owned);
                        flow.close().await;
                        return DestBrokerResponse::Error {
                            code: code.into(),
                            hard_deny: code == "authorization_revoked",
                            message: reason,
                        };
                    }
                    owned.insert(acc.flow_id.clone(), Arc::clone(&flow));
                    hub.track_flow(&flow);
                }
                if same_uid_child {
                    flow.watch_direct_attach();
                    return DestBrokerResponse::Lane {
                        flow_id: acc.flow_id,
                        lane_index: acc.lane_index,
                        lane_count: acc.lane_count,
                        channel_binding_hex: acc.channel_binding_hex,
                        bridge_kind: "unix_attach".to_owned(),
                        bridge_addr: validated_sock.to_string_lossy().into_owned(),
                        bridge_ticket: acc.attach_ticket,
                        attach_timeout_ms: acc.attach_timeout_ms,
                    };
                }

                let uds = match FabricClientHandle::attach_uds_trunk_stream(
                    &validated_sock,
                    &acc.attach_ticket,
                    attach_timeout,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        owned_flows.lock().await.remove(&acc.flow_id);
                        hub.untrack_flow(&acc.flow_id);
                        flow.close().await;
                        return DestBrokerResponse::Error {
                            code: "trunk_unavailable".into(),
                            hard_deny: false,
                            message: format!("failed to attach terminal trunk UDS stream: {e}"),
                        };
                    }
                };
                match spawn_uds_loopback_proxy(
                    uds,
                    attach_timeout.max(Duration::from_millis(BRIDGE_ACCEPT_FALLBACK_MS)),
                    Arc::clone(&flow),
                )
                .await
                {
                    Ok((bridge_addr, bridge_ticket)) => {
                        if let Err((code, message)) = check_bundle_auth().await {
                            owned_flows.lock().await.remove(&acc.flow_id);
                            hub.untrack_flow(&acc.flow_id);
                            flow.close().await;
                            return DestBrokerResponse::Error {
                                code: code.into(),
                                hard_deny: code == "authorization_revoked",
                                message,
                            };
                        }
                        DestBrokerResponse::Lane {
                            flow_id: acc.flow_id,
                            lane_index: acc.lane_index,
                            lane_count: acc.lane_count,
                            channel_binding_hex: acc.channel_binding_hex,
                            bridge_kind: "loopback_proxy".to_owned(),
                            bridge_addr: bridge_addr.to_string(),
                            bridge_ticket,
                            attach_timeout_ms: acc.attach_timeout_ms,
                        }
                    }
                    Err(e) => {
                        owned_flows.lock().await.remove(&acc.flow_id);
                        hub.untrack_flow(&acc.flow_id);
                        flow.close().await;
                        DestBrokerResponse::Error {
                            code: "trunk_unavailable".into(),
                            hard_deny: false,
                            message: format!("failed to bind destination bridge: {e}"),
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (validated_sock, attach_timeout, same_uid_child);
                DestBrokerResponse::Error {
                    code: "trunk_unavailable".into(),
                    hard_deny: false,
                    message: "Unix trunk attachment unsupported on this platform".into(),
                }
            }
        }
        DestBrokerCmd::CloseFlow { flow_id } => {
            let owned = owned_flows.lock().await.remove(&flow_id);
            if let Some(flow) = owned {
                hub.untrack_flow(&flow_id);
                flow.close().await;
            }
            DestBrokerResponse::Ok { ok: true }
        }
        DestBrokerCmd::AcquireFileOwner { file_key, write } => {
            if let Err((code, reason)) = check_live_auth() {
                return DestBrokerResponse::FileOwnerAcquired {
                    ok: false,
                    generation: 0,
                    code: Some(code.into()),
                    reason: Some(reason),
                };
            }
            match hub.acquire_file_owner(&file_key, write) {
                Ok(generation) => {
                    if write {
                        owned_files.lock().await.insert(file_key, generation);
                    }
                    DestBrokerResponse::FileOwnerAcquired {
                        ok: true,
                        generation,
                        code: None,
                        reason: None,
                    }
                }
                Err(reason) => DestBrokerResponse::FileOwnerAcquired {
                    ok: false,
                    generation: 0,
                    code: Some("file_owner_conflict".into()),
                    reason: Some(reason),
                },
            }
        }
        DestBrokerCmd::ReleaseFileOwner {
            file_key,
            generation,
        } => {
            {
                let mut f = owned_files.lock().await;
                if f.get(&file_key) == Some(&generation) {
                    f.remove(&file_key);
                }
            }
            hub.release_file_owner(&file_key, generation);
            child_exit_notify.notify_waiters();
            DestBrokerResponse::Ok { ok: true }
        }
        DestBrokerCmd::IsFileWriteOwned { file_key } => DestBrokerResponse::FileWriteOwned {
            owned: hub.is_file_write_owned(&file_key),
        },
        DestBrokerCmd::DisarmBundle { bundle_id } => {
            let bundle = owned_bundles.lock().await.remove(&bundle_id);
            if let Some(bundle) = bundle {
                hub.disarm_bundle(&bundle_id, bundle).await;
            }
            DestBrokerResponse::Ok { ok: true }
        }
    }
}

/// Lightweight client used inside `sftp_builtin` (unprivileged child) to talk ONLY
/// to its own revocable SSH parent broker over `127.0.0.1:<port>` using the ephemeral
/// per-session `broker_secret`. NEVER touches `fabricd` directly!
#[derive(Clone)]
pub struct DestBrokerClient {
    addr: SocketAddr,
    secret: String,
    pub max_lanes: u8,
}

impl DestBrokerClient {
    /// Construct from sanitized `MESHHARBOR_SFTP_V3_BROKER_*` env vars (if present & valid).
    pub fn from_env() -> Option<Self> {
        let addr: SocketAddr = std::env::var(ENV_BULK_V3_BROKER_ADDR)
            .ok()?
            .trim()
            .parse()
            .ok()?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return None;
        }
        let secret = std::env::var(ENV_BULK_V3_BROKER_SECRET).ok()?;
        decode_hex_32(secret.trim())?;
        let max_lanes = std::env::var(ENV_BULK_V3_MAX_LANES)
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(0)
            .min(BULK_V3_MAX_LANES);
        Some(Self {
            addr,
            secret: secret.trim().to_owned(),
            max_lanes,
        })
    }

    /// Direct constructor for in-process `#[cfg(test)]` sessions.
    pub fn new(addr: SocketAddr, secret: String, max_lanes: u8) -> Self {
        Self {
            addr,
            secret,
            max_lanes: max_lanes.min(BULK_V3_MAX_LANES),
        }
    }

    /// Extract `(addr, secret, max_lanes)` tuple for `ServeOptions`.
    pub fn into_tuple(self) -> (SocketAddr, String, u8) {
        (self.addr, self.secret, self.max_lanes)
    }

    pub async fn call(&self, cmd: DestBrokerCmd) -> std::io::Result<DestBrokerResponse> {
        let mut stream =
            tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(self.addr))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "broker connect timeout"))??;
        let _ = stream.set_nodelay(true);
        let req = DestBrokerRequest {
            secret: self.secret.clone(),
            cmd,
        };
        let mut bytes = serde_json::to_vec(&req)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        bytes.push(b'\n');
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(35), reader.read_line(&mut line))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "broker reply timeout"))??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "parent broker closed connection",
            ));
        }
        serde_json::from_str::<DestBrokerResponse>(line.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    /// Connect to a one-shot parent-brokered trunk lane (`"unix_attach"` for same-UID direct
    /// UDS attachment to `fabricd`, or `"loopback_proxy"` for authenticated loopback TCP).
    pub async fn connect_bridge_lane(
        bridge_kind: &str,
        bridge_addr: &str,
        bridge_ticket: &str,
        timeout: Duration,
    ) -> std::io::Result<meshharbor_cli::cpcmd::cp::bulk_v3_client::BulkV3LaneStream> {
        use meshharbor_cli::cpcmd::cp::bulk_v3_client::BulkV3LaneStream;
        if bridge_ticket.is_empty()
            || bridge_ticket.len() > 128
            || !bridge_ticket
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid HFT1-ATTACH bridge ticket",
            ));
        }
        let line = format!("HFT1-ATTACH {bridge_ticket}\n");
        match bridge_kind {
            #[cfg(unix)]
            "unix_attach" => {
                if bridge_addr.is_empty()
                    || bridge_addr
                        .bytes()
                        .any(|b| b == 0 || b == b'\r' || b == b'\n')
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing malformed unix_attach socket path",
                    ));
                }
                let path = std::path::PathBuf::from(bridge_addr);
                if bridge_addr
                    .split('/')
                    .skip(1)
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing non-canonical unix_attach path",
                    ));
                }
                let mut normal_count = 0usize;
                let mut saw_root = false;
                for comp in path.components() {
                    match comp {
                        std::path::Component::RootDir => saw_root = true,
                        std::path::Component::Normal(_) => normal_count += 1,
                        _ => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "refusing non-canonical unix_attach path",
                            ));
                        }
                    }
                }
                if !saw_root || normal_count < 2 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing non-canonical unix_attach path",
                    ));
                }
                let mut uds = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&path))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "unix_attach connect timeout",
                        )
                    })??;
                tokio::time::timeout(timeout, async {
                    uds.write_all(line.as_bytes()).await?;
                    uds.flush().await?;
                    let mut ack = [0u8; 3];
                    tokio::io::AsyncReadExt::read_exact(&mut uds, &mut ack).await?;
                    if &ack != b"OK\n" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "fabricd rejected unix_attach ticket",
                        ));
                    }
                    Ok(())
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "unix_attach ack timeout")
                })??;
                Ok(BulkV3LaneStream::Unix(uds))
            }
            "loopback_proxy" => {
                let addr: SocketAddr = bridge_addr
                    .parse()
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                if !addr.ip().is_loopback() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing non-loopback bulk v3 bridge address",
                    ));
                }
                let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "bridge connect timeout")
                    })??;
                let _ = stream.set_nodelay(true);
                tokio::time::timeout(timeout, async {
                    stream.write_all(line.as_bytes()).await?;
                    stream.flush().await?;
                    let mut ack = [0u8; 3];
                    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut ack).await?;
                    if &ack != b"OK\n" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "parent broker rejected bridge attach ticket",
                        ));
                    }
                    Ok(())
                })
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "bridge ack timeout")
                })??;
                Ok(BulkV3LaneStream::Tcp(stream))
            }
            other => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("unsupported bulk v3 bridge_kind: {other:?}"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::signaling::BULK_V3_MAX_LEASE_TTL_SECS;

    fn sample_grant() -> BulkV3Grant {
        let now = now_unix_secs();
        BulkV3Grant {
            tenant_id: "org-test".into(),
            source_device_id: "dev-src".into(),
            destination_device_id: "dev-dst".into(),
            source_node_id: Some("hyonix-hk".into()),
            destination_node_id: Some("hyonix-la".into()),
            service_tag: BULK_V3_SERVICE_TAG.into(),
            max_lanes: 4,
            policy_epoch: 7,
            issued_at_unix: now - 1,
            expires_at_unix: now + 25,
            lease_ttl_secs: BULK_V3_MAX_LEASE_TTL_SECS,
            grant_token: "secret-grant-token-should-never-leak".into(),
        }
    }

    #[tokio::test]
    async fn origin_broker_enforces_receive_only_containment_and_never_leaks_grant_token() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let broker = Arc::new(BulkV3OriginBroker::new_default());

        // Contained origin strictly refuses session registration!
        assert!(
            broker
                .register_session("ssh-grant-1".into(), sample_grant(), "hyonix-la", true, 1)
                .is_none()
        );

        // Normal origin registers opaque session_ref (never grant_token!)
        let (sess_ref, max_lanes) = broker
            .register_session("ssh-grant-1".into(), sample_grant(), "hyonix-la", false, 1)
            .expect("valid grant registered");
        assert_eq!(max_lanes, 4);
        assert_ne!(sess_ref, "secret-grant-token-should-never-leak");

        // Transitioning into ReceiveOnly containment immediately returns hard-deny
        // (allows_fallback == false!) on plan AND open_lane!
        let plan_resp = broker.plan(&sess_ref, 4, true, false, 1).await;
        match plan_resp {
            tunnel_core::localapi::Response::BulkV3Error {
                code,
                hard_deny,
                allows_fallback,
                ..
            } => {
                assert_eq!(code, "authorization_revoked");
                assert!(hard_deny);
                assert!(!allows_fallback);
            }
            other => panic!("expected hard-deny BulkV3Error, got {other:?}"),
        }

        let lane_resp = broker
            .open_lane(
                None,
                &sess_ref,
                "0123456789abcdef0123456789abcdef",
                0,
                4,
                None,
                Some(1024 * 1024),
                false,
                false,
                1,
            )
            .await;
        // Session was already revoked by the containment check above!
        match lane_resp {
            tunnel_core::localapi::Response::BulkV3Error {
                code,
                hard_deny,
                allows_fallback,
                ..
            } => {
                assert_eq!(code, "authorization_revoked");
                assert!(hard_deny);
                assert!(!allows_fallback);
            }
            other => panic!("expected revoked hard-deny BulkV3Error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dest_parent_broker_enforces_secret_containment_and_immediate_revocation() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let hub = Arc::new(DestTrunkAcceptorHub::new_default().with_test_trunk_capable(true));
        let cancel = CancellationToken::new();

        // Contained destination refuses to spawn broker altogether!
        BULK_V3_CONTAINED.store(true, Ordering::Release);
        assert!(
            spawn_dest_parent_broker(
                Arc::clone(&hub),
                "ssh-grant-2".into(),
                sample_grant(),
                cancel.clone(),
                None
            )
            .await
            .unwrap()
            .is_none()
        );
        clear_receive_only_containment();

        // Authorized destination spawns parent broker
        let handle = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-grant-2".into(),
            sample_grant(),
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        assert_ne!(handle.secret, "secret-grant-token-should-never-leak");

        // Wrong secret rejected with hard deny
        let bad_client = DestBrokerClient::new(handle.addr, "0".repeat(64), handle.max_lanes);
        match bad_client.call(DestBrokerCmd::CheckAuth).await.unwrap() {
            DestBrokerResponse::Error {
                code, hard_deny, ..
            } => {
                assert_eq!(code, "authorization_revoked");
                assert!(hard_deny);
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // Valid secret succeeds while authorized
        let client = DestBrokerClient::new(handle.addr, handle.secret.clone(), handle.max_lanes);
        match client.call(DestBrokerCmd::CheckAuth).await.unwrap() {
            DestBrokerResponse::Auth {
                authorized,
                max_lanes,
                ..
            } => {
                assert!(authorized);
                assert_eq!(max_lanes, 4);
            }
            other => panic!("expected Auth ok, got {other:?}"),
        }

        // Revoking SSH session immediately severs parent broker!
        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let after_revoke = client.call(DestBrokerCmd::CheckAuth).await;
        assert!(
            after_revoke.is_err()
                || matches!(
                    after_revoke,
                    Ok(DestBrokerResponse::Auth {
                        authorized: false,
                        ..
                    })
                ),
            "broker must deny or close immediately on session cancel: {after_revoke:?}"
        );
    }

    #[tokio::test]
    async fn daemon_hub_rejects_cross_session_duplicate_staging_owner_and_allocates_monotonic_generations()
    {
        let _lock = lock_test_containment().await;
        clear_receive_only_containment();

        let hub = Arc::new(DestTrunkAcceptorHub::new_default());
        let cancel_a = CancellationToken::new();
        let cancel_b = CancellationToken::new();
        let broker_a = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-grant-a".into(),
            sample_grant(),
            cancel_a.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("broker A spawned");
        let broker_b = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-grant-b".into(),
            sample_grant(),
            cancel_b.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("broker B spawned");

        let cli_a = DestBrokerClient::new(broker_a.addr, broker_a.secret.clone(), broker_a.max_lanes);
        let cli_b = DestBrokerClient::new(broker_b.addr, broker_b.secret.clone(), broker_b.max_lanes);

        // Session A claims exclusive write ownership on staging inode key -> succeeds with gen 1.
        let gen_a = match cli_a
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "unix:42:9001".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => generation,
            other => panic!("expected Session A FileOwnerAcquired ok, got {other:?}"),
        };
        assert!(gen_a >= 1);

        // Independent Session B attempting to claim the EXACT same staging inode -> MUST be rejected!
        match cli_b
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "unix:42:9001".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: false,
                code,
                ..
            } => {
                assert_eq!(code.as_deref(), Some("file_owner_conflict"));
            }
            other => panic!("expected file_owner_conflict for Session B, got {other:?}"),
        }

        // Once Session A releases ownership, Session B acquires with strictly greater monotonic generation!
        match cli_a
            .call(DestBrokerCmd::ReleaseFileOwner {
                file_key: "unix:42:9001".into(),
                generation: gen_a,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::Ok { ok: true } => {}
            other => panic!("expected ReleaseFileOwner ok, got {other:?}"),
        }
        let gen_b = match cli_b
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "unix:42:9001".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => generation,
            other => panic!("expected Session B FileOwnerAcquired ok after release, got {other:?}"),
        };
        assert!(gen_b > gen_a, "generations must be strictly monotonic across sessions");

        // P1-2: Cancelling Session B MUST NOT release daemon-level file ownership before child
        // drainage or child process exit is confirmed!
        cancel_b.cancel();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            hub.is_file_write_owned("unix:42:9001"),
            "file ownership must stay held until child exits or explicitly calls ReleaseFileOwner"
        );
        match cli_a
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "unix:42:9001".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: false,
                code,
                ..
            } => {
                assert_eq!(code.as_deref(), Some("file_owner_conflict"));
            }
            other => panic!("expected file_owner_conflict while Session B child still alive, got {other:?}"),
        }
        // Once Session B's child is reaped (`mark_child_exited()`), daemon releases leftover claim!
        broker_b.mark_child_exited();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!hub.is_file_write_owned("unix:42:9001"));
        match cli_a
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "unix:42:9001".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => {
                assert!(generation > gen_b);
            }
            other => panic!("expected Session A to re-acquire after Session B child exit, got {other:?}"),
        }
        cancel_a.cancel();
        broker_a.mark_child_exited();
    }

    #[tokio::test]
    async fn origin_and_dest_active_lease_expires_monotonically_without_authoritative_renewal() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        // Grant with 1-second active lease (still 25s opening window!) and offline revalidator.
        let mut short_grant = sample_grant();
        short_grant.lease_ttl_secs = 1;
        let deny_reval: RevalidateFn =
            Arc::new(|_, _, _| Box::pin(async { Err("control plane offline".to_owned()) }));

        // 1. Origin broker: valid immediately, DENIED monotonically after > 1s without renewal!
        let origin = Arc::new(BulkV3OriginBroker::with_revalidator(None, Arc::clone(&deny_reval)));
        let (sess_ref, _) = origin
            .register_session("ssh-lease-1".into(), short_grant.clone(), "hyonix-la", false, 1)
            .expect("origin registered");
        // Immediately within 1s -> proceeds past lease check (only hits missing local fabricd)
        let early = origin.plan(&sess_ref, 2, false, false, 1).await;
        assert!(
            matches!(
                early,
                tunnel_core::localapi::Response::BulkV3Error {
                    allows_fallback: true,
                    ..
                }
            ),
            "before 1s lease expiry should pass auth and only see missing fabricd, got {early:?}"
        );

        // 2. Destination broker: valid immediately, DENIED monotonically after > 1s without renewal!
        let hub = Arc::new(
            DestTrunkAcceptorHub::with_revalidator(None, deny_reval)
                .with_test_trunk_capable(true),
        );
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-lease-1".into(),
            short_grant,
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);
        assert!(matches!(
            client.call(DestBrokerCmd::CheckAuth).await.unwrap(),
            DestBrokerResponse::Auth {
                authorized: true,
                ..
            }
        ));

        // Wait past the 1s monotonic lease deadline without renewal!
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let expired_origin = origin.plan(&sess_ref, 2, false, false, 1).await;
        assert!(
            matches!(
                expired_origin,
                tunnel_core::localapi::Response::BulkV3Error {
                    ref code,
                    hard_deny: true,
                    allows_fallback: false,
                    ..
                } if code == "authorization_revoked"
            ),
            "origin session MUST hard-deny once monotonic lease deadline passes, got {expired_origin:?}"
        );

        let expired_dest = client.call(DestBrokerCmd::CheckAuth).await;
        assert!(
            expired_dest.is_err()
                || matches!(
                    expired_dest,
                    Ok(DestBrokerResponse::Auth {
                        authorized: false,
                        ..
                    })
                ),
            "destination broker MUST deny/close once monotonic lease deadline passes, got {expired_dest:?}"
        );
        cancel.cancel();
    }

    #[tokio::test]
    async fn dest_broker_resume_requires_fresh_authoritative_revalidation() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let observed = Arc::new(std::sync::Mutex::new(Vec::<(String, bool)>::new()));
        let allow_flag = Arc::new(AtomicBool::new(true));
        let obs_c = Arc::clone(&observed);
        let allow_c = Arc::clone(&allow_flag);
        let reval: RevalidateFn = Arc::new(move |ssh_gid, mut grant, is_resume| {
            let obs = Arc::clone(&obs_c);
            let allow = Arc::clone(&allow_c);
            Box::pin(async move {
                obs.lock().unwrap().push((ssh_gid, is_resume));
                if !allow.load(Ordering::Acquire) {
                    return Err("server denied resume after policy change".into());
                }
                let now = now_unix_secs();
                grant.issued_at_unix = now;
                grant.expires_at_unix = now + 25;
                grant.lease_ttl_secs = 15;
                Ok(grant)
            })
        });

        let hub = Arc::new(DestTrunkAcceptorHub::with_revalidator(None, reval));
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-resume-99".into(),
            sample_grant(),
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);

        // Allowed resume revalidation forwards `is_resume = true` and `ssh_grant_id`!
        let ok_reply = client
            .call(DestBrokerCmd::RevalidateAuth { is_resume: true })
            .await
            .unwrap();
        assert!(matches!(
            ok_reply,
            DestBrokerResponse::Auth {
                authorized: true,
                ..
            }
        ));
        assert_eq!(
            observed.lock().unwrap().as_slice(),
            &[("ssh-resume-99".to_owned(), true)]
        );

        // Denied resume revalidation rejects with `authorization_revoked` AND cancels broker!
        allow_flag.store(false, Ordering::Release);
        let deny_reply = client
            .call(DestBrokerCmd::RevalidateAuth { is_resume: true })
            .await
            .unwrap();
        assert!(matches!(
            deny_reply,
            DestBrokerResponse::Auth {
                authorized: false,
                code: Some(ref c),
                ..
            } if c == "authorization_revoked"
        ));
        cancel.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dest_hub_preserves_typed_policy_denial_and_validates_accept_binding() {
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixListener;

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        // 1. Mock `fabricd` UDS returning 403 `carrier_policy_rejected` on `/v1/trunk/services/register`
        //    and asserting `authorization_ref` is supplied in the JSON request body! (P1-3 + P1-4)
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mock-fabricd.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let saw_auth_ref = Arc::new(AtomicBool::new(false));
        let saw_auth_ref_c = Arc::clone(&saw_auth_ref);
        let mock_srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok(Ok((mut stream, _))) =
                    tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
                else {
                    break;
                };
                let mut req_buf = vec![0u8; 8192];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]).to_string();
                let resp = if req_str.starts_with("GET /v1/health") {
                    let body = r#"{"status":"ok","node_id":"hyonix-la","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("POST /v1/businesses/register") {
                    let body = r#"{"lease_id":"lease-1","ttl_secs":60}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("POST /v1/trunk/services/register") {
                    if req_str.contains("secret-grant-token-should-never-leak") {
                        saw_auth_ref_c.store(true, Ordering::Release);
                    }
                    let body = r#"{"code":"carrier_policy_rejected","message":"cross-zone carrier policy denied","retryable":false,"hard_deny":true,"allows_fallback":false}"#;
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"code":"trunk_unavailable","message":"unexpected","retryable":false}"#;
                    format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        let cfg = FabricClientConfig {
            socket_path: sock_path.clone(),
            ..Default::default()
        };
        let hub = Arc::new(DestTrunkAcceptorHub::with_fabric_config(cfg));
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-policy-1".into(),
            sample_grant(),
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);

        let arm_resp = client
            .call(DestBrokerCmd::ArmBundle {
                bundle_id: "01".repeat(16),
                expected_lanes: 2,
                transfer_generation: 7,
            })
            .await
            .unwrap();
        match arm_resp {
            DestBrokerResponse::Armed {
                ok: false, code, ..
            } => {
                assert_eq!(
                    code.as_deref(),
                    Some("carrier_policy_rejected"),
                    "P1-3: typed policy denial MUST NOT be flattened to trunk_unavailable!"
                );
            }
            other => panic!("expected Armed(ok=false, carrier_policy_rejected), got {other:?}"),
        }
        assert!(
            saw_auth_ref.load(Ordering::Acquire),
            "P1-4: register_trunk_service MUST supply grant authorization_ref!"
        );
        cancel.cancel();
        mock_srv.abort();

        // 2. Validate `RegisteredDestBundle::matches_accept` strictly enforces origin_node_id,
        //    service_tag, E2eTls13 mode, and lane geometry (P1-4)!
        let (tx, rx) = mpsc::channel(4);
        let bundle = RegisteredDestBundle {
            tx,
            rx: Mutex::new(rx),
            cancel: CancellationToken::new(),
            service_tag: BULK_V3_SERVICE_TAG.into(),
            expected_source_node_id: "hyonix-hk".into(),
            expected_lanes: 4,
            max_lanes: 4,
            authorization_ref: "tok-session-1".into(),
            tenant_id: "org-test".into(),
            policy_epoch: 7,
            transfer_generation: 11,
        };
        let valid_acc = AcceptTrunkResponse {
            flow_id: "flow-1".into(),
            bundle_id: "01".repeat(16),
            lane_index: 1,
            lane_count: 4,
            origin_node_id: "hyonix-hk".into(),
            service_tag: BULK_V3_SERVICE_TAG.into(),
            mode: TrunkProtectionMode::E2eTls13,
            cipher: TrunkCipherDto::Aes128Gcm,
            route_generation: 1,
            attach_endpoint: "unix:///run/harbor-fabric/trunk-data.sock".into(),
            attach_ticket: "a".repeat(64),
            channel_binding_hex: "b".repeat(64),
            attach_timeout_ms: 5000,
        };
        assert!(bundle.matches_accept(&valid_acc).is_ok());

        let mut wrong_origin = valid_acc.clone();
        wrong_origin.origin_node_id = "evil-node".into();
        assert!(bundle.matches_accept(&wrong_origin).is_err());

        let mut wrong_service = valid_acc.clone();
        wrong_service.service_tag = "other.svc".into();
        assert!(bundle.matches_accept(&wrong_service).is_err());

        let mut wrong_mode = valid_acc.clone();
        wrong_mode.mode = TrunkProtectionMode::PassthroughSplice;
        assert!(bundle.matches_accept(&wrong_mode).is_err());

        let mut wrong_lanes = valid_acc.clone();
        wrong_lanes.lane_count = 8;
        assert!(bundle.matches_accept(&wrong_lanes).is_err());

        // P1-4: Empty `origin_node_id` MUST be rejected!
        let mut empty_origin = valid_acc;
        empty_origin.origin_node_id = String::new();
        assert!(bundle.matches_accept(&empty_origin).is_err());
    }

    #[tokio::test]
    async fn lease_renewal_rpc_bounded_by_existing_monotonic_deadline_revokes_session() {
        // P0-3: A slow renewal RPC taking 4s on a 1s monotonic lease MUST be cut off at
        // the existing monotonic 1s deadline (finishing in < 2s) and revoke the broker!
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let slow_reval: RevalidateFn = Arc::new(|_gid, g, _is_resume| {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                Ok(g)
            })
        });
        let hub = Arc::new(
            DestTrunkAcceptorHub::with_revalidator(
                Some(FabricClientConfig::default()),
                slow_reval,
            )
            .with_test_trunk_capable(true),
        );
        let mut short_grant = sample_grant();
        short_grant.lease_ttl_secs = 1; // monotonic deadline = now + 1s, renewal tick = 1s
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-p03-slow-renew".into(),
            short_grant,
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);

        // Hold an active owned file so the watchdog runs renewal instead of idle check.
        let file_key = "dev99:ino99".to_owned();
        let gen_id = match client
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: file_key.clone(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => generation,
            other => panic!("expected acquire ok, got {other:?}"),
        };

        let t0 = Instant::now();
        // Wait for monotonic 1s lease deadline cutoff — MUST revoke well before the 4s RPC finishes!
        let mut revoked = false;
        for _ in 0..35 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            if let Ok(DestBrokerResponse::Auth {
                authorized: false, ..
            }) = client.call(DestBrokerCmd::CheckAuth).await
            {
                revoked = true;
                break;
            }
        }
        let elapsed = t0.elapsed();
        assert!(
            revoked,
            "slow renewal RPC past existing monotonic 1s lease deadline MUST revoke broker!"
        );
        assert!(
            elapsed < Duration::from_millis(2200),
            "renewal RPC must be cut off at existing monotonic deadline, not after 4s (took {elapsed:?})"
        );
        let _ = client
            .call(DestBrokerCmd::ReleaseFileOwner {
                file_key,
                generation: gen_id,
            })
            .await;
        dest.mark_child_exited();
        cancel.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn accept_trunk_hard_deny_propagates_typed_error_and_requires_non_empty_origin_binding() {
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixListener;

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        // 1. P1-4: Verify `ArmBundle` rejects a grant with missing/empty `source_node_id` AND
        //    per-session `session_auth_refs` do not clobber each other!
        let hub_mem = Arc::new(DestTrunkAcceptorHub::new_default());
        hub_mem.set_session_auth_ref("sess-a", "token-a");
        hub_mem.set_session_auth_ref("sess-b", "token-b");
        hub_mem.remove_session_auth_ref("sess-b");
        assert_eq!(
            hub_mem.pick_active_auth_ref().as_deref(),
            Some("token-a"),
            "removing Session B's auth ref must preserve Session A's auth ref"
        );

        let mut no_src_grant = sample_grant();
        no_src_grant.source_node_id = None;
        let cancel_nosrc = CancellationToken::new();
        let nosrc_dest = spawn_dest_parent_broker(
            Arc::clone(&hub_mem),
            "ssh-p14-nosrc".into(),
            no_src_grant,
            cancel_nosrc.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("broker spawned");
        let nosrc_cli = DestBrokerClient::new(
            nosrc_dest.addr,
            nosrc_dest.secret.clone(),
            nosrc_dest.max_lanes,
        );
        let nosrc_arm = nosrc_cli
            .call(DestBrokerCmd::ArmBundle {
                bundle_id: "aa".repeat(16),
                expected_lanes: 1,
                transfer_generation: 1,
            })
            .await
            .unwrap();
        assert!(
            matches!(
                nosrc_arm,
                DestBrokerResponse::Armed { ok: false, ref code, .. }
                if code.as_deref() == Some("authorization_revoked")
            ),
            "grant missing source_node_id MUST be rejected on ArmBundle, got {nosrc_arm:?}"
        );
        nosrc_dest.mark_child_exited();
        cancel_nosrc.cancel();

        // 2. P1-3: Mock `fabricd` registers service cleanly, then returns 403 `quota_exhausted`
        //    on `POST /v1/trunk/accept`! Waiting `AcceptLane` MUST immediately surface typed
        //    `quota_exhausted` (`hard_deny: true`), NEVER timing out as `trunk_unavailable`!
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mock-fabric-accept-deny.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let mock_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let resp = if req_str.starts_with("GET /v1/health") {
                    let body = r#"{"status":"ok","node_id":"hyonix-la","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("POST /v1/businesses/register") {
                    let body = r#"{"lease_id":"lease-1","ttl_secs":60}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("GET /v1/trunk/capabilities") {
                    let body = r#"{"trunk_enabled":true,"allow_transit":true,"allow_passthrough":false,"enable_ktls":true,"enable_metered_ktls":true,"trunk_port":51823,"data_attach_endpoint":"unix:///run/harbor-fabric/trunk-data.sock","max_lanes":8,"max_hops":4,"snapshot_generation":1,"snapshot_complete":true,"local":{"aes":true,"vaes":false,"avx512f":false,"sha_ni":true,"tx_checksum":true,"ktls_aes_tx_rx":true,"ktls_chacha_tx_rx":false,"ktls_rekey":false,"metered_ktls_qualified":true,"capability_generation":1},"supported_modes":["e2e_tls13"],"supported_ciphers":["aes_128_gcm"]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("POST /v1/trunk/services/register") {
                    let body = r#"{"service_id":"svc-1","service_tag":"mh.cp.v3","service_mapping_generation":1,"one_shot":false,"ttl_secs":30,"expires_at_ms":4102444800000}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req_str.starts_with("POST /v1/trunk/accept") {
                    let body = r#"{"code":"quota_exhausted","message":"tenant active trunk flow quota exceeded","retryable":false,"hard_deny":true,"allows_fallback":false}"#;
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = r#"{"ok":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        let hub = Arc::new(DestTrunkAcceptorHub::with_fabric_config(FabricClientConfig {
            socket_path: sock_path,
            ..Default::default()
        }));
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-p13-accept".into(),
            sample_grant(),
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);

        let bundle_id = "bb".repeat(16);
        let armed = client
            .call(DestBrokerCmd::ArmBundle {
                bundle_id: bundle_id.clone(),
                expected_lanes: 1,
                transfer_generation: 5,
            })
            .await
            .unwrap();
        assert!(matches!(armed, DestBrokerResponse::Armed { ok: true, .. }));

        let acc_resp = client
            .call(DestBrokerCmd::AcceptLane {
                bundle_id,
                wait_timeout_ms: 4_000,
            })
            .await
            .unwrap();
        match acc_resp {
            DestBrokerResponse::Error {
                code, hard_deny, ..
            } => {
                assert_eq!(
                    code, "quota_exhausted",
                    "P1-3: accept_trunk 403 quota_exhausted MUST propagate verbatim, not trunk_unavailable!"
                );
                assert!(hard_deny, "quota_exhausted must carry hard_deny=true");
            }
            other => panic!("expected Error(quota_exhausted, hard_deny=true), got {other:?}"),
        }
        dest.mark_child_exited();
        cancel.cancel();
        mock_srv.abort();
    }

    #[test]
    fn bulk_v3_fabric_client_config_uses_isolated_business_id_and_preserves_env_token() {
        use crate::vpn::fabric_client::{
            DEFAULT_BUSINESS_ID, ENV_FABRIC_SOCKET, ENV_FABRIC_TOKEN,
        };

        let cfg = bulk_v3_fabric_client_config_with(|key| match key {
            ENV_FABRIC_TOKEN => Some("fabric-live-token-xyz".into()),
            ENV_FABRIC_SOCKET => Some("/run/harbor-fabric/custom.sock".into()),
            _ => None,
        });
        assert_eq!(cfg.business_id, BULK_V3_FABRIC_BUSINESS_ID);
        assert_eq!(cfg.business_id, "meshharbor-bulk-v3");
        assert_ne!(cfg.business_id, DEFAULT_BUSINESS_ID);
        assert_eq!(cfg.display_name, BULK_V3_FABRIC_DISPLAY_NAME);
        assert_eq!(cfg.auth_token.as_deref(), Some("fabric-live-token-xyz"));
        assert_eq!(
            cfg.socket_path,
            std::path::PathBuf::from("/run/harbor-fabric/custom.sock")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_fabric_keeps_business_lease_alive_via_background_heartbeat() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("mock-fabric-hb.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let hb_hits = Arc::new(AtomicUsize::new(0));
        let hb_c = Arc::clone(&hb_hits);
        let mock_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /v1/health") {
                    r#"{"status":"ok","node_id":"hyonix-hk","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#
                } else if req.starts_with("POST /v1/businesses/register") {
                    r#"{"lease_id":"lease-hb-1","ttl_secs":3}"#
                } else if req.starts_with("POST /v1/businesses/heartbeat") {
                    hb_c.fetch_add(1, Ordering::SeqCst);
                    r#"{"lease_id":"lease-hb-1","ttl_secs":3}"#
                } else {
                    r#"{"ok":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        });

        let mut cfg = FabricClientConfig::for_socket(&sock);
        cfg.business_id = BULK_V3_FABRIC_BUSINESS_ID.to_owned();
        cfg.heartbeat_interval_override = Some(Duration::from_millis(60));
        let origin = BulkV3OriginBroker::with_fabric_config(cfg);
        let _handle = origin
            .connect_fabric()
            .await
            .expect("connected to mock fabricd");

        // Wait up to 800ms for at least 2 background business lease heartbeats!
        let mut saw_two = false;
        for _ in 0..20 {
            if hb_hits.load(Ordering::SeqCst) >= 2 {
                saw_two = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            saw_two,
            "connect_fabric() MUST spawn background lease heartbeat loop (got {} heartbeats)",
            hb_hits.load(Ordering::SeqCst)
        );
        // Dropping cached fabric stops the heartbeat loop cleanly without leaking!
        origin.drop_cached_fabric().await;
        let count_after_drop = hb_hits.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(180)).await;
        assert!(
            hb_hits.load(Ordering::SeqCst) <= count_after_drop + 1,
            "drop_cached_fabric() MUST stop background heartbeat loop cleanly"
        );
        mock_srv.abort();
    }

    #[tokio::test]
    async fn connect_bridge_lane_validates_unix_attach_paths_and_loopback_proxy_ips() {
        let ticket = "a".repeat(64);
        let t = Duration::from_secs(1);

        // `unix_attach` MUST reject relative paths, `..` traversal, and shallow root paths!
        #[cfg(unix)]
        for bad_path in [
            "relative/trunk.sock",
            "/run/harbor-fabric/../etc/passwd",
            "/run/./trunk.sock",
            "/trunk.sock",
            "",
        ] {
            let err = DestBrokerClient::connect_bridge_lane("unix_attach", bad_path, &ticket, t)
                .await
                .err()
                .expect("bad unix_attach path must be refused");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {bad_path:?}, got {err:?}"
            );
        }

        // `loopback_proxy` MUST reject non-loopback IP addresses!
        for bad_ip in ["192.0.2.10:51823", "10.0.0.1:443", "8.8.8.8:80"] {
            let err = DestBrokerClient::connect_bridge_lane("loopback_proxy", bad_ip, &ticket, t)
                .await
                .err()
                .expect("non-loopback IP must be refused");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for {bad_ip:?}, got {err:?}"
            );
        }

        // Unknown bridge_kind MUST be rejected!
        let err = DestBrokerClient::connect_bridge_lane("remote_tcp", "127.0.0.1:1234", &ticket, t)
            .await
            .err()
            .expect("unknown bridge_kind must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn cancelled_revalidation_on_full_signaling_queue_removes_waiter() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let mut grant = sample_grant();
        grant.tenant_id = random_hex_16();
        let (queue, _receiver) = mpsc::channel(1);
        let _sink = register_signaling_sink(&grant.tenant_id, queue.clone());
        let _full = queue.reserve().await.unwrap();
        let waiters = REVALIDATE_WAITERS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        let id = {
            let before = waiters.lock().unwrap().keys().cloned().collect::<Vec<_>>();
            let mut request = std::pin::pin!(revalidate_grant_over_signaling(
                "ssh-blocked".into(),
                grant,
                false
            ));
            assert!(futures::poll!(&mut request).is_pending());
            waiters
                .lock()
                .unwrap()
                .keys()
                .find(|k| !before.contains(k))
                .cloned()
                .unwrap()
        };
        let leaked = waiters.lock().unwrap().remove(&id).is_some();
        assert!(!leaked, "cancelled send leaked a revalidation waiter");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn late_accept_uses_renewed_destination_lease() {
        verify_destination_bridge(true, true).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dest_accept_lane_same_uid_returns_unix_attach_and_deletes_flow_on_revoke() {
        verify_destination_bridge(true, false).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dest_accept_lane_different_uid_uses_authenticated_proxy_and_closes_once() {
        verify_destination_bridge(false, false).await;
    }

    #[cfg(unix)]
    fn spawn_bridge_control(
        ctrl_sock: &std::path::Path,
        bundle: Option<String>,
        delay: Duration,
        data_ep_c: String,
        ticket_c: String,
        del_c: Arc<std::sync::atomic::AtomicUsize>,
    ) -> tokio::task::JoinHandle<()> {
        use tokio::io::AsyncReadExt;
        let mut acc_served = bundle.is_none();
        let mut first_accept = None;
        let bundle_c = bundle.unwrap_or_default();
        let ctrl_listener = tokio::net::UnixListener::bind(ctrl_sock).unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = ctrl_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status, body) = if req.starts_with("GET /v1/health") {
                    (
                        "200 OK",
                        r#"{"status":"ok","node_id":"hyonix-la","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#.to_owned(),
                    )
                } else if req.starts_with("POST /v1/businesses/register") {
                    (
                        "200 OK",
                        r#"{"lease_id":"lease-uid","ttl_secs":60}"#.to_owned(),
                    )
                } else if req.starts_with("POST /v1/trunk/services/register") {
                    (
                        "200 OK",
                        r#"{"service_id":"svc-uid","service_tag":"mh.cp.v3","service_mapping_generation":1,"one_shot":false,"ttl_secs":30,"expires_at_ms":4102444800000}"#.to_owned(),
                    )
                } else if req.starts_with("POST /v1/trunk/accept") {
                    if !acc_served
                        && first_accept.get_or_insert_with(Instant::now).elapsed() >= delay
                    {
                        acc_served = true;
                        (
                            "200 OK",
                            format!(
                                r#"{{"flow_id":"flow-uid-1","bundle_id":"{bundle_c}","lane_index":0,"lane_count":1,"origin_node_id":"hyonix-hk","service_tag":"mh.cp.v3","mode":"e2e_tls13","cipher":"aes_128_gcm","route_generation":1,"attach_endpoint":"{data_ep_c}","attach_ticket":"{ticket_c}","channel_binding_hex":"{}","attach_timeout_ms":5000}}"#,
                                "e".repeat(64)
                            ),
                        )
                    } else {
                        (
                            "408 Request Timeout",
                            r#"{"code":"timeout","error":"none"}"#.to_owned(),
                        )
                    }
                } else if req.starts_with("DELETE /v1/trunk/flows/") {
                    del_c.fetch_add(1, Ordering::SeqCst);
                    (
                        "200 OK",
                        r#"{"resource_id":"flow-uid-1","removed":true}"#.to_owned(),
                    )
                } else {
                    ("200 OK", r#"{"ok":true}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.flush().await;
            }
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_accept_does_not_block_renewal_or_another_bundle() {
        use std::sync::atomic::AtomicUsize;
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("fabric-ctrl.sock");
        let ctrl = spawn_bridge_control(
            &sock,
            None,
            Duration::ZERO,
            String::new(),
            String::new(),
            Arc::new(AtomicUsize::new(0)),
        );
        let renew = Arc::new(Notify::new());
        let notify = Arc::clone(&renew);
        let hub = Arc::new(
            DestTrunkAcceptorHub::with_revalidator(
                Some(FabricClientConfig::for_socket(&sock)),
                Arc::new(move |_, g, _| {
                    notify.notify_one();
                    Box::pin(async move { Ok(g) })
                }),
            )
            .with_test_trunk_capable(true),
        );
        let mut grant = sample_grant();
        grant.lease_ttl_secs = 2;
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-wait".into(),
            grant,
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);
        let arm = |bundle_id| DestBrokerCmd::ArmBundle {
            bundle_id,
            expected_lanes: 1,
            transfer_generation: 1,
        };
        let first = "11".repeat(16);
        let second = "22".repeat(16);
        assert!(matches!(
            client.call(arm(first.clone())).await.unwrap(),
            DestBrokerResponse::Armed { ok: true, .. }
        ));
        let mut waiting = std::pin::pin!(client.call(DestBrokerCmd::AcceptLane {
            bundle_id: first.clone(),
            wait_timeout_ms: 8_000
        }));
        tokio::select! {
            early = &mut waiting => panic!("unexpected delivery {early:?}"),
            _ = tokio::time::sleep(Duration::from_millis(60)) => {}
        }
        tokio::time::timeout(Duration::from_millis(1500), renew.notified())
            .await
            .expect("pending accept blocked active lease renewal");
        tokio::time::timeout(Duration::from_millis(500), async {
            assert!(matches!(
                client.call(arm(second.clone())).await.unwrap(),
                DestBrokerResponse::Armed { ok: true, .. }
            ));
            for bundle_id in [second, first] {
                assert!(matches!(
                    client
                        .call(DestBrokerCmd::DisarmBundle { bundle_id })
                        .await
                        .unwrap(),
                    DestBrokerResponse::Ok { ok: true }
                ));
            }
            assert!(matches!(
                waiting.await.unwrap(),
                DestBrokerResponse::Error { .. }
            ));
        })
        .await
        .expect("independent arm or disarm blocked by pending accept");
        cancel.cancel();
        dest.mark_child_exited();
        hub.drop_cached_fabric().await;
        ctrl.abort();
    }

    #[tokio::test]
    async fn delayed_capability_cannot_authorize_past_session_deadline() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();
        let hub = Arc::new(DestTrunkAcceptorHub::new_default());
        let mut cache = hub.trunk_capable_cache.lock().await;
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-slow".into(),
            sample_grant(),
            cancel.clone(),
            Some(tokio::time::Instant::now() + Duration::from_millis(120)),
        )
        .await
        .unwrap()
        .unwrap();
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);
        let (result, ()) = tokio::join!(client.call(DestBrokerCmd::CheckAuth), async {
            tokio::time::sleep(Duration::from_millis(180)).await;
            *cache = Some((Instant::now(), true));
            drop(cache);
        });
        assert!(
            matches!(result.unwrap(), DestBrokerResponse::Auth { authorized: false, remaining_lease_ms: 0, code: Some(code), .. } if code == "authorization_revoked")
        );
        cancel.cancel();
        dest.mark_child_exited();
    }

    #[cfg(unix)]
    async fn verify_destination_bridge(same_uid: bool, late: bool) {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;
        use tokio::net::UnixListener;

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabric-ctrl.sock");
        let data_sock = dir.path().join("trunk-data.sock");
        let data_ep = format!("unix://{}", data_sock.display());
        let bundle_id = "cc".repeat(16);
        let expected_ticket = "d".repeat(64);

        let delete_hits = Arc::new(AtomicUsize::new(0));
        let ctrl_srv = spawn_bridge_control(
            &ctrl_sock,
            Some(bundle_id.clone()),
            if late {
                Duration::from_millis(2200)
            } else {
                Duration::ZERO
            },
            data_ep,
            expected_ticket.clone(),
            Arc::clone(&delete_hits),
        );

        let data_listener = UnixListener::bind(&data_sock).unwrap();
        let ticket_d = expected_ticket.clone();
        let data_srv = tokio::spawn(async move {
            let (mut s, _) = data_listener.accept().await.unwrap();
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while s.read_exact(&mut b).await.is_ok() {
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(
                String::from_utf8_lossy(&line),
                format!("HFT1-ATTACH {ticket_d}\n")
            );
            s.write_all(b"OK\n").await.unwrap();
            s.flush().await.unwrap();
            let mut ping = [0u8; 4];
            s.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            s.write_all(b"PONG").await.unwrap();
            s.flush().await.unwrap();
        });

        let mut grant = sample_grant();
        let config = FabricClientConfig::for_socket(&ctrl_sock);
        let hub = if late {
            grant.lease_ttl_secs = 2;
            DestTrunkAcceptorHub::with_revalidator(
                Some(config),
                Arc::new(|_, grant, _| Box::pin(async move { Ok(grant) })),
            )
        } else {
            DestTrunkAcceptorHub::with_fabric_config(config)
        };
        let hub = Arc::new(hub.with_test_trunk_capable(true));
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker_with_uid_mode(
            Arc::clone(&hub),
            "ssh-uid-1".into(),
            grant,
            cancel.clone(),
            None,
            same_uid,
        )
        .await
        .unwrap()
        .expect("same-UID dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);

        let armed = client
            .call(DestBrokerCmd::ArmBundle {
                bundle_id: bundle_id.clone(),
                expected_lanes: 1,
                transfer_generation: 1,
            })
            .await
            .unwrap();
        assert!(matches!(armed, DestBrokerResponse::Armed { ok: true, .. }));

        let lane = client
            .call(DestBrokerCmd::AcceptLane {
                bundle_id,
                wait_timeout_ms: 4_000,
            })
            .await
            .unwrap();
        let (bridge_kind, bridge_addr, bridge_ticket) = match lane {
            DestBrokerResponse::Lane {
                bridge_kind,
                bridge_addr,
                bridge_ticket,
                ..
            } => (bridge_kind, bridge_addr, bridge_ticket),
            other => panic!("expected DestBrokerResponse::Lane, got {other:?}"),
        };
        if same_uid {
            assert_eq!(bridge_kind, "unix_attach");
            assert_eq!(bridge_addr, data_sock.to_string_lossy());
            assert_eq!(bridge_ticket, expected_ticket);
        } else {
            assert_eq!(bridge_kind, "loopback_proxy");
            assert!(
                bridge_addr
                    .parse::<SocketAddr>()
                    .unwrap()
                    .ip()
                    .is_loopback()
            );
            assert_ne!(bridge_ticket, expected_ticket);
        }

        let mut stream = DestBrokerClient::connect_bridge_lane(
            &bridge_kind,
            &bridge_addr,
            &bridge_ticket,
            Duration::from_secs(3),
        )
        .await
        .expect("destination lane connected");
        stream.write_all(b"PING").await.unwrap();
        stream.flush().await.unwrap();
        let mut pong = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut pong)
            .await
            .unwrap();
        assert_eq!(&pong, b"PONG");
        data_srv.await.unwrap();

        client
            .call(DestBrokerCmd::CloseFlow {
                flow_id: "not-owned-by-this-session".into(),
            })
            .await
            .unwrap();
        assert_eq!(delete_hits.load(Ordering::SeqCst), 0);

        // Containment races the per-session watchdog. Ordinary close can be
        // repeated by the child. Both must delete the flow exactly once.
        if same_uid {
            hub.revoke_all("test").await;
        } else {
            for _ in 0..2 {
                let _ = client
                    .call(DestBrokerCmd::CloseFlow {
                        flow_id: "flow-uid-1".into(),
                    })
                    .await
                    .unwrap();
            }
        }
        cancel.cancel();
        let mut saw_del = false;
        for _ in 0..20 {
            if delete_hits.load(Ordering::SeqCst) >= 1 {
                saw_del = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(saw_del, "destination cleanup must delete the trunk flow");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            delete_hits.load(Ordering::SeqCst),
            1,
            "flow deletion MUST be deduplicated across watcher and teardown"
        );
        dest.mark_child_exited();
        hub.drop_cached_fabric().await;
        ctrl_srv.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn accept_trunk_404_business_not_found_forces_immediate_service_reregistration() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        let dir = tempfile::tempdir().unwrap();
        let ctrl_sock = dir.path().join("fabricd.sock");
        let data_sock = dir.path().join("trunk-data.sock");
        let data_ep = format!("unix://{}", data_sock.display());
        let expected_bundle = "22".repeat(16);

        let svc_reg_hits = Arc::new(AtomicUsize::new(0));
        let accept_hits = Arc::new(AtomicUsize::new(0));
        let svc_c = Arc::clone(&svc_reg_hits);
        let acc_c = Arc::clone(&accept_hits);
        let data_ep_c = data_ep.clone();
        let bundle_c = expected_bundle.clone();

        let ctrl_listener = UnixListener::bind(&ctrl_sock).unwrap();
        let ctrl_srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ctrl_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let (status, body) = if req.starts_with("GET /v1/health") {
                    (
                        "200 OK",
                        r#"{"status":"ok","node_id":"hyonix-sg","version":"1.0.0","protocol":"v1","kernel_fastpath":true,"active_businesses":1,"active_routes":0}"#.to_owned(),
                    )
                } else if req.starts_with("POST /v1/businesses/register") {
                    (
                        "200 OK",
                        r#"{"lease_id":"lease-bnf","ttl_secs":60}"#.to_owned(),
                    )
                } else if req.starts_with("POST /v1/trunk/services/register") {
                    let k = svc_c.fetch_add(1, Ordering::SeqCst) + 1;
                    (
                        "200 OK",
                        format!(
                            r#"{{"service_id":"svc-bnf-{k}","service_tag":"mh.cp.v3","service_mapping_generation":{k},"one_shot":false,"ttl_secs":30,"expires_at_ms":4102444800000}}"#
                        ),
                    )
                } else if req.starts_with("POST /v1/trunk/accept") {
                    let n = acc_c.fetch_add(1, Ordering::SeqCst);
                    // Fail BOTH the first accept AND the client's 1 automatic retry with
                    // `404 business_not_found`, so the acceptor loop receives `404 business_not_found`
                    // directly and MUST force immediate `POST /v1/trunk/services/register`
                    // BEFORE the next accept (well under the 10s heartbeat interval)!
                    if n < 2 {
                        (
                            "404 Not Found",
                            r#"{"code":"business_not_found","error":"business `meshharbor-bulk-v3` is not registered"}"#.to_owned(),
                        )
                    } else if svc_c.load(Ordering::SeqCst) >= 2 {
                        (
                            "200 OK",
                            format!(
                                r#"{{"flow_id":"flow-bnf-ok","bundle_id":"{bundle_c}","lane_index":0,"lane_count":1,"origin_node_id":"hyonix-hk","service_tag":"mh.cp.v3","mode":"e2e_tls13","cipher":"aes_128_gcm","route_generation":1,"attach_endpoint":"{data_ep_c}","attach_ticket":"{}","channel_binding_hex":"{}","attach_timeout_ms":5000}}"#,
                                "b".repeat(64),
                                "c".repeat(64),
                            ),
                        )
                    } else {
                        (
                            "408 Request Timeout",
                            r#"{"code":"timeout","error":"service not re-registered yet"}"#
                                .to_owned(),
                        )
                    }
                } else {
                    ("200 OK", r#"{"ok":true}"#.to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.flush().await;
            }
        });

        let mut cfg = FabricClientConfig::for_socket(&ctrl_sock);
        cfg.business_id = BULK_V3_FABRIC_BUSINESS_ID.to_owned();
        let hub =
            Arc::new(DestTrunkAcceptorHub::with_fabric_config(cfg).with_test_trunk_capable(true));
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker_with_uid_mode(
            Arc::clone(&hub),
            "ssh-grant-bnf".into(),
            sample_grant(),
            cancel.clone(),
            None,
            true,
        )
        .await
        .unwrap()
        .expect("broker spawned");

        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);
        assert!(matches!(
            client
                .call(DestBrokerCmd::ArmBundle {
                    bundle_id: expected_bundle.clone(),
                    expected_lanes: 1,
                    transfer_generation: 1,
                })
                .await
                .unwrap(),
            DestBrokerResponse::Armed { ok: true, .. }
        ));
        let start = Instant::now();
        let lane = client
            .call(DestBrokerCmd::AcceptLane {
                bundle_id: expected_bundle,
                wait_timeout_ms: 2_500,
            })
            .await
            .unwrap();
        assert!(
            matches!(lane, DestBrokerResponse::Lane { ref flow_id, .. } if flow_id == "flow-bnf-ok"),
            "expected immediate service re-registration & accepted lane after 404 business_not_found, got {lane:?}"
        );
        assert!(
            svc_reg_hits.load(Ordering::SeqCst) >= 2,
            "404 business_not_found MUST force immediate mh.cp.v3 re-registration"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "service re-registration must NOT wait for 10s heartbeat cadence"
        );
        cancel.cancel();
        dest.mark_child_exited();
        hub.drop_cached_fabric().await;
        ctrl_srv.abort();
    }

    #[tokio::test]
    async fn transient_ws_blip_retries_within_lease_and_benign_revision_bump_refreshes_cleanly() {
        let _guard = lock_test_containment().await;
        clear_receive_only_containment();

        // 1. Transient WS offline on first renewal attempt retries within the monotonic lease
        //    and succeeds cleanly once WS recovers, keeping destination auth alive!
        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_c = Arc::clone(&attempts);
        let flaky_reval: RevalidateFn = Arc::new(move |_gid, mut grant, _is_resume| {
            let att = Arc::clone(&attempts_c);
            Box::pin(async move {
                let n = att.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return Err(
                        "control signaling WebSocket offline; lease renewal failed closed"
                            .to_owned(),
                    );
                }
                let now = now_unix_secs();
                grant.issued_at_unix = now;
                grant.expires_at_unix = now + 25;
                grant.lease_ttl_secs = 4;
                // Simulate a benign managed-config `policy_epoch` increment!
                grant.policy_epoch = grant.policy_epoch.saturating_add(1);
                Ok(grant)
            })
        });

        let mut grant = sample_grant();
        grant.lease_ttl_secs = 2; // renewal fires at 1s, leaving 1s for transient retry!
        let origin = Arc::new(BulkV3OriginBroker::with_revalidator(
            None,
            Arc::clone(&flaky_reval),
        ));
        let (sess_ref, _) = origin
            .register_session("ssh-rev-bump".into(), grant.clone(), "hyonix-la", false, 1)
            .expect("origin registered");

        // Trigger managed-config revision bump (rev 1 -> 2): first call sees transient WS error
        // only on direct call? Wait: use a second clean revalidator for origin revision bump
        // test so we verify benign revision+policy_epoch refresh deterministically!
        let rev_reval: RevalidateFn = Arc::new(|_gid, mut g, _is_resume| {
            Box::pin(async move {
                let now = now_unix_secs();
                g.issued_at_unix = now;
                g.expires_at_unix = now + 25;
                g.lease_ttl_secs = 15;
                g.policy_epoch = g.policy_epoch.saturating_add(1);
                Ok(g)
            })
        });
        let origin_rev = Arc::new(BulkV3OriginBroker::with_revalidator(None, rev_reval));
        let (rev_ref, _) = origin_rev
            .register_session("ssh-rev-bump-2".into(), grant.clone(), "hyonix-la", false, 1)
            .expect("origin_rev registered");
        // Calling plan with `current_config_rev = 2` (bumped from 1!) refreshes cleanly and
        // passes authorization (only hitting missing local fabricd, NOT authorization_revoked)!
        let bumped = origin_rev.plan(&rev_ref, 2, false, false, 2).await;
        assert!(
            matches!(
                bumped,
                tunnel_core::localapi::Response::BulkV3Error {
                    hard_deny: false,
                    allows_fallback: true,
                    ..
                }
            ),
            "benign managed-config revision bump must refresh grant cleanly, got {bumped:?}"
        );
        let _ = sess_ref;

        // 2. Destination broker with active file owner: attempt 0 sees transient WS offline at
        //    t=1s, retries cleanly within remaining 1s lease, succeeds on attempt 1!
        let hub = Arc::new(
            DestTrunkAcceptorHub::with_revalidator(None, flaky_reval)
                .with_test_trunk_capable(true),
        );
        let cancel = CancellationToken::new();
        let dest = spawn_dest_parent_broker(
            Arc::clone(&hub),
            "ssh-ws-blip".into(),
            grant,
            cancel.clone(),
            None,
        )
        .await
        .unwrap()
        .expect("dest broker spawned");
        let client = DestBrokerClient::new(dest.addr, dest.secret.clone(), dest.max_lanes);
        let gen_id = match client
            .call(DestBrokerCmd::AcquireFileOwner {
                file_key: "wsblip:1".into(),
                write: true,
            })
            .await
            .unwrap()
        {
            DestBrokerResponse::FileOwnerAcquired {
                ok: true,
                generation,
                ..
            } => generation,
            other => panic!("expected acquire ok, got {other:?}"),
        };

        // Wait past initial 1s renewal tick + 250ms retry so both attempt 0 (transient error)
        // and attempt 1 (success!) execute, then confirm broker stays AUTHORIZED!
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            attempts.load(Ordering::SeqCst) >= 2,
            "expected transient WS retry (>= 2 attempts), got {}",
            attempts.load(Ordering::SeqCst)
        );
        assert!(
            matches!(
                client.call(DestBrokerCmd::CheckAuth).await.unwrap(),
                DestBrokerResponse::Auth {
                    authorized: true,
                    ..
                }
            ),
            "destination broker must remain authorized after transient WS blip recovers before deadline"
        );
        let _ = client
            .call(DestBrokerCmd::ReleaseFileOwner {
                file_key: "wsblip:1".into(),
                generation: gen_id,
            })
            .await;
        dest.mark_child_exited();
        cancel.cancel();
    }
}
