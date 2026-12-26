//! C-ABI FFI surface matching `include/meshharbor_mobile.h` and shared runtime handle
//! used by both Swift (iOS) and Kotlin/JNI (Android).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use base64::Engine as _;
use meshharbor_remote_control::models::{
    TrafficPolicy as WireTrafficPolicy, VpnIngressEndpointSpec, VpnNodeScheduleHint, VpnRouteMode,
    VpnTopologyNode, VpnTopologyPayload, VpnTransitMode, VpnTransitPolicyWire,
    VpnUserProfileWire,
};
use meshharbor_vpn_core::templates::{
    DEFAULT_TEMPLATE_ID, NONE_TEMPLATE_ID, TemplatePreset, VpnTemplatePayload,
    normalize_template_id, validate_template_id,
};
use sha2::{Digest, Sha256};
use meshharbor_vpn_core::topology::{
    AdminTransitPolicy, NodeScheduleHint, ScopedTransitPolicy, TrafficPolicy as CoreTrafficPolicy,
    TransitPolicyMode, VpnEntryNodeInfo, VpnExitNodeInfo, VpnProtocolEndpoint,
    VpnTopologySnapshot, VpnTransitChainSpec, resolve_default_transit_policy,
    resolve_transit_policy_for_exit,
};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{debug, info, warn};

use crate::auth::AuthManager;
use crate::clipboard::MobileClipboardStore;
use crate::config::{ConfigStore, ensure_crypto_provider};
use crate::control::{ControlPlane, DeviceListFilterParams};
use crate::error::{MobileError, Result};
use crate::overlay::{InboundPacketCb, OverlayEngine};
use crate::quickdrop::{
    AcceptIncomingOutcome, MobileQuickDropStore, PendingOutgoingChunkedTransfer,
    QUICK_DROP_CHUNK_BYTES, QUICK_DROP_INLINE_MAX_BYTES, QUICK_DROP_MAX_TEXT_BYTES,
    TransferCancelToken, decode_bounded_inline_b64, is_terminal_status, sanitize_drop_filename,
    sha256_hex as qd_sha256_hex, validate_target_device_id, validate_transfer_id,
};
use crate::sftp::{SftpDownloadParams, SftpListDirParams, SftpUploadParams};
use crate::ssh::{SshConnectParams, SshDataCallback, SshManager};
use crate::types::{
    AnnotateCommand, EngineStatusSnapshot, MemoryProfile, MobileOs, NoopProtector, OverlayBridge,
    SelectedPathSummary, SharedOverlayBridge, SharedSocketProtector, SocketProtector,
    VpnStartConfig,
};
use crate::vpn::VpnEngine;
use crate::vpn_v8::{
    AUTO_SUBSCRIPTION_ID, CustomSubscriptionEntry, DEFAULT_SUB_INTERVAL_HOURS,
    MAX_CUSTOM_SUBSCRIPTIONS, MAX_SUB_INTERVAL_HOURS, MobileGameBoostConfig, MobileGameBoostPatch,
    MobileGameBoostStore, MobileSubscriptionStore, ServerAgentSubscriptionsDto,
    SubscriptionsState, compile_auto_profile_to_json, normalize_custom_subscription_id,
    validate_external_subscription_url, validate_subscription_name,
};

#[cfg(feature = "rc-webrtc")]
use crate::rc::StopViewerOutcome;
#[cfg(feature = "rc-webrtc")]
use crate::types::{RcHostConfig, RcViewerConfig};

// ─── C callback typedefs (exact match to include/meshharbor_mobile.h) ────────

pub type MhProtectFdCb = extern "C" fn(fd: i32, user_data: *mut c_void) -> bool;
pub type MhEventCb = extern "C" fn(event_json: *const c_char, user_data: *mut c_void);
pub type MhVideoFrameCb = extern "C" fn(
    annexb_data: *const u8,
    len: usize,
    pts_us: u64,
    is_keyframe: bool,
    user_data: *mut c_void,
);
pub type MhRemoteInputCb = extern "C" fn(input_json: *const c_char, user_data: *mut c_void);
pub type MhSshDataCb =
    extern "C" fn(session_id: *const c_char, data: *const u8, len: usize, user_data: *mut c_void);
pub type MhTunWriteCb =
    extern "C" fn(packet: *const u8, len: usize, ip_version: u8, user_data: *mut c_void);

/// Send+Sync wrapper for opaque C `user_data` pointers provided by Swift/Obj-C callers.
#[derive(Clone, Copy)]
struct SendUserData(usize);

impl SendUserData {
    fn from_ptr(ptr: *mut c_void) -> Self {
        Self(ptr as usize)
    }
    fn as_ptr(self) -> *mut c_void {
        self.0 as *mut c_void
    }
}

struct CCallbackProtector {
    cb: MhProtectFdCb,
    user_data: SendUserData,
}

impl SocketProtector for CCallbackProtector {
    fn protect_fd(&self, fd: i32) -> bool {
        (self.cb)(fd, self.user_data.as_ptr())
    }
}

#[derive(Debug, Clone)]
struct CachedNativeVpnState {
    account_id: String,
    payload: VpnTopologyPayload,
    snapshot: VpnTopologySnapshot,
    profile: VpnUserProfileWire,
    preset: TemplatePreset,
}

#[derive(Debug, Clone, Default)]
struct NativeSelectionFence {
    account_id: String,
    profile_revision: u64,
    group_selections: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedNativeTopologyKey {
    account_id: String,
    snapshot: VpnTopologySnapshot,
    group_selections: BTreeMap<String, String>,
    custom_rules: Vec<String>,
    preset: String,
    template_sha256: Option<String>,
}

fn build_applied_native_key(
    account_id: &str,
    snapshot: &VpnTopologySnapshot,
    profile: &VpnUserProfileWire,
    preset: TemplatePreset,
    template_sha256: Option<&str>,
) -> AppliedNativeTopologyKey {
    AppliedNativeTopologyKey {
        account_id: account_id.to_string(),
        snapshot: snapshot.clone(),
        group_selections: profile.group_selections.clone(),
        custom_rules: profile.custom_rules.clone(),
        preset: if preset == TemplatePreset::None {
            NONE_TEMPLATE_ID.to_string()
        } else {
            normalize_template_id(&profile.template_preset)
        },
        template_sha256: template_sha256.map(ToString::to_string),
    }
}

fn fence_incoming_native_profile(
    account_id: &str,
    mut profile: VpnUserProfileWire,
    cache: &RwLock<Option<CachedNativeVpnState>>,
    fence: &RwLock<Option<NativeSelectionFence>>,
) -> VpnUserProfileWire {
    if let Some(prev) = cache.read().as_ref()
        && prev.account_id == account_id
        && prev.profile.revision > profile.revision
    {
        profile = prev.profile.clone();
    }
    if let Some(f) = fence.read().as_ref()
        && f.account_id == account_id
        && f.profile_revision >= profile.revision
    {
        for (g, m) in &f.group_selections {
            profile.group_selections.insert(g.clone(), m.clone());
        }
        profile.revision = profile.revision.max(f.profile_revision);
    }
    profile
}

const MAX_PROFILE_CAS_RETRIES: usize = 3;

fn is_http_conflict_error(err: &MobileError) -> bool {
    matches!(err, MobileError::Network(msg) if msg.contains("(HTTP 409)"))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VpnTemplateCacheKey {
    server_hash: String,
    scope_hash: String,
    template_id: String,
}

fn short_sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..8])
}

fn build_vpn_template_cache_key(
    server_url: &str,
    tenant_id: Option<&str>,
    account_id: &str,
    template_id: &str,
) -> VpnTemplateCacheKey {
    let norm_server = server_url.trim().trim_end_matches('/').to_ascii_lowercase();
    let scope = match tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tid) => format!("tenant:{}", tid.to_ascii_lowercase()),
        None => format!("account:{}", account_id.trim()),
    };
    let canonical_id = validate_template_id(template_id)
        .unwrap_or_else(|_| normalize_template_id(template_id));
    VpnTemplateCacheKey {
        server_hash: short_sha256_hex(&norm_server),
        scope_hash: short_sha256_hex(&scope),
        template_id: canonical_id,
    }
}

/// Opaque runtime handle owned by Kotlin (`Long` pointer) or Swift (`OpaquePointer`).
pub struct MhMobileHandle {
    rt: tokio::runtime::Runtime,
    storage_dir: PathBuf,
    os: MobileOs,
    memory_profile: MemoryProfile,
    store: Arc<ConfigStore>,
    auth: Arc<AuthManager>,
    overlay: Arc<OverlayEngine>,
    control: Arc<ControlPlane>,
    vpn: Arc<VpnEngine>,
    ssh: Arc<SshManager>,
    #[cfg(feature = "rc-webrtc")]
    rc: Arc<crate::rc::RcManager>,
    protector: SharedSocketProtector,
    tun_write_cb: RwLock<Option<InboundPacketCb>>,
    native_vpn_state: Arc<RwLock<Option<CachedNativeVpnState>>>,
    vpn_template_cache: Arc<RwLock<HashMap<VpnTemplateCacheKey, VpnTemplatePayload>>>,
    native_selection_fence: Arc<RwLock<Option<NativeSelectionFence>>>,
    last_applied_native_key: Arc<RwLock<Option<AppliedNativeTopologyKey>>>,
    account_generation: Arc<AtomicU64>,
    /// Authoritative native VPN active flag & monotonic lifecycle epoch serialized with
    /// `native_apply_lock` so OFF-state topology fetches NEVER install runtime state after
    /// `vpn_stop` and ON-state startup always reconciles newly fetched/cached topology (P1-20).
    vpn_active: Arc<AtomicBool>,
    vpn_lifecycle_epoch: Arc<AtomicU64>,
    native_apply_lock: Arc<tokio::sync::Mutex<()>>,
    vpn_profile_write_lock: Arc<tokio::sync::Mutex<()>>,
    subscriptions: Arc<MobileSubscriptionStore>,
    game_boost: Arc<MobileGameBoostStore>,
    quickdrop: Arc<MobileQuickDropStore>,
    clipboard: Arc<MobileClipboardStore>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    /// Monotonic `ControlPlane::control_generation()` recorded when RC host paused the
    /// single-owner Agent WS (`0` = not paused / disarmed by explicit `overlay.disconnect`
    /// or account transition) (P1-21).
    #[cfg(feature = "rc-webrtc")]
    control_paused_for_rc_host_gen: AtomicU64,
}

// ─── Global Native Handle Table (P1-01) ──────────────────────────────────────
//
// Protects native handle lifetimes directly in Rust so concurrent `destroy` + FFI/JNI
// calls can NEVER use-after-free and repeated `destroy` calls are idempotent no-ops.
// Handle IDs are monotonic, non-zero, 8-byte aligned opaque tokens (never dereferenced).

static HANDLE_TABLE: OnceLock<RwLock<HashMap<usize, Arc<MhMobileHandle>>>> = OnceLock::new();
static NEXT_HANDLE_ID: AtomicUsize = AtomicUsize::new(0x1000);

fn handle_table() -> &'static RwLock<HashMap<usize, Arc<MhMobileHandle>>> {
    HANDLE_TABLE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(crate) fn register_handle(handle: MhMobileHandle) -> usize {
    let arc = Arc::new(handle);
    let mut table = handle_table().write();
    loop {
        // Keep IDs non-zero, 8-byte aligned, and positive in signed 64-bit JNI `jlong`.
        let raw = NEXT_HANDLE_ID.fetch_add(8, Ordering::Relaxed);
        let id = raw & (isize::MAX as usize);
        if id != 0 && !table.contains_key(&id) {
            table.insert(id, arc);
            return id;
        }
    }
}

pub(crate) fn lookup_handle(id: usize) -> Option<Arc<MhMobileHandle>> {
    if id == 0 {
        return None;
    }
    handle_table().read().get(&id).cloned()
}

pub(crate) fn unregister_handle(id: usize) -> Option<Arc<MhMobileHandle>> {
    if id == 0 {
        return None;
    }
    handle_table().write().remove(&id)
}

impl MhMobileHandle {
    /// Internal Rust constructor shared by both C-ABI (`mh_mobile_create`) and Android JNI.
    pub(crate) fn new_with_rust_callbacks(
        storage_dir: &str,
        os: MobileOs,
        memory_profile: MemoryProfile,
        protector: SharedSocketProtector,
        event_cb: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self> {
        ensure_crypto_provider();

        // Bounded Tokio runtime tailored for iOS NetworkExtension (<20 MiB footprint) vs Android.
        let (stack_bytes, max_blocking) = match memory_profile {
            MemoryProfile::IosExtension => (512 * 1024, 4),
            MemoryProfile::Android => (1024 * 1024, 8),
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(max_blocking)
            .thread_stack_size(stack_bytes)
            .thread_name("mh-mobile-rt")
            .enable_all()
            .build()
            .map_err(|e| MobileError::Other(format!("failed building Tokio runtime: {e}")))?;

        let store = Arc::new(ConfigStore::open(Path::new(storage_dir))?);
        let auth = Arc::new(AuthManager::new(Arc::clone(&store), os)?);
        let overlay = OverlayEngine::new_with_profile(Arc::clone(&protector), memory_profile);
        let control = ControlPlane::new(
            auth.http().clone(),
            os,
            Arc::clone(&overlay),
            Arc::clone(&protector),
            Arc::clone(&event_cb),
        );
        let overlay_bridge: SharedOverlayBridge = overlay.clone();
        let vpn = VpnEngine::new(memory_profile, overlay_bridge, Arc::clone(&protector));
        {
            let vpn_w = Arc::downgrade(&vpn);
            overlay.set_netmap_updated_callback(Some(Arc::new(move || {
                if let Some(v) = vpn_w.upgrade() {
                    v.inner().policy_groups().sync_mesh_exit_nodes();
                }
            })));
        }
        let storage_dir_buf = PathBuf::from(storage_dir);
        let native_vpn_state: Arc<RwLock<Option<CachedNativeVpnState>>> =
            Arc::new(RwLock::new(None));
        let vpn_template_cache: Arc<RwLock<HashMap<VpnTemplateCacheKey, VpnTemplatePayload>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let native_selection_fence: Arc<RwLock<Option<NativeSelectionFence>>> =
            Arc::new(RwLock::new(None));
        let last_applied_native_key: Arc<RwLock<Option<AppliedNativeTopologyKey>>> =
            Arc::new(RwLock::new(None));
        let account_generation: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        let vpn_active: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
        let vpn_lifecycle_epoch: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        let native_apply_lock: Arc<tokio::sync::Mutex<()>> =
            Arc::new(tokio::sync::Mutex::new(()));
        let vpn_profile_write_lock: Arc<tokio::sync::Mutex<()>> =
            Arc::new(tokio::sync::Mutex::new(()));
        let subscriptions = Arc::new(MobileSubscriptionStore::new(storage_dir_buf.clone()));
        let game_boost = Arc::new(MobileGameBoostStore::open(&storage_dir_buf));
        let quickdrop = Arc::new(MobileQuickDropStore::open(&storage_dir_buf));
        let clipboard = Arc::new(MobileClipboardStore::open(&storage_dir_buf));

        // Wire live `rc:account.clipboard_sync` pushes from the control WS into the bounded
        // 20-item clipboard ring (SHA-256 dedup + loop guard) and emit `clipboard_synced`
        // for Android `VpnService` / iOS `MeshHarborTunnel` App Group caching.
        {
            let store_c = Arc::clone(&store);
            let clipboard_c = Arc::clone(&clipboard);
            let event_cb_c = Arc::clone(&event_cb);
            let acc_gen_c = Arc::clone(&account_generation);
            let control_w = Arc::downgrade(&control);
            control.set_clipboard_sync_callback(Some(Arc::new(
                move |origin_account_id: String, origin_conn_gen: u64, item_wire: Value| {
                    let Some(control_c) = control_w.upgrade() else {
                        return;
                    };
                    let expected_acc_gen = acc_gen_c.load(Ordering::SeqCst);
                    if !control_c.is_ws_session_current(&origin_account_id, origin_conn_gen) {
                        return;
                    }
                    let Some(acc) = store_c.active_account() else {
                        return;
                    };
                    if acc.id != origin_account_id || acc.is_invite_only {
                        return;
                    }
                    let commit_still_valid = || {
                        is_account_session_current_parts(
                            &store_c,
                            &acc_gen_c,
                            &origin_account_id,
                            expected_acc_gen,
                        ) && control_c.is_ws_session_current(&origin_account_id, origin_conn_gen)
                    };
                    match clipboard_c.ingest_remote_wire_item_guarded(
                        &item_wire,
                        acc.agent_id.as_deref(),
                        true,
                        &commit_still_valid,
                    ) {
                        Ok(Some(ingested)) => {
                            // Re-check account fence & skip_concealed right before emitting (P1-16, P1-17).
                            if !commit_still_valid() {
                                return;
                            }
                            if ingested.concealed && clipboard_c.config().skip_concealed {
                                return;
                            }
                            if let Ok(text) = MobileClipboardStore::serialize_synced_event(&ingested) {
                                (event_cb_c)(text);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            warn!(%e, "clipboard_sync: rejected incoming WS clipboard item");
                        }
                    }
                },
            )));
        }

        // Wire live `rc:account.quick_drop` signals into the local Quick Drop receive state
        // machine & outgoing chunked-resume trigger (P1-06, P1-07, P1-12).
        {
            let rt_handle = rt.handle().clone();
            let store_c = Arc::clone(&store);
            let quickdrop_c = Arc::clone(&quickdrop);
            let event_cb_c = Arc::clone(&event_cb);
            let acc_gen_c = Arc::clone(&account_generation);
            let control_w = Arc::downgrade(&control);
            control.set_quick_drop_signal_callback(Some(Arc::new(
                move |origin_account_id: String, origin_conn_gen: u64, payload: Value| {
                    let Some(control_c) = control_w.upgrade() else {
                        return;
                    };
                    let expected_acc_gen = acc_gen_c.load(Ordering::SeqCst);
                    if !control_c.is_ws_session_current(&origin_account_id, origin_conn_gen) {
                        return;
                    }
                    let Some(acc) = store_c.active_account() else {
                        return;
                    };
                    if acc.id != origin_account_id {
                        return;
                    }
                    let outcome = quickdrop_c.ingest_signal(&payload);
                    if !is_account_session_current_parts(
                        &store_c,
                        &acc_gen_c,
                        &origin_account_id,
                        expected_acc_gen,
                    ) || !control_c.is_ws_session_current(&origin_account_id, origin_conn_gen)
                    {
                        return;
                    }
                    if let Some(ev) = outcome.event {
                        emit_json_event_cb(&event_cb_c, ev);
                    }
                    if let Some(report) = outcome.relay_status {
                        let control_bg = Arc::clone(&control_c);
                        let store_bg = Arc::clone(&store_c);
                        let acc_gen_bg = Arc::clone(&acc_gen_c);
                        let acc_bg = acc.clone();
                        rt_handle.spawn(async move {
                            if !is_account_session_current_parts(
                                &store_bg,
                                &acc_gen_bg,
                                &acc_bg.id,
                                expected_acc_gen,
                            ) {
                                return;
                            }
                            if let Err(e) = control_bg
                                .post_quick_drop_status(
                                    &acc_bg,
                                    &report.transfer_id,
                                    acc_bg.agent_id.as_deref(),
                                    &report.kind,
                                    &report.status,
                                    report.bytes_sent,
                                    report.bytes_total,
                                    report.error.as_deref(),
                                )
                                .await
                            {
                                warn!(
                                    transfer_id = %report.transfer_id,
                                    status = %report.status,
                                    %e,
                                    "quickdrop: failed posting incoming status back to relay"
                                );
                            }
                        });
                    }
                    if let Some(resume_tid) = outcome.resume_outgoing_transfer_id {
                        spawn_resume_outgoing_chunks(
                            &rt_handle,
                            Arc::clone(&control_c),
                            Arc::clone(&quickdrop_c),
                            Arc::clone(&store_c),
                            Arc::clone(&acc_gen_c),
                            Arc::clone(&event_cb_c),
                            resume_tid,
                        );
                    }
                },
            )));
        }

        // Automatically apply live `rc:vpn.topology` pushes from the control WS when running
        // in zero-subscription native mode (without overriding an imported external subscription).
        // Serialized under `native_apply_lock` and fenced by BOTH originating `(account_id, conn_generation)`
        // and `account_generation` + `native_selection_fence` + `vpn_active` so cross-account,
        // delayed, or OFF-state pushes NEVER overwrite another account, newer selections, or
        // repopulate a stopped VPN engine (P1-20).
        {
            let rt_handle = rt.handle().clone();
            let store_c = Arc::clone(&store);
            let overlay_c = Arc::clone(&overlay);
            let vpn_c = Arc::clone(&vpn);
            let cache_c = Arc::clone(&native_vpn_state);
            let tpl_cache_c = Arc::clone(&vpn_template_cache);
            let storage_dir_c = storage_dir_buf.clone();
            let fence_c = Arc::clone(&native_selection_fence);
            let last_key_c = Arc::clone(&last_applied_native_key);
            let acc_gen_c = Arc::clone(&account_generation);
            let vpn_active_c = Arc::clone(&vpn_active);
            let apply_lock_c = Arc::clone(&native_apply_lock);
            let control_w = Arc::downgrade(&control);
            control.set_vpn_topology_callback(Some(Arc::new(
                move |origin_account_id: String,
                      origin_conn_gen: u64,
                      payload: VpnTopologyPayload| {
                    let store_c = Arc::clone(&store_c);
                    let overlay_c = Arc::clone(&overlay_c);
                    let vpn_c = Arc::clone(&vpn_c);
                    let cache_c = Arc::clone(&cache_c);
                    let fence_c = Arc::clone(&fence_c);
                    let last_key_c = Arc::clone(&last_key_c);
                    let acc_gen_c = Arc::clone(&acc_gen_c);
                    let vpn_active_c = Arc::clone(&vpn_active_c);
                    let apply_lock_c = Arc::clone(&apply_lock_c);
                    let tpl_cache_c = Arc::clone(&tpl_cache_c);
                    let storage_dir_c = storage_dir_c.clone();
                    let control_w = Weak::clone(&control_w);
                    let expected_acc_gen = acc_gen_c.load(Ordering::SeqCst);
                    rt_handle.spawn(async move {
                        let _apply_guard = apply_lock_c.lock().await;
                        let Some(control_c) = control_w.upgrade() else {
                            return;
                        };
                        if acc_gen_c.load(Ordering::SeqCst) != expected_acc_gen
                            || !control_c
                                .is_ws_session_current(&origin_account_id, origin_conn_gen)
                        {
                            return;
                        }
                        let Some(acc) = store_c.active_account() else {
                            return;
                        };
                        if acc.id != origin_account_id || acc.is_invite_only {
                            return;
                        }
                        let raw_profile = payload
                            .profile
                            .clone()
                            .unwrap_or_else(default_vpn_user_profile_wire);
                        let profile = fence_incoming_native_profile(
                            &acc.id,
                            raw_profile,
                            &cache_c,
                            &fence_c,
                        );
                        let tpl_id = validate_template_id(&profile.template_preset)
                            .unwrap_or_else(|_| normalize_template_id(&profile.template_preset));
                        let preset = if tpl_id == NONE_TEMPLATE_ID {
                            TemplatePreset::None
                        } else {
                            TemplatePreset::Xboard
                        };
                        let cached_tpl = if preset == TemplatePreset::None {
                            None
                        } else {
                            let scope_tid = Some(payload.tenant_id.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .or(acc.tenant_id.as_deref());
                            let cache_key = build_vpn_template_cache_key(
                                &acc.server_url,
                                scope_tid,
                                &acc.id,
                                &tpl_id,
                            );
                            let mem_hit = {
                                let guard = tpl_cache_c.read();
                                guard.get(&cache_key).cloned()
                            };
                            let existing = match mem_hit {
                                Some(hit) => Some(hit),
                                None => match load_disk_vpn_template(&storage_dir_c, &cache_key) {
                                    Some(disk) => {
                                        tpl_cache_c
                                            .write()
                                            .insert(cache_key.clone(), disk.clone());
                                        Some(disk)
                                    }
                                    None => None,
                                },
                            };
                            let want_sha = payload
                                .template_id
                                .as_deref()
                                .map(normalize_template_id)
                                .is_none_or(|tid| tid == tpl_id)
                                .then_some(payload.template_sha256.as_deref())
                                .flatten();
                            let sha_ok = existing
                                .as_ref()
                                .zip(want_sha)
                                .is_some_and(|(t, w)| t.sha256.eq_ignore_ascii_case(w));
                            if want_sha.is_some() && !sha_ok {
                                match control_c
                                    .fetch_vpn_template(
                                        &acc,
                                        scope_tid,
                                        &tpl_id,
                                        existing.as_ref().map(|t| t.sha256.as_str()),
                                    )
                                    .await
                                {
                                    Ok(Some(val)) => {
                                        match parse_and_verify_vpn_template(&tpl_id, val) {
                                            Ok(parsed) => {
                                                save_disk_vpn_template(
                                                    &storage_dir_c,
                                                    &cache_key,
                                                    &parsed,
                                                );
                                                tpl_cache_c
                                                    .write()
                                                    .insert(cache_key, parsed.clone());
                                                Some(parsed)
                                            }
                                            Err(err) => {
                                                warn!(
                                                    %err,
                                                    template_id = %tpl_id,
                                                    "rejecting invalid VPN template payload from server push sync"
                                                );
                                                existing
                                            }
                                        }
                                    }
                                    _ => existing,
                                }
                            } else {
                                existing
                            }
                        };
                        let snapshot =
                            topology_payload_to_snapshot(&payload, &acc.server_url, &overlay_c);
                        let applied_key = build_applied_native_key(
                            &acc.id,
                            &snapshot,
                            &profile,
                            preset,
                            cached_tpl.as_ref().map(|t| t.sha256.as_str()),
                        );
                        let selections: HashMap<String, String> = profile
                            .group_selections
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        let custom_rules = profile.custom_rules.clone();
                        let mut stored_payload = payload;
                        stored_payload.profile = Some(profile.clone());

                        let has_external_sub = store_c
                            .vpn_config()
                            .compiled_profile_json
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty());

                        // P1-20: Only compile/apply into `VpnEngine` when VPN is actually active;
                        // when inactive, persist metadata & disk template only and drop in-memory
                        // template cache so OFF-state stays lean and `vpn_start_fd` reconciles!
                        if vpn_active_c.load(Ordering::SeqCst) && !has_external_sub {
                            let already_applied = last_key_c.read().as_ref() == Some(&applied_key);
                            if !already_applied {
                                if let Err(e) = vpn_c
                                    .apply_topology_with_template(
                                        snapshot.clone(),
                                        cached_tpl.as_ref(),
                                        &selections,
                                        &custom_rules,
                                        preset,
                                    )
                                    .await
                                {
                                    warn!(%e, "failed applying live rc:vpn.topology push");
                                } else {
                                    *last_key_c.write() = Some(applied_key);
                                }
                            }
                        } else if !vpn_active_c.load(Ordering::SeqCst) {
                            let mut tc = tpl_cache_c.write();
                            tc.clear();
                            tc.shrink_to_fit();
                        }

                        // Advance fence if server revision moved strictly forward for this account.
                        {
                            let mut fg = fence_c.write();
                            let should_advance = fg.as_ref().is_none_or(|f| {
                                f.account_id != acc.id || profile.revision > f.profile_revision
                            });
                            if should_advance {
                                *fg = Some(NativeSelectionFence {
                                    account_id: acc.id.clone(),
                                    profile_revision: profile.revision,
                                    group_selections: profile.group_selections.clone(),
                                });
                            }
                        }
                        *cache_c.write() = Some(CachedNativeVpnState {
                            account_id: acc.id,
                            payload: stored_payload,
                            snapshot,
                            profile,
                            preset,
                        });
                    });
                },
            )));
        }

        let ssh = SshManager::new(
            Arc::clone(&control),
            Arc::clone(&overlay),
            Arc::clone(&protector),
            Arc::clone(&event_cb),
        );
        #[cfg(feature = "rc-webrtc")]
        let rc = crate::rc::RcManager::new(Arc::clone(&event_cb));

        Ok(Self {
            rt,
            storage_dir: storage_dir_buf,
            os,
            memory_profile,
            store,
            auth,
            overlay,
            control,
            vpn,
            ssh,
            #[cfg(feature = "rc-webrtc")]
            rc,
            protector,
            tun_write_cb: RwLock::new(None),
            native_vpn_state,
            vpn_template_cache,
            native_selection_fence,
            last_applied_native_key,
            account_generation,
            vpn_active,
            vpn_lifecycle_epoch,
            native_apply_lock,
            vpn_profile_write_lock,
            subscriptions,
            game_boost,
            quickdrop,
            clipboard,
            event_cb,
            #[cfg(feature = "rc-webrtc")]
            control_paused_for_rc_host_gen: AtomicU64::new(0),
        })
    }

    pub(crate) fn set_tun_write_cb(&self, cb: Option<InboundPacketCb>) {
        *self.tun_write_cb.write() = cb.clone();
        self.overlay.set_inbound_packet_cb(cb);
    }

    pub(crate) fn set_ssh_data_cb(&self, cb: Option<SshDataCallback>) {
        self.ssh.set_data_callback(cb);
    }

    #[cfg(feature = "rc-webrtc")]
    pub(crate) fn set_rc_viewer_cb(&self, cb: Arc<dyn Fn(&[u8], u64, bool) + Send + Sync>) {
        self.rc.set_viewer_frame_cb(cb);
    }

    #[cfg(feature = "rc-webrtc")]
    pub(crate) fn set_rc_host_input_cb(&self, cb: Arc<dyn Fn(String) + Send + Sync>) {
        self.rc.set_host_input_cb(cb);
    }

    /// Start VPN on an OS TUN fd (`tun_fd >= 0`) OR iOS packet bridge (`tun_fd < 0` with `tun_write_cb`).
    pub(crate) fn vpn_start_fd(
        &self,
        tun_fd: i32,
        mtu: u16,
        vpn_config_json: Option<&str>,
    ) -> Result<()> {
        let cfg = match vpn_config_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => serde_json::from_str::<VpnStartConfig>(raw)?,
            None => self.store.vpn_config(),
        };
        let _ = self.store.set_vpn_config(cfg.clone());
        let mtu = if mtu == 0 { 1280 } else { mtu };

        let has_external_sub = cfg
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

        self.rt.block_on(async {
            // Serialize VPN lifecycle transitions with async topology/profile commits (P1-20).
            let _apply_guard = self.native_apply_lock.lock().await;

            // Bring up single-owner Agent WS + WireGuard/DERP overlay if an account is active.
            if let Some(acc) = self.store.active_account()
                && acc.agent_token.as_deref().is_some_and(|t| !t.is_empty())
                && !self.control.is_ws_connected()
            {
                if let Err(e) = self.control.connect_agent(&acc) {
                    warn!(%e, "vpn_start: could not start overlay control plane (continuing VPN)");
                }
            }

            if tun_fd >= 0 {
                // Duplicate `tun_fd` for BOTH `VpnEngine` (which owns and closes its fd on
                // `vpn_stop`) and `OverlayEngine`'s TUN writer so Android's `ParcelFileDescriptor`
                // retains sole `fdsan` ownership of the original `tun_fd` (preventing Android 16
                // `SIGABRT` when `vpn_stop` runs before `ParcelFileDescriptor.close()`).
                #[cfg(unix)]
                let vpn_tun_fd = {
                    let dup_fd = unsafe { libc::dup(tun_fd) };
                    if dup_fd < 0 {
                        return Err(MobileError::Io(std::io::Error::last_os_error()));
                    }
                    dup_fd
                };
                #[cfg(not(unix))]
                let vpn_tun_fd = tun_fd;

                self.install_overlay_tun_writer(tun_fd);
                if let Err(e) = self.vpn.start_tun_fd(vpn_tun_fd, mtu, cfg).await {
                    self.clear_overlay_tun_writer();
                    return Err(e);
                }
            } else {
                let write_cb = self.tun_write_cb.read().clone().ok_or_else(|| {
                    MobileError::InvalidArgument(
                        "tun_fd < 0 requires mh_mobile_vpn_set_write_callback first".into(),
                    )
                })?;
                self.overlay
                    .set_inbound_packet_cb(Some(Arc::clone(&write_cb)));
                self.vpn.start_packet_bridge(mtu, cfg, write_cb).await?;
            }

            // Advance authoritative native VPN activity flag & lifecycle epoch under
            // `native_apply_lock` and reconcile any cached native topology immediately (P1-20).
            self.vpn_active.store(true, Ordering::SeqCst);
            self.vpn_lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
            *self.last_applied_native_key.write() = None;
            if !has_external_sub {
                self.reapply_cached_native_topology_locked().await;
            }
            Ok(())
        })
    }

    fn install_overlay_tun_writer(&self, tun_fd: i32) {
        self.clear_overlay_tun_writer();
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let dup_fd = unsafe { libc::dup(tun_fd) };
            if dup_fd >= 0 {
                // Capture `Arc<OwnedFd>` inside the callback so concurrent teardown
                // (`set_inbound_packet_cb(None)`) never closes the descriptor while an
                // already-cloned inbound callback invocation is still writing to it.
                let owned_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(dup_fd) });
                let cb: InboundPacketCb = Arc::new(move |pkt: &[u8], _ip_ver: u8| {
                    if !pkt.is_empty() {
                        let _ = unsafe {
                            libc::write(
                                owned_fd.as_raw_fd(),
                                pkt.as_ptr() as *const libc::c_void,
                                pkt.len(),
                            )
                        };
                    }
                });
                self.overlay.set_inbound_packet_cb(Some(cb));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tun_fd;
        }
    }

    fn clear_overlay_tun_writer(&self) {
        // Dropping the last `Arc<OwnedFd>` inside `OverlayEngine` closes the dup'd FD safely.
        self.overlay.set_inbound_packet_cb(None);
    }

    pub(crate) fn vpn_stop(&self) {
        self.clear_overlay_tun_writer();
        self.rt.block_on(async {
            // Serialize stop with in-flight topology/profile commits and advance lifecycle epoch
            // so a completing HTTP sync can NEVER reinstall compiled runtime state after OFF (P1-20).
            let _apply_guard = self.native_apply_lock.lock().await;
            self.vpn_active.store(false, Ordering::SeqCst);
            self.vpn_lifecycle_epoch.fetch_add(1, Ordering::SeqCst);
            *self.last_applied_native_key.write() = None;
            {
                let mut tc = self.vpn_template_cache.write();
                tc.clear();
                tc.shrink_to_fit();
            }
            self.vpn.stop().await;
        });
    }

    fn is_account_session_current(&self, account_id: &str, expected_gen: u64) -> bool {
        is_account_session_current_parts(
            &self.store,
            &self.account_generation,
            account_id,
            expected_gen,
        )
    }

    /// Stop active RC host & viewer sessions and disarm RC-host control-WS auto-resume (P1-02).
    async fn stop_active_rc_sessions(&self) {
        #[cfg(feature = "rc-webrtc")]
        {
            self.control_paused_for_rc_host_gen
                .store(0, Ordering::SeqCst);
            self.rc.stop_host().await;
            self.rc.stop_viewer().await;
        }
    }

    fn clear_native_vpn_caches(&self) {
        *self.native_vpn_state.write() = None;
        *self.native_selection_fence.write() = None;
        *self.last_applied_native_key.write() = None;
        self.vpn_template_cache.write().clear();
        self.subscriptions.clear_in_memory();
        self.clipboard.clear();
        self.quickdrop.clear_ephemeral();
        // P1-18: Never leave the previous account's persisted compiled subscription profile intact.
        let _ = self.store.clear_compiled_vpn_profile();
    }

    /// Clear all per-account caches, persisted compiled subscription profile, AND running
    /// VPN engine profile state (caller must hold `self.native_apply_lock`) (P1-18).
    async fn clear_account_caches_and_vpn_profile_locked(&self) {
        self.clear_native_vpn_caches();
        let cleared_cfg = self
            .store
            .clear_compiled_vpn_profile()
            .unwrap_or_else(|_| {
                let mut c = self.store.vpn_config();
                c.compiled_profile_json = None;
                c
            });
        let _ = self.vpn.update_config(cleared_cfg).await;
    }

    fn highest_cached_profile_revision(&self, account_id: &str) -> u64 {
        let state_rev = self
            .native_vpn_state
            .read()
            .as_ref()
            .filter(|st| st.account_id == account_id)
            .map(|st| st.profile.revision)
            .unwrap_or(0);
        let fence_rev = self
            .native_selection_fence
            .read()
            .as_ref()
            .filter(|f| f.account_id == account_id)
            .map(|f| f.profile_revision)
            .unwrap_or(0);
        state_rev.max(fence_rev)
    }

    fn has_external_subscription(&self) -> bool {
        self.store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
    }

    pub(crate) fn vpn_rebind_network(&self, low_power: bool) {
        self.rt.block_on(async {
            self.overlay.rebind_network(low_power).await;
            self.control.rebind_network();
            self.vpn.rebind_network(low_power).await;
        });
    }

    pub(crate) fn vpn_push_packet(&self, packet: &[u8]) -> bool {
        self.vpn.push_tun_packet(packet)
    }

    pub(crate) fn ssh_write(&self, session_id: &str, data: &[u8]) -> Result<()> {
        self.ssh.write(session_id, data)
    }

    pub(crate) fn ssh_resize(&self, session_id: &str, cols: u16, rows: u16) -> Result<()> {
        self.ssh.resize(session_id, cols, rows)
    }

    pub(crate) fn ssh_close(&self, session_id: &str) -> Result<()> {
        self.ssh.close(session_id)
    }

    pub(crate) fn rc_host_push_h264(
        &self,
        annexb: &[u8],
        pts_us: u64,
        is_keyframe: bool,
    ) -> Result<bool> {
        #[cfg(feature = "rc-webrtc")]
        {
            Ok(self.rc.host_push_h264(annexb, pts_us, is_keyframe))
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            let _ = (annexb, pts_us, is_keyframe);
            Err(MobileError::NotSupported(
                "rc-webrtc feature is not enabled in this build".into(),
            ))
        }
    }

    pub(crate) fn rc_viewer_annotate(&self, annotate_json: &str) -> Result<()> {
        #[cfg(feature = "rc-webrtc")]
        {
            let cmd: AnnotateCommand = serde_json::from_str(annotate_json)?;
            self.rt.block_on(self.rc.viewer_annotate(cmd))
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            let _: AnnotateCommand = serde_json::from_str(annotate_json)?;
            Err(MobileError::NotSupported(
                "rc-webrtc feature is not enabled in this build".into(),
            ))
        }
    }

    pub(crate) fn rc_viewer_request_keyframe(&self) -> Result<bool> {
        #[cfg(feature = "rc-webrtc")]
        {
            Ok(self.rc.viewer_request_keyframe())
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            Err(MobileError::NotSupported(
                "rc-webrtc feature is not enabled in this build".into(),
            ))
        }
    }

    /// Dispatch a JSON-RPC method and always return a valid UTF-8 JSON envelope:
    /// `{ "ok": true, "result": ... }` or `{ "ok": false, "error": { "code", "message", ... } }`.
    pub(crate) fn invoke_json(&self, method: &str, params_json: &str) -> String {
        let params: Value = if params_json.trim().is_empty() {
            json!({})
        } else {
            match serde_json::from_str::<Value>(params_json) {
                Ok(v) => v,
                Err(e) => {
                    return MobileError::InvalidArgument(format!("invalid params_json: {e}"))
                        .to_json_envelope()
                        .to_string();
                }
            }
        };

        let result = self.rt.block_on(self.dispatch_rpc(method.trim(), params));
        let envelope = match result {
            Ok(val) => json!({ "ok": true, "result": val }),
            Err(err) => err.to_json_envelope(),
        };
        serde_json::to_string(&envelope).unwrap_or_else(|_| {
            r#"{"ok":false,"error":{"code":"json_error","message":"serialization failed"}}"#
                .to_string()
        })
    }

    async fn dispatch_rpc(&self, method: &str, params: Value) -> Result<Value> {
        match method {
            // ── Auth ──────────────────────────────────────────────────────
            "auth.start_device_login" => {
                #[derive(Deserialize)]
                struct P {
                    server_url: String,
                    #[serde(default)]
                    device_name: Option<String>,
                }
                let p: P = serde_json::from_value(params)?;
                let chal = self
                    .auth
                    .start_device_login(&p.server_url, p.device_name.as_deref())
                    .await?;
                Ok(serde_json::to_value(chal)?)
            }
            "auth.poll_device_login" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(default)]
                    login_id: Option<String>,
                    #[serde(default)]
                    device_code: Option<String>,
                }
                let p: P = serde_json::from_value(params)?;
                let key = p
                    .login_id
                    .as_deref()
                    .or(p.device_code.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MobileError::InvalidArgument("login_id or device_code is required".into())
                    })?;
                let prev_active = self.store.active_account_id();
                let res = self.auth.poll_device_login(key).await?;
                if self.store.active_account_id() != prev_active {
                    // P1-02, P1-18, P1-21: Tear down previous account's RC sessions, SSH,
                    // control transport, caches, and persisted/running VPN profile cleanly.
                    self.stop_active_rc_sessions().await;
                    self.ssh.close_all();
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                }
                Ok(serde_json::to_value(res)?)
            }
            "auth.list_accounts" => {
                let accounts = self.auth.list_accounts();
                Ok(json!({ "accounts": accounts }))
            }
            "auth.get_active_account" => {
                let account = self.auth.get_active_account();
                Ok(json!({ "account": account }))
            }
            "auth.switch_account" => {
                #[derive(Deserialize)]
                struct P {
                    account_id: String,
                }
                let p: P = serde_json::from_value(params)?;
                let was_connected = self.control.is_ws_connected();
                self.stop_active_rc_sessions().await;
                self.ssh.close_all();
                let summary = {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                    self.auth.switch_account(&p.account_id)?
                };
                if was_connected && let Some(acc) = self.store.active_account() {
                    let _ = self.control.connect_agent(&acc);
                }
                Ok(json!({ "account": summary }))
            }
            "auth.sign_out" => {
                #[derive(Deserialize, Default)]
                struct P {
                    #[serde(default)]
                    account_id: Option<String>,
                }
                let p: P = serde_json::from_value(params)?;
                let signing_out_active =
                    p.account_id.is_none() || p.account_id == self.store.active_account_id();
                if signing_out_active {
                    self.stop_active_rc_sessions().await;
                    self.ssh.close_all();
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                }
                let res = self.auth.sign_out(p.account_id.as_deref()).await?;
                if signing_out_active {
                    self.stop_active_rc_sessions().await;
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                }
                Ok(serde_json::to_value(res)?)
            }

            // ── Temporary Device Invites ──────────────────────────────────
            "invite.preview" => {
                #[derive(Deserialize)]
                struct P {
                    server_url: String,
                    code: String,
                }
                let p: P = serde_json::from_value(params)?;
                let prev = self.auth.preview_invite(&p.server_url, &p.code).await?;
                Ok(serde_json::to_value(prev)?)
            }
            "invite.redeem" => {
                #[derive(Deserialize)]
                struct P {
                    server_url: String,
                    code: String,
                    #[serde(default)]
                    device_name: Option<String>,
                    #[serde(default)]
                    attach_token: Option<String>,
                    #[serde(default)]
                    features: Option<meshharbor_remote_control::models::DeviceAccessFeatures>,
                }
                let p: P = serde_json::from_value(params)?;
                let prev_active = self.store.active_account_id();
                let res = self
                    .auth
                    .redeem_invite(
                        &p.server_url,
                        &p.code,
                        p.device_name.as_deref(),
                        p.attach_token.as_deref(),
                        p.features,
                    )
                    .await?;
                if self.store.active_account_id() != prev_active {
                    // P1-02, P1-18, P1-21: Tear down prior account's sessions & transport.
                    self.stop_active_rc_sessions().await;
                    self.ssh.close_all();
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                }
                Ok(serde_json::to_value(res)?)
            }
            "invite.status" => self.auth.invite_status().await,
            "invite.leave" => {
                #[derive(Deserialize)]
                struct P {
                    invite_id: String,
                }
                let p: P = serde_json::from_value(params)?;
                let res = self.auth.leave_invite(&p.invite_id).await?;
                if res
                    .get("device_removed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    self.stop_active_rc_sessions().await;
                    self.ssh.close_all();
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_account_caches_and_vpn_profile_locked().await;
                }
                Ok(res)
            }

            // ── Fleet & Overlay Control Plane ─────────────────────────────
            "fleet.devices" => {
                let acc = self.require_active_account()?;
                let filter: DeviceListFilterParams =
                    serde_json::from_value(params).unwrap_or_default();
                self.control.list_devices(&acc, &filter).await
            }
            "fleet.services" => {
                let acc = self.require_active_account()?;
                let scope = params.get("scope").and_then(Value::as_str);
                self.control.list_services(&acc, scope).await
            }
            "fleet.exit_nodes" => {
                let acc = self.require_active_account()?;
                self.control.list_exit_nodes(&acc).await
            }
            "fleet.gpu" => {
                let acc = self.require_active_account()?;
                let scope = params.get("scope").and_then(Value::as_str);
                self.control.list_gpu_fleet(&acc, scope).await
            }
            "overlay.connect" => {
                let acc = self.require_active_account()?;
                #[cfg(feature = "rc-webrtc")]
                self.control_paused_for_rc_host_gen
                    .store(0, Ordering::SeqCst);
                self.control.connect_agent(&acc)?;
                Ok(json!({ "started": true, "wg_public_key": self.overlay.public_key_b64() }))
            }
            "overlay.disconnect" => {
                // P1-21: Disarm any pending RC-host control WS auto-reconnect on explicit disconnect.
                #[cfg(feature = "rc-webrtc")]
                self.control_paused_for_rc_host_gen
                    .store(0, Ordering::SeqCst);
                self.control.disconnect_agent();
                Ok(json!({ "stopped": true }))
            }

            // ── VPN, Subscriptions & Proxies ──────────────────────────────
            "vpn.status" => {
                let mut snap = self.vpn.status_snapshot();
                let ov = self.overlay.telemetry_snapshot();
                if snap.self_overlay_ip.is_none() {
                    snap.self_overlay_ip = ov.self_overlay_ip;
                }
                snap.mesh_peers_online = ov.mesh_peers_online;
                snap.derp_connected = ov.derp_connected;
                snap.tx_bytes = snap.tx_bytes.saturating_add(ov.tx_bytes);
                snap.rx_bytes = snap.rx_bytes.saturating_add(ov.rx_bytes);
                if snap.last_error.is_none() {
                    snap.last_error = ov.last_error;
                }
                // Side-effect-free lightweight enrichment: avoids serializing full group/outbound
                // JSON trees or taking write locks on 1s mobile telemetry polls (CodexDesign-4 P1.8).
                self.enrich_native_status_snapshot_fast(&mut snap);
                Ok(serde_json::to_value(snap)?)
            }
            "vpn.set_route_mode" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(alias = "mode")]
                    route_mode: String,
                }
                let p: P = serde_json::from_value(params)?;
                let (mode, mode_wire) = match p.route_mode.trim().to_ascii_lowercase().as_str() {
                    "rule" => (crate::types::RouteMode::Rule, "rule"),
                    "global" => (crate::types::RouteMode::Global, "global"),
                    "direct" => (crate::types::RouteMode::Direct, "direct"),
                    other => {
                        return Err(MobileError::InvalidArgument(format!(
                            "invalid route_mode '{other}' (expected 'rule', 'global', or 'direct')"
                        )));
                    }
                };
                let changed = {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    let changed = self.vpn.set_route_mode(mode)?;
                    let mut cfg = self.store.vpn_config();
                    cfg.route_mode = mode;
                    self.store.set_vpn_config(cfg)?;
                    changed
                };
                Ok(json!({
                    "ok": true,
                    "route_mode": mode_wire,
                    "changed": changed,
                }))
            }
            "vpn.update_config" => {
                let cfg: VpnStartConfig = serde_json::from_value(params)?;
                let has_external_sub = cfg
                    .compiled_profile_json
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.vpn.update_config(cfg.clone()).await?;
                    self.store.set_vpn_config(cfg)?;
                    *self.last_applied_native_key.write() = None;
                }
                if !has_external_sub {
                    self.reapply_cached_native_topology_if_present().await;
                }
                Ok(json!({ "updated": true }))
            }
            "vpn.sync_topology" => self.rpc_vpn_sync_topology(params).await,
            "vpn.list_templates" => self.rpc_vpn_list_templates(params).await,
            "vpn.get_template" => self.rpc_vpn_get_template(params).await,
            "vpn.select_group_member" => self.rpc_vpn_select_group_member(params).await,
            "vpn.select_template_group" => self.rpc_vpn_select_template_group(params).await,
            "vpn.set_template_preset" => self.rpc_vpn_set_template_preset(params).await,
            "vpn.gateway_get" => self.rpc_vpn_gateway_get(params).await,
            "vpn.gateway_update" => self.rpc_vpn_gateway_update(params).await,
            "vpn.gateway_probe" => self.rpc_vpn_gateway_probe(params).await,
            "vpn.subscriptions_list" => self.rpc_vpn_subscriptions_list().await,
            "vpn.subscriptions_sync" => self.rpc_vpn_subscriptions_sync(params).await,
            "vpn.subscriptions_select" => self.rpc_vpn_subscriptions_select(params).await,
            "vpn.subscriptions_upsert" => self.rpc_vpn_subscriptions_upsert(params).await,
            "vpn.subscriptions_remove" => self.rpc_vpn_subscriptions_remove(params).await,
            "vpn.game_boost_get" => self.rpc_vpn_game_boost_get().await,
            "vpn.game_boost_set" => self.rpc_vpn_game_boost_set(params).await,

            // ── Standalone Sharing & Invitations (M3) ─────────────────────
            "shares.list" => self.rpc_shares_list(params).await,
            "shares.create" => self.rpc_shares_create(params).await,
            "shares.revoke" => self.rpc_shares_revoke(params).await,
            "shares.invites_list" => self.rpc_shares_invites_list(params).await,
            "shares.invites_create" => self.rpc_shares_invites_create(params).await,
            "shares.invites_revoke" => self.rpc_shares_invites_revoke(params).await,

            // ── Quick Drop (M9) ───────────────────────────────────────────
            "quickdrop.config_get" => self.rpc_quickdrop_config_get().await,
            "quickdrop.config_set" => self.rpc_quickdrop_config_set(params).await,
            "quickdrop.send" => self.rpc_quickdrop_send(params).await,
            "quickdrop.status" => self.rpc_quickdrop_status(params).await,
            "quickdrop.respond" => self.rpc_quickdrop_respond(params).await,
            "quickdrop.cancel" => self.rpc_quickdrop_cancel(params).await,
            "quickdrop.resume_chunks" => self.rpc_quickdrop_resume_chunks(params).await,

            // ── Universal Encrypted Clipboard (M15, single toggle) ────────
            "clipboard.config_get" => self.rpc_clipboard_config_get().await,
            "clipboard.config_set" => self.rpc_clipboard_config_set(params).await,
            "clipboard.push" => self.rpc_clipboard_push(params).await,
            "clipboard.history" => self.rpc_clipboard_history(params).await,
            "clipboard.pull_latest" => self.rpc_clipboard_pull_latest().await,
            "clipboard.clear" => self.rpc_clipboard_clear().await,

            // ── Wake-on-LAN & Safe Power Control (M16) ────────────────────
            "wol.wake" => self.rpc_wol_wake(params).await,
            "devices.power" => self.rpc_devices_power(params).await,
            "vpn.import_subscription" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(default, alias = "raw")]
                    input: Option<String>,
                    #[serde(default)]
                    url: Option<String>,
                }
                let p: P = serde_json::from_value(params)?;
                let raw_sub = if let Some(input) = p.input.filter(|s| !s.trim().is_empty()) {
                    input
                } else if let Some(url) = p.url.filter(|s| !s.trim().is_empty()) {
                    let resp = self.auth.http().get(url.trim()).send().await?;
                    if !resp.status().is_success() {
                        return Err(MobileError::Network(format!(
                            "subscription fetch failed (HTTP {})",
                            resp.status().as_u16()
                        )));
                    }
                    resp.text().await?
                } else {
                    return Err(MobileError::InvalidArgument(
                        "provide either 'input' or 'url' for subscription import".into(),
                    ));
                };
                let compiled_json = VpnEngine::parse_and_compile_subscription(&raw_sub)?;
                let parsed: Value = serde_json::from_str(&compiled_json)
                    .unwrap_or_else(|_| json!({ "compiled_json": compiled_json }));
                Ok(parsed)
            }
            "vpn.list_proxies" => {
                let proxies = self.vpn.list_groups_and_outbounds();
                let exits = self.overlay.list_approved_exit_nodes();
                Ok(json!({
                    "proxies": proxies,
                    "approved_exit_nodes": exits,
                }))
            }
            "vpn.probe_group" => {
                #[derive(Deserialize)]
                struct P {
                    #[serde(alias = "group")]
                    group_name: String,
                }
                let p: P = serde_json::from_value(params)?;
                let latencies = self.vpn.probe_group_latencies(&p.group_name).await?;
                Ok(json!({
                    "group_name": p.group_name,
                    "latencies": latencies,
                }))
            }
            "vpn.start_packet_bridge" => {
                #[derive(Deserialize, Default)]
                struct P {
                    #[serde(default)]
                    mtu: Option<u16>,
                    #[serde(default)]
                    config: Option<VpnStartConfig>,
                }
                let p: P = serde_json::from_value(params)?;
                let cfg = p.config.unwrap_or_else(|| self.store.vpn_config());
                let _ = self.store.set_vpn_config(cfg.clone());
                let mtu = p.mtu.unwrap_or(1280).max(576);
                let write_cb = self.tun_write_cb.read().clone().ok_or_else(|| {
                    MobileError::InvalidArgument(
                        "packet bridge requires mh_mobile_vpn_set_write_callback first".into(),
                    )
                })?;
                if let Some(acc) = self.store.active_account()
                    && acc.agent_token.as_deref().is_some_and(|t| !t.is_empty())
                    && !self.control.is_ws_connected()
                {
                    let _ = self.control.connect_agent(&acc);
                }
                let has_external_sub = cfg
                    .compiled_profile_json
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                self.overlay
                    .set_inbound_packet_cb(Some(Arc::clone(&write_cb)));
                self.vpn.start_packet_bridge(mtu, cfg, write_cb).await?;
                *self.last_applied_native_key.write() = None;
                if !has_external_sub {
                    self.reapply_cached_native_topology_if_present().await;
                }
                Ok(json!({ "started": true, "mtu": mtu }))
            }

            // ── Built-in Passwordless SSH & SFTP ──────────────────────────
            "ssh.connect" => {
                let acc = self.require_active_account()?;
                let p: SshConnectParams = serde_json::from_value(params)?;
                let info = self.ssh.connect(&acc, p).await?;
                Ok(serde_json::to_value(info)?)
            }
            "sftp.upload" => {
                let acc = self.require_active_account()?;
                let p: SftpUploadParams = serde_json::from_value(params)?;
                let res = crate::sftp::upload_file(
                    &self.control,
                    &self.overlay,
                    &self.protector,
                    &acc,
                    p,
                )
                .await?;
                Ok(serde_json::to_value(res)?)
            }
            "sftp.list_dir" => {
                let acc = self.require_active_account()?;
                let p: SftpListDirParams = serde_json::from_value(params)?;
                let res =
                    crate::sftp::list_dir(&self.control, &self.overlay, &self.protector, &acc, p)
                        .await?;
                Ok(serde_json::to_value(res)?)
            }
            "sftp.download" => {
                let acc = self.require_active_account()?;
                let p: SftpDownloadParams = serde_json::from_value(params)?;
                let res = crate::sftp::download_file(
                    &self.control,
                    &self.overlay,
                    &self.protector,
                    &acc,
                    p,
                )
                .await?;
                Ok(serde_json::to_value(res)?)
            }

            // ── Remote Control / View-Only Viewer (`rc-webrtc`) ───────────
            "rc.start_host" => self.rpc_rc_start_host(params).await,
            "rc.stop_host" => self.rpc_rc_stop_host().await,
            "rc.start_viewer" => self.rpc_rc_start_viewer(params).await,
            "rc.stop_viewer" => self.rpc_rc_stop_viewer(params).await,
            "rc.viewer_request_keyframe" => self.rpc_rc_viewer_request_keyframe().await,
            "rc.respond_host_consent" => self.rpc_rc_respond_host_consent(params).await,

            other => Err(MobileError::InvalidArgument(format!(
                "unknown JSON-RPC method '{other}'"
            ))),
        }
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_start_host(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            server_url: Option<String>,
            #[serde(default)]
            agent_token: Option<String>,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            device_name: Option<String>,
            #[serde(default = "default_host_width")]
            width_px: u32,
            #[serde(default = "default_host_height")]
            height_px: u32,
            #[serde(default)]
            allow_input: bool,
        }
        fn default_host_width() -> u32 {
            1080
        }
        fn default_host_height() -> u32 {
            1920
        }

        let p: P = serde_json::from_value(params)?;
        let active = self.store.active_account();
        let server_url = p
            .server_url
            .or_else(|| active.as_ref().map(|a| a.server_url.clone()))
            .ok_or_else(|| MobileError::Auth("missing server_url / active account".into()))?;
        let agent_token = p
            .agent_token
            .or_else(|| active.as_ref().and_then(|a| a.agent_token.clone()))
            .ok_or_else(|| MobileError::Auth("missing agent_token for rc.start_host".into()))?;
        let tenant_id = p
            .tenant_id
            .or_else(|| active.as_ref().and_then(|a| a.tenant_id.clone()))
            .ok_or_else(|| MobileError::Auth("missing tenant_id for rc.start_host".into()))?;
        let device_name = p
            .device_name
            .or_else(|| active.as_ref().map(|a| a.device_name.clone()))
            .unwrap_or_else(|| "Mobile Device".into());

        // Enforce single-owner `role=agent` WS slot by yielding control WS while RC host runs.
        // Record the pause `control_gen` so an explicit `overlay.disconnect` disarms auto-resume (P1-21).
        if let Some(paused_gen) = self.control.pause_agent_ws_keep_overlay_with_gen() {
            self.control_paused_for_rc_host_gen
                .store(paused_gen, Ordering::SeqCst);
        }

        // iOS MUST NEVER enable remote input regardless of caller input.
        let allow_input = matches!(self.os, MobileOs::Android) && p.allow_input;
        let cfg = RcHostConfig {
            os: self.os,
            width_px: p.width_px.max(16),
            height_px: p.height_px.max(16),
            allow_input,
        };
        if let Err(e) = self
            .rc
            .start_host(server_url, agent_token, tenant_id, device_name, cfg)
            .await
        {
            let paused_gen = self.control_paused_for_rc_host_gen.swap(0, Ordering::SeqCst);
            if paused_gen != 0
                && self.control.control_generation() == paused_gen
                && let Some(acc) = self.store.active_account()
            {
                let _ = self.control.connect_agent(&acc);
            }
            return Err(e);
        }
        Ok(json!({ "started": true, "allow_input": allow_input }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_start_host(&self, _params: Value) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_stop_host(&self) -> Result<Value> {
        self.rc.stop_host().await;
        let paused_gen = self.control_paused_for_rc_host_gen.swap(0, Ordering::SeqCst);
        if paused_gen != 0
            && self.control.control_generation() == paused_gen
            && let Some(acc) = self.store.active_account()
        {
            let _ = self.control.connect_agent(&acc);
        }
        Ok(json!({ "stopped": true }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_stop_host(&self) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_start_viewer(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            target_agent_id: String,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            server_url: Option<String>,
            #[serde(default)]
            user_access_token: Option<String>,
            #[serde(default)]
            audio_enabled: bool,
            #[serde(default)]
            share_grant_id: Option<String>,
        }
        let p: P = serde_json::from_value(params)?;
        let active = self.store.active_account();
        let server_url = p
            .server_url
            .or_else(|| active.as_ref().map(|a| a.server_url.clone()))
            .ok_or_else(|| MobileError::Auth("missing server_url / active account".into()))?;
        let user_access_token = p
            .user_access_token
            .or_else(|| active.as_ref().and_then(|a| a.user_access_token.clone()))
            .ok_or_else(|| {
                MobileError::Auth("rc.start_viewer requires a personal user session".into())
            })?;
        let tenant_id = p
            .tenant_id
            .or_else(|| active.as_ref().and_then(|a| a.tenant_id.clone()))
            .ok_or_else(|| MobileError::Auth("missing tenant_id for rc.start_viewer".into()))?;

        let cfg = RcViewerConfig {
            server_url,
            user_access_token,
            tenant_id,
            target_agent_id: p.target_agent_id,
            audio_enabled: p.audio_enabled,
            share_grant_id: p
                .share_grant_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        };
        let session_id = self.rc.start_viewer(cfg).await?;
        Ok(json!({ "session_id": session_id }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_start_viewer(&self, _params: Value) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_stop_viewer(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            session_id: Option<String>,
        }
        let p: P = if params.is_null() {
            P::default()
        } else {
            serde_json::from_value(params)?
        };
        match self.rc.stop_viewer_session(p.session_id.as_deref()).await {
            StopViewerOutcome::Stopped { session_id } => {
                let mut out = json!({ "ok": true, "stopped": true });
                if let Some(sid) = session_id {
                    out["session_id"] = json!(sid);
                }
                Ok(out)
            }
            StopViewerOutcome::SessionMismatch { active_session_id } => Ok(json!({
                "ok": true,
                "stopped": false,
                "reason": "session_mismatch",
                "active_session_id": active_session_id,
            })),
            StopViewerOutcome::NotRunning => Ok(json!({
                "ok": true,
                "stopped": false,
                "reason": "not_running",
            })),
        }
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_stop_viewer(&self, _params: Value) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_viewer_request_keyframe(&self) -> Result<Value> {
        let requested = self.rc.viewer_request_keyframe();
        Ok(json!({ "requested": requested }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_viewer_request_keyframe(&self) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    #[cfg(feature = "rc-webrtc")]
    async fn rpc_rc_respond_host_consent(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            session_id: String,
            granted: bool,
        }
        let p: P = serde_json::from_value(params)?;
        self.rc
            .respond_host_consent(p.session_id, p.granted)
            .await?;
        Ok(json!({ "ok": true }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_respond_host_consent(&self, _params: Value) -> Result<Value> {
        Err(MobileError::NotSupported(
            "rc-webrtc feature is not enabled in this build".into(),
        ))
    }

    async fn ensure_vpn_template_cached(
        &self,
        acc: &crate::types::AccountProfile,
        tenant_id: Option<&str>,
        raw_template_id: &str,
        expected_sha256: Option<&str>,
        force_sync: bool,
    ) -> Option<VpnTemplatePayload> {
        let id = match validate_template_id(raw_template_id) {
            Ok(id) => id,
            Err(err) => {
                warn!(%err, raw_template_id, "rejecting invalid VPN template_id");
                return None;
            }
        };
        if id == NONE_TEMPLATE_ID {
            return None;
        }
        let scope_tid = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                acc.tenant_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let cache_key = build_vpn_template_cache_key(&acc.server_url, scope_tid, &acc.id, &id);

        // Drop the `RwLockReadGuard` before disk I/O and any `.write()` acquisition
        // so a cold-memory + warm-disk hit can NEVER deadlock on `parking_lot::RwLock`.
        let mem_hit = {
            let guard = self.vpn_template_cache.read();
            guard.get(&cache_key).cloned()
        };
        let cached = match mem_hit {
            Some(hit) => Some(hit),
            None => match load_disk_vpn_template(&self.storage_dir, &cache_key) {
                Some(disk) => {
                    self.vpn_template_cache
                        .write()
                        .insert(cache_key.clone(), disk.clone());
                    Some(disk)
                }
                None => None,
            },
        };

        let sha_matches = cached
            .as_ref()
            .zip(expected_sha256)
            .is_some_and(|(t, want)| t.sha256.eq_ignore_ascii_case(want));
        let should_fetch = force_sync
            || cached.is_none()
            || (expected_sha256.is_some() && !sha_matches);

        if should_fetch {
            let etag = if force_sync {
                None
            } else {
                cached.as_ref().map(|t| t.sha256.as_str())
            };
            match self
                .control
                .fetch_vpn_template(acc, scope_tid, &id, etag)
                .await
            {
                Ok(None) => return cached, // HTTP 304 Not Modified
                Ok(Some(val)) => match parse_and_verify_vpn_template(&id, val) {
                    Ok(parsed) => {
                        save_disk_vpn_template(&self.storage_dir, &cache_key, &parsed);
                        self.vpn_template_cache
                            .write()
                            .insert(cache_key, parsed.clone());
                        return Some(parsed);
                    }
                    Err(err) => {
                        warn!(
                            %err,
                            template_id = %id,
                            "rejecting downloaded VPN template that failed integrity verification"
                        );
                    }
                },
                Err(err) => {
                    debug!(%err, template_id = %id, "server VPN template fetch failed; keeping cache/fallback");
                }
            }
        }
        cached
    }

    async fn reapply_cached_native_topology_if_present(&self) {
        let _apply_guard = self.native_apply_lock.lock().await;
        if self.vpn_lifecycle_epoch.load(Ordering::SeqCst) > 0
            && !self.vpn_active.load(Ordering::SeqCst)
        {
            return;
        }
        self.reapply_cached_native_topology_locked().await;
    }

    async fn reapply_cached_native_topology_locked(&self) {
        let has_external_sub = self
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_external_sub {
            return;
        }
        let active_acc = self.store.active_account();
        let active_id = active_acc.as_ref().map(|a| a.id.as_str());
        let cached = self.native_vpn_state.read().clone();
        if let Some(st) = cached
            && active_id == Some(st.account_id.as_str())
        {
            let tpl = if st.preset == TemplatePreset::None {
                None
            } else if let Some(ref acc) = active_acc {
                let tid = validate_template_id(&st.profile.template_preset)
                    .unwrap_or_else(|_| normalize_template_id(&st.profile.template_preset));
                let scope_tid = Some(st.payload.tenant_id.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or(acc.tenant_id.as_deref());
                let cache_key =
                    build_vpn_template_cache_key(&acc.server_url, scope_tid, &acc.id, &tid);
                let mem_hit = {
                    let guard = self.vpn_template_cache.read();
                    guard.get(&cache_key).cloned()
                };
                match mem_hit {
                    Some(hit) => Some(hit),
                    None => match load_disk_vpn_template(&self.storage_dir, &cache_key) {
                        Some(disk) => {
                            self.vpn_template_cache
                                .write()
                                .insert(cache_key, disk.clone());
                            Some(disk)
                        }
                        None => None,
                    },
                }
            } else {
                None
            };
            let applied_key = build_applied_native_key(
                &st.account_id,
                &st.snapshot,
                &st.profile,
                st.preset,
                tpl.as_ref().map(|t| t.sha256.as_str()),
            );
            if self.last_applied_native_key.read().as_ref() == Some(&applied_key) {
                return;
            }
            let selections: HashMap<String, String> = st
                .profile
                .group_selections
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if let Err(e) = self
                .vpn
                .apply_topology_with_template(
                    st.snapshot,
                    tpl.as_ref(),
                    &selections,
                    &st.profile.custom_rules,
                    st.preset,
                )
                .await
            {
                warn!(%e, "failed re-applying cached native Smart Mesh VPN topology");
            } else {
                *self.last_applied_native_key.write() = Some(applied_key);
            }
        }
    }

    async fn fetch_latest_server_profile(
        &self,
        acc: &crate::types::AccountProfile,
        tenant_id: Option<&str>,
    ) -> Result<VpnUserProfileWire> {
        match self.control.fetch_vpn_profile(acc, tenant_id).await {
            Ok(val) => serde_json::from_value::<VpnUserProfileWire>(val).map_err(|e| {
                MobileError::Protocol(format!("invalid VPN profile payload JSON: {e}"))
            }),
            Err(_) => {
                let raw_val = self.control.fetch_vpn_topology(acc, tenant_id).await?;
                let payload: VpnTopologyPayload = serde_json::from_value(raw_val).map_err(|e| {
                    MobileError::Protocol(format!("invalid VPN topology payload JSON: {e}"))
                })?;
                Ok(payload
                    .profile
                    .unwrap_or_else(default_vpn_user_profile_wire))
            }
        }
    }

    async fn fetch_and_apply_topology(
        &self,
        acc: &crate::types::AccountProfile,
        tenant_id: Option<&str>,
        apply_native_profile: bool,
        only_if_vpn_active: bool,
    ) -> Result<(CachedNativeVpnState, bool)> {
        let start_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let start_vpn_active = self.vpn_active.load(Ordering::SeqCst);
        let start_vpn_epoch = self.vpn_lifecycle_epoch.load(Ordering::SeqCst);
        let raw_val = if acc
            .user_access_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
        {
            self.control.fetch_vpn_topology(acc, tenant_id).await?
        } else {
            self.control.fetch_agent_self_vpn_topology(acc).await?
        };
        let mut payload: VpnTopologyPayload = serde_json::from_value(raw_val).map_err(|e| {
            MobileError::Protocol(format!("invalid VPN topology payload JSON: {e}"))
        })?;

        let _apply_guard = self.native_apply_lock.lock().await;
        if self.account_generation.load(Ordering::SeqCst) != start_acc_gen
            || self.store.active_account_id().as_deref() != Some(acc.id.as_str())
        {
            return Err(MobileError::Auth(
                "active account changed during VPN topology sync".into(),
            ));
        }

        let raw_profile = payload
            .profile
            .clone()
            .unwrap_or_else(default_vpn_user_profile_wire);
        let profile = fence_incoming_native_profile(
            &acc.id,
            raw_profile,
            &self.native_vpn_state,
            &self.native_selection_fence,
        );
        payload.profile = Some(profile.clone());

        let tpl_id = validate_template_id(&profile.template_preset)
            .unwrap_or_else(|_| normalize_template_id(&profile.template_preset));
        let preset = if tpl_id == NONE_TEMPLATE_ID {
            TemplatePreset::None
        } else {
            TemplatePreset::Xboard
        };
        let expected_sha = payload
            .template_id
            .as_deref()
            .map(normalize_template_id)
            .is_none_or(|tid| tid == tpl_id)
            .then_some(payload.template_sha256.as_deref())
            .flatten();
        let tpl = if preset == TemplatePreset::None {
            None
        } else {
            self.ensure_vpn_template_cached(
                acc,
                tenant_id.or(Some(payload.tenant_id.as_str())),
                &tpl_id,
                expected_sha,
                false,
            )
            .await
        };
        let snapshot = topology_payload_to_snapshot(&payload, &acc.server_url, &self.overlay);
        let applied_key = build_applied_native_key(
            &acc.id,
            &snapshot,
            &profile,
            preset,
            tpl.as_ref().map(|t| t.sha256.as_str()),
        );

        let has_external_sub = self
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        // P1-20: Revalidate authoritative VPN activity & lifecycle epoch at commit time
        // under `native_apply_lock` so:
        // - ON -> OFF mid-fetch NEVER installs compiled runtime state after `vpn_stop`!
        // - OFF -> ON mid-fetch IMMEDIATELY compiles & applies the newly fetched topology!
        let cur_vpn_active = self.vpn_active.load(Ordering::SeqCst);
        let cur_vpn_epoch = self.vpn_lifecycle_epoch.load(Ordering::SeqCst);
        let transitioned_off_to_on =
            !start_vpn_active && cur_vpn_active && cur_vpn_epoch != start_vpn_epoch;
        let should_apply = if has_external_sub {
            false
        } else if only_if_vpn_active {
            cur_vpn_active && (apply_native_profile || transitioned_off_to_on)
        } else if cur_vpn_epoch > 0 && !cur_vpn_active {
            false
        } else {
            apply_native_profile || transitioned_off_to_on
        };

        if should_apply {
            let already_applied = self.last_applied_native_key.read().as_ref() == Some(&applied_key);
            if !already_applied {
                let selections: HashMap<String, String> = profile
                    .group_selections
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                self.vpn
                    .apply_topology_with_template(
                        snapshot.clone(),
                        tpl.as_ref(),
                        &selections,
                        &profile.custom_rules,
                        preset,
                    )
                    .await?;
                *self.last_applied_native_key.write() = Some(applied_key);
            }
        } else {
            // When VPN is OFF, templates are persisted to disk by `ensure_vpn_template_cached`;
            // release in-memory template copies to keep idle RAM minimal.
            let mut tc = self.vpn_template_cache.write();
            tc.clear();
            tc.shrink_to_fit();
        }

        {
            let mut fg = self.native_selection_fence.write();
            let should_advance = fg
                .as_ref()
                .is_none_or(|f| f.account_id != acc.id || profile.revision > f.profile_revision);
            if should_advance {
                *fg = Some(NativeSelectionFence {
                    account_id: acc.id.clone(),
                    profile_revision: profile.revision,
                    group_selections: profile.group_selections.clone(),
                });
            }
        }

        let cached = CachedNativeVpnState {
            account_id: acc.id.clone(),
            payload,
            snapshot,
            profile,
            preset,
        };
        *self.native_vpn_state.write() = Some(cached.clone());
        Ok((cached, should_apply))
    }

    async fn rpc_vpn_list_templates(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
        }
        let p: P = serde_json::from_value(params).unwrap_or_default();
        let acc = self.require_active_account()?;
        self.control
            .fetch_vpn_templates(&acc, p.tenant_id.as_deref())
            .await
    }

    async fn rpc_vpn_get_template(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(alias = "id")]
            template_id: String,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            force: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let id = validate_template_id(&p.template_id).map_err(MobileError::InvalidArgument)?;
        if id == NONE_TEMPLATE_ID {
            let none_tpl = meshharbor_vpn_core::templates::builtin_none_template();
            return Ok(serde_json::to_value(none_tpl).unwrap_or_else(|_| json!({})));
        }
        let tpl = self
            .ensure_vpn_template_cached(&acc, p.tenant_id.as_deref(), &id, None, p.force)
            .await
            .ok_or_else(|| {
                MobileError::Network(format!("failed downloading VPN template '{id}'"))
            })?;
        Ok(serde_json::to_value(tpl).unwrap_or_else(|_| json!({})))
    }

    async fn rpc_vpn_sync_topology(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            apply_native_profile: Option<bool>,
            #[serde(default)]
            apply: Option<bool>,
            #[serde(default)]
            only_if_vpn_active: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let requested_apply = p.apply_native_profile.or(p.apply).unwrap_or(true);
        let (cached, applied_native) = self
            .fetch_and_apply_topology(
                &acc,
                p.tenant_id.as_deref(),
                requested_apply,
                p.only_if_vpn_active,
            )
            .await?;

        let proxies = self.vpn.list_groups_and_outbounds();
        let mut status = self.vpn.status_snapshot();
        self.enrich_native_status_snapshot(&mut status, &proxies);
        let template_wire = validate_template_id(&cached.profile.template_preset)
            .unwrap_or_else(|_| template_preset_wire(cached.preset).to_string());
        Ok(json!({
            "topology": redact_topology_for_ui(&cached.payload),
            "profile": cached.profile,
            "template_preset": template_wire,
            "applied_native_profile": applied_native,
            "groups": proxies.get("groups").cloned().unwrap_or_else(|| json!([])),
            "selected_paths": proxies.get("selected_paths").cloned().unwrap_or_else(|| json!([])),
            "proxies": proxies,
            "active_path": status.active_path,
            "active_exit_or_proxy": status.active_exit_or_proxy,
        }))
    }

    /// Instant local-only policy-group switch (NO control-plane HTTP call, NO `update_config`,
    /// NO Fake-IP wipe). Serialized under `native_apply_lock` and fenced by `profile_revision`
    /// so delayed `rc:vpn.topology` pushes NEVER clobber newer selections; bumps `route_generation`
    /// only when the effective selection or active top-level group actually changed.
    async fn rpc_vpn_select_group_member(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(alias = "group_name")]
            group: String,
            #[serde(alias = "outbound", alias = "target")]
            member: String,
            #[serde(default)]
            profile_revision: Option<u64>,
            #[serde(default)]
            activate_group: Option<bool>,
        }
        let p: P = serde_json::from_value(params)?;
        let group = p.group.trim();
        let member = p.member.trim();
        if group.is_empty() || member.is_empty() {
            return Err(MobileError::InvalidArgument(
                "both 'group' and 'member' must be non-empty".into(),
            ));
        }

        let _apply_guard = self.native_apply_lock.lock().await;
        let active_id = self.store.active_account_id();

        // Fence stale selections against the highest committed profile revision for this account.
        if let Some(req_rev) = p.profile_revision
            && req_rev > 0
            && let Some(ref aid) = active_id
        {
            let cached_rev = self.highest_cached_profile_revision(aid);
            if req_rev < cached_rev {
                let current_member = self
                    .vpn
                    .selected_group_member(group)
                    .or_else(|| {
                        self.native_selection_fence
                            .read()
                            .as_ref()
                            .filter(|f| f.account_id == *aid)
                            .and_then(|f| f.group_selections.get(group).cloned())
                    })
                    .or_else(|| {
                        self.native_vpn_state
                            .read()
                            .as_ref()
                            .filter(|st| st.account_id == *aid)
                            .and_then(|st| st.profile.group_selections.get(group).cloned())
                    })
                    .unwrap_or_default();
                let proxies = self.vpn.list_groups_and_outbounds();
                let mut status = self.vpn.status_snapshot();
                self.enrich_native_status_snapshot(&mut status, &proxies);
                return Ok(json!({
                    "ok": false,
                    "stale": true,
                    "superseded": true,
                    "error": format!(
                        "stale selection superseded: profile_revision {req_rev} < current {cached_rev}"
                    ),
                    "changed": false,
                    "group": group,
                    "member": current_member,
                    "current_revision": cached_rev,
                    "active_path": status.active_path,
                    "active_exit_or_proxy": status.active_exit_or_proxy,
                    "route_generation": self.vpn.route_generation(),
                    "groups": proxies.get("groups").cloned().unwrap_or_else(|| json!([])),
                    "selected_paths": proxies.get("selected_paths").cloned().unwrap_or_else(|| json!([])),
                    "proxies": proxies,
                }));
            }
        }

        let activate_group = p.activate_group.unwrap_or(false);
        let changed = self
            .vpn
            .inner()
            .select_group_member_with_activation(group, member, activate_group)?;
        let effective_member = self
            .vpn
            .selected_group_member(group)
            .unwrap_or_else(|| member.to_string());

        // Atomically update BOTH local selection fence and cached native profile under the same lock
        // so any delayed `rc:vpn.topology` push with an older revision can never restore the old member.
        if let Some(ref aid) = active_id {
            let mut fg = self.native_selection_fence.write();
            let fence = match fg.as_mut() {
                Some(existing) if existing.account_id == *aid => existing,
                _ => {
                    *fg = Some(NativeSelectionFence {
                        account_id: aid.clone(),
                        profile_revision: 0,
                        group_selections: BTreeMap::new(),
                    });
                    fg.as_mut().unwrap()
                }
            };
            fence
                .group_selections
                .insert(group.to_string(), effective_member.clone());
            if let Some(rev) = p.profile_revision {
                fence.profile_revision = fence.profile_revision.max(rev);
            }
        }
        if let Some(st) = self.native_vpn_state.write().as_mut()
            && active_id.as_deref() == Some(st.account_id.as_str())
        {
            st.profile
                .group_selections
                .insert(group.to_string(), effective_member.clone());
            if let Some(rev) = p.profile_revision {
                st.profile.revision = st.profile.revision.max(rev);
            }
            st.payload.profile = Some(st.profile.clone());
            if let Some(applied) = self.last_applied_native_key.write().as_mut()
                && applied.account_id == st.account_id
            {
                applied
                    .group_selections
                    .insert(group.to_string(), effective_member.clone());
            }
        }

        let proxies = self.vpn.list_groups_and_outbounds();
        let mut status = self.vpn.status_snapshot();
        self.enrich_native_status_snapshot(&mut status, &proxies);
        Ok(json!({
            "ok": true,
            "changed": changed,
            "group": group,
            "member": effective_member,
            "active_path": status.active_path,
            "active_exit_or_proxy": status.active_exit_or_proxy,
            "route_generation": self.vpn.route_generation(),
            "groups": proxies.get("groups").cloned().unwrap_or_else(|| json!([])),
            "selected_paths": proxies.get("selected_paths").cloned().unwrap_or_else(|| json!([])),
            "proxies": proxies,
        }))
    }

    async fn rpc_vpn_select_template_group(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(alias = "group_name")]
            group: String,
            #[serde(alias = "outbound", alias = "target")]
            member: String,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            expected_revision: Option<u64>,
            #[serde(default)]
            activate_group: Option<bool>,
        }
        let p: P = serde_json::from_value(params)?;
        let group = p.group.trim();
        let member = p.member.trim();
        if group.is_empty() || member.is_empty() {
            return Err(MobileError::InvalidArgument(
                "both 'group' and 'member' must be non-empty".into(),
            ));
        }

        // Serialize per-runtime read-merge-PUT profile writes so rapid concurrent template
        // selections NEVER clobber each other's `group_selections` map.
        let _write_guard = self.vpn_profile_write_lock.lock().await;
        let acc = self.require_active_account()?;
        let start_acc_gen = self.account_generation.load(Ordering::SeqCst);

        let has_cached_for_acc = self
            .native_vpn_state
            .read()
            .as_ref()
            .is_some_and(|s| s.account_id == acc.id);
        if !has_cached_for_acc {
            let _ = self
                .fetch_and_apply_topology(&acc, p.tenant_id.as_deref(), false, true)
                .await;
        }

        let mut base_profile = self
            .native_vpn_state
            .read()
            .as_ref()
            .filter(|s| s.account_id == acc.id)
            .map(|s| s.profile.clone())
            .unwrap_or_else(default_vpn_user_profile_wire);
        if let Some(expected_rev) = p.expected_revision
            && base_profile.revision > expected_rev
        {
            return Err(MobileError::Protocol(format!(
                "stale profile revision: expected {expected_rev}, current {}",
                base_profile.revision
            )));
        }

        let activate_group = p.activate_group.unwrap_or(false);
        let effective_member = {
            let _apply_guard = self.native_apply_lock.lock().await;
            if self.account_generation.load(Ordering::SeqCst) != start_acc_gen
                || self.store.active_account_id().as_deref() != Some(acc.id.as_str())
            {
                return Err(MobileError::Auth(
                    "active account changed during VPN template selection".into(),
                ));
            }
            self.vpn
                .inner()
                .select_group_member_with_activation(group, member, activate_group)?;
            let resolved = self
                .vpn
                .selected_group_member(group)
                .unwrap_or_else(|| member.to_string());
            let mut fg = self.native_selection_fence.write();
            let fence = match fg.as_mut() {
                Some(existing) if existing.account_id == acc.id => existing,
                _ => {
                    *fg = Some(NativeSelectionFence {
                        account_id: acc.id.clone(),
                        profile_revision: base_profile.revision,
                        group_selections: base_profile.group_selections.clone(),
                    });
                    fg.as_mut().unwrap()
                }
            };
            fence
                .group_selections
                .insert(group.to_string(), resolved.clone());
            if let Some(applied) = self.last_applied_native_key.write().as_mut()
                && applied.account_id == acc.id
            {
                applied
                    .group_selections
                    .insert(group.to_string(), resolved.clone());
            }
            resolved
        };

        // Cross-device optimistic concurrency control (CAS): transmit `expected_revision` and
        // on HTTP 409 Conflict re-fetch latest server profile, re-apply ONLY `(group, effective_member)`
        // on top of the latest map, and retry up to 3 times.
        let mut saved_profile: Option<VpnUserProfileWire> = None;
        for attempt in 0..=MAX_PROFILE_CAS_RETRIES {
            let expected_rev = base_profile.revision;
            let mut candidate = base_profile.clone();
            candidate
                .group_selections
                .insert(group.to_string(), effective_member.clone());
            let put_body = profile_wire_to_put_body(&candidate, Some(expected_rev));
            match self
                .control
                .save_vpn_profile(&acc, p.tenant_id.as_deref(), &put_body)
                .await
            {
                Ok(saved_val) => {
                    saved_profile = Some(serde_json::from_value(saved_val).unwrap_or(candidate));
                    break;
                }
                Err(err) if is_http_conflict_error(&err) && attempt < MAX_PROFILE_CAS_RETRIES => {
                    debug!(
                        attempt = attempt + 1,
                        expected_rev,
                        group,
                        "PUT /vpn/profile conflict (HTTP 409); refetching latest profile and retrying"
                    );
                    base_profile = self
                        .fetch_latest_server_profile(&acc, p.tenant_id.as_deref())
                        .await?;
                }
                Err(err) => return Err(err),
            }
        }
        let saved_profile = saved_profile.ok_or_else(|| {
            MobileError::Protocol("PUT /vpn/profile exhausted CAS conflict retries".into())
        })?;

        {
            let _apply_guard = self.native_apply_lock.lock().await;
            if self.account_generation.load(Ordering::SeqCst) != start_acc_gen
                || self.store.active_account_id().as_deref() != Some(acc.id.as_str())
            {
                return Err(MobileError::Auth(
                    "active account changed during VPN profile save".into(),
                ));
            }
            let highest_rev = self.highest_cached_profile_revision(&acc.id);
            if saved_profile.revision < highest_rev {
                warn!(
                    saved_rev = saved_profile.revision,
                    highest_rev,
                    "rejecting stale PUT /vpn/profile cache commit below highest cached revision"
                );
                return Err(MobileError::Protocol(format!(
                    "stale profile commit rejected: response revision {} < cached revision {highest_rev}",
                    saved_profile.revision
                )));
            }
            {
                let mut fg = self.native_selection_fence.write();
                *fg = Some(NativeSelectionFence {
                    account_id: acc.id.clone(),
                    profile_revision: saved_profile.revision,
                    group_selections: saved_profile.group_selections.clone(),
                });
            }
            if let Some(st) = self.native_vpn_state.write().as_mut()
                && st.account_id == acc.id
            {
                st.profile = saved_profile.clone();
                st.payload.profile = Some(saved_profile.clone());
            }
            if let Some(applied) = self.last_applied_native_key.write().as_mut()
                && applied.account_id == acc.id
            {
                applied
                    .group_selections
                    .insert(group.to_string(), effective_member.clone());
            }
        }

        let proxies = self.vpn.list_groups_and_outbounds();
        let mut status = self.vpn.status_snapshot();
        self.enrich_native_status_snapshot(&mut status, &proxies);
        Ok(json!({
            "group": group,
            "member": effective_member,
            "profile": saved_profile,
            "groups": proxies.get("groups").cloned().unwrap_or_else(|| json!([])),
            "selected_paths": proxies.get("selected_paths").cloned().unwrap_or_else(|| json!([])),
            "proxies": proxies,
            "active_path": status.active_path,
            "active_exit_or_proxy": status.active_exit_or_proxy,
        }))
    }

    async fn rpc_vpn_set_template_preset(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(alias = "template_preset")]
            preset: String,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            apply_native_profile: Option<bool>,
            #[serde(default)]
            apply: Option<bool>,
            #[serde(default)]
            only_if_vpn_active: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let preset_wire = validate_template_id(&p.preset).map_err(MobileError::InvalidArgument)?;
        let parsed_preset = if preset_wire == NONE_TEMPLATE_ID {
            TemplatePreset::None
        } else {
            TemplatePreset::Xboard
        };
        let requested_apply = p.apply_native_profile.or(p.apply).unwrap_or(true);

        let _write_guard = self.vpn_profile_write_lock.lock().await;
        let acc = self.require_active_account()?;
        let start_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let start_vpn_active = self.vpn_active.load(Ordering::SeqCst);
        let start_vpn_epoch = self.vpn_lifecycle_epoch.load(Ordering::SeqCst);
        let existing = self
            .native_vpn_state
            .read()
            .clone()
            .filter(|s| s.account_id == acc.id);
        let fallback_state = match existing {
            Some(st) => st,
            None => {
                self.fetch_and_apply_topology(&acc, p.tenant_id.as_deref(), false, true)
                    .await?
                    .0
            }
        };

        // Cross-device CAS write: transmit `expected_revision`, and on HTTP 409 Conflict
        // re-fetch the latest server profile, re-apply ONLY `template_preset`, and retry up to 3 times.
        let mut base_profile = fallback_state.profile.clone();
        let mut saved_profile: Option<VpnUserProfileWire> = None;
        for attempt in 0..=MAX_PROFILE_CAS_RETRIES {
            let expected_rev = base_profile.revision;
            let mut candidate = base_profile.clone();
            candidate.template_preset = preset_wire.to_string();
            let put_body = profile_wire_to_put_body(&candidate, Some(expected_rev));
            match self
                .control
                .save_vpn_profile(&acc, p.tenant_id.as_deref(), &put_body)
                .await
            {
                Ok(saved_val) => {
                    saved_profile = Some(serde_json::from_value(saved_val).unwrap_or(candidate));
                    break;
                }
                Err(err) if is_http_conflict_error(&err) && attempt < MAX_PROFILE_CAS_RETRIES => {
                    debug!(
                        attempt = attempt + 1,
                        expected_rev,
                        preset = %preset_wire,
                        "PUT /vpn/profile conflict on preset update (HTTP 409); refetching and retrying"
                    );
                    base_profile = self
                        .fetch_latest_server_profile(&acc, p.tenant_id.as_deref())
                        .await?;
                }
                Err(err) => return Err(err),
            }
        }
        let saved_profile = saved_profile.ok_or_else(|| {
            MobileError::Protocol("PUT /vpn/profile exhausted CAS conflict retries".into())
        })?;

        let applied_to_engine = {
            let _apply_guard = self.native_apply_lock.lock().await;
            if self.account_generation.load(Ordering::SeqCst) != start_acc_gen
                || self.store.active_account_id().as_deref() != Some(acc.id.as_str())
            {
                return Err(MobileError::Auth(
                    "active account changed during VPN template preset update".into(),
                ));
            }
            let highest_rev = self.highest_cached_profile_revision(&acc.id);
            if saved_profile.revision < highest_rev {
                warn!(
                    saved_rev = saved_profile.revision,
                    highest_rev,
                    "rejecting stale template preset PUT cache commit below highest cached revision"
                );
                return Err(MobileError::Protocol(format!(
                    "stale profile commit rejected: response revision {} < cached revision {highest_rev}",
                    saved_profile.revision
                )));
            }

            let mut latest_state = self
                .native_vpn_state
                .read()
                .clone()
                .filter(|st| st.account_id == acc.id)
                .unwrap_or(fallback_state);
            latest_state.preset = parsed_preset;
            latest_state.profile = saved_profile.clone();
            latest_state.payload.profile = Some(saved_profile.clone());

            let cur_vpn_active = self.vpn_active.load(Ordering::SeqCst);
            let cur_vpn_epoch = self.vpn_lifecycle_epoch.load(Ordering::SeqCst);
            let transitioned_off_to_on =
                !start_vpn_active && cur_vpn_active && cur_vpn_epoch != start_vpn_epoch;
            let should_apply = if self.has_external_subscription() {
                false
            } else if p.only_if_vpn_active {
                cur_vpn_active && (requested_apply || transitioned_off_to_on)
            } else if cur_vpn_epoch > 0 && !cur_vpn_active {
                false
            } else {
                requested_apply || transitioned_off_to_on
            };
            if should_apply {
                let expected_sha = latest_state
                    .payload
                    .template_id
                    .as_deref()
                    .map(normalize_template_id)
                    .is_some_and(|tid| tid == saved_profile.template_preset)
                    .then_some(latest_state.payload.template_sha256.as_deref())
                    .flatten();
                let tpl = if parsed_preset == TemplatePreset::None {
                    None
                } else {
                    self.ensure_vpn_template_cached(
                        &acc,
                        p.tenant_id
                            .as_deref()
                            .or(Some(latest_state.payload.tenant_id.as_str())),
                        &saved_profile.template_preset,
                        expected_sha,
                        false,
                    )
                    .await
                };
                let applied_key = build_applied_native_key(
                    &acc.id,
                    &latest_state.snapshot,
                    &saved_profile,
                    parsed_preset,
                    tpl.as_ref().map(|t| t.sha256.as_str()),
                );
                if self.last_applied_native_key.read().as_ref() != Some(&applied_key) {
                    let selections: HashMap<String, String> = saved_profile
                        .group_selections
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    self.vpn
                        .apply_topology_with_template(
                            latest_state.snapshot.clone(),
                            tpl.as_ref(),
                            &selections,
                            &saved_profile.custom_rules,
                            parsed_preset,
                        )
                        .await?;
                    *self.last_applied_native_key.write() = Some(applied_key);
                }
            }

            *self.native_selection_fence.write() = Some(NativeSelectionFence {
                account_id: acc.id.clone(),
                profile_revision: saved_profile.revision,
                group_selections: saved_profile.group_selections.clone(),
            });
            *self.native_vpn_state.write() = Some(latest_state);
            should_apply
        };

        if applied_to_engine {
            let proxies = self.vpn.list_groups_and_outbounds();
            let mut status = self.vpn.status_snapshot();
            self.enrich_native_status_snapshot(&mut status, &proxies);
            Ok(json!({
                "template_preset": preset_wire,
                "applied_native_profile": true,
                "profile": saved_profile,
                "groups": proxies.get("groups").cloned().unwrap_or_else(|| json!([])),
                "selected_paths": proxies.get("selected_paths").cloned().unwrap_or_else(|| json!([])),
                "proxies": proxies,
                "active_path": status.active_path,
                "active_exit_or_proxy": status.active_exit_or_proxy,
            }))
        } else {
            // Active external subscription (or metadata-only call): keep running subscription
            // intact in VpnEngine and avoid surfacing external groups as native template groups.
            Ok(json!({
                "template_preset": preset_wire,
                "applied_native_profile": false,
                "profile": saved_profile,
                "groups": [],
                "selected_paths": [],
                "proxies": {},
                "active_path": Value::Null,
                "active_exit_or_proxy": Value::Null,
            }))
        }
    }

    async fn rpc_vpn_gateway_get(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            agent_id: String,
            #[serde(default)]
            tenant_id: Option<String>,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        self.control
            .get_vpn_gateway(&acc, p.tenant_id.as_deref(), &p.agent_id)
            .await
    }

    async fn rpc_vpn_gateway_update(&self, params: Value) -> Result<Value> {
        let obj = params.as_object().ok_or_else(|| {
            MobileError::InvalidArgument("vpn.gateway_update params must be a JSON object".into())
        })?;
        let agent_id = obj
            .get("agent_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MobileError::InvalidArgument("agent_id is required".into()))?
            .to_string();
        let tenant_id = obj
            .get("tenant_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let raw_cfg = obj.get("config").unwrap_or(&params);
        let put_body = sanitize_gateway_put_body(raw_cfg)?;
        let acc = self.require_active_account()?;
        self.control
            .put_vpn_gateway_config(&acc, tenant_id.as_deref(), &agent_id, &put_body)
            .await
    }

    async fn rpc_vpn_gateway_probe(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            agent_id: String,
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            group_or_exits: Vec<String>,
            #[serde(default)]
            timeout_ms: Option<u32>,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let mut body = serde_json::Map::new();
        body.insert("group_or_exits".into(), json!(p.group_or_exits));
        if let Some(ms) = p.timeout_ms {
            body.insert("timeout_ms".into(), json!(ms));
        }
        self.control
            .probe_vpn_gateway(&acc, p.tenant_id.as_deref(), &p.agent_id, &Value::Object(body))
            .await
    }

    // ─── MeshHarbor 8.0.0: VPN 1-Account-1-Sub & Independent Game Boost ─────

    /// Apply the active subscription profile for `(acc_id, expected_acc_gen)` to `ConfigStore`
    /// and the running `VpnEngine` under `native_apply_lock` (P1-18, P1-20).
    ///
    /// - Fenced by `(account_id, account_generation)` so delayed operations can NEVER overwrite
    ///   a replacement account's routing profile.
    /// - Filters out disabled custom profiles (`!c.enabled`).
    /// - Never silently leaves a previous profile active when selecting an uncached/disabled
    ///   custom profile or denied/empty `auto` profile — always clears `compiled_profile_json`!
    async fn apply_active_subscription_to_engine(&self, acc_id: &str, expected_acc_gen: u64) {
        let _apply_guard = self.native_apply_lock.lock().await;
        if !self.is_account_session_current(acc_id, expected_acc_gen) {
            return;
        }
        let state = self.subscriptions.snapshot(acc_id);
        let compiled_opt = if state.active_subscription_id == AUTO_SUBSCRIPTION_ID {
            state
                .auto_profile
                .as_ref()
                .and_then(compile_auto_profile_to_json)
        } else {
            let is_enabled_custom = state
                .custom_subscriptions
                .iter()
                .any(|c| c.id == state.active_subscription_id && c.enabled);
            if is_enabled_custom {
                state
                    .compiled_custom_profiles
                    .get(&state.active_subscription_id)
                    .cloned()
            } else {
                None
            }
        };

        let mut cfg = self.store.vpn_config();
        if let Some(compiled) = compiled_opt {
            cfg.compiled_profile_json = Some(compiled);
            let _ = self.store.set_vpn_config(cfg.clone());
            let _ = self.vpn.update_config(cfg).await;
        } else {
            // Unconditionally clear any previous compiled profile so neither disabled nor
            // uncached custom selections nor denied auto profiles leave a stale route active!
            let had_compiled = cfg.compiled_profile_json.is_some();
            if had_compiled {
                cfg.compiled_profile_json = None;
                let _ = self.store.set_vpn_config(cfg.clone());
                *self.last_applied_native_key.write() = None;
                let _ = self.vpn.update_config(cfg).await;
            }
            if state.active_subscription_id == AUTO_SUBSCRIPTION_ID
                && self.vpn_active.load(Ordering::SeqCst)
            {
                self.reapply_cached_native_topology_locked().await;
            }
        }
    }

    /// Execute a subscription mutation with optimistic concurrency (`expected_revision`) and
    /// conflict re-fetch + delta re-application (P1-18, P1-20).
    ///
    /// On HTTP 409 conflict, fetches the latest server state + `prefs_revision`, merges it
    /// locally, re-applies ONLY the user's delta closure, and resubmits WITH the refreshed
    /// `expected_revision` so concurrent edits from other devices are never clobbered!
    async fn mutate_subscriptions_with_cas<F>(
        &self,
        acc: &crate::types::AccountProfile,
        expected_acc_gen: u64,
        mut apply_delta: F,
    ) -> Result<SubscriptionsState>
    where
        F: FnMut(&mut SubscriptionsState) -> Result<()>,
    {
        let mut server_state_merged = false;
        let res: Result<SubscriptionsState> = async {
            for attempt in 0..MAX_PROFILE_CAS_RETRIES {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during subscription update".into(),
                    ));
                }
                let mut candidate = self.subscriptions.snapshot(&acc.id);
                apply_delta(&mut candidate)?;
                let put_body = MobileSubscriptionStore::build_put_body(&candidate, true);
                match self.control.put_vpn_subscriptions(acc, &put_body).await {
                    Ok(raw) => {
                        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                            return Err(MobileError::Auth(
                                "account session changed during subscription update".into(),
                            ));
                        }
                        let parsed: ServerAgentSubscriptionsDto = serde_json::from_value(raw)
                            .map_err(|e| {
                                MobileError::Protocol(format!("invalid subscriptions JSON: {e}"))
                            })?;
                        let merged = self
                            .subscriptions
                            .merge_server_response(&acc.id, parsed, None)?;
                        server_state_merged = true;
                        return Ok(merged);
                    }
                    Err(err)
                        if is_http_conflict_error(&err)
                            && attempt + 1 < MAX_PROFILE_CAS_RETRIES =>
                    {
                        // Re-fetch authoritative server state + latest `prefs_revision`, merge it,
                        // then re-apply the caller's delta with the updated `expected_revision` (P1-20).
                        let latest_raw = self.control.fetch_vpn_subscriptions(acc).await?;
                        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                            return Err(MobileError::Auth(
                                "account session changed during subscription conflict retry".into(),
                            ));
                        }
                        let latest_parsed: ServerAgentSubscriptionsDto =
                            serde_json::from_value(latest_raw).map_err(|e| {
                                MobileError::Protocol(format!("invalid subscriptions JSON: {e}"))
                            })?;
                        let _ = self
                            .subscriptions
                            .merge_server_response(&acc.id, latest_parsed, None)?;
                        server_state_merged = true;
                        continue;
                    }
                    Err(err) if is_http_conflict_error(&err) => {
                        return Err(err);
                    }
                    Err(err) => {
                        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                            return Err(MobileError::Auth(
                                "account session changed during subscription update".into(),
                            ));
                        }
                        candidate.last_sync_error = Some(err.to_string());
                        let _ = self.subscriptions.save_state(&acc.id, candidate.clone())?;
                        return Ok(candidate);
                    }
                }
            }
            Err(MobileError::Network(
                "subscription update exceeded CAS conflict retry budget".into(),
            ))
        }
        .await;

        if res.is_err() && server_state_merged {
            // P1-20: Reconcile `VpnEngine` on EVERY error path once authoritative server
            // state has been merged into `self.subscriptions` during a 409 conflict refresh.
            self.apply_active_subscription_to_engine(&acc.id, expected_acc_gen)
                .await;
        }
        res
    }

    async fn fetch_and_compile_custom_feed_into_state(
        &self,
        acc_id: &str,
        expected_acc_gen: u64,
        cid: &str,
        state: &mut SubscriptionsState,
    ) -> Result<Option<String>> {
        let Some(idx) = state.custom_subscriptions.iter().position(|c| c.id == cid) else {
            return Ok(None);
        };
        if !state.custom_subscriptions[idx].enabled {
            state.compiled_custom_profiles.remove(cid);
            return Ok(None);
        }
        let feed_url = state.custom_subscriptions[idx].url.clone();
        let allow_loopback = cfg!(test);
        match self
            .control
            .fetch_external_subscription_feed(&feed_url, allow_loopback)
            .await
        {
            Ok(raw_feed) => {
                if !self.is_account_session_current(acc_id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during subscription feed fetch".into(),
                    ));
                }
                match VpnEngine::parse_and_compile_subscription(&raw_feed) {
                    Ok(compiled_json) => {
                        let node_count = serde_json::from_str::<Value>(&compiled_json)
                            .ok()
                            .and_then(|v| {
                                v.get("outbounds")
                                    .and_then(Value::as_array)
                                    .map(Vec::len)
                            })
                            .unwrap_or(0);
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as i64;
                        state.custom_subscriptions[idx].last_synced_ms = Some(now_ms);
                        state.custom_subscriptions[idx].node_count = node_count;
                        state.custom_subscriptions[idx].last_error = None;
                        state
                            .compiled_custom_profiles
                            .insert(cid.to_string(), compiled_json);
                        Ok(None)
                    }
                    Err(e) => {
                        let msg = format!("compile subscription failed: {e}");
                        state.custom_subscriptions[idx].last_error = Some(msg.clone());
                        state.compiled_custom_profiles.remove(cid);
                        Ok(Some(msg))
                    }
                }
            }
            Err(e) => {
                if !self.is_account_session_current(acc_id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during subscription feed fetch".into(),
                    ));
                }
                let msg = e.to_string();
                state.custom_subscriptions[idx].last_error = Some(msg.clone());
                Ok(Some(msg))
            }
        }
    }

    async fn rpc_vpn_subscriptions_list(&self) -> Result<Value> {
        let acc = self.require_active_account()?;
        let view = self.subscriptions.view(&acc.id);
        Ok(serde_json::to_value(view)?)
    }

    async fn rpc_vpn_subscriptions_sync(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            profile_id: Option<String>,
        }
        let p: P = serde_json::from_value(params).unwrap_or_default();
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let mut sync_error: Option<String> = None;

        // 1. Pull authoritative server subscription projection (auto_profile + custom_subscriptions).
        let mut state = match self.control.fetch_vpn_subscriptions(&acc).await {
            Ok(raw) => {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during subscriptions sync".into(),
                    ));
                }
                let parsed: ServerAgentSubscriptionsDto = serde_json::from_value(raw)
                    .map_err(|e| MobileError::Protocol(format!("invalid subscriptions JSON: {e}")))?;
                self.subscriptions.merge_server_response(&acc.id, parsed, None)?
            }
            Err(err) => {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during subscriptions sync".into(),
                    ));
                }
                sync_error = Some(err.to_string());
                let mut cur = self.subscriptions.snapshot(&acc.id);
                cur.last_sync_error = sync_error.clone();
                let _ = self.subscriptions.save_state(&acc.id, cur.clone());
                cur
            }
        };

        // 2. Refresh matching external custom subscription feed(s) if requested or active.
        let target_custom_id = p
            .profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_ID))
            .map(str::to_string)
            .or_else(|| {
                if state.active_subscription_id != AUTO_SUBSCRIPTION_ID {
                    Some(state.active_subscription_id.clone())
                } else {
                    None
                }
            });

        if let Some(cid) = target_custom_id {
            if state.custom_subscriptions.iter().any(|c| c.id == cid) {
                if let Some(feed_err) = self
                    .fetch_and_compile_custom_feed_into_state(
                        &acc.id,
                        expected_acc_gen,
                        &cid,
                        &mut state,
                    )
                    .await?
                {
                    sync_error = Some(feed_err);
                }
            } else if p.profile_id.is_some() {
                return Err(MobileError::InvalidArgument(format!(
                    "custom subscription profile '{cid}' not found"
                )));
            }
        }

        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
            return Err(MobileError::Auth(
                "account session changed during subscriptions sync".into(),
            ));
        }
        state.last_sync_error = sync_error;
        let view = self.subscriptions.save_state(&acc.id, state)?;
        self.apply_active_subscription_to_engine(&acc.id, expected_acc_gen)
            .await;
        Ok(serde_json::to_value(view)?)
    }

    async fn rpc_vpn_subscriptions_select(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            profile_id: String,
        }
        let p: P = serde_json::from_value(params)?;
        let target = p.profile_id.trim();
        if target.is_empty() {
            return Err(MobileError::InvalidArgument(
                "profile_id cannot be empty".into(),
            ));
        }
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let canonical_target = if target.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_ID) {
            AUTO_SUBSCRIPTION_ID.to_string()
        } else {
            target.to_string()
        };

        let target_for_delta = canonical_target.clone();
        let mut merged = self
            .mutate_subscriptions_with_cas(&acc, expected_acc_gen, move |state| {
                if target_for_delta != AUTO_SUBSCRIPTION_ID {
                    let Some(entry) = state
                        .custom_subscriptions
                        .iter()
                        .find(|c| c.id == target_for_delta)
                    else {
                        return Err(MobileError::InvalidArgument(format!(
                            "subscription profile '{target_for_delta}' does not exist"
                        )));
                    };
                    // P1-20: Never allow selecting a disabled custom profile!
                    if !entry.enabled {
                        return Err(MobileError::InvalidArgument(format!(
                            "subscription profile '{target_for_delta}' is disabled"
                        )));
                    }
                }
                state.active_subscription_id = target_for_delta.clone();
                Ok(())
            })
            .await?;

        // P1-20: If selecting an enabled custom profile whose compiled cache is absent,
        // fetch & compile it immediately; if fetch/compile fails, record the error AND
        // apply_active_subscription_to_engine will clear the previous profile (never leaving it active!).
        if merged.active_subscription_id != AUTO_SUBSCRIPTION_ID
            && !merged
                .compiled_custom_profiles
                .contains_key(&merged.active_subscription_id)
        {
            let active_cid = merged.active_subscription_id.clone();
            if let Some(feed_err) = self
                .fetch_and_compile_custom_feed_into_state(
                    &acc.id,
                    expected_acc_gen,
                    &active_cid,
                    &mut merged,
                )
                .await?
            {
                merged.last_sync_error = Some(feed_err);
            }
            if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                return Err(MobileError::Auth(
                    "account session changed during subscription selection".into(),
                ));
            }
            let _ = self.subscriptions.save_state(&acc.id, merged.clone())?;
        }

        self.apply_active_subscription_to_engine(&acc.id, expected_acc_gen)
            .await;
        let view = crate::vpn_v8::SubscriptionsView::from(&merged);
        Ok(serde_json::to_value(view)?)
    }

    async fn rpc_vpn_subscriptions_upsert(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            id: Option<String>,
            name: String,
            url: String,
            #[serde(default)]
            enabled: Option<bool>,
            #[serde(default)]
            update_interval_hours: Option<u32>,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let id = normalize_custom_subscription_id(p.id.as_deref())?;
        let name = validate_subscription_name(&p.name)?;
        let url = validate_external_subscription_url(&p.url, cfg!(test))?;
        let enabled = p.enabled.unwrap_or(true);
        let interval = p
            .update_interval_hours
            .unwrap_or(DEFAULT_SUB_INTERVAL_HOURS)
            .clamp(1, MAX_SUB_INTERVAL_HOURS);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;

        let id_c = id.clone();
        let name_c = name.clone();
        let url_c = url.clone();
        let merged = self
            .mutate_subscriptions_with_cas(&acc, expected_acc_gen, move |state| {
                if let Some(existing) = state.custom_subscriptions.iter_mut().find(|c| c.id == id_c)
                {
                    let url_changed = existing.url != url_c;
                    existing.name = name_c.clone();
                    existing.url = url_c.clone();
                    existing.enabled = enabled;
                    existing.update_interval_hours = interval;
                    existing.updated_at_ms = now_ms;
                    if url_changed || !enabled {
                        state.compiled_custom_profiles.remove(&id_c);
                    }
                    if url_changed {
                        existing.last_synced_ms = None;
                        existing.node_count = 0;
                        existing.last_error = None;
                    }
                    if !enabled && state.active_subscription_id == id_c {
                        state.active_subscription_id = AUTO_SUBSCRIPTION_ID.to_string();
                    }
                } else {
                    if state.custom_subscriptions.len() >= MAX_CUSTOM_SUBSCRIPTIONS {
                        return Err(MobileError::InvalidArgument(format!(
                            "cannot exceed {MAX_CUSTOM_SUBSCRIPTIONS} custom subscriptions"
                        )));
                    }
                    state.custom_subscriptions.push(CustomSubscriptionEntry {
                        id: id_c.clone(),
                        name: name_c.clone(),
                        url: url_c.clone(),
                        enabled,
                        update_interval_hours: interval,
                        updated_at_ms: now_ms,
                        last_synced_ms: None,
                        node_count: 0,
                        last_error: None,
                    });
                }
                Ok(())
            })
            .await?;

        // P1-20: Always reconcile running VPN profile after upsert because a CAS 409
        // conflict refresh or server response may have changed `active_subscription_id`
        // or `auto_profile` even when the upserted custom profile is enabled and non-active.
        self.apply_active_subscription_to_engine(&acc.id, expected_acc_gen)
            .await;
        let view = crate::vpn_v8::SubscriptionsView::from(&merged);
        Ok(serde_json::to_value(view)?)
    }

    async fn rpc_vpn_subscriptions_remove(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            profile_id: String,
        }
        let p: P = serde_json::from_value(params)?;
        let target = p.profile_id.trim();
        if target.is_empty() {
            return Err(MobileError::InvalidArgument(
                "profile_id cannot be empty".into(),
            ));
        }
        if target.eq_ignore_ascii_case(AUTO_SUBSCRIPTION_ID) {
            return Err(MobileError::InvalidArgument(
                "cannot remove built-in 'auto' subscription".into(),
            ));
        }
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let target_owned = target.to_string();

        let merged = self
            .mutate_subscriptions_with_cas(&acc, expected_acc_gen, move |state| {
                let before = state.custom_subscriptions.len();
                state.custom_subscriptions.retain(|c| c.id != target_owned);
                if state.custom_subscriptions.len() == before {
                    return Err(MobileError::InvalidArgument(format!(
                        "custom subscription '{target_owned}' not found"
                    )));
                }
                state.compiled_custom_profiles.remove(&target_owned);
                if state.active_subscription_id == target_owned {
                    state.active_subscription_id = AUTO_SUBSCRIPTION_ID.to_string();
                }
                Ok(())
            })
            .await?;

        self.apply_active_subscription_to_engine(&acc.id, expected_acc_gen)
            .await;
        let view = crate::vpn_v8::SubscriptionsView::from(&merged);
        Ok(serde_json::to_value(view)?)
    }

    fn enrich_game_boost_telemetry(&self, mut cfg: MobileGameBoostConfig) -> MobileGameBoostConfig {
        let mut telemetry = crate::vpn_v8::MobileGameBoostTelemetry::default();
        telemetry.active_fec_mode = if cfg.enabled {
            cfg.fec_policy.clone()
        } else {
            "off".to_string()
        };

        let cached_topo = self.native_vpn_state.read().clone();
        // Resolve independent Game Entry (completely decoupled from active VPN proxy/subscription).
        if cfg.entry_mode == "manual" {
            telemetry.active_entry_id = cfg.primary_entry_id.clone();
            telemetry.active_backup_entry_id = cfg.backup_entry_id.clone();
        } else if let Some(ref st) = cached_topo {
            let mut online_entries = st
                .payload
                .entries
                .iter()
                .filter(|e| e.online)
                .map(|e| e.node_id.clone());
            telemetry.active_entry_id = online_entries.next();
            telemetry.active_backup_entry_id = online_entries.next();
        }

        // Resolve independent Game Exit (completely decoupled from active VPN exit).
        if let Some(ref explicit_exit) = cfg.exit_node_id {
            telemetry.active_exit_id = Some(explicit_exit.clone());
        } else if let Some(ref st) = cached_topo {
            let want_region = match cfg.exit_region.as_str() {
                "hk" => Some("HK"),
                "jp" => Some("JP"),
                "sg" => Some("SG"),
                "us_west" => Some("US"),
                "eu" => Some("EU"),
                "kr" => Some("KR"),
                "tw" => Some("TW"),
                _ => None,
            };
            telemetry.active_exit_id = st
                .payload
                .exits
                .iter()
                .find(|ex| {
                    ex.online
                        && want_region.is_none_or(|r| {
                            ex.region
                                .as_deref()
                                .is_some_and(|er| er.trim().eq_ignore_ascii_case(r))
                        })
                })
                .map(|ex| ex.node_id.clone());
        }

        // Populate ONLY real observed overlay RTT if available (zero fake metrics!).
        if let Some(ref exit_id) = telemetry.active_exit_id
            && let Some(cand) = self.overlay.lookup_approved_exit(exit_id)
            && let Some(rtt) = cand.rtt_ms
        {
            telemetry.rtt_ms = Some(rtt as f64);
        }

        cfg.telemetry = telemetry;
        cfg
    }

    async fn rpc_vpn_game_boost_get(&self) -> Result<Value> {
        let cfg = self.enrich_game_boost_telemetry(self.game_boost.get());
        Ok(serde_json::to_value(cfg)?)
    }

    async fn rpc_vpn_game_boost_set(&self, params: Value) -> Result<Value> {
        let patch: MobileGameBoostPatch = serde_json::from_value(params)?;
        let updated = self.game_boost.set(patch)?;
        let enriched = self.enrich_game_boost_telemetry(updated);
        Ok(serde_json::to_value(enriched)?)
    }

    // ─── MeshHarbor 8.0.0: Standalone Sharing & Invitations (M3) ────────────

    async fn rpc_shares_list(&self, _params: Value) -> Result<Value> {
        let acc = self.require_active_account()?;
        let (received, sent) = tokio::try_join!(
            self.control.list_device_shares(&acc, "received"),
            self.control.list_device_shares(&acc, "sent"),
        )?;
        let shared_with_me: Vec<Value> = received
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(normalize_share_view_for_mobile)
            .collect();
        let shared_by_me: Vec<Value> = sent
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(normalize_share_view_for_mobile)
            .collect();
        Ok(json!({
            "shared_with_me": shared_with_me,
            "shared_by_me": shared_by_me,
        }))
    }

    async fn rpc_shares_create(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct PermInput {
            #[serde(default)]
            view: bool,
            #[serde(default)]
            control: bool,
            #[serde(default)]
            clipboard: bool,
            #[serde(default)]
            files: bool,
            #[serde(default)]
            ssh: bool,
            #[serde(default)]
            vpn: bool,
            #[serde(default)]
            desktop_view: bool,
            #[serde(default)]
            desktop_control: bool,
            #[serde(default)]
            files_read: bool,
            #[serde(default)]
            files_write: bool,
        }
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(alias = "device_id")]
            agent_id: String,
            #[serde(default, alias = "recipient")]
            target_email: Option<String>,
            #[serde(default)]
            recipient_user_id: Option<String>,
            #[serde(default)]
            permissions: PermInput,
            #[serde(default)]
            expires_at_ms: Option<u64>,
            #[serde(default)]
            expires_in_secs: Option<u64>,
            #[serde(default)]
            permanent: Option<bool>,
            #[serde(default)]
            tcp_ports: Vec<u16>,
            #[serde(default)]
            ssh_account: Option<String>,
            #[serde(default)]
            trusted_share: bool,
            #[serde(default)]
            authorize_ssh_recipient: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let _ = p.tenant_id;
        let acc = self.require_active_account()?;

        let device_id = p.agent_id.trim();
        if device_id.is_empty() {
            return Err(MobileError::InvalidArgument(
                "agent_id is required for shares.create".into(),
            ));
        }

        let desktop_control = p.permissions.desktop_control || p.permissions.control;
        let desktop_view = p.permissions.desktop_view || p.permissions.view || desktop_control;
        let files_write = p.permissions.files_write || p.permissions.files;
        let files_read = p.permissions.files_read || p.permissions.files || files_write;
        let ssh = p.permissions.ssh;
        let clipboard = p.permissions.clipboard;
        let vpn = p.permissions.vpn;

        let mut body = serde_json::Map::new();
        body.insert("device_id".into(), json!(device_id));
        if let Some(uid) = p
            .recipient_user_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("recipient_user_id".into(), json!(uid));
        } else if let Some(email) = p
            .target_email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("recipient".into(), json!(email));
        } else {
            return Err(MobileError::InvalidArgument(
                "target_email or recipient_user_id is required".into(),
            ));
        }
        body.insert(
            "permissions".into(),
            json!({
                "ssh": ssh,
                "desktop_view": desktop_view,
                "desktop_control": desktop_control,
                "files_read": files_read,
                "files_write": files_write,
                "clipboard": clipboard,
                "vpn": vpn,
            }),
        );
        if !p.tcp_ports.is_empty() {
            body.insert("tcp_ports".into(), json!(p.tcp_ports));
        }

        // Server `CreateShare` requires strictly ONE of `expires_in_secs >= 1` OR `permanent: true`.
        if let Some(secs) = p.expires_in_secs {
            if secs == 0 {
                return Err(MobileError::InvalidArgument(
                    "expires_in_secs must be >= 1".into(),
                ));
            }
            body.insert("expires_in_secs".into(), json!(secs));
            body.insert("permanent".into(), json!(false));
        } else if let Some(exp_ms) = p.expires_at_ms {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            if exp_ms <= now_ms {
                return Err(MobileError::InvalidArgument(
                    "expires_at_ms must be in the future".into(),
                ));
            }
            let secs = exp_ms.saturating_sub(now_ms).div_ceil(1000).max(1);
            body.insert("expires_in_secs".into(), json!(secs));
            body.insert("permanent".into(), json!(false));
        } else {
            body.insert("permanent".into(), json!(p.permanent.unwrap_or(true)));
        }

        if let Some(ref acct) = p.ssh_account
            && !acct.trim().is_empty()
        {
            body.insert("ssh_account".into(), json!(acct.trim()));
        }
        if p.trusted_share {
            body.insert("trusted_share".into(), json!(true));
        }
        if p.authorize_ssh_recipient {
            body.insert("authorize_ssh_recipient".into(), json!(true));
        }

        match self
            .control
            .create_device_share(&acc, &Value::Object(body.clone()))
            .await
        {
            Ok(resp) => Ok(normalize_share_view_for_mobile(resp)),
            // Graceful fallback for strict `deny_unknown_fields` servers ONLY when neither
            // `clipboard` nor `vpn` was explicitly enabled (fail-closed if caller asked for them!).
            Err(MobileError::Network(ref msg))
                if !clipboard
                    && !vpn
                    && (msg.contains("(HTTP 400)") || msg.contains("(HTTP 422)"))
                    && msg.to_ascii_lowercase().contains("unknown field") =>
            {
                body.insert(
                    "permissions".into(),
                    json!({
                        "ssh": ssh,
                        "desktop_view": desktop_view,
                        "desktop_control": desktop_control,
                        "files_read": files_read,
                        "files_write": files_write,
                    }),
                );
                let resp = self
                    .control
                    .create_device_share(&acc, &Value::Object(body))
                    .await?;
                Ok(normalize_share_view_for_mobile(resp))
            }
            Err(err) => Err(err),
        }
    }

    async fn rpc_shares_revoke(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            share_id: String,
            #[serde(default)]
            expected_revision: Option<u32>,
        }
        let p: P = serde_json::from_value(params)?;
        let _ = p.tenant_id;
        let share_id = p.share_id.trim();
        if share_id.is_empty() {
            return Err(MobileError::InvalidArgument(
                "share_id cannot be empty".into(),
            ));
        }
        let acc = self.require_active_account()?;

        let expected_rev = match p.expected_revision {
            Some(r) => r,
            None => {
                // Server `RevokeShare` requires `expected_revision`; resolve from sent list.
                let sent = self.control.list_device_shares(&acc, "sent").await.ok();
                sent.and_then(|v| {
                    v.get("items").and_then(Value::as_array).and_then(|arr| {
                        arr.iter().find_map(|row| {
                            let id = row.get("id").and_then(Value::as_str)?;
                            if id.eq_ignore_ascii_case(share_id) {
                                row.get("revision")
                                    .and_then(Value::as_u64)
                                    .and_then(|r| u32::try_from(r).ok())
                            } else {
                                None
                            }
                        })
                    })
                })
                .unwrap_or(0)
            }
        };

        let revoked = self
            .control
            .revoke_device_share(&acc, share_id, expected_rev)
            .await?;
        Ok(json!({
            "ok": true,
            "share": revoked,
        }))
    }

    async fn rpc_shares_invites_list(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
        }
        let p: P = serde_json::from_value(params).unwrap_or_default();
        let acc = self.require_active_account()?;
        let raw = self
            .control
            .list_device_invites(&acc, p.tenant_id.as_deref())
            .await?;
        let invites = raw
            .get("invites")
            .or_else(|| raw.get("items"))
            .cloned()
            .unwrap_or_else(|| json!([]));
        Ok(json!({
            "invites": invites,
            "active_count": raw.get("active_count").cloned().unwrap_or_else(|| json!(0)),
            "server_now_ms": raw.get("server_now_ms").cloned().unwrap_or(Value::Null),
        }))
    }

    async fn rpc_shares_invites_create(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct InvitePermInput {
            #[serde(default)]
            view: bool,
            #[serde(default)]
            control: bool,
            #[serde(default)]
            clipboard: bool,
            #[serde(default)]
            files: bool,
        }
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            #[serde(default)]
            agent_id: Option<String>,
            #[serde(default)]
            label: Option<String>,
            #[serde(default)]
            permissions: Option<InvitePermInput>,
            #[serde(alias = "duration_secs")]
            expires_in_secs: u64,
            #[serde(default)]
            allow_role_ids: Vec<String>,
            #[serde(default)]
            gpu_server: bool,
        }
        let p: P = serde_json::from_value(params)?;
        if p.expires_in_secs == 0 {
            return Err(MobileError::InvalidArgument(
                "expires_in_secs must be >= 1".into(),
            ));
        }
        let acc = self.require_active_account()?;

        // Forward `agent_id` and `permissions` (`view`, `control`, `clipboard`, `files`)
        // verbatim to the backend invite creation endpoint (`P1-13`).
        let mut body = serde_json::Map::new();
        body.insert("duration_secs".into(), json!(p.expires_in_secs as i64));
        if let Some(ref aid) = p.agent_id
            && !aid.trim().is_empty()
        {
            body.insert("agent_id".into(), json!(aid.trim()));
        }
        if let Some(ref perms) = p.permissions {
            body.insert(
                "permissions".into(),
                json!({
                    "view": perms.view || perms.control,
                    "control": perms.control,
                    "clipboard": perms.clipboard,
                    "files": perms.files,
                }),
            );
        }
        if let Some(ref lbl) = p.label
            && !lbl.trim().is_empty()
        {
            body.insert("label".into(), json!(lbl.trim()));
        }
        if !p.allow_role_ids.is_empty() {
            body.insert("allow_role_ids".into(), json!(p.allow_role_ids));
        }
        if p.gpu_server {
            body.insert("gpu_server".into(), json!(true));
        }

        let created = self
            .control
            .create_device_invite(&acc, p.tenant_id.as_deref(), &Value::Object(body))
            .await?;
        let invite_id = created
            .get("id")
            .or_else(|| created.get("invite_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let code = created
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let expires_at_ms = created
            .get("access_until_ms")
            .or_else(|| created.get("expires_at_ms"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let link = created
            .get("link")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "{}/join?code={}",
                    acc.server_url.trim_end_matches('/'),
                    urlencoding::encode(&code),
                )
            });
        Ok(json!({
            "invite_id": invite_id,
            "code": code,
            "link": link,
            "expires_at_ms": expires_at_ms,
            "join_command": created.get("join_command").cloned().unwrap_or(Value::Null),
        }))
    }

    async fn rpc_shares_invites_revoke(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            invite_id: String,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let _ = self
            .control
            .revoke_device_invite(&acc, p.tenant_id.as_deref(), &p.invite_id)
            .await?;
        Ok(json!({ "ok": true }))
    }

    // ─── MeshHarbor 8.0.0: Quick Drop (M9) ──────────────────────────────────

    async fn rpc_quickdrop_config_get(&self) -> Result<Value> {
        Ok(serde_json::to_value(self.quickdrop.config_view())?)
    }

    async fn rpc_quickdrop_config_set(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            download_dir: Option<String>,
            #[serde(default)]
            auto_accept_own_devices: Option<bool>,
            #[serde(default)]
            max_file_bytes: Option<u64>,
        }
        let p: P = serde_json::from_value(params)?;
        let updated = self.quickdrop.update_config(
            p.download_dir.as_deref(),
            p.auto_accept_own_devices,
            p.max_file_bytes,
        )?;
        Ok(serde_json::to_value(updated)?)
    }

    async fn rpc_quickdrop_send(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            target_device_id: String,
            kind: String,
            #[serde(default)]
            transfer_id: Option<String>,
            #[serde(default)]
            text: Option<String>,
            #[serde(default)]
            file_path: Option<String>,
            #[serde(default, alias = "file_name")]
            filename: Option<String>,
            #[serde(default)]
            inline_content_b64: Option<String>,
            #[serde(default)]
            sha256: Option<String>,
            #[serde(default)]
            size_bytes: Option<u64>,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let target_id = validate_target_device_id(&p.target_device_id)?;
        let kind = p.kind.trim().to_ascii_lowercase();
        if kind != "text" && kind != "file" {
            return Err(MobileError::InvalidArgument(format!(
                "invalid quick drop kind '{}' (expected 'text' or 'file')",
                p.kind
            )));
        }

        // Accept optional client-supplied `transfer_id` (validated strictly) or generate one,
        // and register the transfer + cancellation token BEFORE hashing/streaming so mid-upload
        // `quickdrop.cancel(transfer_id)` aborts immediately (P1-05).
        let transfer_id = match p.transfer_id.as_deref() {
            Some(raw) => validate_transfer_id(raw)?,
            None => uuid::Uuid::new_v4().to_string(),
        };
        let initial_bytes_total = p.size_bytes.unwrap_or(0);
        // P1-07: Reusing an already-terminal transfer ID (`completed`, `failed`, `rejected`,
        // `cancelled`) in EITHER outgoing or incoming tracking MUST short-circuit BEFORE
        // registering, hashing, or submitting any relay offer!
        if let Some(snap) = self.quickdrop.get_terminal_transfer_any(&transfer_id) {
            let mut out = json!({
                "ok": snap.ok,
                "transfer_id": transfer_id,
                "status": snap.status,
                "bytes_sent": snap.bytes_sent,
                "bytes_total": snap.bytes_total,
            });
            if let Some(err) = snap.error {
                out["error"] = json!(err);
            }
            return Ok(out);
        }
        let (mut cancel_token, terminal_token) = self.quickdrop.register_transfer_tokens(
            &transfer_id,
            &target_id,
            &kind,
            "queued",
            0,
            initial_bytes_total,
            None,
        );
        if cancel_token.is_cancelled() {
            let eff = self.quickdrop.update_transfer(
                &transfer_id,
                "cancelled",
                0,
                initial_bytes_total,
                None,
            );
            let snap = self.quickdrop.get_terminal_transfer_any(&transfer_id);
            let final_status = snap.as_ref().map(|s| s.status.as_str()).unwrap_or(&eff);
            let final_ok = snap.as_ref().map(|s| s.ok).unwrap_or(final_status != "failed");
            let final_sent = snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0);
            let final_total = snap
                .as_ref()
                .map(|s| s.bytes_total)
                .unwrap_or(initial_bytes_total);
            let final_err = snap.as_ref().and_then(|s| s.error.clone());
            emit_json_event_cb(
                &self.event_cb,
                MobileQuickDropStore::build_status_event(
                    &transfer_id,
                    final_status,
                    final_sent,
                    final_total,
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    final_err.clone(),
                ),
            );
            let mut out = json!({
                "ok": final_ok,
                "transfer_id": transfer_id,
                "status": final_status,
                "bytes_sent": final_sent,
                "bytes_total": final_total,
            });
            if let Some(err) = final_err {
                out["error"] = json!(err);
            }
            return Ok(out);
        }
        if let Some(snap) = self.quickdrop.get_terminal_transfer_any(&transfer_id) {
            let mut out = json!({
                "ok": snap.ok,
                "transfer_id": transfer_id,
                "status": snap.status,
                "bytes_sent": snap.bytes_sent,
                "bytes_total": snap.bytes_total,
            });
            if let Some(err) = snap.error {
                out["error"] = json!(err);
            }
            return Ok(out);
        }

        let max_file_bytes = self.quickdrop.max_file_bytes();
        let source_device_id = acc.agent_id.clone().unwrap_or_default();
        let source_device_name = acc.device_name.clone();

        struct PreparedSend {
            file_name: Option<String>,
            file_path: Option<PathBuf>,
            text_preview: Option<String>,
            bytes_total: u64,
            sha256: String,
            inline_b64: Option<String>,
            chunked_file: Option<Arc<std::sync::Mutex<std::fs::File>>>,
        }

        let prepared = match kind.as_str() {
            "text" => {
                let (raw_bytes, b64) = if let Some(txt) = p.text.as_deref() {
                    if txt.is_empty() {
                        return Err(MobileError::InvalidArgument(
                            "quickdrop text cannot be empty".into(),
                        ));
                    }
                    if txt.len() > QUICK_DROP_MAX_TEXT_BYTES {
                        return Err(MobileError::InvalidArgument(format!(
                            "quickdrop text exceeds {QUICK_DROP_MAX_TEXT_BYTES} byte limit"
                        )));
                    }
                    let raw = txt.as_bytes().to_vec();
                    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
                    (raw, encoded)
                } else if let Some(b64) = p.inline_content_b64.as_deref() {
                    let raw = decode_bounded_inline_b64(b64, QUICK_DROP_MAX_TEXT_BYTES)?;
                    if raw.is_empty() || std::str::from_utf8(&raw).is_err() {
                        return Err(MobileError::InvalidArgument(
                            "quickdrop text inline_content_b64 must be non-empty UTF-8".into(),
                        ));
                    }
                    (raw, b64.trim().to_string())
                } else {
                    return Err(MobileError::InvalidArgument(
                        "quickdrop.send with kind='text' requires 'text' or 'inline_content_b64'"
                            .into(),
                    ));
                };
                let sha = qd_sha256_hex(&raw_bytes);
                if let Some(exp) = p.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    && !exp.eq_ignore_ascii_case(&sha)
                {
                    return Err(MobileError::InvalidArgument(
                        "quickdrop sha256 mismatch".into(),
                    ));
                }
                let text_str = String::from_utf8_lossy(&raw_bytes);
                let preview: String = text_str.chars().take(160).collect();
                PreparedSend {
                    file_name: None,
                    file_path: None,
                    text_preview: Some(preview),
                    bytes_total: raw_bytes.len() as u64,
                    sha256: sha,
                    inline_b64: Some(b64),
                    chunked_file: None,
                }
            }
            _ => {
                if let Some(path_raw) = p
                    .file_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let path = PathBuf::from(path_raw);
                    let raw_name = p
                        .filename
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| path.file_name().and_then(|n| n.to_str()))
                        .ok_or_else(|| {
                            MobileError::InvalidArgument(
                                "could not determine filename for file_path".into(),
                            )
                        })?;
                    let safe_name = sanitize_drop_filename(raw_name)?;
                    let expected_sha = p.sha256.clone();
                    let expected_size = p.size_bytes;
                    let hash_path = path.clone();
                    let hash_cancel = cancel_token.clone();
                    let hash_terminal = terminal_token.clone();

                    let (actual_bytes, sha, inline_b64, chunked_file) =
                        tokio::task::spawn_blocking(move || -> Result<_> {
                            use std::io::{Read, Seek, SeekFrom};
                            let mut f = std::fs::File::open(&hash_path)?;
                            let meta = f.metadata()?;
                            if !meta.is_file() {
                                return Err(MobileError::InvalidArgument(
                                    "file_path must point to a regular file".into(),
                                ));
                            }
                            let initial_len = meta.len();
                            if initial_len > max_file_bytes {
                                return Err(MobileError::InvalidArgument(format!(
                                    "file size {initial_len} exceeds quick drop limit {max_file_bytes}"
                                )));
                            }
                            let mut hasher = Sha256::new();
                            let mut buf = [0u8; 64 * 1024];
                            let mut total_read: u64 = 0;
                            let mut inline_buf = if initial_len <= QUICK_DROP_INLINE_MAX_BYTES {
                                Some(Vec::with_capacity(initial_len as usize))
                            } else {
                                None
                            };
                            loop {
                                if hash_cancel.is_cancelled() || hash_terminal.is_cancelled() {
                                    return Ok((0, String::new(), None, None));
                                }
                                let n = f.read(&mut buf)?;
                                if n == 0 {
                                    break;
                                }
                                total_read = total_read.saturating_add(n as u64);
                                if total_read > max_file_bytes {
                                    return Err(MobileError::InvalidArgument(format!(
                                        "file grew past quick drop limit {max_file_bytes}"
                                    )));
                                }
                                hasher.update(&buf[..n]);
                                if let Some(ib) = inline_buf.as_mut() {
                                    if total_read > QUICK_DROP_INLINE_MAX_BYTES {
                                        inline_buf = None;
                                    } else {
                                        ib.extend_from_slice(&buf[..n]);
                                    }
                                }
                            }
                            if hash_cancel.is_cancelled() || hash_terminal.is_cancelled() {
                                return Ok((0, String::new(), None, None));
                            }
                            if total_read != initial_len {
                                return Err(MobileError::Protocol(format!(
                                    "source file changed while reading ({initial_len} -> {total_read})"
                                )));
                            }
                            if let Some(exp_sz) = expected_size
                                && exp_sz != total_read
                            {
                                return Err(MobileError::InvalidArgument(format!(
                                    "size_bytes mismatch (expected {exp_sz}, actual {total_read})"
                                )));
                            }
                            let sha = hex::encode(hasher.finalize());
                            if let Some(exp) =
                                expected_sha.as_deref().map(str::trim).filter(|s| !s.is_empty())
                                && !exp.eq_ignore_ascii_case(&sha)
                            {
                                return Err(MobileError::InvalidArgument(
                                    "quickdrop sha256 mismatch".into(),
                                ));
                            }
                            if total_read <= QUICK_DROP_INLINE_MAX_BYTES {
                                let b64 = inline_buf.map(|b| {
                                    base64::engine::general_purpose::STANDARD.encode(&b)
                                });
                                Ok((total_read, sha, b64, None))
                            } else {
                                f.seek(SeekFrom::Start(0))?;
                                Ok((
                                    total_read,
                                    sha,
                                    None,
                                    Some(Arc::new(std::sync::Mutex::new(f))),
                                ))
                            }
                        })
                        .await
                        .map_err(|e| MobileError::Other(format!("file hash task failed: {e}")))??;

                    PreparedSend {
                        file_name: Some(safe_name),
                        file_path: Some(path),
                        text_preview: None,
                        bytes_total: actual_bytes,
                        sha256: sha,
                        inline_b64,
                        chunked_file,
                    }
                } else if let Some(b64) = p.inline_content_b64.as_deref() {
                    let raw_name = p
                        .filename
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            MobileError::InvalidArgument(
                                "filename is required when sending inline file bytes".into(),
                            )
                        })?;
                    let safe_name = sanitize_drop_filename(raw_name)?;
                    let max_inline = (max_file_bytes.min(QUICK_DROP_INLINE_MAX_BYTES)) as usize;
                    let raw = decode_bounded_inline_b64(b64, max_inline)?;
                    if let Some(exp_sz) = p.size_bytes
                        && exp_sz != raw.len() as u64
                    {
                        return Err(MobileError::InvalidArgument(format!(
                            "size_bytes mismatch (expected {exp_sz}, actual {})",
                            raw.len()
                        )));
                    }
                    let sha = qd_sha256_hex(&raw);
                    if let Some(exp) = p.sha256.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        && !exp.eq_ignore_ascii_case(&sha)
                    {
                        return Err(MobileError::InvalidArgument(
                            "quickdrop sha256 mismatch".into(),
                        ));
                    }
                    PreparedSend {
                        file_name: Some(safe_name),
                        file_path: None,
                        text_preview: None,
                        bytes_total: raw.len() as u64,
                        sha256: sha,
                        inline_b64: Some(b64.trim().to_string()),
                        chunked_file: None,
                    }
                } else {
                    return Err(MobileError::InvalidArgument(
                        "quickdrop.send with kind='file' requires 'file_path' or 'inline_content_b64'"
                            .into(),
                    ));
                }
            }
        };

        let is_chunked = prepared.chunked_file.is_some();
        let total_chunks = if is_chunked {
            prepared
                .bytes_total
                .div_ceil(QUICK_DROP_CHUNK_BYTES as u64) as u32
        } else {
            0
        };

        // Re-check account ownership and cancellation right after file hashing before posting offer (P1-04, P1-12).
        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
            return Err(MobileError::Auth(
                "account session changed during quickdrop.send".into(),
            ));
        }
        if cancel_token.is_cancelled() {
            let eff = self.quickdrop.update_transfer(
                &transfer_id,
                "cancelled",
                0,
                prepared.bytes_total,
                None,
            );
            let snap = self.quickdrop.get_terminal_transfer_any(&transfer_id);
            let final_status = snap.as_ref().map(|s| s.status.as_str()).unwrap_or(&eff);
            let final_ok = snap.as_ref().map(|s| s.ok).unwrap_or(final_status != "failed");
            let final_sent = snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0);
            let final_total = snap
                .as_ref()
                .map(|s| s.bytes_total)
                .unwrap_or(prepared.bytes_total);
            let final_err = snap.as_ref().and_then(|s| s.error.clone());
            emit_json_event_cb(
                &self.event_cb,
                MobileQuickDropStore::build_status_event(
                    &transfer_id,
                    final_status,
                    final_sent,
                    final_total,
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    final_err.clone(),
                ),
            );
            let mut out = json!({
                "ok": final_ok,
                "transfer_id": transfer_id,
                "status": final_status,
                "bytes_sent": final_sent,
                "bytes_total": final_total,
            });
            if let Some(err) = final_err {
                out["error"] = json!(err);
            }
            return Ok(out);
        }
        // P1-07: Re-check all terminal statuses (checking outgoing first so a nonterminal
        // incoming record cannot mask a terminal outgoing record!) right before posting offer.
        if let Some(snap) = self.quickdrop.get_terminal_transfer_any(&transfer_id) {
            let mut out = json!({
                "ok": snap.ok,
                "transfer_id": transfer_id,
                "status": snap.status,
                "bytes_sent": snap.bytes_sent,
                "bytes_total": snap.bytes_total,
            });
            if let Some(err) = snap.error {
                out["error"] = json!(err);
            }
            return Ok(out);
        }

        let mut offer = json!({
            "action": "offer",
            "signal_type": "offer",
            "transfer_id": transfer_id,
            "source_device_id": source_device_id,
            "source_device_name": source_device_name,
            "target_device_id": target_id,
            "kind": kind,
            "file_name": prepared.file_name,
            "text_preview": prepared.text_preview,
            "bytes_total": prepared.bytes_total,
            "sha256": prepared.sha256,
            "inline_content_b64": prepared.inline_b64,
        });
        if is_chunked {
            offer["chunked"] = json!(true);
            offer["chunk_size"] = json!(QUICK_DROP_CHUNK_BYTES);
            offer["total_chunks"] = json!(total_chunks);
        }

        let offer_resp = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.send".into(),
                    ));
                }
                let eff = self.quickdrop.update_transfer(
                    &transfer_id,
                    "cancelled",
                    0,
                    prepared.bytes_total,
                    None,
                );
                let snap = self.quickdrop.get_terminal_transfer_any(&transfer_id);
                let final_status = snap.as_ref().map(|s| s.status.as_str()).unwrap_or(&eff);
                let final_ok = snap.as_ref().map(|s| s.ok).unwrap_or(final_status != "failed");
                let final_sent = snap.as_ref().map(|s| s.bytes_sent).unwrap_or(0);
                let final_total = snap
                    .as_ref()
                    .map(|s| s.bytes_total)
                    .unwrap_or(prepared.bytes_total);
                let final_err = snap.as_ref().and_then(|s| s.error.clone());
                emit_json_event_cb(
                    &self.event_cb,
                    MobileQuickDropStore::build_status_event(
                        &transfer_id,
                        final_status,
                        final_sent,
                        final_total,
                        snap.as_ref().and_then(|s| s.saved_path.clone()),
                        snap.as_ref().and_then(|s| s.text.clone()),
                        final_err.clone(),
                    ),
                );
                let mut out = json!({
                    "ok": final_ok,
                    "transfer_id": transfer_id,
                    "status": final_status,
                    "bytes_sent": final_sent,
                    "bytes_total": final_total,
                });
                if let Some(err) = final_err {
                    out["error"] = json!(err);
                }
                return Ok(out);
            }
            _ = terminal_token.cancelled() => {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.send".into(),
                    ));
                }
                if let Some(snap) = self.quickdrop.get_terminal_transfer_any(&transfer_id) {
                    let mut out = json!({
                        "ok": snap.ok,
                        "transfer_id": transfer_id,
                        "status": snap.status,
                        "bytes_sent": snap.bytes_sent,
                        "bytes_total": snap.bytes_total,
                    });
                    if let Some(err) = snap.error {
                        out["error"] = json!(err);
                    }
                    return Ok(out);
                }
                return Ok(json!({
                    "ok": false,
                    "transfer_id": transfer_id,
                    "status": "failed",
                    "bytes_sent": 0,
                    "bytes_total": prepared.bytes_total,
                }));
            }
            res = self.control.post_quick_drop_relay(&acc, &offer) => res?,
        };

        // Post-await account boundary fence (P1-12).
        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
            return Err(MobileError::Auth(
                "account session changed during quickdrop.send".into(),
            ));
        }

        let effective_tid = offer_resp
            .get("transfer_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&transfer_id)
            .to_string();
        let parsed_status_owned = offer_resp
            .get("status")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        let parsed_status = parsed_status_owned.as_deref();
        let requires_consent = offer_resp
            .get("requires_receiver_consent")
            .and_then(Value::as_bool)
            .unwrap_or(parsed_status == Some("awaiting_accept"));
        let delivered = offer_resp
            .get("delivered")
            .and_then(Value::as_bool)
            .unwrap_or(matches!(
                parsed_status,
                Some("accepted") | Some("sending") | Some("completed")
            ));
        // P1-06: Explicit POSITIVE acceptance gate matching deferred resume.
        let positively_accepted = !requires_consent
            && delivered
            && matches!(parsed_status, Some("accepted") | Some("sending"));
        let raw_status = if requires_consent
            && !matches!(
                parsed_status,
                Some("completed" | "failed" | "rejected" | "cancelled" | "canceled")
            ) {
            "awaiting_accept"
        } else {
            match parsed_status {
                Some("queued") => "queued",
                Some("awaiting_accept") => "awaiting_accept",
                Some("accepted") | Some("sending") => {
                    if delivered {
                        "sending"
                    } else {
                        "queued"
                    }
                }
                Some("completed") => "completed",
                Some("failed") => "failed",
                Some("rejected") => "rejected",
                Some("cancelled") | Some("canceled") => "cancelled",
                _ => "queued",
            }
        };
        let mut bytes_sent = offer_resp
            .get("bytes_sent")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                if raw_status == "completed" {
                    prepared.bytes_total
                } else {
                    0
                }
            });

        cancel_token = self.quickdrop.bind_transfer_alias(
            &transfer_id,
            &effective_tid,
            &target_id,
            &kind,
            raw_status,
            bytes_sent,
            prepared.bytes_total,
        );
        let mut status = self.quickdrop.update_transfer(
            &effective_tid,
            raw_status,
            bytes_sent,
            prepared.bytes_total,
            None,
        );

        // P1-07: Stop immediately (never stream chunks or queue pending_outgoing) whenever
        // the effective stored status is already terminal (`completed`, `failed`, `rejected`,
        // `cancelled`) or cancelled via token.
        if is_terminal_status(&status) || cancel_token.is_cancelled() {
            if !is_terminal_status(&status) {
                status = self.quickdrop.update_transfer(
                    &effective_tid,
                    "cancelled",
                    bytes_sent,
                    prepared.bytes_total,
                    None,
                );
            }
            let snap = self
                .quickdrop
                .get_terminal_transfer_any(&effective_tid)
                .or_else(|| self.quickdrop.get_transfer(&effective_tid));
            let final_sent = snap.as_ref().map(|s| s.bytes_sent).unwrap_or(bytes_sent);
            let final_total = snap
                .as_ref()
                .map(|s| s.bytes_total)
                .unwrap_or(prepared.bytes_total);
            let final_err = snap.as_ref().and_then(|s| s.error.clone());
            emit_json_event_cb(
                &self.event_cb,
                MobileQuickDropStore::build_status_event(
                    &effective_tid,
                    &status,
                    final_sent,
                    final_total,
                    snap.as_ref().and_then(|s| s.saved_path.clone()),
                    snap.as_ref().and_then(|s| s.text.clone()),
                    final_err.clone(),
                ),
            );
            let mut out = json!({
                "ok": status != "failed",
                "transfer_id": effective_tid,
                "status": status,
                "bytes_sent": final_sent,
                "bytes_total": final_total,
            });
            if let Some(err) = final_err {
                out["error"] = json!(err);
            }
            return Ok(out);
        }

        // Stream 2 MiB chunks sequentially within the server's 8 MiB JSON body ceiling
        // ONLY when the offer response explicitly confirms positive acceptance (`accepted`
        // or `sending`) without requiring receiver consent (P1-06) AND the effective stored
        // status is non-terminal (P1-07).
        // For `awaiting_accept`, `queued`, unknown, or non-accepted non-terminal statuses,
        // retain source metadata in `pending_outgoing` so incoming `accept`/`sending` WS
        // signals, `quickdrop.status`, `quickdrop.resume_chunks`, or the background status
        // watcher resume cleanly once positive acceptance arrives.
        if let Some(file_arc) = prepared.chunked_file {
            if positively_accepted && !is_terminal_status(&status) {
                let path_ref = prepared.file_path.as_deref().unwrap_or_else(|| Path::new(""));
                let (next_status, next_sent) = stream_outgoing_chunks_loop(
                    &self.control,
                    &self.quickdrop,
                    &self.store,
                    &self.account_generation,
                    &self.event_cb,
                    &acc,
                    expected_acc_gen,
                    &effective_tid,
                    &target_id,
                    &kind,
                    path_ref,
                    Some(file_arc),
                    0,
                    total_chunks,
                    0,
                    prepared.bytes_total,
                    &prepared.sha256,
                    &cancel_token,
                )
                .await?;
                status = next_status;
                bytes_sent = next_sent;
            } else if !is_terminal_status(&status)
                && let Some(src_path) = prepared.file_path
            {
                drop(file_arc);
                let created_at_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                self.quickdrop.register_pending_outgoing(
                    PendingOutgoingChunkedTransfer {
                        transfer_id: effective_tid.clone(),
                        file_path: src_path,
                        target_device_id: target_id.clone(),
                        kind: kind.clone(),
                        total_chunks,
                        bytes_total: prepared.bytes_total,
                        sha256: prepared.sha256.clone(),
                        account_id: acc.id.clone(),
                        account_generation: expected_acc_gen,
                        next_chunk_index: 0,
                        bytes_sent: 0,
                        receiver_accepted: false,
                        streaming_active: false,
                        created_at_ms,
                    },
                );
                spawn_pending_outgoing_watcher(
                    self.rt.handle(),
                    Arc::clone(&self.control),
                    Arc::clone(&self.quickdrop),
                    Arc::clone(&self.store),
                    Arc::clone(&self.account_generation),
                    Arc::clone(&self.event_cb),
                    acc.clone(),
                    expected_acc_gen,
                    effective_tid.clone(),
                    cancel_token.clone(),
                );
            }
        }

        // Guard terminal cancellation one last time without overwriting an already-terminal status!
        if !is_terminal_status(&status)
            && (cancel_token.is_cancelled() || self.quickdrop.is_transfer_cancelled(&effective_tid))
        {
            status = self.quickdrop.update_transfer(
                &effective_tid,
                "cancelled",
                bytes_sent,
                prepared.bytes_total,
                None,
            );
        }

        Ok(json!({
            "ok": status != "failed",
            "transfer_id": effective_tid,
            "status": status,
            "bytes_sent": bytes_sent,
            "bytes_total": prepared.bytes_total,
        }))
    }

    async fn rpc_quickdrop_status(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            transfer_id: String,
        }
        let p: P = serde_json::from_value(params)?;
        let tid = p.transfer_id.trim();
        if tid.is_empty() {
            return Err(MobileError::InvalidArgument(
                "transfer_id cannot be empty".into(),
            ));
        }
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        match self.control.get_quick_drop_status(&acc, tid).await {
            Ok(resp) => {
                // P1-12: Fence delayed status response against account switch / logout.
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.status".into(),
                    ));
                }
                let server_status = resp
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("queued")
                    .to_string();
                let bytes_sent = resp.get("bytes_sent").and_then(Value::as_u64).unwrap_or(0);
                let bytes_total = resp.get("bytes_total").and_then(Value::as_u64).unwrap_or(0);
                let error = resp
                    .get("error")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let eff_status = self.quickdrop.update_transfer(
                    tid,
                    &server_status,
                    bytes_sent,
                    bytes_total,
                    error.clone(),
                );
                if eff_status == "sending"
                    && self.quickdrop.has_accepted_unclaimed_pending_outgoing(tid)
                {
                    spawn_resume_outgoing_chunks(
                        self.rt.handle(),
                        Arc::clone(&self.control),
                        Arc::clone(&self.quickdrop),
                        Arc::clone(&self.store),
                        Arc::clone(&self.account_generation),
                        Arc::clone(&self.event_cb),
                        tid.to_string(),
                    );
                }
                let local = self.quickdrop.get_transfer(tid);
                // P1-09: Untracked transfers (neither a tracked outgoing transfer nor a
                // locally materialized incoming transfer) MUST NEVER propagate relay `"completed"`!
                let final_status = match local.as_ref() {
                    Some(l) => l.status.clone(),
                    None if eff_status == "completed" => "sending".to_string(),
                    None => eff_status,
                };
                let final_sent = local
                    .as_ref()
                    .map(|l| l.bytes_sent)
                    .unwrap_or(bytes_sent);
                let final_total = local
                    .as_ref()
                    .map(|l| if l.bytes_total > 0 { l.bytes_total } else { bytes_total })
                    .unwrap_or(bytes_total);
                let mut out = json!({
                    "ok": final_status != "failed",
                    "transfer_id": tid,
                    "status": final_status,
                    "bytes_sent": final_sent,
                    "bytes_total": final_total,
                });
                if let Some(sp) = local.as_ref().and_then(|l| l.saved_path.clone()) {
                    out["saved_path"] = json!(sp);
                }
                if let Some(txt) = local.as_ref().and_then(|l| l.text.clone()) {
                    out["text"] = json!(txt);
                }
                if let Some(err) = local.and_then(|l| l.error).or(error) {
                    out["error"] = json!(err);
                }
                Ok(out)
            }
            Err(err) => {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.status".into(),
                    ));
                }
                if let Some(local) = self.quickdrop.get_transfer(tid) {
                    Ok(serde_json::to_value(local)?)
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn rpc_quickdrop_resume_chunks(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            transfer_id: String,
        }
        let p: P = serde_json::from_value(params)?;
        let tid = validate_transfer_id(&p.transfer_id)?;
        let acc = self.require_active_account()?;
        let cur_acc_gen = self.account_generation.load(Ordering::SeqCst);

        // P1-06: Require an explicit positive acceptance state (`accepted` / `sending`)
        // confirmed by receiver/relay before claiming/streaming a deferred > 4 MiB transfer!
        if self.quickdrop.has_unclaimed_pending_outgoing(&tid)
            && !self.quickdrop.has_accepted_unclaimed_pending_outgoing(&tid)
        {
            match self.control.get_quick_drop_status(&acc, &tid).await {
                Ok(resp) => {
                    if !self.is_account_session_current(&acc.id, cur_acc_gen) {
                        return Err(MobileError::Auth(
                            "account session changed during quickdrop.resume_chunks".into(),
                        ));
                    }
                    let raw = resp
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    match raw.as_str() {
                        "accepted" | "sending" => {
                            let _ = self.quickdrop.mark_pending_outgoing_accepted(&tid);
                        }
                        "rejected" | "cancelled" | "canceled" | "failed" | "completed" => {
                            let sent = resp.get("bytes_sent").and_then(Value::as_u64).unwrap_or(0);
                            let total = resp.get("bytes_total").and_then(Value::as_u64).unwrap_or(0);
                            let err = resp
                                .get("error")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            let _ = self.quickdrop.update_transfer(&tid, &raw, sent, total, err);
                            self.quickdrop.finish_pending_outgoing(&tid);
                            if let Some(local) = self.quickdrop.get_transfer(&tid) {
                                return Ok(serde_json::to_value(local)?);
                            }
                        }
                        _ => {
                            // Still awaiting acceptance or unknown status: NEVER claim/stream yet!
                            if let Some(local) = self.quickdrop.get_transfer(&tid) {
                                return Ok(serde_json::to_value(local)?);
                            }
                            return Ok(json!({
                                "ok": true,
                                "transfer_id": tid,
                                "status": "awaiting_accept",
                                "bytes_sent": 0,
                                "bytes_total": 0,
                            }));
                        }
                    }
                }
                Err(_) => {
                    if !self.is_account_session_current(&acc.id, cur_acc_gen) {
                        return Err(MobileError::Auth(
                            "account session changed during quickdrop.resume_chunks".into(),
                        ));
                    }
                    if let Some(local) = self.quickdrop.get_transfer(&tid) {
                        return Ok(serde_json::to_value(local)?);
                    }
                }
            }
        }

        if let Some((pending, cancel_token)) = self.quickdrop.claim_pending_outgoing(&tid) {
            if pending.account_id != acc.id || pending.account_generation != cur_acc_gen {
                self.quickdrop.finish_pending_outgoing(&tid);
                return Err(MobileError::Auth(
                    "pending quick drop transfer belongs to a different account session".into(),
                ));
            }
            let (status, bytes_sent) = stream_outgoing_chunks_loop(
                &self.control,
                &self.quickdrop,
                &self.store,
                &self.account_generation,
                &self.event_cb,
                &acc,
                pending.account_generation,
                &pending.transfer_id,
                &pending.target_device_id,
                &pending.kind,
                &pending.file_path,
                None,
                pending.next_chunk_index,
                pending.total_chunks,
                pending.bytes_sent,
                pending.bytes_total,
                &pending.sha256,
                &cancel_token,
            )
            .await?;
            return Ok(json!({
                "ok": status != "failed",
                "transfer_id": tid,
                "status": status,
                "bytes_sent": bytes_sent,
                "bytes_total": pending.bytes_total,
            }));
        }

        if let Some(local) = self.quickdrop.get_transfer(&tid) {
            return Ok(serde_json::to_value(local)?);
        }
        Err(MobileError::InvalidArgument(format!(
            "no pending chunked transfer found for transfer_id '{tid}'"
        )))
    }

    async fn rpc_quickdrop_respond(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            transfer_id: String,
            accept: bool,
            #[serde(default)]
            target_device_id: Option<String>,
            #[serde(default)]
            kind: Option<String>,
        }
        let p: P = serde_json::from_value(params)?;
        let tid = p.transfer_id.trim();
        if tid.is_empty() {
            return Err(MobileError::InvalidArgument(
                "transfer_id cannot be empty".into(),
            ));
        }
        let acc = self.require_active_account()?;
        let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
        let (tracked_target, tracked_kind) = self.quickdrop.resolve_transfer_target_and_kind(tid);
        let target_opt = p
            .target_device_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tracked_target)
            .or_else(|| acc.agent_id.clone());
        let kind_opt = p
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tracked_kind);
        let kind_str = kind_opt.as_deref().unwrap_or("file");

        if !p.accept {
            self.quickdrop.reject_incoming(tid);
            let mut body = json!({
                "action": "reject",
                "signal_type": "reject",
                "transfer_id": tid,
                "accept": false,
            });
            if let Some(ref t) = target_opt {
                body["target_device_id"] = json!(t);
            }
            if let Some(ref k) = kind_opt {
                body["kind"] = json!(k);
            }
            let resp = self.control.post_quick_drop_relay(&acc, &body).await?;
            if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                return Err(MobileError::Auth(
                    "account session changed during quickdrop.respond".into(),
                ));
            }
            let status = resp
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("rejected");
            return Ok(json!({
                "ok": true,
                "transfer_id": tid,
                "status": status,
            }));
        }

        // Accepting: materialize buffered inline offers (verifying SHA-256 + size + atomic write)
        // BEFORE reporting `"completed"`, or open `.part` staging for chunked offers (P1-07, P1-09, P1-12).
        let tid_owned = tid.to_string();
        let qd_clone = Arc::clone(&self.quickdrop);
        let accept_outcome =
            tokio::task::spawn_blocking(move || qd_clone.accept_incoming(&tid_owned))
                .await
                .map_err(|e| MobileError::Other(format!("quickdrop accept task failed: {e}")))?;

        // P1-12: Fence post-materialization commit/emission against account switch!
        if !self.is_account_session_current(&acc.id, expected_acc_gen) {
            return Err(MobileError::Auth(
                "account session changed during quickdrop.respond".into(),
            ));
        }

        let mut accept_body = json!({
            "action": "accept",
            "signal_type": "accept",
            "transfer_id": tid,
            "accept": true,
        });
        if let Some(ref t) = target_opt {
            accept_body["target_device_id"] = json!(t);
        }
        if let Some(ref k) = kind_opt {
            accept_body["kind"] = json!(k);
        }

        match accept_outcome {
            AcceptIncomingOutcome::Materialized(snap) => {
                if let Err(e) = self.control.post_quick_drop_relay(&acc, &accept_body).await {
                    warn!(transfer_id = tid, %e, "quickdrop.respond: relay accept failed");
                }
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.respond".into(),
                    ));
                }
                if let Err(e) = self
                    .control
                    .post_quick_drop_status(
                        &acc,
                        tid,
                        target_opt.as_deref(),
                        kind_str,
                        "completed",
                        snap.bytes_sent,
                        snap.bytes_total,
                        None,
                    )
                    .await
                {
                    warn!(transfer_id = tid, %e, "quickdrop.respond: relay completed status failed");
                }
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.respond".into(),
                    ));
                }
                emit_json_event_cb(
                    &self.event_cb,
                    MobileQuickDropStore::build_status_event(
                        tid,
                        "completed",
                        snap.bytes_sent,
                        snap.bytes_total,
                        snap.saved_path.clone(),
                        snap.text.clone(),
                        None,
                    ),
                );
                let mut out = json!({
                    "ok": true,
                    "transfer_id": tid,
                    "status": "completed",
                    "bytes_sent": snap.bytes_sent,
                    "bytes_total": snap.bytes_total,
                });
                if let Some(sp) = snap.saved_path {
                    out["saved_path"] = json!(sp);
                }
                if let Some(txt) = snap.text {
                    out["text"] = json!(txt);
                }
                Ok(out)
            }
            AcceptIncomingOutcome::Failed(snap) => {
                let err_msg = snap
                    .error
                    .clone()
                    .unwrap_or_else(|| "quick drop verification failed".to_string());
                let _ = self
                    .control
                    .post_quick_drop_status(
                        &acc,
                        tid,
                        target_opt.as_deref(),
                        kind_str,
                        "failed",
                        0,
                        snap.bytes_total,
                        Some(&err_msg),
                    )
                    .await;
                if self.is_account_session_current(&acc.id, expected_acc_gen) {
                    emit_json_event_cb(
                        &self.event_cb,
                        MobileQuickDropStore::build_status_event(
                            tid,
                            "failed",
                            0,
                            snap.bytes_total,
                            None,
                            None,
                            Some(err_msg.clone()),
                        ),
                    );
                }
                Err(MobileError::Protocol(err_msg))
            }
            AcceptIncomingOutcome::AlreadyTerminal(snap) => Ok(serde_json::to_value(snap)?),
            AcceptIncomingOutcome::AwaitingChunks(_) | AcceptIncomingOutcome::NotTracked => {
                let resp = self.control.post_quick_drop_relay(&acc, &accept_body).await?;
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Err(MobileError::Auth(
                        "account session changed during quickdrop.respond".into(),
                    ));
                }
                // P1-09: Never report `"completed"` for an unmaterialized incoming transfer,
                // even if the relay returns `"completed"` while we are still awaiting chunks!
                let relay_status = resp
                    .get("status")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "sending".to_string());
                let safe_status = match relay_status.as_str() {
                    "failed" | "cancelled" | "canceled" | "rejected" => {
                        if relay_status == "canceled" {
                            "cancelled"
                        } else {
                            relay_status.as_str()
                        }
                    }
                    _ => "sending",
                };
                Ok(json!({
                    "ok": safe_status != "failed",
                    "transfer_id": tid,
                    "status": safe_status,
                }))
            }
        }
    }

    async fn rpc_quickdrop_cancel(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            transfer_id: String,
            #[serde(default)]
            target_device_id: Option<String>,
            #[serde(default)]
            kind: Option<String>,
        }
        let p: P = serde_json::from_value(params)?;
        let tid = p.transfer_id.trim();
        if tid.is_empty() {
            return Err(MobileError::InvalidArgument(
                "transfer_id cannot be empty".into(),
            ));
        }
        // Immediately trip local cancellation token + abort any active chunk upload loop
        // BEFORE awaiting network I/O (P1-05).
        self.quickdrop.mark_cancelled(tid);
        if let Some(snap) = self.quickdrop.get_transfer(tid) {
            emit_json_event_cb(
                &self.event_cb,
                MobileQuickDropStore::build_status_event(
                    tid,
                    &snap.status,
                    snap.bytes_sent,
                    snap.bytes_total,
                    snap.saved_path.clone(),
                    snap.text.clone(),
                    snap.error.clone(),
                ),
            );
        }

        let acc = self.require_active_account()?;
        let (tracked_target, tracked_kind) = self.quickdrop.resolve_transfer_target_and_kind(tid);
        let mut body = json!({
            "action": "cancel",
            "signal_type": "cancel",
            "transfer_id": tid,
        });
        if let Some(t) = p
            .target_device_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tracked_target)
        {
            body["target_device_id"] = json!(t);
        }
        if let Some(k) = p
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or(tracked_kind)
        {
            body["kind"] = json!(k);
        }

        let resp = self.control.post_quick_drop_relay(&acc, &body).await?;
        let status = resp
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("cancelled");
        Ok(json!({
            "ok": true,
            "transfer_id": tid,
            "status": status,
        }))
    }

    // ─── MeshHarbor 8.0.0: Universal Encrypted Clipboard (M15) ──────────────

    async fn rpc_clipboard_config_get(&self) -> Result<Value> {
        Ok(serde_json::to_value(self.clipboard.config())?)
    }

    async fn rpc_clipboard_config_set(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            enabled: bool,
            #[serde(default)]
            skip_concealed: Option<bool>,
        }
        let p: P = serde_json::from_value(params)?;
        let updated = self.clipboard.update_config(p.enabled, p.skip_concealed)?;
        Ok(serde_json::to_value(updated)?)
    }

    async fn rpc_clipboard_push(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            content_type: String,
            #[serde(default)]
            text: Option<String>,
            #[serde(default)]
            inline_b64: Option<String>,
            #[serde(default)]
            sha256: Option<String>,
            #[serde(default)]
            concealed: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let acc = self.require_active_account()?;
        if acc.is_invite_only {
            return Err(MobileError::Auth(
                "temporary invite accounts cannot use Universal Clipboard".into(),
            ));
        }

        let source_device_id = acc.agent_id.clone().unwrap_or_else(|| acc.id.clone());
        let source_device_name = acc.device_name.clone();
        let Some(prepared) = self.clipboard.prepare_push(
            &p.content_type,
            p.text.as_deref(),
            p.inline_b64.as_deref(),
            p.sha256.as_deref(),
            p.concealed,
            &source_device_id,
            &source_device_name,
        )?
        else {
            // Concealed / sensitive clipboard entry skipped cleanly without storage or I/O!
            return Ok(json!({
                "ok": true,
                "item_id": "",
                "sha256": "",
                "skipped_concealed": true,
            }));
        };

        // SHA-256 loop guard: suppress re-broadcasting items just received from another device.
        if self.clipboard.is_loop_echo(&prepared.item.sha256) {
            let existing_id = self
                .clipboard
                .find_by_sha256(&prepared.item.sha256)
                .map(|i| i.id)
                .unwrap_or_default();
            return Ok(json!({
                "ok": true,
                "item_id": existing_id,
                "sha256": prepared.item.sha256,
                "loop_suppressed": true,
            }));
        }

        let item_id = prepared.item.id.clone();
        let sha256 = prepared.item.sha256.clone();
        let wire_body = json!({
            "id": item_id,
            "source_device_id": source_device_id,
            "source_device_name": source_device_name,
            "kind": prepared.server_kind,
            "content_b64": prepared.content_b64,
            "sha256": sha256,
            "concealed": p.concealed,
        });

        // P1-17: `record` re-checks `enabled` & `skip_concealed` under the store lock.
        if !self.clipboard.record(prepared.item, prepared.raw_bytes) {
            if p.concealed && self.clipboard.config().skip_concealed {
                return Ok(json!({
                    "ok": true,
                    "item_id": "",
                    "sha256": "",
                    "skipped_concealed": true,
                }));
            }
            return Err(MobileError::InvalidArgument(
                "universal clipboard sync is disabled".into(),
            ));
        }
        let _ = self.control.post_clipboard_push(&acc, &wire_body).await?;

        Ok(json!({
            "ok": true,
            "item_id": item_id,
            "sha256": sha256,
        }))
    }

    async fn rpc_clipboard_history(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize, Default)]
        struct P {
            #[serde(default)]
            limit: Option<u32>,
        }
        let p: P = serde_json::from_value(params).unwrap_or_default();
        if let Some(acc) = self.store.active_account()
            && !acc.is_invite_only
        {
            let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
            if let Ok(resp) = self.control.get_clipboard_history(&acc).await
                && self.is_account_session_current(&acc.id, expected_acc_gen)
                && let Some(items) = resp.get("items").and_then(Value::as_array)
            {
                // P1-16: Fence REST history merge under store lock with (account_id, account_generation).
                self.clipboard.merge_server_history_guarded(items, || {
                    self.is_account_session_current(&acc.id, expected_acc_gen)
                });
            }
        }
        let items = self.clipboard.history(p.limit);
        Ok(json!({ "items": items }))
    }

    async fn rpc_clipboard_pull_latest(&self) -> Result<Value> {
        let mut self_agent_id: Option<String> = None;
        if let Some(acc) = self.store.active_account()
            && !acc.is_invite_only
        {
            let expected_acc_gen = self.account_generation.load(Ordering::SeqCst);
            self_agent_id = acc.agent_id.clone();
            if let Ok(resp) = self.control.get_clipboard_history(&acc).await {
                if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                    return Ok(json!({ "item": null }));
                }
                if let Some(items) = resp.get("items").and_then(Value::as_array) {
                    self.clipboard.merge_server_history_guarded(items, || {
                        self.is_account_session_current(&acc.id, expected_acc_gen)
                    });
                }
            }
            if !self.is_account_session_current(&acc.id, expected_acc_gen) {
                return Ok(json!({ "item": null }));
            }
        }
        let latest = self.clipboard.latest();
        if let Some(ref item) = latest {
            let is_remote = self_agent_id
                .as_deref()
                .is_none_or(|sid| !sid.eq_ignore_ascii_case(&item.source_device_id));
            if is_remote {
                self.clipboard.stamp_applied(&item.sha256);
            }
        }
        Ok(json!({ "item": latest }))
    }

    async fn rpc_clipboard_clear(&self) -> Result<Value> {
        // Clear local ring + loop stamps and advance watermark so stale pre-clear
        // rows cannot resurrect if a legacy server lacks DELETE /api/account/clipboard.
        self.clipboard.clear_with_watermark(true);
        let mut cloud_cleared = false;
        if let Some(acc) = self.store.active_account()
            && !acc.is_invite_only
        {
            match self.control.delete_clipboard_history(&acc).await {
                Ok(_) => {
                    cloud_cleared = true;
                }
                Err(MobileError::Network(msg))
                    if msg.contains("(HTTP 404)") || msg.contains("(HTTP 405)") =>
                {
                    debug!("clipboard.clear: server does not expose DELETE /api/account/clipboard; local ring & watermark cleared");
                }
                Err(err) => {
                    warn!(%err, "clipboard.clear: cloud delete failed (local ring cleared & watermarked)");
                }
            }
        }
        Ok(json!({ "ok": true, "cloud_cleared": cloud_cleared }))
    }

    // ─── MeshHarbor 8.0.0: Wake-on-LAN & Safe Power Control (M16) ───────────

    async fn rpc_wol_wake(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            agent_id: String,
            #[serde(default)]
            mac: Option<String>,
            #[serde(default)]
            broadcast_ip: Option<String>,
            #[serde(default)]
            subnet: Option<String>,
            #[serde(default)]
            relay_agent_id: Option<String>,
            #[serde(default)]
            port: Option<u16>,
        }
        let p: P = serde_json::from_value(params)?;
        if let Some(port) = p.port
            && port != 9
            && port != 7
        {
            return Err(MobileError::InvalidArgument(format!(
                "WoL UDP port must be 9 or 7, got {port}"
            )));
        }
        let acc = self.require_active_account()?;
        let mut body = serde_json::Map::new();
        if let Some(ref mac) = p.mac
            && !mac.trim().is_empty()
        {
            body.insert("mac".into(), json!(mac.trim()));
        }
        if let Some(port) = p.port {
            body.insert("port".into(), json!(port));
        }
        if let Some(ref sub) = p.subnet
            && !sub.trim().is_empty()
        {
            body.insert("subnet".into(), json!(sub.trim()));
        }
        if let Some(ref bip) = p.broadcast_ip
            && !bip.trim().is_empty()
        {
            body.insert("broadcast_ip".into(), json!(bip.trim()));
        }
        if let Some(ref rid) = p.relay_agent_id
            && !rid.trim().is_empty()
        {
            body.insert("relay_agent_id".into(), json!(rid.trim()));
        }

        let mut resp = self
            .control
            .wake_device_wol(&acc, p.tenant_id.as_deref(), &p.agent_id, &Value::Object(body))
            .await?;
        if let Some(obj) = resp.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            if !obj.contains_key("message") {
                let relay_name = obj
                    .get("relay_name")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("relay_agent_id").and_then(Value::as_str))
                    .unwrap_or("same-subnet relay");
                obj.insert(
                    "message".to_string(),
                    json!(format!("Wake-on-LAN packet dispatched via {relay_name}")),
                );
            }
        }
        Ok(resp)
    }

    async fn rpc_devices_power(&self, params: Value) -> Result<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            tenant_id: Option<String>,
            agent_id: String,
            action: String,
            #[serde(default)]
            confirm: bool,
        }
        let p: P = serde_json::from_value(params)?;
        let action = match p.action.trim().to_ascii_lowercase().as_str() {
            "lock" => "lock",
            "sleep" => "sleep",
            "reboot" => "reboot",
            other => {
                return Err(MobileError::InvalidArgument(format!(
                    "invalid power action '{other}' (expected 'lock', 'sleep', or 'reboot')"
                )));
            }
        };
        if !p.confirm {
            return Err(MobileError::InvalidArgument(
                "explicit confirm=true is required for device power control".into(),
            ));
        }
        let acc = self.require_active_account()?;
        let body = json!({
            "action": action,
            "confirm": true,
        });
        let mut resp = self
            .control
            .control_device_power(&acc, p.tenant_id.as_deref(), &p.agent_id, &body)
            .await?;
        if let Some(obj) = resp.as_object_mut() {
            obj.entry("ok".to_string()).or_insert(json!(true));
            obj.entry("message".to_string())
                .or_insert_with(|| json!(format!("Power command '{action}' dispatched")));
        }
        Ok(resp)
    }

    /// Lightweight side-effect-free status enrichment for 1s `vpn.status` polling.
    /// Avoids serializing full `groups`/`outbounds` JSON trees or acquiring write locks.
    fn enrich_native_status_snapshot_fast(&self, snap: &mut EngineStatusSnapshot) {
        let (leaf_target, selected_paths) =
            self.vpn.active_leaf_and_paths_readonly("🚀 节点选择");
        self.enrich_native_status_snapshot_with_parts(snap, leaf_target, &selected_paths);
    }

    /// Resolve the real active Smart Path & human-friendly exit display label
    /// from the live policy group selection chain and cached native topology so
    /// raw internal candidate tags (`direct:<hex>:<proto>:<port>`) NEVER leak to
    /// mobile UI and switching exits immediately updates `active_path`.
    fn enrich_native_status_snapshot(&self, snap: &mut EngineStatusSnapshot, proxies: &Value) {
        let selected_paths: Vec<SelectedPathSummary> = proxies
            .get("selected_paths")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let leaf_target = resolve_group_selection_leaf(proxies, "🚀 节点选择");
        self.enrich_native_status_snapshot_with_parts(snap, leaf_target, &selected_paths);
    }

    fn enrich_native_status_snapshot_with_parts(
        &self,
        snap: &mut EngineStatusSnapshot,
        resolved_leaf: Option<String>,
        selected_paths: &[SelectedPathSummary],
    ) {
        let has_external_sub = self
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if has_external_sub {
            return;
        }
        let active_id = self.store.active_account_id();
        let cached = self
            .native_vpn_state
            .read()
            .clone()
            .filter(|st| active_id.as_deref() == Some(st.account_id.as_str()));
        let Some(st) = cached else {
            return;
        };

        // 1. Follow policy group chain starting at `🚀 节点选择` to find the actual chosen leaf.
        let leaf_target =
            resolved_leaf.or_else(|| st.profile.group_selections.get("🚀 节点选择").cloned());

        // 2. Determine exit node ID from:
        //    (a) leaf target matching a topology exit display name / name / node_id,
        //    (b) raw candidate tag in `snap.active_exit_or_proxy` (`direct:<exit_id>:...` / `transit:<entry_id>:<exit_id>:...`),
        //    (c) existing `snap.active_path`.
        let parsed_raw_tag = snap
            .active_exit_or_proxy
            .as_deref()
            .and_then(parse_raw_smart_candidate_tag);

        let matched_exit = leaf_target
            .as_deref()
            .and_then(|leaf| find_exit_by_target(&st.payload.exits, leaf))
            .or_else(|| {
                parsed_raw_tag
                    .as_ref()
                    .and_then(|tag| find_exit_by_target(&st.payload.exits, &tag.exit_id))
            })
            .or_else(|| {
                snap.active_path
                    .as_ref()
                    .and_then(|p| find_exit_by_target(&st.payload.exits, &p.exit_id))
            });

        if let Some(exit_node) = matched_exit {
            let exit_id = exit_node.node_id.clone();
            let resolved_path = selected_paths
                .iter()
                .find(|p| p.exit_id == exit_id)
                .cloned()
                .or_else(|| {
                    snap.active_path
                        .as_ref()
                        .filter(|p| p.exit_id == exit_id)
                        .cloned()
                })
                .or_else(|| {
                    parsed_raw_tag.as_ref().map(|tag| {
                        let entry_name = tag.entry_id.as_deref().and_then(|eid| {
                            st.payload
                                .entries
                                .iter()
                                .find(|e| e.node_id == eid)
                                .map(|e| e.name.clone())
                        });
                        SelectedPathSummary {
                            exit_id: exit_id.clone(),
                            entry_id: tag.entry_id.clone(),
                            entry_name,
                            protocol: tag.protocol.clone(),
                            rtt_ms: None,
                            mode: tag.mode.clone(),
                            hop_names: Vec::new(),
                            chain_name: None,
                            ..Default::default()
                        }
                    })
                });
            if let Some(ref path) = resolved_path {
                snap.active_path = Some(path.clone());
            }
            snap.active_exit_or_proxy = Some(format_friendly_exit_label(
                exit_node,
                snap.active_path.as_ref(),
            ));
        } else if let Some(tag) = parsed_raw_tag {
            // Even if the exit isn't in the cached list, never surface raw `direct:<hex>:...`!
            let proto = format_protocol_badge(&tag.protocol);
            snap.active_exit_or_proxy = Some(format!("{} · {proto}", tag.exit_id));
        }
    }

    fn require_active_account(&self) -> Result<crate::types::AccountProfile> {
        self.store.active_account().ok_or_else(|| {
            MobileError::Auth("no active account (sign in or redeem an invite)".into())
        })
    }

    pub(crate) fn shutdown(&self) {
        self.control.set_vpn_topology_callback(None);
        self.control.set_clipboard_sync_callback(None);
        self.control.set_quick_drop_signal_callback(None);
        self.clipboard.clear();
        self.quickdrop.clear_ephemeral();
        self.subscriptions.clear_in_memory();
        self.ssh.close_all();
        self.clear_overlay_tun_writer();
        self.control.disconnect_agent();
        self.rt.block_on(async {
            self.vpn.stop().await;
            #[cfg(feature = "rc-webrtc")]
            {
                self.rc.stop_host().await;
                self.rc.stop_viewer().await;
            }
        });
        debug!(os = self.os.as_str(), profile = ?self.memory_profile, "mobile handle shut down cleanly");
    }
}

fn is_account_session_current_parts(
    store: &ConfigStore,
    account_generation: &AtomicU64,
    account_id: &str,
    expected_gen: u64,
) -> bool {
    account_generation.load(Ordering::SeqCst) == expected_gen
        && store.active_account_id().as_deref() == Some(account_id)
}

/// RAII drop guard protecting pending-outgoing chunk resume ownership (P1-07).
/// Automatically releases `streaming_active` on any early return (read error, join error,
/// cancellation, panic) unless explicitly finished via [`Self::finish`].
struct PendingOutgoingClaimGuard<'a> {
    quickdrop: &'a MobileQuickDropStore,
    transfer_id: &'a str,
    disarmed: bool,
}

impl<'a> PendingOutgoingClaimGuard<'a> {
    fn new(quickdrop: &'a MobileQuickDropStore, transfer_id: &'a str) -> Self {
        Self {
            quickdrop,
            transfer_id,
            disarmed: false,
        }
    }

    fn finish(mut self) {
        self.disarmed = true;
        self.quickdrop.finish_pending_outgoing(self.transfer_id);
    }
}

impl Drop for PendingOutgoingClaimGuard<'_> {
    fn drop(&mut self) {
        if !self.disarmed {
            self.quickdrop.release_pending_outgoing_claim(self.transfer_id);
        }
    }
}

fn emit_json_event_cb(event_cb: &Arc<dyn Fn(String) + Send + Sync>, value: Value) {
    if let Ok(text) = serde_json::to_string(&value) {
        (event_cb)(text);
    }
}

/// Shared bounded 2 MiB chunk streaming engine used by immediate `quickdrop.send`,
/// deferred WS `accept`/`sending` resume, `quickdrop.status` resume, `quickdrop.resume_chunks`,
/// and the background status watcher (P1-05, P1-06, P1-07, P1-12).
#[allow(clippy::too_many_arguments)]
async fn stream_outgoing_chunks_loop(
    control: &Arc<ControlPlane>,
    quickdrop: &Arc<MobileQuickDropStore>,
    store: &Arc<ConfigStore>,
    account_generation: &Arc<AtomicU64>,
    event_cb: &Arc<dyn Fn(String) + Send + Sync>,
    acc: &crate::types::AccountProfile,
    expected_acc_gen: u64,
    transfer_id: &str,
    target_id: &str,
    kind: &str,
    file_path: &Path,
    existing_file: Option<Arc<std::sync::Mutex<std::fs::File>>>,
    start_chunk_index: u32,
    total_chunks: u32,
    start_offset: u64,
    bytes_total: u64,
    expected_sha256: &str,
    cancel_token: &TransferCancelToken,
) -> Result<(String, u64)> {
    // RAII claim guard ensures I/O read errors / panics NEVER leak `streaming_active = true` (P1-07).
    let claim_guard = PendingOutgoingClaimGuard::new(quickdrop, transfer_id);
    let mut bytes_sent = start_offset;
    let mut offset = start_offset;
    let mut status = "sending".to_string();

    if !is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
        claim_guard.finish();
        return Ok(("cancelled".to_string(), bytes_sent));
    }

    let terminal_token = quickdrop.terminal_token(transfer_id);

    if let Some(snap) = quickdrop.get_terminal_transfer_any(transfer_id) {
        claim_guard.finish();
        return Ok((snap.status, snap.bytes_sent));
    }

    if cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id) {
        let eff = quickdrop.update_transfer(transfer_id, "cancelled", bytes_sent, bytes_total, None);
        emit_json_event_cb(
            event_cb,
            MobileQuickDropStore::build_status_event(
                transfer_id,
                &eff,
                bytes_sent,
                bytes_total,
                None,
                None,
                None,
            ),
        );
        claim_guard.finish();
        return Ok((eff, bytes_sent));
    }

    let file_arc = match existing_file {
        Some(f) => f,
        None => {
            let p_owned = file_path.to_path_buf();
            let expected_sha_owned = expected_sha256.to_string();
            let cancel_for_hash = cancel_token.clone();
            // P1-05: On deferred chunked resume, verify the reopened source file's FULL
            // SHA-256 AND exact byte length BEFORE sending chunk 0!
            let res = tokio::task::spawn_blocking(move || -> Result<Option<Arc<std::sync::Mutex<std::fs::File>>>> {
                use std::io::{Read, Seek, SeekFrom};
                let mut f = std::fs::File::open(&p_owned)?;
                let meta = f.metadata()?;
                if !meta.is_file() {
                    return Err(MobileError::Protocol(
                        "staged source file is no longer a regular file".into(),
                    ));
                }
                if meta.len() != bytes_total {
                    return Err(MobileError::Protocol(format!(
                        "staged source file size changed before chunk resume ({bytes_total} -> {})",
                        meta.len()
                    )));
                }
                f.seek(SeekFrom::Start(0))?;
                let mut hasher = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut hashed_total: u64 = 0;
                loop {
                    if cancel_for_hash.is_cancelled() {
                        return Ok(None);
                    }
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hashed_total = hashed_total.saturating_add(n as u64);
                    if hashed_total > bytes_total {
                        return Err(MobileError::Protocol(format!(
                            "staged source file grew before chunk resume ({bytes_total} -> {hashed_total})"
                        )));
                    }
                    hasher.update(&buf[..n]);
                }
                if hashed_total != bytes_total {
                    return Err(MobileError::Protocol(format!(
                        "staged source file length changed before chunk resume (expected {bytes_total}, actual {hashed_total})"
                    )));
                }
                if !expected_sha_owned.is_empty() {
                    let actual_sha = hex::encode(hasher.finalize());
                    if !actual_sha.eq_ignore_ascii_case(&expected_sha_owned) {
                        return Err(MobileError::Protocol(format!(
                            "staged source file sha256 changed before chunk resume (expected {expected_sha_owned}, actual {actual_sha})"
                        )));
                    }
                }
                f.seek(SeekFrom::Start(start_offset))?;
                Ok(Some(Arc::new(std::sync::Mutex::new(f))))
            })
            .await
            .map_err(|e| MobileError::Other(format!("reopen chunk source failed: {e}")))?;

            if !is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen)
            {
                return Ok(("cancelled".to_string(), bytes_sent));
            }

            match res {
                Ok(Some(f)) => f,
                Ok(None) => {
                    let eff = quickdrop.update_transfer(
                        transfer_id,
                        "cancelled",
                        bytes_sent,
                        bytes_total,
                        None,
                    );
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &eff,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            None,
                        ),
                    );
                    claim_guard.finish();
                    return Ok((eff, bytes_sent));
                }
                Err(err) => {
                    let msg = err.to_string();
                    let eff = quickdrop.update_transfer(
                        transfer_id,
                        "failed",
                        bytes_sent,
                        bytes_total,
                        Some(msg.clone()),
                    );
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &eff,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            Some(msg),
                        ),
                    );
                    claim_guard.finish();
                    return Err(err);
                }
            }
        }
    };

    let mut full_hasher = (start_chunk_index == 0).then(Sha256::new);
    let mut terminated_early = false;

    for chunk_index in start_chunk_index..total_chunks {
        if !is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
            terminated_early = true;
            status = "cancelled".to_string();
            break;
        }
        if let Some(snap) = quickdrop.get_terminal_transfer_any(transfer_id) {
            terminated_early = true;
            status = snap.status;
            bytes_sent = snap.bytes_sent;
            break;
        }
        if cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id) {
            terminated_early = true;
            status =
                quickdrop.update_transfer(transfer_id, "cancelled", bytes_sent, bytes_total, None);
            emit_json_event_cb(
                event_cb,
                MobileQuickDropStore::build_status_event(
                    transfer_id,
                    &status,
                    bytes_sent,
                    bytes_total,
                    None,
                    None,
                    None,
                ),
            );
            break;
        }

        let f_clone = Arc::clone(&file_arc);
        // Any read/join error returns early and `claim_guard` automatically releases `streaming_active` (P1-07).
        let chunk_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            use std::io::Read;
            let mut guard = f_clone.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::with_capacity(QUICK_DROP_CHUNK_BYTES);
            let mut limited = (&mut *guard).take(QUICK_DROP_CHUNK_BYTES as u64);
            limited.read_to_end(&mut out)?;
            Ok(out)
        })
        .await
        .map_err(|e| MobileError::Other(format!("chunk read join failed: {e}")))??;

        if !is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
            terminated_early = true;
            status = "cancelled".to_string();
            break;
        }
        if let Some(snap) = quickdrop.get_terminal_transfer_any(transfer_id) {
            terminated_early = true;
            status = snap.status;
            bytes_sent = snap.bytes_sent;
            break;
        }
        if cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id) {
            terminated_early = true;
            status =
                quickdrop.update_transfer(transfer_id, "cancelled", bytes_sent, bytes_total, None);
            emit_json_event_cb(
                event_cb,
                MobileQuickDropStore::build_status_event(
                    transfer_id,
                    &status,
                    bytes_sent,
                    bytes_total,
                    None,
                    None,
                    None,
                ),
            );
            break;
        }

        // P1-07: Unexpected EOF before declared `bytes_total` is a terminal `failed` error!
        let chunk_len = chunk_bytes.len() as u64;
        let next_sent = offset.saturating_add(chunk_len);
        let unexpected_eof = chunk_bytes.is_empty()
            || next_sent > bytes_total
            || (chunk_index + 1 == total_chunks && next_sent != bytes_total);
        if unexpected_eof {
            let msg = format!(
                "unexpected EOF or size mismatch while reading source file at chunk {chunk_index}/{total_chunks} (offset={offset}, chunk_len={chunk_len}, expected_total={bytes_total})"
            );
            let eff = quickdrop.update_transfer(
                transfer_id,
                "failed",
                bytes_sent,
                bytes_total,
                Some(msg.clone()),
            );
            emit_json_event_cb(
                event_cb,
                MobileQuickDropStore::build_status_event(
                    transfer_id,
                    &eff,
                    bytes_sent,
                    bytes_total,
                    None,
                    None,
                    Some(msg.clone()),
                ),
            );
            claim_guard.finish();
            return Err(MobileError::Protocol(msg));
        }

        if let Some(h) = full_hasher.as_mut() {
            h.update(&chunk_bytes);
            if chunk_index + 1 == total_chunks && !expected_sha256.is_empty() {
                let actual = hex::encode(h.clone().finalize());
                if !actual.eq_ignore_ascii_case(expected_sha256) {
                    let msg = format!(
                        "staged source file changed during chunk streaming (expected {expected_sha256}, actual {actual})"
                    );
                    let eff = quickdrop.update_transfer(
                        transfer_id,
                        "failed",
                        bytes_sent,
                        bytes_total,
                        Some(msg.clone()),
                    );
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &eff,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            Some(msg.clone()),
                        ),
                    );
                    claim_guard.finish();
                    return Err(MobileError::Protocol(msg));
                }
            }
        }

        let chunk_sha = qd_sha256_hex(&chunk_bytes);
        let chunk_b64 = base64::engine::general_purpose::STANDARD.encode(&chunk_bytes);
        let chunk_body = json!({
            "action": "chunk",
            "signal_type": "chunk",
            "transfer_id": transfer_id,
            "target_device_id": target_id,
            "kind": kind,
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
            "offset": offset,
            "chunk_bytes": chunk_len,
            "chunk_sha256": chunk_sha,
            "chunk_b64": chunk_b64,
            "bytes_total": bytes_total,
            "bytes_sent": next_sent,
        });

        let post_res = tokio::select! {
            biased;
            _ = cancel_token.cancelled() => {
                terminated_early = true;
                if is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
                    status = quickdrop.update_transfer(transfer_id, "cancelled", bytes_sent, bytes_total, None);
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &status,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            None,
                        ),
                    );
                } else {
                    status = "cancelled".to_string();
                }
                break;
            }
            _ = terminal_token.cancelled() => {
                terminated_early = true;
                if let Some(snap) = quickdrop.get_terminal_transfer_any(transfer_id) {
                    status = snap.status;
                    bytes_sent = snap.bytes_sent;
                } else {
                    status = "failed".to_string();
                }
                break;
            }
            res = control.post_quick_drop_relay(acc, &chunk_body) => res,
        };

        // P1-12: Fence post-chunk-POST state updates against account switch / logout.
        if !is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
            terminated_early = true;
            status = "cancelled".to_string();
            break;
        }

        match post_res {
            Ok(chunk_resp) => {
                if cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id) {
                    terminated_early = true;
                    status = quickdrop.update_transfer(
                        transfer_id,
                        "cancelled",
                        bytes_sent,
                        bytes_total,
                        None,
                    );
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &status,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            None,
                        ),
                    );
                    break;
                }
                offset = next_sent;
                bytes_sent = chunk_resp
                    .get("bytes_sent")
                    .and_then(Value::as_u64)
                    .unwrap_or(next_sent);
                let resp_status = chunk_resp
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or(if chunk_index + 1 >= total_chunks {
                        "completed"
                    } else {
                        "sending"
                    });
                let eff_status = quickdrop.update_transfer(
                    transfer_id,
                    resp_status,
                    bytes_sent,
                    bytes_total,
                    None,
                );
                quickdrop.advance_pending_outgoing(transfer_id, chunk_index + 1, bytes_sent);
                status = eff_status.clone();
                let snap = quickdrop.get_transfer(transfer_id);
                let event_sent = snap.as_ref().map(|s| s.bytes_sent).unwrap_or(bytes_sent);
                if is_terminal_status(&eff_status) {
                    bytes_sent = event_sent;
                }
                // Emit live `quickdrop_status` progress event after EACH chunk (P1-05).
                emit_json_event_cb(
                    event_cb,
                    MobileQuickDropStore::build_status_event(
                        transfer_id,
                        &eff_status,
                        event_sent,
                        bytes_total,
                        None,
                        None,
                        snap.as_ref().and_then(|s| s.error.clone()),
                    ),
                );
                // P1-07: Break immediately on ANY terminal status (including `"completed"`).
                if is_terminal_status(&eff_status) {
                    terminated_early = true;
                    break;
                }
            }
            Err(e) => {
                if cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id) {
                    terminated_early = true;
                    status = quickdrop.update_transfer(
                        transfer_id,
                        "cancelled",
                        bytes_sent,
                        bytes_total,
                        None,
                    );
                    emit_json_event_cb(
                        event_cb,
                        MobileQuickDropStore::build_status_event(
                            transfer_id,
                            &status,
                            bytes_sent,
                            bytes_total,
                            None,
                            None,
                            None,
                        ),
                    );
                    break;
                }
                let msg = e.to_string();
                let eff = quickdrop.update_transfer(
                    transfer_id,
                    "failed",
                    bytes_sent,
                    bytes_total,
                    Some(msg.clone()),
                );
                emit_json_event_cb(
                    event_cb,
                    MobileQuickDropStore::build_status_event(
                        transfer_id,
                        &eff,
                        bytes_sent,
                        bytes_total,
                        None,
                        None,
                        Some(msg),
                    ),
                );
                claim_guard.finish();
                return Err(e);
            }
        }
    }

    if !terminated_early
        && offset != bytes_total
        && is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen)
    {
        let msg = format!(
            "incomplete chunk upload: sent {offset} bytes != declared {bytes_total} bytes"
        );
        let eff = quickdrop.update_transfer(
            transfer_id,
            "failed",
            bytes_sent,
            bytes_total,
            Some(msg.clone()),
        );
        emit_json_event_cb(
            event_cb,
            MobileQuickDropStore::build_status_event(
                transfer_id,
                &eff,
                bytes_sent,
                bytes_total,
                None,
                None,
                Some(msg.clone()),
            ),
        );
        claim_guard.finish();
        return Err(MobileError::Protocol(msg));
    }

    if is_account_session_current_parts(store, account_generation, &acc.id, expected_acc_gen) {
        claim_guard.finish();
        if !is_terminal_status(&status)
            && (cancel_token.is_cancelled() || quickdrop.is_transfer_cancelled(transfer_id))
        {
            status = "cancelled".to_string();
        }
    } else {
        // Account switched: do not touch the replacement account's transfer table.
        std::mem::forget(claim_guard);
    }
    Ok((status, bytes_sent))
}

fn spawn_resume_outgoing_chunks(
    rt_handle: &tokio::runtime::Handle,
    control: Arc<ControlPlane>,
    quickdrop: Arc<MobileQuickDropStore>,
    store: Arc<ConfigStore>,
    account_generation: Arc<AtomicU64>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    transfer_id: String,
) {
    let Some((pending, cancel_token)) = quickdrop.claim_pending_outgoing(&transfer_id) else {
        return;
    };
    rt_handle.spawn(async move {
        if account_generation.load(Ordering::SeqCst) != pending.account_generation {
            quickdrop.finish_pending_outgoing(&pending.transfer_id);
            return;
        }
        let Some(acc) = store.active_account() else {
            quickdrop.finish_pending_outgoing(&pending.transfer_id);
            return;
        };
        if acc.id != pending.account_id {
            quickdrop.finish_pending_outgoing(&pending.transfer_id);
            return;
        }
        if let Err(e) = stream_outgoing_chunks_loop(
            &control,
            &quickdrop,
            &store,
            &account_generation,
            &event_cb,
            &acc,
            pending.account_generation,
            &pending.transfer_id,
            &pending.target_device_id,
            &pending.kind,
            &pending.file_path,
            None,
            pending.next_chunk_index,
            pending.total_chunks,
            pending.bytes_sent,
            pending.bytes_total,
            &pending.sha256,
            &cancel_token,
        )
        .await
        {
            warn!(
                transfer_id = %pending.transfer_id,
                %e,
                "quickdrop: deferred chunked upload failed"
            );
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_pending_outgoing_watcher(
    rt_handle: &tokio::runtime::Handle,
    control: Arc<ControlPlane>,
    quickdrop: Arc<MobileQuickDropStore>,
    store: Arc<ConfigStore>,
    account_generation: Arc<AtomicU64>,
    event_cb: Arc<dyn Fn(String) + Send + Sync>,
    acc: crate::types::AccountProfile,
    expected_acc_gen: u64,
    transfer_id: String,
    cancel_token: TransferCancelToken,
) {
    rt_handle.spawn(async move {
        // Poll up to 15 minutes (1800 * 500ms) while transfer remains unclaimed in `awaiting_accept`.
        // Exits immediately on cancel, account switch, shutdown, or once claimed by WS / status / resume_chunks.
        for _ in 0..1800u32 {
            tokio::select! {
                biased;
                _ = cancel_token.cancelled() => return,
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
            }
            if account_generation.load(Ordering::SeqCst) != expected_acc_gen
                || store.active_account().map(|a| a.id).as_deref() != Some(acc.id.as_str())
                || !quickdrop.has_unclaimed_pending_outgoing(&transfer_id)
            {
                return;
            }
            let poll = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => return,
                res = control.get_quick_drop_status(&acc, &transfer_id) => res,
            };
            // P1-12: Re-check account ownership AFTER status poll await before mutating store or emitting!
            if !is_account_session_current_parts(
                &store,
                &account_generation,
                &acc.id,
                expected_acc_gen,
            ) {
                return;
            }
            if let Ok(resp) = poll {
                let raw_status = resp
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("awaiting_accept")
                    .trim()
                    .to_ascii_lowercase();
                match raw_status.as_str() {
                    "accepted" | "sending" => {
                        let _ = quickdrop.mark_pending_outgoing_accepted(&transfer_id);
                        if let Some((pending, tok)) = quickdrop.claim_pending_outgoing(&transfer_id) {
                            let _ = stream_outgoing_chunks_loop(
                                &control,
                                &quickdrop,
                                &store,
                                &account_generation,
                                &event_cb,
                                &acc,
                                pending.account_generation,
                                &pending.transfer_id,
                                &pending.target_device_id,
                                &pending.kind,
                                &pending.file_path,
                                None,
                                pending.next_chunk_index,
                                pending.total_chunks,
                                pending.bytes_sent,
                                pending.bytes_total,
                                &pending.sha256,
                                &tok,
                            )
                            .await;
                        }
                        return;
                    }
                    "rejected" | "cancelled" | "canceled" | "failed" | "completed" => {
                        let bytes_sent = resp.get("bytes_sent").and_then(Value::as_u64).unwrap_or(0);
                        let bytes_total = resp.get("bytes_total").and_then(Value::as_u64).unwrap_or(0);
                        let err = resp.get("error").and_then(Value::as_str).map(str::to_string);
                        let eff = quickdrop.update_transfer(
                            &transfer_id,
                            &raw_status,
                            bytes_sent,
                            bytes_total,
                            err.clone(),
                        );
                        quickdrop.finish_pending_outgoing(&transfer_id);
                        emit_json_event_cb(
                            &event_cb,
                            MobileQuickDropStore::build_status_event(
                                &transfer_id,
                                &eff,
                                bytes_sent,
                                bytes_total,
                                None,
                                None,
                                err,
                            ),
                        );
                        return;
                    }
                    _ => {}
                }
            }
        }
    });
}

fn normalize_share_view_for_mobile(mut val: Value) -> Value {
    let Some(obj) = val.as_object_mut() else {
        return val;
    };
    if let Some(id) = obj.get("id").and_then(Value::as_str).map(str::to_string) {
        obj.entry("share_id".to_string()).or_insert_with(|| json!(id));
        obj.entry("share_grant_id".to_string())
            .or_insert_with(|| json!(id));
    }
    if let Some(did) = obj
        .get("device_id")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        obj.entry("agent_id".to_string())
            .or_insert_with(|| json!(did));
    } else if let Some(aid) = obj
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::to_string)
    {
        obj.entry("device_id".to_string())
            .or_insert_with(|| json!(aid));
    }
    let display_name = obj
        .get("device_display_name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            obj.get("device_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .map(str::to_string);
    if let Some(name) = display_name {
        obj.entry("agent_name".to_string())
            .or_insert_with(|| json!(name));
        obj.entry("device_name".to_string())
            .or_insert_with(|| json!(name));
    }
    if !obj.contains_key("device_online")
        && let Some(pres) = obj.get("device_presence").and_then(Value::as_str)
    {
        obj.insert(
            "device_online".to_string(),
            json!(pres.eq_ignore_ascii_case("online")),
        );
    }
    if !obj.contains_key("owner_email")
        && let Some(owner) = obj
            .get("owner_username")
            .and_then(Value::as_str)
            .map(str::to_string)
    {
        obj.insert("owner_email".to_string(), json!(owner));
    }
    if !obj.contains_key("target_email")
        && let Some(recip) = obj
            .get("recipient_username")
            .and_then(Value::as_str)
            .map(str::to_string)
    {
        obj.insert("target_email".to_string(), json!(recip));
    }
    if !obj.contains_key("status") {
        let is_revoked = obj.get("revoked_at_ms").is_some_and(|v| !v.is_null());
        obj.insert(
            "status".to_string(),
            json!(if is_revoked { "revoked" } else { "active" }),
        );
    }
    if let Some(perms) = obj.get_mut("permissions").and_then(Value::as_object_mut) {
        let desktop_control = perms
            .get("desktop_control")
            .and_then(Value::as_bool)
            .or_else(|| perms.get("control").and_then(Value::as_bool))
            .unwrap_or(false);
        let desktop_view = perms
            .get("desktop_view")
            .and_then(Value::as_bool)
            .or_else(|| perms.get("view").and_then(Value::as_bool))
            .unwrap_or(false)
            || desktop_control;
        let files_write = perms
            .get("files_write")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let files_read = perms
            .get("files_read")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || files_write;
        let files = perms
            .get("files")
            .and_then(Value::as_bool)
            .unwrap_or(files_read || files_write);
        let ssh = perms.get("ssh").and_then(Value::as_bool).unwrap_or(false);
        let clipboard = perms
            .get("clipboard")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let vpn = perms.get("vpn").and_then(Value::as_bool).unwrap_or(false);

        perms.entry("view".to_string()).or_insert(json!(desktop_view));
        perms
            .entry("control".to_string())
            .or_insert(json!(desktop_control));
        perms
            .entry("desktop_view".to_string())
            .or_insert(json!(desktop_view));
        perms
            .entry("desktop_control".to_string())
            .or_insert(json!(desktop_control));
        perms.entry("files".to_string()).or_insert(json!(files));
        perms
            .entry("files_read".to_string())
            .or_insert(json!(files_read || files));
        perms
            .entry("files_write".to_string())
            .or_insert(json!(files_write || files));
        perms.entry("ssh".to_string()).or_insert(json!(ssh));
        perms
            .entry("clipboard".to_string())
            .or_insert(json!(clipboard));
        perms.entry("vpn".to_string()).or_insert(json!(vpn));
    }
    val
}

fn default_vpn_user_profile_wire() -> VpnUserProfileWire {
    VpnUserProfileWire {
        route_mode: VpnRouteMode::Rule,
        template_preset: DEFAULT_TEMPLATE_ID.to_string(),
        group_selections: BTreeMap::new(),
        custom_rules: Vec::new(),
        adblock_enabled: false,
        cn_bypass: true,
        ipv6_policy: "prefer_ipv4".to_string(),
        revision: 0,
    }
}

fn vpn_template_cache_path(storage_dir: &Path, key: &VpnTemplateCacheKey) -> Option<PathBuf> {
    let safe = validate_template_id(&key.template_id).ok()?;
    Some(storage_dir.join(format!(
        "vpn-template-{}-{}-{safe}.json",
        key.server_hash, key.scope_hash
    )))
}

fn parse_and_verify_vpn_template(
    expected_id: &str,
    val: Value,
) -> std::result::Result<VpnTemplatePayload, String> {
    let parsed: VpnTemplatePayload =
        serde_json::from_value(val).map_err(|e| format!("invalid VPN template JSON: {e}"))?;
    parsed.verify_integrity(expected_id, None)?;
    Ok(parsed)
}

fn load_disk_vpn_template(
    storage_dir: &Path,
    key: &VpnTemplateCacheKey,
) -> Option<VpnTemplatePayload> {
    let path = vpn_template_cache_path(storage_dir, key)?;
    let raw = std::fs::read_to_string(&path).ok()?;
    let parsed: VpnTemplatePayload = serde_json::from_str(&raw).ok()?;
    if let Err(err) = parsed.verify_integrity(&key.template_id, None) {
        warn!(
            %err,
            path = %path.display(),
            "discarding cached disk VPN template that failed SHA-256/id verification"
        );
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(parsed)
}

fn save_disk_vpn_template(
    storage_dir: &Path,
    key: &VpnTemplateCacheKey,
    tpl: &VpnTemplatePayload,
) {
    if let Err(err) = tpl.verify_integrity(&key.template_id, None) {
        warn!(%err, template_id = %key.template_id, "refusing to persist unverified VPN template");
        return;
    }
    let Some(path) = vpn_template_cache_path(storage_dir, key) else {
        return;
    };
    if let Ok(bytes) = serde_json::to_vec(tpl) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

struct ParsedSmartCandidateTag {
    mode: String,
    entry_id: Option<String>,
    exit_id: String,
    protocol: String,
}

/// Parse an internal Smart Route candidate outbound tag such as:
/// - `direct:<exit_id>:<protocol>:<port>`
/// - `transit:<entry_id>:<exit_id>:<protocol>:<port>`
fn parse_raw_smart_candidate_tag(raw: &str) -> Option<ParsedSmartCandidateTag> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    match parts.as_slice() {
        ["direct", exit_id, proto, _port] if !exit_id.is_empty() && !proto.is_empty() => {
            Some(ParsedSmartCandidateTag {
                mode: "direct".to_string(),
                entry_id: None,
                exit_id: (*exit_id).to_string(),
                protocol: (*proto).to_string(),
            })
        }
        ["transit", entry_id, exit_id, proto, _port]
            if !entry_id.is_empty() && !exit_id.is_empty() && !proto.is_empty() =>
        {
            Some(ParsedSmartCandidateTag {
                mode: "transit".to_string(),
                entry_id: Some((*entry_id).to_string()),
                exit_id: (*exit_id).to_string(),
                protocol: (*proto).to_string(),
            })
        }
        ["chain", exit_id, _route_id, _policy_rev, hop0_id, proto, _port]
            if !exit_id.is_empty() && !hop0_id.is_empty() && !proto.is_empty() =>
        {
            Some(ParsedSmartCandidateTag {
                mode: "chain".to_string(),
                entry_id: Some((*hop0_id).to_string()),
                exit_id: (*exit_id).to_string(),
                protocol: (*proto).to_string(),
            })
        }
        _ => None,
    }
}

/// Follow nested policy-group selections starting at `start_group` (bounded to depth 8)
/// to resolve the concrete leaf target (e.g. `🚀 节点选择` -> `Tokyo Japan` -> `📍 hyonix-tokyo-e2e`).
fn resolve_group_selection_leaf(proxies: &Value, start_group: &str) -> Option<String> {
    let groups = proxies.get("groups").and_then(Value::as_array)?;
    let mut current = start_group.to_string();
    let mut found_any = false;
    for _ in 0..8 {
        let Some(group_obj) = groups.iter().find(|g| {
            g.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n == current)
        }) else {
            break;
        };
        let next = group_obj
            .get("selected")
            .or_else(|| group_obj.get("active"))
            .or_else(|| group_obj.get("now"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                group_obj
                    .get("members")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|m| {
                        m.as_str()
                            .or_else(|| m.get("name").and_then(Value::as_str))
                    })
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let Some(next) = next else {
            break;
        };
        found_any = true;
        if next == current {
            break;
        }
        current = next.to_string();
    }
    if found_any { Some(current) } else { None }
}

fn find_exit_by_target<'a>(
    exits: &'a [VpnTopologyNode],
    target: &str,
) -> Option<&'a VpnTopologyNode> {
    let cleaned = target.trim().trim_start_matches("📍").trim();
    if cleaned.is_empty() {
        return None;
    }
    exits.iter().find(|n| {
        n.node_id.eq_ignore_ascii_case(cleaned)
            || n.agent_id
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(cleaned))
            || n.name.eq_ignore_ascii_case(cleaned)
            || format!("📍 {}", n.name) == target.trim()
    })
}

fn format_protocol_badge(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "vless-reality" | "vless_reality" => "VLESS-REALITY".to_string(),
        "hysteria2" => "Hysteria2".to_string(),
        "ss2022" => "SS2022".to_string(),
        "mhvf1" => "MHVF".to_string(),
        "wireguard" => "WireGuard".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

fn format_friendly_exit_label(
    exit: &VpnTopologyNode,
    path: Option<&SelectedPathSummary>,
) -> String {
    let region = exit
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    let base = if !region.is_empty() {
        format!("{} ({region})", exit.name)
    } else {
        exit.name.clone()
    };
    if let Some(p) = path
        && !p.protocol.trim().is_empty()
    {
        format!("{base} · {}", format_protocol_badge(&p.protocol))
    } else {
        base
    }
}

fn template_preset_wire(preset: TemplatePreset) -> &'static str {
    preset.as_str()
}

fn normalize_server_ipv6_policy(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dual_stack" | "dual-stack" | "proxy" => "dual_stack",
        "disable" | "disabled" | "block_on_v4_only" | "block-on-v4-only" => "disable",
        _ => "prefer_ipv4",
    }
}

fn profile_wire_to_put_body(
    profile: &VpnUserProfileWire,
    expected_revision: Option<u64>,
) -> Value {
    let preset = validate_template_id(&profile.template_preset)
        .unwrap_or_else(|_| DEFAULT_TEMPLATE_ID.to_string());
    let mut body = json!({
        "route_mode": profile.route_mode,
        "template_preset": preset,
        "group_selections": profile.group_selections,
        "custom_rules": profile.custom_rules,
        "adblock_enabled": profile.adblock_enabled,
        "cn_bypass": profile.cn_bypass,
        "ipv6_policy": normalize_server_ipv6_policy(&profile.ipv6_policy),
    });
    if let Some(rev) = expected_revision
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("expected_revision".to_string(), json!(rev));
    }
    body
}

fn sanitize_gateway_put_body(raw: &Value) -> Result<Value> {
    const ALLOWED_KEYS: &[&str] = &[
        "expected_desired_rev",
        "enabled",
        "gateway_mode",
        "route_mode",
        "template_preset",
        "group_selections",
        "custom_rules",
        "lan_fail_policy",
        "cn_bypass",
        "ipv6_redir",
        "adblock_enabled",
        "dns_port",
        "allow_lan_proxy",
        "entitlement_user_id",
    ];
    let src = raw.as_object().ok_or_else(|| {
        MobileError::InvalidArgument("gateway config payload must be a JSON object".into())
    })?;
    let mut out = serde_json::Map::new();
    for key in ALLOWED_KEYS {
        if let Some(val) = src.get(*key)
            && !val.is_null()
        {
            out.insert((*key).to_string(), val.clone());
        }
    }
    Ok(Value::Object(out))
}

fn normalize_vpn_core_protocol(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "vless_reality" | "vless-reality" | "reality" => "vless-reality".to_string(),
        "hysteria2" | "hy2" => "hysteria2".to_string(),
        "ss2022" | "shadowsocks2022" | "shadowsocks-2022" => "ss2022".to_string(),
        "wireguard" | "wg" => "wireguard".to_string(),
        "mhvf1" | "mhvf" => "mhvf1".to_string(),
        other => other.to_string(),
    }
}

fn decode_user_vpn_token(raw: &str) -> [u8; 32] {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return [0u8; 32];
    }
    if let Ok(bytes) = hex::decode(trimmed)
        && bytes.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return out;
    }
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed)
        && bytes.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return out;
    }
    [0u8; 32]
}

fn ingress_endpoint_to_vpn_core(
    ep: &VpnIngressEndpointSpec,
    node: &VpnTopologyNode,
) -> VpnProtocolEndpoint {
    let host = node
        .public_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node.overlay_ip.as_str())
        .to_string();
    let protocol = normalize_vpn_core_protocol(&ep.protocol);
    let is_ss2022 = protocol == "ss2022";
    let is_hy2 = protocol == "hysteria2";
    VpnProtocolEndpoint {
        protocol,
        host,
        port: ep.port,
        sni: ep.sni.clone(),
        public_key: if is_ss2022 { None } else { ep.public_key.clone() },
        short_id: ep.short_id.clone(),
        server_ipsk_b64: if is_ss2022 { ep.public_key.clone() } else { None },
        obfs: ep.obfs.clone(),
        obfs_password: ep.obfs_password.clone(),
        alpn: Vec::new(),
        skip_cert_verify: is_hy2,
        supports_ipv6: node.supports_ipv6,
        supports_udp: node.supports_udp,
    }
}

fn wire_policies_to_scoped(policies: &[VpnTransitPolicyWire]) -> Vec<ScopedTransitPolicy> {
    policies
        .iter()
        .map(|p| ScopedTransitPolicy {
            target_user_id: p.target_user_id.clone(),
            target_exit_node_id: p.target_exit_node_id.clone(),
            policy: AdminTransitPolicy {
                mode: match p.mode {
                    VpnTransitMode::Auto => TransitPolicyMode::Auto,
                    VpnTransitMode::PinChain => TransitPolicyMode::PinChain,
                    VpnTransitMode::DirectOnly => TransitPolicyMode::DirectOnly,
                },
                pinned_entries: p.pinned_entry_node_ids.clone(),
                protocol_order: p
                    .protocol_order
                    .iter()
                    .map(|proto| normalize_vpn_core_protocol(proto))
                    .collect(),
                forbid_direct_udp: p.forbid_direct_udp,
                transit_chains: p
                    .transit_chains
                    .iter()
                    .map(|c| VpnTransitChainSpec {
                        name: c.name.clone(),
                        hop_node_ids: c.hop_node_ids.clone(),
                        client_regions: c.client_regions.clone(),
                        priority: c.priority,
                    })
                    .collect(),
                fallback_to_auto: p.fallback_to_auto,
                policy_rev: p.revision,
            },
        })
        .collect()
}

fn wire_schedule_hint_to_core(hint: Option<&VpnNodeScheduleHint>) -> NodeScheduleHint {
    let Some(h) = hint else {
        return NodeScheduleHint::default();
    };
    NodeScheduleHint {
        priority: h.priority,
        cpu_cores: h.cpu_cores,
        memory_mb: h.memory_mb,
        max_bandwidth_mbps: h.max_bandwidth_mbps,
        traffic_policy: match h.traffic_policy {
            WireTrafficPolicy::All => CoreTrafficPolicy::All,
            WireTrafficPolicy::InteractiveOnly => CoreTrafficPolicy::InteractiveOnly,
            WireTrafficPolicy::BulkPreferred => CoreTrafficPolicy::BulkPreferred,
        },
        bw_util_pct: h.bw_util_pct,
        cpu_util_pct: h.cpu_util_pct,
        mem_util_pct: h.mem_util_pct,
        quota_used_pct: h.quota_used_pct,
        quota_elapsed_pct: h.quota_elapsed_pct,
        soft_limit_pct: h.soft_limit_pct,
        hard_limit_pct: h.hard_limit_pct,
        soft_throttled: h.soft_throttled,
        hard_exhausted: h.hard_exhausted,
    }
}

pub(crate) fn topology_payload_to_snapshot(
    payload: &VpnTopologyPayload,
    server_url: &str,
    overlay: &OverlayEngine,
) -> VpnTopologySnapshot {
    let mut transport_bypass_ips = Vec::new();
    let visible_exits: Vec<VpnExitNodeInfo> = payload
        .exits
        .iter()
        .map(|node| {
            if let Some(host) = node
                .public_host
                .as_deref()
                .map(str::trim)
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            {
                transport_bypass_ips.push(host.to_string());
            }
            let rtt_ms = overlay
                .lookup_approved_exit(&node.node_id)
                .and_then(|c| c.rtt_ms);
            VpnExitNodeInfo {
                node_id: node.node_id.clone(),
                name: node.name.clone(),
                overlay_ip: node.overlay_ip.clone(),
                flow_port: node
                    .flow_port
                    .unwrap_or(meshharbor_vpn_core::flow_proto::DEFAULT_MHVF_PORT),
                region_code: node.region.clone().unwrap_or_default(),
                region_label: node.region_label.clone(),
                online: node.online,
                rtt_ms,
                supports_ipv6: node.supports_ipv6,
                direct_endpoints: node
                    .endpoints
                    .iter()
                    .map(|ep| ingress_endpoint_to_vpn_core(ep, node))
                    .collect(),
                schedule_hint: wire_schedule_hint_to_core(node.schedule_hint.as_ref()),
            }
        })
        .collect();

    let granted_entries: Vec<VpnEntryNodeInfo> = payload
        .entries
        .iter()
        .map(|node| {
            if let Some(host) = node
                .public_host
                .as_deref()
                .map(str::trim)
                .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            {
                transport_bypass_ips.push(host.to_string());
            }
            let flow_port = node
                .flow_port
                .unwrap_or(meshharbor_vpn_core::flow_proto::DEFAULT_MHVF_PORT);
            let mut endpoints: Vec<VpnProtocolEndpoint> = node
                .endpoints
                .iter()
                .map(|ep| ingress_endpoint_to_vpn_core(ep, node))
                .collect();
            if !node.overlay_ip.trim().is_empty()
                && !endpoints
                    .iter()
                    .any(|e| e.protocol.eq_ignore_ascii_case("mhvf1"))
            {
                endpoints.push(VpnProtocolEndpoint {
                    protocol: "mhvf1".to_string(),
                    host: node.overlay_ip.clone(),
                    port: flow_port,
                    sni: None,
                    public_key: None,
                    short_id: None,
                    server_ipsk_b64: None,
                    obfs: None,
                    obfs_password: None,
                    alpn: Vec::new(),
                    skip_cert_verify: false,
                    supports_ipv6: node.supports_ipv6,
                    supports_udp: node.supports_udp,
                });
            }
            VpnEntryNodeInfo {
                node_id: node.node_id.clone(),
                name: node.name.clone(),
                overlay_ip: node.overlay_ip.clone(),
                flow_port,
                region_code: node.region.clone().unwrap_or_default(),
                online: node.online,
                rtt_ms: None,
                endpoints,
                schedule_hint: wire_schedule_hint_to_core(node.schedule_hint.as_ref()),
            }
        })
        .collect();

    let scoped_policies = wire_policies_to_scoped(&payload.transit_policies);
    let transit_policy = resolve_default_transit_policy(&scoped_policies, &payload.user_id)
        .cloned()
        .unwrap_or_default();
    let mut exit_transit_policies = BTreeMap::new();
    for exit in &visible_exits {
        if let Some(p) =
            resolve_transit_policy_for_exit(&scoped_policies, &payload.user_id, &exit.node_id)
        {
            exit_transit_policies.insert(exit.node_id.clone(), p.clone());
        }
    }

    let mut control_plane_hosts = Vec::new();
    if let Ok(parsed) = url::Url::parse(server_url.trim())
        && let Some(host) = parsed.host_str()
    {
        control_plane_hosts.push(host.to_string());
    }

    VpnTopologySnapshot {
        tenant_id: payload.tenant_id.clone(),
        visible_exits,
        granted_entries,
        allow_direct_exit: payload.allow_direct_exit,
        transit_policy,
        exit_transit_policies,
        user_vpn_token: decode_user_vpn_token(&payload.user_vpn_token),
        credential_rev: payload.credential_rev,
        control_plane_hosts,
        transport_bypass_ips,
        mesh_subnet_cidrs: Vec::new(),
        client_region_code: payload.client_region_code.clone(),
    }
}

fn redact_topology_for_ui(payload: &VpnTopologyPayload) -> Value {
    let mut sanitized = payload.clone();
    sanitized.user_vpn_token.clear();
    serde_json::to_value(sanitized).unwrap_or_else(|_| json!({}))
}

pub(crate) fn parse_mobile_os(s: &str) -> Result<MobileOs> {
    match s.trim().to_ascii_lowercase().as_str() {
        "android" => Ok(MobileOs::Android),
        "ios" => Ok(MobileOs::Ios),
        other => Err(MobileError::InvalidArgument(format!(
            "unsupported os_name '{other}' (expected 'android' or 'ios')"
        ))),
    }
}

pub(crate) fn parse_memory_profile(s: &str) -> Result<MemoryProfile> {
    match s.trim().to_ascii_lowercase().as_str() {
        "android" => Ok(MemoryProfile::Android),
        "ios_extension" | "ios" => Ok(MemoryProfile::IosExtension),
        other => Err(MobileError::InvalidArgument(format!(
            "unsupported memory_profile '{other}' (expected 'android' or 'ios_extension')"
        ))),
    }
}

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn string_to_c_ptr(s: String) -> *mut c_char {
    // Strip interior NUL bytes so CString::new never fails on arbitrary error messages.
    let clean = if s.as_bytes().contains(&0) {
        s.replace('\0', "")
    } else {
        s
    };
    CString::new(clean)
        .unwrap_or_else(|_| {
            CString::new(r#"{"ok":false,"error":{"code":"internal_error","message":"nul byte"}}"#)
                .unwrap()
        })
        .into_raw()
}

// ─── Exported C-ABI symbols (include/meshharbor_mobile.h) ────────────────────

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_create(
    storage_dir: *const c_char,
    os_name: *const c_char,
    memory_profile: *const c_char,
    protect_cb: Option<MhProtectFdCb>,
    event_cb: Option<MhEventCb>,
    user_data: *mut c_void,
) -> *mut MhMobileHandle {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(dir) = (unsafe { cstr_to_str(storage_dir) }) else {
            return std::ptr::null_mut();
        };
        let Some(os_s) = (unsafe { cstr_to_str(os_name) }) else {
            return std::ptr::null_mut();
        };
        let Some(prof_s) = (unsafe { cstr_to_str(memory_profile) }) else {
            return std::ptr::null_mut();
        };
        let Ok(os) = parse_mobile_os(os_s) else {
            return std::ptr::null_mut();
        };
        let Ok(profile) = parse_memory_profile(prof_s) else {
            return std::ptr::null_mut();
        };

        let ud = SendUserData::from_ptr(user_data);
        let protector: SharedSocketProtector = match protect_cb {
            Some(cb) => Arc::new(CCallbackProtector { cb, user_data: ud }),
            None => Arc::new(NoopProtector),
        };
        let event_handler: Arc<dyn Fn(String) + Send + Sync> = match event_cb {
            Some(cb) => Arc::new(move |json: String| {
                if let Ok(cstr) = CString::new(json.replace('\0', "")) {
                    cb(cstr.as_ptr(), ud.as_ptr());
                }
            }),
            None => Arc::new(|_| {}),
        };

        match MhMobileHandle::new_with_rust_callbacks(dir, os, profile, protector, event_handler) {
            Ok(handle) => {
                info!(os = os.as_str(), ?profile, "mh_mobile_create succeeded");
                register_handle(handle) as *mut MhMobileHandle
            }
            Err(e) => {
                warn!(%e, "mh_mobile_create failed");
                std::ptr::null_mut()
            }
        }
    }));

    res.unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_destroy(handle: *mut MhMobileHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(h) = unregister_handle(handle as usize) {
            h.shutdown();
            drop(h);
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(CString::from_raw(ptr));
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_invoke_json(
    handle: *mut MhMobileHandle,
    method: *const c_char,
    params_json: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return string_to_c_ptr(
                MobileError::InvalidArgument("null or invalid handle".into())
                    .to_json_envelope()
                    .to_string(),
            );
        };
        let Some(m) = (unsafe { cstr_to_str(method) }) else {
            return string_to_c_ptr(
                MobileError::InvalidArgument("null or invalid UTF-8 method".into())
                    .to_json_envelope()
                    .to_string(),
            );
        };
        let params = if params_json.is_null() {
            "{}"
        } else {
            match unsafe { cstr_to_str(params_json) } {
                Some(s) => s,
                None => {
                    return string_to_c_ptr(
                        MobileError::InvalidArgument("invalid UTF-8 params_json".into())
                            .to_json_envelope()
                            .to_string(),
                    );
                }
            }
        };
        string_to_c_ptr(h.invoke_json(m, params))
    }));

    res.unwrap_or_else(|_| {
        string_to_c_ptr(
            r#"{"ok":false,"error":{"code":"internal_error","message":"panic across FFI boundary"}}"#
                .to_string(),
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_vpn_start_fd(
    handle: *mut MhMobileHandle,
    tun_fd: i32,
    mtu: u16,
    vpn_config_json: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let cfg = if vpn_config_json.is_null() {
            None
        } else {
            match unsafe { cstr_to_str(vpn_config_json) } {
                Some(s) => Some(s),
                None => return -1,
            }
        };
        match h.vpn_start_fd(tun_fd, mtu, cfg) {
            Ok(()) => 0,
            Err(e) => {
                warn!(%e, "mh_mobile_vpn_start_fd failed");
                -2
            }
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_vpn_stop(handle: *mut MhMobileHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        h.vpn_stop();
        0
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_vpn_rebind_network(
    handle: *mut MhMobileHandle,
    low_power: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        h.vpn_rebind_network(low_power);
        0
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_vpn_push_packet(
    handle: *mut MhMobileHandle,
    packet: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if packet.is_null() || len == 0 {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let slice = unsafe { std::slice::from_raw_parts(packet, len) };
        if h.vpn_push_packet(slice) { 0 } else { -2 }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_vpn_set_write_callback(
    handle: *mut MhMobileHandle,
    write_cb: Option<MhTunWriteCb>,
    user_data: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return;
        };
        let ud = SendUserData::from_ptr(user_data);
        let wrapped: Option<InboundPacketCb> = write_cb.map(|cb| {
            Arc::new(move |pkt: &[u8], ip_ver: u8| {
                cb(pkt.as_ptr(), pkt.len(), ip_ver, ud.as_ptr());
            }) as InboundPacketCb
        });
        h.set_tun_write_cb(wrapped);
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_ssh_set_callback(
    handle: *mut MhMobileHandle,
    cb: Option<MhSshDataCb>,
    user_data: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return;
        };
        let ud = SendUserData::from_ptr(user_data);
        let wrapped: Option<SshDataCallback> = cb.map(|f| {
            Arc::new(move |sid: &str, data: &[u8]| {
                if let Ok(csid) = CString::new(sid.replace('\0', "")) {
                    f(csid.as_ptr(), data.as_ptr(), data.len(), ud.as_ptr());
                }
            }) as SshDataCallback
        });
        h.set_ssh_data_cb(wrapped);
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_ssh_write(
    handle: *mut MhMobileHandle,
    session_id: *const c_char,
    data: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if session_id.is_null() || (data.is_null() && len > 0) {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let Some(sid) = (unsafe { cstr_to_str(session_id) }) else {
            return -1;
        };
        let bytes = if len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        match h.ssh_write(sid, bytes) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_ssh_resize(
    handle: *mut MhMobileHandle,
    session_id: *const c_char,
    cols: u16,
    rows: u16,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if session_id.is_null() {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let Some(sid) = (unsafe { cstr_to_str(session_id) }) else {
            return -1;
        };
        match h.ssh_resize(sid, cols, rows) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_ssh_close(
    handle: *mut MhMobileHandle,
    session_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if session_id.is_null() {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let Some(sid) = (unsafe { cstr_to_str(session_id) }) else {
            return -1;
        };
        match h.ssh_close(sid) {
            Ok(()) => 0,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_rc_set_viewer_callback(
    handle: *mut MhMobileHandle,
    cb: Option<MhVideoFrameCb>,
    user_data: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return;
        };
        #[cfg(feature = "rc-webrtc")]
        {
            let ud = SendUserData::from_ptr(user_data);
            if let Some(f) = cb {
                h.set_rc_viewer_cb(Arc::new(move |data: &[u8], pts_us: u64, key: bool| {
                    f(data.as_ptr(), data.len(), pts_us, key, ud.as_ptr());
                }));
            }
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            let _ = (h, cb, user_data);
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_rc_set_host_input_callback(
    handle: *mut MhMobileHandle,
    cb: Option<MhRemoteInputCb>,
    user_data: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return;
        };
        #[cfg(feature = "rc-webrtc")]
        {
            let ud = SendUserData::from_ptr(user_data);
            if let Some(f) = cb {
                h.set_rc_host_input_cb(Arc::new(move |json: String| {
                    if let Ok(cs) = CString::new(json.replace('\0', "")) {
                        f(cs.as_ptr(), ud.as_ptr());
                    }
                }));
            }
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            let _ = (h, cb, user_data);
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_rc_host_push_h264(
    handle: *mut MhMobileHandle,
    annexb_data: *const u8,
    len: usize,
    pts_us: u64,
    is_keyframe: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if annexb_data.is_null() || len == 0 {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let slice = unsafe { std::slice::from_raw_parts(annexb_data, len) };
        match h.rc_host_push_h264(slice, pts_us, is_keyframe) {
            Ok(true) => 0,
            Ok(false) => -2,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_rc_viewer_annotate(
    handle: *mut MhMobileHandle,
    annotate_json: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if annotate_json.is_null() {
            return -1;
        }
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        let Some(raw) = (unsafe { cstr_to_str(annotate_json) }) else {
            return -1;
        };
        match h.rc_viewer_annotate(raw) {
            Ok(()) => 0,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[unsafe(no_mangle)]
pub extern "C" fn mh_mobile_rc_viewer_request_keyframe(handle: *mut MhMobileHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(h) = lookup_handle(handle as usize) else {
            return -1;
        };
        match h.rc_viewer_request_keyframe() {
            Ok(true) => 0,
            Ok(false) => -2,
            Err(MobileError::NotSupported(_)) => -3,
            Err(_) => -2,
        }
    }))
    .unwrap_or(-4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    extern "C" fn test_protect_cb(_fd: i32, _ud: *mut c_void) -> bool {
        true
    }

    extern "C" fn test_event_cb(_json: *const c_char, _ud: *mut c_void) {}

    fn invoke_and_parse(h: *mut MhMobileHandle, method: &str, params: &str) -> Value {
        let m = CString::new(method).unwrap();
        let p = CString::new(params).unwrap();
        let ptr = mh_mobile_invoke_json(h, m.as_ptr(), p.as_ptr());
        assert!(!ptr.is_null());
        let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
        mh_mobile_free_string(ptr);
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn c_abi_lifecycle_and_json_rpc_surface() {
        let tmp = TempDir::new().unwrap();
        let dir = CString::new(tmp.path().to_str().unwrap()).unwrap();
        let os = CString::new("ios").unwrap();
        let profile = CString::new("ios_extension").unwrap();

        let h = mh_mobile_create(
            dir.as_ptr(),
            os.as_ptr(),
            profile.as_ptr(),
            Some(test_protect_cb),
            Some(test_event_cb),
            std::ptr::null_mut(),
        );
        assert!(!h.is_null());

        let accounts = invoke_and_parse(h, "auth.list_accounts", "{}");
        assert_eq!(accounts["ok"], true);
        assert_eq!(accounts["result"]["accounts"], json!([]));

        let active = invoke_and_parse(h, "auth.get_active_account", "{}");
        assert_eq!(active["ok"], true);
        assert!(active["result"]["account"].is_null());

        let status = invoke_and_parse(h, "vpn.status", "{}");
        assert_eq!(status["ok"], true);
        assert_eq!(status["result"]["connected"], false);

        let unknown = invoke_and_parse(h, "does.not.exist", "{}");
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["error"]["code"], "invalid_argument");

        #[cfg(not(feature = "rc-webrtc"))]
        {
            let rc_err = invoke_and_parse(h, "rc.start_host", "{}");
            assert_eq!(rc_err["ok"], false);
            assert_eq!(rc_err["error"]["code"], "not_supported");
        }

        // Null handle safety checks.
        assert_eq!(mh_mobile_vpn_stop(std::ptr::null_mut()), -1);
        assert_eq!(
            mh_mobile_ssh_close(std::ptr::null_mut(), std::ptr::null()),
            -1
        );

        mh_mobile_destroy(h);
    }

    #[test]
    fn smart_vpn_topology_conversion_and_rpc_roundtrip() {
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = TempDir::new().unwrap();
        let captured_requests: Arc<StdMutex<Vec<(String, String, String)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let captured_c = Arc::clone(&captured_requests);

        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let server_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            server_rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let _ = port_tx.send(port);
                let mut rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept = listener.accept() => {
                            let Ok((mut sock, _)) = accept else { break };
                            let cap = Arc::clone(&captured_c);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 16384];
                                let mut total = 0usize;
                                let mut content_len = 0usize;
                                let mut header_end = None;
                                loop {
                                    let Ok(n) = sock.read(&mut buf[total..]).await else { return };
                                    if n == 0 { break; }
                                    total += n;
                                    if header_end.is_none()
                                        && let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr.lines() {
                                            if let Some(rest) = line.strip_prefix("content-length:").or_else(|| line.strip_prefix("Content-Length:")) {
                                                content_len = rest.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end && total >= he + content_len {
                                        break;
                                    }
                                    if total == buf.len() { break; }
                                }
                                let he = header_end.unwrap_or(total);
                                let hdr_str = String::from_utf8_lossy(&buf[..he]).to_string();
                                let body_str = String::from_utf8_lossy(&buf[he..total]).to_string();
                                let first_line = hdr_str.lines().next().unwrap_or("");
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("").to_string();
                                let path = parts.next().unwrap_or("").to_string();
                                cap.lock().unwrap().push((method.clone(), path.clone(), body_str.clone()));

                                let resp_json = match (method.as_str(), path.as_str()) {
                                    ("GET", "/api/tenant/tid-1/vpn/topology") => json!({
                                        "tenant_id": "tid-1",
                                        "user_id": "uid-1",
                                        "is_admin": true,
                                        "allow_direct_exit": true,
                                        "exits": [
                                            {
                                                "node_id": "exit-us-1",
                                                "name": "Houston",
                                                "overlay_ip": "100.64.0.10",
                                                "role": "exit",
                                                "region": "US",
                                                "region_label": "🇺🇸 美国",
                                                "public_host": "198.51.100.10",
                                                "flow_port": 18443,
                                                "endpoints": [
                                                    {
                                                        "protocol": "hysteria2",
                                                        "port": 8443,
                                                        "sni": "houston.example.com"
                                                    }
                                                ],
                                                "online": true,
                                                "supports_udp": true,
                                                "supports_ipv6": false
                                            }
                                        ],
                                        "entries": [
                                            {
                                                "node_id": "entry-gz-1",
                                                "name": "po0-gz",
                                                "overlay_ip": "100.64.0.20",
                                                "role": "entry",
                                                "region": "CN",
                                                "public_host": "203.0.113.20",
                                                "endpoints": [
                                                    {
                                                        "protocol": "vless_reality",
                                                        "port": 443,
                                                        "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                                        "short_id": "01020304",
                                                        "sni": "www.microsoft.com"
                                                    }
                                                ],
                                                "online": true,
                                                "supports_udp": true,
                                                "supports_ipv6": false
                                            }
                                        ],
                                        "regions": [
                                            {
                                                "region": "US",
                                                "label": "🇺🇸 美国",
                                                "exit_node_ids": ["exit-us-1"],
                                                "online_count": 1
                                            }
                                        ],
                                        "transit_policies": [
                                            {
                                                "id": "pol-1",
                                                "mode": "pin_chain",
                                                "pinned_entry_node_ids": ["entry-gz-1"],
                                                "protocol_order": ["vless_reality", "hysteria2"],
                                                "forbid_direct_udp": false,
                                                "revision": 2
                                            }
                                        ],
                                        "user_vpn_token": "22".repeat(32),
                                        "credential_rev": 5,
                                        "expires_at_ms": 1_900_000_000_000u64,
                                        "template_id": "xboard",
                                        "template_sha256": "test-xboard-sha",
                                        "profile": {
                                            "route_mode": "rule",
                                            "template_preset": "xboard",
                                            "group_selections": {
                                                "Anthropic · Claude": "🇺🇸 美国"
                                            },
                                            "custom_rules": [],
                                            "adblock_enabled": true,
                                            "cn_bypass": true,
                                            "ipv6_policy": "prefer_ipv4",
                                            "revision": 3
                                        },
                                        "manageable_gateways": [
                                            {
                                                "agent_id": "gw-router-1",
                                                "name": "home-router",
                                                "online": true,
                                                "enabled": true,
                                                "gateway_mode": "router_mix",
                                                "desired_rev": 4,
                                                "applied_rev": 4,
                                                "apply_state": "applied",
                                                "firewall_backend": "nftables",
                                                "gateway_modes": ["off", "proxy", "tun", "router_mix"]
                                            }
                                        ]
                                    }),
                                    ("GET", "/api/tenant/tid-1/vpn/templates/xboard") => {
                                        sample_xboard_template_json()
                                    }
                                    ("GET", "/api/tenant/tid-1/vpn/templates/none") => {
                                        serde_json::to_value(meshharbor_vpn_core::templates::builtin_none_template()).unwrap()
                                    }
                                    ("PUT", "/api/tenant/tid-1/vpn/profile") => {
                                        let mut parsed: Value = serde_json::from_str(&body_str).unwrap();
                                        assert!(parsed.get("revision").is_none(), "PUT profile must not send unknown revision field");
                                        assert!(parsed.get("expected_revision").is_some(), "PUT profile must transmit expected_revision for CAS");
                                        if let Some(obj) = parsed.as_object_mut() {
                                            obj.remove("expected_revision");
                                        }
                                        parsed["revision"] = json!(4);
                                        parsed
                                    }
                                    ("GET", "/api/tenant/tid-1/vpn/gateway/gw-router-1") => json!({
                                        "tenant_id": "tid-1",
                                        "agent_id": "gw-router-1",
                                        "agent_name": "home-router",
                                        "online": true,
                                        "desired_rev": 4,
                                        "enabled": true,
                                        "gateway_mode": "router_mix",
                                        "route_mode": "rule",
                                        "template_preset": "full",
                                        "group_selections": { "🚀 节点选择": "🇺🇸 美国" },
                                        "custom_rules": [],
                                        "lan_fail_policy": "availability_first",
                                        "cn_bypass": true,
                                        "ipv6_redir": false,
                                        "adblock_enabled": true,
                                        "dns_port": 5353,
                                        "allow_lan_proxy": true,
                                        "entitlement_user_id": "uid-1",
                                        "applied_rev": 4,
                                        "apply_state": "applied",
                                        "active_paths": []
                                    }),
                                    ("PUT", "/api/tenant/tid-1/vpn/gateway/gw-router-1/config") => {
                                        let parsed: Value = serde_json::from_str(&body_str).unwrap();
                                        assert!(parsed.get("agent_id").is_none());
                                        assert!(parsed.get("apply_state").is_none());
                                        json!({
                                            "tenant_id": "tid-1",
                                            "agent_id": "gw-router-1",
                                            "agent_name": "home-router",
                                            "online": true,
                                            "desired_rev": 5,
                                            "enabled": parsed["enabled"],
                                            "gateway_mode": parsed["gateway_mode"],
                                            "route_mode": "rule",
                                            "template_preset": "essential",
                                            "group_selections": parsed["group_selections"],
                                            "custom_rules": [],
                                            "lan_fail_policy": "availability_first",
                                            "cn_bypass": true,
                                            "ipv6_redir": false,
                                            "adblock_enabled": true,
                                            "dns_port": 5353,
                                            "allow_lan_proxy": true,
                                            "entitlement_user_id": "uid-1",
                                            "applied_rev": 4,
                                            "apply_state": "pending",
                                            "active_paths": []
                                        })
                                    }
                                    ("POST", "/api/tenant/tid-1/vpn/gateway/gw-router-1/probe") => json!({
                                        "request_id": "probe-1",
                                        "results": [
                                            {
                                                "target_id": "exit-us-1",
                                                "entry_node_id": "entry-gz-1",
                                                "transport": "vless_reality",
                                                "rtt_ms": 42,
                                                "ok": true
                                            }
                                        ]
                                    }),
                                    _ => json!({ "error": format!("unexpected {method} {path}") }),
                                };
                                let payload = resp_json.to_string();
                                let http_resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    payload.len(),
                                    payload
                                );
                                let _ = sock.write_all(http_resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
        });
        let port = port_rx.recv().unwrap();

        // Pre-seed active user account in ConfigStore before opening MhMobileHandle.
        let store = ConfigStore::open(tmp.path()).unwrap();
        store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-1".into(),
                    label: "Owner".into(),
                    server_url: format!("http://127.0.0.1:{port}"),
                    email: Some("owner@example.com".into()),
                    user_id: Some("uid-1".into()),
                    tenant_id: Some("tid-1".into()),
                    user_access_token: Some("user-jwt".into()),
                    agent_id: Some("agent-mobile-1".into()),
                    agent_token: Some("agent-jwt".into()),
                    machine_id: "m-1".into(),
                    device_name: "Pixel".into(),
                    is_invite_only: false,
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        drop(store);

        let dir = CString::new(tmp.path().to_str().unwrap()).unwrap();
        let os = CString::new("android").unwrap();
        let profile = CString::new("android").unwrap();
        let h = mh_mobile_create(
            dir.as_ptr(),
            os.as_ptr(),
            profile.as_ptr(),
            Some(test_protect_cb),
            Some(test_event_cb),
            std::ptr::null_mut(),
        );
        assert!(!h.is_null());

        // 1. vpn.sync_topology downloads server-hosted XBoard template, compiles dynamic groups,
        // redacts user_vpn_token, and resolves active_path.
        let synced = invoke_and_parse(h, "vpn.sync_topology", "{}");
        assert_eq!(synced["ok"], true, "sync failed: {synced}");
        assert_eq!(synced["result"]["topology"]["user_vpn_token"], "");
        assert_eq!(synced["result"]["template_preset"], "xboard");
        let full_groups = synced["result"]["groups"].as_array().unwrap();
        let full_group_count = full_groups.len();
        assert!(full_groups.iter().any(|g| g["name"] == "OpenAI · ChatGPT"));
        assert!(full_groups.iter().any(|g| g["name"] == "Anthropic · Claude"));
        let auth_group = full_groups
            .iter()
            .find(|g| g["name"] == "🔐 共享认证")
            .expect("missing 🔐 共享认证 group");
        let auth_opts = auth_group["members"].as_array().unwrap();
        assert!(!auth_opts.iter().any(|o| o["name"] == "♻️ 自动选择"));
        assert_eq!(
            synced["result"]["active_path"]["entry_name"].as_str(),
            Some("po0-gz")
        );
        assert_eq!(
            synced["result"]["active_path"]["protocol"].as_str(),
            Some("vless-reality")
        );

        // 2. vpn.select_template_group selects member locally AND saves to server profile.
        let sel = invoke_and_parse(
            h,
            "vpn.select_template_group",
            r#"{"group":"OpenAI · ChatGPT","member":"🇺🇸 美国"}"#,
        );
        assert_eq!(sel["ok"], true, "select failed: {sel}");
        assert_eq!(
            sel["result"]["profile"]["group_selections"]["OpenAI · ChatGPT"],
            "🇺🇸 美国"
        );

        // 3. vpn.set_template_preset accepts legacy alias "minimal" -> normalizes to "none" (zero service groups) & persists via PUT /vpn/profile.
        let preset_res = invoke_and_parse(h, "vpn.set_template_preset", r#"{"preset":"minimal"}"#);
        assert_eq!(preset_res["ok"], true, "preset failed: {preset_res}");
        assert_eq!(preset_res["result"]["template_preset"], "none");
        let none_groups = preset_res["result"]["groups"].as_array().unwrap();
        assert!(none_groups.len() < full_group_count);
        assert!(!none_groups.iter().any(|g| g["name"] == "OpenAI · ChatGPT"));

        // 4. Gateway get / update / probe RPCs.
        let gw_get = invoke_and_parse(h, "vpn.gateway_get", r#"{"agent_id":"gw-router-1"}"#);
        assert_eq!(gw_get["ok"], true, "gw_get failed: {gw_get}");
        assert_eq!(gw_get["result"]["agent_name"], "home-router");
        assert_eq!(gw_get["result"]["apply_state"], "applied");

        let gw_upd = invoke_and_parse(
            h,
            "vpn.gateway_update",
            r#"{"agent_id":"gw-router-1","apply_state":"applied","enabled":true,"gateway_mode":"tun","group_selections":{"🚀 节点选择":"🇺🇸 美国"}}"#,
        );
        assert_eq!(gw_upd["ok"], true, "gw_upd failed: {gw_upd}");
        assert_eq!(gw_upd["result"]["gateway_mode"], "tun");
        assert_eq!(gw_upd["result"]["apply_state"], "pending");

        let gw_probe = invoke_and_parse(
            h,
            "vpn.gateway_probe",
            r#"{"agent_id":"gw-router-1","group_or_exits":["exit-us-1"],"timeout_ms":3000}"#,
        );
        assert_eq!(gw_probe["ok"], true, "gw_probe failed: {gw_probe}");
        assert_eq!(gw_probe["result"]["results"][0]["rtt_ms"], 42);

        // 5. External Clash/Shadowrocket subscription import still works 100%.
        let imp = invoke_and_parse(
            h,
            "vpn.import_subscription",
            r#"{"input":"trojan://pass@127.0.0.1:443?sni=localhost#SubNode"}"#,
        );
        assert_eq!(imp["ok"], true, "import_subscription failed: {imp}");

        mh_mobile_destroy(h);
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
        assert!(captured_requests.lock().unwrap().len() >= 6);
    }

    #[test]
    fn raw_smart_candidate_tag_parses_into_friendly_exit_label() {
        let parsed = parse_raw_smart_candidate_tag(
            "direct:6b1fec19ba0c57afd2041e09:vless-reality:18445",
        )
        .expect("should parse direct candidate tag");
        assert_eq!(parsed.mode, "direct");
        assert_eq!(parsed.entry_id, None);
        assert_eq!(parsed.exit_id, "6b1fec19ba0c57afd2041e09");
        assert_eq!(parsed.protocol, "vless-reality");

        let transit = parse_raw_smart_candidate_tag(
            "transit:6b1fe001ba0c57afd2041e01:6b1fec19ba0c57afd2041e09:hysteria2:18446",
        )
        .expect("should parse transit candidate tag");
        assert_eq!(transit.mode, "transit");
        assert_eq!(
            transit.entry_id.as_deref(),
            Some("6b1fe001ba0c57afd2041e01")
        );
        assert_eq!(transit.exit_id, "6b1fec19ba0c57afd2041e09");
        assert_eq!(transit.protocol, "hysteria2");

        assert!(parse_raw_smart_candidate_tag("📍 hyonix-tokyo-e2e").is_none());

        let node: VpnTopologyNode = serde_json::from_value(json!({
            "node_id": "6b1fec19ba0c57afd2041e09",
            "name": "hyonix-tokyo-e2e",
            "overlay_ip": "100.65.0.3",
            "region": "JP",
            "online": true,
            "role": "exit"
        }))
        .unwrap();
        let path = SelectedPathSummary {
            exit_id: "6b1fec19ba0c57afd2041e09".into(),
            entry_id: None,
            entry_name: None,
            protocol: "vless-reality".into(),
            rtt_ms: Some(42),
            mode: "direct".into(),
            hop_names: Vec::new(),
            chain_name: None,
            ..Default::default()
        };
        assert_eq!(
            format_friendly_exit_label(&node, Some(&path)),
            "hyonix-tokyo-e2e (JP) · VLESS-REALITY"
        );

        let chain = parse_raw_smart_candidate_tag(
            "chain:exit-jp:0123456789abcdef0123456789abcdef:5:hop0-gz:vless-reality:18445",
        )
        .expect("should parse chain candidate tag");
        assert_eq!(chain.mode, "chain");
        assert_eq!(chain.entry_id.as_deref(), Some("hop0-gz"));
        assert_eq!(chain.exit_id, "exit-jp");
        assert_eq!(chain.protocol, "vless-reality");
    }

    #[test]
    fn local_only_vpn_select_group_member_rpc_switches_without_server_or_fake_ip_wipe() {
        let dir = tempfile::tempdir().unwrap();
        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Android,
            MemoryProfile::Android,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        handle
            .store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-local".into(),
                    label: "Local".into(),
                    // Deliberately unreachable server URL to prove ZERO HTTP calls occur!
                    server_url: "http://127.0.0.1:1".into(),
                    user_id: Some("uid-1".into()),
                    tenant_id: Some("tid-1".into()),
                    machine_id: "m-local".into(),
                    device_name: "Pixel".into(),
                    ..Default::default()
                },
                true,
            )
            .unwrap();

        let payload: VpnTopologyPayload = serde_json::from_value(json!({
            "tenant_id": "tid-1",
            "user_id": "uid-1",
            "is_admin": true,
            "allow_direct_exit": true,
            "exits": [
                {
                    "node_id": "exit-hk-1",
                    "name": "hyonix-hk",
                    "overlay_ip": "100.64.0.2",
                    "role": "exit",
                    "region": "HK",
                    "flow_port": 18443,
                    "endpoints": [],
                    "online": true
                },
                {
                    "node_id": "exit-jp-1",
                    "name": "hyonix-tokyo",
                    "overlay_ip": "100.64.0.3",
                    "role": "exit",
                    "region": "JP",
                    "flow_port": 18443,
                    "endpoints": [],
                    "online": true
                }
            ],
            "entries": [
                {
                    "node_id": "entry-gz-1",
                    "name": "po0-gz",
                    "overlay_ip": "100.64.0.10",
                    "role": "entry",
                    "region": "CN",
                    "flow_port": 18443,
                    "endpoints": [],
                    "online": true
                }
            ],
            "transit_policies": [
                {
                    "id": "tp-jp",
                    "target_exit_node_id": "exit-jp-1",
                    "target_user_id": null,
                    "mode": "auto",
                    "pinned_entry_node_ids": [],
                    "protocol_order": ["mhvf1"],
                    "forbid_direct_udp": false,
                    "transit_chains": [
                        {
                            "name": "广州专线",
                            "hop_node_ids": ["entry-gz-1"],
                            "client_regions": ["CN"],
                            "priority": 0
                        }
                    ],
                    "fallback_to_auto": false,
                    "revision": 3
                }
            ],
            "user_vpn_token": "11".repeat(32),
            "credential_rev": 2,
            "expires_at_ms": 0,
            "client_region_code": "CN"
        }))
        .unwrap();

        let snapshot =
            topology_payload_to_snapshot(&payload, "http://127.0.0.1:1", &handle.overlay);
        // Verify desktop-matching MHVF1 entry synthesis + per-exit policy resolution!
        assert_eq!(snapshot.tenant_id, "tid-1");
        assert!(
            snapshot.granted_entries[0]
                .endpoints
                .iter()
                .any(|e| e.protocol == "mhvf1" && e.port == 18443)
        );
        let jp_pol = snapshot.effective_transit_policy_for_exit("exit-jp-1");
        assert!(!jp_pol.fallback_to_auto);
        assert_eq!(jp_pol.transit_chains.len(), 1);
        assert_eq!(jp_pol.transit_chains[0].name, "广州专线");

        handle.rt.block_on(async {
            handle
                .vpn
                .apply_topology_snapshot(
                    snapshot.clone(),
                    &HashMap::new(),
                    &[],
                    TemplatePreset::Xboard,
                )
                .await
                .unwrap();
        });
        *handle.native_vpn_state.write() = Some(CachedNativeVpnState {
            account_id: "acc-local".into(),
            payload,
            snapshot,
            profile: default_vpn_user_profile_wire(),
            preset: TemplatePreset::Xboard,
        });

        let fake_ip = handle
            .vpn
            .inner()
            .fake_ip()
            .allocate("mobile-hot-switch.test")
            .unwrap();
        let gen_before = handle.vpn.route_generation();

        // Local-only RPC succeeds with unreachable server URL, bumps route_generation,
        // updates active_path, and preserves FakeIpPool!
        let res = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({
                    "group": "🚀 节点选择",
                    "member": "exit-jp-1",
                    "profile_revision": 7
                }),
            ))
            .expect("local-only vpn.select_group_member must not hit server");

        assert_eq!(res["ok"], true);
        assert_eq!(res["group"], "🚀 节点选择");
        assert_eq!(res["member"], "📍 hyonix-tokyo");
        assert_eq!(res["route_generation"].as_u64(), Some(gen_before + 1));
        assert_eq!(res["active_path"]["exit_id"].as_str(), Some("exit-jp-1"));
        assert_eq!(
            handle.vpn.inner().fake_ip().lookup(fake_ip).as_deref(),
            Some("mobile-hot-switch.test")
        );

        // Non-offered member MUST fail cleanly without bumping route_generation.
        let bad = handle.rt.block_on(handle.dispatch_rpc(
            "vpn.select_group_member",
            json!({
                "group": "🚀 节点选择",
                "member": "unknown-node"
            }),
        ));
        assert!(bad.is_err());
        assert_eq!(handle.vpn.route_generation(), gen_before + 1);

        handle.shutdown();
    }

    #[cfg(unix)]
    #[test]
    fn vpn_start_fd_and_stop_preserves_caller_fd_ownership_for_android_fdsan() {
        let dir = tempfile::tempdir().unwrap();
        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Android,
            MemoryProfile::Android,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        let mut sv = [-1i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) },
            0
        );
        let caller_fd = sv[0];
        let peer_fd = sv[1];

        handle
            .vpn_start_fd(caller_fd, 1400, None)
            .expect("vpn_start_fd should succeed on borrowed Unix fd");
        handle.vpn_stop();

        // Caller's original fd MUST still be open so Android `ParcelFileDescriptor.close()`
        // never triggers an `fdsan` SIGABRT double-close!
        assert!(
            unsafe { libc::fcntl(caller_fd, libc::F_GETFD) } >= 0,
            "vpn_stop closed caller's borrowed fd (violates Android fdsan ownership)"
        );
        assert_eq!(unsafe { libc::close(caller_fd) }, 0);
        assert_eq!(unsafe { libc::close(peer_fd) }, 0);
    }

    fn spawn_mock_vpn_http_server(
        topology_json: Value,
        first_put_delay_ms: u64,
    ) -> (
        u16,
        Arc<std::sync::Mutex<Vec<Value>>>,
        tokio::sync::oneshot::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let put_bodies: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let put_bodies_c = Arc::clone(&put_bodies);
        let put_rev = Arc::new(AtomicU64::new(3));
        let put_count = Arc::new(AtomicU64::new(0));
        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let _ = port_tx.send(listener.local_addr().unwrap().port());
                let mut rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept = listener.accept() => {
                            let Ok((mut sock, _)) = accept else { break };
                            let topo = topology_json.clone();
                            let puts = Arc::clone(&put_bodies_c);
                            let rev = Arc::clone(&put_rev);
                            let cnt = Arc::clone(&put_count);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 16384];
                                let mut total = 0usize;
                                let mut content_len = 0usize;
                                let mut header_end = None;
                                loop {
                                    let Ok(n) = sock.read(&mut buf[total..]).await else { return };
                                    if n == 0 { break; }
                                    total += n;
                                    if header_end.is_none()
                                        && let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr.lines() {
                                            if let Some(rest) = line.strip_prefix("content-length:")
                                                .or_else(|| line.strip_prefix("Content-Length:"))
                                            {
                                                content_len = rest.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end && total >= he + content_len {
                                        break;
                                    }
                                    if total == buf.len() { break; }
                                }
                                let he = header_end.unwrap_or(total);
                                let hdr_str = String::from_utf8_lossy(&buf[..he]).to_string();
                                let body_str = String::from_utf8_lossy(&buf[he..total]).to_string();
                                let first_line = hdr_str.lines().next().unwrap_or("");
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("");

                                let resp_json = match (method, path) {
                                    ("GET", "/api/tenant/tid-1/vpn/topology") => topo,
                                    ("GET", "/api/tenant/tid-1/vpn/templates/xboard") => {
                                        sample_xboard_template_json()
                                    }
                                    ("GET", "/api/tenant/tid-1/vpn/templates/none") => {
                                        serde_json::to_value(meshharbor_vpn_core::templates::builtin_none_template()).unwrap()
                                    }
                                    ("PUT", "/api/tenant/tid-1/vpn/profile") => {
                                        let seq = cnt.fetch_add(1, Ordering::SeqCst);
                                        if seq == 0 && first_put_delay_ms > 0 {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                first_put_delay_ms,
                                            ))
                                            .await;
                                        }
                                        let mut parsed: Value = serde_json::from_str(&body_str).unwrap();
                                        assert!(parsed.get("revision").is_none());
                                        puts.lock().unwrap().push(parsed.clone());
                                        let next_r = rev.fetch_add(1, Ordering::SeqCst) + 1;
                                        parsed["revision"] = json!(next_r);
                                        parsed
                                    }
                                    _ => json!({ "error": format!("unexpected {method} {path}") }),
                                };
                                let payload = resp_json.to_string();
                                let http_resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    payload.len(),
                                    payload
                                );
                                let _ = sock.write_all(http_resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv().unwrap();
        (port, put_bodies, shutdown_tx, handle)
    }

    fn sample_xboard_template_payload() -> VpnTemplatePayload {
        use meshharbor_vpn_core::templates::VpnTemplateGroupDef;
        let groups = vec![
            VpnTemplateGroupDef {
                name: "Anthropic · Claude".into(),
                category: "ai".into(),
                default_target: "🇺🇸 美国".into(),
                preferred_candidates: vec![
                    "🇺🇸 美国".into(),
                    "🇯🇵 日本".into(),
                    "🚀 节点选择".into(),
                    "♻️ 自动选择".into(),
                    "DIRECT".into(),
                ],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "OpenAI · ChatGPT".into(),
                category: "ai".into(),
                default_target: "🇺🇸 美国".into(),
                preferred_candidates: vec![
                    "🇺🇸 美国".into(),
                    "🇯🇵 日本".into(),
                    "🚀 节点选择".into(),
                    "♻️ 自动选择".into(),
                    "DIRECT".into(),
                ],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "🔐 共享认证".into(),
                category: "dev_prod".into(),
                default_target: "DIRECT".into(),
                preferred_candidates: vec!["DIRECT".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: true,
            },
            VpnTemplateGroupDef {
                name: "🐱 GitHub".into(),
                category: "dev".into(),
                default_target: "🚀 节点选择".into(),
                preferred_candidates: vec![
                    "🚀 节点选择".into(),
                    "♻️ 自动选择".into(),
                    "DIRECT".into(),
                ],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "📺 YouTube".into(),
                category: "streaming".into(),
                default_target: "🇯🇵 日本".into(),
                preferred_candidates: vec![
                    "🇭🇰 香港".into(),
                    "🇯🇵 日本".into(),
                    "🇺🇸 美国".into(),
                    "🚀 节点选择".into(),
                    "DIRECT".into(),
                ],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "🧭 国内优先".into(),
                category: "base".into(),
                default_target: "DIRECT".into(),
                preferred_candidates: vec!["DIRECT".into(), "🚀 节点选择".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
            VpnTemplateGroupDef {
                name: "🐟 漏网之鱼".into(),
                category: "base".into(),
                default_target: "🚀 节点选择".into(),
                preferred_candidates: vec!["🚀 节点选择".into(), "DIRECT".into()],
                offer_direct: true,
                offer_reject: false,
                manual_only: false,
            },
        ];
        let rules = vec![
            "DOMAIN-SUFFIX,claude.ai,Anthropic · Claude".into(),
            "DOMAIN-SUFFIX,openai.com,OpenAI · ChatGPT".into(),
            "DOMAIN,challenges.cloudflare.com,🔐 共享认证".into(),
            "DOMAIN-SUFFIX,github.com,🐱 GitHub".into(),
            "DOMAIN-SUFFIX,youtube.com,📺 YouTube".into(),
            "GEOIP,CN,🧭 国内优先,no-resolve".into(),
            "MATCH,🐟 漏网之鱼".into(),
        ];
        let sha256 = VpnTemplatePayload::compute_sha256("xboard", &groups, &rules);
        VpnTemplatePayload {
            id: "xboard".into(),
            name: "XBoard 完整分组".into(),
            description: "Server-hosted XBoard template fixture".into(),
            sha256,
            updated_at: Some("2026-12-15T00:00:00Z".into()),
            groups,
            rules,
            ..Default::default()
        }
    }

    fn sample_xboard_template_json() -> Value {
        serde_json::to_value(sample_xboard_template_payload()).unwrap()
    }

    fn sample_two_exit_topology(profile_rev: u64) -> Value {
        let xboard_sha = sample_xboard_template_payload().sha256;
        json!({
            "tenant_id": "tid-1",
            "user_id": "uid-1",
            "is_admin": true,
            "allow_direct_exit": true,
            "exits": [
                {
                    "node_id": "exit-us-1",
                    "name": "Houston",
                    "overlay_ip": "100.64.0.10",
                    "role": "exit",
                    "region": "US",
                    "region_label": "🇺🇸 美国",
                    "flow_port": 18443,
                    "endpoints": [],
                    "online": true
                },
                {
                    "node_id": "exit-jp-1",
                    "name": "hyonix-tokyo",
                    "overlay_ip": "100.64.0.11",
                    "role": "exit",
                    "region": "JP",
                    "region_label": "🇯🇵 日本",
                    "flow_port": 18443,
                    "endpoints": [],
                    "online": true
                }
            ],
            "entries": [],
            "regions": [
                { "region": "US", "label": "🇺🇸 美国", "exit_node_ids": ["exit-us-1"], "online_count": 1 },
                { "region": "JP", "label": "🇯🇵 日本", "exit_node_ids": ["exit-jp-1"], "online_count": 1 }
            ],
            "transit_policies": [],
            "user_vpn_token": "22".repeat(32),
            "credential_rev": 5,
            "expires_at_ms": 1_900_000_000_000u64,
            "template_id": "xboard",
            "template_sha256": xboard_sha,
            "profile": {
                "route_mode": "rule",
                "template_preset": "xboard",
                "group_selections": {
                    "🚀 节点选择": "🇺🇸 美国"
                },
                "custom_rules": [],
                "adblock_enabled": true,
                "cn_bypass": true,
                "ipv6_policy": "prefer_ipv4",
                "revision": profile_rev
            }
        })
    }

    fn make_handle_for_mock_server(port: u16) -> (TempDir, MhMobileHandle) {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-1".into(),
                    label: "Owner".into(),
                    server_url: format!("http://127.0.0.1:{port}"),
                    user_id: Some("uid-1".into()),
                    tenant_id: Some("tid-1".into()),
                    user_access_token: Some("user-jwt".into()),
                    agent_id: Some("agent-1".into()),
                    agent_token: Some("agent-jwt".into()),
                    machine_id: "m-1".into(),
                    device_name: "TestPhone".into(),
                    is_invite_only: false,
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        drop(store);

        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Android,
            MemoryProfile::Android,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();
        (dir, handle)
    }

    #[test]
    fn p1_17_identical_topology_sync_and_repeated_selection_do_not_bump_route_generation() {
        let (port, _puts, shutdown_tx, server_thread) =
            spawn_mock_vpn_http_server(sample_two_exit_topology(3), 0);
        let (_dir, handle) = make_handle_for_mock_server(port);

        let first = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();
        assert!(
            first["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["name"] == "OpenAI · ChatGPT")
        );
        let gen_after_first = handle.vpn.route_generation();

        // Identical second sync MUST skip redundant `apply_topology_snapshot` (zero churn).
        let _second = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();
        assert_eq!(handle.vpn.route_generation(), gen_after_first);

        // Selecting a new member increments route_generation once.
        let sw1 = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({ "group": "🚀 节点选择", "member": "exit-jp-1" }),
            ))
            .unwrap();
        assert_eq!(sw1["changed"], true);
        let gen_after_sw1 = handle.vpn.route_generation();
        assert_eq!(gen_after_sw1, gen_after_first + 1);

        // Re-selecting the exact same member is a no-op (`changed == false`, no generation bump).
        let sw2 = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({ "group": "🚀 节点选择", "member": "exit-jp-1" }),
            ))
            .unwrap();
        assert_eq!(sw2["changed"], false);
        assert_eq!(handle.vpn.route_generation(), gen_after_sw1);

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p1_18_activate_group_switches_global_mode_top_level_target_atomically() {
        let dir = TempDir::new().unwrap();
        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        let yaml = r#"
proxies:
  - name: NodeA
    type: socks5
    server: 127.0.0.1
    port: 1080
  - name: NodeB
    type: socks5
    server: 127.0.0.1
    port: 1081
proxy-groups:
  - name: GroupA
    type: select
    proxies:
      - NodeA
      - DIRECT
  - name: GroupB
    type: select
    proxies:
      - NodeB
      - DIRECT
"#;
        let compiled = VpnEngine::parse_and_compile_subscription(yaml).unwrap();
        let cfg = VpnStartConfig {
            route_mode: crate::types::RouteMode::Global,
            ipv6_policy: crate::types::Ipv6Policy::BlockOnV4Only,
            active_group: "GroupA".into(),
            active_outbound: Some("NodeA".into()),
            compiled_profile_json: Some(compiled),
            ..Default::default()
        };
        handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.update_config",
                serde_json::to_value(&cfg).unwrap(),
            ))
            .unwrap();

        let status_before = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.status", json!({})))
            .unwrap();
        assert_eq!(status_before["active_exit_or_proxy"], "NodeA");

        // Selecting a member inside GroupB with activate_group=false must leave Global mode on GroupA.
        let _sub_only = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({ "group": "GroupB", "member": "DIRECT", "activate_group": false }),
            ))
            .unwrap();
        let status_still_a = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.status", json!({})))
            .unwrap();
        assert_eq!(status_still_a["active_exit_or_proxy"], "NodeA");

        // Selecting GroupB with activate_group=true atomically switches Global mode target to GroupB!
        let activated = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({ "group": "GroupB", "member": "NodeB", "activate_group": true }),
            ))
            .unwrap();
        assert_eq!(activated["changed"], true);
        let status_after = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.status", json!({})))
            .unwrap();
        assert_eq!(status_after["active_exit_or_proxy"], "NodeB");

        handle.shutdown();
    }

    #[test]
    fn p1_21_profile_revision_fences_stale_selections_and_delayed_topology_pushes() {
        let (port, _puts, shutdown_tx, server_thread) =
            spawn_mock_vpn_http_server(sample_two_exit_topology(3), 0);
        let (_dir, handle) = make_handle_for_mock_server(port);

        handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();

        // Commit newer selection at profile_revision=10.
        let newer = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({
                    "group": "🚀 节点选择",
                    "member": "exit-jp-1",
                    "profile_revision": 10
                }),
            ))
            .unwrap();
        assert_eq!(newer["member"], "📍 hyonix-tokyo");
        let gen_at_10 = handle.vpn.route_generation();

        // Older selection (profile_revision=8) MUST be fenced without mutating engine or route_generation,
        // and MUST return ok=false, stale=true alongside the current effective selection.
        let stale = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({
                    "group": "🚀 节点选择",
                    "member": "🇺🇸 美国",
                    "profile_revision": 8
                }),
            ))
            .unwrap();
        assert_eq!(stale["ok"], false);
        assert_eq!(stale["stale"], true);
        assert_eq!(stale["superseded"], true);
        assert_eq!(stale["changed"], false);
        assert_eq!(stale["member"], "📍 hyonix-tokyo");
        assert_eq!(stale["current_revision"], 10);
        assert_eq!(handle.vpn.route_generation(), gen_at_10);
        assert_eq!(
            handle.vpn.selected_group_member("🚀 节点选择").as_deref(),
            Some("📍 hyonix-tokyo")
        );

        // Delayed topology sync still carrying server rev=3 ("🇺🇸 美国") MUST NOT overwrite rev=10 selection!
        let synced = handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();
        assert_eq!(synced["profile"]["revision"], 10);
        assert_eq!(
            synced["profile"]["group_selections"]["🚀 节点选择"],
            "📍 hyonix-tokyo"
        );
        assert_eq!(
            handle.vpn.selected_group_member("🚀 节点选择").as_deref(),
            Some("📍 hyonix-tokyo")
        );

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p1_22_concurrent_select_template_group_serializes_read_merge_put_without_clobber() {
        let (port, put_bodies, shutdown_tx, server_thread) =
            spawn_mock_vpn_http_server(sample_two_exit_topology(3), 80);
        let (_dir, handle) = make_handle_for_mock_server(port);
        let handle = Arc::new(handle);

        handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();

        let h1 = Arc::clone(&handle);
        let h2 = Arc::clone(&handle);
        let (r1, r2) = handle.rt.block_on(async move {
            tokio::join!(
                h1.dispatch_rpc(
                    "vpn.select_template_group",
                    json!({ "group": "OpenAI · ChatGPT", "member": "🇺🇸 美国" })
                ),
                h2.dispatch_rpc(
                    "vpn.select_template_group",
                    json!({ "group": "🐱 GitHub", "member": "DIRECT" })
                ),
            )
        });
        assert!(r1.is_ok(), "first select_template_group failed: {r1:?}");
        assert!(r2.is_ok(), "second select_template_group failed: {r2:?}");

        let puts = put_bodies.lock().unwrap();
        assert_eq!(puts.len(), 2, "expected 2 serialized PUT requests");
        let last_selections = puts[1]["group_selections"].as_object().unwrap();
        assert_eq!(
            last_selections.get("OpenAI · ChatGPT").and_then(Value::as_str),
            Some("🇺🇸 美国"),
            "second PUT clobbered first concurrent selection: {last_selections:?}"
        );
        assert_eq!(
            last_selections.get("🐱 GitHub").and_then(Value::as_str),
            Some("DIRECT"),
            "second PUT missing its own selection: {last_selections:?}"
        );

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p1_23_sync_topology_metadata_only_does_not_clobber_active_external_subscription() {
        let (port, _puts, shutdown_tx, server_thread) =
            spawn_mock_vpn_http_server(sample_two_exit_topology(3), 0);
        let (_dir, handle) = make_handle_for_mock_server(port);

        let compiled = VpnEngine::parse_and_compile_subscription(
            "trojan://secret@127.0.0.1:443?sni=localhost#MyExternalSubNode",
        )
        .unwrap();
        let cfg = VpnStartConfig {
            route_mode: crate::types::RouteMode::Rule,
            ipv6_policy: crate::types::Ipv6Policy::BlockOnV4Only,
            active_group: "Proxy".into(),
            active_outbound: Some("MyExternalSubNode".into()),
            compiled_profile_json: Some(compiled),
            ..Default::default()
        };
        handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.update_config",
                serde_json::to_value(&cfg).unwrap(),
            ))
            .unwrap();

        let proxies_before = handle.vpn.list_groups_and_outbounds();
        assert!(
            proxies_before.to_string().contains("MyExternalSubNode"),
            "expected external sub outbound before sync"
        );

        // Both explicit `apply_native_profile: false` AND default `{}` MUST preserve active external sub!
        for params in [json!({ "apply_native_profile": false }), json!({})] {
            let synced = handle
                .rt
                .block_on(handle.dispatch_rpc("vpn.sync_topology", params))
                .unwrap();
            assert_eq!(synced["topology"]["exits"].as_array().unwrap().len(), 2);
            let proxies_after = handle.vpn.list_groups_and_outbounds();
            assert!(
                proxies_after.to_string().contains("MyExternalSubNode"),
                "vpn.sync_topology clobbered active external subscription!"
            );
            assert!(
                !proxies_after.to_string().contains("OpenAI · ChatGPT"),
                "native template groups leaked into active external subscription!"
            );
        }

        // Changing native template preset while external subscription is active MUST persist
        // preset metadata without replacing the running subscription inside VpnEngine!
        let preset_res = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.set_template_preset",
                json!({ "preset": "minimal" }),
            ))
            .expect("set_template_preset should persist metadata cleanly under external sub");
        assert_eq!(preset_res["template_preset"], "none");
        assert_eq!(preset_res["applied_native_profile"], false);
        assert_eq!(preset_res["profile"]["template_preset"], "none");
        assert_eq!(preset_res["groups"], json!([]));
        let proxies_after_preset = handle.vpn.list_groups_and_outbounds();
        assert!(
            proxies_after_preset.to_string().contains("MyExternalSubNode"),
            "vpn.set_template_preset clobbered active external subscription!"
        );
        assert!(
            !proxies_after_preset.to_string().contains("🚀 节点选择"),
            "native template groups leaked into active external subscription after preset change!"
        );

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p1_21_queued_topology_callback_from_old_account_cannot_commit_after_account_switch() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-a".into(),
                    label: "Account A".into(),
                    server_url: "http://127.0.0.1:1".into(),
                    user_id: Some("uid-a".into()),
                    tenant_id: Some("tid-a".into()),
                    user_access_token: Some("tok-a".into()),
                    agent_id: Some("agent-a".into()),
                    agent_token: Some("atok-a".into()),
                    machine_id: "m-a".into(),
                    device_name: "PhoneA".into(),
                    ..Default::default()
                },
                true,
            )
            .unwrap();
        store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-b".into(),
                    label: "Account B".into(),
                    server_url: "http://127.0.0.1:1".into(),
                    user_id: Some("uid-b".into()),
                    tenant_id: Some("tid-b".into()),
                    user_access_token: Some("tok-b".into()),
                    agent_id: Some("agent-b".into()),
                    agent_token: Some("atok-b".into()),
                    machine_id: "m-b".into(),
                    device_name: "PhoneB".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        drop(store);

        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        let mut payload_a: VpnTopologyPayload =
            serde_json::from_value(sample_two_exit_topology(7)).unwrap();
        payload_a.template_sha256 = None;
        let gen_a = handle.control.set_test_ws_session(Some("acc-a"));

        // Hold `native_apply_lock` while queueing Account A's topology callback, then switch
        // accounts atomically via `auth.switch_account` and confirm Account A's queued callback
        // is fenced and NEVER commits under Account B.
        handle.rt.block_on(async {
            let guard = handle.native_apply_lock.lock().await;
            handle
                .control
                .dispatch_test_vpn_topology("acc-a", gen_a, payload_a.clone());
            // Invalidate session & switch account before releasing the lock.
            handle.control.disconnect_agent();
            handle.account_generation.fetch_add(1, Ordering::SeqCst);
            handle.clear_native_vpn_caches();
            handle.auth.switch_account("acc-b").unwrap();
            drop(guard);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        assert_eq!(handle.store.active_account_id().as_deref(), Some("acc-b"));
        assert!(
            handle.native_vpn_state.read().is_none(),
            "queued topology callback from acc-a must NOT commit under acc-b"
        );
        assert!(
            handle.native_selection_fence.read().is_none(),
            "queued topology callback from acc-a must NOT populate fence for acc-b"
        );

        // Even dispatching directly after switching to acc-b with acc-a's old generation is rejected.
        let gen_b = handle.control.set_test_ws_session(Some("acc-b"));
        handle.rt.block_on(async {
            handle
                .control
                .dispatch_test_vpn_topology("acc-a", gen_a, payload_a.clone());
            handle
                .control
                .dispatch_test_vpn_topology("acc-b", gen_a, payload_a.clone());
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        });
        assert!(handle.native_vpn_state.read().is_none());

        // Matching (acc-b, gen_b) commits cleanly under acc-b!
        handle.rt.block_on(async {
            handle
                .control
                .dispatch_test_vpn_topology("acc-b", gen_b, payload_a);
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        });
        assert_eq!(
            handle
                .native_vpn_state
                .read()
                .as_ref()
                .map(|s| s.account_id.as_str()),
            Some("acc-b")
        );

        handle.shutdown();
    }

    #[test]
    fn p1_21_stale_put_response_below_cached_revision_is_rejected() {
        let (port, _puts, shutdown_tx, server_thread) =
            spawn_mock_vpn_http_server(sample_two_exit_topology(3), 0);
        let (_dir, handle) = make_handle_for_mock_server(port);

        handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();

        // Advance cached/fenced revision to 10 (simulating a newer push/selection arriving
        // before an older PUT response returning rev=4 finishes).
        handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_group_member",
                json!({
                    "group": "🚀 节点选择",
                    "member": "exit-jp-1",
                    "profile_revision": 10
                }),
            ))
            .unwrap();

        // Mock server returns rev=4 on PUT; since 4 < 10, the stale commit MUST be rejected
        // and MUST NOT downgrade cached revision 10!
        let stale_put = handle.rt.block_on(handle.dispatch_rpc(
            "vpn.select_template_group",
            json!({ "group": "OpenAI · ChatGPT", "member": "🇺🇸 美国" }),
        ));
        assert!(
            stale_put.is_err(),
            "stale PUT response rev=4 below cached rev=10 must be rejected"
        );
        assert_eq!(handle.highest_cached_profile_revision("acc-1"), 10);
        assert_eq!(
            handle
                .native_vpn_state
                .read()
                .as_ref()
                .unwrap()
                .profile
                .revision,
            10
        );

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p1_22_cas_409_conflict_refetches_merges_and_retries_group_and_preset() {
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server_profile: Arc<StdMutex<VpnUserProfileWire>> =
            Arc::new(StdMutex::new(VpnUserProfileWire {
                route_mode: VpnRouteMode::Rule,
                template_preset: "xboard".into(),
                group_selections: BTreeMap::from([("🚀 节点选择".into(), "🇺🇸 美国".into())]),
                custom_rules: Vec::new(),
                adblock_enabled: true,
                cn_bypass: true,
                ipv6_policy: "prefer_ipv4".into(),
                revision: 3,
            }));
        let put_log: Arc<StdMutex<Vec<(Option<u64>, Value)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let server_prof_c = Arc::clone(&server_profile);
        let put_log_c = Arc::clone(&put_log);
        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let _ = port_tx.send(listener.local_addr().unwrap().port());
                let mut rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept = listener.accept() => {
                            let Ok((mut sock, _)) = accept else { break };
                            let prof_lock = Arc::clone(&server_prof_c);
                            let puts = Arc::clone(&put_log_c);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 16384];
                                let mut total = 0usize;
                                let mut content_len = 0usize;
                                let mut header_end = None;
                                loop {
                                    let Ok(n) = sock.read(&mut buf[total..]).await else { return };
                                    if n == 0 { break; }
                                    total += n;
                                    if header_end.is_none()
                                        && let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr.lines() {
                                            if let Some(rest) = line.strip_prefix("content-length:")
                                                .or_else(|| line.strip_prefix("Content-Length:"))
                                            {
                                                content_len = rest.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end && total >= he + content_len {
                                        break;
                                    }
                                    if total == buf.len() { break; }
                                }
                                let he = header_end.unwrap_or(total);
                                let hdr_str = String::from_utf8_lossy(&buf[..he]).to_string();
                                let body_str = String::from_utf8_lossy(&buf[he..total]).to_string();
                                let first_line = hdr_str.lines().next().unwrap_or("");
                                let mut parts = first_line.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("");

                                let (status_line, resp_json) = match (method, path) {
                                    ("GET", "/api/tenant/tid-1/vpn/topology") => {
                                        let mut topo = sample_two_exit_topology(3);
                                        let cur = prof_lock.lock().unwrap().clone();
                                        topo["profile"] = serde_json::to_value(cur).unwrap();
                                        ("200 OK", topo)
                                    }
                                    ("GET", "/api/tenant/tid-1/vpn/templates/xboard") => {
                                        ("200 OK", sample_xboard_template_json())
                                    }
                                    ("GET", "/api/tenant/tid-1/vpn/templates/none") => (
                                        "200 OK",
                                        serde_json::to_value(
                                            meshharbor_vpn_core::templates::builtin_none_template(),
                                        )
                                        .unwrap(),
                                    ),
                                    ("GET", "/api/tenant/tid-1/vpn/profile") => {
                                        let cur = prof_lock.lock().unwrap().clone();
                                        ("200 OK", serde_json::to_value(cur).unwrap())
                                    }
                                    ("PUT", "/api/tenant/tid-1/vpn/profile") => {
                                        let parsed: Value = serde_json::from_str(&body_str).unwrap();
                                        let exp = parsed.get("expected_revision").and_then(Value::as_u64);
                                        puts.lock().unwrap().push((exp, parsed.clone()));
                                        let mut cur = prof_lock.lock().unwrap();
                                        if exp != Some(cur.revision) {
                                            (
                                                "409 Conflict",
                                                json!({ "error": format!("profile revision conflict: expected {exp:?}, current {}", cur.revision) }),
                                            )
                                        } else {
                                            cur.template_preset = parsed["template_preset"]
                                                .as_str()
                                                .unwrap_or("full")
                                                .to_string();
                                            cur.group_selections = serde_json::from_value(
                                                parsed["group_selections"].clone(),
                                            )
                                            .unwrap();
                                            cur.revision += 1;
                                            ("200 OK", serde_json::to_value(cur.clone()).unwrap())
                                        }
                                    }
                                    _ => ("404 Not Found", json!({ "error": "not found" })),
                                };
                                let payload = resp_json.to_string();
                                let http_resp = format!(
                                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    payload.len(),
                                    payload
                                );
                                let _ = sock.write_all(http_resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv().unwrap();
        let (_dir, handle) = make_handle_for_mock_server(port);

        // Initial sync reads rev=3.
        handle
            .rt
            .block_on(handle.dispatch_rpc("vpn.sync_topology", json!({})))
            .unwrap();

        // Simulate ANOTHER device concurrently saving "🐱 GitHub" -> "DIRECT" at rev=4!
        {
            let mut cur = server_profile.lock().unwrap();
            cur.group_selections
                .insert("🐱 GitHub".into(), "DIRECT".into());
            cur.revision = 4;
        }

        // This device selects "OpenAI · ChatGPT" -> "🇯🇵 日本" thinking rev=3.
        // First PUT sends expected_revision=3 -> HTTP 409 -> refetches rev=4 -> merges ONLY
        // "OpenAI · ChatGPT" on top of rev=4 (preserving "🐱 GitHub") -> retries with expected_revision=4 -> rev=5!
        let sel = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.select_template_group",
                json!({ "group": "OpenAI · ChatGPT", "member": "🇯🇵 日本" }),
            ))
            .expect("CAS 409 retry must merge and succeed");
        assert_eq!(sel["profile"]["revision"], 5);
        assert_eq!(sel["profile"]["group_selections"]["🐱 GitHub"], "DIRECT");
        assert_eq!(
            sel["profile"]["group_selections"]["OpenAI · ChatGPT"],
            "🇯🇵 日本"
        );

        // Simulate ANOTHER device concurrently adding "📺 YouTube" -> "🇺🇸 美国" at rev=6 before preset change!
        {
            let mut cur = server_profile.lock().unwrap();
            cur.group_selections
                .insert("📺 YouTube".into(), "🇺🇸 美国".into());
            cur.revision = 6;
        }

        // Preset change sends expected_revision=5 -> HTTP 409 -> refetches rev=6 -> preserves
        // "📺 YouTube" + "🐱 GitHub" + "OpenAI · ChatGPT" and saves "none" at rev=7!
        let preset_res = handle
            .rt
            .block_on(handle.dispatch_rpc(
                "vpn.set_template_preset",
                json!({ "preset": "none" }),
            ))
            .expect("preset CAS 409 retry must merge and succeed");
        assert_eq!(preset_res["profile"]["revision"], 7);
        assert_eq!(preset_res["profile"]["template_preset"], "none");
        assert_eq!(preset_res["profile"]["group_selections"]["📺 YouTube"], "🇺🇸 美国");
        assert_eq!(preset_res["profile"]["group_selections"]["🐱 GitHub"], "DIRECT");
        assert_eq!(
            preset_res["profile"]["group_selections"]["OpenAI · ChatGPT"],
            "🇯🇵 日本"
        );

        let recorded = put_log.lock().unwrap();
        let expected_revs: Vec<Option<u64>> = recorded.iter().map(|(r, _)| *r).collect();
        assert_eq!(expected_revs, vec![Some(3), Some(4), Some(5), Some(6)]);

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    #[test]
    fn p0_cold_memory_warm_disk_template_cache_never_deadlocks_and_isolates_tenants() {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        let acc_a = crate::types::AccountProfile {
            id: "acc-a".into(),
            label: "Tenant A".into(),
            server_url: "http://127.0.0.1:1".into(),
            user_id: Some("uid-a".into()),
            tenant_id: Some("tid-a".into()),
            user_access_token: Some("tok-a".into()),
            agent_id: Some("agent-a".into()),
            agent_token: Some("atok-a".into()),
            machine_id: "m-a".into(),
            device_name: "PhoneA".into(),
            ..Default::default()
        };
        let acc_b = crate::types::AccountProfile {
            id: "acc-b".into(),
            label: "Tenant B".into(),
            server_url: "http://127.0.0.1:1".into(),
            user_id: Some("uid-b".into()),
            tenant_id: Some("tid-b".into()),
            user_access_token: Some("tok-b".into()),
            agent_id: Some("agent-b".into()),
            agent_token: Some("atok-b".into()),
            machine_id: "m-b".into(),
            device_name: "PhoneB".into(),
            ..Default::default()
        };
        store.upsert_account(acc_a.clone(), true).unwrap();
        store.upsert_account(acc_b.clone(), false).unwrap();
        drop(store);

        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        let tpl_a = sample_xboard_template_payload();
        let key_a =
            build_vpn_template_cache_key(&acc_a.server_url, Some("tid-a"), &acc_a.id, "xboard");
        let key_b =
            build_vpn_template_cache_key(&acc_b.server_url, Some("tid-b"), &acc_b.id, "xboard");
        assert_ne!(key_a, key_b);

        // Pre-warm ONLY Tenant A on disk while in-memory cache is completely cold.
        save_disk_vpn_template(&handle.storage_dir, &key_a, &tpl_a);
        assert!(handle.vpn_template_cache.read().is_empty());

        // Bounded timeout proves cold-memory + warm-disk hit NEVER deadlocks RwLock!
        let loaded = handle.rt.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                handle.ensure_vpn_template_cached(
                    &acc_a,
                    Some("tid-a"),
                    "xboard",
                    Some(&tpl_a.sha256),
                    false,
                ),
            )
            .await
            .expect("cold-memory + warm-disk lookup must not deadlock")
        });
        assert_eq!(loaded.as_ref().map(|t| t.sha256.as_str()), Some(tpl_a.sha256.as_str()));
        assert!(handle.vpn_template_cache.read().contains_key(&key_a));

        // Tenant B must NEVER see Tenant A's cached template (different tenant scope).
        assert!(load_disk_vpn_template(&handle.storage_dir, &key_b).is_none());
        assert!(!handle.vpn_template_cache.read().contains_key(&key_b));

        // clear_native_vpn_caches() MUST evict the in-memory template cache on sign-out / switch.
        handle.clear_native_vpn_caches();
        assert!(handle.vpn_template_cache.read().is_empty());

        // Tampered disk cache (mutated rules without matching sha256) MUST be rejected and discarded.
        let mut bad = tpl_a.clone();
        bad.rules.push("DOMAIN,tampered.invalid,DIRECT".into());
        let path_a = vpn_template_cache_path(&handle.storage_dir, &key_a).unwrap();
        std::fs::write(&path_a, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(load_disk_vpn_template(&handle.storage_dir, &key_a).is_none());

        handle.shutdown();
    }

    #[test]
    fn p1_agent_only_template_download_custom_slug_and_sha_verification() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut custom_tpl = sample_xboard_template_payload();
        custom_tpl.id = "corp-custom".into();
        custom_tpl.name = "Corp Custom".into();
        custom_tpl.sha256 =
            VpnTemplatePayload::compute_sha256(&custom_tpl.id, &custom_tpl.groups, &custom_tpl.rules);
        let custom_json = serde_json::to_value(&custom_tpl).unwrap();

        let mut bad_sha_tpl = custom_tpl.clone();
        bad_sha_tpl.id = "bad-sha".into();
        bad_sha_tpl.sha256 = "0".repeat(64);
        let bad_sha_json = serde_json::to_value(&bad_sha_tpl).unwrap();

        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let _ = port_tx.send(listener.local_addr().unwrap().port());
                let mut rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut rx => break,
                        accept = listener.accept() => {
                            let Ok((mut sock, _)) = accept else { break };
                            let cjson = custom_json.clone();
                            let bjson = bad_sha_json.clone();
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 8192];
                                let Ok(n) = sock.read(&mut buf).await else { return };
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let first = req.lines().next().unwrap_or("");
                                let mut parts = first.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("");
                                let has_agent_auth = req
                                    .lines()
                                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer agent-only-jwt"));
                                let (status, body) = match (method, path, has_agent_auth) {
                                    ("GET", "/api/agent/self/vpn/templates/corp-custom", true) => {
                                        ("200 OK", cjson)
                                    }
                                    ("GET", "/api/agent/self/vpn/templates/bad-sha", true) => {
                                        ("200 OK", bjson)
                                    }
                                    _ => ("401 Unauthorized", json!({ "error": "unauthorized" })),
                                };
                                let payload = body.to_string();
                                let resp = format!(
                                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    payload.len(),
                                    payload
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv().unwrap();
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        let agent_only_acc = crate::types::AccountProfile {
            id: "acc-ext".into(),
            label: "Extension".into(),
            server_url: format!("http://127.0.0.1:{port}"),
            user_id: None,
            tenant_id: Some("tid-1".into()),
            user_access_token: None, // Agent-only auth!
            agent_id: Some("agent-ext".into()),
            agent_token: Some("agent-only-jwt".into()),
            machine_id: "m-ext".into(),
            device_name: "Ext".into(),
            ..Default::default()
        };
        store.upsert_account(agent_only_acc.clone(), true).unwrap();
        drop(store);

        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        // Agent-only account downloads custom template via /api/agent/self/vpn/templates/corp-custom!
        let got = handle.rt.block_on(handle.ensure_vpn_template_cached(
            &agent_only_acc,
            Some("tid-1"),
            "corp-custom",
            None,
            false,
        ));
        assert_eq!(got.as_ref().map(|t| t.id.as_str()), Some("corp-custom"));
        assert_eq!(
            got.as_ref().map(|t| t.sha256.as_str()),
            Some(custom_tpl.sha256.as_str())
        );

        // Corrupted SHA-256 response MUST be rejected!
        let bad = handle.rt.block_on(handle.ensure_vpn_template_cached(
            &agent_only_acc,
            Some("tid-1"),
            "bad-sha",
            None,
            false,
        ));
        assert!(bad.is_none());

        // Custom slug MUST be preserved in PUT /vpn/profile payload (never collapsed to "xboard")!
        let mut prof = default_vpn_user_profile_wire();
        prof.template_preset = "corp-custom".into();
        let put_body = profile_wire_to_put_body(&prof, Some(1));
        assert_eq!(put_body["template_preset"], "corp-custom");

        handle.shutdown();
        let _ = shutdown_tx.send(());
        let _ = server_thread.join();
    }

    // ─── MeshHarbor 8.0.0 Mobile Core Comprehensive Tests ───────────────────

    /// Helper: start a lightweight loopback HTTP/1.1 test server that reads full
    /// `Content-Length` bodies (supporting multi-megabyte chunked Quick Drop uploads).
    fn spawn_http_mock_server<F>(
        handler: F,
    ) -> (
        u16,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    )
    where
        F: Fn(&str, &str, &str, &[u8]) -> (u16, &'static str, String) + Send + Sync + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let handler = Arc::new(handler);

        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let _ = port_tx.send(port);

                loop {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(15)) => {}
                        accepted = listener.accept() => {
                            let Ok((mut sock, _)) = accepted else { break };
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                let mut raw = Vec::with_capacity(4096);
                                let mut tmp = [0u8; 16384];
                                let header_end;
                                loop {
                                    let Ok(n) = sock.read(&mut tmp).await else { return };
                                    if n == 0 {
                                        return;
                                    }
                                    raw.extend_from_slice(&tmp[..n]);
                                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                        header_end = pos + 4;
                                        break;
                                    }
                                }
                                let header_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
                                let content_len: usize = header_str
                                    .lines()
                                    .find_map(|line| {
                                        let (k, v) = line.split_once(':')?;
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            v.trim().parse::<usize>().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                while raw.len().saturating_sub(header_end) < content_len {
                                    let Ok(n) = sock.read(&mut tmp).await else { return };
                                    if n == 0 {
                                        break;
                                    }
                                    raw.extend_from_slice(&tmp[..n]);
                                }
                                let body_slice = &raw[header_end..(header_end + content_len).min(raw.len())];
                                let first = header_str.lines().next().unwrap_or("");
                                let mut parts = first.split_whitespace();
                                let method = parts.next().unwrap_or("");
                                let path = parts.next().unwrap_or("");
                                let (code, content_type, resp_body) =
                                    (h)(method, path, &header_str, body_slice);
                                let reason = match code {
                                    200 => "OK",
                                    201 => "Created",
                                    204 => "No Content",
                                    400 => "Bad Request",
                                    401 => "Unauthorized",
                                    403 => "Forbidden",
                                    404 => "Not Found",
                                    409 => "Conflict",
                                    _ => "Error",
                                };
                                let resp = format!(
                                    "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                    resp_body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
        });
        let port = port_rx.recv().unwrap();
        (port, stop_tx, thread)
    }

    fn create_seeded_handle(
        port: u16,
        events: Arc<parking_lot::Mutex<Vec<Value>>>,
    ) -> (TempDir, MhMobileHandle) {
        let dir = TempDir::new().unwrap();
        let store = ConfigStore::open(dir.path()).unwrap();
        let acc = crate::types::AccountProfile {
            id: "acc-v8".into(),
            label: "alice@example.com".into(),
            server_url: format!("http://127.0.0.1:{port}"),
            email: Some("alice@example.com".into()),
            user_id: Some("65f100000000000000000010".into()),
            tenant_id: Some("65f100000000000000000001".into()),
            user_access_token: Some("user-jwt-v8".into()),
            user_refresh_token: Some("refresh-v8".into()),
            agent_id: Some("65f100000000000000000020".into()),
            agent_token: Some("agent-jwt-v8".into()),
            machine_id: "m-v8".into(),
            device_name: "Pixel 9 Pro".into(),
            is_invite_only: false,
            ..Default::default()
        };
        store.upsert_account(acc, true).unwrap();
        drop(store);

        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Android,
            MemoryProfile::Android,
            Arc::new(NoopProtector),
            Arc::new(move |ev| {
                if let Ok(v) = serde_json::from_str::<Value>(&ev) {
                    events.lock().push(v);
                }
            }),
        )
        .unwrap();
        (dir, handle)
    }

    fn invoke_ok(handle: &MhMobileHandle, method: &str, params: Value) -> Value {
        let raw = handle.invoke_json(method, &params.to_string());
        let env: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(env["ok"], true, "{method} failed: {raw}");
        env["result"].clone()
    }

    fn invoke_err(handle: &MhMobileHandle, method: &str, params: Value) -> Value {
        let raw = handle.invoke_json(method, &params.to_string());
        let env: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(env["ok"], false, "{method} unexpectedly succeeded: {raw}");
        env["error"].clone()
    }

    #[test]
    fn mobile_v8_fr135_proxy_guard_has_zero_raw_reqwest_violations() {
        const FORBIDDEN: [&str; 8] = [
            "reqwest::Client::builder(",
            "reqwest::Client::new(",
            "reqwest::Client::default(",
            "reqwest::ClientBuilder::new(",
            "reqwest::ClientBuilder::default(",
            "reqwest::get(",
            "reqwest::blocking::",
            "use reqwest::get",
        ];
        const MARKER: &str = "fr-135: allowed";

        fn walk_rs(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk_rs(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }

        let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk_rs(&src_root, &mut files);
        assert!(!files.is_empty());

        let mut violations = Vec::new();
        let mut found_no_proxy_helper = false;
        let expected_helper = concat!("reqwest::Client::", "builder().no_proxy()");
        for f in files {
            let content = std::fs::read_to_string(&f).unwrap();
            if content.contains(expected_helper) {
                found_no_proxy_helper = true;
            }
            let lines: Vec<&str> = content.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") || code.starts_with('"') {
                    continue;
                }
                let bad = FORBIDDEN.iter().any(|pat| code.contains(pat))
                    || (code.starts_with("use reqwest::") && code.contains("Client"));
                let allowed =
                    line.contains(MARKER) || (i > 0 && lines[i - 1].contains(MARKER));
                if bad && !allowed {
                    violations.push(format!("{}:{}: {}", f.display(), i + 1, line.trim()));
                }
            }
        }
        assert!(
            found_no_proxy_helper,
            "centralized mobile-core HTTP builder must enforce .no_proxy()"
        );
        assert!(
            violations.is_empty(),
            "FR-135 raw reqwest::Client violations in mobile-core:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn mobile_v8_rc_viewer_config_share_grant_id_serde() {
        // Backward compatible without share_grant_id.
        let legacy: crate::types::RcViewerConfig = serde_json::from_value(json!({
            "server_url": "https://meshharbor.example.com",
            "user_access_token": "tok",
            "tenant_id": "65f100000000000000000001",
            "target_agent_id": "65f100000000000000000022",
            "audio_enabled": false
        }))
        .unwrap();
        assert!(legacy.share_grant_id.is_none());
        let legacy_val = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_val.get("share_grant_id").is_none());

        // Forwarded when share_grant_id is set.
        let shared: crate::types::RcViewerConfig = serde_json::from_value(json!({
            "server_url": "https://meshharbor.example.com",
            "user_access_token": "tok",
            "tenant_id": "65f100000000000000000001",
            "target_agent_id": "65f100000000000000000022",
            "audio_enabled": false,
            "share_grant_id": "65f100000000000000000099"
        }))
        .unwrap();
        assert_eq!(
            shared.share_grant_id.as_deref(),
            Some("65f100000000000000000099")
        );
        let roundtrip: crate::types::RcViewerConfig =
            serde_json::from_value(serde_json::to_value(&shared).unwrap()).unwrap();
        assert_eq!(roundtrip.share_grant_id, shared.share_grant_id);
    }

    #[test]
    fn mobile_v8_vpn_subscriptions_crud_sync_select_and_remove() {
        let server_state = Arc::new(parking_lot::Mutex::new(json!({
            "revision": 5,
            "prefs_revision": 2,
            "active_subscription_id": "auto",
            "custom_subscriptions": [],
            "auto_profile": {
                "subscription_id": "65f100000000000000000077",
                "label": "MeshHarbor Pro",
                "revision": 3,
                "allowed": true,
                "userinfo": { "upload": 100, "download": 200, "total": 10000, "expire": 0 },
                "confirmed_ip_groups": [{
                    "group_name": "📍 Tokyo [1.2.3.4]",
                    "verified_exit_ip": "1.2.3.4",
                    "city": "Tokyo",
                    "node_names": ["Tokyo(BGP)"]
                }],
                "nodes": [{
                    "name": "Tokyo(BGP)",
                    "server": "1.2.3.4",
                    "port": 443,
                    "city": "Tokyo",
                    "country": "JP",
                    "region": "JP",
                    "line_name": "BGP",
                    "exit_name": "tokyo-1",
                    "verified_exit_ip": "1.2.3.4",
                    "multiplier_ppm": 1000000,
                    "protocol": {
                        "kind": "ss2022",
                        "cipher": "2022-blake3-aes-256-gcm",
                        "server_psk_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "user_psk_b64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                    }
                }]
            }
        })));
        let st_clone = Arc::clone(&server_state);
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("GET", "/api/agent/self/vpn/subscriptions") => {
                    let s = st_clone.lock().clone();
                    (200, "application/json", s.to_string())
                }
                ("PUT", "/api/agent/self/vpn/subscriptions") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let mut g = st_clone.lock();
                    g["active_subscription_id"] = req["active_subscription_id"].clone();
                    g["custom_subscriptions"] = req["custom_subscriptions"].clone();
                    let rev = g["prefs_revision"].as_u64().unwrap_or(0) + 1;
                    g["prefs_revision"] = json!(rev);
                    (200, "application/json", g.to_string())
                }
                ("GET", "/custom-feed.txt") => (
                    200,
                    "text/plain",
                    "trojan://secretpass@198.51.100.10:443?sni=example.com#CustomTrojan\n"
                        .to_string(),
                ),
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        // 1. Initial list defaults to `auto`.
        let list0 = invoke_ok(&handle, "vpn.subscriptions_list", json!({}));
        assert_eq!(list0["active_subscription_id"], "auto");

        // 2. Sync pulls auto_profile with 1 canonical node.
        let synced = invoke_ok(&handle, "vpn.subscriptions_sync", json!({}));
        assert_eq!(synced["active_subscription_id"], "auto");
        assert_eq!(synced["auto_profile"]["label"], "MeshHarbor Pro");
        assert_eq!(synced["auto_profile"]["node_count"], 1);
        assert!(synced["last_sync_error"].is_null());

        // 3. Upsert a custom subscription.
        let feed_url = format!("http://127.0.0.1:{port}/custom-feed.txt");
        let upserted = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-custom-1",
                "name": "My Feed",
                "url": feed_url,
                "enabled": true,
                "update_interval_hours": 6
            }),
        );
        assert_eq!(upserted["custom_subscriptions"].as_array().unwrap().len(), 1);
        assert_eq!(upserted["custom_subscriptions"][0]["id"], "sub-custom-1");

        // 4. Select custom subscription and sync its feed.
        let selected = invoke_ok(
            &handle,
            "vpn.subscriptions_select",
            json!({ "profile_id": "sub-custom-1" }),
        );
        assert_eq!(selected["active_subscription_id"], "sub-custom-1");

        let synced_custom = invoke_ok(
            &handle,
            "vpn.subscriptions_sync",
            json!({ "profile_id": "sub-custom-1" }),
        );
        assert_eq!(synced_custom["custom_subscriptions"][0]["node_count"], 1);
        assert!(synced_custom["custom_subscriptions"][0]["last_synced_ms"].is_number());
        assert!(
            handle
                .store
                .vpn_config()
                .compiled_profile_json
                .as_deref()
                .is_some_and(|s| s.contains("CustomTrojan"))
        );

        // 5. Removing built-in `auto` is rejected; removing custom falls back to `auto`.
        let err_auto = invoke_err(
            &handle,
            "vpn.subscriptions_remove",
            json!({ "profile_id": "auto" }),
        );
        assert_eq!(err_auto["code"], "invalid_argument");

        let removed = invoke_ok(
            &handle,
            "vpn.subscriptions_remove",
            json!({ "profile_id": "sub-custom-1" }),
        );
        assert_eq!(removed["active_subscription_id"], "auto");
        assert!(removed["custom_subscriptions"].as_array().unwrap().is_empty());

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_game_boost_independent_of_vpn_selection() {
        let dir = TempDir::new().unwrap();
        let handle = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();

        let vpn_before = handle.store.vpn_config();
        let initial = invoke_ok(&handle, "vpn.game_boost_get", json!({}));
        assert_eq!(initial["enabled"], false);
        assert_eq!(initial["entry_mode"], "auto");
        assert_eq!(initial["exit_region"], "auto");
        assert_eq!(initial["fec_policy"], "auto");
        assert_eq!(initial["telemetry"]["nat_type"], "unknown");

        let updated = invoke_ok(
            &handle,
            "vpn.game_boost_set",
            json!({
                "enabled": true,
                "active_preset_id": "valorant",
                "entry_mode": "manual",
                "primary_entry_id": "entry-po0-gz",
                "backup_entry_id": "entry-tencent-sh",
                "exit_region": "jp",
                "exit_node_id": "exit-hyonix-tokyo",
                "fec_policy": "xor_4",
                "udp_passthrough": true,
                "bypass_fake_ip": true
            }),
        );
        assert_eq!(updated["enabled"], true);
        assert_eq!(updated["entry_mode"], "manual");
        assert_eq!(updated["primary_entry_id"], "entry-po0-gz");
        assert_eq!(updated["backup_entry_id"], "entry-tencent-sh");
        assert_eq!(updated["exit_region"], "jp");
        assert_eq!(updated["exit_node_id"], "exit-hyonix-tokyo");
        assert_eq!(updated["fec_policy"], "xor_4");
        assert_eq!(updated["telemetry"]["active_entry_id"], "entry-po0-gz");
        assert_eq!(
            updated["telemetry"]["active_backup_entry_id"],
            "entry-tencent-sh"
        );
        assert_eq!(updated["telemetry"]["active_exit_id"], "exit-hyonix-tokyo");
        assert_eq!(updated["telemetry"]["active_fec_mode"], "xor_4");
        assert_eq!(updated["telemetry"]["nat_type"], "unknown");

        // Main VPN config remains 100% decoupled and untouched!
        let vpn_after = handle.store.vpn_config();
        assert_eq!(vpn_before.route_mode, vpn_after.route_mode);
        assert_eq!(vpn_before.active_group, vpn_after.active_group);
        assert_eq!(vpn_before.active_outbound, vpn_after.active_outbound);

        handle.shutdown();

        // Reload handle from same storage_dir and verify persistence.
        let reloaded = MhMobileHandle::new_with_rust_callbacks(
            dir.path().to_str().unwrap(),
            MobileOs::Ios,
            MemoryProfile::IosExtension,
            Arc::new(NoopProtector),
            Arc::new(|_| {}),
        )
        .unwrap();
        let persisted = invoke_ok(&reloaded, "vpn.game_boost_get", json!({}));
        assert_eq!(persisted["primary_entry_id"], "entry-po0-gz");
        assert_eq!(persisted["exit_node_id"], "exit-hyonix-tokyo");
        reloaded.shutdown();
    }

    #[test]
    fn mobile_v8_shares_and_invites_all_six_rpcs() {
        let captured = Arc::new(parking_lot::Mutex::new(Vec::<(String, String, Value)>::new()));
        let cap_clone = Arc::clone(&captured);
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            let body_val: Value = if body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice(body).unwrap_or_else(|_| json!({}))
            };
            cap_clone
                .lock()
                .push((method.to_string(), path.to_string(), body_val.clone()));

            match (method, path) {
                ("GET", "/api/device-shares?direction=received&per_page=100") => (
                    200,
                    "application/json",
                    json!({
                        "items": [{
                            "id": "sh-rx-1",
                            "device_id": "65f100000000000000000044",
                            "device_name": "Lab Linux",
                            "device_presence": "online",
                            "owner_username": "carol",
                            "permissions": {
                                "desktop_view": true,
                                "desktop_control": false,
                                "files_read": true,
                                "files_write": false,
                                "ssh": false
                            },
                            "revision": 1
                        }],
                        "page": 1,
                        "total": 1
                    })
                    .to_string(),
                ),
                ("GET", "/api/device-shares?direction=sent&per_page=100") => (
                    200,
                    "application/json",
                    json!({ "items": [{ "id": "sh-tx-1", "revision": 7 }], "page": 1, "total": 1 })
                        .to_string(),
                ),
                ("POST", "/api/device-shares") => {
                    // Verify CreateShare wire schema forwards desktop/files/ssh/clipboard/vpn/ssh_account.
                    assert_eq!(body_val["device_id"], "65f100000000000000000055");
                    assert_eq!(body_val["recipient"], "bob@example.com");
                    assert_eq!(body_val["permissions"]["desktop_view"], true);
                    assert_eq!(body_val["permissions"]["desktop_control"], true);
                    assert_eq!(body_val["permissions"]["files_read"], true);
                    assert_eq!(body_val["permissions"]["files_write"], true);
                    assert_eq!(body_val["permissions"]["clipboard"], true);
                    assert_eq!(body_val["permissions"]["vpn"], true);
                    assert_eq!(body_val["ssh_account"], "alice");
                    assert!(body_val.get("tenant_id").is_none());
                    (
                        200,
                        "application/json",
                        json!({ "id": "sh-created-1", "device_id": "65f100000000000000000055", "revision": 0 })
                            .to_string(),
                    )
                }
                ("POST", "/api/device-shares/sh-tx-1/revoke") => {
                    assert_eq!(body_val["expected_revision"], 7);
                    (
                        200,
                        "application/json",
                        json!({ "id": "sh-tx-1", "revision": 8, "revoked_at_ms": 1735200000000u64 })
                            .to_string(),
                    )
                }
                ("GET", "/api/tenant/65f100000000000000000001/device-invite") => (
                    200,
                    "application/json",
                    json!({ "items": [{ "id": "inv-1", "state": "open" }], "active_count": 1 })
                        .to_string(),
                ),
                ("POST", "/api/tenant/65f100000000000000000001/device-invite") => {
                    assert_eq!(body_val["duration_secs"], 3600);
                    assert_eq!(body_val["agent_id"], "65f100000000000000000055");
                    assert_eq!(body_val["permissions"]["view"], true);
                    assert_eq!(body_val["permissions"]["control"], true);
                    assert_eq!(body_val["permissions"]["clipboard"], true);
                    assert_eq!(body_val["permissions"]["files"], false);
                    (
                        201,
                        "application/json",
                        json!({
                            "id": "inv-created-1",
                            "code": "1234-5678",
                            "join_command": "mh join 1234-5678",
                            "access_until_ms": 1735203600000u64
                        })
                        .to_string(),
                    )
                }
                ("DELETE", "/api/tenant/65f100000000000000000001/device-invite/inv-created-1") => (
                    200,
                    "application/json",
                    json!({ "ended": true, "device_removed": false }).to_string(),
                ),
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        let listed = invoke_ok(&handle, "shares.list", json!({}));
        assert_eq!(listed["shared_with_me"][0]["id"], "sh-rx-1");
        assert_eq!(listed["shared_with_me"][0]["share_grant_id"], "sh-rx-1");
        assert_eq!(
            listed["shared_with_me"][0]["agent_id"],
            "65f100000000000000000044"
        );
        assert_eq!(listed["shared_with_me"][0]["permissions"]["view"], true);
        assert_eq!(listed["shared_with_me"][0]["permissions"]["files"], true);
        assert_eq!(listed["shared_with_me"][0]["device_online"], true);
        assert_eq!(listed["shared_by_me"][0]["id"], "sh-tx-1");

        let created = invoke_ok(
            &handle,
            "shares.create",
            json!({
                "agent_id": "65f100000000000000000055",
                "target_email": "bob@example.com",
                "ssh_account": "alice",
                "permissions": {
                    "view": true,
                    "control": true,
                    "clipboard": true,
                    "files": true,
                    "ssh": false,
                    "vpn": true
                }
            }),
        );
        assert_eq!(created["id"], "sh-created-1");
        assert_eq!(created["agent_id"], "65f100000000000000000055");
        assert_eq!(created["share_grant_id"], "sh-created-1");

        let revoked = invoke_ok(&handle, "shares.revoke", json!({ "share_id": "sh-tx-1" }));
        assert_eq!(revoked["ok"], true);

        let inv_list = invoke_ok(&handle, "shares.invites_list", json!({}));
        assert_eq!(inv_list["invites"][0]["id"], "inv-1");

        let inv_created = invoke_ok(
            &handle,
            "shares.invites_create",
            json!({
                "agent_id": "65f100000000000000000055",
                "permissions": { "view": true, "control": true, "clipboard": true, "files": false },
                "expires_in_secs": 3600
            }),
        );
        assert_eq!(inv_created["invite_id"], "inv-created-1");
        assert_eq!(inv_created["code"], "1234-5678");
        assert!(inv_created["link"].as_str().unwrap().contains("1234-5678"));
        assert_eq!(inv_created["expires_at_ms"], 1735203600000u64);

        let inv_revoked = invoke_ok(
            &handle,
            "shares.invites_revoke",
            json!({ "invite_id": "inv-created-1" }),
        );
        assert_eq!(inv_revoked["ok"], true);

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_quickdrop_text_chunked_5mib_file_status_respond_and_cancel() {
        let relay_log = Arc::new(parking_lot::Mutex::new(Vec::<(String, usize, Value)>::new()));
        let tracked = Arc::new(parking_lot::Mutex::new(HashMap::<String, Value>::new()));
        let log_c = Arc::clone(&relay_log);
        let trk_c = Arc::clone(&tracked);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("POST", "/api/account/quick-drop/relay") => {
                    // Strictly verify every JSON body fits well under server's 8 MiB ceiling!
                    assert!(
                        body.len() < 8 * 1024 * 1024,
                        "Quick Drop JSON body {} exceeded 8 MiB limit!",
                        body.len()
                    );
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let action = req["action"].as_str().unwrap_or("offer").to_string();
                    let tid = req["transfer_id"].as_str().unwrap().to_string();
                    log_c.lock().push((action.clone(), body.len(), req.clone()));

                    let bytes_total = req["bytes_total"].as_u64().unwrap_or(0);
                    let resp = match action.as_str() {
                        "offer" => {
                            let is_chunked = req["chunked"].as_bool().unwrap_or(false);
                            let status = if is_chunked { "sending" } else { "completed" };
                            let sent = if is_chunked { 0 } else { bytes_total };
                            json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "requires_receiver_consent": false,
                                "status": status,
                                "bytes_sent": sent,
                                "bytes_total": bytes_total
                            })
                        }
                        "chunk" => {
                            let idx = req["chunk_index"].as_u64().unwrap();
                            let total = req["total_chunks"].as_u64().unwrap();
                            let sent = req["bytes_sent"].as_u64().unwrap();
                            let status = if idx + 1 >= total {
                                "completed"
                            } else {
                                "sending"
                            };
                            json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "status": status,
                                "bytes_sent": sent,
                                "bytes_total": bytes_total
                            })
                        }
                        "accept" => json!({ "ok": true, "transfer_id": tid, "status": "sending" }),
                        "reject" => json!({ "ok": true, "transfer_id": tid, "status": "rejected" }),
                        "cancel" => json!({ "ok": true, "transfer_id": tid, "status": "cancelled" }),
                        _ => json!({ "ok": true, "transfer_id": tid, "status": "queued" }),
                    };
                    trk_c.lock().insert(tid, resp.clone());
                    (200, "application/json", resp.to_string())
                }
                ("GET", p) if p.starts_with("/api/account/quick-drop/relay/") => {
                    let tid = p.trim_start_matches("/api/account/quick-drop/relay/");
                    if let Some(rec) = trk_c.lock().get(tid).cloned() {
                        (200, "application/json", rec.to_string())
                    } else {
                        (404, "application/json", json!({"error": "not found"}).to_string())
                    }
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let target_dev = "65f100000000000000000088";

        // 1. Config get/set
        let cfg0 = invoke_ok(&handle, "quickdrop.config_get", json!({}));
        assert_eq!(cfg0["auto_accept_own_devices"], true);
        let cfg1 = invoke_ok(
            &handle,
            "quickdrop.config_set",
            json!({ "auto_accept_own_devices": false, "max_file_bytes": 64 * 1024 * 1024 }),
        );
        assert_eq!(cfg1["auto_accept_own_devices"], false);

        // 2. Text quickdrop.send
        let text_res = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "kind": "text",
                "text": "hello quick drop 8.0"
            }),
        );
        assert_eq!(text_res["ok"], true);
        assert_eq!(text_res["status"], "completed");
        assert_eq!(text_res["bytes_sent"], 20);
        assert_eq!(text_res["bytes_total"], 20);

        // 3. Chunked 5 MiB + 123 B file quickdrop.send (streams 3 chunks of <= 2 MiB!)
        let big_file = dir.path().join("sample_5mb.bin");
        let file_size = 5 * 1024 * 1024 + 123;
        let payload = vec![0xABu8; file_size];
        std::fs::write(&big_file, &payload).unwrap();

        let file_res = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "kind": "file",
                "file_path": big_file.to_str().unwrap()
            }),
        );
        assert_eq!(file_res["ok"], true);
        assert_eq!(file_res["status"], "completed");
        assert_eq!(file_res["bytes_sent"], file_size as u64);
        assert_eq!(file_res["bytes_total"], file_size as u64);
        let file_tid = file_res["transfer_id"].as_str().unwrap().to_string();

        // Verify exact chunk framing: 1 chunked offer + 3 chunks, each <= 2 MiB raw.
        {
            let log = relay_log.lock();
            let chunks: Vec<_> = log.iter().filter(|(a, _, _)| a == "chunk").collect();
            assert_eq!(chunks.len(), 3, "5 MiB+123B file must split into 3x 2 MiB chunks");
            assert_eq!(chunks[0].2["chunk_bytes"], 2 * 1024 * 1024);
            assert_eq!(chunks[1].2["chunk_bytes"], 2 * 1024 * 1024);
            assert_eq!(chunks[2].2["chunk_bytes"], 1024 * 1024 + 123);
        }

        // 4. Poll quickdrop.status (`GET /api/account/quick-drop/relay/{id}`)
        let status_res = invoke_ok(
            &handle,
            "quickdrop.status",
            json!({ "transfer_id": file_tid }),
        );
        assert_eq!(status_res["ok"], true);
        assert_eq!(status_res["status"], "completed");
        assert_eq!(status_res["bytes_sent"], file_size as u64);

        // 5. Incoming WS QuickDrop signal -> pending_requests -> quickdrop.respond -> quickdrop.cancel
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-incoming-1",
                "source_device_id": target_dev,
                "source_device_name": "Studio Mac",
                "is_own_device": false,
                "kind": "file",
                "file_name": "deck.pdf",
                "bytes_total": 4096
            }),
        );
        assert_eq!(
            invoke_ok(&handle, "quickdrop.config_get", json!({}))["pending_requests"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(
            events.lock().iter().any(|e| e["type"] == "quickdrop_request"),
            "expected quickdrop_request event on incoming offer"
        );
        let resp_ok = invoke_ok(
            &handle,
            "quickdrop.respond",
            json!({ "transfer_id": "tx-incoming-1", "accept": true }),
        );
        assert_eq!(resp_ok["ok"], true);
        assert_eq!(resp_ok["status"], "sending");

        let cancel_ok = invoke_ok(
            &handle,
            "quickdrop.cancel",
            json!({ "transfer_id": "tx-incoming-1" }),
        );
        assert_eq!(cancel_ok["ok"], true);
        assert_eq!(cancel_ok["status"], "cancelled");

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_clipboard_concealed_skip_5mib_loop_guard_ws_push_and_logout_clear() {
        let push_count = Arc::new(AtomicU64::new(0));
        let delete_count = Arc::new(AtomicU64::new(0));
        let server_items = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let pc = Arc::clone(&push_count);
        let dc = Arc::clone(&delete_count);
        let si = Arc::clone(&server_items);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("POST", "/api/account/clipboard/push") => {
                    pc.fetch_add(1, Ordering::SeqCst);
                    let req: Value = serde_json::from_slice(body).unwrap();
                    si.lock().insert(0, req.clone());
                    (
                        200,
                        "application/json",
                        json!({ "item": req, "delivered_devices": 1 }).to_string(),
                    )
                }
                ("GET", "/api/account/clipboard/history") => {
                    let items = si.lock().clone();
                    (200, "application/json", json!({ "items": items }).to_string())
                }
                ("DELETE", "/api/account/clipboard") => {
                    dc.fetch_add(1, Ordering::SeqCst);
                    si.lock().clear();
                    (200, "application/json", json!({ "ok": true }).to_string())
                }
                ("POST", "/api/agent/self/unenroll") => {
                    (200, "application/json", json!({ "ok": true }).to_string())
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, Arc::clone(&events));

        // 1. Config get/set
        let cfg = invoke_ok(&handle, "clipboard.config_get", json!({}));
        assert_eq!(cfg["enabled"], true);
        assert_eq!(cfg["skip_concealed"], true);
        assert_eq!(cfg["max_item_bytes"], 5 * 1024 * 1024);

        // 2. Concealed push MUST skip cleanly with 0 network calls!
        let skipped = invoke_ok(
            &handle,
            "clipboard.push",
            json!({
                "content_type": "text/plain",
                "text": "my-1password-secret",
                "concealed": true
            }),
        );
        assert_eq!(skipped["ok"], true);
        assert_eq!(skipped["skipped_concealed"], true);
        assert_eq!(push_count.load(Ordering::SeqCst), 0);

        // 3. > 5 MiB payload rejected with 0 network calls!
        let huge = "x".repeat(5 * 1024 * 1024 + 1);
        let err_big = invoke_err(
            &handle,
            "clipboard.push",
            json!({ "content_type": "text/plain", "text": huge }),
        );
        assert_eq!(err_big["code"], "invalid_argument");
        assert_eq!(push_count.load(Ordering::SeqCst), 0);

        // 4. Normal push reaches server and returns canonical sha256.
        let pushed = invoke_ok(
            &handle,
            "clipboard.push",
            json!({ "content_type": "text/plain", "text": "hello mobile clipboard" }),
        );
        assert_eq!(pushed["ok"], true);
        assert!(!pushed["item_id"].as_str().unwrap().is_empty());
        assert_eq!(push_count.load(Ordering::SeqCst), 1);

        // 5. Incoming WS AccountClipboardSync updates ring, emits `clipboard_synced` event,
        //    and arms SHA-256 loop guard so echoing it back produces 0 network pushes!
        let remote_text = "copied from macbook pro";
        let remote_b64 = base64::engine::general_purpose::STANDARD.encode(remote_text.as_bytes());
        let remote_sha = crate::clipboard::sha256_hex(remote_text.as_bytes());
        let remote_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 5_000;
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        handle.control.dispatch_test_clipboard_sync(
            "acc-v8",
            ws_gen,
            json!({
                "id": "cb-remote-1",
                "source_device_id": "65f100000000000000000099",
                "source_device_name": "MacBook Pro",
                "kind": "text",
                "content_b64": remote_b64,
                "size_bytes": remote_text.len(),
                "sha256": remote_sha,
                "created_at_ms": remote_ts
            }),
        );
        let synced_ev = events
            .lock()
            .iter()
            .find(|e| e["type"] == "clipboard_synced")
            .cloned()
            .expect("expected clipboard_synced event from WS push");
        // P1-14: Payload lives ONCE inside `item` (never duplicated at root; no `inline_b64` on text).
        assert!(synced_ev.get("text").is_none());
        assert!(synced_ev.get("inline_b64").is_none());
        assert_eq!(synced_ev["sha256"], remote_sha);
        assert_eq!(synced_ev["item_id"], "cb-remote-1");
        assert_eq!(synced_ev["item"]["text"], remote_text);
        assert!(synced_ev["item"].get("inline_b64").is_none());
        assert_eq!(synced_ev["item"]["sha256"], remote_sha);

        // Echo push is suppressed by SHA-256 loop guard!
        let echo = invoke_ok(
            &handle,
            "clipboard.push",
            json!({ "content_type": "text/plain", "text": remote_text }),
        );
        assert_eq!(echo["ok"], true);
        assert_eq!(echo["sha256"], remote_sha);
        assert_eq!(push_count.load(Ordering::SeqCst), 1);

        // 6. pull_latest & history return the remote item; clear empties the ring.
        let latest = invoke_ok(&handle, "clipboard.pull_latest", json!({}));
        assert_eq!(latest["item"]["sha256"], remote_sha);
        let hist = invoke_ok(&handle, "clipboard.history", json!({ "limit": 10 }));
        assert!(!hist["items"].as_array().unwrap().is_empty());

        let cleared = invoke_ok(&handle, "clipboard.clear", json!({}));
        assert_eq!(cleared["ok"], true);
        assert_eq!(cleared["cloud_cleared"], true);
        assert_eq!(delete_count.load(Ordering::SeqCst), 1);
        assert!(handle.clipboard.history(None).is_empty());
        // Verify subsequent history/pull_latest does NOT resurrect cleared cloud items!
        let post_clear_hist = invoke_ok(&handle, "clipboard.history", json!({}));
        assert!(post_clear_hist["items"].as_array().unwrap().is_empty());

        // 7. Ring is also automatically wiped on `auth.sign_out`!
        handle.control.dispatch_test_clipboard_sync(
            "acc-v8",
            ws_gen,
            json!({
                "id": "cb-remote-2",
                "source_device_id": "65f100000000000000000099",
                "source_device_name": "MacBook Pro",
                "kind": "text",
                "content_b64": remote_b64,
                "size_bytes": remote_text.len(),
                "sha256": remote_sha,
                "created_at_ms": 1735200002000u64
            }),
        );
        assert_eq!(handle.clipboard.history(None).len(), 1);
        let _ = invoke_ok(&handle, "auth.sign_out", json!({}));
        assert!(
            handle.clipboard.history(None).is_empty(),
            "clipboard ring MUST be cleared on logout"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_wol_wake_and_devices_power_confirm_guard() {
        let power_hits = Arc::new(AtomicU64::new(0));
        let wol_hits = Arc::new(AtomicU64::new(0));
        let ph = Arc::clone(&power_hits);
        let wh = Arc::clone(&wol_hits);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            let req: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
            match (method, path) {
                ("POST", "/api/tenant/65f100000000000000000001/agents/65f100000000000000000055/wol") => {
                    wh.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(req["mac"], "aa:bb:cc:dd:ee:ff");
                    assert_eq!(req["port"], 9);
                    (
                        200,
                        "application/json",
                        json!({
                            "ok": true,
                            "request_id": "req-wol-1",
                            "relay_agent_id": "65f100000000000000000077",
                            "relay_name": "OpenWrt-Home",
                            "mac": "aa:bb:cc:dd:ee:ff",
                            "broadcast_ip": "192.168.1.255",
                            "port": 9
                        })
                        .to_string(),
                    )
                }
                ("POST", "/api/tenant/65f100000000000000000001/agents/65f100000000000000000055/power") => {
                    ph.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(req["confirm"], true);
                    assert_eq!(req["action"], "reboot");
                    (
                        200,
                        "application/json",
                        json!({
                            "ok": true,
                            "request_id": "req-pwr-1",
                            "agent_id": "65f100000000000000000055",
                            "action": "reboot"
                        })
                        .to_string(),
                    )
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);
        let aid = "65f100000000000000000055";

        // 1. devices.power with confirm=false MUST be rejected locally with 0 HTTP hits!
        let err_unconfirmed = invoke_err(
            &handle,
            "devices.power",
            json!({ "agent_id": aid, "action": "reboot", "confirm": false }),
        );
        assert_eq!(err_unconfirmed["code"], "invalid_argument");
        assert_eq!(power_hits.load(Ordering::SeqCst), 0);

        // 2. devices.power with unsupported action MUST be rejected locally with 0 HTTP hits!
        let err_action = invoke_err(
            &handle,
            "devices.power",
            json!({ "agent_id": aid, "action": "shutdown", "confirm": true }),
        );
        assert_eq!(err_action["code"], "invalid_argument");
        assert_eq!(power_hits.load(Ordering::SeqCst), 0);

        // 3. devices.power with confirm=true and valid action succeeds!
        let pwr_ok = invoke_ok(
            &handle,
            "devices.power",
            json!({ "agent_id": aid, "action": "reboot", "confirm": true }),
        );
        assert_eq!(pwr_ok["ok"], true);
        assert_eq!(power_hits.load(Ordering::SeqCst), 1);

        // 4. wol.wake rejects non-standard port locally with 0 HTTP hits!
        let err_port = invoke_err(
            &handle,
            "wol.wake",
            json!({ "agent_id": aid, "mac": "aa:bb:cc:dd:ee:ff", "port": 80 }),
        );
        assert_eq!(err_port["code"], "invalid_argument");
        assert_eq!(wol_hits.load(Ordering::SeqCst), 0);

        // 5. wol.wake with valid params hits server and returns relay_agent_id + message!
        let wol_ok = invoke_ok(
            &handle,
            "wol.wake",
            json!({ "agent_id": aid, "mac": "aa:bb:cc:dd:ee:ff", "port": 9 }),
        );
        assert_eq!(wol_ok["ok"], true);
        assert_eq!(wol_ok["relay_agent_id"], "65f100000000000000000077");
        assert!(wol_ok["message"].as_str().unwrap().contains("OpenWrt-Home"));
        assert_eq!(wol_hits.load(Ordering::SeqCst), 1);

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_p1_05_quickdrop_client_transfer_id_per_chunk_progress_and_mid_upload_cancel() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let (chunk1_entered_tx, chunk1_entered_rx) = std::sync::mpsc::channel::<()>();
        let (chunk1_release_tx, chunk1_release_rx) = std::sync::mpsc::channel::<()>();
        let chunk1_entered_tx = Arc::new(parking_lot::Mutex::new(Some(chunk1_entered_tx)));
        let chunk1_release_rx = Arc::new(parking_lot::Mutex::new(Some(chunk1_release_rx)));
        let chunks_seen = Arc::new(parking_lot::Mutex::new(Vec::<u64>::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let chunks_seen_s = Arc::clone(&chunks_seen);
        let stop_s = Arc::clone(&stop_flag);
        let entered_s = Arc::clone(&chunk1_entered_tx);
        let release_s = Arc::clone(&chunk1_release_rx);
        let srv_thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let chunks_w = Arc::clone(&chunks_seen_s);
                        let entered_w = Arc::clone(&entered_s);
                        let release_w = Arc::clone(&release_s);
                        workers.push(std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream
                                .set_read_timeout(Some(std::time::Duration::from_secs(5)));
                            let mut raw = Vec::with_capacity(4096);
                            let mut buf = [0u8; 16384];
                            let header_end;
                            loop {
                                let Ok(n) = stream.read(&mut buf) else { return };
                                if n == 0 {
                                    return;
                                }
                                raw.extend_from_slice(&buf[..n]);
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = pos + 4;
                                    break;
                                }
                            }
                            let hdr = String::from_utf8_lossy(&raw[..header_end]).to_string();
                            let clen: usize = hdr
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        v.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            while raw.len().saturating_sub(header_end) < clen {
                                let Ok(n) = stream.read(&mut buf) else { return };
                                if n == 0 {
                                    break;
                                }
                                raw.extend_from_slice(&buf[..n]);
                            }
                            let first = hdr.lines().next().unwrap_or("");
                            let mut parts = first.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let path = parts.next().unwrap_or("");
                            let body = &raw[header_end..(header_end + clen).min(raw.len())];

                            let resp_json = if method == "POST"
                                && path == "/api/account/quick-drop/relay"
                            {
                                let req: Value = serde_json::from_slice(body).unwrap();
                                let action = req["action"].as_str().unwrap_or("");
                                let tid = req["transfer_id"].as_str().unwrap_or("");
                                let total = req["bytes_total"].as_u64().unwrap_or(0);
                                match action {
                                    "offer" => json!({
                                        "ok": true,
                                        "transfer_id": tid,
                                        "delivered": true,
                                        "requires_receiver_consent": false,
                                        "status": "sending",
                                        "bytes_sent": 0,
                                        "bytes_total": total,
                                    }),
                                    "chunk" => {
                                        let idx = req["chunk_index"].as_u64().unwrap();
                                        let sent = req["bytes_sent"].as_u64().unwrap();
                                        chunks_w.lock().push(idx);
                                        if idx == 1 {
                                            if let Some(tx) = entered_w.lock().take() {
                                                let _ = tx.send(());
                                            }
                                            if let Some(rx) = release_w.lock().take() {
                                                let _ = rx.recv_timeout(
                                                    std::time::Duration::from_secs(5),
                                                );
                                            }
                                        }
                                        // Even if server sends a late `"completed"`, Rust must
                                        // NEVER overwrite local terminal `"cancelled"`!
                                        json!({
                                            "ok": true,
                                            "transfer_id": tid,
                                            "delivered": true,
                                            "status": if idx >= 1 { "completed" } else { "sending" },
                                            "bytes_sent": sent,
                                            "bytes_total": total,
                                        })
                                    }
                                    "cancel" => json!({
                                        "ok": true,
                                        "transfer_id": tid,
                                        "status": "cancelled",
                                    }),
                                    _ => json!({ "ok": true, "transfer_id": tid, "status": "sending" }),
                                }
                            } else if method == "GET"
                                && path.starts_with("/api/account/quick-drop/relay/")
                            {
                                // Simulate a stale server returning `"completed"` after local cancel.
                                json!({
                                    "ok": true,
                                    "transfer_id": "client_tx_cancel_01",
                                    "status": "completed",
                                    "bytes_sent": 5 * 1024 * 1024 + 123,
                                    "bytes_total": 5 * 1024 * 1024 + 123,
                                })
                            } else {
                                json!({ "error": "not found" })
                            };

                            let body_str = resp_json.to_string();
                            let http = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body_str.len(),
                                body_str
                            );
                            let _ = stream.write_all(http.as_bytes());
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let handle = Arc::new(handle);
        let target_dev = "65f100000000000000000088";

        // 1. Invalid client-supplied transfer_id rejected immediately.
        let bad_tid = invoke_err(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "../evil",
                "kind": "text",
                "text": "hi",
            }),
        );
        assert_eq!(bad_tid["code"], "invalid_argument");

        // 2. Client-supplied transfer_id streams 5 MiB + 123 B file and emits per-chunk progress.
        let big_file = dir.path().join("cancel_me_5mb.bin");
        let file_size = 5 * 1024 * 1024 + 123;
        std::fs::write(&big_file, vec![0xCDu8; file_size]).unwrap();

        let h_send = Arc::clone(&handle);
        let path_str = big_file.to_str().unwrap().to_string();
        let send_thread = std::thread::spawn(move || {
            invoke_ok(
                &h_send,
                "quickdrop.send",
                json!({
                    "target_device_id": target_dev,
                    "transfer_id": "client_tx_cancel_01",
                    "kind": "file",
                    "file_path": path_str,
                }),
            )
        });

        // Wait until chunk 1 enters the server (chunk 0 already succeeded and emitted progress!).
        chunk1_entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("chunk 1 should enter server");

        // Verify live `quickdrop_status` event was ALREADY emitted after chunk 0!
        assert!(
            events.lock().iter().any(|e| {
                e["type"] == "quickdrop_status"
                    && e["transfer_id"] == "client_tx_cancel_01"
                    && e["status"] == "sending"
                    && e["bytes_sent"] == (2 * 1024 * 1024)
                    && e["bytes_total"] == file_size
            }),
            "expected live per-chunk quickdrop_status event after chunk 0"
        );

        // Cancel mid-upload BEFORE releasing chunk 1 on the server!
        let cancel_res = invoke_ok(
            &handle,
            "quickdrop.cancel",
            json!({ "transfer_id": "client_tx_cancel_01" }),
        );
        assert_eq!(cancel_res["status"], "cancelled");

        // `quickdrop.send` MUST abort immediately without waiting for chunk 1 to finish!
        let send_res = send_thread.join().unwrap();
        assert_eq!(send_res["transfer_id"], "client_tx_cancel_01");
        assert_eq!(send_res["status"], "cancelled");

        // Release the blocked server chunk 1 response (which returns stale `"completed"`).
        let _ = chunk1_release_tx.send(());
        std::thread::sleep(std::time::Duration::from_millis(50));

        // Chunk 2 MUST NEVER have been sent!
        assert!(
            !chunks_seen.lock().contains(&2),
            "chunk 2 must not be uploaded after mid-upload cancel"
        );

        // Even polling a stale server returning `"completed"` MUST NOT overwrite `"cancelled"`!
        let st = invoke_ok(
            &handle,
            "quickdrop.status",
            json!({ "transfer_id": "client_tx_cancel_01" }),
        );
        assert_eq!(st["status"], "cancelled");

        handle.shutdown();
        stop_flag.store(true, Ordering::SeqCst);
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_p1_06_quickdrop_deferred_accept_resumes_chunked_transfer() {
        let chunks_by_tid =
            Arc::new(parking_lot::Mutex::new(HashMap::<String, Vec<u64>>::new()));
        let status_by_tid = Arc::new(parking_lot::Mutex::new(HashMap::<String, Value>::new()));
        let chunks_c = Arc::clone(&chunks_by_tid);
        let status_c = Arc::clone(&status_by_tid);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("POST", "/api/account/quick-drop/relay") => {
                    assert!(body.len() < 8 * 1024 * 1024);
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let action = req["action"].as_str().unwrap_or("");
                    let tid = req["transfer_id"].as_str().unwrap().to_string();
                    let total = req["bytes_total"].as_u64().unwrap_or(0);
                    let resp = match action {
                        "offer" => json!({
                            "ok": true,
                            "transfer_id": tid,
                            "delivered": true,
                            "requires_receiver_consent": true,
                            "status": "awaiting_accept",
                            "bytes_sent": 0,
                            "bytes_total": total,
                        }),
                        "chunk" => {
                            let idx = req["chunk_index"].as_u64().unwrap();
                            let tc = req["total_chunks"].as_u64().unwrap();
                            let sent = req["bytes_sent"].as_u64().unwrap();
                            chunks_c.lock().entry(tid.clone()).or_default().push(idx);
                            let st = if idx + 1 >= tc { "completed" } else { "sending" };
                            json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "status": st,
                                "bytes_sent": sent,
                                "bytes_total": total,
                            })
                        }
                        _ => json!({ "ok": true, "transfer_id": tid, "status": "sending" }),
                    };
                    status_c.lock().insert(tid, resp.clone());
                    (200, "application/json", resp.to_string())
                }
                ("GET", p) if p.starts_with("/api/account/quick-drop/relay/") => {
                    let tid = p.trim_start_matches("/api/account/quick-drop/relay/");
                    if let Some(rec) = status_c.lock().get(tid).cloned() {
                        (200, "application/json", rec.to_string())
                    } else {
                        (404, "application/json", json!({"error": "not found"}).to_string())
                    }
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let target_dev = "65f100000000000000000088";
        let file_size = 5 * 1024 * 1024 + 77;
        let big_file = dir.path().join("deferred_5mb.bin");
        std::fs::write(&big_file, vec![0x5Au8; file_size]).unwrap();

        // Case A: Deferred offer returns `awaiting_accept` -> incoming WS `accept` resumes all 3 chunks!
        let offer_a = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-defer-ws-01",
                "kind": "file",
                "file_path": big_file.to_str().unwrap(),
            }),
        );
        assert_eq!(offer_a["status"], "awaiting_accept");
        assert_eq!(offer_a["bytes_sent"], 0);
        assert!(chunks_by_tid.lock().get("tx-defer-ws-01").is_none());

        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "accept",
                "transfer_id": "tx-defer-ws-01",
                "bytes_total": file_size,
            }),
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if handle
                .quickdrop
                .get_transfer("tx-defer-ws-01")
                .is_some_and(|s| s.status == "completed")
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let snap_a = handle.quickdrop.get_transfer("tx-defer-ws-01").unwrap();
        assert_eq!(snap_a.status, "completed");
        assert_eq!(snap_a.bytes_sent, file_size as u64);
        assert_eq!(
            chunks_by_tid.lock().get("tx-defer-ws-01").cloned(),
            Some(vec![0, 1, 2])
        );

        // Case B: Deferred offer returns `awaiting_accept` -> explicit `quickdrop.resume_chunks`
        // MUST refuse to stream while still `awaiting_accept` (P1-06), then resume cleanly once
        // the relay/receiver confirms `accepted`!
        let offer_b = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-defer-rpc-02",
                "kind": "file",
                "file_path": big_file.to_str().unwrap(),
            }),
        );
        assert_eq!(offer_b["status"], "awaiting_accept");
        let premature = invoke_ok(
            &handle,
            "quickdrop.resume_chunks",
            json!({ "transfer_id": "tx-defer-rpc-02" }),
        );
        assert_eq!(premature["status"], "awaiting_accept");
        assert!(chunks_by_tid.lock().get("tx-defer-rpc-02").is_none());

        // Receiver accepts on server -> explicit `quickdrop.resume_chunks` confirms & streams!
        status_by_tid.lock().insert(
            "tx-defer-rpc-02".to_string(),
            json!({
                "ok": true,
                "transfer_id": "tx-defer-rpc-02",
                "status": "accepted",
                "bytes_sent": 0,
                "bytes_total": file_size,
            }),
        );
        let resumed = invoke_ok(
            &handle,
            "quickdrop.resume_chunks",
            json!({ "transfer_id": "tx-defer-rpc-02" }),
        );
        assert_eq!(resumed["ok"], true);
        assert_eq!(resumed["status"], "completed");
        assert_eq!(resumed["bytes_sent"], file_size as u64);
        assert_eq!(
            chunks_by_tid.lock().get("tx-defer-rpc-02").cloned(),
            Some(vec![0, 1, 2])
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_p1_07_quickdrop_incoming_inline_and_chunked_materialization_before_completed() {
        let status_posts = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let sp_c = Arc::clone(&status_posts);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let req: Value = serde_json::from_slice(body).unwrap();
                if req["action"] == "status" {
                    sp_c.lock().push(req.clone());
                }
                let tid = req["transfer_id"].as_str().unwrap_or("");
                let st = req["status"].as_str().unwrap_or("sending");
                (
                    200,
                    "application/json",
                    json!({ "ok": true, "transfer_id": tid, "status": st }).to_string(),
                )
            } else {
                (404, "application/json", json!({"error": "not found"}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let dl_dir = dir.path().join("received-drops");
        std::fs::create_dir_all(&dl_dir).unwrap();
        // Pre-seed existing file to assert collision-safe non-overwriting promotion.
        std::fs::write(dl_dir.join("report.txt"), b"original-report").unwrap();
        let _ = invoke_ok(
            &handle,
            "quickdrop.config_set",
            json!({
                "download_dir": dl_dir.to_str().unwrap(),
                "auto_accept_own_devices": true,
            }),
        );

        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));

        // 1. Bare incoming auto-accepted offer metadata MUST NOT be marked `"completed"`!
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-in-bare",
                "source_device_id": "65f100000000000000000088",
                "source_device_name": "Studio Mac",
                "is_own_device": true,
                "kind": "file",
                "file_name": "bare.bin",
                "bytes_total": 4096,
            }),
        );
        assert_eq!(
            handle.quickdrop.get_transfer("tx-in-bare").unwrap().status,
            "sending"
        );
        assert!(!dl_dir.join("bare.bin").exists());

        // 2. Auto-accepted inline file offer materializes atomically -> `report (1).txt`,
        //    emits `quickdrop_status` with `saved_path`, and reports `"completed"` to relay!
        let inline_bytes = b"verified-inline-report-payload";
        let inline_sha = qd_sha256_hex(inline_bytes);
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-in-inline",
                "source_device_id": "65f100000000000000000088",
                "source_device_name": "Studio Mac",
                "is_own_device": true,
                "kind": "file",
                "file_name": "report.txt",
                "bytes_total": inline_bytes.len(),
                "sha256": inline_sha,
                "inline_content_b64": base64::engine::general_purpose::STANDARD.encode(inline_bytes),
            }),
        );
        let inline_snap = handle.quickdrop.get_transfer("tx-in-inline").unwrap();
        assert_eq!(inline_snap.status, "completed");
        let inline_path = PathBuf::from(inline_snap.saved_path.expect("saved_path"));
        assert_eq!(inline_path.file_name().unwrap(), "report (1).txt");
        assert_eq!(std::fs::read(&inline_path).unwrap(), inline_bytes);
        assert_eq!(
            std::fs::read(dl_dir.join("report.txt")).unwrap(),
            b"original-report"
        );
        assert!(events.lock().iter().any(|e| {
            e["type"] == "quickdrop_status"
                && e["transfer_id"] == "tx-in-inline"
                && e["status"] == "completed"
                && e["saved_path"] == inline_path.to_str().unwrap()
        }));

        // 3. Consent-required inline offer waits until `quickdrop.respond(accept=true)` to write!
        let consent_bytes = b"accepted-after-prompt";
        let consent_sha = qd_sha256_hex(consent_bytes);
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-in-consent",
                "source_device_id": "65f100000000000000000088",
                "source_device_name": "Colleague PC",
                "is_own_device": false,
                "kind": "file",
                "file_name": "notes.txt",
                "bytes_total": consent_bytes.len(),
                "sha256": consent_sha,
                "inline_content_b64": base64::engine::general_purpose::STANDARD.encode(consent_bytes),
            }),
        );
        assert_eq!(
            handle.quickdrop.get_transfer("tx-in-consent").unwrap().status,
            "awaiting_accept"
        );
        assert!(!dl_dir.join("notes.txt").exists());
        let accepted = invoke_ok(
            &handle,
            "quickdrop.respond",
            json!({ "transfer_id": "tx-in-consent", "accept": true }),
        );
        assert_eq!(accepted["status"], "completed");
        let notes_path = PathBuf::from(accepted["saved_path"].as_str().unwrap());
        assert_eq!(std::fs::read(&notes_path).unwrap(), consent_bytes);

        // 4. Chunked incoming file (3 chunks) assembles `.part` -> verifies per-chunk & final
        //    SHA-256 -> promotes atomically -> ONLY THEN marks `"completed"`!
        let c0 = vec![0xA1u8; 2048];
        let c1 = vec![0xB2u8; 2048];
        let c2 = vec![0xC3u8; 512];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        full.extend_from_slice(&c2);
        let full_sha = qd_sha256_hex(&full);

        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-in-chunked",
                "source_device_id": "65f100000000000000000088",
                "source_device_name": "Studio Mac",
                "is_own_device": true,
                "kind": "file",
                "file_name": "bundle.bin",
                "bytes_total": full.len(),
                "sha256": full_sha,
                "chunked": true,
                "total_chunks": 3,
                "chunk_size": 2048,
            }),
        );
        for (idx, (chunk, off)) in [(&c0, 0u64), (&c1, 2048u64), (&c2, 4096u64)]
            .into_iter()
            .enumerate()
        {
            handle.control.dispatch_test_quick_drop_signal(
                "acc-v8",
                ws_gen,
                json!({
                    "action": "chunk",
                    "transfer_id": "tx-in-chunked",
                    "chunk_index": idx,
                    "total_chunks": 3,
                    "offset": off,
                    "chunk_bytes": chunk.len(),
                    "chunk_sha256": qd_sha256_hex(chunk),
                    "chunk_b64": base64::engine::general_purpose::STANDARD.encode(chunk),
                    "bytes_total": full.len(),
                }),
            );
            if idx < 2 {
                assert_eq!(
                    handle.quickdrop.get_transfer("tx-in-chunked").unwrap().status,
                    "sending"
                );
                assert!(!dl_dir.join("bundle.bin").exists());
            }
        }
        let chunked_snap = handle.quickdrop.get_transfer("tx-in-chunked").unwrap();
        assert_eq!(chunked_snap.status, "completed");
        let chunked_path = PathBuf::from(chunked_snap.saved_path.expect("saved_path"));
        assert_eq!(std::fs::read(&chunked_path).unwrap(), full);

        // Wait briefly for async relay status reports to reach mock server.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let posts = status_posts.lock();
            let have_inline = posts
                .iter()
                .any(|p| p["transfer_id"] == "tx-in-inline" && p["status"] == "completed");
            let have_consent = posts
                .iter()
                .any(|p| p["transfer_id"] == "tx-in-consent" && p["status"] == "completed");
            let have_chunked = posts
                .iter()
                .any(|p| p["transfer_id"] == "tx-in-chunked" && p["status"] == "completed");
            if have_inline && have_consent && have_chunked {
                break;
            }
            drop(posts);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        {
            let posts = status_posts.lock();
            assert!(
                posts
                    .iter()
                    .any(|p| p["transfer_id"] == "tx-in-inline" && p["status"] == "completed")
            );
            assert!(
                posts
                    .iter()
                    .any(|p| p["transfer_id"] == "tx-in-consent" && p["status"] == "completed")
            );
            assert!(
                posts
                    .iter()
                    .any(|p| p["transfer_id"] == "tx-in-chunked" && p["status"] == "completed")
            );
            assert!(
                !posts.iter().any(|p| p["transfer_id"] == "tx-in-bare"),
                "bare offer must never report completed to relay"
            );
        }

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn mobile_v8_p1_12_clipboard_incoming_concealed_skip_and_event_propagation() {
        let server_pushed = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let sp_c = Arc::clone(&server_pushed);

        let secret = "bank-otp-424242";
        let secret_b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
        let secret_sha = crate::clipboard::sha256_hex(secret.as_bytes());
        let hist_wire = json!({
            "id": "cb-hist-secret",
            "source_device_id": "65f100000000000000000099",
            "source_device_name": "MacBook Pro",
            "kind": "text",
            "content_b64": secret_b64,
            "size_bytes": secret.len(),
            "sha256": secret_sha,
            "created_at_ms": 1_735_300_000_000u64,
            "concealed": true,
        });
        let hist_wire_srv = hist_wire.clone();

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("GET", "/api/account/clipboard/history") => (
                    200,
                    "application/json",
                    json!({ "items": [hist_wire_srv] }).to_string(),
                ),
                ("POST", "/api/account/clipboard/push") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    sp_c.lock().push(req.clone());
                    (
                        200,
                        "application/json",
                        json!({ "item": req, "delivered_devices": 1 }).to_string(),
                    )
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));

        // 1. Default skip_concealed=true skips incoming WS `concealed: true` & REST history!
        handle
            .control
            .dispatch_test_clipboard_sync("acc-v8", ws_gen, hist_wire.clone());
        assert!(
            !events.lock().iter().any(|e| e["type"] == "clipboard_synced"),
            "concealed WS item must not emit clipboard_synced when skip_concealed=true"
        );
        let hist0 = invoke_ok(&handle, "clipboard.history", json!({}));
        assert!(hist0["items"].as_array().unwrap().is_empty());

        // 2. With skip_concealed=false, incoming WS `concealed: true` IS preserved and emitted
        //    with `"concealed": true` (NEVER hardcoded `false`)!
        let _ = invoke_ok(
            &handle,
            "clipboard.config_set",
            json!({ "enabled": true, "skip_concealed": false }),
        );
        handle
            .control
            .dispatch_test_clipboard_sync("acc-v8", ws_gen, hist_wire);
        let synced_ev = events
            .lock()
            .iter()
            .find(|e| e["type"] == "clipboard_synced")
            .cloned()
            .expect("expected clipboard_synced when skip_concealed=false");
        assert_eq!(synced_ev["concealed"], true);
        assert_eq!(synced_ev["item"]["concealed"], true);
        assert!(synced_ev.get("text").is_none());
        assert_eq!(synced_ev["item"]["text"], secret);

        // 3. Outbound push with concealed=true when skip_concealed=false preserves `concealed: true`.
        let pushed = invoke_ok(
            &handle,
            "clipboard.push",
            json!({
                "content_type": "text/plain",
                "text": "explicit-concealed-push",
                "concealed": true,
            }),
        );
        assert_eq!(pushed["ok"], true);
        assert_eq!(server_pushed.lock()[0]["concealed"], true);

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[cfg(feature = "rc-webrtc")]
    #[test]
    fn mobile_v8_p1_16_rc_stop_viewer_session_scoped_preserves_newer_session() {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message;

        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let ws_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let _ = port_tx.send(port);

                let seq = Arc::new(AtomicU64::new(0));
                let mut stop_rx = stop_rx;
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                            tokio::spawn(async move {
                                let Ok(ws) = accept_async(tcp).await else { return };
                                let (mut w, mut r) = ws.split();
                                let sid = format!("65f10000000000000000000{n}");
                                while let Some(Ok(Message::Text(txt))) = r.next().await {
                                    let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                                        continue;
                                    };
                                    if v["t"] == "rc:session.request" {
                                        let created = json!({
                                            "t": "rc:session.created",
                                            "session_id": sid,
                                            "agent_id": v["agent_id"],
                                            "permissions": "VIEW",
                                        });
                                        let _ = w.send(Message::text(created.to_string())).await;
                                    } else if v["t"] == "rc:terminate" {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        let target_agent = "65f100000000000000000088";
        let s1 = invoke_ok(
            &handle,
            "rc.start_viewer",
            json!({ "target_agent_id": target_agent }),
        );
        let sid1 = s1["session_id"].as_str().unwrap().to_string();

        // Replace with a newer viewer session `sid2`.
        let s2 = invoke_ok(
            &handle,
            "rc.start_viewer",
            json!({ "target_agent_id": target_agent }),
        );
        let sid2 = s2["session_id"].as_str().unwrap().to_string();
        assert_ne!(sid1, sid2);

        // Delayed teardown for stale `sid1` MUST return `stopped: false, reason: "session_mismatch"`
        // and leave `sid2` untouched!
        let stale_stop = invoke_ok(
            &handle,
            "rc.stop_viewer",
            json!({ "session_id": sid1 }),
        );
        assert_eq!(stale_stop["ok"], true);
        assert_eq!(stale_stop["stopped"], false);
        assert_eq!(stale_stop["reason"], "session_mismatch");
        assert_eq!(stale_stop["active_session_id"], sid2);
        assert_eq!(
            handle.rt.block_on(handle.rc.active_viewer_session_id()).as_deref(),
            Some(sid2.as_str())
        );

        // Stopping with matching `sid2` stops the active session cleanly.
        let good_stop = invoke_ok(
            &handle,
            "rc.stop_viewer",
            json!({ "session_id": sid2 }),
        );
        assert_eq!(good_stop["ok"], true);
        assert_eq!(good_stop["stopped"], true);
        assert_eq!(good_stop["session_id"], sid2);
        assert_eq!(
            handle.rt.block_on(handle.rc.active_viewer_session_id()),
            None
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = ws_thread.join();
    }

    // ─── Phase-3A Mobile Core R3 Final Closure Regression Tests (P1-01..P1-21) ───

    #[test]
    fn r3_p1_01_handle_table_concurrent_destroy_and_double_destroy_safe() {
        let tmp = TempDir::new().unwrap();
        let dir = CString::new(tmp.path().to_str().unwrap()).unwrap();
        let os = CString::new("ios").unwrap();
        let profile = CString::new("ios_extension").unwrap();

        let h = mh_mobile_create(
            dir.as_ptr(),
            os.as_ptr(),
            profile.as_ptr(),
            Some(test_protect_cb),
            Some(test_event_cb),
            std::ptr::null_mut(),
        );
        assert!(!h.is_null());
        let handle_addr = h as usize;

        // Hammer the handle concurrently with invoke_json, vpn_stop, and repeated destroy!
        let mut threads = Vec::new();
        for tid in 0..6usize {
            threads.push(std::thread::spawn(move || {
                let ptr = handle_addr as *mut MhMobileHandle;
                for i in 0..25usize {
                    if tid == 0 && i == 5 {
                        mh_mobile_destroy(ptr);
                    } else if tid == 1 && i == 6 {
                        mh_mobile_destroy(ptr);
                    } else {
                        let m = CString::new("vpn.status").unwrap();
                        let p = CString::new("{}").unwrap();
                        let out = mh_mobile_invoke_json(ptr, m.as_ptr(), p.as_ptr());
                        assert!(!out.is_null());
                        mh_mobile_free_string(out);
                        let _ = mh_mobile_vpn_stop(ptr);
                    }
                }
            }));
        }
        for th in threads {
            th.join().expect("concurrent FFI calls + destroy must never crash or UAF");
        }

        // Triple/quadruple destroy is strictly idempotent.
        mh_mobile_destroy(h);
        mh_mobile_destroy(h);

        // Post-destroy calls fail cleanly via handle table lookup (never dereferencing freed memory).
        let after = invoke_and_parse(h, "vpn.status", "{}");
        assert_eq!(after["ok"], false);
        assert_eq!(after["error"]["code"], "invalid_argument");
        assert_eq!(mh_mobile_vpn_stop(h), -1);
        assert_eq!(mh_mobile_rc_viewer_request_keyframe(h), -1);

        // Unknown arbitrary handle token also fails cleanly.
        let bogus = 0xDEAD_BEE8usize as *mut MhMobileHandle;
        assert_eq!(mh_mobile_vpn_stop(bogus), -1);
        mh_mobile_destroy(bogus);
    }

    #[cfg(feature = "rc-webrtc")]
    #[test]
    fn r3_p1_02_account_switch_and_sign_out_stop_active_rc_sessions() {
        use futures::{SinkExt, StreamExt};
        use tokio_tungstenite::accept_async;
        use tokio_tungstenite::tungstenite::Message;

        let (port_tx, port_rx) = std::sync::mpsc::channel::<u16>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let ws_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let _ = port_tx.send(port);
                let seq = Arc::new(AtomicU64::new(0));
                let mut stop_rx = stop_rx;
                loop {
                    tokio::select! {
                        _ = &mut stop_rx => break,
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { break };
                            let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                            tokio::spawn(async move {
                                let Ok(ws) = accept_async(tcp).await else { return };
                                let (mut w, mut r) = ws.split();
                                let sid = format!("65f10000000000000000010{n}");
                                while let Some(Ok(Message::Text(txt))) = r.next().await {
                                    let Ok(v) = serde_json::from_str::<Value>(txt.as_str()) else {
                                        continue;
                                    };
                                    if v["t"] == "rc:session.request" {
                                        let created = json!({
                                            "t": "rc:session.created",
                                            "session_id": sid,
                                            "agent_id": v["agent_id"],
                                            "permissions": "VIEW",
                                        });
                                        let _ = w.send(Message::text(created.to_string())).await;
                                    } else if v["t"] == "rc:terminate" {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            });
        });

        let port = port_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);
        // Add second account `acc-b`.
        handle
            .store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-b".into(),
                    label: "Account B".into(),
                    server_url: format!("http://127.0.0.1:{port}"),
                    user_id: Some("uid-b".into()),
                    tenant_id: Some("65f100000000000000000002".into()),
                    user_access_token: Some("tok-b".into()),
                    agent_id: Some("65f100000000000000000022".into()),
                    agent_token: Some("atok-b".into()),
                    machine_id: "m-b".into(),
                    device_name: "PhoneB".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();

        let target_agent = "65f100000000000000000088";
        let _ = invoke_ok(
            &handle,
            "rc.start_viewer",
            json!({ "target_agent_id": target_agent }),
        );
        assert!(handle.rt.block_on(handle.rc.active_viewer_session_id()).is_some());

        // Switching account MUST automatically stop active RC viewer session!
        let _ = invoke_ok(&handle, "auth.switch_account", json!({ "account_id": "acc-b" }));
        assert_eq!(
            handle.rt.block_on(handle.rc.active_viewer_session_id()),
            None,
            "active RC viewer must be stopped on auth.switch_account"
        );

        // Start viewer again under `acc-b`, then sign out -> MUST stop RC viewer session!
        let _ = invoke_ok(
            &handle,
            "rc.start_viewer",
            json!({ "target_agent_id": target_agent }),
        );
        assert!(handle.rt.block_on(handle.rc.active_viewer_session_id()).is_some());
        let _ = invoke_ok(&handle, "auth.sign_out", json!({}));
        assert_eq!(
            handle.rt.block_on(handle.rc.active_viewer_session_id()),
            None,
            "active RC viewer must be stopped on auth.sign_out"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = ws_thread.join();
    }

    #[test]
    fn r3_p1_05_deferred_resume_verifies_full_sha256_before_sending_chunk_0() {
        let chunks_received = Arc::new(AtomicU64::new(0));
        let status_by_tid = Arc::new(parking_lot::Mutex::new(HashMap::<String, Value>::new()));
        let cc = Arc::clone(&chunks_received);
        let sc = Arc::clone(&status_by_tid);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("POST", "/api/account/quick-drop/relay") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let action = req["action"].as_str().unwrap_or("");
                    let tid = req["transfer_id"].as_str().unwrap().to_string();
                    let total = req["bytes_total"].as_u64().unwrap_or(0);
                    let resp = match action {
                        "offer" => json!({
                            "ok": true,
                            "transfer_id": tid,
                            "delivered": true,
                            "requires_receiver_consent": true,
                            "status": "awaiting_accept",
                            "bytes_sent": 0,
                            "bytes_total": total,
                        }),
                        "chunk" => {
                            cc.fetch_add(1, Ordering::SeqCst);
                            json!({ "ok": true, "transfer_id": tid, "status": "sending" })
                        }
                        _ => json!({ "ok": true, "transfer_id": tid, "status": "sending" }),
                    };
                    sc.lock().insert(tid, resp.clone());
                    (200, "application/json", resp.to_string())
                }
                ("GET", p) if p.starts_with("/api/account/quick-drop/relay/") => {
                    let tid = p.trim_start_matches("/api/account/quick-drop/relay/");
                    let rec = sc
                        .lock()
                        .get(tid)
                        .cloned()
                        .unwrap_or_else(|| json!({ "status": "awaiting_accept" }));
                    (200, "application/json", rec.to_string())
                }
                _ => (404, "application/json", json!({"error": "not found"}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, events);
        let target_dev = "65f100000000000000000088";
        let file_size = 5 * 1024 * 1024;
        let big_file = dir.path().join("tamper_same_size.bin");
        let mut orig = vec![0x33u8; file_size];
        std::fs::write(&big_file, &orig).unwrap();

        let offer = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-p1-05-tamper",
                "kind": "file",
                "file_path": big_file.to_str().unwrap(),
            }),
        );
        assert_eq!(offer["status"], "awaiting_accept");

        // Mutate the LAST byte only (same exact byte length!) before receiver accepts.
        orig[file_size - 1] ^= 0xFF;
        std::fs::write(&big_file, &orig).unwrap();

        status_by_tid.lock().insert(
            "tx-p1-05-tamper".to_string(),
            json!({
                "ok": true,
                "transfer_id": "tx-p1-05-tamper",
                "status": "accepted",
                "bytes_sent": 0,
                "bytes_total": file_size,
            }),
        );

        let err = invoke_err(
            &handle,
            "quickdrop.resume_chunks",
            json!({ "transfer_id": "tx-p1-05-tamper" }),
        );
        assert_eq!(err["code"], "protocol_error");
        assert!(err["message"].as_str().unwrap().contains("sha256 changed"));
        assert_eq!(
            chunks_received.load(Ordering::SeqCst),
            0,
            "ZERO chunks (not even chunk 0) may be transmitted if reopened file SHA-256 changed!"
        );
        assert_eq!(
            handle.quickdrop.get_transfer("tx-p1-05-tamper").unwrap().status,
            "failed"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_07_read_error_releases_claim_and_unexpected_eof_fails_terminally() {
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let req: Value = serde_json::from_slice(body).unwrap();
                let tid = req["transfer_id"].as_str().unwrap_or("");
                (
                    200,
                    "application/json",
                    json!({ "ok": true, "transfer_id": tid, "status": "sending" }).to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let acc = handle.store.active_account().unwrap();
        let acc_gen = handle.account_generation.load(Ordering::SeqCst);

        // Part A: RAII claim guard releases `streaming_active` on early drop!
        let tid_guard = "tx-p1-07-guard";
        handle.quickdrop.register_transfer(
            tid_guard,
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            1024,
            None,
        );
        handle.quickdrop.register_pending_outgoing(PendingOutgoingChunkedTransfer {
            transfer_id: tid_guard.into(),
            file_path: dir.path().join("x.bin"),
            target_device_id: "65f100000000000000000088".into(),
            kind: "file".into(),
            total_chunks: 1,
            bytes_total: 1024,
            sha256: "b".repeat(64),
            account_id: acc.id.clone(),
            account_generation: acc_gen,
            next_chunk_index: 0,
            bytes_sent: 0,
            receiver_accepted: true,
            streaming_active: false,
            created_at_ms: 1,
        });
        assert!(handle.quickdrop.claim_pending_outgoing(tid_guard).is_some());
        assert!(!handle.quickdrop.has_accepted_unclaimed_pending_outgoing(tid_guard));
        {
            let _guard = PendingOutgoingClaimGuard::new(&handle.quickdrop, tid_guard);
            // Drop without finish() simulates I/O read error early exit!
        }
        assert!(
            handle.quickdrop.has_accepted_unclaimed_pending_outgoing(tid_guard),
            "RAII drop guard must release streaming_active claim on early exit"
        );

        // Part B: Unexpected EOF before declared `bytes_total` fails terminally (NEVER returns Ok("sending"))!
        let eof_file = dir.path().join("short.bin");
        std::fs::write(&eof_file, vec![0x77u8; 512]).unwrap();
        let opened = Arc::new(std::sync::Mutex::new(std::fs::File::open(&eof_file).unwrap()));
        let tid_eof = "tx-p1-07-eof";
        let tok = handle.quickdrop.register_transfer(
            tid_eof,
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            4096,
            None,
        );
        let res = handle.rt.block_on(stream_outgoing_chunks_loop(
            &handle.control,
            &handle.quickdrop,
            &handle.store,
            &handle.account_generation,
            &handle.event_cb,
            &acc,
            acc_gen,
            tid_eof,
            "65f100000000000000000088",
            "file",
            &eof_file,
            Some(opened),
            0,
            2,
            0,
            4096,
            &"c".repeat(64),
            &tok,
        ));
        assert!(res.is_err(), "unexpected EOF must return Err, not nonterminal Ok");
        assert_eq!(handle.quickdrop.get_transfer(tid_eof).unwrap().status, "failed");
        assert!(
            events
                .lock()
                .iter()
                .any(|e| e["type"] == "quickdrop_status" && e["transfer_id"] == tid_eof && e["status"] == "failed")
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_09_respond_awaiting_chunks_never_reports_completed_from_relay() {
        // Relay lies and returns `status: "completed"` on `action: "accept"` for a chunked offer.
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let req: Value = serde_json::from_slice(body).unwrap();
                let tid = req["transfer_id"].as_str().unwrap_or("");
                (
                    200,
                    "application/json",
                    json!({ "ok": true, "transfer_id": tid, "status": "completed" }).to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);
        handle.quickdrop.update_config(None, Some(false), None).unwrap();
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "offer",
                "transfer_id": "tx-p1-09-chunked",
                "is_own_device": false,
                "kind": "file",
                "file_name": "big.bin",
                "bytes_total": 4096,
                "sha256": "d".repeat(64),
                "chunked": true,
                "total_chunks": 2,
                "chunk_size": 2048,
            }),
        );

        let resp = invoke_ok(
            &handle,
            "quickdrop.respond",
            json!({ "transfer_id": "tx-p1-09-chunked", "accept": true }),
        );
        assert_eq!(
            resp["status"], "sending",
            "quickdrop.respond awaiting chunks MUST NOT report completed even if relay says completed"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_12_quickdrop_async_status_and_respond_fenced_by_account_generation() {
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let ent_c = Arc::clone(&entered);
        let rel_c = Arc::clone(&release);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, _body| {
            if method == "GET" && path == "/api/account/quick-drop/relay/tx-shared-id" {
                ent_c.store(true, Ordering::SeqCst);
                while !rel_c.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                (
                    200,
                    "application/json",
                    json!({
                        "ok": true,
                        "transfer_id": "tx-shared-id",
                        "status": "completed",
                        "bytes_sent": 100,
                        "bytes_total": 100,
                    })
                    .to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        handle
            .store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-b".into(),
                    label: "Account B".into(),
                    server_url: format!("http://127.0.0.1:{port}"),
                    user_id: Some("uid-b".into()),
                    tenant_id: Some("65f100000000000000000002".into()),
                    user_access_token: Some("tok-b".into()),
                    agent_id: Some("65f100000000000000000022".into()),
                    agent_token: Some("atok-b".into()),
                    machine_id: "m-b".into(),
                    device_name: "PhoneB".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let handle = Arc::new(handle);

        let h_bg = Arc::clone(&handle);
        let poll_thread = std::thread::spawn(move || {
            h_bg.invoke_json(
                "quickdrop.status",
                &json!({ "transfer_id": "tx-shared-id" }).to_string(),
            )
        });

        // Wait until Account A's HTTP status poll is in flight.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !entered.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(entered.load(Ordering::SeqCst));

        // Switch to Account B and register a same-ID transfer under Account B!
        let _ = invoke_ok(&handle, "auth.switch_account", json!({ "account_id": "acc-b" }));
        handle.quickdrop.register_transfer(
            "tx-shared-id",
            "65f100000000000000000088",
            "file",
            "awaiting_accept",
            0,
            2048,
            None,
        );

        // Release Account A's delayed status response.
        release.store(true, Ordering::SeqCst);
        let raw_res = poll_thread.join().unwrap();
        let env: Value = serde_json::from_str(&raw_res).unwrap();
        assert_eq!(env["ok"], false, "stale cross-account quickdrop.status must fail");
        assert_eq!(env["error"]["code"], "auth_error");
        // Account B's transfer with the same ID MUST remain completely untouched!
        let snap_b = handle.quickdrop.get_transfer("tx-shared-id").unwrap();
        assert_eq!(snap_b.status, "awaiting_accept");
        assert_eq!(snap_b.bytes_total, 2048);

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_16_clipboard_rest_history_and_ws_commit_fenced_across_account_switch() {
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let ent_c = Arc::clone(&entered);
        let rel_c = Arc::clone(&release);

        let secret_a = "account-A-private-clipboard";
        let secret_a_b64 = base64::engine::general_purpose::STANDARD.encode(secret_a.as_bytes());
        let secret_a_sha = crate::clipboard::sha256_hex(secret_a.as_bytes());

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, _body| {
            if method == "GET" && path == "/api/account/clipboard/history" {
                ent_c.store(true, Ordering::SeqCst);
                while !rel_c.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                (
                    200,
                    "application/json",
                    json!({
                        "items": [{
                            "id": "cb-from-a",
                            "source_device_id": "65f100000000000000000099",
                            "source_device_name": "MacA",
                            "kind": "text",
                            "content_b64": secret_a_b64,
                            "size_bytes": secret_a.len(),
                            "sha256": secret_a_sha,
                            "created_at_ms": 1_735_700_000_000u64
                        }]
                    })
                    .to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);
        handle
            .store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-b".into(),
                    label: "Account B".into(),
                    server_url: format!("http://127.0.0.1:{port}"),
                    user_id: Some("uid-b".into()),
                    tenant_id: Some("65f100000000000000000002".into()),
                    user_access_token: Some("tok-b".into()),
                    agent_id: Some("65f100000000000000000022".into()),
                    agent_token: Some("atok-b".into()),
                    machine_id: "m-b".into(),
                    device_name: "PhoneB".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();
        let handle = Arc::new(handle);

        let h_bg = Arc::clone(&handle);
        let hist_thread = std::thread::spawn(move || {
            h_bg.invoke_json("clipboard.pull_latest", "{}")
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !entered.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(entered.load(Ordering::SeqCst));

        // Switch to Account B while Account A's REST history fetch is in flight.
        let _ = invoke_ok(&handle, "auth.switch_account", json!({ "account_id": "acc-b" }));
        release.store(true, Ordering::SeqCst);

        let pull_raw = hist_thread.join().unwrap();
        let pull_env: Value = serde_json::from_str(&pull_raw).unwrap();
        assert_eq!(pull_env["ok"], true);
        assert!(
            pull_env["result"]["item"].is_null(),
            "stale Account A pull_latest MUST return null after account switch"
        );
        assert!(
            handle.clipboard.history(None).is_empty(),
            "Account B's clipboard ring MUST remain empty after Account A's delayed history response"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_18_account_switch_and_sign_out_clear_vpn_profile_and_fence_delayed_apply() {
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(1, events);
        handle
            .store
            .upsert_account(
                crate::types::AccountProfile {
                    id: "acc-b".into(),
                    label: "Account B".into(),
                    server_url: "http://127.0.0.1:1".into(),
                    user_id: Some("uid-b".into()),
                    tenant_id: Some("65f100000000000000000002".into()),
                    user_access_token: Some("tok-b".into()),
                    agent_id: Some("65f100000000000000000022".into()),
                    agent_token: Some("atok-b".into()),
                    machine_id: "m-b".into(),
                    device_name: "PhoneB".into(),
                    ..Default::default()
                },
                false,
            )
            .unwrap();

        let compiled_a = VpnEngine::parse_and_compile_subscription(
            "trojan://passA@198.51.100.11:443?sni=a.example.com#NodeAccA\n",
        )
        .unwrap();
        let mut st_a = SubscriptionsState::default();
        st_a.active_subscription_id = "sub-a".into();
        st_a.custom_subscriptions.push(CustomSubscriptionEntry {
            id: "sub-a".into(),
            name: "Sub A".into(),
            url: "https://a.example.com/sub".into(),
            enabled: true,
            update_interval_hours: 12,
            updated_at_ms: 1,
            last_synced_ms: Some(1),
            node_count: 1,
            last_error: None,
        });
        st_a.compiled_custom_profiles
            .insert("sub-a".into(), compiled_a.clone());
        handle.subscriptions.save_state("acc-v8", st_a).unwrap();

        let gen_a = handle.account_generation.load(Ordering::SeqCst);
        handle
            .rt
            .block_on(handle.apply_active_subscription_to_engine("acc-v8", gen_a));
        assert!(handle
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| s.contains("NodeAccA")));
        assert!(
            handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("NodeAccA")
        );

        // 1. Switching to Account B clears persisted AND running VPN profile!
        let _ = invoke_ok(&handle, "auth.switch_account", json!({ "account_id": "acc-b" }));
        assert!(
            handle.store.vpn_config().compiled_profile_json.is_none(),
            "persisted compiled_profile_json MUST be cleared on account switch"
        );
        let reloaded = ConfigStore::open(dir.path()).unwrap();
        assert!(reloaded.vpn_config().compiled_profile_json.is_none());
        assert!(
            !handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("NodeAccA"),
            "running VpnEngine MUST drop Account A's profile on account switch"
        );

        // 2. Delayed `apply_active_subscription_to_engine` from Account A's stale generation
        //    MUST NOT reinstall Account A's profile onto Account B!
        handle
            .rt
            .block_on(handle.apply_active_subscription_to_engine("acc-v8", gen_a));
        assert!(handle.store.vpn_config().compiled_profile_json.is_none());
        assert!(
            !handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("NodeAccA")
        );

        // 3. Sign-out also clears persisted & running VPN profile.
        let mut cfg_b = handle.store.vpn_config();
        cfg_b.compiled_profile_json = Some(compiled_a);
        handle.store.set_vpn_config(cfg_b).unwrap();
        let _ = invoke_ok(&handle, "auth.sign_out", json!({}));
        assert!(handle.store.vpn_config().compiled_profile_json.is_none());

        handle.shutdown();
    }

    #[test]
    fn r3_p1_20_subscription_uncached_disabled_and_409_cas_delta_retry() {
        let put_revs_seen = Arc::new(parking_lot::Mutex::new(Vec::<Option<u64>>::new()));
        let conflict_once = Arc::new(AtomicBool::new(true));
        let server_state = Arc::new(parking_lot::Mutex::new(json!({
            "revision": 5,
            "prefs_revision": 2,
            "active_subscription_id": "auto",
            "custom_subscriptions": [],
            "auto_profile": {
                "subscription_id": "65f100000000000000000077",
                "label": "MeshHarbor Pro",
                "revision": 3,
                "allowed": true,
                "userinfo": { "upload": 0, "download": 0, "total": 10000, "expire": 0 },
                "confirmed_ip_groups": [],
                "nodes": [{
                    "name": "AutoTokyo",
                    "server": "1.2.3.4",
                    "port": 443,
                    "protocol": {
                        "kind": "ss2022",
                        "cipher": "2022-blake3-aes-256-gcm",
                        "server_psk_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "user_psk_b64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                    }
                }]
            }
        })));
        let st_c = Arc::clone(&server_state);
        let revs_c = Arc::clone(&put_revs_seen);
        let conf_c = Arc::clone(&conflict_once);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("GET", "/api/agent/self/vpn/subscriptions") => {
                    (200, "application/json", st_c.lock().clone().to_string())
                }
                ("PUT", "/api/agent/self/vpn/subscriptions") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let exp_rev = req.get("expected_revision").and_then(Value::as_u64);
                    revs_c.lock().push(exp_rev);
                    let mut g = st_c.lock();
                    let cur_rev = g["prefs_revision"].as_u64().unwrap_or(0);
                    // On the first upsert of `sub-local`, simulate an intervening edit (`sub-remote`)
                    // by another device that bumped `prefs_revision` from 2 -> 3 and returns 409!
                    let has_local = req["custom_subscriptions"]
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|c| c["id"] == "sub-local"));
                    if has_local && conf_c.swap(false, Ordering::SeqCst) {
                        g["custom_subscriptions"].as_array_mut().unwrap().push(json!({
                            "id": "sub-remote",
                            "name": "From Desktop",
                            "url": "https://remote.example.com/sub.yaml",
                            "enabled": true,
                            "update_interval_hours": 12,
                            "updated_at_ms": 999
                        }));
                        g["prefs_revision"] = json!(cur_rev + 1);
                        return (
                            409,
                            "application/json",
                            json!({ "error": "revision conflict" }).to_string(),
                        );
                    }
                    if let Some(er) = exp_rev
                        && er != cur_rev
                    {
                        return (
                            409,
                            "application/json",
                            json!({ "error": "stale expected_revision" }).to_string(),
                        );
                    }
                    g["active_subscription_id"] = req["active_subscription_id"].clone();
                    g["custom_subscriptions"] = req["custom_subscriptions"].clone();
                    g["prefs_revision"] = json!(cur_rev + 1);
                    (200, "application/json", g.to_string())
                }
                ("GET", "/broken-feed") => (500, "text/plain", "upstream error".to_string()),
                _ => (404, "application/json", json!({}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        // 1. Sync `auto` -> `AutoTokyo` is now active in compiled_profile_json.
        let _ = invoke_ok(&handle, "vpn.subscriptions_sync", json!({}));
        assert!(handle
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| s.contains("AutoTokyo")));

        // 2. Upsert disabled custom profile -> selecting it MUST fail closed!
        let _ = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-disabled",
                "name": "Disabled Sub",
                "url": format!("http://127.0.0.1:{port}/broken-feed"),
                "enabled": false
            }),
        );
        let sel_disabled = invoke_err(
            &handle,
            "vpn.subscriptions_select",
            json!({ "profile_id": "sub-disabled" }),
        );
        assert_eq!(sel_disabled["code"], "invalid_argument");

        // 3. Upsert enabled custom profile with unreachable feed -> selecting it MUST clear
        //    previous `AutoTokyo` profile rather than silently leaving `AutoTokyo` active!
        let _ = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-uncached",
                "name": "Uncached Broken",
                "url": format!("http://127.0.0.1:{port}/broken-feed"),
                "enabled": true
            }),
        );
        let sel_uncached = invoke_ok(
            &handle,
            "vpn.subscriptions_select",
            json!({ "profile_id": "sub-uncached" }),
        );
        assert_eq!(sel_uncached["active_subscription_id"], "sub-uncached");
        assert!(
            handle.store.vpn_config().compiled_profile_json.is_none(),
            "selecting uncached custom profile MUST NOT silently leave previous auto profile active"
        );

        // 4. HTTP 409 CAS conflict retry MUST re-fetch, merge intervening `sub-remote`, and
        //    resubmit WITH the refreshed `expected_revision` (preserving BOTH subscriptions)!
        put_revs_seen.lock().clear();
        let upserted = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local",
                "name": "Local Mobile",
                "url": "https://local.example.com/sub.yaml",
                "enabled": true
            }),
        );
        let ids: Vec<String> = upserted["custom_subscriptions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap().to_string())
            .collect();
        assert!(
            ids.contains(&"sub-remote".to_string()),
            "intervening remote edit must be preserved on 409 retry; got {ids:?}"
        );
        assert!(
            ids.contains(&"sub-local".to_string()),
            "local delta must be applied on 409 retry; got {ids:?}"
        );
        let revs = put_revs_seen.lock().clone();
        assert_eq!(revs.len(), 2, "expected initial PUT + 1 CAS retry PUT");
        assert!(
            revs[0].is_some() && revs[1].is_some() && revs[1].unwrap() == revs[0].unwrap() + 1,
            "409 retry MUST send incremented expected_revision, got {revs:?}"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r3_p1_21_overlay_disconnect_disarms_rc_resume_and_login_disconnects_prior_control() {
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, _body| {
            match (method, path) {
                ("POST", "/api/native/device-login") => (
                    201,
                    "application/json",
                    json!({
                        "device_code": "1234567890123456789012345678901234567890123",
                        "user_code": "ABCD-EFGH",
                        "verification_uri": "http://127.0.0.1/device-login",
                        "verification_uri_complete": "http://127.0.0.1/device-login?code=ABCD-EFGH",
                        "expires_in": 300,
                        "interval": 1
                    })
                    .to_string(),
                ),
                ("POST", "/api/native/device-login/exchange") => (
                    200,
                    "application/json",
                    json!({
                        "enrollment_token": "enroll-tok-new",
                        "expires_in": 600,
                        "tenant_id": "65f100000000000000000099",
                        "native_session": {
                            "access_token": "new-user-tok",
                            "refresh_token": "new-ref-tok",
                            "expires_in": 604800,
                            "user": {
                                "id": "65f1000000000000000000aa",
                                "email": "new@example.com",
                                "email_verified": true
                            }
                        }
                    })
                    .to_string(),
                ),
                ("POST", "/api/agent/enroll") => (
                    200,
                    "application/json",
                    json!({
                        "agent_id": "65f100000000000000000088",
                        "tenant_id": "65f100000000000000000099",
                        "agent_token": "new-agent-tok",
                        "ephemeral": false,
                        "personal_device": true
                    })
                    .to_string(),
                ),
                _ => (404, "application/json", json!({}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        // Part A: Explicit `overlay.disconnect` during RC-host pause disarms auto-reconnect!
        #[cfg(feature = "rc-webrtc")]
        {
            let paused_gen = handle.control.control_generation().wrapping_add(1);
            handle
                .control_paused_for_rc_host_gen
                .store(paused_gen, Ordering::SeqCst);
            let _ = invoke_ok(&handle, "overlay.disconnect", json!({}));
            assert_eq!(
                handle
                    .control_paused_for_rc_host_gen
                    .load(Ordering::SeqCst),
                0,
                "overlay.disconnect MUST disarm RC-host control WS auto-resume"
            );
            let _ = invoke_ok(&handle, "rc.stop_host", json!({}));
            assert!(
                !handle.control.is_ws_connected(),
                "rc.stop_host MUST NOT reconnect control WS after explicit overlay.disconnect"
            );
        }

        // Part B: Login that changes the active account disconnects the previous control session!
        let old_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        assert!(handle.control.is_ws_session_current("acc-v8", old_gen));
        let start = invoke_ok(
            &handle,
            "auth.start_device_login",
            json!({ "server_url": format!("http://127.0.0.1:{port}"), "device_name": "PhoneNew" }),
        );
        let device_code = start["device_code"].as_str().unwrap().to_string();
        let _polled = invoke_ok(
            &handle,
            "auth.poll_device_login",
            json!({ "device_code": device_code }),
        );
        assert!(
            !handle.control.is_ws_session_current("acc-v8", old_gen),
            "account-changing device login MUST disconnect the previous account's control transport"
        );
        assert_ne!(handle.store.active_account_id().as_deref(), Some("acc-v8"));

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    // ─── Phase-3A Mobile Core R4 Final Closure Regression Tests ─────────────

    #[test]
    fn r4_p1_06_initial_chunk_streaming_requires_positive_acceptance_gate() {
        let chunks_by_tid =
            Arc::new(parking_lot::Mutex::new(HashMap::<String, Vec<u64>>::new()));
        let status_by_tid = Arc::new(parking_lot::Mutex::new(HashMap::<String, Value>::new()));
        let cc = Arc::clone(&chunks_by_tid);
        let sc = Arc::clone(&status_by_tid);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("POST", "/api/account/quick-drop/relay") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let action = req["action"].as_str().unwrap_or("");
                    let tid = req["transfer_id"].as_str().unwrap().to_string();
                    let total = req["bytes_total"].as_u64().unwrap_or(0);
                    let resp = match action {
                        "offer" => match tid.as_str() {
                            "tx-r4-p1-06-queued" => json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "requires_receiver_consent": false,
                                "status": "queued",
                                "bytes_sent": 0,
                                "bytes_total": total,
                            }),
                            "tx-r4-p1-06-unknown" => json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "requires_receiver_consent": false,
                                "status": "mystery_state",
                                "bytes_sent": 0,
                                "bytes_total": total,
                            }),
                            "tx-r4-p1-06-consent" => json!({
                                "ok": true,
                                "transfer_id": tid,
                                "delivered": true,
                                "requires_receiver_consent": true,
                                "status": "sending",
                                "bytes_sent": 0,
                                "bytes_total": total,
                            }),
                            _ => json!({
                                "ok": true,
                                "transfer_id": tid,
                                "requires_receiver_consent": false,
                                "status": "accepted",
                                "bytes_sent": 0,
                                "bytes_total": total,
                            }),
                        },
                        "chunk" => {
                            let idx = req["chunk_index"].as_u64().unwrap();
                            let tc = req["total_chunks"].as_u64().unwrap();
                            let sent = req["bytes_sent"].as_u64().unwrap();
                            cc.lock().entry(tid.clone()).or_default().push(idx);
                            let st = if idx + 1 >= tc { "completed" } else { "sending" };
                            json!({
                                "ok": true,
                                "transfer_id": tid,
                                "status": st,
                                "bytes_sent": sent,
                                "bytes_total": total,
                            })
                        }
                        _ => json!({ "ok": true, "transfer_id": tid, "status": "queued" }),
                    };
                    sc.lock().insert(tid, resp.clone());
                    (200, "application/json", resp.to_string())
                }
                ("GET", p) if p.starts_with("/api/account/quick-drop/relay/") => {
                    let tid = p.trim_start_matches("/api/account/quick-drop/relay/");
                    let rec = sc
                        .lock()
                        .get(tid)
                        .cloned()
                        .unwrap_or_else(|| json!({ "status": "queued" }));
                    (200, "application/json", rec.to_string())
                }
                _ => (404, "application/json", json!({}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, events);
        let target_dev = "65f100000000000000000088";
        let file_size = 5 * 1024 * 1024;
        let big_file = dir.path().join("r4_p1_06.bin");
        std::fs::write(&big_file, vec![0x4Au8; file_size]).unwrap();

        // 1. Non-accepted (`queued`), unknown (`mystery_state`), and `requires_receiver_consent: true`
        //    offers MUST NOT stream chunks immediately and MUST retain pending outgoing!
        for tid in [
            "tx-r4-p1-06-queued",
            "tx-r4-p1-06-unknown",
            "tx-r4-p1-06-consent",
        ] {
            let res = invoke_ok(
                &handle,
                "quickdrop.send",
                json!({
                    "target_device_id": target_dev,
                    "transfer_id": tid,
                    "kind": "file",
                    "file_path": big_file.to_str().unwrap(),
                }),
            );
            assert_ne!(res["status"], "completed");
            assert!(
                chunks_by_tid.lock().get(tid).is_none(),
                "{tid} MUST NOT stream chunks without explicit positive acceptance"
            );
            assert!(
                handle.quickdrop.has_unclaimed_pending_outgoing(tid),
                "{tid} MUST be retained in pending_outgoing until positively accepted"
            );
        }

        // 2. Once server confirms explicit `accepted` on `tx-r4-p1-06-unknown`, resume streams all 3 chunks!
        status_by_tid.lock().insert(
            "tx-r4-p1-06-unknown".to_string(),
            json!({
                "ok": true,
                "transfer_id": "tx-r4-p1-06-unknown",
                "status": "accepted",
                "bytes_sent": 0,
                "bytes_total": file_size,
            }),
        );
        let resumed = invoke_ok(
            &handle,
            "quickdrop.resume_chunks",
            json!({ "transfer_id": "tx-r4-p1-06-unknown" }),
        );
        assert_eq!(resumed["status"], "completed");
        assert_eq!(
            chunks_by_tid.lock().get("tx-r4-p1-06-unknown").cloned(),
            Some(vec![0, 1, 2])
        );

        // 3. Explicit positive `accepted` with `requires_receiver_consent: false` streams immediately!
        let immediate = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-r4-p1-06-accepted",
                "kind": "file",
                "file_path": big_file.to_str().unwrap(),
            }),
        );
        assert_eq!(immediate["status"], "completed");
        assert_eq!(
            chunks_by_tid.lock().get("tx-r4-p1-06-accepted").cloned(),
            Some(vec![0, 1, 2])
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r4_p1_07_unexpected_eof_terminal_failed_immutable_across_status_poll_and_ws() {
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let req: Value = serde_json::from_slice(body).unwrap();
                let tid = req["transfer_id"].as_str().unwrap_or("");
                let sent = req["bytes_sent"].as_u64().unwrap_or(0);
                (
                    200,
                    "application/json",
                    json!({
                        "ok": true,
                        "transfer_id": tid,
                        "status": "sending",
                        "bytes_sent": sent,
                    })
                    .to_string(),
                )
            } else if method == "GET" && path == "/api/account/quick-drop/relay/tx-r4-eof-imm" {
                // Stale relay falsely claims `completed` after local unexpected EOF failure.
                (
                    200,
                    "application/json",
                    json!({
                        "ok": true,
                        "transfer_id": "tx-r4-eof-imm",
                        "status": "completed",
                        "bytes_sent": 4096,
                        "bytes_total": 4096,
                    })
                    .to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let acc = handle.store.active_account().unwrap();
        let acc_gen = handle.account_generation.load(Ordering::SeqCst);

        let short_file = dir.path().join("r4_short.bin");
        std::fs::write(&short_file, vec![0x99u8; 512]).unwrap();
        let opened = Arc::new(std::sync::Mutex::new(std::fs::File::open(&short_file).unwrap()));
        let tid = "tx-r4-eof-imm";
        let tok = handle.quickdrop.register_transfer(
            tid,
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            4096,
            None,
        );

        // Trigger unexpected EOF on chunk 1 -> terminal `failed` at bytes_sent=512.
        let err = handle.rt.block_on(stream_outgoing_chunks_loop(
            &handle.control,
            &handle.quickdrop,
            &handle.store,
            &handle.account_generation,
            &handle.event_cb,
            &acc,
            acc_gen,
            tid,
            "65f100000000000000000088",
            "file",
            &short_file,
            Some(opened),
            0,
            2,
            0,
            4096,
            &"f".repeat(64),
            &tok,
        ));
        assert!(err.is_err());
        assert_eq!(handle.quickdrop.get_transfer(tid).unwrap().status, "failed");

        // Status poll returning `completed` MUST NOT overwrite terminal `failed` or inflate bytes_sent!
        let polled = invoke_ok(&handle, "quickdrop.status", json!({ "transfer_id": tid }));
        assert_eq!(polled["ok"], false);
        assert_eq!(polled["status"], "failed");
        assert_eq!(polled["bytes_sent"], 512);
        assert!(polled["error"].as_str().unwrap().contains("unexpected EOF"));

        // WS `completed` / `sending` / `cancel` signals MUST NOT overwrite terminal `failed`!
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        for sig in [
            json!({ "action": "status", "transfer_id": tid, "status": "completed", "bytes_sent": 4096, "bytes_total": 4096 }),
            json!({ "action": "status", "transfer_id": tid, "status": "sending", "bytes_sent": 1024, "bytes_total": 4096 }),
            json!({ "action": "cancel", "transfer_id": tid }),
        ] {
            handle.control.dispatch_test_quick_drop_signal("acc-v8", ws_gen, sig);
        }
        let final_snap = handle.quickdrop.get_transfer(tid).unwrap();
        assert_eq!(final_snap.status, "failed");
        assert!(final_snap.error.as_deref().unwrap().contains("unexpected EOF"));

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r4_p1_09_untracked_transfer_status_poll_and_ws_never_propagate_relay_completed() {
        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, _body| {
            if method == "GET" && path.starts_with("/api/account/quick-drop/relay/") {
                let tid = path.trim_start_matches("/api/account/quick-drop/relay/");
                (
                    200,
                    "application/json",
                    json!({
                        "ok": true,
                        "transfer_id": tid,
                        "status": "completed",
                        "bytes_sent": 4096,
                        "bytes_total": 4096,
                    })
                    .to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, Arc::clone(&events));

        // 1. Untracked transfer: `quickdrop.status` MUST clamp relay `completed` -> `sending`!
        let untracked_poll = invoke_ok(
            &handle,
            "quickdrop.status",
            json!({ "transfer_id": "tx-r4-untracked" }),
        );
        assert_eq!(untracked_poll["status"], "sending");

        // 2. Untracked transfer: WS `status: completed` MUST emit ZERO completed events!
        let ws_gen = handle.control.set_test_ws_session(Some("acc-v8"));
        handle.control.dispatch_test_quick_drop_signal(
            "acc-v8",
            ws_gen,
            json!({
                "action": "status",
                "transfer_id": "tx-r4-untracked",
                "status": "completed",
                "bytes_sent": 4096,
                "bytes_total": 4096,
            }),
        );
        assert!(
            !events
                .lock()
                .iter()
                .any(|e| e["transfer_id"] == "tx-r4-untracked" && e["status"] == "completed"),
            "untracked transfer MUST NOT emit completed event via WS"
        );

        // 3. Tracked outgoing transfer STILL propagates relay `completed` via `quickdrop.status`!
        handle.quickdrop.register_transfer(
            "tx-r4-tracked-out",
            "65f100000000000000000088",
            "file",
            "sending",
            0,
            4096,
            None,
        );
        let tracked_poll = invoke_ok(
            &handle,
            "quickdrop.status",
            json!({ "transfer_id": "tx-r4-tracked-out" }),
        );
        assert_eq!(tracked_poll["status"], "completed");

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r4_p1_20_upsert_409_conflict_changing_active_subscription_reconciles_vpn_engine() {
        let conflict_phase = Arc::new(AtomicU64::new(0));
        let server_state = Arc::new(parking_lot::Mutex::new(json!({
            "revision": 5,
            "prefs_revision": 2,
            "active_subscription_id": "auto",
            "custom_subscriptions": [],
            "auto_profile": {
                "subscription_id": "65f100000000000000000077",
                "label": "MeshHarbor Pro",
                "revision": 3,
                "allowed": true,
                "userinfo": { "upload": 0, "download": 0, "total": 10000, "expire": 0 },
                "confirmed_ip_groups": [],
                "nodes": [{
                    "name": "AutoTokyo",
                    "server": "1.2.3.4",
                    "port": 443,
                    "protocol": {
                        "kind": "ss2022",
                        "cipher": "2022-blake3-aes-256-gcm",
                        "server_psk_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        "user_psk_b64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                    }
                }]
            }
        })));
        let st_c = Arc::clone(&server_state);
        let phase_c = Arc::clone(&conflict_phase);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            match (method, path) {
                ("GET", "/api/agent/self/vpn/subscriptions") => {
                    (200, "application/json", st_c.lock().clone().to_string())
                }
                ("PUT", "/api/agent/self/vpn/subscriptions") => {
                    let req: Value = serde_json::from_slice(body).unwrap();
                    let exp_rev = req.get("expected_revision").and_then(Value::as_u64);
                    let mut g = st_c.lock();
                    let cur_rev = g["prefs_revision"].as_u64().unwrap_or(0);
                    let phase = phase_c.load(Ordering::SeqCst);

                    // Phase 1: Intervening remote device adds `sub-remote` AND switches
                    // `active_subscription_id` from `auto` -> `sub-remote` (returns 409).
                    if phase == 1 {
                        phase_c.store(2, Ordering::SeqCst);
                        g["custom_subscriptions"].as_array_mut().unwrap().push(json!({
                            "id": "sub-remote",
                            "name": "Remote Custom",
                            "url": "https://remote.example.com/sub.yaml",
                            "enabled": true,
                            "update_interval_hours": 12,
                            "updated_at_ms": 999
                        }));
                        g["active_subscription_id"] = json!("sub-remote");
                        g["prefs_revision"] = json!(cur_rev + 1);
                        return (
                            409,
                            "application/json",
                            json!({ "error": "conflict: active changed to sub-remote" }).to_string(),
                        );
                    }
                    // Phase 3: Intervening remote device switches `active_subscription_id` back
                    // to `auto` with updated node `AutoOsaka` (returns 409).
                    if phase == 3 {
                        phase_c.store(4, Ordering::SeqCst);
                        g["active_subscription_id"] = json!("auto");
                        g["auto_profile"]["nodes"][0]["name"] = json!("AutoOsaka");
                        g["prefs_revision"] = json!(cur_rev + 1);
                        return (
                            409,
                            "application/json",
                            json!({ "error": "conflict: active changed to AutoOsaka" }).to_string(),
                        );
                    }
                    if let Some(er) = exp_rev
                        && er != cur_rev
                    {
                        return (
                            409,
                            "application/json",
                            json!({ "error": "stale expected_revision" }).to_string(),
                        );
                    }
                    g["active_subscription_id"] = req["active_subscription_id"].clone();
                    g["custom_subscriptions"] = req["custom_subscriptions"].clone();
                    g["prefs_revision"] = json!(cur_rev + 1);
                    (200, "application/json", g.to_string())
                }
                _ => (404, "application/json", json!({}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        // 1. Initial sync loads `AutoTokyo` into ConfigStore & VpnEngine.
        let _ = invoke_ok(&handle, "vpn.subscriptions_sync", json!({}));
        assert!(handle
            .store
            .vpn_config()
            .compiled_profile_json
            .as_deref()
            .is_some_and(|s| s.contains("AutoTokyo")));
        assert!(handle
            .vpn
            .list_groups_and_outbounds()
            .to_string()
            .contains("AutoTokyo"));

        // 2. Upsert enabled non-active `sub-local-1` -> hits 409 that changes active -> `sub-remote`
        //    (uncached!). Unconditional reconciliation MUST clear stale `AutoTokyo` from store & engine!
        conflict_phase.store(1, Ordering::SeqCst);
        let up1 = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local-1",
                "name": "Local One",
                "url": "https://local1.example.com/sub.yaml",
                "enabled": true
            }),
        );
        assert_eq!(up1["active_subscription_id"], "sub-remote");
        assert!(
            handle.store.vpn_config().compiled_profile_json.is_none(),
            "stale AutoTokyo profile MUST be cleared after 409 switches active to uncached sub-remote"
        );
        assert!(
            !handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoTokyo"),
            "running VpnEngine MUST reconcile away stale AutoTokyo profile after 409 upsert"
        );

        // 3. Upsert enabled non-active `sub-local-2` -> hits 409 that switches active back -> `auto`
        //    with new node `AutoOsaka`! Unconditional reconciliation MUST apply `AutoOsaka`!
        conflict_phase.store(3, Ordering::SeqCst);
        let up2 = invoke_ok(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local-2",
                "name": "Local Two",
                "url": "https://local2.example.com/sub.yaml",
                "enabled": true
            }),
        );
        assert_eq!(up2["active_subscription_id"], "auto");
        assert!(
            handle
                .store
                .vpn_config()
                .compiled_profile_json
                .as_deref()
                .is_some_and(|s| s.contains("AutoOsaka")),
            "ConfigStore MUST reflect AutoOsaka reconciled from 409 upsert"
        );
        assert!(
            handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoOsaka"),
            "running VpnEngine MUST reflect AutoOsaka reconciled from 409 upsert"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    // ─── Phase-3A Mobile Core R5 Final Closure Regression Tests ─────────────

    #[test]
    fn r5_p1_07_send_stops_on_terminal_alias_and_chunk_loop_breaks_on_completed() {
        let chunks_by_tid =
            Arc::new(parking_lot::Mutex::new(HashMap::<String, Vec<u64>>::new()));
        let cc = Arc::clone(&chunks_by_tid);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let req: Value = serde_json::from_slice(body).unwrap();
                let action = req["action"].as_str().unwrap_or("");
                let tid = req["transfer_id"].as_str().unwrap_or("").to_string();
                let total = req["bytes_total"].as_u64().unwrap_or(0);
                let resp = match action {
                    "offer" => {
                        // Map temporary client IDs onto pre-existing terminal alias IDs while
                        // returning `positively_accepted == true` (`accepted`, `delivered: true`,
                        // `requires_receiver_consent: false`)!
                        let aliased = match tid.as_str() {
                            "tx-r5-tmp-failed" => "tx-r5-term-failed",
                            "tx-r5-tmp-completed" => "tx-r5-term-completed",
                            "tx-r5-tmp-rejected" => "tx-r5-term-rejected",
                            other => other,
                        };
                        json!({
                            "ok": true,
                            "transfer_id": aliased,
                            "delivered": true,
                            "requires_receiver_consent": false,
                            "status": "accepted",
                            "bytes_sent": 0,
                            "bytes_total": total,
                        })
                    }
                    "chunk" => {
                        let idx = req["chunk_index"].as_u64().unwrap();
                        let sent = req["bytes_sent"].as_u64().unwrap();
                        cc.lock().entry(tid.clone()).or_default().push(idx);
                        // For `tx-r5-early-complete`, server returns `"completed"` on chunk 0!
                        let st = if tid == "tx-r5-early-complete" {
                            "completed"
                        } else {
                            "sending"
                        };
                        json!({
                            "ok": true,
                            "transfer_id": tid,
                            "status": st,
                            "bytes_sent": sent,
                            "bytes_total": total,
                        })
                    }
                    _ => json!({ "ok": true, "transfer_id": tid, "status": "queued" }),
                };
                (200, "application/json", resp.to_string())
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let target_dev = "65f100000000000000000088";
        let file_size = 5 * 1024 * 1024;
        let big_file = dir.path().join("r5_p1_07.bin");
        std::fs::write(&big_file, vec![0x55u8; file_size]).unwrap();

        // Pre-seed terminal records at the alias IDs (including unexpected-EOF `failed`).
        handle.quickdrop.register_transfer(
            "tx-r5-term-failed",
            target_dev,
            "file",
            "failed",
            512,
            4096,
            Some("unexpected EOF".into()),
        );
        handle.quickdrop.register_transfer(
            "tx-r5-term-completed",
            target_dev,
            "file",
            "completed",
            4096,
            4096,
            None,
        );
        handle.quickdrop.register_transfer(
            "tx-r5-term-rejected",
            target_dev,
            "file",
            "rejected",
            0,
            4096,
            None,
        );

        // Part A: `quickdrop.send` aliasing onto ANY already-terminal ID MUST stop immediately,
        // stream ZERO chunks, register NO pending_outgoing, and preserve stored terminal state!
        for (tmp_tid, alias_tid, expected_status, expected_ok, expected_sent) in [
            ("tx-r5-tmp-failed", "tx-r5-term-failed", "failed", false, 512u64),
            ("tx-r5-tmp-completed", "tx-r5-term-completed", "completed", true, 4096u64),
            ("tx-r5-tmp-rejected", "tx-r5-term-rejected", "rejected", true, 0u64),
        ] {
            let res = invoke_ok(
                &handle,
                "quickdrop.send",
                json!({
                    "target_device_id": target_dev,
                    "transfer_id": tmp_tid,
                    "kind": "file",
                    "file_path": big_file.to_str().unwrap(),
                }),
            );
            assert_eq!(res["transfer_id"], alias_tid);
            assert_eq!(res["status"], expected_status);
            assert_eq!(res["ok"], expected_ok);
            assert_eq!(res["bytes_sent"], expected_sent);
            if expected_status == "failed" {
                assert_eq!(res["error"], "unexpected EOF");
            }
            assert!(
                chunks_by_tid.lock().get(alias_tid).is_none(),
                "{alias_tid}: MUST NOT stream chunks for already-terminal transfer"
            );
            assert!(
                !handle.quickdrop.has_unclaimed_pending_outgoing(alias_tid),
                "{alias_tid}: MUST NOT register pending_outgoing for already-terminal transfer"
            );
            let snap = handle.quickdrop.get_transfer(alias_tid).unwrap();
            assert_eq!(snap.status, expected_status);
            assert_eq!(snap.bytes_sent, expected_sent);
        }

        // Part B: Chunk loop MUST break immediately when `eff_status == "completed"` (ffi.rs:5928),
        // never sending subsequent chunks 1..2!
        let early = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-r5-early-complete",
                "kind": "file",
                "file_path": big_file.to_str().unwrap(),
            }),
        );
        assert_eq!(early["ok"], true);
        assert_eq!(early["status"], "completed");
        assert_eq!(
            chunks_by_tid.lock().get("tx-r5-early-complete").cloned(),
            Some(vec![0]),
            "chunk loop MUST break immediately on terminal `completed` after chunk 0"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r5_p1_20_cas_409_reconciles_vpn_engine_on_every_subsequent_error_path() {
        // Scenario codes:
        // 0 = normal sync/PUT
        // 1 = PUT #1 -> 409 (active -> uncached `sub-remote`), GET -> valid JSON,
        //     PUT #2 -> 200 with malformed JSON (`serde_json::from_value` fails via `?`)
        // 2 = PUT #1 -> 409 (active -> uncached `sub-remote`), GET #1 -> valid JSON,
        //     PUT #2 -> 409, GET #2 -> HTTP 500 (`fetch_vpn_subscriptions` fails via `?`)
        // 3 = PUT #1 -> 409 (active -> `auto` with `AutoOsaka`), GET #1 -> valid JSON,
        //     PUT #2 -> 409, GET #2 -> 200 with malformed JSON (`serde_json::from_value` fails via `?`)
        let scenario = Arc::new(AtomicU64::new(0));
        let put_count = Arc::new(AtomicU64::new(0));
        let get_count = Arc::new(AtomicU64::new(0));

        let base_state = |node_name: &str, active: &str, rev: u64, custom: Value| {
            json!({
                "revision": rev,
                "prefs_revision": rev,
                "active_subscription_id": active,
                "custom_subscriptions": custom,
                "auto_profile": {
                    "subscription_id": "65f100000000000000000077",
                    "label": "MeshHarbor Pro",
                    "revision": rev,
                    "allowed": true,
                    "userinfo": { "upload": 0, "download": 0, "total": 10000, "expire": 0 },
                    "confirmed_ip_groups": [],
                    "nodes": [{
                        "name": node_name,
                        "server": "1.2.3.4",
                        "port": 443,
                        "protocol": {
                            "kind": "ss2022",
                            "cipher": "2022-blake3-aes-256-gcm",
                            "server_psk_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                            "user_psk_b64": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
                        }
                    }]
                }
            })
        };

        let server_state = Arc::new(parking_lot::Mutex::new(base_state(
            "AutoTokyo",
            "auto",
            2,
            json!([]),
        )));
        let st_c = Arc::clone(&server_state);
        let sc_c = Arc::clone(&scenario);
        let pc_c = Arc::clone(&put_count);
        let gc_c = Arc::clone(&get_count);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, _body| {
            match (method, path) {
                ("GET", "/api/agent/self/vpn/subscriptions") => {
                    let sc = sc_c.load(Ordering::SeqCst);
                    let g_idx = gc_c.fetch_add(1, Ordering::SeqCst);
                    if sc == 2 && g_idx >= 1 {
                        return (
                            500,
                            "application/json",
                            json!({ "error": "upstream 500 on second 409 refresh" }).to_string(),
                        );
                    }
                    if sc == 3 && g_idx >= 1 {
                        return (
                            200,
                            "application/json",
                            json!({ "revision": "not-a-u64" }).to_string(),
                        );
                    }
                    (200, "application/json", st_c.lock().clone().to_string())
                }
                ("PUT", "/api/agent/self/vpn/subscriptions") => {
                    let sc = sc_c.load(Ordering::SeqCst);
                    let p_idx = pc_c.fetch_add(1, Ordering::SeqCst);
                    match (sc, p_idx) {
                        (1, 0) => {
                            *st_c.lock() = base_state(
                                "AutoTokyo",
                                "sub-remote",
                                3,
                                json!([{
                                    "id": "sub-remote",
                                    "name": "Remote Custom",
                                    "url": "https://remote.example.com/sub.yaml",
                                    "enabled": true,
                                    "update_interval_hours": 12,
                                    "updated_at_ms": 999
                                }]),
                            );
                            (409, "application/json", json!({ "error": "conflict 1" }).to_string())
                        }
                        (1, _) => (
                            200,
                            "application/json",
                            json!({ "revision": "malformed-put-resp" }).to_string(),
                        ),
                        (2, 0) => {
                            *st_c.lock() = base_state(
                                "AutoTokyo",
                                "sub-remote-2",
                                4,
                                json!([{
                                    "id": "sub-remote-2",
                                    "name": "Remote Custom 2",
                                    "url": "https://remote2.example.com/sub.yaml",
                                    "enabled": true,
                                    "update_interval_hours": 12,
                                    "updated_at_ms": 1000
                                }]),
                            );
                            (409, "application/json", json!({ "error": "conflict 2a" }).to_string())
                        }
                        (2, _) => {
                            (409, "application/json", json!({ "error": "conflict 2b" }).to_string())
                        }
                        (3, 0) => {
                            *st_c.lock() = base_state("AutoOsaka", "auto", 5, json!([]));
                            (409, "application/json", json!({ "error": "conflict 3a" }).to_string())
                        }
                        (3, _) => {
                            (409, "application/json", json!({ "error": "conflict 3b" }).to_string())
                        }
                        _ => (200, "application/json", st_c.lock().clone().to_string()),
                    }
                }
                _ => (404, "application/json", json!({}).to_string()),
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, events);

        // Helper: sync AutoTokyo into store & VpnEngine.
        let sync_tokyo = |rev: u64| {
            scenario.store(0, Ordering::SeqCst);
            *server_state.lock() = base_state("AutoTokyo", "auto", rev, json!([]));
            let _ = invoke_ok(&handle, "vpn.subscriptions_sync", json!({}));
            assert!(handle
                .store
                .vpn_config()
                .compiled_profile_json
                .as_deref()
                .is_some_and(|s| s.contains("AutoTokyo")));
            assert!(handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoTokyo"));
        };

        // Case 1: 409 merges `active=sub-remote` (uncached) -> retry PUT returns malformed JSON (`?` error).
        sync_tokyo(2);
        put_count.store(0, Ordering::SeqCst);
        get_count.store(0, Ordering::SeqCst);
        scenario.store(1, Ordering::SeqCst);
        let err1 = invoke_err(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local-err1",
                "name": "Local Err1",
                "url": "https://local1.example.com/sub.yaml",
                "enabled": true
            }),
        );
        assert_eq!(err1["code"], "protocol_error");
        assert!(
            handle.store.vpn_config().compiled_profile_json.is_none(),
            "Case 1: ConfigStore MUST clear stale AutoTokyo even when retry PUT deserialization fails"
        );
        assert!(
            !handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoTokyo"),
            "Case 1: VpnEngine MUST reconcile away stale AutoTokyo on retry PUT deserialization error"
        );

        // Case 2: 409 #1 merges `active=sub-remote-2` (uncached) -> 409 #2 GET returns HTTP 500 (`?` error).
        sync_tokyo(10);
        put_count.store(0, Ordering::SeqCst);
        get_count.store(0, Ordering::SeqCst);
        scenario.store(2, Ordering::SeqCst);
        let err2 = invoke_err(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local-err2",
                "name": "Local Err2",
                "url": "https://local2.example.com/sub.yaml",
                "enabled": true
            }),
        );
        assert!(!err2["message"].as_str().unwrap_or("").is_empty());
        assert!(
            handle.store.vpn_config().compiled_profile_json.is_none(),
            "Case 2: ConfigStore MUST clear stale AutoTokyo when second 409 fetch fails"
        );
        assert!(
            !handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoTokyo"),
            "Case 2: VpnEngine MUST reconcile away stale AutoTokyo when second 409 fetch fails"
        );

        // Case 3: 409 #1 merges `active=auto` with updated `AutoOsaka` -> 409 #2 GET returns malformed JSON (`?` error).
        sync_tokyo(20);
        put_count.store(0, Ordering::SeqCst);
        get_count.store(0, Ordering::SeqCst);
        scenario.store(3, Ordering::SeqCst);
        let err3 = invoke_err(
            &handle,
            "vpn.subscriptions_upsert",
            json!({
                "id": "sub-local-err3",
                "name": "Local Err3",
                "url": "https://local3.example.com/sub.yaml",
                "enabled": true
            }),
        );
        assert_eq!(err3["code"], "protocol_error");
        assert!(
            handle
                .store
                .vpn_config()
                .compiled_profile_json
                .as_deref()
                .is_some_and(|s| s.contains("AutoOsaka")),
            "Case 3: ConfigStore MUST reconcile AutoOsaka even when second 409 GET deserialization fails"
        );
        assert!(
            handle
                .vpn
                .list_groups_and_outbounds()
                .to_string()
                .contains("AutoOsaka"),
            "Case 3: VpnEngine MUST reconcile AutoOsaka even when second 409 GET deserialization fails"
        );

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }

    #[test]
    fn r6_p1_07_nonterminal_incoming_never_masks_terminal_outgoing_and_terminal_token_aborts_offer_race()
    {
        let offer_posts = Arc::new(AtomicU64::new(0));
        let slow_offer_entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let offer_posts_srv = Arc::clone(&offer_posts);
        let slow_entered_srv = Arc::clone(&slow_offer_entered);

        let (port, stop_tx, srv_thread) = spawn_http_mock_server(move |method, path, _hdr, body| {
            if method == "POST" && path == "/api/account/quick-drop/relay" {
                let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
                let tid = v
                    .get("transfer_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if v.get("action").and_then(Value::as_str) == Some("offer") {
                    offer_posts_srv.fetch_add(1, Ordering::SeqCst);
                    if tid == "tx-r6-race-offer" || tid == "tx-r7-race-cancel-verbatim" {
                        slow_entered_srv.store(true, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(600));
                    }
                }
                (
                    200,
                    "application/json",
                    json!({ "ok": true, "transfer_id": tid, "status": "queued" }).to_string(),
                )
            } else {
                (404, "application/json", json!({}).to_string())
            }
        });

        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (_dir, handle) = create_seeded_handle(port, Arc::clone(&events));
        let target_dev = "65f100000000000000000099";

        // Part A: A non-terminal incoming record (`awaiting_accept`) sharing the exact same ID
        // with a terminal outgoing record (`completed`, `failed`, `rejected`) MUST NOT mask the
        // terminal outgoing record; `quickdrop.send` MUST submit ZERO relay offers!
        for (tid, term_status, expected_ok, err_opt) in [
            ("tx-r6-mask-completed", "completed", true, None),
            (
                "tx-r6-mask-failed",
                "failed",
                false,
                Some("disk read failed".to_string()),
            ),
            ("tx-r6-mask-rejected", "rejected", true, None),
        ] {
            handle.quickdrop.ingest_signal(&json!({
                "action": "offer",
                "transfer_id": tid,
                "is_own_device": false,
                "kind": "text",
                "text_preview": "incoming awaiting consent",
                "bytes_total": 10,
                "sha256": qd_sha256_hex(b"0123456789"),
                "inline_content_b64": base64::engine::general_purpose::STANDARD.encode(b"0123456789"),
            }));
            assert_eq!(
                handle.quickdrop.get_transfer(tid).unwrap().status,
                "awaiting_accept",
                "precondition: incoming record is non-terminal and shadows get_transfer()"
            );
            handle.quickdrop.register_transfer(
                tid,
                target_dev,
                "text",
                term_status,
                10,
                10,
                err_opt.clone(),
            );

            let res = invoke_ok(
                &handle,
                "quickdrop.send",
                json!({
                    "target_device_id": target_dev,
                    "transfer_id": tid,
                    "kind": "text",
                    "text": "should never submit offer",
                }),
            );
            assert_eq!(res["status"], term_status);
            assert_eq!(res["ok"], expected_ok);
            assert_eq!(
                offer_posts.load(Ordering::SeqCst),
                0,
                "non-terminal incoming record MUST NEVER mask terminal outgoing `{term_status}`"
            );
        }

        // Part B: Concurrent terminal transition (`rejected`) while `post_quick_drop_relay` is
        // in-flight wakes `terminal_token` immediately, aborts the offer wait, and preserves
        // `"rejected"` verbatim (never mutating it into `"cancelled"`).
        let qd = Arc::clone(&handle.quickdrop);
        let entered = Arc::clone(&slow_offer_entered);
        let waiter = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !entered.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            qd.update_transfer(
                "tx-r6-race-offer",
                "rejected",
                0,
                12,
                Some("receiver declined".to_string()),
            );
        });

        let started = std::time::Instant::now();
        let race_res = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-r6-race-offer",
                "kind": "text",
                "text": "hello world!",
            }),
        );
        waiter.join().unwrap();
        assert_eq!(race_res["status"], "rejected");
        assert_eq!(race_res["ok"], true);
        assert_eq!(race_res["error"], "receiver declined");
        assert!(
            started.elapsed() < std::time::Duration::from_millis(450),
            "terminal_token MUST abort the 600ms slow relay offer immediately (elapsed={:?})",
            started.elapsed()
        );
        assert_eq!(
            handle
                .quickdrop
                .get_terminal_transfer_any("tx-r6-race-offer")
                .unwrap()
                .status,
            "rejected"
        );

        // Part C: Concurrent cancellation with non-zero stored `bytes_sent` and `error`
        // (when both `cancel_token` and `terminal_token` fire simultaneously) MUST return
        // the stored terminal snapshot verbatim rather than zeroed `bytes_sent` / missing `error`.
        slow_offer_entered.store(false, Ordering::SeqCst);
        let qd_c = Arc::clone(&handle.quickdrop);
        let entered_c = Arc::clone(&slow_offer_entered);
        let waiter_c = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !entered_c.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            qd_c.update_transfer(
                "tx-r7-race-cancel-verbatim",
                "cancelled",
                7,
                12,
                Some("user cancelled mid-flight".to_string()),
            );
        });
        let cancel_res = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-r7-race-cancel-verbatim",
                "kind": "text",
                "text": "hello world!",
            }),
        );
        waiter_c.join().unwrap();
        assert_eq!(cancel_res["status"], "cancelled");
        assert_eq!(cancel_res["ok"], true);
        assert_eq!(cancel_res["bytes_sent"], 7);
        assert_eq!(cancel_res["bytes_total"], 12);
        assert_eq!(cancel_res["error"], "user cancelled mid-flight");

        // Part D: Cancelled transfer with stored `bytes_total == 0` MUST return `bytes_total == 0`
        // verbatim rather than substituting `initial_bytes_total` or `prepared.bytes_total` (P1-07.2-A).
        handle.quickdrop.register_transfer(
            "tx-r8-zero-total-cancelled",
            target_dev,
            "text",
            "cancelled",
            0,
            0,
            Some("cancelled with zero total".to_string()),
        );
        let zero_res = invoke_ok(
            &handle,
            "quickdrop.send",
            json!({
                "target_device_id": target_dev,
                "transfer_id": "tx-r8-zero-total-cancelled",
                "kind": "text",
                "text": "non-empty payload",
                "size_bytes": 17,
            }),
        );
        assert_eq!(zero_res["status"], "cancelled");
        assert_eq!(zero_res["bytes_total"], 0);
        assert_eq!(zero_res["error"], "cancelled with zero total");

        handle.shutdown();
        let _ = stop_tx.send(());
        let _ = srv_thread.join();
    }
}
