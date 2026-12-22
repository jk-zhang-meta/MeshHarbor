//! C-ABI FFI surface matching `include/meshharbor_mobile.h` and shared runtime handle
//! used by both Swift (iOS) and Kotlin/JNI (Android).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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
use crate::config::{ConfigStore, ensure_crypto_provider};
use crate::control::{ControlPlane, DeviceListFilterParams};
use crate::error::{MobileError, Result};
use crate::overlay::{InboundPacketCb, OverlayEngine};
use crate::sftp::{SftpDownloadParams, SftpListDirParams, SftpUploadParams};
use crate::ssh::{SshConnectParams, SshDataCallback, SshManager};
use crate::types::{
    AnnotateCommand, EngineStatusSnapshot, MemoryProfile, MobileOs, NoopProtector, OverlayBridge,
    SelectedPathSummary, SharedOverlayBridge, SharedSocketProtector, SocketProtector,
    VpnStartConfig,
};
use crate::vpn::VpnEngine;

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
    #[cfg(feature = "rc-webrtc")]
    control_paused_for_rc_host: AtomicBool,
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
            #[cfg(feature = "rc-webrtc")]
            control_paused_for_rc_host: AtomicBool::new(false),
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

    fn clear_native_vpn_caches(&self) {
        *self.native_vpn_state.write() = None;
        *self.native_selection_fence.write() = None;
        *self.last_applied_native_key.write() = None;
        self.vpn_template_cache.write().clear();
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
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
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
                self.ssh.close_all();
                let summary = {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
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
                self.ssh.close_all();
                let signing_out_active =
                    p.account_id.is_none() || p.account_id == self.store.active_account_id();
                if signing_out_active {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
                }
                let res = self.auth.sign_out(p.account_id.as_deref()).await?;
                if signing_out_active {
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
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
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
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
                    let _apply_guard = self.native_apply_lock.lock().await;
                    self.control.disconnect_agent();
                    self.account_generation.fetch_add(1, Ordering::SeqCst);
                    self.clear_native_vpn_caches();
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
                self.control.connect_agent(&acc)?;
                Ok(json!({ "started": true, "wg_public_key": self.overlay.public_key_b64() }))
            }
            "overlay.disconnect" => {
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
            "rc.stop_viewer" => self.rpc_rc_stop_viewer().await,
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
        let paused = self.control.pause_agent_ws_keep_overlay();
        if paused {
            self.control_paused_for_rc_host
                .store(true, Ordering::SeqCst);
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
            if self
                .control_paused_for_rc_host
                .swap(false, Ordering::SeqCst)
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
        if self
            .control_paused_for_rc_host
            .swap(false, Ordering::SeqCst)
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
    async fn rpc_rc_stop_viewer(&self) -> Result<Value> {
        self.rc.stop_viewer().await;
        Ok(json!({ "stopped": true }))
    }

    #[cfg(not(feature = "rc-webrtc"))]
    async fn rpc_rc_stop_viewer(&self) -> Result<Value> {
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
                Box::into_raw(Box::new(handle))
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
        let boxed = unsafe { Box::from_raw(handle) };
        boxed.shutdown();
        drop(boxed);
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
        if handle.is_null() {
            return string_to_c_ptr(
                MobileError::InvalidArgument("null handle".into())
                    .to_json_envelope()
                    .to_string(),
            );
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() || packet.is_null() || len == 0 {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() || session_id.is_null() || (data.is_null() && len > 0) {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() || session_id.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() || session_id.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return;
        }
        #[cfg(feature = "rc-webrtc")]
        {
            let h = unsafe { &*handle };
            let ud = SendUserData::from_ptr(user_data);
            if let Some(f) = cb {
                h.set_rc_viewer_cb(Arc::new(move |data: &[u8], pts_us: u64, key: bool| {
                    f(data.as_ptr(), data.len(), pts_us, key, ud.as_ptr());
                }));
            }
        }
        #[cfg(not(feature = "rc-webrtc"))]
        {
            let _ = (cb, user_data);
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
        if handle.is_null() {
            return;
        }
        #[cfg(feature = "rc-webrtc")]
        {
            let h = unsafe { &*handle };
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
            let _ = (cb, user_data);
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
        if handle.is_null() || annexb_data.is_null() || len == 0 {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() || annotate_json.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
        if handle.is_null() {
            return -1;
        }
        let h = unsafe { &*handle };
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
}
