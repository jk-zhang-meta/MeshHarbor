// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Windows 10 20348+ process-excluding WASAPI loopback capture
//! (`VAD\Process_Loopback`).
//!
//! When an excluded voice/conference app (e.g. Discord, Teams, Zoom, Slack)
//! is running on the host, activating WASAPI loopback in
//! `PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE` mode captures all other
//! desktop audio while suppressing the voice app's playback tree to prevent
//! remote echo. On Windows builds older than 10.0.20348, when no target app
//! matches the exclusion policy, or if `ActivateAudioInterfaceAsync` fails,
//! [`open_with_fallback`] falls back cleanly to [`super::cpal_backend`].

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use tunnel_core::env::node_env;

#[cfg(windows)]
use super::{AudioCapture, AudioFrame, AudioRing};
use crate::audio_source::AudioUnavailable;

/// Minimum Windows 10 build number supporting `VAD\Process_Loopback`.
pub const MIN_PROCESS_LOOPBACK_BUILD: u32 = 20_348;

/// Built-in default executable names excluded from WASAPI process loopback to
/// avoid voice-call echo when remote-controlling a desktop host.
pub const DEFAULT_EXCLUDED_VOICE_APPS: &[&str] = &[
    "discord.exe",
    "teams.exe",
    "ms-teams.exe",
    "zoom.exe",
    "slack.exe",
    "skype.exe",
    "webexmta.exe",
    "mumble.exe",
    "ts3client_win64.exe",
];

/// Runtime process-exclusion policy configured from
/// `MESHHARBORD_AUDIO_EXCLUDE_PROCESSES` and `MESHHARBORD_AUDIO_PROCESS_LOOPBACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceExclusionPolicy {
    pub disabled: bool,
    pub force_self_exclude: bool,
    pub apps: Vec<String>,
}

impl Default for VoiceExclusionPolicy {
    fn default() -> Self {
        Self {
            disabled: false,
            force_self_exclude: false,
            apps: DEFAULT_EXCLUDED_VOICE_APPS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl VoiceExclusionPolicy {
    pub fn from_env() -> Self {
        let raw_apps = node_env("AUDIO_EXCLUDE_PROCESSES");
        let raw_force = node_env("AUDIO_PROCESS_LOOPBACK");
        Self::from_raw(raw_apps.as_deref(), raw_force.as_deref())
    }

    pub fn from_raw(raw_apps: Option<&str>, raw_force: Option<&str>) -> Self {
        let mut policy = Self::default();
        if let Some(v) = raw_force {
            let norm = v.trim().to_ascii_lowercase();
            match norm.as_str() {
                "0" | "false" | "off" | "disable" | "disabled" => policy.disabled = true,
                "1" | "true" | "on" | "force" => policy.force_self_exclude = true,
                _ => {}
            }
        }
        if let Some(v) = raw_apps {
            let trimmed = v.trim().to_ascii_lowercase();
            if matches!(trimmed.as_str(), "none" | "off" | "0" | "false") {
                policy.disabled = true;
                policy.apps.clear();
            } else if !trimmed.is_empty() {
                policy.apps = trimmed
                    .split(',')
                    .map(normalize_exe_name)
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
        policy
    }
}

fn normalize_exe_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return lower;
    }
    if lower.ends_with(".exe") {
        lower
    } else {
        format!("{lower}.exe")
    }
}

/// Returns `true` when the OS version supports `AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK`
/// (Windows 10 build 20348+ or Windows 11).
pub const fn supports_process_loopback_version(major: u32, _minor: u32, build: u32) -> bool {
    major > 10 || (major == 10 && build >= MIN_PROCESS_LOOPBACK_BUILD)
}

/// Snapshot entry from `CreateToolhelp32Snapshot` (kept OS-neutral for unit tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

/// Choose the best target process tree root to exclude from system loopback.
///
/// Multi-process apps (e.g. Discord, Teams, Slack) spawn helper/renderer child
/// processes; selecting the tree root (the matched process whose `parent_pid`
/// is not itself a matched instance of the same app) guarantees
/// `PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE` excludes the whole app.
pub fn select_exclude_root_pid(
    processes: &[ProcessEntry],
    policy: &VoiceExclusionPolicy,
    self_pid: u32,
) -> Option<(u32, String)> {
    if policy.disabled {
        return None;
    }

    for target_app in &policy.apps {
        let mut matches: Vec<&ProcessEntry> = processes
            .iter()
            .filter(|p| p.pid != 0 && normalize_exe_name(&p.exe_name) == *target_app)
            .collect();
        if matches.is_empty() {
            continue;
        }
        matches.sort_by_key(|p| p.pid);
        let root = matches
            .iter()
            .find(|cand| !matches.iter().any(|other| other.pid == cand.parent_pid))
            .copied()
            .unwrap_or(matches[0]);
        return Some((root.pid, target_app.clone()));
    }

    if policy.force_self_exclude && self_pid != 0 {
        return Some((self_pid, "self".to_string()));
    }
    None
}

/// Open Windows process-excluding WASAPI loopback when supported and applicable,
/// falling back seamlessly to `fallback` (standard WASAPI loopback via `cpal`).
#[cfg(windows)]
pub fn open_with_fallback<F>(
    fallback: F,
) -> Result<Box<dyn super::AudioCapture>, AudioUnavailable>
where
    F: FnOnce() -> Result<Box<dyn super::AudioCapture>, AudioUnavailable>,
{
    let policy = VoiceExclusionPolicy::from_env();
    if policy.disabled {
        return fallback();
    }
    if !win_impl::os_supports_process_loopback() {
        tracing::debug!("audio: Windows build < 20348 — using standard WASAPI loopback");
        return fallback();
    }

    let procs = win_impl::snapshot_processes();
    let self_pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
    let Some((target_pid, app_name)) = select_exclude_root_pid(&procs, &policy, self_pid) else {
        return fallback();
    };

    match win_impl::ProcessLoopbackCapture::open(target_pid, &app_name) {
        Ok(cap) => {
            tracing::info!(
                target_pid,
                app = %app_name,
                "audio: opened WASAPI process-excluding loopback (VAD\\Process_Loopback)"
            );
            Ok(Box::new(cap))
        }
        Err(err) => {
            tracing::warn!(
                %err,
                target_pid,
                app = %app_name,
                "audio: process loopback unavailable/failed — falling back to standard WASAPI loopback"
            );
            fallback()
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use anyhow::{anyhow, Result};
    use async_trait::async_trait;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::mpsc;
    use std::time::Duration;
    use windows_sys::core::{GUID, HRESULT, PCWSTR};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };

    const COINIT_MULTITHREADED: u32 = 0x0;
    const S_OK: HRESULT = 0;
    const S_FALSE: HRESULT = 1;
    const RPC_E_CHANGED_MODE: HRESULT = 0x8001_0106u32 as i32;
    const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as i32;
    const AUDIOCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
    const AUDIOCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;
    const AUDIOCLNT_BUFFERFLAGS_SILENT: u32 = 0x2;
    const AUDCLNT_SHAREMODE_SHARED: i32 = 0;
    const WAVE_FORMAT_PCM: u16 = 1;
    const VT_BLOB: u16 = 65;
    const AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK: i32 = 1;
    const PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE: i32 = 1;
    const CHANNEL_DEPTH: usize = 64;

    const IID_IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);
    const IID_IAGILEOBJECT: GUID = GUID::from_u128(0x94ea2b94_e9cc_49e0_c0ff_ee64ca8f5b90);
    const IID_COMPLETION_HANDLER: GUID = GUID::from_u128(0x41d949ab_9862_444a_80f6_c261334da5eb);
    const IID_IAUDIOCLIENT: GUID = GUID::from_u128(0x1cb9ad4c_dbfa_4c32_b178_c2f568a703b2);
    const IID_IAUDIOCAPTURECLIENT: GUID = GUID::from_u128(0xc8adbd64_e71e_48a0_a4de_185c395cd317);

    // "VAD\Process_Loopback\0" UTF-16
    const VAD_PROCESS_LOOPBACK: &[u16] = &[
        b'V' as u16, b'A' as u16, b'D' as u16, b'\\' as u16, b'P' as u16, b'r' as u16,
        b'o' as u16, b'c' as u16, b'e' as u16, b's' as u16, b's' as u16, b'_' as u16,
        b'L' as u16, b'o' as u16, b'o' as u16, b'p' as u16, b'b' as u16, b'a' as u16,
        b'c' as u16, b'k' as u16, 0,
    ];

    fn wide_lit(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    #[repr(C)]
    struct OsVersionInfoW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
    }

    pub(super) fn os_supports_process_loopback() -> bool {
        unsafe {
            let ntdll_name = wide_lit("ntdll.dll");
            let hmod = GetModuleHandleW(ntdll_name.as_ptr());
            if hmod.is_null() {
                return false;
            }
            let sym = GetProcAddress(hmod, b"RtlGetVersion\0".as_ptr());
            let Some(sym) = sym else {
                return false;
            };
            let rtl_get_version: unsafe extern "system" fn(*mut OsVersionInfoW) -> i32 =
                std::mem::transmute(sym);
            let mut info: OsVersionInfoW = std::mem::zeroed();
            info.dw_os_version_info_size = std::mem::size_of::<OsVersionInfoW>() as u32;
            if rtl_get_version(&mut info) != 0 {
                return false;
            }
            supports_process_loopback_version(
                info.dw_major_version,
                info.dw_minor_version,
                info.dw_build_number,
            )
        }
    }

    pub(super) fn snapshot_processes() -> Vec<ProcessEntry> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap as isize == -1 {
                return out;
            }
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let nul = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&pe.szExeFile[..nul]);
                    out.push(ProcessEntry {
                        pid: pe.th32ProcessID,
                        parent_pid: pe.th32ParentProcessID,
                        exe_name,
                    });
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AudioClientProcessLoopbackParams {
        target_process_id: u32,
        process_loopback_mode: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AudioClientActivationParams {
        activation_type: i32,
        process_loopback_params: AudioClientProcessLoopbackParams,
    }

    #[repr(C)]
    struct PropBlob {
        cb_size: u32,
        p_blob_data: *mut u8,
    }

    #[repr(C)]
    struct PropVariantBlob {
        vt: u16,
        w_reserved1: u16,
        w_reserved2: u16,
        w_reserved3: u16,
        blob: PropBlob,
    }

    #[repr(C)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IActivateOpVtbl {
        base: IUnknownVtbl,
        get_activate_result:
            unsafe extern "system" fn(*mut c_void, *mut HRESULT, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAudioClientVtbl {
        base: IUnknownVtbl,
        initialize: unsafe extern "system" fn(
            *mut c_void,
            i32,
            u32,
            i64,
            i64,
            *const WaveFormatEx,
            *const GUID,
        ) -> HRESULT,
        get_buffer_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        get_stream_latency: unsafe extern "system" fn(*mut c_void, *mut i64) -> HRESULT,
        get_current_padding: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
        is_format_supported: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const WaveFormatEx,
            *mut *mut WaveFormatEx,
        ) -> HRESULT,
        get_mix_format: unsafe extern "system" fn(*mut c_void, *mut *mut WaveFormatEx) -> HRESULT,
        get_device_period: unsafe extern "system" fn(*mut c_void, *mut i64, *mut i64) -> HRESULT,
        start: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        stop: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        reset: unsafe extern "system" fn(*mut c_void) -> HRESULT,
        set_event_handle: unsafe extern "system" fn(*mut c_void, HANDLE) -> HRESULT,
        get_service:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAudioCaptureClientVtbl {
        base: IUnknownVtbl,
        get_buffer: unsafe extern "system" fn(
            *mut c_void,
            *mut *mut u8,
            *mut u32,
            *mut u32,
            *mut u64,
            *mut u64,
        ) -> HRESULT,
        release_buffer: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
        get_next_packet_size: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    }

    #[repr(C)]
    struct CompletionHandlerVtbl {
        base: IUnknownVtbl,
        activate_completed: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct OwnedEvent {
        handle: isize,
    }

    // SAFETY: Win32 event handles are kernel objects safe to wait/signal/close across threads.
    unsafe impl Send for OwnedEvent {}
    unsafe impl Sync for OwnedEvent {}

    impl OwnedEvent {
        fn raw(&self) -> HANDLE {
            self.handle as HANDLE
        }
    }

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            if self.handle != 0 {
                unsafe { CloseHandle(self.handle as HANDLE) };
            }
        }
    }

    struct CompletionHandler {
        vtbl: *const CompletionHandlerVtbl,
        ref_count: AtomicU32,
        event: Arc<OwnedEvent>,
    }

    unsafe extern "system" fn ch_query_interface(
        this: *mut c_void,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if ppv.is_null() || riid.is_null() {
            return E_NOINTERFACE;
        }
        let iid = unsafe { &*riid };
        if guid_eq(iid, &IID_IUNKNOWN)
            || guid_eq(iid, &IID_IAGILEOBJECT)
            || guid_eq(iid, &IID_COMPLETION_HANDLER)
        {
            unsafe {
                ch_add_ref(this);
                *ppv = this;
            }
            S_OK
        } else {
            unsafe { *ppv = null_mut() };
            E_NOINTERFACE
        }
    }

    unsafe extern "system" fn ch_add_ref(this: *mut c_void) -> u32 {
        let obj = unsafe { &*(this as *const CompletionHandler) };
        obj.ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }

    unsafe extern "system" fn ch_release(this: *mut c_void) -> u32 {
        let obj = unsafe { &*(this as *const CompletionHandler) };
        let prev = obj.ref_count.fetch_sub(1, Ordering::Release);
        if prev == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            unsafe { drop(Box::from_raw(this as *mut CompletionHandler)) };
        }
        prev.saturating_sub(1)
    }

    unsafe extern "system" fn ch_activate_completed(
        this: *mut c_void,
        _operation: *mut c_void,
    ) -> HRESULT {
        let obj = unsafe { &*(this as *const CompletionHandler) };
        unsafe { SetEvent(obj.event.raw()) };
        S_OK
    }

    static COMPLETION_HANDLER_VTBL: CompletionHandlerVtbl = CompletionHandlerVtbl {
        base: IUnknownVtbl {
            query_interface: ch_query_interface,
            add_ref: ch_add_ref,
            release: ch_release,
        },
        activate_completed: ch_activate_completed,
    };

    unsafe fn com_release(ptr: *mut c_void) {
        if !ptr.is_null() {
            let vtbl = unsafe { *(ptr as *const *const IUnknownVtbl) };
            unsafe { ((*vtbl).release)(ptr) };
        }
    }

    type ActivateAudioInterfaceAsyncFn = unsafe extern "system" fn(
        device_interface_path: PCWSTR,
        riid: *const GUID,
        activation_params: *const PropVariantBlob,
        completion_handler: *mut c_void,
        activation_operation: *mut *mut c_void,
    ) -> HRESULT;

    type CoInitializeExFn = unsafe extern "system" fn(*mut c_void, u32) -> HRESULT;
    type CoUninitializeFn = unsafe extern "system" fn();

    pub(super) struct ProcessLoopbackCapture {
        ring: Arc<AudioRing>,
        stop: Arc<AtomicBool>,
        stop_event_raw: isize,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl ProcessLoopbackCapture {
        pub(super) fn open(target_pid: u32, app_name: &str) -> Result<Self> {
            let ring = Arc::new(AudioRing::new(CHANNEL_DEPTH));
            let stop = Arc::new(AtomicBool::new(false));
            let stop_event = unsafe { CreateEventW(null(), 1, 0, null()) };
            if stop_event.is_null() {
                return Err(anyhow!("CreateEventW for stop event failed"));
            }
            let stop_event_raw = stop_event as isize;

            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);
            let ring_t = Arc::clone(&ring);
            let stop_t = Arc::clone(&stop);
            let app = app_name.to_string();

            let thread = std::thread::Builder::new()
                .name("mh-win-proc-loopback".to_string())
                .spawn(move || {
                    capture_thread(target_pid, &app, ring_t, stop_t, stop_event_raw, ready_tx);
                })?;

            match ready_rx.recv_timeout(Duration::from_secs(4)) {
                Ok(Ok(())) => Ok(Self {
                    ring,
                    stop,
                    stop_event_raw,
                    thread: Some(thread),
                }),
                Ok(Err(e)) => {
                    stop.store(true, Ordering::Release);
                    unsafe {
                        SetEvent(stop_event_raw as HANDLE);
                    }
                    let _ = thread.join();
                    unsafe {
                        CloseHandle(stop_event_raw as HANDLE);
                    }
                    Err(e)
                }
                Err(_) => {
                    stop.store(true, Ordering::Release);
                    unsafe {
                        SetEvent(stop_event_raw as HANDLE);
                    }
                    let _ = thread.join();
                    unsafe {
                        CloseHandle(stop_event_raw as HANDLE);
                    }
                    Err(anyhow!("timed out activating WASAPI process loopback"))
                }
            }
        }
    }

    impl Drop for ProcessLoopbackCapture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.ring.close();
            unsafe {
                SetEvent(self.stop_event_raw as HANDLE);
            }
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
            unsafe {
                CloseHandle(self.stop_event_raw as HANDLE);
            }
        }
    }

    #[async_trait]
    impl AudioCapture for ProcessLoopbackCapture {
        async fn next_frame(&mut self) -> Result<Option<AudioFrame>> {
            self.ring.pop().await
        }
    }

    fn capture_thread(
        target_pid: u32,
        _app_name: &str,
        ring: Arc<AudioRing>,
        stop: Arc<AtomicBool>,
        stop_event_raw: isize,
        ready_tx: mpsc::SyncSender<Result<()>>,
    ) {
        unsafe {
            let ole32 = LoadLibraryW(wide_lit("ole32.dll").as_ptr());
            let mmdev = LoadLibraryW(wide_lit("Mmdevapi.dll").as_ptr());
            if ole32.is_null() || mmdev.is_null() {
                let _ = ready_tx.send(Err(anyhow!("failed to load ole32/Mmdevapi")));
                return;
            }
            let Some(co_init_sym) = GetProcAddress(ole32, b"CoInitializeEx\0".as_ptr()) else {
                let _ = ready_tx.send(Err(anyhow!("CoInitializeEx missing")));
                return;
            };
            let co_uninit_sym = GetProcAddress(ole32, b"CoUninitialize\0".as_ptr());
            let Some(act_sym) = GetProcAddress(mmdev, b"ActivateAudioInterfaceAsync\0".as_ptr())
            else {
                let _ = ready_tx.send(Err(anyhow!("ActivateAudioInterfaceAsync missing")));
                return;
            };
            let co_initialize_ex: CoInitializeExFn = std::mem::transmute(co_init_sym);
            let activate_async: ActivateAudioInterfaceAsyncFn = std::mem::transmute(act_sym);

            let hr_com = co_initialize_ex(null_mut(), COINIT_MULTITHREADED);
            let need_co_uninit = hr_com == S_OK || hr_com == S_FALSE;
            if hr_com < 0 && hr_com != RPC_E_CHANGED_MODE {
                let _ = ready_tx.send(Err(anyhow!("CoInitializeEx failed: 0x{hr_com:08x}")));
                return;
            }

            let res = run_capture_com(
                target_pid,
                activate_async,
                &ring,
                &stop,
                stop_event_raw as HANDLE,
                ready_tx,
            );
            if let Err(err) = res {
                ring.set_error(format!("{err:#}"));
            }

            if need_co_uninit {
                if let Some(sym) = co_uninit_sym {
                    let co_uninit: CoUninitializeFn = std::mem::transmute(sym);
                    co_uninit();
                }
            }
        }
    }

    unsafe fn run_capture_com(
        target_pid: u32,
        activate_async: ActivateAudioInterfaceAsyncFn,
        ring: &Arc<AudioRing>,
        stop: &Arc<AtomicBool>,
        stop_event: HANDLE,
        ready_tx: mpsc::SyncSender<Result<()>>,
    ) -> Result<()> {
        let done_handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if done_handle.is_null() {
            let err = anyhow!("CreateEventW failed");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }
        let done_event = Arc::new(OwnedEvent {
            handle: done_handle as isize,
        });

        let handler = Box::into_raw(Box::new(CompletionHandler {
            vtbl: &COMPLETION_HANDLER_VTBL,
            ref_count: AtomicU32::new(1),
            event: Arc::clone(&done_event),
        }));

        let mut act_params = AudioClientActivationParams {
            activation_type: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
            process_loopback_params: AudioClientProcessLoopbackParams {
                target_process_id: target_pid,
                process_loopback_mode: PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
            },
        };
        let prop = PropVariantBlob {
            vt: VT_BLOB,
            w_reserved1: 0,
            w_reserved2: 0,
            w_reserved3: 0,
            blob: PropBlob {
                cb_size: std::mem::size_of::<AudioClientActivationParams>() as u32,
                p_blob_data: (&mut act_params as *mut AudioClientActivationParams).cast::<u8>(),
            },
        };

        let mut op_ptr: *mut c_void = null_mut();
        let hr = unsafe {
            activate_async(
                VAD_PROCESS_LOOPBACK.as_ptr(),
                &IID_IAUDIOCLIENT,
                &prop,
                handler.cast::<c_void>(),
                &mut op_ptr,
            )
        };
        if hr < 0 {
            unsafe {
                ch_release(handler.cast::<c_void>());
            }
            drop(done_event);
            let err = anyhow!("ActivateAudioInterfaceAsync failed: 0x{hr:08x}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let wait_rc = unsafe { WaitForSingleObject(done_event.raw(), 3_000) };
        unsafe {
            ch_release(handler.cast::<c_void>());
        }
        drop(done_event);
        if wait_rc != WAIT_OBJECT_0 || op_ptr.is_null() {
            unsafe { com_release(op_ptr) };
            let err = anyhow!("WASAPI process loopback activation wait failed: {wait_rc}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let mut act_hr: HRESULT = -1;
        let mut client_ptr: *mut c_void = null_mut();
        let op_vtbl = unsafe { *(op_ptr as *const *const IActivateOpVtbl) };
        let hr_res = unsafe { ((*op_vtbl).get_activate_result)(op_ptr, &mut act_hr, &mut client_ptr) };
        unsafe { com_release(op_ptr) };

        if hr_res < 0 || act_hr < 0 || client_ptr.is_null() {
            unsafe { com_release(client_ptr) };
            let err = anyhow!(
                "GetActivateResult failed: op=0x{hr_res:08x} act=0x{act_hr:08x}"
            );
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let client_vtbl = unsafe { *(client_ptr as *const *const IAudioClientVtbl) };
        // Explicitly specify 48 kHz stereo 16-bit PCM: GetMixFormat returns E_NOTIMPL
        // on VAD\Process_Loopback virtual devices.
        let wfx = WaveFormatEx {
            w_format_tag: WAVE_FORMAT_PCM,
            n_channels: 2,
            n_samples_per_sec: 48_000,
            n_avg_bytes_per_sec: 48_000 * 4,
            n_block_align: 4,
            w_bits_per_sample: 16,
            cb_size: 0,
        };
        let hr_init = unsafe {
            ((*client_vtbl).initialize)(
                client_ptr,
                AUDCLNT_SHAREMODE_SHARED,
                AUDIOCLNT_STREAMFLAGS_LOOPBACK | AUDIOCLNT_STREAMFLAGS_EVENTCALLBACK,
                200_000, // 20 ms buffer capacity in 100ns units
                0,
                &wfx,
                null(),
            )
        };
        if hr_init < 0 {
            unsafe { com_release(client_ptr) };
            let err = anyhow!("IAudioClient::Initialize failed: 0x{hr_init:08x}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let audio_event = unsafe { CreateEventW(null(), 0, 0, null()) };
        if audio_event.is_null() {
            unsafe { com_release(client_ptr) };
            let err = anyhow!("CreateEventW for WASAPI samples failed");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }
        let hr_ev = unsafe { ((*client_vtbl).set_event_handle)(client_ptr, audio_event) };
        if hr_ev < 0 {
            unsafe {
                CloseHandle(audio_event);
                com_release(client_ptr);
            }
            let err = anyhow!("IAudioClient::SetEventHandle failed: 0x{hr_ev:08x}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let mut cap_ptr: *mut c_void = null_mut();
        let hr_srv = unsafe {
            ((*client_vtbl).get_service)(client_ptr, &IID_IAUDIOCAPTURECLIENT, &mut cap_ptr)
        };
        if hr_srv < 0 || cap_ptr.is_null() {
            unsafe {
                CloseHandle(audio_event);
                com_release(client_ptr);
            }
            let err = anyhow!("IAudioClient::GetService(IAudioCaptureClient) failed: 0x{hr_srv:08x}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let hr_start = unsafe { ((*client_vtbl).start)(client_ptr) };
        if hr_start < 0 {
            unsafe {
                com_release(cap_ptr);
                CloseHandle(audio_event);
                com_release(client_ptr);
            }
            let err = anyhow!("IAudioClient::Start failed: 0x{hr_start:08x}");
            let _ = ready_tx.send(Err(anyhow!("{err}")));
            return Err(err);
        }

        let _ = ready_tx.send(Ok(()));

        let cap_vtbl = unsafe { *(cap_ptr as *const *const IAudioCaptureClientVtbl) };
        let wait_handles = [stop_event, audio_event];
        let mut loop_err: Option<anyhow::Error> = None;

        while !stop.load(Ordering::Acquire) {
            let rc = unsafe { WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, 100) };
            if rc == WAIT_OBJECT_0 || stop.load(Ordering::Acquire) {
                break;
            }
            loop {
                let mut packet_len: u32 = 0;
                let hr_next = unsafe { ((*cap_vtbl).get_next_packet_size)(cap_ptr, &mut packet_len) };
                if hr_next < 0 {
                    loop_err = Some(anyhow!("GetNextPacketSize failed: 0x{hr_next:08x}"));
                    break;
                }
                if packet_len == 0 {
                    break;
                }

                let mut data_ptr: *mut u8 = null_mut();
                let mut num_frames: u32 = 0;
                let mut flags: u32 = 0;
                let hr_buf = unsafe {
                    ((*cap_vtbl).get_buffer)(
                        cap_ptr,
                        &mut data_ptr,
                        &mut num_frames,
                        &mut flags,
                        null_mut(),
                        null_mut(),
                    )
                };
                if hr_buf < 0 {
                    loop_err = Some(anyhow!("GetBuffer failed: 0x{hr_buf:08x}"));
                    break;
                }

                if num_frames > 0 {
                    let sample_count = (num_frames as usize) * 2;
                    let samples = if (flags & AUDIOCLNT_BUFFERFLAGS_SILENT) != 0 || data_ptr.is_null() {
                        vec![0i16; sample_count]
                    } else {
                        unsafe {
                            std::slice::from_raw_parts(data_ptr as *const i16, sample_count)
                        }
                        .to_vec()
                    };
                    ring.push_drop_oldest(AudioFrame {
                        samples,
                        channels: 2,
                        sample_rate: 48_000,
                    });
                }

                let hr_rel = unsafe { ((*cap_vtbl).release_buffer)(cap_ptr, num_frames) };
                if hr_rel < 0 {
                    loop_err = Some(anyhow!("ReleaseBuffer failed: 0x{hr_rel:08x}"));
                    break;
                }
            }
            if loop_err.is_some() {
                break;
            }
        }

        let _ = CoTaskMemFree; // keeps win32 Com link explicit when used in sibling modules
        unsafe {
            ((*client_vtbl).stop)(client_ptr);
            com_release(cap_ptr);
            CloseHandle(audio_event);
            com_release(client_ptr);
        }

        if let Some(e) = loop_err {
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_gate_matches_windows_10_20348_and_win11() {
        assert!(!supports_process_loopback_version(10, 0, 19_045));
        assert!(!supports_process_loopback_version(10, 0, 20_347));
        assert!(supports_process_loopback_version(10, 0, 20_348));
        assert!(supports_process_loopback_version(10, 0, 22_631));
        assert!(supports_process_loopback_version(11, 0, 1));
    }

    #[test]
    fn exclusion_policy_parses_defaults_disable_and_overrides() {
        let def = VoiceExclusionPolicy::from_raw(None, None);
        assert!(!def.disabled);
        assert!(!def.force_self_exclude);
        assert!(def.apps.contains(&"discord.exe".to_string()));
        assert!(def.apps.contains(&"teams.exe".to_string()));
        assert!(def.apps.contains(&"zoom.exe".to_string()));

        let off = VoiceExclusionPolicy::from_raw(Some("none"), None);
        assert!(off.disabled);

        let off_flag = VoiceExclusionPolicy::from_raw(None, Some("off"));
        assert!(off_flag.disabled);

        let custom = VoiceExclusionPolicy::from_raw(Some("Discord, mumble.exe "), Some("force"));
        assert!(!custom.disabled);
        assert!(custom.force_self_exclude);
        assert_eq!(custom.apps, vec!["discord.exe", "mumble.exe"]);
    }

    #[test]
    fn selects_voice_app_process_tree_root_and_falls_back_cleanly() {
        let policy = VoiceExclusionPolicy::from_raw(None, None);
        let procs = vec![
            ProcessEntry {
                pid: 200,
                parent_pid: 100,
                exe_name: "Discord.exe".into(), // child renderer
            },
            ProcessEntry {
                pid: 100,
                parent_pid: 12,
                exe_name: "discord.exe".into(), // root
            },
            ProcessEntry {
                pid: 300,
                parent_pid: 12,
                exe_name: "zoom.exe".into(),
            },
        ];
        // Picks Discord's tree root (100), not child (200).
        assert_eq!(
            select_exclude_root_pid(&procs, &policy, 999),
            Some((100, "discord.exe".to_string()))
        );

        // When no excluded voice app runs and force is false -> None (fallback to cpal).
        let quiet = vec![ProcessEntry {
            pid: 55,
            parent_pid: 1,
            exe_name: "notepad.exe".into(),
        }];
        assert_eq!(select_exclude_root_pid(&quiet, &policy, 999), None);

        // With force_self_exclude -> picks current PID.
        let forced = VoiceExclusionPolicy::from_raw(None, Some("1"));
        assert_eq!(
            select_exclude_root_pid(&quiet, &forced, 999),
            Some((999, "self".to_string()))
        );
    }
}
