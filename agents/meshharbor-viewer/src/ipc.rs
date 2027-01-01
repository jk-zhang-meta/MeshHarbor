// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Stdin/Stdout JSON-Lines IPC contract (`wave1_api_contracts.md §3`).
//!
//! Security & crash-isolation invariants:
//! - Zero secrets in argv or environment variables. The single-use launch grant
//!   arrives as ONE newline-terminated JSON object on stdin (`<= 64 KiB`).
//! - `ws_token` is wrapped in [`RedactedToken`] (zeroized on drop, never printed).
//! - Stdin stays open as a **parent-death pipe**: EOF immediately cancels the root
//!   [`CancellationToken`] so the viewer tears down and exits within 500 ms.
//! - Stdout is strictly reserved for flushed newline-delimited JSON events (`state`,
//!   `stats`, `error`); all human logs go strictly to stderr.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use meshharbor_id::ObjectId;
use meshharbor_rc_viewer_core::Permissions;
use meshharbor_rc_viewer_core::datachannels::HostInputCaps;
use meshharbor_rc_viewer_core::decode::{GpuDecodeContext, VideoCodec, probe_supported_codecs};
use meshharbor_rc_viewer_core::input_state::EscapeHotkey;
use meshharbor_rc_viewer_core::quic_transport::{PreferredMediaTransport, parse_cert_sha256_hex};
use meshharbor_rc_viewer_core::session::{ViewerState, ViewerStatsSnapshot};
use meshharbor_rc_viewer_core::signaling::{
    InitialResolutionPref, RedactedToken, ViewerSessionConfig, ViewerSessionOptions,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// Frozen IPC launch grant schema version (`wave1_api_contracts.md §3`).
pub const LAUNCH_GRANT_SCHEMA_VERSION: u32 = 1;
/// Hard ceiling on a single stdin IPC line (64 KiB) to prevent OOM from malformed input.
pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

/// Extended native viewer protocol capabilities advertised alongside probed video codecs.
pub const NATIVE_VIEWER_EXT_CAPS: [&str; 4] = [
    "ext:lossless-tiles",
    "ext:dc-fec",
    "ext:frame-telemetry",
    "ext:cursor-clip",
];

const fn default_audio_enabled() -> bool {
    true
}

#[cfg(test)]
thread_local! {
    static DYNAMIC_CODEC_PROBE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Build the pure static baseline `browser_caps` list (H.264 baseline + all native
/// viewer extensions) WITHOUT invoking [`probe_supported_codecs`] or touching any
/// GPU/OS decoder driver (`P1-R3-1`).
///
/// Live hardware/software codec capabilities are probed strictly later via
/// [`ValidatedViewerLaunch::bind_gpu_context`] inside the cancelable off-thread
/// startup/retry worker after the parent-death watcher is installed.
pub fn build_static_baseline_browser_caps() -> Vec<String> {
    let mut caps = Vec::with_capacity(1 + NATIVE_VIEWER_EXT_CAPS.len());
    caps.push(VideoCodec::H264.wire_name().to_string());
    for ext in NATIVE_VIEWER_EXT_CAPS {
        caps.push(ext.to_string());
    }
    caps
}

/// Build the dynamic `browser_caps` capability list for `rc:session.request` by probing
/// actually available hardware/software video decoders for `gpu_ctx` and appending all
/// supported MeshHarbor native viewer extensions.
pub fn build_dynamic_browser_caps(
    gpu_ctx: &GpuDecodeContext,
    preferred_codec: Option<&str>,
) -> Vec<String> {
    #[cfg(test)]
    DYNAMIC_CODEC_PROBE_CALLS.with(|c| c.set(c.get() + 1));

    let probed = probe_supported_codecs(gpu_ctx);
    let mut caps: Vec<String> = Vec::with_capacity(probed.len() + NATIVE_VIEWER_EXT_CAPS.len() + 1);

    if let Some(pref_raw) = preferred_codec
        && let Some(pref_codec) = VideoCodec::from_wire_name(pref_raw)
        && probed.contains(&pref_codec)
    {
        caps.push(pref_codec.wire_name().to_string());
    }

    for codec in &probed {
        let name = codec.wire_name();
        if !caps.iter().any(|c| c.eq_ignore_ascii_case(name)) {
            caps.push(name.to_string());
        }
    }

    if caps.is_empty() {
        caps.push(VideoCodec::H264.wire_name().to_string());
    }

    for ext in NATIVE_VIEWER_EXT_CAPS {
        caps.push(ext.to_string());
    }
    caps
}

/// Resolve the effective `preferred_transport` sent on `rc:session.request`.
///
/// When the launch grant omits `preferred_transport` (or passes `"auto"`) and no pinned
/// HarborFabric QUIC direct endpoint is configured, select the DataChannel video transport
/// matching the probed/preferred decoder (`data-channel-hevc`, `data-channel-vp9-444`, or
/// `data-channel-h264`) so hardware HEVC/VP9 and frontier extensions (`ext:dc-fec`,
/// `ext:lossless-tiles`, `ext:frame-telemetry`) negotiate cleanly over `"video-bytes"` while
/// the SDP video track stays H.264.
pub fn resolve_effective_transport(
    explicit_transport: Option<&str>,
    preferred_codec: Option<&str>,
    chroma_pref: Option<&str>,
    browser_caps: &[String],
    has_quic_direct: bool,
) -> Option<String> {
    let has_cap = |wire: &str| browser_caps.iter().any(|c| c.eq_ignore_ascii_case(wire));
    match explicit_transport.map(str::trim).filter(|s| !s.is_empty()) {
        // Explicit `data-channel-*`, `quic_direct`, or `webrtc` stays verbatim.
        Some(raw) if !raw.eq_ignore_ascii_case("auto") => Some(raw.to_string()),
        // `"auto"` or omitted with a pinned QUIC direct endpoint preserves QUIC-first Auto.
        explicit if has_quic_direct => explicit.map(str::to_string),
        // Zero-flag WebRTC launch: route HEVC / VP9 4:4:4 over `"video-bytes"` DataChannel!
        _ => {
            let wants_444 = chroma_pref.is_some_and(|c| c.trim() == "444");
            if wants_444 && has_cap("vp9") && preferred_codec != Some("h265") {
                return Some("data-channel-vp9-444".to_string());
            }
            match preferred_codec {
                Some("h265") if has_cap("h265") => Some("data-channel-hevc".to_string()),
                Some("vp9") if has_cap("vp9") => Some("data-channel-vp9-444".to_string()),
                Some("h264") => Some("data-channel-h264".to_string()),
                _ => {
                    if has_cap("h265") {
                        Some("data-channel-hevc".to_string())
                    } else if has_cap("vp9") {
                        Some("data-channel-vp9-444".to_string())
                    } else {
                        None
                    }
                }
            }
        }
    }
}

/// Defense-in-depth: WebRTC RTP offers H.264 only (`set_codec_preferences([H264])`).
/// Whenever a WebRTC session will NOT request a `data-channel-*` video transport (and
/// has no pinned QUIC direct endpoint), strip non-H.264 video codecs from `browser_caps`
/// (retaining H.264 + all `ext:*` tokens) so a plain RTP session never negotiates H.265/VP9
/// against an H.264-only SDP offer (`no_common_codec`).
pub fn align_browser_caps_for_transport(
    browser_caps: Vec<String>,
    effective_transport: Option<&str>,
    has_quic_direct: bool,
) -> Vec<String> {
    let uses_dc = effective_transport
        .is_some_and(|t| t.to_ascii_lowercase().starts_with("data-channel"));
    if uses_dc || has_quic_direct {
        return browser_caps;
    }
    let mut out: Vec<String> = browser_caps
        .into_iter()
        .filter(|cap| match VideoCodec::from_wire_name(cap) {
            Some(VideoCodec::H264) | None => true,
            Some(_) => false,
        })
        .collect();
    if !out.iter().any(|c| c.eq_ignore_ascii_case("h264")) {
        out.insert(0, VideoCodec::H264.wire_name().to_string());
    }
    out
}

/// Classify the active decoder tier (`"VramHw"`, `"RamHw"`, or `"RamSw"`) for rich
/// real-machine benchmark telemetry.
pub fn classify_decoder_tier(decoder: &str, zero_copy_active: bool) -> &'static str {
    let lower = decoder.trim().to_ascii_lowercase();
    let is_hw = lower.contains("videotoolbox")
        || lower.contains("d3d11")
        || lower.contains("vaapi")
        || lower.contains("mf-")
        || lower.ends_with("-hw")
        || lower.ends_with("_hw");
    if is_hw && zero_copy_active {
        "VramHw"
    } else if is_hw {
        "RamHw"
    } else {
        "RamSw"
    }
}

/// Return `true` when a pre-connect session/handshake error indicates codec or SDP
/// negotiation incompatibility against an older host (e.g., an older daemon rejecting
/// `data-channel-hevc` or refusing a multi-codec `browser_caps` list against H.264 SDP).
pub fn is_codec_setup_compat_error(code: &str, message: &str) -> bool {
    let code_l = code.trim().to_ascii_lowercase();
    if matches!(code_l.as_str(), "no_common_codec" | "unsupported_codec") {
        return true;
    }
    let msg_l = message.to_ascii_lowercase();
    msg_l.contains("rtpsender created with no codecs")
        || msg_l.contains("no_common_codec")
        || msg_l.contains("no common codec")
}

/// Validated launch bundle ready for native window / GPU presenter initialization and
/// `start_viewer_session_with_options(...)`.
#[derive(Debug, Clone)]
pub struct ValidatedViewerLaunch {
    pub config: ViewerSessionConfig,
    pub options: ViewerSessionOptions,
    pub escape_hotkey: EscapeHotkey,
    pub preferred_codec: Option<String>,
    pub explicit_preferred_transport: Option<String>,
    pub host_input_caps: HostInputCaps,
    pub agent_name: String,
}

impl ValidatedViewerLaunch {
    /// Validate every field of `grant` and convert it into a [`ValidatedViewerLaunch`]
    /// using ONLY pure static baseline capabilities (`H.264` + native viewer extensions)
    /// and `GpuDecodeContext::None` — performing ZERO hardware/software decoder probing
    /// (`P1-R3-1`).
    ///
    /// Live hardware decoder probing (`probe_supported_codecs`) is strictly deferred to
    /// [`Self::bind_gpu_context`], invoked off-thread in the cancelable startup/retry
    /// pipeline only AFTER the parent-death watcher is active.
    pub fn from_grant(grant: &ViewerLaunchGrant) -> Result<Self> {
        if grant.schema_version != LAUNCH_GRANT_SCHEMA_VERSION {
            bail!(
                "unsupported launch grant schema_version {} (expected {LAUNCH_GRANT_SCHEMA_VERSION})",
                grant.schema_version
            );
        }
        if grant.server_url.trim().is_empty() {
            bail!("launch grant server_url must not be empty");
        }
        if grant.ws_token.is_empty() {
            bail!("launch grant ws_token must not be empty");
        }
        let tenant_oid = ObjectId::parse_str(grant.tenant_id.trim())
            .with_context(|| format!("invalid tenant_id {:?}", grant.tenant_id))?;
        let agent_oid = ObjectId::parse_str(grant.agent_id.trim())
            .with_context(|| format!("invalid agent_id {:?}", grant.agent_id))?;

        let share_grant_id = match grant
            .share_grant_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let oid = ObjectId::parse_str(raw)
                    .with_context(|| format!("invalid share_grant_id {raw:?}"))?;
                Some(oid.to_hex())
            }
            None => None,
        };

        let mut permissions = Permissions::from_wire_names(&grant.permissions)
            .with_context(|| format!("invalid permissions wire string {:?}", grant.permissions))?;
        if !permissions.contains(Permissions::VIEW) {
            bail!("launch grant permissions must include VIEW");
        }
        if grant.is_cross_account {
            // Defense-in-depth: cross-account superadmin sessions NEVER share clipboard!
            permissions.remove(Permissions::CLIPBOARD);
        }

        let ws_cookie_header = match grant.ws_cookie_header.as_ref() {
            Some(tok) if !tok.is_empty() => {
                let raw = tok.as_str().trim();
                if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
                    bail!("ws_cookie_header contains forbidden control characters");
                }
                Some(RedactedToken::new(raw.to_string()))
            }
            _ => None,
        };

        let quic_auth_token = match grant.quic_auth_token.as_ref() {
            Some(tok) if !tok.is_empty() => {
                let raw = tok.as_str().trim();
                if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
                    bail!("quic_auth_token contains forbidden control characters");
                }
                Some(RedactedToken::new(raw.to_string()))
            }
            _ => None,
        };

        let preferred_codec = match grant
            .preferred_codec
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let codec = VideoCodec::from_wire_name(raw)
                    .ok_or_else(|| anyhow::anyhow!("invalid preferred_codec {raw:?}"))?;
                Some(codec.wire_name().to_string())
            }
            None => None,
        };

        let chroma_pref = match grant
            .chroma_pref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => match raw {
                "420" | "444" => Some(raw.to_string()),
                _ => bail!("invalid chroma_pref {raw:?} (expected \"420\" or \"444\")"),
            },
            None => None,
        };

        let escape_hotkey = match grant
            .escape_hotkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(spec) => EscapeHotkey::parse(spec)
                .map_err(|e| anyhow::anyhow!("invalid escape_hotkey: {e}"))?,
            None => EscapeHotkey::default(),
        };

        let quic_endpoint = match grant
            .quic_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let parsed: std::net::SocketAddr = raw
                    .parse()
                    .with_context(|| format!("invalid quic_endpoint {raw:?}"))?;
                Some(parsed.to_string())
            }
            None => None,
        };

        let quic_cert_sha256 = match grant
            .quic_cert_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let digest = parse_cert_sha256_hex(raw)
                    .map_err(|e| anyhow::anyhow!("invalid quic_cert_sha256: {e}"))?;
                Some(digest.iter().map(|b| format!("{b:02x}")).collect::<String>())
            }
            None => None,
        };

        let explicit_preferred_transport = match grant
            .preferred_transport
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if raw.to_ascii_lowercase().starts_with("data-channel") {
                    Some(raw.to_string())
                } else {
                    let parsed = PreferredMediaTransport::parse(raw)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    if parsed == PreferredMediaTransport::QuicDirect
                        && (quic_endpoint.is_none() || quic_cert_sha256.is_none())
                    {
                        bail!(
                            "preferred_transport=\"quic_direct\" requires both quic_endpoint and quic_cert_sha256"
                        );
                    }
                    Some(parsed.wire_name().to_string())
                }
            }
            None => None,
        };

        let host_input_caps = HostInputCaps::from_wire_caps(&grant.host_caps);

        // P1-R3-1: Pure static baseline caps — NEVER call `probe_supported_codecs` during
        // grant validation before the parent-death pipe watcher is installed!
        let baseline_caps = build_static_baseline_browser_caps();
        let has_quic_direct = quic_endpoint.is_some() && quic_cert_sha256.is_some();
        let preferred_transport = resolve_effective_transport(
            explicit_preferred_transport.as_deref(),
            preferred_codec.as_deref(),
            chroma_pref.as_deref(),
            &baseline_caps,
            has_quic_direct,
        );
        let browser_caps = align_browser_caps_for_transport(
            baseline_caps,
            preferred_transport.as_deref(),
            has_quic_direct,
        );

        let config = ViewerSessionConfig {
            server_url: grant.server_url.trim().to_string(),
            ws_token: grant.ws_token.clone(),
            tenant_id: tenant_oid.to_hex(),
            agent_id: agent_oid.to_hex(),
            share_grant_id,
            permissions,
            audio_enabled: grant.audio_enabled,
            browser_caps,
            preferred_transport,
            quic_endpoint,
            quic_cert_sha256,
            chroma_pref,
            chunk_framing: Some(true),
            initial_resolution: grant.initial_resolution.as_ref().map(|r| r.normalized()),
        };

        let options = ViewerSessionOptions {
            ws_cookie_header,
            quic_auth_token,
            is_cross_account: grant.is_cross_account,
            gpu_context: GpuDecodeContext::None,
            host_input_caps,
        };

        Ok(Self {
            config,
            options,
            escape_hotkey,
            preferred_codec,
            explicit_preferred_transport,
            host_input_caps,
            agent_name: grant.agent_name.clone(),
        })
    }

    /// Inject the presenter's [`GpuDecodeContext`] BEFORE opening the viewer session so
    /// hardware decoders emit zero-copy VRAM surfaces AND `browser_caps` +
    /// `preferred_transport` reflect the live GPU device's probed codecs consistently.
    pub fn bind_gpu_context(&mut self, gpu_ctx: GpuDecodeContext) {
        let probed_caps = build_dynamic_browser_caps(&gpu_ctx, self.preferred_codec.as_deref());
        let has_quic_direct =
            self.config.quic_endpoint.is_some() && self.config.quic_cert_sha256.is_some();
        let effective_transport = resolve_effective_transport(
            self.explicit_preferred_transport.as_deref(),
            self.preferred_codec.as_deref(),
            self.config.chroma_pref.as_deref(),
            &probed_caps,
            has_quic_direct,
        );
        self.config.browser_caps = align_browser_caps_for_transport(
            probed_caps,
            effective_transport.as_deref(),
            has_quic_direct,
        );
        self.config.preferred_transport = effective_transport;
        self.options.gpu_context = gpu_ctx;
    }

    /// Update ONLY the stored `gpu_context` handle without running synchronous decoder
    /// capability probing (`P1-R2-2`). Safe to call on the native UI event loop.
    pub fn set_gpu_context_only(&mut self, gpu_ctx: GpuDecodeContext) {
        self.options.gpu_context = gpu_ctx;
    }

    /// Downgrade an implicit zero-flag DataChannel/multi-codec launch to an H.264-only
    /// RTP compatibility launch for a single bounded retry against older hosts (`P1-3`).
    ///
    /// Returns `true` iff the launch was actually downgraded. Explicit user overrides
    /// (`preferred_codec`, non-`"auto"` `explicit_preferred_transport`, or pinned QUIC
    /// direct endpoints) are NEVER silently rewritten.
    pub fn downgrade_to_h264_rtp_compat(&mut self) -> bool {
        let has_quic_direct =
            self.config.quic_endpoint.is_some() && self.config.quic_cert_sha256.is_some();
        if has_quic_direct || self.preferred_codec.is_some() {
            return false;
        }
        let explicit_non_auto = self
            .explicit_preferred_transport
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|raw| !raw.eq_ignore_ascii_case("auto"));
        if explicit_non_auto {
            return false;
        }

        let currently_dc = self
            .config
            .preferred_transport
            .as_deref()
            .is_some_and(|t| t.to_ascii_lowercase().starts_with("data-channel"));
        let has_non_h264 = self.config.browser_caps.iter().any(|c| {
            matches!(
                VideoCodec::from_wire_name(c),
                Some(codec) if codec != VideoCodec::H264
            )
        });
        if !currently_dc && !has_non_h264 {
            return false;
        }

        self.config.preferred_transport = None;
        self.config.chroma_pref = None;
        let prev_caps = std::mem::take(&mut self.config.browser_caps);
        self.config.browser_caps = align_browser_caps_for_transport(prev_caps, None, false);
        true
    }
}

/// Single-use launch grant written on stdin by `meshharbor-desktop`.
#[derive(Debug, Clone, Deserialize)]
pub struct ViewerLaunchGrant {
    pub schema_version: u32,
    pub server_url: String,
    pub ws_token: RedactedToken,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    #[serde(default)]
    pub share_grant_id: Option<String>,
    pub permissions: String,
    /// Optional `Cookie:` header for cross-account superadmin WS upgrade (redacted & zeroized).
    #[serde(default)]
    pub ws_cookie_header: Option<RedactedToken>,
    /// Optional HarborFabric QUIC direct auth token sent as `quic:auth` (redacted & zeroized).
    #[serde(default)]
    pub quic_auth_token: Option<RedactedToken>,
    /// Defense-in-depth cross-account superadmin flag (unconditionally strips `CLIPBOARD`).
    #[serde(default)]
    pub is_cross_account: bool,
    /// Enable remote Opus audio playback (defaults to `true` in MeshHarbor 9.6.0).
    #[serde(default = "default_audio_enabled")]
    pub audio_enabled: bool,
    /// Optional preferred video codec (`"h264"`, `"h265"`, `"vp9"`).
    #[serde(default)]
    pub preferred_codec: Option<String>,
    /// Optional chroma subsampling preference (`"420"` or `"444"`).
    #[serde(default)]
    pub chroma_pref: Option<String>,
    /// Optional host input capability hints (`["sas", "mouse-rel"]`).
    #[serde(default)]
    pub host_caps: Vec<String>,
    #[serde(default)]
    pub initial_resolution: Option<InitialResolutionPref>,
    #[serde(default)]
    pub escape_hotkey: Option<String>,
    /// Optional direct HarborFabric QUIC endpoint (`ip:port`).
    #[serde(default)]
    pub quic_endpoint: Option<String>,
    /// Optional 64-hex pinned SHA-256 certificate fingerprint for `quic_endpoint`.
    #[serde(default)]
    pub quic_cert_sha256: Option<String>,
    /// Optional transport policy: `"auto"` | `"quic_direct"` | `"webrtc"`.
    #[serde(default)]
    pub preferred_transport: Option<String>,
}

impl ViewerLaunchGrant {
    /// Validate every field of the launch grant and convert it into a validated
    /// [`ViewerSessionConfig`] + [`EscapeHotkey`] without hardware decoder probing
    /// (compatibility helper).
    #[allow(dead_code)]
    pub fn validate_and_into_session_config(&self) -> Result<(ViewerSessionConfig, EscapeHotkey)> {
        let launch = ValidatedViewerLaunch::from_grant(self)?;
        Ok((launch.config, launch.escape_hotkey))
    }
}

/// Optional follow-up control message sent by the parent on the open stdin pipe.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ParentControlCmd {
    Shutdown,
    RequestKeyframe,
}

/// Structured stdout JSON-line events emitted by `meshharbor-viewer`
/// (`wave1_api_contracts.md §3`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ViewerStdoutEvent {
    State {
        state: String,
        detail: String,
    },
    Stats {
        codec: String,
        decoder: String,
        #[serde(default)]
        tier: String,
        transport: String,
        fps: f64,
        rtt_ms: f64,
        width: u32,
        height: u32,
        yuvj_normalized: bool,
        #[serde(default)]
        zero_copy_frames: u64,
        #[serde(default)]
        audio_underruns: u64,
        #[serde(default)]
        capture_ms: Option<f64>,
        #[serde(default)]
        encode_ms: Option<f64>,
        #[serde(default)]
        network_ms: Option<f64>,
        #[serde(default)]
        decode_ms: Option<f64>,
        #[serde(default)]
        present_ms: Option<f64>,
    },
    Error {
        code: String,
        message: String,
    },
}

impl ViewerStdoutEvent {
    pub fn state(state: ViewerState, detail: impl Into<String>) -> Self {
        Self::State {
            state: state.wire_name().to_string(),
            detail: detail.into(),
        }
    }

    #[allow(dead_code)]
    pub fn from_stats(s: &ViewerStatsSnapshot) -> Self {
        Self::from_stats_with_present(s, s.present_ms)
    }

    pub fn from_stats_with_present(s: &ViewerStatsSnapshot, present_ms: Option<f64>) -> Self {
        let tier = classify_decoder_tier(&s.decoder, false);
        Self::from_stats_rich(s, present_ms, tier, 0, 0)
    }

    pub fn from_stats_rich(
        s: &ViewerStatsSnapshot,
        present_ms: Option<f64>,
        tier: &str,
        zero_copy_frames: u64,
        audio_underruns: u64,
    ) -> Self {
        Self::Stats {
            codec: s.codec.clone(),
            decoder: s.decoder.clone(),
            tier: tier.to_string(),
            transport: s.transport.clone(),
            fps: s.fps,
            rtt_ms: s.rtt_ms,
            width: s.width,
            height: s.height,
            yuvj_normalized: s.yuvj_normalized,
            zero_copy_frames,
            audio_underruns,
            capture_ms: s.capture_ms,
            encode_ms: s.encode_ms,
            network_ms: s.network_ms,
            decode_ms: s.decode_ms,
            present_ms: present_ms.or(s.present_ms),
        }
    }

    pub fn error(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Error {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded wait for final stdout JSON-lines flush on exit.
/// Strictly combined with `SHUTDOWN_TOTAL_DEADLINE` (350 ms): `350 + 100 = 450 ms <= 500 ms`
/// parent-death SLA with ZERO duplicated flush passes (R5-P1-13).
pub const STDOUT_FINAL_FLUSH_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_QUEUED_LIFECYCLE_STDOUT_LINES: usize = 64;

struct QueuedStdoutLine {
    is_terminal: bool,
    is_closed: bool,
    line: String,
}

struct StdoutQueueState {
    /// Reliable lifecycle/error lines prioritized ahead of periodic stats.
    lifecycle: VecDeque<QueuedStdoutLine>,
    /// Single-slot coalesced latest stats line (never accumulates unboundedly).
    latest_stats: Option<String>,
    writing: bool,
    closed: bool,
    finished: bool,
    io_error: Option<String>,
}

struct StdoutEmitterInner {
    state: StdMutex<StdoutQueueState>,
    cvar: Condvar,
    /// Set ONLY after a `ViewerState::Closed` JSON line has been enqueued (used strictly
    /// to avoid emitting a duplicate fallback `Closed` before flushing).
    enqueued_closed: AtomicBool,
    /// Set ONLY by the background writer thread AFTER `write_all` AND `flush` both
    /// succeed for a `ViewerState::Closed` line (R5-P1-13).
    emitted_closed: AtomicBool,
}

/// Non-blocking JSON-lines stdout emitter backed by a dedicated bounded background
/// writer thread so a slow or full parent stdout pipe NEVER stalls the native UI
/// event loop (P2 #18), while prioritizing terminal `Error`/`Closed` events, confirming
/// write + flush of terminal `Closed`, and propagating write/flush/timeout errors (R5-P1-13).
#[derive(Clone)]
pub struct StdoutEmitter {
    inner: Arc<StdoutEmitterInner>,
}

impl StdoutEmitter {
    pub fn stdout() -> Self {
        Self::from_writer_inner(std::io::stdout())
    }

    #[cfg(test)]
    pub fn from_writer<W: Write + Send + 'static>(w: W) -> Self {
        Self::from_writer_inner(w)
    }

    fn from_writer_inner<W: Write + Send + 'static>(mut writer: W) -> Self {
        let inner = Arc::new(StdoutEmitterInner {
            state: StdMutex::new(StdoutQueueState {
                lifecycle: VecDeque::with_capacity(MAX_QUEUED_LIFECYCLE_STDOUT_LINES),
                latest_stats: None,
                writing: false,
                closed: false,
                finished: false,
                io_error: None,
            }),
            cvar: Condvar::new(),
            enqueued_closed: AtomicBool::new(false),
            emitted_closed: AtomicBool::new(false),
        });
        let bg = inner.clone();
        if let Err(spawn_err) = std::thread::Builder::new()
            .name("mh-viewer-stdout".to_string())
            .spawn(move || {
                loop {
                    let next_item = {
                        let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.writing = false;
                        // Notify any waiter observing drained queue.
                        if st.lifecycle.is_empty() && st.latest_stats.is_none() {
                            bg.cvar.notify_all();
                        }
                        loop {
                            if let Some(item) = st.lifecycle.pop_front() {
                                st.writing = true;
                                break Some((item.is_closed, item.line));
                            }
                            if let Some(stats_line) = st.latest_stats.take() {
                                st.writing = true;
                                break Some((false, stats_line));
                            }
                            if st.closed {
                                st.finished = true;
                                bg.cvar.notify_all();
                                break None;
                            }
                            st = bg.cvar.wait(st).unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some((is_closed, line)) = next_item else {
                        break;
                    };
                    let write_res = writer
                        .write_all(line.as_bytes())
                        .and_then(|()| writer.flush());
                    match write_res {
                        Ok(()) => {
                            if is_closed {
                                bg.emitted_closed.store(true, Ordering::Release);
                            }
                        }
                        Err(e) => {
                            let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                            if st.io_error.is_none() {
                                st.io_error = Some(e.to_string());
                            }
                        }
                    }
                }
            })
        {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.io_error = Some(format!("failed to spawn stdout writer thread: {spawn_err}"));
            st.finished = true;
        }
        Self { inner }
    }

    /// True once a `ViewerStdoutEvent::State { state: "closed", .. }` has been enqueued
    /// (does NOT imply write/flush confirmation; use [`Self::has_emitted_closed`] after
    /// [`Self::finish_and_flush`] for confirmed delivery).
    pub fn has_queued_closed(&self) -> bool {
        self.inner.enqueued_closed.load(Ordering::Acquire)
    }

    /// True ONLY AFTER the background writer thread has confirmed successful `write_all`
    /// AND `flush` of a `ViewerStdoutEvent::State { state: "closed", .. }` line (R5-P1-13).
    pub fn has_emitted_closed(&self) -> bool {
        self.inner.emitted_closed.load(Ordering::Acquire)
    }

    /// Non-blocking enqueue of a JSON-lines stdout event (NEVER blocks on pipe I/O!).
    pub fn emit(&self, ev: &ViewerStdoutEvent) {
        let Ok(mut line) = serde_json::to_string(ev) else {
            return;
        };
        line.push('\n');

        let is_stats = matches!(ev, ViewerStdoutEvent::Stats { .. });
        let is_closed = matches!(
            ev,
            ViewerStdoutEvent::State { state, .. } if state == ViewerState::Closed.wire_name()
        );
        let is_terminal = is_closed || matches!(ev, ViewerStdoutEvent::Error { .. });

        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.closed {
            return;
        }
        if is_closed {
            self.inner.enqueued_closed.store(true, Ordering::Release);
        }
        if is_stats {
            // Single-slot O(1) coalescing for periodic stats.
            st.latest_stats = Some(line);
        } else {
            if st.lifecycle.len() >= MAX_QUEUED_LIFECYCLE_STDOUT_LINES {
                // Evict oldest non-terminal state transition first so Errors & Closed are preserved!
                if let Some(pos) = st.lifecycle.iter().position(|item| !item.is_terminal) {
                    st.lifecycle.remove(pos);
                } else {
                    st.lifecycle.pop_front();
                }
            }
            st.lifecycle.push_back(QueuedStdoutLine {
                is_terminal,
                is_closed,
                line,
            });
        }
        self.inner.cvar.notify_all();
    }

    /// Wait up to `timeout` for all currently queued stdout lines to be written and flushed.
    #[cfg(test)]
    pub fn flush(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.finished && (st.writing || !st.lifecycle.is_empty() || st.latest_stats.is_some())
        {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next_st, wait_res) = self
                .inner
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
            if wait_res.timed_out() {
                break;
            }
        }
    }

    /// Signal the background stdout writer to drain remaining queued events and stop,
    /// waiting strictly up to `timeout` and propagating any write, flush, or timeout
    /// error instead of silently reporting success (R5-P1-13).
    pub fn finish_and_flush(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        self.inner.cvar.notify_all();
        while !st.finished {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                bail!(
                    "stdout emitter did not finish flush within {:?} (closed_confirmed={})",
                    timeout,
                    self.inner.emitted_closed.load(Ordering::Acquire)
                );
            };
            let (next_st, wait_res) = self
                .inner
                .cvar
                .wait_timeout(st, rem)
                .unwrap_or_else(|e| e.into_inner());
            st = next_st;
            if wait_res.timed_out() && !st.finished {
                bail!(
                    "stdout emitter did not finish flush within {:?} (closed_confirmed={})",
                    timeout,
                    self.inner.emitted_closed.load(Ordering::Acquire)
                );
            }
        }
        if let Some(ref err) = st.io_error {
            bail!("stdout emitter write/flush failed: {err}");
        }
        Ok(())
    }
}

/// Read ONE bounded newline-terminated JSON line from `reader` (max 64 KiB).
///
/// Strictly requires a terminating `\n` so truncated/unterminated final lines at
/// EOF are rejected fail-closed instead of executed as valid grants or commands.
pub fn read_bounded_line<R: BufRead>(reader: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((MAX_IPC_LINE_BYTES as u64) + 1);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_IPC_LINE_BYTES {
        bail!("stdin IPC line exceeded {MAX_IPC_LINE_BYTES} B limit");
    }
    if !buf.ends_with(b"\n") {
        bail!("stdin IPC line reached EOF before terminating newline");
    }
    let s = String::from_utf8(buf).context("stdin IPC line is not valid UTF-8")?;
    Ok(Some(s))
}

/// Parse the initial [`ViewerLaunchGrant`] from the first line of `reader`.
pub fn read_launch_grant<R: BufRead>(reader: &mut R) -> Result<ViewerLaunchGrant> {
    let Some(line) = read_bounded_line(reader)? else {
        bail!("stdin reached EOF before launch grant JSON line was received");
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("empty launch grant line on stdin");
    }
    let grant: ViewerLaunchGrant =
        serde_json::from_str(trimmed).context("failed to parse ViewerLaunchGrant JSON")?;
    Ok(grant)
}

/// Spawn a dedicated blocking OS thread keeping stdin open as a parent-death pipe.
///
/// The moment stdin hits EOF (parent crashed or closed its write end), returns an I/O
/// error, or receives `{"cmd":"shutdown"}`, `cancel` is triggered immediately so the
/// viewer terminates cleanly well within the 500 ms SLA.
pub fn spawn_parent_death_watcher<R: Read + Send + 'static>(
    mut reader: BufReader<R>,
    cancel: CancellationToken,
    on_control: Option<Arc<dyn Fn(ParentControlCmd) + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("mh-viewer-parent-pipe".to_string())
        .spawn(move || {
            loop {
                match read_bounded_line(&mut reader) {
                    Ok(None) => {
                        // Parent closed stdin pipe / died -> immediate clean shutdown!
                        cancel.cancel();
                        break;
                    }
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(cmd) = serde_json::from_str::<ParentControlCmd>(trimmed) {
                            let is_shutdown = matches!(cmd, ParentControlCmd::Shutdown);
                            if let Some(cb) = &on_control {
                                (cb)(cmd);
                            }
                            if is_shutdown {
                                cancel.cancel();
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        cancel.cancel();
                        break;
                    }
                }
            }
        })
        .expect("spawn parent-death stdin watcher thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn grant_parses_exact_wave1_api_contract_schema_and_redacts_token() {
        let raw = r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"secret-session-tok-999","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"Algorithm","share_grant_id":null,"permissions":"VIEW | INPUT | CLIPBOARD | FILES","audio_enabled":false,"initial_resolution":{"mode":"fit","max_w":1920,"max_h":1080},"escape_hotkey":"Ctrl+Alt+Shift+Q"}
"#;
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes()));
        let grant = read_launch_grant(&mut reader).expect("parse grant");
        assert!(!format!("{grant:?}").contains("secret-session-tok-999"));

        let (cfg, hotkey) = grant.validate_and_into_session_config().expect("valid grant");
        assert_eq!(cfg.agent_id, "65f100000000000000000002");
        assert_eq!(
            cfg.permissions,
            Permissions::VIEW | Permissions::INPUT | Permissions::CLIPBOARD | Permissions::FILES
        );
        assert_eq!(hotkey.hid_code, 20); // 'Q'
    }

    #[test]
    fn grant_rejects_wrong_schema_version_or_missing_view_permission() {
        let bad_ver = r#"{"schema_version":2,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}
"#;
        let mut r = BufReader::new(Cursor::new(bad_ver.as_bytes()));
        let g = read_launch_grant(&mut r).unwrap();
        assert!(g.validate_and_into_session_config().is_err());
    }

    #[test]
    fn stdout_events_serialize_exact_contract_fields() {
        let state_json =
            serde_json::to_string(&ViewerStdoutEvent::state(ViewerState::Connected, "webrtc_ok"))
                .unwrap();
        let sv: serde_json::Value = serde_json::from_str(&state_json).unwrap();
        assert_eq!(sv["event"], "state");
        assert_eq!(sv["state"], "connected");
        assert_eq!(sv["detail"], "webrtc_ok");

        let stats_json = serde_json::to_string(&ViewerStdoutEvent::Stats {
            codec: "h264".into(),
            decoder: "ffmpeg_sw".into(),
            tier: "RamSw".into(),
            transport: "quic_direct".into(),
            fps: 60.0,
            rtt_ms: 14.2,
            width: 1920,
            height: 1080,
            yuvj_normalized: true,
            zero_copy_frames: 0,
            audio_underruns: 0,
            capture_ms: None,
            encode_ms: Some(2.1),
            network_ms: Some(7.1),
            decode_ms: Some(1.4),
            present_ms: Some(0.8),
        })
        .unwrap();
        let stv: serde_json::Value = serde_json::from_str(&stats_json).unwrap();
        assert_eq!(stv["event"], "stats");
        assert_eq!(stv["codec"], "h264");
        assert_eq!(stv["decoder"], "ffmpeg_sw");
        assert_eq!(stv["tier"], "RamSw");
        assert_eq!(stv["transport"], "quic_direct");
        assert_eq!(stv["yuvj_normalized"], true);
        assert_eq!(stv["zero_copy_frames"], 0);
        assert_eq!(stv["audio_underruns"], 0);
        assert_eq!(stv["encode_ms"], 2.1);
        assert_eq!(stv["network_ms"], 7.1);
        assert_eq!(stv["decode_ms"], 1.4);
        assert_eq!(stv["present_ms"], 0.8);

        let err_json =
            serde_json::to_string(&ViewerStdoutEvent::error("auth_failed", "token expired"))
                .unwrap();
        let ev: serde_json::Value = serde_json::from_str(&err_json).unwrap();
        assert_eq!(ev["event"], "error");
        assert_eq!(ev["code"], "auth_failed");
        assert_eq!(ev["message"], "token expired");

        // Verify StdoutEmitter emits flushed newline-delimited JSON and tracks Closed.
        let shared = Arc::new(parking_lot::Mutex::new(Vec::<u8>::new()));
        struct SharedBuf(Arc<parking_lot::Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StdoutEmitter::from_writer(SharedBuf(shared.clone()));
        assert!(!emitter.has_emitted_closed());
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Connecting, "init"));
        emitter.flush(Duration::from_millis(500));
        let written = String::from_utf8(shared.lock().clone()).unwrap();
        assert!(written.ends_with('\n'));
        let parsed: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
        assert_eq!(parsed["event"], "state");
        assert_eq!(parsed["state"], "connecting");
        emitter.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        emitter
            .finish_and_flush(Duration::from_millis(500))
            .expect("flush must confirm Closed delivery");
        assert!(emitter.has_emitted_closed());
    }

    #[test]
    fn stdout_emitter_never_blocks_caller_when_pipe_writer_stalls() {
        // P2 #18 regression test!
        struct SlowPipeWriter;
        impl Write for SlowPipeWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(250));
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let emitter = StdoutEmitter::from_writer(SlowPipeWriter);
        let t0 = Instant::now();
        for i in 0..20 {
            emitter.emit(&ViewerStdoutEvent::state(
                ViewerState::Connected,
                format!("tick-{i}"),
            ));
        }
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "StdoutEmitter::emit must not block UI thread on slow pipe (took {:?})",
            t0.elapsed()
        );
    }

    #[test]
    fn grant_validates_quic_direct_fields_and_rejects_incomplete_or_bad_pin() {
        let valid_quic = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","quic_cert_sha256":"sha256:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99","preferred_transport":"quic_direct"}
"#;
        let mut r = BufReader::new(Cursor::new(valid_quic.as_bytes()));
        let g = read_launch_grant(&mut r).unwrap();
        let (cfg, _) = g.validate_and_into_session_config().expect("valid quic_direct grant");
        assert_eq!(cfg.quic_endpoint.as_deref(), Some("100.64.0.9:4433"));
        assert_eq!(cfg.preferred_transport.as_deref(), Some("quic_direct"));
        assert_eq!(cfg.quic_cert_sha256.as_deref().unwrap().len(), 64);

        let missing_pin = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","preferred_transport":"quic_direct"}
"#;
        let mut r2 = BufReader::new(Cursor::new(missing_pin.as_bytes()));
        assert!(
            read_launch_grant(&mut r2)
                .unwrap()
                .validate_and_into_session_config()
                .is_err()
        );

        let bad_pin = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW","quic_endpoint":"100.64.0.9:4433","quic_cert_sha256":"not-hex","preferred_transport":"auto"}
"#;
        let mut r3 = BufReader::new(Cursor::new(bad_pin.as_bytes()));
        assert!(
            read_launch_grant(&mut r3)
                .unwrap()
                .validate_and_into_session_config()
                .is_err()
        );
    }

    #[test]
    fn ipc_rejects_unterminated_final_line_for_grants_and_commands() {
        // Valid JSON launch grant MISSING terminating '\n' must be rejected!
        let unterminated_grant = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}"#;
        let mut r = BufReader::new(Cursor::new(unterminated_grant.as_bytes()));
        assert!(
            read_launch_grant(&mut r).is_err(),
            "launch grant without terminating newline must be rejected"
        );

        // Parent control watcher must ignore unterminated final command and cancel cleanly.
        let received = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
        let rec_clone = received.clone();
        let cancel = CancellationToken::new();
        let input = b"{\"cmd\":\"request_keyframe\"}\n{\"cmd\":\"request_keyframe\"}";
        spawn_parent_death_watcher(
            BufReader::new(Cursor::new(&input[..])),
            cancel.clone(),
            Some(Arc::new(move |cmd| {
                rec_clone.lock().push(format!("{cmd:?}"));
            })),
        );

        let start = std::time::Instant::now();
        while !cancel.is_cancelled() && start.elapsed() < std::time::Duration::from_secs(1) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(cancel.is_cancelled());
        // Only the first newline-terminated command may execute; the second unterminated one MUST NOT!
        assert_eq!(received.lock().len(), 1);
    }

    #[test]
    fn r5_p1_13_stdout_emitter_confirms_closed_only_after_write_and_flush_and_propagates_errors() {
        use meshharbor_rc_viewer_core::session::SHUTDOWN_TOTAL_DEADLINE;

        // 1. Combined shutdown + single stdout flush budget stays strictly <= 450 ms (< 500 ms SLA).
        assert!(
            SHUTDOWN_TOTAL_DEADLINE + STDOUT_FINAL_FLUSH_TIMEOUT <= Duration::from_millis(450),
            "combined shutdown + flush budget must fit cleanly inside 500 ms parent-death SLA"
        );

        // 2. Failing `write` must leave `has_emitted_closed() == false` and fail `finish_and_flush`.
        struct BrokenWrite;
        impl Write for BrokenWrite {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken stdout pipe",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let broken_w = StdoutEmitter::from_writer(BrokenWrite);
        broken_w.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        assert!(broken_w.has_queued_closed());
        assert!(
            broken_w
                .finish_and_flush(Duration::from_millis(200))
                .is_err(),
            "R5-P1-13: write failure must be propagated by finish_and_flush()"
        );
        assert!(
            !broken_w.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false when write fails"
        );

        // 3. Failing `flush` must ALSO leave `has_emitted_closed() == false` and fail `finish_and_flush`.
        struct BrokenFlush;
        impl Write for BrokenFlush {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "flush failed",
                ))
            }
        }
        let broken_f = StdoutEmitter::from_writer(BrokenFlush);
        broken_f.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        assert!(
            broken_f
                .finish_and_flush(Duration::from_millis(200))
                .is_err(),
            "R5-P1-13: flush failure must be propagated by finish_and_flush()"
        );
        assert!(
            !broken_f.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false when flush fails"
        );

        // 4. Wedged/blocking writer must fail `finish_and_flush` with timeout and keep
        //    `has_emitted_closed() == false`.
        struct WedgedWriter;
        impl Write for WedgedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                std::thread::sleep(Duration::from_millis(300));
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let wedged = StdoutEmitter::from_writer(WedgedWriter);
        wedged.emit(&ViewerStdoutEvent::state(ViewerState::Closed, "done"));
        let t0 = Instant::now();
        assert!(
            wedged.finish_and_flush(Duration::from_millis(40)).is_err(),
            "R5-P1-13: timed-out flush must return Err instead of silent Ok"
        );
        assert!(t0.elapsed() < Duration::from_millis(150));
        assert!(
            !wedged.has_emitted_closed(),
            "R5-P1-13: emitted_closed must remain false before writer confirms flush"
        );
    }

    #[test]
    fn grant_960_redacts_secrets_strips_cross_account_clipboard_and_builds_dynamic_caps() {
        let cookie_secret = "mh_session=super-secret-admin-cookie-xyz";
        let quic_secret = "quic-direct-secret-token-777";
        let raw = format!(
            "{{\"schema_version\":1,\"server_url\":\"https://www.itachi.fans/meshharbor\",\"ws_token\":\"ws-secret-111\",\"ws_cookie_header\":\"{cookie_secret}\",\"quic_auth_token\":\"{quic_secret}\",\"is_cross_account\":true,\"preferred_codec\":\"h265\",\"chroma_pref\":\"444\",\"host_caps\":[\"sas\",\"mouse-rel\"],\"tenant_id\":\"65f100000000000000000001\",\"agent_id\":\"65f100000000000000000002\",\"agent_name\":\"Algorithm\",\"permissions\":\"VIEW | INPUT | CLIPBOARD | FILES | PRIVACY\"}}\n"
        );
        let mut r = BufReader::new(Cursor::new(raw.as_bytes()));
        let grant = read_launch_grant(&mut r).expect("parse 9.6.0 grant");

        // Zero secrets in Debug output!
        let dbg_grant = format!("{grant:?}");
        assert!(!dbg_grant.contains("ws-secret-111"));
        assert!(!dbg_grant.contains(cookie_secret));
        assert!(!dbg_grant.contains(quic_secret));

        // Default audio_enabled == true when omitted!
        assert!(grant.audio_enabled);

        let mut launch = ValidatedViewerLaunch::from_grant(&grant).expect("validate launch");
        let dbg_launch = format!("{launch:?}");
        assert!(!dbg_launch.contains("ws-secret-111"));
        assert!(!dbg_launch.contains(cookie_secret));
        assert!(!dbg_launch.contains(quic_secret));

        // Cross-account defense-in-depth MUST strip CLIPBOARD!
        assert!(!launch.config.permissions.contains(Permissions::CLIPBOARD));
        assert!(launch.config.permissions.contains(Permissions::INPUT));
        assert!(launch.config.permissions.contains(Permissions::PRIVACY));
        assert!(launch.options.is_cross_account);
        assert_eq!(
            launch
                .options
                .ws_cookie_header
                .as_ref()
                .map(RedactedToken::as_str),
            Some(cookie_secret)
        );
        assert_eq!(
            launch
                .options
                .quic_auth_token
                .as_ref()
                .map(RedactedToken::as_str),
            Some(quic_secret)
        );
        assert_eq!(launch.config.chroma_pref.as_deref(), Some("444"));
        assert!(launch.host_input_caps.sas);
        assert!(launch.host_input_caps.mouse_rel);

        // Before `bind_gpu_context`, pure grant validation carries ONLY static baseline caps!
        assert_eq!(
            launch.config.browser_caps,
            build_static_baseline_browser_caps()
        );

        // After `bind_gpu_context`, dynamic browser_caps MUST contain probed codecs AND all 4 native viewer extensions!
        launch.bind_gpu_context(GpuDecodeContext::None);
        for ext in NATIVE_VIEWER_EXT_CAPS {
            assert!(
                launch.config.browser_caps.iter().any(|c| c == ext),
                "missing extension {ext} in {:?}",
                launch.config.browser_caps
            );
        }
        assert!(
            launch
                .config
                .browser_caps
                .iter()
                .any(|c| VideoCodec::from_wire_name(c).is_some())
        );

        // Reject CR/LF header injection in ws_cookie_header and invalid chroma_pref!
        let bad_cookie = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","ws_cookie_header":"a=1\r\nX-Evil: 1","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}
"#;
        let mut rc = BufReader::new(Cursor::new(bad_cookie.as_bytes()));
        assert!(ValidatedViewerLaunch::from_grant(&read_launch_grant(&mut rc).unwrap()).is_err());

        let bad_chroma = r#"{"schema_version":1,"server_url":"https://x","ws_token":"t","chroma_pref":"999","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"A","permissions":"VIEW"}
"#;
        let mut rch = BufReader::new(Cursor::new(bad_chroma.as_bytes()));
        assert!(ValidatedViewerLaunch::from_grant(&read_launch_grant(&mut rch).unwrap()).is_err());

        // Decoder tier classification covers all 3 tiers accurately.
        assert_eq!(classify_decoder_tier("videotoolbox", true), "VramHw");
        assert_eq!(classify_decoder_tier("d3d11va", true), "VramHw");
        assert_eq!(classify_decoder_tier("vaapi", false), "RamHw");
        assert_eq!(classify_decoder_tier("openh264_sw", false), "RamSw");
        assert_eq!(classify_decoder_tier("ffmpeg_sw", true), "RamSw");
    }

    #[test]
    fn zero_flag_launch_negotiates_data_channel_for_hevc_and_prevents_no_common_codec() {
        // 1. Zero-flag WebRTC launch with H.265 + VP9 + H.264 caps selects `data-channel-hevc`
        //    so the host's DC pump streams HEVC while the SDP video track stays H.264!
        let caps_hevc = vec![
            "h264".into(),
            "h265".into(),
            "vp9".into(),
            "ext:lossless-tiles".into(),
            "ext:dc-fec".into(),
        ];
        let eff_hevc = resolve_effective_transport(None, None, None, &caps_hevc, false);
        assert_eq!(eff_hevc.as_deref(), Some("data-channel-hevc"));
        let aligned_dc = align_browser_caps_for_transport(caps_hevc.clone(), eff_hevc.as_deref(), false);
        assert!(aligned_dc.iter().any(|c| c == "h265"));
        assert!(aligned_dc.iter().any(|c| c == "ext:dc-fec"));

        // 2. Explicit non-DC `"webrtc"` transport MUST strip H.265/VP9 from `browser_caps`
        //    so an H.264-only SDP offer NEVER hits `no_common_codec`!
        let eff_rtp = resolve_effective_transport(Some("webrtc"), None, None, &caps_hevc, false);
        assert_eq!(eff_rtp.as_deref(), Some("webrtc"));
        let aligned_rtp = align_browser_caps_for_transport(caps_hevc.clone(), eff_rtp.as_deref(), false);
        assert!(aligned_rtp.iter().any(|c| c == "h264"));
        assert!(!aligned_rtp.iter().any(|c| c == "h265"));
        assert!(!aligned_rtp.iter().any(|c| c == "vp9"));
        assert!(aligned_rtp.iter().any(|c| c == "ext:dc-fec"));

        // 3. Pinned HarborFabric QUIC endpoint keeps `Auto` (`None`) on zero-flag launch.
        assert_eq!(
            resolve_effective_transport(None, None, None, &caps_hevc, true),
            None
        );

        // 4. Full zero-flag `ViewerLaunchGrant` (`preferred_codec: None, preferred_transport: None`)
        //    produces a strictly consistent `(browser_caps, preferred_transport)` pair both before
        //    and after `bind_gpu_context(...)`!
        let zero_flag_raw = r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"Algorithm","permissions":"VIEW | INPUT | CLIPBOARD | FILES | AUDIO | PRIVACY"}
"#;
        let mut r = BufReader::new(Cursor::new(zero_flag_raw.as_bytes()));
        let grant = read_launch_grant(&mut r).unwrap();
        let mut launch =
            ValidatedViewerLaunch::from_grant(&grant).expect("zero-flag grant validates");
        assert_eq!(
            launch.config.browser_caps,
            build_static_baseline_browser_caps()
        );
        assert_eq!(launch.config.preferred_transport, None);
        launch.bind_gpu_context(GpuDecodeContext::None);
        let has_non_h264_video = launch.config.browser_caps.iter().any(|c| {
            matches!(
                VideoCodec::from_wire_name(c),
                Some(VideoCodec::H265 | VideoCodec::Vp9)
            )
        });
        if has_non_h264_video {
            assert!(
                launch
                    .config
                    .preferred_transport
                    .as_deref()
                    .is_some_and(|t| t.starts_with("data-channel-")),
                "when non-H.264 codecs are advertised without QUIC direct, transport must be data-channel-*, got {:?}",
                launch.config.preferred_transport
            );
        } else {
            assert!(launch.config.browser_caps.iter().any(|c| c == "h264"));
        }
    }

    #[test]
    fn p1_3_bounded_h264_rtp_compat_downgrade_handles_older_hosts_and_preserves_overrides() {
        let zero_flag_raw = r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"LegacyHost","permissions":"VIEW | INPUT"}
"#;
        let mut r = BufReader::new(Cursor::new(zero_flag_raw.as_bytes()));
        let grant = read_launch_grant(&mut r).unwrap();
        let mut launch = ValidatedViewerLaunch::from_grant(&grant).unwrap();
        // Force a DC-HEVC state to verify deterministic downgrade regardless of host decoders.
        launch.config.preferred_transport = Some("data-channel-hevc".to_string());
        launch.config.browser_caps = vec![
            "h264".into(),
            "h265".into(),
            "vp9".into(),
            "ext:lossless-tiles".into(),
        ];

        assert!(is_codec_setup_compat_error("no_common_codec", ""));
        assert!(is_codec_setup_compat_error(
            "transport_error",
            "create_answer: RTPSender created with no codecs"
        ));
        assert!(!is_codec_setup_compat_error("user_denied", "host declined"));

        // First downgrade succeeds and converts to H.264-only RTP keeping ext:* caps.
        assert!(launch.downgrade_to_h264_rtp_compat());
        assert_eq!(launch.config.preferred_transport, None);
        assert!(launch.config.browser_caps.iter().any(|c| c == "h264"));
        assert!(!launch.config.browser_caps.iter().any(|c| c == "h265"));
        assert!(!launch.config.browser_caps.iter().any(|c| c == "vp9"));
        assert!(launch.config.browser_caps.iter().any(|c| c == "ext:lossless-tiles"));
        // Strictly bounded: second downgrade is a no-op returning false.
        assert!(!launch.downgrade_to_h264_rtp_compat());

        // Explicit transport override or pinned QUIC direct must NEVER be rewritten!
        let mut explicit = launch.clone();
        explicit.explicit_preferred_transport = Some("data-channel-hevc".into());
        explicit.config.preferred_transport = Some("data-channel-hevc".into());
        assert!(!explicit.downgrade_to_h264_rtp_compat());

        let mut quic_pinned = launch.clone();
        quic_pinned.config.quic_endpoint = Some("100.64.0.9:4433".into());
        quic_pinned.config.quic_cert_sha256 = Some("a".repeat(64));
        quic_pinned.config.preferred_transport = Some("data-channel-hevc".into());
        assert!(!quic_pinned.downgrade_to_h264_rtp_compat());
    }

    #[test]
    fn p1_r3_1_from_grant_performs_zero_hardware_codec_probing_until_bind_gpu_context() {
        DYNAMIC_CODEC_PROBE_CALLS.with(|c| c.set(0));

        let grants = [
            r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"ZeroFlag","permissions":"VIEW | INPUT"}"#,
            r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","preferred_codec":"h265","chroma_pref":"444","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"HevcPref","permissions":"VIEW"}"#,
            r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","preferred_codec":"vp9","preferred_transport":"webrtc","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"ExplicitRtp","permissions":"VIEW"}"#,
            r#"{"schema_version":1,"server_url":"https://www.itachi.fans/meshharbor","ws_token":"tok","quic_endpoint":"100.64.0.9:4433","quic_cert_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","preferred_transport":"quic_direct","tenant_id":"65f100000000000000000001","agent_id":"65f100000000000000000002","agent_name":"QuicDirect","permissions":"VIEW"}"#,
        ];

        let mut launches = Vec::with_capacity(grants.len());
        for raw in grants {
            let line = format!("{raw}\n");
            let mut r = BufReader::new(Cursor::new(line.as_bytes()));
            let grant = read_launch_grant(&mut r).expect("parse grant");
            let launch = ValidatedViewerLaunch::from_grant(&grant).expect("validate grant");
            assert_eq!(
                launch.config.browser_caps,
                build_static_baseline_browser_caps(),
                "P1-R3-1: from_grant must emit only pure static baseline caps without probing"
            );
            assert!(
                !launch.options.gpu_context.is_gpu_enabled(),
                "P1-R3-1: from_grant must leave gpu_context unbound (None)"
            );
            let _ = grant
                .validate_and_into_session_config()
                .expect("compat helper must also avoid probing");
            launches.push(launch);
        }

        // Pure grant validation across every grant variant MUST perform ZERO codec probes!
        assert_eq!(
            DYNAMIC_CODEC_PROBE_CALLS.with(std::cell::Cell::get),
            0,
            "P1-R3-1: ValidatedViewerLaunch::from_grant MUST NEVER call probe_supported_codecs"
        );

        // User preferences remain preserved on `ValidatedViewerLaunch` for deferred probing.
        assert_eq!(launches[1].preferred_codec.as_deref(), Some("h265"));
        assert_eq!(launches[1].config.chroma_pref.as_deref(), Some("444"));
        assert_eq!(
            launches[2].explicit_preferred_transport.as_deref(),
            Some("webrtc")
        );
        assert_eq!(
            launches[3].config.preferred_transport.as_deref(),
            Some("quic_direct")
        );

        // Live hardware/software probing is strictly deferred to `bind_gpu_context(...)`!
        launches[0].bind_gpu_context(GpuDecodeContext::None);
        assert_eq!(
            DYNAMIC_CODEC_PROBE_CALLS.with(std::cell::Cell::get),
            1,
            "P1-R3-1: bind_gpu_context must perform the deferred live codec probe exactly once"
        );
    }
}
