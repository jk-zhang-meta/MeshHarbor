// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `--virtual-desktop` mode (Linux): bring up a headless X display (Xvfb)
//! plus a minimal window manager that the agent captures, turning a
//! Linux/WSL node into a browser-remotable desktop.
//!
//! WSLg's native display can't be screen-grabbed (rootless XWayland → the
//! X root has no readable framebuffer, `XGetImage` fails), so a dedicated
//! Xvfb is the capturable path — the same one `scripts/dev-xvfb.sh`
//! exercises. The agent's existing scrap (X11) capture + enigo input +
//! openh264/vp9 encode all work against it unchanged; this module is just
//! the orchestration.
//!
//! The code is cross-platform-compilable (`std::process` only) but only
//! wired in on Linux — the call site in `main::run_cmd` is
//! `#[cfg(target_os = "linux")]`.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{info, warn};

const X11_UNIX_DIR: &str = "/tmp/.X11-unix";

/// Default warm-idle grace period before tearing down an on-demand virtual
/// desktop after the last session/recording lease drops (15 minutes).
pub const DEFAULT_IDLE_GRACE_SECS: u64 = 900;

/// Operating mode for the Linux virtual desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtualDesktopMode {
    /// Disabled (`MESHHARBORD_VIRTUAL_DESKTOP=0`/`false`,
    /// `MESHHARBORD_VIRTUAL_DESKTOP_MODE=off`, or host has a real screen).
    Off,
    /// Armed at boot with zero processes/RAM; starts lazily on first remote
    /// session or recording lease and tears down after the warm-idle grace.
    OnDemand,
    /// Started eagerly at boot and pinned running until daemon shutdown
    /// (`MESHHARBORD_VIRTUAL_DESKTOP=1`/`true` or
    /// `MESHHARBORD_VIRTUAL_DESKTOP_MODE=always-on`).
    AlwaysOn,
}

/// Pure mode resolution from explicit env knobs and `auto_decision(&facts)`.
pub fn resolve_mode(
    explicit_vd: Option<bool>,
    mode_env: Option<&str>,
    auto_eligible: bool,
) -> VirtualDesktopMode {
    // Explicit kill switch `VIRTUAL_DESKTOP=0`/`false` always wins.
    if explicit_vd == Some(false) {
        return VirtualDesktopMode::Off;
    }
    if let Some(raw) = mode_env.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("disabled") {
            return VirtualDesktopMode::Off;
        }
        if raw.eq_ignore_ascii_case("always-on")
            || raw.eq_ignore_ascii_case("always_on")
            || raw.eq_ignore_ascii_case("alwayson")
        {
            return VirtualDesktopMode::AlwaysOn;
        }
        if raw.eq_ignore_ascii_case("on-demand")
            || raw.eq_ignore_ascii_case("on_demand")
            || raw.eq_ignore_ascii_case("ondemand")
        {
            return if explicit_vd == Some(true) || auto_eligible {
                VirtualDesktopMode::OnDemand
            } else {
                VirtualDesktopMode::Off
            };
        }
    }
    if explicit_vd == Some(true) {
        return VirtualDesktopMode::AlwaysOn;
    }
    if auto_eligible {
        VirtualDesktopMode::OnDemand
    } else {
        VirtualDesktopMode::Off
    }
}

/// Configured mode from env/config (assuming auto-eligibility when unset).
pub fn configured_mode() -> VirtualDesktopMode {
    resolve_mode(
        explicit_setting(),
        tunnel_core::env::node_env("VIRTUAL_DESKTOP_MODE").as_deref(),
        true,
    )
}

/// Warm-idle grace duration (`MESHHARBORD_VIRTUAL_DESKTOP_IDLE_SECS`, default 900 s).
pub fn idle_grace() -> Duration {
    let secs = tunnel_core::env::node_env("VIRTUAL_DESKTOP_IDLE_SECS")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_IDLE_GRACE_SECS);
    Duration::from_secs(secs)
}

/// Explicit per-generation target for the currently running virtual desktop.
/// Stored in [`CURRENT_TARGET`] instead of mutating process-wide `DISPLAY` /
/// `XAUTHORITY` environment variables after Tokio starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdTarget {
    pub generation: u64,
    pub display: String,
    pub xauthority: Option<PathBuf>,
    pub server: Server,
}

static CURRENT_TARGET: RwLock<Option<VdTarget>> = RwLock::new(None);

/// Active virtual desktop target `(generation, display, xauthority, server)`.
/// `None` when disarmed, stopped, starting, or stopping.
pub fn current_target() -> Option<VdTarget> {
    CURRENT_TARGET
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Active virtual desktop generation (`0` when stopped or disarmed).
pub fn current_generation() -> u64 {
    current_target().map_or(0, |t| t.generation)
}

/// Explicit `(display, xauthority)` pair for X11 consumers.
pub fn x11_target() -> (Option<String>, Option<PathBuf>) {
    match current_target() {
        Some(t) => (Some(t.display), t.xauthority),
        None => (None, None),
    }
}

/// Read the matching `(auth_name, auth_data)` entry for `display_num` from an
/// `.Xauthority` file without touching process environment variables.
#[cfg(any(target_os = "linux", test))]
fn read_xauth_from_file(path: &Path, display_num: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let bytes = std::fs::read(path).ok()?;
    parse_xauth_bytes(&bytes, display_num)
}

#[cfg(any(target_os = "linux", test))]
fn parse_xauth_bytes(bytes: &[u8], display_num: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut i = 0usize;
    let read_u16 = |idx: &mut usize| -> Option<u16> {
        let slice = bytes.get(*idx..*idx + 2)?;
        *idx += 2;
        Some(u16::from_be_bytes([slice[0], slice[1]]))
    };
    let read_field = |idx: &mut usize| -> Option<&[u8]> {
        let len = usize::from(read_u16(idx)?);
        let slice = bytes.get(*idx..*idx + len)?;
        *idx += len;
        Some(slice)
    };
    while i < bytes.len() {
        let _family = read_u16(&mut i)?;
        let _addr = read_field(&mut i)?;
        let num = read_field(&mut i)?;
        let name = read_field(&mut i)?;
        let data = read_field(&mut i)?;
        if (num.is_empty() || num == display_num.as_bytes()) && name == b"MIT-MAGIC-COOKIE-1" {
            return Some((name.to_vec(), data.to_vec()));
        }
    }
    None
}

/// Connect to an explicit X11 display + optional Xauthority file over Unix
/// sockets only (never falling back to TCP, never reading/mutating `DISPLAY`
/// or `XAUTHORITY` env vars).
#[cfg(all(
    target_os = "linux",
    any(
        feature = "scrap-capture",
        feature = "enigo-input",
        feature = "clipboard",
        feature = "viewer-indicator-x11"
    )
))]
pub fn connect_x11_target(
    display: &str,
    xauthority: Option<&Path>,
) -> Option<(x11rb::rust_connection::RustConnection, usize)> {
    use x11rb::reexports::x11rb_protocol::parse_display::{ConnectAddress, parse_display};
    use x11rb::rust_connection::{DefaultStream, RustConnection};

    let parsed = parse_display(Some(display)).ok()?;
    let disp_num = parsed.display.to_string();
    let (auth_name, auth_data) = match xauthority {
        Some(path) => read_xauth_from_file(path, &disp_num).unwrap_or_default(),
        None => (Vec::new(), Vec::new()),
    };
    for addr in parsed.connect_instruction() {
        if !matches!(addr, ConnectAddress::Socket(_)) {
            continue;
        }
        let Ok((stream, _)) = DefaultStream::connect(&addr) else {
            continue;
        };
        if let Ok(conn) = RustConnection::connect_to_stream_with_auth_info(
            stream,
            parsed.screen.into(),
            auth_name.clone(),
            auth_data.clone(),
        ) {
            return Some((conn, usize::from(parsed.screen)));
        }
    }
    None
}

/// Connect to the active virtual desktop explicitly via [`current_target`];
/// when VD is armed but stopped returns `None` without probing host env; when
/// VD is disarmed falls back to `x11rb::connect(None)`.
#[cfg(all(
    target_os = "linux",
    any(
        feature = "scrap-capture",
        feature = "enigo-input",
        feature = "clipboard",
        feature = "viewer-indicator-x11"
    )
))]
pub fn connect_x11() -> Option<(x11rb::rust_connection::RustConnection, usize)> {
    if let Some(target) = current_target() {
        return connect_x11_target(&target.display, target.xauthority.as_deref());
    }
    if armed() {
        return None;
    }
    x11rb::connect(None).ok()
}

/// Is this daemon configured to run its OWN virtual desktop
/// (`VIRTUAL_DESKTOP=1` or `true`, through `node_env`: the env var under any
/// of its names, then the config)?
///
/// ⚠️ ONE copy. `main.rs` (whether to start one), the X11 indicator (a
/// virtual desktop is no consent surface) and the recorder (FR-85: a virtual
/// desktop is no login screen) all ask this. Two hand-rolled copies once
/// disagreed: one skipped `node_env`'s config fallback, so a knob set through
/// `mh config` was seen by one and not the other.
pub fn requested() -> bool {
    explicit_setting() == Some(true)
        || AUTO_STARTED.load(std::sync::atomic::Ordering::Relaxed)
        || armed()
}

/// FR-120 P2 — what the operator set, if anything: `Some(true)` for `1` /
/// `true`, `Some(false)` for any other value (`0` is the kill switch for the
/// automatic desktop), `None` when unset, which lets a headless host start
/// one by itself ([`auto_decision`]).
pub fn explicit_setting() -> Option<bool> {
    tunnel_core::env::node_env("VIRTUAL_DESKTOP")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// FR-120 P2 — this daemon started its virtual desktop by itself, because the
/// host has no screen of its own. Set once, at startup, only after the desktop
/// came up; from then on [`requested`] answers yes, so the indicator, the
/// recorder and the capture cascade treat it exactly as the configured one.
static AUTO_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// FR-120 P2 — record that the automatic desktop is up (see [`AUTO_STARTED`]).
pub fn mark_auto_started() {
    AUTO_STARTED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// How long the graceful teardown waits after SIGTERM before it SIGKILLs
/// whatever is left. Small on purpose: the virtual desktop's D-Bus tree —
/// `at-spi-bus-launcher` in particular — ignores SIGTERM, so the SIGKILL is
/// what actually reaps it, and every second here is a second the whole restart
/// (and every `systemctl stop`) is blocked. The point of doing this at all is
/// that systemd's own `TimeoutStopSec` for the same job is 90 s (#1684).
#[cfg(target_os = "linux")]
const TEARDOWN_GRACE: Duration = Duration::from_secs(2);

/// WSLg's PulseAudio server socket. When the agent runs inside WSL2 with
/// WSLg, the host's audio server is reachable here; exporting
/// `PULSE_SERVER` at it lets the virtual-desktop's apps (and thus the
/// `audio` feature's PulseAudio-monitor capture) actually route sound.
/// Without it, cpal's monitor source is silent under WSLg. On a native
/// Linux host this path doesn't exist and we leave `PULSE_SERVER`
/// untouched (the system default applies).
const WSLG_PULSE_SERVER: &str = "/mnt/wslg/PulseServer";

/// Add `PULSE_SERVER` pointing at the WSLg socket to `cmd`, but only when
/// that socket actually exists (i.e. we're under WSLg). No-op on native
/// Linux so the system default PulseAudio server is used.
fn with_wslg_pulse(cmd: &mut Command) {
    if Path::new(WSLG_PULSE_SERVER).exists() {
        cmd.env("PULSE_SERVER", WSLG_PULSE_SERVER);
    }
}

/// What to bring up: `WxH` resolution, a WM binary, and optional startup apps.
#[derive(Debug, Clone)]
pub struct Config {
    pub resolution: String,
    pub wm: String,
    pub startup: Vec<String>,
    /// FR-120 P2 — guard the X server with a private MIT cookie instead of
    /// `-ac`. The automatic desktop always does: it comes up by itself on
    /// shared servers, where `-ac` would let any other local account connect
    /// to the display and type into this daemon's desktop. The configured
    /// mode keeps `-ac`, because its desktop may be owned by another user who
    /// has no copy of the cookie.
    pub cookie_auth: bool,
    /// FR-120 P4 — a full desktop session to run instead of `wm` + `startup`
    /// (`startxfce4`, `mate-session`, …), when the host has one installed.
    pub session: Option<String>,
}

// ---------------------------------------------------------------------------
// FR-120 P2 — a headless host gets a desktop by itself
// ---------------------------------------------------------------------------

/// What the automatic decision is made from, read once at startup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// `VIRTUAL_DESKTOP` as set by the operator ([`explicit_setting`]).
    pub explicit: Option<bool>,
    /// A display manager is enabled (`display-manager.service`): this is a
    /// desktop machine whose login screen may simply not be up YET — a root
    /// daemon starts before GDM, and taking `DISPLAY` then would show a
    /// virtual desktop instead of the person's.
    pub display_manager: bool,
    /// logind shows an active X11 or Wayland session on this machine's own
    /// screen. A REMOTE session on no seat (xrdp, a VNC server) does not
    /// count: nobody sits in front of it, and a root daemon cannot capture
    /// it, so the host is as screenless as one with no session at all.
    pub graphical_session: bool,
    /// The daemon itself was started with `DISPLAY` or `WAYLAND_DISPLAY`.
    pub display_env: bool,
    /// An X server answers on `/tmp/.X11-unix` (a stale socket does not count,
    /// nor does an X server that is nobody's screen: a remote seatless
    /// session's, an application's private `Xvfb`, WSLg's; see
    /// [`unscreened_displays`]).
    pub live_x_server: bool,
}

/// FR-120 P2 — should this daemon start its own desktop, with nobody asking?
/// `Ok(())` when yes; otherwise the reason it does not, for the log. Only a
/// host with no screen at all qualifies: anything that may show a person's
/// desktop, now or after a login, keeps the capture cascade as it was.
pub fn auto_decision(f: &HostFacts) -> Result<(), &'static str> {
    match f.explicit {
        Some(true) => return Err("configured (VIRTUAL_DESKTOP=1)"),
        Some(false) => return Err("switched off (VIRTUAL_DESKTOP=0)"),
        None => {}
    }
    if f.display_manager {
        return Err("a display manager is enabled");
    }
    if f.graphical_session {
        return Err("logind shows a graphical session");
    }
    if f.display_env {
        return Err("the daemon has a display of its own (DISPLAY / WAYLAND_DISPLAY)");
    }
    if f.live_x_server {
        return Err("an X server is already running");
    }
    Ok(())
}

/// FR-123 P5 — a host with no screen of its own at all, whatever the
/// operator set `VIRTUAL_DESKTOP` to: the same facts [`auto_decision`] reads.
pub fn is_screenless(f: &HostFacts) -> bool {
    auto_decision(&HostFacts {
        explicit: None,
        ..*f
    })
    .is_ok()
}

/// FR-120 P2 — [`HostFacts`] read from this host.
#[cfg(target_os = "linux")]
pub fn host_facts() -> HostFacts {
    let env_set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let sessions = graphical_sessions();
    let mut not_a_screen: Vec<u32> = sessions
        .iter()
        .filter(|g| g.remote_seatless)
        .filter_map(|g| g.display)
        .collect();
    not_a_screen.extend(unscreened_displays());
    HostFacts {
        explicit: explicit_setting(),
        display_manager: ["/etc/systemd/system/display-manager.service"]
            .iter()
            .any(|p| Path::new(p).exists()),
        graphical_session: sessions.iter().any(|g| !g.remote_seatless),
        display_env: env_set("DISPLAY") || env_set("WAYLAND_DISPLAY"),
        live_x_server: live_x_server(Path::new(X11_UNIX_DIR), &not_a_screen),
    }
}

/// WSLg's X sockets (its rootless Xwayland, whose windows land on the Windows
/// desktop). `/tmp/.X11-unix` on WSL is WSLg's directory.
#[cfg(target_os = "linux")]
const WSLG_X11_DIR: &str = "/mnt/wslg/.X11-unix";

/// FR-120 — displays whose X server is nobody's screen, so they do not stop a
/// host from getting its own desktop: an application's private `Xvfb`
/// (`xvfb-run`, a headless browser's), which nobody can see, and WSLg's
/// display, which cannot be captured (see the module note). Before this, one
/// service under `xvfb-run` on a server, or WSLg on every WSL distro, read as
/// "an X server is already running": no desktop, and Connect showed
/// `no_display`. The daemon's own desktop then takes the next free display.
#[cfg(target_os = "linux")]
fn unscreened_displays() -> Vec<u32> {
    let mut out: Vec<u32> = std::fs::read_dir(WSLG_X11_DIR)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| x_socket_display(&e.file_name().to_string_lossy()))
        .collect();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let dir = e.path();
        let Ok(comm) = std::fs::read_to_string(dir.join("comm")) else {
            continue;
        };
        if let Ok(cmdline) = std::fs::read(dir.join("cmdline"))
            && let Some(n) = xvfb_display(comm.trim(), &cmdline)
        {
            out.push(n);
        }
    }
    out
}

/// `X99` → 99.
#[cfg(any(unix, test))]
fn x_socket_display(name: &str) -> Option<u32> {
    name.strip_prefix('X')?.parse().ok()
}

/// The display an `Xvfb` process serves, from its `comm` and NUL-separated
/// `cmdline`; `None` for any other X server (Xorg, Xvnc, Xwayland: those may
/// be someone's screen).
#[cfg(any(target_os = "linux", test))]
fn xvfb_display(comm: &str, cmdline: &[u8]) -> Option<u32> {
    if comm != "Xvfb" {
        return None;
    }
    cmdline
        .split(|b| *b == 0)
        .skip(1)
        .find_map(|a| std::str::from_utf8(a).ok()?.strip_prefix(':')?.parse().ok())
}

/// FR-120 — one active graphical logind session, as the automatic decision
/// sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphicalSession {
    /// `Remote=yes` on no seat: xrdp's or a VNC server's session.
    pub remote_seatless: bool,
    /// Its X display number (`:10` → 10), when it has one.
    pub display: Option<u32>,
}

/// [`GraphicalSession`] out of one `loginctl show-session` text; `None` for
/// a session that is not an active X11/Wayland one.
pub fn graphical_session_of(show: &str) -> Option<GraphicalSession> {
    let field = |k: &str| {
        show.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
            .unwrap_or("")
    };
    if !matches!(field("Type"), "x11" | "wayland") || field("Active") != "yes" {
        return None;
    }
    Some(GraphicalSession {
        remote_seatless: field("Remote") == "yes" && field("Seat").is_empty(),
        display: field("Display")
            .strip_prefix(':')
            .and_then(|d| d.split('.').next())
            .and_then(|d| d.parse().ok()),
    })
}

/// Every active graphical logind session on this host (none without logind).
#[cfg(target_os = "linux")]
fn graphical_sessions() -> Vec<GraphicalSession> {
    let Ok(list) = Command::new("loginctl")
        .args(["list-sessions", "--no-legend", "--no-pager"])
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&list.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter_map(|id| {
            let out = Command::new("loginctl")
                .args(["show-session", id, "--no-pager"])
                .output()
                .ok()?;
            graphical_session_of(&String::from_utf8_lossy(&out.stdout))
        })
        .collect()
}

/// Does any X server answer on a socket in `dir`? A server killed hard leaves
/// its socket behind, and the daemon's own desktop from before a restart is
/// exactly that, so only a socket that accepts a connection counts.
#[cfg(unix)]
fn live_x_server(dir: &Path, ignore: &[u32]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(|e| e.ok()).any(|e| {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with('X') {
            return false;
        }
        !x_socket_display(&name).is_some_and(|n| ignore.contains(&n))
            && std::os::unix::net::UnixStream::connect(e.path()).is_ok()
    })
}

/// FR-120 P3 — the desktop runtime the package carries, so a host with no X
/// packages, and an account that cannot install any, still gets a desktop.
///
/// It ships as ONE file, [`BUNDLE_ARCHIVE`], in `<exe>/../lib/meshharbor/`
/// (`/usr/lib/meshharbor` for a system install, `~/.local/lib/meshharbor` for
/// a per-user one), next to the libraries the daemon already ships there, and
/// is unpacked beside it into `vd/` on first use.
///
/// ⚠️ One file, not a directory, because a per-user install is updated by the
/// RUNNING daemon's transaction (`scripts/linux-inplace-upgrade.py`,
/// `library_snapshot`), which copies that directory's regular `*.so*` files
/// and refuses anything else: a `vd/` directory in the package would fail
/// every per-user update from a daemon that predates it. The `.so` in the
/// name is what lets that transaction carry it.
///
/// Layout once unpacked (FR-120 P4, `scripts/desktop-bundle/`): a full Xfce
/// desktop on its OWN glibc, so it runs on any host glibc —
/// `root/usr/...` (the Debian packages' files, glibc and the dynamic loader
/// included), `bin/` (a wrapper per program that runs it through the
/// bundle's loader with `lib/mhvd-shim.so` preloaded), `etc/session.conf`
/// (the desktop's D-Bus), `DESKTOP` (the marker) and `ENV` (its triplet and
/// loader). The shim hands every HOST program the desktop starts — the
/// terminal's shell, an application from the menu — the host environment
/// back, so nothing of the bundle leaks into it. The bundled `Xvfb` looks for
/// `xkbcomp` in its working directory, so it runs from `bin/`. An older
/// bundle (FR-120 P3: `bin/{Xvfb,xkbcomp,twm,xterm}`, `share/X11`) still
/// works, as a window manager and a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub root: std::path::PathBuf,
}

/// FR-120 P3 — the bundle's file name in `lib/meshharbor/`.
pub const BUNDLE_ARCHIVE: &str = "meshharbor-vd.so.tar.xz";

/// Written into `vd/` after it is unpacked: the archive's SHA-256, so a new
/// package's bundle replaces the old one.
const BUNDLE_STAMP: &str = ".archive-sha256";

impl Bundle {
    /// The bundle next to the running executable, unpacked first when the
    /// package's archive is newer than what is unpacked. `None` when the
    /// package carries none or it cannot be unpacked (logged).
    pub fn find() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let lib = exe.parent()?.parent()?.join("lib/meshharbor");
        match Self::unpack_if_needed(&lib) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %format!("{e:#}"), dir = %lib.display(), "virtual-desktop: the bundled desktop runtime could not be unpacked");
                None
            }
        }
    }

    fn unpack_if_needed(lib: &Path) -> Result<Option<Self>> {
        use sha2::Digest as _;
        let archive = lib.join(BUNDLE_ARCHIVE);
        let dir = lib.join("vd");
        let unpacked = || Self::at(dir.clone());
        let Ok(bytes) = std::fs::read(&archive) else {
            return Ok(unpacked());
        };
        let sha = hex::encode(sha2::Sha256::digest(&bytes));
        if std::fs::read_to_string(dir.join(BUNDLE_STAMP)).is_ok_and(|s| s.trim() == sha)
            && let Some(b) = unpacked()
        {
            return Ok(Some(b));
        }
        let tmp = lib.join(format!(".vd-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        if let Err(e) = unpack_tar_xz(&bytes, &tmp) {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e.context(format!("unpacking {}", archive.display())));
        }
        drop(bytes);
        std::fs::write(tmp.join("vd").join(BUNDLE_STAMP), &sha)?;
        relocate(&tmp.join("vd"), &dir)?;
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::rename(tmp.join("vd"), &dir)
            .with_context(|| format!("placing {}", dir.display()))?;
        let _ = std::fs::remove_dir_all(&tmp);
        info!(dir = %dir.display(), "virtual-desktop: unpacked the bundled desktop runtime");
        Ok(unpacked())
    }

    fn at(root: std::path::PathBuf) -> Option<Self> {
        let root = root.canonicalize().ok()?;
        root.join("bin/Xvfb").is_file().then_some(Self { root })
    }

    pub fn bin(&self, name: &str) -> std::path::PathBuf {
        self.root.join("bin").join(name)
    }

    fn has(&self, name: &str) -> bool {
        self.bin(name).is_file()
    }

    fn xkb_dir(&self) -> Option<std::path::PathBuf> {
        self.share("X11/xkb")
    }

    /// `rel` under the bundle's share tree: `root/usr/share` (FR-120 P4)
    /// or `share` (P3).
    fn share(&self, rel: &str) -> Option<std::path::PathBuf> {
        [
            self.root.join("root/usr/share").join(rel),
            self.root.join("share").join(rel),
        ]
        .into_iter()
        .find(|d| d.is_dir())
    }

    /// FR-120 P4 — does the bundle carry a full desktop?
    pub fn has_desktop(&self) -> bool {
        self.root.join("DESKTOP").is_file() && self.has("xfce4-session") && self.has("dbus-launch")
    }

    /// FR-120 P4 — the bundle's `ENV` (its triplet, loader, library dirs).
    fn env_file(&self, key: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join("ENV"))
            .ok()?
            .lines()
            .find_map(|l| {
                l.strip_prefix(key)
                    .and_then(|r| r.strip_prefix('='))
                    .map(|v| v.trim().to_string())
            })
    }

    /// FR-120 P4 — what the bundled desktop's own programs need, as set on
    /// its session, and the shim's bookkeeping. Every variable here except the
    /// shim's own is listed in `MHVD_VARS`, with its host value (if any) in
    /// `MHVD_ORIG_<NAME>`, so a host program the desktop starts gets the host
    /// environment back. `host` reads the daemon's environment.
    pub fn desktop_vars(&self, host: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
        self.desktop_vars_isolated(host, None)
    }

    /// Same as [`Self::desktop_vars`], additionally isolating bundled Xfce's
    /// `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` inside `private_dir` so Xfce and
    /// `preseed_xfce` NEVER touch the user's `~/.config/xfce4` (which an
    /// `xrdp` session may share). Both variables are registered in `MHVD_VARS`
    /// so `mhvd-shim.so` restores the user's host XDG paths for every host
    /// application launched from inside the desktop.
    pub fn desktop_vars_isolated(
        &self,
        host: impl Fn(&str) -> Option<String>,
        private_dir: Option<&Path>,
    ) -> Vec<(String, String)> {
        let usr = self.root.join("root");
        let u = usr.to_string_lossy().into_owned();
        let trip = self
            .env_file("TRIPLET")
            .unwrap_or_else(|| "x86_64-linux-gnu".into());
        let host_lang = host("LANG").unwrap_or_default();
        // A UTF-8 locale this glibc has: its built-in C.UTF-8, or the zh_CN
        // the bundle compiles; a host locale it may not be able to read
        // would leave the desktop in plain C.
        let lang = if host_lang.starts_with("zh_CN") {
            "zh_CN.UTF-8".to_string()
        } else {
            "C.UTF-8".to_string()
        };
        let mut managed: Vec<(&str, String)> = vec![
            (
                "XDG_DATA_DIRS",
                format!("{u}/usr/share:/usr/local/share:/usr/share"),
            ),
            ("XDG_CONFIG_DIRS", format!("{u}/etc/xdg:/etc/xdg")),
            (
                "GSETTINGS_SCHEMA_DIR",
                format!("{u}/usr/share/glib-2.0/schemas"),
            ),
            (
                "GDK_PIXBUF_MODULE_FILE",
                format!("{u}/usr/lib/{trip}/gdk-pixbuf-2.0/2.10.0/loaders.cache"),
            ),
            ("GIO_MODULE_DIR", format!("{u}/usr/lib/{trip}/gio/modules")),
            ("GTK_PATH", format!("{u}/usr/lib/{trip}/gtk-3.0")),
            ("LOCPATH", format!("{u}/usr/lib/locale")),
            ("LANG", lang),
            ("XDG_CURRENT_DESKTOP", "XFCE".to_string()),
        ];
        if let Some(dir) = private_dir {
            managed.push((
                "XDG_CONFIG_HOME",
                dir.join("xdg-config").to_string_lossy().into_owned(),
            ));
            managed.push((
                "XDG_CACHE_HOME",
                dir.join("xdg-cache").to_string_lossy().into_owned(),
            ));
        }
        let mut out: Vec<(String, String)> = Vec::new();
        let mut names: Vec<&str> = Vec::new();
        for (k, v) in &managed {
            names.push(k);
            if let Some(orig) = host(k) {
                out.push((format!("MHVD_ORIG_{k}"), orig));
            }
            out.push(((*k).to_string(), v.clone()));
        }
        // LC_ALL would override LANG with a locale this glibc may not have:
        // the session drops it (`desktop_unset_vars`) and a host program gets
        // it back.
        names.push("LC_ALL");
        if let Some(orig) = host("LC_ALL") {
            out.push(("MHVD_ORIG_LC_ALL".to_string(), orig));
        }
        out.push(("MHVD_VARS".to_string(), names.join(":")));
        out.push(("MHVD_ROOT".to_string(), u.clone()));
        out.push((
            "MHVD_BIN".to_string(),
            self.root.join("bin").to_string_lossy().into_owned(),
        ));
        out.push((
            "MHVD_SHIM".to_string(),
            self.root
                .join("lib/mhvd-shim.so")
                .to_string_lossy()
                .into_owned(),
        ));
        if let Some(ld) = self.env_file("LD") {
            out.push(("MHVD_LD".to_string(), format!("{u}/{ld}")));
        }
        if let Some(libs) = self.env_file("LIBS") {
            let joined: Vec<String> = libs
                .split(':')
                .filter(|d| !d.is_empty())
                .map(|d| format!("{u}/{d}"))
                .collect();
            out.push(("MHVD_LIBS".to_string(), joined.join(":")));
        }
        out
    }
}

/// FR-120 P4 — variables the bundled desktop's session must not inherit.
const DESKTOP_UNSET_VARS: &[&str] = &["LC_ALL"];

/// FR-120 P4 — the session name [`auto_config`] gives the bundle's desktop.
pub const BUNDLED_SESSION: &str = "meshharbor:bundled-xfce";

/// FR-120 P4 — the package's library directory (`/usr/lib/meshharbor`)
/// serves every account: `mh`, run by a person, is `meshharbord` loading its
/// FFmpeg from there, and the desktop bundle lives there too. A root daemon
/// opens it (0755) when it is not. Field: a bootstrap copy left it 0700 on a
/// clean host (2026-11-19), where `mh` failed for everyone but root with
/// `libavutil.so.61: cannot open shared object file`.
pub fn open_package_dir() {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0
        && let Some(lib) = std::env::current_exe()
            .ok()
            .and_then(|e| Some(e.parent()?.parent()?.join("lib/meshharbor")))
    {
        open_to_sessions(&lib);
    }
}

/// Only a root-owned directory is touched, and only bits are added.
#[cfg(unix)]
fn open_to_sessions(dir: &Path) {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let Ok(md) = std::fs::metadata(dir) else {
        return;
    };
    if !md.is_dir() || md.uid() != 0 || md.mode() & 0o055 == 0o055 {
        return;
    }
    let mode = (md.mode() & 0o7777) | 0o755;
    match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)) {
        Ok(()) => {
            info!(dir = %dir.display(), mode = format!("{mode:o}"), "virtual-desktop: opened the package directory to the desktop's user")
        }
        Err(e) => {
            warn!(dir = %dir.display(), error = %e, "virtual-desktop: the package directory is not readable by the desktop's user")
        }
    }
}

/// FR-120 P4 — unpack a `.tar.xz` into `dest` without any host tool: a
/// minimal Debian host has no `xz`, so `tar -xJf` failed there (field,
/// 2026-11-19). The decoder streams into the tar reader through a pipe, so the
/// unpacked tar never sits in memory. Owners are not restored (the old
/// `--no-same-owner`); modes are, without set-id bits.
fn unpack_tar_xz(xz: &[u8], dest: &Path) -> Result<()> {
    let (rx, tx) = std::io::pipe().context("creating a pipe")?;
    std::thread::scope(|s| {
        let decoder = s.spawn(move || {
            let mut out = std::io::BufWriter::with_capacity(1 << 20, tx);
            let r = lzma_rs::xz_decompress(&mut &xz[..], &mut out);
            r.map_err(|e| anyhow::anyhow!("xz: {e}"))
                .and_then(|()| std::io::Write::flush(&mut out).context("xz: writing"))
        });
        let mut archive = tar::Archive::new(std::io::BufReader::with_capacity(1 << 20, rx));
        archive.set_preserve_permissions(false);
        archive.set_preserve_ownerships(false);
        let mut untar = archive.unpack(dest).context("tar");
        let mut rest = archive.into_inner();
        if untar.is_ok() {
            // The tar ends before the stream does (record padding); drain it
            // so the decoder is not cut off with a broken pipe.
            untar = std::io::copy(&mut rest, &mut std::io::sink())
                .map(drop)
                .context("tar: draining");
        }
        // On a tar error the reader is dropped here, ending the decoder.
        drop(rest);
        let decoded = decoder
            .join()
            .map_err(|_| anyhow::anyhow!("xz decoder panicked"))?;
        match (decoded, untar) {
            (Ok(()), r) => r,
            (Err(d), Ok(())) => Err(d),
            (Err(d), Err(t)) => Err(t.context(format!("{d:#}"))),
        }
    })
}

/// FR-120 P4 — write the unpacked bundle's own location into the files that
/// must name it (`relocate.list`: the pixbuf loader cache, the D-Bus session
/// config), before it is moved to `final_dir`.
fn relocate(staged: &Path, final_dir: &Path) -> Result<()> {
    let Ok(list) = std::fs::read_to_string(staged.join("relocate.list")) else {
        return Ok(());
    };
    let root = final_dir.join("root");
    let root = root.to_string_lossy();
    for rel in list.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let p = staged.join(rel);
        let text =
            std::fs::read_to_string(&p).with_context(|| format!("relocating {}", p.display()))?;
        std::fs::write(&p, text.replace("@MHVD_ROOT@", &root))
            .with_context(|| format!("relocating {}", p.display()))?;
    }
    Ok(())
}

/// FR-120 P2 — the automatic desktop's configuration: the host's own window
/// manager and terminal where it has them, else the bundle's, and a terminal
/// open on it, since a bare root window gives the person nothing to do.
pub fn auto_config(bundle: Option<&Bundle>) -> Config {
    let pick = |host: &[&str], bundled: &str| -> Option<String> {
        host.iter()
            .find(|b| binary_on_path(b).is_some())
            .map(|b| b.to_string())
            .or_else(|| {
                bundle
                    .filter(|b| b.has(bundled))
                    .map(|b| b.bin(bundled).to_string_lossy().into_owned())
            })
    };
    // The window manager is the fallback when a full desktop does not start;
    // the P4 bundle carries no twm, but its xfwm4 runs on its own.
    let wm = pick(&["openbox", "twm"], "twm")
        .or_else(|| pick(&[], "xfwm4"))
        .unwrap_or_else(|| "openbox".to_string());
    // FR-120 P4 — the host's own desktop first; else the bundle's.
    let session = installed_session().or_else(|| {
        bundle
            .filter(|b| b.has_desktop())
            .map(|_| BUNDLED_SESSION.to_string())
    });
    // A full desktop brings its own terminal; the bare one is the fallback.
    let terminal = session
        .is_none()
        .then(|| pick(&["x-terminal-emulator", "xterm"], "xterm"))
        .flatten();
    Config {
        resolution: tunnel_core::env::node_env("VIRTUAL_DESKTOP_RESOLUTION")
            .unwrap_or_else(|| "1920x1080".to_string()),
        wm,
        startup: terminal.into_iter().collect(),
        cookie_auth: true,
        session,
    }
}

// ---------------------------------------------------------------------------
// FR-120 P4 — a full desktop, not a terminal
// ---------------------------------------------------------------------------

/// The full desktop sessions the automatic desktop runs, best first, as
/// (launcher, the binary that proves the desktop is installed). Xfce leads:
/// it is the desktop built to run on a plain X server with no GPU, which is
/// what a virtual display is. GNOME is absent on purpose: gnome-shell needs
/// GL and a seat.
pub const SESSIONS: &[(&str, &str)] = &[
    ("startxfce4", "xfce4-session"),
    ("mate-session", "mate-session"),
    ("startlxqt", "lxqt-session"),
    ("startlxde", "lxsession"),
    ("startplasma-x11", "startplasma-x11"),
];

/// The best full desktop session installed on this host, if any.
pub fn installed_session() -> Option<String> {
    pick_session(|b| binary_on_path(b).is_some())
}

fn pick_session(installed: impl Fn(&str) -> bool) -> Option<String> {
    SESSIONS
        .iter()
        .find(|(launcher, proof)| installed(launcher) && installed(proof))
        .map(|(launcher, _)| launcher.to_string())
}

/// What a program needs to join the desktop, kept so a session can be
/// started after [`start`] too (once the desktop got installed).
#[derive(Debug, Clone)]
struct DesktopEnv {
    display: String,
    auth: Option<std::path::PathBuf>,
    /// Per-generation private 0700 directory (`/tmp/meshharbor-vd-<uid>-<pid>-g<gen>`).
    private_dir: Option<std::path::PathBuf>,
    path: Option<std::ffi::OsString>,
    home: Option<std::path::PathBuf>,
    locale_dir: Option<std::path::PathBuf>,
    fonts_conf: Option<std::path::PathBuf>,
    resources: Option<std::path::PathBuf>,
    pgid: Option<i32>,
    /// FR-120 P4 — the bundle the desktop came from, for its own session.
    bundle: Option<Bundle>,
    /// Lifecycle generation owning this desktop environment.
    vd_gen: u64,
}

impl DesktopEnv {
    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("DISPLAY", &self.display)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(a) = &self.auth {
            cmd.env("XAUTHORITY", a);
        }
        if let Some(p) = &self.path {
            cmd.env("PATH", p);
        }
        if let Some(h) = &self.home {
            cmd.env("HOME", h).current_dir(h);
        }
        if let Some(l) = &self.locale_dir {
            cmd.env("XLOCALEDIR", l);
        }
        if let Some(f) = &self.fonts_conf {
            cmd.env("FONTCONFIG_FILE", f);
        }
        if let Some(r) = &self.resources {
            cmd.env("XENVIRONMENT", r);
        }
        with_wslg_pulse(&mut cmd);
        join_group(&mut cmd, self.pgid);
        cmd
    }
}

static DESKTOP_ENV: std::sync::Mutex<Option<DesktopEnv>> = std::sync::Mutex::new(None);

/// Bumped by every [`teardown`] and every session start, so a session's
/// supervisor knows when it is no longer the desktop's.
static SESSION_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Woken on teardown so a session supervisor sleeping between crash restarts
/// exits immediately instead of lingering or resurrecting mid-stop (P0.1).
static SUPERVISOR_WAKE: (Mutex<u64>, Condvar) = (Mutex::new(0), Condvar::new());

fn wake_supervisors() {
    let (mu, cv) = &SUPERVISOR_WAKE;
    let mut seq = mu.lock().unwrap_or_else(|e| e.into_inner());
    *seq = seq.wrapping_add(1);
    cv.notify_all();
}

/// Sleep up to `dur` unless [`wake_supervisors`] fires or `session_gen` /
/// `vd_gen` becomes invalid. Returns `true` ONLY if still valid after the wait.
fn supervisor_wait_if_valid(vd_gen: u64, session_gen: u64, dur: Duration) -> bool {
    let (mu, cv) = &SUPERVISOR_WAKE;
    let deadline = Instant::now() + dur;
    let mut seq_guard = mu.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if !supervisor_still_valid(vd_gen, session_gen) {
            return false;
        }
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return supervisor_still_valid(vd_gen, session_gen);
        };
        if rem.is_zero() {
            return supervisor_still_valid(vd_gen, session_gen);
        }
        let (g, res) = cv
            .wait_timeout(seq_guard, rem)
            .unwrap_or_else(|e| e.into_inner());
        seq_guard = g;
        if res.timed_out() {
            return supervisor_still_valid(vd_gen, session_gen);
        }
    }
}

/// P0.1 — is the supervisor for `(vd_gen, session_gen)` still authorized to
/// spawn children into this desktop? Checks BOTH `SESSION_GEN` AND that the
/// desktop generation is NOT stopping/replaced.
fn supervisor_still_valid(vd_gen: u64, session_gen: u64) -> bool {
    if SESSION_GEN.load(std::sync::atomic::Ordering::SeqCst) != session_gen {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(t) => t.vd_gen == vd_gen && !t.stopping,
            None => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = vd_gen;
        true
    }
}

/// The home of the daemon's account: `HOME`, else the password database (a
/// root systemd service has no `HOME`).
fn account_home() -> Option<std::path::PathBuf> {
    if let Some(h) = std::env::var_os("HOME").filter(|h| Path::new(h).is_dir()) {
        return Some(h.into());
    }
    #[cfg(unix)]
    {
        // SAFETY: getpwuid returns a pointer into static storage or null; the
        // directory string is copied out before any other passwd call.
        unsafe {
            let pw = libc::getpwuid(libc::geteuid());
            if !pw.is_null() && !(*pw).pw_dir.is_null() {
                let dir = std::ffi::CStr::from_ptr((*pw).pw_dir)
                    .to_string_lossy()
                    .into_owned();
                if Path::new(&dir).is_dir() {
                    return Some(dir.into());
                }
            }
        }
    }
    None
}

/// FR-120 P4 — Xfce's first start, decided ahead: the default panel (its
/// first start otherwise asks the person to choose one, over a remote
/// session), and no compositing (shadows and fades cost every frame a
/// remote viewer is sent). Only files that do not exist yet are written, so
/// a person's own settings always win.
fn preseed_xfce(home: &Path, bundled_panel: Option<std::path::PathBuf>) {
    preseed_xfce_at(&home.join(".config"), bundled_panel, false);
}

/// Seed Xfce xfconf XML files under an explicit `xdg_config_home` directory.
/// When `bundled_isolated` is `true`, writes into the virtual desktop's own
/// private `xdg-config` (never mutating an `xrdp` user's `~/.config/xfce4`)
/// and seeds `xfce4-session.xml` without eager `Thunar --daemon`.
fn preseed_xfce_at(
    xdg_config_home: &Path,
    bundled_panel: Option<std::path::PathBuf>,
    bundled_isolated: bool,
) {
    let dir = xdg_config_home.join("xfce4/xfconf/xfce-perchannel-xml");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let panel = dir.join("xfce4-panel.xml");
    if !panel.exists() {
        let host = [
            "/etc/xdg/xfce4/panel/default.xml",
            "/etc/xdg/xdg-xfce/xfce4/panel/default.xml",
        ]
        .map(std::path::PathBuf::from);
        for src in bundled_panel.into_iter().chain(host) {
            if std::fs::copy(&src, &panel).is_ok() {
                break;
            }
        }
    }
    let mut files: Vec<(&str, &str)> = vec![
        ("xfwm4.xml", XFWM4_XML),
        ("xfce4-desktop.xml", XFCE4_DESKTOP_XML),
    ];
    if bundled_isolated {
        files.push(("xfce4-session.xml", XFCE4_SESSION_XML));
    }
    for (name, xml) in files {
        let f = dir.join(name);
        if !f.exists() {
            let _ = std::fs::write(&f, xml);
        }
    }
}

const XFWM4_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfwm4" version="1.0">
  <property name="general" type="empty">
    <property name="use_compositing" type="bool" value="false"/>
  </property>
</channel>
"#;

/// Trimmed virtual-desktop `xfdesktop` settings:
/// - Solid color backdrop (no large PNG/SVG wallpaper decode per screen).
/// - Disable thumbnail generation and trash/removable/filesystem icon scanning
///   (a VPS/headless host has no udisks or removable drives to mount).
const XFCE4_DESKTOP_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-desktop" version="1.0">
  <property name="backdrop" type="empty">
    <property name="single-workspace-mode" type="bool" value="true"/>
    <property name="screen0" type="empty">
      <property name="monitor0" type="empty">
        <property name="workspace0" type="empty">
          <property name="color-style" type="int" value="0"/>
          <property name="image-style" type="int" value="0"/>
          <property name="rgba1" type="array">
            <value type="double" value="0.11"/>
            <value type="double" value="0.15"/>
            <value type="double" value="0.21"/>
            <value type="double" value="1.0"/>
          </property>
        </property>
      </property>
      <property name="monitorscreen" type="empty">
        <property name="workspace0" type="empty">
          <property name="color-style" type="int" value="0"/>
          <property name="image-style" type="int" value="0"/>
          <property name="rgba1" type="array">
            <value type="double" value="0.11"/>
            <value type="double" value="0.15"/>
            <value type="double" value="0.21"/>
            <value type="double" value="1.0"/>
          </property>
        </property>
      </property>
      <property name="monitordefault" type="empty">
        <property name="workspace0" type="empty">
          <property name="color-style" type="int" value="0"/>
          <property name="image-style" type="int" value="0"/>
          <property name="rgba1" type="array">
            <value type="double" value="0.11"/>
            <value type="double" value="0.15"/>
            <value type="double" value="0.21"/>
            <value type="double" value="1.0"/>
          </property>
        </property>
      </property>
    </property>
  </property>
  <property name="desktop-icons" type="empty">
    <property name="show-thumbnails" type="bool" value="false"/>
    <property name="file-icons" type="empty">
      <property name="show-removable" type="bool" value="false"/>
      <property name="show-trash" type="bool" value="false"/>
      <property name="show-filesystem" type="bool" value="false"/>
    </property>
  </property>
</channel>
"#;

/// Bundled Xfce failsafe clients without eager `Thunar --daemon` (~21 MB saved;
/// Thunar still launches on demand when opened from the menu). Preserves
/// `xfwm4`, `xfsettingsd`, `xfce4-panel` (with `xfce4-whiskermenu-plugin`),
/// `xfdesktop`, and D-Bus on-demand `xfce4-notifyd`.
const XFCE4_SESSION_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-session" version="1.0">
  <property name="general" type="empty">
    <property name="FailsafeSessionName" type="string" value="Failsafe"/>
    <property name="SaveOnExit" type="bool" value="false"/>
  </property>
  <property name="sessions" type="empty">
    <property name="Failsafe" type="empty">
      <property name="IsFailsafe" type="bool" value="true"/>
      <property name="Count" type="int" value="4"/>
      <property name="Client0_Command" type="array">
        <value type="string" value="xfwm4"/>
      </property>
      <property name="Client0_PerScreen" type="bool" value="false"/>
      <property name="Client1_Command" type="array">
        <value type="string" value="xfsettingsd"/>
      </property>
      <property name="Client1_PerScreen" type="bool" value="false"/>
      <property name="Client2_Command" type="array">
        <value type="string" value="xfce4-panel"/>
      </property>
      <property name="Client2_PerScreen" type="bool" value="false"/>
      <property name="Client3_Command" type="array">
        <value type="string" value="xfdesktop"/>
      </property>
      <property name="Client3_PerScreen" type="bool" value="false"/>
    </property>
  </property>
</channel>
"#;

/// The command line that starts `session` on its own session bus.
fn session_argv(session: &str, dbus_launch: bool) -> Vec<String> {
    if dbus_launch {
        vec![
            "dbus-launch".into(),
            "--exit-with-session".into(),
            session.into(),
        ]
    } else {
        vec![session.into()]
    }
}

/// Run `session` on the desktop and keep it running: a person who logs out
/// of it, or a session that crashes, gets a fresh one (at most 5 within ten
/// minutes, so a session that cannot start does not spin). Returns the first
/// session's `(pid, starttime)` root record.
fn spawn_session(env: &DesktopEnv, session: &str) -> Result<i32> {
    // FR-120 P4 — the bundle's own desktop: its xfce4-session under its own
    // D-Bus (whose config names the bundle's service directory, so xfconfd
    // and the rest are activated from the bundle), with its environment.
    let bundled = if session == BUNDLED_SESSION {
        Some(
            env.bundle
                .clone()
                .filter(Bundle::has_desktop)
                .context("the package's desktop runtime is not unpacked")?,
        )
    } else {
        None
    };
    if let Some(b) = &bundled {
        // Isolate bundled Xfce XDG_CONFIG_HOME / XDG_CACHE_HOME inside VD's
        // private dir so `preseed_xfce` NEVER mutates an `xrdp` user's
        // `~/.config/xfce4`.
        if let Some(pdir) = env.private_dir.as_deref() {
            let xdg_cfg = pdir.join("xdg-config");
            let xdg_cache = pdir.join("xdg-cache");
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                let _ = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&xdg_cfg);
                let _ = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&xdg_cache);
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::create_dir_all(&xdg_cfg);
                let _ = std::fs::create_dir_all(&xdg_cache);
            }
            preseed_xfce_at(
                &xdg_cfg,
                Some(b.root.join("root/etc/xdg/xfce4/panel/default.xml")),
                true,
            );
        }
    } else if session.contains("xfce")
        && let Some(h) = &env.home
    {
        preseed_xfce(h, None);
    }
    let gen_ = SESSION_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    let vd_gen = env.vd_gen;
    *SESSION_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let (argv, extra): (Vec<String>, Vec<(String, String)>) = match &bundled {
        Some(b) => (
            vec![
                b.bin("dbus-launch").to_string_lossy().into_owned(),
                format!(
                    "--config-file={}",
                    b.root.join("etc/session.conf").display()
                ),
                "--exit-with-session".into(),
                b.bin("xfce4-session").to_string_lossy().into_owned(),
            ],
            b.desktop_vars_isolated(|k| std::env::var(k).ok(), env.private_dir.as_deref()),
        ),
        None => (
            session_argv(session, binary_on_path("dbus-launch").is_some()),
            Vec::new(),
        ),
    };
    let unset: &[&str] = if bundled.is_some() {
        DESKTOP_UNSET_VARS
    } else {
        &[]
    };
    // What the session prints goes next to its Xauthority / private dir: a
    // session that keeps dying says why (0.4.179's panel abort on a host
    // without a MIME database printed its reason to /dev/null).
    let log = env
        .private_dir
        .as_deref()
        .or_else(|| env.auth.as_deref().and_then(Path::parent))
        .map(|d| d.join("session.log"));
    let log_for_launch = log.clone();
    // If the session cannot be kept up: a terminal on the same desktop (the
    // bundle's, with the session's environment, else the host's), so the
    // person who connects can still work and see why.
    let fallback_terminal: Option<(std::path::PathBuf, Vec<(String, String)>)> = bundled
        .as_ref()
        .map(|b| (b.bin("xfce4-terminal"), extra.clone()))
        .filter(|(t, _)| t.exists())
        .or_else(|| {
            ["x-terminal-emulator", "xterm"]
                .into_iter()
                .find_map(binary_on_path)
                .map(|t| (t, Vec::new()))
        });
    let launch = move |env: &DesktopEnv| -> std::io::Result<Child> {
        let mut cmd = env.command(&argv[0]);
        cmd.args(&argv[1..]).env("XDG_SESSION_TYPE", "x11");
        if let Some(f) = log_for_launch.as_deref().and_then(|p| session_log(p).ok())
            && let Ok(f2) = f.try_clone()
        {
            cmd.stdout(f2).stderr(f);
        }
        for k in unset {
            cmd.env_remove(k);
        }
        cmd.envs(extra.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        if let Some(rt) = env
            .private_dir
            .as_deref()
            .or_else(|| env.auth.as_deref().and_then(Path::parent))
            .map(|d| d.join("runtime"))
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                let _ = std::fs::DirBuilder::new().mode(0o700).create(&rt);
            }
            if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
                cmd.env("XDG_RUNTIME_DIR", &rt);
            }
        }
        cmd.spawn()
    };
    let mut child = launch(env).with_context(|| format!("starting {session}"))?;
    let first = child.id() as i32;
    let env = env.clone();
    let session = session.to_string();
    std::thread::Builder::new()
        .name("vd-session".into())
        .spawn(move || {
            let mut restarts: Vec<Instant> = Vec::new();
            loop {
                let current_pid = child.id() as i32;
                let status = child.wait();
                // P0.2 — the child has just been reaped; prune its root PID
                // immediately so `kill_tree` can never target a recycled PID.
                #[cfg(target_os = "linux")]
                prune_root_pid(vd_gen, current_pid);

                if !supervisor_still_valid(vd_gen, gen_) {
                    return; // torn down, stopping, or replaced by another session/generation
                }
                restarts.retain(|t| t.elapsed() < Duration::from_secs(600));
                if restarts.len() >= 5 {
                    let tail = log.as_deref().map(|p| log_tail(p, 12)).unwrap_or_default();
                    warn!(%session, ?status, log = ?log, %tail, "virtual-desktop: the desktop session keeps ending — not restarting it again");
                    let terminal = if supervisor_still_valid(vd_gen, gen_) {
                        fallback_terminal.as_ref().is_some_and(|(t, vars)| {
                            let mut cmd = env.command(t);
                            if t.ends_with("xfce4-terminal") {
                                cmd.arg("--disable-server");
                            }
                            for k in unset {
                                cmd.env_remove(k);
                            }
                            cmd.envs(vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));
                            match cmd.spawn() {
                                Ok(mut c) => {
                                    #[cfg(target_os = "linux")]
                                    if !register_root_if_valid(vd_gen, gen_, c.id() as i32) {
                                        let _ = c.kill();
                                        let _ = c.wait();
                                        return false;
                                    }
                                    true
                                }
                                Err(_) => false,
                            }
                        })
                    } else {
                        false
                    };
                    if supervisor_still_valid(vd_gen, gen_) {
                        *SESSION_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(failure_note(&tail, terminal, log.as_deref()));
                    }
                    return;
                }
                restarts.push(Instant::now());
                info!(%session, ?status, "virtual-desktop: the desktop session ended — starting a fresh one");
                // P0.1 — interruptible 2 s wait that re-checks BOTH `SESSION_GEN`
                // and `VD_TREE (vd_gen, !stopping)` AFTER sleeping so teardown
                // can NEVER be resurrected mid-stop or register into a newer gen.
                if !supervisor_wait_if_valid(vd_gen, gen_, Duration::from_secs(2)) {
                    return;
                }
                match launch(&env) {
                    Ok(mut c) => {
                        #[cfg(target_os = "linux")]
                        if !register_root_if_valid(vd_gen, gen_, c.id() as i32) {
                            // Teardown raced while `launch()` was spawning:
                            // immediately kill & reap the orphan and exit.
                            let _ = c.kill();
                            let _ = c.wait();
                            return;
                        }
                        child = c;
                    }
                    Err(e) => {
                        warn!(%session, %e, "virtual-desktop: could not start the desktop session again");
                        return;
                    }
                }
            }
        })
        .context("spawning the session supervisor")?;
    Ok(first)
}

/// Set when the desktop session could not be kept up: the one sentence a
/// viewer is told (`rc:desktop_note`), instead of a black picture that names
/// nothing (0.4.179's minimal hosts).
static SESSION_FAILURE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// The note for a viewer when this host's desktop session could not be kept
/// up, if it could not.
pub fn session_failure() -> Option<String> {
    SESSION_FAILURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// One sentence: what happened, the session's own last error, what is left on
/// the screen, and where the full log is.
fn failure_note(tail: &str, terminal: bool, log: Option<&Path>) -> String {
    let reason = tail
        .rsplit(" | ")
        .find(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("error") || l.contains("bail out") || l.contains("abort")
        })
        .map(|l| {
            let l = l.trim();
            let cut = l.char_indices().nth(160).map(|(i, _)| i).unwrap_or(l.len());
            format!(" (last error: {})", &l[..cut])
        })
        .unwrap_or_default();
    let left = if terminal {
        "a terminal is open on it instead"
    } else {
        "only a bare screen is left"
    };
    let at = log
        .map(|p| format!(" Log: {}.", p.display()))
        .unwrap_or_default();
    format!("The desktop on this computer kept closing{reason}; {left}.{at}")
}

/// The session's log, appended across its restarts and started afresh once
/// it passes 1 MiB. Private to this daemon's user.
fn session_log(path: &Path) -> std::io::Result<std::fs::File> {
    const MAX: u64 = 1 << 20;
    let big = std::fs::metadata(path).is_ok_and(|m| m.len() > MAX);
    let mut o = std::fs::OpenOptions::new();
    o.create(true);
    if big {
        o.write(true).truncate(true);
    } else {
        o.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    o.open(path)
}

/// The last `n` non-empty lines of `path`, joined with " | " (at most 2 KiB,
/// cut at a char boundary).
fn log_tail(path: &Path, n: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(64 << 10);
    let text = String::from_utf8_lossy(&bytes[start..]);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut tail = lines[lines.len().saturating_sub(n)..].join(" | ");
    if tail.len() > 2048 {
        let mut cut = tail.len() - 2048;
        while !tail.is_char_boundary(cut) {
            cut += 1;
        }
        tail = tail[cut..].to_string();
    }
    tail
}

/// Create the per-generation private 0700 directory:
/// `/tmp/meshharbor-vd-<uid>-<pid>-g<gen>`.
#[cfg(unix)]
fn create_private_dir(generation: u64) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;
    // SAFETY: `geteuid` reads the caller's own credentials; it cannot fail.
    let uid = unsafe { libc::geteuid() };
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("meshharbor-vd-{uid}-{pid}-g{generation}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

/// A private `Xauthority` holding one MIT-MAGIC-COOKIE-1 for `display`, inside
/// the per-generation 0700 directory `private_dir`. Returns the file's path.
///
/// The entry is `FamilyWild`, so it matches the display over every local
/// transport (the socket in `/tmp/.X11-unix` and Linux's abstract one).
#[cfg(unix)]
fn write_xauthority_in(private_dir: &Path, display: &str) -> Result<std::path::PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let number = display.trim_start_matches(':');
    let cookie: [u8; 16] = rand::random();
    let path = private_dir.join("Xauthority");
    let _ = std::fs::remove_file(&path);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(&xauth_entry(number, &cookie))?;
    Ok(path)
}

/// One `.Xauthority` record: family, then address, display number, auth name
/// and data, each a big-endian u16 length and its bytes.
fn xauth_entry(number: &str, cookie: &[u8]) -> Vec<u8> {
    const FAMILY_WILD: u16 = 0xFFFF;
    let mut out = FAMILY_WILD.to_be_bytes().to_vec();
    for field in [&b""[..], number.as_bytes(), b"MIT-MAGIC-COOKIE-1", cookie] {
        out.extend_from_slice(&(field.len() as u16).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// FR-120 P2 — the cookie file of the running desktop, when it has one: the
/// daemon exports it as `XAUTHORITY` next to `DISPLAY`.
static XAUTHORITY: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

pub fn xauthority() -> Option<std::path::PathBuf> {
    if let Some(t) = current_target() {
        return t.xauthority;
    }
    XAUTHORITY.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// FR-108 P2 — the X server behind the desktop. Only Xorg with the dummy
/// driver can change its mode at runtime; Xvfb has one mode, its start size,
/// and `xrandr --newmode` there keeps nothing (spec §8 row 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Server {
    Xvfb,
    XorgDummy,
}

/// The real Xorg binary, never the console-only wrapper, which refuses an
/// unprivileged caller that is not on a VT.
const XORG_BINARIES: &[&str] = &["/usr/lib/xorg/Xorg", "/usr/libexec/Xorg", "/usr/lib/Xorg"];

/// `xserver-xorg-video-dummy`, wherever a distribution puts its modules.
const DUMMY_DRIVERS: &[&str] = &[
    "/usr/lib/xorg/modules/drivers/dummy_drv.so",
    "/usr/lib64/xorg/modules/drivers/dummy_drv.so",
    "/usr/lib/x86_64-linux-gnu/xorg/modules/drivers/dummy_drv.so",
    "/usr/lib/aarch64-linux-gnu/xorg/modules/drivers/dummy_drv.so",
];

/// The dummy driver's framebuffer, in KiB: room for an 8K desktop.
pub const XORG_VIDEO_RAM_KIB: u64 = 256_000;

/// FR-108 P2 — the kill switch: `VIRTUAL_DESKTOP_SERVER=xvfb` (through
/// `node_env`: the env var under any of its names, then the config) keeps the
/// desktop on Xvfb, as before P2, wherever the dummy driver is installed.
fn server_forced_xvfb(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| v.trim().eq_ignore_ascii_case("xvfb"))
}

/// FR-108 P2 — Xorg with the dummy driver, when the real binary, the driver
/// and `xrandr` (which switches its modes) are all installed and the kill
/// switch is not set. The first file of each list that exists is used.
fn xorg_dummy() -> Option<std::path::PathBuf> {
    if server_forced_xvfb(tunnel_core::env::node_env("VIRTUAL_DESKTOP_SERVER").as_deref()) {
        return None;
    }
    pick_xorg_dummy(
        |p| Path::new(p).is_file(),
        binary_on_path("xrandr").is_some(),
    )
}

/// [`xorg_dummy`]'s decision, with the filesystem behind `exists` so it is
/// testable.
fn pick_xorg_dummy(exists: impl Fn(&str) -> bool, xrandr: bool) -> Option<std::path::PathBuf> {
    let xorg = XORG_BINARIES.iter().find(|p| exists(p))?;
    if !DUMMY_DRIVERS.iter().any(|p| exists(p)) || !xrandr {
        return None;
    }
    Some(std::path::PathBuf::from(xorg))
}

/// FR-108 P2 — the dummy driver's config. The start mode is the configured
/// resolution exactly, as a `meshharbor-WxH` modeline: the dummy driver's own
/// default would be 2048x1536. ⚠️ `ReducedBlanking` is not decoration: the
/// modelines carry reduced blanking, and without the option Xorg drops the
/// start mode ("monitor doesn't support reduced blanking") and starts at its
/// default, leaving nothing named to restore to. No input devices: input
/// arrives through XTest, as on Xvfb, and a desktop that adds the host's real
/// devices would take the person's keyboard.
fn xorg_conf(w: u32, h: u32) -> String {
    let (name, timings) = crate::display_match::modeline(w, h);
    format!(
        r#"Section "ServerFlags"
  Option "AutoAddDevices" "false"
  Option "AutoEnableDevices" "false"
  Option "DontVTSwitch" "true"
  Option "BlankTime" "0"
  Option "StandbyTime" "0"
  Option "SuspendTime" "0"
  Option "OffTime" "0"
EndSection
Section "Device"
  Identifier "meshharbor-dummy"
  Driver "dummy"
  VideoRam {XORG_VIDEO_RAM_KIB}
EndSection
Section "Monitor"
  Identifier "meshharbor-monitor"
  HorizSync 1.0 - 2000.0
  VertRefresh 1.0 - 200.0
  Option "ReducedBlanking" "true"
  Modeline "{name}" {timings}
EndSection
Section "Screen"
  Identifier "meshharbor-screen"
  Device "meshharbor-dummy"
  Monitor "meshharbor-monitor"
  DefaultDepth 24
  SubSection "Display"
    Depth 24
    Virtual 3840 2160
    Modes "{name}"
  EndSubSection
EndSection
"#
    )
}

/// FR-108 P2 — the argv for Xorg with the dummy driver, unprivileged. Its own
/// `-configdir` (empty), so no `xorg.conf.d` snippet of the host's (a GPU's,
/// an input device's) leaks into the desktop. Like Xvfb's: no TCP, no access
/// control on the loopback socket, and no screen saver. `-dpms` too, since
/// Xorg, unlike Xvfb, carries DPMS and would blank the screen.
fn xorg_args(
    display: &str,
    conf: &Path,
    configdir: &Path,
    log: &Path,
    auth: Option<&Path>,
) -> Vec<String> {
    let mut a = vec![
        display.to_string(),
        "-config".into(),
        conf.display().to_string(),
        "-configdir".into(),
        configdir.display().to_string(),
        "-logfile".into(),
        log.display().to_string(),
        "-noreset".into(),
        "-nolisten".into(),
        "tcp".into(),
        "-s".into(),
        "0".into(),
        "-dpms".into(),
        "-novtswitch".into(),
        "-sharevts".into(),
    ];
    a.extend(access_args(auth));
    a
}

/// FR-120 P2 — who may connect: the holders of the cookie in `auth`, or
/// (`None`, the configured mode as before) anyone on this host (`-ac`).
fn access_args(auth: Option<&Path>) -> Vec<String> {
    match auth {
        Some(file) => vec!["-auth".into(), file.display().to_string()],
        None => vec!["-ac".into()],
    }
}

/// Where the desktop's Xorg keeps its config and log: private to the daemon
/// and isolated per `(uid, pid, generation)` so back-to-back generations never
/// collide on stale config/log files.
fn xorg_dir_for_gen(display: &str, generation: u64) -> std::path::PathBuf {
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = 0u32;
    std::env::temp_dir().join(format!(
        "meshharbor-xorg-{uid}-{}-g{generation}-{}",
        std::process::id(),
        display.trim_start_matches(':')
    ))
}

/// The running desktop's display and server, for display match (FR-108 P2).
static SERVER: std::sync::Mutex<Option<(String, Server)>> = std::sync::Mutex::new(None);

/// FR-108 P2 — the display of this daemon's own virtual desktop when its
/// server can change mode (Xorg with the dummy driver); `None` otherwise,
/// including on Xvfb and when no virtual desktop runs.
pub fn switchable_display() -> Option<String> {
    if let Some(t) = current_target() {
        return (t.server == Server::XorgDummy).then_some(t.display);
    }
    match &*SERVER.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((d, Server::XorgDummy)) => Some(d.clone()),
        _ => None,
    }
}

/// Whether this host's virtual desktop can switch display modes — either it is
/// currently running on `XorgDummy`, or it is armed on-demand and the host has
/// `XorgDummy` + `xrandr` available so the display will be switchable once
/// started. Lets `encode/caps.rs` report truthful capabilities while `Stopped`.
pub fn can_switch_display() -> bool {
    if switchable_display().is_some() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        armed() && xorg_dummy().is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// FR-97 P3e-2 — this daemon runs its own virtual desktop, on any server: its
/// `DISPLAY` is that desktop's, not a person's X11 display.
pub fn active() -> bool {
    current_target().is_some() || SERVER.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Configured virtual-desktop resolution `(width, height)`, used by
/// `displays::enumerate()` to synthesize the single virtual display while the
/// on-demand desktop is `Stopped` without failing an X11 connect.
pub fn configured_resolution() -> (u32, u32) {
    if let Some(res) = LIFECYCLE.configured_resolution_str() {
        return parse_resolution(&res);
    }
    let raw = tunnel_core::env::node_env("VIRTUAL_DESKTOP_RESOLUTION")
        .unwrap_or_else(|| "1920x1080".to_string());
    parse_resolution(&raw)
}

/// Monotonic generation counter shared between direct `start()` calls and the
/// 6-state on-demand lifecycle.
static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn allocate_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

/// A running virtual desktop. Its `Drop` tears down ONLY its own `generation`
/// (P0.3), so dropping an older handle can never tear down a newer generation.
pub struct VirtualDesktop {
    display: String,
    generation: u64,
    /// When `false`, process-tree ownership has been transferred to
    /// `LifecycleMachine` / `VD_TREE` so `Drop` releases Rust allocations
    /// cleanly without triggering teardown (P2-2-01, replaces `mem::forget`).
    teardown_on_drop: bool,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    children: Vec<Child>,
}

impl VirtualDesktop {
    /// The `:N` display the agent should capture.
    pub fn display(&self) -> &str {
        &self.display
    }

    /// Lifecycle generation bound to this handle (P0.3).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Suppress teardown on drop without leaking `display`/`children` (P2-2-01).
    pub(crate) fn disarm_drop(&mut self) {
        self.teardown_on_drop = false;
    }
}

impl Drop for VirtualDesktop {
    fn drop(&mut self) {
        if !self.teardown_on_drop {
            return;
        }
        // P0.3 — generation-bound teardown: only tear down if this handle's
        // generation still matches the active generation.
        #[cfg(target_os = "linux")]
        teardown_if_generation(self.generation);
        // Every other platform never enters `start` (the call site is
        // `#[cfg(target_os = "linux")]`); keep the simple child kill for the
        // struct's own invariants and for a hypothetical future caller.
        #[cfg(not(target_os = "linux"))]
        for c in &mut self.children {
            let _ = c.kill();
        }
    }
}

// ---------------------------------------------------------------------------
// Teardown — reach every descendant, not just our direct children (#1684)
// ---------------------------------------------------------------------------
//
// The failure this fixes: on a host running a virtual desktop, `meshharbor
// restart` took 96 s and the CLI reported failure at 60 s though the restart
// worked. The daemon runs under systemd `KillMode=control-group`,
// `TimeoutStopSec=90s`; once the daemon exits, systemd must empty the unit's
// cgroup, and the desktop's `at-spi-bus-launcher` — a setsid'd grandchild that
// ignores SIGTERM — kept the cgroup non-empty until systemd SIGKILLed it 90 s
// later, then paid `RestartSec` on top.
//
// So the daemon takes its own desktop down before it leaves. Two facts shape
// how:
//
//   * The children are spawned into a dedicated process GROUP ([`start`]), so
//     `killpg` reaches every one that stayed in it — but a grandchild that
//     called `setsid` (at-spi, a D-Bus service) has left the group.
//   * `setsid` changes the session and the group, never the PARENT, so a
//     descendant is still reachable by walking `/proc` parent links down from
//     our direct children. We snapshot `/proc` BEFORE signalling anything, so
//     the links are still intact (nothing has been reparented to init yet).
//
// The union of the two — group members and the parent-link closure of our
// children — is every process the daemon spawned for the desktop, and nothing
// else. SIGTERM, a short grace, then SIGKILL for the SIGTERM-deaf remainder.

/// The desktop's process group and the direct children we spawned, recorded
/// when [`start`] succeeds so [`teardown`] can run without the
/// [`VirtualDesktop`] handle — the graceful exit paths (`exit_for_requested_restart`,
/// the SIGTERM arm of `run_cmd`) reach it as a free function.
#[cfg(target_os = "linux")]
static VD_TREE: std::sync::Mutex<Option<TreeHandle>> = std::sync::Mutex::new(None);

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RootProc {
    pid: i32,
    /// Field 22 of `/proc/<pid>/stat` captured at spawn time (P0.2).
    /// Prevents signaling an unrelated recycled PID (e.g. an `xrdp` session)
    /// if a root child was already reaped before teardown.
    starttime: Option<u64>,
}

#[cfg(target_os = "linux")]
impl RootProc {
    fn from_pid(pid: i32) -> Self {
        Self {
            pid,
            starttime: read_proc_stat(pid).map(|i| i.starttime),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct TreeHandle {
    /// Lifecycle generation owning this process tree (P0.1 / P0.3).
    vd_gen: u64,
    /// Marked `true` as soon as teardown begins so `vd-session` never spawns
    /// a replacement child during teardown (P0.1).
    stopping: bool,
    /// The process group all our children were placed in (`None` if we could
    /// not create one — then only the parent-link closure is used).
    pgid: Option<i32>,
    /// The direct children we spawned, with `/proc` starttime identities (P0.2).
    roots: Vec<RootProc>,
    /// Per-generation private dir (`/tmp/meshharbor-vd-<uid>-<pid>-g<gen>`).
    private_dir: Option<PathBuf>,
    /// Per-generation Xorg config/log dir (when running `XorgDummy`).
    xorg_dir: Option<PathBuf>,
}

/// P0.2 — remove a root PID from `VD_TREE` as soon as it has been reaped
/// (`child.wait()` in `vd-session`), preventing stale root PID accumulation.
#[cfg(target_os = "linux")]
fn prune_root_pid(vd_gen: u64, pid: i32) {
    let mut guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = guard.as_mut()
        && t.vd_gen == vd_gen
    {
        t.roots.retain(|r| r.pid != pid);
    }
}

/// P0.1 / P0.2 — register a newly spawned root child ONLY if `VD_TREE` still
/// belongs to `vd_gen`, is NOT stopping, and `SESSION_GEN == session_gen`.
/// Returns `false` if teardown raced so the caller immediately kills & reaps it.
#[cfg(target_os = "linux")]
fn register_root_if_valid(vd_gen: u64, session_gen: u64, pid: i32) -> bool {
    let root = RootProc::from_pid(pid);
    let mut guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
    if SESSION_GEN.load(std::sync::atomic::Ordering::SeqCst) != session_gen {
        return false;
    }
    if let Some(t) = guard.as_mut()
        && t.vd_gen == vd_gen
        && !t.stopping
    {
        t.roots.push(root);
        true
    } else {
        false
    }
}

/// One process, as `/proc` reports it, for [`select_targets`] — and, through
/// `starttime`, an IDENTITY. A pid is recycled by the kernel once the process
/// that held it is reaped; a (pid, starttime) pair is not, within one boot. This
/// code SIGKILLs as root, so before it signals ANY process (including roots —
/// P0.2) it proves the pid still means what was recorded ([`same_process`]).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcInfo {
    pid: i32,
    ppid: i32,
    pgid: i32,
    /// Field 22 of `/proc/<pid>/stat`: when the process started, in clock
    /// ticks since boot. A recycled pid carries a later one.
    starttime: u64,
}

/// Whether `pgid` (whose leader is Xvfb/Xorg) is still valid and NOT known to
/// have been recycled to a different process.
#[cfg(target_os = "linux")]
fn pgid_not_recycled(snapshot: &[ProcInfo], roots: &[RootProc], pgid: i32) -> bool {
    let Some(leader_root) = roots.iter().find(|r| r.pid == pgid) else {
        return true;
    };
    let Some(expected_st) = leader_root.starttime else {
        return true;
    };
    match snapshot.iter().find(|p| p.pid == pgid) {
        Some(p) => p.starttime == expected_st,
        None => true,
    }
}

/// The pids to signal: everything in our process group, plus the transitive
/// parent-link closure of `roots` — the desktop's whole tree including
/// grandchildren that `setsid`'d out of the group. Never `self_pid` (the
/// daemon), pid 0, or pid 1, whatever the links say, and never a root whose
/// PID has been recycled to a different `starttime` (P0.2). Pure, so the
/// selection is unit-tested against synthetic `/proc` snapshots.
#[cfg(target_os = "linux")]
fn select_targets(
    snapshot: &[ProcInfo],
    roots: &[RootProc],
    pgid: Option<i32>,
    self_pid: i32,
) -> std::collections::BTreeSet<i32> {
    use std::collections::BTreeSet;
    let mut targets: BTreeSet<i32> = BTreeSet::new();
    // Group members (skip if the group leader's PID was recycled).
    if let Some(g) = pgid.filter(|g| *g > 1 && pgid_not_recycled(snapshot, roots, *g)) {
        for p in snapshot.iter().filter(|p| p.pgid == g) {
            targets.insert(p.pid);
        }
    }
    // The direct children we hold, skipping any whose PID was recycled to a
    // different starttime (P0.2).
    for r in roots {
        if r.pid <= 1 {
            continue;
        }
        if let Some(expected_st) = r.starttime
            && let Some(live) = snapshot.iter().find(|p| p.pid == r.pid)
            && live.starttime != expected_st
        {
            continue;
        }
        targets.insert(r.pid);
    }
    // Parent-link closure: repeatedly pull in any process whose parent is
    // already a target. Bounded by the snapshot size — each pass adds at least
    // one pid or we stop.
    loop {
        let mut grew = false;
        for p in snapshot {
            if p.pid > 1 && !targets.contains(&p.pid) && targets.contains(&p.ppid) {
                targets.insert(p.pid);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    // Never the daemon itself, and never pid 0/1 — a stray link to them is a
    // reparenting we must not follow into.
    targets.remove(&self_pid);
    targets.remove(&0);
    targets.remove(&1);
    targets
}

/// Read `/proc` into [`ProcInfo`]s. Linux-only.
#[cfg(target_os = "linux")]
fn read_proc_snapshot() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if let Some(info) = read_proc_stat(pid) {
            out.push(info);
        }
    }
    out
}

/// The fields this module reads from one `/proc/<pid>/stat` line: state (f3),
/// ppid (f4), pgrp (f5) and starttime (f22). The comm field (f2) is
/// parenthesised and may itself contain spaces and `)`, so split on the LAST
/// `)` and count space-separated fields from there — field `k` sits at index
/// `k - 3`. `None` if any of the four is missing or unparseable.
#[cfg(target_os = "linux")]
fn parse_stat(raw: &str) -> Option<(&str, i32, i32, u64)> {
    let rparen = raw.rfind(')')?;
    let fields: Vec<&str> = raw[rparen + 1..].split_whitespace().collect();
    let state = fields.first()?;
    let ppid = fields.get(1)?.parse::<i32>().ok()?;
    let pgid = fields.get(2)?.parse::<i32>().ok()?;
    let starttime = fields.get(19)?.parse::<u64>().ok()?;
    Some((state, ppid, pgid, starttime))
}

/// Read `/proc/<pid>/stat` into a [`ProcInfo`]. Linux-only.
#[cfg(target_os = "linux")]
fn read_proc_stat(pid: i32) -> Option<ProcInfo> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_state, ppid, pgid, starttime) = parse_stat(&raw)?;
    Some(ProcInfo {
        pid,
        ppid,
        pgid,
        starttime,
    })
}

/// Is the process that `/proc/<pid>/stat` NOW describes (`current_stat`) the
/// same one `snapshot` recorded? Equal starttimes say yes. Pure; `false` for
/// anything unparseable — when in doubt, do not signal.
#[cfg(target_os = "linux")]
fn same_process(snapshot: &ProcInfo, current_stat: &str) -> bool {
    matches!(parse_stat(current_stat), Some((_, _, _, st)) if st == snapshot.starttime)
}

/// Is `pid` a live process (not gone, not a zombie/dead)? A zombie still
/// answers `kill(pid, 0)` until it is reaped, so liveness reads the `/proc`
/// state rather than signalling.
#[cfg(target_os = "linux")]
fn is_running(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(raw) => match raw.rfind(')') {
            Some(rp) => !matches!(
                raw[rp + 1..].split_whitespace().next(),
                Some("Z") | Some("X") | Some("x") | None
            ),
            None => false,
        },
        Err(_) => false,
    }
}

/// SIGTERM the desktop tree, wait a bounded grace, SIGKILL the remainder, and
/// reap our direct children. Idempotent: takes the recorded tree, so a second
/// call finds nothing and returns at once. Safe to call from every graceful
/// exit path and from `Drop`.
///
/// No-op on non-Linux (the desktop is Linux-only) and no-op when no desktop was
/// started.
pub fn teardown() {
    LIFECYCLE.teardown_now(None);
}

/// P0.3 — generation-bound teardown: ONLY tear down if `expected_gen` still
/// matches the active virtual desktop generation. Prevents an older
/// `VirtualDesktop::drop()` handle from tearing down a newer generation.
pub fn teardown_if_generation(expected_gen: u64) {
    LIFECYCLE.teardown_now(Some(expected_gen));
}

/// Core process-tree teardown and consumer invalidation, optionally fenced to
/// `expected_gen`. Runs synchronously (invoke from `spawn_blocking` when called
/// from async lifecycle code).
fn teardown_generation_inner(expected_gen: Option<u64>) {
    #[cfg(target_os = "linux")]
    {
        let handle = {
            let mut guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
            let matches = match (guard.as_ref(), expected_gen) {
                (Some(t), Some(g)) => t.vd_gen == g,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if !matches {
                return;
            }
            if let Some(t) = guard.as_mut() {
                t.stopping = true;
            }
            // Bump SESSION_GEN and take the tree handle under `VD_TREE`, then
            // DROP `VD_TREE` BEFORE calling `wake_supervisors()` (P1-2-01) so
            // our lock order never inverts `SUPERVISOR_WAKE -> VD_TREE`.
            SESSION_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            guard.take()
        };
        wake_supervisors();
        let Some(handle) = handle else { return };

        // Clear published target immediately so no new consumer connects to
        // the dying display while teardown runs.
        {
            let mut cur = CURRENT_TARGET.write().unwrap_or_else(|e| e.into_inner());
            if expected_gen.is_none()
                || cur
                    .as_ref()
                    .is_some_and(|t| t.generation == handle.vd_gen)
            {
                *cur = None;
            }
        }
        *DESKTOP_ENV.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *XAUTHORITY.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *SERVER.lock().unwrap_or_else(|e| e.into_inner()) = None;

        kill_tree(&handle.roots, handle.pgid, TEARDOWN_GRACE);

        if let Some(dir) = handle.private_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        if let Some(dir) = handle.xorg_dir {
            let _ = std::fs::remove_dir_all(dir);
        }

        // Run all subsystem invalidation hooks so cached X11 handles, gates,
        // input injectors, display-match state, and layout snapshots reset
        // cleanly for the next generation.
        run_teardown_invalidation_hooks();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_gen;
    }
}

#[cfg(target_os = "linux")]
fn run_teardown_invalidation_hooks() {
    #[cfg(feature = "clipboard")]
    crate::clipboard::reset_for_vd_teardown();
    crate::input::arbiter::reset_injector_after_drain();
    crate::display_match::reset_for_vd_teardown();
    #[cfg(feature = "enigo-input")]
    crate::input::layout_x11::reset_for_vd_teardown();
    crate::mem_trim::after_session_ended();
}

/// The process operations [`kill_tree_with`] performs, behind a seam so that
/// the ORDER they happen in — every signal before any reap, every non-root
/// signal behind an identity check — is provable in a unit test without a
/// process tree. [`RealProcs`] is `/proc` + libc; the tests script one.
#[cfg(target_os = "linux")]
trait Procs {
    /// Every process `/proc` lists right now.
    fn snapshot(&mut self) -> Vec<ProcInfo>;
    /// `pid` is a live (not gone, not zombie) process.
    fn is_running(&mut self, pid: i32) -> bool;
    /// `info.pid` is still the process `info` recorded — same starttime
    /// ([`same_process`]). `false` if it is gone, recycled or unreadable.
    fn same_process_now(&mut self, info: &ProcInfo) -> bool;
    fn signal(&mut self, pid: i32, sig: i32);
    fn killpg(&mut self, pgid: i32, sig: i32);
    /// `waitpid(WNOHANG)` each root. `true` once none of them is still an
    /// unreaped child of ours.
    fn reap(&mut self, roots: &[i32]) -> bool;
    fn sleep(&mut self, d: Duration);
}

/// The real thing. Linux-only.
#[cfg(target_os = "linux")]
struct RealProcs;

#[cfg(target_os = "linux")]
impl Procs for RealProcs {
    fn snapshot(&mut self) -> Vec<ProcInfo> {
        read_proc_snapshot()
    }
    fn is_running(&mut self, pid: i32) -> bool {
        is_running(pid)
    }
    fn same_process_now(&mut self, info: &ProcInfo) -> bool {
        std::fs::read_to_string(format!("/proc/{}/stat", info.pid))
            .is_ok_and(|raw| same_process(info, &raw))
    }
    fn signal(&mut self, pid: i32, sig: i32) {
        if pid > 1 {
            // SAFETY: a plain `kill(2)`. `kill_tree_with` calls this only for
            // (a) one of OUR direct children, which stays an unreaped zombie
            // until the final `reap`, so its pid is reserved by the kernel and
            // cannot have been recycled, or (b) a pid whose `/proc` starttime
            // was re-read and matched the snapshot an instant ago
            // (`same_process_now`). A failure (ESRCH: gone in between) is
            // exactly what we want and not actionable.
            unsafe {
                libc::kill(pid, sig);
            }
        }
    }
    fn killpg(&mut self, pgid: i32, sig: i32) {
        if pgid > 1 {
            // SAFETY: `killpg(2)` on the group WE created in `start`. Its id is
            // Xvfb's pid — one of our roots — which stays reserved (an
            // unreaped zombie at worst) until the final `reap`, so the group id
            // cannot have been handed to an unrelated group in the meantime.
            unsafe {
                libc::killpg(pgid, sig);
            }
        }
    }
    fn reap(&mut self, roots: &[i32]) -> bool {
        let mut all_done = true;
        for &pid in roots {
            if pid > 1 {
                let mut status: libc::c_int = 0;
                // SAFETY: `waitpid` on our own child with `WNOHANG`. Returns the
                // pid once reaped, 0 while it still runs, -1/ECHILD if it is not
                // (or no longer) our child — the last two need no action.
                let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                if r == 0 {
                    all_done = false;
                }
            }
        }
        all_done
    }
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The teardown itself, separated from the global so a test can drive it
/// against a tree it built. Linux-only.
#[cfg(target_os = "linux")]
fn kill_tree(roots: &[RootProc], pgid: Option<i32>, grace: Duration) {
    kill_tree_with(&mut RealProcs, roots, pgid, grace);
}

/// SIGTERM the tree, wait `grace`, SIGKILL what is left, wait for the kills to
/// land, and only THEN reap our children. Two rules keep a root-privileged
/// SIGKILL off a recycled pid, and both are load-bearing:
///
/// 1. **Nothing is reaped until every signal has been sent.** An unreaped zombie
///    keeps its pid reserved — and, for the group leader (Xvfb), the desktop's
///    pgid with it — so `kill(root)` and both `killpg(pgid)` calls cannot land
///    on an id the kernel has handed to someone else. Reaping inside the grace
///    loop (the first cut of this code) freed exactly those numbers
///    mid-teardown. [`is_running`] already reads a zombie as not running, so the
///    grace and settle checks need no reaping to terminate.
/// 2. **EVERY pid — roots AND descendants (P0.2) — is signalled only after its
///    `/proc` starttime is re-read and matches the recorded/snapshot identity.**
///    A root child reaped by `vd-session` or a grandchild reaped by init can
///    have its pid recycled to an unrelated process (such as an `xrdp` session);
///    verifying `(pid, starttime)` before every signal guarantees we never touch
///    a recycled PID.
#[cfg(target_os = "linux")]
fn kill_tree_with(p: &mut dyn Procs, roots: &[RootProc], pgid: Option<i32>, grace: Duration) {
    use std::collections::{BTreeSet, HashMap};
    let self_pid = std::process::id() as i32;
    let root_map: HashMap<i32, Option<u64>> = roots.iter().map(|r| (r.pid, r.starttime)).collect();

    // Pass 1 — SIGTERM. Snapshot BEFORE any signal, so the parent links are
    // still intact (nothing has been reparented to init yet).
    let snap = p.snapshot();
    let group = pgid.filter(|g| *g > 1 && pgid_not_recycled(&snap, roots, *g));
    let targets = select_targets(&snap, roots, group, self_pid);
    if targets.is_empty() {
        return;
    }
    let ident: HashMap<i32, ProcInfo> = snap.iter().map(|i| (i.pid, *i)).collect();
    info!(
        count = targets.len(),
        ?pgid,
        "virtual-desktop: tearing down the desktop process tree (SIGTERM)"
    );
    let verify_target = |p: &mut dyn Procs,
                         pid: i32,
                         snap_ident: &HashMap<i32, ProcInfo>|
     -> bool {
        if let Some(expected_st) = root_map.get(&pid).copied().flatten() {
            let probe = ProcInfo {
                pid,
                ppid: 0,
                pgid: 0,
                starttime: expected_st,
            };
            p.same_process_now(&probe)
        } else {
            snap_ident
                .get(&pid)
                .is_some_and(|info| p.same_process_now(info))
        }
    };

    for &pid in &targets {
        if verify_target(p, pid, &ident) {
            p.signal(pid, libc::SIGTERM);
        }
    }
    // The group as a whole, for anything that appeared after the snapshot but
    // stayed in the group.
    if let Some(g) = group {
        p.killpg(g, libc::SIGTERM);
    }

    // Grace: poll until nothing is running, or the deadline hits. No reaping
    // here — see rule 1.
    let deadline = Instant::now() + grace;
    loop {
        if !targets.iter().any(|&t| p.is_running(t)) {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        p.sleep(Duration::from_millis(50));
    }

    // Pass 2 — SIGKILL whatever ignored SIGTERM (at-spi does). A fresh snapshot
    // catches anything that forked during the grace; EVERY pid's identity
    // (including roots, P0.2) is verified before signaling.
    let snap2 = p.snapshot();
    let group2 = group.filter(|g| pgid_not_recycled(&snap2, roots, *g));
    let survivors = select_targets(&snap2, roots, group2, self_pid);
    let ident2: HashMap<i32, ProcInfo> = snap2.iter().map(|i| (i.pid, *i)).collect();
    let kill_set: BTreeSet<i32> = targets.union(&survivors).copied().collect();
    let mut killed = 0usize;
    for &pid in &kill_set {
        if !p.is_running(pid) {
            continue;
        }
        let ours = if let Some(expected_st) = root_map.get(&pid).copied().flatten() {
            let probe = ProcInfo {
                pid,
                ppid: 0,
                pgid: 0,
                starttime: expected_st,
            };
            p.same_process_now(&probe)
        } else if survivors.contains(&pid) {
            ident2.get(&pid).is_some_and(|i| p.same_process_now(i))
        } else {
            ident.get(&pid).is_some_and(|i| p.same_process_now(i))
        };
        if ours {
            p.signal(pid, libc::SIGKILL);
            killed += 1;
        }
    }
    if let Some(g) = group2 {
        p.killpg(g, libc::SIGKILL);
    }

    // Settle: wait for the SIGKILLs to actually take effect. A process the
    // kernel has been told to SIGKILL lingers a few ms in `/proc` as R/S before
    // it is torn down, and the whole point is that when the daemon exits,
    // systemd finds the cgroup EMPTY. Bounded. Still no reaping.
    let settle = Instant::now() + Duration::from_secs(1);
    while Instant::now() < settle {
        if !kill_set.iter().any(|&t| p.is_running(t)) {
            break;
        }
        p.sleep(Duration::from_millis(20));
    }
    if killed > 0 {
        info!(
            killed,
            "virtual-desktop: SIGKILLed processes that ignored SIGTERM"
        );
    }

    // Reap LAST — and only now (rule 1). Bounded, so the unit's cgroup does not
    // keep our zombies: they were SIGKILLed above and exit within milliseconds.
    let root_pids: Vec<i32> = roots.iter().map(|r| r.pid).collect();
    let reap_by = Instant::now() + Duration::from_secs(1);
    while !p.reap(&root_pids) && Instant::now() < reap_by {
        p.sleep(Duration::from_millis(20));
    }
}

/// Bring up Xvfb/XorgDummy + WM/session + startup apps. Errors (with an
/// actionable message) if the required binaries are missing or the X server
/// doesn't come up.
pub fn start(cfg: &Config) -> Result<VirtualDesktop> {
    let generation = allocate_generation();
    start_for_generation(cfg, generation, &|| false).map(|(vd, _target)| vd)
}

/// Internal per-generation startup used by both [`start`] and the 6-state
/// [`LifecycleMachine`]. Never mutates process-wide `DISPLAY`/`XAUTHORITY` env
/// vars; publishes the explicit `(gen, display, xauthority, server)` into
/// [`CURRENT_TARGET`] once authenticated.
fn start_for_generation(
    cfg: &Config,
    generation: u64,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(VirtualDesktop, VdTarget)> {
    if is_cancelled() {
        bail!("virtual-desktop: aborted before startup due to daemon shutdown");
    }
    let bundle = Bundle::find();
    preflight(cfg, bundle.as_ref())?;
    let (w, h) = parse_resolution(&cfg.resolution);
    let mut children = Vec::new();

    #[cfg(unix)]
    let private_dir = Some(create_private_dir(generation)?);
    #[cfg(not(unix))]
    let private_dir: Option<PathBuf> = None;

    let (mut x, server, dpy, auth, xorg_dir) = match spawn_x_server(
        w,
        h,
        cfg.cookie_auth,
        bundle.as_ref(),
        generation,
        private_dir.as_deref(),
        is_cancelled,
    ) {
        Ok(v) => v,
        Err(e) => {
            if let Some(d) = &private_dir {
                let _ = std::fs::remove_dir_all(d);
            }
            return Err(e);
        }
    };
    let pgid = group_of(&x);
    let x_pid = x.id() as i32;
    if is_cancelled() {
        #[cfg(target_os = "linux")]
        {
            let roots = vec![RootProc::from_pid(x_pid)];
            kill_tree(&roots, pgid, TEARDOWN_GRACE);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = x.kill();
            let _ = x.wait();
        }
        let _ = x.try_wait();
        if let Some(d) = &private_dir {
            let _ = std::fs::remove_dir_all(d);
        }
        if let Some(d) = &xorg_dir {
            let _ = std::fs::remove_dir_all(d);
        }
        bail!("virtual-desktop: aborted after X server startup due to daemon shutdown");
    }
    *XAUTHORITY.lock().unwrap_or_else(|e| e.into_inner()) = auth.clone();
    // FR-120 P3 — the desktop's own programs find the bundled ones (the
    // twm menu's terminal) by name; the bundle is never put first.
    // FR-120 P4 — the bundled desktop's programs find each other first; the
    // shim takes the directory out again for every host program they start.
    let path_env = bundle.as_ref().map(|b| {
        let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
            .map(|p| std::env::split_paths(&p).collect())
            .unwrap_or_default();
        if cfg.session.as_deref() == Some(BUNDLED_SESSION) {
            dirs.insert(0, b.root.join("bin"));
        } else {
            dirs.push(b.root.join("bin"));
        }
        std::env::join_paths(dirs).unwrap_or_default()
    });
    let home = account_home();
    // libX11's locale database, which a host with no X packages lacks; twm
    // cannot make a font set without one.
    let locale_dir = bundle
        .as_ref()
        .and_then(|b| b.share("X11/locale"))
        .filter(|_| !Path::new("/usr/share/X11/locale").is_dir());
    // FR-120 P2 — the automatic desktop's own files sit inside its per-gen
    // private dir: a readable terminal (X resources), and a fontconfig
    // configuration that adds the bundle's font to the host's.
    let pdir_ref = private_dir.as_deref();
    let resources = pdir_ref.and_then(|d| {
        let p = d.join("Xresources");
        std::fs::write(&p, XRESOURCES).ok().map(|()| p)
    });
    let fonts_conf = pdir_ref
        .zip(
            bundle
                .as_ref()
                .and_then(|b| b.share("fonts").map(|f| (b, f))),
        )
        .and_then(|(d, (b, fonts))| {
            let p = d.join("fonts.conf");
            let rules = bundled_font_rules(b, Path::new("/etc/fonts/fonts.conf"));
            std::fs::write(&p, fonts_conf(&fonts, d, rules.as_deref()))
                .ok()
                .map(|()| p)
        });
    // The desktop's group id is the X server's pid (a group leader's pgid ==
    // its pid); captured above right after `spawn_x_server`.
    let env = DesktopEnv {
        display: dpy.clone(),
        auth: auth.clone(),
        private_dir: private_dir.clone(),
        path: path_env,
        home,
        locale_dir,
        fonts_conf,
        resources,
        pgid,
        bundle: bundle.clone(),
        vd_gen: generation,
    };
    *DESKTOP_ENV.lock().unwrap_or_else(|e| e.into_inner()) = Some(env.clone());
    children.push(x);

    // Final cancellation fence right before publishing `VD_TREE` /
    // `CURRENT_TARGET` (P1-2-02).
    if is_cancelled() {
        *DESKTOP_ENV.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *XAUTHORITY.lock().unwrap_or_else(|e| e.into_inner()) = None;
        #[cfg(target_os = "linux")]
        {
            let roots = vec![RootProc::from_pid(x_pid)];
            kill_tree(&roots, pgid, TEARDOWN_GRACE);
        }
        #[cfg(not(target_os = "linux"))]
        for c in &mut children {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(d) = &private_dir {
            let _ = std::fs::remove_dir_all(d);
        }
        if let Some(d) = &xorg_dir {
            let _ = std::fs::remove_dir_all(d);
        }
        bail!("virtual-desktop: aborted before publishing target due to daemon shutdown");
    }

    // Publish VD_TREE BEFORE spawning `vd-session` so the supervisor's
    // `supervisor_still_valid(vd_gen, session_gen)` sees this generation right
    // away even if the session exits immediately.
    #[cfg(target_os = "linux")]
    {
        let roots = vec![RootProc::from_pid(x_pid)];
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
            vd_gen: generation,
            stopping: false,
            pgid,
            roots,
            private_dir: private_dir.clone(),
            xorg_dir: xorg_dir.clone(),
        });
    }

    let target = VdTarget {
        generation: generation,
        display: dpy.clone(),
        xauthority: auth.clone(),
        server,
    };
    *SERVER.lock().unwrap_or_else(|e| e.into_inner()) = Some((dpy.clone(), server));
    *CURRENT_TARGET.write().unwrap_or_else(|e| e.into_inner()) = Some(target.clone());
    #[cfg(target_os = "linux")]
    crate::input::arbiter::notify_vd_target_activated(generation);
    info!(
        generation = generation,
        display = dpy.as_str(),
        resolution = %cfg.resolution,
        ?server,
        "virtual-desktop: X server up and authenticated"
    );

    if is_cancelled() {
        teardown_generation_inner(Some(generation));
        bail!("virtual-desktop: aborted before session launch due to daemon shutdown");
    }

    let mut session_pid = None;
    if let Some(session) = &cfg.session {
        match spawn_session(&env, session) {
            Ok(pid) => {
                session_pid = Some(pid);
                #[cfg(target_os = "linux")]
                if let Some(t) = VD_TREE.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
                    && t.vd_gen == generation
                    && !t.stopping
                {
                    t.roots.push(RootProc::from_pid(pid));
                }
            }
            Err(e) => {
                warn!(%session, error = %format!("{e:#}"), "virtual-desktop: the full desktop did not start — using the window manager")
            }
        }
    }
    if session_pid.is_none() {
        let wm = resolve_binary(&cfg.wm, bundle.as_ref());
        let mut wm_cmd = env.command(&wm);
        // FR-120 P2 — twm with no config of its own asks the person to place
        // every new window by hand, the terminal included; give it one.
        if Path::new(&wm).file_name().is_some_and(|n| n == "twm")
            && let Some(rc) = pdir_ref.and_then(|d| write_twmrc(d).ok())
        {
            wm_cmd.arg("-f").arg(rc);
        }
        match wm_cmd.spawn() {
            Ok(mut c) => {
                #[cfg(target_os = "linux")]
                let registered = {
                    let mut guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(t) = guard.as_mut()
                        && t.vd_gen == generation
                        && !t.stopping
                    {
                        t.roots.push(RootProc::from_pid(c.id() as i32));
                        true
                    } else {
                        false
                    }
                };
                #[cfg(not(target_os = "linux"))]
                let registered = true;
                if !registered {
                    let _ = c.kill();
                    let _ = c.wait();
                    bail!("virtual-desktop: torn down while spawning window manager");
                }
                children.push(c);
            }
            Err(e) => {
                warn!(wm = %cfg.wm, %e, "virtual-desktop: window manager failed to start (continuing bare)")
            }
        }
        for app in &cfg.startup {
            if is_cancelled() {
                teardown_generation_inner(Some(generation));
                bail!("virtual-desktop: aborted during startup apps due to daemon shutdown");
            }
            match env.command(app).spawn() {
                Ok(mut c) => {
                    #[cfg(target_os = "linux")]
                    let registered = {
                        let mut guard = VD_TREE.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(t) = guard.as_mut()
                            && t.vd_gen == generation
                            && !t.stopping
                        {
                            t.roots.push(RootProc::from_pid(c.id() as i32));
                            true
                        } else {
                            false
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let registered = true;
                    if !registered {
                        let _ = c.kill();
                        let _ = c.wait();
                        bail!("virtual-desktop: torn down while spawning startup app");
                    }
                    children.push(c);
                }
                Err(e) => warn!(%app, %e, "virtual-desktop: startup app failed to launch"),
            }
        }
    }
    #[cfg(all(target_os = "linux", feature = "enigo-input"))]
    crate::input::layout_x11::notify_vd_started();
    info!(
        generation = generation,
        display = dpy.as_str(),
        wm = %cfg.wm,
        session = ?cfg.session,
        apps = cfg.startup.len(),
        ?pgid,
        "virtual-desktop ready"
    );
    Ok((
        VirtualDesktop {
            display: dpy,
            generation: generation,
            teardown_on_drop: true,
            children,
        },
        target,
    ))
}

/// Spawn the desktop's X server on a free display in `:100..=:199`, verify an
/// authenticated X11 round-trip, and return `(child, server, display, auth, xorg_dir)`.
/// FR-108 P2: Xorg with the dummy driver where it is installed, so display
/// match can switch its mode; Xvfb otherwise, and also when Xorg does not come
/// up, so a failing Xorg costs only the switch, never the desktop. The server
/// LEADS a new process group of its own (`process_group(0)`), so the whole
/// desktop tree is separable from the daemon and can be torn down as a unit
/// (#1684) without ever signalling the daemon or its other children.
fn spawn_x_server(
    w: u32,
    h: u32,
    cookie_auth: bool,
    bundle: Option<&Bundle>,
    generation: u64,
    private_dir: Option<&Path>,
    is_cancelled: &(dyn Fn() -> bool + Sync),
) -> Result<(
    Child,
    Server,
    String,
    Option<std::path::PathBuf>,
    Option<std::path::PathBuf>,
)> {
    let auth_for = |dpy: &str| -> Result<Option<std::path::PathBuf>> {
        if !cookie_auth {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            let dir = private_dir
                .context("virtual-desktop: missing private directory for Xauthority")?;
            return write_xauthority_in(dir, dpy).map(Some);
        }
        #[cfg(not(unix))]
        bail!("virtual-desktop: cookie auth is Unix-only");
    };
    if let Some(xorg) = xorg_dummy() {
        let dpy = pick_display(X11_UNIX_DIR);
        let auth = auth_for(&dpy)?;
        let xdir = xorg_dir_for_gen(&dpy, generation);
        match spawn_xorg(&xorg, &dpy, &xdir, w, h, auth.as_deref()) {
            Ok(mut child) => {
                match wait_display_authenticated_cancelable(
                    &dpy,
                    auth.as_deref(),
                    Some(&mut child),
                    Duration::from_secs(15),
                    is_cancelled,
                ) {
                    Ok(()) => return Ok((child, Server::XorgDummy, dpy, auth, Some(xdir))),
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = std::fs::remove_dir_all(&xdir);
                        if is_cancelled() {
                            return Err(e);
                        }
                        warn!(%e, log = %xdir.join("Xorg.log").display(), "virtual-desktop: Xorg with the dummy driver did not come up — using Xvfb, so display match answers unsupported");
                    }
                }
            }
            Err(e) => {
                warn!(%e, "virtual-desktop: could not start Xorg with the dummy driver — using Xvfb, so display match answers unsupported");
                let _ = std::fs::remove_dir_all(&xdir);
            }
        }
    }
    if is_cancelled() {
        bail!("virtual-desktop: aborted before Xvfb spawn due to daemon shutdown");
    }
    // Picked afresh: a failed Xorg may have left its lock behind on the first.
    let dpy = pick_display(X11_UNIX_DIR);
    let auth = auth_for(&dpy)?;
    // FR-120 P3 — the host's Xvfb where it has one, else the bundle's, which
    // runs from its own `bin/` (where it looks for `xkbcomp`) with its own
    // keymaps.
    let host_xvfb = binary_on_path("Xvfb").is_some();
    let mut cmd = match bundle.filter(|_| !host_xvfb) {
        Some(b) => {
            let mut c = Command::new(b.bin("Xvfb"));
            c.current_dir(b.root.join("bin"));
            if let Some(xkb) = b.xkb_dir() {
                c.arg("-xkbdir").arg(xkb);
            }
            info!(bundle = %b.root.display(), "virtual-desktop: using the bundled X server");
            c
        }
        None => Command::new("Xvfb"),
    };
    cmd.args(xvfb_args(&dpy, w, h, auth.as_deref()))
        .args(socket_dir_args())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    lead_new_group(&mut cmd);
    let mut child = cmd.spawn().context("spawn Xvfb")?;
    if let Err(e) = wait_display_authenticated_cancelable(
        &dpy,
        auth.as_deref(),
        Some(&mut child),
        Duration::from_secs(15),
        is_cancelled,
    ) {
        // No `VirtualDesktop` yet, so Drop won't fire: kill what we spawned.
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    Ok((child, Server::Xvfb, dpy, auth, None))
}

/// FR-120 P3 — `name` as given when the host has it (or it is a path), else
/// the bundle's copy when there is one.
fn resolve_binary(name: &str, bundle: Option<&Bundle>) -> std::path::PathBuf {
    if binary_on_path(name).is_none()
        && let Some(b) = bundle.filter(|b| !name.contains('/') && b.has(name))
    {
        return b.bin(name);
    }
    std::path::PathBuf::from(name)
}

/// FR-120 P2 — the terminal's look: X's built-in `fixed` (6x13 pixels) is
/// unreadable on a 1920x1080 desktop, so xterm uses an outline font at a
/// readable size, in a window big enough to work in. Read through
/// `XENVIRONMENT`, so the twm menu's terminals get it too.
const XRESOURCES: &str = "XTerm*faceName: DejaVu Sans Mono
XTerm*faceSize: 12
XTerm*geometry: 110x32+40+40
XTerm*saveLines: 10000
XTerm*background: #1e1e1e
XTerm*foreground: #e6e6e6
XTerm*cursorColor: #e6e6e6
XTerm*selectToClipboard: true
";

/// FR-120 P3 — a fontconfig configuration: the host's own, when it has one,
/// plus the bundle's fonts, with a cache in the desktop's private directory.
/// FR-120 P4: a host with no fontconfig of its own (a minimal server) gets
/// the bundle's rules (`rules`: its `etc/fonts/conf.d` — aliases, hinting),
/// without which "Sans" and "Monospace" match no family.
fn fonts_conf(fonts: &Path, cache: &Path, rules: Option<&Path>) -> String {
    let rules = rules
        .map(|r| {
            format!(
                "  <include ignore_missing=\"yes\">{}</include>\n",
                r.display()
            )
        })
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \"fonts.dtd\">\n<fontconfig>\n  <include ignore_missing=\"yes\">/etc/fonts/fonts.conf</include>\n{rules}  <dir>{}</dir>\n  <cachedir>{}</cachedir>\n</fontconfig>\n",
        fonts.display(),
        cache.join("fontconfig").display()
    )
}

/// The bundle's fontconfig rules, for a host that has none of its own.
fn bundled_font_rules(bundle: &Bundle, host_conf: &Path) -> Option<std::path::PathBuf> {
    let rules = bundle.root.join("root/etc/fonts/conf.d");
    (!host_conf.exists() && rules.is_dir()).then_some(rules)
}

/// FR-120 P2 — a twm config for a desktop nobody sits at: windows placed by
/// themselves, and a click on the background opens a terminal.
fn write_twmrc(dir: &Path) -> Result<std::path::PathBuf> {
    let path = dir.join("twmrc");
    std::fs::write(&path, TWMRC).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

const TWMRC: &str = r##"TitleFont "fixed"
MenuFont "fixed"
IconFont "fixed"
ResizeFont "fixed"
IconManagerFont "fixed"
RandomPlacement
UsePPosition "on"
NoGrabServer
DecorateTransients
RestartPreviousState
BorderWidth 1
Color
{
    DefaultBackground "#2b3a4a"
    DefaultForeground "#ffffff"
    TitleBackground "#2b3a4a"
    TitleForeground "#ffffff"
    MenuBackground "#2b3a4a"
    MenuForeground "#ffffff"
    MenuTitleBackground "#1d2733"
    MenuTitleForeground "#ffffff"
    BorderColor "#5f7a94"
}
Button1 = : root : f.menu "desktop"
Button3 = : root : f.menu "desktop"
Button1 = : title : f.move
Button3 = : title : f.lower
Menu "desktop"
{
    "MeshHarbor"  f.title
    "Terminal"    f.exec "exec xterm &"
    "Refresh"     f.refresh
}
"##;

/// FR-108 P2 — start Xorg with the dummy driver on `dpy`, its config and log
/// in a directory of its own.
fn spawn_xorg(
    xorg: &Path,
    dpy: &str,
    dir: &Path,
    w: u32,
    h: u32,
    auth: Option<&Path>,
) -> Result<Child> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join("conf.d")).context("creating the Xorg directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let conf = dir.join("xorg.conf");
    std::fs::write(&conf, xorg_conf(w, h)).context("writing xorg.conf")?;
    let mut cmd = Command::new(xorg);
    cmd.args(xorg_args(
        dpy,
        &conf,
        &dir.join("conf.d"),
        &dir.join("Xorg.log"),
        auth,
    ))
    .args(socket_dir_args())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    lead_new_group(&mut cmd);
    cmd.spawn().context("spawn Xorg")
}

/// Place a child at the head of a NEW process group (`setpgid(0, 0)` before
/// exec). Linux-only; a no-op elsewhere (the desktop is never started there).
#[cfg(target_os = "linux")]
fn lead_new_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    cmd.process_group(0);
}
#[cfg(not(target_os = "linux"))]
fn lead_new_group(_cmd: &mut Command) {}

/// Place a child INTO the desktop's process group, if we have one. Linux-only.
#[cfg(target_os = "linux")]
fn join_group(cmd: &mut Command, pgid: Option<i32>) {
    use std::os::unix::process::CommandExt as _;
    if let Some(g) = pgid.filter(|g| *g > 1) {
        cmd.process_group(g);
    }
}
#[cfg(not(target_os = "linux"))]
fn join_group(_cmd: &mut Command, _pgid: Option<i32>) {}

/// The process group Xvfb leads — its pid, since we made it a group leader.
/// `None` on non-Linux. Reading it back from `/proc` would race a just-exec'd
/// child, so we take the leader's pid, which IS the group id by construction.
#[cfg(target_os = "linux")]
fn group_of(leader: &Child) -> Option<i32> {
    Some(leader.id() as i32)
}
#[cfg(not(target_os = "linux"))]
fn group_of(_leader: &Child) -> Option<i32> {
    None
}

/// The Xvfb command line for one virtual desktop.
///
/// Extracted from `start` so the flags are assertable — the screen-saver
/// disable below is invisible at runtime until it has already cost someone a
/// black screen, which is not a thing to leave un-locked.
fn xvfb_args(display: &str, w: u32, h: u32, auth: Option<&Path>) -> Vec<String> {
    let mut a = vec![
        display.to_string(),
        "-screen".into(),
        "0".into(),
        format!("{w}x{h}x24"),
        "-nolisten".into(),
        "tcp".into(),
        // A remote-desktop host must never blank itself. X's BUILT-IN screen
        // saver defaults to ~10 minutes and there is no local keyboard here to
        // wake it, so without this the operator eventually connects to a black
        // screen — and capture reports it faithfully, which reads as a broken
        // stream rather than a blanked one. `-s 0` disables that timeout.
        //
        // Deliberately NOT `-dpms`: Xvfb has no DPMS extension at all
        // (`Xlib: extension "DPMS" missing` on the display it serves), so the
        // flag would be inert noise. And this reaches the X SERVER only — a
        // full DE started through VIRTUAL_DESKTOP_WM/_STARTUP brings its own
        // screensaver (xfce4-screensaver blanked and then LOCKED a field host
        // on 2026-08-29, costing a measurement round), which is that DE's
        // setting to turn off and not something a server flag can reach.
        "-s".into(),
        "0".into(),
    ];
    // Access control (see `access_args`): with no cookie, none — the agent
    // may run as root while the desktop is owned by another user, and this
    // is a loopback-only server.
    a.extend(access_args(auth));
    a
}

/// Confirm the required binaries exist, else bail with the apt line.
fn preflight(cfg: &Config, bundle: Option<&Bundle>) -> Result<()> {
    let mut missing = Vec::new();
    // FR-108 P2 — Xorg with the dummy driver needs no Xvfb; FR-120 P3 — nor
    // does a package that carries its own.
    if xorg_dummy().is_none() && binary_on_path("Xvfb").is_none() && bundle.is_none() {
        missing.push("xvfb".to_string());
    }
    // FR-120 P4 — a full desktop brings its own window manager; `wm` is then
    // only the fallback if the session fails, and its absence must not keep
    // the desktop from starting (field: the P4 bundle has no twm, and a clean
    // host has no openbox, so every such host refused its own desktop).
    if cfg.session.is_none()
        && binary_on_path(&cfg.wm).is_none()
        && !bundle.is_some_and(|b| b.has(&cfg.wm))
    {
        missing.push(cfg.wm.clone());
    }
    if !missing.is_empty() {
        bail!(
            "virtual-desktop: missing required binaries. Install them, e.g.:\n    sudo apt install {}",
            missing.join(" ")
        );
    }
    Ok(())
}

/// Is `bin` an executable on `$PATH`? Absolute/relative paths are checked
/// directly. Cross-platform (uses `PATH` + the platform separator).
fn binary_on_path(bin: &str) -> Option<std::path::PathBuf> {
    if bin.contains('/') || bin.contains('\\') {
        let p = std::path::PathBuf::from(bin);
        return p.is_file().then_some(p);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let cand = dir.join(bin);
        cand.is_file().then_some(cand)
    })
}

/// Pick a free `:N` in `:100..=:199` (never colliding with `xrdp` `:10` or
/// `:99`). Falls back to `:100`.
fn pick_display(x11_dir: &str) -> String {
    pick_display_in(x11_dir, 100..=199).unwrap_or_else(|| ":100".to_string())
}

/// The first `:N` in `range` with no X socket (`<x11_dir>/X<N>`), no lock
/// (`/tmp/.X<N>-lock`) AND nobody answering on its abstract socket
/// (`@/tmp/.X11-unix/X<N>`).
///
/// - The lock: Xvfb refuses a display whose lock file exists even when the
///   socket is gone, and a crash-loop leaves a stale `/tmp/.X<N>-lock` behind.
/// - The abstract socket: it lives in the NETWORK namespace, not under `/tmp`.
///   Every WSL 2 distro of one Windows host shares one network namespace while
///   each has its own `/tmp`, so another distro's desktop on `:99` passes both
///   file checks yet answers on `@/tmp/.X11-unix/X99`, which every libxcb
///   client tries FIRST. Field (2026-11-19): a fresh install beside enrolled
///   distros took `:99` too; its session and capture reached the other
///   distro's server ("Invalid MIT-MAGIC-COOKIE-1 key") and showed nothing.
///   The same holds for containers on the host's network.
fn pick_display_in(x11_dir: &str, range: std::ops::RangeInclusive<u32>) -> Option<String> {
    range
        .into_iter()
        .find(|n| {
            let socket = Path::new(x11_dir).join(format!("X{n}"));
            let lock = Path::new("/tmp").join(format!(".X{n}-lock"));
            !socket.exists() && !lock.exists() && !abstract_x_socket_answers(&n.to_string())
        })
        .map(|n| format!(":{n}"))
}

/// Extra listen arguments for the X server: none where `/tmp/.X11-unix` can
/// take a socket; `-nolisten unix` where it cannot, so the server keeps only
/// Linux's abstract socket (`@/tmp/.X11-unix/X<N>`), which every libxcb client
/// tries first anyway.
///
/// Field (2026-11-19): WSLg bind-mounts its own socket directory over
/// `/tmp/.X11-unix` READ-ONLY. Xvfb could not create its socket there and
/// exited, leaving a stale lock, and every WSL distro was left with
/// `no_display`.
fn socket_dir_args() -> Vec<&'static str> {
    if x11_dir_writable(Path::new(X11_UNIX_DIR)) {
        Vec::new()
    } else {
        vec!["-nolisten", "unix"]
    }
}

/// Can an X server create its socket in `dir`? A missing directory can be
/// (the server creates it); an existing one must be writable, which a
/// read-only mount is not, even for root.
#[cfg(unix)]
fn x11_dir_writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if !dir.exists() {
        return true;
    }
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return true;
    };
    // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(not(unix))]
fn x11_dir_writable(_dir: &Path) -> bool {
    true
}

/// Does an X server answer on display `n`'s abstract socket? Linux only (the
/// abstract namespace); `false` elsewhere.
#[cfg(target_os = "linux")]
fn abstract_x_socket_answers(n: &str) -> bool {
    use std::os::linux::net::SocketAddrExt;
    std::os::unix::net::SocketAddr::from_abstract_name(format!("{X11_UNIX_DIR}/X{n}").as_bytes())
        .and_then(|a| std::os::unix::net::UnixStream::connect_addr(&a))
        .is_ok()
}

#[cfg(not(target_os = "linux"))]
fn abstract_x_socket_answers(_n: &str) -> bool {
    false
}

/// `"1920x1080"` → `(1920, 1080)`; anything unparseable → `(1920, 1080)`.
fn parse_resolution(s: &str) -> (u32, u32) {
    let mut it = s.split(['x', 'X']);
    match (
        it.next().and_then(|v| v.trim().parse::<u32>().ok()),
        it.next().and_then(|v| v.trim().parse::<u32>().ok()),
    ) {
        (Some(w), Some(h)) if w > 0 && h > 0 => (w, h),
        _ => {
            warn!(resolution = %s, "virtual-desktop: unparseable resolution — using 1920x1080");
            (1920, 1080)
        }
    }
}

/// Poll for the X server's socket to appear, then a short settle. `server` is
/// the X server we spawned: once it has exited, a socket that answers is
/// someone else's (another WSL distro's, say), never ours to wait for.
#[cfg_attr(not(test), allow(dead_code))]
fn wait_display_ready(
    display: &str,
    server: Option<&mut Child>,
    timeout: Duration,
) -> Result<()> {
    wait_display_ready_cancelable(display, server, timeout, &|| false)
}

fn wait_display_ready_cancelable(
    display: &str,
    mut server: Option<&mut Child>,
    timeout: Duration,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    let n = display.trim_start_matches(':');
    let sock = Path::new(X11_UNIX_DIR).join(format!("X{n}"));
    let start = Instant::now();
    while start.elapsed() < timeout {
        if is_cancelled() {
            bail!("virtual-desktop: X server readiness aborted due to daemon shutdown");
        }
        if let Some(Ok(Some(status))) = server.as_deref_mut().map(Child::try_wait) {
            bail!(
                "virtual-desktop: the X server for display {display} exited before it came up ({status})"
            );
        }
        if sock.exists() || abstract_x_socket_answers(n) {
            std::thread::sleep(Duration::from_millis(300));
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("virtual-desktop: X server display {display} did not become ready within {timeout:?}")
}

/// Poll for the X server's socket to appear AND verify an authenticated X11
/// protocol round-trip using `(display, auth)` (never reading process env).
fn wait_display_authenticated_cancelable(
    display: &str,
    auth: Option<&Path>,
    mut server: Option<&mut Child>,
    timeout: Duration,
    is_cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    let start = Instant::now();
    wait_display_ready_cancelable(display, server.as_deref_mut(), timeout, is_cancelled)?;
    #[cfg(all(
        target_os = "linux",
        any(
            feature = "scrap-capture",
            feature = "enigo-input",
            feature = "clipboard",
            feature = "viewer-indicator-x11"
        )
    ))]
    {
        use x11rb::protocol::xproto::ConnectionExt as _;
        loop {
            if is_cancelled() {
                bail!("virtual-desktop: X server auth wait aborted due to daemon shutdown");
            }
            if let Some(Ok(Some(status))) = server.as_deref_mut().map(Child::try_wait) {
                bail!(
                    "virtual-desktop: the X server for display {display} exited during auth check ({status})"
                );
            }
            if let Some((conn, _screen)) = connect_x11_target(display, auth)
                && conn.get_input_focus().ok().and_then(|c| c.reply().ok()).is_some()
            {
                return Ok(());
            }
            if start.elapsed() >= timeout {
                bail!(
                    "virtual-desktop: X server on {display} failed authenticated X11 round-trip within {timeout:?}"
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(
            feature = "scrap-capture",
            feature = "enigo-input",
            feature = "clipboard",
            feature = "viewer-indicator-x11"
        )
    )))]
    {
        let _ = (auth, start, is_cancelled);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 6-state serialized on-demand + warm-idle lifecycle
// ---------------------------------------------------------------------------

/// Observable snapshot of the virtual desktop's 6-state lifecycle machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleStateKind {
    Disarmed,
    Stopped,
    Starting(u64),
    Active { generation: u64, leases: usize },
    WarmIdle { generation: u64 },
    Stopping(u64),
}

type StartOutcome = std::result::Result<VdTarget, String>;
type StartFn = Arc<dyn Fn(&Config, u64) -> Result<VdTarget> + Send + Sync>;
type TeardownFn = Arc<dyn Fn(u64) + Send + Sync>;

#[derive(Clone)]
enum ConfigSource {
    Explicit(Config),
    Auto { resolution: String },
}

impl ConfigSource {
    fn resolution(&self) -> &str {
        match self {
            Self::Explicit(c) => &c.resolution,
            Self::Auto { resolution } => resolution,
        }
    }

    fn resolve(&self) -> Config {
        match self {
            Self::Explicit(c) => c.clone(),
            Self::Auto { .. } => {
                let bundle = Bundle::find();
                auto_config(bundle.as_ref())
            }
        }
    }
}

enum LifecycleState {
    Disarmed,
    Stopped,
    Starting {
        generation: u64,
        waiters: usize,
        done_rx: tokio::sync::watch::Receiver<Option<StartOutcome>>,
    },
    Active {
        generation: u64,
        target: VdTarget,
        leases: usize,
        pending_claims: usize,
        pinned: bool,
    },
    WarmIdle {
        generation: u64,
        target: VdTarget,
        cancel_timer: tokio_util::sync::CancellationToken,
        timer_token: u64,
    },
    Stopping {
        generation: u64,
        done_rx: tokio::sync::watch::Receiver<bool>,
    },
}

/// Maximum time `teardown_now(None)` waits for an in-flight blocking startup
/// to settle before final cleanup (P1-2-02).
const SHUTDOWN_INFLIGHT_START_WAIT: Duration = Duration::from_secs(2);

struct LifecycleInner {
    mode: VirtualDesktopMode,
    config: Option<ConfigSource>,
    idle_grace: Duration,
    rt_handle: Option<tokio::runtime::Handle>,
    /// Terminal daemon shutdown latch set by `teardown_now(None)` (P1-2-02).
    shutting_down: bool,
    /// Number of currently executing blocking `start_fn` calls (0 or 1).
    in_flight_starts: usize,
    /// Monotonic token identifying each warm-idle grace timer (P2-2-02).
    next_idle_timer_token: u64,
    state: LifecycleState,
}

impl LifecycleInner {
    fn disarmed() -> Self {
        Self {
            mode: VirtualDesktopMode::Off,
            config: None,
            idle_grace: Duration::from_secs(DEFAULT_IDLE_GRACE_SECS),
            rt_handle: None,
            shutting_down: false,
            in_flight_starts: 0,
            next_idle_timer_token: 0,
            state: LifecycleState::Disarmed,
        }
    }

    fn alloc_idle_timer_token(&mut self) -> u64 {
        self.next_idle_timer_token = self.next_idle_timer_token.wrapping_add(1);
        self.next_idle_timer_token
    }

    fn state_kind(&self) -> LifecycleStateKind {
        match &self.state {
            LifecycleState::Disarmed => LifecycleStateKind::Disarmed,
            LifecycleState::Stopped => LifecycleStateKind::Stopped,
            LifecycleState::Starting { generation, .. } => LifecycleStateKind::Starting(*generation),
            LifecycleState::Active { generation, leases, .. } => LifecycleStateKind::Active {
                generation: *generation,
                leases: *leases,
            },
            LifecycleState::WarmIdle { generation, .. } => LifecycleStateKind::WarmIdle { generation: *generation },
            LifecycleState::Stopping { generation, .. } => LifecycleStateKind::Stopping(*generation),
        }
    }
}

/// Serialized 6-state lifecycle coordinator (`Disarmed | Stopped | Starting |
/// Active | WarmIdle | Stopping`), with injectable start/teardown seams for
/// deterministic concurrency and race unit tests.
struct LifecycleMachine {
    inner: Mutex<LifecycleInner>,
    /// Lock-free mirror of `LifecycleInner::shutting_down` so blocking X11
    /// startup loops can poll cancellation without taking `inner`.
    shutting_down_flag: std::sync::atomic::AtomicBool,
    /// Signalled whenever `in_flight_starts` drops to `0`.
    start_settled: Condvar,
    start_fn: StartFn,
    teardown_fn: TeardownFn,
}

static LIFECYCLE: LazyLock<Arc<LifecycleMachine>> = LazyLock::new(|| {
    LifecycleMachine::new(
        Arc::new(|cfg, generation| {
            let (mut vd, target) =
                start_for_generation(cfg, generation, &|| LIFECYCLE.is_shutting_down())?;
            // Process-tree ownership is transferred to `VD_TREE` /
            // `LifecycleMachine`; suppress only the drop teardown so Rust
            // frees `vd.display` and `vd.children` without leaking (P2-2-01).
            vd.disarm_drop();
            Ok(target)
        }),
        Arc::new(|generation| teardown_generation_inner(Some(generation))),
    )
});

impl LifecycleMachine {
    fn new(start_fn: StartFn, teardown_fn: TeardownFn) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(LifecycleInner::disarmed()),
            shutting_down_flag: std::sync::atomic::AtomicBool::new(false),
            start_settled: Condvar::new(),
            start_fn,
            teardown_fn,
        })
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down_flag
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn armed(&self) -> bool {
        !matches!(
            self.inner.lock().unwrap_or_else(|e| e.into_inner()).state,
            LifecycleState::Disarmed
        )
    }

    fn state_kind(&self) -> LifecycleStateKind {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .state_kind()
    }

    fn configured_resolution_str(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .as_ref()
            .map(|c| c.resolution().to_string())
    }

    fn arm_stopped(&self, mode: VirtualDesktopMode, config: ConfigSource, idle_grace: Duration) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutting_down = false;
        self.shutting_down_flag
            .store(false, std::sync::atomic::Ordering::SeqCst);
        guard.mode = mode;
        guard.config = Some(config);
        guard.idle_grace = idle_grace;
        guard.rt_handle = tokio::runtime::Handle::try_current().ok();
        guard.state = LifecycleState::Stopped;
    }

    fn mark_always_on_active(
        &self,
        config: ConfigSource,
        idle_grace: Duration,
        target: VdTarget,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.shutting_down = false;
        self.shutting_down_flag
            .store(false, std::sync::atomic::Ordering::SeqCst);
        guard.mode = VirtualDesktopMode::AlwaysOn;
        guard.config = Some(config);
        guard.idle_grace = idle_grace;
        guard.rt_handle = tokio::runtime::Handle::try_current().ok();
        guard.state = LifecycleState::Active {
            generation: target.generation,
            target,
            leases: 0,
            pending_claims: 0,
            pinned: true,
        };
    }

    fn disarm(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let LifecycleState::WarmIdle { cancel_timer, .. } = &guard.state {
            cancel_timer.cancel();
        }
        guard.mode = VirtualDesktopMode::Off;
        guard.config = None;
        guard.state = LifecycleState::Disarmed;
    }

    async fn acquire_lease(self: &Arc<Self>) -> Result<Option<VdLease>> {
        enum Step {
            Return(Option<VdLease>),
            WaitStart {
                generation: u64,
                rx: tokio::sync::watch::Receiver<Option<StartOutcome>>,
                spawn_starter: Option<(
                    ConfigSource,
                    u64,
                    tokio::sync::watch::Sender<Option<StartOutcome>>,
                )>,
            },
            WaitStop(tokio::sync::watch::Receiver<bool>),
        }

        loop {
            let step = {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.shutting_down {
                    bail!("virtual-desktop: daemon is shutting down");
                }
                if guard.rt_handle.is_none() {
                    guard.rt_handle = tokio::runtime::Handle::try_current().ok();
                }
                match &mut guard.state {
                    LifecycleState::Disarmed => Step::Return(None),
                    LifecycleState::Active {
                        generation,
                        target,
                        leases,
                        ..
                    } => {
                        *leases += 1;
                        Step::Return(Some(VdLease::new(
                            Arc::clone(self),
                            *generation,
                            target.clone(),
                        )))
                    }
                    LifecycleState::WarmIdle { .. } => {
                        let prev = std::mem::replace(&mut guard.state, LifecycleState::Stopped);
                        if let LifecycleState::WarmIdle {
                            generation,
                            target,
                            cancel_timer,
                            ..
                        } = prev
                        {
                            cancel_timer.cancel();
                            let pinned = guard.mode == VirtualDesktopMode::AlwaysOn;
                            let lease = VdLease::new(Arc::clone(self), generation, target.clone());
                            guard.state = LifecycleState::Active {
                                generation,
                                target,
                                leases: 1,
                                pending_claims: 0,
                                pinned,
                            };
                            info!(
                                generation = generation,
                                "virtual-desktop: warm-idle grace cancelled — resumed Active"
                            );
                            Step::Return(Some(lease))
                        } else {
                            unreachable!()
                        }
                    }
                    LifecycleState::Starting {
                        generation,
                        waiters,
                        done_rx,
                    } => {
                        *waiters += 1;
                        Step::WaitStart {
                            generation: *generation,
                            rx: done_rx.clone(),
                            spawn_starter: None,
                        }
                    }
                    LifecycleState::Stopping { done_rx, .. } => Step::WaitStop(done_rx.clone()),
                    LifecycleState::Stopped => {
                        let Some(cfg_src) = guard.config.clone() else {
                            return Ok(None);
                        };
                        let generation = allocate_generation();
                        let (done_tx, done_rx) = tokio::sync::watch::channel(None);
                        guard.state = LifecycleState::Starting {
                            generation,
                            waiters: 1,
                            done_rx: done_rx.clone(),
                        };
                        Step::WaitStart {
                            generation,
                            rx: done_rx,
                            spawn_starter: Some((cfg_src, generation, done_tx)),
                        }
                    }
                }
            };

            match step {
                Step::Return(lease) => return Ok(lease),
                Step::WaitStop(mut rx) => {
                    let _ = rx.wait_for(|done| *done).await;
                    continue;
                }
                Step::WaitStart {
                    generation,
                    mut rx,
                    spawn_starter,
                } => {
                    let mut waiter_guard = StartWaiterGuard {
                        machine: Arc::clone(self),
                        generation,
                        active: true,
                    };
                    if let Some((cfg_src, start_gen, done_tx)) = spawn_starter {
                        let machine = Arc::clone(self);
                        tokio::spawn(async move {
                            machine.drive_startup(cfg_src, start_gen, done_tx).await;
                        });
                    }
                    let outcome = rx
                        .wait_for(|v| v.is_some())
                        .await
                        .ok()
                        .and_then(|v| v.clone());
                    match outcome {
                        Some(Ok(_target)) => {
                            let maybe_lease = {
                                let mut guard =
                                    self.inner.lock().unwrap_or_else(|e| e.into_inner());
                                waiter_guard.active = false;
                                if guard.shutting_down {
                                    bail!("virtual-desktop: daemon is shutting down");
                                }
                                match &mut guard.state {
                                    LifecycleState::Active {
                                        generation: g,
                                        target,
                                        leases,
                                        pending_claims,
                                        ..
                                    } if *g == generation => {
                                        *pending_claims = pending_claims.saturating_sub(1);
                                        *leases += 1;
                                        Some(VdLease::new(
                                            Arc::clone(self),
                                            generation,
                                            target.clone(),
                                        ))
                                    }
                                    _ => None,
                                }
                            };
                            if let Some(lease) = maybe_lease {
                                return Ok(Some(lease));
                            }
                            continue;
                        }
                        Some(Err(msg)) => {
                            waiter_guard.active = false;
                            bail!("{msg}");
                        }
                        None => {
                            waiter_guard.active = false;
                            bail!("virtual-desktop: startup task ended without reporting status");
                        }
                    }
                }
            }
        }
    }

    async fn drive_startup(
        self: Arc<Self>,
        cfg_src: ConfigSource,
        generation: u64,
        done_tx: tokio::sync::watch::Sender<Option<StartOutcome>>,
    ) {
        if self.is_shutting_down() {
            let _ = done_tx.send(Some(Err(
                "virtual-desktop: torn down during startup".into(),
            )));
            return;
        }
        enum StartupCommit {
            Committed {
                target: VdTarget,
                spawn_idle: Option<(
                    u64,
                    u64,
                    Duration,
                    tokio_util::sync::CancellationToken,
                    Option<tokio::runtime::Handle>,
                )>,
            },
            TornDownMidStart,
            Failed(String),
        }

        struct InFlightStartGuard {
            machine: Arc<LifecycleMachine>,
        }
        impl Drop for InFlightStartGuard {
            fn drop(&mut self) {
                let mut guard = self.machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.in_flight_starts = guard.in_flight_starts.saturating_sub(1);
                if guard.in_flight_starts == 0 {
                    self.machine.start_settled.notify_all();
                }
            }
        }

        let machine = Arc::clone(&self);
        let committed = tokio::task::spawn_blocking(move || {
            // Fence against shutdown BEFORE spawning any desktop child, and
            // track `in_flight_starts` while `start_fn` + commit/teardown run
            // on the blocking thread so runtime drop can never cancel cleanup
            // and orphan children (P1-2-02).
            {
                let mut guard = machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.shutting_down
                    || !matches!(
                        guard.state,
                        LifecycleState::Starting { generation: g, .. } if g == generation
                    )
                {
                    return StartupCommit::TornDownMidStart;
                }
                guard.in_flight_starts += 1;
            }
            let _in_flight = InFlightStartGuard {
                machine: Arc::clone(&machine),
            };

            let cfg = cfg_src.resolve();
            match (machine.start_fn)(&cfg, generation) {
                Ok(target) => {
                    let mut torn_down_mid_start = false;
                    let mut spawn_idle = None;
                    {
                        let mut guard = machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.shutting_down {
                            torn_down_mid_start = true;
                        } else {
                            match &guard.state {
                                LifecycleState::Starting {
                                    generation: g,
                                    waiters,
                                    ..
                                } if *g == generation => {
                                    let waiters = *waiters;
                                    let pinned = guard.mode == VirtualDesktopMode::AlwaysOn;
                                    if pinned || waiters > 0 {
                                        guard.state = LifecycleState::Active {
                                            generation,
                                            target: target.clone(),
                                            leases: 0,
                                            pending_claims: waiters,
                                            pinned,
                                        };
                                    } else {
                                        let cancel_timer =
                                            tokio_util::sync::CancellationToken::new();
                                        let timer_token = guard.alloc_idle_timer_token();
                                        let grace = guard.idle_grace;
                                        let rt = guard.rt_handle.clone();
                                        guard.state = LifecycleState::WarmIdle {
                                            generation,
                                            target: target.clone(),
                                            cancel_timer: cancel_timer.clone(),
                                            timer_token,
                                        };
                                        spawn_idle = Some((
                                            generation,
                                            timer_token,
                                            grace,
                                            cancel_timer,
                                            rt,
                                        ));
                                    }
                                }
                                _ => {
                                    torn_down_mid_start = true;
                                }
                            }
                        }
                    }
                    if torn_down_mid_start {
                        // Synchronously tear down on this blocking thread BEFORE
                        // `_in_flight` drops so `teardown_now()` never exits
                        // with orphaned children even if the async runtime drops.
                        (machine.teardown_fn)(generation);
                        StartupCommit::TornDownMidStart
                    } else {
                        StartupCommit::Committed { target, spawn_idle }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    {
                        let mut guard = machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if matches!(
                            guard.state,
                            LifecycleState::Starting { generation: g, .. } if g == generation
                        ) {
                            guard.state = LifecycleState::Stopped;
                        }
                    }
                    StartupCommit::Failed(msg)
                }
            }
        })
        .await;

        match committed {
            Ok(StartupCommit::Committed { target, spawn_idle }) => {
                if let Some((g, timer_token, grace, cancel_timer, rt)) = spawn_idle {
                    let rt = rt.or_else(|| tokio::runtime::Handle::try_current().ok());
                    self.spawn_warm_idle_timer(g, timer_token, grace, cancel_timer, rt);
                }
                let _ = done_tx.send(Some(Ok(target)));
            }
            Ok(StartupCommit::TornDownMidStart) => {
                let _ = done_tx.send(Some(Err(
                    "virtual-desktop: torn down during startup".into(),
                )));
            }
            Ok(StartupCommit::Failed(msg)) => {
                let _ = done_tx.send(Some(Err(msg)));
            }
            Err(e) => {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(
                    guard.state,
                    LifecycleState::Starting { generation: g, .. } if g == generation
                ) {
                    guard.state = LifecycleState::Stopped;
                }
                drop(guard);
                let _ = done_tx.send(Some(Err(format!(
                    "virtual-desktop startup task failed: {e}"
                ))));
            }
        }
    }

    fn cancel_waiter(self: &Arc<Self>, generation: u64) {
        let spawn_idle = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutting_down {
                return;
            }
            match &mut guard.state {
                LifecycleState::Starting {
                    generation: g, waiters, ..
                } if *g == generation => {
                    *waiters = waiters.saturating_sub(1);
                    None
                }
                LifecycleState::Active {
                    generation: g,
                    leases,
                    pending_claims,
                    pinned,
                    ..
                } if *g == generation => {
                    *pending_claims = pending_claims.saturating_sub(1);
                    if !*pinned && *leases == 0 && *pending_claims == 0 {
                        let prev = std::mem::replace(&mut guard.state, LifecycleState::Stopped);
                        if let LifecycleState::Active { generation, target, .. } = prev {
                            let cancel_timer = tokio_util::sync::CancellationToken::new();
                            let timer_token = guard.alloc_idle_timer_token();
                            let grace = guard.idle_grace;
                            let rt = guard
                                .rt_handle
                                .clone()
                                .or_else(|| tokio::runtime::Handle::try_current().ok());
                            guard.state = LifecycleState::WarmIdle {
                                generation,
                                target,
                                cancel_timer: cancel_timer.clone(),
                                timer_token,
                            };
                            Some((generation, timer_token, grace, cancel_timer, rt))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        if let Some((g, timer_token, grace, cancel_timer, rt)) = spawn_idle {
            self.spawn_warm_idle_timer(g, timer_token, grace, cancel_timer, rt);
        }
    }

    fn release_lease(self: &Arc<Self>, generation: u64) {
        let spawn_idle = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutting_down {
                return;
            }
            match &mut guard.state {
                LifecycleState::Active {
                    generation: g,
                    leases,
                    pending_claims,
                    pinned,
                    ..
                } if *g == generation => {
                    *leases = leases.saturating_sub(1);
                    if !*pinned && *leases == 0 && *pending_claims == 0 {
                        let prev = std::mem::replace(&mut guard.state, LifecycleState::Stopped);
                        if let LifecycleState::Active { generation, target, .. } = prev {
                            let cancel_timer = tokio_util::sync::CancellationToken::new();
                            let timer_token = guard.alloc_idle_timer_token();
                            let grace = guard.idle_grace;
                            let rt = guard
                                .rt_handle
                                .clone()
                                .or_else(|| tokio::runtime::Handle::try_current().ok());
                            guard.state = LifecycleState::WarmIdle {
                                generation,
                                target,
                                cancel_timer: cancel_timer.clone(),
                                timer_token,
                            };
                            info!(
                                generation = generation,
                                grace_secs = grace.as_secs(),
                                "virtual-desktop: last lease dropped — entering WarmIdle"
                            );
                            Some((generation, timer_token, grace, cancel_timer, rt))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        if let Some((g, timer_token, grace, cancel_timer, rt)) = spawn_idle {
            self.spawn_warm_idle_timer(g, timer_token, grace, cancel_timer, rt);
        }
    }

    fn spawn_warm_idle_timer(
        self: &Arc<Self>,
        generation: u64,
        timer_token: u64,
        grace: Duration,
        cancel_timer: tokio_util::sync::CancellationToken,
        rt: Option<tokio::runtime::Handle>,
    ) {
        let machine = Arc::clone(self);
        let fut = async move {
            tokio::select! {
                biased;
                _ = cancel_timer.cancelled() => return,
                _ = tokio::time::sleep(grace) => {}
            }
            let stop_tx = {
                let mut guard = machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.shutting_down {
                    return;
                }
                match &guard.state {
                    LifecycleState::WarmIdle {
                        generation: g,
                        cancel_timer: ct,
                        timer_token: current_token,
                        ..
                    } if *g == generation
                        && *current_token == timer_token
                        && !cancel_timer.is_cancelled()
                        && !ct.is_cancelled() =>
                    {
                        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
                        guard.state = LifecycleState::Stopping { generation, done_rx };
                        Some(done_tx)
                    }
                    _ => None,
                }
            };
            let Some(stop_tx) = stop_tx else { return };
            info!(
                generation = generation,
                "virtual-desktop: warm-idle grace elapsed — stopping virtual desktop"
            );
            let td = Arc::clone(&machine.teardown_fn);
            let _ = tokio::task::spawn_blocking(move || (td)(generation)).await;
            {
                let mut guard = machine.inner.lock().unwrap_or_else(|e| e.into_inner());
                if matches!(guard.state, LifecycleState::Stopping { generation: g, .. } if g == generation) {
                    guard.state = LifecycleState::Stopped;
                }
            }
            let _ = stop_tx.send(true);
        };
        if let Some(handle) = rt {
            handle.spawn(fut);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        }
    }

    /// Synchronous teardown for daemon exit or generation-fenced `VirtualDesktop::drop`.
    fn teardown_now(&self, expected_gen: Option<u64>) {
        let is_daemon_shutdown = expected_gen.is_none();
        let (target_gen, was_disarmed) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if is_daemon_shutdown {
                guard.shutting_down = true;
                self.shutting_down_flag
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let (target_gen, was_disarmed) = match &guard.state {
                LifecycleState::Active { generation, .. }
                    if expected_gen.is_none_or(|g| g == *generation) =>
                {
                    let g = *generation;
                    guard.state = LifecycleState::Stopped;
                    (Some(g), false)
                }
                LifecycleState::WarmIdle {
                    generation,
                    cancel_timer,
                    ..
                } if expected_gen.is_none_or(|g| g == *generation) => {
                    let g = *generation;
                    cancel_timer.cancel();
                    guard.state = LifecycleState::Stopped;
                    (Some(g), false)
                }
                LifecycleState::Starting { generation, .. }
                    if expected_gen.is_none_or(|g| g == *generation) =>
                {
                    guard.state = LifecycleState::Stopped;
                    (None, false)
                }
                LifecycleState::Disarmed => (None, true),
                _ => (None, false),
            };
            // Wait boundedly for any in-flight blocking startup to notice
            // `shutting_down` and clean up its children before we return (P1-2-02).
            if is_daemon_shutdown && guard.in_flight_starts > 0 {
                let deadline = Instant::now() + SHUTDOWN_INFLIGHT_START_WAIT;
                while guard.in_flight_starts > 0 {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if rem.is_zero() {
                        break;
                    }
                    let (g, res) = self
                        .start_settled
                        .wait_timeout(guard, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = g;
                    if res.timed_out() {
                        break;
                    }
                }
            }
            (target_gen, was_disarmed)
        };
        if was_disarmed {
            // Direct `start()` without `init_at_boot()` (legacy path / tests):
            // fall through to `teardown_generation_inner(expected_gen)`.
            teardown_generation_inner(expected_gen);
            return;
        }
        if let Some(g) = target_gen {
            (self.teardown_fn)(g);
        } else if is_daemon_shutdown {
            teardown_generation_inner(None);
        }
    }
}

struct StartWaiterGuard {
    machine: Arc<LifecycleMachine>,
    generation: u64,
    active: bool,
}

impl Drop for StartWaiterGuard {
    fn drop(&mut self) {
        if self.active {
            self.machine.cancel_waiter(self.generation);
        }
    }
}

/// RAII lease keeping an on-demand Linux virtual desktop alive while a remote
/// session or screen recording is active. Dropping the last lease transitions
/// `Active -> WarmIdle(idle_grace)` (15 minutes by default).
pub struct VdLease {
    machine: Arc<LifecycleMachine>,
    target: VdTarget,
}

impl VdLease {
    fn new(machine: Arc<LifecycleMachine>, generation: u64, mut target: VdTarget) -> Self {
        target.generation = generation;
        Self { machine, target }
    }

    pub fn generation(&self) -> u64 {
        self.target.generation
    }

    pub fn display(&self) -> &str {
        &self.target.display
    }

    pub fn xauthority(&self) -> Option<&Path> {
        self.target.xauthority.as_deref()
    }

    pub fn server(&self) -> Server {
        self.target.server
    }
}

impl Drop for VdLease {
    fn drop(&mut self) {
        self.machine.release_lease(self.target.generation);
    }
}

/// Whether the daemon has armed a virtual desktop (either `OnDemand` or
/// `AlwaysOn`, in any state other than `Disarmed`).
pub fn armed() -> bool {
    LIFECYCLE.armed()
}

/// Current observable 6-state lifecycle snapshot.
pub fn lifecycle_state() -> LifecycleStateKind {
    LIFECYCLE.state_kind()
}

/// Single-flight lease acquisition for remote desktop sessions and screen
/// recordings.
///
/// - `Disarmed` / `Off` → returns `Ok(None)` immediately.
/// - `AlwaysOn` → returns a pinned lease immediately (starting if needed).
/// - `OnDemand`:
///   - `Active` → increments lease count (0 ms).
///   - `WarmIdle` → cancels the 15-minute grace timer, preserving open windows (0 ms).
///   - `Stopped` → single-flight startup allocating a free display in `:100..=:199`
///     and isolated `/tmp/meshharbor-vd-<uid>-<pid>-g<gen>/Xauthority`.
///   - `Stopping` → awaits clean teardown before starting a fresh generation.
pub async fn acquire_lease() -> Result<Option<VdLease>> {
    LIFECYCLE.acquire_lease().await
}

/// Build an explicit configured `Config` from `MESHHARBORD_VIRTUAL_DESKTOP_*` env.
fn explicit_config_from_env() -> Config {
    let startup = tunnel_core::env::node_env("VIRTUAL_DESKTOP_STARTUP")
        .map(|s| {
            s.split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Config {
        resolution: tunnel_core::env::node_env("VIRTUAL_DESKTOP_RESOLUTION")
            .unwrap_or_else(|| "1920x1080".to_string()),
        wm: tunnel_core::env::node_env("VIRTUAL_DESKTOP_WM")
            .unwrap_or_else(|| "openbox".to_string()),
        startup,
        cookie_auth: false,
        session: None,
    }
}

/// Boot-time automatic TURNS/TCP relay preference for explicit virtual desktops
/// on hosts without a public IPv4 address (P1-1-03). Computed once at boot in
/// [`init_at_boot`] without mutating process environment variables; always
/// overridden by an explicit `MESHHARBORD_ICE_RELAY_TCP` / `MESHHARBOR_ICE_RELAY_TCP`
/// environment or config setting.
static AUTO_ICE_RELAY_TCP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn parse_ice_relay_tcp_env(val: Option<&str>) -> Option<bool> {
    val.map(|v| {
        let t = v.trim();
        t == "1" || t.eq_ignore_ascii_case("true")
    })
}

fn resolve_ice_relay_tcp(env_override: Option<&str>, auto_vd_prefer_tcp: bool) -> bool {
    parse_ice_relay_tcp_env(env_override).unwrap_or(auto_vd_prefer_tcp)
}

/// Whether media/file ICE sessions and encoder bitrate pacing should prefer
/// TURNS/TCP relay (`MESHHARBORD_ICE_RELAY_TCP` override, else the boot-time
/// automatic preference for explicit virtual desktops on non-public-IPv4 hosts).
pub fn prefer_ice_relay_tcp() -> bool {
    resolve_ice_relay_tcp(
        tunnel_core::env::node_env("ICE_RELAY_TCP").as_deref(),
        AUTO_ICE_RELAY_TCP.load(std::sync::atomic::Ordering::Acquire),
    )
}

/// Boot-time initialization hook for `main.rs` (Linux):
///
/// Evaluates `host_facts()` and `auto_decision()` BEFORE any virtual desktop
/// starts (preserving 100% `xrdp` coexistence and never mutating daemon
/// `DISPLAY`/`XAUTHORITY` env):
/// - `Off` / physical desktop → stays `Disarmed`, returns `Ok(None)`.
/// - `OnDemand` (default on headless hosts) → arms `Disarmed -> Stopped` with
///   zero Xvfb/Xfce processes or threads spawned at boot, returns `Ok(None)`.
/// - `AlwaysOn` (`VIRTUAL_DESKTOP=1` or `VIRTUAL_DESKTOP_MODE=always-on`) →
///   starts immediately, pins `Active`, returns `Ok(Some(VirtualDesktop))`.
#[cfg(target_os = "linux")]
pub fn init_at_boot() -> Result<Option<VirtualDesktop>> {
    open_package_dir();
    let facts = host_facts();
    let auto_ok = auto_decision(&facts);
    let auto_eligible = auto_ok.is_ok();
    let mode = resolve_mode(
        facts.explicit,
        tunnel_core::env::node_env("VIRTUAL_DESKTOP_MODE").as_deref(),
        auto_eligible,
    );
    let grace = idle_grace();
    let explicit_vd_active = mode != VirtualDesktopMode::Off && facts.explicit == Some(true);
    let host_public_ipv4 = if explicit_vd_active {
        let hp = crate::subnet_detect::host_has_public_ipv4();
        AUTO_ICE_RELAY_TCP.store(!hp, std::sync::atomic::Ordering::Release);
        Some(hp)
    } else {
        AUTO_ICE_RELAY_TCP.store(false, std::sync::atomic::Ordering::Release);
        None
    };
    match mode {
        VirtualDesktopMode::Off => {
            LIFECYCLE.disarm();
            if let Err(why) = auto_ok {
                info!(why, "virtual-desktop: disarmed at boot");
            } else {
                info!("virtual-desktop: disabled by mode=off");
            }
            Ok(None)
        }
        VirtualDesktopMode::OnDemand => {
            let cfg_src = if facts.explicit == Some(true) {
                ConfigSource::Explicit(explicit_config_from_env())
            } else {
                let resolution = tunnel_core::env::node_env("VIRTUAL_DESKTOP_RESOLUTION")
                    .unwrap_or_else(|| "1920x1080".to_string());
                ConfigSource::Auto { resolution }
            };
            LIFECYCLE.arm_stopped(VirtualDesktopMode::OnDemand, cfg_src, grace);
            info!(
                idle_grace_secs = grace.as_secs(),
                relay_over_tcp = prefer_ice_relay_tcp(),
                ?host_public_ipv4,
                "virtual-desktop: armed on-demand (zero processes until first session)"
            );
            Ok(None)
        }
        VirtualDesktopMode::AlwaysOn => {
            let (cfg_src, cfg, is_auto) = if facts.explicit == Some(true) {
                let c = explicit_config_from_env();
                (ConfigSource::Explicit(c.clone()), c, false)
            } else {
                let resolution = tunnel_core::env::node_env("VIRTUAL_DESKTOP_RESOLUTION")
                    .unwrap_or_else(|| "1920x1080".to_string());
                let bundle = Bundle::find();
                let c = auto_config(bundle.as_ref());
                (ConfigSource::Auto { resolution }, c, true)
            };
            let generation = allocate_generation();
            let (vd, target) =
                match start_for_generation(&cfg, generation, &|| LIFECYCLE.is_shutting_down()) {
                    Ok(v) => v,
                    Err(e) if is_auto => {
                        info!(
                            error = %format!("{e:#}"),
                            "virtual-desktop: always-on automatic desktop could not start — staying disarmed"
                        );
                        LIFECYCLE.disarm();
                        return Ok(None);
                    }
                    Err(e) => return Err(e.context("starting virtual desktop")),
                };
            if is_auto {
                mark_auto_started();
            }
            LIFECYCLE.mark_always_on_active(cfg_src, grace, target);
            info!(
                display = vd.display(),
                relay_over_tcp = prefer_ice_relay_tcp(),
                ?host_public_ipv4,
                "virtual-desktop active — capturing it"
            );
            Ok(Some(vd))
        }
    }
}

/// Non-Linux stub for [`init_at_boot`].
#[cfg(not(target_os = "linux"))]
pub fn init_at_boot() -> Result<Option<VirtualDesktop>> {
    AUTO_ICE_RELAY_TCP.store(false, std::sync::atomic::Ordering::Release);
    Ok(None)
}

/// Alias for [`init_at_boot`] for callers expecting `arm_from_boot()`.
pub fn arm_from_boot() -> Result<Option<VirtualDesktop>> {
    init_at_boot()
}

/// Start eagerly in `AlwaysOn` mode, arm lazily (`Ok(None)`, zero processes)
/// in `OnDemand` mode, or no-op in `Off` mode with an explicit [`Config`].
pub fn start_at_boot_or_arm(cfg: &Config) -> Result<Option<VirtualDesktop>> {
    let mode = configured_mode();
    let grace = idle_grace();
    match mode {
        VirtualDesktopMode::Off => {
            LIFECYCLE.disarm();
            Ok(None)
        }
        VirtualDesktopMode::OnDemand => {
            LIFECYCLE.arm_stopped(
                VirtualDesktopMode::OnDemand,
                ConfigSource::Explicit(cfg.clone()),
                grace,
            );
            info!(
                idle_grace_secs = grace.as_secs(),
                "virtual-desktop: armed on-demand with explicit config"
            );
            Ok(None)
        }
        VirtualDesktopMode::AlwaysOn => {
            let generation = allocate_generation();
            let (vd, target) =
                start_for_generation(cfg, generation, &|| LIFECYCLE.is_shutting_down())?;
            LIFECYCLE.mark_always_on_active(
                ConfigSource::Explicit(cfg.clone()),
                grace,
                target,
            );
            Ok(Some(vd))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-123 P5 — screenless means the host's own facts, whatever the
    /// operator set `VIRTUAL_DESKTOP` to.
    #[test]
    fn screenless_reads_the_host_not_the_virtual_desktop_switch() {
        let none = HostFacts::default();
        assert!(is_screenless(&none));
        assert!(is_screenless(&HostFacts {
            explicit: Some(true),
            ..none
        }));
        assert!(is_screenless(&HostFacts {
            explicit: Some(false),
            ..none
        }));
        assert!(!is_screenless(&HostFacts {
            display_manager: true,
            ..none
        }));
        assert!(!is_screenless(&HostFacts {
            graphical_session: true,
            ..none
        }));
        assert!(!is_screenless(&HostFacts {
            display_env: true,
            ..none
        }));
        assert!(!is_screenless(&HostFacts {
            live_x_server: true,
            ..none
        }));
    }

    /// The screen-saver disable is the whole point of this argv and is
    /// invisible at runtime until it has already blanked someone's session,
    /// so assert it as a pair rather than trusting the flag survived an edit.
    /// The viewer's sentence names the session's own last error, what is left
    /// on the screen, and the log.
    #[test]
    fn a_failed_desktop_is_one_sentence() {
        let tail = "(xfce4-panel:1): Gtk-WARNING **: no icon | Wnck:ERROR:xutils.c:1510: assertion failed: (base) | Bail out! Wnck:ERROR";
        let n = failure_note(tail, true, Some(Path::new("/tmp/x/session.log")));
        assert_eq!(
            n,
            "The desktop on this computer kept closing (last error: Bail out! Wnck:ERROR); a terminal is open on it instead. Log: /tmp/x/session.log."
        );
        assert_eq!(
            failure_note("", false, None),
            "The desktop on this computer kept closing; only a bare screen is left."
        );
        let long = format!("ERROR {}", "x".repeat(400));
        assert!(
            failure_note(&long, true, None).len() < 260,
            "the reason is cut"
        );
    }

    /// A desktop session that keeps dying leaves its reason in a log the
    /// daemon quotes, and the log does not grow without bound.
    #[test]
    fn a_dying_session_leaves_its_reason() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("session.log");
        for i in 0..3 {
            let mut f = session_log(&p).unwrap();
            writeln!(f, "start {i}\n\n").unwrap();
        }
        let mut f = session_log(&p).unwrap();
        writeln!(f, "Gtk:ERROR: assertion failed\nBail out!").unwrap();
        drop(f);
        assert_eq!(
            log_tail(&p, 3),
            "start 2 | Gtk:ERROR: assertion failed | Bail out!"
        );
        assert_eq!(log_tail(&dir.path().join("none"), 3), "");
        std::fs::write(&p, vec![b'x'; (1 << 20) + 1]).unwrap();
        let mut f = session_log(&p).unwrap();
        writeln!(f, "fresh").unwrap();
        drop(f);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "fresh\n");
    }

    #[test]
    fn xvfb_args_disable_the_builtin_screen_saver() {
        let a = xvfb_args(":99", 1920, 1080, None);
        let i = a
            .iter()
            .position(|s| s == "-s")
            .expect("Xvfb must be told to disable the screen saver");
        assert_eq!(
            a.get(i + 1).map(String::as_str),
            Some("0"),
            "-s must be 0 (disabled); any other value is a TIMEOUT, not a disable"
        );
        // -dpms would be inert here: Xvfb ships no DPMS extension.
        assert!(!a.iter().any(|s| s == "-dpms"));
    }

    #[test]
    fn xvfb_args_carry_the_display_and_geometry() {
        let a = xvfb_args(":7", 1280, 720, None);
        assert_eq!(a.first().map(String::as_str), Some(":7"));
        assert!(a.iter().any(|s| s == "1280x720x24"), "got {a:?}");
        assert!(a.iter().any(|s| s == "-ac"));
    }

    /// FR-120 P2 — the automatic desktop is guarded by its cookie and never
    /// open to every local account: `-auth <file>` replaces `-ac`, on both
    /// servers.
    #[test]
    fn a_cookie_replaces_open_access_on_both_servers() {
        let auth = Path::new("/tmp/meshharbor-vd-1000-99/Xauthority");
        let x = xvfb_args(":99", 1920, 1080, Some(auth));
        let o = xorg_args(
            ":99",
            Path::new("/c"),
            Path::new("/d"),
            Path::new("/l"),
            Some(auth),
        );
        for a in [x, o] {
            assert!(!a.iter().any(|s| s == "-ac"), "{a:?}");
            let i = a.iter().position(|s| s == "-auth").expect("-auth");
            assert_eq!(a[i + 1], auth.display().to_string());
        }
    }

    /// FR-120 P2 — one FamilyWild record, in the layout libXau reads.
    #[test]
    fn xauth_entry_is_one_familywild_record() {
        let e = xauth_entry("99", &[7u8; 16]);
        let mut want = vec![0xFF, 0xFF, 0, 0, 0, 2, b'9', b'9', 0, 18];
        want.extend_from_slice(b"MIT-MAGIC-COOKIE-1");
        want.extend_from_slice(&[0, 16]);
        want.extend_from_slice(&[7u8; 16]);
        assert_eq!(e, want);
    }

    /// FR-120 P2 — only a host with no screen at all, now or after a login,
    /// starts a desktop by itself, and the operator's setting always wins.
    #[test]
    fn only_a_screenless_host_starts_a_desktop_by_itself() {
        let headless = HostFacts::default();
        assert_eq!(auto_decision(&headless), Ok(()));
        for f in [
            HostFacts {
                explicit: Some(true),
                ..headless
            },
            HostFacts {
                explicit: Some(false),
                ..headless
            },
            HostFacts {
                display_manager: true,
                ..headless
            },
            HostFacts {
                graphical_session: true,
                ..headless
            },
            HostFacts {
                display_env: true,
                ..headless
            },
            HostFacts {
                live_x_server: true,
                ..headless
            },
        ] {
            assert!(auto_decision(&f).is_err(), "{f:?}");
        }
    }

    /// `<src>/vd` as a `.tar.xz` at `out`, built in-process like the bundle
    /// builder's `tarfile` (no host `tar`/`xz`).
    #[cfg(unix)]
    fn pack_tar_xz(src: &Path, out: &Path) {
        let mut b = tar::Builder::new(Vec::new());
        b.follow_symlinks(false);
        b.append_dir_all("vd", src.join("vd")).unwrap();
        let tar = b.into_inner().unwrap();
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut &tar[..], &mut xz).unwrap();
        std::fs::write(out, xz).unwrap();
    }

    /// FR-120 P4 — a full desktop session does not need the fallback window
    /// manager to exist (the P4 bundle carries no twm; a clean host has no
    /// openbox); the bare desktop still does.
    #[test]
    fn a_full_session_needs_no_fallback_window_manager() {
        let cfg = |session: Option<&str>| Config {
            resolution: "1280x720".into(),
            wm: "mh-no-such-window-manager".into(),
            startup: vec![],
            cookie_auth: true,
            session: session.map(str::to_string),
        };
        // (Xvfb may be missing on the test host; the window manager is not
        // what it may complain about.)
        if let Err(e) = preflight(&cfg(Some(BUNDLED_SESSION)), None) {
            assert!(!e.to_string().contains("mh-no-such-window-manager"), "{e}");
        }
        let bare = preflight(&cfg(None), None).unwrap_err().to_string();
        assert!(bare.contains("mh-no-such-window-manager"), "{bare}");
    }

    /// FR-120 P4 — a root-owned package directory left 0700 is opened to
    /// every account (bits added, never removed); one already open is left.
    #[cfg(unix)]
    #[test]
    fn a_closed_package_directory_is_opened_to_the_session() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let d = std::env::temp_dir().join(format!("mh-vd-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o1700)).unwrap();
        open_to_sessions(&d);
        if std::fs::metadata(&d).unwrap().uid() == 0 {
            assert_eq!(mode(&d), 0o1755);
        } else {
            assert_eq!(mode(&d), 0o1700, "not root-owned: untouched");
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o775)).unwrap();
        open_to_sessions(&d);
        assert_eq!(mode(&d), 0o775);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// FR-120 P4 — the runtime unpacks with no host tool (a minimal Debian
    /// has no `xz`): executable modes and symlinks survive, and a truncated
    /// archive is an error that leaves no runtime behind.
    #[cfg(unix)]
    #[test]
    fn the_bundle_unpacks_without_host_tools() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("mh-vd-xz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let lib = base.join("lib");
        std::fs::create_dir_all(base.join("src/vd/bin")).unwrap();
        std::fs::create_dir_all(base.join("src/vd/root/usr/lib")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        let xvfb = base.join("src/vd/bin/Xvfb");
        std::fs::write(&xvfb, "#!/bin/sh\n".repeat(50_000)).unwrap();
        std::fs::set_permissions(&xvfb, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("libX.so.6.4", base.join("src/vd/root/usr/lib/libX.so.6"))
            .unwrap();
        std::fs::write(base.join("src/vd/root/usr/lib/libX.so.6.4"), "elf").unwrap();
        pack_tar_xz(&base.join("src"), &lib.join(BUNDLE_ARCHIVE));
        let b = Bundle::unpack_if_needed(&lib).unwrap().expect("unpacked");
        let mode = std::fs::metadata(b.bin("Xvfb"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        let link = b.root.join("root/usr/lib/libX.so.6");
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("libX.so.6.4"));
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "elf");
        // A truncated archive (an interrupted package write): an error, and
        // neither a half runtime nor a staging directory is left.
        let full = std::fs::read(lib.join(BUNDLE_ARCHIVE)).unwrap();
        std::fs::remove_dir_all(lib.join("vd")).unwrap();
        std::fs::write(lib.join(BUNDLE_ARCHIVE), &full[..full.len() / 2]).unwrap();
        assert!(Bundle::unpack_if_needed(&lib).is_err());
        let left: Vec<_> = std::fs::read_dir(&lib)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            vec![std::ffi::OsString::from(BUNDLE_ARCHIVE)],
            "{left:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// FR-120 P3 — the package's archive is unpacked once, re-unpacked when
    /// a new package brings different bytes, and its absence leaves an
    /// unpacked runtime in use.
    #[cfg(unix)]
    #[test]
    fn the_bundle_is_unpacked_once_and_replaced_by_a_new_archive() {
        let base = std::env::temp_dir().join(format!("mh-vd-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let lib = base.join("lib");
        std::fs::create_dir_all(base.join("src/vd/bin")).unwrap();
        std::fs::create_dir_all(&lib).unwrap();
        let pack = |marker: &str| {
            std::fs::write(base.join("src/vd/bin/Xvfb"), marker).unwrap();
            pack_tar_xz(&base.join("src"), &lib.join(BUNDLE_ARCHIVE));
        };
        assert_eq!(Bundle::unpack_if_needed(&lib).unwrap(), None);
        pack("one");
        let b = Bundle::unpack_if_needed(&lib).unwrap().expect("unpacked");
        assert_eq!(std::fs::read_to_string(b.bin("Xvfb")).unwrap(), "one");
        // Unchanged archive: the unpacked copy is used as it is.
        std::fs::write(b.bin("Xvfb"), "touched").unwrap();
        Bundle::unpack_if_needed(&lib).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(b.bin("Xvfb")).unwrap(), "touched");
        // A new package's archive replaces it.
        pack("two");
        let b = Bundle::unpack_if_needed(&lib).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(b.bin("Xvfb")).unwrap(), "two");
        std::fs::remove_file(lib.join(BUNDLE_ARCHIVE)).unwrap();
        assert!(Bundle::unpack_if_needed(&lib).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// FR-120 P4 — the full-desktop bundle: unpacking writes its own
    /// location into the files that name it; it counts as a desktop only
    /// with its session and its D-Bus; and its session's environment lists
    /// every variable it sets, with the host's value kept for host programs.
    #[cfg(unix)]
    #[test]
    fn the_desktop_bundle_is_relocated_and_brings_its_environment() {
        let base = std::env::temp_dir().join(format!("mh-vd-desk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let lib = base.join("lib");
        let vd = base.join("src/vd");
        for d in ["bin", "etc", "lib", "root/usr/share/fonts"] {
            std::fs::create_dir_all(vd.join(d)).unwrap();
        }
        std::fs::create_dir_all(&lib).unwrap();
        for b in ["Xvfb", "xfce4-session"] {
            std::fs::write(vd.join("bin").join(b), "#!/bin/sh\n").unwrap();
        }
        std::fs::write(vd.join("DESKTOP"), "xfce4-session\n").unwrap();
        std::fs::write(
            vd.join("ENV"),
            "TRIPLET=aarch64-linux-gnu\nLD=usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1\nLIBS=usr/lib/aarch64-linux-gnu:usr/lib\n",
        )
        .unwrap();
        std::fs::write(
            vd.join("etc/session.conf"),
            "<servicedir>@MHVD_ROOT@/usr/share/dbus-1/services</servicedir>",
        )
        .unwrap();
        std::fs::write(vd.join("relocate.list"), "etc/session.conf\n").unwrap();
        pack_tar_xz(&base.join("src"), &lib.join(BUNDLE_ARCHIVE));
        let b = Bundle::unpack_if_needed(&lib).unwrap().expect("unpacked");
        let conf = std::fs::read_to_string(b.root.join("etc/session.conf")).unwrap();
        assert!(!conf.contains("@MHVD_ROOT@"), "{conf}");
        assert!(
            conf.contains(&*b.root.join("root").to_string_lossy()),
            "{conf}"
        );
        // A host with no fontconfig gets the bundle's rules; one with its
        // own keeps only its own.
        std::fs::create_dir_all(b.root.join("root/etc/fonts/conf.d")).unwrap();
        let none = base.join("no-such-fonts.conf");
        let rules = bundled_font_rules(&b, &none).expect("rules for a bare host");
        let conf = fonts_conf(&b.root.join("root/usr/share/fonts"), &base, Some(&rules));
        assert!(
            conf.contains(&format!(
                "<include ignore_missing=\"yes\">{}</include>",
                rules.display()
            )),
            "{conf}"
        );
        assert_eq!(bundled_font_rules(&b, &lib.join(BUNDLE_ARCHIVE)), None);
        assert!(!fonts_conf(&base, &base, None).contains("conf.d"));
        assert!(!b.has_desktop(), "no D-Bus launcher yet");
        std::fs::write(b.bin("dbus-launch"), "#!/bin/sh\n").unwrap();
        assert!(b.has_desktop());
        assert_eq!(b.share("fonts"), Some(b.root.join("root/usr/share/fonts")));

        let host = |k: &str| match k {
            "LANG" => Some("en_US.UTF-8".to_string()),
            "LC_ALL" => Some("en_US.UTF-8".to_string()),
            _ => None,
        };
        let vars: std::collections::HashMap<String, String> =
            b.desktop_vars(host).into_iter().collect();
        assert_eq!(vars["LANG"], "C.UTF-8", "a locale the bundle's glibc has");
        assert_eq!(vars["MHVD_ORIG_LANG"], "en_US.UTF-8");
        assert_eq!(vars["MHVD_ORIG_LC_ALL"], "en_US.UTF-8");
        assert!(
            !vars.contains_key("MHVD_ORIG_XDG_DATA_DIRS"),
            "unset on the host stays unset"
        );
        let listed: Vec<&str> = vars["MHVD_VARS"].split(':').collect();
        for k in [
            "XDG_DATA_DIRS",
            "GSETTINGS_SCHEMA_DIR",
            "GDK_PIXBUF_MODULE_FILE",
            "LANG",
            "LC_ALL",
        ] {
            assert!(listed.contains(&k), "{k}");
        }
        assert!(vars["GDK_PIXBUF_MODULE_FILE"].contains("aarch64-linux-gnu"));
        assert!(vars["MHVD_LD"].ends_with("ld-linux-aarch64.so.1"));
        assert_eq!(vars["MHVD_LIBS"].split(':').count(), 2);
        let zh = b.desktop_vars(|k| (k == "LANG").then(|| "zh_CN.UTF-8".to_string()));
        assert!(zh.contains(&("LANG".to_string(), "zh_CN.UTF-8".to_string())));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// FR-120 P4 — Xfce first, and a launcher without its desktop is no desktop.
    #[test]
    fn the_best_installed_desktop_is_chosen() {
        let has = |set: &'static [&'static str]| move |b: &str| set.contains(&b);
        assert_eq!(pick_session(has(&[])), None);
        assert_eq!(
            pick_session(has(&["mate-session", "startxfce4", "xfce4-session"])),
            Some("startxfce4".into())
        );
        assert_eq!(
            pick_session(has(&["startxfce4", "mate-session"])),
            Some("mate-session".into()),
            "startxfce4 without xfce4-session is no Xfce"
        );
        assert_eq!(
            session_argv("startxfce4", true),
            vec!["dbus-launch", "--exit-with-session", "startxfce4"]
        );
        assert_eq!(session_argv("startxfce4", false), vec!["startxfce4"]);
    }

    /// FR-120 P4 — Xfce's first start is decided ahead, and a person's own
    /// settings are never overwritten.
    #[test]
    fn xfce_preseed_writes_only_what_is_missing() {
        let home = std::env::temp_dir().join(format!("mh-xfce-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let dir = home.join(".config/xfce4/xfconf/xfce-perchannel-xml");
        preseed_xfce(&home, None);
        assert!(
            std::fs::read_to_string(dir.join("xfwm4.xml"))
                .unwrap()
                .contains("use_compositing")
        );
        assert!(
            std::fs::read_to_string(dir.join("xfce4-desktop.xml"))
                .unwrap()
                .contains(r#"name="show-removable" type="bool" value="false""#)
        );
        std::fs::write(dir.join("xfwm4.xml"), "mine").unwrap();
        preseed_xfce(&home, None);
        assert_eq!(
            std::fs::read_to_string(dir.join("xfwm4.xml")).unwrap(),
            "mine"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// FR-120 — xrdp's session (Remote, no seat) is no screen; a person's
    /// session on seat0 is one, and a tty session is no graphical session.
    #[test]
    fn a_remote_seatless_session_is_no_screen() {
        let xrdp = "Type=x11\nActive=yes\nRemote=yes\nSeat=\nDisplay=:10\nService=xrdp-sesman\n";
        assert_eq!(
            graphical_session_of(xrdp),
            Some(GraphicalSession {
                remote_seatless: true,
                display: Some(10)
            })
        );
        let seat0 = "Type=wayland\nActive=yes\nRemote=no\nSeat=seat0\nDisplay=\n";
        assert_eq!(
            graphical_session_of(seat0),
            Some(GraphicalSession {
                remote_seatless: false,
                display: None
            })
        );
        assert_eq!(
            graphical_session_of("Type=tty\nActive=yes\nRemote=yes\n"),
            None
        );
        assert_eq!(
            graphical_session_of("Type=x11\nActive=no\nSeat=seat0\n"),
            None
        );
    }

    /// FR-120 P2 — a socket an X server killed hard left behind (the daemon's
    /// own desktop, before a restart) is no running server.
    #[cfg(unix)]
    #[test]
    fn a_stale_x_socket_is_no_running_server() {
        let dir = std::env::temp_dir().join(format!("mh-x11-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!live_x_server(&dir, &[]));
        let sock = dir.join("X5");
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(sock.exists());
        assert!(!live_x_server(&dir, &[]), "a dead socket must not count");
        let _l = std::os::unix::net::UnixListener::bind(dir.join("X6")).unwrap();
        assert!(live_x_server(&dir, &[]), "a listening one must");
        assert!(
            !live_x_server(&dir, &[6]),
            "nor a remote seatless session's own server (xrdp's)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// FR-120 — WSLg's read-only socket directory: the server listens only on
    /// the abstract socket there, and is found ready by it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_only_socket_directory_takes_the_abstract_socket() {
        let dir = std::env::temp_dir().join(format!("mh-x11ro-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            x11_dir_writable(&dir),
            "a missing directory is created by the server"
        );
        std::fs::create_dir_all(&dir).unwrap();
        assert!(x11_dir_writable(&dir));
        let _ = std::fs::remove_dir_all(&dir);
        use std::os::linux::net::SocketAddrExt;
        let n = format!("9{}", std::process::id() % 100_000);
        assert!(!abstract_x_socket_answers(&n));
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(
            format!("{X11_UNIX_DIR}/X{n}").as_bytes(),
        )
        .unwrap();
        let _l = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        assert!(abstract_x_socket_answers(&n));
        assert!(wait_display_ready(&format!(":{n}"), None, Duration::from_secs(2)).is_ok());
    }

    /// Another network-namespace sharer's X server (a sibling WSL distro, a
    /// host-network container) is invisible to the socket and lock files but
    /// owns the display's abstract socket: the picker passes over it, and an
    /// X server of ours that died is not "ready" because that socket answers.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_display_another_namespace_sharer_holds_is_not_free() {
        use std::os::linux::net::SocketAddrExt;
        let dir = std::env::temp_dir().join(format!("mh-x11pick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dir = dir.to_string_lossy().into_owned();
        let base = 40_000 + std::process::id() % 20_000;
        let held = format!("{base}");
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(
            format!("{X11_UNIX_DIR}/X{held}").as_bytes(),
        )
        .unwrap();
        let _sibling = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
        assert_eq!(
            pick_display_in(&dir, base..=base + 1),
            Some(format!(":{}", base + 1))
        );
        assert_eq!(pick_display_in(&dir, base..=base), None);
        let mut ours = Command::new("true").spawn().unwrap();
        let _ = ours.wait();
        let err = wait_display_ready(&format!(":{held}"), Some(&mut ours), Duration::from_secs(2))
            .unwrap_err();
        assert!(
            err.to_string().contains("exited before it came up"),
            "{err}"
        );
    }

    /// FR-120 — an application's private Xvfb is nobody's screen; every other
    /// X server may be someone's.
    #[test]
    fn only_an_xvfb_is_nobodys_screen() {
        let xvfb_run = b"Xvfb\0:99\0-screen\x000\x001280x900x24\0-nolisten\0tcp\0-auth\0/tmp/xvfb-run.X/Xauthority\0";
        assert_eq!(xvfb_display("Xvfb", xvfb_run), Some(99));
        assert_eq!(xvfb_display("Xvfb", b"/usr/bin/Xvfb\0-ac\0:7\0"), Some(7));
        assert_eq!(xvfb_display("Xvfb", b"Xvfb\0"), None, "no display argument");
        for other in ["Xorg", "Xvnc", "Xtigervnc", "Xwayland"] {
            assert_eq!(xvfb_display(other, b"X\0:0\0"), None, "{other}");
        }
        assert_eq!(x_socket_display("X0"), Some(0));
        assert_eq!(x_socket_display("X99"), Some(99));
        assert_eq!(x_socket_display("Xfoo"), None);
    }

    /// FR-108 P2 — the config starts at the configured size exactly, declares
    /// the reduced blanking its modelines carry (or Xorg drops the start mode
    /// and starts at the dummy's 2048x1536, with nothing named to restore to),
    /// and adds no input device.
    #[test]
    fn xorg_conf_starts_at_the_configured_size() {
        let c = xorg_conf(1920, 1080);
        assert!(c.contains(r#"Driver "dummy""#), "{c}");
        assert!(c.contains(&format!("VideoRam {XORG_VIDEO_RAM_KIB}")), "{c}");
        assert!(c.contains(r#"Option "ReducedBlanking" "true""#), "{c}");
        assert!(
            c.contains(r#"Modeline "meshharbor-1920x1080" 138.52 1920 1968 2000 2080 1080 1083 1088 1110 +hsync +vsync"#),
            "{c}"
        );
        assert!(c.contains(r#"Modes "meshharbor-1920x1080""#), "{c}");
        assert!(c.contains(r#"Option "AutoAddDevices" "false""#), "{c}");
        assert!(c.contains(r#"Option "BlankTime" "0""#), "{c}");
    }

    /// FR-108 P2 — Xorg's argv: its own config and an EMPTY config dir (no
    /// host `xorg.conf.d` snippet), loopback only, and nothing that blanks.
    #[test]
    fn xorg_args_isolate_and_never_blank() {
        let a = xorg_args(
            ":101",
            Path::new("/tmp/x/xorg.conf"),
            Path::new("/tmp/x/conf.d"),
            Path::new("/tmp/x/Xorg.log"),
            None,
        );
        assert_eq!(a.first().map(String::as_str), Some(":101"));
        let after = |flag: &str| {
            a.iter()
                .position(|s| s == flag)
                .and_then(|i| a.get(i + 1))
                .cloned()
        };
        assert_eq!(after("-config").as_deref(), Some("/tmp/x/xorg.conf"));
        assert_eq!(after("-configdir").as_deref(), Some("/tmp/x/conf.d"));
        assert_eq!(after("-nolisten").as_deref(), Some("tcp"));
        assert_eq!(
            after("-s").as_deref(),
            Some("0"),
            "-s 0 disables the screen saver"
        );
        for flag in ["-dpms", "-ac", "-noreset", "-novtswitch"] {
            assert!(a.iter().any(|s| s == flag), "{flag} missing from {a:?}");
        }
    }

    /// FR-108 P2 — Xorg with the dummy driver only when the real binary, the
    /// driver and `xrandr` are all there; the first binary found wins.
    #[test]
    fn xorg_dummy_needs_the_binary_the_driver_and_xrandr() {
        let have = |set: &'static [&'static str]| move |p: &str| set.contains(&p);
        let all: &'static [&'static str] = &[
            "/usr/lib/xorg/Xorg",
            "/usr/lib/xorg/modules/drivers/dummy_drv.so",
        ];
        assert_eq!(
            pick_xorg_dummy(have(all), true),
            Some(std::path::PathBuf::from("/usr/lib/xorg/Xorg"))
        );
        assert_eq!(
            pick_xorg_dummy(have(all), false),
            None,
            "no xrandr: no way to switch"
        );
        let fedora: &'static [&'static str] = &[
            "/usr/libexec/Xorg",
            "/usr/lib64/xorg/modules/drivers/dummy_drv.so",
        ];
        assert_eq!(
            pick_xorg_dummy(have(fedora), true),
            Some(std::path::PathBuf::from("/usr/libexec/Xorg"))
        );
        let no_driver: &'static [&'static str] = &["/usr/lib/xorg/Xorg"];
        assert_eq!(pick_xorg_dummy(have(no_driver), true), None);
        let wrapper_only: &'static [&'static str] = &[
            "/usr/bin/Xorg",
            "/usr/lib/xorg/modules/drivers/dummy_drv.so",
        ];
        assert_eq!(
            pick_xorg_dummy(have(wrapper_only), true),
            None,
            "the console-only wrapper is not the binary"
        );
    }

    /// FR-108 P2 — the kill switch is the one word, any case.
    #[test]
    fn the_server_kill_switch() {
        assert!(server_forced_xvfb(Some("xvfb")));
        assert!(server_forced_xvfb(Some(" XVFB ")));
        assert!(!server_forced_xvfb(Some("xorg")));
        assert!(!server_forced_xvfb(Some("")));
        assert!(!server_forced_xvfb(None));
    }

    #[test]
    fn parse_resolution_parses_and_falls_back() {
        assert_eq!(parse_resolution("1920x1080"), (1920, 1080));
        assert_eq!(parse_resolution("1280X720"), (1280, 720));
        assert_eq!(parse_resolution("garbage"), (1920, 1080));
        assert_eq!(parse_resolution("0x0"), (1920, 1080));
        assert_eq!(parse_resolution(""), (1920, 1080));
    }

    #[test]
    fn pick_display_returns_first_free_when_dir_absent() {
        // A dir that doesn't exist → no sockets → the first candidate. A range
        // far above `:99`: on a WSL dev box a sibling distro's desktop may hold
        // `:99`'s abstract socket, which the picker rightly passes over.
        let n = 60_000 + std::process::id() % 5_000;
        assert_eq!(
            pick_display_in("/nonexistent/x11/dir/zzz", n..=n + 3),
            Some(format!(":{n}"))
        );
    }

    #[test]
    fn preflight_missing_binaries_names_apt_packages() {
        let cfg = Config {
            resolution: "1920x1080".into(),
            wm: "definitely-not-a-real-wm-binary-xyz".into(),
            startup: vec![],
            cookie_auth: false,
            session: None,
        };
        let err = preflight(&cfg, None).unwrap_err().to_string();
        assert!(err.contains("apt install"), "err: {err}");
        assert!(
            err.contains("definitely-not-a-real-wm-binary-xyz"),
            "err: {err}"
        );
    }

    // ---- teardown (#1684) --------------------------------------------------

    /// A synthetic `/proc` entry. `starttime` plays no part in SELECTION, so
    /// a constant; the identity tests set it explicitly.
    #[cfg(target_os = "linux")]
    fn pi(pid: i32, ppid: i32, pgid: i32) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgid,
            starttime: 1,
        }
    }

    /// The core of the fix: the SIGTERM-deaf `at-spi-bus-launcher` is a
    /// grandchild that `setsid`'d into its OWN process group, so the group net
    /// cannot see it — only the parent-link closure can. And the closure must
    /// walk DOWN from the desktop roots, never up into the daemon, so a sibling
    /// the daemon spawned for something else (an exec session) is never swept.
    #[cfg(target_os = "linux")]
    #[test]
    fn select_targets_reaches_a_setsid_grandchild_and_nothing_else() {
        let snap = [
            // The daemon itself, in its own group.
            pi(100, 1, 100),
            // Xvfb — the desktop group leader (pgid == pid).
            pi(200, 100, 200),
            // The WM / a startup app — still in the desktop group.
            pi(300, 200, 200),
            // at-spi-bus-launcher: a grandchild that setsid'd into its OWN
            // group (400), so pgid == 200 does NOT match it.
            pi(400, 300, 400),
            // An unrelated process.
            pi(500, 1, 500),
            // ANOTHER daemon child — an exec/PTY session, say — that the
            // desktop teardown must never touch.
            pi(600, 100, 600),
        ];
        let targets = select_targets(
            &snap,
            &[RootProc {
                pid: 200,
                starttime: Some(1),
            }],
            Some(200),
            100,
        );
        assert!(targets.contains(&200), "Xvfb");
        assert!(targets.contains(&300), "the WM/app");
        assert!(
            targets.contains(&400),
            "the setsid'd grandchild must be reached via the parent-link closure"
        );
        assert!(!targets.contains(&100), "never the daemon");
        assert!(!targets.contains(&500), "never an unrelated process");
        assert!(
            !targets.contains(&600),
            "never a non-desktop child of the daemon"
        );
        assert_eq!(targets.len(), 3, "{targets:?}");
    }

    /// A root that already exited (absent from the snapshot) is still targeted:
    /// signalling it is harmless (ESRCH) and it lets `reap` collect a zombie.
    #[cfg(target_os = "linux")]
    #[test]
    fn select_targets_keeps_roots_absent_from_the_snapshot() {
        let targets = select_targets(
            &[],
            &[
                RootProc {
                    pid: 7,
                    starttime: Some(1),
                },
                RootProc {
                    pid: 8,
                    starttime: Some(1),
                },
            ],
            None,
            999,
        );
        assert!(targets.contains(&7) && targets.contains(&8));
    }

    /// Defensive: pid 0/1 and the daemon are removed even if a link points at
    /// them — a reparent to init must not turn into "signal init".
    #[cfg(target_os = "linux")]
    #[test]
    fn select_targets_never_signals_pid1_or_the_daemon() {
        let snap = [
            pi(1, 0, 1),
            pi(100, 1, 200), // daemon, sharing the group
            pi(200, 1, 200), // a root, ppid reparented to init
            pi(300, 200, 200),
        ];
        let targets = select_targets(
            &snap,
            &[RootProc {
                pid: 200,
                starttime: Some(1),
            }],
            Some(200),
            100,
        );
        assert!(!targets.contains(&1), "never pid 1");
        assert!(!targets.contains(&0), "never pid 0");
        assert!(!targets.contains(&100), "never the daemon");
        assert!(targets.contains(&200) && targets.contains(&300));
    }

    /// A `/proc/<pid>/stat` line for pid 1234 (`Xvfb`), started at tick
    /// 987654 — field 22, the 20th token after the comm's closing `)`.
    #[cfg(target_os = "linux")]
    const STAT_1234: &str = "1234 (Xvfb) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 987654 12345 678 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0";

    /// Identity is the starttime: equal ⇒ the same process; different ⇒ the pid
    /// was recycled; unreadable ⇒ never "the same" (when in doubt, don't signal).
    #[cfg(target_os = "linux")]
    #[test]
    fn same_process_compares_starttime_and_fails_safe() {
        assert_eq!(parse_stat(STAT_1234), Some(("S", 1, 1234, 987_654)));
        let info = ProcInfo {
            pid: 1234,
            ppid: 1,
            pgid: 1234,
            starttime: 987_654,
        };
        // The same stat.
        assert!(same_process(&info, STAT_1234));
        // A recycled pid: everything equal but a later starttime.
        let recycled = STAT_1234.replace(" 987654 ", " 987655 ");
        assert_ne!(recycled, STAT_1234, "the fixture must contain the field");
        assert!(!same_process(&info, &recycled));
        // Unparseable, in every way a read can go wrong.
        assert!(!same_process(&info, ""));
        assert!(!same_process(&info, "garbage"));
        assert!(!same_process(&info, "1234 (Xvfb) S 1 1234 1234 0")); // too short
        assert!(!same_process(
            &info,
            "1234 (Xvfb) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 3 0 0 20 0 1 0 notanumber"
        ));
        // A comm with spaces and `)` in it is split on the LAST `)`.
        let evil = STAT_1234.replace("(Xvfb)", "(a) b) c)");
        assert!(same_process(&info, &evil));
        assert_eq!(parse_stat(&evil).map(|t| t.1), Some(1), "ppid still f4");
    }

    /// What `kill_tree_with` did, in order.
    #[cfg(target_os = "linux")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Ev {
        Signal(i32, i32),
        Killpg(i32, i32),
        /// `same_process_now` was asked about this pid.
        Identity(i32),
        Reap,
    }

    /// A scripted process table. `deaf` pids ignore SIGTERM (at-spi);
    /// `recycled` pids LOOK running but fail the identity check — the number
    /// now belongs to somebody else's process.
    #[cfg(target_os = "linux")]
    struct MockProcs {
        table: Vec<ProcInfo>,
        running: std::collections::BTreeSet<i32>,
        deaf: std::collections::BTreeSet<i32>,
        recycled: std::collections::BTreeSet<i32>,
        events: Vec<Ev>,
    }

    #[cfg(target_os = "linux")]
    impl MockProcs {
        fn new(table: &[ProcInfo], deaf: &[i32], recycled: &[i32]) -> Self {
            Self {
                table: table.to_vec(),
                running: table.iter().map(|p| p.pid).collect(),
                deaf: deaf.iter().copied().collect(),
                recycled: recycled.iter().copied().collect(),
                events: Vec::new(),
            }
        }
        fn deliver(&mut self, pid: i32, sig: i32) {
            if sig == libc::SIGKILL || !self.deaf.contains(&pid) {
                self.running.remove(&pid);
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Procs for MockProcs {
        fn snapshot(&mut self) -> Vec<ProcInfo> {
            // A dead process leaves `/proc` once its parent (or init) reaps it.
            let running = &self.running;
            self.table
                .iter()
                .filter(|p| running.contains(&p.pid))
                .copied()
                .collect()
        }
        fn is_running(&mut self, pid: i32) -> bool {
            self.running.contains(&pid)
        }
        fn same_process_now(&mut self, info: &ProcInfo) -> bool {
            self.events.push(Ev::Identity(info.pid));
            self.running.contains(&info.pid)
                && !self.recycled.contains(&info.pid)
                && self
                    .table
                    .iter()
                    .find(|p| p.pid == info.pid)
                    .is_none_or(|p| p.starttime == info.starttime)
        }
        fn signal(&mut self, pid: i32, sig: i32) {
            self.events.push(Ev::Signal(pid, sig));
            self.deliver(pid, sig);
        }
        fn killpg(&mut self, pgid: i32, sig: i32) {
            self.events.push(Ev::Killpg(pgid, sig));
            let members: Vec<i32> = self
                .table
                .iter()
                .filter(|p| p.pgid == pgid)
                .map(|p| p.pid)
                .collect();
            for m in members {
                self.deliver(m, sig);
            }
        }
        fn reap(&mut self, _roots: &[i32]) -> bool {
            self.events.push(Ev::Reap);
            true
        }
        fn sleep(&mut self, _d: Duration) {}
    }

    /// The field tree: Xvfb (root, group leader) → the WM → a SIGTERM-deaf
    /// grandchild that `setsid`'d into its own group.
    #[cfg(target_os = "linux")]
    fn desktop_tree() -> [ProcInfo; 3] {
        [pi(200, 7, 200), pi(300, 200, 200), pi(400, 300, 400)]
    }

    /// Rule 1 of `kill_tree_with`: every signal — both passes, both `killpg`s
    /// — is sent before ANY root is reaped, because reaping frees a pid (and,
    /// for Xvfb, the desktop's pgid) that a later signal would then hit
    /// recycled. Reaping inside the grace loop is exactly what the first cut
    /// of this code did. And rule 2: the SIGKILL of the non-root grandchild is
    /// preceded, immediately, by its identity check.
    #[cfg(target_os = "linux")]
    #[test]
    fn kill_tree_signals_everything_before_it_reaps_anything() {
        let mut m = MockProcs::new(&desktop_tree(), &[400], &[]);
        kill_tree_with(
            &mut m,
            &[RootProc {
                pid: 200,
                starttime: Some(1),
            }],
            Some(200),
            Duration::from_millis(30),
        );
        let ev = &m.events;
        let first_reap = ev
            .iter()
            .position(|e| *e == Ev::Reap)
            .expect("the roots are reaped at the end");
        let last_signal = ev
            .iter()
            .rposition(|e| matches!(e, Ev::Signal(..) | Ev::Killpg(..)))
            .expect("something was signalled");
        assert!(
            last_signal < first_reap,
            "a reap ran before the last signal: {ev:?}"
        );
        assert_eq!(
            ev.iter().filter(|e| **e == Ev::Reap).count(),
            1,
            "reaped once, at the end: {ev:?}"
        );
        // The deaf grandchild needed SIGKILL; the others died on SIGTERM.
        let kill_400 = ev
            .iter()
            .position(|e| *e == Ev::Signal(400, libc::SIGKILL))
            .expect("the SIGTERM-deaf grandchild is SIGKILLed");
        assert!(!ev.contains(&Ev::Signal(200, libc::SIGKILL)), "{ev:?}");
        assert!(!ev.contains(&Ev::Signal(300, libc::SIGKILL)), "{ev:?}");
        // …and its identity was re-read RIGHT before that SIGKILL.
        assert_eq!(
            ev[kill_400 - 1],
            Ev::Identity(400),
            "identity check must immediately precede the kill: {ev:?}"
        );
        // Both group kills happened, each after the per-pid signals of its pass.
        assert!(ev.contains(&Ev::Killpg(200, libc::SIGTERM)), "{ev:?}");
        assert!(ev.contains(&Ev::Killpg(200, libc::SIGKILL)), "{ev:?}");
        assert!(m.running.is_empty(), "left running: {:?}", m.running);
    }

    /// Rule 2: a pid that is not our own child is signalled only while it is
    /// still the process the snapshot saw. Here 400's number has been recycled
    /// — it LOOKS running but fails the identity check — so it must not receive
    /// a single signal, TERM or KILL. Our own children (pids we hold unreaped,
    /// hence unrecyclable) are still torn down. systemd's own cgroup kill is the
    /// backstop for what we refuse to touch.
    #[cfg(target_os = "linux")]
    #[test]
    fn kill_tree_never_signals_a_recycled_pid() {
        let mut m = MockProcs::new(&desktop_tree(), &[400], &[400]);
        kill_tree_with(
            &mut m,
            &[RootProc {
                pid: 200,
                starttime: Some(1),
            }],
            Some(200),
            Duration::from_millis(30),
        );
        let ev = &m.events;
        assert!(
            ev.contains(&Ev::Identity(400)),
            "identity was checked: {ev:?}"
        );
        assert!(
            !ev.iter().any(|e| matches!(e, Ev::Signal(400, _))),
            "a recycled pid was signalled: {ev:?}"
        );
        assert!(ev.contains(&Ev::Signal(200, libc::SIGTERM)), "{ev:?}");
        assert!(ev.contains(&Ev::Signal(300, libc::SIGTERM)), "{ev:?}");
        // Whoever holds 400 now is untouched.
        assert!(m.running.contains(&400), "{:?}", m.running);
    }

    /// End to end, with real syscalls: build the field failure — a daemon
    /// child, its child, and a SIGTERM-deaf grandchild that `setsid`s into its
    /// own session (as at-spi-bus-launcher does) — then run the teardown and
    /// prove the whole tree is gone within the bound. Before the fix, the
    /// grandchild survives every signal the daemon sent.
    #[cfg(target_os = "linux")]
    #[test]
    // The spawned `root` is reaped by `kill_tree`/`reap` (libc `waitpid`) rather
    // than `Child::wait`, and on the `setsid`-missing skip path it is killed via
    // its group — so the lint's "call `.wait()`" advice does not apply, and it
    // cannot see the `waitpid` we do call.
    #[allow(clippy::zombie_processes)]
    fn kill_tree_reaps_a_sigterm_deaf_setsid_grandchild() {
        use std::io::Write as _;

        let dir = std::env::temp_dir().join(format!(
            "meshharbor-vdesk-teardown-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.display();

        // root → child subshell → grandchild. The grandchild `setsid`s (its
        // own session/group), traps SIGTERM, and loops — so only SIGKILL ends
        // it, exactly like the field host's at-spi-bus-launcher.
        let script = format!(
            "echo $$ > \"{d}/root.pid\"\n\
             (\n\
             echo $$ > \"{d}/child.pid\"\n\
             setsid sh -c 'echo $$ > \"{d}/gc.pid\"; trap \"\" TERM; while true; do sleep 1; done' &\n\
             sleep 300\n\
             ) &\n\
             sleep 300\n"
        );
        let script_path = dir.join("tree.sh");
        std::fs::File::create(&script_path)
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();

        let mut cmd = Command::new("sh");
        cmd.arg(&script_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        lead_new_group(&mut cmd);
        let root = cmd.spawn().expect("spawn the desktop-tree root");
        let root_pid = root.id() as i32;
        let pgid = group_of(&root);

        let read_pid = |name: &str| -> Option<i32> {
            std::fs::read_to_string(dir.join(name))
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
        };
        let (mut child, mut gc) = (None, None);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            child = read_pid("child.pid");
            gc = read_pid("gc.pid");
            if child.is_some() && gc.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let Some(gc) = gc else {
            // No `setsid` binary (a minimal host) ⇒ the grandchild never
            // formed. Tear down what we did spawn and skip — the pure
            // `select_targets` tests carry the closure proof without it.
            if let Some(g) = pgid {
                unsafe {
                    libc::killpg(g, libc::SIGKILL);
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("SKIP kill_tree_reaps_…: `setsid` unavailable; grandchild never formed");
            return;
        };
        let child = child.expect("child pid recorded once the grandchild is");

        assert!(
            is_running(gc),
            "the grandchild must be alive before teardown"
        );

        // The fix under test.
        kill_tree(&[RootProc::from_pid(root_pid)], pgid, Duration::from_secs(3));

        let (root_alive, child_alive, gc_alive) =
            (is_running(root_pid), is_running(child), is_running(gc));

        // Belt-and-braces cleanup so a failing assertion never leaks the tree.
        if let Some(g) = pgid {
            unsafe {
                libc::killpg(g, libc::SIGKILL);
            }
        }
        RealProcs.signal(gc, libc::SIGKILL);
        RealProcs.reap(&[root_pid]);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(!root_alive, "the root must be gone");
        assert!(!child_alive, "the child must be gone");
        assert!(
            !gc_alive,
            "the SIGTERM-deaf, setsid'd grandchild must be SIGKILLed within the bound"
        );
    }

    // ---- P0.1 / P0.2 / P0.3 + 6-state lifecycle + xrdp coexistence ---------

    /// P0.2 — a stale root PID whose original child was reaped and recycled
    /// to an unrelated process (such as an `xrdp` session with a newer
    /// `starttime`) MUST NEVER receive SIGTERM or SIGKILL.
    #[cfg(target_os = "linux")]
    #[test]
    fn kill_tree_never_signals_a_recycled_root_pid() {
        let mut snap = desktop_tree().to_vec();
        // Simulate recycled root PID 250 now owned by an unrelated xrdp process
        // with a newer starttime (9999 vs recorded 42).
        snap.push(ProcInfo {
            pid: 250,
            ppid: 1,
            pgid: 250,
            starttime: 9999,
        });
        let mut m = MockProcs::new(&snap, &[250], &[]);
        kill_tree_with(
            &mut m,
            &[
                RootProc {
                    pid: 200,
                    starttime: Some(1),
                },
                RootProc {
                    pid: 250,
                    starttime: Some(42),
                },
            ],
            Some(200),
            Duration::from_millis(30),
        );
        assert!(
            !m.events.iter().any(|e| matches!(e, Ev::Signal(250, _))),
            "recycled root pid 250 (xrdp) must never be signalled: {:?}",
            m.events
        );
        assert!(
            m.running.contains(&250),
            "unrelated recycled process on pid 250 must survive"
        );
        assert!(
            !m.running.contains(&200) && !m.running.contains(&300) && !m.running.contains(&400),
            "our actual VD tree must be cleaned up: {:?}",
            m.running
        );
    }

    #[cfg(target_os = "linux")]
    static VD_TREE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// P0.1 — supervisor validity checks BOTH `SESSION_GEN` and `VD_TREE`
    /// `(vd_gen, !stopping)` so teardown cannot be resurrected after the 2 s
    /// restart sleep or register a child into a newer generation.
    #[cfg(target_os = "linux")]
    #[test]
    fn p0_1_supervisor_validity_rejects_stopping_and_newer_generation() {
        let _guard = VD_TREE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let vd_gen = allocate_generation();
        let sgen = SESSION_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        {
            *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
                vd_gen,
                stopping: false,
                pgid: None,
                roots: Vec::new(),
                private_dir: None,
                xorg_dir: None,
            });
        }
        assert!(supervisor_still_valid(vd_gen, sgen));
        // Mark stopping (mid-teardown): supervisor must immediately stop.
        if let Some(t) = VD_TREE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            t.stopping = true;
        }
        assert!(
            !supervisor_still_valid(vd_gen, sgen),
            "stopping state must block supervisor respawn"
        );
        assert!(
            !register_root_if_valid(vd_gen, sgen, 12345),
            "register_root_if_valid must refuse stopping tree"
        );
        // Simulate generation rollover: old supervisor must never register into gen+1.
        let newer_gen = allocate_generation();
        {
            *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
                vd_gen: newer_gen,
                stopping: false,
                pgid: None,
                roots: Vec::new(),
                private_dir: None,
                xorg_dir: None,
            });
        }
        assert!(!supervisor_still_valid(vd_gen, sgen));
        assert!(!register_root_if_valid(vd_gen, sgen, 12345));
        assert!(
            VD_TREE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .unwrap()
                .roots
                .is_empty(),
            "newer generation roots must stay untouched"
        );
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// P0.3 — dropping an older `VirtualDesktop` handle whose generation no
    /// longer matches the active generation is a no-op and never tears down a
    /// newer generation.
    #[cfg(target_os = "linux")]
    #[test]
    fn p0_3_stale_virtual_desktop_drop_never_tears_down_newer_generation() {
        let _guard = VD_TREE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let gen1 = allocate_generation();
        let gen2 = allocate_generation();
        {
            *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
                vd_gen: gen2,
                stopping: false,
                pgid: None,
                roots: Vec::new(),
                private_dir: None,
                xorg_dir: None,
            });
        }
        let stale_handle = VirtualDesktop {
            display: ":101".into(),
            generation: gen1,
            teardown_on_drop: true,
            children: Vec::new(),
        };
        drop(stale_handle);
        assert_eq!(
            VD_TREE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|t| t.vd_gen),
            Some(gen2),
            "dropping gen1 handle must not disturb gen2"
        );
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Isolated bundled Xfce config: `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`
    /// live inside VD's private dir, are listed in `MHVD_VARS` (so host apps
    /// restore host XDG dirs via `mhvd-shim.so`), preseed writes solid-color
    /// `xfce4-desktop.xml` + `Thunar --daemon`-free `xfce4-session.xml`, and
    /// `~/.config/xfce4` is never touched.
    #[cfg(unix)]
    #[test]
    fn bundled_xfce_is_isolated_and_trimmed() {
        let base = std::env::temp_dir().join(format!("mh-vd-iso-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let vd_root = base.join("bundle");
        std::fs::create_dir_all(vd_root.join("bin")).unwrap();
        let b = Bundle { root: vd_root };
        let private_dir = base.join("private-g1");
        let vars: std::collections::HashMap<String, String> = b
            .desktop_vars_isolated(
                |k| match k {
                    "XDG_CONFIG_HOME" => Some("/home/alice/.config".into()),
                    _ => None,
                },
                Some(&private_dir),
            )
            .into_iter()
            .collect();
        assert_eq!(
            vars["XDG_CONFIG_HOME"],
            private_dir.join("xdg-config").to_string_lossy()
        );
        assert_eq!(
            vars["XDG_CACHE_HOME"],
            private_dir.join("xdg-cache").to_string_lossy()
        );
        assert_eq!(vars["MHVD_ORIG_XDG_CONFIG_HOME"], "/home/alice/.config");
        let mhvd_vars: Vec<&str> = vars["MHVD_VARS"].split(':').collect();
        assert!(mhvd_vars.contains(&"XDG_CONFIG_HOME"));
        assert!(mhvd_vars.contains(&"XDG_CACHE_HOME"));

        let xdg_cfg = private_dir.join("xdg-config");
        preseed_xfce_at(&xdg_cfg, None, true);
        let xml_dir = xdg_cfg.join("xfce4/xfconf/xfce-perchannel-xml");
        let desk = std::fs::read_to_string(xml_dir.join("xfce4-desktop.xml")).unwrap();
        assert!(desk.contains(r#"name="image-style" type="int" value="0""#));
        assert!(desk.contains(r#"name="color-style" type="int" value="0""#));
        assert!(desk.contains(r#"name="show-thumbnails" type="bool" value="false""#));
        assert!(desk.contains(r#"name="show-trash" type="bool" value="false""#));
        assert!(desk.contains(r#"name="show-filesystem" type="bool" value="false""#));
        assert!(desk.contains(r#"name="show-removable" type="bool" value="false""#));

        let sess = std::fs::read_to_string(xml_dir.join("xfce4-session.xml")).unwrap();
        assert!(
            !sess.to_ascii_lowercase().contains("thunar"),
            "Thunar --daemon must not be eagerly started in bundled failsafe session"
        );
        for kept in ["xfwm4", "xfsettingsd", "xfce4-panel", "xfdesktop"] {
            assert!(sess.contains(kept), "must preserve {kept}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `xauth_entry` round-trips cleanly through `parse_xauth_bytes` (used by
    /// explicit `connect_x11_target` without mutating daemon `XAUTHORITY` env).
    #[test]
    fn xauth_roundtrip_without_env() {
        let cookie = [0x42u8; 16];
        let raw = xauth_entry("105", &cookie);
        let parsed = parse_xauth_bytes(&raw, "105").expect("must parse matching display");
        assert_eq!(parsed.0, b"MIT-MAGIC-COOKIE-1");
        assert_eq!(parsed.1, cookie);
        assert_eq!(parse_xauth_bytes(&raw, "106"), None);
    }

    /// Mode resolution matrix + `xrdp` coexistence:
    /// - Headless host (including with seatless `xrdp` on `:10`) + unset envs -> `OnDemand`
    /// - Physical desktop / local seat0 session / display manager -> `Off`
    /// - `VIRTUAL_DESKTOP=1` -> `AlwaysOn` (backward compat)
    /// - `VIRTUAL_DESKTOP=0` -> `Off` (always wins)
    /// - `VIRTUAL_DESKTOP_MODE=always-on|on-demand|off` respected
    #[test]
    fn mode_resolution_and_xrdp_coexistence_matrix() {
        // Headless host with ONLY a remote seatless xrdp session on :10 -> auto-eligible.
        let xrdp_show =
            "Type=x11\nActive=yes\nRemote=yes\nSeat=\nDisplay=:10\nService=xrdp-sesman\n";
        let gs = graphical_session_of(xrdp_show).unwrap();
        assert!(gs.remote_seatless);
        assert_eq!(gs.display, Some(10));
        let facts_with_xrdp = HostFacts {
            explicit: None,
            display_manager: false,
            graphical_session: !gs.remote_seatless,
            display_env: false,
            live_x_server: false, // :10 ignored via remote_seatless filter
        };
        assert!(auto_decision(&facts_with_xrdp).is_ok());
        assert_eq!(
            resolve_mode(None, None, true),
            VirtualDesktopMode::OnDemand,
            "auto-eligible headless host (even with xrdp) defaults to OnDemand"
        );
        assert_eq!(
            resolve_mode(None, None, false),
            VirtualDesktopMode::Off,
            "physical desktop stays Off/Disarmed"
        );
        assert_eq!(
            resolve_mode(Some(true), None, false),
            VirtualDesktopMode::AlwaysOn,
            "VIRTUAL_DESKTOP=1 keeps AlwaysOn backward compat"
        );
        assert_eq!(
            resolve_mode(Some(true), Some("on-demand"), false),
            VirtualDesktopMode::OnDemand
        );
        assert_eq!(
            resolve_mode(Some(false), Some("always-on"), true),
            VirtualDesktopMode::Off,
            "VIRTUAL_DESKTOP=0 kill switch always wins"
        );
        assert_eq!(
            resolve_mode(None, Some("always-on"), true),
            VirtualDesktopMode::AlwaysOn
        );
        assert_eq!(resolve_mode(None, Some("off"), true), VirtualDesktopMode::Off);
        // Display allocation range `:100..=:199` never collides with xrdp `:10`.
        let picked = pick_display_in("/nonexistent/vd/dir/matrix", 100..=199).unwrap();
        let num: u32 = picked.trim_start_matches(':').parse().unwrap();
        assert!((100..=199).contains(&num), "got {picked}");
        assert_ne!(num, 10, "must never collide with xrdp :10");
    }

    fn test_vd_config() -> Config {
        Config {
            resolution: "1280x720".into(),
            wm: "twm".into(),
            startup: vec![],
            cookie_auth: true,
            session: None,
        }
    }

    /// Full 6-state lifecycle transitions:
    /// `Disarmed -> Stopped -> Starting(g1) -> Active(g1, 1) -> WarmIdle(g1)
    ///  -> Active(g1, 1) [timer cancelled!] -> WarmIdle(g1) -> Stopping(g1) -> Stopped
    ///  -> Starting(g2) -> Active(g2, 1)`.
    #[tokio::test]
    async fn six_state_lifecycle_transitions_and_warm_idle_cancel() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let starts = Arc::new(AtomicUsize::new(0));
        let stops = Arc::new(AtomicUsize::new(0));
        let stop_gate = Arc::new(tokio::sync::Notify::new());
        let starts_c = starts.clone();
        let stops_c = stops.clone();
        let stop_gate_c = stop_gate.clone();

        let machine = LifecycleMachine::new(
            Arc::new(move |_cfg, generation| {
                starts_c.fetch_add(1, Ordering::SeqCst);
                Ok(VdTarget {
                    generation: generation,
                    display: format!(":{}", 100 + (generation % 50)),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(move |_gen| {
                stops_c.fetch_add(1, Ordering::SeqCst);
                stop_gate_c.notify_waiters();
            }),
        );

        // 1. Disarmed -> acquire_lease returns Ok(None) immediately.
        assert_eq!(machine.state_kind(), LifecycleStateKind::Disarmed);
        assert!(machine.acquire_lease().await.unwrap().is_none());

        // 2. Arm OnDemand -> Stopped (0 starts!).
        machine.arm_stopped(
            VirtualDesktopMode::OnDemand,
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_millis(80),
        );
        assert_eq!(machine.state_kind(), LifecycleStateKind::Stopped);
        assert_eq!(starts.load(Ordering::SeqCst), 0);

        // 3. First lease -> Starting -> Active { gen1, leases: 1 }.
        let lease1 = machine.acquire_lease().await.unwrap().expect("lease1");
        let gen1 = lease1.generation();
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::Active {
                generation: gen1,
                leases: 1
            }
        );

        // 4. Drop last lease -> WarmIdle { gen1 }.
        drop(lease1);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::WarmIdle { generation: gen1 }
        );

        // 5. Re-acquire BEFORE grace expires -> cancels timer, returns SAME gen1 (0 ms, no restart!).
        tokio::time::sleep(Duration::from_millis(25)).await;
        let lease2 = machine.acquire_lease().await.unwrap().expect("lease2");
        assert_eq!(
            lease2.generation(),
            gen1,
            "warm-idle resume must preserve generation and open windows"
        );
        assert_eq!(starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::Active {
                generation: gen1,
                leases: 1
            }
        );

        // Confirm the cancelled first timer does NOT tear down active lease2.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::Active {
                generation: gen1,
                leases: 1
            }
        );

        // 6. Drop lease2 and let grace expire -> WarmIdle -> Stopping -> Stopped.
        drop(lease2);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::WarmIdle { generation: gen1 }
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while machine.state_kind() != LifecycleStateKind::Stopped {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("should reach Stopped after warm-idle grace");
        assert_eq!(stops.load(Ordering::SeqCst), 1);

        // 7. Acquire again -> fresh generation gen2!
        let lease3 = machine.acquire_lease().await.unwrap().expect("lease3");
        assert_ne!(lease3.generation(), gen1);
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        drop(lease3);
    }

    /// Single-flight concurrent `acquire_lease()`: 10 concurrent tasks calling
    /// `acquire_lease()` while `Stopped` trigger `start_fn` EXACTLY ONCE and
    /// all receive leases on the same generation.
    #[tokio::test]
    async fn single_flight_concurrent_acquire_lease_starts_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let starts = Arc::new(AtomicUsize::new(0));
        let starts_c = starts.clone();

        let machine = LifecycleMachine::new(
            Arc::new(move |_cfg, generation| {
                starts_c.fetch_add(1, Ordering::SeqCst);
                // Hold startup briefly so all concurrent callers join Starting(gen).
                std::thread::sleep(Duration::from_millis(60));
                Ok(VdTarget {
                    generation: generation,
                    display: ":111".into(),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(|_gen| {}),
        );
        machine.arm_stopped(
            VirtualDesktopMode::OnDemand,
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_secs(60),
        );

        let mut futs = Vec::new();
        for _ in 0..10 {
            let m = Arc::clone(&machine);
            futs.push(tokio::spawn(async move { m.acquire_lease().await }));
        }
        let mut leases = Vec::new();
        for f in futs {
            leases.push(f.await.unwrap().unwrap().expect("lease"));
        }
        assert_eq!(
            starts.load(Ordering::SeqCst),
            1,
            "single-flight must invoke start_fn exactly once"
        );
        let generation = leases[0].generation();
        assert!(leases.iter().all(|l| l.generation() == generation));
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::Active { generation, leases: 10 }
        );
        drop(leases);
        assert_eq!(machine.state_kind(), LifecycleStateKind::WarmIdle { generation });
        machine.teardown_now(None);
    }

    /// `acquire_lease()` arriving while `Stopping(gen1)` is in progress awaits
    /// teardown completion cleanly before starting `gen2` (zero overlap!).
    #[tokio::test]
    async fn acquire_lease_waits_for_stopping_before_starting_next_generation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let running = Arc::new(AtomicBool::new(false));
        let overlap = Arc::new(AtomicBool::new(false));
        let starts = Arc::new(AtomicUsize::new(0));
        let stopping_entered = Arc::new(tokio::sync::Notify::new());

        let r1 = running.clone();
        let o1 = overlap.clone();
        let s1 = starts.clone();
        let r2 = running.clone();
        let se = stopping_entered.clone();

        let machine = LifecycleMachine::new(
            Arc::new(move |_cfg, generation| {
                if r1.swap(true, Ordering::SeqCst) {
                    o1.store(true, Ordering::SeqCst);
                }
                s1.fetch_add(1, Ordering::SeqCst);
                Ok(VdTarget {
                    generation: generation,
                    display: format!(":{}", 120 + (generation % 20)),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(move |_gen| {
                se.notify_waiters();
                std::thread::sleep(Duration::from_millis(80));
                r2.store(false, Ordering::SeqCst);
            }),
        );
        machine.arm_stopped(
            VirtualDesktopMode::OnDemand,
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_millis(20),
        );

        let l1 = machine.acquire_lease().await.unwrap().unwrap();
        let g1 = l1.generation();
        drop(l1);
        // Wait until teardown actually enters Stopping(g1).
        stopping_entered.notified().await;
        // Now immediately request a new lease while Stopping(g1) is sleeping 80ms.
        let l2 = machine.acquire_lease().await.unwrap().unwrap();
        assert_ne!(l2.generation(), g1);
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        assert!(
            !overlap.load(Ordering::SeqCst),
            "gen2 must never start before gen1 finished stopping"
        );
        drop(l2);
        machine.teardown_now(None);
    }

    /// `AlwaysOn` mode pins the virtual desktop so dropping leases never
    /// transitions to `WarmIdle` or triggers teardown.
    #[tokio::test]
    async fn always_on_pinned_lease_never_triggers_warm_idle() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let stops = Arc::new(AtomicUsize::new(0));
        let stops_c = stops.clone();
        let machine = LifecycleMachine::new(
            Arc::new(|_cfg, generation| {
                Ok(VdTarget {
                    generation: generation,
                    display: ":105".into(),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(move |_gen| {
                stops_c.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let generation = allocate_generation();
        machine.mark_always_on_active(
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_millis(20),
            VdTarget {
                generation: generation,
                display: ":105".into(),
                xauthority: None,
                server: Server::Xvfb,
            },
        );
        let lease = machine.acquire_lease().await.unwrap().expect("pinned lease");
        assert_eq!(lease.generation(), generation);
        drop(lease);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(stops.load(Ordering::SeqCst), 0);
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::Active { generation, leases: 0 }
        );
    }

    /// P1-2-01 — Stress-test concurrent `supervisor_wait_if_valid` and
    /// `teardown_generation_inner` to verify zero ABBA lock inversion between
    /// `SUPERVISOR_WAKE` and `VD_TREE`.
    #[cfg(target_os = "linux")]
    #[test]
    fn p1_2_01_teardown_and_supervisor_wait_have_zero_abba_deadlock() {
        let _guard = VD_TREE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..40 {
            let vd_gen = allocate_generation();
            let sgen = SESSION_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            {
                *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
                    vd_gen,
                    stopping: false,
                    pgid: None,
                    roots: Vec::new(),
                    private_dir: None,
                    xorg_dir: None,
                });
            }
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let b1 = barrier.clone();
            let t_sup = std::thread::spawn(move || {
                b1.wait();
                supervisor_wait_if_valid(vd_gen, sgen, Duration::from_millis(50))
            });
            let b2 = barrier.clone();
            let t_td = std::thread::spawn(move || {
                b2.wait();
                teardown_generation_inner(Some(vd_gen));
            });
            barrier.wait();
            let still_valid = t_sup.join().expect("supervisor thread must not panic");
            t_td.join().expect("teardown thread must not panic");
            assert!(
                !still_valid,
                "supervisor must exit invalid once teardown ran"
            );
        }
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// P1-2-02 — Daemon `teardown_now(None)` arriving while a blocking startup
    /// is in flight sets terminal `shutting_down`, waits for the starter to
    /// settle and clean up its just-spawned generation (zero orphans), and
    /// refuses any subsequent `acquire_lease()`.
    #[tokio::test]
    async fn p1_2_02_shutdown_during_inflight_startup_tears_down_cleanly_and_blocks_new_leases() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let started_tx = Arc::new(std::sync::Barrier::new(2));
        let teardowns = Arc::new(AtomicUsize::new(0));
        let started_c = started_tx.clone();
        let td_c = teardowns.clone();

        let machine = LifecycleMachine::new(
            Arc::new(move |_cfg, generation| {
                started_c.wait();
                // Simulate Xorg/Xvfb readiness taking a short time after
                // teardown_now(None) begins.
                std::thread::sleep(Duration::from_millis(80));
                Ok(VdTarget {
                    generation,
                    display: ":119".into(),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(move |_gen| {
                td_c.fetch_add(1, Ordering::SeqCst);
            }),
        );
        machine.arm_stopped(
            VirtualDesktopMode::OnDemand,
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_secs(60),
        );

        let m_acq = Arc::clone(&machine);
        let acq = tokio::spawn(async move { m_acq.acquire_lease().await });

        // Wait until the blocking thread is actively inside `start_fn`.
        let started_wait = started_tx.clone();
        tokio::task::spawn_blocking(move || started_wait.wait())
            .await
            .unwrap();

        // Invoke daemon shutdown concurrently while startup is mid-flight.
        let m_td = Arc::clone(&machine);
        tokio::task::spawn_blocking(move || m_td.teardown_now(None))
            .await
            .unwrap();

        assert_eq!(
            teardowns.load(Ordering::SeqCst),
            1,
            "in-flight startup must have torn down its children before teardown_now returned"
        );
        assert!(
            acq.await.unwrap().is_err(),
            "in-flight acquire_lease must fail on shutdown"
        );
        assert!(
            machine.acquire_lease().await.is_err(),
            "subsequent acquire_lease must be rejected once shutting_down is set"
        );
    }

    /// P2-2-01 — `disarm_drop()` suppresses teardown on `VirtualDesktop::drop`
    /// without `std::mem::forget` leaking allocations.
    #[cfg(target_os = "linux")]
    #[test]
    fn p2_2_01_disarm_drop_skips_teardown_without_forget() {
        let _guard = VD_TREE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let g = allocate_generation();
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = Some(TreeHandle {
            vd_gen: g,
            stopping: false,
            pgid: None,
            roots: Vec::new(),
            private_dir: None,
            xorg_dir: None,
        });
        let mut vd = VirtualDesktop {
            display: ":125".into(),
            generation: g,
            teardown_on_drop: true,
            children: Vec::new(),
        };
        vd.disarm_drop();
        drop(vd);
        assert_eq!(
            VD_TREE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|t| t.vd_gen),
            Some(g),
            "disarmed VirtualDesktop drop must leave active VD_TREE intact"
        );
        *VD_TREE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// P2-2-02 — A stale warm-idle timer from an earlier grace period of the
    /// same generation cannot terminate a newer grace period even if its sleep
    /// elapsed before checking state.
    #[tokio::test]
    async fn p2_2_02_stale_warm_idle_timer_token_cannot_truncate_newer_grace() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let stops = Arc::new(AtomicUsize::new(0));
        let stops_c = stops.clone();
        let machine = LifecycleMachine::new(
            Arc::new(|_cfg, generation| {
                Ok(VdTarget {
                    generation,
                    display: ":126".into(),
                    xauthority: None,
                    server: Server::Xvfb,
                })
            }),
            Arc::new(move |_gen| {
                stops_c.fetch_add(1, Ordering::SeqCst);
            }),
        );
        machine.arm_stopped(
            VirtualDesktopMode::OnDemand,
            ConfigSource::Explicit(test_vd_config()),
            Duration::from_millis(250),
        );

        let l1 = machine.acquire_lease().await.unwrap().unwrap();
        let g1 = l1.generation();
        drop(l1);

        // Simulate a stale timer from an earlier grace period (wrong token,
        // uncancelled token so only the monotonic timer_token check stops it!)
        // firing 20 ms from now while the real grace period is 250 ms.
        let fake_uncancelled = tokio_util::sync::CancellationToken::new();
        machine.spawn_warm_idle_timer(
            g1,
            999_999, // stale/mismatched timer_token
            Duration::from_millis(20),
            fake_uncancelled,
            Some(tokio::runtime::Handle::current()),
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            stops.load(Ordering::SeqCst),
            0,
            "stale timer with mismatched timer_token must never stop newer WarmIdle"
        );
        assert_eq!(
            machine.state_kind(),
            LifecycleStateKind::WarmIdle { generation: g1 }
        );
        machine.teardown_now(None);
    }

    /// P1-1-03 — `resolve_ice_relay_tcp` honors explicit env overrides (`1`/`true`/`0`/`false`)
    /// and otherwise falls back to the boot-time explicit-VD non-public-IPv4 preference.
    #[test]
    fn p1_1_03_ice_relay_tcp_preference_and_override() {
        assert!(resolve_ice_relay_tcp(None, true));
        assert!(!resolve_ice_relay_tcp(None, false));
        assert!(!resolve_ice_relay_tcp(Some("0"), true));
        assert!(!resolve_ice_relay_tcp(Some("false"), true));
        assert!(resolve_ice_relay_tcp(Some("1"), false));
        assert!(resolve_ice_relay_tcp(Some("TRUE"), false));
    }
}
