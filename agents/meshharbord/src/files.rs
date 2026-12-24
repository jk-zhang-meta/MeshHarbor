// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! File-transfer data-channel handler.
//!
//! Accepts uploads from the controller browser and writes them into
//! the controlled host's Downloads folder. Closes the final open
//! MEDIUM Known Issue on `docs/remote-control.md` (file-transfer DC
//! was accepted but log-only).
//!
//! Wire protocol on the `files` data channel:
//!
//! ```text
//! // Browser → Agent (control: string payloads)
//! { "t": "files:begin", "id": "<client-chosen-id>",
//!   "name": "report.pdf", "size": 1048576, "mime": "application/pdf" }
//! // Browser → Agent (data: binary payloads, one or many per transfer)
//! <raw ArrayBuffer bytes; appended in arrival order to the current
//!  transfer identified by the most recent files:begin>
//! { "t": "files:end", "id": "<same id>" }
//!
//! // Agent → Browser (all control: string payloads)
//! { "t": "files:accepted", "id": "<id>", "path": "C:\\...\\report.pdf" }
//! { "t": "files:progress", "id": "<id>", "bytes": 524288 }
//! { "t": "files:complete", "id": "<id>", "path": "...", "bytes": 1048576 }
//! { "t": "files:error",    "id": "<id>", "message": "<reason>" }
//! ```
//!
//! Design notes
//!
//! - One active transfer per DC. Concurrent transfers would require
//!   multiplexing binary chunks by id, which SCTP on a DC doesn't do
//!   for us — browsers would need to open one DC per transfer. Ship
//!   the simple path first; queue client-side.
//! - Destination: `~/Downloads` (or platform equivalent per
//!   `directories::UserDirs::download_dir()`). Falls back to the OS
//!   temp dir if the user has no Downloads (rare — headless CI).
//! - Filename safety: the browser-provided `name` is stripped to its
//!   basename and any character outside `[A-Za-z0-9._-]` is replaced
//!   with `_` so the agent never writes outside Downloads. Collisions
//!   append ` (N)` before the extension.
//! - Size cap: 2 GiB per transfer (below SCTP's 2^31-1 limit; well
//!   above any sane "drop a file onto a screen-share" use case).
//!   Configurable later.
//! - The writer is an owned `tokio::fs::File` behind a Mutex so a
//!   burst of binary chunks serializes on the filesystem without the
//!   handler blocking the DC read loop.

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::fs::File;
use tokio::sync::Mutex;
use tunnel_core::env::node_env_os;

use crate::files_dir;

/// 2 GiB. SCTP DCs in webrtc-rs can carry larger payloads in theory
/// but per-transfer >2 GB is outside the "drop a file" use case and
/// would need chunk-resume which this MVP doesn't implement.
/// Maximum file transfer size (1 TiB — supports >2 GiB streaming chunked transfers
/// with 64-bit offsets and zero whole-file RAM buffering).
pub const MAX_TRANSFER_BYTES: u64 = 1024 * 1024 * 1024 * 1024;

/// X14 — per-child `files` DataChannel outgoing buffer ceiling (1 MiB).
pub const CHILD_OUTGOING_BUFFER_HIGH_BYTES: usize = 1024 * 1024;

/// Process-global flag for the `files:dir` browse capability. Set
/// once at startup from `AgentConfig::enable_remote_browse` (and the
/// `MESHHARBORD_DISABLE_BROWSE` env-var escape hatch). Readers in
/// the DC hot path use [`is_remote_browse_enabled`] which compiles
/// to a single relaxed atomic load.
///
/// Default `true` (preserves self-controlled-host auto-grant
/// semantics from `docs/remote-control.md` §11.2). `set_remote_browse`
/// is called from `main.rs::Run` after config load; no
/// initialization race in practice because file-DC handlers can't
/// fire until a session opens, which is well after main has
/// settled.
///
/// ⚠️ The default is what a process that never loads the config sees —
/// the `caps-probe` child, above all. That is why the hello's `files`
/// list is assigned by `encode::caps::detect()` in the DAEMON (its second
/// reader, at the first hello, after `run_cmd` has stored the flag) and
/// never computed inside the child's `compute_caps` (#1672).
static REMOTE_BROWSE_ENABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

pub fn set_remote_browse_enabled(enabled: bool) {
    REMOTE_BROWSE_ENABLED.store(enabled, std::sync::atomic::Ordering::Release);
}

/// The refusal every path-addressed verb answers with while remote browse is off (the same
/// words `files:dir` has always used, so a viewer shows one reason).
pub const BROWSE_DISABLED: &str = "remote browse disabled by host config";

/// `files:get`, `files:get-folder` and a `dest_path` on `files:begin` name a location the
/// controller learned by BROWSING. With `enable_remote_browse = false` the browse drawer never
/// ran, so a path that still arrives was typed by a client, not chosen on this host. The gate
/// applies at every entry point, or it is a courtesy: until this check, only `files:dir` was
/// refused — a crafted `files:get /etc/hostname` was served and a `files:begin` with
/// `dest_path: "../"` was attempted at `/` on a device whose host config had disabled browsing
/// (realnet FILES R1, run 73de1c427fe4596a, 2026-11-03).
pub fn path_addressed_allowed() -> Result<(), &'static str> {
    path_addressed_allowed_with(is_remote_browse_enabled())
}

/// [`path_addressed_allowed`] for an explicit browse flag (the unit-testable half).
pub fn path_addressed_allowed_with(browse: bool) -> Result<(), &'static str> {
    if browse { Ok(()) } else { Err(BROWSE_DISABLED) }
}

/// The `dest_path` an upload may honour: only while remote browse is on, and only an absolute
/// path — the drawer hands out canonical absolute paths, and a relative one would be resolved
/// against the daemon's working directory, which is nowhere the operator chose. Anything else
/// is dropped and the upload lands in `files_dir`, so the operator's data is never lost and
/// never written outside the designated folder.
pub fn admissible_dest_path(dest_path: Option<&str>) -> Option<&str> {
    admissible_dest_path_with(is_remote_browse_enabled(), dest_path)
}

/// [`admissible_dest_path`] for an explicit browse flag (the unit-testable half).
pub fn admissible_dest_path_with(browse: bool, dest_path: Option<&str>) -> Option<&str> {
    let dp = dest_path.filter(|p| !p.is_empty())?;
    if !browse || !std::path::Path::new(dp).is_absolute() {
        return None;
    }
    Some(dp)
}

pub fn is_remote_browse_enabled() -> bool {
    REMOTE_BROWSE_ENABLED.load(std::sync::atomic::Ordering::Acquire)
}

/// FR-84 D4 — the configured drop folder (`files_dir`), LIVE: seeded from
/// the config at startup (`main.rs::run_cmd`) and re-seeded by the daemon's
/// `ConfigSet` (`localapi_state::config_set`); read by every transfer. The
/// raw config VALUE is kept, not a resolved path: `~` expands against the
/// ACTIVE user at the moment of the drop, and the placement rule is judged
/// against the identity doing the writing then — one machine-global config
/// stays right for whoever is logged in.
///
/// A process-global like `REMOTE_BROWSE_ENABLED` above rather than a
/// per-transfer config-file read: the daemon already holds the only write
/// path that matters (the LocalAPI verb — remote configuration cannot carry
/// this key, `DesiredConfig` has no such field), the value is one string,
/// and a file read per drop would add a TOML parse plus a torn-read race
/// with the atomic save for no gain — a hand edit of the file is picked up
/// at the next start, exactly as every other key.
static FILES_DIR: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Bumped — under `FILES_DIR`'s write lock — every time the configured value
/// CHANGES, so a status answer computed for an older value can never
/// overwrite one computed for the current value.
static FILES_DIR_GEN: AtomicU64 = AtomicU64::new(0);

/// Seed / re-seed the configured drop folder. Blank = unset (the ladder).
/// A change also starts a background refresh of the status answer, so the
/// Overview has one long before anyone asks.
pub fn set_files_dir(value: Option<String>) {
    let value = value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let changed = {
        let mut g = FILES_DIR.write().unwrap_or_else(|e| e.into_inner());
        if *g == value {
            false
        } else {
            *g = value;
            FILES_DIR_GEN.fetch_add(1, Ordering::AcqRel);
            true
        }
    };
    if changed {
        spawn_effective_refresh();
    }
}

/// The configured drop folder, as spelled in the config (unexpanded).
pub fn configured_files_dir() -> Option<String> {
    FILES_DIR.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The value and its generation, read together.
fn configured_files_dir_and_gen() -> (Option<String>, u64) {
    let g = FILES_DIR.read().unwrap_or_else(|e| e.into_inner());
    (g.clone(), FILES_DIR_GEN.load(Ordering::Acquire))
}

/// Serialises the tests that set the process-global drop folder. A tokio
/// mutex because one of them (`localapi_state`) holds it across `.await`;
/// the sync tests take it with `blocking_lock`.
#[cfg(test)]
pub(crate) static FILES_DIR_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Who this process writes files as, for `files_dir`'s placement rule
/// (`meshharbor_node_core::files_dir`).
///
/// * Windows, `LocalSystem` — the winlogon-token worker in a user's session
///   (`system_context`), or any `meshharbord run` started under a SYSTEM token,
///   feature or no feature. Privileged; the active user is the one signed in
///   to THIS process's session, and their profile comes from their token
///   (`win_identity::session_user_profile_dir`), never from their name. No
///   user in the session (session 0, pre-logon) = no profile = every folder
///   refused, by design.
/// * Unix, root — privileged; the "active" profile is the daemon's own home.
///   A root daemon serves the console through KMS capture / uinput with no
///   per-user identity to resolve, its default ladder already lands in its
///   own folders, and the LocalAPI socket is owner-only (0600) — the pipe's
///   non-admin caller does not exist on Unix, so the rule is belt and braces.
/// * Everyone else — unprivileged: this process can only write where its own
///   user can, so the folder rules apply and the profile rule does not.
pub fn writer_context() -> files_dir::Writer {
    #[cfg(target_os = "windows")]
    {
        if crate::win_identity::process_is_local_system() {
            return files_dir::Writer {
                privileged: true,
                active_home: crate::win_identity::session_user_profile_dir(),
            };
        }
    }
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return files_dir::Writer {
                privileged: true,
                active_home: process_home(),
            };
        }
    }
    files_dir::Writer::unprivileged(process_home())
}

/// This process's own home. Windows asks the token (a registry read — never
/// the known-folder lookups `UserDirs` makes, which verify every folder and
/// so can touch a share a folder is redirected to).
fn process_home() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        crate::win_identity::own_profile_dir()
    }
    #[cfg(not(target_os = "windows"))]
    {
        directories::BaseDirs::new().map(|d| d.home_dir().to_string_lossy().into_owned())
    }
}

/// FR-97 P3d — who a received file is written as.
///
/// A Linux system install is root, and its sessions show the person at the
/// screen; a file sent to them used to land in root's own Downloads, where
/// they could not see it. It now lands in THEIR folder, and every path step
/// there (the staging folder, the data file, the final rename, a resume, the
/// orphan sweep) runs on a thread that took on their filesystem identity
/// (`crate::fs_identity`), never as root followed by a `chown`: in a folder
/// the person owns, a link they planted would otherwise be followed with
/// root's rights, and the staging folder's `meta.json`, which a resume reads,
/// is theirs to edit. "The person" is the one at seat0
/// (`companion::seat0_user`, FR-97 P5a's definition), never whoever asked.
/// `MESHHARBORD_FILES_AS_SEAT_USER=0` keeps the daemon's own identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FsAs {
    /// This process: every Windows and macOS install, every user install,
    /// and a root daemon with nobody at seat0.
    Daemon,
    /// (Linux root) the person signed in at seat0.
    #[cfg(target_os = "linux")]
    Person {
        account: crate::fs_identity::Account,
        home: PathBuf,
    },
}

impl FsAs {
    /// Who a transfer starting now writes as.
    pub(crate) fn now() -> Self {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `geteuid` reads this process's own credentials.
            if unsafe { libc::geteuid() } == 0 && tunnel_core::env::flag("FILES_AS_SEAT_USER", true)
            {
                match seat_person() {
                    Ok(person) => return person,
                    Err(e) => tracing::debug!(
                        %e,
                        "files: nobody at seat0 — received files are written as the daemon"
                    ),
                }
            }
        }
        Self::Daemon
    }

    /// Run blocking filesystem work as this identity, on a blocking thread:
    /// an identity belongs to the thread that takes it on, never to an async
    /// worker.
    pub(crate) async fn run<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        let who = self.clone();
        tokio::task::spawn_blocking(move || who.run_here(f))
            .await
            .context("a file-transfer step's thread")?
    }

    /// [`Self::run`] on THIS thread, which must be a blocking one.
    fn run_here<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        match self {
            Self::Daemon => f(),
            #[cfg(target_os = "linux")]
            Self::Person { account, .. } => {
                let _as_them = crate::fs_identity::FsIdentity::begin(account)
                    .map_err(|e| anyhow!("acting as {} for a received file: {e}", account.name))?;
                f()
            }
        }
    }

    /// The writer FR-84 D4's placement rules check: for the person, the
    /// daemon is still privileged, and the person's home is the active one.
    fn writer(&self) -> files_dir::Writer {
        match self {
            Self::Daemon => writer_context(),
            #[cfg(target_os = "linux")]
            Self::Person { home, .. } => files_dir::Writer {
                privileged: true,
                active_home: Some(home.to_string_lossy().into_owned()),
            },
        }
    }
}

/// The person at seat0, as an account (uid 0 refused) and a home.
#[cfg(target_os = "linux")]
fn seat_person() -> std::result::Result<FsAs, String> {
    let name = crate::companion::seat0_user().map_err(|e| format!("{e:#}"))?;
    let account = crate::fs_identity::Account::by_name(&name)?;
    let home = crate::exec::account_home(&name)?;
    Ok(FsAs::Person { account, home })
}

/// The person's Downloads: `XDG_DOWNLOAD_DIR` from their own
/// `user-dirs.dirs` when it names a folder inside their home that exists,
/// else `~/Downloads` when it exists, else their home. Read as the person
/// (the caller runs it under their identity).
#[cfg(target_os = "linux")]
fn person_downloads(home: &std::path::Path) -> PathBuf {
    let from_xdg = std::fs::read_to_string(home.join(".config/user-dirs.dirs"))
        .ok()
        .and_then(|text| xdg_download_dir(&text, home));
    if let Some(dir) = from_xdg.filter(|d| d.is_dir()) {
        return dir;
    }
    let plain = home.join("Downloads");
    if plain.is_dir() {
        return plain;
    }
    home.to_path_buf()
}

/// The pure half of [`person_downloads`]: `XDG_DOWNLOAD_DIR` out of a
/// `user-dirs.dirs`, with `$HOME` expanded, and only when it stays inside
/// `home` (the file is the person's to write, so it may name anything).
#[cfg(any(target_os = "linux", test))]
fn xdg_download_dir(text: &str, home: &std::path::Path) -> Option<PathBuf> {
    let value = text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("XDG_DOWNLOAD_DIR=")?;
        Some(rest.trim().trim_matches('"').to_string())
    })?;
    let path = match value.strip_prefix("$HOME") {
        Some(rel) => home.join(rel.trim_start_matches('/')),
        None => PathBuf::from(&value),
    };
    let inside = path
        .components()
        .all(|c| !matches!(c, std::path::Component::ParentDir))
        && path.starts_with(home)
        && path != home;
    inside.then_some(path)
}

/// FR-84 D4 — the SET-time gate: everything a drop will demand of the value
/// at use time (shape, placement for THIS writer, creatable and writable),
/// run now so a `ConfigSet` the daemon would not honour is refused with the
/// reason instead of saved and silently ignored. The refusal text is what the
/// desktop shows verbatim.
pub fn validate_files_dir_setting(raw: &str) -> Result<PathBuf, String> {
    // FR-97 P3d — for whoever a drop would be written as now, and as them:
    // the gate creates the folder and probes a write.
    let who = FsAs::now();
    let writer = who.writer();
    who.run_here(|| {
        Ok(files_dir::validate(
            raw,
            &writer,
            &files_dir::Rules::from_env(),
        ))
    })
    .unwrap_or_else(|e| Err(format!("{e:#}")))
}

/// `raw` as it resolves for `writer` right now — shape, placement, the
/// on-disk link check and "a folder could be here" — with nothing created
/// or written: what a drop would use, short of the write probe. Run under
/// the identity the writer describes.
fn resolve_without_creating(raw: &str, writer: &files_dir::Writer) -> Result<PathBuf, String> {
    let rules = files_dir::Rules::from_env();
    let p = files_dir::resolve(raw, writer, &rules)?;
    files_dir::check_placement_on_disk(&p, writer, &rules)?;
    files_dir::check_creatable(&p)?;
    Ok(p)
}

/// The configured folder via [`resolve_without_creating`], for `who` and
/// under their identity. `Ok(None)` = no folder configured.
fn configured_folder_without_creating(who: &FsAs) -> Result<Option<PathBuf>, String> {
    match configured_files_dir() {
        None => Ok(None),
        Some(raw) => resolve_without_creating(&raw, &who.writer()).map(Some),
    }
}

// ── NodeStatus.files_dir: answered from a cache, never from the disk ──────

/// The status answer and what it was computed for.
struct EffectiveFilesDir {
    /// The `FILES_DIR_GEN` it was computed for.
    generation: u64,
    computed_at: Option<std::time::Instant>,
    value: Option<String>,
}

static EFFECTIVE_FILES_DIR: std::sync::Mutex<EffectiveFilesDir> =
    std::sync::Mutex::new(EffectiveFilesDir {
        generation: 0,
        computed_at: None,
        value: None,
    });
static EFFECTIVE_REFRESHING: AtomicBool = AtomicBool::new(false);
/// How old a status answer may be before a read starts a refresh — long
/// enough that a 2 s poller does not re-resolve on every tick, short enough
/// that a folder deleted or a user switched shows up within one glance.
const EFFECTIVE_TTL: std::time::Duration = std::time::Duration::from_secs(5);

/// FR-84 D4 — where a drop would land RIGHT NOW, for `NodeStatus.files_dir`:
/// the configured folder when it passes for this writer (it need not exist
/// yet — a drop creates it), else the default ladder.
///
/// NEVER touches the disk: the status verb is a synchronous read on the
/// LocalAPI's async dispatch, polled every 2 s by the companion, and the
/// honest answer needs the disk (a link out of the profile) and, through the
/// default ladder's known-folder lookups, possibly a Downloads redirected to
/// a share that is offline right now. So this answers from a cache and, when
/// the cached answer is older than [`EFFECTIVE_TTL`] or was computed for a
/// previous value, refreshes it on a background thread. `None` only before
/// the first refresh has landed (`set_files_dir` at startup starts one).
pub fn effective_files_dir() -> Option<String> {
    let current = FILES_DIR_GEN.load(Ordering::Acquire);
    let (value, fresh) = {
        let c = EFFECTIVE_FILES_DIR
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fresh =
            c.generation == current && c.computed_at.is_some_and(|at| at.elapsed() < EFFECTIVE_TTL);
        (c.value.clone(), fresh)
    };
    if !fresh {
        spawn_effective_refresh();
    }
    value
}

/// Compute the status answer now and cache it. BLOCKING (token, disk,
/// known-folder lookups): the daemon's `ConfigSet` runs it on its blocking
/// thread, so the status read right after a change is already the new
/// answer; everything else reaches it through [`spawn_effective_refresh`].
pub fn refresh_effective_files_dir() -> Option<String> {
    let (raw, generation) = configured_files_dir_and_gen();
    let value = compute_effective_files_dir(raw.as_deref());
    let mut c = EFFECTIVE_FILES_DIR
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // An answer for an OLDER value never replaces one for a newer value.
    if generation >= c.generation {
        *c = EffectiveFilesDir {
            generation,
            computed_at: Some(std::time::Instant::now()),
            value: value.clone(),
        };
    }
    value
}

/// One background refresh at a time; a read that finds one running simply
/// returns the cached answer.
fn spawn_effective_refresh() {
    if EFFECTIVE_REFRESHING.swap(true, Ordering::AcqRel) {
        return;
    }
    struct Done;
    impl Drop for Done {
        fn drop(&mut self) {
            EFFECTIVE_REFRESHING.store(false, Ordering::Release);
        }
    }
    let spawned = std::thread::Builder::new()
        .name("files-dir-status".into())
        .spawn(|| {
            let _done = Done;
            refresh_effective_files_dir();
        });
    if spawned.is_err() {
        EFFECTIVE_REFRESHING.store(false, Ordering::Release);
    }
}

fn compute_effective_files_dir(raw: Option<&str>) -> Option<String> {
    // FR-97 P3d — for whoever a drop would be written as now, and as them
    // (a blocking thread: the status refresh's own, or `ConfigSet`'s).
    let who = FsAs::now();
    who.run_here(|| Ok(compute_effective_files_dir_as(&who, raw)))
        .unwrap_or_else(|e| {
            tracing::debug!(%e, "files: the effective folder could not be computed as its writer");
            None
        })
}

fn compute_effective_files_dir_as(who: &FsAs, raw: Option<&str>) -> Option<String> {
    if let Some(raw) = raw {
        match resolve_without_creating(raw, &who.writer()) {
            Ok(p) => return Some(p.to_string_lossy().into_owned()),
            Err(e) => tracing::debug!(
                files_dir = %raw,
                %e,
                "files: the configured files_dir would be refused right now — reporting the default folder"
            ),
        }
    }
    default_download_dir_as(who, false)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Number of in-flight file transfers (incoming uploads + outgoing
/// downloads) summed across all DCs. The auto-updater reads this
/// before deciding whether to fire a scheduled install — see
/// `updater::run_periodic`. Incremented on `FilesHandler::begin` /
/// `resume_incoming` / `begin_outgoing` success; decremented via the
/// `Drop` impl on `IncomingTransfer` / `OutgoingTransfer` so every
/// exit path (success, error, panic, DC drop) releases the counter.
///
/// rc.19 added this static so the auto-update timer doesn't kill the
/// agent mid-upload (the field bug that motivated resumable
/// transfers in the first place — see plan
/// `~/.claude/plans/floating-splashing-nebula.md`).
pub static ACTIVE_TRANSFERS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

pub fn active_transfer_count() -> usize {
    ACTIVE_TRANSFERS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Process-global registry of partial-upload staging dirs keyed by
/// transfer `id`. Populated by three writers:
///
/// 1. [`sweep_orphans`] at startup — walks known dest roots, registers
///    surviving `.meshharbor-partial/<id>/` dirs (after deleting any with
///    `created_at_unix` > 24h).
/// 2. [`FilesHandler::begin`] when a resumable upload starts — writes
///    `id → meta.json_path` so a same-process resume request on a
///    different DC can find the partial.
/// 3. [`FilesHandler::commit_partial`] (rename success) and
///    [`FilesHandler::cancel_incoming`] / error paths — remove the
///    registry entry alongside the on-disk staging cleanup.
///
/// rc.19 uses `LazyLock` over `OnceLock + get_or_init` because the
/// initial value is a closure-free `Mutex::new(HashMap::new())`. The
/// inner `std::sync::Mutex` is fine for HashMap lookups (sub-µs
/// critical section); no tokio async needed.
///
/// **Test isolation**: `cargo test` runs in parallel by default and
/// the registry is process-global, so use [`reset_partial_registry`]
/// at the start of every test that touches partial state.
pub(crate) static PARTIAL_REGISTRY: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, String), PartialEntry>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// One registered partial: its `meta.json`, who staged it, owner scope
/// (isolating ordinary org sessions from per-grant share sessions), monotonic
/// writer generation, a per-transfer async lease serializing writes, resume
/// takeover, verification, and atomic publication, and the active generation's
/// single-owner writer handle so takeover/cancel drains and closes the old
/// descriptor before a new generation touches disk.
#[derive(Debug, Clone)]
pub(crate) struct PartialEntry {
    pub(crate) meta_path: PathBuf,
    pub(crate) who: FsAs,
    pub(crate) owner_scope: String,
    pub(crate) active_gen: u64,
    pub(crate) io_lock: Arc<Mutex<()>>,
    pub(crate) active_writer: Option<GenerationWriter>,
}

static NEXT_PARTIAL_GEN: AtomicU64 = AtomicU64::new(1);

fn next_partial_gen() -> u64 {
    NEXT_PARTIAL_GEN.fetch_add(1, Ordering::Relaxed)
}

/// Validate a wire transfer ID so joining it beneath `.meshharbor-partial/` can
/// NEVER traverse outside the staging root or inject separators/symlinks.
pub(crate) fn validate_transfer_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(anyhow!("invalid transfer id length"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(anyhow!(
            "invalid transfer id {id:?}: only ASCII letters, digits, '-' and '_' are permitted"
        ));
    }
    Ok(())
}

fn default_owner_scope() -> String {
    "org".to_string()
}

fn owner_scope_for(shared_who: Option<&FsAs>) -> String {
    match shared_who {
        None => "org".to_string(),
        Some(FsAs::Daemon) => "share:daemon".to_string(),
        #[cfg(target_os = "linux")]
        Some(FsAs::Person { account, .. }) => format!("share:person:{}", account.name),
    }
}

/// Test-only escape hatch — clears the partial registry between
/// `cargo test` cases that touch the same global. Production code
/// never calls this.
///
/// Recovers from poison: cargo runs tests in parallel and a panic
/// in one test holding the lock would poison it for all subsequent
/// readers. The HashMap has no invariants a panic could break, so
/// recovering the inner value is sound.
#[cfg(test)]
pub fn reset_partial_registry() {
    let mut g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    g.clear();
    let mut c = COMMITTED_RECEIPTS.lock().unwrap_or_else(|e| e.into_inner());
    c.clear();
    let mut x = X14_COMMITTED_RECEIPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    x.clear();
}

#[derive(Debug, Clone)]
struct CommittedReceipt {
    path: PathBuf,
    bytes: u64,
    sha256: String,
    committed_at: std::time::Instant,
}

const COMMITTED_RECEIPT_TTL: std::time::Duration = std::time::Duration::from_secs(600);
const COMMITTED_RECEIPT_MAX: usize = 256;

static COMMITTED_RECEIPTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(String, String), CommittedReceipt>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn record_committed_receipt(
    owner_scope: String,
    id: String,
    path: PathBuf,
    bytes: u64,
    sha256: String,
) {
    let now = std::time::Instant::now();
    let mut g = COMMITTED_RECEIPTS.lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, v| now.duration_since(v.committed_at) <= COMMITTED_RECEIPT_TTL);
    if g.len() >= COMMITTED_RECEIPT_MAX
        && let Some(oldest_key) = g
            .iter()
            .min_by_key(|(_, v)| v.committed_at)
            .map(|(k, _)| k.clone())
    {
        g.remove(&oldest_key);
    }
    g.insert(
        (owner_scope, id),
        CommittedReceipt {
            path,
            bytes,
            sha256,
            committed_at: now,
        },
    );
}

#[derive(Debug, Clone)]
struct X14CommittedReceipt {
    path: PathBuf,
    bytes: u64,
    sha256: String,
    name: String,
    rel_path: Option<String>,
    dest_path: Option<String>,
    committed_at: std::time::Instant,
}

static X14_COMMITTED_RECEIPTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<(meshharbor_id::ObjectId, String), X14CommittedReceipt>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[allow(clippy::too_many_arguments)]
fn record_x14_committed_receipt(
    session_id: meshharbor_id::ObjectId,
    transfer_id: String,
    path: PathBuf,
    bytes: u64,
    sha256: String,
    name: String,
    rel_path: Option<String>,
    dest_path: Option<String>,
) {
    let now = std::time::Instant::now();
    let mut g = X14_COMMITTED_RECEIPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    g.retain(|_, v| now.duration_since(v.committed_at) <= COMMITTED_RECEIPT_TTL);
    if g.len() >= COMMITTED_RECEIPT_MAX
        && let Some(oldest_key) = g
            .iter()
            .min_by_key(|(_, v)| v.committed_at)
            .map(|(k, _)| k.clone())
    {
        g.remove(&oldest_key);
    }
    g.insert(
        (session_id, transfer_id),
        X14CommittedReceipt {
            path,
            bytes,
            sha256,
            name,
            rel_path,
            dest_path,
            committed_at: now,
        },
    );
}

/// Replay a recently committed X14 upload receipt ONLY when the caller's
/// metadata (`size`, `sha256`, `name`, `rel_path`, `dest_path`) matches the
/// committed transfer (preventing an old receipt from falsely completing a
/// different upload that reused a transfer ID).
pub fn lookup_x14_committed_receipt_matching(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
    expected_size: u64,
    expected_sha256: &str,
    name: &str,
    rel_path: Option<&str>,
    dest_path: Option<&str>,
) -> Option<(PathBuf, u64, String)> {
    let now = std::time::Instant::now();
    let mut g = X14_COMMITTED_RECEIPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let key = (session_id, transfer_id.to_string());
    if let Some(r) = g.get(&key) {
        if now.duration_since(r.committed_at) <= COMMITTED_RECEIPT_TTL {
            let sha_norm = expected_sha256.trim().to_ascii_lowercase();
            if r.bytes == expected_size
                && r.sha256 == sha_norm
                && r.name == name
                && r.rel_path.as_deref() == rel_path
                && r.dest_path.as_deref() == dest_path
            {
                return Some((r.path.clone(), r.bytes, r.sha256.clone()));
            }
            return None;
        }
        g.remove(&key);
    }
    // Cross-reconnect lookup: if the browser's parent WebRTC session reconnected with a new
    // `session_id` right after the host committed, still replay the exact matching receipt
    // strictly bound to `(transfer_id, expected_size, expected_sha256, name, rel_path, dest_path)`.
    let sha_norm = expected_sha256.trim().to_ascii_lowercase();
    for ((_, tid), r) in g.iter() {
        if tid == transfer_id
            && now.duration_since(r.committed_at) <= COMMITTED_RECEIPT_TTL
            && r.bytes == expected_size
            && r.sha256 == sha_norm
            && r.name == name
            && r.rel_path.as_deref() == rel_path
            && r.dest_path.as_deref() == dest_path
        {
            return Some((r.path.clone(), r.bytes, r.sha256.clone()));
        }
    }
    None
}

pub fn lookup_x14_committed_receipt(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
) -> Option<(PathBuf, u64, String)> {
    let now = std::time::Instant::now();
    let mut g = X14_COMMITTED_RECEIPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let key = (session_id, transfer_id.to_string());
    if let Some(r) = g.get(&key) {
        if now.duration_since(r.committed_at) <= COMMITTED_RECEIPT_TTL {
            return Some((r.path.clone(), r.bytes, r.sha256.clone()));
        }
        g.remove(&key);
    }
    None
}

/// Open an existing Unix directory by walking every component from `/` with
/// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` (so a replaced symlinked ancestor
/// cannot redirect staging cleanup or publication). Falls back to opening the
/// canonical path directly only when `dir` is relative.
#[cfg(unix)]
fn open_dir_chain_nofollow(dir: &std::path::Path) -> std::io::Result<libc::c_int> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let mut comps = dir.components();
    let first = comps.next();
    let mut cur_fd = match first {
        Some(std::path::Component::RootDir) => unsafe {
            libc::open(
                c"/".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        },
        _ => {
            let c_dir = CString::new(dir.as_os_str().as_bytes())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
            let fd = unsafe {
                libc::open(
                    c_dir.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            return if fd < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(fd)
            };
        }
    };
    if cur_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    for comp in comps {
        match comp {
            std::path::Component::CurDir => continue,
            std::path::Component::Normal(seg) => {
                let c_seg = match CString::new(seg.as_bytes()) {
                    Ok(c) => c,
                    Err(_) => {
                        unsafe {
                            libc::close(cur_fd);
                        }
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "NUL in path component",
                        ));
                    }
                };
                let next = unsafe {
                    libc::openat(
                        cur_fd,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                unsafe {
                    libc::close(cur_fd);
                }
                if next < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                cur_fd = next;
            }
            _ => {
                unsafe {
                    libc::close(cur_fd);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing non-canonical path component",
                ));
            }
        }
    }
    Ok(cur_fd)
}

/// Remove a single per-id staging directory ONLY when its pinned `meta.json`
/// still belongs to `expected_scope` (prevents a late cancel from deleting a
/// newer share grant's same-ID staging directory in a shared drop folder).
fn safe_remove_partial_dir_for_scope(partial_dir: &std::path::Path, expected_scope: &str) {
    let Some(parent) = partial_dir.parent() else {
        return;
    };
    let Some(leaf) = partial_dir.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::io::Read as _;
        use std::os::unix::io::FromRawFd;
        let Ok(c_leaf) = CString::new(leaf.as_bytes()) else {
            return;
        };
        let Ok(pfd) = open_dir_chain_nofollow(parent) else {
            return;
        };
        let dfd = unsafe {
            libc::openat(
                pfd,
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dfd >= 0 {
            let c_data = CString::new("data").unwrap();
            let c_meta = CString::new("meta.json").unwrap();
            let mraw = unsafe {
                libc::openat(
                    dfd,
                    c_meta.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            let scope_ok = if mraw >= 0 {
                let mf = unsafe { std::fs::File::from_raw_fd(mraw) };
                if mf.metadata().is_ok_and(|m| m.is_file()) {
                    let mut buf = Vec::new();
                    mf.take(64 * 1024 + 1).read_to_end(&mut buf).is_ok()
                        && buf.len() <= 64 * 1024
                        && serde_json::from_slice::<PartialMeta>(&buf)
                            .is_ok_and(|m| m.owner_scope == expected_scope)
                } else {
                    false
                }
            } else {
                false
            };
            if scope_ok {
                unsafe {
                    libc::unlinkat(dfd, c_data.as_ptr(), 0);
                    libc::unlinkat(dfd, c_meta.as_ptr(), 0);
                }
            }
            unsafe {
                libc::close(dfd);
            }
            if scope_ok {
                unsafe {
                    libc::unlinkat(pfd, c_leaf.as_ptr(), libc::AT_REMOVEDIR);
                }
            }
        }
        unsafe {
            libc::close(pfd);
        }
        let _ = std::fs::remove_dir(parent);
    }
    #[cfg(windows)]
    {
        use std::io::Read as _;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        let _ = (parent, leaf);
        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
        #[repr(C)]
        struct FileDispositionInfo {
            delete_file: u8,
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lpFileName: *const u16,
                dwDesiredAccess: u32,
                dwShareMode: u32,
                lpSecurityAttributes: *const core::ffi::c_void,
                dwCreationDisposition: u32,
                dwFlagsAndAttributes: u32,
                hTemplateFile: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
            fn GetFinalPathNameByHandleW(
                hFile: *mut core::ffi::c_void,
                lpszFilePath: *mut u16,
                cchFilePath: u32,
                dwFlags: u32,
            ) -> u32;
            fn SetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                FileInformationClass: i32,
                lpFileInformation: *const core::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }
        let open_no_reparse = |p: &std::path::Path, access: u32, share: u32, flags: u32| -> Option<std::fs::File> {
            let pw: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
            let h = unsafe {
                CreateFileW(
                    pw.as_ptr(),
                    access,
                    share,
                    core::ptr::null(),
                    OPEN_EXISTING,
                    flags | FILE_FLAG_OPEN_REPARSE_POINT,
                    core::ptr::null_mut(),
                )
            };
            let invalid = (-1isize) as *mut core::ffi::c_void;
            if h.is_null() || h == invalid {
                return None;
            }
            let f = unsafe { std::fs::File::from_raw_handle(h) };
            let (attrs, _, _) = windows_file_attrs_and_id(&f).ok()?;
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return None;
            }
            Some(f)
        };
        let final_path_lower = |f: &std::fs::File| -> Option<String> {
            let mut buf = vec![0u16; 32768];
            let n = unsafe {
                GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
            };
            if n == 0 || (n as usize) >= buf.len() {
                return None;
            }
            Some(
                std::ffi::OsString::from_wide(&buf[..n as usize])
                    .to_string_lossy()
                    .to_ascii_lowercase(),
            )
        };
        let mark_delete = |f: &std::fs::File| {
            let info = FileDispositionInfo { delete_file: 1 };
            unsafe {
                SetFileInformationByHandle(
                    f.as_raw_handle(),
                    FILE_DISPOSITION_INFO_CLASS,
                    (&info as *const FileDispositionInfo).cast(),
                    core::mem::size_of::<FileDispositionInfo>() as u32,
                );
            }
        };
        // 1. Open `partial_dir` without following reparse points and pin its final path.
        let Some(dir_h) = open_no_reparse(
            partial_dir,
            FILE_READ_ATTRIBUTES | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_BACKUP_SEMANTICS,
        ) else {
            return;
        };
        let Some(dir_canon) = final_path_lower(&dir_h) else {
            return;
        };
        let dir_prefix = if dir_canon.ends_with('\\') {
            dir_canon.clone()
        } else {
            format!("{dir_canon}\\")
        };
        // 2. Open `meta.json` WITHOUT FILE_SHARE_DELETE so NTFS prevents
        //    concurrent rename/replacement of `partial_dir` or `meta.json` while
        //    we verify `owner_scope` and delete `data` + `meta.json` + `dir_h`
        //    through their own verified handles!
        let meta_path = partial_dir.join("meta.json");
        let Some(meta_h) = open_no_reparse(&meta_path, GENERIC_READ | DELETE, FILE_SHARE_READ, 0) else {
            return;
        };
        if final_path_lower(&meta_h).as_deref() != Some(&format!("{dir_prefix}meta.json")) {
            return;
        }
        let mut buf = Vec::new();
        let mut meta_ref = &meta_h;
        if meta_ref.take(64 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 {
            return;
        }
        if !serde_json::from_slice::<PartialMeta>(&buf)
            .is_ok_and(|m| m.owner_scope == expected_scope)
        {
            return;
        }
        // 3. Delete `data` through its own verified open handle while `meta_h`
        //    pins `partial_dir` against rename/swap!
        let data_path = partial_dir.join("data");
        if let Some(data_h) = open_no_reparse(&data_path, FILE_READ_ATTRIBUTES | DELETE, 0, 0)
            && final_path_lower(&data_h).as_deref() == Some(&format!("{dir_prefix}data"))
        {
            mark_delete(&data_h);
            drop(data_h);
        }
        // 4. Mark `meta.json` delete-on-close and close it, then mark `dir_h`
        //    delete-on-close and close it.
        mark_delete(&meta_h);
        drop(meta_h);
        mark_delete(&dir_h);
        drop(dir_h);
        let _ = std::fs::remove_dir(parent);
    }
    #[cfg(not(any(unix, windows)))]
    {
        use std::io::Read as _;
        let _ = (parent, leaf);
        let meta_path = partial_dir.join("meta.json");
        let scope_ok = std::fs::symlink_metadata(&meta_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .and_then(|_| std::fs::File::open(&meta_path).ok())
            .is_some_and(|mf| {
                let mut buf = Vec::new();
                mf.take(64 * 1024 + 1).read_to_end(&mut buf).is_ok()
                    && buf.len() <= 64 * 1024
                    && serde_json::from_slice::<PartialMeta>(&buf)
                        .is_ok_and(|m| m.owner_scope == expected_scope)
            });
        if scope_ok {
            safe_remove_partial_dir(partial_dir);
        }
    }
}

/// Remove a single per-id staging directory (`<staging_root>/<id>`) without
/// following symlinks or walking arbitrary subdirectories.
fn safe_remove_partial_dir(partial_dir: &std::path::Path) {
    let Some(parent) = partial_dir.parent() else {
        return;
    };
    let Some(leaf) = partial_dir.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let Ok(c_leaf) = CString::new(leaf.as_bytes()) else {
            return;
        };
        let Ok(pfd) = open_dir_chain_nofollow(parent) else {
            return;
        };
        let dfd = unsafe {
            libc::openat(
                pfd,
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dfd >= 0 {
            let c_data = CString::new("data").unwrap();
            let c_meta = CString::new("meta.json").unwrap();
            unsafe {
                libc::unlinkat(dfd, c_data.as_ptr(), 0);
                libc::unlinkat(dfd, c_meta.as_ptr(), 0);
                libc::close(dfd);
            }
            unsafe {
                libc::unlinkat(pfd, c_leaf.as_ptr(), libc::AT_REMOVEDIR);
            }
        }
        unsafe {
            libc::close(pfd);
        }
        let _ = std::fs::remove_dir(parent);
    }
    #[cfg(not(unix))]
    {
        let _ = leaf;
        if let Ok(pm) = std::fs::symlink_metadata(parent)
            && !pm.file_type().is_symlink()
            && pm.is_dir()
            && let Ok(dm) = std::fs::symlink_metadata(partial_dir)
            && !dm.file_type().is_symlink()
            && dm.is_dir()
        {
            for name in ["data", "meta.json"] {
                let p = partial_dir.join(name);
                if let Ok(fm) = std::fs::symlink_metadata(&p)
                    && !fm.file_type().is_symlink()
                    && fm.is_file()
                {
                    let _ = std::fs::remove_file(&p);
                }
            }
            let _ = std::fs::remove_dir(partial_dir);
            let _ = std::fs::remove_dir(parent);
        }
    }
}

/// Windows atomic no-replace file move (`MoveFileExW` WITHOUT
/// `MOVEFILE_REPLACE_EXISTING`), failing with `AlreadyExists` if `dst` exists.
#[cfg(windows)]
fn windows_move_no_replace(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    unsafe extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }
    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Read `(volume_serial, file_index)` and link count for an open Windows file
/// handle via `GetFileInformationByHandle` (Windows equivalent of `(dev, ino)`).
#[cfg(windows)]
fn windows_file_info_id(file: &std::fs::File) -> Result<(u64, u64, u32)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            hFile: *mut core::ffi::c_void,
            lpFileInformation: *mut ByHandleFileInformation,
        ) -> i32;
    }
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("GetFileInformationByHandle failed");
    }
    let idx = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Ok((u64::from(info.volume_serial_number), idx, info.number_of_links))
}

#[cfg(windows)]
fn windows_file_attrs_and_id(file: &std::fs::File) -> Result<(u32, u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }
    unsafe extern "system" {
        fn GetFileInformationByHandle(
            hFile: *mut core::ffi::c_void,
            lpFileInformation: *mut ByHandleFileInformation,
        ) -> i32;
    }
    let mut info = ByHandleFileInformation::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error())
            .context("GetFileInformationByHandle failed");
    }
    let idx = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Ok((
        info.file_attributes,
        u64::from(info.volume_serial_number),
        idx,
    ))
}

#[cfg(windows)]
fn windows_file_volume_index(file: &std::fs::File) -> Result<(u64, u64)> {
    let (vol, idx, _) = windows_file_info_id(file)?;
    Ok((vol, idx))
}

#[cfg(windows)]
fn windows_rename_handle_no_replace(
    file: &std::fs::File,
    dst: &std::path::Path,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    const FILE_RENAME_INFO_CLASS: i32 = 3;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(
            hFile: *mut core::ffi::c_void,
            FileInformationClass: i32,
            lpFileInformation: *const core::ffi::c_void,
            dwBufferSize: u32,
        ) -> i32;
    }
    let dst_name = dst
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing dst leaf"))?;
    let dst_parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let canon_dst_parent = std::fs::canonicalize(dst_parent)?;
    let dst_abs = canon_dst_parent.join(dst_name);
    let dst_w: Vec<u16> = dst_abs.as_os_str().encode_wide().collect();
    let name_bytes = dst_w
        .len()
        .checked_mul(2)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path too long"))?;
    #[repr(C)]
    struct FileRenameInfo {
        replace_if_exists: u8,
        root_directory: *mut core::ffi::c_void,
        file_name_length: u32,
        file_name: [u16; 1],
    }
    let name_offset = core::mem::offset_of!(FileRenameInfo, file_name);
    let total_size = name_offset + name_bytes + 2;
    let mut aligned = vec![0u64; total_size.div_ceil(8)];
    let base_ptr = aligned.as_mut_ptr().cast::<u8>();
    unsafe {
        let hdr = base_ptr.cast::<FileRenameInfo>();
        core::ptr::addr_of_mut!((*hdr).replace_if_exists).write(0);
        core::ptr::addr_of_mut!((*hdr).root_directory).write(core::ptr::null_mut());
        core::ptr::addr_of_mut!((*hdr).file_name_length).write(name_bytes as u32);
        core::ptr::copy_nonoverlapping(
            dst_w.as_ptr().cast::<u8>(),
            base_ptr.add(name_offset),
            name_bytes,
        );
    }
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FILE_RENAME_INFO_CLASS,
            base_ptr.cast(),
            total_size as u32,
        )
    };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(80 | 183)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                err.to_string(),
            ));
        }
        return Err(err);
    }
    Ok(())
}

/// Publish a verified staged file (`src_dir/src_name`) into `dest_root` +
/// optional `rel_dirs` under a collision-free unique name WITHOUT overwriting
/// any existing file and WITHOUT following symlinked ancestor directories.
/// Both Unix and Windows callers retain `staged_handle` OPEN across this call
/// so neither `(dev, ino)` nor `(volume_serial, file_index)` can be recycled,
/// and Windows falls back to handle-bound `SetFileInformationByHandle`
/// (`ReplaceIfExists = 0`) without ever closing the verified handle first.
#[allow(clippy::too_many_arguments)]
fn publish_staged_no_replace(
    src_dir: &std::path::Path,
    src_name: &str,
    dest_root: &std::path::Path,
    rel_dirs: &[String],
    leaf_name: &str,
    id_for_tmp: &str,
    expected_inode: Option<(u64, u64)>,
    staged_handle: Option<&std::fs::File>,
) -> Result<PathBuf> {
    #[cfg(unix)]
    let _ = staged_handle;
    let unique_name_for = |attempt: usize| -> String {
        if attempt == 0 {
            return leaf_name.to_string();
        }
        let p = std::path::Path::new(leaf_name);
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(leaf_name);
        match p.extension().and_then(|e| e.to_str()) {
            Some(ext) if !ext.is_empty() => format!("{stem} ({attempt}).{ext}"),
            _ => format!("{stem} ({attempt})"),
        }
    };

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::FromRawFd;

        struct OwnedFd(libc::c_int);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }

        let src_fd = OwnedFd(
            open_dir_chain_nofollow(src_dir)
                .with_context(|| format!("pinning staging dir {}", src_dir.display()))?,
        );
        let mut cur_fd = OwnedFd(
            open_dir_chain_nofollow(dest_root)
                .with_context(|| format!("pinning destination root {}", dest_root.display()))?,
        );

        let mut logical_parent = dest_root.to_path_buf();
        for comp in rel_dirs {
            let c_comp = CString::new(comp.as_bytes())
                .map_err(|_| anyhow!("invalid relative directory component"))?;
            let mk = unsafe { libc::mkdirat(cur_fd.0, c_comp.as_ptr(), 0o755) };
            if mk != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(err).with_context(|| {
                        format!("creating folder upload dir {comp} under {}", logical_parent.display())
                    });
                }
            }
            let next_raw = unsafe {
                libc::openat(
                    cur_fd.0,
                    c_comp.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                    return Err(anyhow!(
                        "refusing symlink component {comp:?} under {}",
                        logical_parent.display()
                    ));
                }
                return Err(err).with_context(|| {
                    format!("opening pinned dir {comp} under {}", logical_parent.display())
                });
            }
            cur_fd = OwnedFd(next_raw);
            logical_parent.push(comp);
        }

        let c_src_name =
            CString::new(src_name.as_bytes()).map_err(|_| anyhow!("invalid staging filename"))?;
        let verify_at_inode = |dir_fd: libc::c_int, c_name: &CString| -> Result<()> {
            if let Some((exp_dev, exp_ino)) = expected_inode {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("verifying staged file inode");
                }
                #[allow(clippy::unnecessary_cast)]
                if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (st.st_dev as u64, st.st_ino as u64) != (exp_dev, exp_ino)
                {
                    return Err(anyhow!(
                        "staged file was replaced between verification and publication"
                    ));
                }
            }
            Ok(())
        };
        verify_at_inode(src_fd.0, &c_src_name)?;
        for attempt in 0..64 {
            let cand_name = unique_name_for(attempt);
            let c_cand = CString::new(cand_name.as_bytes())
                .map_err(|_| anyhow!("invalid candidate filename"))?;
            let rc = unsafe {
                libc::linkat(src_fd.0, c_src_name.as_ptr(), cur_fd.0, c_cand.as_ptr(), 0)
            };
            if rc == 0 {
                if let Err(e) = verify_at_inode(cur_fd.0, &c_cand) {
                    unsafe {
                        libc::unlinkat(cur_fd.0, c_cand.as_ptr(), 0);
                    }
                    return Err(e);
                }
                unsafe {
                    libc::unlinkat(src_fd.0, c_src_name.as_ptr(), 0);
                    libc::fsync(cur_fd.0);
                }
                return Ok(logical_parent.join(cand_name));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            if is_cross_volume_error(&err) {
                // Cross-volume publish: copy into an exclusively-created hidden
                // sibling inside pinned `cur_fd`; arm cleanup ONLY after create_new.
                let rand_suffix: u64 = rand::random();
                let tmp_name = format!(".mh-publish-{id_for_tmp}-{rand_suffix:016x}.tmp");
                let c_tmp = CString::new(tmp_name.as_bytes())
                    .map_err(|_| anyhow!("invalid cross-volume temp name"))?;
                let tmp_raw = unsafe {
                    libc::openat(
                        cur_fd.0,
                        c_tmp.as_ptr(),
                        libc::O_WRONLY
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o644,
                    )
                };
                if tmp_raw < 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("creating exclusive cross-volume staging sibling");
                }
                // `tmp_file` owns `tmp_raw`; cleanup guard is armed ONLY now that
                // exclusive creation succeeded (never deletes pre-existing files).
                let mut tmp_file = unsafe { std::fs::File::from_raw_fd(tmp_raw) };
                let copy_res = (|| -> Result<(u64, u64)> {
                    let sraw = unsafe {
                        libc::openat(
                            src_fd.0,
                            c_src_name.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        )
                    };
                    if sraw < 0 {
                        return Err(std::io::Error::last_os_error())
                            .context("opening staged source for cross-volume copy");
                    }
                    let mut sfile = unsafe { std::fs::File::from_raw_fd(sraw) };
                    let sm = sfile.metadata()?;
                    if !sm.is_file() {
                        return Err(anyhow!("staged cross-volume source is not a regular file"));
                    }
                    if let Some((exp_dev, exp_ino)) = expected_inode
                        && (sm.dev(), sm.ino()) != (exp_dev, exp_ino)
                    {
                        return Err(anyhow!(
                            "staged file was replaced before cross-volume publication"
                        ));
                    }
                    std::io::copy(&mut sfile, &mut tmp_file)?;
                    tmp_file.sync_all()?;
                    let tm = tmp_file.metadata()?;
                    Ok((tm.dev(), tm.ino()))
                })();
                // Keep `tmp_file` OPEN across `linkat` AND post-link `fstatat`
                // verification so the kernel cannot recycle `tmp_id` `(dev, ino)`!
                let tmp_id = match copy_res {
                    Ok(id) => id,
                    Err(ce) => {
                        drop(tmp_file);
                        unsafe {
                            libc::unlinkat(cur_fd.0, c_tmp.as_ptr(), 0);
                        }
                        return Err(ce.context("cross-volume staged copy failed"));
                    }
                };
                for inner in 0..64 {
                    let c2_name = unique_name_for(inner);
                    let c2 = CString::new(c2_name.as_bytes())
                        .map_err(|_| anyhow!("invalid candidate filename"))?;
                    let r2 = unsafe {
                        libc::linkat(cur_fd.0, c_tmp.as_ptr(), cur_fd.0, c2.as_ptr(), 0)
                    };
                    if r2 == 0 {
                        // Verify the newly linked destination inode matches the
                        // exact STILL-OPEN verified cross-volume temporary copy!
                        let mut st2: libc::stat = unsafe { std::mem::zeroed() };
                        let ok_id = unsafe {
                            libc::fstatat(
                                cur_fd.0,
                                c2.as_ptr(),
                                &mut st2,
                                libc::AT_SYMLINK_NOFOLLOW,
                            )
                        } == 0 && {
                            #[allow(clippy::unnecessary_cast)]
                            let got = (st2.st_dev as u64, st2.st_ino as u64);
                            (st2.st_mode & libc::S_IFMT) == libc::S_IFREG && got == tmp_id
                        };
                        drop(tmp_file);
                        if !ok_id {
                            unsafe {
                                libc::unlinkat(cur_fd.0, c2.as_ptr(), 0);
                                libc::unlinkat(cur_fd.0, c_tmp.as_ptr(), 0);
                            }
                            return Err(anyhow!(
                                "cross-volume staged copy was replaced before publication"
                            ));
                        }
                        unsafe {
                            libc::unlinkat(cur_fd.0, c_tmp.as_ptr(), 0);
                            libc::unlinkat(src_fd.0, c_src_name.as_ptr(), 0);
                            libc::fsync(cur_fd.0);
                        }
                        return Ok(logical_parent.join(c2_name));
                    }
                    let e2 = std::io::Error::last_os_error();
                    if e2.kind() == std::io::ErrorKind::AlreadyExists {
                        continue;
                    }
                    drop(tmp_file);
                    unsafe {
                        libc::unlinkat(cur_fd.0, c_tmp.as_ptr(), 0);
                    }
                    return Err(e2).context("cross-volume linkat into destination failed");
                }
                drop(tmp_file);
                unsafe {
                    libc::unlinkat(cur_fd.0, c_tmp.as_ptr(), 0);
                }
                return Err(anyhow!(
                    "exhausted unique filename candidates without overwriting"
                ));
            }
            return Err(err).with_context(|| {
                format!(
                    "atomic linkat {} -> {}",
                    src_dir.join(src_name).display(),
                    logical_parent.join(cand_name).display()
                )
            });
        }
        Err(anyhow!(
            "exhausted unique filename candidates without overwriting"
        ))
    }

    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        let verify_win_published = |published: &std::path::Path, exp: Option<(u64, u64)>| -> Result<()> {
            if let Some(exp_id) = exp {
                let verify_res = (|| -> Result<()> {
                    let pf = std::fs::File::open(published)
                        .with_context(|| format!("verifying published {}", published.display()))?;
                    let got = windows_file_volume_index(&pf)?;
                    drop(pf);
                    if got != exp_id {
                        return Err(anyhow!(
                            "staged file was replaced between verification and publication"
                        ));
                    }
                    Ok(())
                })();
                if let Err(e) = verify_res {
                    if let Err(rm_err) = std::fs::remove_file(published)
                        && rm_err.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(anyhow!(
                            "staged publication verification failed ({e}); rollback removal of {} also failed ({rm_err})",
                            published.display()
                        ));
                    }
                    return Err(e);
                }
            }
            Ok(())
        };
        #[cfg(not(windows))]
        let _ = expected_inode;
        let src_path = src_dir.join(src_name);
        let mut parent = dest_root.to_path_buf();
        ensure_no_symlink_chain(dest_root, &parent)?;
        for comp in rel_dirs {
            parent.push(comp);
            match std::fs::create_dir(&parent) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("creating {}", parent.display()));
                }
            }
            ensure_no_symlink_chain(dest_root, &parent)?;
        }
        for attempt in 0..64 {
            let candidate = parent.join(unique_name_for(attempt));
            #[cfg(windows)]
            let res = match std::fs::hard_link(&src_path, &candidate) {
                Ok(()) => {
                    verify_win_published(&candidate, expected_inode)?;
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
                Err(e) if is_cross_volume_error(&e) => Err(e),
                Err(_) => {
                    let Some(sh) = staged_handle else {
                        return Err(anyhow!(
                            "cannot run handle-bound Windows publication fallback without open staged handle"
                        ));
                    };
                    // Handle-bound atomic no-replace rename through the STILL-OPEN
                    // verified staged handle (never closes before rename!).
                    windows_rename_handle_no_replace(sh, &candidate).and_then(|()| {
                        verify_win_published(&candidate, expected_inode)
                            .map_err(|e| std::io::Error::other(e.to_string()))
                    })
                }
            };
            #[cfg(not(windows))]
            let res = {
                let _ = staged_handle;
                std::fs::hard_link(&src_path, &candidate).map(|()| {
                    let _ = std::fs::remove_file(&src_path);
                })
            };
            match res {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) if is_cross_volume_error(&e) => {
                    let rand_suffix: u64 = rand::random();
                    let sibling_tmp =
                        parent.join(format!(".mh-publish-{id_for_tmp}-{rand_suffix:016x}.tmp"));
                    let mut sibling_opts = std::fs::OpenOptions::new();
                    sibling_opts.create_new(true).write(true);
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::OpenOptionsExt;
                        const GENERIC_WRITE: u32 = 0x4000_0000;
                        const DELETE: u32 = 0x0001_0000;
                        const FILE_SHARE_READ: u32 = 0x0000_0001;
                        sibling_opts.access_mode(GENERIC_WRITE | DELETE);
                        sibling_opts.share_mode(FILE_SHARE_READ);
                    }
                    let mut dst_f = sibling_opts
                        .open(&sibling_tmp)
                        .context("creating exclusive cross-volume sibling temp file")?;
                    // Cleanup guard armed ONLY AFTER `create_new(true)` succeeded!
                    let copy_res = (|| -> Result<Option<(u64, u64)>> {
                        if let Some(mut sh) = staged_handle {
                            use std::io::Seek;
                            #[cfg(windows)]
                            if let Some(exp_id) = expected_inode
                                && windows_file_volume_index(sh)? != exp_id
                            {
                                return Err(anyhow!(
                                    "staged handle identity mismatch before cross-volume publication"
                                ));
                            }
                            sh.seek(std::io::SeekFrom::Start(0))?;
                            std::io::copy(&mut sh, &mut dst_f)?;
                        } else {
                            let mut src_f = std::fs::File::open(&src_path)?;
                            #[cfg(windows)]
                            if let Some(exp_id) = expected_inode
                                && windows_file_volume_index(&src_f)? != exp_id
                            {
                                return Err(anyhow!(
                                    "staged file was replaced before cross-volume publication"
                                ));
                            }
                            std::io::copy(&mut src_f, &mut dst_f)?;
                        }
                        dst_f.sync_all()?;
                        #[cfg(windows)]
                        {
                            return Ok(Some(windows_file_volume_index(&dst_f)?));
                        }
                        #[cfg(not(windows))]
                        Ok(None)
                    })();
                    let sibling_id = match copy_res {
                        Ok(id) => id,
                        Err(ce) => {
                            drop(dst_f);
                            let _ = std::fs::remove_file(&sibling_tmp);
                            return Err(ce.context("cross-volume staged copy failed"));
                        }
                    };
                    // Keep `dst_f` OPEN across BOTH `hard_link` AND the
                    // handle-bound `SetFileInformationByHandle(FileRenameInfo)`
                    // fallback so the OS can NEVER recycle `sibling_id`!
                    for inner in 0..64 {
                        let c2 = parent.join(unique_name_for(inner));
                        #[cfg(windows)]
                        let r2 = match std::fs::hard_link(&sibling_tmp, &c2) {
                            Ok(()) => verify_win_published(&c2, sibling_id)
                                .map_err(|e| std::io::Error::other(e.to_string())),
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
                            Err(_) => break,
                        };
                        #[cfg(not(windows))]
                        let r2 = {
                            let _ = sibling_id;
                            std::fs::hard_link(&sibling_tmp, &c2)
                        };
                        match r2 {
                            Ok(()) => {
                                drop(dst_f);
                                let _ = std::fs::remove_file(&sibling_tmp);
                                return Ok(c2);
                            }
                            Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(e2) => {
                                drop(dst_f);
                                let _ = std::fs::remove_file(&sibling_tmp);
                                return Err(e2).context("cross-volume publish failed");
                            }
                        }
                    }
                    #[cfg(windows)]
                    for inner in 0..64 {
                        let c2 = parent.join(unique_name_for(inner));
                        let r2 = windows_rename_handle_no_replace(&dst_f, &c2).and_then(|()| {
                            verify_win_published(&c2, sibling_id)
                                .map_err(|e| std::io::Error::other(e.to_string()))
                        });
                        match r2 {
                            Ok(()) => {
                                drop(dst_f);
                                return Ok(c2);
                            }
                            Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(e2) => {
                                drop(dst_f);
                                let _ = std::fs::remove_file(&sibling_tmp);
                                return Err(e2).context("cross-volume publish failed");
                            }
                        }
                    }
                    drop(dst_f);
                    let _ = std::fs::remove_file(&sibling_tmp);
                    return Err(anyhow!(
                        "exhausted unique filename candidates without overwriting"
                    ));
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("publishing {} -> {}", src_path.display(), candidate.display())
                    });
                }
            }
        }
        Err(anyhow!(
            "exhausted unique filename candidates without overwriting"
        ))
    }
}

/// Verify that an ALREADY-OPENED file descriptor is NOT one of the agent's
/// protected secret files (defense against symlink swaps, ancestor replacement,
/// and hard links pointing to `config.toml` or `portal-restore-token`).
fn refuse_agent_secret_fd(
    path: &std::path::Path,
    file: &std::fs::File,
    meta: &std::fs::Metadata,
) -> Result<()> {
    refuse_agent_secret(path)?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        if let Ok(fd_path) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
            refuse_agent_secret(&fd_path)?;
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        let mut buf = [0u8; libc::PATH_MAX as usize];
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) } == 0 {
            if let Ok(cstr) = CStr::from_bytes_until_nul(&buf) {
                let fd_path = PathBuf::from(std::ffi::OsStr::from_bytes(cstr.to_bytes()));
                refuse_agent_secret(&fd_path)?;
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let target_id = (meta.dev(), meta.ino());
        let mut dirs: Vec<PathBuf> = vec![PathBuf::from("/etc/meshharbor")];
        if let Some(pd) = crate::appdirs::project_dirs() {
            dirs.push(pd.config_dir().to_path_buf());
            dirs.push(pd.data_local_dir().to_path_buf());
        }
        if let Some(parent) = path.parent() {
            dirs.push(parent.to_path_buf());
        }
        for dir in dirs {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let name_cmp = if fold_case() {
                    name.to_lowercase()
                } else {
                    name
                };
                if !AGENT_SECRET_PREFIXES.iter().any(|p| name_cmp.starts_with(p)) {
                    continue;
                }
                let p = ent.path();
                if !is_agent_secret(&p) {
                    continue;
                }
                if let Ok(sm) = std::fs::symlink_metadata(&p)
                    && sm.is_file()
                    && (sm.dev(), sm.ino()) == target_id
                {
                    return Err(anyhow!(
                        "{} refers to the agent's own credentials — file transfer never sends it",
                        path.display()
                    ));
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        use std::os::windows::io::AsRawHandle;
        unsafe extern "system" {
            fn GetFinalPathNameByHandleW(
                hFile: *mut core::ffi::c_void,
                lpszFilePath: *mut u16,
                cchFilePath: u32,
                dwFlags: u32,
            ) -> u32;
        }
        let mut buf = vec![0u16; 32768];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                0,
            )
        };
        if n == 0 || (n as usize) >= buf.len() {
            return Err(anyhow!(
                "refusing {}: could not resolve final path of opened handle",
                path.display()
            ));
        }
        let final_os = std::ffi::OsString::from_wide(&buf[..n as usize]);
        let final_str = final_os.to_string_lossy();
        let lower = final_str.to_ascii_lowercase();
        if lower.contains("\\\\?\\globalroot")
            || lower.contains("//?/globalroot")
            || lower.contains("\\windows\\system32\\config\\")
            || lower.contains("/windows/system32/config/")
        {
            return Err(anyhow!(
                "opened handle path {} is denied",
                path.display()
            ));
        }
        let final_path = PathBuf::from(final_os);
        refuse_agent_secret(&final_path)?;
        let _ = meta;
    }

    Ok(())
}

/// Open an outgoing file without blocking on Unix FIFOs (`O_NONBLOCK`),
/// immediately verifying `fstat` reports a regular file and re-validating
/// the opened descriptor against the protected agent-secret policy.
fn open_regular_nonblock(path: &std::path::Path) -> Result<(std::fs::File, std::fs::Metadata)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("fstat {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("not a regular file: {}", path.display()));
    }
    refuse_agent_secret_fd(path, &file, &meta)?;
    Ok((file, meta))
}

/// Per-partial metadata persisted next to the staging `data` file as
/// `<dest_dir>/.meshharbor-partial/<id>/meta.json`. Survives agent
/// restart so [`sweep_orphans`] can rebuild [`PARTIAL_REGISTRY`] from
/// disk at startup. `protocol_version` is bumped if the on-disk
/// format ever changes (v2 will add per-chunk SHA roots).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PartialMeta {
    pub protocol_version: u32,
    pub filename: String,
    pub expected_size: u64,
    pub dest_dir: PathBuf,
    /// The begin-time reserved final path. Advisory only — the real
    /// rename target is recomputed via `unique_path()` at end time
    /// per M4 fix (operator may have created a file at this path
    /// while the upload was in flight).
    pub reserved_final_path: PathBuf,
    pub created_at_unix: i64,
    /// Folder-upload context. `Some` when the begin envelope carried
    /// `rel_path`; needed at end time to recreate the directory tree
    /// for collision-resolution.
    #[serde(default)]
    pub rel_path: Option<String>,
    /// Owner scope (`"org"` or `"share:<account>"`) binding resume/cancel to
    /// the same authorization boundary that created the partial.
    #[serde(default = "default_owner_scope")]
    pub owner_scope: String,
    /// OS identity of the originally created staging `data` file
    /// (`(dev, ino)` on Unix; `(volume_serial, file_index)` on Windows),
    /// verified before resume ever truncates or appends to `data`.
    #[serde(default)]
    pub data_dev: Option<u64>,
    #[serde(default)]
    pub data_ino: Option<u64>,
}

/// Age threshold for [`sweep_orphans`] — partials older than this
/// get their dir + sidecar deleted at agent startup.
pub(crate) const PARTIAL_ORPHAN_TTL_SECS: i64 = 24 * 3600;

/// Early durability checkpoint granularity (first 256 KiB): preserves
/// sub-1-MiB recovery if the agent process is killed before `files:end`.
///
/// Sustained transfers transition to [`SUSTAINED_FSYNC_THRESHOLD_BYTES`] (4 MiB)
/// or [`SUSTAINED_FSYNC_INTERVAL`] (500 ms), whichever elapses first, avoiding
/// the per-256-KiB `sync_data()` storm on large uploads.
pub(crate) const FSYNC_THRESHOLD_BYTES: u64 = 256 * 1024;

/// Sustained durability checkpoint byte interval (4 MiB) once the initial
/// 256 KiB early checkpoint has succeeded (or after resuming at >= 256 KiB).
pub(crate) const SUSTAINED_FSYNC_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;

/// Sustained durability checkpoint time interval (500 ms) so slow links still
/// persist incrementally without waiting for 4 MiB.
pub(crate) const SUSTAINED_FSYNC_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(500);

/// Bounded write-coalescing size (256 KiB) for [`GenerationWriter`].
/// Incoming 16 KiB DC packets coalesce into a single blocking OS `write_all`
/// instead of flushing on every chunk.
pub(crate) const UPLOAD_WRITE_COALESCE_BYTES: usize = 256 * 1024;

/// Smart durability schedule for single-DC resumable uploads.
///
/// * Early checkpoint at first [`FSYNC_THRESHOLD_BYTES`] (256 KiB).
/// * Sustained transfers sync every [`SUSTAINED_FSYNC_THRESHOLD_BYTES`] (4 MiB)
///   OR [`SUSTAINED_FSYNC_INTERVAL`] (500 ms), whichever comes first.
/// * `last_synced` ONLY advances when `sync_data()` returns `Ok(())`.
#[derive(Debug, Clone)]
pub(crate) struct DurabilitySchedule {
    pub(crate) last_synced: u64,
    early_checkpoint_done: bool,
    last_attempt_offset: u64,
    last_attempt_at: std::time::Instant,
}

impl DurabilitySchedule {
    pub(crate) fn new(initial_durable_offset: u64, now: std::time::Instant) -> Self {
        Self {
            last_synced: initial_durable_offset,
            early_checkpoint_done: initial_durable_offset >= FSYNC_THRESHOLD_BYTES,
            last_attempt_offset: initial_durable_offset,
            last_attempt_at: now,
        }
    }

    pub(crate) fn should_sync(&self, received: u64, now: std::time::Instant) -> bool {
        if received <= self.last_synced {
            return false;
        }
        let elapsed = now.saturating_duration_since(self.last_attempt_at);
        if !self.early_checkpoint_done {
            if self.last_attempt_offset == 0 {
                received >= FSYNC_THRESHOLD_BYTES
            } else {
                // Prior early sync attempt failed: retry on the next 256 KiB
                // or 500 ms window without hammering every 16 KiB packet.
                received.saturating_sub(self.last_attempt_offset) >= FSYNC_THRESHOLD_BYTES
                    || elapsed >= SUSTAINED_FSYNC_INTERVAL
            }
        } else {
            received.saturating_sub(self.last_attempt_offset) >= SUSTAINED_FSYNC_THRESHOLD_BYTES
                || elapsed >= SUSTAINED_FSYNC_INTERVAL
        }
    }

    pub(crate) fn record_sync_result(
        &mut self,
        attempted_offset: u64,
        now: std::time::Instant,
        ok: bool,
    ) {
        self.last_attempt_offset = attempted_offset;
        self.last_attempt_at = now;
        if ok {
            self.last_synced = attempted_offset;
            if attempted_offset >= FSYNC_THRESHOLD_BYTES {
                self.early_checkpoint_done = true;
            }
        }
    }
}

#[cfg(test)]
pub(crate) type TestSyncHook =
    Arc<dyn Fn(&std::fs::File) -> std::io::Result<()> + Send + Sync>;

#[cfg(test)]
pub(crate) type TestWriteHook =
    Arc<dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()> + Send + Sync>;

#[cfg(test)]
pub(crate) type TestClock = Arc<dyn Fn() -> std::time::Instant + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriterSyncMode {
    None,
    SyncData,
    SyncDataStrict,
    SyncAll,
}

enum WriterCmd {
    Write(bytes::Bytes),
    Flush {
        reply: tokio::sync::oneshot::Sender<Result<()>>,
    },
    WriteAndSync {
        data: bytes::Bytes,
        reply: tokio::sync::oneshot::Sender<Result<bool>>,
    },
    RetireAndDrain {
        sync: bool,
        reply: tokio::sync::oneshot::Sender<Result<()>>,
    },
    Finalize {
        reply: tokio::sync::oneshot::Sender<Result<std::fs::File>>,
    },
}

/// Generation-scoped single-owner writer for a staged upload `data` file.
///
/// One writer task exclusively owns the `std::fs::File` for its generation:
/// * Coalesces incoming DC packets up to [`UPLOAD_WRITE_COALESCE_BYTES`]
///   before executing a single serialized `spawn_blocking` `write_all`.
/// * Never runs two concurrent OS writes on the same descriptor.
/// * On resume takeover (`retire_and_drain(true)`), atomically marks itself
///   retired, flushes all accepted bytes, executes `sync_data()`, and closes
///   the descriptor BEFORE releasing the caller.
/// * On `files:end` (`finalize()`), flushes all remaining bytes, calls
///   `sync_all()`, and hands back the exact open `std::fs::File` for SHA-256
///   verification and atomic publication.
#[derive(Clone)]
pub(crate) struct GenerationWriter {
    tx: tokio::sync::mpsc::Sender<WriterCmd>,
    retired: Arc<AtomicBool>,
    sync_on_retire: Arc<AtomicBool>,
    fatal_error: Arc<std::sync::Mutex<Option<String>>>,
    done_rx: tokio::sync::watch::Receiver<bool>,
}

impl std::fmt::Debug for GenerationWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerationWriter")
            .field("retired", &self.retired.load(Ordering::Relaxed))
            .finish()
    }
}

impl GenerationWriter {
    pub(crate) fn spawn(
        file: std::fs::File,
        #[cfg(test)] sync_hook: Option<TestSyncHook>,
        #[cfg(test)] write_hook: Option<TestWriteHook>,
    ) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<WriterCmd>(32);
        let retired = Arc::new(AtomicBool::new(false));
        let sync_on_retire = Arc::new(AtomicBool::new(false));
        let fatal_error: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);

        let retired_task = retired.clone();
        let sync_on_retire_task = sync_on_retire.clone();
        let fatal_task = fatal_error.clone();

        tokio::spawn(async move {
            struct DoneGuard {
                tx: tokio::sync::watch::Sender<bool>,
                retired: Arc<AtomicBool>,
            }
            impl Drop for DoneGuard {
                fn drop(&mut self) {
                    self.retired.store(true, Ordering::Release);
                    let _ = self.tx.send(true);
                }
            }
            let _done = DoneGuard {
                tx: done_tx,
                retired: retired_task.clone(),
            };

            let mut file_opt = Some(file);
            let mut pending: Vec<u8> = Vec::with_capacity(UPLOAD_WRITE_COALESCE_BYTES);

            async fn flush_io(
                file_opt: &mut Option<std::fs::File>,
                pending: &mut Vec<u8>,
                sync_mode: WriterSyncMode,
                fatal_task: &Arc<std::sync::Mutex<Option<String>>>,
                #[cfg(test)] sync_hook: &Option<TestSyncHook>,
                #[cfg(test)] write_hook: &Option<TestWriteHook>,
            ) -> Result<bool> {
                if pending.is_empty() && sync_mode == WriterSyncMode::None {
                    return Ok(true);
                }
                let mut f = file_opt
                    .take()
                    .ok_or_else(|| anyhow!("staging writer file already closed"))?;
                let mut buf = std::mem::take(pending);
                #[cfg(test)]
                let sync_hook_c = sync_hook.clone();
                #[cfg(test)]
                let write_hook_c = write_hook.clone();

                let joined = tokio::task::spawn_blocking(move || {
                    use std::io::Write as _;
                    if !buf.is_empty() {
                        #[cfg(test)]
                        let write_res = if let Some(ref hook) = write_hook_c {
                            hook(&mut f, &buf)
                        } else {
                            f.write_all(&buf)
                        };
                        #[cfg(not(test))]
                        let write_res = f.write_all(&buf);
                        buf.clear();
                        if let Err(e) = write_res {
                            return (
                                f,
                                buf,
                                Err(anyhow::Error::from(e).context("writing staging upload chunk")),
                            );
                        }
                    }
                    let outcome = match sync_mode {
                        WriterSyncMode::None => Ok(true),
                        WriterSyncMode::SyncData => {
                            #[cfg(test)]
                            let sync_res = if let Some(ref hook) = sync_hook_c {
                                hook(&f)
                            } else {
                                f.sync_data()
                            };
                            #[cfg(not(test))]
                            let sync_res = f.sync_data();
                            match sync_res {
                                Ok(()) => Ok(true),
                                Err(e) => {
                                    tracing::debug!(
                                        %e,
                                        "files: sync_data failed; last_synced unchanged, will retry next window"
                                    );
                                    Ok(false)
                                }
                            }
                        }
                        WriterSyncMode::SyncDataStrict => {
                            #[cfg(test)]
                            let sync_res = if let Some(ref hook) = sync_hook_c {
                                hook(&f)
                            } else {
                                f.sync_data()
                            };
                            #[cfg(not(test))]
                            let sync_res = f.sync_data();
                            match sync_res {
                                Ok(()) => Ok(true),
                                Err(e) => Err(anyhow::Error::from(e)
                                    .context("syncing staging upload data during retirement")),
                            }
                        }
                        WriterSyncMode::SyncAll => match f.sync_all() {
                            Ok(()) => Ok(true),
                            Err(e) => Err(anyhow::Error::from(e)
                                .context("flushing upload data to disk before verification")),
                        },
                    };
                    (f, buf, outcome)
                })
                .await;

                match joined {
                    Ok((f, buf, Ok(sync_ok))) => {
                        *pending = buf;
                        *file_opt = Some(f);
                        Ok(sync_ok)
                    }
                    Ok((f, buf, Err(e))) => {
                        drop(f);
                        *pending = buf;
                        *fatal_task.lock().unwrap_or_else(|p| p.into_inner()) = Some(format!("{e:#}"));
                        Err(e)
                    }
                    Err(join_err) => {
                        let msg = format!("staging writer task join error: {join_err}");
                        *fatal_task.lock().unwrap_or_else(|p| p.into_inner()) = Some(msg.clone());
                        Err(anyhow!(msg))
                    }
                }
            }

            fn fail_cmd(cmd: WriterCmd, fatal_task: &Arc<std::sync::Mutex<Option<String>>>) {
                let msg = fatal_task
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                    .unwrap_or_else(|| "staging writer failed".to_string());
                match cmd {
                    WriterCmd::Write(_) => {}
                    WriterCmd::Flush { reply } => {
                        let _ = reply.send(Err(anyhow!(msg)));
                    }
                    WriterCmd::WriteAndSync { reply, .. } => {
                        let _ = reply.send(Err(anyhow!(msg)));
                    }
                    WriterCmd::RetireAndDrain { reply, .. } => {
                        let _ = reply.send(Err(anyhow!(msg)));
                    }
                    WriterCmd::Finalize { reply } => {
                        let _ = reply.send(Err(anyhow!(msg)));
                    }
                }
            }

            async fn handle_cmd(
                cmd: WriterCmd,
                file_opt: &mut Option<std::fs::File>,
                pending: &mut Vec<u8>,
                rx: &mut tokio::sync::mpsc::Receiver<WriterCmd>,
                retired_task: &Arc<AtomicBool>,
                sync_on_retire_task: &Arc<AtomicBool>,
                fatal_task: &Arc<std::sync::Mutex<Option<String>>>,
                #[cfg(test)] sync_hook: &Option<TestSyncHook>,
                #[cfg(test)] write_hook: &Option<TestWriteHook>,
            ) -> bool {
                match cmd {
                    WriterCmd::Write(bytes) => {
                        pending.extend_from_slice(&bytes);
                        false
                    }
                    WriterCmd::Flush { reply } => {
                        let res = flush_io(
                            file_opt,
                            pending,
                            WriterSyncMode::None,
                            fatal_task,
                            #[cfg(test)]
                            sync_hook,
                            #[cfg(test)]
                            write_hook,
                        )
                        .await;
                        let is_err = res.is_err();
                        let _ = reply.send(res.map(|_| ()));
                        is_err
                    }
                    WriterCmd::WriteAndSync { data, reply } => {
                        pending.extend_from_slice(&data);
                        let res = flush_io(
                            file_opt,
                            pending,
                            WriterSyncMode::SyncData,
                            fatal_task,
                            #[cfg(test)]
                            sync_hook,
                            #[cfg(test)]
                            write_hook,
                        )
                        .await;
                        let is_err = res.is_err();
                        let _ = reply.send(res);
                        is_err
                    }
                    WriterCmd::RetireAndDrain { sync, reply } => {
                        retired_task.store(true, Ordering::Release);
                        rx.close();
                        let need_sync = sync || sync_on_retire_task.load(Ordering::Acquire);
                        let res = flush_io(
                            file_opt,
                            pending,
                            if need_sync {
                                WriterSyncMode::SyncDataStrict
                            } else {
                                WriterSyncMode::None
                            },
                            fatal_task,
                            #[cfg(test)]
                            sync_hook,
                            #[cfg(test)]
                            write_hook,
                        )
                        .await;
                        // Close OS descriptor BEFORE waking takeover caller.
                        drop(file_opt.take());
                        let reply_res = match res {
                            Ok(true) => Ok(()),
                            Ok(false) => {
                                Err(anyhow!("staging writer sync_data failed during retirement"))
                            }
                            Err(e) => Err(e),
                        };
                        let _ = reply.send(reply_res);
                        true
                    }
                    WriterCmd::Finalize { reply } => {
                        retired_task.store(true, Ordering::Release);
                        rx.close();
                        let res = flush_io(
                            file_opt,
                            pending,
                            WriterSyncMode::SyncAll,
                            fatal_task,
                            #[cfg(test)]
                            sync_hook,
                            #[cfg(test)]
                            write_hook,
                        )
                        .await;
                        match res {
                            Ok(_) => match file_opt.take() {
                                Some(f) => {
                                    let _ = reply.send(Ok(f));
                                }
                                None => {
                                    let _ = reply
                                        .send(Err(anyhow!("staging writer file already closed")));
                                }
                            },
                            Err(e) => {
                                drop(file_opt.take());
                                let _ = reply.send(Err(e));
                            }
                        }
                        true
                    }
                }
            }

            while let Some(cmd) = rx.recv().await {
                match cmd {
                    WriterCmd::Write(bytes) => {
                        pending.extend_from_slice(&bytes);
                        let mut deferred: Option<WriterCmd> = None;
                        while pending.len() < UPLOAD_WRITE_COALESCE_BYTES {
                            match rx.try_recv() {
                                Ok(WriterCmd::Write(more)) => pending.extend_from_slice(&more),
                                Ok(other) => {
                                    deferred = Some(other);
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if pending.len() >= UPLOAD_WRITE_COALESCE_BYTES
                            && flush_io(
                                &mut file_opt,
                                &mut pending,
                                WriterSyncMode::None,
                                &fatal_task,
                                #[cfg(test)]
                                &sync_hook,
                                #[cfg(test)]
                                &write_hook,
                            )
                            .await
                            .is_err()
                        {
                            if let Some(other) = deferred {
                                fail_cmd(other, &fatal_task);
                            }
                            break;
                        }
                        if let Some(other) = deferred
                            && handle_cmd(
                                other,
                                &mut file_opt,
                                &mut pending,
                                &mut rx,
                                &retired_task,
                                &sync_on_retire_task,
                                &fatal_task,
                                #[cfg(test)]
                                &sync_hook,
                                #[cfg(test)]
                                &write_hook,
                            )
                            .await
                        {
                            break;
                        }
                    }
                    other => {
                        if handle_cmd(
                            other,
                            &mut file_opt,
                            &mut pending,
                            &mut rx,
                            &retired_task,
                            &sync_on_retire_task,
                            &fatal_task,
                            #[cfg(test)]
                            &sync_hook,
                            #[cfg(test)]
                            &write_hook,
                        )
                        .await
                        {
                            break;
                        }
                    }
                }
            }

            // Channel closed naturally (all handles dropped): flush any
            // remaining coalesced bytes before closing the file descriptor.
            if file_opt.is_some() && !pending.is_empty() {
                let _ = flush_io(
                    &mut file_opt,
                    &mut pending,
                    WriterSyncMode::None,
                    &fatal_task,
                    #[cfg(test)]
                    &sync_hook,
                    #[cfg(test)]
                    &write_hook,
                )
                .await;
            }
            drop(file_opt.take());
        });

        Self {
            tx,
            retired,
            sync_on_retire,
            fatal_error,
            done_rx,
        }
    }

    fn check_fatal_or_retired(&self, transfer_id: &str) -> Result<()> {
        if let Some(err) = self
            .fatal_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Err(anyhow!(err));
        }
        if self.retired.load(Ordering::Acquire) {
            return Err(anyhow!(
                "upload {transfer_id} was superseded by a newer resume generation"
            ));
        }
        Ok(())
    }

    pub(crate) async fn write(&self, transfer_id: &str, data: bytes::Bytes) -> Result<()> {
        self.check_fatal_or_retired(transfer_id)?;
        if data.is_empty() {
            return Ok(());
        }
        if self.tx.send(WriterCmd::Write(data)).await.is_err() {
            self.check_fatal_or_retired(transfer_id)?;
            return Err(anyhow!(
                "upload {transfer_id} was superseded by a newer resume generation"
            ));
        }
        Ok(())
    }

    pub(crate) async fn flush(&self, transfer_id: &str) -> Result<()> {
        self.check_fatal_or_retired(transfer_id)?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .tx
            .send(WriterCmd::Flush { reply: reply_tx })
            .await
            .is_err()
        {
            self.check_fatal_or_retired(transfer_id)?;
            return Err(anyhow!(
                "upload {transfer_id} was superseded by a newer resume generation"
            ));
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => {
                self.check_fatal_or_retired(transfer_id)?;
                Err(anyhow!(
                    "upload {transfer_id} was superseded by a newer resume generation"
                ))
            }
        }
    }

    pub(crate) async fn write_and_sync(
        &self,
        transfer_id: &str,
        data: bytes::Bytes,
    ) -> Result<bool> {
        self.check_fatal_or_retired(transfer_id)?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .tx
            .send(WriterCmd::WriteAndSync {
                data,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            self.check_fatal_or_retired(transfer_id)?;
            return Err(anyhow!(
                "upload {transfer_id} was superseded by a newer resume generation"
            ));
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => {
                self.check_fatal_or_retired(transfer_id)?;
                Err(anyhow!(
                    "upload {transfer_id} was superseded by a newer resume generation"
                ))
            }
        }
    }

    /// Retire this generation, drain all previously accepted writes to disk,
    /// optionally run `sync_data()`, and wait until the OS file descriptor is
    /// completely closed before returning. Safe to call multiple times;
    /// propagates write or retirement sync failures rather than silently
    /// returning `Ok(())`.
    pub(crate) async fn retire_and_drain(&self, sync: bool) -> Result<()> {
        if sync {
            self.sync_on_retire.store(true, Ordering::Release);
        }
        self.retired.store(true, Ordering::Release);
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let reply_res = if self
            .tx
            .send(WriterCmd::RetireAndDrain {
                sync,
                reply: reply_tx,
            })
            .await
            .is_ok()
        {
            reply_rx.await.ok()
        } else {
            None
        };
        let mut done = self.done_rx.clone();
        let _ = done.wait_for(|&d| d).await;
        if let Some(res) = reply_res {
            return res;
        }
        if let Some(err) = self
            .fatal_error
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return Err(anyhow!(err));
        }
        Ok(())
    }

    /// Flush all remaining coalesced bytes, run `sync_all()`, retire the
    /// writer, and return the exact open `std::fs::File` for `files:end`
    /// SHA-256 verification and atomic publication.
    pub(crate) async fn finalize(&self, transfer_id: &str) -> Result<std::fs::File> {
        self.check_fatal_or_retired(transfer_id)?;
        self.retired.store(true, Ordering::Release);
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .tx
            .send(WriterCmd::Finalize { reply: reply_tx })
            .await
            .is_err()
        {
            if let Some(err) = self
                .fatal_error
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                return Err(anyhow!(err));
            }
            return Err(anyhow!(
                "upload {transfer_id} was superseded by a newer resume generation"
            ));
        }
        match reply_rx.await {
            Ok(res) => res,
            Err(_) => {
                if let Some(err) = self
                    .fatal_error
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone()
                {
                    return Err(anyhow!(err));
                }
                Err(anyhow!(
                    "upload {transfer_id} was superseded by a newer resume generation"
                ))
            }
        }
    }
}

/// rc.22 — staging-strategy flag. When `true`, all upload staging on
/// Windows happens under `%PROGRAMDATA%\meshharbor\<segment>\staging\`
/// regardless of the upload's `dest_dir`. When `false`, staging lives
/// under `<dest_dir>/.meshharbor-partial/` (rc.19–rc.21 legacy layout).
///
/// **Why**: the field-test host field repro 2026-05-11 — ESET Security real-time
/// scanner intercepts per-chunk writes under `C:\Users\<user>\Downloads\`
/// aggressively enough to push the file-DC's SCTP buffer into overflow
/// during large uploads, ending in "reconnect budget exhausted after
/// 6 attempts" with no recoverable state. ESET scans `C:\ProgramData\`
/// writes less aggressively (service-writable, typical legitimate
/// staging location), so moving the per-chunk write loop to PROGRAMDATA
/// and only crossing into the user's Downloads at end-time rename keeps
/// ESET's hot path narrow.
///
/// Hypothesis-driven, not yet confirmed on the field; the env-var
/// escape hatch `MESHHARBORD_STAGING_LEGACY_PER_DEST=1` reverts the
/// behavior without a rebuild if Option B turns out wrong. Cycles
/// back to `Option D` (escalate corporate-AV exclusion request) if
/// rc.22 still fails.
///
/// Defaults: Windows → `true`, other → `false`. Tests force `false`
/// via `cfg(test)` so the existing per-dest test assertions hold.
///
/// `dead_code` allow on non-Windows: the static + accessor are only
/// READ from inside `#[cfg(target_os = "windows")]` blocks elsewhere
/// in this file; on Linux/macOS the compiler can't see those reads
/// and would warn. We keep the symbols cross-platform so the
/// strategy-flag tests stay portable.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) static STAGE_IN_PROGRAMDATA: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| {
        if cfg!(test) {
            return false;
        }
        if node_env_os("STAGING_LEGACY_PER_DEST").is_some() {
            tracing::info!("files: STAGING_LEGACY_PER_DEST set; reverting to per-dest staging");
            return false;
        }
        cfg!(target_os = "windows")
    });

/// True when the rc.22 always-PROGRAMDATA staging strategy is active.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn stage_in_programdata() -> bool {
    *STAGE_IN_PROGRAMDATA
}

// RETIRED-NAME-ANCHOR(3): names the pre-rename segment because explaining the
// conditional resolution requires naming both halves. docs/fr/FR-21
/// Windows-only staging root: `%PROGRAMDATA%\meshharbor\<segment>\staging\`,
/// where `<segment>` is resolved per host by `appdirs::machine_global_dir()`
/// (the `meshharbor` segment on a fresh install; the pre-rename `meshharbor-agent`
/// one only where that tree already exists). Do NOT restate it as a literal —
/// FR-21 P4 fixed a viewer that did exactly that.
/// SYSTEM-writable, persistent across reboots, present on every Windows
/// install. Falls back to `C:\ProgramData` when the env var is unset
/// (matches the rc.21 download_dir() fallback shape).
#[cfg(target_os = "windows")]
pub(crate) fn staging_root_windows() -> PathBuf {
    crate::appdirs::machine_global_dir().join("staging")
}

/// Compute the canonical staging dir path for an upload `id`. On
/// Windows in production this is `%PROGRAMDATA%\meshharbor\<segment>\
/// staging\<id>` (rc.22, ESET fix; segment per `machine_global_dir()`). On other platforms or when the
/// legacy-per-dest escape hatch is set, falls back to the rc.19 layout
/// at `<dest_dir>/.meshharbor-partial/<id>`.
pub(crate) fn partial_dir_for(dest_dir: &std::path::Path, id: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if stage_in_programdata() {
            return staging_root_windows().join(id);
        }
    }
    dest_dir.join(".meshharbor-partial").join(id)
}

/// rc.22 — detect a "rename crosses devices" error from `tokio::fs::rename`.
/// `io::ErrorKind::CrossesDevices` (stable since Rust 1.85) catches the
/// portable case. For older toolchains or platforms without the
/// canonical mapping, fall back to checking the raw OS error code:
/// `17` on Windows (`ERROR_NOT_SAME_DEVICE`) and `18` on Linux/macOS
/// (`EXDEV`).
pub(crate) fn is_cross_volume_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::CrossesDevices {
        return true;
    }
    match err.raw_os_error() {
        Some(17) if cfg!(target_os = "windows") => true,
        Some(18) if cfg!(not(target_os = "windows")) => true,
        _ => false,
    }
}

/// Apply the Windows hidden attribute to `path`. Logs + continues on
/// failure (the staging path still works without the hidden bit;
/// operators on Linux/macOS get the dot-prefix hide instead).
#[cfg(target_os = "windows")]
fn set_hidden(path: &std::path::Path) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is a valid null-terminated UTF-16 string from a
    // PathBuf. FILE_ATTRIBUTE_HIDDEN = 0x2.
    let ok =
        unsafe { windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(wide.as_ptr(), 0x2) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!(path = %path.display(), %err, "files: SetFileAttributesW failed; staging dir visible");
    }
}

#[cfg(not(target_os = "windows"))]
fn set_hidden(_path: &std::path::Path) {
    // Unix relies on the dot-prefix; nothing to do.
}

/// Persistent index of custom `dest_path` roots where `.meshharbor-partial/` or
/// `.meshharbor-x14-upload-*.part` files were staged so `sweep_orphans()` cleans
/// abandoned custom-directory stages across restarts without touching active uploads.
static CUSTOM_PARTIAL_ROOTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<PathBuf>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

fn custom_partial_roots_index_path() -> PathBuf {
    if let Ok(custom) = std::env::var("MESHHARBORD_CUSTOM_STAGE_INDEX")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Some(pd) = crate::appdirs::project_dirs() {
        return pd
            .data_local_dir()
            .join("transfer-ledger-rx")
            .join("rc-custom-stage-roots.json");
    }
    std::env::temp_dir()
        .join("meshharbor-rc-stage")
        .join("rc-custom-stage-roots.json")
}

/// Record a custom `dest_path` root in memory + persistent JSON index for orphan `.stage` GC.
pub fn register_custom_partial_root(root: &std::path::Path) {
    let mut roots_snapshot: Vec<String> = {
        let mut g = CUSTOM_PARTIAL_ROOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !g.insert(root.to_path_buf()) {
            return;
        }
        g.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    };
    roots_snapshot.sort();
    let idx_path = custom_partial_roots_index_path();
    if let Some(parent) = idx_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&roots_snapshot) {
        let tmp = idx_path.with_extension("json.tmp");
        if std::fs::write(&tmp, &bytes).is_ok() {
            let _ = std::fs::rename(&tmp, &idx_path);
        }
    }
}

fn load_registered_custom_partial_roots() -> Vec<PathBuf> {
    let mut set = CUSTOM_PARTIAL_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let idx_path = custom_partial_roots_index_path();
    if let Ok(raw) = std::fs::read(&idx_path)
        && let Ok(list) = serde_json::from_slice::<Vec<String>>(&raw)
    {
        for p in list {
            if !p.trim().is_empty() {
                set.insert(PathBuf::from(p));
            }
        }
    }
    set.iter().cloned().collect()
}

/// Sweep orphaned `.meshharbor-partial` directories AND expired `.meshharbor-x14-upload-*.part`
/// staging files inside an explicit list of custom `dest_path` roots, respecting `ttl_secs`.
pub async fn sweep_orphans_with_custom_roots(
    roots: &[PathBuf],
    ttl_secs: u64,
) -> (usize, usize) {
    let mut kept = 0usize;
    let mut swept = 0usize;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for root in roots {
        let (k, s) = sweep_orphans_dir_as(&FsAs::Daemon, root.join(".meshharbor-partial")).await;
        kept += k;
        swept += s;
        // Also sweep orphaned `.meshharbor-x14-upload-*.part` files inside custom `dest_path`
        // roots older than `ttl_secs` (skipping symlinks & currently active uploads).
        let root_c = root.clone();
        let active_temps: std::collections::HashSet<PathBuf> = {
            let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
            let mut set = std::collections::HashSet::new();
            for arc in sessions.values() {
                if let Ok(s) = arc.try_lock() {
                    set.insert(s.temp_path.clone());
                }
            }
            set
        };
        if let Ok((xk, xs)) = tokio::task::spawn_blocking(move || {
            let mut xk = 0usize;
            let mut xs = 0usize;
            let Ok(rd) = std::fs::read_dir(&root_c) else {
                return (0, 0);
            };
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(ns) = name.to_str() else { continue };
                if !(ns.starts_with(".meshharbor-x14-upload-") && ns.ends_with(".part")) {
                    continue;
                }
                let p = ent.path();
                if active_temps.contains(&p) {
                    xk += 1;
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(now);
                if now.saturating_sub(mtime) >= ttl_secs {
                    if std::fs::remove_file(&p).is_ok() {
                        xs += 1;
                    }
                } else {
                    xk += 1;
                }
            }
            (xk, xs)
        })
        .await
        {
            kept += xk;
            swept += xs;
        }
    }
    (kept, swept)
}

/// Walk the Downloads folder's `.meshharbor-partial/` dir AND all registered custom
/// `dest_path` partial roots at agent startup, deleting expired orphans while
/// registering fresh resumable survivors in [`PARTIAL_REGISTRY`].
pub async fn sweep_orphans() -> (usize, usize) {
    // rc.22 — when always-PROGRAMDATA staging is active, the sweep
    // scans `staging_root_windows()` DIRECTLY (no `.meshharbor-partial/`
    // parent — the staging root IS that parent). Otherwise fall back
    // to the legacy `<Downloads>/.meshharbor-partial/` layout.
    #[cfg(target_os = "windows")]
    {
        if stage_in_programdata() {
            let root = staging_root_windows();
            let (mut k, mut s) = sweep_orphans_root(&root).await;
            let custom_roots = load_registered_custom_partial_roots();
            if !custom_roots.is_empty() {
                let (ck, cs) = sweep_orphans_with_custom_roots(
                    &custom_roots,
                    PARTIAL_ORPHAN_TTL_SECS.max(0) as u64,
                )
                .await;
                k += ck;
                s += cs;
            }
            return (k, s);
        }
    }
    let who = FsAs::now();
    let w = who.clone();
    let mut roots = who
        .run(move || {
            let mut roots: Vec<PathBuf> = Vec::new();
            if let Ok(d) = default_download_dir_as(&w, false) {
                roots.push(d);
            }
            if let Ok(Some(c)) = configured_folder_without_creating(&w)
                && !roots.contains(&c)
            {
                roots.push(c);
            }
            Ok(roots)
        })
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(%e, "sweep_orphans: could not resolve the drop folders as their writer");
            Vec::new()
        });
    for cr in load_registered_custom_partial_roots() {
        if !roots.contains(&cr) {
            roots.push(cr);
        }
    }
    if roots.is_empty() {
        tracing::debug!("sweep_orphans: Downloads dir not resolvable; skipping");
        return (0, 0);
    }
    let (mut kept, mut swept) = (0, 0);
    for root in &roots {
        let (k, s) = sweep_orphans_dir_as(&who, root.join(".meshharbor-partial")).await;
        kept += k;
        swept += s;
    }
    let custom_roots = load_registered_custom_partial_roots();
    if !custom_roots.is_empty() {
        let (ck, cs) = sweep_orphans_with_custom_roots(
            &custom_roots,
            PARTIAL_ORPHAN_TTL_SECS.max(0) as u64,
        )
        .await;
        kept += ck;
        swept += cs;
    }
    (kept, swept)
}

/// rc.22 — sweep a directory whose CHILDREN are per-id staging dirs.
/// Used when the staging root is `%PROGRAMDATA%\meshharbor\<segment>\
/// staging\` (no `.meshharbor-partial` parent). Mirror of [`sweep_orphans_in`]
/// minus the parent-join — the contents-of-directory loop is identical.
pub async fn sweep_orphans_root(dir: &std::path::Path) -> (usize, usize) {
    sweep_orphans_dir_as(&FsAs::Daemon, dir.to_path_buf()).await
}

/// Test-friendly variant taking an explicit root. Production code
/// calls [`sweep_orphans`] which forwards to this with `download_dir()`.
/// Tests that exercise the sweep logic pass a `tempfile::TempDir`
/// root to avoid polluting the user's real Downloads folder on
/// Windows (where `download_dir()` ignores HOME and resolves via
/// `KNOWNFOLDERID`).
pub async fn sweep_orphans_in(root: &std::path::Path) -> (usize, usize) {
    sweep_orphans_dir_as(&FsAs::Daemon, root.join(".meshharbor-partial")).await
}

/// Shared sweep body — reads `dir` as a directory whose children are
/// `<id>/{meta.json,data}` triples, removes those older than
/// [`PARTIAL_ORPHAN_TTL_SECS`] and registers survivors. Used by both
/// the legacy `<Downloads>/.meshharbor-partial/` layout and the rc.22
/// `%PROGRAMDATA%\meshharbor\<segment>\staging\` layout. FR-97 P3d — the
/// walk and every removal run as `who`, and a survivor is registered as
/// staged by `who`, so a later resume acts as them too.
async fn sweep_orphans_dir_as(who: &FsAs, dir: PathBuf) -> (usize, usize) {
    let now = chrono::Utc::now().timestamp();
    let walked = dir.clone();
    let (survivors, swept) = match who
        .run(move || Ok(sweep_orphans_dir_here(&walked, now)))
        .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(dir = %dir.display(), %e, "sweep_orphans: could not act as the folder's writer");
            return (0, 0);
        }
    };
    let mut kept = 0usize;
    if let Ok(mut g) = PARTIAL_REGISTRY.lock() {
        for (id, meta_path, owner_scope) in survivors {
            // Never adopt share-grant partials under the daemon's sweeping
            // identity; they remain on disk for on-demand resume under their
            // authenticated grant's own `FsAs` identity.
            if owner_scope.starts_with("grant:") {
                continue;
            }
            kept += 1;
            g.insert(
                (owner_scope.clone(), id),
                PartialEntry {
                    meta_path,
                    who: who.clone(),
                    owner_scope,
                    active_gen: next_partial_gen(),
                    io_lock: Arc::new(Mutex::new(())),
                    active_writer: None,
                },
            );
        }
    }
    if kept + swept > 0 {
        tracing::info!(kept, swept, "sweep_orphans: complete");
    }
    (kept, swept)
}

/// The sweep's filesystem half, on THIS (blocking) thread under the
/// caller's identity: the survivors as `(id, meta.json, owner_scope)`, and how
/// many partials were removed. Uses pinned directory fds (`open`/`openat`/
/// `fdopendir`/`unlinkat` with `O_NOFOLLOW`) on Unix so a replaced staging root
/// or child symlink can NEVER delete unrelated directories.
fn sweep_orphans_dir_here(
    dir: &std::path::Path,
    now: i64,
) -> (Vec<(String, PathBuf, String)>, usize) {
    let mut survivors = Vec::new();
    let mut swept = 0usize;

    #[cfg(unix)]
    {
        use std::ffi::{CStr, CString};
        use std::io::Read as _;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::FromRawFd;

        struct OwnedFd(libc::c_int);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }

        let Ok(c_dir) = CString::new(dir.as_os_str().as_bytes()) else {
            return (survivors, 0);
        };
        let root_fd = OwnedFd(unsafe {
            libc::open(
                c_dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
        if root_fd.0 < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::NotFound {
                tracing::debug!(dir = %dir.display(), "sweep_orphans: dir absent; nothing to do");
            } else {
                tracing::warn!(dir = %dir.display(), %e, "sweep_orphans: refusing non-directory/symlink or unreadable staging root");
            }
            return (survivors, 0);
        }
        let dup_fd = unsafe { libc::dup(root_fd.0) };
        if dup_fd < 0 {
            return (survivors, 0);
        }
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            unsafe {
                libc::close(dup_fd);
            }
            return (survivors, 0);
        }
        let mut child_ids = Vec::new();
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            if let Ok(s) = name.to_str()
                && s != "."
                && s != ".."
                && validate_transfer_id(s).is_ok()
            {
                child_ids.push(s.to_string());
            }
        }
        unsafe {
            libc::closedir(dirp);
        }

        let c_meta = CString::new("meta.json").unwrap();
        let c_data = CString::new("data").unwrap();
        for id in child_ids {
            let Ok(c_id) = CString::new(id.as_bytes()) else {
                continue;
            };
            let child_fd = OwnedFd(unsafe {
                libc::openat(
                    root_fd.0,
                    c_id.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            });
            if child_fd.0 < 0 {
                continue;
            }
            let remove_pinned_child = |cfd: libc::c_int, cid: &CString| unsafe {
                libc::unlinkat(cfd, c_data.as_ptr(), 0);
                libc::unlinkat(cfd, c_meta.as_ptr(), 0);
                libc::unlinkat(root_fd.0, cid.as_ptr(), libc::AT_REMOVEDIR);
            };
            let mraw = unsafe {
                libc::openat(
                    child_fd.0,
                    c_meta.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            let meta_bytes = if mraw >= 0 {
                let mf = unsafe { std::fs::File::from_raw_fd(mraw) };
                if mf.metadata().is_ok_and(|m| m.is_file()) {
                    let mut buf = Vec::new();
                    mf.take(64 * 1024 + 1)
                        .read_to_end(&mut buf)
                        .ok()
                        .filter(|_| buf.len() <= 64 * 1024)
                        .map(|_| buf)
                } else {
                    None
                }
            } else {
                None
            };
            let Some(meta_bytes) = meta_bytes else {
                remove_pinned_child(child_fd.0, &c_id);
                swept += 1;
                continue;
            };
            let meta: PartialMeta = match serde_json::from_slice(&meta_bytes) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(id = %id, %e, "sweep_orphans: corrupt meta.json; removing");
                    remove_pinned_child(child_fd.0, &c_id);
                    swept += 1;
                    continue;
                }
            };
            if now - meta.created_at_unix > PARTIAL_ORPHAN_TTL_SECS {
                tracing::info!(
                    id = %id,
                    age_h = (now - meta.created_at_unix) / 3600,
                    "sweep_orphans: removing orphaned partial"
                );
                remove_pinned_child(child_fd.0, &c_id);
                swept += 1;
                continue;
            }
            survivors.push((id.clone(), dir.join(&id).join("meta.json"), meta.owner_scope));
        }
        return (survivors, swept);
    }

    #[cfg(not(unix))]
    {
        let dir_meta = match std::fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(dir = %dir.display(), "sweep_orphans: dir absent; nothing to do");
                return (survivors, 0);
            }
            Err(e) => {
                tracing::warn!(dir = %dir.display(), %e, "sweep_orphans: stat failed");
                return (survivors, 0);
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            tracing::warn!(dir = %dir.display(), "sweep_orphans: refusing non-directory/symlink staging root");
            return (survivors, 0);
        }
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                tracing::warn!(dir = %dir.display(), %e, "sweep_orphans: read_dir failed");
                return (survivors, 0);
            }
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let id = match path.file_name().and_then(|s| s.to_str()) {
                Some(s) if validate_transfer_id(s).is_ok() => s.to_string(),
                _ => continue,
            };
            let meta_path = path.join("meta.json");
            let meta_bytes = match std::fs::symlink_metadata(&meta_path)
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_file())
                .and_then(|_| std::fs::File::open(&meta_path).ok())
                .and_then(|mf| {
                    use std::io::Read as _;
                    if !mf.metadata().is_ok_and(|m| m.is_file()) {
                        return None;
                    }
                    let mut buf = Vec::new();
                    mf.take(64 * 1024 + 1)
                        .read_to_end(&mut buf)
                        .ok()
                        .filter(|_| buf.len() <= 64 * 1024)
                        .map(|_| buf)
                })
            {
                Some(b) => b,
                None => {
                    safe_remove_partial_dir(&path);
                    swept += 1;
                    continue;
                }
            };
            let meta: PartialMeta = match serde_json::from_slice(&meta_bytes) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(meta = %meta_path.display(), %e, "sweep_orphans: corrupt meta.json; removing");
                    safe_remove_partial_dir(&path);
                    swept += 1;
                    continue;
                }
            };
            if now - meta.created_at_unix > PARTIAL_ORPHAN_TTL_SECS {
                tracing::info!(
                    id = %id,
                    age_h = (now - meta.created_at_unix) / 3600,
                    "sweep_orphans: removing orphaned partial"
                );
                safe_remove_partial_dir(&path);
                swept += 1;
                continue;
            }
            survivors.push((id, meta_path, meta.owner_scope));
        }
        (survivors, swept)
    }
}

/// Incoming control messages over the `files` DC (string payloads).
/// Binary payloads are handled separately — they're not JSON.
///
/// File-DC v2 (0.3.0) adds reverse-direction transfers (`Get`,
/// `Cancel`) and directory listing (`Dir`) on top of the original
/// upload pair. Old browsers continue to send only `Begin` / `End`
/// — backwards-compat is preserved by serde's `#[serde(tag = "t")]`
/// rejecting unknown variants on the agent side and the agent
/// emitting only the original variants when the operator never
/// triggers a download.
/// Deserializer for optional SHA-256 fields that distinguishes field omission
/// (`None`) from an explicit JSON `null` (which fails closed at deserialization
/// time instead of silently disabling digest verification).
fn deserialize_strict_optional_digest<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<String>::deserialize(deserializer)? {
        Some(s) => Ok(Some(s)),
        None => Err(serde::de::Error::custom(
            "SHA-256 digest field cannot be null",
        )),
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "t")]
pub(crate) enum FilesIncoming {
    #[serde(rename = "files:begin")]
    Begin {
        id: String,
        name: String,
        size: u64,
        #[serde(default)]
        mime: Option<String>,
        /// Folder-upload extension (file-DC v2.1). When `Some`, the
        /// browser is dropping a folder and this is the relative path
        /// of the file inside that folder, e.g.
        /// `MyFolder/sub/file.txt`. The agent recreates the directory
        /// structure under Downloads/<root> with per-component
        /// sanitisation (reuses the zip walker's safety rules).
        /// `None` for individual-file uploads (the original behavior;
        /// `name` is the basename, file lands in Downloads/).
        #[serde(default)]
        rel_path: Option<String>,
        /// Path-targeted upload extension (file-DC v2.2). When
        /// `Some(<host_dir>)`, the file lands under `<host_dir>/`
        /// instead of the default Downloads/. The browser sets this
        /// when the operator drops a file onto the browse drawer's
        /// current directory — natural completion of browse +
        /// upload. Validated via the same denylist as `files:get`
        /// downloads (rejects `\\?\GLOBALROOT…`, registry hives,
        /// non-directory paths). When `None` the file lands in
        /// Downloads/ as before. Stacks with `rel_path` for folder-
        /// drop-into-arbitrary-dir.
        #[serde(default)]
        dest_path: Option<String>,
    },
    #[serde(rename = "files:end")]
    End {
        id: String,
        #[serde(default, deserialize_with = "deserialize_strict_optional_digest")]
        sha256: Option<String>,
    },
    /// Browser → Agent: download a single file from the host.
    /// Path is the absolute host path. Subject to denylist + read
    /// permission of the agent process. Optional `offset` and `length`
    /// allow resumable single-DC downloads and X14 child connections to
    /// stripe byte ranges. Optional `if_etag` guards resumed downloads
    /// against mid-transfer remote file mutations.
    #[serde(rename = "files:get")]
    Get {
        id: String,
        path: String,
        #[serde(default)]
        offset: Option<u64>,
        #[serde(default)]
        length: Option<u64>,
        #[serde(default)]
        if_etag: Option<String>,
    },
    /// Browser → Agent: download a folder as a streaming zip
    /// (Phase 4). `format` is currently always `"zip"`.
    #[serde(rename = "files:get-folder")]
    GetFolder {
        id: String,
        path: String,
        #[serde(default)]
        format: Option<String>,
    },
    /// Browser → Agent: cancel an in-flight transfer. file-DC v3
    /// (rc.19) extends this to also cancel incoming uploads — the
    /// agent removes the in-flight `IncomingTransfer` state AND the
    /// `.meshharbor-partial/<id>/` staging dir + PARTIAL_REGISTRY entry.
    /// Sent by the browser when the resume reconnect budget is
    /// exhausted (6 attempts) so the partial doesn't sit until the
    /// 24h orphan sweep.
    #[serde(rename = "files:cancel")]
    Cancel { id: String },
    /// Browser → Agent: list a directory. `path` is empty / `~` to
    /// list logical drives (Win) or `/` (Unix). `req_id` echoes back
    /// in the `dir-list` reply so the browser can match concurrent
    /// requests.
    #[serde(rename = "files:dir")]
    Dir { req_id: String, path: String },
    /// Browser → Agent: resume an upload that lost its DC mid-flight
    /// (file-DC v3, rc.19). The browser claims `bytesAcked` from the
    /// last `files:progress` envelope; the agent replies with
    /// `files:resumed { id, accepted_offset }` where `accepted_offset`
    /// may be < requested if the agent's on-disk size is smaller
    /// (truncated to a 256 KiB boundary matching `files:progress`
    /// cadence). On any failure the agent replies `files:error` and
    /// the browser falls back to a fresh `files:begin` with a new id.
    /// `sha256_prefix` is reserved for v2 (per-chunk integrity); v1
    /// agents ignore the field if present.
    #[serde(rename = "files:resume")]
    Resume {
        id: String,
        offset: u64,
        #[serde(default, deserialize_with = "deserialize_strict_optional_digest")]
        sha256_prefix: Option<String>,
    },
    /// X14 — Browser → Agent striped upload begin on an upload-only child DC.
    #[serde(rename = "files:upload.begin")]
    UploadBegin {
        id: String,
        stripe_id: String,
        stripe_index: u8,
        stripe_count: u8,
        offset: u64,
        length: u64,
        name: String,
        size: u64,
        sha256: String,
        #[serde(default)]
        rel_path: Option<String>,
        #[serde(default)]
        dest_path: Option<String>,
    },
    /// X14 — Browser → Agent stripe EOF on an upload-only child DC.
    #[serde(rename = "files:upload.eof")]
    UploadEof {
        id: String,
        stripe_id: String,
        bytes: u64,
    },
}

/// Outgoing control messages sent back to the browser. Flat `t`
/// discriminant mirrors the clipboard DC's pattern for consistency.
#[derive(Debug, Serialize)]
#[serde(tag = "t")]
#[allow(dead_code)] // DirList is wired in Phase 3 (browse drawer)
pub(crate) enum FilesOutgoing<'a> {
    #[serde(rename = "files:accepted")]
    Accepted { id: &'a str, path: &'a str },
    #[serde(rename = "files:progress")]
    Progress { id: &'a str, bytes: u64 },
    #[serde(rename = "files:complete")]
    Complete {
        id: &'a str,
        path: &'a str,
        bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha256: Option<&'a str>,
    },
    #[serde(rename = "files:error")]
    Error { id: &'a str, message: &'a str },
    /// Agent → Browser: announce an outgoing transfer. `size` is
    /// `Some` for single files (known up-front) and `None` for
    /// streaming folder zips (Phase 4 — size unknown until end).
    #[serde(rename = "files:offer")]
    Offer {
        id: &'a str,
        name: &'a str,
        size: Option<u64>,
        mime: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        etag: Option<&'a str>,
    },
    /// Agent → Browser: terminal frame for an outgoing transfer.
    /// Sent after the last binary chunk; carries the final byte
    /// count and streaming SHA-256 hex of the sent segment so the
    /// browser can verify stream integrity.
    #[serde(rename = "files:eof")]
    Eof {
        id: &'a str,
        bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha256: Option<&'a str>,
    },
    /// Agent → Browser: directory listing reply. `parent` is the
    /// canonical parent path (or `None` at the root / drives view).
    /// Permission-denied per-entry results are dropped from the
    /// list silently — best-effort so a single inaccessible file
    /// doesn't sink the listing.
    #[serde(rename = "files:dir-list")]
    DirList {
        req_id: &'a str,
        path: &'a str,
        parent: Option<&'a str>,
        entries: &'a [DirEntryView],
    },
    /// Agent → Browser: directory listing failed (path doesn't
    /// exist, permission denied, browse disabled by config).
    #[serde(rename = "files:dir-error")]
    DirError { req_id: &'a str, message: &'a str },
    /// Agent → Browser: reply to `files:resume` confirming the byte
    /// offset from which the agent will accept appended chunks
    /// (file-DC v3, rc.19). `accepted_offset` is the largest 256 KiB-
    /// aligned offset ≤ the browser's requested offset AND ≤ the
    /// agent's on-disk size for the partial file. The browser MUST
    /// re-pump from `accepted_offset`, which may be 0 (full re-send)
    /// if the agent's partial was truncated to nothing or the staging
    /// file is gone. After this reply the browser sends a normal
    /// `files:end` once it has pumped the remaining bytes.
    #[serde(rename = "files:resumed")]
    Resumed {
        id: &'a str,
        accepted_offset: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        prefix_sha256: Option<&'a str>,
    },
    /// X14 — Agent → Browser receiver-granted upload credit window.
    /// The browser may only send up to `acked_bytes + credit_bytes` bytes for
    /// `stripe_id`.
    #[serde(rename = "files:upload.credit")]
    UploadCredit {
        id: &'a str,
        stripe_id: &'a str,
        acked_bytes: u64,
        credit_bytes: u64,
        chunk_bytes: u64,
        window_halvings: u64,
    },
    /// X14 — Agent → Browser confirmation that one stripe's bytes are written,
    /// while waiting for remaining stripes to finish before full-file SHA-256
    /// verification and atomic rename.
    #[serde(rename = "files:upload.stripe_done")]
    UploadStripeDone {
        id: &'a str,
        stripe_id: &'a str,
        bytes: u64,
    },
    /// X14 — Agent → Browser terminal confirmation that all stripes completed,
    /// full-file SHA-256 matched, and the temporary file was atomically
    /// renamed to `path`.
    #[serde(rename = "files:upload.complete")]
    UploadComplete {
        id: &'a str,
        path: &'a str,
        bytes: u64,
        sha256: &'a str,
    },
}

/// Listing entry surfaced over `files:dir-list`. Sorted dirs-first
/// then files, both alphabetical case-insensitive. Permission-denied
/// entries are dropped from the result rather than failing the
/// whole list.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct DirEntryView {
    pub name: String,
    pub is_dir: bool,
    pub size: Option<u64>,
    pub mtime_unix: Option<i64>,
}

/// RAII guard that increments [`ACTIVE_TRANSFERS`] on creation and
/// decrements on drop. Embedded in `IncomingTransfer` /
/// `OutgoingTransfer` so every exit path (success, error, panic,
/// DC drop, abort) releases the counter automatically.
///
/// Pair with `sync_data` per [`FSYNC_THRESHOLD_BYTES`] (B2 fix) so
/// the counter only decrements after bytes are durable on disk;
/// otherwise a kill-between-write-and-sync could lose data while
/// the updater observed `active == 0` and fired an install.
pub(crate) struct ActiveTransferGuard;

impl ActiveTransferGuard {
    pub fn new() -> Self {
        ACTIVE_TRANSFERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self
    }
}

impl Drop for ActiveTransferGuard {
    fn drop(&mut self) {
        ACTIVE_TRANSFERS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Browser → Agent upload state. A single incoming transfer is
/// "active" at any time — files:begin starts one; files:end or the
/// DC closing finishes it.
pub(crate) struct IncomingTransfer {
    pub id: String,
    pub expected: u64,
    pub received: u64,
    /// Generation-scoped single-owner writer holding the open staging `data`
    /// file descriptor and coalesced write pipeline.
    pub writer: GenerationWriter,
    /// Last byte count reported via files:progress. Progress is sent
    /// every ~256 KiB to keep the browser UI lively without flooding.
    pub last_progress: u64,
    /// rc.19: staging dir `<dest_dir>/.meshharbor-partial/<id>/`. The
    /// `data` file is inside; `meta.json` is alongside. `end()`
    /// renames `<dir>/data` to a fresh unique_path under `dest_dir`
    /// and removes this dir + the registry entry.
    pub partial_dir: PathBuf,
    /// rc.19: target directory captured at begin time so `end()` can
    /// re-run `unique_path()` against it (M4 fix).
    pub dest_dir: PathBuf,
    /// rc.19: sanitized basename captured at begin time for the same
    /// reason as `dest_dir`.
    pub filename: String,
    /// Highest byte offset confirmed durable by a successful `sync_data()`
    /// call. Never advances when `sync_data()` returns `Err`.
    pub last_synced: u64,
    /// Smart durability schedule (256 KiB early checkpoint, then 4 MiB / 500 ms).
    pub sync_schedule: DurabilitySchedule,
    /// rc.19: folder-upload context preserved for end-time rename
    /// (used by `commit_partial` to recreate the directory tree).
    pub rel_path: Option<String>,
    /// FR-97 P3d: who this transfer writes as, fixed when it began (or
    /// resumed): the end-time rename and its cleanup run as them too, even
    /// after someone else has signed in at the screen.
    pub who: FsAs,
    /// Monotonic writer generation binding this handle to `PARTIAL_REGISTRY`
    /// so a superseded DC can never publish or truncate over a newer resume.
    pub generation: u64,
    /// Per-transfer lease shared with `PARTIAL_REGISTRY` serializing chunk
    /// writes, resume takeover, final verification, and atomic publication.
    pub io_lock: Arc<Mutex<()>>,
    /// rc.19: increments [`ACTIVE_TRANSFERS`] on creation, decrements
    /// on drop. Last field so it drops AFTER `writer` — guarantees the
    /// kernel page cache has reached the disk-flush queue before the
    /// updater sees `active == 0`.
    pub _active_guard: ActiveTransferGuard,
}

/// Agent → Browser download state. One outgoing transfer is active
/// at any time. `cancel` stops its pump: a `files:cancel` from the
/// browser, or the session ending ([`FilesHandler::end_session`]).
pub(crate) struct OutgoingTransfer {
    pub id: String,
    pub path: PathBuf,
    /// Captured file size from the begin_outgoing stat. Useful for
    /// future per-transfer audit logging; not consulted by the pump
    /// today (which reads-until-EOF).
    #[allow(dead_code)]
    pub size: u64,
    pub offset: u64,
    #[allow(dead_code)]
    pub length: Option<u64>,
    /// Pre-opened, ETag-validated, seeked file handle (eliminates path-reopen
    /// TOCTOU between `begin_outgoing_range_checked` and pumping).
    pub file: Option<File>,
    /// #1730 — a TOKEN, not a flag: the pumps race every await against it.
    /// A flag read between awaits was never read by a pump parked inside
    /// one (a send on a channel whose peer vanished never returns), so a
    /// download cut by a dropped session held its file, its channel and
    /// this transfer's updater guard for good.
    pub cancel: tokio_util::sync::CancellationToken,
    /// rc.19: ACTIVE_TRANSFERS counter guard (see IncomingTransfer).
    pub _active_guard: ActiveTransferGuard,
}

/// Handle on the file-transfer subsystem for one data channel.
/// Thread-safe — cheap Arc clones are used inside the on_message and
/// on_close callbacks on the DC.
///
/// Incoming and outgoing transfers each get their own mutex so a
/// busy upload doesn't lock the download path (and vice versa).
/// One outgoing AND one incoming transfer can run concurrently;
/// queueing within a direction is enforced client-side.
#[derive(Clone)]
pub struct FilesHandler {
    incoming: Arc<Mutex<Option<IncomingTransfer>>>,
    outgoing: Arc<Mutex<Option<OutgoingTransfer>>>,
    /// Set by [`Self::end_session`]: nothing new begins on a session that
    /// is over. A message already in flight when the session ended would
    /// otherwise start a download after the teardown, whose pump outlives
    /// it (found in review; the clipboard's `stopped` is the same guard).
    ended: Arc<AtomicBool>,
    /// Shared gate held for reading across upload verification/publication so
    /// [`Self::end_session`] waits for any in-flight commit to drain before
    /// returning.
    commit_gate: Arc<tokio::sync::RwLock<()>>,
    /// MeshHarbor — the identity EVERY filesystem step of this channel runs
    /// as, fixed for its life: `Some` for a shared session
    /// (`crate::share_files`), whose recipient's file operations never run as
    /// root/SYSTEM — list, stat, open for reading and the folder walk too,
    /// not only the writes. `None` is the ordinary session, unchanged: a
    /// transfer writes as [`FsAs::now`], and reads run as the daemon.
    who: Option<FsAs>,
    /// Authenticated principal / share-grant scope isolating partials, resumes,
    /// cancels, and receipts across distinct share grants even when they map to
    /// the same OS account.
    scope_tag: Option<String>,
    #[cfg(test)]
    test_sync_hook: Arc<std::sync::Mutex<Option<TestSyncHook>>>,
    #[cfg(test)]
    test_write_hook: Arc<std::sync::Mutex<Option<TestWriteHook>>>,
    #[cfg(test)]
    test_clock: Arc<std::sync::Mutex<Option<TestClock>>>,
}

impl Default for FilesHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl FilesHandler {
    pub fn new() -> Self {
        Self {
            incoming: Arc::new(Mutex::new(None)),
            outgoing: Arc::new(Mutex::new(None)),
            ended: Arc::new(AtomicBool::new(false)),
            commit_gate: Arc::new(tokio::sync::RwLock::new(())),
            who: None,
            scope_tag: None,
            #[cfg(test)]
            test_sync_hook: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            test_write_hook: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            test_clock: Arc::new(std::sync::Mutex::new(None)),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_sync_hook(&self, hook: Option<TestSyncHook>) {
        *self.test_sync_hook.lock().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    #[cfg(test)]
    pub(crate) fn set_test_write_hook(&self, hook: Option<TestWriteHook>) {
        *self
            .test_write_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = hook;
    }

    #[cfg(test)]
    pub(crate) fn set_test_clock(&self, clock: Option<TestClock>) {
        *self.test_clock.lock().unwrap_or_else(|p| p.into_inner()) = clock;
    }

    fn now_instant(&self) -> std::time::Instant {
        #[cfg(test)]
        if let Some(clock) = self
            .test_clock
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            return clock();
        }
        std::time::Instant::now()
    }

    #[cfg(test)]
    fn current_test_hooks(&self) -> (Option<TestSyncHook>, Option<TestWriteHook>) {
        let sync = self
            .test_sync_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let write = self
            .test_write_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        (sync, write)
    }

    /// An unshared org channel bound to an explicit principal/org scope string
    /// (e.g. `org:<tenant_id>:user:<controller_user_id>`).
    pub(crate) fn for_org_scope(scope: String) -> Self {
        Self {
            scope_tag: Some(scope),
            ..Self::new()
        }
    }

    /// Fallback unshared org channel scoped to its session when no stable
    /// tenant/user principal was attached.
    pub(crate) fn for_org_session(session_id: meshharbor_id::ObjectId) -> Self {
        Self {
            scope_tag: Some(format!("org:session:{}", session_id.to_hex())),
            ..Self::new()
        }
    }

    /// A channel whose every filesystem step runs as `who`, scoped to a specific
    /// authenticated share grant (`grant_id`).
    pub(crate) fn acting_as_grant(who: FsAs, grant_id: meshharbor_id::ObjectId) -> Self {
        let base = owner_scope_for(Some(&who));
        Self {
            who: Some(who),
            scope_tag: Some(format!("grant:{}:{base}", grant_id.to_hex())),
            ..Self::new()
        }
    }

    /// Test / legacy helper creating a shared channel scoped to `who`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn acting_as(who: FsAs) -> Self {
        let base = owner_scope_for(Some(&who));
        Self {
            who: Some(who),
            scope_tag: Some(base),
            ..Self::new()
        }
    }

    fn owner_scope(&self) -> String {
        self.scope_tag
            .clone()
            .unwrap_or_else(|| owner_scope_for(self.who.as_ref()))
    }

    /// Who an upload starting now writes as.
    fn who_now(&self) -> FsAs {
        self.who.clone().unwrap_or_else(FsAs::now)
    }

    /// The fixed identity of a shared session's channel, if this is one.
    pub(crate) fn shared_identity(&self) -> Option<FsAs> {
        self.who.clone()
    }

    /// List a directory for this channel: as its fixed identity for a shared
    /// session, else exactly [`list_dir`].
    pub async fn list(&self, path: &str) -> Result<DirListing> {
        match &self.who {
            None => list_dir(path).await,
            Some(who) => list_dir_as(who, path).await,
        }
    }

    /// Start a new incoming transfer (browser → host upload). Returns
    /// the absolute destination path so the caller can reply
    /// `files:accepted { id, path }`.
    ///
    /// `rel_path` is the file-DC v2.1 folder-upload extension. When
    /// `Some(<rel>)`, the browser is uploading a single file from a
    /// dropped folder and `rel` is its path relative to the folder
    /// root (e.g. `MyFolder/sub/file.txt`). The agent recreates the
    /// directory structure under Downloads/ with per-component
    /// sanitisation. When `None`, behaviour is the file-DC v1 default:
    /// `name` is the basename and the file lands in Downloads/
    /// directly (with collision-safe rename).
    ///
    /// `dest_path` is the file-DC v2.2 path-targeted-upload extension.
    /// When `Some(<host_dir>)`, the file lands under `<host_dir>/`
    /// instead of Downloads/. Subject to the existing
    /// [`validate_outgoing_path`] denylist (kernel-namespace prefixes,
    /// registry-hive container) plus a directory-existence check.
    /// On validation failure the file falls back to Downloads/ with
    /// a warning log (operator's intent was clear, refusing entirely
    /// would be confusing). Stacks with `rel_path` for
    /// folder-drop-into-arbitrary-dir.
    pub async fn begin(
        &self,
        id: String,
        name: String,
        expected: u64,
        rel_path: Option<&str>,
        dest_path: Option<&str>,
    ) -> Result<PathBuf> {
        // FR-97 P3d — who this transfer writes as, for its whole life: on a
        // Linux system install the person at seat0, in their own folder; on a
        // shared session, the channel's fixed identity.
        self.begin_as(self.who_now(), id, name, expected, rel_path, dest_path)
            .await
    }

    /// [`Self::begin`] as an explicit identity: the seam the root-only tests
    /// use, since a test runner has nobody at seat0.
    pub(crate) async fn begin_as(
        &self,
        who: FsAs,
        id: String,
        name: String,
        expected: u64,
        rel_path: Option<&str>,
        dest_path: Option<&str>,
    ) -> Result<PathBuf> {
        // Before anything lands on disk (a message straddling the session's
        // end); an upload that got past this is dropped by `end_session`.
        self.refuse_if_ended()?;
        validate_transfer_id(&id)?;
        let owner_scope = self.owner_scope();
        let reg_key = (owner_scope.clone(), id.clone());
        let generation = next_partial_gen();
        let io_lock = Arc::new(Mutex::new(()));
        // Atomically claim `(owner_scope, id)` BEFORE touching disk so a second
        // `files:begin` with the same wire ID in a different destination can
        // never clobber the active partial entry, and invalidate any stale
        // committed receipt for this key. RAII guard guarantees release on ANY
        // early return (including resolve_dest_path_as / download_dir_for errors).
        struct ClaimGuard {
            key: Option<(String, String)>,
            generation: u64,
        }
        impl Drop for ClaimGuard {
            fn drop(&mut self) {
                if let Some(key) = self.key.take()
                    && let Ok(mut g) = PARTIAL_REGISTRY.lock()
                    && g.get(&key).is_some_and(|e| e.active_gen == self.generation)
                {
                    g.remove(&key);
                }
            }
        }
        {
            let mut g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            if g.contains_key(&reg_key) {
                return Err(anyhow!(
                    "id {id} already has partial state; send files:resume"
                ));
            }
            g.insert(
                reg_key.clone(),
                PartialEntry {
                    meta_path: PathBuf::new(),
                    who: who.clone(),
                    owner_scope: owner_scope.clone(),
                    active_gen: generation,
                    io_lock: io_lock.clone(),
                    active_writer: None,
                },
            );
            if let Ok(mut c) = COMMITTED_RECEIPTS.lock() {
                c.remove(&reg_key);
            }
        }
        let mut claim_guard = ClaimGuard {
            key: Some(reg_key.clone()),
            generation,
        };
        if expected > MAX_TRANSFER_BYTES {
            return Err(anyhow!(
                "transfer size {expected} exceeds the {} B cap",
                MAX_TRANSFER_BYTES
            ));
        }
        // Resolve the target directory: dest_path (operator-chosen,
        // validated) or Downloads (default). When dest_path is set
        // but invalid (denylist hit / not a directory), fall back to
        // Downloads with a warning so the upload doesn't silently
        // drop the operator's data.
        let dest_path = {
            let admissible = admissible_dest_path(dest_path);
            if admissible.is_none() && dest_path.is_some_and(|p| !p.is_empty()) {
                tracing::warn!(
                    dest_path = ?dest_path,
                    browse = is_remote_browse_enabled(),
                    "files: dest_path dropped (remote browse off or not absolute); landing in files_dir"
                );
            }
            admissible
        };
        let target_dir = match dest_path {
            Some(dp) => match resolve_dest_path_as(&who, dp).await {
                Ok(d) => {
                    register_custom_partial_root(&d);
                    d
                }
                // T7-2 — a shared session's upload lands where its operator
                // picked, or nowhere: a folder the share account cannot use is
                // refused, never quietly swapped for the account's Downloads
                // (the operator would not know where the file went).
                Err(e) if self.who.is_some() => {
                    return Err(anyhow!(
                        "the destination folder {dp} is not available to the share account: {e}"
                    ));
                }
                Err(e) => {
                    tracing::warn!(
                        dest_path = dp,
                        %e,
                        "files: dest_path rejected; falling back to Downloads"
                    );
                    download_dir_for(&who)
                        .await
                        .context("resolving Downloads folder")?
                }
            },
            None => download_dir_for(&who)
                .await
                .context("resolving Downloads folder")?,
        };
        let filename = sanitize_filename(&name);
        if let Some(rel_s) = rel_path.filter(|p| !p.is_empty())
            && let Some(resolved) = resolve_folder_upload_path(&target_dir, rel_s)
            && let Some(parent) = resolved.parent()
            && let Some(run) = agent_state_run(parent)
        {
            return Err(anyhow!(
                "upload relative destination {} enters protected agent state (…{run}…) — refused",
                parent.display()
            ));
        }

        // rc.19: stage at <dest_dir>/.meshharbor-partial/<id>/data so a
        // mid-upload DC drop leaves the partial discoverable (B1 +
        // B2 fixes). `end()` renames to a freshly-resolved final path.
        let partial_dir = partial_dir_for(&target_dir, &id);

        // Every step below touches the target folder, so all of it runs as
        // `who` (FR-97 P3d).
        let (reserved_final, meta_path, file) = {
            let (target_dir, partial_dir, filename, id, owner_scope_for_meta) = (
                target_dir.clone(),
                partial_dir.clone(),
                filename.clone(),
                id.clone(),
                owner_scope.clone(),
            );
            let rel_for_path = rel_path.filter(|p| !p.is_empty()).map(str::to_string);
            let rel_for_meta = rel_path.map(str::to_string);
            who.run(move || {
                // Folder upload: resolve `rel_path` to a path under the
                // target dir, sanitising each component. Falls back to flat
                // upload when rel_path is empty / missing / refused by
                // sanitisation. This is the *reserved* final path; the real
                // rename target is recomputed at `end()` time per M4 fix.
                let reserved_final = match rel_for_path.as_deref() {
                    Some(rel) => {
                        resolve_folder_upload_path(&target_dir, rel).unwrap_or_else(|| {
                            tracing::warn!(
                                rel_path = rel,
                                "files: rel_path rejected; falling back to flat upload"
                            );
                            unique_path(&target_dir, &filename)
                        })
                    }
                    None => unique_path(&target_dir, &filename),
                };

                let mut meta = PartialMeta {
                    protocol_version: 1,
                    filename: filename.clone(),
                    expected_size: expected,
                    dest_dir: target_dir.clone(),
                    reserved_final_path: reserved_final.clone(),
                    created_at_unix: chrono::Utc::now().timestamp(),
                    rel_path: rel_for_meta,
                    owner_scope: owner_scope_for_meta,
                    data_dev: None,
                    data_ino: None,
                };
                let meta_path = partial_dir.join("meta.json");

                #[cfg(unix)]
                let file = {
                    use std::ffi::CString;
                    use std::io::Write as _;
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::fs::MetadataExt;
                    use std::os::unix::io::FromRawFd;

                    struct OwnedFd(libc::c_int);
                    impl Drop for OwnedFd {
                        fn drop(&mut self) {
                            if self.0 >= 0 {
                                unsafe {
                                    libc::close(self.0);
                                }
                            }
                        }
                    }

                    // Pin target_dir -> `.meshharbor-partial` -> `<id>` via
                    // openat/mkdirat(O_NOFOLLOW) so a replaced ancestor symlink
                    // can never redirect staging creation.
                    std::fs::create_dir_all(&target_dir)
                        .with_context(|| format!("creating {}", target_dir.display()))?;
                    let c_target = CString::new(target_dir.as_os_str().as_bytes())
                        .map_err(|_| anyhow!("invalid target dir path"))?;
                    let dir_fd = OwnedFd(unsafe {
                        libc::open(
                            c_target.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    });
                    if dir_fd.0 < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("pinning {}", target_dir.display()));
                    }
                    let c_partial_root = CString::new(".meshharbor-partial").unwrap();
                    let mk_root = unsafe { libc::mkdirat(dir_fd.0, c_partial_root.as_ptr(), 0o700) };
                    if mk_root != 0 {
                        let e = std::io::Error::last_os_error();
                        if e.kind() != std::io::ErrorKind::AlreadyExists {
                            return Err(e).context("creating .meshharbor-partial");
                        }
                    }
                    let root_fd = OwnedFd(unsafe {
                        libc::openat(
                            dir_fd.0,
                            c_partial_root.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    });
                    if root_fd.0 < 0 {
                        let e = std::io::Error::last_os_error();
                        if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
                            return Err(anyhow!("refusing symlinked partial staging root"));
                        }
                        return Err(e).context("opening pinned .meshharbor-partial");
                    }
                    let c_id = CString::new(id.as_bytes()).map_err(|_| anyhow!("invalid id"))?;
                    if unsafe { libc::mkdirat(root_fd.0, c_id.as_ptr(), 0o700) } != 0 {
                        let e = std::io::Error::last_os_error();
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            return Err(anyhow!(
                                "id {id} already has partial state; send files:resume"
                            ));
                        }
                        return Err(e)
                            .with_context(|| format!("creating {}", partial_dir.display()));
                    }
                    let id_fd = OwnedFd(unsafe {
                        libc::openat(
                            root_fd.0,
                            c_id.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    });
                    if id_fd.0 < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("opening pinned {}", partial_dir.display()));
                    }
                    // Create `data` FIRST and capture its exact `(dev, ino)` so
                    // `meta.json` binds resume strictly to THIS data file!
                    let c_data = CString::new("data").unwrap();
                    let draw = unsafe {
                        libc::openat(
                            id_fd.0,
                            c_data.as_ptr(),
                            libc::O_RDWR
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600,
                        )
                    };
                    if draw < 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!("creating {}", partial_dir.join("data").display())
                        });
                    }
                    let df = unsafe { std::fs::File::from_raw_fd(draw) };
                    let dm = df
                        .metadata()
                        .context("fstat newly created partial data file")?;
                    meta.data_dev = Some(dm.dev());
                    meta.data_ino = Some(dm.ino());
                    let meta_bytes =
                        serde_json::to_vec_pretty(&meta).context("serialising partial meta.json")?;

                    let c_meta = CString::new("meta.json").unwrap();
                    let mraw = unsafe {
                        libc::openat(
                            id_fd.0,
                            c_meta.as_ptr(),
                            libc::O_WRONLY
                                | libc::O_CREAT
                                | libc::O_EXCL
                                | libc::O_NOFOLLOW
                                | libc::O_CLOEXEC,
                            0o600,
                        )
                    };
                    if mraw < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("creating {}", meta_path.display()));
                    }
                    let mut mf = unsafe { std::fs::File::from_raw_fd(mraw) };
                    mf.write_all(&meta_bytes)
                        .with_context(|| format!("writing {}", meta_path.display()))?;
                    drop(mf);
                    df
                };

                #[cfg(not(unix))]
                let file = {
                    if std::fs::symlink_metadata(&partial_dir).is_ok() {
                        return Err(anyhow!(
                            "id {id} already has partial state; send files:resume"
                        ));
                    }
                    let parent_partial = partial_dir
                        .parent()
                        .expect("partial_dir has a parent by construction");
                    std::fs::create_dir_all(parent_partial)
                        .with_context(|| format!("creating {}", parent_partial.display()))?;
                    let pp_meta = std::fs::symlink_metadata(parent_partial)
                        .with_context(|| format!("stat {}", parent_partial.display()))?;
                    if pp_meta.file_type().is_symlink() || !pp_meta.is_dir() {
                        return Err(anyhow!("refusing symlinked partial staging root"));
                    }
                    set_hidden(parent_partial);
                    std::fs::create_dir(&partial_dir)
                        .with_context(|| format!("creating {}", partial_dir.display()))?;
                    let data_path = partial_dir.join("data");
                    let mut data_opts = std::fs::OpenOptions::new();
                    data_opts.read(true).write(true).create_new(true);
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::OpenOptionsExt;
                        const GENERIC_READ: u32 = 0x8000_0000;
                        const GENERIC_WRITE: u32 = 0x4000_0000;
                        const DELETE: u32 = 0x0001_0000;
                        data_opts.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE);
                    }
                    let df = data_opts
                        .open(&data_path)
                        .with_context(|| format!("creating {}", data_path.display()))?;
                    #[cfg(windows)]
                    {
                        let (vol, idx) = windows_file_volume_index(&df)?;
                        meta.data_dev = Some(vol);
                        meta.data_ino = Some(idx);
                    }
                    let meta_bytes =
                        serde_json::to_vec_pretty(&meta).context("serialising partial meta.json")?;
                    let mut mf = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&meta_path)
                        .with_context(|| format!("creating {}", meta_path.display()))?;
                    std::io::Write::write_all(&mut mf, &meta_bytes)
                        .with_context(|| format!("writing {}", meta_path.display()))?;
                    df
                };
                Ok((reserved_final, meta_path, file))
            })
            .await?
        };
        let mut guard = self.incoming.lock().await;
        if let Err(ended_err) = self.refuse_if_ended() {
            drop(guard);
            drop(file);
            if let Ok(mut g) = PARTIAL_REGISTRY.lock()
                && g.get(&reg_key)
                    .is_some_and(|e| e.active_gen == generation)
            {
                g.remove(&reg_key);
            }
            let pd_clean = partial_dir.clone();
            let _ = who
                .run(move || {
                    safe_remove_partial_dir(&pd_clean);
                    Ok(())
                })
                .await;
            return Err(ended_err);
        }
        #[cfg(test)]
        let (test_sync_hook, test_write_hook) = self.current_test_hooks();
        let writer = GenerationWriter::spawn(
            file,
            #[cfg(test)]
            test_sync_hook,
            #[cfg(test)]
            test_write_hook,
        );
        // Update the claimed registry entry with the resolved `meta_path` and
        // active generation writer, and disarm the RAII cleanup guard ONLY once
        // session is confirmed active.
        if let Ok(mut g) = PARTIAL_REGISTRY.lock() {
            g.insert(
                reg_key,
                PartialEntry {
                    meta_path,
                    who: who.clone(),
                    owner_scope,
                    active_gen: generation,
                    io_lock: io_lock.clone(),
                    active_writer: Some(writer.clone()),
                },
            );
        }
        claim_guard.key = None;
        let abandoned = guard.replace(IncomingTransfer {
            id,
            expected,
            received: 0,
            writer,
            last_progress: 0,
            partial_dir,
            dest_dir: target_dir,
            filename,
            last_synced: 0,
            sync_schedule: DurabilitySchedule::new(0, self.now_instant()),
            rel_path: rel_path.map(|s| s.to_string()),
            who,
            generation,
            io_lock: io_lock.clone(),
            _active_guard: ActiveTransferGuard::new(),
        });
        drop(guard);
        if let Some(old) = abandoned {
            let _ = old.writer.retire_and_drain(false).await;
        }
        Ok(reserved_final)
    }

    /// Append binary data to the active incoming transfer. Acquires the
    /// per-transfer `io_lock` and verifies writer generation so a superseded
    /// DC handle can NEVER mutate a staging file after takeover or publication.
    ///
    /// Writes are coalesced into [`UPLOAD_WRITE_COALESCE_BYTES`] blocks via the
    /// generation's single-owner [`GenerationWriter`], and `sync_data()` follows
    /// [`DurabilitySchedule`] (256 KiB early checkpoint, then every 4 MiB or
    /// 500 ms). `last_synced` ONLY advances after `sync_data()` returns `Ok(())`.
    pub async fn chunk(&self, data: &[u8]) -> Result<Option<ChunkProgress>> {
        let owner_scope = self.owner_scope();
        let mut guard = self.incoming.lock().await;
        let Some(state) = guard.as_mut() else {
            return Err(anyhow!("no active transfer"));
        };
        let io_lock = state.io_lock.clone();
        let _io_guard = io_lock.lock().await;
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            let key = (owner_scope, state.id.clone());
            match g.get(&key) {
                Some(entry) if entry.active_gen == state.generation => {}
                _ => {
                    return Err(anyhow!(
                        "upload {} was superseded by a newer resume generation",
                        state.id
                    ));
                }
            }
        }
        let next_received = state.received.saturating_add(data.len() as u64);
        if next_received > state.expected {
            return Err(anyhow!(
                "received {} bytes, expected {}",
                next_received,
                state.expected
            ));
        }
        let now = self.now_instant();
        let payload = bytes::Bytes::copy_from_slice(data);
        if state.sync_schedule.should_sync(next_received, now) {
            let sync_ok = state.writer.write_and_sync(&state.id, payload).await?;
            let after_sync = self.now_instant();
            state.received = next_received;
            state
                .sync_schedule
                .record_sync_result(next_received, after_sync, sync_ok);
            state.last_synced = state.sync_schedule.last_synced;
        } else {
            state.writer.write(&state.id, payload).await?;
            state.received = next_received;
        }
        let progress = if state.received - state.last_progress >= 256 * 1024 {
            state.last_progress = state.received;
            Some(ChunkProgress {
                id: state.id.clone(),
                bytes: state.received,
            })
        } else {
            None
        };
        Ok(progress)
    }

    /// Finalize the active incoming transfer. Flushes + fsyncs the
    /// staging `data` file, renames it to a freshly-resolved unique
    /// final path under `dest_dir`, removes the `.meshharbor-partial/
    /// <id>/` dir + registry entry. Returns the *actual* final path
    /// (may differ from the begin-time reservation per M4 fix).
    pub async fn end(&self, id: &str) -> Result<(PathBuf, u64)> {
        let (path, bytes, _sha) = self.end_verified(id, None).await?;
        Ok((path, bytes))
    }

    /// Finalize the active incoming transfer with optional whole-file SHA-256
    /// verification before atomic publication. When `expected_sha256` is
    /// `Some`, a hash mismatch deletes the corrupt staging directory and fails
    /// closed so corrupted bytes are never renamed into the destination folder.
    pub async fn end_verified(
        &self,
        id: &str,
        expected_sha256: Option<&str>,
    ) -> Result<(PathBuf, u64, String)> {
        // Strict validation: distinguish omitted (`None`) from a present blank
        // or malformed digest (which must ALWAYS fail closed).
        let expected_sha_norm = match expected_sha256 {
            Some(raw) => {
                let norm = raw.trim().to_ascii_lowercase();
                if norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(anyhow!(
                        "files:end sha256 must be a valid 64-character hex digest"
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        let _commit_guard = self.commit_gate.read().await;
        self.refuse_if_ended()?;
        let owner_scope = self.owner_scope();
        let mut guard = self.incoming.lock().await;
        let Some(state) = guard.take() else {
            return Err(anyhow!("no active transfer to end"));
        };
        if state.id != id {
            let wrong_id = state.id.clone();
            *guard = Some(state);
            return Err(anyhow!(
                "files:end id={id} but active transfer is {wrong_id}"
            ));
        }
        drop(guard);

        // Acquire the per-transfer lease BEFORE checking generation, flushing,
        // hashing, or publishing so no superseded DC writer or concurrent
        // resume can touch this inode during verification or commit.
        let io_lock = state.io_lock.clone();
        let _io_guard = io_lock.lock().await;
        let reg_key = (owner_scope.clone(), state.id.clone());
        if let Err(ended_err) = self.refuse_if_ended() {
            // Session terminated after `incoming` was taken: unregister this
            // generation's strong writer handle from PARTIAL_REGISTRY and drain/
            // retire the writer so its task and OS fd are released cleanly.
            if let Ok(mut g) = PARTIAL_REGISTRY.lock()
                && let Some(entry) = g.get_mut(&reg_key)
                && entry.active_gen == state.generation
            {
                entry.active_writer = None;
            }
            let _ = state.writer.retire_and_drain(false).await;
            return Err(ended_err);
        }
        let is_active_gen = {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&reg_key)
                .is_some_and(|reg_entry| reg_entry.active_gen == state.generation)
        };
        if !is_active_gen {
            let _ = state.writer.retire_and_drain(false).await;
            return Err(anyhow!(
                "upload {id} was superseded by a newer resume generation"
            ));
        }
        // Flush all coalesced bytes + mandatory `sync_all()` commit barrier on
        // the generation's single-owner writer, and reclaim the exact open OS
        // descriptor (`O_RDWR` / read+write) into `who.run` so SHA-256
        // verification reads THIS exact verified handle (zero blocking pathname
        // reopen, zero FIFO hang, zero swap TOCTOU), captures its OS file
        // identity, and closes right before atomic no-replace publication.
        let finalize_res = state
            .writer
            .finalize(&state.id)
            .await
            .context("flushing upload data to disk before verification");
        if let Ok(mut g) = PARTIAL_REGISTRY.lock()
            && let Some(entry) = g.get_mut(&reg_key)
            && entry.active_gen == state.generation
        {
            entry.active_writer = None;
        }
        let std_file = match finalize_res {
            Ok(f) => f,
            Err(e) => {
                let _ = state.writer.retire_and_drain(false).await;
                return Err(e);
            }
        };
        if state.received != state.expected {
            return Err(anyhow!(
                "short transfer: received {} of {} bytes",
                state.received,
                state.expected
            ));
        }

        let (dest_dir, filename, rel, partial_dir, expected_bytes, id_for_tmp) = (
            state.dest_dir.clone(),
            state.filename.clone(),
            state.rel_path.clone(),
            state.partial_dir.clone(),
            state.received,
            state.id.clone(),
        );
        let ended_flag = self.ended.clone();
        let commit_res = state
            .who
            .run(move || {
                use std::io::{Seek as _, SeekFrom};
                let mut df = std_file;
                let dm = df
                    .metadata()
                    .context("fstat staged upload handle before SHA-256")?;
                if !dm.is_file() {
                    return Err(anyhow!("refusing non-regular staged data file"));
                }
                if dm.len() != expected_bytes {
                    return Err(anyhow!(
                        "staged file length {} does not match declared size {}",
                        dm.len(),
                        expected_bytes
                    ));
                }
                #[cfg(unix)]
                let expected_inode: Option<(u64, u64)> = {
                    use std::os::unix::fs::MetadataExt;
                    Some((dm.dev(), dm.ino()))
                };
                #[cfg(windows)]
                let expected_inode: Option<(u64, u64)> = Some(windows_file_volume_index(&df)?);
                #[cfg(not(any(unix, windows)))]
                let expected_inode: Option<(u64, u64)> = None;

                df.seek(SeekFrom::Start(0))
                    .context("seeking staged upload handle to 0 for SHA-256")?;
                let computed_sha256 = sha256_reader_exact_eof(&mut df, expected_bytes)?;

                if let Some(exp) = expected_sha_norm.as_deref()
                    && computed_sha256 != exp
                {
                    drop(df);
                    safe_remove_partial_dir(&partial_dir);
                    return Err(anyhow!(
                        "upload SHA-256 verification failed: expected {exp}, got {computed_sha256}"
                    ));
                }

                if ended_flag.load(Ordering::Acquire) {
                    drop(df);
                    return Err(anyhow!("the session is over"));
                }

                // Resolve sanitized relative directory components and leaf name,
                // verify the effective publication parent is NOT inside protected
                // agent state, then publish atomically via pinned directory fds
                // (retaining `df` OPEN across publication on ALL platforms!).
                let (rel_dirs, leaf_name) = match rel.as_deref().filter(|p| !p.is_empty()) {
                    Some(rel_s) => match resolve_folder_upload_path(&dest_dir, rel_s) {
                        Some(resolved) => {
                            let stripped = resolved.strip_prefix(&dest_dir).unwrap_or(&resolved);
                            let mut comps: Vec<String> = stripped
                                .components()
                                .filter_map(|c| match c {
                                    std::path::Component::Normal(s) => {
                                        s.to_str().map(str::to_string)
                                    }
                                    _ => None,
                                })
                                .collect();
                            let leaf = comps.pop().unwrap_or_else(|| filename.clone());
                            (comps, leaf)
                        }
                        None => (Vec::new(), filename.clone()),
                    },
                    None => (Vec::new(), filename.clone()),
                };
                let mut effective_parent = dest_dir.clone();
                for c in &rel_dirs {
                    effective_parent.push(c);
                }
                if let Some(run) = agent_state_run(&effective_parent) {
                    drop(df);
                    return Err(anyhow!(
                        "upload relative destination {} enters protected agent state (…{run}…) — refused",
                        effective_parent.display()
                    ));
                }

                let actual_final_path = publish_staged_no_replace(
                    &partial_dir,
                    "data",
                    &dest_dir,
                    &rel_dirs,
                    &leaf_name,
                    &id_for_tmp,
                    expected_inode,
                    Some(&df),
                )?;
                drop(df);
                safe_remove_partial_dir(&partial_dir);
                Ok((actual_final_path, computed_sha256))
            })
            .await;

        let (actual_final_path, computed_sha256) = match commit_res {
            Ok(v) => v,
            Err(e) => {
                if e.to_string().contains("SHA-256 verification failed")
                    && let Ok(mut g) = PARTIAL_REGISTRY.lock()
                    && g.get(&reg_key)
                        .is_some_and(|entry| entry.active_gen == state.generation)
                {
                    g.remove(&reg_key);
                }
                return Err(e);
            }
        };
        // Record receipt atomically BEFORE removing the live `PARTIAL_REGISTRY`
        // claim (lock order `PARTIAL_REGISTRY` -> `COMMITTED_RECEIPTS`, matching
        // `begin_as`) so a new `begin` cannot claim `id` in between.
        if let Ok(mut g) = PARTIAL_REGISTRY.lock() {
            record_committed_receipt(
                owner_scope,
                state.id.clone(),
                actual_final_path.clone(),
                state.received,
                computed_sha256.clone(),
            );
            if g.get(&reg_key)
                .is_some_and(|entry| entry.active_gen == state.generation)
            {
                g.remove(&reg_key);
            }
        }

        Ok((actual_final_path, state.received, computed_sha256))
    }

    /// Look up whether `id` was recently finalized and committed by the same
    /// owner scope so a `files:resume` after a lost `files:complete` ACK can
    /// replay completion idempotently instead of uploading a duplicate file.
    pub fn lookup_committed_receipt(&self, id: &str) -> Option<(PathBuf, u64, String)> {
        if validate_transfer_id(id).is_err() {
            return None;
        }
        let scope = self.owner_scope();
        let now = std::time::Instant::now();
        let mut g = COMMITTED_RECEIPTS.lock().unwrap_or_else(|e| e.into_inner());
        let key = (scope, id.to_string());
        if let Some(r) = g.get(&key) {
            if now.duration_since(r.committed_at) <= COMMITTED_RECEIPT_TTL {
                return Some((r.path.clone(), r.bytes, r.sha256.clone()));
            }
            g.remove(&key);
        }
        None
    }

    /// Drop any in-flight incoming transfer (DC closed mid-upload).
    /// Drains and closes the generation's single-owner writer so all previously
    /// accepted coalesced bytes land on disk and no stale descriptor stays open.
    /// The staging dir is left on disk so a future `files:resume` can pick up
    /// where it left off. The 24h orphan sweep at the next agent startup cleans
    /// abandoned partials. Browser-driven `files:cancel` (rc.19 P2) deletes the
    /// staging dir immediately.
    pub async fn abort(&self) {
        let taken = {
            let mut guard = self.incoming.lock().await;
            guard.take()
        };
        if let Some(state) = taken {
            let _ = state.writer.retire_and_drain(false).await;
        }
    }

    /// The session is over: drop an upload's state (its file closes; the
    /// partial stays for a resume, as [`Self::abort`]) and stop a download
    /// at its pump's next check. A download over a link slower than disk
    /// waits on the channel's send buffer, and after a network drop that
    /// buffer never drains: only its cancel flag (or the channel's state)
    /// ends the pump, which otherwise ran on holding the file, the channel
    /// and the transfer guard the updater defers for (found in review).
    pub async fn end_session(&self) {
        // First, so a begin that takes its lock after this refuses, and one
        // that took it before is caught below.
        self.ended.store(true, Ordering::Release);
        self.abort().await;
        if let Some(state) = self.outgoing.lock().await.as_ref() {
            state.cancel.cancel();
        }
        // Drain any in-flight `end_verified` verification/publication before
        // returning from teardown.
        let _drained = self.commit_gate.write().await;
    }

    fn refuse_if_ended(&self) -> Result<()> {
        if self.ended.load(Ordering::Acquire) {
            return Err(anyhow!("the session is over"));
        }
        Ok(())
    }

    /// rc.19: cancel an in-flight incoming upload. Removes the per-id
    /// staging dir + registry entry. Called from the
    /// `FilesIncoming::Cancel` arm in peer.rs (P2 wiring) when the
    /// browser's reconnect budget is exhausted. Returns true when an
    /// upload matched the id (caller logs this for audit clarity).
    pub async fn cancel_incoming(&self, id: &str) -> bool {
        // First clear in-flight state if it matches and capture generation A's
        // ID BEFORE awaiting retirement of generation A's writer so a
        // concurrent resume installing replacement generation B can never be
        // mistaken for A and deleted.
        let taken_local = {
            let mut guard = self.incoming.lock().await;
            if guard.as_ref().is_some_and(|state| state.id == id) {
                guard.take()
            } else {
                None
            }
        };
        let cleared_state = taken_local.is_some();
        let expected_local_gen = taken_local.as_ref().map(|state| state.generation);
        if let Some(state) = taken_local {
            let _ = state.writer.retire_and_drain(false).await;
        }
        // Remove the staging dir if known via the registry. Even if
        // in-flight state didn't match, a partial from a previous DC
        // might still be on disk.
        if validate_transfer_id(id).is_err() {
            return cleared_state;
        }
        let caller_scope = self.owner_scope();
        let reg_key = (caller_scope.clone(), id.to_string());
        let staging = {
            let g = match PARTIAL_REGISTRY.lock() {
                Ok(g) => g,
                Err(_) => return cleared_state,
            };
            g.get(&reg_key).and_then(|e| {
                if let Some(orig_gen) = expected_local_gen
                    && e.active_gen != orig_gen
                {
                    return None;
                }
                e.meta_path.parent().map(|p| {
                    (
                        p.to_path_buf(),
                        e.who.clone(),
                        e.io_lock.clone(),
                        expected_local_gen.unwrap_or(e.active_gen),
                    )
                })
            })
        };
        if let Some((dir, who, io_lock, expected_gen)) = staging {
            let _io_guard = io_lock.lock().await;
            let removed_writer = {
                if let Ok(mut g) = PARTIAL_REGISTRY.lock()
                    && g.get(&reg_key)
                        .is_some_and(|e| e.active_gen == expected_gen)
                {
                    let entry = g.remove(&reg_key);
                    Some(entry.and_then(|e| e.active_writer))
                } else {
                    None
                }
            };
            let Some(prev_writer) = removed_writer else {
                return cleared_state;
            };
            if let Some(w) = prev_writer {
                let _ = w.retire_and_drain(false).await;
            }
            // FR-97 P3d — removed as whoever staged it, verifying pinned
            // `meta.json.owner_scope == caller_scope` before unlinking so a
            // late cancel can NEVER delete another grant's same-ID staging dir.
            let scope_for_rm = caller_scope;
            let _ = who
                .run(move || {
                    safe_remove_partial_dir_for_scope(&dir, &scope_for_rm);
                    Ok(())
                })
                .await;
            true
        } else {
            cleared_state
        }
    }

    /// rc.19: resume a previously-started upload after a DC drop.
    /// Looks up the staging dir for `id`, truncates the partial
    /// `data` file to the largest 256 KiB-aligned offset ≤ both the
    /// browser's requested offset and the file's on-disk size, opens
    /// it for append at that offset, and reinstalls the
    /// `IncomingTransfer` state on THIS DC's `incoming` Mutex.
    /// Returns the `accepted_offset` the browser should pump from.
    ///
    /// Errors when:
    /// - the registry has no entry for this id AND no canonical
    ///   `Downloads/.meshharbor-partial/<id>/meta.json` exists on disk;
    /// - `meta.json` is corrupt;
    /// - the `incoming` Mutex on this DC already has another upload
    ///   in-flight (browser must not interleave begins/resumes).
    ///
    /// Truncating to a 256 KiB boundary matches the `files:progress`
    /// cadence (the browser's `bytesAcked` source) so a same-id
    /// resume after a transient blip almost always returns the
    /// browser's requested offset verbatim. The mask only kicks in
    /// when the agent's on-disk size is smaller than what the
    /// browser thinks it acked (B3 fix in the rc.19 plan).
    pub async fn resume_incoming(&self, id: &str, requested_offset: u64) -> Result<u64> {
        let res = self
            .resume_incoming_verified(id, requested_offset, None)
            .await?;
        Ok(res.accepted_offset)
    }

    /// Resume a previously-started upload after a DC drop, computing the
    /// on-disk SHA-256 of `[0, accepted_offset)` and optionally checking it
    /// against `expected_prefix_sha256`. On prefix hash mismatch at
    /// `requested_offset`, resets `accepted_offset` to `0` so corrupt partial
    /// bytes are never silently stitched into the completed file.
    pub async fn resume_incoming_verified(
        &self,
        id: &str,
        requested_offset: u64,
        expected_prefix_sha256: Option<&str>,
    ) -> Result<ResumeAccepted> {
        self.refuse_if_ended()?;
        validate_transfer_id(id)?;
        // Reject ANY supplied digest (including empty/whitespace) unless it is
        // an exact 64-character ASCII hex SHA-256 digest.
        let expected_prefix_norm = match expected_prefix_sha256 {
            Some(raw) => {
                let norm = raw.to_ascii_lowercase();
                if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(anyhow!(
                        "files:resume sha256_prefix must be a valid 64-character hex digest"
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        // Check DC slot BEFORE touching disk. If the SAME transfer id is already
        // installed on this DC (e.g. a slow resume timed out on the browser and
        // was retried), return its accepted state idempotently instead of
        // rejecting and causing the browser to cancel a live partial!
        {
            let guard = self.incoming.lock().await;
            if let Some(active) = guard.as_ref() {
                if active.id == id {
                    let received = active.received;
                    let data_path = active.partial_dir.join("data");
                    let who = active.who.clone();
                    let writer = active.writer.clone();
                    drop(guard);
                    // Ensure all coalesced bytes for this active transfer have
                    // reached the OS file before hashing [0, received).
                    writer.flush(id).await?;
                    let prefix_sha256 = if received > 0 {
                        Some(
                            who.run(move || sha256_file_prefix(&data_path, received))
                                .await?,
                        )
                    } else {
                        None
                    };
                    return Ok(ResumeAccepted {
                        accepted_offset: received,
                        prefix_sha256,
                    });
                }
                return Err(anyhow!(
                    "files:resume {id} but another transfer is in-flight on this DC"
                ));
            }
        }
        let caller_scope = self.owner_scope();
        let reg_key = (caller_scope.clone(), id.to_string());
        let entry = {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&reg_key).cloned()
        };
        let (meta_path, who, io_lock) = match entry {
            Some(e) => (e.meta_path, e.who, e.io_lock),
            None => {
                let who = self.who_now();
                let canonical = {
                    #[cfg(target_os = "windows")]
                    {
                        if stage_in_programdata() {
                            staging_root_windows().join(id).join("meta.json")
                        } else {
                            download_dir()
                                .context("resolving Downloads for on-demand resume probe")?
                                .join(".meshharbor-partial")
                                .join(id)
                                .join("meta.json")
                        }
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        download_dir_for(&who)
                            .await
                            .context("resolving Downloads for on-demand resume probe")?
                            .join(".meshharbor-partial")
                            .join(id)
                            .join("meta.json")
                    }
                };
                // Phase 1: verify BOTH existence AND `meta.owner_scope == caller_scope`
                // BEFORE inserting anything into `PARTIAL_REGISTRY` so a caller from a
                // different share grant or org scope can NEVER poison the registry or
                // later cancel another scope's partial!
                let probe = canonical.clone();
                let probe_scope = caller_scope.clone();
                let probe_id = id.to_string();
                let verified_owner = who
                    .run(move || {
                        let parent = probe.parent().ok_or_else(|| anyhow!("no parent"))?;
                        #[cfg(unix)]
                        let meta_bytes = {
                            use std::ffi::CString;
                            use std::io::Read as _;
                            use std::os::unix::io::FromRawFd;
                            struct OwnedFd(libc::c_int);
                            impl Drop for OwnedFd {
                                fn drop(&mut self) {
                                    if self.0 >= 0 {
                                        unsafe {
                                            libc::close(self.0);
                                        }
                                    }
                                }
                            }
                            let Ok(pd_raw) = open_dir_chain_nofollow(parent) else {
                                return Ok(None);
                            };
                            let pd_fd = OwnedFd(pd_raw);
                            let c_meta = CString::new("meta.json").unwrap();
                            let mraw = unsafe {
                                libc::openat(
                                    pd_fd.0,
                                    c_meta.as_ptr(),
                                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                                )
                            };
                            if mraw < 0 {
                                return Ok(None);
                            }
                            let mf = unsafe { std::fs::File::from_raw_fd(mraw) };
                            if !mf.metadata()?.is_file() {
                                return Err(anyhow!("refusing non-regular meta.json"));
                            }
                            let mut buf = Vec::new();
                            mf.take(64 * 1024 + 1).read_to_end(&mut buf)?;
                            if buf.len() > 64 * 1024 {
                                return Err(anyhow!("meta.json exceeds maximum size"));
                            }
                            buf
                        };
                        #[cfg(not(unix))]
                        let meta_bytes = {
                            use std::io::Read as _;
                            let Ok(pm) = std::fs::symlink_metadata(parent) else {
                                return Ok(None);
                            };
                            if pm.file_type().is_symlink() || !pm.is_dir() {
                                return Ok(None);
                            }
                            let Ok(mm) = std::fs::symlink_metadata(&probe) else {
                                return Ok(None);
                            };
                            if mm.file_type().is_symlink() || !mm.is_file() {
                                return Ok(None);
                            }
                            let mf = std::fs::File::open(&probe)?;
                            if !mf.metadata()?.is_file() {
                                return Err(anyhow!("refusing non-regular meta.json"));
                            }
                            let mut buf = Vec::new();
                            mf.take(64 * 1024 + 1).read_to_end(&mut buf)?;
                            if buf.len() > 64 * 1024 {
                                return Err(anyhow!("meta.json exceeds maximum size"));
                            }
                            buf
                        };
                        let meta: PartialMeta = serde_json::from_slice(&meta_bytes)
                            .with_context(|| format!("parsing {}", probe.display()))?;
                        if meta.owner_scope != probe_scope {
                            return Err(anyhow!(
                                "partial {probe_id} belongs to a different transfer scope"
                            ));
                        }
                        Ok(Some(()))
                    })
                    .await?;
                if verified_owner.is_none() {
                    return Err(anyhow!("no partial state for id {id}"));
                }
                let lock = {
                    let mut g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
                    g.entry(reg_key.clone())
                        .or_insert_with(|| PartialEntry {
                            meta_path: canonical.clone(),
                            who: who.clone(),
                            owner_scope: caller_scope.clone(),
                            active_gen: next_partial_gen(),
                            io_lock: Arc::new(Mutex::new(())),
                            active_writer: None,
                        })
                        .io_lock
                        .clone()
                };
                (canonical, who, lock)
            }
        };

        // Acquire the per-transfer `io_lock` BEFORE retiring the prior
        // generation or reading/hashing/truncating so any in-flight writer on
        // an older DC drains, flushes, syncs, and closes its descriptor
        // completely before the new generation touches disk.
        let _io_guard = io_lock.lock().await;
        let prev_writer = {
            let mut g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            g.get_mut(&reg_key).and_then(|e| e.active_writer.take())
        };
        if let Some(prev) = prev_writer {
            prev.retire_and_drain(true)
                .await
                .context("draining and syncing prior upload generation before resume")?;
        }
        let id_for_log = id.to_string();
        let expected_scope = caller_scope.clone();
        let meta_path_for_reg = meta_path.clone();
        let writer_for_policy = who.writer();
        let rules_for_policy = files_dir::Rules::from_env();
        let browse_enabled = is_remote_browse_enabled();
        let default_dl_dir = match download_dir_for(&who).await {
            Ok(d) => who
                .run(move || Ok(std::fs::canonicalize(&d).unwrap_or(d)))
                .await
                .ok(),
            Err(_) => None,
        };
        #[cfg(test)]
        let (test_sync_hook, test_write_hook) = self.current_test_hooks();
        #[cfg(test)]
        let post_trunc_sync_hook = test_sync_hook.clone();
        let (meta, partial_dir, accepted, prefix_sha256, file) = who
            .run(move || {
                let partial_dir = meta_path
                    .parent()
                    .ok_or_else(|| anyhow!("meta_path has no parent"))?
                    .to_path_buf();
                let validate_restored_meta = |meta: &PartialMeta| -> Result<()> {
                    if meta.owner_scope != expected_scope {
                        return Err(anyhow!(
                            "partial {id_for_log} belongs to a different transfer scope"
                        ));
                    }
                    if meta.expected_size > MAX_TRANSFER_BYTES {
                        return Err(anyhow!(
                            "restored partial size {} exceeds the {} B cap",
                            meta.expected_size,
                            MAX_TRANSFER_BYTES
                        ));
                    }
                    if meta.filename.is_empty()
                        || sanitize_filename(&meta.filename) != meta.filename
                    {
                        return Err(anyhow!("restored partial has invalid filename"));
                    }
                    let dest_str = meta
                        .dest_dir
                        .to_str()
                        .ok_or_else(|| anyhow!("restored partial has non-UTF-8 dest_dir"))?;
                    let canonical_dest =
                        resolve_dest_path_here(dest_str, &writer_for_policy, &rules_for_policy)
                            .context("re-validating restored partial destination policy")?;
                    if canonical_dest != meta.dest_dir {
                        return Err(anyhow!(
                            "restored partial dest_dir {} does not match canonical {}",
                            meta.dest_dir.display(),
                            canonical_dest.display()
                        ));
                    }
                    if !browse_enabled
                        && default_dl_dir
                            .as_ref()
                            .is_none_or(|dl| canonical_dest != *dl)
                    {
                        return Err(anyhow!(
                            "restored partial custom destination {} is disallowed while remote browse is off",
                            canonical_dest.display()
                        ));
                    }
                    let expected_pd = partial_dir_for(&canonical_dest, &id_for_log);
                    if partial_dir != expected_pd {
                        return Err(anyhow!(
                            "restored partial staging dir {} does not match destination {}",
                            partial_dir.display(),
                            canonical_dest.display()
                        ));
                    }
                    if let Some(rel_s) = meta.rel_path.as_deref().filter(|p| !p.is_empty())
                        && let Some(resolved) = resolve_folder_upload_path(&canonical_dest, rel_s)
                        && let Some(parent) = resolved.parent()
                        && let Some(run) = agent_state_run(parent)
                    {
                        return Err(anyhow!(
                            "restored partial relative destination enters protected agent state (…{run}…)"
                        ));
                    }
                    Ok(())
                };
                #[cfg(unix)]
                {
                    use std::ffi::CString;
                    use std::io::{Read as _, Seek as _, SeekFrom};
                    use std::os::unix::fs::MetadataExt;
                    use std::os::unix::io::{AsRawFd, FromRawFd};

                    struct OwnedFd(libc::c_int);
                    impl Drop for OwnedFd {
                        fn drop(&mut self) {
                            if self.0 >= 0 {
                                unsafe {
                                    libc::close(self.0);
                                }
                            }
                        }
                    }

                    let pd_fd = OwnedFd(
                        open_dir_chain_nofollow(&partial_dir)
                            .with_context(|| format!("pinning {}", partial_dir.display()))?,
                    );
                    let mut pd_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(pd_fd.0, &mut pd_st) } != 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("fstat {}", partial_dir.display()));
                    }
                    let c_meta = CString::new("meta.json").unwrap();
                    let mraw = unsafe {
                        libc::openat(
                            pd_fd.0,
                            c_meta.as_ptr(),
                            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        )
                    };
                    if mraw < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("opening {}", meta_path.display()));
                    }
                    let mf = unsafe { std::fs::File::from_raw_fd(mraw) };
                    if !mf.metadata()?.is_file() {
                        return Err(anyhow!("refusing non-regular meta.json"));
                    }
                    let mut meta_bytes = Vec::new();
                    mf.take(64 * 1024 + 1).read_to_end(&mut meta_bytes)?;
                    if meta_bytes.len() > 64 * 1024 {
                        return Err(anyhow!("meta.json exceeds maximum size"));
                    }
                    let meta: PartialMeta = serde_json::from_slice(&meta_bytes)
                        .with_context(|| format!("parsing {}", meta_path.display()))?;
                    validate_restored_meta(&meta)?;

                    // Open `data` ONCE with O_RDWR|O_NOFOLLOW|O_NONBLOCK, verify
                    // exclusive ownership (`nlink == 1` + same owner as staging dir),
                    // hash, truncate, switch to O_APPEND (clearing O_NONBLOCK), and
                    // retain THIS EXACT descriptor without closing/reopening!
                    let c_data = CString::new("data").unwrap();
                    let draw = unsafe {
                        libc::openat(
                            pd_fd.0,
                            c_data.as_ptr(),
                            libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                        )
                    };
                    if draw < 0 {
                        return Err(std::io::Error::last_os_error())
                            .with_context(|| format!("opening {}/data", partial_dir.display()));
                    }
                    let mut df = unsafe { std::fs::File::from_raw_fd(draw) };
                    let dm = df.metadata()?;
                    if !dm.is_file() {
                        return Err(anyhow!("refusing non-regular partial data file"));
                    }
                    if dm.nlink() != 1 {
                        return Err(anyhow!(
                            "refusing multiply-linked partial data file (nlink={})",
                            dm.nlink()
                        ));
                    }
                    if dm.uid() != pd_st.st_uid {
                        return Err(anyhow!(
                            "refusing partial data file owned by uid {} (expected {})",
                            dm.uid(),
                            pd_st.st_uid
                        ));
                    }
                    match (meta.data_dev, meta.data_ino) {
                        (Some(exp_dev), Some(exp_ino))
                            if (dm.dev(), dm.ino()) == (exp_dev, exp_ino) => {}
                        _ => {
                            return Err(anyhow!(
                                "refusing substituted partial data file (inode does not match meta.json)"
                            ));
                        }
                    }
                    let disk_size = dm.len();
                    const ALIGN_MASK: u64 = !(256 * 1024 - 1);
                    let mut accepted = requested_offset.min(disk_size) & ALIGN_MASK;
                    let mut prefix_sha256 = if accepted > 0 {
                        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut rem = accepted;
                        while rem > 0 {
                            let want = rem.min(buf.len() as u64) as usize;
                            let n = df.read(&mut buf[..want])?;
                            if n == 0 {
                                return Err(anyhow!(
                                    "partial data ended early while hashing prefix"
                                ));
                            }
                            ctx.update(&buf[..n]);
                            rem -= n as u64;
                        }
                        let dig = ctx.finish();
                        let mut hex = String::with_capacity(64);
                        for b in dig.as_ref() {
                            use std::fmt::Write as _;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        Some(hex)
                    } else {
                        None
                    };

                    if let (Some(exp), Some(actual)) = (
                        expected_prefix_norm.as_deref(),
                        prefix_sha256.as_deref(),
                    ) && accepted == requested_offset
                        && actual != exp
                    {
                        tracing::warn!(
                            id = %id_for_log,
                            accepted,
                            expected = %exp,
                            actual = %actual,
                            "files: resume prefix SHA-256 mismatch — resetting accepted_offset to 0"
                        );
                        accepted = 0;
                        prefix_sha256 = None;
                    }
                    df.set_len(accepted).with_context(|| {
                        format!("truncating {}/data to {accepted}", partial_dir.display())
                    })?;
                    #[cfg(test)]
                    let sync_res = if let Some(ref hook) = post_trunc_sync_hook {
                        hook(&df)
                    } else {
                        df.sync_data()
                    };
                    #[cfg(not(test))]
                    let sync_res = df.sync_data();
                    sync_res.with_context(|| {
                        format!(
                            "syncing truncated {}/data at {accepted}",
                            partial_dir.display()
                        )
                    })?;
                    df.seek(SeekFrom::End(0)).with_context(|| {
                        format!("seeking {}/data to end", partial_dir.display())
                    })?;
                    let cur_fl = unsafe { libc::fcntl(df.as_raw_fd(), libc::F_GETFL) };
                    if cur_fl < 0 {
                        return Err(std::io::Error::last_os_error())
                            .context("F_GETFL on resumed partial handle");
                    }
                    let new_fl = (cur_fl & !libc::O_NONBLOCK) | libc::O_APPEND;
                    if unsafe { libc::fcntl(df.as_raw_fd(), libc::F_SETFL, new_fl) } != 0 {
                        return Err(std::io::Error::last_os_error())
                            .context("F_SETFL O_APPEND on resumed partial handle");
                    }
                    Ok((meta, partial_dir, accepted, prefix_sha256, df))
                }

                #[cfg(not(unix))]
                {
                    use std::io::{Read as _, Seek as _, SeekFrom};
                    let pd_meta = std::fs::symlink_metadata(&partial_dir)
                        .with_context(|| format!("stat {}", partial_dir.display()))?;
                    if pd_meta.file_type().is_symlink() || !pd_meta.is_dir() {
                        return Err(anyhow!("refusing non-directory partial staging path"));
                    }
                    let mm = std::fs::symlink_metadata(&meta_path)
                        .with_context(|| format!("stat {}", meta_path.display()))?;
                    if mm.file_type().is_symlink() || !mm.is_file() {
                        return Err(anyhow!("refusing non-regular meta.json"));
                    }
                    let mf = std::fs::File::open(&meta_path)
                        .with_context(|| format!("opening {}", meta_path.display()))?;
                    if !mf.metadata()?.is_file() {
                        return Err(anyhow!("refusing non-regular meta.json"));
                    }
                    let mut meta_bytes = Vec::new();
                    mf.take(64 * 1024 + 1)
                        .read_to_end(&mut meta_bytes)
                        .with_context(|| format!("reading {}", meta_path.display()))?;
                    if meta_bytes.len() > 64 * 1024 {
                        return Err(anyhow!("meta.json exceeds maximum size"));
                    }
                    let meta: PartialMeta = serde_json::from_slice(&meta_bytes)
                        .with_context(|| format!("parsing {}", meta_path.display()))?;
                    validate_restored_meta(&meta)?;
                    let data_path = partial_dir.join("data");
                    let dm_l = std::fs::symlink_metadata(&data_path)
                        .with_context(|| format!("stat {}", data_path.display()))?;
                    if dm_l.file_type().is_symlink() || !dm_l.is_file() {
                        return Err(anyhow!("refusing non-regular partial data file"));
                    }
                    let mut open_opts = std::fs::OpenOptions::new();
                    open_opts.read(true).write(true);
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::OpenOptionsExt;
                        const GENERIC_READ: u32 = 0x8000_0000;
                        const GENERIC_WRITE: u32 = 0x4000_0000;
                        const DELETE: u32 = 0x0001_0000;
                        open_opts.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE);
                    }
                    let mut df = open_opts
                        .open(&data_path)
                        .with_context(|| format!("opening {}", data_path.display()))?;
                    let dm = df.metadata()?;
                    if !dm.is_file() {
                        return Err(anyhow!("refusing non-regular partial data file"));
                    }
                    #[cfg(windows)]
                    {
                        let (vol, idx, nlinks) = windows_file_info_id(&df)?;
                        if nlinks > 1 {
                            return Err(anyhow!(
                                "refusing multiply-linked partial data file (nlink={nlinks})"
                            ));
                        }
                        match (meta.data_dev, meta.data_ino) {
                            (Some(exp_vol), Some(exp_idx)) if (vol, idx) == (exp_vol, exp_idx) => {}
                            _ => {
                                return Err(anyhow!(
                                    "refusing substituted partial data file (volume/index does not match meta.json)"
                                ));
                            }
                        }
                    }

                    let disk_size = dm.len();

                    const ALIGN_MASK: u64 = !(256 * 1024 - 1);
                    let mut accepted = requested_offset.min(disk_size) & ALIGN_MASK;
                    let mut prefix_sha256 = if accepted > 0 {
                        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut rem = accepted;
                        while rem > 0 {
                            let want = rem.min(buf.len() as u64) as usize;
                            let n = df.read(&mut buf[..want])?;
                            if n == 0 {
                                return Err(anyhow!(
                                    "partial data ended early while hashing prefix"
                                ));
                            }
                            ctx.update(&buf[..n]);
                            rem -= n as u64;
                        }
                        let dig = ctx.finish();
                        let mut hex = String::with_capacity(64);
                        for b in dig.as_ref() {
                            use std::fmt::Write as _;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        Some(hex)
                    } else {
                        None
                    };

                    if let (Some(exp), Some(actual)) = (
                        expected_prefix_norm.as_deref(),
                        prefix_sha256.as_deref(),
                    ) && accepted == requested_offset
                        && actual != exp
                    {
                        tracing::warn!(
                            id = %id_for_log,
                            accepted,
                            expected = %exp,
                            actual = %actual,
                            "files: resume prefix SHA-256 mismatch — resetting accepted_offset to 0"
                        );
                        accepted = 0;
                        prefix_sha256 = None;
                    }

                    df.set_len(accepted).with_context(|| {
                        format!("truncating {} to {accepted}", data_path.display())
                    })?;
                    #[cfg(test)]
                    let sync_res = if let Some(ref hook) = post_trunc_sync_hook {
                        hook(&df)
                    } else {
                        df.sync_data()
                    };
                    #[cfg(not(test))]
                    let sync_res = df.sync_data();
                    sync_res.with_context(|| {
                        format!("syncing truncated {} at {accepted}", data_path.display())
                    })?;
                    df.seek(SeekFrom::End(0)).with_context(|| {
                        format!("seeking {} to end", data_path.display())
                    })?;
                    Ok((meta, partial_dir, accepted, prefix_sha256, df))
                }
            })
            .await?;

        let generation = next_partial_gen();
        let mut guard = self.incoming.lock().await;
        self.refuse_if_ended()?;
        if guard.is_some() {
            drop(file);
            return Err(anyhow!(
                "files:resume {id} but another transfer is in-flight on this DC"
            ));
        }
        let writer = GenerationWriter::spawn(
            file,
            #[cfg(test)]
            test_sync_hook,
            #[cfg(test)]
            test_write_hook,
        );
        if let Ok(mut g) = PARTIAL_REGISTRY.lock() {
            g.insert(
                reg_key,
                PartialEntry {
                    meta_path: meta_path_for_reg,
                    who: who.clone(),
                    owner_scope: caller_scope,
                    active_gen: generation,
                    io_lock: io_lock.clone(),
                    active_writer: Some(writer.clone()),
                },
            );
        }
        *guard = Some(IncomingTransfer {
            id: id.to_string(),
            expected: meta.expected_size,
            received: accepted,
            writer,
            last_progress: accepted,
            partial_dir,
            dest_dir: meta.dest_dir.clone(),
            filename: meta.filename.clone(),
            last_synced: accepted,
            sync_schedule: DurabilitySchedule::new(accepted, self.now_instant()),
            rel_path: meta.rel_path.clone(),
            who,
            generation,
            io_lock: io_lock.clone(),
            _active_guard: ActiveTransferGuard::new(),
        });
        tracing::info!(
            id,
            requested_offset,
            accepted_offset = accepted,
            has_prefix_sha = prefix_sha256.is_some(),
            "files: resume accepted"
        );
        Ok(ResumeAccepted {
            accepted_offset: accepted,
            prefix_sha256,
        })
    }

    /// The id of the currently-active incoming transfer, if any.
    /// Used by the peer-layer error path: when `chunk()` fails we
    /// need to send a `files:error` with the matching id so the
    /// browser's per-upload promise listener fires its reject.
    /// Without this the browser silently discards the error (its
    /// listener filters by id) and the upload spinner spins forever.
    pub async fn current_id(&self) -> Option<String> {
        let guard = self.incoming.lock().await;
        guard.as_ref().map(|s| s.id.clone())
    }

    /// Begin a new outgoing transfer (host → browser download).
    /// Validates the path, opens the file for reading, and stashes
    /// state. Returns metadata for the `files:offer` reply.
    ///
    /// The cancellation flag is returned so the pump can check it
    /// between chunks; calling [`Self::cancel_outgoing`] flips the
    /// flag and the next loop iteration will exit.
    pub async fn begin_outgoing(&self, id: String, path: &str) -> Result<OutgoingOffer> {
        self.begin_outgoing_range(id, path, None, None).await
    }

    pub async fn begin_outgoing_range(
        &self,
        id: String,
        path: &str,
        offset: Option<u64>,
        length: Option<u64>,
    ) -> Result<OutgoingOffer> {
        self.begin_outgoing_range_checked(id, path, offset, length, None)
            .await
    }

    pub async fn begin_outgoing_range_checked(
        &self,
        id: String,
        path: &str,
        offset: Option<u64>,
        length: Option<u64>,
        if_etag: Option<&str>,
    ) -> Result<OutgoingOffer> {
        // Open ONCE with O_NONBLOCK on Unix (prevents stranding blocking workers
        // on FIFOs with no writer) and compute a handle-bound version ETag
        // (dev+ino+ctime on Unix; volume+file-index+ChangeTime on Windows).
        let (resolved, mut file, meta, etag) = match &self.who {
            None => {
                let input = path.to_string();
                let (resolved, std_file, meta, etag) = tokio::task::spawn_blocking(move || {
                    let resolved =
                        validate_outgoing_path(&input).context("validating outgoing path")?;
                    refuse_agent_secret(&resolved)?;
                    let (f, meta) = open_regular_nonblock(&resolved)?;
                    let etag = file_etag_for_handle(&f, &meta)
                        .context("computing strong handle version ETag")?;
                    Ok::<_, anyhow::Error>((resolved, f, meta, etag))
                })
                .await
                .context("outgoing open worker panicked")??;
                (resolved, File::from_std(std_file), meta, etag)
            }
            Some(who) => {
                let input = path.to_string();
                let (resolved, std_file, meta, etag) = who
                    .run(move || {
                        let resolved =
                            validate_outgoing_path(&input).context("validating outgoing path")?;
                        refuse_agent_secret(&resolved)?;
                        let (f, meta) = open_regular_nonblock(&resolved)?;
                        let etag = file_etag_for_handle(&f, &meta)
                            .context("computing strong handle version ETag")?;
                        Ok((resolved, f, meta, etag))
                    })
                    .await?;
                (resolved, File::from_std(std_file), meta, etag)
            }
        };
        if !meta.is_file() {
            return Err(anyhow!("not a regular file: {}", resolved.display()));
        }
        let size = meta.len();
        if size > MAX_TRANSFER_BYTES {
            return Err(anyhow!(
                "file size {size} exceeds the {} B cap",
                MAX_TRANSFER_BYTES
            ));
        }
        if let Some(expected_etag) = if_etag.map(str::trim).filter(|s| !s.is_empty())
            && expected_etag != etag
        {
            return Err(anyhow!(
                "remote file changed since download started (etag mismatch)"
            ));
        }
        let start = offset.unwrap_or(0);
        if start > size {
            return Err(anyhow!("range offset {start} exceeds file size {size}"));
        }
        if let Some(len) = length
            && start.checked_add(len).is_none_or(|end| end > size)
        {
            return Err(anyhow!("range {start}..+{len} exceeds file size {size}"));
        }
        if start > 0 {
            use tokio::io::AsyncSeekExt;
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .with_context(|| format!("seeking {} to {start}", resolved.display()))?;
        }

        let name = resolved
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "download.bin".to_string());
        let mime = guess_mime(&name);
        let cancel = tokio_util::sync::CancellationToken::new();

        let mut guard = self.outgoing.lock().await;
        // Under the lock: `end_session` flags first, then takes it.
        self.refuse_if_ended()?;
        if guard.is_some() {
            return Err(anyhow!(
                "another outgoing transfer is already active; cancel it first"
            ));
        }
        *guard = Some(OutgoingTransfer {
            id: id.clone(),
            path: resolved.clone(),
            size,
            offset: start,
            length,
            file: Some(file),
            cancel: cancel.clone(),
            _active_guard: ActiveTransferGuard::new(),
        });

        Ok(OutgoingOffer {
            id,
            path: resolved,
            name,
            size: Some(size),
            offset: start,
            length,
            mime,
            etag: Some(etag),
            pinned_root: None,
            cancel,
        })
    }

    /// Take the pre-opened, ETag-validated, seeked file handle for the active
    /// outgoing transfer (falling back to path open only if a legacy test called
    /// `open_outgoing` twice).
    pub async fn open_outgoing(&self, id: &str) -> Result<File> {
        let (path, offset, preopened) = {
            let mut guard = self.outgoing.lock().await;
            let Some(state) = guard.as_mut() else {
                return Err(anyhow!("no active outgoing transfer"));
            };
            if state.id != id {
                return Err(anyhow!(
                    "outgoing id mismatch: requested {id}, active {}",
                    state.id
                ));
            }
            (state.path.clone(), state.offset, state.file.take())
        };
        if let Some(f) = preopened {
            return Ok(f);
        }
        let mut file = match &self.who {
            None => File::open(&path)
                .await
                .with_context(|| format!("opening {}", path.display()))?,
            Some(who) => {
                let p = path.clone();
                let std_file = who
                    .run(move || {
                        std::fs::File::open(&p).with_context(|| format!("opening {}", p.display()))
                    })
                    .await?;
                File::from_std(std_file)
            }
        };
        if offset > 0 {
            use tokio::io::AsyncSeekExt;
            file.seek(std::io::SeekFrom::Start(offset))
                .await
                .with_context(|| format!("seeking {} to {offset}", path.display()))?;
        }
        Ok(file)
    }

    /// Stop the active outgoing transfer if its id matches: its pump
    /// ends wherever it is waiting (#1730). Returns true if a matching
    /// transfer was found.
    pub async fn cancel_outgoing(&self, id: &str) -> bool {
        let guard = self.outgoing.lock().await;
        let Some(state) = guard.as_ref() else {
            return false;
        };
        if state.id != id {
            return false;
        }
        state.cancel.cancel();
        true
    }

    /// Cancel any active outgoing transfer on DC close without ending the session.
    pub async fn cancel_all_outgoing(&self) {
        if let Some(state) = self.outgoing.lock().await.as_ref() {
            state.cancel.cancel();
        }
    }

    /// Clear the active outgoing transfer state. Called by the pump
    /// task when the transfer terminates (success, cancel, or error).
    pub async fn finish_outgoing(&self, id: &str) {
        let mut guard = self.outgoing.lock().await;
        if let Some(state) = guard.as_ref()
            && state.id == id
        {
            *guard = None;
        }
    }
}

/// Reply returned by [`FilesHandler::resume_incoming_verified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeAccepted {
    pub accepted_offset: u64,
    pub prefix_sha256: Option<String>,
}

pub(crate) fn file_etag(meta: &std::fs::Metadata) -> String {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Include dev + ino + ctime (ns) so in-place edits that preserve mtime
        // via utimensat AND atomic inode replacements always change the ETag.
        format!(
            "{}:{mtime_ns}:{}:{}:{}:{}",
            meta.len(),
            meta.dev(),
            meta.ino(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    }
    #[cfg(not(unix))]
    {
        let ctime_ns = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{}:{mtime_ns}:{ctime_ns}", meta.len())
    }
}

/// Handle-bound strong version ETag.
/// - On Unix, `dev:ino:size:mtime_ns:ctime_s:ctime_ns` changes on any write,
///   `utimensat`, or replacement.
/// - On Windows, queries `GetFileInformationByHandle` (volume serial + file
///   index + creation/write times) AND `GetFileInformationByHandleEx(FileBasicInfo)`
///   (`ChangeTime`, the NTFS kernel change timestamp updated on every in-place
///   edit even when `LastWriteTime` is restored) so neither in-place edits nor
///   same-metadata replacements can silently reuse a stale ETag.
pub(crate) fn file_etag_for_handle(
    file: &std::fs::File,
    meta: &std::fs::Metadata,
) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;

        #[repr(C)]
        #[derive(Default)]
        struct FileTime {
            low: u32,
            high: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: FileTime,
            last_access_time: FileTime,
            last_write_time: FileTime,
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        #[repr(C)]
        #[derive(Default)]
        struct FileBasicInfo {
            creation_time: i64,
            last_access_time: i64,
            last_write_time: i64,
            change_time: i64,
            file_attributes: u32,
        }
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                hFile: *mut core::ffi::c_void,
                lpFileInformation: *mut ByHandleFileInformation,
            ) -> i32;
            fn GetFileInformationByHandleEx(
                hFile: *mut core::ffi::c_void,
                FileInformationClass: i32,
                lpFileInformation: *mut core::ffi::c_void,
                dwBufferSize: u32,
            ) -> i32;
        }
        let handle = file.as_raw_handle();
        let mut by_handle = ByHandleFileInformation::default();
        let mut basic = FileBasicInfo::default();
        let ok_bh = unsafe { GetFileInformationByHandle(handle, &mut by_handle) } != 0;
        if !ok_bh {
            return Err(std::io::Error::last_os_error());
        }
        // FileBasicInfo == 0
        let ok_basic = unsafe {
            GetFileInformationByHandleEx(
                handle,
                0,
                (&mut basic as *mut FileBasicInfo).cast(),
                core::mem::size_of::<FileBasicInfo>() as u32,
            )
        } != 0;
        if !ok_basic {
            return Err(std::io::Error::last_os_error());
        }
        let size = (u64::from(by_handle.file_size_high) << 32) | u64::from(by_handle.file_size_low);
        let index =
            (u64::from(by_handle.file_index_high) << 32) | u64::from(by_handle.file_index_low);
        let mtime = (u64::from(by_handle.last_write_time.high) << 32)
            | u64::from(by_handle.last_write_time.low);
        let ctime = basic.change_time as u64;
        let _ = meta;
        Ok(format!(
            "{size}:{mtime}:{}:{index}:{ctime}",
            by_handle.volume_serial_number
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = file;
        Ok(file_etag(meta))
    }
}

pub(crate) async fn file_etag_for_tokio_file(file: &File) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        let std_dup = file.try_clone().await?.into_std().await;
        tokio::task::spawn_blocking(move || {
            let meta = std_dup.metadata()?;
            file_etag_for_handle(&std_dup, &meta)
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?
    }
    #[cfg(not(windows))]
    {
        let meta = file.metadata().await?;
        Ok(file_etag(&meta))
    }
}

/// Hash an already-opened handle to EOF and verify its byte count equals
/// `expected_len` (catches both short reads AND trailing bytes).
fn sha256_reader_exact_eof<R: std::io::Read>(reader: &mut R, expected_len: u64) -> Result<String> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut hashed = 0u64;
    loop {
        let n = reader.read(&mut buf).context("reading file for SHA-256")?;
        if n == 0 {
            break;
        }
        hashed = hashed.saturating_add(n as u64);
        if hashed > expected_len {
            return Err(anyhow!(
                "file grew past declared size during SHA-256 ({hashed} > {expected_len} bytes)"
            ));
        }
        ctx.update(&buf[..n]);
    }
    if hashed != expected_len {
        return Err(anyhow!(
            "short read during SHA-256 ({hashed}/{expected_len} bytes)"
        ));
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Hash the entire file to EOF and verify its byte count equals `expected_len`
/// (catches both short reads AND any unexpected trailing bytes past `expected_len`).
fn sha256_file_exact_eof(path: &std::path::Path, expected_len: u64) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("opening {} for SHA-256", path.display()))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut hashed = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("reading {} for SHA-256", path.display()))?;
        if n == 0 {
            break;
        }
        hashed = hashed.saturating_add(n as u64);
        if hashed > expected_len {
            return Err(anyhow!(
                "staged file {} exceeded declared size ({hashed} > {expected_len})",
                path.display()
            ));
        }
        ctx.update(&buf[..n]);
    }
    if hashed != expected_len {
        return Err(anyhow!(
            "short read during SHA-256 of {} ({hashed}/{expected_len} bytes)",
            path.display()
        ));
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn sha256_file_prefix(path: &std::path::Path, len: u64) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("opening {} for SHA-256", path.display()))?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut hashed = 0u64;
    while hashed < len {
        let to_read = (len - hashed).min(buf.len() as u64) as usize;
        let n = f
            .read(&mut buf[..to_read])
            .with_context(|| format!("reading {} for SHA-256", path.display()))?;
        if n == 0 {
            return Err(anyhow!(
                "short read during SHA-256 of {} ({hashed}/{len} bytes)",
                path.display()
            ));
        }
        ctx.update(&buf[..n]);
        hashed += n as u64;
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Live OS handle pinning an authorized ZIP root directory continuously from
/// `begin_outgoing_zip` admission through every member open and stream read:
/// - Unix: holds the verified `O_DIRECTORY | O_NOFOLLOW` descriptor open so
///   members are opened strictly via `openat(root_fd, ...)` with ZERO reopen
///   and ZERO reusable `(dev, ino)` race!
/// - Windows: holds the verified non-reparse directory handle open WITHOUT
///   `FILE_SHARE_DELETE` so NTFS prevents renaming/replacing the root across
///   the entire walk, and containment checks exact UTF-16 case-sensitive final
///   paths.
#[derive(Debug)]
pub struct PinnedZipRoot {
    #[cfg(unix)]
    fd: std::os::unix::io::OwnedFd,
    #[cfg(windows)]
    handle: std::fs::File,
    #[cfg(not(any(unix, windows)))]
    _marker: (),
}

/// Metadata returned from [`FilesHandler::begin_outgoing`]. The peer
/// layer uses these to format `files:offer` and to drive the pump
/// (its stop token, [`OutgoingTransfer::cancel`]).
#[derive(Debug)]
pub struct OutgoingOffer {
    pub id: String,
    pub path: PathBuf,
    pub name: String,
    pub size: Option<u64>,
    pub offset: u64,
    pub length: Option<u64>,
    pub mime: Option<&'static str>,
    pub etag: Option<String>,
    /// Live pinned OS directory handle captured at `begin_outgoing_zip`
    /// authorization time and retained continuously across the ZIP walk.
    pub pinned_root: Option<Arc<PinnedZipRoot>>,
    pub cancel: tokio_util::sync::CancellationToken,
}

// ---------------------------------------------------------------------------
// Outgoing path validation

/// Per-OS denylist for paths the agent will refuse to download. These
/// are NOT a sandbox — the operator already has full remote-control
/// rights — but they stop a malicious browser from path-encoding its
/// way into registry hives or kernel-namespace prefixes that bypass
/// the normal Win32 ACL surface.
fn validate_outgoing_path(input: &str) -> Result<PathBuf> {
    if input.is_empty() {
        return Err(anyhow!("path is empty"));
    }
    if input.len() > 4096 {
        return Err(anyhow!("path exceeds 4096 bytes"));
    }

    // Platform-aware denylist.
    let lower = input.to_ascii_lowercase();
    if lower.contains("\\\\?\\globalroot") || lower.contains("//?/globalroot") {
        return Err(anyhow!("path uses kernel-namespace prefix (denied)"));
    }
    // Registry-hive container under Windows. Reading SAM / SECURITY
    // directly is meaningless without the registry API anyway, but
    // also explicitly closing the door helps the audit trail.
    if lower.contains("\\windows\\system32\\config\\")
        || lower.contains("/windows/system32/config/")
    {
        return Err(anyhow!("path is under registry-hive container (denied)"));
    }

    let path = PathBuf::from(input);
    // Canonicalise to dereference symlinks + resolve `..` segments.
    // If canonicalize fails (path doesn't exist, permission denied),
    // surface a friendly error.
    let canonical = std::fs::canonicalize(&path)
        .with_context(|| format!("canonicalising {}", path.display()))?;

    // Re-check the denylist on the canonical form so a symlink trick
    // can't bypass us.
    let canon_lower = canonical.to_string_lossy().to_ascii_lowercase();
    if canon_lower.contains("\\\\?\\globalroot") || canon_lower.contains("//?/globalroot") {
        return Err(anyhow!(
            "canonical path uses kernel-namespace prefix (denied)"
        ));
    }
    if canon_lower.contains("\\windows\\system32\\config\\")
        || canon_lower.contains("/windows/system32/config/")
    {
        return Err(anyhow!(
            "canonical path is under registry-hive container (denied)"
        ));
    }

    Ok(canonical)
}

/// Resolve a path-targeted upload's destination directory. Reuses
/// the same denylist as [`validate_outgoing_path`] (kernel-namespace
/// prefixes, registry-hive container) but additionally requires the
/// path to exist AND be a directory (uploads land at `<dir>/<name>`,
/// so the dir must be writeable on the host).
///
/// Used by [`FilesHandler::begin`] when the browser sends a
/// `dest_path` field on `files:begin`. On error, the caller falls
/// back to the default Downloads/ target with a warning log so the
/// upload doesn't silently drop the operator's data.
#[cfg(test)]
async fn resolve_dest_path(input: &str) -> Result<PathBuf> {
    resolve_dest_path_for(input, &writer_context(), &files_dir::Rules::from_env()).await
}

/// FR-97 P3d — [`resolve_dest_path`] for `who`, AS `who`: the path is
/// canonicalised (links followed) with their rights, and for the person at
/// seat0 the placement rule's active home is theirs.
async fn resolve_dest_path_as(who: &FsAs, input: &str) -> Result<PathBuf> {
    let (input, writer) = (input.to_string(), who.writer());
    who.run(move || resolve_dest_path_here(&input, &writer, &files_dir::Rules::from_env()))
        .await
}

/// [`resolve_dest_path`] for an explicit writer — the seam the tests use,
/// since a test process is never SYSTEM.
#[cfg(test)]
async fn resolve_dest_path_for(
    input: &str,
    writer: &files_dir::Writer,
    rules: &files_dir::Rules,
) -> Result<PathBuf> {
    let (input, writer, rules) = (input.to_string(), writer.clone(), rules.clone());
    FsAs::Daemon
        .run(move || resolve_dest_path_here(&input, &writer, &rules))
        .await
}

/// The body of the dest_path checks, on THIS (blocking) thread under the
/// identity `writer` describes.
fn resolve_dest_path_here(
    input: &str,
    writer: &files_dir::Writer,
    rules: &files_dir::Rules,
) -> Result<PathBuf> {
    let canonical = validate_outgoing_path(input).context("validating dest_path")?;
    if let Some(run) = agent_state_run(&canonical) {
        return Err(anyhow!(
            "dest_path {} is inside the agent's own configuration and state (…{run}…) — \
             file transfer never writes there",
            canonical.display()
        ));
    }
    let meta =
        std::fs::metadata(&canonical).with_context(|| format!("stat {}", canonical.display()))?;
    if !meta.is_dir() {
        return Err(anyhow!(
            "dest_path is not a directory: {}",
            canonical.display()
        ));
    }
    check_dest_placement(&canonical, writer, rules)
        .map_err(|e| anyhow!("dest_path refused: {e}"))?;
    Ok(canonical)
}

/// FR-84 D4's placement rule, applied to a per-upload destination: a
/// PRIVILEGED writer (SYSTEM / root) writes only inside the active user's
/// profile — the same place the drop folder itself must be — and, with
/// nobody signed in, nowhere a controller chose. A controller with FILES
/// acts on the person's files; writing where only the machine may is what
/// `exec` and SSH are gated for. An unprivileged writer is bounded by the
/// OS's own rights on the write.
fn check_dest_placement(
    canonical: &std::path::Path,
    writer: &files_dir::Writer,
    rules: &files_dir::Rules,
) -> Result<(), String> {
    if !writer.privileged {
        return Ok(());
    }
    let plain = files_dir::strip_verbatim(canonical.to_path_buf());
    let placed = files_dir::resolve(&plain.to_string_lossy(), writer, rules)?;
    files_dir::check_placement_on_disk(&placed, writer, rules)
}

/// Component runs that name the agent's OWN configuration and state — its
/// config (enrollment token, SSH host key, WireGuard keys), logs, caches —
/// matched anywhere in a canonical path, case-folded where the file system
/// is. Every profile's copy counts, not only this process's: a SYSTEM or
/// root worker can reach every user's.
#[cfg(target_os = "windows")]
const AGENT_STATE_RUNS: &[&[&str]] = &[
    &["programdata", "meshharbor"],
    &["appdata", "roaming", "meshharbor"],
    &["appdata", "local", "meshharbor"],
    &["programdata", "meshharbor"],
    &["appdata", "roaming", "meshharbor"],
    &["appdata", "local", "meshharbor"],
];
#[cfg(target_os = "macos")]
const AGENT_STATE_RUNS: &[&[&str]] = &[
    &["etc", "meshharbor"],
    &[
        "library",
        "application support",
        "live.meshharbor.meshharbor",
    ],
    &["library", "caches", "live.meshharbor.meshharbor"],
    &["var", "log", "meshharbor"],
    &["etc", "meshharbor"],
    &[
        "library",
        "application support",
        "live.meshharbor.meshharbor",
    ],
    &["library", "caches", "live.meshharbor.meshharbor"],
    // RETIRED-NAME-ANCHOR(4): a pre-rename Mac keeps its state (its config included) in the old segment's folder.
    &[
        "library",
        "application support",
        "live.meshharbor.meshharbor-agent",
    ],
    &["var", "log", "meshharbor"],
];
#[cfg(all(unix, not(target_os = "macos")))]
const AGENT_STATE_RUNS: &[&[&str]] = &[
    &["etc", "meshharbor"],
    &[".config", "meshharbor"],
    &[".local", "share", "meshharbor"],
    &[".local", "state", "meshharbor"],
    &[".cache", "meshharbor"],
    &["var", "log", "meshharbor"],
    &["etc", "meshharbor"],
    &[".config", "meshharbor"],
    &[".local", "share", "meshharbor"],
    &[".local", "state", "meshharbor"],
    // RETIRED-NAME-ANCHOR(2): a pre-rename host keeps its config and data in the old segment's trees.
    &[".config", "meshharbor-agent"],
    &[".local", "share", "meshharbor-agent"],
    &[".cache", "meshharbor"],
    &["var", "log", "meshharbor"],
];

/// File names inside the agent's state that carry secrets: the config and
/// every sibling the writer leaves (`.prev`, `.tmp.<pid>`, archived copies),
/// and the Wayland portal's restore tokens.
const AGENT_SECRET_PREFIXES: &[&str] = &["config.toml", "portal-restore-token"];

fn fold_case() -> bool {
    cfg!(any(target_os = "windows", target_os = "macos"))
}

/// The run of [`AGENT_STATE_RUNS`] `path` passes through, if any.
fn agent_state_run(path: &std::path::Path) -> Option<String> {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => {
                let s = s.to_string_lossy();
                Some(if fold_case() {
                    s.to_lowercase()
                } else {
                    s.into_owned()
                })
            }
            _ => None,
        })
        .collect();
    AGENT_STATE_RUNS.iter().find_map(|run| {
        comps
            .windows(run.len())
            .any(|w| w.iter().zip(run.iter()).all(|(a, b)| a == b))
            .then(|| run.join("/"))
    })
}

/// A secret-bearing file of the agent's own: never leaves the host by file
/// transfer, whatever the daemon's privilege. The rest of its state — logs,
/// crash dumps, uploads — stays reachable: that is how a supporter fetches
/// them from the drawer.
/// [`is_agent_secret`] as the refusal a download returns.
fn refuse_agent_secret(path: &std::path::Path) -> Result<()> {
    if is_agent_secret(path) {
        return Err(anyhow!(
            "{} holds the agent's own credentials — file transfer never sends it",
            path.display()
        ));
    }
    Ok(())
}

fn is_agent_secret(path: &std::path::Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let name = if fold_case() {
        name.to_lowercase()
    } else {
        name.into_owned()
    };
    AGENT_SECRET_PREFIXES.iter().any(|p| name.starts_with(p)) && agent_state_run(path).is_some()
}

/// Best-effort MIME guess from a filename's extension. Used in the
/// `files:offer` so the browser's `showSaveFilePicker` shows the
/// right filter / so a Blob fallback can set the right type for a
/// later anchor download.
fn guess_mime(name: &str) -> Option<&'static str> {
    let dot = name.rfind('.')?;
    let ext = name[dot + 1..].to_ascii_lowercase();
    Some(match ext.as_str() {
        "pdf" => "application/pdf",
        "txt" | "log" | "md" => "text/plain",
        "json" => "application/json",
        "xml" => "application/xml",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" => "application/gzip",
        "exe" | "msi" => "application/octet-stream",
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// Directory listing

/// 3 second cap on a single `read_dir` enumeration. A disconnected
/// network drive can hang a Win32 `FindFirstFile` for tens of
/// seconds; with this timeout the listing fails fast as a
/// `dir-error` rather than blocking the entire pump.
const DIR_LIST_TIMEOUT_SECS: u64 = 3;

/// Sentinel meaning "wherever THIS host stages in-flight uploads". The caller
/// sends the token; the agent resolves it.
///
/// FR-21 P4. The viewer used to hardcode
// RETIRED-NAME-ANCHOR-BEGIN
// appdirs::app_segment() keeps resolving the pre-rename `meshharbor-agent`
// segment while that tree exists, so a host installed before the rename
// keeps finding its own staging dir and uploads. Every occurrence below is
// that fallback or a test pinning it — the retired name is the INPUT.
/// `C:\ProgramData\meshharbor\meshharbor-agent\staging`, but `machine_global_dir()`
/// resolves the `meshharbor` segment on a fresh install and only falls back to the
/// pre-rename `meshharbor-agent` segment when that tree already exists — so the
/// literal was correct on exactly one class of host and silently wrong on the
/// rest. Confirmed on a real SYSTEM-mode Windows host, where
/// `%PROGRAMDATA%\meshharbor\meshharbor-agent` does not exist at all.
///
/// A hardcoded copy of a path that a resolver made conditional is a defect
/// waiting for the resolver to take its other branch. The fix is not a better
/// literal — it is removing the caller's ability to hold one.
pub const STAGING_SENTINEL: &str = "<staging>";

/// List a directory. Empty / `~` / `/` enumerates roots (logical
/// drives on Windows; `/` on Unix); [`STAGING_SENTINEL`] resolves to this
/// host's staging root. Returns at most 10000 entries — a directory with more
/// is a degenerate case (deeply nested `node_modules` on a dev box) that we'd
/// rather refuse than stream a 1 MiB JSON listing.
pub async fn list_dir(path: &str) -> Result<DirListing> {
    if path.is_empty() || path == "~" || path == "/" {
        return Ok(DirListing {
            path: roots_label(),
            parent: None,
            entries: enumerate_roots(),
        });
    }
    if path == STAGING_SENTINEL {
        return list_staging().await;
    }
    list_canonical(&PathBuf::from(path)).await
}

/// [`list_dir`] as a shared session's identity: the canonicalisation, the
/// listing and every entry's metadata run as `who`, so a directory that
/// account cannot read is an error and never root's view of it. Roots list
/// as before (a fixed label, no filesystem read); the staging sentinel is the
/// daemon's own folder, never a share recipient's.
pub(crate) async fn list_dir_as(who: &FsAs, path: &str) -> Result<DirListing> {
    if path.is_empty() || path == "~" || path == "/" {
        return Ok(DirListing {
            path: roots_label(),
            parent: None,
            entries: enumerate_roots(),
        });
    }
    if path == STAGING_SENTINEL {
        return Err(anyhow!(
            "the staging folder is the device's own and is not listed in a shared session"
        ));
    }
    let pb = PathBuf::from(path);
    tokio::time::timeout(
        std::time::Duration::from_secs(DIR_LIST_TIMEOUT_SECS),
        who.run(move || list_canonical_blocking(&pb)),
    )
    .await
    .map_err(|_| anyhow!("listing timed out"))?
}

/// The blocking body of [`list_canonical`], for a thread that took on an
/// identity: same entry cap, same shaping, same order.
fn list_canonical_blocking(pb: &std::path::Path) -> Result<DirListing> {
    let canon =
        std::fs::canonicalize(pb).with_context(|| format!("canonicalising {}", pb.display()))?;
    let parent = canon.parent().map(|p| p.to_string_lossy().to_string());
    let read = std::fs::read_dir(&canon).with_context(|| format!("reading {}", canon.display()))?;
    let mut entries: Vec<DirEntryView> = Vec::new();
    for (count, entry) in read.enumerate() {
        if count >= 10_000 {
            break;
        }
        let Ok(entry) = entry else { break };
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue; // skip non-UTF-8 names
        };
        let Ok(meta) = entry.metadata() else {
            continue; // permission denied / vanished — skip
        };
        entries.push(dir_entry_view(name, &meta));
    }
    sort_dir_entries(&mut entries);
    Ok(DirListing {
        path: canon.to_string_lossy().to_string(),
        parent,
        entries,
    })
}

/// One listed entry, shaped as every listing shapes it.
fn dir_entry_view(name: String, meta: &std::fs::Metadata) -> DirEntryView {
    let is_dir = meta.is_dir();
    DirEntryView {
        name,
        is_dir,
        size: if is_dir { None } else { Some(meta.len()) },
        mtime_unix: meta.modified().ok().and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs() as i64)
        }),
    }
}

/// Dirs first, then files; both alphabetical, case-insensitive.
fn sort_dir_entries(entries: &mut [DirEntryView]) {
    entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
}

/// Canonicalise, enumerate and shape one directory. Shared by the plain path
/// arm and the staging sentinel so the two can never drift in timeout, entry
/// cap or error wording.
async fn list_canonical(pb: &std::path::Path) -> Result<DirListing> {
    let canon =
        std::fs::canonicalize(pb).with_context(|| format!("canonicalising {}", pb.display()))?;
    let parent = canon.parent().map(|p| p.to_string_lossy().to_string());
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(DIR_LIST_TIMEOUT_SECS),
        tokio::fs::read_dir(&canon),
    )
    .await
    .map_err(|_| anyhow!("listing timed out"))?
    .with_context(|| format!("reading {}", canon.display()))?;

    let entries = collect_dir_entries(read).await;
    Ok(DirListing {
        path: canon.to_string_lossy().to_string(),
        parent,
        entries,
    })
}

/// Resolve [`STAGING_SENTINEL`] against THIS host's layout.
///
/// The staging dir is created per update and removed after, so it is absent
/// most of the time. Erroring then would make the quick-access button useless
/// except during the few seconds an update is in flight, so an absent staging
/// dir lists its parent — the machine-global root, which always exists and
/// holds `crashes/`, `service-logs/` and `uploads/` besides.
#[cfg(target_os = "windows")]
async fn list_staging() -> Result<DirListing> {
    let staging = staging_root_windows();
    let target = if staging.is_dir() {
        staging
    } else {
        crate::appdirs::machine_global_dir()
    };
    list_canonical(&target).await
}

/// Non-Windows hosts stage per-destination (`<dest>/.meshharbor-partial/<id>`),
/// so there is no single staging root to open. Say so rather than inventing a
/// path that would then be wrong in a new way.
#[cfg(not(target_os = "windows"))]
async fn list_staging() -> Result<DirListing> {
    Err(anyhow!(
        "this host has no single staging root — non-Windows agents stage \
         alongside each destination"
    ))
}

async fn collect_dir_entries(mut read: tokio::fs::ReadDir) -> Vec<DirEntryView> {
    let mut entries: Vec<DirEntryView> = Vec::new();
    let mut count: usize = 0;
    while let Ok(Some(entry)) = read.next_entry().await {
        count += 1;
        if count > 10_000 {
            break;
        }
        let name = match entry.file_name().to_str() {
            Some(s) => s.to_string(),
            None => continue, // skip non-UTF-8 names
        };
        let meta = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue, // permission denied / vanished — skip
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { None } else { Some(meta.len()) };
        let mtime_unix = meta.modified().ok().and_then(|t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs() as i64)
        });
        entries.push(DirEntryView {
            name,
            is_dir,
            size,
            mtime_unix,
        });
    }
    // Sort: dirs first then files; both alphabetical case-insensitive.
    entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    entries
}

#[cfg(target_os = "windows")]
fn enumerate_roots() -> Vec<DirEntryView> {
    let mut out = Vec::new();
    // GetLogicalDrives returns a bitmask; bit i set = drive (i + 'A')
    // is present. SAFETY: no preconditions; thread-safe.
    let mask: u32 = unsafe { windows_sys::Win32::Storage::FileSystem::GetLogicalDrives() };
    if mask == 0 {
        return out;
    }
    for i in 0u32..26 {
        if mask & (1 << i) != 0 {
            let letter = (b'A' + i as u8) as char;
            out.push(DirEntryView {
                name: format!("{letter}:\\"),
                is_dir: true,
                size: None,
                mtime_unix: None,
            });
        }
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn enumerate_roots() -> Vec<DirEntryView> {
    vec![DirEntryView {
        name: "/".to_string(),
        is_dir: true,
        size: None,
        mtime_unix: None,
    }]
}

#[cfg(target_os = "windows")]
fn roots_label() -> String {
    "Drives".to_string()
}

#[cfg(not(target_os = "windows"))]
fn roots_label() -> String {
    "/".to_string()
}

/// Result of [`list_dir`].
pub struct DirListing {
    pub path: String,
    pub parent: Option<String>,
    pub entries: Vec<DirEntryView>,
}

// ---------------------------------------------------------------------------
// Folder zip streaming (Phase 4 of file-DC v2)
//
// We expose async_zip 0.0.17 behind two helpers: `begin_outgoing_zip`
// validates the requested folder and stashes outgoing state (parallel
// to `begin_outgoing` for single-file downloads); `walk_and_zip` is
// the writer task that the peer layer calls inside a tokio::spawn,
// driven by a `tokio::io::duplex` pipe that gives async_zip natural
// backpressure when the DC reader can't keep up.

/// Maximum entries (files + dirs) we'll walk into a single zip
/// before bailing. A degenerate `node_modules` can have hundreds of
/// thousands of files; we'd rather refuse cleanly than stream a 50
/// MiB zip the operator didn't expect.
const ZIP_MAX_ENTRIES: u32 = 10_000;

/// Maximum entry-name length inside the zip (UTF-8 bytes). 4096 is
/// well above any realistic Windows MAX_PATH (260) or POSIX (4096)
/// path; rejection is a sanity check against pathological inputs.
const ZIP_MAX_ENTRY_PATH_LEN: usize = 4096;

impl FilesHandler {
    /// Begin a folder-download outgoing transfer. Validates the path
    /// (denylist + canonicalisation), confirms it's a directory, and
    /// stashes outgoing state. Returns an offer with `size = None`
    /// (folder zips have unknown size up front — it's a streaming
    /// stream).
    pub async fn begin_outgoing_zip(&self, id: String, path: &str) -> Result<OutgoingOffer> {
        let resolve_and_pin_root = |input: &str| -> Result<(PathBuf, Arc<PinnedZipRoot>)> {
            let resolved = validate_outgoing_path(input).context("validating folder path")?;
            if !std::fs::metadata(&resolved).is_ok_and(|m| m.is_dir()) {
                return Err(anyhow!("not a directory: {}", resolved.display()));
            }
            let pinned_root = Arc::new(pin_zip_root_dir(&resolved)?);
            Ok((resolved, pinned_root))
        };
        let (resolved, pinned_root) = match &self.who {
            None => {
                let input = path.to_string();
                tokio::task::spawn_blocking(move || resolve_and_pin_root(&input))
                    .await
                    .map_err(|e| anyhow!("zip root validation join error: {e}"))??
            }
            Some(who) => {
                let input = path.to_string();
                who.run(move || resolve_and_pin_root(&input)).await?
            }
        };
        let folder_name = resolved
            .file_name()
            .and_then(|s| s.to_str())
            .map(sanitize_filename)
            .unwrap_or_else(|| "folder".to_string());
        let zip_name = format!("{folder_name}.zip");
        let cancel = tokio_util::sync::CancellationToken::new();

        let mut guard = self.outgoing.lock().await;
        // Under the lock: `end_session` flags first, then takes it.
        self.refuse_if_ended()?;
        if guard.is_some() {
            return Err(anyhow!(
                "another outgoing transfer is already active; cancel it first"
            ));
        }
        *guard = Some(OutgoingTransfer {
            id: id.clone(),
            path: resolved.clone(),
            size: 0, // unknown for streaming zip
            offset: 0,
            length: None,
            file: None,
            cancel: cancel.clone(),
            _active_guard: ActiveTransferGuard::new(),
        });
        Ok(OutgoingOffer {
            id,
            path: resolved,
            name: zip_name,
            size: None,
            offset: 0,
            length: None,
            mime: Some("application/zip"),
            etag: None,
            pinned_root: Some(pinned_root),
            cancel,
        })
    }
}

/// Pin a validated canonical ZIP root directory without following symlinks on
/// any component and KEEP the verified directory handle open for the entire
/// duration of the walk (`O_DIRECTORY | O_NOFOLLOW` `OwnedFd` on Unix;
/// non-reparse handle without `FILE_SHARE_DELETE` on Windows).
fn pin_zip_root_dir(root_canon: &std::path::Path) -> Result<PinnedZipRoot> {
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let raw_fd = open_dir_chain_nofollow(root_canon)
            .with_context(|| format!("pinning zip root {}", root_canon.display()))?;
        let fd = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(raw_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fstat zip root {}", root_canon.display()));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(anyhow!("not a directory: {}", root_canon.display()));
        }
        Ok(PinnedZipRoot { fd })
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        const FILE_READ_ATTRIBUTES: u32 = 0x0080;
        // Omit FILE_SHARE_DELETE so NTFS physically prevents any process from
        // renaming or replacing `root_canon` from admission through walk EOF!
        const FILE_SHARE_NO_DELETE: u32 = 0x0000_0001 | 0x0000_0002;
        const OPEN_EXISTING: u32 = 3;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateFileW(
                lpFileName: *const u16,
                dwDesiredAccess: u32,
                dwShareMode: u32,
                lpSecurityAttributes: *const core::ffi::c_void,
                dwCreationDisposition: u32,
                dwFlagsAndAttributes: u32,
                hTemplateFile: *mut core::ffi::c_void,
            ) -> *mut core::ffi::c_void;
        }
        let pw: Vec<u16> = root_canon.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                pw.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_NO_DELETE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        let invalid = (-1isize) as *mut core::ffi::c_void;
        if h.is_null() || h == invalid {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("pinning zip root {}", root_canon.display()));
        }
        let f = unsafe { std::fs::File::from_raw_handle(h) };
        let (attrs, _, _) = windows_file_attrs_and_id(&f)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(anyhow!(
                "refusing reparse-point zip root {}",
                root_canon.display()
            ));
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(anyhow!("not a directory: {}", root_canon.display()));
        }
        Ok(PinnedZipRoot { handle: f })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = std::fs::symlink_metadata(root_canon)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(anyhow!("not a directory: {}", root_canon.display()));
        }
        Ok(PinnedZipRoot { _marker: () })
    }
}

/// Walk `root` recursively, writing every file as a Stored zip
/// entry (no compression). Cycle-safe via a canonical-path HashSet;
/// capped at [`ZIP_MAX_ENTRIES`] to avoid runaway zips.
///
/// `writer` should be the write end of a `tokio::io::duplex` pipe
/// whose read end is being pumped to the DC by the caller — that
/// duplex is what gives us backpressure (writes block when the
/// pipe is full, async_zip awaits, the whole producer chain
/// stalls until the DC reader drains).
///
/// Stored (no-compression) is the right default: most user content
/// is already compressed (jpeg/mp4/zip/exe), so deflate wastes CPU
/// for ~1% gain. Operators who specifically want a smaller zip
/// for log/source folders can use a normal compress-then-download
/// workflow — that's not the use case for the live remote-control
/// drawer.
pub async fn walk_and_zip<W>(
    writer: W,
    root: &std::path::Path,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<u32>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    walk_and_zip_as(writer, root, cancel, None, None).await
}

/// One directory entry of a zip walk, as the walking identity saw it.
enum ZipWalkEntry {
    /// A directory, with its canonical path when that resolved (cycle check).
    Dir(PathBuf, Option<PathBuf>),
    File(PathBuf),
    /// Unreadable metadata, a pipe, a socket, a device: counted, skipped.
    Other,
}

/// Enumerate one directory of a zip walk WITHOUT following symlinks (`symlink_metadata`),
/// so a symlinked child directory or file can never redirect the walk outside `root_canon`.
async fn zip_walk_dir(who: Option<&FsAs>, dir: PathBuf) -> std::io::Result<Vec<ZipWalkEntry>> {
    match who {
        None => {
            let mut read_dir = tokio::fs::read_dir(&dir).await?;
            let mut out = Vec::new();
            while let Ok(Some(entry)) = read_dir.next_entry().await {
                let path = entry.path();
                out.push(match tokio::fs::symlink_metadata(&path).await {
                    Ok(m) if m.file_type().is_symlink() => ZipWalkEntry::Other,
                    Ok(m) if m.is_dir() => {
                        let canon = std::fs::canonicalize(&path).ok();
                        ZipWalkEntry::Dir(path, canon)
                    }
                    Ok(m) if m.is_file() => ZipWalkEntry::File(path),
                    _ => ZipWalkEntry::Other,
                });
                if out.len() > ZIP_MAX_ENTRIES as usize {
                    break; // the caller refuses at the cap; no need to read on
                }
            }
            Ok(out)
        }
        Some(who) => who
            .run(move || {
                let mut out = Vec::new();
                for entry in std::fs::read_dir(&dir)? {
                    let Ok(entry) = entry else { break };
                    let path = entry.path();
                    out.push(match std::fs::symlink_metadata(&path) {
                        Ok(m) if m.file_type().is_symlink() => ZipWalkEntry::Other,
                        Ok(m) if m.is_dir() => {
                            let canon = std::fs::canonicalize(&path).ok();
                            ZipWalkEntry::Dir(path, canon)
                        }
                        Ok(m) if m.is_file() => ZipWalkEntry::File(path),
                        _ => ZipWalkEntry::Other,
                    });
                    if out.len() > ZIP_MAX_ENTRIES as usize {
                        break;
                    }
                }
                Ok(out)
            })
            .await
            .map_err(|e| std::io::Error::other(format!("{e:#}"))),
    }
}

/// Open one file of a zip walk pinned strictly beneath `root_canon` without
/// following symlinks in any relative component, using `O_NONBLOCK` and
/// verifying regular-file type + protected-secret refusal on the opened handle.
fn open_zip_member_under_root(
    root_canon: &std::path::Path,
    pinned_root: &PinnedZipRoot,
    path: &std::path::Path,
) -> Result<std::fs::File> {
    let rel = path
        .strip_prefix(root_canon)
        .map_err(|_| anyhow!("zip member escapes selected root"))?;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        struct OwnedFdGuard(libc::c_int);
        impl Drop for OwnedFdGuard {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }

        let mut comps: Vec<&std::ffi::OsStr> = Vec::new();
        for c in rel.components() {
            match c {
                std::path::Component::Normal(s) => comps.push(s),
                _ => return Err(anyhow!("disallowed relative component in zip member")),
            }
        }
        let Some(leaf) = comps.pop() else {
            return Err(anyhow!("empty zip member relative path"));
        };
        // Traverse strictly from the LIVE authorized `pinned_root.fd` (zero
        // pathname reopen of `root_canon`, zero reusable `(dev, ino)` race!).
        let mut owned_sub: Option<OwnedFdGuard> = None;
        let mut cur_fd = pinned_root.fd.as_raw_fd();
        for seg in comps {
            let c_seg = CString::new(seg.as_bytes())
                .map_err(|_| anyhow!("NUL in zip directory component"))?;
            let next = unsafe {
                libc::openat(
                    cur_fd,
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next < 0 {
                return Err(std::io::Error::last_os_error()).context("pinning zip subdirectory");
            }
            cur_fd = next;
            owned_sub = Some(OwnedFdGuard(next));
        }
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| anyhow!("NUL in zip filename"))?;
        let raw = unsafe {
            libc::openat(
                cur_fd,
                c_leaf.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        drop(owned_sub);
        if raw < 0 {
            return Err(std::io::Error::last_os_error()).context("opening zip member");
        }
        let file = unsafe { std::fs::File::from_raw_fd(raw) };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(anyhow!("zip member is not a regular file"));
        }
        refuse_agent_secret_fd(path, &file, &meta)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let (file, _meta) = open_regular_nonblock(path)?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            unsafe extern "system" {
                fn GetFinalPathNameByHandleW(
                    hFile: *mut core::ffi::c_void,
                    lpszFilePath: *mut u16,
                    cchFilePath: u32,
                    dwFlags: u32,
                ) -> u32;
            }
            let (fattrs, _, _) = windows_file_attrs_and_id(&file)?;
            if (fattrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(anyhow!("refusing reparse-point zip member"));
            }
            let mut buf = vec![0u16; 32768];
            let n = unsafe {
                GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
            };
            if n == 0 || (n as usize) >= buf.len() {
                return Err(anyhow!("failed to resolve zip member final path"));
            }
            let mut rbuf = vec![0u16; 32768];
            let rn = unsafe {
                GetFinalPathNameByHandleW(
                    pinned_root.handle.as_raw_handle(),
                    rbuf.as_mut_ptr(),
                    rbuf.len() as u32,
                    0,
                )
            };
            if rn == 0 || (rn as usize) >= rbuf.len() {
                return Err(anyhow!("failed to resolve pinned zip root final path"));
            }
            // Compare exact canonical UTF-16 code units CASE-SENSITIVELY:
            // `GetFinalPathNameByHandleW` returns NTFS's authoritative on-disk
            // casing for both handles, so any true descendant matches verbatim,
            // while a case-only sibling on case-sensitive NTFS is REJECTED!
            let file_u16 = &buf[..n as usize];
            let root_u16 = &rbuf[..rn as usize];
            let sep = b'\\' as u16;
            let inside = if root_u16.last() == Some(&sep) {
                file_u16.len() > root_u16.len() && file_u16.starts_with(root_u16)
            } else {
                file_u16.len() > root_u16.len() + 1
                    && file_u16.starts_with(root_u16)
                    && file_u16[root_u16.len()] == sep
            };
            if !inside {
                return Err(anyhow!("zip member escaped selected folder root"));
            }
        }
        #[cfg(not(windows))]
        let _ = pinned_root;
        let _ = rel;
        Ok(file)
    }
}

/// Open one file of a zip walk as the walking identity, pinned strictly under
/// the live authorized `pinned_root` without following symlinks.
async fn zip_walk_open(
    who: Option<&FsAs>,
    root_canon: &std::path::Path,
    pinned_root: Arc<PinnedZipRoot>,
    path: &std::path::Path,
) -> std::io::Result<File> {
    let rc = root_canon.to_path_buf();
    let p = path.to_path_buf();
    match who {
        None => {
            let f = tokio::task::spawn_blocking(move || {
                open_zip_member_under_root(&rc, &pinned_root, &p)
            })
            .await
            .map_err(|e| std::io::Error::other(format!("{e:#}")))?
            .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            Ok(File::from_std(f))
        }
        Some(who) => {
            let f = who
                .run(move || open_zip_member_under_root(&rc, &pinned_root, &p))
                .await
                .map_err(|e| std::io::Error::other(format!("{e:#}")))?;
            Ok(File::from_std(f))
        }
    }
}

/// [`walk_and_zip`] as an explicit identity: `Some` for a shared session,
/// whose recipient may zip only what that identity can read. When `pinned_root`
/// is supplied by `begin_outgoing_zip`, that exact continuously-open OS root
/// handle is used across the entire walk (zero reopen, zero inode-reuse race!).
pub(crate) async fn walk_and_zip_as<W>(
    writer: W,
    root: &std::path::Path,
    cancel: tokio_util::sync::CancellationToken,
    who: Option<FsAs>,
    pinned_root: Option<Arc<PinnedZipRoot>>,
) -> Result<u32>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    use async_zip::tokio::write::ZipFileWriter;
    use async_zip::{Compression, ZipEntryBuilder};
    use std::collections::HashSet;
    use tokio_util::compat::FuturesAsyncWriteCompatExt;

    let (root_canon, live_root) = if let Some(pr) = pinned_root {
        (root.to_path_buf(), pr)
    } else {
        let resolve_and_pin = |r: &std::path::Path| -> Result<(PathBuf, Arc<PinnedZipRoot>)> {
            let canon = std::fs::canonicalize(r)
                .with_context(|| format!("canonicalising {}", r.display()))?;
            let pr = Arc::new(pin_zip_root_dir(&canon)?);
            Ok((canon, pr))
        };
        match &who {
            None => {
                let r = root.to_path_buf();
                tokio::task::spawn_blocking(move || resolve_and_pin(&r))
                    .await
                    .map_err(|e| anyhow!("zip root pin join error: {e}"))??
            }
            Some(id) => {
                let r = root.to_path_buf();
                id.run(move || resolve_and_pin(&r)).await?
            }
        }
    };

    let mut zip = ZipFileWriter::with_tokio(writer);
    let mut stack: Vec<PathBuf> = vec![root_canon.clone()];
    let mut visited: HashSet<PathBuf> = HashSet::new();
    visited.insert(root_canon.clone());
    let mut count: u32 = 0;

    while let Some(dir) = stack.pop() {
        if cancel.is_cancelled() {
            return Err(anyhow!("cancelled by browser"));
        }
        let listed = match zip_walk_dir(who.as_ref(), dir.clone()).await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(dir = %dir.display(), %e, "zip walk: skipping unreadable dir");
                continue;
            }
        };
        for entry in listed {
            if cancel.is_cancelled() {
                return Err(anyhow!("cancelled by browser"));
            }
            count = count.saturating_add(1);
            if count > ZIP_MAX_ENTRIES {
                return Err(anyhow!(
                    "folder exceeds {ZIP_MAX_ENTRIES} entries — refusing to stream"
                ));
            }
            let path = match entry {
                ZipWalkEntry::Dir(path, canon) => {
                    // Reject any directory whose canonical target escaped `root_canon`
                    // and track visited canonical dirs to break cycles.
                    if let Some(canon) = canon
                        && canon.starts_with(&root_canon)
                        && visited.insert(canon)
                    {
                        stack.push(path);
                    }
                    continue;
                }
                ZipWalkEntry::File(path) => path,
                // Permission denied, or a pipe / socket / device file — skip.
                ZipWalkEntry::Other => continue,
            };
            if is_agent_secret(&path) {
                // A folder download of e.g. the machine-global root carries
                // its logs and crash dumps — never the agent's credentials.
                tracing::debug!(file = %path.display(), "zip walk: skipping the agent's own secret");
                continue;
            }

            // Per-component-sanitised relative path inside the zip.
            // Forward slashes per zip spec.
            let rel = match path.strip_prefix(&root_canon) {
                Ok(r) => r,
                Err(_) => continue, // weirdness — skip
            };
            let rel_safe = rel
                .components()
                .map(|c| sanitize_filename(&c.as_os_str().to_string_lossy()))
                .collect::<Vec<_>>()
                .join("/");
            if rel_safe.is_empty() || rel_safe.len() > ZIP_MAX_ENTRY_PATH_LEN {
                continue;
            }

            // Open the file + stream into a zip entry. Failures on
            // a single file are logged at debug and skipped — we
            // don't want one unreadable file to abort the whole
            // archive.
            let mut src =
                match zip_walk_open(who.as_ref(), &root_canon, live_root.clone(), &path).await {
                Ok(f) => f,
                Err(e) => {
                    tracing::debug!(file = %path.display(), %e, "zip walk: skipping unreadable file");
                    continue;
                }
            };
            let builder = ZipEntryBuilder::new(rel_safe.into(), Compression::Stored);
            let entry_writer = match zip.write_entry_stream(builder).await {
                Ok(w) => w,
                Err(e) => {
                    return Err(anyhow!("zip write_entry_stream failed: {e}"));
                }
            };
            // async_zip 0.0.17 returns a `futures::AsyncWrite`-shaped
            // EntryStreamWriter; wrap with compat_write so we can use
            // `tokio::io::copy` against our tokio::fs::File source.
            let mut entry_tokio = entry_writer.compat_write();
            if let Err(e) = tokio::io::copy(&mut src, &mut entry_tokio).await {
                return Err(anyhow!("zip copy failed for {}: {}", path.display(), e));
            }
            // Recover the inner futures-AsyncWrite to call .close().
            let entry_writer = entry_tokio.into_inner();
            if let Err(e) = entry_writer.close().await {
                return Err(anyhow!("zip entry close failed: {e}"));
            }
        }
    }

    if let Err(e) = zip.close().await {
        return Err(anyhow!("zip finalise failed: {e}"));
    }
    Ok(count)
}

/// Byte-count snapshot emitted after a chunk that crossed a progress
/// threshold. Owned so the caller can serialize it outside the state
/// lock.
pub struct ChunkProgress {
    pub id: String,
    pub bytes: u64,
}

// ---------------------------------------------------------------------------
// Filename + path helpers

/// Sanitize a browser-provided filename to a safe basename. Strips any
/// directory components and replaces characters outside
/// `[A-Za-z0-9._ -]` with `_`. Falls back to `download.bin` for empty
/// input.
pub fn sanitize_filename(name: &str) -> String {
    // Take the last path component. Browsers normally send just a
    // basename but some send full paths on some platforms (drag-and-
    // drop from Finder, etc.).
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "download.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Resolve a folder-upload's relative path under Downloads/. Splits on
/// `/` (the canonical separator the browser sends — Chrome /
/// Firefox / Safari all return forward-slash relative paths from
/// `webkitGetAsEntry()`); sanitises each component with the existing
/// [`sanitize_filename`] rules so a malicious browser can't smuggle
/// `..` or absolute paths; rejects empty / single-component inputs
/// (those should use the flat-upload path); and applies
/// [`unique_path`] to the FILE component so a re-upload gets a
/// `(2)` rename suffix instead of overwriting.
///
/// Returns `None` for inputs that produce no usable path (all
/// components sanitised to empty, deeper than 32 levels — a sane
/// nesting cap that catches degenerate inputs while passing every
/// realistic project tree).
///
/// `dir` is the Downloads directory; the returned path lives under
/// `dir/<root>/<sub...>/<file>` with each segment safe.
fn resolve_folder_upload_path(dir: &std::path::Path, rel: &str) -> Option<PathBuf> {
    // Normalise separators: Windows-style backslashes can sneak in
    // if a buggy browser converts paths.
    let normalised = rel.replace('\\', "/");
    let mut components: Vec<String> = normalised
        .split('/')
        .filter(|c| !c.is_empty() && *c != "." && *c != "..")
        .map(sanitize_filename)
        .filter(|c| !c.is_empty() && c != "_")
        .collect();
    if components.len() < 2 {
        // Need at least <root>/<file>; otherwise the rel_path is
        // empty or a single basename — caller should fall back to
        // flat upload.
        return None;
    }
    if components.len() > 32 {
        return None; // pathological depth
    }
    // Last component is the file; everything before is dir hierarchy.
    let file_name = components.pop()?;
    let mut path = dir.to_path_buf();
    for c in &components {
        path.push(c);
    }
    // Apply collision-safe rename to the leaf file. The directory
    // prefix is shared across all files in a folder upload so we
    // intentionally do NOT version-suffix it — a re-upload of the
    // same folder merges files into the same destination directory
    // (each colliding file picks up its own `(2)` suffix). This
    // matches the behaviour operators expect from a desktop
    // file-manager paste-on-existing-folder.
    Some(unique_path(&path, &file_name))
}

/// Given a base directory and a desired filename, return a path that
/// doesn't collide with an existing file — appends `(2)`, `(3)` etc.
/// before the extension when needed.
fn unique_path(dir: &std::path::Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = split_stem_ext(name);
    for n in 2..1000u32 {
        let suffixed = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        let p = dir.join(&suffixed);
        if !p.exists() {
            return p;
        }
    }
    // Exceedingly unlikely — hand back the original and let create()
    // overwrite.
    candidate
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    if let Some(idx) = name.rfind('.')
        && idx > 0
        && idx < name.len() - 1
    {
        return (&name[..idx], &name[idx + 1..]);
    }
    (name, "")
}

/// Where an incoming transfer lands: the configured `files_dir` when it
/// passes for THIS writer at THIS moment, else the default ladder below.
///
/// FR-84 D4 — this is the USE-time gate, and the load-bearing one: it holds
/// even when the value reached the config file behind the daemon's back (a
/// hand edit, the desktop's direct-file fallback while the daemon was down,
/// a user switch since it was set). The full check runs per transfer —
/// shape, placement for the identity doing the writing and the user signed
/// in now, links followed, created if missing, a write probe — and a
/// refusal is logged and falls back rather than failing the drop.
/// FR-97 P3d — the drop folder for `who`, resolved as them (the configured
/// folder's gate creates it and probes a write).
async fn download_dir_for(who: &FsAs) -> Result<PathBuf> {
    let w = who.clone();
    who.run(move || download_dir_as(&w)).await
}

/// [`download_dir`] for `who`, on a thread under their identity. For the
/// person at seat0: the configured folder when it passes for them (inside
/// THEIR home, FR-84 D4's rule), else their own Downloads.
fn download_dir_as(who: &FsAs) -> Result<PathBuf> {
    match who {
        FsAs::Daemon => download_dir(),
        #[cfg(target_os = "linux")]
        FsAs::Person { home, .. } => {
            if let Some(raw) = configured_files_dir() {
                let writer = who.writer();
                match files_dir::validate(&raw, &writer, &files_dir::Rules::from_env()) {
                    Ok(dir) => return Ok(dir),
                    Err(e) => tracing::warn!(
                        files_dir = %raw,
                        active_home = ?writer.active_home,
                        %e,
                        "files: configured files_dir refused for the person at seat0 — this \
                         transfer lands in their Downloads"
                    ),
                }
            }
            Ok(person_downloads(home))
        }
    }
}

/// [`default_download_dir`] for `who`, on a thread under their identity.
fn default_download_dir_as(who: &FsAs, log: bool) -> Result<PathBuf> {
    match who {
        FsAs::Daemon => default_download_dir(log),
        #[cfg(target_os = "linux")]
        FsAs::Person { home, .. } => Ok(person_downloads(home)),
    }
}

fn download_dir() -> Result<PathBuf> {
    if let Some(raw) = configured_files_dir() {
        let writer = writer_context();
        match files_dir::validate(&raw, &writer, &files_dir::Rules::from_env()) {
            Ok(dir) => return Ok(dir),
            Err(e) => tracing::warn!(
                files_dir = %raw,
                privileged = writer.privileged,
                active_home = ?writer.active_home,
                %e,
                "files: configured files_dir refused — this transfer lands in the default folder"
            ),
        }
    }
    default_download_dir(true)
}

/// The default ladder — what `files_dir` unset has always meant. `log` =
/// false for the status answer, which is recomputed every few seconds while
/// the companion is open and must not repeat the fallback's warning each time.
fn default_download_dir(log: bool) -> Result<PathBuf> {
    // M3 A1 SystemContext fallback: when the worker is spawned by the
    // SCM service via winlogon-token, it runs as LocalSystem
    // (S-1-5-18) but in the user's interactive session.
    // `directories::UserDirs::new()` resolves Downloads to the
    // LocalSystem profile (`C:\Windows\System32\config\systemprofile\
    // Downloads\`) which usually doesn't exist — uploads fail (or
    // worse, succeed silently into a directory the user can't see).
    // Field repro the field-test host rc.7 2026-05-06: file upload via browse-
    // and-select hung because `create_dir_all` couldn't create the
    // SYSTEM-profile path. Same fallback shape as the rc.6 config
    // fix; see `system_context::user_profile`.
    #[cfg(all(feature = "system-context", target_os = "windows"))]
    {
        use crate::system_context::{user_profile, worker_role};
        if matches!(
            worker_role::probe_self(),
            Ok(worker_role::WorkerRole::SystemContext)
        ) && let Some(dl) = user_profile::active_user_downloads_path()
        {
            tracing::debug!(
                fallback_path = %dl.display(),
                "files: SystemContext worker — using active-user Downloads (default would be SYSTEM profile)"
            );
            return Ok(dl);
        }
    }

    if let Some(dirs) = directories::UserDirs::new()
        && let Some(dl) = dirs.download_dir()
    {
        return Ok(dl.to_path_buf());
    }
    // Windows-specific final fallback (the field-test host 2026-05-11 rc.20 field
    // repro): when the worker is LocalSystem and the user's `Downloads`
    // is Folder-Redirected to a network share (e.g.
    // `\\fileserver\UserData$\<user>\Downloads`) that SYSTEM can't
    // access, `active_user_downloads_path()` returns None AND
    // `UserDirs::new().download_dir()` returns None. Pre-rc.21 the
    // code fell back to `std::env::temp_dir()` = `C:\Windows\SystemTemp\`
    // — which Windows Defender / SmartScreen scan AGGRESSIVELY for
    // any `.exe`-named write. Defender held the staging `data` file
    // open during write, `write_all` never landed bytes, browser SCTP
    // buffer overflowed, retry budget exhausted. Switch the final
    // fallback to `%PROGRAMDATA%\meshharbor\meshharbor-agent\uploads\` —
    // SYSTEM-writable, persistent across reboots, NOT under
    // Defender's SystemTemp-scan policy. Operator can find their
    // landed files there via the `files:complete { path }` reply.
    #[cfg(target_os = "windows")]
    {
        let staging = crate::appdirs::machine_global_dir().join("uploads");
        if log {
            tracing::warn!(
                fallback_path = %staging.display(),
                "files: no user-accessible Downloads dir (Folder Redirection?); staging in PROGRAMDATA"
            );
        }
        Ok(staging)
    }
    // Non-Windows: keep the temp-dir final fallback (headless CI,
    // unusual service accounts on Linux/macOS — those don't have
    // Defender's SystemTemp-scan problem).
    #[cfg(not(target_os = "windows"))]
    {
        let _ = log;
        Ok(std::env::temp_dir())
    }
}

// ---------------------------------------------------------------------------
// X14 — Concurrent Child Upload (Browser → Device) with Receiver Credit Flow
// Control and Fail-Closed Disk Write Safety
// ---------------------------------------------------------------------------

/// Maximum concurrent child upload stripes per transfer (`1..=MAX_UPLOAD_CHILD_STRIPES`).
pub const MAX_UPLOAD_CHILD_STRIPES: u8 = 8;

/// Default SCTP `a_rwnd` advertised on upload-only child PeerConnections
/// (4 MiB on non-constrained hosts; constrained transports keep 1 MiB).
/// Coordinated with the application-layer credit window so the browser's SCTP
/// sender can fill a high-BDP WAN path when healthy while remaining bounded by
/// receiver credit grants.
pub const UPLOAD_CHILD_SCTP_RWND_BYTES: u32 = 4 * 1024 * 1024;

/// Default SCTP `a_rwnd` advertised on primary remote-control PeerConnections
/// on non-constrained hosts (4 MiB).
pub const PRIMARY_SCTP_RWND_BYTES: u32 = 4 * 1024 * 1024;

/// SCTP `a_rwnd` advertised on constrained (relay-TCP / relay-only) transports
/// (1 MiB) so relay buffering stays tight.
pub const CONSTRAINED_SCTP_RWND_BYTES: u32 = 1024 * 1024;

/// Select the SCTP receive window (`a_rwnd`) for a transport path:
/// 4 MiB on non-constrained hosts, 1 MiB on constrained relay paths.
pub const fn sctp_rwnd_for_transport(constrained: bool) -> u32 {
    if constrained {
        CONSTRAINED_SCTP_RWND_BYTES
    } else {
        PRIMARY_SCTP_RWND_BYTES
    }
}

/// Maximum chunk size requested by the receiver credit controller.
pub const UPLOAD_CREDIT_CHUNK_BYTES: u64 = 16 * 1024;

/// Minimum per-stripe credit window (64 KiB) so a throttled stripe still makes
/// forward progress.
pub const UPLOAD_CREDIT_MIN_BYTES: u64 = 64 * 1024;

/// Initial per-stripe credit window (512 KiB).
pub const UPLOAD_CREDIT_INITIAL_BYTES: u64 = 512 * 1024;

/// Maximum per-stripe credit window (1 MiB, matching `UPLOAD_CHILD_SCTP_RWND_BYTES`).
pub const UPLOAD_CREDIT_MAX_BYTES: u64 = 1024 * 1024;

/// Additive step-up per clean window when disk writes are fast and the parent
/// remote-control session is not under load.
pub const UPLOAD_CREDIT_STEP_UP_BYTES: u64 = 128 * 1024;

/// Maximum unacknowledged byte interval between incremental `files:upload.credit`
/// replenishments (64 KiB) so credit advances smoothly without causing large
/// bursty jumps.
pub const UPLOAD_CREDIT_REPLENISH_BYTES: u64 = 64 * 1024;

/// Test-only diagnostic override (`MESHHARBORD_X14_TEST_FIXED_MAX_CREDIT`).
/// Disabled by default in production; when set to a non-false value during
/// controlled WAN diagnostics, fixes the per-stripe credit window at
/// `UPLOAD_CREDIT_MAX_BYTES` with zero pacing delay to isolate flow-control
/// overhead from transport-layer SCTP behavior.
fn is_test_fixed_max_credit_enabled() -> bool {
    let enabled = tunnel_core::env::node_env("X14_TEST_FIXED_MAX_CREDIT")
        .is_some_and(|v| meshharbor_remote_control::signaling::parse_file_child_disable_switch(&v));
    if enabled {
        static WARN_ONCE: std::sync::Once = std::sync::Once::new();
        WARN_ONCE.call_once(|| {
            tracing::warn!(
                max_credit_bytes = UPLOAD_CREDIT_MAX_BYTES,
                "MESHHARBORD_X14_TEST_FIXED_MAX_CREDIT is enabled: upload stripe credit window is pinned to max with zero pacing delay (diagnostic override)"
            );
        });
    }
    enabled
}

/// Compute the next per-stripe receiver credit window and optional pacing delay
/// from the measured disk write duration and parent remote-control load state.
pub fn compute_next_upload_credit_window(
    current_window: u64,
    write_elapsed: std::time::Duration,
    parent_under_load: bool,
) -> (u64, std::time::Duration) {
    let clamped = current_window.clamp(UPLOAD_CREDIT_MIN_BYTES, UPLOAD_CREDIT_MAX_BYTES);
    if parent_under_load || write_elapsed > std::time::Duration::from_millis(25) {
        let next = (clamped / 2).max(UPLOAD_CREDIT_MIN_BYTES);
        let delay = if parent_under_load || write_elapsed > std::time::Duration::from_millis(50) {
            std::time::Duration::from_millis(8)
        } else {
            std::time::Duration::ZERO
        };
        (next, delay)
    } else if write_elapsed <= std::time::Duration::from_millis(8) {
        let next = (clamped + UPLOAD_CREDIT_STEP_UP_BYTES).min(UPLOAD_CREDIT_MAX_BYTES);
        (next, std::time::Duration::ZERO)
    } else {
        (clamped, std::time::Duration::ZERO)
    }
}

fn write_all_at_blocking(
    file: &std::fs::File,
    #[allow(unused_mut)] mut buf: &[u8],
    #[allow(unused_mut)] mut offset: u64,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.write_all_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            let n = file.seek_write(buf, offset)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer via seek_write",
                ));
            }
            buf = &buf[n..];
            offset = offset.saturating_add(n as u64);
        }
        Ok(())
    }
}

static TEST_AVAILABLE_DISK_BYTES_OVERRIDE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// Test hook to override the reported available disk space on the target
/// filesystem (`None` restores the real OS `statvfs` / `GetDiskFreeSpaceExW` query).
pub fn set_test_available_disk_bytes_override(bytes: Option<u64>) {
    TEST_AVAILABLE_DISK_BYTES_OVERRIDE.store(
        bytes.unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// Query available free bytes for unprivileged users on the filesystem hosting `dir`.
pub fn available_disk_bytes(dir: &std::path::Path) -> Result<u64> {
    let override_val = TEST_AVAILABLE_DISK_BYTES_OVERRIDE.load(std::sync::atomic::Ordering::SeqCst);
    if override_val != u64::MAX {
        return Ok(override_val);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path =
            CString::new(dir.as_os_str().as_bytes()).context("path contains interior NUL byte")?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(format!("statvfs({})", dir.display())));
        }
        let frsize = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        #[allow(clippy::unnecessary_cast)]
        let bavail = stat.f_bavail as u64;
        Ok(bavail.saturating_mul(frsize))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_available: u64 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_available,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(anyhow::Error::from(std::io::Error::last_os_error())
                .context(format!("GetDiskFreeSpaceExW({})", dir.display())));
        }
        Ok(free_available)
    }
}

/// Process-wide set of target file paths currently being uploaded to.
/// A second concurrent upload targeting the same path is rejected immediately.
static ACTIVE_UPLOAD_TARGET_PATHS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<PathBuf>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

fn unique_path_no_symlink(dir: &std::path::Path, name: &str) -> Result<PathBuf> {
    let candidate = dir.join(name);
    if std::fs::symlink_metadata(&candidate).is_err() {
        return Ok(candidate);
    }
    let (stem, ext) = split_stem_ext(name);
    for n in 2..1000u32 {
        let suffixed = if ext.is_empty() {
            format!("{stem} ({n})")
        } else {
            format!("{stem} ({n}).{ext}")
        };
        let p = dir.join(&suffixed);
        if std::fs::symlink_metadata(&p).is_err() {
            return Ok(p);
        }
    }
    Err(anyhow!(
        "refusing to overwrite existing file at {}",
        candidate.display()
    ))
}

fn ensure_no_symlink_chain(root: &std::path::Path, leaf: &std::path::Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(root)
        .with_context(|| format!("symlink_metadata({})", root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(anyhow!(
            "upload destination root is a symlink or not a directory: {}",
            root.display()
        ));
    }
    let mut cur = PathBuf::new();
    for comp in root.components() {
        cur.push(comp.as_os_str());
        if let Ok(m) = std::fs::symlink_metadata(&cur)
            && m.file_type().is_symlink()
        {
            return Err(anyhow!(
                "symlink component in upload destination path: {}",
                cur.display()
            ));
        }
    }
    if let Ok(rel) = leaf.strip_prefix(root) {
        let mut walk = root.to_path_buf();
        for comp in rel.components() {
            walk.push(comp.as_os_str());
            if let Ok(m) = std::fs::symlink_metadata(&walk)
                && m.file_type().is_symlink()
            {
                return Err(anyhow!(
                    "symlink component inside upload destination: {}",
                    walk.display()
                ));
            }
        }
    }
    Ok(())
}

fn validate_and_resolve_child_upload_dir_here(
    who: &FsAs,
    name: &str,
    rel_path: Option<&str>,
    dest_path: Option<&str>,
) -> Result<(PathBuf, String)> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
    {
        return Err(anyhow!("invalid upload filename"));
    }
    let filename = sanitize_filename(name);
    if filename != name.trim() {
        return Err(anyhow!("upload filename contains disallowed characters"));
    }

    let base_dir = match dest_path.filter(|p| !p.is_empty()) {
        Some(dp) => {
            if dp.contains('\0') {
                return Err(anyhow!("dest_path contains NUL"));
            }
            let p = std::path::Path::new(dp);
            if !p.is_absolute() {
                return Err(anyhow!("dest_path must be an absolute path"));
            }
            for comp in p.components() {
                if matches!(
                    comp,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                ) {
                    return Err(anyhow!("dest_path must not contain '..' or '.'"));
                }
            }
            let Some(admissible) = admissible_dest_path(Some(dp)) else {
                return Err(anyhow!(
                    "dest_path is not permitted when remote browse is disabled"
                ));
            };
            ensure_no_symlink_chain(
                std::path::Path::new(admissible),
                std::path::Path::new(admissible),
            )?;
            resolve_dest_path_here(admissible, &who.writer(), &files_dir::Rules::from_env())?
        }
        None => {
            let dl = download_dir_as(who)?;
            if let Ok(m) = std::fs::symlink_metadata(&dl)
                && m.file_type().is_symlink()
            {
                return Err(anyhow!(
                    "default upload directory is a symlink: {}",
                    dl.display()
                ));
            }
            std::fs::create_dir_all(&dl)
                .with_context(|| format!("creating upload directory {}", dl.display()))?;
            ensure_no_symlink_chain(&dl, &dl)?;
            dl
        }
    };

    let base_canon = std::fs::canonicalize(&base_dir)
        .with_context(|| format!("canonicalizing {}", base_dir.display()))?;
    if agent_state_run(&base_canon).is_some() {
        return Err(anyhow!(
            "upload destination inside agent state directory is forbidden"
        ));
    }

    let Some(rel) = rel_path.filter(|r| !r.is_empty()) else {
        return Ok((base_dir, filename));
    };

    if rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains(':')
        || rel.contains('\0')
        || rel.contains('\\')
    {
        return Err(anyhow!("invalid upload rel_path"));
    }
    let segments: Vec<&str> = rel.split('/').collect();
    if segments.len() < 2 || segments.len() > 32 {
        return Err(anyhow!("invalid upload rel_path depth"));
    }
    for seg in &segments {
        if seg.is_empty()
            || *seg == "."
            || *seg == ".."
            || seg.contains("..")
            || sanitize_filename(seg) != *seg
        {
            return Err(anyhow!("upload rel_path contains disallowed segment"));
        }
    }
    let leaf_name = (*segments.last().unwrap()).to_string();
    if leaf_name != filename {
        return Err(anyhow!("upload rel_path leaf does not match filename"));
    }
    let mut sub_dir = base_dir.clone();
    for dir_seg in &segments[..segments.len() - 1] {
        sub_dir.push(dir_seg);
        if agent_state_run(&sub_dir).is_some() {
            return Err(anyhow!(
                "upload relative destination inside agent state directory is forbidden"
            ));
        }
        match std::fs::symlink_metadata(&sub_dir) {
            Ok(m) => {
                if m.file_type().is_symlink() || !m.is_dir() {
                    return Err(anyhow!(
                        "upload subdirectory is a symlink or not a directory: {}",
                        sub_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&sub_dir).with_context(|| {
                    format!("creating upload subdirectory {}", sub_dir.display())
                })?;
                let m = std::fs::symlink_metadata(&sub_dir)?;
                if m.file_type().is_symlink() || !m.is_dir() {
                    return Err(anyhow!(
                        "upload subdirectory became a symlink: {}",
                        sub_dir.display()
                    ));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    let sub_canon = std::fs::canonicalize(&sub_dir)
        .with_context(|| format!("canonicalizing {}", sub_dir.display()))?;
    if !sub_canon.starts_with(&base_canon) {
        return Err(anyhow!("upload rel_path escaped target directory"));
    }
    if agent_state_run(&sub_canon).is_some() {
        return Err(anyhow!(
            "upload relative destination inside agent state directory is forbidden"
        ));
    }
    Ok((sub_dir, leaf_name))
}

/// One regular file entry inside a manifest-based resumable folder download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderManifestEntry {
    pub rel_path: String,
    pub abs_path: String,
    pub size: u64,
    pub mtime_unix: i64,
    pub etag: String,
}

/// Deterministic manifest for resumable per-file folder downloads (supports >2 GiB files
/// and survives WebRTC reconnects without re-downloading an entire streaming zip).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDownloadManifest {
    pub root_path: String,
    pub root_name: String,
    pub total_files: usize,
    pub total_bytes: u64,
    pub entries: Vec<FolderManifestEntry>,
}

/// Walk `path` (refusing symlinks and protected agent state dirs) and build a deterministic
/// [`FolderDownloadManifest`] for resumable per-file folder downloads.
pub async fn build_folder_download_manifest(path: &str) -> Result<FolderDownloadManifest> {
    let who = FsAs::now();
    let input = path.to_string();
    who.run(move || {
        let canonical = validate_outgoing_path(&input).context("validating folder manifest path")?;
        let meta = std::fs::symlink_metadata(&canonical)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(anyhow!(
                "folder manifest path is not a regular directory: {}",
                canonical.display()
            ));
        }
        let root_name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("folder")
            .to_string();

        let mut stack: Vec<(PathBuf, String)> = vec![(canonical.clone(), String::new())];
        let mut entries = Vec::new();
        let mut total_bytes: u64 = 0;

        while let Some((dir, rel_prefix)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut children: Vec<_> = rd.flatten().collect();
            children.sort_by_key(|e| e.file_name());
            for child in children {
                let p = child.path();
                let Ok(m) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.file_type().is_symlink() {
                    continue;
                }
                let name = child.file_name().to_string_lossy().into_owned();
                let rel = if rel_prefix.is_empty() {
                    name
                } else {
                    format!("{rel_prefix}/{name}")
                };
                if m.is_dir() {
                    if agent_state_run(&p).is_some() {
                        continue;
                    }
                    stack.push((p, rel));
                } else if m.is_file() {
                    let size = m.len();
                    let mtime_unix = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let mtime_ns = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    let etag = format!("{size:x}-{mtime_ns:x}");
                    total_bytes = total_bytes.saturating_add(size);
                    entries.push(FolderManifestEntry {
                        rel_path: rel,
                        abs_path: p.to_string_lossy().into_owned(),
                        size,
                        mtime_unix,
                        etag,
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(FolderDownloadManifest {
            root_path: canonical.to_string_lossy().into_owned(),
            root_name,
            total_files: entries.len(),
            total_bytes,
            entries,
        })
    })
    .await
}

/// X14 resumable upload checkpoint snapshot returned when a browser reconnects with a fresh
/// parent WebRTC `session_id` and negotiates remaining stripe offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X14UploadResumeState {
    pub transfer_id: String,
    pub total_size: u64,
    pub stripe_count: u8,
    pub completed_stripes: Vec<u8>,
    pub stripe_acked_bytes: std::collections::BTreeMap<u8, u64>,
}

/// Query resumable stripe checkpoint offsets for an in-flight X14 upload (matching strictly
/// on `transfer_id`, `expected_size`, and `expected_sha256` even across WebRTC `session_id`
/// reconnects!).
pub async fn query_x14_upload_resume_state(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Option<X14UploadResumeState> {
    let sha_norm = expected_sha256.trim().to_ascii_lowercase();
    let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
    let found = sessions
        .get(&(session_id, transfer_id.to_string()))
        .cloned()
        .or_else(|| {
            sessions
                .iter()
                .find(|((_, tid), _)| tid == transfer_id)
                .map(|(_, v)| v.clone())
        })?;
    drop(sessions);
    let sess = found.lock().await;
    if sess.expired
        || sess.committed
        || sess.committing
        || sess.expected_size != expected_size
        || sess.expected_sha256 != sha_norm
    {
        return None;
    }
    let mut completed_stripes = Vec::new();
    let mut stripe_acked_bytes = std::collections::BTreeMap::new();
    for (&idx, &acked) in &sess.stripe_checkpoints {
        stripe_acked_bytes.insert(idx, acked);
    }
    for s in sess.stripes.values() {
        stripe_acked_bytes.insert(s.stripe_index, s.written_bytes);
        if s.eof_seen && s.written_bytes == s.length {
            completed_stripes.push(s.stripe_index);
        }
    }
    completed_stripes.sort_unstable();
    completed_stripes.dedup();
    Some(X14UploadResumeState {
        transfer_id: transfer_id.to_string(),
        total_size: sess.expected_size,
        stripe_count: sess.stripe_count,
        completed_stripes,
        stripe_acked_bytes,
    })
}

/// Validate a 64-bit chunked transfer byte range (`offset + length <= total_size <= MAX_TRANSFER_BYTES`)
/// with overflow-checked arithmetic for >2 GiB streaming transfers.
pub fn validate_streaming_range(offset: u64, length: u64, total_size: u64) -> Result<()> {
    if total_size > MAX_TRANSFER_BYTES {
        return Err(anyhow!(
            "transfer size {total_size} exceeds {MAX_TRANSFER_BYTES} B ceiling"
        ));
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| anyhow!("chunk range overflow ({offset} + {length})"))?;
    if end > total_size {
        return Err(anyhow!(
            "chunk range [{offset}, {end}) exceeds total size {total_size}"
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct ChildUploadStripeState {
    stripe_index: u8,
    offset: u64,
    length: u64,
    received: u64,
    written_bytes: u64,
    last_credit_acked: u64,
    credit_window: u64,
    allowed_bytes: u64,
    window_halvings: u64,
    eof_seen: bool,
}

struct ChildUploadSession {
    name: String,
    expected_size: u64,
    expected_sha256: String,
    stripe_count: u8,
    rel_path: Option<String>,
    dest_path: Option<String>,
    final_parent_dir: PathBuf,
    filename: String,
    reserved_final_path: PathBuf,
    temp_path: PathBuf,
    locked_paths: Vec<PathBuf>,
    file: Option<Arc<std::fs::File>>,
    stripes: std::collections::HashMap<String, ChildUploadStripeState>,
    retired_stripes: std::collections::HashSet<String>,
    /// Durable per-stripe verified written byte checkpoints preserved across X14 reconnects.
    stripe_checkpoints: std::collections::HashMap<u8, u64>,
    total_received: u64,
    /// Number of positioned stripe writes currently executing on blocking
    /// threads (prevents the idle sweeper from reaping a slow healthy write).
    active_writes: usize,
    /// True while `finish_child_upload_stripe` is hashing/publishing on disk.
    committing: bool,
    committed: bool,
    expired: bool,
    /// True once `temp_path` has been removed or published so `Drop` never
    /// performs duplicate removal.
    temp_removed: bool,
    /// Shared abort flag checked immediately before atomic publication.
    aborted: Arc<AtomicBool>,
    last_activity: std::time::Instant,
    /// Shared read/write gate: positioned stripe writes take a read guard;
    /// stripe retirement/replacement, abort teardown, and final
    /// verification/publication take a write guard to guarantee all in-flight
    /// I/O has drained.
    io_rwlock: Arc<tokio::sync::RwLock<()>>,
    who: FsAs,
    _active_guard: ActiveTransferGuard,
}

impl ChildUploadSession {
    fn release_locks_and_take_temp(&mut self) -> Option<(FsAs, PathBuf)> {
        self.file.take();
        if let Ok(mut active) = ACTIVE_UPLOAD_TARGET_PATHS.lock() {
            for p in self.locked_paths.drain(..) {
                active.remove(&p);
            }
        }
        if !self.committed && !self.temp_removed {
            self.temp_removed = true;
            Some((self.who.clone(), self.temp_path.clone()))
        } else {
            None
        }
    }

    fn cleanup_now(&mut self) {
        self.aborted.store(true, Ordering::Release);
        if let Some((_who, temp_path)) = self.release_locks_and_take_temp() {
            let _ = std::fs::remove_file(&temp_path);
        }
    }

    async fn cleanup_async(&mut self) {
        self.aborted.store(true, Ordering::Release);
        if let Some((who, temp_path)) = self.release_locks_and_take_temp() {
            let _ = who
                .run(move || {
                    let _ = std::fs::remove_file(&temp_path);
                    Ok(())
                })
                .await;
        }
    }
}

impl Drop for ChildUploadSession {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

type ChildUploadKey = (meshharbor_id::ObjectId, String);

static CHILD_UPLOAD_SESSIONS: std::sync::LazyLock<
    tokio::sync::Mutex<
        std::collections::HashMap<ChildUploadKey, Arc<tokio::sync::Mutex<ChildUploadSession>>>,
    >,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

/// Sessions whose file children were revoked/closed. Checked under
/// `CHILD_UPLOAD_SESSIONS` BEFORE admitting or inserting any new child upload so
/// an already-dispatched `files:upload.begin` can never race `revoke_file_children`.
static REVOKED_CHILD_UPLOAD_SESSIONS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<meshharbor_id::ObjectId, std::time::Instant>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

const REVOKED_CHILD_UPLOAD_TTL: std::time::Duration = std::time::Duration::from_secs(300);

pub fn mark_session_child_uploads_revoked(session_id: meshharbor_id::ObjectId) {
    let now = std::time::Instant::now();
    let mut g = REVOKED_CHILD_UPLOAD_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    g.retain(|_, ts| now.duration_since(*ts) <= REVOKED_CHILD_UPLOAD_TTL);
    g.insert(session_id, now);
}

fn is_session_child_uploads_revoked(session_id: meshharbor_id::ObjectId) -> bool {
    let now = std::time::Instant::now();
    let mut g = REVOKED_CHILD_UPLOAD_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(ts) = g.get(&session_id).copied() {
        if now.duration_since(ts) <= REVOKED_CHILD_UPLOAD_TTL {
            return true;
        }
        g.remove(&session_id);
    }
    false
}

#[derive(Debug, Clone)]
pub struct ChildUploadBeginGrant {
    pub transfer_id: String,
    pub stripe_id: String,
    pub acked_bytes: u64,
    pub credit_bytes: u64,
    pub chunk_bytes: u64,
    pub window_halvings: u64,
}

#[derive(Debug, Clone)]
pub struct ChildUploadCreditReplenish {
    pub transfer_id: String,
    pub stripe_id: String,
    pub acked_bytes: u64,
    pub credit_bytes: u64,
    pub chunk_bytes: u64,
    pub pace_delay: std::time::Duration,
    pub window_halvings: u64,
}

#[derive(Debug, Clone)]
pub enum ChildUploadEofOutcome {
    StripeWaiting {
        transfer_id: String,
        stripe_id: String,
        bytes: u64,
    },
    Completed {
        transfer_id: String,
        final_path: PathBuf,
        bytes: u64,
        sha256: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub async fn begin_child_upload_stripe(
    session_id: meshharbor_id::ObjectId,
    transfer_id: String,
    stripe_id: String,
    stripe_index: u8,
    stripe_count: u8,
    offset: u64,
    length: u64,
    name: String,
    size: u64,
    sha256: String,
    rel_path: Option<String>,
    dest_path: Option<String>,
    parent_under_load: bool,
) -> Result<ChildUploadBeginGrant> {
    begin_child_upload_stripe_inner(
        session_id,
        transfer_id,
        stripe_id,
        stripe_index,
        stripe_count,
        offset,
        length,
        name,
        size,
        sha256,
        rel_path,
        dest_path,
        parent_under_load,
        false,
    )
    .await
}

/// Resumable variant of [`begin_child_upload_stripe`] that preserves verified per-stripe
/// `acked_bytes` across X14 child DC drops and parent WebRTC `session_id` reconnects so
/// callers resume directly at `offset + grant.acked_bytes`!
#[allow(clippy::too_many_arguments)]
pub async fn begin_child_upload_stripe_resumable(
    session_id: meshharbor_id::ObjectId,
    transfer_id: String,
    stripe_id: String,
    stripe_index: u8,
    stripe_count: u8,
    offset: u64,
    length: u64,
    name: String,
    size: u64,
    sha256: String,
    rel_path: Option<String>,
    dest_path: Option<String>,
    parent_under_load: bool,
) -> Result<ChildUploadBeginGrant> {
    begin_child_upload_stripe_inner(
        session_id,
        transfer_id,
        stripe_id,
        stripe_index,
        stripe_count,
        offset,
        length,
        name,
        size,
        sha256,
        rel_path,
        dest_path,
        parent_under_load,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn begin_child_upload_stripe_inner(
    session_id: meshharbor_id::ObjectId,
    transfer_id: String,
    stripe_id: String,
    stripe_index: u8,
    stripe_count: u8,
    offset: u64,
    length: u64,
    name: String,
    size: u64,
    sha256: String,
    rel_path: Option<String>,
    dest_path: Option<String>,
    parent_under_load: bool,
    resume_stripe_progress: bool,
) -> Result<ChildUploadBeginGrant> {
    if transfer_id.is_empty()
        || transfer_id.len() > 128
        || transfer_id.chars().any(char::is_control)
        || stripe_id.is_empty()
        || stripe_id.len() > 160
        || stripe_id.chars().any(char::is_control)
    {
        return Err(anyhow!("invalid child upload transfer_id or stripe_id"));
    }
    if !(1..=MAX_UPLOAD_CHILD_STRIPES).contains(&stripe_count) || stripe_index >= stripe_count {
        return Err(anyhow!(
            "invalid child upload stripe configuration ({stripe_index}/{stripe_count})"
        ));
    }
    if size > MAX_TRANSFER_BYTES {
        return Err(anyhow!(
            "upload size {size} exceeds the {MAX_TRANSFER_BYTES} B limit"
        ));
    }
    let sha256_norm = sha256.trim().to_ascii_lowercase();
    if sha256_norm.len() != 64 || !sha256_norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("upload requires a valid 64-character hex SHA-256"));
    }
    if offset.checked_add(length).is_none_or(|end| end > size) {
        return Err(anyhow!(
            "stripe range [{offset}, + {length}) exceeds declared file size {size}"
        ));
    }
    if size > 0 && length == 0 {
        return Err(anyhow!("non-empty upload cannot have a zero-length stripe"));
    }

    let key = (session_id, transfer_id.clone());
    if is_session_child_uploads_revoked(session_id) {
        return Err(anyhow!("child uploads for session {session_id} were revoked"));
    }
    // Opportunistically reap abandoned child upload sessions idle past TTL.
    let _ = sweep_stale_child_uploads(CHILD_UPLOAD_STALE_TTL).await;
    let session_arc = {
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if is_session_child_uploads_revoked(session_id) {
            return Err(anyhow!("child uploads for session {session_id} were revoked"));
        }
        if let Some(existing) = sessions.get(&key) {
            existing.clone()
        } else if let Some(old_key) = {
            // Decouple X14 striped uploads from transient WebRTC parent `session_id`:
            // if a prior active upload matches `(transfer_id, name, size, sha256, stripe_count,
            // rel_path, dest_path)` under an older `session_id`, seamlessly rebind it to the
            // new `session_id` without losing any completed or checkpointed stripes!
            let mut matched_key = None;
            for (k, arc) in sessions.iter() {
                if k.1 == transfer_id
                    && let Ok(s) = arc.try_lock()
                    && !s.expired
                    && !s.committed
                    && !s.committing
                    && s.name == name
                    && s.expected_size == size
                    && s.expected_sha256 == sha256_norm
                    && s.stripe_count == stripe_count
                    && s.rel_path == rel_path
                    && s.dest_path == dest_path
                {
                    matched_key = Some(k.clone());
                    break;
                }
            }
            matched_key
        } {
            let rebound = sessions.remove(&old_key).expect("matched old X14 session");
            sessions.insert(key.clone(), rebound.clone());
            rebound
        } else {
            let who = FsAs::now();
            let who_for_init = who.clone();
            let name_for_init = name.clone();
            let rel_for_init = rel_path.clone();
            let dest_for_init = dest_path.clone();
            let tid_for_init = transfer_id.clone();
            let (final_parent_dir, filename, reserved_final_path, temp_path, locked_paths, file) =
                who.run(move || {
                    let (final_parent_dir, filename) = validate_and_resolve_child_upload_dir_here(
                        &who_for_init,
                        &name_for_init,
                        rel_for_init.as_deref(),
                        dest_for_init.as_deref(),
                    )?;
                    let requested_target_path = final_parent_dir.join(&filename);
                    if let Ok(meta) = std::fs::symlink_metadata(&requested_target_path)
                        && meta.file_type().is_symlink()
                    {
                        return Err(anyhow!(
                            "upload target path is a symlink: {}",
                            requested_target_path.display()
                        ));
                    }
                    let reserved_final_path = unique_path_no_symlink(&final_parent_dir, &filename)?;

                    // Check available disk space BEFORE creating temporary file.
                    let free_bytes = available_disk_bytes(&final_parent_dir)?;
                    if free_bytes < size {
                        return Err(anyhow!(
                            "insufficient disk space in {}: need {} bytes, available {} bytes",
                            final_parent_dir.display(),
                            size,
                            free_bytes
                        ));
                    }

                    // Claim exclusive lock on target path(s).
                    let mut locked_paths = vec![requested_target_path.clone()];
                    if reserved_final_path != requested_target_path {
                        locked_paths.push(reserved_final_path.clone());
                    }
                    {
                        let mut active = ACTIVE_UPLOAD_TARGET_PATHS
                            .lock()
                            .map_err(|_| anyhow!("active upload target lock poisoned"))?;
                        for p in &locked_paths {
                            if active.contains(p) {
                                return Err(anyhow!(
                                    "another upload to target path {} is already active",
                                    p.display()
                                ));
                            }
                        }
                        for p in &locked_paths {
                            active.insert(p.clone());
                        }
                    }

                    let temp_nonce: u64 = rand::random();
                    let temp_name = format!(
                        ".meshharbor-x14-upload-{}-{}-{temp_nonce:016x}.part",
                        session_id.to_hex(),
                        sanitize_filename(&tid_for_init)
                    );
                    let temp_path = final_parent_dir.join(temp_name);
                    if std::fs::symlink_metadata(&temp_path).is_ok() {
                        if let Ok(mut active) = ACTIVE_UPLOAD_TARGET_PATHS.lock() {
                            for p in &locked_paths {
                                active.remove(p);
                            }
                        }
                        return Err(anyhow!(
                            "temporary upload file already exists: {}",
                            temp_path.display()
                        ));
                    }

                    let mut open_opts = std::fs::OpenOptions::new();
                    open_opts.read(true).write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        open_opts.custom_flags(libc::O_NOFOLLOW);
                    }
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::OpenOptionsExt;
                        const GENERIC_READ: u32 = 0x8000_0000;
                        const GENERIC_WRITE: u32 = 0x4000_0000;
                        const DELETE: u32 = 0x0001_0000;
                        open_opts.access_mode(GENERIC_READ | GENERIC_WRITE | DELETE);
                    }
                    let file = match open_opts.open(&temp_path) {
                        Ok(f) => f,
                        Err(e) => {
                            if let Ok(mut active) = ACTIVE_UPLOAD_TARGET_PATHS.lock() {
                                for p in &locked_paths {
                                    active.remove(p);
                                }
                            }
                            return Err(anyhow::Error::from(e)
                                .context(format!("creating temp file {}", temp_path.display())));
                        }
                    };
                    let final_parent_for_reg = final_parent_dir.clone();
                    if dest_for_init.as_deref().is_some_and(|p| !p.is_empty()) {
                        register_custom_partial_root(&final_parent_for_reg);
                    }
                    Ok((
                        final_parent_dir,
                        filename,
                        reserved_final_path,
                        temp_path,
                        locked_paths,
                        file,
                    ))
                })
                .await?;

            let created = Arc::new(tokio::sync::Mutex::new(ChildUploadSession {
                name: name.clone(),
                expected_size: size,
                expected_sha256: sha256_norm.clone(),
                stripe_count,
                rel_path: rel_path.clone(),
                dest_path: dest_path.clone(),
                final_parent_dir,
                filename,
                reserved_final_path,
                temp_path,
                locked_paths,
                file: Some(Arc::new(file)),
                stripes: std::collections::HashMap::new(),
                retired_stripes: std::collections::HashSet::new(),
                stripe_checkpoints: std::collections::HashMap::new(),
                total_received: 0,
                active_writes: 0,
                committing: false,
                committed: false,
                expired: false,
                temp_removed: false,
                aborted: Arc::new(AtomicBool::new(false)),
                last_activity: std::time::Instant::now(),
                io_rwlock: Arc::new(tokio::sync::RwLock::new(())),
                who: who.clone(),
                _active_guard: ActiveTransferGuard::new(),
            }));
            // Re-check revocation AFTER async disk setup BEFORE inserting so
            // a revoke that landed during setup immediately cleans up and rejects.
            if is_session_child_uploads_revoked(session_id) {
                let mut s = created.lock().await;
                s.cleanup_async().await;
                return Err(anyhow!("child uploads for session {session_id} were revoked"));
            }
            sessions.insert(key.clone(), created.clone());
            // Self-rearming activity-based expiry watchdog: sleeps for the
            // remaining idle duration from `last_activity` (or backs off 5s
            // while an active write/commit is running so it never busy-loops).
            let watch_key = key.clone();
            tokio::spawn(async move {
                loop {
                    let wait = {
                        let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
                        let Some(arc) = sessions.get(&watch_key).cloned() else {
                            break;
                        };
                        drop(sessions);
                        let sess = arc.lock().await;
                        if sess.committed || sess.expired {
                            break;
                        }
                        if sess.active_writes > 0 || sess.committing {
                            std::time::Duration::from_secs(5)
                        } else {
                            CHILD_UPLOAD_STALE_TTL.saturating_sub(sess.last_activity.elapsed())
                        }
                    };
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                    let _ = sweep_stale_child_uploads(CHILD_UPLOAD_STALE_TTL).await;
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            });
            created
        }
    };

    // First lock pass: check if superseding an existing stripe for the same
    // `(stripe_index, offset, length)`, retire it, and drain all in-flight I/O
    // via `io_rwlock.write()` BEFORE registering the replacement stripe.
    let mut sess = session_arc.lock().await;
    if sess.expired || sess.committed || sess.committing {
        return Err(anyhow!("child upload {} is no longer active", transfer_id));
    }
    if sess.name != name
        || sess.expected_size != size
        || sess.expected_sha256 != sha256_norm
        || sess.stripe_count != stripe_count
        || sess.rel_path != rel_path
        || sess.dest_path != dest_path
    {
        sess.expired = true;
        sess.aborted.store(true, Ordering::Release);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        return Err(anyhow!(
            "child upload stripe metadata mismatch for transfer {}",
            transfer_id
        ));
    }
    if sess.stripes.contains_key(&stripe_id) || sess.retired_stripes.contains(&stripe_id) {
        sess.expired = true;
        sess.aborted.store(true, Ordering::Release);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        return Err(anyhow!(
            "duplicate child upload stripe {} (index {})",
            stripe_id,
            stripe_index
        ));
    }
    let mut resumed_written: u64 = 0;
    let retry_superseded_key = sess
        .stripes
        .iter()
        .find(|(_, s)| s.stripe_index == stripe_index && s.offset == offset && s.length == length)
        .map(|(k, _)| k.clone());
    if let Some(old_id) = retry_superseded_key
        && let Some(removed) = sess.stripes.remove(&old_id)
    {
        if resume_stripe_progress {
            resumed_written = removed.written_bytes.min(length);
            sess.stripe_checkpoints.insert(stripe_index, resumed_written);
        } else {
            sess.total_received = sess.total_received.saturating_sub(removed.written_bytes);
            sess.stripe_checkpoints.remove(&stripe_index);
        }
        sess.retired_stripes.insert(old_id);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _drain = io_rwlock.write().await;
        sess = session_arc.lock().await;
        if sess.expired || sess.committed || sess.committing {
            return Err(anyhow!("child upload {} ended during stripe drain", transfer_id));
        }
    } else if resume_stripe_progress
        && let Some(&ckpt) = sess.stripe_checkpoints.get(&stripe_index)
    {
        resumed_written = ckpt.min(length);
    }
    if sess
        .stripes
        .values()
        .any(|s| s.stripe_index == stripe_index)
    {
        sess.expired = true;
        sess.aborted.store(true, Ordering::Release);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        return Err(anyhow!(
            "duplicate child upload stripe {} (index {})",
            stripe_id,
            stripe_index
        ));
    }
    let new_end = offset + length;
    for existing in sess.stripes.values() {
        let existing_end = existing.offset + existing.length;
        if offset < existing_end && existing.offset < new_end {
            sess.expired = true;
            sess.aborted.store(true, Ordering::Release);
            let io_rwlock = sess.io_rwlock.clone();
            drop(sess);
            let _drain = io_rwlock.write().await;
            let mut sess = session_arc.lock().await;
            sess.cleanup_async().await;
            drop(sess);
            let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
            if sessions
                .get(&key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
            {
                sessions.remove(&key);
            }
            return Err(anyhow!(
                "overlapping child upload stripe range [{offset}, {new_end})"
            ));
        }
    }

    let initial_window = if is_test_fixed_max_credit_enabled() {
        UPLOAD_CREDIT_MAX_BYTES
    } else if parent_under_load {
        UPLOAD_CREDIT_MIN_BYTES
    } else {
        UPLOAD_CREDIT_INITIAL_BYTES
    };
    let rem_len = length.saturating_sub(resumed_written);
    let credit_bytes = rem_len.min(initial_window);
    sess.last_activity = std::time::Instant::now();
    sess.stripes.insert(
        stripe_id.clone(),
        ChildUploadStripeState {
            stripe_index,
            offset,
            length,
            received: resumed_written,
            written_bytes: resumed_written,
            last_credit_acked: resumed_written,
            credit_window: initial_window,
            allowed_bytes: resumed_written.saturating_add(credit_bytes),
            window_halvings: 0,
            eof_seen: false,
        },
    );

    Ok(ChildUploadBeginGrant {
        transfer_id,
        stripe_id,
        acked_bytes: resumed_written,
        credit_bytes,
        chunk_bytes: UPLOAD_CREDIT_CHUNK_BYTES,
        window_halvings: 0,
    })
}

pub async fn write_child_upload_chunk(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
    stripe_id: &str,
    data: &[u8],
    parent_under_load: bool,
) -> Result<Option<ChildUploadCreditReplenish>> {
    if data.is_empty() {
        return Ok(None);
    }
    let key = (session_id, transfer_id.to_string());
    let session_arc = {
        let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        sessions
            .get(&key)
            .cloned()
            .ok_or_else(|| anyhow!("no active child upload for transfer {}", transfer_id))?
    };

    let io_rwlock = {
        let sess = session_arc.lock().await;
        sess.io_rwlock.clone()
    };
    let _io_guard = io_rwlock.read().await;

    let chunk_len = data.len() as u64;
    let (write_offset, stripe_len, file_arc, who) = {
        let mut sess = session_arc.lock().await;
        if sess.expired || sess.committed || sess.committing || sess.aborted.load(Ordering::Acquire) {
            return Err(anyhow!("retired child upload stripe {}", stripe_id));
        }
        let check_res = {
            if sess.retired_stripes.contains(stripe_id) {
                return Err(anyhow!("retired child upload stripe {}", stripe_id));
            }
            let Some(stripe) = sess.stripes.get_mut(stripe_id) else {
                return Err(anyhow!("unknown child upload stripe {}", stripe_id));
            };
            if stripe.eof_seen {
                Err(anyhow!("received chunk after stripe EOF"))
            } else {
                let next_received = stripe.received.saturating_add(chunk_len);
                if next_received > stripe.length {
                    Err(anyhow!(
                        "stripe {} overflow: received {} > expected {}",
                        stripe_id,
                        next_received,
                        stripe.length
                    ))
                } else if next_received > stripe.allowed_bytes {
                    Err(anyhow!(
                        "stripe {} exceeded receiver credit window ({} > {})",
                        stripe_id,
                        next_received,
                        stripe.allowed_bytes
                    ))
                } else {
                    let write_offset = stripe.offset + stripe.received;
                    stripe.received = next_received;
                    Ok((write_offset, stripe.length))
                }
            }
        };
        let (write_offset, stripe_len) = match check_res {
            Ok(v) => v,
            Err(err) => {
                // Release shared read guard, acquire exclusive `io_rwlock.write()`
                // drain before cleanup, and remove `&key` ONLY if pointer-equal!
                sess.expired = true;
                sess.aborted.store(true, Ordering::Release);
                drop(sess);
                drop(_io_guard);
                let _io_drain = io_rwlock.write().await;
                let mut sess = session_arc.lock().await;
                sess.cleanup_async().await;
                drop(sess);
                let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
                if sessions
                    .get(&key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
                {
                    sessions.remove(&key);
                }
                return Err(err);
            }
        };
        let Some(file_arc) = sess.file.clone() else {
            return Err(anyhow!("child upload temp file already closed"));
        };
        let who = sess.who.clone();
        sess.active_writes = sess.active_writes.saturating_add(1);
        sess.last_activity = std::time::Instant::now();
        (write_offset, stripe_len, file_arc, who)
    };

    let chunk_vec = data.to_vec();
    let write_res = who
        .run(move || {
            let t0 = std::time::Instant::now();
            write_all_at_blocking(&file_arc, &chunk_vec, write_offset)
                .context("writing child upload stripe chunk")?;
            Ok(t0.elapsed())
        })
        .await;

    let mut sess = session_arc.lock().await;
    sess.active_writes = sess.active_writes.saturating_sub(1);
    sess.last_activity = std::time::Instant::now();
    // Check retirement/expiry FIRST so a failing late write on a retired stripe
    // can NEVER trigger transfer-wide cleanup of active sibling stripes!
    if sess.retired_stripes.contains(stripe_id)
        || sess.expired
        || sess.committed
        || sess.committing
    {
        return Err(anyhow!("retired child upload stripe {}", stripe_id));
    }
    let write_elapsed = match write_res {
        Ok(elapsed) => elapsed,
        Err(e) => {
            sess.expired = true;
            sess.aborted.store(true, Ordering::Release);
            drop(sess);
            drop(_io_guard);
            let _io_drain = io_rwlock.write().await;
            let mut sess = session_arc.lock().await;
            sess.cleanup_async().await;
            drop(sess);
            let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
            if sessions
                .get(&key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
            {
                sessions.remove(&key);
            }
            return Err(e);
        }
    };
    if sess.file.is_none() {
        return Err(anyhow!("child upload aborted during chunk write"));
    }
    let Some(stripe) = sess.stripes.get_mut(stripe_id) else {
        return Err(anyhow!("unknown child upload stripe {}", stripe_id));
    };
    stripe.written_bytes = stripe.written_bytes.saturating_add(chunk_len);
    let written = stripe.written_bytes;
    let unacked = written.saturating_sub(stripe.last_credit_acked);
    let threshold =
        (stripe.credit_window / 4).clamp(UPLOAD_CREDIT_CHUNK_BYTES, UPLOAD_CREDIT_REPLENISH_BYTES);
    let need_replenish = written < stripe_len && (unacked >= threshold || written == stripe.allowed_bytes);
    let replenish_out = if need_replenish {
        let (next_window, pace_delay) = if is_test_fixed_max_credit_enabled() {
            (UPLOAD_CREDIT_MAX_BYTES, std::time::Duration::ZERO)
        } else {
            compute_next_upload_credit_window(
                stripe.credit_window,
                write_elapsed,
                parent_under_load,
            )
        };
        if next_window < stripe.credit_window {
            stripe.window_halvings = stripe.window_halvings.saturating_add(1);
        }
        stripe.credit_window = next_window;
        stripe.last_credit_acked = written;
        let credit_bytes = (stripe_len - written).min(stripe.credit_window);
        stripe.allowed_bytes = stripe.allowed_bytes.max(written + credit_bytes);
        Some(ChildUploadCreditReplenish {
            transfer_id: transfer_id.to_string(),
            stripe_id: stripe_id.to_string(),
            acked_bytes: written,
            credit_bytes,
            chunk_bytes: UPLOAD_CREDIT_CHUNK_BYTES,
            pace_delay,
            window_halvings: stripe.window_halvings,
        })
    } else {
        None
    };
    sess.total_received = sess.total_received.saturating_add(chunk_len);
    sess.last_activity = std::time::Instant::now();
    Ok(replenish_out)
}

pub async fn finish_child_upload_stripe(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
    stripe_id: &str,
    reported_bytes: u64,
) -> Result<ChildUploadEofOutcome> {
    let key = (session_id, transfer_id.to_string());
    let session_arc = {
        let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        sessions
            .get(&key)
            .cloned()
            .ok_or_else(|| anyhow!("no active child upload for transfer {}", transfer_id))?
    };

    let mut sess = session_arc.lock().await;
    if sess.expired || sess.committed || sess.committing || sess.aborted.load(Ordering::Acquire) {
        return Err(anyhow!(
            "child upload {} already committing, finished, or expired",
            transfer_id
        ));
    }
    let abort_err: Option<anyhow::Error> = {
        if sess.retired_stripes.contains(stripe_id) {
            return Err(anyhow!("retired child upload stripe {}", stripe_id));
        }
        let Some(stripe) = sess.stripes.get_mut(stripe_id) else {
            return Err(anyhow!("unknown child upload stripe {}", stripe_id));
        };
        if stripe.eof_seen {
            return Err(anyhow!("duplicate EOF for child upload stripe {}", stripe_id));
        }
        if stripe.received != stripe.length
            || stripe.written_bytes != stripe.length
            || reported_bytes != stripe.length
        {
            Some(anyhow!(
                "child upload stripe {} incomplete at EOF ({}/{}/{}/{})",
                stripe_id,
                stripe.received,
                stripe.written_bytes,
                reported_bytes,
                stripe.length
            ))
        } else {
            stripe.eof_seen = true;
            None
        }
    };
    if let Some(err) = abort_err {
        sess.expired = true;
        sess.aborted.store(true, Ordering::Release);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _io_drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        return Err(err);
    }

    let all_done = sess.stripes.len() == usize::from(sess.stripe_count)
        && sess.stripes.values().all(|s| s.eof_seen);
    if !all_done {
        return Ok(ChildUploadEofOutcome::StripeWaiting {
            transfer_id: transfer_id.to_string(),
            stripe_id: stripe_id.to_string(),
            bytes: reported_bytes,
        });
    }

    // Verify stripes form a complete contiguous cover of [0, expected_size).
    let mut ranges: Vec<(u64, u64)> = sess
        .stripes
        .values()
        .map(|s| (s.offset, s.length))
        .collect();
    ranges.sort_by_key(|r| r.0);
    let mut cursor = 0u64;
    let mut cover_err: Option<anyhow::Error> = None;
    for (off, len) in ranges {
        if off != cursor {
            cover_err = Some(anyhow!(
                "child upload stripes have gap or overlap at offset {off} (expected {cursor})"
            ));
            break;
        }
        cursor = cursor.saturating_add(len);
    }
    if cover_err.is_none()
        && (cursor != sess.expected_size || sess.total_received != sess.expected_size)
    {
        cover_err = Some(anyhow!(
            "child upload total bytes {} does not match declared size {}",
            cursor,
            sess.expected_size
        ));
    }
    if let Some(err) = cover_err {
        sess.expired = true;
        sess.aborted.store(true, Ordering::Release);
        let io_rwlock = sess.io_rwlock.clone();
        drop(sess);
        let _io_drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        return Err(err);
    }

    // Drain ALL in-flight stripe I/O via exclusive `io_rwlock.write()` BEFORE
    // hashing or publishing so no stale positioned write can race commit.
    // Keep `key` in `CHILD_UPLOAD_SESSIONS` until publication completes (or
    // fails) so a concurrent revoke/abort finds this pending publication, flips
    // `aborted`, and waits for `_io_drain` before teardown returns.
    let io_rwlock = sess.io_rwlock.clone();
    drop(sess);
    let _io_drain = io_rwlock.write().await;
    let (
        file,
        expected_size,
        expected_sha256,
        temp_path,
        final_parent_dir,
        filename,
        reserved_final_path,
        who,
        aborted,
        receipt_name,
        receipt_rel_path,
        receipt_dest_path,
    ) = {
        let mut sess = session_arc.lock().await;
        if sess.expired || sess.committed || sess.committing || sess.aborted.load(Ordering::Acquire)
        {
            return Err(anyhow!(
                "child upload {} already finished or expired",
                transfer_id
            ));
        }
        sess.committing = true;
        let file = sess
            .file
            .take()
            .ok_or_else(|| anyhow!("child upload temp file missing"))?;
        (
            file,
            sess.expected_size,
            sess.expected_sha256.clone(),
            sess.temp_path.clone(),
            sess.final_parent_dir.clone(),
            sess.filename.clone(),
            sess.reserved_final_path.clone(),
            sess.who.clone(),
            sess.aborted.clone(),
            sess.name.clone(),
            sess.rel_path.clone(),
            sess.dest_path.clone(),
        )
    };
    let tid_for_pub = transfer_id.to_string();

    let commit_result = who
        .run(move || {
            use std::io::{Read, Seek, SeekFrom, Write};
            (&*file).flush().context("flushing upload temp file")?;
            file.sync_all().context("syncing upload temp file")?;
            #[cfg(unix)]
            let expected_inode: Option<(u64, u64)> = {
                use std::os::unix::fs::MetadataExt;
                let fm = file
                    .metadata()
                    .context("fstat upload temp file before SHA-256")?;
                if !fm.is_file() {
                    return Err(anyhow!("upload temp handle is not a regular file"));
                }
                Some((fm.dev(), fm.ino()))
            };
            #[cfg(windows)]
            let expected_inode: Option<(u64, u64)> = Some(windows_file_volume_index(&file)?);
            #[cfg(not(any(unix, windows)))]
            let expected_inode: Option<(u64, u64)> = None;
            (&*file)
                .seek(SeekFrom::Start(0))
                .context("seeking upload temp file for SHA-256 verification")?;

            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            let mut buf = vec![0u8; 64 * 1024];
            let mut hashed = 0u64;
            loop {
                let n = (&*file)
                    .read(&mut buf)
                    .context("reading upload temp file for SHA-256")?;
                if n == 0 {
                    break;
                }
                hashed = hashed.saturating_add(n as u64);
                if hashed > expected_size {
                    drop(file);
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(anyhow!(
                        "upload temp file exceeded declared size ({hashed} > {expected_size})"
                    ));
                }
                ctx.update(&buf[..n]);
            }
            // Keep `file` OPEN across `publish_staged_no_replace` on BOTH Unix
            // and Windows so the OS can never recycle `expected_inode`!
            if hashed != expected_size {
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                return Err(anyhow!(
                    "upload temp file short read during SHA-256 verification ({hashed}/{expected_size})"
                ));
            }

            let digest = ctx.finish();
            let mut computed_sha256 = String::with_capacity(64);
            for b in digest.as_ref() {
                use std::fmt::Write as _;
                let _ = write!(&mut computed_sha256, "{b:02x}");
            }
            if computed_sha256 != expected_sha256 {
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                return Err(anyhow!(
                    "upload SHA-256 verification failed: expected {expected_sha256}, got {computed_sha256}"
                ));
            }
            if aborted.load(Ordering::Acquire) {
                drop(file);
                let _ = std::fs::remove_file(&temp_path);
                return Err(anyhow!("child upload was aborted before publication"));
            }

            let src_dir = temp_path
                .parent()
                .ok_or_else(|| anyhow!("temp_path has no parent"))?;
            let src_name = temp_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| anyhow!("temp_path has no filename"))?;
            let preferred_leaf = reserved_final_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&filename);
            let pub_res = publish_staged_no_replace(
                src_dir,
                src_name,
                &final_parent_dir,
                &[],
                preferred_leaf,
                &tid_for_pub,
                expected_inode,
                Some(file.as_ref()),
            );
            drop(file);
            let actual_final_path = match pub_res {
                Ok(p) => {
                    #[cfg(windows)]
                    let _ = std::fs::remove_file(&temp_path);
                    p
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(e);
                }
            };

            Ok((actual_final_path, computed_sha256))
        })
        .await;

    let mut sess = session_arc.lock().await;
    sess.committing = false;
    match commit_result {
        Ok((final_path, computed_sha256)) => {
            sess.committed = true;
            sess.temp_removed = true;
            sess.release_locks_and_take_temp();
            // Record committed receipt BEFORE removing from `CHILD_UPLOAD_SESSIONS`
            // so no retry can observe an empty map without a matching receipt.
            record_x14_committed_receipt(
                session_id,
                transfer_id.to_string(),
                final_path.clone(),
                expected_size,
                computed_sha256.clone(),
                receipt_name,
                receipt_rel_path,
                receipt_dest_path,
            );
            drop(sess);
            {
                let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
                if sessions
                    .get(&key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
                {
                    sessions.remove(&key);
                }
            }
            Ok(ChildUploadEofOutcome::Completed {
                transfer_id: transfer_id.to_string(),
                final_path,
                bytes: expected_size,
                sha256: computed_sha256,
            })
        }
        Err(e) => {
            // Do NOT set `sess.temp_removed = true` before cleanup so flush/sync/read
            // failures inside `commit_result` still remove the temp `.part` file!
            sess.expired = true;
            sess.aborted.store(true, Ordering::Release);
            sess.cleanup_async().await;
            drop(sess);
            {
                let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
                if sessions
                    .get(&key)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
                {
                    sessions.remove(&key);
                }
            }
            Err(e)
        }
    }
}

/// Idle TTL for abandoned multi-stripe child upload sessions whose retryable
/// stripes dropped and never returned.
pub const CHILD_UPLOAD_STALE_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// Drop ONLY a single unfinished stripe when its child DataChannel closes
/// unexpectedly, leaving completed stripes and the backing temp file intact so
/// the browser can retry that exact `(stripe_index, offset, length)` on a new
/// child connection. Drains any in-flight positioned writes on the retired
/// stripe before returning so a replacement stripe can never race old I/O.
pub async fn drop_child_upload_stripe(
    session_id: meshharbor_id::ObjectId,
    transfer_id: &str,
    stripe_id: Option<&str>,
) -> bool {
    let Some(stripe_id) = stripe_id else {
        return false;
    };
    let key = (session_id, transfer_id.to_string());
    let session_arc = {
        let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        sessions.get(&key).cloned()
    };
    let Some(session_arc) = session_arc else {
        return false;
    };
    // Retire `stripe_id` first while KEEPING it in `sess.stripes` until AFTER
    // the exclusive `io_rwlock.write()` barrier completes, so a replacement
    // `begin_child_upload_stripe` cannot register and start positioned I/O before
    // this stripe's in-flight writes have fully drained!
    let io_rwlock = {
        let mut sess = session_arc.lock().await;
        match sess.stripes.get(stripe_id) {
            Some(existing) if !existing.eof_seen => {
                sess.retired_stripes.insert(stripe_id.to_string());
                sess.last_activity = std::time::Instant::now();
                sess.io_rwlock.clone()
            }
            _ => return false,
        }
    };
    let _drain = io_rwlock.write().await;
    let mut sess = session_arc.lock().await;
    if let Some(removed) = sess.stripes.remove(stripe_id) {
        sess.total_received = sess.total_received.saturating_sub(removed.written_bytes);
        sess.last_activity = std::time::Instant::now();
        true
    } else {
        false
    }
}

/// Reap abandoned child upload sessions that have been idle for at least `ttl`,
/// deleting their temporary `.part` files and releasing target-path locks.
/// Skips sessions with active positioned writes or in-flight finalization so a
/// healthy slow write is never reaped prematurely.
pub async fn sweep_stale_child_uploads(ttl: std::time::Duration) -> u32 {
    let mut to_cleanup: Vec<Arc<tokio::sync::Mutex<ChildUploadSession>>> = Vec::new();
    {
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        let mut remove_keys = Vec::new();
        for (k, arc) in sessions.iter() {
            if let Ok(mut sess) = arc.try_lock()
                && !sess.committed
                && !sess.expired
                && !sess.committing
                && sess.active_writes == 0
                && sess.last_activity.elapsed() >= ttl
            {
                // Mark expired WHILE still holding BOTH the session lock and
                // registry map ownership so no concurrent activity can revive
                // this session after we select it for removal.
                sess.expired = true;
                sess.aborted.store(true, Ordering::Release);
                remove_keys.push(k.clone());
            }
        }
        for k in remove_keys {
            if let Some(arc) = sessions.remove(&k) {
                to_cleanup.push(arc);
            }
        }
    }
    let mut reaped = 0u32;
    for arc in to_cleanup {
        let io_rwlock = {
            let sess = arc.lock().await;
            sess.io_rwlock.clone()
        };
        let _drain = io_rwlock.write().await;
        let mut sess = arc.lock().await;
        if !sess.committed {
            sess.cleanup_async().await;
            reaped += 1;
        }
    }
    reaped
}

/// Immediately abort a single child upload transfer, signalling any pending
/// publication to abort, draining in-flight I/O or commit, deleting its
/// temporary `.part` file under `who`, and releasing its target-path lock.
pub async fn abort_child_upload(session_id: meshharbor_id::ObjectId, transfer_id: &str) -> bool {
    let key = (session_id, transfer_id.to_string());
    // Keep `key` in `CHILD_UPLOAD_SESSIONS` UNTIL AFTER `io_rwlock.write()`
    // drains any in-flight positioned write or publication, so a concurrent
    // teardown/abort caller ALWAYS sees and awaits the same barrier!
    let existing = CHILD_UPLOAD_SESSIONS.lock().await.get(&key).cloned();
    if let Some(session_arc) = existing {
        let io_rwlock = {
            let mut sess = session_arc.lock().await;
            sess.expired = true;
            sess.aborted.store(true, Ordering::Release);
            sess.io_rwlock.clone()
        };
        let _drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&key)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&key);
        }
        true
    } else {
        false
    }
}

/// Immediately abort all in-flight child uploads for `session_id` (used on
/// `rc:file.child.revoke` and parent session close), draining in-flight I/O
/// and pending publication and deleting all temporary `.part` files under
/// their staged identity before returning.
pub async fn abort_session_child_uploads(session_id: meshharbor_id::ObjectId) -> u32 {
    // Snapshot entries WITHOUT removing them yet so a concurrent `close()` or
    // `revoke_file_children()` caller can NEVER observe an empty map while a
    // publication is still draining under `io_rwlock`!
    let targets: Vec<(ChildUploadKey, Arc<tokio::sync::Mutex<ChildUploadSession>>)> = {
        let sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        sessions
            .iter()
            .filter(|((sid, _), _)| *sid == session_id)
            .map(|(k, arc)| (k.clone(), arc.clone()))
            .collect()
    };
    let mut count = 0u32;
    for (k, session_arc) in targets {
        let io_rwlock = {
            let mut sess = session_arc.lock().await;
            sess.expired = true;
            sess.aborted.store(true, Ordering::Release);
            sess.io_rwlock.clone()
        };
        let _drain = io_rwlock.write().await;
        let mut sess = session_arc.lock().await;
        sess.cleanup_async().await;
        drop(sess);
        let mut sessions = CHILD_UPLOAD_SESSIONS.lock().await;
        if sessions
            .get(&k)
            .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc))
        {
            sessions.remove(&k);
        }
        count = count.saturating_add(1);
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FR-21 P4 — the sentinel must resolve on the AGENT, never in the viewer.
    ///
    /// The viewer used to hardcode `C:\ProgramData\meshharbor\meshharbor-agent\staging`,
    /// which `machine_global_dir()` only resolves to on a host that already
    /// carries the pre-rename tree. Verified broken on a real SYSTEM-mode
    /// Windows host, where that parent does not exist at all.
    #[tokio::test]
    async fn the_staging_sentinel_resolves_on_the_agent_and_never_errors() {
        let listing = list_dir(STAGING_SENTINEL).await;

        #[cfg(target_os = "windows")]
        {
            // Staging is transient, so the contract is "always lands somewhere
            // real": the staging dir when an update is in flight, otherwise the
            // machine-global root. Never an error, or the button is useless
            // except during the seconds an update is running.
            let listing = listing.expect("the sentinel must always resolve on Windows");
            let root = crate::appdirs::machine_global_dir();
            let root_s = root.to_string_lossy().to_lowercase();
            let got = listing.path.to_lowercase();
            assert!(
                got.contains(root_s.trim_start_matches(r"\\?\")),
                "resolved {got} is outside the machine-global root {root_s}"
            );
            // And it must NOT be the literal the viewer used to hold.
            assert!(
                !got.contains("meshharbor-agent") || root_s.contains("meshharbor-agent"),
                "resolved {got} used the pre-rename segment on a host whose root is {root_s}"
            );
        }

        #[cfg(not(target_os = "windows"))]
        {
            // No single staging root off Windows — saying so beats inventing a
            // path that would be wrong in a new way.
            //
            // Matched rather than `expect_err`: that would require
            // `DirListing: Debug`, which it does not implement. The arm compiles
            // only on Linux/macOS, so the mistake was invisible locally on
            // Windows and CI is what caught it.
            let msg = match listing {
                Ok(l) => panic!("non-Windows hosts have no staging root, got {}", l.path),
                Err(e) => e.to_string(),
            };
            assert!(
                msg.contains("no single staging root"),
                "unhelpful error: {msg}"
            );
        }
    }

    #[test]
    fn the_sentinel_is_not_a_path_anything_could_canonicalise() {
        // If this ever became a real path the viewer could send, the resolver
        // arm would be dead and the defect would come back silently.
        assert!(STAGING_SENTINEL.starts_with('<') && STAGING_SENTINEL.ends_with('>'));
        assert!(!STAGING_SENTINEL.contains(char::from(92)));
        assert!(!STAGING_SENTINEL.contains('/'));
    }

    /// Serializes every test that mutates the process-global HOME /
    /// USERPROFILE (`begin()` resolves the Downloads dir through them, and
    /// tests run in parallel threads). Without this the mutations race:
    /// `round_trip_begin_chunk_end` resolved its destination inside
    /// `concurrent_upload_and_download…`'s hijacked HOME and failed on the
    /// final rename (flake observed 2026-08-14 under full-suite
    /// parallelism). tokio Mutex, not std: the guard is held across the
    /// tests' awaits by design.
    static HOME_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A folder THIS writer may use: the temp dir for an ordinary test
    /// runner; inside the active home for a privileged one (a root CI
    /// container), where the profile rule would refuse the temp dir.
    fn scratch_drop_dir(tag: &str) -> PathBuf {
        let w = writer_context();
        let base = if w.privileged {
            PathBuf::from(w.active_home.expect("a privileged test runner has a home"))
        } else {
            std::env::temp_dir()
        };
        base.join(format!("meshharbor-files-dir-{tag}-{}", std::process::id()))
    }

    /// Where an upload with no `dest_path` lands for the length of a test:
    /// a scratch drop folder, set as the process-wide `files_dir` (the
    /// production override `download_dir()` answers first), and put back to
    /// unset when the guard drops, a failed assertion included. Hold
    /// `FILES_DIR_TEST_LOCK` while it lives.
    ///
    /// ⚠️ Never a HOME/USERPROFILE redirect: on Windows the default ladder
    /// resolves the Downloads known folder and ignores both, so those tests
    /// wrote into the developer's REAL Downloads (452 `upload (N).txt` had
    /// piled up there by 2026-09-26), and rewriting USERPROFILE mid-run
    /// raced `win_identity`'s test, which reads it.
    struct ScratchDrops(PathBuf);

    impl ScratchDrops {
        fn new(tag: &str) -> Self {
            let dir = scratch_drop_dir(tag);
            let _ = std::fs::remove_dir_all(&dir);
            set_files_dir(Some(dir.to_string_lossy().into_owned()));
            Self(dir)
        }
    }

    impl Drop for ScratchDrops {
        fn drop(&mut self) {
            set_files_dir(None);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// FR-84 D4 — the USE-time gate. A configured folder that passes is where
    /// the drop lands (created on first use); one the validator refuses —
    /// here a system root, the case a hand-edited config or the desktop's
    /// direct-file fallback can produce with no daemon to say no — falls back
    /// to the default ladder, per transfer, and the status answer names the
    /// folder a drop would really use. Unset = today's ladder.
    #[test]
    fn configured_files_dir_is_used_when_valid_and_ignored_when_not() {
        let _lock = FILES_DIR_TEST_LOCK.blocking_lock();
        let _home = HOME_ENV_LOCK.blocking_lock();
        set_files_dir(None);
        let default = default_download_dir(false).unwrap();
        let default_s = default.to_string_lossy().into_owned();
        assert_eq!(download_dir().unwrap(), default, "unset = the ladder");
        assert_eq!(
            refresh_effective_files_dir().as_deref(),
            Some(default_s.as_str())
        );

        let dir = scratch_drop_dir("use");
        let _ = std::fs::remove_dir_all(&dir);
        let spelled = dir.to_string_lossy().into_owned();
        set_files_dir(Some(format!("  {spelled}  ")));
        assert_eq!(
            configured_files_dir().as_deref(),
            Some(spelled.as_str()),
            "trimmed"
        );
        // Before the first drop the folder does not exist, and the status
        // still names it: the drop creates it. Looking created nothing.
        assert_eq!(
            refresh_effective_files_dir().as_deref(),
            Some(spelled.as_str())
        );
        assert!(!dir.exists(), "the status answer creates nothing");
        assert_eq!(download_dir().unwrap(), dir);
        assert!(dir.is_dir(), "created on first use");

        let bad = if cfg!(windows) {
            r"C:\Windows\Temp\meshharbor-drops"
        } else {
            "/usr/meshharbor-drops"
        };
        set_files_dir(Some(bad.to_string()));
        assert_eq!(
            download_dir().unwrap(),
            default,
            "a refused value never wins over the ladder"
        );
        assert_eq!(
            refresh_effective_files_dir().as_deref(),
            Some(default_s.as_str()),
            "status reports where a drop would really land"
        );
        assert!(
            !std::path::Path::new(bad).exists(),
            "a refused folder is never created"
        );

        set_files_dir(Some("   ".into()));
        assert_eq!(configured_files_dir(), None, "blank = unset");
        assert_eq!(download_dir().unwrap(), default);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// FR-84 D4 — a value that passed when it was set and fails now (here the
    /// folder was replaced by a file; a user switch or a new link are the
    /// field versions). The drop does not fail and does not follow the stale
    /// value: it lands in the default folder, and the status says so.
    #[test]
    fn a_files_dir_that_became_invalid_falls_back_at_use_time() {
        let _lock = FILES_DIR_TEST_LOCK.blocking_lock();
        let _home = HOME_ENV_LOCK.blocking_lock();
        let dir = scratch_drop_dir("stale");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&dir);
        let spelled = dir.to_string_lossy().into_owned();
        validate_files_dir_setting(&spelled).expect("accepted at set time");
        set_files_dir(Some(spelled.clone()));
        assert_eq!(download_dir().unwrap(), dir);

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"not a folder any more").unwrap();
        let default = default_download_dir(false).unwrap();
        assert_eq!(
            download_dir().unwrap(),
            default,
            "the drop falls back instead of failing"
        );
        assert_eq!(
            refresh_effective_files_dir(),
            Some(default.to_string_lossy().into_owned()),
            "and the status answer follows"
        );
        assert!(
            validate_files_dir_setting(&spelled).is_err(),
            "the set-time gate would refuse it now too"
        );
        set_files_dir(None);
        let _ = std::fs::remove_file(&dir);
    }

    /// FR-84 D4 — the status read never computes: it answers from the cache
    /// (a disk or share lookup on the LocalAPI's async dispatch would stall
    /// every client), and an answer for an OLD value never overwrites the
    /// answer for the current one.
    #[test]
    fn effective_files_dir_answers_from_the_cache() {
        let _lock = FILES_DIR_TEST_LOCK.blocking_lock();
        let _home = HOME_ENV_LOCK.blocking_lock();
        let dir = scratch_drop_dir("cache");
        let spelled = dir.to_string_lossy().into_owned();
        set_files_dir(Some(spelled.clone()));
        assert_eq!(
            refresh_effective_files_dir().as_deref(),
            Some(spelled.as_str())
        );
        // Fresh ⇒ served from the cache, the same answer.
        assert_eq!(effective_files_dir().as_deref(), Some(spelled.as_str()));
        // A stale generation's late result is dropped on the floor.
        {
            let mut c = EFFECTIVE_FILES_DIR
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            c.generation += 1; // as if a newer value's answer had landed
        }
        refresh_effective_files_dir(); // computed for the (now older) current generation
        let c = EFFECTIVE_FILES_DIR
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            c.generation,
            FILES_DIR_GEN.load(Ordering::Acquire) + 1,
            "an older generation must not replace a newer one"
        );
        drop(c);
        // Put the cache back in step for whoever runs next.
        {
            let mut c = EFFECTIVE_FILES_DIR
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            c.generation = FILES_DIR_GEN.load(Ordering::Acquire);
            c.computed_at = None;
        }
        set_files_dir(None);
    }

    #[test]
    fn writer_context_describes_this_process() {
        let w = writer_context();
        assert!(w.active_home.is_some(), "a test runner has a home: {w:?}");
        #[cfg(target_os = "windows")]
        assert_eq!(w.privileged, crate::win_identity::process_is_local_system());
        #[cfg(unix)]
        assert_eq!(w.privileged, unsafe { libc::geteuid() } == 0);
    }

    #[test]
    fn path_addressed_verbs_follow_the_browse_flag() {
        // the process-global flag is left alone: other tests read it concurrently
        assert_eq!(path_addressed_allowed_with(false), Err(BROWSE_DISABLED));
        assert_eq!(admissible_dest_path_with(false, Some("/tmp")), None);
        assert_eq!(admissible_dest_path_with(false, Some("../")), None);
        assert_eq!(path_addressed_allowed_with(true), Ok(()));
        assert_eq!(
            admissible_dest_path_with(true, Some("../")),
            None,
            "a relative dest_path is never honoured"
        );
        assert_eq!(admissible_dest_path_with(true, Some("")), None);
        assert_eq!(admissible_dest_path_with(true, None), None);
        #[cfg(windows)]
        assert_eq!(
            admissible_dest_path_with(true, Some(r"C:\Users\x")),
            Some(r"C:\Users\x")
        );
        #[cfg(not(windows))]
        assert_eq!(admissible_dest_path_with(true, Some("/tmp")), Some("/tmp"));
    }

    #[test]
    fn sanitize_strips_path_components() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Windows\\System32\\a.txt"), "a.txt");
        assert_eq!(sanitize_filename("normal.pdf"), "normal.pdf");
    }

    #[test]
    fn sanitize_replaces_unsafe_chars() {
        assert_eq!(
            sanitize_filename("my:weird*file?.txt"),
            "my_weird_file_.txt"
        );
    }

    #[test]
    fn sanitize_empty_input_falls_back() {
        assert_eq!(sanitize_filename(""), "download.bin");
        assert_eq!(sanitize_filename("/"), "download.bin");
        assert_eq!(sanitize_filename("///"), "download.bin");
    }

    #[test]
    fn split_stem_ext_handles_edges() {
        assert_eq!(split_stem_ext("report.pdf"), ("report", "pdf"));
        assert_eq!(split_stem_ext(".hidden"), (".hidden", ""));
        assert_eq!(split_stem_ext("trailing."), ("trailing.", ""));
        assert_eq!(split_stem_ext("noext"), ("noext", ""));
    }

    #[test]
    fn parse_files_begin() {
        let m: FilesIncoming =
            serde_json::from_str(r#"{"t":"files:begin","id":"abc","name":"x.bin","size":100}"#)
                .unwrap();
        match m {
            FilesIncoming::Begin {
                id,
                name,
                size,
                mime,
                ..
            } => {
                assert_eq!(id, "abc");
                assert_eq!(name, "x.bin");
                assert_eq!(size, 100);
                assert_eq!(mime, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_end() {
        let m: FilesIncoming = serde_json::from_str(r#"{"t":"files:end","id":"abc"}"#).unwrap();
        match m {
            FilesIncoming::End { id, .. } => assert_eq!(id, "abc"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_begin_with_dest_path() {
        // Path-targeted upload extension (file-DC v2.2). The browser
        // sends `dest_path` when the operator drops onto the drawer's
        // current dir; the agent uses it as the upload target.
        let m: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:begin","id":"f1","name":"x.bin","size":42,"dest_path":"C:\\Users\\me\\Documents"}"#,
        )
        .unwrap();
        match m {
            FilesIncoming::Begin {
                id,
                name,
                size,
                dest_path,
                rel_path,
                ..
            } => {
                assert_eq!(id, "f1");
                assert_eq!(name, "x.bin");
                assert_eq!(size, 42);
                assert_eq!(dest_path.as_deref(), Some("C:\\Users\\me\\Documents"));
                assert!(rel_path.is_none(), "dest_path doesn't imply rel_path");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_begin_with_dest_path_and_rel_path() {
        // The two extensions stack — folder-drop into an arbitrary
        // host directory.
        let m: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:begin","id":"f1","name":"file.txt","size":42,"rel_path":"MyFolder/sub/file.txt","dest_path":"C:\\Projects"}"#,
        )
        .unwrap();
        match m {
            FilesIncoming::Begin {
                rel_path,
                dest_path,
                ..
            } => {
                assert_eq!(rel_path.as_deref(), Some("MyFolder/sub/file.txt"));
                assert_eq!(dest_path.as_deref(), Some("C:\\Projects"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[tokio::test]
    async fn resolve_dest_path_accepts_existing_dir() {
        let base = scratch_drop_dir(&format!(
            "meshharbor-dest-ok-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let resolved = resolve_dest_path(&base.to_string_lossy())
            .await
            .expect("dir should be accepted");
        // Canonicalisation may add a `\\?\` prefix on Windows; just
        // check the resolved path equals (or canonicalises to) the
        // input.
        assert!(resolved.exists());
        assert!(resolved.is_dir());
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn resolve_dest_path_rejects_file() {
        let base = std::env::temp_dir().join(format!(
            "meshharbor-dest-file-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let f = base.join("not-a-dir.txt");
        tokio::fs::write(&f, b"hi").await.unwrap();
        let res = resolve_dest_path(&f.to_string_lossy()).await;
        assert!(res.is_err(), "regular file should be rejected");
        assert!(
            res.unwrap_err().to_string().contains("not a directory"),
            "error mentions not-a-directory"
        );
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn resolve_dest_path_rejects_globalroot() {
        // Same denylist as validate_outgoing_path. We never get to
        // the metadata check.
        let res = resolve_dest_path(r"\\?\GLOBALROOT\Device\HarddiskVolume2\foo").await;
        assert!(res.is_err());
    }

    /// A temp tree laid out like the agent's own per-user state on this
    /// platform, with a stand-in config holding a marker "secret".
    fn agent_state_fixture(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!(
            "meshharbor-statefixture-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = if cfg!(target_os = "windows") {
            base.join("AppData")
                .join("Roaming")
                .join("meshharbor")
                .join("meshharbor")
        } else if cfg!(target_os = "macos") {
            base.join("Library")
                .join("Application Support")
                .join("live.meshharbor.meshharbor")
        } else {
            base.join(".config").join("meshharbor")
        };
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("config.toml"), AGENT_SECRET_MARKER).unwrap();
        (base, state)
    }

    const AGENT_SECRET_MARKER: &[u8] = b"agent_token = \"marker-7f3a9c\"\n";

    // The agent's own configuration and state — its enrollment token, its
    // SSH host key, its logs — is never a file-transfer source or target,
    // whatever the daemon's privilege: a controller with FILES acts on the
    // person's files, not the daemon's.
    #[test]
    fn the_agents_own_state_is_recognised_in_every_spelling() {
        use std::path::Path;
        #[cfg(target_os = "windows")]
        {
            for p in [
                r"C:\ProgramData\meshharbor\meshharbor\config.toml",
                r"\\?\C:\PROGRAMDATA\MeshHarbor\MESHHARBOR\service-logs\x.log",
                r"C:\Users\u\AppData\Roaming\meshharbor\meshharbor\config\config.toml",
                r"C:\Users\u\AppData\Local\meshharbor\meshharbor\data\desktop\desktop.log",
            ] {
                assert!(agent_state_run(Path::new(p)).is_some(), "{p}");
            }
            for p in [
                r"C:\Users\u\Documents\meshharbor\notes.txt",
                r"C:\ProgramData\Microsoft\x",
                r"C:\Users\u\AppData\Local\Temp\meshharbor-x\y",
            ] {
                assert!(agent_state_run(Path::new(p)).is_none(), "{p}");
            }
        }
        #[cfg(unix)]
        {
            for p in [
                "/etc/meshharbor/config.toml",
                "/private/etc/meshharbor/config.toml",
                "/home/u/.config/meshharbor/config.toml",
                "/root/.local/share/meshharbor/logs/meshharbord.log",
            ] {
                assert!(agent_state_run(Path::new(p)).is_some(), "{p}");
            }
            for p in ["/home/u/Documents/meshharbor/x", "/tmp/meshharbor-x/y"] {
                assert!(agent_state_run(Path::new(p)).is_none(), "{p}");
            }
        }
    }

    #[tokio::test]
    async fn an_upload_never_lands_in_the_agents_own_state() {
        let (base, state) = agent_state_fixture("up");
        let res = resolve_dest_path_for(
            &state.to_string_lossy(),
            &files_dir::Writer::unprivileged(None),
            &files_dir::Rules::from_env(),
        )
        .await;
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            res.is_err(),
            "agent state is never an upload target: {res:?}"
        );
    }

    #[tokio::test]
    async fn the_agents_own_config_is_never_a_download() {
        let (base, state) = agent_state_fixture("down");
        std::fs::write(state.join("config.toml.prev"), AGENT_SECRET_MARKER).unwrap();
        std::fs::create_dir_all(state.join("logs")).unwrap();
        std::fs::write(state.join("logs").join("meshharbord.log"), b"a log line\n").unwrap();
        let path = |p: &std::path::Path| p.to_string_lossy().into_owned();
        let config = FilesHandler::new()
            .begin_outgoing("o1".into(), &path(&state.join("config.toml")))
            .await
            .is_err();
        let prev = FilesHandler::new()
            .begin_outgoing("o2".into(), &path(&state.join("config.toml.prev")))
            .await
            .is_err();
        // Support still works: the drawer lists the agent's folders and a
        // log downloads — only the secret-bearing files are refused.
        let log_ok = FilesHandler::new()
            .begin_outgoing(
                "o3".into(),
                &path(&state.join("logs").join("meshharbord.log")),
            )
            .await
            .is_ok();
        let listing_ok = list_dir(&path(&state)).await.is_ok();
        let _ = std::fs::remove_dir_all(&base);
        assert!(config, "the agent's config is never a download");
        assert!(prev, "nor its .prev sibling");
        assert!(log_ok, "a log is still a download");
        assert!(listing_ok, "the agent's folders are still listed");
    }

    #[tokio::test]
    async fn a_folder_download_leaves_the_agents_secrets_out() {
        let (base, state) = agent_state_fixture("zip");
        std::fs::write(base.join("keep.txt"), b"a person's file").unwrap();
        std::fs::write(state.join("service.log"), b"a diagnostic line").unwrap();
        let (zip_writer, mut zip_reader) = tokio::io::duplex(64 * 1024);
        let cancel = tokio_util::sync::CancellationToken::new();
        let root = base.clone();
        let walk = tokio::spawn(async move { walk_and_zip(zip_writer, &root, cancel).await });
        let drain = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut out = Vec::new();
            zip_reader.read_to_end(&mut out).await.unwrap();
            out
        });
        walk.await.unwrap().expect("walk_and_zip");
        let zip = drain.await.unwrap();
        let _ = std::fs::remove_dir_all(&base);
        let has = |needle: &[u8]| zip.windows(needle.len()).any(|w| w == needle);
        assert!(has(b"a person's file"), "the person's file is in the zip");
        assert!(has(b"a diagnostic line"), "the agent's logs still are");
        assert!(!has(AGENT_SECRET_MARKER), "the agent's config never is");
    }

    // FR-84 D4's placement rule binds a per-upload destination too: a
    // PRIVILEGED writer (SYSTEM / root) writes only inside the active
    // user's profile, where the drop folder itself must be.
    #[tokio::test]
    async fn a_privileged_upload_stays_inside_the_active_profile() {
        let base = std::env::temp_dir().join(format!(
            "meshharbor-destpriv-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = base.join("home");
        let inside = home.join("Documents");
        let outside = base.join("elsewhere");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let home_s = std::fs::canonicalize(&home).unwrap();
        let home_s = files_dir::strip_verbatim(home_s)
            .to_string_lossy()
            .into_owned();
        let rules = files_dir::Rules::from_env();
        let system = files_dir::Writer {
            privileged: true,
            active_home: Some(home_s.clone()),
        };
        let nobody = files_dir::Writer {
            privileged: true,
            active_home: None,
        };
        let user = files_dir::Writer::unprivileged(Some(home_s));
        let ok_inside = resolve_dest_path_for(&inside.to_string_lossy(), &system, &rules).await;
        let outside_sys = resolve_dest_path_for(&outside.to_string_lossy(), &system, &rules).await;
        let no_one = resolve_dest_path_for(&inside.to_string_lossy(), &nobody, &rules).await;
        let outside_user = resolve_dest_path_for(&outside.to_string_lossy(), &user, &rules).await;
        let _ = std::fs::remove_dir_all(&base);
        assert!(ok_inside.is_ok(), "inside the profile: {ok_inside:?}");
        let e = outside_sys.expect_err("SYSTEM outside the profile is refused");
        assert!(format!("{e:#}").contains("profile"), "{e:#}");
        assert!(
            no_one.is_err(),
            "SYSTEM with nobody signed in writes nowhere it chose"
        );
        // An unprivileged writer is bounded by the OS's own rights, not here.
        assert!(outside_user.is_ok(), "{outside_user:?}");
    }

    #[tokio::test]
    async fn begin_with_dest_path_lands_in_dest() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let _env = HOME_ENV_LOCK.lock().await;
        // End-to-end: a `begin` call with dest_path should produce a
        // path under the dest dir, not under Downloads.
        let base = scratch_drop_dir(&format!(
            "meshharbor-dest-e2e-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let dest = base.join("dest");
        tokio::fs::create_dir_all(&dest).await.unwrap();
        // Should dest_path resolution ever fall through, the default folder
        // is a scratch one, never the developer's real Downloads.
        let _drops = ScratchDrops::new("dest-e2e");

        let h = FilesHandler::new();
        let path = h
            .begin(
                "d1".into(),
                "out.bin".into(),
                4,
                None,
                Some(&dest.to_string_lossy()),
            )
            .await
            .expect("begin");
        // The destination path's parent should canonicalise-match
        // dest. (canonicalize() of dest may add long-path prefixes on
        // Windows.)
        let dest_canon = std::fs::canonicalize(&dest).unwrap();
        let parent = path.parent().unwrap();
        assert_eq!(parent, dest_canon, "lands under dest_path: {path:?}");

        // Cleanup.
        h.abort().await;
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[test]
    fn parse_files_begin_with_rel_path() {
        // Folder-upload extension (file-DC v2.1). When the browser
        // sends a `rel_path`, the agent recreates the directory
        // structure under Downloads/.
        let m: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:begin","id":"f1","name":"file.txt","size":42,"rel_path":"MyFolder/sub/file.txt"}"#,
        )
        .unwrap();
        match m {
            FilesIncoming::Begin {
                id,
                name,
                size,
                rel_path,
                ..
            } => {
                assert_eq!(id, "f1");
                assert_eq!(name, "file.txt");
                assert_eq!(size, 42);
                assert_eq!(rel_path.as_deref(), Some("MyFolder/sub/file.txt"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_begin_without_rel_path_back_compat() {
        // Old browsers (file-DC v1) don't send rel_path; deserialise
        // as None via #[serde(default)].
        let m: FilesIncoming =
            serde_json::from_str(r#"{"t":"files:begin","id":"f1","name":"x.bin","size":100}"#)
                .unwrap();
        match m {
            FilesIncoming::Begin { rel_path, .. } => {
                assert!(rel_path.is_none(), "old browsers omit rel_path");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn resolve_folder_upload_simple_two_component() {
        let dir = std::env::temp_dir().join("meshharbor-folder-resolve-test");
        std::fs::create_dir_all(&dir).ok();
        let p = resolve_folder_upload_path(&dir, "MyFolder/file.txt").expect("simple");
        let s = p.to_string_lossy();
        assert!(s.contains("MyFolder"), "kept root: {s}");
        assert!(s.ends_with("file.txt"), "kept leaf: {s}");
    }

    #[test]
    fn resolve_folder_upload_deep_nesting() {
        let dir = std::env::temp_dir().join("meshharbor-folder-deep-test");
        std::fs::create_dir_all(&dir).ok();
        let p = resolve_folder_upload_path(&dir, "a/b/c/d/file.txt").expect("deep");
        let s = p.to_string_lossy();
        assert!(s.contains("a"));
        assert!(s.contains("b"));
        assert!(s.ends_with("file.txt"));
    }

    #[test]
    fn resolve_folder_upload_rejects_traversal_components() {
        // Sanitisation strips `..` and `.` components. Result is
        // safe even on a malicious browser.
        let dir = std::env::temp_dir().join("meshharbor-folder-traversal-test");
        std::fs::create_dir_all(&dir).ok();
        let p = resolve_folder_upload_path(&dir, "MyFolder/../../etc/passwd").expect("traversal");
        let s = p.to_string_lossy();
        // The `..` segments are filtered; only `MyFolder` + `etc` +
        // `passwd` survive, and the result lives under `dir`.
        assert!(
            s.starts_with(&*dir.to_string_lossy()),
            "stays under dir: {s}"
        );
        assert!(!s.contains(".."), "no traversal sequences: {s}");
    }

    #[test]
    fn resolve_folder_upload_rejects_single_component() {
        let dir = std::env::temp_dir().join("meshharbor-folder-single-test");
        std::fs::create_dir_all(&dir).ok();
        // No "/" → can't be a folder upload; caller should fall back
        // to flat upload.
        assert!(resolve_folder_upload_path(&dir, "justafile.txt").is_none());
    }

    #[test]
    fn resolve_folder_upload_rejects_empty() {
        let dir = std::env::temp_dir().join("meshharbor-folder-empty-test");
        std::fs::create_dir_all(&dir).ok();
        assert!(resolve_folder_upload_path(&dir, "").is_none());
    }

    #[test]
    fn resolve_folder_upload_normalises_backslash() {
        // A buggy browser that sends Windows-style separators
        // shouldn't break; we normalise to forward slashes before
        // splitting.
        let dir = std::env::temp_dir().join("meshharbor-folder-backslash-test");
        std::fs::create_dir_all(&dir).ok();
        let p = resolve_folder_upload_path(&dir, "MyFolder\\sub\\file.txt").expect("backslash");
        let s = p.to_string_lossy();
        assert!(s.contains("MyFolder"));
        assert!(s.contains("sub"));
        assert!(s.ends_with("file.txt"));
    }

    #[test]
    fn resolve_folder_upload_caps_extreme_depth() {
        let dir = std::env::temp_dir().join("meshharbor-folder-deep-cap-test");
        std::fs::create_dir_all(&dir).ok();
        let mut deep = String::from("a");
        for i in 1..50 {
            deep.push_str(&format!("/b{i}"));
        }
        deep.push_str("/file.txt");
        // 50 levels exceeds the 32-component cap.
        assert!(resolve_folder_upload_path(&dir, &deep).is_none());
    }

    #[test]
    fn parse_files_get() {
        let m: FilesIncoming =
            serde_json::from_str(r#"{"t":"files:get","id":"d1","path":"C:\\report.pdf"}"#).unwrap();
        match m {
            FilesIncoming::Get {
                id,
                path,
                offset,
                length,
                if_etag,
            } => {
                assert_eq!(id, "d1");
                assert_eq!(path, "C:\\report.pdf");
                assert_eq!(offset, None);
                assert_eq!(length, None);
                assert_eq!(if_etag, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
        let ranged: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:get","id":"d2","path":"C:\\report.pdf","offset":4096,"length":8192,"if_etag":"16384:999"}"#,
        )
        .unwrap();
        match ranged {
            FilesIncoming::Get {
                id,
                path,
                offset,
                length,
                if_etag,
            } => {
                assert_eq!(id, "d2");
                assert_eq!(path, "C:\\report.pdf");
                assert_eq!(offset, Some(4096));
                assert_eq!(length, Some(8192));
                assert_eq!(if_etag.as_deref(), Some("16384:999"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_get_folder() {
        let m: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:get-folder","id":"f1","path":"C:\\Logs","format":"zip"}"#,
        )
        .unwrap();
        match m {
            FilesIncoming::GetFolder { id, path, format } => {
                assert_eq!(id, "f1");
                assert_eq!(path, "C:\\Logs");
                assert_eq!(format.as_deref(), Some("zip"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_cancel() {
        let m: FilesIncoming = serde_json::from_str(r#"{"t":"files:cancel","id":"d1"}"#).unwrap();
        match m {
            FilesIncoming::Cancel { id } => assert_eq!(id, "d1"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_dir() {
        let m: FilesIncoming =
            serde_json::from_str(r#"{"t":"files:dir","req_id":"r1","path":""}"#).unwrap();
        match m {
            FilesIncoming::Dir { req_id, path } => {
                assert_eq!(req_id, "r1");
                assert_eq!(path, "");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    // ---- rc.19 file-DC v3 resume wire-format locks ----

    #[test]
    fn parse_files_resume_without_sha_prefix() {
        let m: FilesIncoming =
            serde_json::from_str(r#"{"t":"files:resume","id":"u9","offset":4194304}"#).unwrap();
        match m {
            FilesIncoming::Resume {
                id,
                offset,
                sha256_prefix,
            } => {
                assert_eq!(id, "u9");
                assert_eq!(offset, 4_194_304);
                assert_eq!(sha256_prefix, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parse_files_resume_with_sha_prefix_is_accepted() {
        // v1 agents accept-and-ignore sha256_prefix; v2 agents will
        // verify. Locking the schema now so v2 doesn't break compat.
        let m: FilesIncoming = serde_json::from_str(
            r#"{"t":"files:resume","id":"u9","offset":0,"sha256_prefix":"deadbeef"}"#,
        )
        .unwrap();
        match m {
            FilesIncoming::Resume {
                sha256_prefix: Some(s),
                ..
            } => assert_eq!(s, "deadbeef"),
            other => panic!("expected Resume with sha_prefix, got {other:?}"),
        }
    }

    #[test]
    fn serialize_files_resumed() {
        let s = serde_json::to_string(&FilesOutgoing::Resumed {
            id: "u9",
            accepted_offset: 4_194_304,
            prefix_sha256: None,
        })
        .unwrap();
        assert!(s.contains("\"t\":\"files:resumed\""), "got: {s}");
        assert!(s.contains("\"id\":\"u9\""), "got: {s}");
        assert!(s.contains("\"accepted_offset\":4194304"), "got: {s}");
    }

    #[test]
    fn serialize_files_resumed_with_zero_offset() {
        // accepted_offset == 0 is a normal response — agent has no
        // partial state for this id, browser re-pumps from byte 0.
        // Field must serialise explicitly, not be elided.
        let s = serde_json::to_string(&FilesOutgoing::Resumed {
            id: "u9",
            accepted_offset: 0,
            prefix_sha256: None,
        })
        .unwrap();
        assert!(s.contains("\"accepted_offset\":0"), "got: {s}");
    }

    #[test]
    fn active_transfers_counter_starts_at_zero() {
        // Sanity check: in a fresh test run no transfer guards are
        // alive. Other tests in this file may temporarily increment
        // this counter but must always release the guard before
        // returning — verify the baseline.
        let n = active_transfer_count();
        // We can't assert == 0 because tests run in parallel and a
        // sibling test may be mid-flight. We CAN assert < 1000 (a
        // sensible upper bound that would catch a runaway leak).
        assert!(n < 1000, "active_transfer_count={n} suspicious");
    }

    #[test]
    fn serialize_files_offer() {
        let s = serde_json::to_string(&FilesOutgoing::Offer {
            id: "d1",
            name: "report.pdf",
            size: Some(1024),
            mime: Some("application/pdf"),
            offset: None,
            etag: None,
        })
        .unwrap();
        assert!(s.contains("\"t\":\"files:offer\""), "got: {s}");
        assert!(s.contains("\"id\":\"d1\""));
        assert!(s.contains("\"size\":1024"));
        // size: None must serialize as null (browser checks size === null
        // for streaming offers like folder zips).
        let s2 = serde_json::to_string(&FilesOutgoing::Offer {
            id: "f1",
            name: "Logs.zip",
            size: None,
            mime: None,
            offset: None,
            etag: None,
        })
        .unwrap();
        assert!(s2.contains("\"size\":null"), "got: {s2}");
    }

    #[test]
    fn serialize_files_eof() {
        let s = serde_json::to_string(&FilesOutgoing::Eof {
            id: "d1",
            bytes: 1024,
            sha256: None,
        })
        .unwrap();
        assert_eq!(s, r#"{"t":"files:eof","id":"d1","bytes":1024}"#);
    }

    #[test]
    fn validate_outgoing_path_rejects_globalroot() {
        let res = validate_outgoing_path(r"\\?\GLOBALROOT\Device\HarddiskVolume2\foo");
        assert!(res.is_err(), "should reject globalroot prefix");
        assert!(res.unwrap_err().to_string().contains("kernel-namespace"));
    }

    #[test]
    fn validate_outgoing_path_rejects_registry_hive_dir() {
        let res = validate_outgoing_path(r"C:\Windows\System32\config\SAM");
        assert!(res.is_err(), "should reject registry hive container");
        assert!(res.unwrap_err().to_string().contains("registry-hive"));
    }

    #[test]
    fn validate_outgoing_path_rejects_empty() {
        assert!(validate_outgoing_path("").is_err());
    }

    #[test]
    fn validate_outgoing_path_rejects_oversized() {
        let long = "a".repeat(5000);
        assert!(validate_outgoing_path(&long).is_err());
    }

    #[tokio::test]
    async fn list_dir_against_tempdir() {
        // Build a temp dir with one file + one subdir; verify the
        // listing is sorted dirs-first and each entry has the right
        // is_dir flag.
        let base = std::env::temp_dir().join(format!(
            "meshharbor-list-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        tokio::fs::create_dir(base.join("subdir")).await.unwrap();
        tokio::fs::write(base.join("file.txt"), b"hello")
            .await
            .unwrap();

        let listing = list_dir(&base.to_string_lossy()).await.expect("list_dir");
        assert_eq!(listing.entries.len(), 2);
        assert!(listing.entries[0].is_dir, "subdir should sort first");
        assert_eq!(listing.entries[0].name, "subdir");
        assert!(!listing.entries[1].is_dir);
        assert_eq!(listing.entries[1].name, "file.txt");
        assert_eq!(listing.entries[1].size, Some(5));

        // Cleanup best-effort.
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn list_dir_roots_returns_drives_or_root() {
        let listing = list_dir("").await.expect("list_dir empty");
        assert!(!listing.entries.is_empty(), "roots view must have entries");
        // Every entry must be a directory (drive root or "/").
        for e in &listing.entries {
            assert!(e.is_dir, "root entry should be a dir: {:?}", e);
        }
        // Parent must be None for the roots view.
        assert!(listing.parent.is_none());
    }

    #[tokio::test]
    async fn begin_outgoing_stats_a_real_file() {
        let base = std::env::temp_dir().join(format!(
            "meshharbor-out-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let file_path = base.join("data.bin");
        tokio::fs::write(&file_path, vec![0u8; 4096]).await.unwrap();

        let h = FilesHandler::new();
        let offer = h
            .begin_outgoing("d1".into(), &file_path.to_string_lossy())
            .await
            .expect("begin_outgoing");
        assert_eq!(offer.id, "d1");
        assert_eq!(offer.size, Some(4096));
        assert_eq!(offer.name, "data.bin");

        // Cleanup
        h.finish_outgoing("d1").await;
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn walk_and_zip_round_trip() {
        // Build a 3-file folder, zip it, parse the zip back and
        // verify entry names + contents are preserved. Locks the
        // backbone of Phase 4 — sanitisation, recursion, and the
        // compat_write pipeline through async_zip.
        let base = std::env::temp_dir().join(format!(
            "meshharbor-zip-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let folder = base.join("payload");
        let subdir = folder.join("nested");
        tokio::fs::create_dir_all(&subdir).await.unwrap();
        tokio::fs::write(folder.join("a.txt"), b"first")
            .await
            .unwrap();
        tokio::fs::write(folder.join("b.bin"), vec![0u8; 8])
            .await
            .unwrap();
        tokio::fs::write(subdir.join("c.txt"), b"third")
            .await
            .unwrap();

        // Capture zip bytes via a duplex pipe + drain task — mirrors
        // the production topology (walk_and_zip writes to a duplex,
        // a separate task pumps the reader half to the DC).
        let (zip_writer, mut zip_reader) = tokio::io::duplex(64 * 1024);
        let cancel = tokio_util::sync::CancellationToken::new();
        let folder_clone = folder.clone();
        let cancel_clone = cancel.clone();
        let walk_handle = tokio::spawn(async move {
            crate::files::walk_and_zip(zip_writer, &folder_clone, cancel_clone).await
        });
        let drain_handle = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut out = Vec::new();
            zip_reader.read_to_end(&mut out).await.unwrap();
            out
        });
        let _count = walk_handle.await.unwrap().expect("walk_and_zip");
        let sink = drain_handle.await.unwrap();

        assert!(!sink.is_empty(), "zip output should be non-empty");
        // The zip MUST end with the End-of-Central-Directory record
        // (PKzip signature 0x06054b50). If walk_and_zip exited
        // without `.close()` we'd see truncated output.
        let last4 = &sink[sink.len() - 22..sink.len() - 22 + 4];
        // EOCD signature is 0x06054b50 little-endian = 50 4B 05 06
        assert_eq!(
            last4,
            &[0x50, 0x4B, 0x05, 0x06],
            "zip should end with EOCD record"
        );

        // Cleanup.
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn concurrent_upload_and_download_do_not_contend() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let _env = HOME_ENV_LOCK.lock().await;
        // Critique #2 in the plan said an in-flight upload should
        // not block a concurrent download (and vice versa). Locks
        // the invariant: incoming + outgoing each have their own
        // mutex; one can be active while the other progresses.
        let base = std::env::temp_dir().join(format!(
            "meshharbor-concurrent-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let download_src = base.join("source.bin");
        tokio::fs::write(&download_src, vec![0u8; 1024])
            .await
            .unwrap();

        // The upload lands in a scratch drop folder, never the dev's
        // real Downloads (see `ScratchDrops`).
        let _drops = ScratchDrops::new("concurrent");

        let h = FilesHandler::new();
        // Start an upload — populates `incoming`.
        let upload_path = h
            .begin("u1".into(), "upload.txt".into(), 5, None, None)
            .await
            .expect("begin upload");

        // Concurrently start a download — populates `outgoing`. If
        // the two states shared a mutex this would deadlock or block.
        let offer = h
            .begin_outgoing("d1".into(), &download_src.to_string_lossy())
            .await
            .expect("begin_outgoing");
        assert_eq!(offer.size, Some(1024));

        // Both should be reachable simultaneously.
        let active_id = h.current_id().await;
        assert_eq!(active_id.as_deref(), Some("u1"));
        // We can write a chunk to the upload while the download
        // state is still pinned.
        h.chunk(b"hello").await.expect("chunk");
        let (final_path, bytes) = h.end("u1").await.expect("end");
        assert_eq!(final_path, upload_path);
        assert_eq!(bytes, 5);
        // The whole point of the scratch folder: nothing a test uploads
        // ever lands in the real Downloads (red with a HOME/USERPROFILE
        // redirect on Windows, which the known folder ignores).
        if let Some(real) =
            directories::UserDirs::new().and_then(|u| u.download_dir().map(PathBuf::from))
        {
            assert!(
                !final_path.starts_with(&real),
                "a test upload landed in the real Downloads: {}",
                final_path.display()
            );
        }

        // The download is still active.
        let cancelled = h.cancel_outgoing("d1").await;
        assert!(cancelled);
        h.finish_outgoing("d1").await;

        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    /// The session is over: a download's pump is told to stop (and an
    /// upload's state goes, as [`FilesHandler::abort`]). Red without the
    /// download half: after a drop its pump waits on a send buffer that
    /// never drains, holding the file, the channel and the transfer guard
    /// the updater defers for.
    #[tokio::test]
    async fn a_session_end_stops_the_download() {
        // An upload whose dest is refused falls back to the drop folder,
        // which reads the process-global `files_dir` and creates it: hold
        // the lock the tests that set it hold (a parallel run caught one
        // creating `configured_files_dir_is_used…`'s folder mid-test).
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let base = std::env::temp_dir().join(format!(
            "meshharbor-session-end-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let file_path = base.join("x.bin");
        tokio::fs::write(&file_path, b"xx").await.unwrap();

        let h = FilesHandler::new();
        let offer = h
            .begin_outgoing("session-end-d1".into(), &file_path.to_string_lossy())
            .await
            .expect("begin_outgoing");
        assert!(!offer.cancel.is_cancelled());
        h.end_session().await;
        let told = offer.cancel.is_cancelled();
        // Twice is fine (the channel's own close may come after), and with
        // no upload in flight there is none left.
        h.end_session().await;
        let upload_left = h.current_id().await;
        // A message still in flight when the session ended begins nothing.
        // (The upload names this test's own folder, never the real
        // Downloads, should the refusal ever go.)
        h.finish_outgoing("session-end-d1").await;
        let late_download = h
            .begin_outgoing("session-end-d2".into(), &file_path.to_string_lossy())
            .await;
        let late_upload = h
            .begin(
                "session-end-u2".into(),
                "late.txt".into(),
                1,
                None,
                Some(&base.to_string_lossy()),
            )
            .await;

        let _ = tokio::fs::remove_dir_all(&base).await;
        assert!(told, "the download's pump was not told to stop");
        assert_eq!(upload_left, None);
        assert!(
            late_download.is_err(),
            "a download began after the session ended"
        );
        assert!(
            late_upload.is_err(),
            "an upload began after the session ended"
        );
    }

    #[tokio::test]
    async fn cancel_outgoing_flips_flag() {
        let base = std::env::temp_dir().join(format!(
            "meshharbor-cancel-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        let file_path = base.join("x.bin");
        tokio::fs::write(&file_path, b"xx").await.unwrap();

        let h = FilesHandler::new();
        let offer = h
            .begin_outgoing("c1".into(), &file_path.to_string_lossy())
            .await
            .expect("begin_outgoing");
        assert!(!offer.cancel.is_cancelled());
        let cancelled = h.cancel_outgoing("c1").await;
        assert!(cancelled);
        assert!(offer.cancel.is_cancelled());

        // Mismatched id → false, no flag change on a fresh transfer.
        let cancelled_other = h.cancel_outgoing("nonexistent").await;
        assert!(!cancelled_other);

        h.finish_outgoing("c1").await;
        let _ = tokio::fs::remove_dir_all(&base).await;
    }

    #[tokio::test]
    async fn round_trip_begin_chunk_end() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let _env = HOME_ENV_LOCK.lock().await;
        // `begin` with no dest_path uses the drop folder: a scratch one
        // here, never the dev's real Downloads (see `ScratchDrops`).
        let _drops = ScratchDrops::new("round-trip");
        let h = FilesHandler::new();

        let path = h
            .begin("t1".into(), "hello.txt".into(), 5, None, None)
            .await
            .unwrap();
        h.chunk(b"hello").await.unwrap();
        let (final_path, bytes) = h.end("t1").await.unwrap();
        assert_eq!(final_path, path);
        assert_eq!(bytes, 5);
        let got = tokio::fs::read(&final_path).await.unwrap();
        assert_eq!(got, b"hello");
    }

    // ---- rc.19 P1 — staging dir + meta.json + sweep + sync_data ----
    //
    // These tests use `dest_path` to override the upload's target
    // directory because Windows `download_dir()` resolves via
    // `KNOWNFOLDERID_Downloads`, NOT via HOME/USERPROFILE (a test with no
    // `dest_path` uses `ScratchDrops` instead). `dest_path` is the same
    // operator-chosen-target path the browser sends when dropping into
    // the drawer's current dir.

    /// Create an isolated `dest_path`-style tempdir for staging tests, so
    /// the staging dir is fully under our control on every platform.
    async fn stage_tmpdir() -> PathBuf {
        let base = scratch_drop_dir(&format!(
            "meshharbor-rc19-stage-{}-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            std::process::id()
        ));
        tokio::fs::create_dir_all(&base).await.unwrap();
        base
    }

    // rc.19 counter tests: ActiveTransferGuard wraps a process-
    // global AtomicUsize. Parallel tests share that global, so
    // before/after comparisons race fatally. The Drop contract is
    // structurally enforced by the type system — every transfer
    // struct owns a `_active_guard` field, every Drop on that field
    // decrements. No runtime test can cleanly assert "counter went
    // back down" without serialising every test that touches a
    // transfer. The updater-side `decide_defer` test in updater.rs
    // covers the gating logic; the counter mechanics fall out of
    // the type system.

    #[tokio::test]
    async fn begin_creates_staging_dir_with_meta_json() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-stage-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );

        h.begin(
            id.clone(),
            "report.pdf".into(),
            1024,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // .meshharbor-partial/<id>/data + meta.json must exist before
        // any chunk arrives. `dest_path` is canonicalised by
        // `validate_outgoing_path` (Win adds `\\?\` UNC prefix), so
        // compare against the canonicalised root.
        let canonical_dest = tokio::fs::canonicalize(&dest).await.unwrap();
        let staging = canonical_dest.join(".meshharbor-partial").join(&id);
        assert!(
            staging.exists(),
            "staging dir missing: {}",
            staging.display()
        );
        let meta_path = staging.join("meta.json");
        let data_path = staging.join("data");
        assert!(meta_path.exists(), "meta.json missing");
        assert!(data_path.exists(), "data file missing");

        // meta.json round-trips.
        let bytes = tokio::fs::read(&meta_path).await.unwrap();
        let meta: PartialMeta = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(meta.protocol_version, 1);
        assert_eq!(meta.filename, "report.pdf");
        assert_eq!(meta.expected_size, 1024);
        assert_eq!(meta.dest_dir, canonical_dest);

        // Registry was populated. Lookup canonicalises to the same
        // path as what `begin()` stored. (Block-scoped, not drop():
        // clippy's await_holding_lock drop-tracking doesn't credit an
        // explicit drop and flags the guard against the await below.)
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(
                g.get(&("org".to_string(), id.clone()))
                    .map(|e| e.meta_path.as_path()),
                Some(meta_path.as_path())
            );
        }

        h.abort().await;
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn end_renames_staging_to_final_and_cleans_dir() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-end-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let reserved = h
            .begin(
                id.clone(),
                "hello.txt".into(),
                5,
                None,
                Some(dest.to_str().unwrap()),
            )
            .await
            .expect("begin");
        h.chunk(b"hello").await.expect("chunk");
        let (final_path, bytes) = h.end(&id).await.expect("end");
        assert_eq!(bytes, 5);
        // M4 fix: final path matches the begin-time reservation when
        // there's no operator-induced collision.
        assert_eq!(final_path, reserved);
        // File on disk has the payload.
        let got = tokio::fs::read(&final_path).await.unwrap();
        assert_eq!(got, b"hello");
        // Staging dir + per-id dir + parent .meshharbor-partial/ are
        // all gone.
        let staging_parent = dest.join(".meshharbor-partial");
        assert!(!staging_parent.join(&id).exists(), "per-id dir leaked");
        // Registry entry removed. (Block-scoped for await_holding_lock.)
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                g.get(&("org".to_string(), id.clone())).is_none(),
                "registry entry leaked"
            );
        }
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn begin_rejects_existing_partial_dir_for_same_id() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-collide-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );

        // First begin → success, staging dir exists.
        h.begin(
            id.clone(),
            "a.txt".into(),
            4,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("first begin");
        // Drop the in-flight state so the second begin doesn't
        // collide on the Mutex — only the on-disk dir should block.
        h.abort().await;

        // Second begin with the SAME id MUST fail — without this
        // guard, File::create(data) would truncate the partial and
        // destroy progress (B1 fix).
        let second = h
            .begin(
                id.clone(),
                "a.txt".into(),
                4,
                None,
                Some(dest.to_str().unwrap()),
            )
            .await;
        assert!(second.is_err(), "second begin should reject");
        let msg = second.unwrap_err().to_string();
        assert!(
            msg.contains("already has partial state") || msg.contains("send files:resume"),
            "unexpected error message: {msg}"
        );
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn chunk_syncs_data_at_fsync_threshold_boundary() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        // rc.24 — was named "..._at_one_mib_boundary" when
        // FSYNC_THRESHOLD_BYTES was 1 MiB. After lowering to 256 KiB
        // (so sub-1-MiB uploads can survive a process kill), the
        // sync cadence changed but the contract is the same:
        // last_synced advances by exactly one threshold per chunk
        // that crosses the boundary.
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-sync-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        // Send 1.5× threshold total — one sync at threshold, none past.
        let size = (FSYNC_THRESHOLD_BYTES + FSYNC_THRESHOLD_BYTES / 2) as usize;
        h.begin(
            id.clone(),
            "big.bin".into(),
            size as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // 6 chunks × (threshold / 4) so we cross the threshold
        // exactly once on chunk 4, and stay short of the second
        // sync after chunk 6 = 1.5 × threshold.
        let chunk_size = (FSYNC_THRESHOLD_BYTES / 4) as usize;
        let chunk = vec![0xABu8; chunk_size];
        for _ in 0..6 {
            h.chunk(&chunk).await.expect("chunk");
        }

        // Verify the durable-at-sync-boundary contract that B2
        // actually guarantees: last_synced advanced past the
        // threshold exactly once. Chunks 1..4 = threshold → triggers
        // first sync (received == FSYNC_THRESHOLD_BYTES, delta ==
        // threshold). Chunks 5..6 = 1.5×threshold total → delta =
        // 0.5×threshold < threshold, no second sync.
        //
        // We do NOT assert on `tokio::fs::metadata(...).len()` here:
        // `tokio::fs::File` has an internal write buffer that
        // `write_all().await` populates without forcing an OS-level
        // write, and Linux + Windows tokio runtimes drain that
        // buffer at different cadences. The B2 production invariant
        // is "bytes 0..last_synced are durable", which IS testable
        // via the in-memory state; "bytes 0..received are visible
        // to stat()" depends on tokio's buffer state and isn't what
        // the resume protocol relies on. (Resume's B3 fix protects
        // the wire against any acked-bytes > disk-size mismatch.)
        let guard = h.incoming.lock().await;
        let state = guard.as_ref().expect("state");
        assert_eq!(state.last_synced, FSYNC_THRESHOLD_BYTES);
        assert_eq!(state.received, (6 * chunk_size) as u64);
        drop(guard);

        h.abort().await;
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn resume_round_trips_after_partial_upload() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-resume-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        // Total expected = 2 MiB. Send 1 MiB then abort to simulate
        // a DC drop. last_synced will be 1 MiB (one sync at the
        // boundary), disk_size == 1 MiB.
        h.begin(
            id.clone(),
            "big.bin".into(),
            2 * 1024 * 1024,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");
        let chunk = vec![0xCDu8; 256 * 1024];
        for _ in 0..4 {
            h.chunk(&chunk).await.expect("chunk");
        }
        // Simulated DC drop — state cleared, partial dir survives.
        h.abort().await;

        // Browser reconnects, sends files:resume claiming 1 MiB.
        let accepted = h
            .resume_incoming(&id, 1024 * 1024)
            .await
            .expect("resume_incoming");
        assert_eq!(accepted, 1024 * 1024);

        // Pump the remaining 1 MiB and finalise.
        for _ in 0..4 {
            h.chunk(&chunk).await.expect("post-resume chunk");
        }
        let (final_path, bytes) = h.end(&id).await.expect("end");
        assert_eq!(bytes, 2 * 1024 * 1024);
        let got_meta = tokio::fs::metadata(&final_path).await.unwrap();
        assert_eq!(got_meta.len(), 2 * 1024 * 1024);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn resume_truncates_when_disk_size_below_requested() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-resume-truncate-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        // Begin a 2 MiB upload, send 512 KiB only (no sync because
        // 512 KiB < FSYNC_THRESHOLD_BYTES — that's irrelevant, we
        // care about disk size). Abort.
        h.begin(
            id.clone(),
            "small.bin".into(),
            2 * 1024 * 1024,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");
        let chunk = vec![0xEFu8; 256 * 1024];
        for _ in 0..2 {
            h.chunk(&chunk).await.expect("chunk");
        }
        h.abort().await;

        // Browser THINKS it sent 1 MiB but agent only has 512 KiB
        // on disk. Resume should accept 512 KiB (already aligned to
        // 256 KiB boundary; B3 mask is a no-op here).
        let accepted = h.resume_incoming(&id, 1024 * 1024).await.expect("resume");
        assert_eq!(accepted, 512 * 1024);

        // Browser pumps from 512 KiB.
        for _ in 0..6 {
            h.chunk(&chunk).await.expect("post-resume chunk");
        }
        let (_, bytes) = h.end(&id).await.expect("end");
        assert_eq!(bytes, 2 * 1024 * 1024);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn resume_unknown_id_errors() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        // Use a per-test unique id so a sibling test couldn't have
        // inserted it. No need to reset the registry (which would
        // race with parallel tests).
        let id = format!(
            "rc19-resume-unknown-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let h = FilesHandler::new();
        let res = h.resume_incoming(&id, 0).await;
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        assert!(
            msg.contains("no partial state") || msg.contains("Downloads"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn end_recomputes_unique_path_when_collision_appears_mid_upload() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        // M4 fix: re-run unique_path at rename time. If the operator
        // creates a file at the begin-time reservation BETWEEN begin
        // and end, the rename target shifts to the next unique slot.
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-m4-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let reserved = h
            .begin(
                id.clone(),
                "doc.txt".into(),
                4,
                None,
                Some(dest.to_str().unwrap()),
            )
            .await
            .expect("begin");
        // Operator creates a file at the begin-time reservation.
        tokio::fs::write(&reserved, b"existing").await.unwrap();
        h.chunk(b"abcd").await.expect("chunk");
        let (final_path, bytes) = h.end(&id).await.expect("end");
        assert_eq!(bytes, 4);
        // The actual final path must NOT be the begin reservation —
        // unique_path appended a `(1)` suffix.
        assert_ne!(
            final_path, reserved,
            "M4 fix: end() should pick a new unique path"
        );
        // Original file content preserved (operator's `existing`
        // bytes weren't overwritten).
        let original = tokio::fs::read(&reserved).await.unwrap();
        assert_eq!(original, b"existing");
        // New upload landed at the colliding-renamed path.
        let uploaded = tokio::fs::read(&final_path).await.unwrap();
        assert_eq!(uploaded, b"abcd");
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn cancel_incoming_removes_staging_dir_and_registry() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dest = stage_tmpdir().await;
        let h = FilesHandler::new();
        let id = format!(
            "rc19-cancel-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h.begin(
            id.clone(),
            "doomed.bin".into(),
            1024,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");
        let canonical_dest = tokio::fs::canonicalize(&dest).await.unwrap();
        let staging = canonical_dest.join(".meshharbor-partial").join(&id);
        assert!(staging.exists(), "staging dir absent pre-cancel");
        // Confirm registry has the id pre-cancel.
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            assert!(g.contains_key(&("org".to_string(), id.clone())));
        }
        let cleared = h.cancel_incoming(&id).await;
        assert!(cleared, "cancel_incoming should return true");
        assert!(!staging.exists(), "staging dir leaked after cancel");
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !g.contains_key(&("org".to_string(), id.clone())),
                "registry leaked entry after cancel"
            );
        }
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn sweep_orphans_deletes_stale_and_keeps_fresh() {
        let dest = stage_tmpdir().await;
        // Build two fake partial dirs by hand: one 25h old, one 1h old.
        let root = dest.join(".meshharbor-partial");
        let now = chrono::Utc::now().timestamp();
        let mk = |id: &str, age_secs: i64| {
            let dir = root.join(id);
            let meta = PartialMeta {
                protocol_version: 1,
                filename: format!("{id}.bin"),
                expected_size: 100,
                dest_dir: dest.clone(),
                reserved_final_path: dest.join(format!("{id}.bin")),
                created_at_unix: now - age_secs,
                rel_path: None,
                owner_scope: default_owner_scope(),
                data_dev: None,
                data_ino: None,
            };
            (dir, meta)
        };
        let (stale_dir, stale_meta) = mk("rc19-sweep-stale", 25 * 3600);
        let (fresh_dir, fresh_meta) = mk("rc19-sweep-fresh", 3600);
        for (dir, meta) in [
            (stale_dir.clone(), stale_meta),
            (fresh_dir.clone(), fresh_meta),
        ] {
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(
                dir.join("meta.json"),
                serde_json::to_vec_pretty(&meta).unwrap(),
            )
            .await
            .unwrap();
            tokio::fs::write(dir.join("data"), b"").await.unwrap();
        }

        let (kept, swept) = sweep_orphans_in(&dest).await;
        assert_eq!(swept, 1, "should sweep the 25h-old dir");
        assert_eq!(kept, 1, "should keep the 1h-old dir");
        assert!(!stale_dir.exists(), "stale dir should be removed");
        assert!(fresh_dir.exists(), "fresh dir should survive");
        // Fresh entry is in the registry. (Block-scoped for
        // await_holding_lock.)
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                g.contains_key(&("org".to_string(), "rc19-sweep-fresh".to_string())),
                "fresh id missing from registry: {:?}",
                g.keys().collect::<Vec<_>>()
            );
        }
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    // ---- rc.22 — always-PROGRAMDATA staging strategy ----

    #[test]
    fn rc22_stage_in_programdata_is_false_under_cfg_test() {
        // cfg(test) forces the legacy per-dest layout so the existing
        // in-crate assertions on `<dest>/.meshharbor-partial/<id>` still
        // hold. Production on Windows flips this true; tests stay
        // false to keep isolation cheap.
        assert!(
            !stage_in_programdata(),
            "tests must use the legacy per-dest staging strategy"
        );
    }

    #[test]
    fn rc22_partial_dir_for_is_legacy_under_cfg_test() {
        // Pin the contract: in tests, partial_dir_for hands back the
        // rc.19 per-dest layout regardless of platform. The actual
        // staging-strategy-flag lock is `STAGE_IN_PROGRAMDATA`.
        let dest = std::path::Path::new("C:\\some\\dest");
        let got = partial_dir_for(dest, "abc-123");
        let want = dest.join(".meshharbor-partial").join("abc-123");
        assert_eq!(got, want);
    }

    #[test]
    fn rc22_is_cross_volume_error_recognises_kind() {
        // The portable case — Rust's ErrorKind::CrossesDevices (stable
        // 1.85+) directly maps to ERROR_NOT_SAME_DEVICE / EXDEV.
        let e = std::io::Error::from(std::io::ErrorKind::CrossesDevices);
        assert!(
            is_cross_volume_error(&e),
            "ErrorKind::CrossesDevices must be cross-volume"
        );
    }

    #[test]
    fn rc22_is_cross_volume_error_recognises_raw_os_error() {
        // Belt-and-suspenders for cases where ErrorKind didn't get
        // mapped (older runtimes / unusual error sources). Platform-
        // specific raw codes catch the gap.
        #[cfg(target_os = "windows")]
        {
            let e = std::io::Error::from_raw_os_error(17);
            assert!(
                is_cross_volume_error(&e),
                "Windows raw os error 17 must be cross-volume"
            );
        }
        #[cfg(not(target_os = "windows"))]
        {
            let e = std::io::Error::from_raw_os_error(18);
            assert!(
                is_cross_volume_error(&e),
                "Unix raw errno 18 must be cross-volume"
            );
        }
    }

    #[test]
    fn rc22_is_cross_volume_error_rejects_unrelated() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(
            !is_cross_volume_error(&e),
            "NotFound must not be misclassified as cross-volume"
        );
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(
            !is_cross_volume_error(&e),
            "PermissionDenied must not be misclassified as cross-volume"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn rc22_staging_root_windows_under_programdata() {
        // Pin the path shape so an accidental edit (joining the wrong
        // component, e.g. uploads/ instead of staging/) fails this
        // test. Both halves matter — the prefix is the PROGRAMDATA
        // root that ESET is hypothesised to treat differently from
        // user Downloads; the suffix names what's there.
        let root = staging_root_windows();
        let s = root.to_string_lossy().to_lowercase();
        assert!(
            s.contains("programdata") || s.contains("c:\\"),
            "staging root must live under ProgramData: {}",
            root.display()
        );
        // S1b: either segment is valid — `meshharbor` on fresh/migrated
        // machines, legacy `meshharbor-agent` pre-migration.
        assert!(
            s.ends_with("meshharbor\\meshharbor-agent\\staging")
                || s.ends_with("meshharbor/meshharbor-agent/staging")
                || s.ends_with("meshharbor\\meshharbor\\staging")
                || s.ends_with("meshharbor/meshharbor/staging"),
            "staging root must end in meshharbor\\<segment>\\staging: {}",
            root.display()
        );
    }

    #[tokio::test]
    async fn rc22_sweep_orphans_dir_handles_flat_layout() {
        // The new sweep_orphans_dir helper scans a directory whose
        // CHILDREN are per-id staging dirs — used when PROGRAMDATA
        // staging is active and there's no `.meshharbor-partial` parent.
        // This test mirrors `sweep_orphans_deletes_stale_and_keeps_fresh`
        // but writes the partials directly under the root instead of
        // under root/.meshharbor-partial/.
        let root = std::env::temp_dir().join(format!(
            "meshharbor-rc22-flat-{}-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            std::process::id()
        ));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let now = chrono::Utc::now().timestamp();
        let mk = |id: &str, age_secs: i64| {
            let dir = root.join(id);
            let meta = PartialMeta {
                protocol_version: 1,
                filename: format!("{id}.bin"),
                expected_size: 100,
                dest_dir: root.clone(),
                reserved_final_path: root.join(format!("{id}.bin")),
                created_at_unix: now - age_secs,
                rel_path: None,
                owner_scope: default_owner_scope(),
                data_dev: None,
                data_ino: None,
            };
            (dir, meta)
        };
        let (stale_dir, stale_meta) = mk("rc22-stale", 25 * 3600);
        let (fresh_dir, fresh_meta) = mk("rc22-fresh", 3600);
        for (dir, meta) in [
            (stale_dir.clone(), stale_meta),
            (fresh_dir.clone(), fresh_meta),
        ] {
            tokio::fs::create_dir_all(&dir).await.unwrap();
            tokio::fs::write(
                dir.join("meta.json"),
                serde_json::to_vec_pretty(&meta).unwrap(),
            )
            .await
            .unwrap();
            tokio::fs::write(dir.join("data"), b"").await.unwrap();
        }
        let (kept, swept) = sweep_orphans_root(&root).await;
        assert_eq!(swept, 1, "should sweep the 25h-old dir");
        assert_eq!(kept, 1, "should keep the 1h-old dir");
        assert!(!stale_dir.exists());
        assert!(fresh_dir.exists());
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}
// RETIRED-NAME-ANCHOR-END

/// FR-97 P3d — a received file on a Linux system install, written as the
/// person at seat0. The identity half needs root: CI runs this module under
/// sudo with `MESHHARBORD_TEST_REQUIRE_ROOT`, so it cannot pass by skipping.
/// `xdg_download_dir` is pure and runs everywhere.
#[cfg(test)]
mod seat_user_tests {
    use super::*;

    #[test]
    fn the_xdg_download_dir_is_taken_only_inside_home() {
        let home = std::path::Path::new("/home/ana");
        let pick = |text: &str| xdg_download_dir(text, home);
        assert_eq!(
            pick("XDG_DOWNLOAD_DIR=\"$HOME/Downloads\"\n"),
            Some(home.join("Downloads"))
        );
        assert_eq!(
            pick(
                "# written by xdg-user-dirs-update\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Téléchargements\"\n"
            ),
            Some(home.join("Téléchargements"))
        );
        assert_eq!(
            pick("XDG_DOWNLOAD_DIR=\"/home/ana/dl\""),
            Some(home.join("dl"))
        );
        // The file is the person's to write, so it may name anything: only a
        // folder inside their home is taken.
        assert_eq!(pick("XDG_DOWNLOAD_DIR=\"/etc\""), None);
        assert_eq!(pick("XDG_DOWNLOAD_DIR=\"$HOME/../bob\""), None);
        assert_eq!(
            pick("XDG_DOWNLOAD_DIR=\"$HOME/\""),
            None,
            "the home itself means unset"
        );
        assert_eq!(pick(""), None);
    }

    #[cfg(target_os = "linux")]
    mod as_root {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        fn root() -> bool {
            // SAFETY: reads our own credentials.
            let root = unsafe { libc::geteuid() } == 0;
            if !root && std::env::var_os("MESHHARBORD_TEST_REQUIRE_ROOT").is_some() {
                panic!("MESHHARBORD_TEST_REQUIRE_ROOT is set and this test is not running as root");
            }
            root
        }

        /// A home `nobody` owns, as a person's is theirs.
        fn nobodys_home() -> (tempfile::TempDir, crate::fs_identity::Account) {
            let person =
                crate::fs_identity::Account::by_name("nobody").expect("the `nobody` account");
            let home = tempfile::tempdir().unwrap();
            std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::chown(home.path(), Some(person.uid), Some(person.gid)).unwrap();
            (home, person)
        }

        fn as_person(person: &crate::fs_identity::Account, home: &std::path::Path) -> FsAs {
            FsAs::Person {
                account: person.clone(),
                home: home.to_path_buf(),
            }
        }

        /// A folder only root may enter, holding a file only root may read;
        /// and an open folder holding a file anyone may read.
        fn roots_and_open_folders() -> (tempfile::TempDir, PathBuf, tempfile::TempDir, PathBuf) {
            let roots_only = tempfile::tempdir().unwrap();
            std::fs::set_permissions(roots_only.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let secret = roots_only.path().join("secret.txt");
            std::fs::write(&secret, b"SECRET-MARK").unwrap();
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
            let open = tempfile::tempdir().unwrap();
            std::fs::set_permissions(open.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
            let public = open.path().join("public.txt");
            std::fs::write(&public, b"hello").unwrap();
            std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
            (roots_only, secret, open, public)
        }

        /// MeshHarbor — a SHARED channel acts as its share account for every
        /// step, reads included: a folder and a file only root may read stay
        /// unreadable to the recipient, and what the account may read is
        /// served. The control: an ordinary channel (the daemon, root) lists
        /// the same root-only folder.
        #[tokio::test]
        async fn a_shared_channel_lists_and_reads_only_what_its_account_can() {
            if !root() {
                return;
            }
            let (home, person) = nobodys_home();
            let (roots_only, secret, open, public) = roots_and_open_folders();
            let shared = FilesHandler::acting_as(as_person(&person, home.path()));

            let ordinary = FilesHandler::new();
            ordinary
                .list(&roots_only.path().to_string_lossy())
                .await
                .expect("the control: root lists its own folder");

            let err = shared
                .list(&roots_only.path().to_string_lossy())
                .await
                .err()
                .expect("the share account cannot list a 0700 root folder");
            let err_str = format!("{err:#}");
            assert!(
                err_str.contains("Permission denied")
                    || err_str.contains("refusing symlinked partial staging root"),
                "{err_str}"
            );
            let err = shared
                .begin_outgoing_range("dl-secret".into(), &secret.to_string_lossy(), None, None)
                .await
                .err()
                .expect("the share account cannot read root's file");
            let err_str = format!("{err:#}");
            assert!(
                err_str.contains("Permission denied")
                    || err_str.contains("refusing symlinked partial staging root"),
                "{err_str}"
            );

            let listing = shared
                .list(&open.path().to_string_lossy())
                .await
                .expect("a folder the account may read lists");
            assert!(listing.entries.iter().any(|e| e.name == "public.txt"));
            let offer = shared
                .begin_outgoing_range("dl-public".into(), &public.to_string_lossy(), None, None)
                .await
                .expect("a file the account may read is offered");
            assert_eq!(offer.size, Some(5));
            let mut f = shared
                .open_outgoing("dl-public")
                .await
                .expect("opened as the account");
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut f, &mut buf)
                .await
                .unwrap();
            assert_eq!(buf, b"hello");
            shared.finish_outgoing("dl-public").await;
        }

        /// A shared folder download zips only what the share account can read:
        /// a root-only file inside the folder is skipped, never sent as root.
        #[tokio::test]
        async fn a_shared_folder_zip_holds_only_what_its_account_can_read() {
            if !root() {
                return;
            }
            let (home, person) = nobodys_home();
            let folder = tempfile::tempdir().unwrap();
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            let public = folder.path().join("public-a.txt");
            std::fs::write(&public, b"PUBLIC-MARK").unwrap();
            std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
            let secret = folder.path().join("secret-b.txt");
            std::fs::write(&secret, b"SECRET-MARK").unwrap();
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

            let zip = |who: Option<FsAs>| {
                let root = folder.path().to_path_buf();
                async move {
                    let (w, mut r) = tokio::io::duplex(64 * 1024);
                    let cancel = tokio_util::sync::CancellationToken::new();
                    let walk = tokio::spawn(async move {
                        walk_and_zip_as(w, &root, cancel, who, None).await
                    });
                    let mut out = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut r, &mut out)
                        .await
                        .unwrap();
                    walk.await.unwrap().expect("zip walk");
                    out
                }
            };
            let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);

            // The control: as the daemon (root) both files are in the zip.
            let as_root = zip(None).await;
            assert!(has(&as_root, b"PUBLIC-MARK") && has(&as_root, b"SECRET-MARK"));

            let shared = zip(Some(as_person(&person, home.path()))).await;
            assert!(
                has(&shared, b"PUBLIC-MARK"),
                "what the account may read is zipped"
            );
            assert!(
                !has(&shared, b"SECRET-MARK"),
                "root's file never leaves as root"
            );
            assert!(!has(&shared, b"secret-b.txt"), "nor does its name");
        }

        /// A shared channel's upload is born the share account's, through the
        /// ordinary `begin` (not the identity seam): the channel's identity is
        /// what the upload writes as.
        #[tokio::test]
        async fn a_shared_upload_is_born_the_share_accounts() {
            if !root() {
                return;
            }
            let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
            let (home, person) = nobodys_home();
            let shared = FilesHandler::acting_as(as_person(&person, home.path()));
            let id = format!("share-born-{}", std::process::id());
            shared
                .begin(id.clone(), "probe.txt".into(), 5, None, None)
                .await
                .expect("begin as the share account");
            shared.chunk(b"hello").await.expect("chunk");
            let (path, _) = shared.end(&id).await.expect("end");
            let md = std::fs::metadata(&path).unwrap();
            assert_eq!(
                (md.uid(), md.gid()),
                (person.uid, person.gid),
                "born the share account's"
            );
            assert!(path.starts_with(home.path()), "in the account's own folder");
        }

        /// T7-2 — a shared session's upload to a folder the share account
        /// cannot use is refused, and nothing lands anywhere else: before,
        /// it fell back to the account's Downloads without telling the
        /// operator.
        #[tokio::test]
        async fn a_shared_upload_to_a_folder_the_account_cannot_use_is_refused() {
            if !root() {
                return;
            }
            let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
            let (home, person) = nobodys_home();
            let locked = tempfile::tempdir().unwrap();
            std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let dest = locked.path().to_str().unwrap().to_string();
            let shared = FilesHandler::acting_as(as_person(&person, home.path()));
            let id = format!("share-dest-{}", std::process::id());
            let err = shared
                .begin(id, "probe.txt".into(), 5, None, Some(&dest))
                .await
                .expect_err("an unusable destination is refused on a shared session");
            assert!(
                err.to_string()
                    .contains("not available to the share account"),
                "{err:#}"
            );
            let left: Vec<_> = std::fs::read_dir(home.path())
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name())
                .collect();
            assert!(
                !left.iter().any(|n| n.to_string_lossy().contains("probe")),
                "nothing lands in the account's own folder: {left:?}"
            );
        }

        /// The file is born the person's, in their folder, and nothing of the
        /// staging is left. 0.4.143 wrote it `root:root` into `/tmp` (FR-97
        /// §8, P3d's red).
        #[tokio::test]
        async fn a_received_file_is_born_the_persons() {
            if !root() {
                return;
            }
            // The person's drop folder is resolved through the process-global
            // `files_dir` (and its gate creates the folder): serialise with
            // the tests that set it, or a parallel run lands here mid-test.
            let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
            let (home, person) = nobodys_home();
            let h = FilesHandler::new();
            let id = format!("p3d-born-{}", std::process::id());
            h.begin_as(
                as_person(&person, home.path()),
                id.clone(),
                "probe.txt".into(),
                5,
                None,
                None,
            )
            .await
            .expect("begin as the person");
            h.chunk(b"hello").await.expect("chunk");
            let (path, bytes) = h.end(&id).await.expect("end");
            assert_eq!(bytes, 5);
            assert_eq!(
                path,
                home.path().join("probe.txt"),
                "no Downloads: their home"
            );
            let md = std::fs::metadata(&path).unwrap();
            assert_eq!(
                (md.uid(), md.gid()),
                (person.uid, person.gid),
                "born the person's"
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"hello");
            assert!(
                !home.path().join(".meshharbor-partial").exists(),
                "the staging is gone"
            );
        }

        /// A link the person planted where the staging goes is followed with
        /// THEIR rights: into a folder only root may write, the begin is
        /// refused and nothing lands there. The control: root's own rights go
        /// straight through the same link.
        #[tokio::test]
        async fn a_link_in_the_persons_folder_gets_only_the_persons_rights() {
            if !root() {
                return;
            }
            let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
            let (home, person) = nobodys_home();
            let roots_only = tempfile::tempdir().unwrap();
            std::fs::set_permissions(roots_only.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            let link = home.path().join(".meshharbor-partial");
            std::os::unix::fs::symlink(roots_only.path(), &link).unwrap();
            std::os::unix::fs::lchown(&link, Some(person.uid), Some(person.gid)).unwrap();

            // The control: as root, the planted link leads straight in.
            let probe = link.join("root-probe");
            std::fs::create_dir(&probe).expect("root creates through the planted link");
            std::fs::remove_dir(&probe).unwrap();

            let h = FilesHandler::new();
            let id = format!("p3d-link-{}", std::process::id());
            let err = h
                .begin_as(
                    as_person(&person, home.path()),
                    id,
                    "probe.txt".into(),
                    5,
                    None,
                    None,
                )
                .await
                .expect_err("the person cannot write where the link leads");
            let err_str = format!("{err:#}");
            assert!(
                err_str.contains("Permission denied")
                    || err_str.contains("refusing symlinked partial staging root"),
                "{err_str}"
            );
            assert_eq!(
                std::fs::read_dir(roots_only.path()).unwrap().count(),
                0,
                "nothing landed in root's folder"
            );
        }

        /// Their Downloads when they have one, and the folder their own
        /// `user-dirs.dirs` names when it names one.
        #[tokio::test]
        async fn the_persons_downloads_is_theirs_to_name() {
            if !root() {
                return;
            }
            let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
            let (home, person) = nobodys_home();
            let theirs = |p: &std::path::Path| {
                std::fs::create_dir_all(p).unwrap();
                std::os::unix::fs::chown(p, Some(person.uid), Some(person.gid)).unwrap();
            };
            let who = as_person(&person, home.path());
            assert_eq!(
                download_dir_for(&who).await.unwrap(),
                home.path().to_path_buf()
            );
            theirs(&home.path().join("Downloads"));
            assert_eq!(
                download_dir_for(&who).await.unwrap(),
                home.path().join("Downloads")
            );
            theirs(&home.path().join(".config"));
            theirs(&home.path().join("Fichiers"));
            std::fs::write(
                home.path().join(".config/user-dirs.dirs"),
                "XDG_DOWNLOAD_DIR=\"$HOME/Fichiers\"\n",
            )
            .unwrap();
            assert_eq!(
                download_dir_for(&who).await.unwrap(),
                home.path().join("Fichiers")
            );
        }
    }
}

#[cfg(test)]
mod x14_child_upload_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        let d = h.finalize();
        let mut s = String::with_capacity(64);
        for b in d {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn no_part_files_remain(dir: &std::path::Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .all(|e| !e.file_name().to_string_lossy().ends_with(".part"))
    }

    fn test_upload_tempdir() -> tempfile::TempDir {
        let w = writer_context();
        if w.privileged
            && let Some(home) = w.active_home
        {
            return tempfile::Builder::new()
                .prefix("meshharbor-x14-upload-test-")
                .tempdir_in(home)
                .unwrap();
        }
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn receiver_credit_window_adapts_to_disk_latency_and_parent_load() {
        // Fast disk + no parent load grows window toward UPLOAD_CREDIT_MAX_BYTES.
        let (grown, _) = compute_next_upload_credit_window(
            UPLOAD_CREDIT_INITIAL_BYTES,
            std::time::Duration::from_millis(5),
            false,
        );
        assert!(grown > UPLOAD_CREDIT_INITIAL_BYTES);
        assert!(grown <= UPLOAD_CREDIT_MAX_BYTES);

        // Slow disk (> 100 ms) halves the window.
        let (slowed, _) = compute_next_upload_credit_window(
            UPLOAD_CREDIT_MAX_BYTES,
            std::time::Duration::from_millis(180),
            false,
        );
        assert_eq!(slowed, UPLOAD_CREDIT_MAX_BYTES / 2);

        // Parent session under load shrinks window and clamps at UPLOAD_CREDIT_MIN_BYTES.
        let (loaded, _) = compute_next_upload_credit_window(
            UPLOAD_CREDIT_INITIAL_BYTES,
            std::time::Duration::from_millis(2),
            true,
        );
        assert_eq!(loaded, UPLOAD_CREDIT_INITIAL_BYTES / 2);
        let (floor, _) = compute_next_upload_credit_window(
            UPLOAD_CREDIT_MIN_BYTES,
            std::time::Duration::from_millis(250),
            true,
        );
        assert_eq!(floor, UPLOAD_CREDIT_MIN_BYTES);
    }

    #[tokio::test]
    async fn striped_upload_verifies_sha256_commits_atomically_and_preserves_existing_file() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_test_available_disk_bytes_override(None);
        let dir = test_upload_tempdir();
        let dest_str = dir.path().to_str().unwrap().to_string();
        let sid = meshharbor_id::ObjectId::new();

        // Create 400 KiB payload across 4 stripes (100 KiB each), written in reverse stripe order.
        let total_size = 400 * 1024usize;
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);
        let stripe_len = 100 * 1024usize;

        for idx in (0..4u8).rev() {
            let stripe_id = format!("tx-4s-s{idx}");
            let offset = (idx as usize * stripe_len) as u64;
            let grant = begin_child_upload_stripe(
                sid,
                "tx-4s".into(),
                stripe_id.clone(),
                idx,
                4,
                offset,
                stripe_len as u64,
                "archive.bin".into(),
                total_size as u64,
                expected_sha.clone(),
                None,
                Some(dest_str.clone()),
                false,
            )
            .await
            .expect("begin stripe");
            assert!(grant.credit_bytes >= stripe_len as u64);

            // Final destination must NOT exist while upload is still in flight.
            assert!(!dir.path().join("archive.bin").exists());

            let slice = &payload[idx as usize * stripe_len..(idx as usize + 1) * stripe_len];
            for chunk in slice.chunks(16 * 1024) {
                write_child_upload_chunk(sid, "tx-4s", &stripe_id, chunk, false)
                    .await
                    .expect("write chunk");
            }
            let outcome = finish_child_upload_stripe(sid, "tx-4s", &stripe_id, stripe_len as u64)
                .await
                .expect("finish stripe");
            if idx > 0 {
                assert!(matches!(
                    outcome,
                    ChildUploadEofOutcome::StripeWaiting { .. }
                ));
                assert!(!dir.path().join("archive.bin").exists());
            } else {
                match outcome {
                    ChildUploadEofOutcome::Completed {
                        final_path,
                        bytes,
                        sha256,
                        ..
                    } => {
                        assert_eq!(bytes, total_size as u64);
                        assert_eq!(sha256, expected_sha);
                        assert_eq!(
                            files_dir::strip_verbatim(final_path),
                            files_dir::strip_verbatim(
                                std::fs::canonicalize(dir.path()).unwrap().join("archive.bin")
                            )
                        );
                    }
                    other => panic!("expected Completed on final stripe, got {other:?}"),
                }
            }
        }

        assert_eq!(
            std::fs::read(dir.path().join("archive.bin")).unwrap(),
            payload
        );
        assert!(no_part_files_remain(dir.path()));

        // Uploading again with the same filename must NOT overwrite `archive.bin`:
        // it must land at `archive (1).bin` and keep `archive.bin` intact.
        let second_payload = b"second-distinct-upload-payload".to_vec();
        let second_sha = sha256_hex(&second_payload);
        begin_child_upload_stripe(
            sid,
            "tx-no-overwrite".into(),
            "tx-no-overwrite-s0".into(),
            0,
            1,
            0,
            second_payload.len() as u64,
            "archive.bin".into(),
            second_payload.len() as u64,
            second_sha.clone(),
            None,
            Some(dest_str),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(
            sid,
            "tx-no-overwrite",
            "tx-no-overwrite-s0",
            &second_payload,
            false,
        )
        .await
        .unwrap();
        let outcome2 = finish_child_upload_stripe(
            sid,
            "tx-no-overwrite",
            "tx-no-overwrite-s0",
            second_payload.len() as u64,
        )
        .await
        .unwrap();
        match outcome2 {
            ChildUploadEofOutcome::Completed { final_path, .. } => {
                assert_eq!(
                    files_dir::strip_verbatim(final_path),
                    files_dir::strip_verbatim(
                        std::fs::canonicalize(dir.path())
                            .unwrap()
                            .join("archive (2).bin")
                    )
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert_eq!(
            std::fs::read(dir.path().join("archive.bin")).unwrap(),
            payload
        );
        assert_eq!(
            std::fs::read(dir.path().join("archive (2).bin")).unwrap(),
            second_payload
        );
        assert!(no_part_files_remain(dir.path()));
    }

    #[tokio::test]
    async fn sha256_mismatch_abort_revocation_and_credit_violation_delete_temp_file_fail_closed() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_test_available_disk_bytes_override(None);
        let dir = test_upload_tempdir();
        let dest_str = dir.path().to_str().unwrap().to_string();
        let sid = meshharbor_id::ObjectId::new();

        // 1. SHA-256 mismatch -> error + temp `.part` deleted + no final file.
        let data = b"tampered-bytes-on-wire";
        let wrong_sha =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        begin_child_upload_stripe(
            sid,
            "tx-bad-sha".into(),
            "tx-bad-sha-s0".into(),
            0,
            1,
            0,
            data.len() as u64,
            "bad-sha.bin".into(),
            data.len() as u64,
            wrong_sha,
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(sid, "tx-bad-sha", "tx-bad-sha-s0", data, false)
            .await
            .unwrap();
        let err = finish_child_upload_stripe(sid, "tx-bad-sha", "tx-bad-sha-s0", data.len() as u64)
            .await
            .expect_err("wrong sha256 must fail closed");
        assert!(
            format!("{err:#}").contains("SHA-256 verification failed"),
            "{err:#}"
        );
        assert!(!dir.path().join("bad-sha.bin").exists());
        assert!(no_part_files_remain(dir.path()));

        // 2. Concurrent upload to the same target path is rejected while first is active;
        //    aborting the session's uploads deletes the `.part` file and frees the lock.
        let valid_sha = sha256_hex(data);
        begin_child_upload_stripe(
            sid,
            "tx-active-1".into(),
            "tx-active-1-s0".into(),
            0,
            1,
            0,
            data.len() as u64,
            "exclusive.bin".into(),
            data.len() as u64,
            valid_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(sid, "tx-active-1", "tx-active-1-s0", &data[..8], false)
            .await
            .unwrap();
        assert!(
            !no_part_files_remain(dir.path()),
            "in-flight upload must have a .part file before abort"
        );

        let dup_err = begin_child_upload_stripe(
            meshharbor_id::ObjectId::new(),
            "tx-active-2".into(),
            "tx-active-2-s0".into(),
            0,
            1,
            0,
            data.len() as u64,
            "exclusive.bin".into(),
            data.len() as u64,
            valid_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .expect_err("second concurrent upload to same target path must be rejected");
        assert!(
            format!("{dup_err:#}").contains("already active"),
            "{dup_err:#}"
        );

        // Revoke / abort session uploads -> `.part` deleted and target path unlocked.
        let aborted = abort_session_child_uploads(sid).await;
        assert_eq!(aborted, 1);
        assert!(no_part_files_remain(dir.path()));
        assert!(!dir.path().join("exclusive.bin").exists());

        // 3. Exceeding granted receiver credit window fails closed and deletes `.part`.
        let big_len = (UPLOAD_CREDIT_MIN_BYTES + 4096) as usize;
        let big_data = vec![0x5au8; big_len];
        let big_sha = sha256_hex(&big_data);
        let grant = begin_child_upload_stripe(
            sid,
            "tx-over-credit".into(),
            "tx-over-credit-s0".into(),
            0,
            1,
            0,
            big_len as u64,
            "over-credit.bin".into(),
            big_len as u64,
            big_sha,
            None,
            Some(dest_str),
            true, // parent_under_load = true -> initial credit is UPLOAD_CREDIT_MIN_BYTES (64 KiB)
        )
        .await
        .unwrap();
        assert_eq!(grant.credit_bytes, UPLOAD_CREDIT_MIN_BYTES);
        let credit_err =
            write_child_upload_chunk(sid, "tx-over-credit", "tx-over-credit-s0", &big_data, true)
                .await
                .expect_err("sending more bytes than granted credit window must fail closed");
        assert!(
            format!("{credit_err:#}").contains("exceeded receiver credit window"),
            "{credit_err:#}"
        );
        assert!(no_part_files_remain(dir.path()));
        assert!(!dir.path().join("over-credit.bin").exists());
    }

    #[tokio::test]
    async fn disk_space_preflight_and_path_traversal_or_symlink_escapes_are_rejected() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        let dir = test_upload_tempdir();
        let dest_str = dir.path().to_str().unwrap().to_string();
        let sid = meshharbor_id::ObjectId::new();
        let valid_sha = sha256_hex(b"hello");

        // 1. Disk space check: simulate only 1024 bytes free, attempt 4096-byte upload.
        set_test_available_disk_bytes_override(Some(1024));
        let space_err = begin_child_upload_stripe(
            sid,
            "tx-no-space".into(),
            "tx-no-space-s0".into(),
            0,
            1,
            0,
            4096,
            "too-large.bin".into(),
            4096,
            valid_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .expect_err(
            "upload exceeding available disk space must be rejected before creating temp file",
        );
        set_test_available_disk_bytes_override(None);
        assert!(
            format!("{space_err:#}").contains("insufficient disk space"),
            "{space_err:#}"
        );
        assert!(no_part_files_remain(dir.path()));

        // 2. Reject `..` traversal in rel_path.
        for bad_rel in ["../escape.bin", "sub/../../escape.bin", "/abs/escape.bin"] {
            let err = begin_child_upload_stripe(
                sid,
                format!("tx-rel-{bad_rel}"),
                "s0".into(),
                0,
                1,
                0,
                5,
                "escape.bin".into(),
                5,
                valid_sha.clone(),
                Some(bad_rel.into()),
                Some(dest_str.clone()),
                false,
            )
            .await
            .expect_err("path traversal in rel_path must be rejected");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("rel_path") || msg.contains("escape"),
                "unexpected error for {bad_rel}: {msg}"
            );
        }

        // 3. Reject forbidden dest_path (`/etc`) and symlink target.
        let etc_err = begin_child_upload_stripe(
            sid,
            "tx-etc".into(),
            "s0".into(),
            0,
            1,
            0,
            5,
            "passwd".into(),
            5,
            valid_sha.clone(),
            None,
            Some("/etc".into()),
            false,
        )
        .await
        .expect_err("upload to /etc must be rejected");
        assert!(
            format!("{etc_err:#}").contains("dest_path refused")
                || format!("{etc_err:#}").contains("/etc")
                || (cfg!(windows) && format!("{etc_err:#}").contains("must be an absolute path")),
            "{etc_err:#}"
        );

        #[cfg(unix)]
        {
            let outside = test_upload_tempdir();
            let sym_dir = dir.path().join("sym-dir");
            std::os::unix::fs::symlink(outside.path(), &sym_dir).unwrap();
            let sym_dir_err = begin_child_upload_stripe(
                sid,
                "tx-sym-dir".into(),
                "s0".into(),
                0,
                1,
                0,
                5,
                "escape.bin".into(),
                5,
                valid_sha.clone(),
                None,
                Some(sym_dir.to_str().unwrap().into()),
                false,
            )
            .await
            .expect_err("upload through symlink dest_path must be rejected");
            assert!(
                format!("{sym_dir_err:#}").contains("symlink"),
                "{sym_dir_err:#}"
            );

            let sym_file = dir.path().join("planted.bin");
            std::os::unix::fs::symlink(outside.path().join("target.bin"), &sym_file).unwrap();
            let sym_file_err = begin_child_upload_stripe(
                sid,
                "tx-sym-file".into(),
                "s0".into(),
                0,
                1,
                0,
                5,
                "planted.bin".into(),
                5,
                valid_sha,
                None,
                Some(dest_str),
                false,
            )
            .await
            .expect_err("upload targeting a symlink filename must be rejected");
            assert!(
                format!("{sym_file_err:#}").contains("symlink"),
                "{sym_file_err:#}"
            );
            assert!(!outside.path().join("target.bin").exists());
        }
    }

    #[tokio::test]
    async fn eight_stripe_child_upload_succeeds_and_ninth_stripe_is_rejected() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_test_available_disk_bytes_override(None);
        let dir = test_upload_tempdir();
        let dest_str = dir.path().to_str().unwrap().to_string();
        let sid = meshharbor_id::ObjectId::new();

        // Reject stripe_count = 9 (> MAX_UPLOAD_CHILD_STRIPES = 8) and stripe_index = 8 when stripe_count = 8.
        let valid_sha = sha256_hex(b"hello-world");
        let err_nine = begin_child_upload_stripe(
            sid,
            "tx-9stripes".into(),
            "tx-9stripes-s0".into(),
            0,
            MAX_UPLOAD_CHILD_STRIPES + 1,
            0,
            11,
            "nine.bin".into(),
            11,
            valid_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .expect_err("9 upload stripes must be rejected");
        assert!(
            format!("{err_nine:#}").contains("invalid child upload stripe configuration (0/9)"),
            "{err_nine:#}"
        );

        let err_idx8 = begin_child_upload_stripe(
            sid,
            "tx-idx8".into(),
            "tx-idx8-s8".into(),
            MAX_UPLOAD_CHILD_STRIPES,
            MAX_UPLOAD_CHILD_STRIPES,
            0,
            11,
            "idx8.bin".into(),
            11,
            valid_sha,
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .expect_err("stripe_index = 8 (9th stripe) must be rejected");
        assert!(
            format!("{err_idx8:#}").contains("invalid child upload stripe configuration (8/8)"),
            "{err_idx8:#}"
        );
        assert!(no_part_files_remain(dir.path()));

        // Complete an 8-stripe upload out-of-order and verify parent_under_load window halving across all 8 stripes.
        let stripe_len = 128 * 1024usize;
        let total_size = stripe_len * (MAX_UPLOAD_CHILD_STRIPES as usize);
        let payload: Vec<u8> = (0..total_size)
            .map(|i| ((i * 53 + 19) & 0xff) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);

        for idx in (0..MAX_UPLOAD_CHILD_STRIPES).rev() {
            let stripe_id = format!("tx-8s-s{idx}");
            let offset = (idx as u64) * (stripe_len as u64);
            let grant = begin_child_upload_stripe(
                sid,
                "tx-8s".into(),
                stripe_id.clone(),
                idx,
                MAX_UPLOAD_CHILD_STRIPES,
                offset,
                stripe_len as u64,
                "eight-stripes.bin".into(),
                total_size as u64,
                expected_sha.clone(),
                None,
                Some(dest_str.clone()),
                false,
            )
            .await
            .expect("begin 8-stripe upload");
            assert_eq!(
                grant.credit_bytes,
                UPLOAD_CREDIT_INITIAL_BYTES.min(stripe_len as u64)
            );

            let slice = &payload[idx as usize * stripe_len..(idx as usize + 1) * stripe_len];
            for (c_idx, chunk) in slice.chunks(16 * 1024).enumerate() {
                // Trigger parent_under_load = true at 64 KiB (c_idx == 3, unacked == UPLOAD_CREDIT_REPLENISH_BYTES)
                let repl = write_child_upload_chunk(sid, "tx-8s", &stripe_id, chunk, c_idx == 3)
                    .await
                    .expect("write 8-stripe chunk");
                if c_idx == 3 {
                    let rep = repl
                        .expect("parent_under_load at replenish threshold triggers credit halving");
                    assert_eq!(rep.window_halvings, 1);
                }
            }
            let outcome = finish_child_upload_stripe(sid, "tx-8s", &stripe_id, stripe_len as u64)
                .await
                .expect("finish 8-stripe");
            if idx > 0 {
                assert!(matches!(
                    outcome,
                    ChildUploadEofOutcome::StripeWaiting { .. }
                ));
            } else {
                match outcome {
                    ChildUploadEofOutcome::Completed {
                        final_path,
                        bytes,
                        sha256,
                        ..
                    } => {
                        assert_eq!(bytes, total_size as u64);
                        assert_eq!(sha256, expected_sha);
                        assert_eq!(
                            files_dir::strip_verbatim(final_path),
                            files_dir::strip_verbatim(
                                std::fs::canonicalize(dir.path())
                                    .unwrap()
                                    .join("eight-stripes.bin")
                            )
                        );
                    }
                    other => panic!("expected Completed on 8th stripe, got {other:?}"),
                }
            }
        }
        assert_eq!(
            std::fs::read(dir.path().join("eight-stripes.bin")).unwrap(),
            payload
        );
        assert!(no_part_files_remain(dir.path()));
    }

    #[tokio::test]
    async fn end_verified_enforces_sha256_and_cleans_up_on_mismatch() {
        let dir = test_upload_tempdir();
        let dest = dir.path().to_str().unwrap();
        let payload = b"meshharbor-0.5.1-sha256-verified-upload-payload";
        let good_sha = sha256_hex(payload);
        let bad_sha = "0".repeat(64);

        // 1. Mismatched SHA-256 fails closed, deletes partial, removes registry, leaves dest clean.
        let h1 = FilesHandler::new();
        h1.begin("up-bad-sha".into(), "secret.bin".into(), payload.len() as u64, None, Some(dest.into()))
            .await
            .unwrap();
        h1.chunk(payload).await.unwrap();
        let err = h1
            .end_verified("up-bad-sha", Some(&bad_sha))
            .await
            .expect_err("SHA-256 mismatch must fail closed");
        assert!(format!("{err:#}").contains("SHA-256 verification failed"), "{err:#}");
        assert!(!dir.path().join("secret.bin").exists());
        assert!(!dir.path().join(".meshharbor-partial").join("up-bad-sha").exists());

        // 2. Matching SHA-256 commits atomically and returns the exact digest.
        let h2 = FilesHandler::new();
        h2.begin("up-good-sha".into(), "secret.bin".into(), payload.len() as u64, None, Some(dest.into()))
            .await
            .unwrap();
        h2.chunk(payload).await.unwrap();
        let (path, bytes, sha256) = h2
            .end_verified("up-good-sha", Some(&good_sha))
            .await
            .expect("matching SHA-256 must commit");
        assert_eq!(sha256, good_sha);
        assert_eq!(bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), payload);
    }

    #[tokio::test]
    async fn resume_incoming_verified_detects_corrupt_prefix_and_returns_prefix_sha256() {
        let dir = test_upload_tempdir();
        let dest = dir.path().to_str().unwrap();
        let part1: Vec<u8> = (0..(256 * 1024)).map(|i| (i & 0xff) as u8).collect();
        let part2: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 3 + 7) & 0xff) as u8).collect();
        let mut full = Vec::new();
        full.extend_from_slice(&part1);
        full.extend_from_slice(&part2);

        let h1 = FilesHandler::new();
        h1.begin("up-prefix-1".into(), "resumed.bin".into(), full.len() as u64, None, Some(dest.into()))
            .await
            .unwrap();
        h1.chunk(&part1).await.unwrap();
        h1.abort().await;

        // Matching prefix SHA-256 accepts 256 KiB and echoes exact prefix_sha256.
        let h2 = FilesHandler::new();
        let good_prefix = sha256_hex(&part1);
        let acc = h2
            .resume_incoming_verified("up-prefix-1", part1.len() as u64, Some(&good_prefix))
            .await
            .expect("matching prefix must resume");
        assert_eq!(acc.accepted_offset, part1.len() as u64);
        assert_eq!(acc.prefix_sha256.as_deref(), Some(good_prefix.as_str()));
        h2.abort().await;

        // Corrupt expected prefix forces clean reset to offset 0 (no silent corruption!).
        let h3 = FilesHandler::new();
        let wrong_prefix = "f".repeat(64);
        let reset = h3
            .resume_incoming_verified("up-prefix-1", part1.len() as u64, Some(&wrong_prefix))
            .await
            .expect("corrupt prefix must reset cleanly to 0");
        assert_eq!(reset.accepted_offset, 0);
        assert!(reset.prefix_sha256.is_none());

        // Re-upload whole file from 0 and verify final SHA-256.
        h3.chunk(&full).await.unwrap();
        let (path, _bytes, _sha) = h3
            .end_verified("up-prefix-1", Some(&sha256_hex(&full)))
            .await
            .expect("re-upload after prefix reset must succeed");
        assert_eq!(std::fs::read(&path).unwrap(), full);
    }

    #[tokio::test]
    async fn begin_outgoing_range_checked_rejects_mutated_etag() {
        let dir = test_upload_tempdir();
        let path = dir.path().join("mutable.bin");
        std::fs::write(&path, b"version-one-data").unwrap();

        let h = FilesHandler::new();
        let offer1 = h
            .begin_outgoing_range_checked("dl-1".into(), path.to_str().unwrap(), Some(0), None, None)
            .await
            .unwrap();
        let etag1 = offer1.etag.clone().expect("etag populated for regular file");
        h.finish_outgoing("dl-1").await;

        // Matching ETag resumes cleanly.
        let offer2 = h
            .begin_outgoing_range_checked("dl-2".into(), path.to_str().unwrap(), Some(4), None, Some(&etag1))
            .await
            .unwrap();
        assert_eq!(offer2.etag.as_deref(), Some(etag1.as_str()));
        assert_eq!(offer2.offset, 4);
        h.finish_outgoing("dl-2").await;

        // Mutate the file -> size changes -> ETag changes -> resume MUST be refused!
        std::fs::write(&path, b"version-two-mutated-longer-data").unwrap();
        let err = h
            .begin_outgoing_range_checked("dl-3".into(), path.to_str().unwrap(), Some(4), None, Some(&etag1))
            .await
            .expect_err("mutated file must trigger etag mismatch");
        assert!(format!("{err:#}").contains("etag mismatch"), "{err:#}");
    }

    #[tokio::test]
    async fn drop_child_upload_stripe_preserves_siblings_and_allows_retry() {
        let _guard = FILES_DIR_TEST_LOCK.lock().await;
        set_test_available_disk_bytes_override(None);
        let dir = test_upload_tempdir();
        let dest_str = dir.path().to_str().unwrap().to_string();
        let sid = meshharbor_id::ObjectId::new();

        let stripe_len = 64 * 1024usize;
        let payload: Vec<u8> = (0..(stripe_len * 2))
            .map(|i| ((i * 29 + 5) & 0xff) as u8)
            .collect();
        let expected_sha = sha256_hex(&payload);

        // Stripe 0 completes cleanly.
        begin_child_upload_stripe(
            sid,
            "tx-retry".into(),
            "tx-retry-s0".into(),
            0,
            2,
            0,
            stripe_len as u64,
            "retry.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(sid, "tx-retry", "tx-retry-s0", &payload[..stripe_len], false)
            .await
            .unwrap();
        let s0_out = finish_child_upload_stripe(sid, "tx-retry", "tx-retry-s0", stripe_len as u64)
            .await
            .unwrap();
        assert!(matches!(s0_out, ChildUploadEofOutcome::StripeWaiting { .. }));

        // Stripe 1 starts, writes half, then its child DC drops!
        begin_child_upload_stripe(
            sid,
            "tx-retry".into(),
            "tx-retry-s1".into(),
            1,
            2,
            stripe_len as u64,
            stripe_len as u64,
            "retry.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(
            sid,
            "tx-retry",
            "tx-retry-s1",
            &payload[stripe_len..stripe_len + 16 * 1024],
            false,
        )
        .await
        .unwrap();

        // Child DC closes -> drop ONLY unfinished stripe 1 (sibling stripe 0 stays intact!).
        drop_child_upload_stripe(sid, "tx-retry", Some("tx-retry-s1")).await;

        // Retrying stripe 1 with a fresh stripe_id succeeds and commits the complete file!
        begin_child_upload_stripe(
            sid,
            "tx-retry".into(),
            "tx-retry-s1-r1".into(),
            1,
            2,
            stripe_len as u64,
            stripe_len as u64,
            "retry.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        // Also prove in-flight retry supersede: if a second retry arrives BEFORE
        // the old unfinished stripe's DC close fires, the unfinished stripe is
        // cleanly superseded without wiping sibling stripe 0!
        write_child_upload_chunk(
            sid,
            "tx-retry",
            "tx-retry-s1-r1",
            &payload[stripe_len..stripe_len + 8 * 1024],
            false,
        )
        .await
        .unwrap();
        begin_child_upload_stripe(
            sid,
            "tx-retry".into(),
            "tx-retry-s1-r2".into(),
            1,
            2,
            stripe_len as u64,
            stripe_len as u64,
            "retry.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        // Late chunk on superseded stripe_id MUST be rejected without killing the session!
        assert!(
            write_child_upload_chunk(
                sid,
                "tx-retry",
                "tx-retry-s1-r1",
                &payload[stripe_len..stripe_len + 1024],
                false,
            )
            .await
            .is_err()
        );
        write_child_upload_chunk(
            sid,
            "tx-retry",
            "tx-retry-s1-r2",
            &payload[stripe_len..],
            false,
        )
        .await
        .unwrap();
        let final_out =
            finish_child_upload_stripe(sid, "tx-retry", "tx-retry-s1-r2", stripe_len as u64)
                .await
                .unwrap();
        match final_out {
            ChildUploadEofOutcome::Completed { bytes, sha256, .. } => {
                assert_eq!(bytes, payload.len() as u64);
                assert_eq!(sha256, expected_sha);
            }
            other => panic!("expected Completed after stripe retry, got {other:?}"),
        }
        assert_eq!(std::fs::read(dir.path().join("retry.bin")).unwrap(), payload);
        assert!(no_part_files_remain(dir.path()));
    }

    #[tokio::test]
    async fn audit_wire_id_rejects_path_traversal_and_separators() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().to_string_lossy().to_string();
        let h = FilesHandler::new();
        for bad in ["", "../escape", "a/b", "a\\b", "..", "id with spaces"] {
            assert!(
                h.begin(bad.into(), "ok.bin".into(), 10, None, Some(&dest))
                    .await
                    .is_err(),
                "begin must reject bad id {bad:?}"
            );
            assert!(
                h.resume_incoming_verified(bad, 0, None).await.is_err(),
                "resume must reject bad id {bad:?}"
            );
            assert!(
                !h.cancel_incoming(bad).await,
                "cancel must refuse bad id {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_owner_scope_isolates_resume_cancel_and_receipts() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "scope-iso-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let org_h = FilesHandler::new();
        let share_h = FilesHandler::acting_as(FsAs::Daemon);

        org_h
            .begin(id.clone(), "secret.bin".into(), 16, None, Some(&dest))
            .await
            .unwrap();
        org_h.chunk(b"01234567").await.unwrap();
        org_h.abort().await;

        // Share handler MUST NOT resume or cancel org handler's partial!
        assert!(
            share_h.resume_incoming_verified(&id, 0, None).await.is_err(),
            "cross-scope resume must be refused"
        );
        assert!(
            !share_h.cancel_incoming(&id).await,
            "cross-scope cancel must be refused"
        );

        // Same-scope org handler resumes and commits cleanly.
        let resumed = org_h.resume_incoming_verified(&id, 0, None).await.unwrap();
        assert_eq!(resumed.accepted_offset, 0);
        org_h.chunk(b"0123456789abcdef").await.unwrap();
        let (path, bytes, sha) = org_h.end_verified(&id, None).await.unwrap();
        assert_eq!(bytes, 16);
        assert_eq!(
            org_h.lookup_committed_receipt(&id),
            Some((path, bytes, sha))
        );
        assert!(
            share_h.lookup_committed_receipt(&id).is_none(),
            "cross-scope committed receipt lookup must return None"
        );
    }

    #[tokio::test]
    async fn audit_end_verified_rejects_extra_trailing_bytes_on_disk() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "exact-eof-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let h = FilesHandler::new();
        h.begin(id.clone(), "exact.bin".into(), 8, None, Some(&dest))
            .await
            .unwrap();
        h.chunk(b"12345678").await.unwrap();

        // Append extra bytes behind the handler's back before end_verified
        // (> 8 bytes so even before tokio::fs::File flushes [0..8], total length exceeds 8).
        let data_path = partial_dir_for(dir.path(), &id).join("data");
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&data_path)
            .unwrap();
        f.write_all(b"TRAILING_EXTRA_BYTES").unwrap();
        drop(f);

        // Also directly assert sha256_file_exact_eof refuses trailing bytes beyond expected.
        let exact_err = sha256_file_exact_eof(&data_path, 8).unwrap_err();
        assert!(
            exact_err.to_string().contains("exceeded declared size"),
            "sha256_file_exact_eof must reject trailing bytes, got: {exact_err}"
        );

        let err = h.end_verified(&id, None).await.unwrap_err();
        assert!(
            err.to_string().contains("does not match declared size")
                || err.to_string().contains("exceeded declared size"),
            "expected trailing-bytes rejection, got: {err}"
        );
        assert!(!dir.path().join("exact.bin").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_folder_upload_rejects_symlink_escape() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let outside = test_upload_tempdir();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape_link")).unwrap();

        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "symlink-esc-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let h = FilesHandler::new();
        h.begin(
            id.clone(),
            "pwn.txt".into(),
            5,
            Some("escape_link/pwn.txt"),
            Some(&dest),
        )
        .await
        .unwrap();
        h.chunk(b"hello").await.unwrap();

        let err = h.end_verified(&id, None).await.unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink escape rejection, got: {err}"
        );
        assert!(
            !outside.path().join("pwn.txt").exists(),
            "file must NEVER be published outside destination via symlink"
        );
    }

    #[tokio::test]
    async fn audit_r2_distinct_share_grants_same_os_account_are_isolated() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "grant-iso-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let grant_a = FilesHandler::acting_as_grant(FsAs::Daemon, meshharbor_id::ObjectId::new());
        let grant_b = FilesHandler::acting_as_grant(FsAs::Daemon, meshharbor_id::ObjectId::new());

        grant_a
            .begin(id.clone(), "a.bin".into(), 8, None, Some(&dest))
            .await
            .unwrap();
        grant_a.chunk(b"1234").await.unwrap();
        grant_a.abort().await;

        // Distinct share grant backed by the SAME OS account must NOT resume or cancel grant_a's partial!
        assert!(
            grant_b.resume_incoming_verified(&id, 0, None).await.is_err(),
            "different share grant must not resume grant_a partial"
        );
        assert!(
            !grant_b.cancel_incoming(&id).await,
            "different share grant must not cancel grant_a partial"
        );

        grant_a.resume_incoming_verified(&id, 0, None).await.unwrap();
        grant_a.chunk(b"12345678").await.unwrap();
        let (path, bytes, sha) = grant_a.end_verified(&id, None).await.unwrap();
        assert_eq!(bytes, 8);
        assert_eq!(
            grant_a.lookup_committed_receipt(&id),
            Some((path, bytes, sha))
        );
        assert!(grant_b.lookup_committed_receipt(&id).is_none());
    }

    #[tokio::test]
    async fn audit_r2_blank_or_whitespace_digests_fail_closed_and_rebegin_invalidates_receipt() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "strict-sha-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let h = FilesHandler::new();
        h.begin(id.clone(), "s.bin".into(), 4, None, Some(&dest))
            .await
            .unwrap();
        h.chunk(b"abcd").await.unwrap();

        // Blank and whitespace-only digests MUST fail closed (NOT downgrade to None).
        for bad in ["", "   ", "\t\n"] {
            assert!(
                h.end_verified(&id, Some(bad)).await.is_err(),
                "end_verified must reject blank digest {bad:?}"
            );
            assert!(
                h.resume_incoming_verified(&id, 0, Some(bad)).await.is_err(),
                "resume_incoming_verified must reject blank digest {bad:?}"
            );
        }

        // Complete cleanly, verify receipt recorded, then re-begin same ID and
        // confirm the stale receipt is immediately invalidated.
        let h2 = FilesHandler::new();
        let id2 = format!("{id}-2");
        h2.begin(id2.clone(), "v1.bin".into(), 4, None, Some(&dest))
            .await
            .unwrap();
        h2.chunk(b"1111").await.unwrap();
        let (p1, _, _) = h2.end_verified(&id2, None).await.unwrap();
        assert_eq!(h2.lookup_committed_receipt(&id2).unwrap().0, p1);

        h2.begin(id2.clone(), "v2.bin".into(), 4, None, Some(&dest))
            .await
            .unwrap();
        assert!(
            h2.lookup_committed_receipt(&id2).is_none(),
            "new begin with reused wire ID must invalidate stale committed receipt"
        );
        h2.cancel_incoming(&id2).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn audit_r2_outgoing_get_rejects_fifo_without_blocking() {
        let dir = test_upload_tempdir();
        let fifo = dir.path().join("no-writer.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let h = FilesHandler::new();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            h.begin_outgoing_range_checked("fifo-1".into(), fifo.to_str().unwrap(), None, None, None),
        )
        .await
        .expect("GET on FIFO with no writer MUST NOT block worker threads");
        assert!(res.is_err(), "GET on FIFO must fail closed");
    }

    #[tokio::test]
    async fn r3_null_digests_fail_closed_and_x14_receipt_validates_metadata() {
        // Explicit JSON `null` for `sha256` / `sha256_prefix` MUST fail deserialization.
        assert!(
            serde_json::from_str::<FilesIncoming>(r#"{"t":"files:end","id":"t1","sha256":null}"#)
                .is_err(),
            "explicit null sha256 in files:end must fail closed"
        );
        assert!(
            serde_json::from_str::<FilesIncoming>(
                r#"{"t":"files:resume","id":"t1","offset":0,"sha256_prefix":null}"#
            )
            .is_err(),
            "explicit null sha256_prefix in files:resume must fail closed"
        );
        // Omitted fields remain valid for legacy peers.
        assert!(
            serde_json::from_str::<FilesIncoming>(r#"{"t":"files:end","id":"t1"}"#).is_ok()
        );
        assert!(
            serde_json::from_str::<FilesIncoming>(r#"{"t":"files:resume","id":"t1","offset":0}"#)
                .is_ok()
        );

        // X14 committed receipt must require matching size/sha256/name/rel_path/dest_path.
        let sid = meshharbor_id::ObjectId::new();
        let sha = "a".repeat(64);
        record_x14_committed_receipt(
            sid,
            "x14-r3".into(),
            PathBuf::from("/tmp/good.bin"),
            1024,
            sha.clone(),
            "good.bin".into(),
            None,
            Some("/tmp".into()),
        );
        assert!(
            lookup_x14_committed_receipt_matching(
                sid,
                "x14-r3",
                1024,
                &sha,
                "good.bin",
                None,
                Some("/tmp")
            )
            .is_some()
        );
        assert!(
            lookup_x14_committed_receipt_matching(
                sid,
                "x14-r3",
                1024,
                &sha,
                "different.bin",
                None,
                Some("/tmp")
            )
            .is_none(),
            "X14 receipt replay must reject mismatched filename"
        );
        assert!(
            lookup_x14_committed_receipt_matching(
                sid,
                "x14-r3",
                1024,
                &"b".repeat(64),
                "good.bin",
                None,
                Some("/tmp")
            )
            .is_none(),
            "X14 receipt replay must reject mismatched sha256"
        );
    }

    #[tokio::test]
    async fn r3_restored_meta_tampering_and_cross_grant_registry_miss_fail_closed() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let other_dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let id = format!(
            "r3-meta-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let grant_a = FilesHandler::acting_as_grant(FsAs::Daemon, meshharbor_id::ObjectId::new());
        grant_a
            .begin(id.clone(), "orig.bin".into(), 16, None, Some(&dest))
            .await
            .unwrap();
        grant_a.chunk(b"12345678").await.unwrap();
        grant_a.abort().await;

        // Tamper meta.json to redirect dest_dir to `other_dir` -> resume MUST reject!
        let meta_path = partial_dir_for(dir.path(), &id).join("meta.json");
        let mut meta: PartialMeta =
            serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
        meta.dest_dir = other_dir.path().to_path_buf();
        std::fs::write(&meta_path, serde_json::to_vec(&meta).unwrap()).unwrap();

        let err = grant_a
            .resume_incoming_verified(&id, 0, None)
            .await
            .expect_err("tampered dest_dir in meta.json must be rejected on resume");
        assert!(
            err.to_string().contains("does not match")
                || err.to_string().contains("destination"),
            "unexpected error: {err}"
        );
        grant_a.cancel_incoming(&id).await;
    }

    #[tokio::test]
    async fn r4_relative_folder_upload_refuses_entering_protected_agent_state() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let handler = FilesHandler::acting_as(FsAs::Daemon);

        let protected_rel = if cfg!(windows) {
            "ProgramData/meshharbor/evil.json"
        } else {
            "var/log/meshharbor/evil.json"
        };
        let err = handler
            .begin(
                "r4-rel-state-1".into(),
                "evil.json".into(),
                12,
                Some(protected_rel),
                Some(&dest),
            )
            .await
            .expect_err("single-DC relative path entering protected agent state must be refused");
        assert!(
            err.to_string().contains("protected agent state"),
            "unexpected error: {err}"
        );

        let sid = meshharbor_id::ObjectId::new();
        let sha = "a".repeat(64);
        let x14_err = begin_child_upload_stripe(
            sid,
            "r4-x14-state-1".into(),
            "stripe-0".into(),
            0,
            1,
            0,
            12,
            "evil.json".into(),
            12,
            sha,
            Some(protected_rel.into()),
            Some(dest),
            false,
        )
        .await
        .expect_err("X14 relative path entering .config/meshharbor must be refused");
        assert!(
            x14_err.to_string().contains("agent state"),
            "unexpected X14 error: {x14_err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_unix_resume_rejects_hard_linked_data_without_truncating_victim() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let victim = dir.path().join("victim.bin");
        let victim_bytes = vec![0x5Au8; 64 * 1024];
        std::fs::write(&victim, &victim_bytes).unwrap();

        let id = format!(
            "r4-hlink-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let handler = FilesHandler::acting_as(FsAs::Daemon);
        handler
            .begin(id.clone(), "upload.bin".into(), 128 * 1024, None, Some(&dest))
            .await
            .unwrap();
        handler.chunk(&vec![0x11u8; 4096]).await.unwrap();
        handler.abort().await;

        // Swap staged `data` with a hard link to `victim` (`nlink == 2`).
        let data_path = partial_dir_for(dir.path(), &id).join("data");
        std::fs::remove_file(&data_path).unwrap();
        std::fs::hard_link(&victim, &data_path).unwrap();

        let err = handler
            .resume_incoming_verified(&id, 0, None)
            .await
            .expect_err("resume must reject hard-linked data file (nlink != 1)");
        assert!(
            err.to_string().contains("multiply-linked"),
            "unexpected error: {err}"
        );
        // Critical: `victim` must remain completely untouched (NOT truncated to 0)!
        assert_eq!(std::fs::read(&victim).unwrap(), victim_bytes);
        handler.cancel_incoming(&id).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r4_zip_walk_skips_symlink_dir_escaping_root() {
        let root_dir = test_upload_tempdir();
        let outside_dir = test_upload_tempdir();
        std::fs::write(root_dir.path().join("inside.txt"), b"inside-ok").unwrap();
        std::fs::write(outside_dir.path().join("secret.txt"), b"outside-secret").unwrap();
        std::os::unix::fs::symlink(outside_dir.path(), root_dir.path().join("escape_link"))
            .unwrap();

        let mut zip_buf = Vec::new();
        let count = walk_and_zip(
            &mut zip_buf,
            root_dir.path(),
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(count, 2, "walk visits inside.txt + skipped symlink entry");
        let zip_str = String::from_utf8_lossy(&zip_buf);
        assert!(zip_str.contains("inside.txt") && zip_str.contains("inside-ok"));
        assert!(
            !zip_str.contains("outside-secret") && !zip_str.contains("secret.txt"),
            "symlinked directory escaping selected root must never enter ZIP stream"
        );
    }

    #[tokio::test]
    async fn r4_revoked_session_blocks_subsequent_child_upload_begin() {
        set_remote_browse_enabled(true);
        let dir = test_upload_tempdir();
        let dest = dir.path().to_string_lossy().to_string();
        let sid = meshharbor_id::ObjectId::new();
        mark_session_child_uploads_revoked(sid);

        let err = begin_child_upload_stripe(
            sid,
            "r4-revoked-1".into(),
            "stripe-0".into(),
            0,
            1,
            0,
            16,
            "blocked.bin".into(),
            16,
            "b".repeat(64),
            None,
            Some(dest),
            false,
        )
        .await
        .expect_err("revoked session must reject subsequent child upload begin");
        assert!(
            err.to_string().contains("revoked"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn durability_schedule_cadence_early_256k_sustained_4m_500ms_and_error_hold() {
        let t0 = std::time::Instant::now();
        let mut sched = DurabilitySchedule::new(0, t0);

        // Below 256 KiB early checkpoint: never triggers.
        assert!(!sched.should_sync(16 * 1024, t0));
        assert!(!sched.should_sync(FSYNC_THRESHOLD_BYTES - 1, t0));
        assert!(sched.should_sync(FSYNC_THRESHOLD_BYTES, t0));

        // Inject sync_data failure at 256 KiB: last_synced MUST stay 0!
        sched.record_sync_result(FSYNC_THRESHOLD_BYTES, t0, false);
        assert_eq!(sched.last_synced, 0);
        // No immediate storm retry on the next 16 KiB packet.
        assert!(!sched.should_sync(FSYNC_THRESHOLD_BYTES + 16 * 1024, t0));
        // Retries at next +256 KiB window (or 500 ms).
        assert!(sched.should_sync(
            FSYNC_THRESHOLD_BYTES + 16 * 1024,
            t0 + SUSTAINED_FSYNC_INTERVAL
        ));
        assert!(sched.should_sync(2 * FSYNC_THRESHOLD_BYTES, t0));

        // Retry succeeds at 512 KiB -> enters sustained 4 MiB / 500 ms mode.
        let t1 = t0 + std::time::Duration::from_millis(20);
        sched.record_sync_result(2 * FSYNC_THRESHOLD_BYTES, t1, true);
        assert_eq!(sched.last_synced, 2 * FSYNC_THRESHOLD_BYTES);

        // Sustained mode: < 4 MiB and < 500 ms does NOT sync.
        let before_4m = 2 * FSYNC_THRESHOLD_BYTES + SUSTAINED_FSYNC_THRESHOLD_BYTES - 16 * 1024;
        assert!(!sched.should_sync(before_4m, t1 + std::time::Duration::from_millis(100)));
        // Crossing +4 MiB triggers sync immediately even when < 500 ms.
        let at_4m = 2 * FSYNC_THRESHOLD_BYTES + SUSTAINED_FSYNC_THRESHOLD_BYTES;
        assert!(sched.should_sync(at_4m, t1 + std::time::Duration::from_millis(100)));

        // Record successful 4 MiB sync.
        let t2 = t1 + std::time::Duration::from_millis(100);
        sched.record_sync_result(at_4m, t2, true);
        assert_eq!(sched.last_synced, at_4m);

        // Slow-link time trigger: +16 KiB at 499 ms does NOT sync, at 500 ms DOES sync.
        assert!(!sched.should_sync(at_4m + 16 * 1024, t2 + std::time::Duration::from_millis(499)));
        assert!(sched.should_sync(at_4m + 16 * 1024, t2 + SUSTAINED_FSYNC_INTERVAL));

        // Failure in sustained mode MUST NOT advance last_synced either.
        let t3 = t2 + SUSTAINED_FSYNC_INTERVAL;
        sched.record_sync_result(at_4m + 16 * 1024, t3, false);
        assert_eq!(sched.last_synced, at_4m);
        // Succeeds on next window.
        let t4 = t3 + SUSTAINED_FSYNC_INTERVAL;
        assert!(sched.should_sync(at_4m + 32 * 1024, t4));
        sched.record_sync_result(at_4m + 32 * 1024, t4, true);
        assert_eq!(sched.last_synced, at_4m + 32 * 1024);
    }

    #[tokio::test]
    async fn last_synced_does_not_advance_when_sync_data_fails() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();
        let h = FilesHandler::new();
        let sync_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_hook = sync_calls.clone();
        h.set_test_sync_hook(Some(Arc::new(move |file| {
            let n = calls_for_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if n <= 2 {
                Err(std::io::Error::other("injected sync_data failure"))
            } else {
                file.sync_data()
            }
        })));

        let id = format!(
            "v72-sync-err-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let total = 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 17) & 0xff) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        h.begin(
            id.clone(),
            "sync-err.bin".into(),
            total as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // 1. Send first 256 KiB -> sync attempt #1 fails -> last_synced MUST remain 0.
        for chunk in payload[..256 * 1024].chunks(64 * 1024) {
            h.chunk(chunk).await.expect("chunk");
        }
        assert_eq!(sync_calls.load(Ordering::SeqCst), 1);
        {
            let guard = h.incoming.lock().await;
            let state = guard.as_ref().expect("active state");
            assert_eq!(
                state.last_synced, 0,
                "last_synced MUST NOT advance when sync_data fails"
            );
            assert_eq!(state.received, 256 * 1024);
        }

        // 2. One extra 16 KiB packet does NOT storm sync_data.
        h.chunk(&payload[256 * 1024..256 * 1024 + 16 * 1024])
            .await
            .expect("chunk");
        assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

        // 3. Complete next 256 KiB window (to 512 KiB) -> attempt #2 fails -> still 0.
        for chunk in payload[256 * 1024 + 16 * 1024..512 * 1024].chunks(16 * 1024) {
            h.chunk(chunk).await.expect("chunk");
        }
        assert_eq!(sync_calls.load(Ordering::SeqCst), 2);
        {
            let guard = h.incoming.lock().await;
            assert_eq!(guard.as_ref().expect("active state").last_synced, 0);
        }

        // 4. Complete next 256 KiB window (to 768 KiB) -> attempt #3 succeeds -> advances!
        for chunk in payload[512 * 1024..768 * 1024].chunks(16 * 1024) {
            h.chunk(chunk).await.expect("chunk");
        }
        assert_eq!(sync_calls.load(Ordering::SeqCst), 3);
        {
            let guard = h.incoming.lock().await;
            assert_eq!(
                guard.as_ref().expect("active state").last_synced,
                768 * 1024
            );
        }

        // 5. Final 256 KiB + verified commit succeeds byte-for-byte.
        for chunk in payload[768 * 1024..].chunks(16 * 1024) {
            h.chunk(chunk).await.expect("chunk");
        }
        let (final_path, bytes, sha) = h
            .end_verified(&id, Some(&expected_sha))
            .await
            .expect("end_verified");
        assert_eq!(bytes, total as u64);
        assert_eq!(sha, expected_sha);
        assert_eq!(std::fs::read(&final_path).unwrap(), payload);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn generation_takeover_barrier_drains_old_writer_before_new_generation_proceeds() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();

        let part1: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 7 + 3) & 0xff) as u8).collect();
        let part2: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 13 + 9) & 0xff) as u8).collect();
        let part3: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 23 + 11) & 0xff) as u8).collect();
        let mut prefix_512k = Vec::with_capacity(part1.len() + part2.len());
        prefix_512k.extend_from_slice(&part1);
        prefix_512k.extend_from_slice(&part2);
        let mut full = prefix_512k.clone();
        full.extend_from_slice(&part3);
        let prefix_sha = sha256_hex(&prefix_512k);
        let full_sha = sha256_hex(&full);

        // Deterministic gate that lets the first 256 KiB early-sync write finish,
        // then pauses generation 1's SECOND (pipelined, non-sync!) coalesced
        // 256 KiB write INSIDE `spawn_blocking` AFTER `chunk()` has already
        // returned and released `io_lock`. Generation 2's takeover MUST still
        // block inside `retire_and_drain(true)` until that background write
        // finishes, syncs, and closes its descriptor!
        struct GateReleaseGuard(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
        impl GateReleaseGuard {
            fn release(&self) {
                let (mu, cv) = &*self.0;
                *mu.lock().unwrap_or_else(|p| p.into_inner()) = true;
                cv.notify_all();
            }
        }
        impl Drop for GateReleaseGuard {
            fn drop(&mut self) {
                self.release();
            }
        }

        let write_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let write2_entered = Arc::new(tokio::sync::Notify::new());
        let write2_finished = Arc::new(AtomicBool::new(false));
        let release_gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let gate_guard = GateReleaseGuard(release_gate.clone());
        let sync_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let wc_hook = write_count.clone();
        let entered_hook = write2_entered.clone();
        let finished_hook = write2_finished.clone();
        let gate_hook = release_gate.clone();
        let sync_hook_cnt = sync_count.clone();

        let h1 = FilesHandler::new();
        // Decouple from wall-clock 500 ms sync timing so slow disk syncs in
        // phase 1 can never cause phase 2 to enter `write_and_sync()` before
        // the test releases the write gate.
        let fixed_now = std::time::Instant::now();
        h1.set_test_clock(Some(Arc::new(move || fixed_now)));
        h1.set_test_write_hook(Some(Arc::new(move |file, buf| {
            use std::io::Write as _;
            let call = wc_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 2 {
                entered_hook.notify_one();
                let (mu, cv) = &*gate_hook;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut released = mu.lock().unwrap_or_else(|p| p.into_inner());
                while !*released {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "test write gate timed out after 5s",
                        ));
                    }
                    let (guard, wait_res) =
                        cv.wait_timeout(released, rem).unwrap_or_else(|p| p.into_inner());
                    released = guard;
                    if wait_res.timed_out() && !*released {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "test write gate timed out after 5s",
                        ));
                    }
                }
                file.write_all(buf)?;
                finished_hook.store(true, Ordering::SeqCst);
                Ok(())
            } else {
                file.write_all(buf)
            }
        })));
        h1.set_test_sync_hook(Some(Arc::new(move |file| {
            sync_hook_cnt.fetch_add(1, Ordering::SeqCst);
            file.sync_data()
        })));

        let id = format!(
            "v72-takeover-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h1.begin(
            id.clone(),
            "takeover.bin".into(),
            full.len() as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // Phase 1: send first 256 KiB -> early sync completes cleanly (sync #1).
        for c in part1.chunks(16 * 1024) {
            h1.chunk(c).await.expect("gen1 part1 chunk");
        }
        assert_eq!(sync_count.load(Ordering::SeqCst), 1);

        // Phase 2: send next 256 KiB -> sustained mode (4 MiB cadence) with
        // pinned test clock, so EVERY `h1.chunk()` returns immediately and
        // releases `io_lock`, while the background single-owner writer
        // coalesces and enters blocking write #2!
        for c in part2.chunks(16 * 1024) {
            h1.chunk(c).await.expect("gen1 part2 chunk");
        }

        // Wait until generation 1's background writer is paused INSIDE write #2.
        tokio::time::timeout(std::time::Duration::from_secs(3), write2_entered.notified())
            .await
            .expect("gen1 background writer entered blocking write #2");
        assert!(!write2_finished.load(Ordering::SeqCst));

        // Concurrently start generation 2 resume takeover on a new DC handler!
        // `io_lock` is NOT held by h1, so takeover MUST block specifically on
        // `prev_writer.retire_and_drain(true)`!
        let h2 = FilesHandler::new();
        let id_for_h2 = id.clone();
        let prefix_for_h2 = prefix_sha.clone();
        let mut takeover_task = tokio::spawn(async move {
            h2.resume_incoming_verified(&id_for_h2, 512 * 1024, Some(&prefix_for_h2))
                .await
                .map(|acc| (h2, acc))
        });

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(80), &mut takeover_task)
                .await
                .is_err(),
            "generation 2 takeover MUST block until generation 1 background writer drains"
        );
        assert!(!write2_finished.load(Ordering::SeqCst));

        // Release generation 1's background write -> gen1 finishes, runs mandatory
        // takeover `sync_data()` (sync #2), closes fd, and gen2 takes over cleanly!
        gate_guard.release();
        let (h2, accepted) = tokio::time::timeout(std::time::Duration::from_secs(3), takeover_task)
            .await
            .expect("takeover completed after drain")
            .expect("takeover join")
            .expect("takeover ok");

        assert!(write2_finished.load(Ordering::SeqCst));
        assert!(
            sync_count.load(Ordering::SeqCst) >= 2,
            "takeover barrier must sync generation 1 before gen2 proceeds (got {})",
            sync_count.load(Ordering::SeqCst)
        );
        assert_eq!(accepted.accepted_offset, 512 * 1024);
        assert_eq!(accepted.prefix_sha256.as_deref(), Some(prefix_sha.as_str()));

        // Any subsequent write from superseded generation 1 MUST be rejected!
        let stale_err = h1
            .chunk(b"stale-gen1-bytes")
            .await
            .err()
            .expect("superseded generation 1 must be rejected");
        assert!(
            stale_err.to_string().contains("superseded"),
            "unexpected error: {stale_err}"
        );

        // Generation 2 finishes cleanly and commits the exact verified file.
        for c in part3.chunks(16 * 1024) {
            h2.chunk(c).await.expect("gen2 chunk");
        }
        let (final_path, bytes, sha) = h2
            .end_verified(&id, Some(&full_sha))
            .await
            .expect("gen2 end_verified");
        assert_eq!(bytes, full.len() as u64);
        assert_eq!(sha, full_sha);
        assert_eq!(std::fs::read(&final_path).unwrap(), full);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn sync_cadence_end_to_end_early_256k_sustained_4m_500ms_and_final_commit() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();
        let h = FilesHandler::new();

        let sync_offsets = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
        let offsets_hook = sync_offsets.clone();
        h.set_test_sync_hook(Some(Arc::new(move |file| {
            let len = file.metadata()?.len();
            file.sync_data()?;
            offsets_hook.lock().unwrap().push(len);
            Ok(())
        })));

        let id = format!(
            "v72-cadence-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let total = 5 * 1024 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 19 + 5) & 0xff) as u8).collect();
        let expected_sha = sha256_hex(&payload);
        h.begin(
            id.clone(),
            "cadence.bin".into(),
            total as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // Pump 4 MiB + 512 KiB in 16 KiB packets without sleeping:
        // Expect EXACTLY 2 sync_data() calls:
        //   1) Early checkpoint at 256 KiB
        //   2) Sustained checkpoint at 256 KiB + 4 MiB = 4,456,448 B
        // (Zero per-256-KiB storm in between!)
        let phase1_end = 4 * 1024 * 1024 + 512 * 1024;
        for chunk in payload[..phase1_end].chunks(16 * 1024) {
            h.chunk(chunk).await.expect("phase1 chunk");
        }
        {
            let recorded = sync_offsets.lock().unwrap().clone();
            assert_eq!(
                recorded,
                vec![
                    FSYNC_THRESHOLD_BYTES,
                    FSYNC_THRESHOLD_BYTES + SUSTAINED_FSYNC_THRESHOLD_BYTES
                ],
                "expected early 256 KiB + sustained 4 MiB syncs only, got {recorded:?}"
            );
            let guard = h.incoming.lock().await;
            assert_eq!(
                guard.as_ref().unwrap().last_synced,
                FSYNC_THRESHOLD_BYTES + SUSTAINED_FSYNC_THRESHOLD_BYTES
            );
        }

        // Wait past 500 ms sustained time interval, then send 16 KiB -> must trigger sync #3!
        tokio::time::sleep(std::time::Duration::from_millis(520)).await;
        h.chunk(&payload[phase1_end..phase1_end + 16 * 1024])
            .await
            .expect("time-triggered chunk");
        {
            let recorded = sync_offsets.lock().unwrap().clone();
            assert_eq!(
                recorded.len(),
                3,
                "expected 500 ms interval to trigger 3rd sync_data, got {recorded:?}"
            );
            assert_eq!(recorded[2], (phase1_end + 16 * 1024) as u64);
        }

        // Finish remaining bytes and commit atomically with SHA-256 verification.
        for chunk in payload[phase1_end + 16 * 1024..].chunks(16 * 1024) {
            h.chunk(chunk).await.expect("final chunks");
        }
        let (final_path, bytes, sha) = h
            .end_verified(&id, Some(&expected_sha))
            .await
            .expect("end_verified");
        assert_eq!(bytes, total as u64);
        assert_eq!(sha, expected_sha);
        assert_eq!(std::fs::read(&final_path).unwrap(), payload);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[test]
    fn sctp_rwnd_constants_match_transport_profiles() {
        assert_eq!(PRIMARY_SCTP_RWND_BYTES, 4 * 1024 * 1024);
        assert_eq!(UPLOAD_CHILD_SCTP_RWND_BYTES, 4 * 1024 * 1024);
        assert_eq!(CONSTRAINED_SCTP_RWND_BYTES, 1024 * 1024);
        assert_eq!(sctp_rwnd_for_transport(false), 4 * 1024 * 1024);
        assert_eq!(sctp_rwnd_for_transport(true), 1024 * 1024);
    }

    #[tokio::test]
    async fn resume_fails_closed_when_retirement_or_post_truncation_sync_fails() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();

        let total = 768 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        let full_sha = sha256_hex(&payload);

        // Case 1: Retirement `sync_data()` fails during takeover -> resume MUST
        // fail closed instead of acknowledging durability (`last_synced = accepted`).
        let h1 = FilesHandler::new();
        let fixed_now = std::time::Instant::now();
        h1.set_test_clock(Some(Arc::new(move || fixed_now)));
        let sync_calls_1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sc1 = sync_calls_1.clone();
        h1.set_test_sync_hook(Some(Arc::new(move |file| {
            let n = sc1.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                file.sync_data()
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "injected retirement sync_data failure",
                ))
            }
        })));

        let id1 = format!(
            "v72-retire-sync-fail-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h1.begin(
            id1.clone(),
            "retire-fail.bin".into(),
            total as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin id1");
        for c in payload[..512 * 1024].chunks(16 * 1024) {
            h1.chunk(c).await.expect("chunk id1");
        }
        assert_eq!(sync_calls_1.load(Ordering::SeqCst), 1);

        let h2 = FilesHandler::new();
        let retire_err = h2
            .resume_incoming_verified(&id1, 512 * 1024, None)
            .await
            .expect_err("resume must fail when prior generation retirement sync fails");
        assert!(
            retire_err
                .to_string()
                .contains("draining and syncing prior upload generation"),
            "unexpected error: {retire_err:#}"
        );
        assert!(
            h2.incoming.lock().await.is_none(),
            "failed takeover must not install replacement generation"
        );
        assert_eq!(sync_calls_1.load(Ordering::SeqCst), 2);
        let _ = h2.cancel_incoming(&id1).await;

        // Case 2: Post-truncation `sync_data()` fails during resume -> takeover
        // MUST fail closed and never install `last_synced = accepted`; a
        // subsequent resume once disk sync succeeds recovers cleanly.
        let h3 = FilesHandler::new();
        let id2 = format!(
            "v72-posttrunc-sync-fail-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h3.begin(
            id2.clone(),
            "posttrunc-fail.bin".into(),
            total as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin id2");
        for c in payload[..256 * 1024].chunks(16 * 1024) {
            h3.chunk(c).await.expect("chunk id2");
        }
        h3.abort().await;

        let h4 = FilesHandler::new();
        h4.set_test_sync_hook(Some(Arc::new(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "injected post-truncation sync_data failure",
            ))
        })));
        let post_err = h4
            .resume_incoming_verified(&id2, 256 * 1024, None)
            .await
            .expect_err("resume must fail when post-truncation sync_data fails");
        assert!(
            post_err.to_string().contains("syncing truncated"),
            "unexpected error: {post_err:#}"
        );
        assert!(
            h4.incoming.lock().await.is_none(),
            "failed post-truncation sync must not install replacement generation"
        );

        // Once disk sync recovers, resuming succeeds with durable last_synced
        // and commits byte-for-byte.
        h4.set_test_sync_hook(None);
        let acc = h4
            .resume_incoming_verified(&id2, 256 * 1024, None)
            .await
            .expect("resume recovers after sync failure clears");
        assert_eq!(acc.accepted_offset, 256 * 1024);
        assert_eq!(
            h4.incoming.lock().await.as_ref().unwrap().last_synced,
            256 * 1024
        );
        for c in payload[256 * 1024..].chunks(16 * 1024) {
            h4.chunk(c).await.expect("rest chunk id2");
        }
        let (final_path, bytes, sha) = h4
            .end_verified(&id2, Some(&full_sha))
            .await
            .expect("end_verified id2");
        assert_eq!(bytes, total as u64);
        assert_eq!(sha, full_sha);
        assert_eq!(std::fs::read(&final_path).unwrap(), payload);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn stale_generation_cancel_does_not_delete_replacement_generation() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();

        let part1: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 5 + 1) & 0xff) as u8).collect();
        let part2: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 11 + 3) & 0xff) as u8).collect();
        let part3: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 17 + 7) & 0xff) as u8).collect();
        let mut prefix_512k = Vec::with_capacity(part1.len() + part2.len());
        prefix_512k.extend_from_slice(&part1);
        prefix_512k.extend_from_slice(&part2);
        let mut full = prefix_512k.clone();
        full.extend_from_slice(&part3);
        let prefix_sha = sha256_hex(&prefix_512k);
        let full_sha = sha256_hex(&full);

        struct GateReleaseGuard(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
        impl GateReleaseGuard {
            fn release(&self) {
                let (mu, cv) = &*self.0;
                *mu.lock().unwrap_or_else(|p| p.into_inner()) = true;
                cv.notify_all();
            }
        }
        impl Drop for GateReleaseGuard {
            fn drop(&mut self) {
                self.release();
            }
        }

        // Case 1: Concurrent takeover installs generation B while generation A's
        // `cancel_incoming` is awaiting retirement of A's writer.
        let write_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let write2_entered = Arc::new(tokio::sync::Notify::new());
        let release_gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let gate_guard = GateReleaseGuard(release_gate.clone());

        let wc_hook = write_count.clone();
        let entered_hook = write2_entered.clone();
        let gate_hook = release_gate.clone();

        let h1 = FilesHandler::new();
        let fixed_now = std::time::Instant::now();
        h1.set_test_clock(Some(Arc::new(move || fixed_now)));
        h1.set_test_write_hook(Some(Arc::new(move |file, buf| {
            use std::io::Write as _;
            let call = wc_hook.fetch_add(1, Ordering::SeqCst) + 1;
            if call == 2 {
                entered_hook.notify_one();
                let (mu, cv) = &*gate_hook;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut released = mu.lock().unwrap_or_else(|p| p.into_inner());
                while !*released {
                    let rem = deadline.saturating_duration_since(std::time::Instant::now());
                    if rem.is_zero() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "stale cancel test write gate timed out",
                        ));
                    }
                    let (g, r) =
                        cv.wait_timeout(released, rem).unwrap_or_else(|p| p.into_inner());
                    released = g;
                    if r.timed_out() && !*released {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "stale cancel test write gate timed out",
                        ));
                    }
                }
            }
            file.write_all(buf)
        })));

        let id1 = format!(
            "v72-stale-cancel-race-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h1.begin(
            id1.clone(),
            "stale-cancel-1.bin".into(),
            full.len() as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin id1");
        for c in part1.chunks(16 * 1024) {
            h1.chunk(c).await.expect("id1 part1");
        }
        for c in part2.chunks(16 * 1024) {
            h1.chunk(c).await.expect("id1 part2");
        }
        tokio::time::timeout(std::time::Duration::from_secs(3), write2_entered.notified())
            .await
            .expect("write2 entered");

        // Start generation B takeover FIRST so B holds `io_lock` while waiting
        // for A's writer to drain.
        let h2 = FilesHandler::new();
        let id1_h2 = id1.clone();
        let prefix_h2 = prefix_sha.clone();
        let resume_task = tokio::spawn(async move {
            h2.resume_incoming_verified(&id1_h2, 512 * 1024, Some(&prefix_h2))
                .await
                .map(|acc| (h2, acc))
        });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // Now start stale cancel on generation A (`h1`); it takes local gen A
        // and blocks awaiting retirement of A's writer while B holds `io_lock`.
        let h1_for_cancel = h1.clone();
        let id1_cancel = id1.clone();
        let cancel_task = tokio::spawn(async move { h1_for_cancel.cancel_incoming(&id1_cancel).await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        // Unblock A's writer -> B installs gen B, then stale cancel wakes and
        // MUST NOT remove gen B or delete B's staging directory.
        gate_guard.release();
        let (h2, acc) = tokio::time::timeout(std::time::Duration::from_secs(3), resume_task)
            .await
            .expect("resume join timeout")
            .expect("resume join")
            .expect("resume ok");
        assert_eq!(acc.accepted_offset, 512 * 1024);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), cancel_task)
            .await
            .expect("cancel join timeout")
            .expect("cancel join");

        // Generation B must remain intact and finish cleanly!
        let pd1 = partial_dir_for(&dest, &id1);
        assert!(
            pd1.exists(),
            "stale generation A cancel must NOT delete generation B staging dir"
        );
        for c in part3.chunks(16 * 1024) {
            h2.chunk(c).await.expect("gen B chunk after stale cancel");
        }
        let (final1, bytes1, sha1) = h2
            .end_verified(&id1, Some(&full_sha))
            .await
            .expect("gen B end_verified after stale cancel");
        assert_eq!(bytes1, full.len() as u64);
        assert_eq!(sha1, full_sha);
        assert_eq!(std::fs::read(&final1).unwrap(), full);

        // Case 2: Generation B ALREADY superseded generation A before `h1`
        // calls `cancel_incoming` while `h1.incoming` still holds stale gen A.
        let h3 = FilesHandler::new();
        let id2 = format!(
            "v72-stale-cancel-post-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h3.begin(
            id2.clone(),
            "stale-cancel-2.bin".into(),
            full.len() as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin id2");
        for c in prefix_512k.chunks(16 * 1024) {
            h3.chunk(c).await.expect("id2 prefix");
        }
        let h4 = FilesHandler::new();
        let acc2 = h4
            .resume_incoming_verified(&id2, 512 * 1024, Some(&prefix_sha))
            .await
            .expect("h4 resume");
        assert_eq!(acc2.accepted_offset, 512 * 1024);

        // Stale handler `h3` cancels after `h4` already installed gen B.
        let _ = h3.cancel_incoming(&id2).await;
        assert!(
            partial_dir_for(&dest, &id2).exists(),
            "post-takeover stale cancel must NOT delete generation B staging dir"
        );
        for c in part3.chunks(16 * 1024) {
            h4.chunk(c).await.expect("h4 chunk");
        }
        let (final2, bytes2, sha2) = h4
            .end_verified(&id2, Some(&full_sha))
            .await
            .expect("h4 end_verified");
        assert_eq!(bytes2, full.len() as u64);
        assert_eq!(sha2, full_sha);
        assert_eq!(std::fs::read(&final2).unwrap(), full);
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn slow_sync_uses_post_sync_timestamp_for_500ms_checkpoint_batching() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();

        let t0 = std::time::Instant::now();
        let clock = Arc::new(std::sync::Mutex::new(t0));
        let sync_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let h = FilesHandler::new();
        let clock_for_read = clock.clone();
        h.set_test_clock(Some(Arc::new(move || {
            *clock_for_read.lock().unwrap_or_else(|p| p.into_inner())
        })));
        let clock_for_sync = clock.clone();
        let sc_hook = sync_calls.clone();
        h.set_test_sync_hook(Some(Arc::new(move |file| {
            let n = sc_hook.fetch_add(1, Ordering::SeqCst) + 1;
            file.sync_data()?;
            if n == 1 {
                // Simulate a slow 600 ms disk sync (> 500 ms interval).
                let mut now = clock_for_sync.lock().unwrap_or_else(|p| p.into_inner());
                *now += std::time::Duration::from_millis(600);
            }
            Ok(())
        })));

        let total = 512 * 1024usize;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 13) & 0xff) as u8).collect();
        let id = format!(
            "v72-slow-sync-ts-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h.begin(
            id.clone(),
            "slow-sync.bin".into(),
            total as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");

        // Trigger early 256 KiB sync #1; sync hook advances clock to t0 + 600 ms.
        for c in payload[..256 * 1024].chunks(16 * 1024) {
            h.chunk(c).await.expect("early chunks");
        }
        assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

        // Only 10 ms after sync #1 finished (610 ms after sync #1 started):
        // MUST NOT trigger an immediate sync on the next 16 KiB packet!
        *clock.lock().unwrap() = t0 + std::time::Duration::from_millis(610);
        h.chunk(&payload[256 * 1024..272 * 1024])
            .await
            .expect("chunk +10ms after slow sync");
        assert_eq!(
            sync_calls.load(Ordering::SeqCst),
            1,
            "slow sync must record post-sync timestamp, not pre-sync timestamp"
        );

        // Still within 500 ms of post-sync completion (+480 ms -> t0 + 1080 ms).
        *clock.lock().unwrap() = t0 + std::time::Duration::from_millis(1080);
        h.chunk(&payload[272 * 1024..288 * 1024])
            .await
            .expect("chunk +480ms after slow sync");
        assert_eq!(sync_calls.load(Ordering::SeqCst), 1);

        // Past 500 ms after sync #1 completed (+510 ms -> t0 + 1110 ms) -> sync #2 fires!
        *clock.lock().unwrap() = t0 + std::time::Duration::from_millis(1110);
        h.chunk(&payload[288 * 1024..304 * 1024])
            .await
            .expect("chunk +510ms after slow sync");
        assert_eq!(sync_calls.load(Ordering::SeqCst), 2);

        let _ = h.cancel_incoming(&id).await;
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn end_verified_early_exit_on_session_end_releases_writer_and_clears_registry() {
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let dest_dir = test_upload_tempdir();
        let dest = dest_dir.path().to_path_buf();

        let h = FilesHandler::new();
        let payload = vec![0xABu8; 256 * 1024];
        let id = format!(
            "v72-end-early-exit-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        h.begin(
            id.clone(),
            "early-exit.bin".into(),
            payload.len() as u64,
            None,
            Some(dest.to_str().unwrap()),
        )
        .await
        .expect("begin");
        for c in payload.chunks(16 * 1024) {
            h.chunk(c).await.expect("chunk");
        }

        let reg_key = (h.owner_scope(), id.clone());
        let (io_lock, writer_ref) = {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            let entry = g.get(&reg_key).expect("registry entry present");
            (
                entry.io_lock.clone(),
                entry
                    .active_writer
                    .clone()
                    .expect("active_writer registered"),
            )
        };
        assert!(
            !*writer_ref.done_rx.borrow(),
            "writer task must still be running before end_verified"
        );

        // Hold `io_lock` so `end_verified()` takes `incoming` state and pauses
        // right before `self.refuse_if_ended()`.
        let held_io = io_lock.lock().await;
        let h_end = h.clone();
        let id_end = id.clone();
        let end_task = tokio::spawn(async move { h_end.end_verified(&id_end, None).await });

        // Wait until `end_verified` has taken `self.incoming`.
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if h.incoming.lock().await.is_none() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("end_verified took incoming state");

        // Now terminate the session while `end_verified` holds `commit_gate`
        // read lock and waits on `io_lock`.
        let h_sess = h.clone();
        let sess_task = tokio::spawn(async move { h_sess.end_session().await });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if h.ended.load(Ordering::Acquire) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("end_session flagged session ended");

        // Release `io_lock` -> `end_verified` hits `refuse_if_ended()`, drains/
        // retires the writer, and clears `active_writer` from PARTIAL_REGISTRY.
        drop(held_io);
        let end_res = tokio::time::timeout(std::time::Duration::from_secs(3), end_task)
            .await
            .expect("end_verified completed")
            .expect("end_verified join");
        let err = end_res.expect_err("end_verified must fail once session ended");
        assert!(
            err.to_string().contains("session is over"),
            "unexpected error: {err:#}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(3), sess_task)
            .await
            .expect("end_session completed")
            .expect("end_session join");

        // Verify strong writer reference was removed from PARTIAL_REGISTRY AND
        // the writer task exited (OS fd released).
        {
            let g = PARTIAL_REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
            let entry = g
                .get(&reg_key)
                .expect("partial entry remains for resume after session end");
            assert!(
                entry.active_writer.is_none(),
                "PARTIAL_REGISTRY must not retain leaked active_writer after end_verified early exit"
            );
        }
        assert!(
            *writer_ref.done_rx.borrow(),
            "GenerationWriter task must have exited and closed its OS fd on early exit"
        );

        let _ = FilesHandler::new().cancel_incoming(&id).await;
        let _ = tokio::fs::remove_dir_all(&dest).await;
    }

    #[tokio::test]
    async fn over_2gib_offset_math_x14_reconnect_resume_custom_gc_and_folder_manifest() {
        // 1. >2 GiB (5 GiB) 64-bit streaming offset math & MAX_TRANSFER_BYTES support!
        let five_gib: u64 = 5 * 1024 * 1024 * 1024;
        assert!(MAX_TRANSFER_BYTES >= five_gib);
        validate_streaming_range(3 * 1024 * 1024 * 1024, 64 * 1024 * 1024, five_gib).unwrap();
        assert!(validate_streaming_range(five_gib - 10, 20, five_gib).is_err());
        assert!(validate_streaming_range(u64::MAX - 5, 10, five_gib).is_err());

        // 2. X14 cross-session reconnect rebind + stripe resume checkpointing + receipt replay!
        let _lock = FILES_DIR_TEST_LOCK.lock().await;
        set_remote_browse_enabled(true);
        let tmp = test_upload_tempdir();
        let dest_dir = tmp.path().join("x14-custom");
        std::fs::create_dir_all(&dest_dir).unwrap();
        let dest_str = dest_dir.to_string_lossy().into_owned();
        let stripe_len = 64 * 1024usize;
        let mut payload = vec![0u8; stripe_len * 2];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 23) % 251) as u8;
        }
        let expected_sha = hex::encode(ring::digest::digest(&ring::digest::SHA256, &payload));
        let sid1 = meshharbor_id::ObjectId::new();
        let sid2 = meshharbor_id::ObjectId::new();
        let tid = format!("x14-rebind-{}", sid1.to_hex());

        // Session 1 completes stripe 0 AND writes half of stripe 1 before WebRTC reconnect!
        begin_child_upload_stripe_resumable(
            sid1,
            tid.clone(),
            format!("{tid}-s0"),
            0,
            2,
            0,
            stripe_len as u64,
            "movie.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        write_child_upload_chunk(sid1, &tid, &format!("{tid}-s0"), &payload[..stripe_len], false)
            .await
            .unwrap();
        let out0 = finish_child_upload_stripe(sid1, &tid, &format!("{tid}-s0"), stripe_len as u64)
            .await
            .unwrap();
        assert!(matches!(out0, ChildUploadEofOutcome::StripeWaiting { .. }));

        begin_child_upload_stripe_resumable(
            sid1,
            tid.clone(),
            format!("{tid}-s1"),
            1,
            2,
            stripe_len as u64,
            stripe_len as u64,
            "movie.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        let half = 32 * 1024usize;
        write_child_upload_chunk(
            sid1,
            &tid,
            &format!("{tid}-s1"),
            &payload[stripe_len..stripe_len + half],
            false,
        )
        .await
        .unwrap();

        // Parent WebRTC reconnects with a BRAND NEW `session_id = sid2`!
        let resume_state = query_x14_upload_resume_state(
            sid2,
            &tid,
            payload.len() as u64,
            &expected_sha,
        )
        .await
        .expect("reconnected session must see in-flight X14 checkpoints");
        assert_eq!(resume_state.completed_stripes, vec![0]);
        assert_eq!(resume_state.stripe_acked_bytes.get(&1), Some(&(half as u64)));

        // Reconnect resumes stripe 1 under `sid2` -> negotiates `acked_bytes == half`!
        let grant = begin_child_upload_stripe_resumable(
            sid2,
            tid.clone(),
            format!("{tid}-s1-reconn"),
            1,
            2,
            stripe_len as u64,
            stripe_len as u64,
            "movie.bin".into(),
            payload.len() as u64,
            expected_sha.clone(),
            None,
            Some(dest_str.clone()),
            false,
        )
        .await
        .unwrap();
        assert_eq!(grant.acked_bytes, half as u64);

        // Send ONLY the remaining second half of stripe 1 and commit!
        write_child_upload_chunk(
            sid2,
            &tid,
            &format!("{tid}-s1-reconn"),
            &payload[stripe_len + half..],
            false,
        )
        .await
        .unwrap();
        let done = finish_child_upload_stripe(
            sid2,
            &tid,
            &format!("{tid}-s1-reconn"),
            stripe_len as u64,
        )
        .await
        .unwrap();
        match done {
            ChildUploadEofOutcome::Completed {
                final_path,
                bytes,
                sha256,
                ..
            } => {
                assert_eq!(bytes, payload.len() as u64);
                assert_eq!(sha256, expected_sha);
                assert_eq!(std::fs::read(&final_path).unwrap(), payload);
            }
            other => panic!("expected Completed after X14 reconnect resume, got {other:?}"),
        }

        // Post-commit reconnect under a THIRD `session_id` still replays committed receipt!
        let sid3 = meshharbor_id::ObjectId::new();
        let rcpt = lookup_x14_committed_receipt_matching(
            sid3,
            &tid,
            payload.len() as u64,
            &expected_sha,
            "movie.bin",
            None,
            Some(&dest_str),
        )
        .expect("committed X14 receipt must match across reconnect session_id");
        assert_eq!(rcpt.1, payload.len() as u64);
        assert_eq!(rcpt.2, expected_sha);

        // 3. Custom-dir `.stage` GC sweeps expired custom-dir orphan `.part` while keeping fresh ones!
        let orphan_x14 = dest_dir.join(".meshharbor-x14-upload-deadbeef-1234.part");
        std::fs::write(&orphan_x14, b"stale").unwrap();
        let (_k, swept) = sweep_orphans_with_custom_roots(&[dest_dir.clone()], 0).await;
        assert!(swept >= 1);
        assert!(!orphan_x14.exists());

        // 4. Manifest-based resumable folder download enumerates nested files deterministically!
        let sub = dest_dir.join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("b.txt"), b"hello-manifest").unwrap();
        let manifest = build_folder_download_manifest(&dest_str).await.unwrap();
        assert_eq!(manifest.total_files, 2);
        assert_eq!(manifest.entries[0].rel_path, "movie.bin");
        assert_eq!(manifest.entries[1].rel_path, "nested/b.txt");
        assert_eq!(manifest.entries[1].size, 14);
        assert!(!manifest.entries[1].etag.is_empty());
    }
}
