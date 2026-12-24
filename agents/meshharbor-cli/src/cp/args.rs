// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Unified CLI grammar and validation for `mh cp`.

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use anyhow::{Result, anyhow, bail};
use clap::{Args, ValueEnum};

/// Default pipelined in-flight SFTP requests per file on normal hosts.
pub const DEFAULT_CONCURRENCY: usize = 32;
/// Default pipelined in-flight SFTP requests per file on constrained/router hosts.
pub const CONSTRAINED_DEFAULT_CONCURRENCY: usize = 8;
/// Minimum file size for `--streams auto` to open 2 parallel download streams on SFTP fallback (128 MiB).
pub const AUTO_STREAMS_2_THRESHOLD: u64 = 128 * 1024 * 1024;
/// Minimum file size for `--streams auto` to open 4 parallel download streams on SFTP fallback (512 MiB).
pub const AUTO_STREAMS_4_THRESHOLD: u64 = 512 * 1024 * 1024;
/// Minimum file size for `--streams auto` on bulk-channel (`v2`/`v1`) to open 2 streams on a 1-vCPU host (64 MiB).
pub const AUTO_BULK_STREAMS_SINGLE_CPU_THRESHOLD: u64 = 64 * 1024 * 1024;
/// Minimum file size for `--streams auto` on bulk-channel (`v2`/`v1`) to open 2 streams on multi-core hosts (32 MiB).
pub const AUTO_BULK_STREAMS_MULTI_2_THRESHOLD: u64 = 32 * 1024 * 1024;
/// Minimum file size for `--streams auto` on bulk-channel (`v2`/`v1`) to open 4 streams on multi-core hosts (128 MiB).
pub const AUTO_BULK_STREAMS_MULTI_4_THRESHOLD: u64 = 128 * 1024 * 1024;
/// Minimum file size for explicit `--streams N` (`N >= 2`) to fan out parallel streams (8 MiB).
pub const EXPLICIT_STREAMS_MIN_SIZE: u64 = 8 * 1024 * 1024;

/// Number of available logical CPU threads on this host (minimum 1).
pub fn host_parallelism() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Returns `true` on constrained/router hosts (<= 512 MiB RAM, musl static
/// router builds, or explicit `MESHHARBOR_CONSTRAINED=1` override).
pub fn is_constrained_host() -> bool {
    static CONSTRAINED: OnceLock<bool> = OnceLock::new();
    *CONSTRAINED.get_or_init(|| {
        for var in [
            "MESHHARBOR_CONSTRAINED",
            "MESHHARBORD_CONSTRAINED",
            "MESHHARBORD_CONSTRAINED_LOGS",
        ] {
            if std::env::var(var)
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            {
                return true;
            }
        }
        if cfg!(all(target_os = "linux", target_env = "musl")) {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo")
                && let Some(kb) = meminfo.lines().find_map(|line| {
                    let rest = line.strip_prefix("MemTotal:")?;
                    rest.split_whitespace().next()?.parse::<u64>().ok()
                })
                && kb <= 512 * 1024
            {
                return true;
            }
        }
        false
    })
}

pub fn default_concurrency_for(constrained: bool) -> usize {
    if constrained {
        CONSTRAINED_DEFAULT_CONCURRENCY
    } else {
        DEFAULT_CONCURRENCY
    }
}

pub fn default_concurrency() -> usize {
    default_concurrency_for(is_constrained_host())
}

/// Parallel ranged download stream selection (`--streams auto|1..=8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamsSpec {
    /// Automatically scale parallel streams by file size on SFTP fallback (`4` for >=512 MiB, `2` for >=128 MiB, `1` otherwise; `1` on constrained hosts or when kernel-overlay bulk-channel is active).
    #[default]
    Auto,
    /// Explicit parallel stream count (`1..=8`).
    Fixed(usize),
}

impl StreamsSpec {
    /// Resolve the parallel stream count for a single-file download of `file_size` bytes.
    pub fn resolve_download_streams(self, file_size: u64, constrained: bool) -> usize {
        if constrained {
            return 1;
        }
        match self {
            Self::Auto => {
                if file_size >= AUTO_STREAMS_4_THRESHOLD {
                    4
                } else if file_size >= AUTO_STREAMS_2_THRESHOLD {
                    2
                } else {
                    1
                }
            }
            Self::Fixed(n) => {
                let clamped = n.clamp(1, 8);
                if clamped >= 2 && file_size >= EXPLICIT_STREAMS_MIN_SIZE {
                    clamped
                } else {
                    1
                }
            }
        }
    }

    /// Resolve the parallel stream count for a single-file download of `file_size`
    /// bytes, capped by the effective in-flight request budget so total in-flight
    /// reads never exceed `--concurrency`.
    pub fn resolve_download_streams_with_concurrency(
        self,
        file_size: u64,
        constrained: bool,
        effective_concurrency: usize,
    ) -> usize {
        self.resolve_download_streams(file_size, constrained)
            .min(effective_concurrency.max(1))
            .max(1)
    }

    /// Resolve the adaptive parallel bulk-channel (`v2`/`v1`) stream count for a
    /// transfer of `remaining_bytes` on a host with `cpus` logical CPUs:
    /// - Constrained/router host: always `1` stream
    /// - `--streams auto`:
    ///   - 1-vCPU host (`cpus <= 1`): `2` streams for `>= 64 MiB`, else `1`
    ///   - Multi-core host (`cpus >= 2`): `2` streams for `32..128 MiB`, `4` streams for `>= 128 MiB`, else `1`
    /// - Explicit `--streams N`: `N.clamp(1, 8)` when `N >= 2 && remaining_bytes >= 8 MiB`, else `1`
    pub fn resolve_bulk_streams(
        self,
        remaining_bytes: u64,
        constrained: bool,
        cpus: usize,
    ) -> usize {
        if constrained {
            return 1;
        }
        match self {
            Self::Auto => {
                if cpus <= 1 {
                    if remaining_bytes >= AUTO_BULK_STREAMS_SINGLE_CPU_THRESHOLD {
                        2
                    } else {
                        1
                    }
                } else if remaining_bytes >= AUTO_BULK_STREAMS_MULTI_4_THRESHOLD {
                    4
                } else if remaining_bytes >= AUTO_BULK_STREAMS_MULTI_2_THRESHOLD {
                    2
                } else {
                    1
                }
            }
            Self::Fixed(n) => {
                let clamped = n.clamp(1, 8);
                if clamped >= 2 && remaining_bytes >= EXPLICIT_STREAMS_MIN_SIZE {
                    clamped
                } else {
                    1
                }
            }
        }
    }

    /// Resolve the automatic or explicit parallel lane count for `BulkProtocol::V3`
    /// over HarborFabric split-TCP trunk (§4.3):
    /// - `< 8 MiB`: returns `0` (use existing small-transfer path)
    /// - Constrained/router host: `1` lane (`64 KiB` blocks)
    /// - `--streams auto`:
    ///   - `8..32 MiB`: `1` lane
    ///   - `32..128 MiB`: `2` lanes
    ///   - `128..512 MiB`: `4` lanes (even on 1-vCPU VPSes — 4 independent TCP congestion windows
    ///     with a single ordered `ring` hash thread!)
    ///   - `>= 512 MiB`: `4` lanes default, or `8` lanes when `path_recommended_lanes >= 8`
    /// - Explicit `--streams N`: `N` lanes clamped to `1..=grant_max_lanes.min(8)`
    pub fn resolve_bulk_v3_lanes(
        self,
        remaining_bytes: u64,
        constrained: bool,
        path_recommended_lanes: u8,
        grant_max_lanes: u8,
    ) -> usize {
        const BULK_V3_MIN_BYTES: u64 = 8 * 1024 * 1024;
        const BULK_V3_2_LANES_THRESHOLD: u64 = 32 * 1024 * 1024;
        const BULK_V3_4_LANES_THRESHOLD: u64 = 128 * 1024 * 1024;
        const BULK_V3_8_LANES_THRESHOLD: u64 = 512 * 1024 * 1024;

        if remaining_bytes < BULK_V3_MIN_BYTES {
            return 0;
        }
        let auth_cap = usize::from(grant_max_lanes.clamp(1, 8));
        if constrained {
            return 1;
        }
        let desired = match self {
            Self::Auto => {
                if remaining_bytes >= BULK_V3_8_LANES_THRESHOLD && path_recommended_lanes >= 8 {
                    8
                } else if remaining_bytes >= BULK_V3_4_LANES_THRESHOLD {
                    4
                } else if remaining_bytes >= BULK_V3_2_LANES_THRESHOLD {
                    2
                } else {
                    1
                }
            }
            Self::Fixed(n) => n.clamp(1, 8),
        };
        desired.min(auth_cap).max(1)
    }
}

impl fmt::Display for StreamsSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for StreamsSpec {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        match trimmed.parse::<usize>() {
            Ok(n) if (1..=8).contains(&n) => Ok(Self::Fixed(n)),
            _ => Err(format!(
                "invalid --streams value {s:?}: expected 'auto' or an integer in 1..=8"
            )),
        }
    }
}

/// Progress rendering mode for `mh cp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ProgressMode {
    /// Rich multi-line TTY progress on terminal stderr, plain lines otherwise.
    #[default]
    Auto,
    /// Line-oriented progress on stderr without ANSI cursor movement.
    Plain,
    /// Structured NDJSON progress events on stderr.
    Json,
    /// Suppress all progress output.
    None,
}

/// High-level operation mode selected by `CpCliArgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationMode {
    CopyOrSync,
    JobsList,
    CancelJob(String),
    Clean,
    Ls,
    Stat,
    Tree,
    Hash,
    Mkdir,
    Mv,
    Rm,
}

/// Unified arguments for `mh cp` (file copy, tree sync, remote-to-remote,
/// stdin/stdout streaming, persistent resume, and remote FS operations).
#[derive(Debug, Clone, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct CpCliArgs {
    /// Transfer-management subcommand (`ls`, `resume`, `cancel`, `clean`).
    #[command(subcommand)]
    pub subcommand: Option<super::CpSubcommand>,

    /// Source and destination paths (`<SRC>... <DST>` for copy/sync/mv, or `<PATH>...` for remote ops).
    /// Supports local paths, `-` (stdin/stdout), `[user@]device:path`, and `[user@][ipv6]:path`.
    #[arg(value_name = "PATH")]
    pub paths: Vec<String>,

    /// Copy or operate on directories recursively.
    #[arg(short = 'r', long)]
    pub recursive: bool,

    /// Preserve file permissions and timestamps (also acts as `--parents` with `--mkdir`).
    #[arg(short = 'p', long)]
    pub preserve: bool,

    /// Archive mode: implies `-r -p --links`.
    #[arg(short = 'a', long)]
    pub archive: bool,

    /// Dereference symbolic links and copy the referenced targets.
    #[arg(short = 'L', long)]
    pub copy_links: bool,

    /// Preserve symbolic links safely (refusing targets escaping destination root unless `--unsafe-links`).
    #[arg(long)]
    pub links: bool,

    /// Allow preserving symbolic links whose target points outside the destination root.
    #[arg(long)]
    pub unsafe_links: bool,

    /// Create parent directories as needed (with `--mkdir`).
    #[arg(long)]
    pub parents: bool,

    /// Incremental sync mode: skip unchanged files by `(size, mtime)` within `--modify-window` (or SHA-256 with `-c`).
    #[arg(long)]
    pub sync: bool,

    /// Skip files that are newer on the destination than on the source.
    #[arg(short = 'u', long)]
    pub update: bool,

    /// Compare SHA-256 checksums instead of size/mtime during `--sync` (or include SHA-256 in `--stat`).
    #[arg(short = 'c', long)]
    pub checksum: bool,

    /// Timestamp comparison tolerance in seconds for `--sync` (default 1.0s).
    #[arg(long, default_value_t = 1.0, value_name = "SECS")]
    pub modify_window: f64,

    /// Prune extraneous destination files/dirs during `--sync` after all transfers succeed with zero errors.
    #[arg(long)]
    pub delete: bool,

    /// Safety limit on how many extraneous destination entries `--delete` may remove.
    #[arg(long, value_name = "N")]
    pub max_delete: Option<usize>,

    /// Skip updating files that already exist on the destination.
    #[arg(long, alias = "no-clobber")]
    pub ignore_existing: bool,

    /// Show planned actions (`[CREATE]`, `[RESUME]`, `[UPDATE]`, `[SKIP]`, `[DELETE]`) without writing/deleting.
    #[arg(short = 'n', long)]
    pub dry_run: bool,

    /// Perform post-commit SHA-256 verification on destination files.
    #[arg(long)]
    pub verify: bool,

    /// Exclude entries matching GLOB (supports `*`, `**`, `?`, `[...]`). Repeatable.
    #[arg(long = "exclude", value_name = "GLOB")]
    pub exclude: Vec<String>,

    /// Include entries matching GLOB (rescues matches from `--exclude`). Repeatable.
    #[arg(long = "include", value_name = "GLOB")]
    pub include: Vec<String>,

    /// Disable wildcard glob expansion on operands (`-F`).
    #[arg(short = 'F', long)]
    pub literal: bool,

    /// Number of concurrent file transfers multiplexed over one SFTP session (default 4).
    #[arg(short = 'j', long, default_value_t = 4, value_name = "N")]
    pub jobs: usize,

    /// Number of pipelined in-flight SFTP read/write requests per file (default 32, or 8 on constrained hosts; clamped 1..=64).
    #[arg(long, value_name = "N")]
    pub concurrency: Option<usize>,

    /// Parallel independent SSH/SFTP streams for large single-file downloads (`auto` or `1..=8`, default `auto`).
    #[arg(long, default_value_t = StreamsSpec::Auto, value_name = "auto|1..=8")]
    pub streams: StreamsSpec,

    /// Enable adaptive compression (`write-deflate@meshharbor.net` / `read-deflate@meshharbor.net`),
    /// auto-bypassing incompressible extensions and falling back cleanly on legacy servers.
    #[arg(short = 'z', long)]
    pub compress: bool,

    /// Limit total transfer bandwidth (e.g. `500K`, `20M`, `20MiB/s`, `100Mbps`).
    #[arg(long, value_name = "RATE")]
    pub bwlimit: Option<String>,

    /// Per-attempt SSH grant lifetime in seconds (0 = server ceiling).
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub session_secs: u64,

    /// Maximum automatic reconnect attempts after transport failures.
    #[arg(long, default_value_t = 20, value_name = "N")]
    pub max_retries: usize,

    /// Patiently wait and retry while the remote peer is offline (progress-resetting jittered backoff).
    #[arg(long)]
    pub wait_online: bool,

    /// Suppress progress output and non-error diagnostics on stderr.
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Include completed/failed/cancelled transfers in `--jobs-list` / `--clean`.
    #[arg(long)]
    pub all: bool,

    /// Clean expired orphan `.stage` directories (and terminal ledger records with `--all`).
    #[arg(long, group = "remote_op")]
    pub clean: bool,

    /// Progress display style (`auto`, `plain`, `json`, `none`).
    #[arg(long, value_enum, default_value_t = ProgressMode::Auto, value_name = "MODE")]
    pub progress: ProgressMode,

    /// Resume a previously interrupted transfer/sync job by its job ID.
    #[arg(long, value_name = "JOB_ID")]
    pub resume: Option<String>,

    /// List persisted copy/sync jobs in the local job journal.
    #[arg(long, group = "remote_op")]
    pub jobs_list: bool,

    /// Cancel a persisted copy/sync job and clean its local staging state.
    #[arg(long, value_name = "JOB_ID", group = "remote_op")]
    pub cancel: Option<String>,

    /// List remote files/directories (supports `-r`, `--depth`, `--json`).
    #[arg(long, alias = "list", group = "remote_op")]
    pub ls: bool,

    /// Inspect remote file or directory metadata (supports `-c/--checksum`, `--json`).
    #[arg(long, group = "remote_op")]
    pub stat: bool,

    /// Display indented remote directory tree (supports `--depth`, `--exclude`, `--include`, `--json`).
    #[arg(long, group = "remote_op")]
    pub tree: bool,

    /// Maximum directory traversal depth for `--tree` or `--ls -r`.
    #[arg(long, value_name = "N")]
    pub depth: Option<usize>,

    /// Compute SHA-256 hashes of remote files via 1-RTT `hash-file@meshharbor.net`.
    #[arg(long, group = "remote_op")]
    pub hash: bool,

    /// Create remote directories (with `-p` / `--parents` for recursive creation).
    #[arg(long, group = "remote_op")]
    pub mkdir: bool,

    /// Atomically move/rename remote paths on the same device.
    #[arg(long, alias = "move", group = "remote_op")]
    pub mv: bool,

    /// Remove remote files (or directories recursively with `-r`).
    #[arg(long, alias = "remove", group = "remote_op")]
    pub rm: bool,
}

impl Default for CpCliArgs {
    fn default() -> Self {
        Self {
            subcommand: None,
            paths: Vec::new(),
            recursive: false,
            preserve: false,
            archive: false,
            copy_links: false,
            links: false,
            unsafe_links: false,
            parents: false,
            sync: false,
            update: false,
            checksum: false,
            modify_window: 1.0,
            delete: false,
            max_delete: None,
            ignore_existing: false,
            dry_run: false,
            verify: false,
            exclude: Vec::new(),
            include: Vec::new(),
            literal: false,
            jobs: 4,
            concurrency: None,
            streams: StreamsSpec::Auto,
            compress: false,
            bwlimit: None,
            session_secs: 0,
            max_retries: 20,
            wait_online: false,
            quiet: false,
            json: false,
            all: false,
            clean: false,
            progress: ProgressMode::Auto,
            resume: None,
            jobs_list: false,
            cancel: None,
            ls: false,
            stat: false,
            tree: false,
            depth: None,
            hash: false,
            mkdir: false,
            mv: false,
            rm: false,
        }
    }
}

impl CpCliArgs {
    pub fn operation_mode(&self) -> OperationMode {
        if self.jobs_list {
            OperationMode::JobsList
        } else if let Some(ref id) = self.cancel {
            OperationMode::CancelJob(id.clone())
        } else if self.clean {
            OperationMode::Clean
        } else if self.ls {
            OperationMode::Ls
        } else if self.stat {
            OperationMode::Stat
        } else if self.tree {
            OperationMode::Tree
        } else if self.hash {
            OperationMode::Hash
        } else if self.mkdir {
            OperationMode::Mkdir
        } else if self.mv {
            OperationMode::Mv
        } else if self.rm {
            OperationMode::Rm
        } else {
            OperationMode::CopyOrSync
        }
    }

    pub fn effective_recursive(&self) -> bool {
        self.recursive || self.archive
    }

    pub fn effective_preserve(&self) -> bool {
        self.preserve || self.archive
    }

    pub fn effective_links(&self) -> bool {
        (self.links || self.archive) && !self.copy_links
    }

    pub fn effective_jobs(&self) -> usize {
        self.jobs.clamp(1, 32)
    }

    pub fn effective_concurrency_for(&self, constrained: bool) -> usize {
        self.concurrency
            .unwrap_or_else(|| default_concurrency_for(constrained))
            .clamp(1, 64)
    }

    pub fn effective_concurrency(&self) -> usize {
        self.effective_concurrency_for(is_constrained_host())
    }

    pub fn resolve_download_streams_for(&self, file_size: u64, constrained: bool) -> usize {
        self.streams.resolve_download_streams_with_concurrency(
            file_size,
            constrained,
            self.effective_concurrency_for(constrained),
        )
    }

    pub fn effective_progress(&self) -> ProgressMode {
        if self.quiet {
            ProgressMode::None
        } else {
            self.progress
        }
    }

    pub fn bwlimit_bytes_per_sec(&self) -> Result<Option<u64>> {
        match &self.bwlimit {
            Some(spec) => parse_bwlimit(spec).map(Some),
            None => Ok(None),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.modify_window.is_nan() || self.modify_window < 0.0 {
            bail!("--modify-window must be non-negative");
        }
        if self.jobs == 0 {
            bail!("--jobs must be at least 1");
        }
        if self.concurrency == Some(0) {
            bail!("--concurrency must be at least 1");
        }
        if matches!(self.streams, StreamsSpec::Fixed(n) if !(1..=8).contains(&n)) {
            bail!("--streams must be 'auto' or between 1 and 8");
        }
        if self.copy_links && self.links {
            bail!("--copy-links (-L) and --links cannot be used together");
        }
        if self.delete && !self.sync {
            bail!("--delete requires --sync");
        }
        if self.max_delete.is_some() && !self.delete {
            bail!("--max-delete requires --delete");
        }
        let _ = self.bwlimit_bytes_per_sec()?;

        let mode = self.operation_mode();
        let active_ops = [
            self.jobs_list,
            self.cancel.is_some(),
            self.clean,
            self.ls,
            self.stat,
            self.tree,
            self.hash,
            self.mkdir,
            self.mv,
            self.rm,
        ]
        .into_iter()
        .filter(|&b| b)
        .count();
        if active_ops > 1 {
            bail!("remote/job operation flags (--ls, --stat, --tree, --hash, --mkdir, --mv, --rm, --jobs-list, --cancel, --clean) are mutually exclusive");
        }

        match mode {
            OperationMode::JobsList | OperationMode::CancelJob(_) | OperationMode::Clean => {
                if !self.paths.is_empty() {
                    bail!("--jobs-list / --cancel / --clean do not accept positional path operands");
                }
                if self.resume.is_some() {
                    bail!("--resume cannot be combined with --jobs-list / --cancel / --clean");
                }
            }
            OperationMode::Ls
            | OperationMode::Stat
            | OperationMode::Tree
            | OperationMode::Hash
            | OperationMode::Mkdir
            | OperationMode::Rm => {
                if self.paths.is_empty() {
                    bail!("expected at least 1 remote target path");
                }
                if self.resume.is_some() {
                    bail!("--resume cannot be combined with remote inspection/management operations");
                }
            }
            OperationMode::Mv => {
                if self.paths.len() < 2 {
                    bail!("--mv requires <SRC>... <DST> (at least 2 paths)");
                }
                if self.resume.is_some() {
                    bail!("--resume cannot be combined with --mv");
                }
            }
            OperationMode::CopyOrSync => {
                if self.resume.is_none() && self.paths.len() < 2 {
                    bail!(
                        "expected <SRC>... <DST> (or pass --resume <JOB_ID> / --ls / --stat / --tree / --hash / --mkdir / --mv / --rm / --jobs-list)"
                    );
                }
            }
        }
        Ok(())
    }
}

/// Parse a bandwidth limit specification into bytes/sec.
///
/// Examples:
/// - `1048576` -> `1048576` B/s
/// - `500K` / `500KiB/s` -> `512000` B/s
/// - `20M` / `20MiB/s` -> `20971520` B/s
/// - `20MB/s` -> `20000000` B/s
/// - `100Mbps` -> `12500000` B/s (100 Mbit/s / 8)
/// - `1Gbps` -> `125000000` B/s
pub fn parse_bwlimit(spec: &str) -> Result<u64> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("--bwlimit cannot be empty");
    }
    let no_slash = trimmed
        .strip_suffix("/s")
        .or_else(|| trimmed.strip_suffix("/S"))
        .unwrap_or(trimmed)
        .trim();

    let split_idx = no_slash
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(no_slash.len());
    let (num_str, unit_raw) = no_slash.split_at(split_idx);
    if num_str.is_empty() {
        bail!("invalid --bwlimit {spec:?}: missing numeric value");
    }
    let value: f64 = num_str
        .parse()
        .map_err(|_| anyhow!("invalid --bwlimit numeric value {num_str:?}"))?;
    if !value.is_finite() || value <= 0.0 {
        bail!("--bwlimit must be greater than zero");
    }

    let unit_lower = unit_raw.trim().to_ascii_lowercase();
    let (mult, is_bits): (f64, bool) = match unit_lower.as_str() {
        "" | "b" => (1.0, false),
        "k" | "ki" | "kib" => (1024.0, false),
        "m" | "mi" | "mib" => (1024.0 * 1024.0, false),
        "g" | "gi" | "gib" => (1024.0 * 1024.0 * 1024.0, false),
        "t" | "ti" | "tib" => (1024.0 * 1024.0 * 1024.0 * 1024.0, false),
        "kb" => (1000.0, false),
        "mb" => (1_000_000.0, false),
        "gb" => (1_000_000_000.0, false),
        "tb" => (1_000_000_000_000.0, false),
        "bps" => (1.0, true),
        "kbps" => (1000.0, true),
        "mbps" => (1_000_000.0, true),
        "gbps" => (1_000_000_000.0, true),
        "tbps" => (1_000_000_000_000.0, true),
        "kibps" => (1024.0, true),
        "mibps" => (1024.0 * 1024.0, true),
        "gibps" => (1024.0 * 1024.0 * 1024.0, true),
        _ => bail!(
            "unknown --bwlimit unit {unit_raw:?} in {spec:?} (expected K, M, G, KiB/s, MB/s, Mbps, etc.)"
        ),
    };

    let bytes_per_sec = if is_bits {
        (value * mult) / 8.0
    } else {
        value * mult
    };
    if !bytes_per_sec.is_finite() || bytes_per_sec < 1.0 || bytes_per_sec > (u64::MAX as f64) {
        bail!("--bwlimit {spec:?} out of supported range");
    }
    Ok(bytes_per_sec.round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwlimit_parses_iec_si_and_bits_per_sec() {
        assert_eq!(parse_bwlimit("500K").unwrap(), 500 * 1024);
        assert_eq!(parse_bwlimit("20M").unwrap(), 20 * 1024 * 1024);
        assert_eq!(parse_bwlimit("20MiB/s").unwrap(), 20 * 1024 * 1024);
        assert_eq!(parse_bwlimit("20MB/s").unwrap(), 20_000_000);
        assert_eq!(parse_bwlimit("100Mbps").unwrap(), 12_500_000);
        assert_eq!(parse_bwlimit("1.5GiB/s").unwrap(), (1.5 * 1024.0 * 1024.0 * 1024.0) as u64);
        assert_eq!(parse_bwlimit("4096").unwrap(), 4096);
        assert!(parse_bwlimit("0").is_err());
        assert!(parse_bwlimit("-5M").is_err());
        assert!(parse_bwlimit("20Z").is_err());
    }

    #[test]
    fn streams_spec_parses_and_resolves_for_normal_and_constrained_hosts() {
        assert_eq!("auto".parse::<StreamsSpec>().unwrap(), StreamsSpec::Auto);
        assert_eq!("AUTO".parse::<StreamsSpec>().unwrap(), StreamsSpec::Auto);
        assert_eq!("1".parse::<StreamsSpec>().unwrap(), StreamsSpec::Fixed(1));
        assert_eq!("8".parse::<StreamsSpec>().unwrap(), StreamsSpec::Fixed(8));
        assert!("0".parse::<StreamsSpec>().is_err());
        assert!("9".parse::<StreamsSpec>().is_err());
        assert!("fast".parse::<StreamsSpec>().is_err());

        // Auto thresholds (SFTP fallback): <128 MiB => 1, 128..512 MiB => 2, >=512 MiB => 4; constrained => 1.
        assert_eq!(StreamsSpec::Auto.resolve_download_streams(128 * 1024 * 1024 - 1, false), 1);
        assert_eq!(StreamsSpec::Auto.resolve_download_streams(128 * 1024 * 1024, false), 2);
        assert_eq!(StreamsSpec::Auto.resolve_download_streams(512 * 1024 * 1024 - 1, false), 2);
        assert_eq!(StreamsSpec::Auto.resolve_download_streams(512 * 1024 * 1024, false), 4);
        assert_eq!(StreamsSpec::Auto.resolve_download_streams(512 * 1024 * 1024, true), 1);

        // Explicit N (2..=8): active for >=8 MiB, 1 below 8 MiB or when constrained.
        assert_eq!(StreamsSpec::Fixed(6).resolve_download_streams(8 * 1024 * 1024 - 1, false), 1);
        assert_eq!(StreamsSpec::Fixed(6).resolve_download_streams(8 * 1024 * 1024, false), 6);
        assert_eq!(StreamsSpec::Fixed(6).resolve_download_streams(64 * 1024 * 1024, true), 1);
        assert_eq!(StreamsSpec::Fixed(1).resolve_download_streams(64 * 1024 * 1024, false), 1);
    }

    #[test]
    fn concurrency_defaults_to_32_or_8_constrained_and_honors_explicit_override() {
        let mut args = CpCliArgs::default();
        assert_eq!(args.effective_concurrency_for(false), 32);
        assert_eq!(args.effective_concurrency_for(true), 8);

        args.concurrency = Some(12);
        assert_eq!(args.effective_concurrency_for(false), 12);
        assert_eq!(args.effective_concurrency_for(true), 12);

        args.concurrency = Some(0);
        args.paths = vec!["a".into(), "b".into()];
        assert!(args.validate().is_err());
    }

    #[test]
    fn concurrency_caps_auto_and_fixed_download_streams() {
        let big = 512 * 1024 * 1024;
        // `--concurrency 1 --streams auto` must cap active streams to 1 (never 4x4=16!).
        let args_c1 = CpCliArgs {
            concurrency: Some(1),
            streams: StreamsSpec::Auto,
            ..Default::default()
        };
        assert_eq!(args_c1.effective_concurrency_for(false), 1);
        assert_eq!(args_c1.resolve_download_streams_for(big, false), 1);

        // `--concurrency 2 --streams auto` caps 4 auto streams down to 2.
        let args_c2 = CpCliArgs {
            concurrency: Some(2),
            streams: StreamsSpec::Auto,
            ..Default::default()
        };
        assert_eq!(args_c2.resolve_download_streams_for(big, false), 2);

        // `--concurrency 3 --streams 8` caps 8 explicit streams down to 3.
        let args_c3 = CpCliArgs {
            concurrency: Some(3),
            streams: StreamsSpec::Fixed(8),
            ..Default::default()
        };
        assert_eq!(args_c3.resolve_download_streams_for(big, false), 3);

        // Default concurrency (32) still allows full 4 auto streams for >=512 MiB files.
        let args_def = CpCliArgs::default();
        assert_eq!(args_def.resolve_download_streams_for(big, false), 4);
    }

    #[test]
    fn adaptive_bulk_streams_scales_by_host_tier_vcpu_and_file_size() {
        const MIB: u64 = 1024 * 1024;
        // Constrained/router host ALWAYS stays at 1 stream.
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(256 * MIB, true, 8), 1);
        assert_eq!(StreamsSpec::Fixed(4).resolve_bulk_streams(256 * MIB, true, 8), 1);

        // Single-vCPU host (`cpus <= 1`): 1 stream < 64 MiB, 2 streams >= 64 MiB (even at 512 MiB).
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(64 * MIB - 1, false, 1), 1);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(64 * MIB, false, 1), 2);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(512 * MIB, false, 1), 2);

        // Multi-core host (`cpus >= 2`): 1 < 32 MiB, 2 for 32..128 MiB, 4 for >= 128 MiB.
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(32 * MIB - 1, false, 2), 1);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(32 * MIB, false, 2), 2);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(128 * MIB - 1, false, 4), 2);
        assert_eq!(StreamsSpec::Auto.resolve_bulk_streams(128 * MIB, false, 4), 4);

        // Explicit `--streams N`: respects N >= 2 for >= 8 MiB, 1 below 8 MiB or Fixed(1).
        assert_eq!(StreamsSpec::Fixed(1).resolve_bulk_streams(256 * MIB, false, 8), 1);
        assert_eq!(StreamsSpec::Fixed(4).resolve_bulk_streams(8 * MIB - 1, false, 8), 1);
        assert_eq!(StreamsSpec::Fixed(4).resolve_bulk_streams(8 * MIB, false, 8), 4);
        assert_eq!(StreamsSpec::Fixed(8).resolve_bulk_streams(64 * MIB, false, 1), 8);
    }
}
