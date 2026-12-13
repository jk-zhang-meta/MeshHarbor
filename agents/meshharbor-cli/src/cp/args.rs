// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Unified CLI grammar and validation for `mh cp`.

use anyhow::{Result, anyhow, bail};
use clap::{Args, ValueEnum};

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
pub struct CpCliArgs {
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

    /// Number of pipelined in-flight SFTP read/write requests per file (default 16, clamped 1..=64).
    #[arg(long, default_value_t = 16, value_name = "N")]
    pub concurrency: usize,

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

    /// Suppress progress output and non-error diagnostics on stderr.
    #[arg(short = 'q', long)]
    pub quiet: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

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
            concurrency: 16,
            compress: false,
            bwlimit: None,
            session_secs: 0,
            max_retries: 20,
            quiet: false,
            json: false,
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

    pub fn effective_concurrency(&self) -> usize {
        self.concurrency.clamp(1, 64)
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
        if self.concurrency == 0 {
            bail!("--concurrency must be at least 1");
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
            bail!("remote/job operation flags (--ls, --stat, --tree, --hash, --mkdir, --mv, --rm, --jobs-list, --cancel) are mutually exclusive");
        }

        match mode {
            OperationMode::JobsList | OperationMode::CancelJob(_) => {
                if !self.paths.is_empty() {
                    bail!("--jobs-list / --cancel do not accept positional path operands");
                }
                if self.resume.is_some() {
                    bail!("--resume cannot be combined with --jobs-list / --cancel");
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
}
