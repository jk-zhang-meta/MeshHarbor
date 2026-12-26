// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Crash-safe, per-destination serialized atomic file writer (`0600` on Unix)
//! using exclusively created unique temporary files (`create_new(true)`).
//!
//! Prevents concurrent same-process writers from clobbering or truncating a
//! shared PID-only temp file (`foo.tmp.<pid>`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result, bail};
use rand::RngCore;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn dest_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let key = path
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .map(|canon| match path.file_name() {
            Some(name) => canon.join(name),
            None => canon,
        })
        .unwrap_or_else(|| path.to_path_buf());
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Atomically write `bytes` to `path` with private `0600` permissions (Unix),
/// serialized per destination path and staged via a unique exclusively created
/// temporary file (`create_new(true)`) + `sync_all()` + pre-rename parent dir open
/// + `rename()` + post-rename parent dir fsync.
///
/// POSIX commit-point invariant:
/// - Every fallible operation that can abort the write (temp creation, write,
///   temp `sync_all()`, `chmod 0600`, opening the parent directory handle on Unix,
///   and `fs::rename()`) happens AT OR BEFORE `fs::rename()`. If any of these
///   fails, `&tmp_path` is removed and `Err` is returned while `path` remains
///   untouched on disk.
/// - Once `fs::rename(&tmp_path, path)` succeeds, the new file is atomically live
///   on disk. A subsequent parent-directory `sync_all()` error is logged at
///   `tracing::warn!` instead of returning `Err`, so callers never roll back
///   in-memory/runtime state while the new file is already committed on disk.
pub fn write_atomic_0600_serialized(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }

    let lock = dest_lock(path);
    let _dest_guard = lock.lock().unwrap_or_else(|e| e.into_inner());

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let pid = std::process::id();

    let mut chosen: Option<(PathBuf, fs::File)> = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let rnd_hex = hex::encode(rnd);
        let candidate = path.with_file_name(format!(".{fname}.tmp.{pid}.{seq}.{rnd_hex}"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                chosen = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("create temp file {}", candidate.display()));
            }
        }
    }

    let Some((tmp_path, mut file)) = chosen else {
        bail!("exhausted unique temporary filename attempts for {}", path.display());
    };

    let write_res: Result<()> = (|| {
        file.write_all(bytes)
            .with_context(|| format!("write temp file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("fsync temp file {}", tmp_path.display()))?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e).with_context(|| format!("chmod 0600 {}", tmp_path.display()));
        }
    }

    // Open the parent directory handle BEFORE `fs::rename()` so any open failure
    // cleans up `&tmp_path` and returns `Err` before mutating `path` on disk.
    #[cfg(unix)]
    let parent_dir: Option<(PathBuf, fs::File)> = match path.parent() {
        Some(parent) => {
            let dir_path = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            match fs::File::open(dir_path) {
                Ok(dir) => Some((dir_path.to_path_buf(), dir)),
                Err(e) => {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e).with_context(|| {
                        format!("open parent dir for fsync {}", dir_path.display())
                    });
                }
            }
        }
        None => None,
    };

    // Atomic POSIX commit point: once `rename()` succeeds, `path` already points
    // to the newly fsync'd file on disk.
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!("atomic rename {} -> {}", tmp_path.display(), path.display())
        });
    }

    // Best-effort post-rename directory fsync: never return `Err` after `rename()`
    // succeeded because the new primary file is already live on disk.
    #[cfg(unix)]
    if let Some((dir_path, dir)) = parent_dir
        && let Err(e) = dir.sync_all()
    {
        tracing::warn!(
            dir = %dir_path.display(),
            target = %path.display(),
            error = %e,
            "post-rename parent directory fsync failed; file is already atomically committed on disk"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_writers_never_clobber_or_leave_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("state.json");

        std::thread::scope(|s| {
            for t in 0..8usize {
                let p = target.clone();
                s.spawn(move || {
                    for iter in 0..25usize {
                        let body = format!("{{\"thread\":{t},\"iter\":{iter}}}\n");
                        write_atomic_0600_serialized(&p, body.as_bytes()).unwrap();
                    }
                });
            }
        });

        let final_raw = fs::read_to_string(&target).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&final_raw).unwrap();
        assert!(parsed.get("thread").is_some());
        assert!(parsed.get("iter").is_some());

        // No leftover temp files in directory.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn failed_rename_cleans_up_temp_file_and_preserves_target() {
        let dir = tempfile::tempdir().unwrap();
        let blocked_target = dir.path().join("blocked.json");
        fs::create_dir(&blocked_target).unwrap();

        let err = write_atomic_0600_serialized(&blocked_target, b"{\"v\":1}")
            .expect_err("rename over directory must fail");
        assert!(
            format!("{err:#}").contains("atomic rename"),
            "unexpected error: {err:#}"
        );
        assert!(blocked_target.is_dir(), "existing directory target must stay intact");

        // No stray `.blocked.json.tmp.*` files left behind.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 1);
    }
}
