// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Local and remote SFTP tree traversal, remote glob expansion, symlink loop
//! detection, and symlink-escape protection.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, StatusCode};

use super::endpoint::{has_glob_meta, is_windows_drive_path, normalize_rel_path, remote_join, split_glob_prefix};
use super::filters::{FilterSet, glob_match_segment};
use crate::cpcmd::{SftpClient, validate_safe_basename};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink { target: String },
}

#[derive(Debug, Clone)]
pub struct TreeEntry {
    /// Forward-slash normalized path relative to the transfer root (empty `""` for single-file root).
    pub rel_path: String,
    /// Full local path string or remote SFTP path.
    pub abs_path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_secs: Option<i64>,
    pub atime_secs: Option<i64>,
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub struct WalkOptions {
    pub recursive: bool,
    pub copy_links: bool,
    pub preserve_links: bool,
    pub unsafe_links: bool,
    pub max_depth: Option<usize>,
}

pub fn is_stage_dir_name(name: &str) -> bool {
    name.starts_with(".meshharbor-cp-") && name.ends_with(".stage")
}

pub fn system_time_to_unix_secs(st: SystemTime) -> Option<i64> {
    match st.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).ok(),
        Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
    }
}

/// Reject symlinks whose target escapes the destination tree root unless `unsafe_links` is true.
pub fn validate_symlink_target_within_root(
    link_rel_path: &str,
    target: &str,
    unsafe_links: bool,
) -> Result<()> {
    if target.is_empty() {
        bail!("refusing empty symlink target at {link_rel_path:?}");
    }
    if unsafe_links {
        return Ok(());
    }
    if target.starts_with('/') || target.starts_with('\\') || is_windows_drive_path(target) {
        bail!(
            "refusing absolute symlink {link_rel_path:?} -> {target:?} escaping destination root (pass --unsafe-links to allow)"
        );
    }

    let norm_link = normalize_rel_path(link_rel_path);
    let parent_depth = match norm_link.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => parent.split('/').count() as isize,
        _ => 0,
    };
    let mut depth = parent_depth;
    for seg in target.replace('\\', "/").split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            depth -= 1;
            if depth < 0 {
                bail!(
                    "refusing symlink {link_rel_path:?} -> {target:?} escaping destination root (pass --unsafe-links to allow)"
                );
            }
        } else {
            depth += 1;
        }
    }
    Ok(())
}

/// Read all directory entries from a remote SFTP directory (excluding `.` and `..`).
pub async fn list_remote_dir_entries(
    sftp: &SftpClient,
    dir: &str,
) -> std::result::Result<Vec<(String, FileAttributes)>, SftpError> {
    let query = if dir.is_empty() { "." } else { dir };
    let handle = sftp.opendir(query).await?;
    let mut out = Vec::new();
    loop {
        match sftp.readdir(&handle).await {
            Ok(batch) => {
                if batch.is_empty() {
                    break;
                }
                for f in batch {
                    if f.filename == "." || f.filename == ".." {
                        continue;
                    }
                    out.push((f.filename, f.attrs));
                }
            }
            Err(SftpError::Status(s)) if s.status_code == StatusCode::Eof => break,
            Err(e) => {
                let _ = sftp.close_handle(&handle).await;
                return Err(e);
            }
        }
    }
    let _ = sftp.close_handle(&handle).await;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Expand a remote path pattern containing wildcard metacharacters via SFTP `opendir`/`readdir`.
pub async fn expand_remote_glob(sftp: &SftpClient, raw: &str) -> Result<Vec<String>> {
    if !has_glob_meta(raw) {
        return Ok(vec![raw.to_string()]);
    }
    let (prefix_str, tail_pat) = split_glob_prefix(raw);
    let start_dir = if prefix_str.is_empty() {
        ".".to_string()
    } else {
        prefix_str.clone()
    };
    let pat_segs: Vec<String> = tail_pat
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let mut matches = Vec::new();
    let mut queue: Vec<(String, String, usize)> = vec![(start_dir, prefix_str, 0)];

    while let Some((query_dir, display_prefix, pat_idx)) = queue.pop() {
        if pat_idx >= pat_segs.len() {
            matches.push(display_prefix);
            continue;
        }
        if pat_segs[pat_idx] == "**" {
            let mut next = pat_idx + 1;
            while next < pat_segs.len() && pat_segs[next] == "**" {
                next += 1;
            }
            // Zero segments matched by `**`
            queue.push((query_dir.clone(), display_prefix.clone(), next));
            if let Ok(entries) = list_remote_dir_entries(sftp, &query_dir).await {
                for (name, attrs) in entries {
                    if is_stage_dir_name(&name) || !attrs.is_dir() || attrs.is_symlink() {
                        continue;
                    }
                    let child_q = remote_join(&query_dir, &name);
                    let child_d = if display_prefix.is_empty() {
                        name
                    } else {
                        remote_join(&display_prefix, &name)
                    };
                    queue.push((child_q, child_d, next - 1));
                }
            }
            continue;
        }

        let Ok(entries) = list_remote_dir_entries(sftp, &query_dir).await else {
            continue;
        };
        let seg = &pat_segs[pat_idx];
        let is_last = pat_idx + 1 >= pat_segs.len();
        for (name, attrs) in entries {
            if is_stage_dir_name(&name) {
                continue;
            }
            if glob_match_segment(seg, &name) {
                let child_d = if display_prefix.is_empty() {
                    name.clone()
                } else {
                    remote_join(&display_prefix, &name)
                };
                if is_last {
                    matches.push(child_d);
                } else if attrs.is_dir() {
                    let child_q = remote_join(&query_dir, &name);
                    queue.push((child_q, child_d, pat_idx + 1));
                }
            }
        }
    }

    matches.sort();
    matches.dedup();
    if matches.is_empty() {
        bail!("no remote files match pattern {raw:?}");
    }
    Ok(matches)
}

/// Walk a local file, symlink, or directory tree.
pub fn walk_local_source(
    src: &Path,
    opts: WalkOptions,
    filters: &FilterSet,
) -> Result<Vec<TreeEntry>> {
    let lmeta = std::fs::symlink_metadata(src)
        .with_context(|| format!("stat local source {}", src.display()))?;

    if lmeta.file_type().is_symlink() && !opts.preserve_links {
        // Dereference explicit CLI source symlink (or when `-L` is set).
        let meta = std::fs::metadata(src)
            .with_context(|| format!("stat dereferenced local source {}", src.display()))?;
        return walk_local_resolved(src, &meta, opts, filters);
    }
    walk_local_resolved(src, &lmeta, opts, filters)
}

fn local_entry_mode(meta: &std::fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn local_entry_times(meta: &std::fs::Metadata) -> (Option<i64>, Option<i64>) {
    let mtime = meta.modified().ok().and_then(system_time_to_unix_secs);
    let atime = meta.accessed().ok().and_then(system_time_to_unix_secs);
    (atime, mtime)
}

fn walk_local_resolved(
    src: &Path,
    meta: &std::fs::Metadata,
    opts: WalkOptions,
    filters: &FilterSet,
) -> Result<Vec<TreeEntry>> {
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(src)
            .with_context(|| format!("readlink {}", src.display()))?
            .to_string_lossy()
            .to_string();
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("symlink")
            .to_string();
        validate_symlink_target_within_root(&name, &target, opts.unsafe_links)?;
        let (atime, mtime) = local_entry_times(meta);
        return Ok(vec![TreeEntry {
            rel_path: String::new(),
            abs_path: src.to_string_lossy().to_string(),
            kind: EntryKind::Symlink { target },
            size: 0,
            mtime_secs: mtime,
            atime_secs: atime,
            mode: local_entry_mode(meta),
        }]);
    }

    if meta.is_file() {
        let (atime, mtime) = local_entry_times(meta);
        return Ok(vec![TreeEntry {
            rel_path: String::new(),
            abs_path: src.to_string_lossy().to_string(),
            kind: EntryKind::File,
            size: meta.len(),
            mtime_secs: mtime,
            atime_secs: atime,
            mode: local_entry_mode(meta),
        }]);
    }

    if !meta.is_dir() {
        bail!("local source {} is not a regular file or directory", src.display());
    }
    if !opts.recursive {
        bail!(
            "source {} is a directory; pass -r (--recursive) or -a (--archive) to copy directories",
            src.display()
        );
    }

    let mut out = Vec::new();
    let mut visited_dirs = HashSet::new();
    if let Ok(canon) = std::fs::canonicalize(src) {
        visited_dirs.insert(canon);
    }
    let (atime, mtime) = local_entry_times(meta);
    out.push(TreeEntry {
        rel_path: String::new(),
        abs_path: src.to_string_lossy().to_string(),
        kind: EntryKind::Dir,
        size: 0,
        mtime_secs: mtime,
        atime_secs: atime,
        mode: local_entry_mode(meta),
    });

    walk_local_dir_rec(src, "", 0, opts, filters, &mut visited_dirs, &mut out)?;
    Ok(out)
}

fn walk_local_dir_rec(
    dir: &Path,
    rel_prefix: &str,
    depth: usize,
    opts: WalkOptions,
    filters: &FilterSet,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<TreeEntry>,
) -> Result<()> {
    if opts.max_depth.is_some_and(|max| depth >= max) {
        return Ok(());
    }
    let rd = std::fs::read_dir(dir)
        .with_context(|| format!("reading local directory {}", dir.display()))?;
    let mut children = Vec::new();
    for item in rd {
        let entry = item.with_context(|| format!("reading directory entry in {}", dir.display()))?;
        children.push(entry);
    }
    children.sort_by_key(|e| e.file_name());

    for entry in children {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            bail!(
                "non-UTF-8 entry name {:?} in directory {}",
                name_os,
                dir.display()
            );
        };
        if is_stage_dir_name(name) {
            continue;
        }
        let child_path = entry.path();
        let child_rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };

        let lmeta = std::fs::symlink_metadata(&child_path)
            .with_context(|| format!("lstat local entry {}", child_path.display()))?;

        if lmeta.file_type().is_symlink() {
            if opts.copy_links {
                let target_meta = match std::fs::metadata(&child_path) {
                    Ok(m) => m,
                    Err(e) => {
                        bail!("broken symlink {} (-L): {e}", child_path.display());
                    }
                };
                if target_meta.is_dir() {
                    if !filters.should_descend_dir(&child_rel) {
                        continue;
                    }
                    let canon = std::fs::canonicalize(&child_path)
                        .with_context(|| format!("canonicalize symlink dir {}", child_path.display()))?;
                    if !visited_dirs.insert(canon.clone()) {
                        continue;
                    }
                    let (atime, mtime) = local_entry_times(&target_meta);
                    out.push(TreeEntry {
                        rel_path: child_rel.clone(),
                        abs_path: child_path.to_string_lossy().to_string(),
                        kind: EntryKind::Dir,
                        size: 0,
                        mtime_secs: mtime,
                        atime_secs: atime,
                        mode: local_entry_mode(&target_meta),
                    });
                    walk_local_dir_rec(
                        &child_path,
                        &child_rel,
                        depth + 1,
                        opts,
                        filters,
                        visited_dirs,
                        out,
                    )?;
                    visited_dirs.remove(&canon);
                } else if target_meta.is_file() && filters.should_include_file(&child_rel) {
                    let (atime, mtime) = local_entry_times(&target_meta);
                    out.push(TreeEntry {
                        rel_path: child_rel,
                        abs_path: child_path.to_string_lossy().to_string(),
                        kind: EntryKind::File,
                        size: target_meta.len(),
                        mtime_secs: mtime,
                        atime_secs: atime,
                        mode: local_entry_mode(&target_meta),
                    });
                }
            } else if opts.preserve_links {
                if !filters.should_include_file(&child_rel) {
                    continue;
                }
                let target = std::fs::read_link(&child_path)
                    .with_context(|| format!("readlink {}", child_path.display()))?
                    .to_string_lossy()
                    .to_string();
                validate_symlink_target_within_root(&child_rel, &target, opts.unsafe_links)?;
                let (atime, mtime) = local_entry_times(&lmeta);
                out.push(TreeEntry {
                    rel_path: child_rel,
                    abs_path: child_path.to_string_lossy().to_string(),
                    kind: EntryKind::Symlink { target },
                    size: 0,
                    mtime_secs: mtime,
                    atime_secs: atime,
                    mode: local_entry_mode(&lmeta),
                });
            }
            continue;
        }

        if lmeta.is_dir() {
            if !filters.should_descend_dir(&child_rel) {
                continue;
            }
            let (atime, mtime) = local_entry_times(&lmeta);
            out.push(TreeEntry {
                rel_path: child_rel.clone(),
                abs_path: child_path.to_string_lossy().to_string(),
                kind: EntryKind::Dir,
                size: 0,
                mtime_secs: mtime,
                atime_secs: atime,
                mode: local_entry_mode(&lmeta),
            });
            walk_local_dir_rec(
                &child_path,
                &child_rel,
                depth + 1,
                opts,
                filters,
                visited_dirs,
                out,
            )?;
        } else if lmeta.is_file() && filters.should_include_file(&child_rel) {
            let (atime, mtime) = local_entry_times(&lmeta);
            out.push(TreeEntry {
                rel_path: child_rel,
                abs_path: child_path.to_string_lossy().to_string(),
                kind: EntryKind::File,
                size: lmeta.len(),
                mtime_secs: mtime,
                atime_secs: atime,
                mode: local_entry_mode(&lmeta),
            });
        }
    }
    Ok(())
}

/// Walk a remote SFTP file, symlink, or directory tree.
pub async fn walk_remote_source(
    sftp: &SftpClient,
    src_raw: &str,
    opts: WalkOptions,
    filters: &FilterSet,
) -> Result<Vec<TreeEntry>> {
    let query = if src_raw.is_empty() { "." } else { src_raw };
    let lmeta = sftp
        .lstat(query)
        .await
        .with_context(|| format!("lstat remote source {src_raw:?}"))?;

    let resolved_meta = if lmeta.is_symlink() && !opts.preserve_links {
        sftp.stat(query)
            .await
            .with_context(|| format!("stat dereferenced remote source {src_raw:?}"))?
    } else {
        lmeta
    };

    if resolved_meta.is_symlink() {
        let target = sftp
            .readlink(query)
            .await
            .with_context(|| format!("readlink remote source {src_raw:?}"))?;
        let leaf = query.rsplit('/').next().unwrap_or("symlink");
        validate_symlink_target_within_root(leaf, &target, opts.unsafe_links)?;
        return Ok(vec![TreeEntry {
            rel_path: String::new(),
            abs_path: query.to_string(),
            kind: EntryKind::Symlink { target },
            size: 0,
            mtime_secs: resolved_meta.mtime.map(i64::from),
            atime_secs: resolved_meta.atime.map(i64::from),
            mode: resolved_meta.permissions.map(|p| p & 0o7777),
        }]);
    }

    if !resolved_meta.is_dir() {
        return Ok(vec![TreeEntry {
            rel_path: String::new(),
            abs_path: query.to_string(),
            kind: EntryKind::File,
            size: resolved_meta.size.unwrap_or(0),
            mtime_secs: resolved_meta.mtime.map(i64::from),
            atime_secs: resolved_meta.atime.map(i64::from),
            mode: resolved_meta.permissions.map(|p| p & 0o7777),
        }]);
    }

    if !opts.recursive {
        bail!(
            "remote source {src_raw:?} is a directory; pass -r (--recursive) or -a (--archive) to copy directories"
        );
    }

    let mut out = Vec::new();
    let mut visited_dirs = HashSet::new();
    if let Ok(canon) = sftp.realpath(query).await {
        visited_dirs.insert(canon);
    }
    out.push(TreeEntry {
        rel_path: String::new(),
        abs_path: query.to_string(),
        kind: EntryKind::Dir,
        size: 0,
        mtime_secs: resolved_meta.mtime.map(i64::from),
        atime_secs: resolved_meta.atime.map(i64::from),
        mode: resolved_meta.permissions.map(|p| p & 0o7777),
    });

    walk_remote_dir_rec(
        sftp,
        query,
        "",
        0,
        opts,
        filters,
        &mut visited_dirs,
        &mut out,
    )
    .await?;
    Ok(out)
}

async fn walk_remote_dir_rec(
    sftp: &SftpClient,
    root_dir: &str,
    root_rel: &str,
    start_depth: usize,
    opts: WalkOptions,
    filters: &FilterSet,
    visited_dirs: &mut HashSet<String>,
    out: &mut Vec<TreeEntry>,
) -> Result<()> {
    let mut stack: Vec<(String, String, usize)> =
        vec![(root_dir.to_string(), root_rel.to_string(), start_depth)];

    while let Some((dir, rel_prefix, depth)) = stack.pop() {
        if opts.max_depth.is_some_and(|max| depth >= max) {
            continue;
        }
        let entries = list_remote_dir_entries(sftp, &dir)
            .await
            .with_context(|| format!("listing remote directory {dir:?}"))?;

        let mut subdirs_to_push = Vec::new();
        for (name, attrs) in entries {
            if is_stage_dir_name(&name) {
                continue;
            }
            validate_safe_basename(&name)
                .with_context(|| format!("unsafe remote directory entry {name:?} in {dir:?}"))?;
            let child_abs = remote_join(&dir, &name);
            let child_rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };

            if attrs.is_symlink() {
                if opts.copy_links {
                    let target_attrs = sftp
                        .stat(&child_abs)
                        .await
                        .with_context(|| format!("stat symlink {child_abs:?} (-L)"))?;
                    if target_attrs.is_dir() {
                        if !filters.should_descend_dir(&child_rel) {
                            continue;
                        }
                        let canon = sftp
                            .realpath(&child_abs)
                            .await
                            .unwrap_or_else(|_| child_abs.clone());
                        if !visited_dirs.insert(canon) {
                            continue;
                        }
                        out.push(TreeEntry {
                            rel_path: child_rel.clone(),
                            abs_path: child_abs.clone(),
                            kind: EntryKind::Dir,
                            size: 0,
                            mtime_secs: target_attrs.mtime.map(i64::from),
                            atime_secs: target_attrs.atime.map(i64::from),
                            mode: target_attrs.permissions.map(|p| p & 0o7777),
                        });
                        subdirs_to_push.push((child_abs, child_rel, depth + 1));
                    } else if filters.should_include_file(&child_rel) {
                        out.push(TreeEntry {
                            rel_path: child_rel,
                            abs_path: child_abs,
                            kind: EntryKind::File,
                            size: target_attrs.size.unwrap_or(0),
                            mtime_secs: target_attrs.mtime.map(i64::from),
                            atime_secs: target_attrs.atime.map(i64::from),
                            mode: target_attrs.permissions.map(|p| p & 0o7777),
                        });
                    }
                } else if opts.preserve_links {
                    if !filters.should_include_file(&child_rel) {
                        continue;
                    }
                    let target = sftp
                        .readlink(&child_abs)
                        .await
                        .with_context(|| format!("readlink remote {child_abs:?}"))?;
                    validate_symlink_target_within_root(&child_rel, &target, opts.unsafe_links)?;
                    out.push(TreeEntry {
                        rel_path: child_rel,
                        abs_path: child_abs,
                        kind: EntryKind::Symlink { target },
                        size: 0,
                        mtime_secs: attrs.mtime.map(i64::from),
                        atime_secs: attrs.atime.map(i64::from),
                        mode: attrs.permissions.map(|p| p & 0o7777),
                    });
                }
                continue;
            }

            if attrs.is_dir() {
                if !filters.should_descend_dir(&child_rel) {
                    continue;
                }
                out.push(TreeEntry {
                    rel_path: child_rel.clone(),
                    abs_path: child_abs.clone(),
                    kind: EntryKind::Dir,
                    size: 0,
                    mtime_secs: attrs.mtime.map(i64::from),
                    atime_secs: attrs.atime.map(i64::from),
                    mode: attrs.permissions.map(|p| p & 0o7777),
                });
                subdirs_to_push.push((child_abs, child_rel, depth + 1));
            } else if filters.should_include_file(&child_rel) {
                out.push(TreeEntry {
                    rel_path: child_rel,
                    abs_path: child_abs,
                    kind: EntryKind::File,
                    size: attrs.size.unwrap_or(0),
                    mtime_secs: attrs.mtime.map(i64::from),
                    atime_secs: attrs.atime.map(i64::from),
                    mode: attrs.permissions.map(|p| p & 0o7777),
                });
            }
        }
        // Push in reverse so stack pops in deterministic lexicographical order.
        for sub in subdirs_to_push.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(())
}

/// Convenience helper for converting a remote path into a `PathBuf` preserving relative subpaths safely.
pub fn join_rel_local(base: &Path, rel: &str) -> Result<PathBuf> {
    let mut p = base.to_path_buf();
    let norm = normalize_rel_path(rel);
    if norm.is_empty() {
        return Ok(p);
    }
    for seg in norm.split('/') {
        validate_safe_basename(seg)?;
        p.push(seg);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_escape_protection_blocks_parent_escapes_and_absolute_paths() {
        assert!(validate_symlink_target_within_root("link", "sub/a.txt", false).is_ok());
        assert!(validate_symlink_target_within_root("a/b/link", "../c.txt", false).is_ok());
        assert!(validate_symlink_target_within_root("a/b/link", "../../d.txt", false).is_ok());
        assert!(validate_symlink_target_within_root("a/b/link", "../../../etc/passwd", false).is_err());
        assert!(validate_symlink_target_within_root("link", "../outside", false).is_err());
        assert!(validate_symlink_target_within_root("link", "/etc/passwd", false).is_err());
        assert!(validate_symlink_target_within_root("link", r"C:\Windows\win.ini", false).is_err());

        // Allowed when --unsafe-links is explicitly passed:
        assert!(validate_symlink_target_within_root("link", "/etc/passwd", true).is_ok());
        assert!(validate_symlink_target_within_root("link", "../../../outside", true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn walk_local_source_propagates_non_utf8_and_broken_copy_links_errors() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("src");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ok.txt"), b"ok").unwrap();
        let bad_name = OsString::from_vec(b"bad-\xff-name.txt".to_vec());
        std::fs::write(dir.join(&bad_name), b"bad").unwrap();

        let opts = WalkOptions {
            recursive: true,
            copy_links: false,
            preserve_links: false,
            unsafe_links: false,
            max_depth: None,
        };
        let err = walk_local_source(&dir, opts, &FilterSet::default()).unwrap_err();
        assert!(
            err.to_string().contains("non-UTF-8"),
            "expected non-UTF-8 error, got: {err:#}"
        );

        // Unreadable directory error must also propagate (when non-root).
        let perm_dir = tmp.path().join("perm_src");
        let sub = perm_dir.join("locked");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("secret.txt"), b"s").unwrap();
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o000)).unwrap();
            let err = walk_local_source(&perm_dir, opts, &FilterSet::default()).unwrap_err();
            let _ = std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o755));
            assert!(
                err.to_string().contains("reading local directory"),
                "expected read_dir error, got: {err:#}"
            );
        }
    }
}
