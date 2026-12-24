// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Remote SFTP inspection & management operations for `mh cp`:
//! `--ls`, `--stat`, `--tree`, `--hash`, `--mkdir`, `--mv`, `--rm`.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FilePermissions, StatusCode};
use serde::Serialize;

use super::args::{CpCliArgs, OperationMode};
use super::endpoint::{Endpoint, RemoteEndpoint, has_glob_meta, parse_endpoint, remote_join, remote_parent_and_name};
use super::filters::FilterSet;
use super::progress::format_bytes;
use super::walker::{expand_remote_glob, is_stage_dir_name, list_remote_dir_entries};
use crate::cpcmd::{
    ConnectFailure, ConnectedSftp, MeshHarborSftpConnector, SftpClient, SftpConnector,
    hash_remote_range, is_not_found_sftp_err, is_transient_sftp_err,
};

#[derive(Debug, Clone, Serialize)]
pub struct LsEntryView {
    pub path: String,
    pub name: String,
    pub kind: &'static str,
    pub size: u64,
    pub mode: Option<u32>,
    pub mode_str: String,
    pub mtime: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatView {
    pub path: String,
    pub kind: &'static str,
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub mode_str: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub atime: Option<u32>,
    pub mtime: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TreeNodeView {
    pub name: String,
    pub path: String,
    pub kind: &'static str,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<TreeNodeView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HashView {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteActionView {
    pub action: &'static str,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    pub dry_run: bool,
}

fn entry_kind(attrs: &FileAttributes) -> &'static str {
    if attrs.is_symlink() {
        "symlink"
    } else if attrs.is_dir() {
        "dir"
    } else {
        "file"
    }
}

fn format_mode_str(attrs: &FileAttributes) -> String {
    let prefix = if attrs.is_dir() {
        'd'
    } else if attrs.is_symlink() {
        'l'
    } else {
        '-'
    };
    let perms = attrs
        .permissions
        .map(|p| FilePermissions::from(p).to_string())
        .unwrap_or_else(|| "---------".to_string());
    format!("{prefix}{perms}")
}

fn format_unix_secs(ts: Option<u32>) -> String {
    let Some(secs) = ts else {
        return "-".to_string();
    };
    let s = u64::from(secs);
    let days = (s / 86_400) as i64;
    let rem = s % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from Unix epoch days (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

pub async fn connect_sftp_with_retries<C: SftpConnector>(
    connector: &mut C,
    max_retries: usize,
    quiet: bool,
) -> Result<ConnectedSftp> {
    const BACKOFF_MS: &[u64] = &[250, 500, 1000, 2000, 4000, 5000];
    for attempt in 0..=max_retries {
        if attempt > 0 {
            let delay = BACKOFF_MS
                .get((attempt - 1).min(BACKOFF_MS.len() - 1))
                .copied()
                .unwrap_or(5000);
            if !quiet {
                eprintln!(
                    "reconnecting to {} (attempt {attempt}/{max_retries}) in {delay}ms...",
                    connector.target_scope()
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        match connector.connect().await {
            Ok(c) => return Ok(c),
            Err(ConnectFailure::Fatal(e)) => return Err(e),
            Err(ConnectFailure::Transient(e)) => {
                if attempt >= max_retries {
                    return Err(e.context("SFTP connect failed after max retries"));
                }
            }
        }
    }
    unreachable!()
}

fn parse_remote_operands(paths: &[String]) -> Result<Vec<RemoteEndpoint>> {
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        match parse_endpoint(raw)? {
            Endpoint::Remote(r) => out.push(r),
            Endpoint::Local { .. } | Endpoint::Stdio => {
                bail!("expected remote `<device>:<path>` operand, got {raw:?}");
            }
        }
    }
    Ok(out)
}

fn group_by_device(remotes: Vec<RemoteEndpoint>) -> Vec<(String, Vec<RemoteEndpoint>)> {
    let mut map: BTreeMap<String, Vec<RemoteEndpoint>> = BTreeMap::new();
    for r in remotes {
        map.entry(r.device.clone()).or_default().push(r);
    }
    map.into_iter().collect()
}

/// Execute a remote inspection/management operation (`--ls`, `--stat`, `--tree`, `--hash`, `--mkdir`, `--mv`, `--rm`).
pub async fn run_remote_op(args: &CpCliArgs, mode: OperationMode) -> Result<i32> {
    let remotes = parse_remote_operands(&args.paths)?;
    let filters = FilterSet::new(args.include.clone(), args.exclude.clone());

    match mode {
        OperationMode::Mv => {
            if remotes.len() < 2 {
                bail!("--mv requires <SRC>... <DST>");
            }
            let dst = remotes.last().unwrap().clone();
            let srcs = &remotes[..remotes.len() - 1];
            for s in srcs {
                if s.device != dst.device {
                    bail!(
                        "cannot --mv across different devices ({:?} -> {:?}); use `mh cp` instead",
                        s.device,
                        dst.device
                    );
                }
            }
            let mut connector = MeshHarborSftpConnector::new(dst.device.clone(), args.session_secs);
            let conn = connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
            let src_paths: Vec<String> = srcs.iter().map(|r| r.path.clone()).collect();
            let actions = mv_with_client(
                &conn.sftp,
                &src_paths,
                &dst.path,
                dst.raw_path.ends_with('/'),
                args.literal,
                args.ignore_existing,
                args.dry_run,
            )
            .await?;
            let _ = conn.sftp.close_session();
            print_actions(&actions, args.json)?;
            return Ok(0);
        }
        OperationMode::Ls => {
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let items = ls_with_client(
                    &conn.sftp,
                    &paths,
                    args.literal,
                    args.effective_recursive(),
                    args.depth,
                    &filters,
                )
                .await?;
                let _ = conn.sftp.close_session();
                all.extend(items);
            }
            print_ls(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::Stat => {
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let items =
                    stat_with_client(&conn.sftp, &paths, args.literal, args.checksum).await?;
                let _ = conn.sftp.close_session();
                all.extend(items);
            }
            print_stat(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::Tree => {
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let trees =
                    tree_with_client(&conn.sftp, &paths, args.literal, args.depth, &filters)
                        .await?;
                let _ = conn.sftp.close_session();
                all.extend(trees);
            }
            print_tree(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::Hash => {
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let hashes = hash_with_client(
                    &conn.sftp,
                    &paths,
                    args.literal,
                    args.effective_recursive(),
                    &filters,
                )
                .await?;
                let _ = conn.sftp.close_session();
                all.extend(hashes);
            }
            print_hashes(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::Mkdir => {
            let create_parents = args.preserve || args.parents;
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let actions =
                    mkdir_with_client(&conn.sftp, &paths, create_parents, args.dry_run).await?;
                let _ = conn.sftp.close_session();
                all.extend(actions);
            }
            print_actions(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::Rm => {
            let mut all = Vec::new();
            for (device, group) in group_by_device(remotes) {
                let mut connector = MeshHarborSftpConnector::new(device, args.session_secs);
                let conn =
                    connect_sftp_with_retries(&mut connector, args.max_retries, args.quiet).await?;
                let paths: Vec<String> = group.into_iter().map(|r| r.path).collect();
                let actions = rm_with_client(
                    &conn.sftp,
                    &paths,
                    args.literal,
                    args.effective_recursive(),
                    args.dry_run,
                )
                .await?;
                let _ = conn.sftp.close_session();
                all.extend(actions);
            }
            print_actions(&all, args.json)?;
            return Ok(0);
        }
        OperationMode::CopyOrSync
        | OperationMode::JobsList
        | OperationMode::CancelJob(_)
        | OperationMode::Clean => {
            unreachable!()
        }
    }
}

async fn resolve_remote_targets(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in paths {
        let query = if raw.is_empty() { "." } else { raw.as_str() };
        if !literal && has_glob_meta(query) {
            out.extend(expand_remote_glob(sftp, query).await?);
        } else {
            out.push(query.to_string());
        }
    }
    Ok(out)
}

pub async fn ls_with_client(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
    recursive: bool,
    max_depth: Option<usize>,
    filters: &FilterSet,
) -> Result<Vec<LsEntryView>> {
    let targets = resolve_remote_targets(sftp, paths, literal).await?;
    let mut out = Vec::new();
    for t in targets {
        let attrs = sftp
            .lstat(&t)
            .await
            .with_context(|| format!("lstat remote path {t:?}"))?;
        if attrs.is_dir() && !attrs.is_symlink() {
            let mut stack = vec![(t.clone(), String::new(), 0usize)];
            while let Some((dir, rel_prefix, depth)) = stack.pop() {
                if max_depth.is_some_and(|m| depth >= m) {
                    continue;
                }
                let entries = list_remote_dir_entries(sftp, &dir)
                    .await
                    .with_context(|| format!("listing remote directory {dir:?}"))?;
                let mut subdirs = Vec::new();
                for (name, eattrs) in entries {
                    if is_stage_dir_name(&name) {
                        continue;
                    }
                    let child_path = remote_join(&dir, &name);
                    let rel = if rel_prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel_prefix}/{name}")
                    };
                    if eattrs.is_dir() && !eattrs.is_symlink() {
                        if !filters.should_descend_dir(&rel) {
                            continue;
                        }
                        out.push(LsEntryView {
                            path: child_path.clone(),
                            name,
                            kind: "dir",
                            size: eattrs.size.unwrap_or(0),
                            mode: eattrs.permissions.map(|p| p & 0o7777),
                            mode_str: format_mode_str(&eattrs),
                            mtime: eattrs.mtime,
                            symlink_target: None,
                        });
                        if recursive {
                            subdirs.push((child_path, rel, depth + 1));
                        }
                    } else if filters.should_include_file(&rel) {
                        let symlink_target = if eattrs.is_symlink() {
                            sftp.readlink(&child_path).await.ok()
                        } else {
                            None
                        };
                        out.push(LsEntryView {
                            path: child_path,
                            name,
                            kind: entry_kind(&eattrs),
                            size: eattrs.size.unwrap_or(0),
                            mode: eattrs.permissions.map(|p| p & 0o7777),
                            mode_str: format_mode_str(&eattrs),
                            mtime: eattrs.mtime,
                            symlink_target,
                        });
                    }
                }
                for sub in subdirs.into_iter().rev() {
                    stack.push(sub);
                }
            }
        } else {
            let symlink_target = if attrs.is_symlink() {
                sftp.readlink(&t).await.ok()
            } else {
                None
            };
            let name = remote_parent_and_name(&t).1.to_string();
            out.push(LsEntryView {
                path: t,
                name,
                kind: entry_kind(&attrs),
                size: attrs.size.unwrap_or(0),
                mode: attrs.permissions.map(|p| p & 0o7777),
                mode_str: format_mode_str(&attrs),
                mtime: attrs.mtime,
                symlink_target,
            });
        }
    }
    Ok(out)
}

pub async fn stat_with_client(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
    with_checksum: bool,
) -> Result<Vec<StatView>> {
    let targets = resolve_remote_targets(sftp, paths, literal).await?;
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let attrs = sftp
            .lstat(&t)
            .await
            .with_context(|| format!("stat remote path {t:?}"))?;
        let symlink_target = if attrs.is_symlink() {
            sftp.readlink(&t).await.ok()
        } else {
            None
        };
        let sha256 = if with_checksum && !attrs.is_dir() && !attrs.is_symlink() {
            let size = attrs.size.unwrap_or(0);
            Some(
                hash_remote_range(sftp, &t, 0, size)
                    .await
                    .with_context(|| format!("hashing remote file {t:?}"))?,
            )
        } else {
            None
        };
        out.push(StatView {
            path: t,
            kind: entry_kind(&attrs),
            size: attrs.size,
            mode: attrs.permissions.map(|p| p & 0o7777),
            mode_str: format_mode_str(&attrs),
            uid: attrs.uid,
            gid: attrs.gid,
            atime: attrs.atime,
            mtime: attrs.mtime,
            symlink_target,
            sha256,
        });
    }
    Ok(out)
}

pub async fn tree_with_client(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
    max_depth: Option<usize>,
    filters: &FilterSet,
) -> Result<Vec<TreeNodeView>> {
    let targets = resolve_remote_targets(sftp, paths, literal).await?;
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let attrs = sftp
            .lstat(&t)
            .await
            .with_context(|| format!("stat remote tree root {t:?}"))?;
        let node = build_tree_node(sftp, &t, &t, attrs, 0, max_depth, filters).await?;
        out.push(node);
    }
    Ok(out)
}

async fn build_tree_node(
    sftp: &SftpClient,
    display_name: &str,
    path: &str,
    attrs: FileAttributes,
    depth: usize,
    max_depth: Option<usize>,
    filters: &FilterSet,
) -> Result<TreeNodeView> {
    let kind = entry_kind(&attrs);
    let symlink_target = if attrs.is_symlink() {
        sftp.readlink(path).await.ok()
    } else {
        None
    };
    let mut root = TreeNodeView {
        name: display_name.to_string(),
        path: path.to_string(),
        kind,
        size: attrs.size.unwrap_or(0),
        symlink_target,
        children: Vec::new(),
    };
    if !attrs.is_dir() || attrs.is_symlink() || max_depth.is_some_and(|m| depth >= m) {
        return Ok(root);
    }

    // Build iteratively via parent-index tree arena so deep trees never blow the async stack.
    struct ArenaItem {
        node: TreeNodeView,
        parent: Option<usize>,
    }
    let mut arena = vec![ArenaItem {
        node: root,
        parent: None,
    }];
    let mut queue = vec![(0usize, path.to_string(), String::new(), depth)];

    while let Some((node_idx, dir_path, rel_prefix, cur_depth)) = queue.pop() {
        if max_depth.is_some_and(|m| cur_depth >= m) {
            continue;
        }
        let entries = list_remote_dir_entries(sftp, &dir_path)
            .await
            .with_context(|| format!("listing remote directory {dir_path:?}"))?;
        let mut sub_queue = Vec::new();
        for (name, eattrs) in entries {
            if is_stage_dir_name(&name) {
                continue;
            }
            let child_path = remote_join(&dir_path, &name);
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if eattrs.is_dir() && !eattrs.is_symlink() {
                if !filters.should_descend_dir(&rel) {
                    continue;
                }
                let idx = arena.len();
                arena.push(ArenaItem {
                    node: TreeNodeView {
                        name,
                        path: child_path.clone(),
                        kind: "dir",
                        size: 0,
                        symlink_target: None,
                        children: Vec::new(),
                    },
                    parent: Some(node_idx),
                });
                sub_queue.push((idx, child_path, rel, cur_depth + 1));
            } else if filters.should_include_file(&rel) {
                let st = if eattrs.is_symlink() {
                    sftp.readlink(&child_path).await.ok()
                } else {
                    None
                };
                arena.push(ArenaItem {
                    node: TreeNodeView {
                        name,
                        path: child_path,
                        kind: entry_kind(&eattrs),
                        size: eattrs.size.unwrap_or(0),
                        symlink_target: st,
                        children: Vec::new(),
                    },
                    parent: Some(node_idx),
                });
            }
        }
        for sq in sub_queue.into_iter().rev() {
            queue.push(sq);
        }
    }

    for _idx in (1..arena.len()).rev() {
        let item = arena.pop().unwrap();
        if let Some(p) = item.parent {
            arena[p].node.children.push(item.node);
        }
    }
    root = arena.pop().unwrap().node;
    // Reverse children order because we popped from back.
    fn reverse_children(n: &mut TreeNodeView) {
        n.children.reverse();
        for c in &mut n.children {
            reverse_children(c);
        }
    }
    reverse_children(&mut root);
    Ok(root)
}

pub async fn hash_with_client(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
    recursive: bool,
    filters: &FilterSet,
) -> Result<Vec<HashView>> {
    let targets = resolve_remote_targets(sftp, paths, literal).await?;
    let mut files_to_hash: Vec<(String, u64)> = Vec::new();
    for t in targets {
        let attrs = sftp
            .stat(&t)
            .await
            .with_context(|| format!("stat remote path {t:?}"))?;
        if attrs.is_dir() {
            if !recursive {
                bail!("remote path {t:?} is a directory; pass -r to hash files recursively");
            }
            let mut stack = vec![(t, String::new())];
            while let Some((dir, rel_prefix)) = stack.pop() {
                let entries = list_remote_dir_entries(sftp, &dir).await?;
                let mut subdirs = Vec::new();
                for (name, eattrs) in entries {
                    if is_stage_dir_name(&name) {
                        continue;
                    }
                    let child = remote_join(&dir, &name);
                    let rel = if rel_prefix.is_empty() {
                        name
                    } else {
                        format!("{rel_prefix}/{name}")
                    };
                    if eattrs.is_dir() && !eattrs.is_symlink() {
                        if filters.should_descend_dir(&rel) {
                            subdirs.push((child, rel));
                        }
                    } else if !eattrs.is_symlink() && filters.should_include_file(&rel) {
                        files_to_hash.push((child, eattrs.size.unwrap_or(0)));
                    }
                }
                for s in subdirs.into_iter().rev() {
                    stack.push(s);
                }
            }
        } else {
            files_to_hash.push((t, attrs.size.unwrap_or(0)));
        }
    }

    let mut out = Vec::with_capacity(files_to_hash.len());
    for (path, size) in files_to_hash {
        let sha256 = hash_remote_range(sftp, &path, 0, size)
            .await
            .with_context(|| format!("hashing remote file {path:?}"))?;
        out.push(HashView { path, size, sha256 });
    }
    Ok(out)
}

pub async fn mkdir_with_client(
    sftp: &SftpClient,
    paths: &[String],
    parents: bool,
    dry_run: bool,
) -> Result<Vec<RemoteActionView>> {
    let dir_attrs = FileAttributes {
        permissions: Some(0o755),
        ..FileAttributes::empty()
    };
    let mut actions = Vec::new();
    for raw in paths {
        if raw.is_empty() {
            continue;
        }
        if !parents {
            if !dry_run {
                sftp.mkdir(raw, dir_attrs.clone())
                    .await
                    .with_context(|| format!("mkdir {raw:?}"))?;
            }
            actions.push(RemoteActionView {
                action: "mkdir",
                path: raw.clone(),
                destination: None,
                dry_run,
            });
            continue;
        }

        let norm = raw.replace('\\', "/");
        let abs = norm.starts_with('/');
        let mut cur = if abs { "/".to_string() } else { String::new() };
        for seg in norm.split('/').filter(|s| !s.is_empty()) {
            cur = if cur.is_empty() {
                seg.to_string()
            } else if cur == "/" {
                format!("/{seg}")
            } else {
                format!("{cur}/{seg}")
            };
            match sftp.stat(&cur).await {
                Ok(m) if m.is_dir() => continue,
                Ok(_) => bail!("remote path component {cur:?} exists and is not a directory"),
                Err(ref e) if is_not_found_sftp_err(e) => {
                    if !dry_run {
                        match sftp.mkdir(&cur, dir_attrs.clone()).await {
                            Ok(()) => {}
                            Err(me) => {
                                // Tolerate race if another worker created it simultaneously.
                                if !matches!(sftp.stat(&cur).await, Ok(m) if m.is_dir()) {
                                    return Err(anyhow!(me)).with_context(|| format!("mkdir {cur:?}"));
                                }
                            }
                        }
                    }
                    actions.push(RemoteActionView {
                        action: "mkdir",
                        path: cur.clone(),
                        destination: None,
                        dry_run,
                    });
                }
                Err(e) => return Err(anyhow!(e)).with_context(|| format!("stat {cur:?}")),
            }
        }
    }
    Ok(actions)
}

pub async fn mv_with_client(
    sftp: &SftpClient,
    src_paths: &[String],
    dst_raw: &str,
    dst_trailing_slash: bool,
    literal: bool,
    no_clobber: bool,
    dry_run: bool,
) -> Result<Vec<RemoteActionView>> {
    let srcs = resolve_remote_targets(sftp, src_paths, literal).await?;
    if srcs.is_empty() {
        bail!("no source files matched");
    }
    let dst_query = if dst_raw.is_empty() { "." } else { dst_raw };
    let dst_meta = match sftp.lstat(dst_query).await {
        Ok(m) => Some(m),
        Err(ref e) if is_not_found_sftp_err(e) => None,
        Err(e) => return Err(anyhow!(e)).with_context(|| format!("stat destination {dst_query:?}")),
    };
    let dst_is_dir = dst_trailing_slash || dst_meta.as_ref().is_some_and(|m| m.is_dir());
    if srcs.len() > 1 && !dst_is_dir {
        bail!("target {dst_query:?} is not a directory");
    }

    let mut actions = Vec::new();
    for src in srcs {
        let target = if dst_is_dir {
            let leaf = remote_parent_and_name(&src).1;
            if leaf.is_empty() {
                bail!("invalid source path {src:?} for --mv");
            }
            remote_join(dst_query, leaf)
        } else {
            dst_query.to_string()
        };
        if no_clobber && sftp.lstat(&target).await.is_ok() {
            actions.push(RemoteActionView {
                action: "skip",
                path: src,
                destination: Some(target),
                dry_run,
            });
            continue;
        }
        if !dry_run {
            rename_atomic_or_fallback(sftp, &src, &target).await?;
        }
        actions.push(RemoteActionView {
            action: "mv",
            path: src,
            destination: Some(target),
            dry_run,
        });
    }
    Ok(actions)
}

async fn rename_atomic_or_fallback(sftp: &SftpClient, src: &str, dst: &str) -> Result<()> {
    if sftp.has_posix_rename {
        match sftp.posix_rename(src, dst).await {
            Ok(()) => return Ok(()),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::OpUnsupported => {}
            Err(e) => return Err(anyhow!(e)).with_context(|| format!("posix-rename {src:?} -> {dst:?}")),
        }
    }
    match sftp.rename(src, dst).await {
        Ok(()) => Ok(()),
        Err(SftpError::Status(s)) if s.status_code == StatusCode::Failure => {
            if sftp.lstat(dst).await.is_ok() {
                match sftp.posix_rename(src, dst).await {
                    Ok(()) => Ok(()),
                    Err(SftpError::Status(ps)) if ps.status_code == StatusCode::OpUnsupported => {
                        bail!(
                            "destination {dst:?} already exists and server does not support atomic posix-rename@openssh.com"
                        )
                    }
                    Err(e) => Err(anyhow!(e)).with_context(|| format!("posix-rename {src:?} -> {dst:?}")),
                }
            } else {
                Err(anyhow!(SftpError::Status(s))).with_context(|| format!("rename {src:?} -> {dst:?}"))
            }
        }
        Err(e) => Err(anyhow!(e)).with_context(|| format!("rename {src:?} -> {dst:?}")),
    }
}

pub async fn rm_with_client(
    sftp: &SftpClient,
    paths: &[String],
    literal: bool,
    recursive: bool,
    dry_run: bool,
) -> Result<Vec<RemoteActionView>> {
    let targets = resolve_remote_targets(sftp, paths, literal).await?;
    let mut actions = Vec::new();
    for t in targets {
        let trimmed = t.trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." || t == "/" {
            bail!("refusing unsafe --rm target {t:?}");
        }
        let attrs = sftp
            .lstat(&t)
            .await
            .with_context(|| format!("lstat remote target {t:?}"))?;
        if attrs.is_dir() && !attrs.is_symlink() {
            if !recursive {
                bail!("cannot remove remote directory {t:?} without -r (--recursive)");
            }
            rm_dir_recursive(sftp, &t, dry_run, &mut actions).await?;
        } else {
            if !dry_run {
                sftp.remove(&t)
                    .await
                    .with_context(|| format!("remove remote file {t:?}"))?;
            }
            actions.push(RemoteActionView {
                action: "rm",
                path: t,
                destination: None,
                dry_run,
            });
        }
    }
    Ok(actions)
}

async fn rm_dir_recursive(
    sftp: &SftpClient,
    root_dir: &str,
    dry_run: bool,
    actions: &mut Vec<RemoteActionView>,
) -> Result<()> {
    let mut stack = vec![root_dir.to_string()];
    let mut dirs_postorder = Vec::new();
    while let Some(dir) = stack.pop() {
        dirs_postorder.push(dir.clone());
        let entries = list_remote_dir_entries(sftp, &dir)
            .await
            .with_context(|| format!("listing remote directory {dir:?}"))?;
        for (name, attrs) in entries {
            let child = remote_join(&dir, &name);
            if attrs.is_dir() && !attrs.is_symlink() {
                stack.push(child);
            } else {
                if !dry_run {
                    sftp.remove(&child)
                        .await
                        .with_context(|| format!("remove remote file {child:?}"))?;
                }
                actions.push(RemoteActionView {
                    action: "rm",
                    path: child,
                    destination: None,
                    dry_run,
                });
            }
        }
    }
    for dir in dirs_postorder.into_iter().rev() {
        if !dry_run {
            sftp.rmdir(&dir)
                .await
                .with_context(|| format!("rmdir remote directory {dir:?}"))?;
        }
        actions.push(RemoteActionView {
            action: "rmdir",
            path: dir,
            destination: None,
            dry_run,
        });
    }
    Ok(())
}

fn print_ls(entries: &[LsEntryView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(entries)?);
        return Ok(());
    }
    for e in entries {
        let size_s = if e.kind == "dir" {
            "-".to_string()
        } else {
            format_bytes(e.size)
        };
        let target = e
            .symlink_target
            .as_deref()
            .map(|t| format!(" -> {t}"))
            .unwrap_or_default();
        println!(
            "{:<11} {:>10}  {:<23}  {}{}",
            e.mode_str,
            size_s,
            format_unix_secs(e.mtime),
            e.path,
            target
        );
    }
    Ok(())
}

fn print_stat(entries: &[StatView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(entries)?);
        return Ok(());
    }
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        println!("  File: {}", e.path);
        println!(
            "  Type: {}   Size: {}",
            e.kind,
            e.size.map(|s| format!("{s} ({})", format_bytes(s))).unwrap_or_else(|| "-".into())
        );
        println!(
            "  Mode: {} ({})",
            e.mode.map(|m| format!("{m:04o}")).unwrap_or_else(|| "-".into()),
            e.mode_str
        );
        println!(
            "   Ids: uid={} gid={}",
            e.uid.map(|u| u.to_string()).unwrap_or_else(|| "-".into()),
            e.gid.map(|g| g.to_string()).unwrap_or_else(|| "-".into())
        );
        println!("Access: {}", format_unix_secs(e.atime));
        println!("Modify: {}", format_unix_secs(e.mtime));
        if let Some(ref target) = e.symlink_target {
            println!("Target: {target}");
        }
        if let Some(ref sha) = e.sha256 {
            println!("SHA256: {sha}");
        }
    }
    Ok(())
}

fn print_tree(roots: &[TreeNodeView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(roots)?);
        return Ok(());
    }
    for r in roots {
        println!("{}", r.name);
        print_tree_children(&r.children, "");
    }
    Ok(())
}

fn print_tree_children(children: &[TreeNodeView], prefix: &str) {
    let last_idx = children.len().saturating_sub(1);
    for (i, c) in children.iter().enumerate() {
        let is_last = i == last_idx;
        let connector = if is_last { "└── " } else { "├── " };
        let meta = match c.kind {
            "dir" => "/".to_string(),
            "symlink" => c
                .symlink_target
                .as_deref()
                .map(|t| format!(" -> {t}"))
                .unwrap_or_default(),
            _ => format!(" ({})", format_bytes(c.size)),
        };
        println!("{prefix}{connector}{}{meta}", c.name);
        if !c.children.is_empty() {
            let next_prefix = if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            print_tree_children(&c.children, &next_prefix);
        }
    }
}

fn print_hashes(items: &[HashView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(items)?);
        return Ok(());
    }
    for item in items {
        println!("{}  {}", item.sha256, item.path);
    }
    Ok(())
}

fn print_actions(actions: &[RemoteActionView], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(actions)?);
        return Ok(());
    }
    for a in actions {
        let prefix = if a.dry_run { "[DRY-RUN] " } else { "" };
        if let Some(ref dst) = a.destination {
            println!("{prefix}[{}] {} -> {}", a.action.to_ascii_uppercase(), a.path, dst);
        } else {
            println!("{prefix}[{}] {}", a.action.to_ascii_uppercase(), a.path);
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn _keep_transient_used(e: &SftpError) -> bool {
    is_transient_sftp_err(e)
}
