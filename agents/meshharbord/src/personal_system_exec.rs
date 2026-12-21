// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Elevated executor for `meshharbord enroll-personal-system`.
//!
//! Enrolls or promotes this machine's personal account into the system-wide
//! configuration (`/etc/meshharbor/config.toml` on Linux/macOS,
//! `%PROGRAMDATA%\meshharbor\meshharbor\config.toml` on Windows), installs and
//! starts the platform's root/`SYSTEM` service, anchors the Windows `SYSTEM`
//! exec + SSH service ceiling with the same single-approval enrollment token,
//! and cleanly retires any competing per-user daemon so the machine comes
//! online with full Administrator / `root` privileges immediately.

use anyhow::{Context, Result, bail};
use meshharbor_node_core::{device_invite, personal_system};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Entrypoint invoked by `meshharbord enroll-personal-system`. Records any
/// failure into the caller's pre-created `status_file` before returning `Err`.
pub async fn run_cli(request_file: &Path, status_file: &Path) -> Result<()> {
    let res = execute(request_file).await;
    match &res {
        Err(err) => personal_system::write_status_error(status_file, &format!("{err:#}")),
        // FR-133 — a success can carry a notice (the old organization still
        // lists a moved device). The status file is read for an error only
        // when the helper FAILS, so on success the caller reads it as the
        // notice (`personal_system::invoke_elevated_enroll_system_noticed`).
        Ok(Some(notice)) => personal_system::write_status_notice(status_file, notice),
        Ok(None) => {}
    }
    res.map(|_| ())
}

fn is_marked_temporary(
    markers: &BTreeMap<String, device_invite::TemporaryInfo>,
    agent_id: &str,
    is_primary: bool,
) -> bool {
    (!agent_id.is_empty() && markers.contains_key(agent_id))
        || (is_primary && markers.contains_key(device_invite::PRIMARY_KEY))
}

/// Choose `(machine_id, existing_agent_token)` for a personal login.
/// Never reuses a temporary invitation's `machine_id` or `agent_token` so a
/// personal login in the SAME organization creates a distinct personal device
/// row that coexists with the temporary invitation instead of colliding (403).
fn resolve_personal_machine_id_and_identity<'a>(
    target_path: &Path,
    server_url: &str,
    enrollment_token: &str,
    existing_sys: Option<&'a crate::config::AgentConfig>,
    sys_markers: &BTreeMap<String, device_invite::TemporaryInfo>,
    seed_cfg: Option<&'a crate::config::AgentConfig>,
    seed_markers: &BTreeMap<String, device_invite::TemporaryInfo>,
) -> (String, Option<&'a str>) {
    let existing_identity = existing_sys
        .and_then(|cfg| {
            crate::enrollment::existing_identity_for_matching(
                cfg,
                server_url,
                enrollment_token,
                |aid, is_prim| {
                    !(is_prim && cfg.guest_enrollment)
                        && !is_marked_temporary(sys_markers, aid, is_prim)
                },
            )
        })
        .or_else(|| {
            seed_cfg.and_then(|cfg| {
                crate::enrollment::existing_identity_for_matching(
                    cfg,
                    server_url,
                    enrollment_token,
                    |aid, is_prim| {
                        !(is_prim && cfg.guest_enrollment)
                            && !is_marked_temporary(seed_markers, aid, is_prim)
                    },
                )
            })
        });

    let target_tenant = (!enrollment_token.trim().is_empty())
        .then(|| crate::enrollment::enrollment_token_tenant_id(enrollment_token))
        .flatten();
    let target_server = target_tenant
        .as_ref()
        .map(|_| device_invite::base(server_url).to_ascii_lowercase());
    let mut temp_mids: HashSet<&str> = HashSet::new();
    for (cfg_opt, markers) in [(existing_sys, sys_markers), (seed_cfg, seed_markers)] {
        if let Some(cfg) = cfg_opt {
            if is_marked_temporary(markers, &cfg.agent_id, true) && !cfg.machine_id.is_empty() {
                temp_mids.insert(cfg.machine_id.as_str());
            }
            for o in &cfg.orgs {
                if !is_marked_temporary(markers, &o.agent_id, false) {
                    continue;
                }
                if let Some(mid) = o.machine_id.as_deref()
                    && !mid.is_empty()
                {
                    temp_mids.insert(mid);
                } else if let (Some(tenant), Some(srv)) =
                    (target_tenant.as_deref(), target_server.as_deref())
                    && o.tenant_id == tenant
                    && device_invite::base(&o.server_url).to_ascii_lowercase() == srv
                    && !cfg.machine_id.is_empty()
                {
                    // A temporary secondary org without its own `machine_id` shares
                    // `cfg.machine_id` on the server; avoid colliding when enrolling
                    // a separate permanent identity into that same (server, tenant).
                    temp_mids.insert(cfg.machine_id.as_str());
                }
            }
        }
    }

    let reusable_mid = existing_sys
        .filter(|cfg| !is_marked_temporary(sys_markers, &cfg.agent_id, true))
        .map(|cfg| cfg.machine_id.clone())
        .or_else(|| {
            seed_cfg
                .filter(|cfg| !is_marked_temporary(seed_markers, &cfg.agent_id, true))
                .map(|cfg| cfg.machine_id.clone())
        })
        .filter(|mid| !mid.is_empty() && !temp_mids.contains(mid.as_str()));

    let machine_id = reusable_mid.unwrap_or_else(|| {
        let derived = crate::machine::derive_machine_id(target_path);
        if !temp_mids.contains(derived.as_str()) {
            derived
        } else {
            hex::encode(rand::random::<[u8; 32]>())
        }
    });

    (machine_id, existing_identity)
}

async fn execute(request_file: &Path) -> Result<Option<String>> {
    if !personal_system::is_process_elevated() {
        bail!("enroll-personal-system must run with Administrator / root privileges");
    }
    let req = personal_system::consume_request_file(request_file)?;
    let device_name = req.device_name.trim();
    if device_name.is_empty() {
        bail!("device name is empty");
    }

    let ParsedSeedInputs {
        cfg: seed_cfg,
        markers: seed_markers,
        history: seed_history,
    } = parse_seed_migration_inputs(&req)?;

    #[cfg(windows)]
    let (target_path, existing_sys) = {
        let p = crate::config::machine_global_config_path();
        let existing = win_security::prepare_and_load_trusted_windows_config(&p, reader_sid(&req))?;
        (p, existing)
    };
    #[cfg(not(windows))]
    let (target_path, existing_sys) = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let p = PathBuf::from(crate::service::system::CONFIG);
        ensure_trusted_unix_config_paths(&p)?;
        if let Some(parent) = p.parent() {
            let existed = parent.exists();
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
            let dir_mode = if cfg!(target_os = "macos") {
                if existed {
                    let cur = std::fs::symlink_metadata(parent)
                        .with_context(|| format!("inspecting {}", parent.display()))?
                        .permissions()
                        .mode()
                        & 0o777;
                    if cur == 0o700 { 0o700 } else { 0o755 }
                } else {
                    0o755
                }
            } else {
                0o700
            };
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dir_mode))
                .with_context(|| format!("setting {:04o} on {}", dir_mode, parent.display()))?;
            let meta = std::fs::symlink_metadata(parent)
                .with_context(|| format!("verifying {}", parent.display()))?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                bail!("{} is not a real directory", parent.display());
            }
            if personal_system::is_process_elevated()
                && (meta.uid() != 0 || (meta.mode() & 0o022) != 0)
            {
                bail!(
                    "{} is not exclusively root-owned and non-group/world-writable (uid={}, mode={:04o})",
                    parent.display(),
                    meta.uid(),
                    meta.mode() & 0o777
                );
            }
        }
        ensure_trusted_unix_config_paths(&p)?;
        let existing = crate::config::read_strict_if_present(&p)
            .context("reading existing system config")?;
        (p, existing)
    };
    let expected_sys_snapshot = existing_sys
        .as_ref()
        .map(|c| (c.is_guest_only(), c.primary_identity_snapshot()));

    let sys_markers = device_invite::read_markers(&target_path);
    let (machine_id, existing_identity) = resolve_personal_machine_id_and_identity(
        &target_path,
        &req.server_url,
        &req.enrollment_token,
        existing_sys.as_ref(),
        &sys_markers,
        seed_cfg.as_ref(),
        &seed_markers,
    );

    // FR-133 — a replace into ANOTHER organization moves this device; a
    // protected or two-factor device refuses that before the token is spent.
    if let Some(cfg) = existing_sys.as_ref().or(seed_cfg.as_ref())
        && meshharbor_node_core::device_move::is_cross_org_replace(
            cfg,
            &req.server_url,
            &req.enrollment_token,
            req.replace,
        )
        && let Some(why) = meshharbor_node_core::device_move::move_refusal(cfg, &target_path)
    {
        bail!("{why}");
    }

    let fresh_cfg = crate::enrollment::enroll_with_existing_identity(
        crate::enrollment::EnrollInputs {
            server_url: &req.server_url,
            enrollment_token: &req.enrollment_token,
            machine_id: &machine_id,
            machine_name: device_name,
            install: Some(crate::enrollment::InstallInfo::new(
                crate::enrollment::InstallMethod::Manual,
                crate::enrollment::InstallScope::System,
            )),
        },
        existing_identity,
    )
    .await
    .context("enrolling device with server")?;

    let enrolled_agent_id = fresh_cfg.agent_id.clone();
    // P1 #4 — serialize system config merge & save under `with_config_lock`
    // with strict disk re-read + identity/generation checks so concurrent
    // writers, disappeared configs, or corrupt files can never be overwritten.
    let (cfg, outcome, leaving, orphan_guests) = device_invite::with_config_lock(&target_path, || {
        #[cfg(not(windows))]
        ensure_trusted_unix_config_paths(&target_path)?;
        let latest_existing_sys = crate::config::read_strict_if_present(&target_path)
            .context("re-reading existing system config under lock")?;
        validate_locked_system_config_transition(
            &target_path,
            expected_sys_snapshot.as_ref(),
            latest_existing_sys.as_ref(),
        )?;
        // P1-8 — capture any Guest row (system or per-user seed) that the new
        // server will NOT auto-retire because `machine_id` or normalized
        // `server_url` differs.
        let orphan_guests = collect_orphan_guests_for_system_enroll(
            latest_existing_sys.as_ref(),
            seed_cfg.as_ref(),
            &fresh_cfg,
        );
        let combined_existing = fold_seeded_user_config(
            &target_path,
            latest_existing_sys,
            seed_cfg,
            &seed_markers,
            &fresh_cfg,
            req.replace,
        )?;
        merge_seed_invitation_history(&target_path, &seed_history)?;

        // FR-133 — the primary this rebind leaves behind (never a temporary one).
        let leaving = if req.replace {
            let markers = device_invite::read_markers(&target_path);
            combined_existing.as_ref().and_then(|old| {
                let temporary = markers.contains_key(&old.agent_id)
                    || markers.contains_key(device_invite::PRIMARY_KEY);
                meshharbor_node_core::device_move::leaving_primary(old, &fresh_cfg, temporary)
            })
        } else {
            None
        };
        let (mut cfg, outcome) = merge_and_promote_personal_enrollment(
            &target_path,
            combined_existing,
            fresh_cfg,
            req.replace,
        )?;

        if crate::enrollment::takes_service_install_defaults(cfg!(windows), &outcome) {
            crate::enrollment::apply_service_install_defaults(&mut cfg);
        }

        #[cfg(target_os = "macos")]
        {
            cfg.macos_supervise_gui_worker = true;
        }

        #[cfg(not(windows))]
        ensure_trusted_unix_config_paths(&target_path)?;
        crate::config::save(&target_path, &cfg).context("saving system config")?;
        #[cfg(windows)]
        win_security::harden_saved_config_subtree(&target_path, reader_sid(&req))?;
        Ok((cfg, outcome, leaving, orphan_guests))
    })?;

    // P1-8 — best-effort retire any orphaned Guest rows (cross-server or
    // distinct machine_id from system or per-user seed) AFTER atomic save.
    for (guest_server, guest_token) in orphan_guests {
        if let Err(e) = crate::enrollment::self_unenroll(&guest_server, &guest_token).await {
            tracing::debug!(
                error = %e,
                "enroll-personal-system: best-effort self-unenroll of prior guest row did not succeed"
            );
        }
    }

    let history = device_invite::read_history(&target_path);
    if !history.is_empty()
        && let Err(e) = device_invite::link(&cfg.server_url, &cfg.agent_token, &history).await
    {
        tracing::warn!(error = %e, "invitation history link will retry when the system daemon connects");
    }

    // FR-133 — after the save and before the restart, so the daemon comes
    // up in the new organization with the old row already gone.
    let notice = match (&outcome, &leaving) {
        (crate::enrollment::EnrollOutcome::ReplacedPrimary, Some(old)) => {
            meshharbor_node_core::device_move::remove_old_row(old, &cfg.agent_token)
                .await
                .notice()
        }
        _ => None,
    };

    activate_platform_system_service(&req, &target_path, &enrolled_agent_id).await?;
    Ok(notice)
}

/// P1-4 — verify the system config re-read inside `with_config_lock` still
/// matches the pre-action snapshot (or only underwent a benign absent/standby/
/// guest transition), refusing to write if disk disappeared unexpectedly or
/// changed to a different identity/generation concurrently.
type PrimaryIdentitySnapshot = (bool, String, String, Option<String>);
type ExpectedSystemSnapshot = (bool, PrimaryIdentitySnapshot);

fn validate_locked_system_config_transition(
    config_path: &Path,
    expected: Option<&ExpectedSystemSnapshot>,
    latest: Option<&crate::config::AgentConfig>,
) -> Result<()> {
    match (expected, latest) {
        (None, None) => Ok(()),
        (None, Some(cur)) if cur.is_standby() || cur.is_guest_only() => Ok(()),
        (None, Some(_)) => bail!(
            "system config at {} was concurrently enrolled while sign-in was in flight; refusing to overwrite",
            config_path.display()
        ),
        (Some(_), None) => bail!(
            "existing system config at {} disappeared while sign-in was in flight; refusing to write",
            config_path.display()
        ),
        (Some((was_guest, expected_snap)), Some(cur)) => {
            if cur.primary_identity_snapshot() == *expected_snap {
                return Ok(());
            }
            if (*was_guest || expected_snap.0) && (cur.is_guest_only() || cur.is_standby()) {
                return Ok(());
            }
            bail!(
                "system config at {} changed concurrently while sign-in was in flight; refusing to overwrite",
                config_path.display()
            );
        }
    }
}

/// P1-8 — collect any prior Guest enrollments (from either the existing system
/// config or the migrated per-user seed config) that the new enrollment's
/// server cannot auto-retire by `(server_url, machine_id)`.
fn collect_orphan_guests_for_system_enroll(
    latest_existing_sys: Option<&crate::config::AgentConfig>,
    seed_cfg: Option<&crate::config::AgentConfig>,
    fresh_cfg: &crate::config::AgentConfig,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for candidate in [latest_existing_sys, seed_cfg] {
        if let Some((srv, tok)) = crate::enrollment::orphan_guest_to_unenroll(candidate, fresh_cfg)
        {
            let norm_srv = crate::enrollment::normalize_server_url(&srv);
            if !out.iter().any(|(s, t)| {
                crate::enrollment::normalize_server_url(s) == norm_srv && t == &tok
            }) {
                out.push((srv, tok));
            }
        }
    }
    out
}

#[cfg(not(windows))]
fn ensure_trusted_unix_config_paths(config_path: &Path) -> Result<()> {
    let pid = std::process::id();
    let marker = device_invite::marker_path(config_path);
    let history = device_invite::history_path(config_path);
    for candidate in [
        config_path.to_path_buf(),
        config_path.with_extension("toml.prev"),
        config_path.with_extension("toml.tmp"),
        config_path.with_extension(format!("toml.tmp.{pid}")),
        config_path.with_extension(format!("toml.prev.tmp.{pid}")),
        marker.clone(),
        marker.with_extension(format!("json.tmp.{pid}")),
        history.clone(),
        history.with_extension(format!("json.tmp.{pid}")),
    ] {
        if let Some(link) = personal_system::untrusted_promotion_link_component(&candidate) {
            bail!(
                "system config path {} contains untrusted symbolic link {}",
                candidate.display(),
                link.display()
            );
        }
    }
    Ok(())
}

/// Pure cross-OS helper: given `exe` and candidate `%ProgramFiles%` roots, returns
/// `(matched_pf_root, subdirs_strictly_between_pf_root_and_exe)` in top-down order.
/// Returns `None` if `exe` is outside `pf_roots` OR sits directly in `pf_root` with
/// no application subdirectory (`C:\Program Files\meshharbord.exe`).
#[cfg_attr(not(windows), allow(dead_code))]
fn pf_subdirs_between_root_and_exe(
    exe: &Path,
    pf_roots: &[PathBuf],
) -> Option<(PathBuf, Vec<PathBuf>)> {
    fn norm_parts(p: &Path) -> Vec<String> {
        p.to_string_lossy()
            .replace('/', "\\")
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    }
    let exe_parts = norm_parts(exe);
    for root in pf_roots {
        let root_parts = norm_parts(root);
        if root_parts.is_empty() || exe_parts.len() <= root_parts.len() + 1 {
            continue;
        }
        let prefix_matches = root_parts
            .iter()
            .zip(exe_parts.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b));
        if !prefix_matches {
            continue;
        }
        let mut cur = root_parts.join("\\");
        let mut subdirs = Vec::new();
        for seg in &exe_parts[root_parts.len()..exe_parts.len() - 1] {
            cur.push('\\');
            cur.push_str(seg);
            subdirs.push(PathBuf::from(&cur));
        }
        if !subdirs.is_empty() {
            return Some((PathBuf::from(root_parts.join("\\")), subdirs));
        }
    }
    None
}

struct ParsedSeedInputs {
    cfg: Option<crate::config::AgentConfig>,
    markers: BTreeMap<String, device_invite::TemporaryInfo>,
    history: Vec<device_invite::HistoryEntry>,
}

fn parse_seed_migration_inputs(
    req: &personal_system::SystemEnrollRequest,
) -> Result<ParsedSeedInputs> {
    let cfg = match req.seed_config_toml.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            toml::from_str::<crate::config::AgentConfig>(raw)
                .context("parsing per-user config.toml snapshot for system migration")?,
        ),
        _ => None,
    };
    let markers = match req.seed_temporary_json.as_deref() {
        Some(raw) => device_invite::parse_markers_strict(raw)
            .context("parsing per-user temporary.json snapshot for system migration")?,
        None => BTreeMap::new(),
    };
    let history = match req.seed_history_json.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            serde_json::from_str::<Vec<device_invite::HistoryEntry>>(raw)
                .context("parsing per-user invites.json snapshot for system migration")?
        }
        _ => Vec::new(),
    };
    Ok(ParsedSeedInputs {
        cfg,
        markers,
        history,
    })
}

fn merge_seed_invitation_history(
    target_config: &Path,
    entries: &[device_invite::HistoryEntry],
) -> Result<()> {
    for entry in entries {
        device_invite::append_history(target_config, entry.clone())
            .context("merging per-user invitation history into system config")?;
    }
    Ok(())
}

fn same_org_identity(server_a: &str, tenant_a: &str, server_b: &str, tenant_b: &str) -> bool {
    device_invite::base(server_a) == device_invite::base(server_b) && tenant_a == tenant_b
}

/// Candidate enrollment extracted from a per-user `AgentConfig` snapshot.
struct SeedCandidate {
    from_primary: bool,
    label_hint: Option<String>,
    entry: crate::config::OrgEntry,
    marker: Option<device_invite::TemporaryInfo>,
}

fn candidates_from_user_config(
    u_cfg: crate::config::AgentConfig,
    seed_markers: &BTreeMap<String, device_invite::TemporaryInfo>,
) -> Vec<SeedCandidate> {
    let mut out = Vec::with_capacity(1 + u_cfg.orgs.len());
    let inherited_machine_id = u_cfg.machine_id.clone();
    let primary_marker = seed_markers
        .get(&u_cfg.agent_id)
        .or_else(|| seed_markers.get(device_invite::PRIMARY_KEY))
        .cloned();
    if !u_cfg.guest_enrollment
        && !u_cfg.server_url.trim().is_empty()
        && !u_cfg.agent_id.trim().is_empty()
        && !u_cfg.agent_token.trim().is_empty()
    {
        let mode = if u_cfg.overlay_enabled {
            crate::config::OrgOverlayMode::Netstack
        } else {
            crate::config::OrgOverlayMode::Off
        };
        out.push(SeedCandidate {
            from_primary: true,
            label_hint: None,
            entry: crate::config::OrgEntry {
                label: String::new(),
                server_url: u_cfg.server_url,
                ws_url: u_cfg.ws_url,
                agent_token: u_cfg.agent_token,
                agent_id: u_cfg.agent_id,
                tenant_id: u_cfg.tenant_id,
                enabled: true,
                overlay_mode: mode,
                overlay_wg_secret_key: u_cfg.overlay_wg_secret_key,
                overlay_wg_key_epoch: u_cfg.overlay_wg_key_epoch,
                overlay_advertised_routes: u_cfg.overlay_advertised_routes,
                overlay_exit_node_enabled: u_cfg.overlay_exit_node_enabled,
                advertise_routes: u_cfg.advertise_routes,
                netstack_socks_port: None,
                machine_id: (!inherited_machine_id.is_empty())
                    .then(|| inherited_machine_id.clone()),
            },
            marker: primary_marker,
        });
    }
    for mut org in u_cfg.orgs {
        if org.server_url.trim().is_empty()
            || org.agent_id.trim().is_empty()
            || org.agent_token.trim().is_empty()
        {
            continue;
        }
        if !inherited_machine_id.is_empty() && org.machine_id.as_deref().is_none_or(str::is_empty) {
            org.machine_id = Some(inherited_machine_id.clone());
        }
        let marker = seed_markers.get(&org.agent_id).cloned();
        let hint = Some(org.label.clone());
        out.push(SeedCandidate {
            from_primary: false,
            label_hint: hint,
            entry: org,
            marker,
        });
    }
    out
}

/// Fold any per-user enrollments and `temporary.json` markers into `existing_sys`
/// BEFORE `merge_and_promote_personal_enrollment` runs, ensuring zero per-user
/// enrollments (e.g. SIAT invitations) are ever lost when user files are retired.
fn fold_seeded_user_config(
    target_path: &Path,
    existing_sys: Option<crate::config::AgentConfig>,
    seed_cfg: Option<crate::config::AgentConfig>,
    seed_markers: &BTreeMap<String, device_invite::TemporaryInfo>,
    fresh_cfg: &crate::config::AgentConfig,
    replace: bool,
) -> Result<Option<crate::config::AgentConfig>> {
    let Some(u_cfg) = seed_cfg else {
        return Ok(existing_sys);
    };

    let Some(mut sys_cfg) = existing_sys else {
        let primary_id = u_cfg.agent_id.clone();
        for (key, info) in seed_markers {
            if key == device_invite::PRIMARY_KEY {
                if !primary_id.is_empty() {
                    device_invite::write_marker_for(target_path, &primary_id, true, Some(info))
                        .context("seeding primary temporary marker")?;
                }
            } else {
                let is_prim = key == &primary_id;
                device_invite::write_marker_for(target_path, key, is_prim, Some(info))
                    .context("seeding temporary marker")?;
            }
        }
        return Ok(Some(u_cfg));
    };

    let sys_markers = device_invite::read_markers(target_path);
    for mut cand in candidates_from_user_config(u_cfg, seed_markers) {
        // First: exact agent_id match in `sys_cfg` (already present).
        let exact_agent_match = if sys_cfg.agent_id == cand.entry.agent_id {
            Some((true, sys_cfg.agent_id.clone()))
        } else {
            sys_cfg
                .orgs
                .iter()
                .find(|o| o.agent_id == cand.entry.agent_id)
                .map(|o| (false, o.agent_id.clone()))
        };
        if let Some((is_sys_primary, sys_agent_id)) = exact_agent_match {
            if let Some(ref info) = cand.marker
                && !sys_markers.contains_key(&sys_agent_id)
            {
                device_invite::write_marker_for(
                    target_path,
                    &sys_agent_id,
                    is_sys_primary,
                    Some(info),
                )
                .context("preserving temporary marker on shared enrollment")?;
            }
            continue;
        }

        // Second: distinct agent_id in the SAME `(server_url, tenant_id)`.
        // A temporary invitation and a personal/permanent enrollment (or two
        // distinct temporary invitations) coexist cleanly in the same org;
        // only two conflicting permanent enrollments in the same org bail.
        // When `replace == true`, a non-temporary per-user primary is being
        // explicitly replaced by `fresh_cfg`, so never preserve it as a
        // lingering secondary org.
        if cand.marker.is_none() {
            if replace && cand.from_primary {
                continue;
            }
            let refreshed_by_login = same_org_identity(
                &cand.entry.server_url,
                &cand.entry.tenant_id,
                &fresh_cfg.server_url,
                &fresh_cfg.tenant_id,
            );
            let mut skipped_as_refreshed = false;
            let sys_entries = (!sys_cfg.guest_enrollment && !sys_cfg.agent_token.trim().is_empty())
                .then_some((
                    true,
                    sys_cfg.server_url.as_str(),
                    sys_cfg.tenant_id.as_str(),
                    sys_cfg.agent_id.as_str(),
                ))
                .into_iter()
                .chain(sys_cfg.orgs.iter().map(|o| {
                    (
                        false,
                        o.server_url.as_str(),
                        o.tenant_id.as_str(),
                        o.agent_id.as_str(),
                    )
                }));
            for (is_sys_primary, s_url, s_tid, s_aid) in sys_entries {
                if !same_org_identity(s_url, s_tid, &cand.entry.server_url, &cand.entry.tenant_id) {
                    continue;
                }
                if is_marked_temporary(&sys_markers, s_aid, is_sys_primary) {
                    continue;
                }
                if refreshed_by_login || (replace && is_sys_primary) {
                    skipped_as_refreshed = true;
                    break;
                }
                bail!(
                    "per-user config holds a distinct enrollment ({}) for {} (tenant {}) \
                     while system config already holds ({}); refusing to retire per-user \
                     credentials automatically",
                    cand.entry.agent_id,
                    cand.entry.server_url,
                    cand.entry.tenant_id,
                    s_aid
                );
            }
            if skipped_as_refreshed {
                continue;
            }
        }

        // Normalize `Tun` on a migrated secondary when multi-org TUN prerequisites
        // are not active on `sys_cfg`, keeping the org reachable via userspace netstack.
        if cand.entry.overlay_mode == crate::config::OrgOverlayMode::Tun
            && (!sys_cfg.overlay_multi_org
                || device_invite::base(&sys_cfg.server_url)
                    != device_invite::base(&cand.entry.server_url))
        {
            cand.entry.overlay_mode = crate::config::OrgOverlayMode::Netstack;
        }

        let label = cand
            .label_hint
            .as_deref()
            .and_then(|h| {
                crate::enrollment::unique_org_label(&sys_cfg, Some(h), &cand.entry.server_url).ok()
            })
            .map(Ok)
            .unwrap_or_else(|| {
                crate::enrollment::unique_org_label(&sys_cfg, None, &cand.entry.server_url)
            })?;
        cand.entry.label = label;
        let aid = cand.entry.agent_id.clone();
        sys_cfg.orgs.push(cand.entry);
        if let Some(ref info) = cand.marker {
            device_invite::write_marker_for(target_path, &aid, false, Some(info))
                .context("migrating per-user temporary invitation marker")?;
        }
    }

    Ok(Some(sys_cfg))
}

/// Remove `dir` only if it is empty: `Ok(true)` when it is gone (or was never there),
/// `Ok(false)` when it holds anything. The emptiness test is the removal itself
/// (`rmdir` / `RemoveDirectoryW` refuse a non-empty directory), so nothing that
/// appears between a look and the delete can be lost.
#[cfg_attr(not(windows), allow(dead_code))]
fn remove_dir_if_empty(dir: &Path) -> Result<bool> {
    match std::fs::remove_dir(dir) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(false),
        Err(e) => Err(e).with_context(|| format!("removing empty directory {}", dir.display())),
    }
}

/// The one account (besides SYSTEM and Administrators) that may READ the system
/// config: the person who promoted, so their own desktop app, which reads it
/// for the server and tenant, keeps working (field 11-18: "Connect" answered
/// "reading config ... Access is denied" right after a promotion). Read only,
/// never write: nothing the signed-in user can write decides what SYSTEM runs.
#[cfg(windows)]
fn reader_sid(req: &personal_system::SystemEnrollRequest) -> Option<&str> {
    req.calling_sid
        .as_deref()
        .filter(|s| personal_system::is_user_account_sid(s))
}

#[cfg(windows)]
mod win_security {
    use anyhow::{Context, Result, bail};
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, LUID, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, AdjustTokenPrivileges,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, IsWellKnownSid,
        LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
        SECURITY_ATTRIBUTES, SetFileSecurityW, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        TOKEN_QUERY, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ATTRIBUTE_DEVICE,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_TYPE_DISK, GetFileInformationByHandle, GetFileType, READ_CONTROL,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Administrators own it; SYSTEM and Administrators alone have Full Access; inheritance off.
    pub(super) const DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    pub(super) const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    /// [`DIR_SDDL`] plus, for a validated account SID, inheritable READ
    /// (`FR` = FILE_GENERIC_READ: no write, delete, or ACL right).
    fn config_dir_sddl(reader: Option<&str>) -> String {
        match reader {
            Some(sid) => format!("{DIR_SDDL}(A;OICI;FR;;;{sid})"),
            None => DIR_SDDL.to_string(),
        }
    }

    /// [`FILE_SDDL`] plus the same READ for a validated account SID.
    fn config_file_sddl(reader: Option<&str>) -> String {
        match reader {
            Some(sid) => format!("{FILE_SDDL}(A;;FR;;;{sid})"),
            None => FILE_SDDL.to_string(),
        }
    }
    /// `%ProgramFiles%\MeshHarbor`: Administrators own it; SYSTEM + Administrators Full Access;
    /// Builtin Users read+execute (`0x1200a9`); inheritance off.
    pub(super) const PF_DIR_SDDL: &str =
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    pub(super) const PF_FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";

    const WRITE_LIKE: u32 = 0x2 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x4 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x10 // FILE_WRITE_EA
        | 0x40 // FILE_DELETE_CHILD
        | 0x100 // FILE_WRITE_ATTRIBUTES
        | 0x1_0000 // DELETE
        | 0x4_0000 // WRITE_DAC
        | 0x8_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

    struct Sddl {
        sa: SECURITY_ATTRIBUTES,
        psd: PSECURITY_DESCRIPTOR,
    }

    impl Sddl {
        fn new(sddl: &str) -> std::io::Result<Self> {
            let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
            let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: NUL-terminated UTF-16 string; `psd` freed in Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    1,
                    &mut psd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self {
                sa: SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: psd,
                    bInheritHandle: 0,
                },
                psd,
            })
        }

        fn attributes(&mut self) -> *mut SECURITY_ATTRIBUTES {
            &raw mut self.sa
        }
    }

    impl Drop for Sddl {
        fn drop(&mut self) {
            // SAFETY: `psd` was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.psd as _) };
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn is_well_known(sid: PSID, kind: i32) -> bool {
        !sid.is_null() && unsafe { IsWellKnownSid(sid, kind) } != 0
    }

    fn is_trusted_sid(sid: PSID) -> bool {
        is_well_known(sid, WinLocalSystemSid) || is_well_known(sid, WinBuiltinAdministratorsSid)
    }

    fn is_trusted_installer_sid(sid: PSID) -> bool {
        if sid.is_null() {
            return false;
        }
        // NT SERVICE\TrustedInstaller: S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464
        const TI_SDDL_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        let wsid: Vec<u16> = TI_SDDL_SID
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut ti_psid: PSID = std::ptr::null_mut();
        // SAFETY: NUL-terminated string SID; `ti_psid` freed via LocalFree on success.
        let ok = unsafe { ConvertStringSidToSidW(wsid.as_ptr(), &mut ti_psid) };
        if ok == 0 || ti_psid.is_null() {
            return false;
        }
        let eq = unsafe { EqualSid(sid, ti_psid) != 0 };
        unsafe { LocalFree(ti_psid as _) };
        eq
    }

    fn is_pf_trusted_sid(sid: PSID) -> bool {
        is_trusted_sid(sid) || is_trusted_installer_sid(sid)
    }

    pub(super) fn enable_admin_security_privileges() {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return;
            }
            for priv_name in ["SeTakeOwnershipPrivilege", "SeRestorePrivilege"] {
                let wname: Vec<u16> = priv_name.encode_utf16().chain(std::iter::once(0)).collect();
                let mut luid = LUID {
                    LowPart: 0,
                    HighPart: 0,
                };
                if LookupPrivilegeValueW(std::ptr::null(), wname.as_ptr(), &mut luid) != 0 {
                    let tp = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES {
                            Luid: luid,
                            Attributes: SE_PRIVILEGE_ENABLED,
                        }],
                    };
                    let _ = AdjustTokenPrivileges(
                        token,
                        0,
                        &tp,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                }
            }
            let _ = CloseHandle(token);
        }
    }

    fn check_security_handle(
        handle: HANDLE,
        what: &Path,
        require_no_untrusted_writers: bool,
    ) -> Result<()> {
        check_security_handle_with(handle, what, require_no_untrusted_writers, false)
    }

    fn check_pf_security_handle(
        handle: HANDLE,
        what: &Path,
        require_no_untrusted_writers: bool,
    ) -> Result<()> {
        check_security_handle_with(handle, what, require_no_untrusted_writers, true)
    }

    fn check_security_handle_with(
        handle: HANDLE,
        what: &Path,
        require_no_untrusted_writers: bool,
        allow_trusted_installer: bool,
    ) -> Result<()> {
        let sid_ok = |sid: PSID| {
            if allow_trusted_installer {
                is_pf_trusted_sid(sid)
            } else {
                is_trusted_sid(sid)
            }
        };
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `handle` is live with READ_CONTROL; `psd` freed below.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut psd,
            )
        };
        if rc != 0 {
            bail!(
                "reading security descriptor of {}: Win32 error {rc}",
                what.display()
            );
        }
        let verdict = (|| -> Result<()> {
            if !sid_ok(owner) {
                bail!(
                    "{} is not owned by a trusted system/administrator principal; refusing untrusted object",
                    what.display()
                );
            }
            if !require_no_untrusted_writers {
                return Ok(());
            }
            if dacl.is_null() {
                bail!("{} has a NULL DACL (writable by everyone)", what.display());
            }
            let mut info = ACL_SIZE_INFORMATION {
                AceCount: 0,
                AclBytesInUse: 0,
                AclBytesFree: 0,
            };
            // SAFETY: `dacl` is valid inside `psd`.
            let ok = unsafe {
                GetAclInformation(
                    dacl,
                    (&raw mut info).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            };
            if ok == 0 {
                bail!("reading DACL information of {}", what.display());
            }
            for i in 0..info.AceCount {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, i, &mut ace) } == 0 || ace.is_null() {
                    bail!("reading ACE #{i} of {}", what.display());
                }
                let header = unsafe { &*(ace as *const ACE_HEADER) };
                if header.AceFlags & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                match header.AceType {
                    ACCESS_DENIED_ACE_TYPE => continue,
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let mask = unsafe {
                            std::ptr::read_unaligned((ace as *const u8).add(4) as *const u32)
                        };
                        let sid = unsafe { (ace as *mut u8).add(8) } as PSID;
                        if mask & WRITE_LIKE != 0 && !sid_ok(sid) {
                            bail!(
                                "{} grants write-like access (mask 0x{mask:08x}) to a non-admin principal; refusing untrusted object",
                                what.display()
                            );
                        }
                    }
                    other => {
                        bail!(
                            "{} contains unrecognized ACE type {other}; failing closed",
                            what.display()
                        );
                    }
                }
            }
            Ok(())
        })();
        unsafe { LocalFree(psd as _) };
        verdict
    }

    pub(super) fn apply_sddl_to_path(path: &Path, sddl: &str) -> Result<()> {
        let sd =
            Sddl::new(sddl).with_context(|| format!("compiling SDDL for {}", path.display()))?;
        let wpath = wide(path);
        // SAFETY: `wpath` is NUL-terminated and `sd.psd` outlives the call.
        let ok = unsafe {
            SetFileSecurityW(
                wpath.as_ptr(),
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                sd.psd,
            )
        };
        if ok == 0 {
            bail!(
                "applying protected security descriptor to {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn open_plain_dir_handle(dir: &Path) -> Result<Option<std::fs::File>> {
        let f = match std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => bail!("opening directory {}: {e}", dir.display()),
        };
        let meta = f
            .metadata()
            .with_context(|| format!("stat directory {}", dir.display()))?;
        if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("{} is not a plain non-reparse directory", dir.display());
        }
        Ok(Some(f))
    }

    pub(super) fn ensure_trusted_directory(
        dir: &Path,
        sddl: &str,
        require_existing_dacl_clean: bool,
    ) -> Result<()> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(dir) {
            bail!(
                "refusing symbolic link or junction component {} on {}",
                link.display(),
                dir.display()
            );
        }
        if let Some(existing_handle) = open_plain_dir_handle(dir)? {
            check_security_handle(
                existing_handle.as_raw_handle() as HANDLE,
                dir,
                require_existing_dacl_clean,
            )?;
            drop(existing_handle);
            apply_sddl_to_path(dir, sddl)?;
        } else {
            if let Some(parent) = dir.parent()
                && !parent.exists()
            {
                bail!("parent directory {} does not exist", parent.display());
            }
            let mut sd = Sddl::new(sddl)
                .with_context(|| format!("compiling directory SDDL for {}", dir.display()))?;
            let wdir = wide(dir);
            // SAFETY: NUL-terminated `wdir`, valid `SECURITY_ATTRIBUTES`.
            if unsafe { CreateDirectoryW(wdir.as_ptr(), sd.attributes()) } == 0 {
                let err = std::io::Error::last_os_error();
                bail!("creating secure directory {}: {err}", dir.display());
            }
        }
        let verified = open_plain_dir_handle(dir)?.ok_or_else(|| {
            anyhow::anyhow!("directory {} disappeared after creation", dir.display())
        })?;
        check_security_handle(verified.as_raw_handle() as HANDLE, dir, true)
    }

    fn open_verified_private_file(path: &Path) -> Result<Option<(std::fs::File, u64)>> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(path) {
            bail!(
                "refusing symbolic link or junction component {} on {}",
                link.display(),
                path.display()
            );
        }
        let f = match std::fs::OpenOptions::new()
            .access_mode(GENERIC_READ)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => bail!("opening {}: {e}", path.display()),
        };
        let raw_h = f.as_raw_handle() as HANDLE;
        if unsafe { GetFileType(raw_h) } != FILE_TYPE_DISK {
            bail!("{} is not a regular disk file", path.display());
        }
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(raw_h, &mut info) } == 0 {
            bail!(
                "GetFileInformationByHandle({}): {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        const FORBIDDEN: u32 =
            FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE;
        if (info.dwFileAttributes & FORBIDDEN) != 0 || info.nNumberOfLinks != 1 {
            bail!(
                "{} must be a single-link non-reparse regular file",
                path.display()
            );
        }
        check_security_handle(raw_h, path, true)?;
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        Ok(Some((f, size)))
    }

    fn untrusted_hint(dir: &Path) -> String {
        format!(
            "{} already exists, was not created by an administrator, and is not empty, so its \
             contents cannot be trusted. Check what is in it, delete it from an elevated prompt, \
             and grant administrator rights again",
            dir.display()
        )
    }

    /// `Some(trusted)` for an existing plain directory, `None` when absent. `require_clean`
    /// is the same writer check [`ensure_trusted_directory`] applies to it.
    fn dir_trust(dir: &Path, require_clean: bool) -> Result<Option<bool>> {
        let Some(handle) = open_plain_dir_handle(dir)? else {
            return Ok(None);
        };
        Ok(Some(
            check_security_handle(handle.as_raw_handle() as HANDLE, dir, require_clean).is_ok(),
        ))
    }

    /// Remove an untrusted `%ProgramData%\meshharbor` tree, but ONLY while it is empty.
    /// Safe against a planter: removal is `RemoveDirectoryW`, which fails rather than
    /// delete anything placed inside, and a directory recreated after it is refused by
    /// the ownership check that follows. Anything non-empty is left for that check to
    /// refuse with [`untrusted_hint`].
    pub(super) fn reclaim_empty_untrusted_tree(root_dir: &Path, config_dir: &Path) -> Result<()> {
        let root = dir_trust(root_dir, false)?;
        let cfg = dir_trust(config_dir, true)?;
        if root != Some(false) && cfg != Some(false) {
            return Ok(());
        }
        if cfg.is_some() && !super::remove_dir_if_empty(config_dir)? {
            return Ok(());
        }
        if root == Some(false) && !super::remove_dir_if_empty(root_dir)? {
            return Ok(());
        }
        tracing::warn!(
            root = %root_dir.display(),
            "removed an empty machine-global config tree that was not created by an \
             administrator; recreating it with administrator-only permissions"
        );
        Ok(())
    }

    pub(super) fn prepare_and_load_trusted_windows_config(
        config_path: &Path,
        reader: Option<&str>,
    ) -> Result<Option<crate::config::AgentConfig>> {
        let dir_sddl = config_dir_sddl(reader);
        let file_sddl = config_file_sddl(reader);
        enable_admin_security_privileges();
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(config_path) {
            bail!(
                "machine-global config path {} contains link/junction {}",
                config_path.display(),
                link.display()
            );
        }
        let config_dir = config_path.parent().ok_or_else(|| {
            anyhow::anyhow!("config path {} has no parent", config_path.display())
        })?;
        let root_dir = config_dir
            .parent()
            .ok_or_else(|| anyhow::anyhow!("config dir {} has no parent", config_dir.display()))?;

        // An untrusted but EMPTY tree holds nothing to trust, so it is removed and
        // recreated below with DIR_SDDL instead of blocking promotion for good (field:
        // a 11-10 leftover `ProgramData\meshharbor\meshharbor`, both empty and owned by
        // the signed-in user, refused every "Grant administrator rights" click).
        reclaim_empty_untrusted_tree(root_dir, config_dir)?;
        // `root_dir` (`%ProgramData%\meshharbor`): must be owned by SYSTEM/Administrators
        // if already present (refuses attacker-precreated ProgramData\meshharbor), then
        // locked down to DIR_SDDL.
        ensure_trusted_directory(root_dir, DIR_SDDL, false)
            .with_context(|| untrusted_hint(root_dir))?;
        // `config_dir` (`%ProgramData%\meshharbor\meshharbor`): if already present, must
        // ALREADY have both trusted owner AND zero non-admin writers before anything inside
        // it is trusted.
        ensure_trusted_directory(config_dir, &dir_sddl, true)
            .with_context(|| untrusted_hint(config_dir))?;

        for sidecar in [
            config_path.with_extension("toml.prev"),
            meshharbor_node_core::device_invite::marker_path(config_path),
            meshharbor_node_core::device_invite::history_path(config_path),
        ] {
            if let Some((f, _len)) = open_verified_private_file(&sidecar)? {
                drop(f);
                apply_sddl_to_path(&sidecar, &file_sddl)?;
            }
        }

        let Some((file, len)) = open_verified_private_file(config_path)? else {
            return Ok(None);
        };
        if len > MAX_CONFIG_BYTES {
            bail!(
                "existing system config {} exceeds {} bytes",
                config_path.display(),
                MAX_CONFIG_BYTES
            );
        }
        let mut raw = String::new();
        (&file)
            .take(MAX_CONFIG_BYTES)
            .read_to_string(&mut raw)
            .with_context(|| format!("reading verified system config {}", config_path.display()))?;
        drop(file);
        apply_sddl_to_path(config_path, &file_sddl)?;
        let parsed: crate::config::AgentConfig = toml::from_str(&raw)
            .with_context(|| format!("parsing verified system config {}", config_path.display()))?;
        Ok(Some(parsed))
    }

    pub(super) fn harden_saved_config_subtree(
        config_path: &Path,
        reader: Option<&str>,
    ) -> Result<()> {
        let dir_sddl = config_dir_sddl(reader);
        let file_sddl = config_file_sddl(reader);
        let Some(config_dir) = config_path.parent() else {
            return Ok(());
        };
        if let Some(root_dir) = config_dir.parent() {
            ensure_trusted_directory(root_dir, DIR_SDDL, true)?;
        }
        ensure_trusted_directory(config_dir, &dir_sddl, true)?;
        for file_path in [
            config_path.to_path_buf(),
            config_path.with_extension("toml.prev"),
            meshharbor_node_core::device_invite::marker_path(config_path),
            meshharbor_node_core::device_invite::history_path(config_path),
        ] {
            if file_path.exists() {
                apply_sddl_to_path(&file_path, &file_sddl)?;
                let verified = open_verified_private_file(&file_path)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "{} disappeared during security verification",
                        file_path.display()
                    )
                })?;
                drop(verified);
            }
        }
        Ok(())
    }

    pub(super) fn verify_pf_root_readonly(pf_root: &Path) -> Result<()> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(pf_root) {
            bail!(
                "ProgramFiles root {} contains symbolic link or junction {}",
                pf_root.display(),
                link.display()
            );
        }
        let handle = open_plain_dir_handle(pf_root)?.ok_or_else(|| {
            anyhow::anyhow!("ProgramFiles root {} does not exist", pf_root.display())
        })?;
        check_pf_security_handle(handle.as_raw_handle() as HANDLE, pf_root, true)
    }

    pub(super) fn ensure_trusted_pf_directory(dir: &Path) -> Result<()> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(dir) {
            bail!(
                "refusing symbolic link or junction component {} on {}",
                link.display(),
                dir.display()
            );
        }
        if let Some(existing_handle) = open_plain_dir_handle(dir)? {
            check_pf_security_handle(existing_handle.as_raw_handle() as HANDLE, dir, true)?;
            drop(existing_handle);
            apply_sddl_to_path(dir, PF_DIR_SDDL)?;
        } else {
            if let Some(parent) = dir.parent()
                && !parent.exists()
            {
                bail!("parent directory {} does not exist", parent.display());
            }
            let mut sd = Sddl::new(PF_DIR_SDDL)
                .with_context(|| format!("compiling PF_DIR_SDDL for {}", dir.display()))?;
            let wdir = wide(dir);
            if unsafe { CreateDirectoryW(wdir.as_ptr(), sd.attributes()) } == 0 {
                let err = std::io::Error::last_os_error();
                bail!(
                    "creating secure ProgramFiles directory {}: {err}",
                    dir.display()
                );
            }
        }
        let verified = open_plain_dir_handle(dir)?.ok_or_else(|| {
            anyhow::anyhow!(
                "ProgramFiles directory {} disappeared after hardening",
                dir.display()
            )
        })?;
        check_security_handle(verified.as_raw_handle() as HANDLE, dir, true)
    }

    fn verify_and_harden_pf_file(path: &Path) -> Result<()> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(path) {
            bail!(
                "refusing symbolic link or junction component {} on {}",
                link.display(),
                path.display()
            );
        }
        // Allow FILE_SHARE_READ | FILE_SHARE_DELETE so an executing service/CLI binary
        // can be inspected without ERROR_SHARING_VIOLATION, while still denying
        // FILE_SHARE_WRITE so any open writer handle fails closed immediately.
        let open_pf_readonly = || -> Result<std::fs::File> {
            let f = std::fs::OpenOptions::new()
                .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .with_context(|| format!("opening ProgramFiles binary/asset {}", path.display()))?;
            let raw_h = f.as_raw_handle() as HANDLE;
            if unsafe { GetFileType(raw_h) } != FILE_TYPE_DISK {
                bail!("{} is not a regular disk file", path.display());
            }
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(raw_h, &mut info) } == 0 {
                bail!(
                    "GetFileInformationByHandle({}): {}",
                    path.display(),
                    std::io::Error::last_os_error()
                );
            }
            const FORBIDDEN: u32 =
                FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE;
            if (info.dwFileAttributes & FORBIDDEN) != 0 || info.nNumberOfLinks != 1 {
                bail!(
                    "{} must be a single-link non-reparse regular file",
                    path.display()
                );
            }
            Ok(f)
        };

        let pre = open_pf_readonly()?;
        check_pf_security_handle(pre.as_raw_handle() as HANDLE, path, true)?;
        drop(pre);

        apply_sddl_to_path(path, PF_FILE_SDDL)?;

        let post = open_pf_readonly()?;
        check_security_handle(post.as_raw_handle() as HANDLE, path, true)
    }

    pub(super) fn verify_and_harden_pf_dir_entries(dir: &Path, depth: usize) -> Result<()> {
        if depth > 4 {
            bail!(
                "ProgramFiles install directory {} exceeds maximum nesting depth",
                dir.display()
            );
        }
        for entry in std::fs::read_dir(dir)
            .with_context(|| format!("reading ProgramFiles directory {}", dir.display()))?
        {
            let entry = entry?;
            let p = entry.path();
            let meta =
                std::fs::symlink_metadata(&p).with_context(|| format!("stat {}", p.display()))?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                bail!(
                    "refusing reparse point {} inside {}",
                    p.display(),
                    dir.display()
                );
            }
            if meta.is_dir() {
                ensure_trusted_pf_directory(&p)?;
                verify_and_harden_pf_dir_entries(&p, depth + 1)?;
            } else if meta.is_file() {
                verify_and_harden_pf_file(&p)?;
            } else {
                bail!(
                    "refusing non-regular entry {} inside {}",
                    p.display(),
                    dir.display()
                );
            }
        }
        Ok(())
    }

    pub(super) fn verify_and_harden_program_files_install(
        exe: &Path,
        pf_roots: &[PathBuf],
    ) -> Result<()> {
        if let Some(link) = meshharbor_node_core::recording_dir::link_component(exe) {
            bail!(
                "ProgramFiles executable {} contains symbolic link or junction {}",
                exe.display(),
                link.display()
            );
        }
        let (pf_root, subdirs) =
            super::pf_subdirs_between_root_and_exe(exe, pf_roots).ok_or_else(|| {
                anyhow::anyhow!(
                    "{} is not inside a dedicated subdirectory under ProgramFiles",
                    exe.display()
                )
            })?;
        verify_pf_root_readonly(&pf_root)?;
        for sub in &subdirs {
            ensure_trusted_pf_directory(sub)?;
        }
        verify_and_harden_pf_file(exe)?;
        if let Some(install_dir) = subdirs.last() {
            verify_and_harden_pf_dir_entries(install_dir, 0)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn stage_windows_service_binary() -> Result<PathBuf> {
    win_security::enable_admin_security_privileges();
    let current = std::env::current_exe().context("locating current meshharbord.exe")?;
    let pf_roots = meshharbor_node_core::companion_autostart::program_files_dirs();
    if personal_system::is_trusted_windows_service_exe(&current, &pf_roots)
        && pf_subdirs_between_root_and_exe(&current, &pf_roots).is_some()
        && meshharbor_node_core::recording_dir::link_component(&current).is_none()
    {
        win_security::verify_and_harden_program_files_install(&current, &pf_roots)?;
        return Ok(current);
    }

    let pf_base = std::env::var_os("ProgramW6432")
        .or_else(|| std::env::var_os("ProgramFiles"))
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("ProgramFiles environment variable is missing"))?;
    win_security::verify_pf_root_readonly(&pf_base)?;

    let install_dir = pf_base.join("MeshHarbor");
    win_security::ensure_trusted_pf_directory(&install_dir)?;
    win_security::verify_and_harden_pf_dir_entries(&install_dir, 0)?;

    let staged_exe = install_dir.join("meshharbord.exe");
    copy_replacing_windows_file(&current, &staged_exe)?;

    if let Some(src_dir) = current.parent() {
        for sibling in [
            "meshharbor.exe",
            "meshharbor-agent.exe",
            "mh.exe",
            "meshharbor-shim.exe",
            "meshharbor-desktop.exe",
            "wintun.dll",
            "msvcp140.dll",
            "vcruntime140.dll",
            "vcruntime140_1.dll",
        ] {
            let s = src_dir.join(sibling);
            if s.is_file() {
                copy_replacing_windows_file(&s, &install_dir.join(sibling))?;
            }
        }
    }

    let refreshed_roots = meshharbor_node_core::companion_autostart::program_files_dirs();
    if !personal_system::is_trusted_windows_service_exe(&staged_exe, &refreshed_roots) {
        bail!(
            "staged service binary {} is outside ProgramFiles",
            staged_exe.display()
        );
    }
    win_security::verify_and_harden_program_files_install(&staged_exe, &refreshed_roots)?;
    Ok(staged_exe)
}

#[cfg(windows)]
fn copy_replacing_windows_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(link) = meshharbor_node_core::recording_dir::link_component(dst) {
        bail!(
            "refusing to stage binary over symbolic link or junction {}",
            link.display()
        );
    }
    let fname = dst
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("destination {} has no file name", dst.display()))?
        .to_string_lossy();
    let tmp = dst.with_file_name(format!("{fname}.staging"));
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(src, &tmp)
        .with_context(|| format!("staging {} -> {}", src.display(), tmp.display()))?;
    win_security::apply_sddl_to_path(&tmp, win_security::PF_FILE_SDDL)?;
    if dst.exists() {
        let old = dst.with_file_name(format!("{fname}.old"));
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::rename(dst, &old);
        std::fs::rename(&tmp, dst)
            .with_context(|| format!("activating staged binary {}", dst.display()))?;
        let _ = std::fs::remove_file(&old);
    } else {
        std::fs::rename(&tmp, dst)
            .with_context(|| format!("activating staged binary {}", dst.display()))?;
    }
    Ok(())
}

#[cfg(windows)]
async fn activate_platform_system_service(
    req: &personal_system::SystemEnrollRequest,
    target_path: &Path,
    enrolled_agent_id: &str,
) -> Result<()> {
    let service_exe = stage_windows_service_binary()?;

    let _ = crate::service::stop(target_path);
    let _ = crate::service::uninstall();

    crate::win_service::install(&service_exe)
        .context("installing MeshHarbor Windows SCM service")?;
    let _ =
        crate::win_service::environment::set_service_env_var("MESHHARBORD_ENABLE_SYSTEM_SWAP", "1");

    crate::exec_service::anchor_cli(crate::exec_service::AnchorAction::Create {
        server: req.server_url.clone(),
        token: req.enrollment_token.clone(),
        device: enrolled_agent_id.to_string(),
        force: true,
        exec_enabled: true,
        ssh: Some(meshharbor_remote_control::models::SshServiceCeiling::System),
    })
    .await
    .context("anchoring Windows SYSTEM exec and SSH capabilities")?;

    crate::win_service::environment::restart_service(std::time::Duration::from_secs(30))
        .context("starting MeshHarbor Windows SCM service")?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn activate_platform_system_service(
    req: &personal_system::SystemEnrollRequest,
    target_path: &Path,
    _enrolled_agent_id: &str,
) -> Result<()> {
    ensure_linux_root_binary_and_unit()?;

    // Verify all service-installation preconditions AND systemd availability
    // BEFORE stopping any existing non-root user daemon.
    let shipped = crate::service::system::LINUX_UNIT_FILES
        .iter()
        .any(|p| Path::new(p).exists());
    if let Some(why) = crate::service::system::install_refusal(
        crate::service::system::Os::Linux,
        crate::appdirs::running_as_root(),
        shipped,
        target_path.exists(),
    ) {
        bail!("{why}");
    }
    let reload = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .stdin(std::process::Stdio::null())
        .output()
        .context("running systemctl daemon-reload")?;
    if !reload.status.success() {
        bail!(
            "systemctl daemon-reload failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        );
    }

    stop_linux_non_root_daemons(req.calling_uid);

    crate::service::install_system().context("enabling meshharbord.service")?;
    let status = std::process::Command::new("systemctl")
        .args(["restart", crate::service::system::LINUX_UNIT])
        .stdin(std::process::Stdio::null())
        .status()
        .context("restarting meshharbord.service")?;
    if !status.success() {
        bail!(
            "systemctl restart {} exited with {status}",
            crate::service::system::LINUX_UNIT
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_linux_root_binary_and_unit() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let pkg_bin = Path::new("/usr/bin/meshharbord");
    let local_bin = Path::new("/usr/local/bin/meshharbord");
    let daemon_bin = if pkg_bin.is_file() {
        pkg_bin
    } else {
        let cur = std::env::current_exe().context("locating current meshharbord binary")?;
        if cur != local_bin {
            std::fs::create_dir_all("/usr/local/bin").context("creating /usr/local/bin")?;
            let tmp = Path::new("/usr/local/bin/.meshharbord.staging");
            let _ = std::fs::remove_file(tmp);
            std::fs::copy(&cur, tmp).context("staging /usr/local/bin/meshharbord")?;
            std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(tmp, local_bin).context("installing /usr/local/bin/meshharbord")?;
        }
        local_bin
    };

    let unit_exists = crate::service::system::LINUX_UNIT_FILES
        .iter()
        .any(|p| Path::new(p).exists());
    if !unit_exists {
        const SHIPPED_UNIT: &str = include_str!("../packaging/linux/meshharbord.service");
        let unit_body = if daemon_bin == pkg_bin {
            SHIPPED_UNIT.to_string()
        } else {
            SHIPPED_UNIT.replace(
                "ExecStart=/usr/bin/meshharbord ",
                "ExecStart=/usr/local/bin/meshharbord ",
            )
        };
        let etc_unit = Path::new("/etc/systemd/system/meshharbord.service");
        if let Some(parent) = etc_unit.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_unit = Path::new("/etc/systemd/system/.meshharbord.service.staging");
        let _ = std::fs::remove_file(tmp_unit);
        std::fs::write(tmp_unit, unit_body.as_bytes())
            .context("writing /etc/systemd/system/meshharbord.service")?;
        std::fs::set_permissions(tmp_unit, std::fs::Permissions::from_mode(0o644))?;
        std::fs::rename(tmp_unit, etc_unit)
            .context("installing /etc/systemd/system/meshharbord.service")?;
    }
    Ok(())
}

/// True iff `/proc/<pid>/cmdline` (NUL-separated argv) represents an actual
/// `meshharbord` daemon instance (`run` subcommand or default subcommand-less
/// invocation), NEVER a CLI verb such as `login`, `enroll-personal-system`,
/// `status`, `ssh`, `service`, etc.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_meshharbord_daemon_cmdline(cmdline: &[u8]) -> bool {
    let mut parts: Vec<&str> = match std::str::from_utf8(cmdline) {
        Ok(s) => s.split('\0').collect(),
        Err(_) => return false,
    };
    while parts.last().is_some_and(|s| s.is_empty()) {
        parts.pop();
    }
    let Some(argv0) = parts.first().copied() else {
        return false;
    };
    let Some(bin_name) = Path::new(argv0).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if bin_name != "meshharbord" && bin_name != "meshharbor-agent" {
        return false;
    }

    let args = &parts[1..];
    for arg in args {
        if matches!(*arg, "-h" | "--help" | "-V" | "--version" | "--supervised") {
            return false;
        }
    }

    let mut idx = 0usize;
    let mut subcommand: Option<&str> = None;
    while idx < args.len() {
        let tok = args[idx];
        if tok == "--config" {
            if idx + 1 >= args.len() {
                return false;
            }
            idx += 2;
            continue;
        }
        if tok.starts_with("--config=") {
            idx += 1;
            continue;
        }
        if tok.starts_with('-') {
            // Unknown top-level flag before a subcommand is not a valid bare daemon.
            return false;
        }
        subcommand = Some(tok);
        break;
    }

    matches!(subcommand, None | Some("run"))
}

/// Walk `PPid:` in `<proc_root>/<pid>/status` to collect `start_pid` and all of
/// its ancestor PIDs (bounded to 64 hops so a synthetic cycle terminates).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn ancestor_pids_from_proc(proc_root: &Path, start_pid: u32) -> HashSet<u32> {
    let mut visited = HashSet::new();
    let mut cur = start_pid;
    for _ in 0..64 {
        if cur == 0 || !visited.insert(cur) {
            break;
        }
        let status_path = proc_root.join(cur.to_string()).join("status");
        let Ok(status) = std::fs::read_to_string(status_path) else {
            break;
        };
        let Some(ppid) = status.lines().find_map(|line| {
            line.strip_prefix("PPid:")?
                .split_whitespace()
                .next()?
                .parse::<u32>()
                .ok()
        }) else {
            break;
        };
        if ppid <= 1 {
            break;
        }
        cur = ppid;
    }
    visited
}

#[cfg(target_os = "linux")]
fn stop_linux_non_root_daemons(calling_uid: Option<u32>) {
    let _ = &is_meshharbord_daemon_cmdline;
    let _ = &ancestor_pids_from_proc;

    if let Some(uid) = calling_uid.filter(|u| *u != 0) {
        for unit in ["meshharbor.service", "meshharbor-agent.service"] {
            let _ = std::process::Command::new("systemctl")
                .arg(format!("--machine={uid}@.host"))
                .args(["--user", "disable", "--now", unit])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    let excluded = ancestor_pids_from_proc(Path::new("/proc"), std::process::id());
    let non_root_daemon_pids = || -> Vec<i32> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return out;
        };
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid <= 1 || excluded.contains(&pid) {
                continue;
            }
            let p = entry.path();
            let Ok(cmdline) = std::fs::read(p.join("cmdline")) else {
                continue;
            };
            if !is_meshharbord_daemon_cmdline(&cmdline) {
                continue;
            }
            let Ok(status) = std::fs::read_to_string(p.join("status")) else {
                continue;
            };
            let real_uid = status.lines().find_map(|line| {
                line.strip_prefix("Uid:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u32>()
                    .ok()
            });
            if real_uid.is_some_and(|u| u != 0) {
                out.push(pid as i32);
            }
        }
        out
    };

    let pids = non_root_daemon_pids();
    if pids.is_empty() {
        return;
    }
    for pid in &pids {
        unsafe {
            let _ = libc::kill(*pid, libc::SIGTERM);
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if non_root_daemon_pids().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[cfg(target_os = "macos")]
async fn activate_platform_system_service(
    req: &personal_system::SystemEnrollRequest,
    target_path: &Path,
    _enrolled_agent_id: &str,
) -> Result<()> {
    let _ = (&is_meshharbord_daemon_cmdline, &ancestor_pids_from_proc);

    // Check LaunchDaemon installation preflight BEFORE stopping the user LaunchAgent.
    if let Some(why) = crate::service::system::install_refusal(
        crate::service::system::Os::MacOs,
        personal_system::is_process_elevated(),
        Path::new(crate::service::system::MACOS_PLIST_SOURCE).exists(),
        target_path.exists(),
    ) {
        bail!("{why}");
    }

    if let Some(uid) = req.calling_uid.filter(|u| *u != 0) {
        let domain_service = format!("gui/{uid}/fans.itachi.meshharbor.agent");
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", &domain_service])
            .stdin(std::process::Stdio::null())
            .output();
        let _ = std::process::Command::new("launchctl")
            .args(["disable", &domain_service])
            .stdin(std::process::Stdio::null())
            .output();
    }

    crate::service::install_system().context("enabling fans.itachi.meshharbor.daemon")?;
    let out = std::process::Command::new("launchctl")
        .args(["kickstart", "-k", "system/fans.itachi.meshharbor.daemon"])
        .stdin(std::process::Stdio::null())
        .output()
        .context("restarting fans.itachi.meshharbor.daemon")?;
    if !out.status.success() {
        bail!(
            "launchctl kickstart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Merge a newly approved personal account enrollment into `existing` at
/// `target_path`, turning on its overlay, promoting it to primary when the
/// existing primary was invitation-only (SIAT), and clearing any temporary
/// invitation marker on an enrollment that just became a personal account.
fn merge_and_promote_personal_enrollment(
    target_path: &Path,
    existing: Option<crate::config::AgentConfig>,
    fresh_cfg: crate::config::AgentConfig,
    replace: bool,
) -> Result<(crate::config::AgentConfig, crate::enrollment::EnrollOutcome)> {
    use crate::enrollment::EnrollOutcome;

    let markers = device_invite::read_markers(target_path);
    let old_primary = existing.as_ref().map(|c| c.agent_id.clone());
    let old_primary_org = existing
        .as_ref()
        .filter(|c| !c.agent_token.trim().is_empty())
        .map(|c| (c.server_url.clone(), c.tenant_id.clone()));
    let primary_empty = existing
        .as_ref()
        .is_some_and(|c| c.agent_token.trim().is_empty() || c.is_guest_only());
    let primary_was_invited = !replace
        && !primary_empty
        && old_primary.as_ref().is_some_and(|id| {
            markers.contains_key(id) || markers.contains_key(device_invite::PRIMARY_KEY)
        });

    let effective_replace = replace || primary_empty;
    let (mut cfg, outcome) =
        crate::enrollment::apply_enrollment(existing, fresh_cfg, None, effective_replace)
            .context("merging system enrollment")?;

    if let Some((old_server, old_tenant)) = old_primary_org.as_ref()
        && !same_org_identity(old_server, old_tenant, &cfg.server_url, &cfg.tenant_id)
    {
        cfg.name_sync = None;
        cfg.overlay_exit_node = None;
    }

    crate::org_join::apply_overlay_flag(&mut cfg, &outcome);

    match &outcome {
        EnrollOutcome::AppendedOrg { label } | EnrollOutcome::RefreshedOrg { label } => {
            if let Some(org_id) = cfg.find_org(label).map(|o| o.agent_id.clone()) {
                // This org is now a permanent personal enrollment, never temporary.
                device_invite::write_marker_for(target_path, &org_id, false, None)
                    .context("clearing temporary marker on personal org")?;
            }
            if primary_was_invited {
                crate::config::promote_keeping_mesh(&mut cfg, label, None)
                    .context("promoting personal account beside invitations")?;
                let _ = crate::org_join::heal_netstack_ports(&mut cfg);
                if let (Some(id), Some(info)) =
                    (old_primary, markers.get(device_invite::PRIMARY_KEY))
                {
                    device_invite::write_marker_for(target_path, &id, true, Some(info))
                        .context("re-keying demoted primary temporary marker")?;
                }
            }
        }
        EnrollOutcome::FreshPrimary
        | EnrollOutcome::RefreshedPrimary
        | EnrollOutcome::ReplacedPrimary => {
            if let Some(ref old_id) = old_primary
                && old_id != &cfg.agent_id
            {
                device_invite::write_marker_for(target_path, old_id, true, None)
                    .context("clearing replaced primary marker")?;
            }
            device_invite::write_marker_for(target_path, &cfg.agent_id, true, None)
                .context("clearing primary temporary marker")?;
        }
    }

    Ok((cfg, outcome))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cfg(
        server: &str,
        tenant: &str,
        agent_id: &str,
        name: &str,
    ) -> crate::config::AgentConfig {
        toml::from_str(&format!(
            "server_url = {server:?}\ntenant_id = {tenant:?}\nagent_id = {agent_id:?}\nagent_token = \"tok-{agent_id}\"\nmachine_id = \"mid-test-001\"\nmachine_name = {name:?}\n"
        ))
        .unwrap()
    }

    /// The desktop's "Grant administrator rights" promotes with an ORDINARY
    /// enrollment token: its enroll answer says `personal_device: false`, so
    /// the fresh config has SSH, exec, RDP and the mesh OFF. The device's own
    /// (seeded user-mode) settings must win, or the grant would cut the
    /// device out of its own mesh.
    #[test]
    fn promotion_with_an_ordinary_token_keeps_the_devices_own_switches() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-grant-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let mut user_cfg = mk_cfg("https://mh.example", "t1", "aid-own", "my-box");
        user_cfg.overlay_enabled = true;
        user_cfg.ssh_enabled = true;
        user_cfg.exec_enabled = true;
        let fresh = mk_cfg("https://mh.example", "t1", "aid-own", "my-box");
        assert!(!fresh.overlay_enabled && !fresh.ssh_enabled && !fresh.exec_enabled);

        let combined = fold_seeded_user_config(
            &target,
            None,
            Some(user_cfg),
            &BTreeMap::new(),
            &fresh,
            false,
        )
        .unwrap();
        let (merged, outcome) =
            merge_and_promote_personal_enrollment(&target, combined, fresh, false).unwrap();
        assert_eq!(outcome, crate::enrollment::EnrollOutcome::RefreshedPrimary);
        assert_eq!(merged.agent_id, "aid-own");
        assert!(merged.overlay_enabled, "the mesh must stay on");
        assert!(merged.ssh_enabled && merged.exec_enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn same_org_siat_conversion_clears_temporary_marker_and_enables_overlay() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-same-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let existing = mk_cfg("https://mh.example", "t1", "aid-siat", "my-box");
        crate::config::save(&target, &existing).unwrap();
        std::fs::write(
            dir.join("temporary.json"),
            r#"{"access_until_ms":1900000000000,"inviter":"Prof"}"#,
        )
        .unwrap();

        let fresh = mk_cfg("https://mh.example", "t1", "aid-siat", "my-box");
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, Some(existing), fresh, false).unwrap();
        assert!(
            merged.overlay_enabled,
            "personal login enables primary overlay"
        );
        let markers = device_invite::read_markers(&target);
        assert!(
            markers.is_empty(),
            "same-org personal conversion must clear temporary SIAT marker: {markers:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_org_personal_login_coexists_with_temporary_invite() {
        use base64::Engine as _;

        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-same-coexist-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let mut existing = mk_cfg("https://mh.example", "t1", "aid-siat", "my-box");
        existing.machine_id = "mid-siat-random".into();
        existing.overlay_enabled = true;
        crate::config::save(&target, &existing).unwrap();
        std::fs::write(
            dir.join("temporary.json"),
            r#"{"enrollments":{"aid-siat":{"access_until_ms":1900000000000,"inviter":"Prof","org":"SameOrg"}}}"#,
        )
        .unwrap();

        let payload =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"tenant_id":"t1"}"#);
        let tok = format!("hdr.{payload}.sig");
        let sys_markers = device_invite::read_markers(&target);
        let (personal_mid, existing_id) = resolve_personal_machine_id_and_identity(
            &target,
            "https://mh.example",
            &tok,
            Some(&existing),
            &sys_markers,
            None,
            &BTreeMap::new(),
        );
        assert!(
            existing_id.is_none(),
            "must NOT reuse temporary invite's agent_token during personal login"
        );
        assert_ne!(
            personal_mid, existing.machine_id,
            "must mint/derive a distinct machine_id for personal login beside a temporary invite"
        );

        let mut fresh = mk_cfg("https://mh.example", "t1", "aid-personal", "my-box");
        fresh.machine_id = personal_mid.clone();
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, Some(existing), fresh, false).unwrap();

        assert_eq!(merged.agent_id, "aid-personal");
        assert_eq!(merged.tenant_id, "t1");
        assert_eq!(merged.machine_id, personal_mid);
        assert!(merged.overlay_enabled);
        assert_eq!(merged.orgs.len(), 1);
        assert_eq!(merged.orgs[0].agent_id, "aid-siat");
        assert_eq!(merged.orgs[0].tenant_id, "t1");
        assert_eq!(
            merged.orgs[0].machine_id.as_deref(),
            Some("mid-siat-random")
        );
        assert_eq!(
            merged.orgs[0].overlay_mode,
            crate::config::OrgOverlayMode::Netstack
        );
        assert!(
            merged.orgs[0].netstack_socks_port.is_some(),
            "demoted temporary invite must get a netstack SOCKS port"
        );
        assert!(
            merged.validate_orgs().is_empty(),
            "same-org personal + temporary invite must validate cleanly: {:?}",
            merged.validate_orgs()
        );

        let markers = device_invite::read_markers(&target);
        assert!(markers.contains_key("aid-siat"));
        assert!(!markers.contains_key("aid-personal"));
        assert!(!markers.contains_key(device_invite::PRIMARY_KEY));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fold_seeded_user_config_keeps_same_org_temporary_invite_alongside_personal_sys_config() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-fold-same-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let mut sys_cfg = mk_cfg("https://mh.example", "t1", "aid-personal", "my-box");
        sys_cfg.machine_id = "mid-personal".into();
        crate::config::save(&target, &sys_cfg).unwrap();

        let mut user_cfg = mk_cfg("https://mh.example", "t1", "aid-siat", "my-box");
        user_cfg.machine_id = "mid-siat".into();
        user_cfg.overlay_enabled = true;
        let seed_markers = device_invite::parse_markers_strict(
            r#"{"enrollments":{"aid-siat":{"access_until_ms":1900000000000,"inviter":"Prof"}}}"#,
        )
        .unwrap();

        let fresh = mk_cfg("https://mh.example", "t1", "aid-personal", "my-box");
        let combined = fold_seeded_user_config(
            &target,
            Some(sys_cfg),
            Some(user_cfg),
            &seed_markers,
            &fresh,
            false,
        )
        .unwrap()
        .unwrap();

        assert_eq!(combined.agent_id, "aid-personal");
        assert_eq!(combined.orgs.len(), 1);
        assert_eq!(combined.orgs[0].agent_id, "aid-siat");
        assert_eq!(combined.orgs[0].machine_id.as_deref(), Some("mid-siat"));
        assert!(
            combined.validate_orgs().is_empty(),
            "{:?}",
            combined.validate_orgs()
        );
        let markers = device_invite::read_markers(&target);
        assert!(markers.contains_key("aid-siat"));
        assert!(!markers.contains_key("aid-personal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_org_siat_conversion_promotes_personal_to_primary_and_keeps_invitation_marker() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-cross-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let existing = mk_cfg("https://mh.example", "tenant-siat", "aid-siat", "my-box");
        crate::config::save(&target, &existing).unwrap();
        std::fs::write(
            dir.join("temporary.json"),
            r#"{"access_until_ms":1900000000000,"inviter":"Prof"}"#,
        )
        .unwrap();

        let fresh = mk_cfg("https://mh.example", "tenant-own", "aid-own", "my-box");
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, Some(existing), fresh, false).unwrap();
        assert_eq!(merged.agent_id, "aid-own");
        assert_eq!(merged.tenant_id, "tenant-own");
        assert_eq!(merged.orgs.len(), 1);
        assert_eq!(merged.orgs[0].agent_id, "aid-siat");

        let markers = device_invite::read_markers(&target);
        assert!(!markers.contains_key(device_invite::PRIMARY_KEY));
        assert!(!markers.contains_key("aid-own"));
        assert!(
            markers.contains_key("aid-siat"),
            "demoted SIAT invitation must keep its temporary marker"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_org_siat_conversion_with_keyed_marker_and_history_merge() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-keyed-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let existing = mk_cfg("https://mh.example", "tenant-siat", "aid-siat", "my-box");
        crate::config::save(&target, &existing).unwrap();
        std::fs::write(
            dir.join("temporary.json"),
            r#"{"enrollments":{"aid-siat":{"access_until_ms":1900000000000,"inviter":"Prof"}}}"#,
        )
        .unwrap();
        let hist_entries: Vec<device_invite::HistoryEntry> = serde_json::from_str(
            r#"[{"invite_id":"inv-1","proof":"secret","server_url":"https://mh.example","tenant_id":"tenant-siat","org":"SIAT","inviter":"Prof","access_until_ms":1900000000000,"accepted_at_ms":1800000000000}]"#,
        )
        .unwrap();
        merge_seed_invitation_history(&target, &hist_entries).unwrap();

        let fresh = mk_cfg("https://mh.example", "tenant-own", "aid-own", "my-box");
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, Some(existing), fresh, false).unwrap();
        assert_eq!(merged.agent_id, "aid-own");
        assert!(
            merged.overlay_enabled,
            "promoted primary must keep its overlay enabled"
        );
        assert_eq!(merged.orgs.len(), 1);
        assert_eq!(merged.orgs[0].agent_id, "aid-siat");

        let markers = device_invite::read_markers(&target);
        assert!(markers.contains_key("aid-siat"));
        assert!(!markers.contains_key("aid-own"));

        let hist = device_invite::read_history(&target);
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].invite_id, "inv-1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_system_org_b_plus_user_siat_org_a_plus_personal_org_c_preserves_all_three() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-3way-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        // System already holds Org B (permanent primary).
        let sys_cfg = mk_cfg("https://mh.example", "tenant-b", "aid-sys-b", "my-box");
        crate::config::save(&target, &sys_cfg).unwrap();

        // User config holds SIAT Org A (primary, with legacy temporary.json) + secondary Org D.
        let mut user_cfg = mk_cfg(
            "https://mh.example",
            "tenant-siat-a",
            "aid-user-a",
            "my-box",
        );
        user_cfg.overlay_enabled = true;
        let (user_cfg, _) = crate::enrollment::apply_enrollment(
            Some(user_cfg),
            mk_cfg("https://other.example", "tenant-d", "aid-user-d", "my-box"),
            Some("lab-d"),
            false,
        )
        .unwrap();
        let seed_markers = device_invite::parse_markers_strict(
            r#"{"access_until_ms":1900000000000,"inviter":"Prof A","org":"SIAT-A"}"#,
        )
        .unwrap();

        // User signs into personal Org C.
        let fresh_c = mk_cfg("https://mh.example", "tenant-own-c", "aid-own-c", "my-box");

        let combined = fold_seeded_user_config(
            &target,
            Some(sys_cfg),
            Some(user_cfg),
            &seed_markers,
            &fresh_c,
            false,
        )
        .unwrap();
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, combined, fresh_c, false).unwrap();

        assert_eq!(merged.agent_id, "aid-sys-b");
        assert!(
            merged.validate_orgs().is_empty(),
            "{:?}",
            merged.validate_orgs()
        );
        let org_ids: HashSet<&str> = merged.orgs.iter().map(|o| o.agent_id.as_str()).collect();
        assert!(
            org_ids.contains("aid-user-a"),
            "SIAT Org A must survive: {org_ids:?}"
        );
        assert!(
            org_ids.contains("aid-user-d"),
            "Secondary Org D must survive: {org_ids:?}"
        );
        assert!(
            org_ids.contains("aid-own-c"),
            "Personal Org C must be added: {org_ids:?}"
        );

        let markers = device_invite::read_markers(&target);
        assert!(
            markers.contains_key("aid-user-a"),
            "SIAT Org A temporary marker must be migrated: {markers:?}"
        );
        assert!(!markers.contains_key("aid-own-c"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflicting_third_party_org_enrollment_fails_closed_before_retirement() {
        let dir = std::env::temp_dir().join(format!(
            "mh-psexec-conflict-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config.toml");

        let sys_cfg = mk_cfg("https://mh.example", "tenant-b", "aid-sys-b", "my-box");
        let user_cfg = mk_cfg("https://mh.example/", "tenant-b", "aid-user-b", "my-box");
        let fresh_c = mk_cfg("https://mh.example", "tenant-c", "aid-own-c", "my-box");

        let err = fold_seeded_user_config(
            &target,
            Some(sys_cfg),
            Some(user_cfg),
            &BTreeMap::new(),
            &fresh_c,
            false,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("distinct enrollment"),
            "unexpected error: {err:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_seed_snapshots_fail_closed() {
        let mut bad_toml = personal_system::SystemEnrollRequest {
            server_url: "https://mh.example".into(),
            enrollment_token: "tok".into(),
            device_name: "box".into(),
            replace: false,
            calling_uid: Some(1000),
            calling_sid: None,
            seed_config_toml: Some("not = [valid toml".into()),
            seed_temporary_json: None,
            seed_history_json: None,
        };
        assert!(parse_seed_migration_inputs(&bad_toml).is_err());

        bad_toml.seed_config_toml = None;
        bad_toml.seed_temporary_json = Some("{broken json".into());
        assert!(parse_seed_migration_inputs(&bad_toml).is_err());

        bad_toml.seed_temporary_json = Some(r#"{"unexpected":123}"#.into());
        assert!(parse_seed_migration_inputs(&bad_toml).is_err());

        bad_toml.seed_temporary_json = None;
        bad_toml.seed_history_json = Some("[broken]".into());
        assert!(parse_seed_migration_inputs(&bad_toml).is_err());
    }

    #[test]
    fn an_untrusted_tree_is_only_ever_removed_while_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("meshharbor");
        let cfg = root.join("meshharbor");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("config.toml"), "planted").unwrap();
        assert!(
            !remove_dir_if_empty(&cfg).unwrap(),
            "a non-empty dir is kept"
        );
        assert!(
            cfg.join("config.toml").exists(),
            "and nothing inside it is touched"
        );
        std::fs::remove_file(cfg.join("config.toml")).unwrap();
        assert!(
            !remove_dir_if_empty(&root).unwrap(),
            "a parent holding a dir is kept"
        );
        assert!(remove_dir_if_empty(&cfg).unwrap());
        assert!(remove_dir_if_empty(&root).unwrap());
        assert!(remove_dir_if_empty(&root).unwrap(), "already gone is gone");
    }

    #[test]
    fn daemon_cmdline_classifier_matches_only_daemon_invocations() {
        assert!(is_meshharbord_daemon_cmdline(
            b"/usr/bin/meshharbord\0run\0"
        ));
        assert!(is_meshharbord_daemon_cmdline(
            b"/usr/bin/meshharbord\0--config\0/etc/meshharbor/config.toml\0run\0"
        ));
        assert!(is_meshharbord_daemon_cmdline(
            b"meshharbord\0--config=/home/u/.config/meshharbor/config.toml\0run\0"
        ));
        assert!(is_meshharbord_daemon_cmdline(b"/usr/bin/meshharbord\0"));
        assert!(is_meshharbord_daemon_cmdline(b"meshharbor-agent\0run\0"));

        // Must NEVER match CLI verbs (`mh login` execs `meshharbord login ...`)!
        assert!(!is_meshharbord_daemon_cmdline(
            b"/usr/bin/meshharbord\0login\0"
        ));
        assert!(!is_meshharbord_daemon_cmdline(
            b"/usr/bin/meshharbord\0--config\0/tmp/c.toml\0login\0--no-browser\0"
        ));
        assert!(!is_meshharbord_daemon_cmdline(
            b"/usr/bin/meshharbord\0enroll-personal-system\0--request-file\0/tmp/r\0"
        ));
        assert!(!is_meshharbord_daemon_cmdline(b"meshharbord\0status\0"));
        assert!(!is_meshharbord_daemon_cmdline(b"meshharbord\0ssh\0box\0"));
        assert!(!is_meshharbord_daemon_cmdline(
            b"meshharbord\0service\0status\0"
        ));
        assert!(!is_meshharbord_daemon_cmdline(b"meshharbord\0--version\0"));
        assert!(!is_meshharbord_daemon_cmdline(
            b"meshharbord\0run\0--help\0"
        ));
        assert!(!is_meshharbord_daemon_cmdline(b"/usr/bin/mh\0login\0"));
        assert!(!is_meshharbord_daemon_cmdline(b""));
    }

    #[test]
    fn ancestor_pids_walks_ppid_chain_and_handles_cycles() {
        let dir = std::env::temp_dir().join(format!(
            "mh-proc-anc-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        for (pid, ppid) in [(100u32, 1u32), (200, 100), (300, 200), (400, 300)] {
            let pdir = dir.join(pid.to_string());
            std::fs::create_dir_all(&pdir).unwrap();
            std::fs::write(
                pdir.join("status"),
                format!("Name:\tmeshharbord\nPPid:\t{ppid}\n"),
            )
            .unwrap();
        }
        let anc = ancestor_pids_from_proc(&dir, 400);
        assert_eq!(anc, HashSet::from([400, 300, 200, 100]));

        // Cycle safety
        for (pid, ppid) in [(500u32, 600u32), (600, 500)] {
            let pdir = dir.join(pid.to_string());
            std::fs::create_dir_all(&pdir).unwrap();
            std::fs::write(pdir.join("status"), format!("PPid:\t{ppid}\n")).unwrap();
        }
        let cyc = ancestor_pids_from_proc(&dir, 500);
        assert_eq!(cyc, HashSet::from([500, 600]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidates_materialize_inherited_machine_id_and_fold_checks_all_permanent_orgs() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");

        // 1) candidates_from_user_config materializes `u_cfg.machine_id` onto
        //    secondary orgs with `machine_id == None`, while preserving explicit IDs.
        let mut user_cfg = mk_cfg("https://mh.example", "tid-user", "aid-user-p", "laptop");
        user_cfg.machine_id = "mid-user-primary".into();
        user_cfg.orgs.push(crate::config::OrgEntry {
            label: "inherited".into(),
            server_url: "https://mh.example".into(),
            ws_url: None,
            agent_token: "tok-inh".into(),
            agent_id: "aid-user-inh".into(),
            tenant_id: "tid-inh".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: None,
            machine_id: None,
        });
        user_cfg.orgs.push(crate::config::OrgEntry {
            label: "explicit".into(),
            server_url: "https://mh.example".into(),
            ws_url: None,
            agent_token: "tok-exp".into(),
            agent_id: "aid-user-exp".into(),
            tenant_id: "tid-exp".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: None,
            machine_id: Some("mid-explicit".into()),
        });
        let cands = candidates_from_user_config(user_cfg, &BTreeMap::new());
        assert_eq!(cands.len(), 3);
        assert_eq!(
            cands[1].entry.machine_id.as_deref(),
            Some("mid-user-primary"),
            "secondary inheriting u_cfg.machine_id must materialize it before migration"
        );
        assert_eq!(cands[2].entry.machine_id.as_deref(), Some("mid-explicit"));

        // 2) fold_seeded_user_config: sys_cfg has a TEMPORARY primary in `tid-shared`
        //    AND a PERMANENT secondary in `tid-shared`. A permanent user candidate in
        //    `tid-shared` (distinct agent_id, different org from fresh_cfg) MUST bail
        //    rather than slipping past because primary was temporary.
        let mut sys_cfg = mk_cfg("https://mh.example", "tid-shared", "aid-sys-temp", "box");
        sys_cfg.orgs.push(crate::config::OrgEntry {
            label: "perm-sec".into(),
            server_url: "https://mh.example".into(),
            ws_url: None,
            agent_token: "tok-sys-perm".into(),
            agent_id: "aid-sys-perm".into(),
            tenant_id: "tid-shared".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: None,
            machine_id: Some("mid-sys-perm".into()),
        });
        device_invite::write_marker_for(
            &target,
            "aid-sys-temp",
            true,
            Some(&device_invite::TemporaryInfo {
                access_until_ms: 1_900_000_000_000,
                inviter: "Inviter".into(),
                org: "Shared".into(),
                grants: Vec::new(),
            }),
        )
        .unwrap();

        let seed_cfg = mk_cfg(
            "https://mh.example",
            "tid-shared",
            "aid-user-perm-conflict",
            "box",
        );
        let fresh_cfg = mk_cfg("https://mh.example", "tid-other", "aid-fresh", "box");
        let err = fold_seeded_user_config(
            &target,
            Some(sys_cfg),
            Some(seed_cfg),
            &BTreeMap::new(),
            &fresh_cfg,
            false,
        )
        .expect_err("permanent user candidate must conflict with permanent secondary even when primary is temporary");
        assert!(
            format!("{err:#}").contains("aid-sys-perm"),
            "conflict error should name the permanent secondary agent_id: {err:#}"
        );
    }

    #[test]
    fn pf_subdirs_helper_requires_application_subdir_below_program_files() {
        let roots = vec![
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
        ];
        let (root, subs) = pf_subdirs_between_root_and_exe(
            Path::new(r"C:\Program Files\MeshHarbor\meshharbord.exe"),
            &roots,
        )
        .unwrap();
        assert_eq!(root, PathBuf::from(r"C:\Program Files"));
        assert_eq!(subs, vec![PathBuf::from(r"C:\Program Files\MeshHarbor")]);

        // Directly inside Program Files root (no subdirectory) must return None!
        assert!(
            pf_subdirs_between_root_and_exe(Path::new(r"C:\Program Files\meshharbord.exe"), &roots)
                .is_none()
        );

        // Outside Program Files must return None!
        assert!(
            pf_subdirs_between_root_and_exe(
                Path::new(r"C:\Users\alice\MeshHarbor\meshharbord.exe"),
                &roots
            )
            .is_none()
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn unix_config_paths_reject_symlink_config_and_sidecars() {
        let raw_base = std::env::temp_dir().join(format!(
            "mh-unix-cfg-paths-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&raw_base).unwrap();
        let dir = std::fs::canonicalize(&raw_base).unwrap().join("meshharbor");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(&cfg_path, r#"machine_id = "m""#).unwrap();
        assert!(ensure_trusted_unix_config_paths(&cfg_path).is_ok());

        let victim = raw_base.join("victim.json");
        std::fs::write(&victim, "{}").unwrap();
        std::os::unix::fs::symlink(&victim, dir.join("temporary.json")).unwrap();
        assert!(
            ensure_trusted_unix_config_paths(&cfg_path).is_err(),
            "symlink sidecar temporary.json must be rejected"
        );
        std::fs::remove_file(dir.join("temporary.json")).unwrap();

        std::os::unix::fs::symlink(&victim, dir.join("invites.json")).unwrap();
        assert!(
            ensure_trusted_unix_config_paths(&cfg_path).is_err(),
            "symlink sidecar invites.json must be rejected"
        );

        let _ = std::fs::remove_dir_all(&raw_base);
    }

    #[cfg(windows)]
    #[test]
    fn real_program_files_passes_and_user_dir_is_rejected_by_win_security() {
        if let Some(pf) =
            std::env::var_os("ProgramW6432").or_else(|| std::env::var_os("ProgramFiles"))
        {
            let pf_path = PathBuf::from(pf);
            if pf_path.is_dir() {
                win_security::verify_pf_root_readonly(&pf_path)
                    .expect("real Windows ProgramFiles root must pass PF security check (including TrustedInstaller)");
            }
        }
        let user_dir = std::env::temp_dir().join(format!(
            "mh-win-sec-untrusted-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        std::fs::create_dir_all(&user_dir).unwrap();
        if !personal_system::is_process_elevated() {
            assert!(
                win_security::verify_pf_root_readonly(&user_dir).is_err(),
                "unprivileged user temp directory must be rejected by PF security check"
            );
        }
        let _ = std::fs::remove_dir_all(&user_dir);
    }

    #[test]
    fn resolve_personal_machine_id_guards_against_inherited_none_temp_secondary() {
        use base64::Engine as _;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");

        let mut existing = mk_cfg("https://mh.example", "tid-other", "aid-other", "my-box");
        existing.machine_id = "mid-shared-inherited".into();
        existing.orgs.push(crate::config::OrgEntry {
            label: "temp-same-org".into(),
            server_url: "https://mh.example".into(),
            ws_url: None,
            agent_token: "tok-temp".into(),
            agent_id: "aid-temp-sec".into(),
            tenant_id: "tid-target".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10810),
            machine_id: None, // inherits existing.machine_id on the server!
        });
        let sys_markers = device_invite::parse_markers_strict(
            r#"{"enrollments":{"aid-temp-sec":{"access_until_ms":4102444800000,"inviter":"Prof"}}}"#,
        )
        .unwrap();

        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(r#"{"tenant_id":"tid-target"}"#);
        let tok = format!("hdr.{payload}.sig");

        let (mid, existing_id) = resolve_personal_machine_id_and_identity(
            &target,
            "https://mh.example",
            &tok,
            Some(&existing),
            &sys_markers,
            None,
            &BTreeMap::new(),
        );
        assert!(existing_id.is_none());
        assert_ne!(
            mid, "mid-shared-inherited",
            "must NOT reuse machine_id inherited by a same-org temporary secondary (machine_id = None)"
        );
    }

    #[test]
    fn replace_true_retires_per_user_personal_primary_and_clears_org_scoped_fields() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");

        let mut sys_cfg = mk_cfg("https://mh.example", "tid-old", "aid-sys-old", "my-box");
        sys_cfg.overlay_exit_node = Some("old-exit-peer".into());
        sys_cfg.name_sync = Some(crate::config::DeviceNameJournal {
            server_url: sys_cfg.server_url.clone(),
            tenant_id: sys_cfg.tenant_id.clone(),
            agent_id: sys_cfg.agent_id.clone(),
            revision: Some("5".into()),
            canonical_name: Some("my-box".into()),
            error: None,
            pending: None,
        });
        crate::config::save(&target, &sys_cfg).unwrap();

        // Per-user config holds an older personal primary + a temporary secondary invite.
        let mut user_cfg = mk_cfg("https://mh.example", "tid-old-user", "aid-user-old", "my-box");
        user_cfg.orgs.push(crate::config::OrgEntry {
            label: "lab-invite".into(),
            server_url: "https://mh.example".into(),
            ws_url: None,
            agent_token: "tok-temp".into(),
            agent_id: "aid-temp".into(),
            tenant_id: "tid-temp".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10820),
            machine_id: Some("mid-temp".into()),
        });
        let seed_markers = device_invite::parse_markers_strict(
            r#"{"enrollments":{"aid-temp":{"access_until_ms":4102444800000,"inviter":"Prof"}}}"#,
        )
        .unwrap();

        let fresh = mk_cfg("https://mh.example", "tid-new", "aid-new", "my-box");
        let combined = fold_seeded_user_config(
            &target,
            Some(sys_cfg),
            Some(user_cfg),
            &seed_markers,
            &fresh,
            true,
        )
        .unwrap();
        let (merged, outcome) =
            merge_and_promote_personal_enrollment(&target, combined, fresh, true).unwrap();

        assert_eq!(outcome, crate::enrollment::EnrollOutcome::ReplacedPrimary);
        assert_eq!(merged.agent_id, "aid-new");
        assert_eq!(merged.tenant_id, "tid-new");
        assert!(merged.name_sync.is_none());
        assert!(merged.overlay_exit_node.is_none());
        assert_eq!(
            merged.orgs.len(),
            1,
            "only the temporary invitation should remain in [[orgs]]; old personal primary must be retired: {:?}",
            merged.orgs.iter().map(|o| &o.agent_id).collect::<Vec<_>>()
        );
        assert_eq!(merged.orgs[0].agent_id, "aid-temp");
    }

    #[test]
    fn personal_enrollment_from_standby_system_config_becomes_primary() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");

        let mut standby = mk_cfg("https://mh.example", "tid-old", "aid-old", "my-box");
        standby.protected = true;
        standby.clear_for_standby();
        assert!(standby.is_standby());
        crate::config::save_without_prev(&target, &standby).unwrap();

        let fresh = mk_cfg("https://mh.example", "tid-fresh", "aid-fresh", "my-box");
        let (merged, _outcome) =
            merge_and_promote_personal_enrollment(&target, Some(standby), fresh, false).unwrap();

        assert!(!merged.is_standby());
        assert_eq!(merged.agent_id, "aid-fresh");
        assert_eq!(merged.tenant_id, "tid-fresh");
        assert!(merged.orgs.is_empty());
        assert!(merged.protected, "machine-local protection must survive standby->enrolled");
        assert!(merged.overlay_enabled);
    }

    #[test]
    fn validate_locked_system_config_transition_rejects_disappearance_and_concurrent_change() {
        let p = Path::new("/etc/meshharbor/config.toml");

        let sys_a = mk_cfg("https://mh.example", "tid-a", "aid-a", "box");
        let mut sys_b = sys_a.clone();
        sys_b.agent_token = "tok-rotated-concurrent".into();

        let mut guest = mk_cfg("https://mh.example", "tid-guest", "aid-guest", "box");
        guest.guest_enrollment = true;

        let mut standby = mk_cfg("https://mh.example", "tid-old", "aid-old", "box");
        standby.clear_for_standby();

        // Absent -> Guest auto-enroll during elevated sign-in is allowed.
        assert!(validate_locked_system_config_transition(p, None, Some(&guest)).is_ok());
        // Absent -> concurrent real enrollment is refused.
        assert!(validate_locked_system_config_transition(p, None, Some(&sys_a)).is_err());

        // Present -> disappeared unexpectedly is refused.
        let snap_a = (false, sys_a.primary_identity_snapshot());
        assert!(validate_locked_system_config_transition(p, Some(&snap_a), None).is_err());
        // Present -> generation/token changed concurrently is refused.
        assert!(validate_locked_system_config_transition(p, Some(&snap_a), Some(&sys_b)).is_err());
        // Present -> unchanged succeeds.
        assert!(validate_locked_system_config_transition(p, Some(&snap_a), Some(&sys_a)).is_ok());

        // Guest -> standby is allowed; Guest -> concurrent real account is refused.
        let snap_guest = (true, guest.primary_identity_snapshot());
        assert!(
            validate_locked_system_config_transition(p, Some(&snap_guest), Some(&standby)).is_ok()
        );
        assert!(
            validate_locked_system_config_transition(p, Some(&snap_guest), Some(&sys_a)).is_err()
        );
    }

    #[test]
    fn collect_orphan_guests_for_system_enroll_detects_cross_server_and_dedups_seed_guest() {
        let mut sys_guest = mk_cfg("https://old.example/", "tid-g1", "aid-g1", "box");
        sys_guest.machine_id = "mid-same".into();
        sys_guest.agent_token = "tok-g1".into();
        sys_guest.guest_enrollment = true;

        // Identical guest duplicated in per-user seed (without trailing slash).
        let mut seed_dup = sys_guest.clone();
        seed_dup.server_url = "https://old.example".into();

        // Distinct per-user guest with different machine_id on the SAME new server.
        let mut seed_other = mk_cfg("https://new.example", "tid-g2", "aid-g2", "box");
        seed_other.machine_id = "mid-user-only".into();
        seed_other.agent_token = "tok-g2".into();
        seed_other.guest_enrollment = true;

        let mut fresh = mk_cfg("https://new.example", "tid-user", "aid-user", "box");
        fresh.machine_id = "mid-same".into();

        // Cross-server Guest (same machine_id) is caught and deduped against seed.
        let duped =
            collect_orphan_guests_for_system_enroll(Some(&sys_guest), Some(&seed_dup), &fresh);
        assert_eq!(duped.len(), 1);
        assert_eq!(duped[0].1, "tok-g1");

        // Both cross-server system Guest and distinct-machine_id seed Guest are returned.
        let both =
            collect_orphan_guests_for_system_enroll(Some(&sys_guest), Some(&seed_other), &fresh);
        assert_eq!(both.len(), 2);
        assert_eq!(both[0].1, "tok-g1");
        assert_eq!(both[1].1, "tok-g2");

        // Same-server + same-machine_id Guest is auto-retired by server (not returned).
        let mut same_srv_guest = sys_guest.clone();
        same_srv_guest.server_url = "https://new.example/".into();
        let none = collect_orphan_guests_for_system_enroll(Some(&same_srv_guest), None, &fresh);
        assert!(none.is_empty());
    }
}
