// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Fleet RPC — the agent-side execution engine.
//!
//! Runs ONE bounded shell command on behalf of a `rc:rpc.exec` frame the
//! server has already gated (org kill-switch, caller permission, the device's
//! `ExecPolicy`) and answers with a `rc:rpc.result`.
//!
//! ## What this module is responsible for
//!
//! The server owns *who may ask*. This module owns *what actually happens on
//! the box*, which is four things the server cannot enforce from a distance:
//!
//! * **Gate 4** — the agent's own `exec_enabled` config key. A device owner
//!   can refuse execution even when the server says yes, and that refusal
//!   survives a compromised control plane. Checked by the caller in
//!   `signaling.rs` before we are reached.
//! * **Bounds** — wall-clock timeout, a combined stdout+stderr ceiling, and a
//!   concurrency cap. Re-enforced here rather than trusted from the wire, so
//!   a forged or replayed frame can't ask for an unbounded run.
//! * **Redaction** — output is swept for the agent token, `Bearer …` headers
//!   and JWT-shaped strings BEFORE it leaves the host. Command output is
//!   persisted in `exec_audit`, so a secret a command happens to echo would
//!   otherwise outlive the session by 90 days.
//! * **Process-tree kill** — a timeout or cancel must not leave orphans. On
//!   Windows that's `taskkill /T /F`; on Unix the child leads its own process
//!   group and we signal the group.
//!
//! ## Injection
//!
//! The command is passed as a SINGLE argv element to the shell
//! (`pwsh -Command <cmd>`, `bash -c <cmd>`). There is no string concatenation
//! at the spawn boundary, so nothing the caller writes can escape into the
//! agent's own argv — the shell then interprets it, which is the whole point
//! of the feature.
//!
//! ## Privilege
//!
//! Under systemd the daemon runs as root, and commands inherit that. On
//! Windows they inherit the console-session WORKER's identity, because the
//! worker holds the agent socket: the signed-in user on an attended install
//! (their elevated token if they are an admin), SYSTEM in SystemContext mode.
//! FR-94 (#2035) makes SYSTEM the default. Root/SYSTEM is the intent and it is
//! deliberate — `Get-NetFirewallRule`, `netsh`, route tables and service state
//! are exactly what remote diagnosis needs — and is surfaced in the admin UI's
//! opt-in copy rather than hidden.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, Semaphore, oneshot};
use tracing::{info, warn};

use meshharbor_remote_control::models::{
    ExecContainmentStatus, ExecOutputDrainStatus, ExecProcessOutcome, exec_limits,
};

/// Bounded final pipe drain timeout (`2,000 ms`) after the tracked child exits
/// or cancellation/timeout fires. Prevents hanging forever when an escaped
/// background descendant inherits stdout or stderr pipe descriptors.
pub const FINAL_OUTPUT_DRAIN_TIMEOUT: std::time::Duration =
    std::time::Duration::from_millis(2_000);

/// Seven-day tombstone retention window for node-side `attempt_id` dedup.
pub const ATTEMPT_TOMBSTONE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Maximum redelivery age (`24h`) accepted for a fresh attempt before returning
/// standardized `RequestExpired`.
pub const ATTEMPT_MAX_REDELIVERY_AGE_MS: u64 = 24 * 60 * 60 * 1_000;

/// Maximum tracked attempt tombstones before FIFO capacity eviction advances
/// `dedup_evicted_cutoff_unix_ms`.
const MAX_ATTEMPT_TOMBSTONES: usize = 2_048;

/// Bytes for a command's stdin, in order; dropping the sender is end-of-input.
/// MeshHarbor SSH feeds a client's stdin through this. Fleet RPC passes none, so
/// its commands keep reading NUL / `/dev/null` exactly as before.
pub type StdinFeed = tokio::sync::mpsc::Receiver<Vec<u8>>;

// ─── Streaming (FR-89) ──────────────────────────────────────────────────────
//
// MeshHarbor SSH's `ssh <node> 'cmd'` wants a command's output AS IT IS PRODUCED,
// with no ceiling: `cat bigfile`, `tar c`, `journalctl -f`. Fleet RPC wants
// the opposite — one bounded answer it can persist. Both go through the same
// spawn, identity model, concurrency cap, redaction and tree kill; only the
// shape of the output differs, which is why the output mode is ONE enum on
// the shared spawn path rather than a second engine.

/// Which of a command's two output streams a chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutStream {
    Stdout,
    Stderr,
}

/// Tagged output chunk carrying an independent monotonic byte offset per stream
/// (`stdout` vs `stderr`) so streams are never inseparably conflated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TaggedOutputChunk {
    pub stream: OutStream,
    pub stream_offset: u64,
    pub data: Vec<u8>,
}

/// One piece of a streamed command's output, redacted. Chunks of ONE stream
/// arrive in the order the command wrote them; the two streams interleave in
/// the order they were read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub stream: OutStream,
    pub bytes: Vec<u8>,
}

/// Where a streamed run's output goes. BOUNDED on purpose: a consumer that
/// stops taking chunks stops the command — the readers stop reading, the OS
/// pipe fills, the child blocks on `write` — instead of growing the daemon's
/// memory. See [`ExecEngine::run_streamed`].
pub type ChunkSink = tokio::sync::mpsc::Sender<Chunk>;

/// What a streamed run reports once the command is gone. Its output went to
/// the sink; nothing of it is retained here.
#[derive(Debug, Clone, Default)]
pub struct StreamedOutcome {
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    /// Bytes handed to the sink, both streams, after redaction.
    pub bytes: u64,
    /// Set when the command never ran, or was cancelled.
    pub error: Option<String>,
}

impl StreamedOutcome {
    fn failed(error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            ..Default::default()
        }
    }
}

/// FR-139 — inputs to the shared device-side command admission gate
/// ([`admit`]), called by both the online control-WS handler (`signaling.rs`)
/// and the offline P2P control plane (`p2pctl.rs`).
pub struct ExecAdmitInput {
    pub request_id: String,
    pub shell: String,
    pub command: String,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    pub cwd: Option<String>,
    pub caller: String,
    pub consent_mode: Option<meshharbor_remote_control::models::ConsentMode>,
    pub via_service: bool,
    /// `true` on the live control-WS leg; `false` on the offline P2P leg
    /// (Windows SYSTEM-service claims require the server).
    pub allow_via_service: bool,
    pub run_as: Option<String>,
    pub two_factor_code: Option<String>,
    /// Label shown on multi-org consent prompts (empty on single-org hosts).
    pub prompt_org_label: String,
    /// Server-attested superadmin override (Rule 8). Honored ONLY on the online
    /// control WS (`allow_via_service == true`) when `!protected`.
    pub superadmin_override: bool,
    /// Local FR-127 hardware/kiosk lockdown flag (`cfg.protected`). Never bypassed.
    pub protected: bool,
}

/// Services consulted by [`admit`] (live gate-4 flag, consent broker, native
/// prompt indicator).
pub struct ExecAdmitServices<'a> {
    pub remote_cfg: &'a crate::remote_config::RemoteConfigServices,
    pub consent_broker: &'a crate::consent::ConsentBroker,
    pub indicator: &'a crate::indicator::ViewerIndicator,
}

/// An execution request that cleared all device-side gates (except the human
/// consent decision, which the caller awaits on `consent_broker` with
/// `consent_mode`).
pub struct AdmittedExec {
    pub req: ExecRequest,
    pub consent_mode: crate::consent::Mode,
    pub via_service: bool,
}

/// Shared device-side admission gate for remote command execution.
///
/// Enforces in order:
/// 1. `via_service` platform & online-only availability
/// 2. `run_as` parsing (unknown words refused fail-closed)
/// 3. Live Gate 4 (`remote_cfg.exec_enabled()`)
/// 4. FR-129 two-factor verification
/// 5. Consent floor (`strictest_of(directive, consent_broker.mode())`) and
///    prompt presentation when prompting is required
pub fn admit(input: ExecAdmitInput, svc: &ExecAdmitServices<'_>) -> Result<AdmittedExec, String> {
    let ExecAdmitInput {
        request_id,
        shell,
        command,
        timeout_ms,
        max_output_bytes,
        cwd,
        caller,
        consent_mode,
        via_service,
        allow_via_service,
        run_as,
        two_factor_code,
        prompt_org_label,
        superadmin_override,
        protected,
    } = input;

    if superadmin_override && protected {
        warn!(
            %request_id, %caller,
            "rc:rpc.exec refused — device is protected (FR-127)"
        );
        return Err(
            "this device is protected and refuses superadmin override".to_string(),
        );
    }
    let effective_override = superadmin_override && allow_via_service && !protected;

    // FR-94 — a command meant for the SYSTEM service.
    if via_service && !cfg!(windows) {
        warn!(
            %request_id, %caller,
            "rc:rpc.exec via the SYSTEM service refused — not a Windows device"
        );
        return Err(
            "this device cannot run commands through its SYSTEM service \
             (update the agent)"
                .to_string(),
        );
    }
    if via_service && !allow_via_service {
        warn!(
            %request_id, %caller,
            "rc:rpc.exec via the SYSTEM service refused — offline path cannot claim from server"
        );
        return Err(
            "commands requiring the Windows SYSTEM service cannot run while offline".to_string(),
        );
    }

    // FR-97 P5a — who runs it: unknown words refused fail-closed.
    let run_as = match run_as.as_deref().map(crate::exec_service::run_as_of) {
        None => RunAs::Daemon,
        Some(Ok((who, _))) => who,
        Some(Err(why)) => {
            warn!(%request_id, %caller, %why, "rc:rpc.exec refused — unknown run_as");
            return Err(why);
        }
    };

    // Gate 4, read LIVE (docs/remote-config.md).
    if !effective_override && !svc.remote_cfg.exec_enabled() {
        warn!(
            %request_id, %caller,
            "rc:rpc.exec refused — exec_enabled is off on this device"
        );
        return Err("remote execution is disabled on this device \
             (`mh config set exec_enabled true` to allow it)"
            .to_string());
    }

    // FR-129 — two-factor, checked after gate 4 and before consent prompt.
    if !effective_override
        && let Err(r) = meshharbor_node_core::two_factor::check(two_factor_code.as_deref())
    {
        warn!(%request_id, %caller, reason = r.wire(), "rc:rpc.exec refused — two-factor");
        return Err(format!("{}: {}", r.wire(), r.message()));
    }

    // Absent directive ⇒ prompt. Fail-safe for a gate that grants root.
    let effective_consent = if effective_override {
        crate::consent::Mode::AutoGrant
    } else {
        let auto = matches!(
            consent_mode,
            Some(meshharbor_remote_control::models::ConsentMode::Auto)
        );
        let directive = if auto {
            crate::consent::Mode::AutoGrant
        } else {
            crate::consent::Mode::Prompt {
                timeout: crate::consent::DEFAULT_PROMPT_TIMEOUT,
            }
        };
        crate::consent::strictest_of(
            Some(directive),
            svc.consent_broker.mode(),
            crate::consent::DEFAULT_PROMPT_TIMEOUT,
        )
    };

    if matches!(effective_consent, crate::consent::Mode::Prompt { .. }) {
        let shown = redactor().apply(&command);
        let detail: String = shown.chars().take(512).collect();
        let view = crate::indicator::PromptView {
            session_hex: request_id.clone(),
            title: "Command execution request".into(),
            lead: format!("{caller} wants to run a command on this device."),
            detail: detail.clone(),
            permissions: String::new(),
            org: prompt_org_label.clone(),
            expires_at: std::time::Instant::now() + crate::consent::DEFAULT_PROMPT_TIMEOUT,
        };
        let native = svc.indicator.show_prompt(view.clone());
        let prompt = crate::consent::PendingPrompt {
            kind: crate::consent::PromptKind::Exec,
            asked_by: &caller,
            permissions: String::new(),
            detail,
            org: prompt_org_label,
            timeout: crate::consent::DEFAULT_PROMPT_TIMEOUT,
            surface: if native {
                crate::consent::PromptSurface::Native
            } else {
                crate::consent::PromptSurface::Companion
            },
        };
        if let Err(e) = svc.consent_broker.write_prompt(&request_id, &prompt) {
            tracing::warn!(%request_id, %e, native, "could not write the .pending consent marker for this command");
        }
        if !native && tokio::runtime::Handle::try_current().is_ok() {
            let ind = svc.indicator.clone();
            tokio::spawn(async move {
                if !crate::companion::ensure_running().await {
                    ind.show_notification_prompt(view).await;
                }
            });
        }
    }

    Ok(AdmittedExec {
        req: ExecRequest {
            request_id,
            shell,
            command,
            timeout_ms,
            max_output_bytes,
            cwd,
            caller,
            run_as,
            start_in_home: false,
            ..Default::default()
        },
        consent_mode: effective_consent,
        via_service,
    })
}

#[cfg(test)]
mod fr139_exec_admit_tests {
    use super::*;

    fn mk_input(
        via_service: bool,
        allow_via_service: bool,
        run_as: Option<&str>,
    ) -> ExecAdmitInput {
        ExecAdmitInput {
            request_id: "req-1".into(),
            shell: "sh".into(),
            command: "echo hi".into(),
            timeout_ms: 5_000,
            max_output_bytes: 1024,
            cwd: None,
            caller: "operator (via peer)".into(),
            consent_mode: Some(meshharbor_remote_control::models::ConsentMode::Auto),
            via_service,
            allow_via_service,
            run_as: run_as.map(str::to_string),
            two_factor_code: None,
            prompt_org_label: String::new(),
            superadmin_override: false,
            protected: false,
        }
    }

    #[test]
    fn superadmin_override_bypasses_local_exec_off_and_prompt_but_never_protected_or_offline() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let disabled_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path,
            Arc::new(tokio::sync::Mutex::new(())),
            false,
            false,
        );
        let broker_prompt = crate::consent::ConsentBroker::new(
            crate::consent::Mode::Prompt {
                timeout: crate::consent::DEFAULT_PROMPT_TIMEOUT,
            },
            dir.path().to_path_buf(),
        )
        .unwrap();
        let indicator = crate::indicator::ViewerIndicator::disabled();
        let svc = ExecAdmitServices {
            remote_cfg: &disabled_cfg,
            consent_broker: &broker_prompt,
            indicator: &indicator,
        };

        // 1. Server WS (`allow_via_service=true`) + `superadmin_override=true` + `!protected`:
        //    bypasses `exec_enabled=false` and `consent_broker=Prompt` -> `AutoGrant`.
        let mut ok_in = mk_input(false, true, None);
        ok_in.superadmin_override = true;
        let admitted = admit(ok_in, &svc).expect("superadmin_override must bypass exec_enabled=false");
        assert!(matches!(admitted.consent_mode, crate::consent::Mode::AutoGrant));

        // 2. `protected=true` MUST fail closed even with `superadmin_override=true`.
        let mut prot_in = mk_input(false, true, None);
        prot_in.superadmin_override = true;
        prot_in.protected = true;
        let err = admit(prot_in, &svc).err().expect("protected must fail closed");
        assert!(err.contains("protected"), "{err}");

        // 3. Offline P2P (`allow_via_service=false`) MUST NOT honor `superadmin_override=true`.
        let mut p2p_in = mk_input(false, false, None);
        p2p_in.superadmin_override = true;
        assert!(admit(p2p_in, &svc).is_err());
    }

    #[test]
    fn fr139_exec_admit_enforces_exec_enabled_run_as_via_service_and_consent_floor() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let disabled_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path.clone(),
            Arc::new(tokio::sync::Mutex::new(())),
            false,
            false,
        );
        let enabled_cfg = crate::remote_config::RemoteConfigServices::new(
            cfg_path,
            Arc::new(tokio::sync::Mutex::new(())),
            true,
            false,
        );
        let broker_prompt = crate::consent::ConsentBroker::new(
            crate::consent::Mode::Prompt {
                timeout: crate::consent::DEFAULT_PROMPT_TIMEOUT,
            },
            dir.path().to_path_buf(),
        )
        .unwrap();
        let broker_auto = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let indicator = crate::indicator::ViewerIndicator::disabled();

        // 1. Gate 4 off -> refused.
        let err = admit(
            mk_input(false, false, None),
            &ExecAdmitServices {
                remote_cfg: &disabled_cfg,
                consent_broker: &broker_auto,
                indicator: &indicator,
            },
        )
        .err()
        .expect("exec_enabled=false must refuse");
        assert!(err.contains("remote execution is disabled"));

        // 2. Offline via_service -> refused fail-closed.
        assert!(
            admit(
                mk_input(true, false, None),
                &ExecAdmitServices {
                    remote_cfg: &enabled_cfg,
                    consent_broker: &broker_auto,
                    indicator: &indicator,
                },
            )
            .is_err()
        );

        // 3. Unknown run_as -> refused fail-closed.
        assert!(
            admit(
                mk_input(false, false, Some("bogus_identity")),
                &ExecAdmitServices {
                    remote_cfg: &enabled_cfg,
                    consent_broker: &broker_auto,
                    indicator: &indicator,
                },
            )
            .is_err()
        );

        // 4. Device auto_grant_session=false (Prompt floor) overrides Auto directive.
        let admitted = admit(
            mk_input(false, false, None),
            &ExecAdmitServices {
                remote_cfg: &enabled_cfg,
                consent_broker: &broker_prompt,
                indicator: &indicator,
            },
        )
        .expect("valid request admitted");
        assert!(matches!(
            admitted.consent_mode,
            crate::consent::Mode::Prompt { .. }
        ));
    }
}

/// One execution request, already clamped by the server and re-clamped here.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub request_id: String,
    /// Optional unified durable fleet exec `attempt_id`.
    pub attempt_id: Option<String>,
    /// `pwsh` | `powershell` | `cmd` | `bash` | `sh`, or empty for the host
    /// default.
    pub shell: String,
    pub command: String,
    /// Optional direct-exec `(program, args)` vector for `argv` execution mode
    /// (zero shell interpretation).
    pub argv: Option<(String, Vec<String>)>,
    /// Optional validated environment variable bindings (`shell_typed` / `argv`).
    pub env: std::collections::BTreeMap<String, String>,
    /// Transient runtime secret literals added to the per-run redactor so echoed
    /// secret parameters are always scrubbed before leaving the host.
    pub secret_values: Vec<String>,
    /// If true, this attempt was cancelled before start and MUST refuse to spawn.
    pub cancel_tombstone: bool,
    /// Whether this attempt requires secret material to spawn.
    pub requires_secrets: bool,
    /// Whether required secret material is present and unexpired at spawn time.
    pub secrets_available: bool,
    pub timeout_ms: u64,
    pub max_output_bytes: u64,
    pub cwd: Option<String>,
    /// Display name of the acting principal, for the local log.
    pub caller: String,
    /// Which local account to run as.
    ///
    /// Fleet RPC leaves this [`RunAs::Daemon`] — its whole purpose is
    /// privileged diagnostics — unless the device's policy names the person
    /// at the screen, which the frame's `run_as` says (FR-97 P5a, Linux and
    /// macOS). MeshHarbor SSH sets it from the device's policy.
    #[allow(dead_code)]
    pub run_as: RunAs,
    /// FR-97 P5b — with no [`Self::cwd`], start in the account's home, as
    /// sshd starts a session. MeshHarbor SSH's exec channel sets it; Fleet RPC
    /// never does, so its commands start where they always have. Only a
    /// person's identity has a home to start in ([`apply_run_as_at_home`]).
    pub start_in_home: bool,
}

impl Default for ExecRequest {
    fn default() -> Self {
        Self {
            request_id: String::new(),
            attempt_id: None,
            shell: String::new(),
            command: String::new(),
            argv: None,
            env: std::collections::BTreeMap::new(),
            secret_values: Vec::new(),
            cancel_tombstone: false,
            requires_secrets: false,
            secrets_available: true,
            timeout_ms: 0,
            max_output_bytes: 0,
            cwd: None,
            caller: String::new(),
            run_as: RunAs::Daemon,
            start_in_home: false,
        }
    }
}

/// What came back. Mirrors `ClientMsg::RpcResult` one-for-one.
#[derive(Debug, Clone, Default)]
pub struct ExecOutcome {
    pub exit_code: Option<i32>,
    /// `stdout_bytes`, decoded for the JSON wire (fleet RPC, LocalAPI), which
    /// carries text. Lossy: a byte that is not UTF-8 becomes U+FFFD here.
    pub stdout: String,
    pub stderr: String,
    /// The output as the command wrote it, redacted the same way. A byte
    /// stream (MeshHarbor SSH) sends THESE: decoding first turned a binary file
    /// fetched with `ssh <node> cat f > f` into U+FFFD soup (2026-10-06).
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub truncated: bool,
    pub duration_ms: u64,
    /// Set when the command never ran, timed out, or was cancelled.
    pub error: Option<String>,
    /// Explicit process outcome classification.
    pub process_outcome: ExecProcessOutcome,
    /// Process-tree containment guarantee reported by the runner.
    pub containment_status: ExecContainmentStatus,
    /// Final bounded pipe drain status after exit/cancellation.
    pub output_drain_status: ExecOutputDrainStatus,
    /// Exact stdout bytes drained past the capture cap.
    pub truncated_stdout_bytes: u64,
    /// Exact stderr bytes drained past the capture cap.
    pub truncated_stderr_bytes: u64,
    /// Tagged `stdout`/`stderr` chunks with independent monotonic offsets.
    pub output_chunks: Vec<TaggedOutputChunk>,
}

impl ExecOutcome {
    /// A refusal / failure that never reached a process.
    pub(crate) fn failed(error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            process_outcome: ExecProcessOutcome::Unknown,
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            ..Default::default()
        }
    }

    /// Explicit pre-spawn refusal for a tombstoned cancellation.
    pub fn cancelled_before_start() -> Self {
        Self {
            error: Some("attempt cancelled before start".into()),
            process_outcome: ExecProcessOutcome::CancelledBeforeStart,
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            ..Default::default()
        }
    }

    /// Explicit pre-spawn refusal when required secrets are missing or expired.
    pub fn secret_expired() -> Self {
        Self {
            error: Some("attempt secret material expired or unavailable".into()),
            process_outcome: ExecProcessOutcome::SecretExpired,
            containment_status: ExecContainmentStatus::ConfirmedClean,
            output_drain_status: ExecOutputDrainStatus::Complete,
            ..Default::default()
        }
    }

    /// SHA-256 over the full redacted output, so a truncated audit sample can
    /// still be tied to what actually ran.
    ///
    /// The streams are domain-separated: without the `\0`, `("one", "two")`
    /// and `("onetwo", "")` would hash identically, and two materially
    /// different runs would be indistinguishable in the audit log.
    pub fn output_sha256(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.stdout.as_bytes());
        h.update([0u8]);
        h.update(self.stderr.as_bytes());
        hex::encode(h.finalize())
    }

    /// Combined output size in bytes.
    pub fn output_bytes(&self) -> u64 {
        (self.stdout.len() + self.stderr.len()) as u64
    }
}

/// Masks secrets out of command output before it leaves the host.
///
/// Deliberately dependency-free (no `regex` in a binary that ships to the
/// fleet) and deliberately over-eager: a false positive costs a reader some
/// context, a false negative persists a credential for 90 days.
#[derive(Clone, Default)]
pub struct Redactor {
    /// Literal secrets known to this process — the agent token(s).
    literals: Vec<String>,
}

/// What a masked span is replaced with.
const MASK: &str = "[redacted]";
/// Shortest literal we'll mask. Below this, matches are noise rather than
/// secrets and blanking them would shred ordinary output.
const MIN_LITERAL_LEN: usize = 8;

impl Redactor {
    pub fn new(literals: impl IntoIterator<Item = String>) -> Self {
        Self {
            literals: literals
                .into_iter()
                .filter(|s| s.len() >= MIN_LITERAL_LEN)
                .collect(),
        }
    }

    /// Return a cloned redactor augmented with EVERY accepted nonempty
    /// per-attempt secret parameter literal (including `< 4` bytes, `P2 #7`),
    /// sorted longest-first so shorter secrets never split longer matches.
    pub fn with_attempt_secrets(&self, extra: &[String]) -> Self {
        if extra.is_empty() {
            return self.clone();
        }
        let mut literals = self.literals.clone();
        for s in extra {
            if !s.is_empty() && !literals.contains(s) {
                literals.push(s.clone());
            }
        }
        literals.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        Self { literals }
    }

    pub fn apply(&self, input: &str) -> String {
        let after_lit = self.mask_literals_cow(input);
        mask_patterns_cow(&after_lit).into_owned()
    }

    /// Fast byte-level check: whether ANY registered literal appears as a raw
    /// byte substring in `data`. Zero false negatives because every literal is
    /// valid UTF-8 and every valid UTF-8 run of `data` is a contiguous subslice.
    #[inline]
    fn contains_any_literal(&self, data: &[u8]) -> bool {
        self.literals
            .iter()
            .any(|lit| bytes_contains(data, lit.as_bytes()))
    }

    /// The literal pass alone: every registered secret, replaced.
    fn mask_literals(&self, input: &str) -> String {
        self.mask_literals_cow(input).into_owned()
    }

    fn mask_literals_cow<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
        if !self.contains_any_literal(input.as_bytes()) {
            return std::borrow::Cow::Borrowed(input);
        }
        let mut ordered: Vec<&str> = self
            .literals
            .iter()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let mut out = input.to_string();
        for lit in ordered {
            if out.contains(lit) {
                out = out.replace(lit, MASK);
            }
        }
        std::borrow::Cow::Owned(out)
    }

    /// [`Self::apply`] over raw output: each valid UTF-8 run is redacted as
    /// text and every other byte passes through untouched, so text is masked
    /// exactly as `apply` masks it and binary output stays byte-exact. A
    /// secret is ASCII, so it can never straddle a byte that is not UTF-8.
    pub fn apply_bytes(&self, input: &[u8]) -> Vec<u8> {
        if !self.contains_any_literal(input)
            && !contains_bearer_prefix(input)
            && !contains_jwt_shaped(input)
        {
            return input.to_vec();
        }
        map_utf8_runs(input, |s| self.apply(s))
    }

    /// Owned-buffer variant of [`Self::apply_bytes`]: passes clean chunks
    /// through with zero allocations and zero copies.
    fn apply_owned(&self, buf: Vec<u8>) -> Vec<u8> {
        if !self.contains_any_literal(&buf)
            && !contains_bearer_prefix(&buf)
            && !contains_jwt_shaped(&buf)
        {
            return buf;
        }
        map_utf8_runs(&buf, |s| self.apply(s))
    }
}

/// The two pattern masks, in the order [`Redactor::apply`] runs them.
fn mask_patterns(input: &str) -> String {
    mask_patterns_cow(input).into_owned()
}

fn mask_patterns_cow(input: &str) -> std::borrow::Cow<'_, str> {
    let after_bearer = mask_bearer_cow(input);
    match after_bearer {
        std::borrow::Cow::Borrowed(s) => mask_jwt_shaped_cow(s),
        std::borrow::Cow::Owned(s) => match mask_jwt_shaped_cow(&s) {
            std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Owned(s),
            std::borrow::Cow::Owned(masked) => std::borrow::Cow::Owned(masked),
        },
    }
}

/// [`mask_patterns`] over raw bytes — see [`Redactor::apply_bytes`].
fn mask_patterns_bytes(input: &[u8]) -> Vec<u8> {
    if !contains_bearer_prefix(input) && !contains_jwt_shaped(input) {
        return input.to_vec();
    }
    map_utf8_runs(input, mask_patterns)
}

/// Owned-buffer variant of [`mask_patterns_bytes`]: returns `buf` untouched
/// with zero allocations when the conservative byte pre-scan proves neither
/// Bearer nor JWT patterns can match.
fn mask_patterns_owned(buf: Vec<u8>) -> Vec<u8> {
    if !contains_bearer_prefix(&buf) && !contains_jwt_shaped(&buf) {
        return buf;
    }
    map_utf8_runs(&buf, mask_patterns)
}

/// Fast byte-slice substring check leveraging SIMD-vectorized first-byte search.
fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return true;
    };
    if haystack.len() < needle.len() {
        return false;
    }
    let mut start = 0;
    let limit = haystack.len() - needle.len();
    while start <= limit {
        let Some(off) = haystack[start..=limit].iter().position(|&b| b == first) else {
            return false;
        };
        let pos = start + off;
        if haystack[pos + 1..pos + needle.len()] == *rest {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Fast conservative byte-level check: returns `true` iff `data` contains ASCII
/// case-insensitive `"bearer "` (the sole trigger of `mask_bearer`).
fn contains_bearer_prefix(data: &[u8]) -> bool {
    if data.len() < BEARER.len() {
        return false;
    }
    let mut i = 0;
    let limit = data.len() - BEARER.len();
    while i <= limit {
        let Some(off) = data[i..=limit].iter().position(|&b| (b | 0x20) == b'b') else {
            return false;
        };
        let pos = i + off;
        if data[pos..pos + BEARER.len()].eq_ignore_ascii_case(BEARER) {
            return true;
        }
        i = pos + 1;
    }
    false
}

#[inline]
fn is_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Exact byte-level check: returns `true` iff `data` contains a JWT-shaped
/// `<8+ b64url>.<8+ b64url>.<8+ b64url>` run. Because every byte in a JWT shape
/// is 1-byte ASCII (`< 0x80`), it can never span or be obscured by invalid
/// UTF-8 sequences, so this scan has zero false negatives and zero false positives.
fn contains_jwt_shaped(data: &[u8]) -> bool {
    const MIN_SEG: usize = 8;
    let len = data.len();
    if len < MIN_SEG * 3 + 2 {
        return false;
    }
    let mut i = MIN_SEG;
    while i + MIN_SEG * 2 + 1 < len {
        if data[i] != b'.' {
            i += 1;
            continue;
        }
        let mut back = 0;
        while back < MIN_SEG && is_b64_byte(data[i - 1 - back]) {
            back += 1;
        }
        if back < MIN_SEG {
            i += 1;
            continue;
        }
        let seg2_start = i + 1;
        let mut seg2_end = seg2_start;
        while seg2_end < len && is_b64_byte(data[seg2_end]) {
            seg2_end += 1;
        }
        if seg2_end - seg2_start >= MIN_SEG && seg2_end < len && data[seg2_end] == b'.' {
            let seg3_start = seg2_end + 1;
            if seg3_start + MIN_SEG <= len
                && data[seg3_start..seg3_start + MIN_SEG]
                    .iter()
                    .all(|&b| is_b64_byte(b))
            {
                return true;
            }
        }
        // Every byte in (i, seg2_end) satisfied `is_b64_byte`, so none is '.'.
        i = seg2_end.max(i + 1);
    }
    false
}

/// `f` over each valid UTF-8 run of `input`; every other byte passes through
/// untouched, in place.
fn map_utf8_runs(input: &[u8], f: impl Fn(&str) -> String) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for chunk in input.utf8_chunks() {
        let valid = chunk.valid();
        if !valid.is_empty() {
            out.extend_from_slice(f(valid).as_bytes());
        }
        out.extend_from_slice(chunk.invalid());
    }
    out
}

/// [`Redactor`] over a STREAM (FR-89): the same three masks, applied to
/// output that arrives in pipe-sized pieces, without ever letting a secret
/// slip through the gap between two of them.
///
/// # The rule
///
/// Every masked shape is whitespace-free — a registered literal is an agent
/// token, `mask_bearer` ends a token at whitespace, a JWT is base64url — so
/// bytes are **settled only at a word boundary**: the position right after
/// the last ASCII whitespace byte. The word in progress stays in the carry
/// until something ends it, and a token is therefore always masked whole.
/// Three refinements, each closing a hole a plain word-boundary rule leaves:
///
/// * the **literal pass runs over everything visible** (carry + new bytes)
///   before the cut, so a literal that straddles the previous cut is masked
///   the moment it is complete;
/// * a settled prefix ending in `bearer ` is **pulled back** to the word
///   boundary before it — settled alone, `Bearer ` leaves its token to the
///   next chunk, where `mask_bearer` sees no prefix and masks nothing;
/// * a literal that itself contains whitespace (none is registered today)
///   adds a hold-back of its own length.
///
/// # The bounds
///
/// A whitespace-free run longer than [`CARRY_CAP`] (`base64 -w0`, minified
/// JSON, a binary with few whitespace bytes) would grow the carry without
/// bound, so it is **force-settled**: the pattern pass runs over the whole
/// buffer first (a fully visible token straddling the cut is masked anyway),
/// then all but the last max([`FORCED_HOLD`], longest literal − 1) bytes
/// are emitted. A literal can never leak at a forced cut; a pattern token
/// leaks only if more than `FORCED_HOLD` of it is visible and it is still
/// unfinished.
///
/// A prompt with no trailing newline (`Continue? [y/N]`) would otherwise sit
/// in the carry until EOF, so the owner flushes a carry that has waited
/// ([`idle_flush`](Self::idle_flush)) — holding back only a tail that is a
/// proper prefix of a literal, and a `bearer ` context whose token is in
/// progress. A pattern token is then split only if the WRITER pauses
/// mid-token, which a secret written with one `write()` never does.
///
/// Binary passes through byte-exact: the masks run on valid-UTF-8 runs only
/// ([`map_utf8_runs`]), a multi-byte character split by a chunk boundary is
/// an invalid run on both sides, and no cut lands inside one.
pub struct StreamRedactor {
    redactor: Redactor,
    /// Bytes not yet settled: the word in progress (plus whatever a
    /// pull-back kept), already literal-masked.
    carry: Vec<u8>,
    /// Longest registered literal, for the hold-back at a forced cut.
    longest_literal: usize,
    /// Hold-back for literals that contain whitespace: such a literal could
    /// straddle a word boundary. 0 when none is registered.
    whitespace_literal_hold: usize,
    /// The carry was already offered to an idle flush and nothing more can
    /// settle without new bytes — the owner need not time it again.
    idle_settled: bool,
}

/// A whitespace-free run longer than this is settled in pieces.
const CARRY_CAP: usize = 64 * 1024;
/// How much of such a run stays unsettled at a forced cut, so a token that
/// straddles the cut is still seen whole (unless it is longer than this).
const FORCED_HOLD: usize = 8 * 1024;
/// The prefix `mask_bearer` keys on, for the pull-back.
const BEARER: &[u8] = b"bearer ";

impl StreamRedactor {
    pub fn new(redactor: &Redactor) -> Self {
        let longest_literal = redactor.literals.iter().map(|l| l.len()).max().unwrap_or(0);
        let whitespace_literal_hold = redactor
            .literals
            .iter()
            .filter(|l| l.bytes().any(|b| b.is_ascii_whitespace()))
            .map(|l| l.len() - 1)
            .max()
            .unwrap_or(0);
        Self {
            redactor: redactor.clone(),
            carry: Vec::new(),
            longest_literal,
            whitespace_literal_hold,
            idle_settled: false,
        }
    }

    /// Is something waiting for more bytes that an idle flush could release?
    pub fn is_holding(&self) -> bool {
        !self.carry.is_empty() && !self.idle_settled
    }

    /// Take the next piece of the stream; get back what can be emitted now.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        self.idle_settled = false;
        if self.carry.is_empty() && !self.redactor.contains_any_literal(bytes) {
            let p = self.settle_point(bytes);
            if bytes.len() - p > CARRY_CAP {
                return self.force_settle(bytes.to_vec());
            }
            if p == 0 {
                self.carry.extend_from_slice(bytes);
                return Vec::new();
            }
            if p < bytes.len() {
                self.carry.extend_from_slice(&bytes[p..]);
            }
            return mask_patterns_bytes(&bytes[..p]);
        }
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(bytes);
        self.push_buf(buf)
    }

    /// Owned-buffer twin of [`Self::push`]: when `carry` is empty and the
    /// conservative byte pre-scan proves no literal, Bearer, or JWT trigger
    /// exists in the settled prefix, emits `bytes` straight through with zero
    /// intermediate UTF-8 decoding or heap allocations.
    pub fn push_owned(&mut self, bytes: Vec<u8>) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        self.idle_settled = false;
        let buf = if self.carry.is_empty() {
            bytes
        } else {
            let mut buf = std::mem::take(&mut self.carry);
            buf.extend_from_slice(&bytes);
            buf
        };
        self.push_buf(buf)
    }

    fn push_buf(&mut self, mut buf: Vec<u8>) -> Vec<u8> {
        // Literals over everything visible: one that straddled the previous
        // cut is complete now; one still arriving is wholly in the carry.
        if self.redactor.contains_any_literal(&buf) {
            buf = map_utf8_runs(&buf, |s| self.redactor.mask_literals(s));
        }
        let p = self.settle_point(&buf);
        if buf.len() - p > CARRY_CAP {
            return self.force_settle(buf);
        }
        if p == 0 {
            self.carry = buf;
            return Vec::new();
        }
        if p < buf.len() {
            self.carry.extend_from_slice(&buf[p..]);
            buf.truncate(p);
        }
        mask_patterns_owned(buf)
    }

    /// Flush a carry that has waited for more bytes long enough.
    pub fn idle_flush(&mut self) -> Vec<u8> {
        if self.carry.is_empty() {
            return Vec::new();
        }
        self.idle_settled = true;
        let mut buf = std::mem::take(&mut self.carry);
        // A tail that is a proper prefix of a literal stays: the rest of the
        // secret may be the very next thing written.
        let mut p = buf.len() - longest_literal_prefix_suffix(&self.redactor.literals, &buf);
        // A `bearer ` context whose token is in progress stays whole.
        let word_start = word_boundary_at_or_before(&buf, buf.len());
        if word_start >= BEARER.len()
            && buf[word_start - BEARER.len()..word_start].eq_ignore_ascii_case(BEARER)
        {
            p = p.min(word_boundary_at_or_before(&buf, word_start - BEARER.len()));
        }
        p = char_boundary_at_or_before(&buf, p);
        if p == 0 {
            self.carry = buf;
            return Vec::new();
        }
        if p < buf.len() {
            self.carry.extend_from_slice(&buf[p..]);
            buf.truncate(p);
        }
        mask_patterns_owned(buf)
    }

    /// End of stream: everything left, masked.
    pub fn finish(&mut self) -> Vec<u8> {
        self.idle_settled = false;
        let buf = std::mem::take(&mut self.carry);
        self.redactor.apply_owned(buf)
    }

    /// The largest prefix of `buf` that can be emitted without cutting a
    /// token: a word boundary, pulled back past a trailing `bearer ` and
    /// past the hold-back for whitespace-bearing literals.
    fn settle_point(&self, buf: &[u8]) -> usize {
        let mut p = word_boundary_at_or_before(buf, buf.len());
        if self.whitespace_literal_hold > 0 {
            let limit = buf.len().saturating_sub(self.whitespace_literal_hold);
            if p > limit {
                p = word_boundary_at_or_before(buf, limit);
            }
        }
        while p >= BEARER.len() && buf[p - BEARER.len()..p].eq_ignore_ascii_case(BEARER) {
            p = word_boundary_at_or_before(buf, p - BEARER.len());
        }
        p
    }

    /// A whitespace-free run past [`CARRY_CAP`]: settle most of it.
    fn force_settle(&mut self, mut buf: Vec<u8>) -> Vec<u8> {
        // Patterns over everything visible, so a token straddling the cut is
        // masked wherever it is complete; the carry comes back through this
        // pass again later, which is harmless — `[redacted]` matches nothing.
        buf = mask_patterns_owned(buf);
        let hold = FORCED_HOLD.max(self.longest_literal.saturating_sub(1));
        let p = char_boundary_at_or_before(&buf, buf.len().saturating_sub(hold));
        if p == 0 {
            self.carry = buf;
            return Vec::new();
        }
        if p < buf.len() {
            self.carry.extend_from_slice(&buf[p..]);
            buf.truncate(p);
        }
        buf
    }
}

/// The largest word boundary — 0, or the position right after an ASCII
/// whitespace byte — that is ≤ `at`.
fn word_boundary_at_or_before(buf: &[u8], at: usize) -> usize {
    buf[..at]
        .iter()
        .rposition(|b| b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(0)
}

/// `at`, moved back off any UTF-8 continuation byte so a cut there never
/// splits a character.
fn char_boundary_at_or_before(buf: &[u8], mut at: usize) -> usize {
    while at > 0 && at < buf.len() && (buf[at] & 0xC0) == 0x80 {
        at -= 1;
    }
    at
}

/// Length of the longest suffix of `buf` that is a PROPER prefix of some
/// literal — the part of a secret that may already have been written.
fn longest_literal_prefix_suffix(literals: &[String], buf: &[u8]) -> usize {
    let mut best = 0;
    for lit in literals {
        let lit = lit.as_bytes();
        let max_k = lit.len().saturating_sub(1).min(buf.len());
        for k in (best + 1..=max_k).rev() {
            if buf.ends_with(&lit[..k]) {
                best = k;
                break;
            }
        }
    }
    best
}

/// Mask the token after a `Bearer ` / `bearer ` prefix, up to the next
/// whitespace.
fn mask_bearer_cow(input: &str) -> std::borrow::Cow<'_, str> {
    if !contains_bearer_prefix(input.as_bytes()) {
        return std::borrow::Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        let Some(pos) = find_ignore_ascii_case(rest, "bearer ") else {
            out.push_str(rest);
            return std::borrow::Cow::Owned(out);
        };
        let after = pos + "bearer ".len();
        out.push_str(&rest[..after]);
        let tail = &rest[after..];
        let end = tail.find(|c: char| c.is_whitespace()).unwrap_or(tail.len());
        if end >= MIN_LITERAL_LEN {
            out.push_str(MASK);
        } else {
            out.push_str(&tail[..end]);
        }
        rest = &tail[end..];
    }
}

fn find_ignore_ascii_case(haystack: &str, needle_lower: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    let first = n[0];
    let mut start = 0;
    let limit = h.len() - n.len();
    while start <= limit {
        let off = h[start..=limit]
            .iter()
            .position(|b| b.to_ascii_lowercase() == first)?;
        let pos = start + off;
        if h[pos..pos + n.len()].eq_ignore_ascii_case(n) {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

/// Mask `xxx.yyy.zzz` runs of base64url characters — the JWT shape. Three
/// segments of ≥8 base64url chars each is not a thing ordinary command output
/// produces, so this is safe to be blunt about.
///
/// Operates directly on UTF-8 bytes without allocating a `Vec<char>`: every
/// matched character (`[A-Za-z0-9_-]` and `.`) is 1-byte ASCII and therefore
/// always lies on a UTF-8 char boundary.
fn mask_jwt_shaped_cow(input: &str) -> std::borrow::Cow<'_, str> {
    const MIN_SEG: usize = 8;
    let bytes = input.as_bytes();
    if !contains_jwt_shaped(bytes) {
        return std::borrow::Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut last_emitted = 0;
    let mut i = 0;
    while i < bytes.len() {
        if !is_b64_byte(bytes[i]) {
            i += 1;
            continue;
        }
        // Try to consume seg '.' seg '.' seg starting at i.
        let start = i;
        let mut cursor = i;
        let mut first_run_end = i;
        let mut segs = 0;
        let mut ok = true;
        while segs < 3 {
            let seg_start = cursor;
            while cursor < bytes.len() && is_b64_byte(bytes[cursor]) {
                cursor += 1;
            }
            if segs == 0 {
                first_run_end = cursor;
            }
            if cursor - seg_start < MIN_SEG {
                ok = false;
                break;
            }
            segs += 1;
            if segs < 3 {
                if cursor < bytes.len() && bytes[cursor] == b'.' {
                    cursor += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
        if ok && segs == 3 {
            out.push_str(&input[last_emitted..start]);
            out.push_str(MASK);
            last_emitted = cursor;
            i = cursor;
        } else {
            // Not a JWT — skip the first base64url run and re-scan after it.
            i = first_run_end;
        }
    }
    if last_emitted == 0 {
        return std::borrow::Cow::Borrowed(input);
    }
    out.push_str(&input[last_emitted..]);
    std::borrow::Cow::Owned(out)
}

/// Which program + fixed args implement a shell name on this host.
///
/// The caller's command is appended as ONE further argv element — never
/// concatenated — so it cannot escape into the agent's own argv.
/// Prefix that forces a Windows shell to emit UTF-8.
///
/// PowerShell writes its pipe in the host's ANSI/OEM codepage, not UTF-8. On a
/// German-locale host `whoami` returns `nt-autorität\system`, which arrives as
/// `nt-autorit<?>t\system` after our lossy decode — field-caught on WINHOST-A,
/// 2026-08-06. Setting the console output encoding per-process is the standard
/// fix; it does not leak outside this child, and an assignment before the
/// caller's command does not affect the exit code PowerShell reports.
#[cfg(windows)]
const PS_UTF8_PREFIX: &str = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; ";
/// `cmd.exe` equivalent — switch the console codepage to UTF-8 first.
#[cfg(windows)]
const CMD_UTF8_PREFIX: &str = "chcp 65001>nul&";

/// Wrap the caller's command so the shell emits UTF-8. Still ONE argv element,
/// so the injection story is unchanged.
#[cfg(windows)]
fn utf8_wrapped(shell_program: &str, command: &str) -> String {
    if shell_program.eq_ignore_ascii_case("cmd.exe") {
        format!("{CMD_UTF8_PREFIX}{command}")
    } else {
        format!("{PS_UTF8_PREFIX}{command}")
    }
}

fn resolve_shell(requested: &str) -> Result<(&'static str, Vec<&'static str>), String> {
    let want = requested.trim().to_ascii_lowercase();
    #[cfg(windows)]
    {
        // `powershell` is the auto default: it is present on every supported
        // Windows since Vista, whereas `pwsh` is an optional install. A
        // caller who wants pwsh asks for it by name and gets a clean
        // "not installed" if it is absent.
        match want.as_str() {
            "" | "auto" | "powershell" => Ok((
                "powershell.exe",
                vec!["-NoProfile", "-NonInteractive", "-NoLogo", "-Command"],
            )),
            "pwsh" => Ok((
                "pwsh.exe",
                vec!["-NoProfile", "-NonInteractive", "-NoLogo", "-Command"],
            )),
            "cmd" => Ok(("cmd.exe", vec!["/C"])),
            other => Err(format!(
                "unsupported shell {other:?} on this device (have: powershell, pwsh, cmd)"
            )),
        }
    }
    #[cfg(not(windows))]
    {
        // `-c`, not `-lc`: a login shell sources profiles that print banners
        // into stdout and make output non-deterministic across hosts. A
        // command that needs profile PATH can source it explicitly.
        match want.as_str() {
            "" | "auto" | "bash" => {
                Ok((bash_or_sh(std::env::var_os("PATH").as_deref()), vec!["-c"]))
            }
            "sh" => Ok(("sh", vec!["-c"])),
            other => Err(format!(
                "unsupported shell {other:?} on this device (have: bash, sh)"
            )),
        }
    }
}

/// `bash`, or `sh` on a device that has none (a home router, Alpine). The
/// server turns "no shell asked for" into `bash` for every Linux device
/// (`ExecPolicy::resolve_shell`), so refusing here refused every plain
/// `mh exec` and every `mh ssh <device> <command>` on such a device.
#[cfg(not(windows))]
fn bash_or_sh(path: Option<&std::ffi::OsStr>) -> &'static str {
    match path {
        Some(p) if !std::env::split_paths(p).any(|d| d.join("bash").is_file()) => "sh",
        _ => "bash",
    }
}

/// Literal secrets every exec's output is swept for. Process-wide because a
/// multi-org daemon holds one agent token PER ORG and a command's output must
/// not leak org B's token just because org A asked for it.
static SECRETS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Register a literal secret to mask out of every future exec's output. Each
/// org's signalling loop calls this with its own agent token on connect.
pub fn register_secret(secret: &str) {
    if secret.len() < MIN_LITERAL_LEN {
        return;
    }
    let mut g = match SECRETS.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if !g.iter().any(|s| s == secret) {
        g.push(secret.to_string());
    }
}

/// A [`Redactor`] over every secret registered so far.
pub fn redactor() -> Redactor {
    let g = match SECRETS.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    Redactor::new(g.clone())
}

/// The process-wide engine. Concurrency is a property of the DEVICE, not of
/// an org's WS connection, so a multi-org daemon must not multiply its own
/// exec cap by the number of orgs it has joined.
static ENGINE: std::sync::OnceLock<ExecEngine> = std::sync::OnceLock::new();

pub fn shared() -> &'static ExecEngine {
    ENGINE.get_or_init(ExecEngine::new)
}

// ─── Outbound leg: commands THIS device asks other devices to run ────────
//
// `mh exec <device> …` goes CLI → LocalAPI → this daemon's agent WS →
// server → target. The answer arrives asynchronously on the WS receive path,
// which has no way back to the parked LocalAPI call — hence this registry.

type PendingMap = std::sync::Mutex<HashMap<String, oneshot::Sender<ExecOutcome>>>;

fn pending() -> &'static PendingMap {
    static PENDING: std::sync::OnceLock<PendingMap> = std::sync::OnceLock::new();
    PENDING.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn lock_pending() -> std::sync::MutexGuard<'static, HashMap<String, oneshot::Sender<ExecOutcome>>> {
    match pending().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Park a slot for `request_id` before sending the request, and get the
/// receiver to await the answer on. Dropping the returned guard deregisters,
/// so a caller that times out leaves nothing behind.
pub fn expect_response(request_id: &str) -> (PendingGuard, oneshot::Receiver<ExecOutcome>) {
    let (tx, rx) = oneshot::channel();
    lock_pending().insert(request_id.to_string(), tx);
    (
        PendingGuard {
            request_id: request_id.to_string(),
        },
        rx,
    )
}

/// Deregisters its request id on drop, so an abandoned caller can't leak a
/// slot that a later id-reuse would deliver into.
pub struct PendingGuard {
    request_id: String,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        lock_pending().remove(&self.request_id);
    }
}

/// Hand a `rc:rpc.response` to whoever is parked on it. Returns whether a
/// waiter was found — `false` just means that caller already gave up.
pub fn deliver_response(request_id: &str, outcome: ExecOutcome) -> bool {
    match lock_pending().remove(request_id) {
        Some(tx) => tx.send(outcome).is_ok(),
        None => false,
    }
}

// ────────────────────────────────────────────────────────────────────────────
// Privilege — which local account a command runs as
// ────────────────────────────────────────────────────────────────────────────

/// The identity a command should run under.
///
/// [`Daemon`](RunAs::Daemon) is what Fleet RPC has always done and stays the
/// default, so nothing about exec changes. MeshHarbor SSH sets the others from
/// the device's `SshPolicy`.
///
/// # The rule this type exists to enforce
///
/// **Never silently run as something more privileged than was asked for.** A
/// policy that says `console_user` on a host where the daemon cannot obtain
/// that token must FAIL, not quietly fall back to SYSTEM. Falling back is how
/// an operator ends up believing sessions are unprivileged while they are
/// root — the worst possible outcome, because it is invisible until it isn't.
/// Every unsupported combination below returns an error that names what was
/// asked for and why it could not be done.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RunAs {
    /// The daemon's own identity — root under systemd; on Windows the
    /// console-session worker's (the signed-in user on an attended install,
    /// SYSTEM in SystemContext mode; FR-94).
    #[default]
    Daemon,
    /// A named local account. Unix only: Windows has no way to become an
    /// arbitrary local user without that user's credentials.
    Named(String),
    /// The person signed in at this machine's screen. On Windows by their
    /// session token: spawned through `CreateProcessAsUserW` (`win_console`)
    /// for exec, the pty, and since FR-97 P4b the `sftp` subsystem, never
    /// configured on a `tokio::process::Command`. On Linux and macOS (FR-97
    /// P5a) the account at logind's seat0 or owning `/dev/console`, by the
    /// drop a [`Self::Named`] account takes. Refused when nobody is there
    /// (see [`apply_run_as`]).
    ConsoleUser,
}

impl RunAs {
    /// Parse the wire spelling the server sends in `rc:ssh.grant`.
    ///
    /// An unknown mode resolves to an ERROR, never to `Daemon`: a newer server
    /// naming a mode this agent does not understand must not have its
    /// intent downgraded into "run as root".
    pub fn from_wire(mode: &str, account: Option<&str>) -> Result<Self, String> {
        match mode {
            "daemon" => Ok(Self::Daemon),
            "console_user" => Ok(Self::ConsoleUser),
            "named" => match account.map(str::trim).filter(|a| !a.is_empty()) {
                Some(a) => Ok(Self::Named(a.to_string())),
                None => Err("account_mode `named` was requested without an account".into()),
            },
            other => Err(format!(
                "unknown account_mode {other:?} — refusing rather than guessing"
            )),
        }
    }

    /// A short label for logs and audit records.
    pub fn label(&self) -> String {
        match self {
            Self::Daemon => "daemon".into(),
            Self::ConsoleUser => "console_user".into(),
            Self::Named(a) => format!("named:{a}"),
        }
    }

    /// Does this ask for a privileged (daemon or explicit `root`) identity?
    pub fn is_privileged(&self) -> bool {
        matches!(self, Self::Daemon) || matches!(self, Self::Named(a) if a == "root")
    }
}

/// Configure `cmd` to run as `who`, or explain why it cannot.
///
/// Returns `Err` rather than silently doing something else — see [`RunAs`].
///
/// `pub(crate)` so the PTY path ([`crate::pty`]) applies the SAME rules rather
/// than growing a second identity model for interactive sessions. Every
/// refusal here — `console_user` with nobody at the screen, `named` on
/// Windows — is a refusal there too, in the same words.
/// Daemon-only credential / socket env vars that MUST NEVER leak into any
/// SSH, exec, built-in SFTP, or OS `sftp-server` child process (P0-4).
pub(crate) const SENSITIVE_DAEMON_ENV_VARS: &[&str] = &[
    "MESHHARBOR_FABRIC_TOKEN",
    "MESHHARBOR_FABRIC_SOCKET",
    "MESHHARBOR_API_KEY",
    "MESHHARBOR_AUTH_TOKEN",
    "MESHHARBOR_DAEMON_TOKEN",
    "MESHHARBOR_JWT_SECRET",
    "MESHHARBOR_AGENT_TOKEN",
    "MESHHARBOR_BOOTSTRAP_TOKEN",
    // An inherited work-session handle must never reach another SSH,
    // subsystem or RPC child. Only the SSH grant handler installs a fresh pair.
    "MESHHARBOR_RETURN_CONTEXT",
    "MESHHARBOR_RETURN_SERVER",
];

/// Strip all long-lived daemon / HarborFabric credentials from a child command's
/// inherited environment (applies to Daemon, Named, ConsoleUser, built-in SFTP,
/// and OS `sftp-server` subprocesses alike — P0-4).
pub(crate) fn sanitize_subprocess_credentials(cmd: &mut tokio::process::Command) {
    for var in SENSITIVE_DAEMON_ENV_VARS {
        cmd.env_remove(var);
    }
}

pub(crate) fn apply_run_as(cmd: &mut tokio::process::Command, who: &RunAs) -> Result<(), String> {
    sanitize_subprocess_credentials(cmd);
    // Only the Unix drop path configures the command. On Windows every
    // non-daemon mode is currently a refusal, so nothing is set — which is the
    // point: refusing configures nothing and spawns nothing.
    #[cfg(not(unix))]
    let _ = &cmd;
    match who {
        RunAs::Daemon => Ok(()),

        #[cfg(unix)]
        RunAs::Named(account) => unix_priv::drop_to(cmd, account),
        #[cfg(not(unix))]
        RunAs::Named(account) => Err(format!(
            "cannot run as the local account {account:?}: becoming an arbitrary user on Windows \
             requires that user's credentials, which this daemon does not have and will not ask \
             for. Use account_mode `console_user` for the signed-in user, or `daemon` to accept \
             running as SYSTEM."
        )),

        // Handled before this point by the `win_console` branch in
        // `spawn_and_wait` — the token must be supplied to
        // `CreateProcessAsUserW`, so there is nothing to configure on a
        // `tokio::process::Command`. Reaching here would mean that branch was
        // removed, and running as the daemon instead is exactly the silent
        // escalation this type exists to prevent.
        #[cfg(windows)]
        RunAs::ConsoleUser => Err(
            "internal: console-user sessions must be dispatched to the CreateProcessAsUserW \
             path, not configured on a Command"
                .into(),
        ),
        // FR-97 P5a (D7) — the person at this machine's screen, by the drop a
        // named account takes. A drop, never a gain: refused when nobody is
        // there, when that person is root, and by a daemon that is neither
        // root nor them.
        #[cfg(unix)]
        RunAs::ConsoleUser => {
            unix_priv::drop_to_console(cmd, &console_account()?, false).map(|_| ())
        }
        #[cfg(not(any(windows, unix)))]
        RunAs::ConsoleUser => {
            Err("account_mode `console_user` has no console to read on this platform".into())
        }
    }
}

/// FR-97 P5b — [`apply_run_as`] for an SSH session, which sshd starts in the
/// account's home: a person (`named`, `console_user`) starts there. The
/// `chdir` runs in the child after the drop, as the person, so their own
/// rights decide (a root-squashed NFS home refuses root), and a home they
/// cannot enter leaves the child where it was, `/`, which is sshd's fallback
/// too. Off with `MESHHARBORD_SSH_START_IN_HOME=0`. Windows' `console_user`
/// starts in the profile through its own spawn (`win_console`,
/// `pty::windows`).
///
/// MeshHarbor (FR-122) — the daemon's own account (`daemon`, the default
/// mode) starts in ITS home too, as sshd starts a root login: `/root` or
/// `/var/root`, and on Windows the account's profile (SYSTEM's is
/// `systemprofile`). Before, it started in the service's directory — `/`
/// under systemd and launchd, `System32` for a Windows service — so
/// `mh scp f box:x` (and `box:~/x`) wrote into the system's root on Linux,
/// failed on macOS's read-only one, and landed in `C:\Windows\System32`
/// (field, 2026-11-20).
pub(crate) fn apply_run_as_at_home(
    cmd: &mut tokio::process::Command,
    who: &RunAs,
) -> Result<(), String> {
    prepare_ssh_child(cmd, who).map(|_| ())
}

/// Return whether the child inherits the daemon's Linux credentials. Use the
/// same account resolution that configured pre_exec. A second console/NSS
/// lookup could identify a different user before the child starts.
pub(crate) fn prepare_ssh_child(
    cmd: &mut tokio::process::Command,
    who: &RunAs,
) -> Result<bool, String> {
    sanitize_subprocess_credentials(cmd);
    #[cfg(unix)]
    {
        let at_home = ssh_starts_in_home();
        let unchanged = match who {
            RunAs::Daemon => {
                if at_home {
                    unix_priv::start_daemon_in_home(cmd);
                }
                true
            }
            RunAs::Named(account) => unix_priv::drop_to_in(cmd, account, at_home)?,
            RunAs::ConsoleUser => unix_priv::drop_to_console(cmd, &console_account()?, at_home)?,
        };
        Ok(cfg!(target_os = "linux") && unchanged)
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        if ssh_starts_in_home() && matches!(who, RunAs::Daemon) {
            start_daemon_in_profile(cmd);
        }
        apply_run_as(cmd, who).map(|_| false)
    }
}

/// MeshHarbor — a Windows `daemon` SSH session starts in the account's own
/// profile (`USERPROFILE`; SYSTEM's is `config\systemprofile`), where
/// OpenSSH for Windows starts that account, not in the service's
/// `System32`. Missing or not a directory: where it was, as before.
#[cfg(windows)]
fn start_daemon_in_profile(cmd: &mut tokio::process::Command) {
    if let Some(profile) = std::env::var_os("USERPROFILE")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
    {
        cmd.current_dir(profile);
    }
}

/// FR-97 P5b — does a person's SSH session start in their home? Default on;
/// `MESHHARBORD_SSH_START_IN_HOME=0` keeps the old start, the daemon's own
/// directory.
pub(crate) fn ssh_starts_in_home() -> bool {
    tunnel_core::env::flag("SSH_START_IN_HOME", true)
}

/// FR-97 P5a — the account of the person at this machine's screen, for
/// `console_user` off Windows (D7): logind's seat0 on Linux
/// (`companion::seat0_user`), the owner of `/dev/console` on macOS
/// (`companion::console_user_name`). The error names the mode and why
/// nobody is there.
#[cfg(unix)]
fn console_account() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    let who = crate::companion::console_user_name();
    #[cfg(not(target_os = "macos"))]
    let who = crate::companion::seat0_user();
    who.map_err(|e| {
        format!(
            "account_mode `console_user` runs as the person at this machine's screen, and cannot \
             here: {e:#}"
        )
    })
}

/// FR-97 P3d's received file lives under the person's home: the lookup refuses uid 0.
#[cfg(target_os = "linux")]
pub(crate) use unix_priv::account_home;
/// The recorder's and received files' (FR-97 P3d).
#[cfg(target_os = "linux")]
pub(crate) use unix_priv::account_ids;

/// FR-97 P4b — run `program` itself, with no shell and no command argument, as
/// the user signed in at the console, its stdio raw: `stdin` feeds its input,
/// and both outputs reach `raw` as they are read, UNREDACTED, with no ceiling
/// and no wall clock. `abort` kills its process tree. It starts in the user's
/// profile, where OpenSSH starts it.
///
/// For MeshHarbor SSH's `sftp` subsystem on Windows, where `tokio::process`
/// cannot take a user token. The bytes are a binary protocol, which redaction
/// (`run_streamed`'s stage) would corrupt, and the program is `sftp-server`
/// itself, which no shell may stand in front of. The token is the console
/// session's (`WTSQueryUserToken`), so this works only where the daemon is
/// SYSTEM, the SystemContext worker, and says why anywhere else.
#[cfg(all(windows, feature = "ssh-server"))]
pub(crate) async fn run_console_user_program(
    program: &str,
    fixed_arg: Option<&'static str>,
    stdin: StdinFeed,
    raw: ChunkSink,
    abort: tokio_util::sync::CancellationToken,
) -> ExecOutcome {
    win_console::run_program(
        program,
        fixed_arg,
        Output::Streamed { raw },
        async move { abort.cancelled().await },
        Some(stdin),
    )
    .await
}

/// FR-85 P1e-unix — the recorder's identity on Linux resolves accounts here
/// too, so there is one way an account becomes ids (and uid 0 is refused).
#[cfg(all(target_os = "linux", feature = "recording"))]
pub(crate) use unix_priv::account_name;
/// Unix privilege drop.
///
/// Split into a "resolve everything first, then apply" shape for one specific
/// reason: the code that runs between `fork` and `exec` must be
/// async-signal-safe, and in a multithreaded process it must not allocate — a
/// malloc lock held by another thread at fork time never gets released in the
/// child. So `getpwnam`/`getgrouplist` (both of which allocate) happen in the
/// parent, and the child only makes bare syscalls over already-owned memory.
/// FR-45's portal helper spawns a *synchronous* child that must become the
/// console user, so the one verified drop is re-exported rather than copied.
/// Deliberately re-exported instead of widening the module: everything else in
/// here — `resolve`, `Account`, `drop_body` — stays private, so the crate has
/// exactly one way to drop privilege and no way to assemble a partial one.
///
/// ⚠️ The cfg mirrors its ONE consumer (`capture::portal`) exactly. A helper
/// gated more loosely than the code that uses it is dead on every other lane,
/// and `-D warnings` turns that into a build failure in CI rather than here —
/// the same trap FR-36 hit when a shared helper moved out of a feature-gated
/// module and lost its implicit gate. Widen this only alongside a caller.
///
/// Widened for FR-56 P1: `apps::linux` needs it too, and `apps` is compiled on
/// every Linux build rather than behind `portal-capture` — so the gate is now
/// the platform alone. Both callers are Linux-only, so no other lane sees it.
#[cfg(target_os = "linux")]
pub(crate) use unix_priv::drop_to_std;

#[cfg(unix)]
mod unix_priv {
    use std::ffi::CString;

    /// A resolved local account: everything the child needs, pre-computed.
    ///
    /// `Debug` is for the tests' `unwrap_err()`; nothing secret lives here —
    /// uid, gid, group list and home path are all readable from `/etc/passwd`
    /// by anyone on the box.
    #[derive(Debug)]
    struct Account {
        uid: libc::uid_t,
        gid: libc::gid_t,
        groups: Vec<libc::gid_t>,
        home: String,
        name: String,
    }

    /// Look up a non-root local account by name (uid 0 refused).
    /// Used by `console_user`, `drop_to_std`, `account_ids`, and `account_home`
    /// where running as uid 0 must never happen implicitly.
    fn resolve(account: &str) -> Result<Account, String> {
        resolve_inner(account, false)
    }

    /// Look up an explicitly named local account for `RunAs::Named`.
    /// Allows uid 0 ONLY when the owner explicitly named `"root"` AND this
    /// daemon is already running with `euid == 0`. Non-`"root"` uid-0 aliases
    /// and unprivileged daemons are still refused.
    fn resolve_named(account: &str) -> Result<Account, String> {
        resolve_inner(account, account == "root")
    }

    fn resolve_inner(account: &str, allow_explicit_root: bool) -> Result<Account, String> {
        let c_name = CString::new(account)
            .map_err(|_| format!("account name {account:?} contains a NUL byte"))?;

        // `getpwnam_r` with a buffer we grow rather than `getpwnam`, which
        // returns a pointer into static storage another thread can overwrite.
        // `libc::c_char`, NOT `i8`: it is `u8` on aarch64 Linux, and the fleet
        // ships an aarch64 .deb. That target is only built at RELEASE-TAG
        // time, so hardcoding `i8` here would compile clean in CI and break a
        // release.
        let mut buf = vec![0 as libc::c_char; 1024];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            let rc = unsafe {
                libc::getpwnam_r(
                    c_name.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < 64 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 {
                return Err(format!(
                    "looking up local account {account:?} failed: {}",
                    std::io::Error::from_raw_os_error(rc)
                ));
            }
            break;
        }
        if result.is_null() {
            return Err(format!("no local account named {account:?} on this host"));
        }

        let uid = pwd.pw_uid;
        let gid = pwd.pw_gid;

        if uid == 0 {
            if !allow_explicit_root {
                return Err(format!(
                    "account {account:?} is uid 0; use account_mode `daemon` if running as root is \
                     really intended"
                ));
            }
            // SAFETY: `geteuid` reads this process's own credentials and cannot fail.
            if unsafe { libc::geteuid() } != 0 {
                return Err(
                    "cannot run as root: this MeshHarbor daemon is not running as root".into(),
                );
            }
        }

        let home = unsafe { cstr_to_string(pwd.pw_dir) };

        // Supplementary groups, resolved HERE because getgrouplist allocates.
        let mut ngroups: libc::c_int = 32;
        let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
        loop {
            let rc = unsafe {
                libc::getgrouplist(
                    c_name.as_ptr(),
                    gid as _,
                    groups.as_mut_ptr() as *mut _,
                    &mut ngroups,
                )
            };
            if rc >= 0 {
                groups.truncate(ngroups.max(0) as usize);
                break;
            }
            if ngroups as usize <= groups.len() || ngroups > 4096 {
                // No progress, or an unreasonable answer: fall back to the
                // primary group alone rather than looping. A session with only
                // its primary group is degraded, not unsafe.
                groups = vec![gid];
                break;
            }
            groups.resize(ngroups as usize, 0);
        }
        // SAFETY: sysconf takes a constant and touches no memory of ours.
        let groups = within_ngroups_max(groups, unsafe { libc::sysconf(libc::_SC_NGROUPS_MAX) });

        Ok(Account {
            uid,
            gid,
            groups,
            home,
            name: account.to_string(),
        })
    }

    /// FR-90 P1h-3 — no more supplementary groups than this system's
    /// `setgroups` takes (`max`, its `NGROUPS_MAX`): it refuses the whole list
    /// when it is longer. That is 16 on macOS, where an account's list easily
    /// runs past it: a tart VM's `admin` is in 17 groups. Field-found: every
    /// agent session on a Mac failed "starting the harness: Invalid argument
    /// (os error 22)", and so would exec, SSH and the PTY as such an account.
    /// The list keeps its order (`getgrouplist` puts the primary group first)
    /// and loses its tail, so the child holds fewer groups, never more. A
    /// `max` the system did not give (sysconf's -1, or 0) changes nothing.
    fn within_ngroups_max(mut groups: Vec<libc::gid_t>, max: libc::c_long) -> Vec<libc::gid_t> {
        if let Ok(max) = usize::try_from(max)
            && max > 0
            && groups.len() > max
        {
            groups.truncate(max);
        }
        groups
    }

    /// FR-85 P1e-unix — an account's uid, primary gid and supplementary
    /// groups, resolved as [`resolve`] resolves them (uid 0 refused).
    #[cfg(target_os = "linux")]
    pub(crate) fn account_ids(
        account: &str,
    ) -> Result<(libc::uid_t, libc::gid_t, Vec<libc::gid_t>), String> {
        let a = resolve(account)?;
        Ok((a.uid, a.gid, a.groups))
    }

    /// An account's home directory, resolved as [`resolve`] resolves it (uid 0 refused).
    #[cfg(target_os = "linux")]
    pub(crate) fn account_home(account: &str) -> Result<std::path::PathBuf, String> {
        Ok(std::path::PathBuf::from(resolve(account)?.home))
    }

    /// FR-85 P1e-unix — the name of the account with `uid` (`getpwuid_r`,
    /// the buffer grown as [`resolve`] grows its own).
    #[cfg(all(target_os = "linux", feature = "recording"))]
    pub(crate) fn account_name(uid: libc::uid_t) -> Result<String, String> {
        let mut buf = vec![0 as libc::c_char; 1024];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            // SAFETY: every pointer is to memory this frame owns, sized as
            // passed; the answer points into `buf`, read before it moves.
            let rc = unsafe {
                libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result)
            };
            if rc == libc::ERANGE && buf.len() < 64 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 {
                return Err(format!(
                    "looking up uid {uid} failed: {}",
                    std::io::Error::from_raw_os_error(rc)
                ));
            }
            break;
        }
        if result.is_null() {
            return Err(format!("no local account has uid {uid}"));
        }
        // SAFETY: `pw_name` points into `buf`, which is still alive.
        Ok(unsafe { cstr_to_string(pwd.pw_name) })
    }

    unsafe fn cstr_to_string(p: *const libc::c_char) -> String {
        if p.is_null() {
            return String::new();
        }
        unsafe { std::ffi::CStr::from_ptr(p) }
            .to_string_lossy()
            .into_owned()
    }

    /// The drop itself, as a closure a `Command` of either flavour installs.
    ///
    /// Extracted so this body exists exactly ONCE. A second copy would be a
    /// second place to get the ordering below wrong, and — worse — a fix
    /// applied to one copy would silently miss the other, in code whose
    /// failure mode is a child that runs with more privilege than intended
    /// while looking entirely healthy.
    ///
    /// SAFETY: every statement is an async-signal-safe syscall over memory
    /// owned by the closure. No allocation, no locks — see the module docs.
    fn drop_body(acct: &Account) -> impl FnMut() -> std::io::Result<()> + Send + Sync + 'static {
        let (uid, gid) = (acct.uid, acct.gid);
        let groups = acct.groups.clone();
        move || {
            // ORDER IS LOAD-BEARING. Supplementary groups and the primary
            // gid must be set BEFORE the uid: after `setuid` the process
            // no longer has the privilege to change either, so a reversed
            // order silently leaves the child in root's groups. That is
            // the classic privilege-retention bug, and it looks like a
            // successful drop from the outside.
            // `as _` on the count: Linux takes `size_t`, macOS takes
            // `c_int`. Same release-only-build reasoning as the buffer
            // above — macOS agent builds happen at tag time, not in CI.
            if unsafe { libc::setgroups(groups.len() as _, groups.as_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::setgid(gid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if unsafe { libc::setuid(uid) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Verify rather than assume. `setuid` can succeed partially in
            // some configurations, and a command that runs with more
            // privilege than intended must never start.
            //
            // Async-signal-safe: `from_raw_os_error` allocates nothing, so
            // this `pre_exec` hook stays fork-safe under custom allocators
            // (e.g., jemalloc on Linux GNU).
            if unsafe { libc::getuid() } != uid || unsafe { libc::geteuid() } != uid {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        }
    }

    /// The environment a shell needs to behave as that user. Without HOME the
    /// shell writes history and dotfiles into the daemon's home — as the wrong
    /// user, usually failing, occasionally succeeding, which is worse.
    ///
    /// Two near-identical copies below rather than a generic: `tokio`'s and
    /// `std`'s `Command` share no trait, and the three lines carry no
    /// invariant. The part that DOES carry one is `drop_body`, and that is
    /// shared.
    ///
    /// Resolve `account` and arrange for the child to become it.
    /// `pre_exec` here is tokio's own inherent method on `Command`; the
    /// `CommandExt` import that `drop_to_std` needs does not affect it,
    /// because an inherent method wins over a trait method.
    pub(super) fn drop_to(cmd: &mut tokio::process::Command, account: &str) -> Result<(), String> {
        drop_to_in(cmd, account, false).map(|_| ())
    }

    /// [`drop_to`], and with `at_home` (FR-97 P5b) the child starts in the
    /// account's home ([`start_in_home`]).
    pub(super) fn drop_to_in(
        cmd: &mut tokio::process::Command,
        account: &str,
        at_home: bool,
    ) -> Result<bool, String> {
        let acct = resolve_named(account)?;
        super::sanitize_subprocess_credentials(cmd);
        cmd.env("HOME", &acct.home)
            .env("USER", &acct.name)
            .env("LOGNAME", &acct.name);
        if acct.uid != 0 {
            // SAFETY: see `drop_body`.
            unsafe { cmd.pre_exec(drop_body(&acct)) };
        }
        if at_home {
            start_in_home(cmd, &acct);
        }
        Ok(acct.uid == 0)
    }

    /// FR-97 P5a — [`drop_to`] for `console_user`: `account` is the person at
    /// the screen. A root daemon drops to them. A daemon already running as
    /// them (a per-user install whose owner is at the screen) runs the
    /// command as itself, which changes no identity, and could not drop
    /// anyway: `setgroups` needs root even to keep its own groups. Any other
    /// daemon cannot become them, and says so. uid 0 is refused by
    /// [`resolve`], as for a named account. With `at_home` (P5b) the child
    /// starts in their home.
    pub(super) fn drop_to_console(
        cmd: &mut tokio::process::Command,
        account: &str,
        at_home: bool,
    ) -> Result<bool, String> {
        let acct = resolve(account)?;
        // SAFETY: `geteuid` reads the caller's own credentials; it cannot fail.
        let must_drop = console_drop(unsafe { libc::geteuid() }, &acct)?;
        super::sanitize_subprocess_credentials(cmd);
        cmd.env("HOME", &acct.home)
            .env("USER", &acct.name)
            .env("LOGNAME", &acct.name);
        if must_drop {
            // SAFETY: see `drop_body`.
            unsafe { cmd.pre_exec(drop_body(&acct)) };
        }
        if at_home {
            start_in_home(cmd, &acct);
        }
        Ok(!must_drop)
    }

    /// FR-97 P5b — the child starts in `acct`'s home, as sshd starts a
    /// session. Registered AFTER the drop, so it runs as the person: their
    /// own rights decide whether they may enter it (a root-squashed NFS home
    /// refuses root, and would have failed the spawn had the parent's
    /// `current_dir` tried it as root). A home they cannot enter leaves the
    /// child where it was, the daemon's directory, which is sshd's fallback
    /// too; the parent says so in the log when the home is plainly missing.
    /// Async-signal-safe: one syscall over memory the closure owns.
    /// MeshHarbor (FR-122) — a `daemon` SSH session starts in the daemon
    /// account's own home (`getpwuid_r` of the effective uid: `/root`,
    /// `/var/root`, or a per-user install's home), with `HOME` set when the
    /// service gave the daemon none (launchd gives a root daemon none), so
    /// `~` means the same place. No drop happens: the daemon IS this account.
    /// A home that cannot be entered leaves the child where it was.
    pub(super) fn start_daemon_in_home(cmd: &mut tokio::process::Command) {
        // SAFETY: `geteuid` cannot fail.
        let Some(home) = home_of_uid(unsafe { libc::geteuid() }) else {
            return;
        };
        if std::env::var_os("HOME").is_none_or(|h| h.is_empty()) {
            cmd.env("HOME", &home);
        }
        let Ok(dir) = CString::new(home.as_str()) else {
            return;
        };
        // SAFETY: `chdir` over a string the closure owns; its result is
        // deliberately ignored (the fallback above).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::chdir(dir.as_ptr());
                Ok(())
            })
        };
    }

    /// The home directory of the account with `uid` (`getpwuid_r`, the
    /// buffer grown as [`resolve`] grows its own); `None` when there is no
    /// such account or it names no home.
    fn home_of_uid(uid: libc::uid_t) -> Option<String> {
        let mut buf = vec![0 as libc::c_char; 1024];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        loop {
            // SAFETY: every pointer is to memory this frame owns, sized as
            // passed; the answer points into `buf`, read before it moves.
            let rc = unsafe {
                libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result)
            };
            if rc == libc::ERANGE && buf.len() < 64 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            break;
        }
        // SAFETY: `pw_dir` points into `buf`, which is still alive.
        let home = unsafe { cstr_to_string(pwd.pw_dir) };
        (!home.is_empty()).then_some(home)
    }

    fn start_in_home(cmd: &mut tokio::process::Command, acct: &Account) {
        if acct.home.is_empty() {
            return;
        }
        if !std::path::Path::new(&acct.home).is_dir() {
            tracing::warn!(
                account = %acct.name, home = %acct.home,
                "the account's home is missing: the session starts in the daemon's directory"
            );
        }
        let Ok(home) = CString::new(acct.home.as_str()) else {
            return;
        };
        // SAFETY: `chdir` over a string the closure owns; its result is
        // deliberately ignored (the fallback above).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::chdir(home.as_ptr());
                Ok(())
            })
        };
    }

    /// The pure half of [`drop_to_console`]: must a daemon running as
    /// `daemon` drop to `acct` (`true`), or is it already them (`false`)?
    fn console_drop(daemon: libc::uid_t, acct: &Account) -> Result<bool, String> {
        if daemon == 0 {
            return Ok(true);
        }
        if daemon == acct.uid {
            return Ok(false);
        }
        Err(format!(
            "account_mode `console_user` would run as {}, the person at this machine's screen, \
             and this daemon runs as uid {daemon}, not root, so it cannot become them",
            acct.name
        ))
    }

    /// The same drop for a synchronous `std::process::Command`.
    ///
    /// FR-45's portal helper needs it: that spawn happens on the capture
    /// cascade's synchronous path, and it must reach the console user's
    /// session bus. Going through this rather than a bare `CommandExt::uid`
    /// is the whole point — `uid()` alone leaves the child holding root's
    /// supplementary groups, which is precisely the retention bug `drop_body`
    /// documents. One privilege story, as with exec / pty / sftp.
    ///
    /// Gated to match its consumer — see the re-export above for why.
    #[cfg(target_os = "linux")]
    pub(crate) fn drop_to_std(
        cmd: &mut std::process::Command,
        account: &str,
    ) -> Result<(), String> {
        use std::os::unix::process::CommandExt as _;
        let acct = resolve(account)?;
        cmd.env("HOME", &acct.home)
            .env("USER", &acct.name)
            .env("LOGNAME", &acct.name);
        // SAFETY: see `drop_body`.
        unsafe { cmd.pre_exec(drop_body(&acct)) };
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// MeshHarbor (FR-122) — a `daemon` session starts in the daemon
        /// account's own home, not the service's `/`: a relative `scp` target
        /// on a root daemon landed in the system's root. The real `chdir`.
        #[tokio::test]
        async fn a_daemon_session_starts_in_the_daemons_own_home() {
            let home = home_of_uid(unsafe { libc::geteuid() }).expect("this account has a home");
            let mut cmd = tokio::process::Command::new("/bin/sh");
            cmd.args(["-c", "pwd -P; printf '%s' \"$HOME\""])
                .current_dir("/")
                .stdout(std::process::Stdio::piped());
            // The entry point every SSH session's spawn takes.
            super::super::apply_run_as_at_home(&mut cmd, &super::super::RunAs::Daemon).unwrap();
            let out = cmd.output().await.unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            let mut lines = text.lines();
            let expect = std::fs::canonicalize(&home).unwrap();
            assert_eq!(lines.next().map(std::path::PathBuf::from), Some(expect));
            assert!(
                !lines.next().unwrap_or("").is_empty(),
                "HOME is set for the child"
            );
        }

        /// FR-97 P5b — a session's child starts in its account's home, and a
        /// home it cannot enter leaves it where it was rather than failing the
        /// spawn (sshd's fallback). The real `chdir`, in a real child.
        #[tokio::test]
        async fn a_session_starts_in_its_home_or_where_it_was() {
            async fn pwd(home: &str) -> String {
                let acct = Account {
                    uid: 0,
                    gid: 0,
                    groups: vec![],
                    home: home.into(),
                    name: "p5b".into(),
                };
                let mut cmd = tokio::process::Command::new("/bin/sh");
                cmd.args(["-c", "pwd -P"]).current_dir("/");
                start_in_home(&mut cmd, &acct);
                let out = cmd.output().await.expect("spawn");
                assert!(out.status.success(), "{out:?}");
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            let home = std::env::temp_dir().join(format!("p5b-home-{}", std::process::id()));
            std::fs::create_dir_all(&home).unwrap();
            let real = std::fs::canonicalize(&home).unwrap();
            assert_eq!(pwd(home.to_str().unwrap()).await, real.to_str().unwrap());
            assert_eq!(
                pwd("/definitely/not/a/home-p5b").await,
                "/",
                "a home it cannot enter leaves it where it was"
            );
            std::fs::remove_dir_all(&home).ok();
        }

        /// FR-97 P5a — `console_user` is a drop, never a gain: a root daemon
        /// drops to the person at the screen, a daemon that is that person
        /// runs as itself, and any other daemon is refused in words that name
        /// the mode and the person.
        #[test]
        fn console_user_drops_from_root_runs_as_itself_and_refuses_otherwise() {
            let person = Account {
                uid: 1000,
                gid: 1000,
                groups: vec![1000, 27],
                home: "/home/ana".into(),
                name: "ana".into(),
            };
            assert_eq!(console_drop(0, &person), Ok(true), "root drops");
            assert_eq!(console_drop(1000, &person), Ok(false), "ana is ana");
            let refused = console_drop(1001, &person).unwrap_err();
            assert!(refused.contains("`console_user`"), "{refused}");
            assert!(refused.contains("would run as ana"), "{refused}");
            assert!(refused.contains("uid 1001, not root"), "{refused}");
        }

        /// FR-90 P1h-3 — a group list longer than the system's NGROUPS_MAX
        /// (16 on macOS) loses its tail, in order; a shorter one, or a limit
        /// the system did not give, is untouched; and this host's own limit
        /// is one `setgroups` takes.
        #[test]
        fn a_group_list_is_cut_to_what_setgroups_takes() {
            let seventeen: Vec<libc::gid_t> = (100..117).collect();
            assert_eq!(
                within_ngroups_max(seventeen.clone(), 16),
                (100..116).collect::<Vec<_>>()
            );
            assert_eq!(within_ngroups_max(seventeen.clone(), 65536), seventeen);
            assert_eq!(within_ngroups_max(seventeen.clone(), -1), seventeen);
            assert_eq!(within_ngroups_max(seventeen.clone(), 0), seventeen);
            assert_eq!(within_ngroups_max(vec![20], 16), vec![20]);
            // SAFETY: sysconf takes a constant and touches no memory of ours.
            let here = unsafe { libc::sysconf(libc::_SC_NGROUPS_MAX) };
            assert!(here > 0, "this host gives an NGROUPS_MAX: {here}");
            #[cfg(target_os = "macos")]
            assert_eq!(here, 16, "macOS's NGROUPS_MAX");
        }

        #[test]
        fn root_is_refused_through_implicit_resolve_and_allowed_when_explicitly_named_as_root() {
            // Implicit resolution (`console_user`, `drop_to_std`, `account_ids`)
            // still refuses uid 0.
            match resolve("root") {
                Err(e) => assert!(e.contains("uid 0"), "unexpected refusal: {e}"),
                Ok(_) => panic!("implicit resolve('root') must remain refused"),
            }
            // Explicit `resolve_named("root")` succeeds iff this process is euid 0.
            let euid = unsafe { libc::geteuid() };
            match resolve_named("root") {
                Ok(acct) => {
                    assert_eq!(euid, 0, "resolve_named('root') must require euid 0");
                    assert_eq!(acct.uid, 0);
                    assert_eq!(acct.name, "root");
                }
                Err(e) => {
                    assert_ne!(euid, 0, "unexpected refusal as root: {e}");
                    assert!(e.contains("not running as root"), "unexpected error: {e}");
                }
            }
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn direct_sftp_requires_the_credentials_prepared_for_the_child() {
            use super::super::{RunAs, prepare_ssh_child};

            let prepare = |who| prepare_ssh_child(&mut tokio::process::Command::new("true"), &who);
            assert!(prepare(RunAs::Daemon).unwrap());
            assert!(prepare(RunAs::Named("missing-user-mh-001".into())).is_err());
            if resolve_named("root").is_ok() {
                assert!(prepare(RunAs::Named("root".into())).unwrap());
            }
            if resolve("nobody").is_ok() {
                assert!(!prepare(RunAs::Named("nobody".into())).unwrap());
            }
        }

        #[test]
        fn a_missing_account_is_named_in_the_error() {
            let e = resolve("definitely-not-a-real-account-xyz").unwrap_err();
            assert!(e.contains("no local account"), "unexpected error: {e}");
        }

        #[test]
        fn an_account_with_a_nul_byte_is_refused() {
            let e = resolve("na\0me").unwrap_err();
            assert!(e.contains("NUL"), "unexpected error: {e}");
        }

        /// The primary group is always in the list handed to `setgroups`, so a
        /// child can never end up with fewer privileges than its own group.
        #[test]
        fn a_resolvable_account_carries_its_primary_group() {
            // `nobody` exists on essentially every Linux image, including the
            // CI runner. Skip rather than fail where it doesn't.
            let Ok(acct) = resolve("nobody") else {
                return;
            };
            assert!(acct.uid != 0);
            assert!(
                acct.groups.contains(&acct.gid),
                "primary gid {} missing from {:?}",
                acct.gid,
                acct.groups
            );
        }
    }
}

/// Dropping a running execution is not cleanup evidence. A panic or task abort
/// can return its semaphore permit while a child is still being killed; latch
/// failure until the process is restarted instead of acknowledging revocation.
struct ExecCompletion<'a> {
    failed: &'a AtomicBool,
    complete: bool,
}
impl<'a> ExecCompletion<'a> {
    fn new(failed: &'a AtomicBool) -> Self {
        Self {
            failed,
            complete: false,
        }
    }
    fn confirm(&mut self) {
        self.complete = true;
    }
}
impl Drop for ExecCompletion<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.failed.store(true, Ordering::SeqCst);
        }
    }
}

/// Atomic in-flight + pre-spawn cancellation registry guarded by one mutex so
/// cancellation arriving during owner consent or before process registration
/// can NEVER race past process admission (`P1 #4`, `P1 #5`).
#[derive(Default)]
struct InflightRegistry {
    active: HashMap<String, oneshot::Sender<()>>,
    cancelled: HashMap<String, std::time::Instant>,
}

const ENGINE_CANCEL_TTL: std::time::Duration = std::time::Duration::from_secs(600);
const ENGINE_CANCEL_MAX: usize = 4_096;

impl InflightRegistry {
    fn prune_cancelled(&mut self, now: std::time::Instant) {
        self.cancelled
            .retain(|_, ts| now.saturating_duration_since(*ts) <= ENGINE_CANCEL_TTL);
        while self.cancelled.len() > ENGINE_CANCEL_MAX {
            let Some(oldest) = self
                .cancelled
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.cancelled.remove(&oldest);
        }
    }
}

/// Serialises + bounds every exec on this device.
pub struct ExecEngine {
    sem: Arc<Semaphore>,
    inflight: Mutex<InflightRegistry>,
    closing: AtomicBool,
    cleanup_failed: AtomicBool,
    final_drain_timeout: std::time::Duration,
}

impl Default for ExecEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecEngine {
    pub fn new() -> Self {
        Self {
            sem: Arc::new(Semaphore::new(exec_limits::MAX_CONCURRENT_PER_AGENT)),
            inflight: Mutex::new(InflightRegistry::default()),
            closing: AtomicBool::new(false),
            cleanup_failed: AtomicBool::new(false),
            final_drain_timeout: FINAL_OUTPUT_DRAIN_TIMEOUT,
        }
    }

    /// Override the bounded final pipe drain timeout (defaults to
    /// [`FINAL_OUTPUT_DRAIN_TIMEOUT`] = `2,000 ms`).
    pub fn with_final_drain_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.final_drain_timeout = timeout.max(std::time::Duration::from_millis(50));
        self
    }

    /// Cancel an in-flight or pre-spawn request atomically under the admission
    /// lock (`P1 #4`, `P1 #5`). Returns whether a running process was signaled.
    /// Even when no process has spawned yet, records `request_id` so subsequent
    /// process admission refuses with `cancelled_before_start`!
    pub async fn cancel(&self, request_id: &str) -> bool {
        let mut reg = self.inflight.lock().await;
        let now = std::time::Instant::now();
        reg.prune_cancelled(now);
        reg.cancelled.insert(request_id.to_string(), now);
        match reg.active.remove(request_id) {
            Some(tx) => {
                let _ = tx.send(());
                true
            }
            None => false,
        }
    }

    /// Check whether `request_id` has already been cancelled in this engine.
    pub async fn is_cancelled(&self, request_id: &str) -> bool {
        let mut reg = self.inflight.lock().await;
        reg.prune_cancelled(std::time::Instant::now());
        reg.cancelled.contains_key(request_id)
    }

    /// Freeze admission, cancel every command, then wait until every execution
    /// permit is returned AFTER spawn_and_wait has killed and reaped its child.
    /// Sending cancel alone is not completion evidence. Failure stays frozen.
    pub async fn close_all_and_wait(&self) -> Result<(), String> {
        {
            let mut reg = self.inflight.lock().await;
            self.closing.store(true, Ordering::SeqCst);
            for (_, cancel) in reg.active.drain() {
                let _ = cancel.send(());
            }
        }
        let _all = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.sem
                .clone()
                .acquire_many_owned(exec_limits::MAX_CONCURRENT_PER_AGENT as u32),
        )
        .await
        .map_err(|_| "commands did not finish cleanup within 15 seconds".to_string())?
        .map_err(|_| "command completion semaphore closed".to_string())?;
        if self.cleanup_failed.load(Ordering::SeqCst) {
            return Err("a command's process-tree cleanup was not confirmed".into());
        }
        Ok(())
    }

    /// Only the close coordinator may reopen after all device scopes and the
    /// exact server revision have completed. No config or policy is changed.
    pub fn resume_after_close(&self) -> Result<(), String> {
        if self.cleanup_failed.load(Ordering::SeqCst)
            || self.sem.available_permits() != exec_limits::MAX_CONCURRENT_PER_AGENT
        {
            return Err("commands are still cleaning up".into());
        }
        self.closing.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Run one command to completion (or timeout / cancel). Its stdin is
    /// empty (NUL / `/dev/null`), which is what Fleet RPC has always given.
    pub async fn run(&self, req: ExecRequest, redactor: &Redactor) -> ExecOutcome {
        self.run_fed(req, redactor, None).await
    }

    /// [`run`](Self::run), with the command's stdin fed from `stdin` when it
    /// is `Some`: every chunk in order, then end-of-input when the sender is
    /// dropped. MeshHarbor SSH passes the client's stdin here, so
    /// `ssh node 'cat > f' < file` and `tar c . | ssh node 'tar x'` work.
    /// Before, the command read NUL and the client's bytes were dropped
    /// without a word.
    ///
    /// Everything else is unchanged: the same timeout, output ceiling,
    /// redaction and tree-kill. Output is still buffered, so a command that
    /// PROMPTS waits for input the caller cannot see; `ssh -n` is the answer
    /// for commands that must not read stdin.
    pub async fn run_fed(
        &self,
        req: ExecRequest,
        redactor: &Redactor,
        stdin: Option<StdinFeed>,
    ) -> ExecOutcome {
        // Pre-spawn refusal gates: never spawn if cancelled before start or if
        // required secret material is missing/expired.
        if req.cancel_tombstone {
            return ExecOutcome::cancelled_before_start();
        }
        if req.requires_secrets && !req.secrets_available {
            return ExecOutcome::secret_expired();
        }

        // FR-55 — hold the machine awake for as long as this command runs.
        // Dropped on EVERY return below (timeout, refusal, spawn failure, a
        // clean exit), which is why it is a guard and not a pair of calls.
        let _awake = crate::power::ActivityGuard::new(crate::power::shared_activity());
        // Re-clamp rather than trust the wire: the server clamps too, but a
        // forged frame reaching a compromised control plane must not be able
        // to ask for an unbounded run.
        let timeout_ms = exec_limits::clamp_timeout_ms(req.timeout_ms);
        let max_output = exec_limits::clamp_output_bytes(req.max_output_bytes);

        let (program, args) = if req.argv.is_some() {
            ("", Vec::new())
        } else {
            match resolve_shell(&req.shell) {
                Ok(v) => v,
                Err(e) => return ExecOutcome::failed(e),
            }
        };

        // Refuse rather than queue: a caller blocked on a deadline would
        // rather get a fast "busy" than a slow timeout.
        let Ok(_permit) = self.sem.clone().try_acquire_owned() else {
            return ExecOutcome::failed(format!(
                "device is already running {} commands (the per-device limit)",
                exec_limits::MAX_CONCURRENT_PER_AGENT
            ));
        };

        let effective_redactor = redactor.with_attempt_secrets(&req.secret_values);
        let inflight_key = req
            .attempt_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| req.request_id.clone());

        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut reg = self.inflight.lock().await;
            reg.prune_cancelled(std::time::Instant::now());
            if self.closing.load(Ordering::SeqCst) {
                return ExecOutcome::failed(
                    "device access is being withdrawn; command admission is paused",
                );
            }
            // Atomic pre-spawn cancellation check under the admission lock (`P1 #4`, `P1 #5`):
            // catches BOTH in-engine cancellation (racing consent/claim) AND durable tombstones!
            if reg.cancelled.contains_key(&inflight_key)
                || reg.cancelled.contains_key(&req.request_id)
                || shared_jobs().is_attempt_cancelled(&inflight_key)
                || shared_jobs().is_attempt_cancelled(&req.request_id)
            {
                return ExecOutcome::cancelled_before_start();
            }
            reg.active.insert(inflight_key.clone(), cancel_tx);
        }
        let mut completion = ExecCompletion::new(&self.cleanup_failed);

        info!(
            request_id = %req.request_id,
            attempt_id = ?req.attempt_id,
            caller = %req.caller,
            shell = %req.shell,
            timeout_ms,
            "fleet-rpc: running command"
        );

        let started = std::time::Instant::now();
        let cancel = async move {
            let _ = cancel_rx.await;
        };
        let mut outcome = self
            .spawn_and_wait(
                &req,
                program,
                &args,
                Some(timeout_ms),
                Output::Buffered { max_output },
                cancel,
                stdin,
            )
            .await;
        outcome.duration_ms = started.elapsed().as_millis() as u64;

        self.inflight.lock().await.active.remove(&inflight_key);

        // Redact the bytes, tagged chunks, and text views with per-attempt
        // secret literals included.
        outcome.stdout_bytes = effective_redactor.apply_bytes(&outcome.stdout_bytes);
        outcome.stderr_bytes = effective_redactor.apply_bytes(&outcome.stderr_bytes);
        let mut out_off = 0u64;
        let mut err_off = 0u64;
        for chunk in &mut outcome.output_chunks {
            chunk.data = effective_redactor.apply_bytes(&chunk.data);
            match chunk.stream {
                OutStream::Stdout => {
                    chunk.stream_offset = out_off;
                    out_off = out_off.saturating_add(chunk.data.len() as u64);
                }
                OutStream::Stderr => {
                    chunk.stream_offset = err_off;
                    err_off = err_off.saturating_add(chunk.data.len() as u64);
                }
            }
        }
        outcome.stdout = String::from_utf8_lossy(&outcome.stdout_bytes).into_owned();
        outcome.stderr = String::from_utf8_lossy(&outcome.stderr_bytes).into_owned();
        if let Some(err) = outcome.error.take() {
            outcome.error = Some(effective_redactor.apply(&err));
        }

        info!(
            request_id = %req.request_id,
            exit_code = ?outcome.exit_code,
            process_outcome = ?outcome.process_outcome,
            containment = ?outcome.containment_status,
            drain = ?outcome.output_drain_status,
            duration_ms = outcome.duration_ms,
            truncated = outcome.truncated,
            error = ?outcome.error,
            "fleet-rpc: command finished"
        );
        completion.confirm();
        outcome
    }

    /// FR-89 — [`run_fed`](Self::run_fed)'s streaming twin, for MeshHarbor SSH:
    /// the command's output goes to `sink` as it is read, redacted on the
    /// way, with **no ceiling and no wall clock**. `req.timeout_ms` and
    /// `req.max_output_bytes` are ignored; what bounds the run is the caller:
    /// `abort` (the SSH channel closing, the client disconnecting) or
    /// [`cancel`](Self::cancel), either of which kills the process tree. A
    /// sink that is not drained does not end the run either — it stops the
    /// command, which blocks on a full pipe at no cost to the daemon.
    ///
    /// Everything else is `run_fed`'s: the same shell resolution, the same
    /// `RunAs` refusals, the same per-device permit (refuse, never queue), the
    /// same redaction — now over the stream — and the same tree kill. Fleet
    /// RPC never calls this; its wire is one bounded answer.
    pub async fn run_streamed(
        &self,
        req: ExecRequest,
        redactor: &Redactor,
        stdin: Option<StdinFeed>,
        sink: ChunkSink,
        abort: tokio_util::sync::CancellationToken,
    ) -> StreamedOutcome {
        // FR-55 — as in `run_fed`: held for the whole run, dropped on every
        // return below.
        let _awake = crate::power::ActivityGuard::new(crate::power::shared_activity());

        let (program, args) = match resolve_shell(&req.shell) {
            Ok(v) => v,
            Err(e) => return StreamedOutcome::failed(e),
        };
        // The caller went away while this was queued (an SSH channel closed
        // during the consent wait): a command nobody is reading must not
        // start, let alone run to completion as SYSTEM/root.
        if abort.is_cancelled() {
            return StreamedOutcome::failed("the caller went away before the command started");
        }
        let Ok(_permit) = self.sem.clone().try_acquire_owned() else {
            return StreamedOutcome::failed(format!(
                "device is already running {} commands (the per-device limit)",
                exec_limits::MAX_CONCURRENT_PER_AGENT
            ));
        };

        let (cancel_tx, cancel_rx) = oneshot::channel();
        {
            let mut reg = self.inflight.lock().await;
            reg.prune_cancelled(std::time::Instant::now());
            if self.closing.load(Ordering::SeqCst) {
                return StreamedOutcome::failed(
                    "device access is being withdrawn; command admission is paused",
                );
            }
            if reg.cancelled.contains_key(&req.request_id) {
                return StreamedOutcome::failed("attempt cancelled before start");
            }
            reg.active.insert(req.request_id.clone(), cancel_tx);
        }
        let mut completion = ExecCompletion::new(&self.cleanup_failed);

        info!(
            request_id = %req.request_id,
            caller = %req.caller,
            shell = %req.shell,
            "exec: streaming command"
        );

        // Readers → raw (bounded) → the redaction stage → sink (bounded, the
        // caller's). Each bound is small, so a stalled consumer stops the
        // readers within a few chunks and the child blocks on its pipe.
        let (raw_tx, raw_rx) = tokio::sync::mpsc::channel::<Chunk>(RAW_QUEUE);
        let stage = tokio::spawn(redact_stage(raw_rx, redactor.clone(), sink));
        let cancel = async move {
            tokio::select! {
                _ = cancel_rx => {}
                _ = abort.cancelled() => {}
            }
        };

        let started = std::time::Instant::now();
        let outcome = self
            .spawn_and_wait(
                &req,
                program,
                &args,
                None,
                Output::Streamed { raw: raw_tx },
                cancel,
                stdin,
            )
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;
        // Every reader has returned (`spawn_and_wait` joins them) and the last
        // raw sender went with the output mode, so the stage now sees EOF,
        // flushes what it held and drops the sink. Awaited BEFORE the outcome
        // is reported: the consumer must see the last chunk before the exit
        // status.
        let bytes = stage.await.unwrap_or(0);

        self.inflight.lock().await.active.remove(&req.request_id);

        // The error string leaves the host — see `run_fed`.
        let error = outcome.error.map(|e| redactor.apply(&e));

        info!(
            request_id = %req.request_id,
            exit_code = ?outcome.exit_code,
            duration_ms,
            bytes,
            error = ?error,
            "exec: streamed command finished"
        );
        completion.confirm();
        StreamedOutcome {
            exit_code: outcome.exit_code,
            duration_ms,
            bytes,
            error,
        }
    }

    fn observed_child_exit(
        &self,
        result: std::io::Result<std::process::ExitStatus>,
    ) -> (Option<std::process::ExitStatus>, Option<String>) {
        match result {
            Ok(status) => (Some(status), None),
            Err(error) => {
                self.cleanup_failed.store(true, Ordering::SeqCst);
                (
                    None,
                    Some(format!(
                        "cleanup unconfirmed: waiting for the command failed: {error}"
                    )),
                )
            }
        }
    }

    // 8 params: the resolved shell, the bounds, the output mode, the cancel
    // and the stdin feed are each decided by the caller; a struct would only
    // rename them.
    #[allow(clippy::too_many_arguments)]
    async fn spawn_and_wait(
        &self,
        req: &ExecRequest,
        program: &str,
        args: &[&str],
        timeout_ms: Option<u64>,
        output: Output,
        cancel: impl std::future::Future<Output = ()>,
        stdin: Option<StdinFeed>,
    ) -> ExecOutcome {
        #[cfg(windows)]
        let command = utf8_wrapped(program, &req.command);
        #[cfg(not(windows))]
        let command = req.command.clone();

        // Console-user sessions cannot go through `tokio::process`: on Windows
        // the identity is chosen at `CreateProcessAsUserW` time, so the token
        // has to be supplied at spawn. Everything around this — the permit,
        // the cancel registration, redaction, the duration — is the caller's
        // and is unaffected; the branch only replaces the spawn, and the
        // replacement enforces the same timeout, ceiling and tree-kill.
        #[cfg(windows)]
        if matches!(req.run_as, RunAs::ConsoleUser) {
            // FR-97 P5b — an SSH session with no directory of its own starts
            // in the person's profile, as OpenSSH starts it.
            let start_in = if req.start_in_home && req.cwd.is_none() && ssh_starts_in_home() {
                win_console::StartIn::Profile
            } else {
                win_console::StartIn::Dir(req.cwd.clone())
            };
            let outcome = win_console::run(
                program,
                args,
                &command,
                req.argv.as_ref(),
                &req.env,
                start_in,
                timeout_ms,
                output,
                cancel,
                stdin,
            )
            .await;
            if outcome
                .error
                .as_deref()
                .is_some_and(|e| e.starts_with("cleanup unconfirmed:"))
            {
                self.cleanup_failed.store(true, Ordering::SeqCst);
            }
            return outcome;
        }

        let (mut cmd, display_program) = if let Some((ref prog, ref argv_args)) = req.argv {
            let mut c = tokio::process::Command::new(prog);
            c.args(argv_args);
            (c, prog.as_str())
        } else {
            let mut c = tokio::process::Command::new(program);
            c.args(args)
                // The caller's command is ONE argv element. Nothing in it can
                // escape into our own argv.
                .arg(&command);
            (c, program)
        };
        cmd
            // A pipe only when someone feeds it; otherwise NUL, as ever, so a
            // command that reads stdin sees end-of-input at once.
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(dir) = &req.cwd {
            cmd.current_dir(dir);
        }
        #[cfg(windows)]
        {
            // CREATE_NO_WINDOW — the daemon may run in an interactive
            // session; a console flashing on the user's desktop for every
            // diagnostic would be its own bug report.
            cmd.creation_flags(0x0800_0000);
        }
        #[cfg(unix)]
        {
            // Lead a new process group so a timeout can signal the whole
            // tree, not just the shell that spawned it.
            cmd.process_group(0);
        }

        // Privilege LAST, so nothing configured after it could quietly undo
        // the drop, and so a refusal costs nothing that was already spawned.
        // FR-97 P5b — an SSH session with no directory of its own starts in
        // the person's home, as sshd starts it.
        let applied = if req.start_in_home && req.cwd.is_none() {
            apply_run_as_at_home(&mut cmd, &req.run_as)
        } else {
            apply_run_as(&mut cmd, &req.run_as)
        };
        if let Err(e) = applied {
            warn!(
                request_id = %req.request_id, caller = %req.caller,
                run_as = %req.run_as.label(),
                "exec: refusing to run — the requested identity is unavailable"
            );
            return ExecOutcome::failed(e);
        }
        // Apply validated typed environment bindings AFTER credential sanitization.
        for (k, v) in &req.env {
            if !k.is_empty() && !k.contains('\0') && !k.contains('=') && !v.contains('\0') {
                cmd.env(k, v);
            }
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return ExecOutcome::failed(format!(
                    "shell {display_program:?} is not installed on this device"
                ));
            }
            Err(e) => {
                return ExecOutcome::failed(format!("failed to start {display_program:?}: {e}"));
            }
        };
        let pid = child.id();

        // On Windows attach the spawned child to a KILL_ON_JOB_CLOSE Job Object
        // so timeout/cancel confirms tree containment cleanly.
        #[cfg(windows)]
        let win_job = WinChildJob::attach_child(&child);

        let child_stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            if let Some(ref s) = child_stdin {
                tunnel_core::tcp_perf::tune_pipe_fd(s.as_raw_fd());
            }
            if let Some(ref s) = stdout {
                tunnel_core::tcp_perf::tune_pipe_fd(s.as_raw_fd());
            }
            if let Some(ref s) = stderr {
                tunnel_core::tcp_perf::tune_pipe_fd(s.as_raw_fd());
            }
        }
        let feeder = stdin.map(|feed| tokio::spawn(feed_child_stdin(child_stdin, feed)));
        let shared_capture = Arc::new(std::sync::Mutex::new(PipeCaptureBuffer::default()));
        let (mut out_task, mut err_task) = match output {
            // One shared budget across both streams — "combined ceiling" is
            // what the wire promises, while capturing tagged stdout/stderr
            // chunks with independent monotonic offsets and exact per-stream
            // truncation counts.
            Output::Buffered { max_output } => {
                let budget = Arc::new(AtomicU64::new(max_output));
                (
                    tokio::spawn(read_capped_tagged(
                        stdout,
                        OutStream::Stdout,
                        budget.clone(),
                        Arc::clone(&shared_capture),
                    )),
                    tokio::spawn(read_capped_tagged(
                        stderr,
                        OutStream::Stderr,
                        budget,
                        Arc::clone(&shared_capture),
                    )),
                )
            }
            Output::Streamed { raw } => (
                tokio::spawn(read_streamed(stdout, OutStream::Stdout, raw.clone())),
                tokio::spawn(read_streamed(stderr, OutStream::Stderr, raw)),
            ),
        };

        // No wall clock (`None`) is an arm that never fires, not a long one:
        // a streamed command's lifetime is its caller's.
        let timeout = async move {
            match timeout_ms {
                Some(ms) => tokio::time::sleep(std::time::Duration::from_millis(ms)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timeout);
        tokio::pin!(cancel);

        enum WaitKind {
            Exited(Option<std::process::ExitStatus>, Option<String>),
            TimedOut(Result<ExecContainmentStatus, String>),
            Cancelled(Result<ExecContainmentStatus, String>),
        }

        let wait_kind = tokio::select! {
            res = child.wait() => {
                let (st, err) = self.observed_child_exit(res);
                WaitKind::Exited(st, err)
            }
            _ = &mut timeout => {
                #[cfg(windows)]
                let containment = kill_tree_with_job(&mut child, pid, win_job.as_ref()).await;
                #[cfg(not(windows))]
                let containment = kill_tree(&mut child, pid).await.map(|()| ExecContainmentStatus::BestEffortPgid);
                if containment.is_err() { self.cleanup_failed.store(true, Ordering::SeqCst); }
                WaitKind::TimedOut(containment)
            }
            _ = &mut cancel => {
                #[cfg(windows)]
                let containment = kill_tree_with_job(&mut child, pid, win_job.as_ref()).await;
                #[cfg(not(windows))]
                let containment = kill_tree(&mut child, pid).await.map(|()| ExecContainmentStatus::BestEffortPgid);
                if containment.is_err() { self.cleanup_failed.store(true, Ordering::SeqCst); }
                WaitKind::Cancelled(containment)
            }
        };
        // The command is gone. A feeder still waiting on a client that has
        // not sent EOF has nothing left to write to: end it here rather than
        // leaving it parked until the session drops its sender.
        if let Some(feeder) = feeder {
            feeder.abort();
        }

        // Enforce the `2,000 ms` bounded final drain timeout so an escaped
        // descendant holding stdout/stderr FDs open can never hang the runner.
        let drain_completed = tokio::time::timeout(self.final_drain_timeout, async {
            let _ = (&mut out_task).await;
            let _ = (&mut err_task).await;
        })
        .await
        .is_ok();
        if !drain_completed {
            out_task.abort();
            err_task.abort();
        }

        let captured = {
            let mut g = shared_capture.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *g)
        };
        let truncated_stdout_bytes = captured.truncated_stdout_bytes;
        let truncated_stderr_bytes = captured.truncated_stderr_bytes;
        let any_truncated = truncated_stdout_bytes > 0 || truncated_stderr_bytes > 0;

        let output_drain_status = if !drain_completed {
            ExecOutputDrainStatus::IncompleteInheritedFd
        } else if any_truncated {
            ExecOutputDrainStatus::Truncated
        } else {
            ExecOutputDrainStatus::Complete
        };

        let (status, error, process_outcome, mut containment_status) = match wait_kind {
            WaitKind::Exited(st, err) => {
                if err.is_some() {
                    (
                        st,
                        err,
                        ExecProcessOutcome::Unknown,
                        ExecContainmentStatus::Unconfirmed,
                    )
                } else {
                    let proc_out = if st.and_then(|s| s.code()).is_some() {
                        ExecProcessOutcome::Exited
                    } else {
                        ExecProcessOutcome::Killed
                    };
                    (st, None, proc_out, ExecContainmentStatus::ConfirmedClean)
                }
            }
            WaitKind::TimedOut(res) => match res {
                Ok(c) => (
                    None,
                    Some(format!(
                        "timed out after {}ms",
                        timeout_ms.unwrap_or_default()
                    )),
                    ExecProcessOutcome::TimedOut,
                    c,
                ),
                Err(e) => (
                    None,
                    Some(format!("cleanup unconfirmed: {e}")),
                    ExecProcessOutcome::TimedOut,
                    ExecContainmentStatus::Unconfirmed,
                ),
            },
            WaitKind::Cancelled(res) => match res {
                Ok(c) => (
                    None,
                    Some("cancelled by the caller".to_string()),
                    ExecProcessOutcome::Killed,
                    c,
                ),
                Err(e) => (
                    None,
                    Some(format!("cleanup unconfirmed: {e}")),
                    ExecProcessOutcome::Killed,
                    ExecContainmentStatus::Unconfirmed,
                ),
            },
        };

        // If an escaped descendant kept stdout/stderr open past the 2,000 ms
        // drain deadline, containment is demonstrably unconfirmed!
        if !drain_completed {
            containment_status = ExecContainmentStatus::Unconfirmed;
        }

        // The text views are filled after redaction (`run_fed`).
        ExecOutcome {
            exit_code: status.and_then(|s| s.code()),
            stdout: String::new(),
            stderr: String::new(),
            stdout_bytes: captured.stdout_bytes,
            stderr_bytes: captured.stderr_bytes,
            truncated: any_truncated,
            duration_ms: 0,
            error,
            process_outcome,
            containment_status,
            output_drain_status,
            truncated_stdout_bytes,
            truncated_stderr_bytes,
            output_chunks: captured.chunks,
        }
    }
}

/// Copy `feed` into the command's stdin, then close it (end-of-input).
///
/// A failed write means the command stopped reading (it exited, or closed its
/// stdin): the rest of the caller's bytes have nowhere to go, and are dropped
/// with the pipe. The caller aborts this task once the command is gone, so it
/// never waits on a client that never sends EOF.
async fn feed_child_stdin(sin: Option<tokio::process::ChildStdin>, mut feed: StdinFeed) {
    use tokio::io::AsyncWriteExt;
    let Some(mut sin) = sin else {
        return;
    };
    while let Some(chunk) = feed.recv().await {
        if sin.write_all(&chunk).await.is_err() {
            return;
        }
    }
    let _ = sin.flush().await;
    drop(sin);
}

/// How a run's output leaves the spawn path.
enum Output {
    /// Fleet RPC: collect both streams up to ONE combined ceiling, then hand
    /// them back in the outcome.
    Buffered { max_output: u64 },
    /// MeshHarbor SSH (FR-89): hand each read to the redaction stage as it
    /// arrives; the outcome carries no bytes.
    Streamed {
        raw: tokio::sync::mpsc::Sender<Chunk>,
    },
}

/// One pipe read, and so one chunk at most. 128 KiB on normal hosts (32 KiB on
/// constrained hosts) matches the SFTP pump and amortizes pipe/redaction overhead.
const STREAM_READ: usize = 128 * 1024;
const STREAM_READ_CONSTRAINED: usize = 32 * 1024;

fn stream_read_buf_size() -> usize {
    if tunnel_core::tcp_perf::is_constrained() {
        STREAM_READ_CONSTRAINED
    } else {
        STREAM_READ
    }
}
/// Raw chunks, both streams, waiting for the redaction stage.
const RAW_QUEUE: usize = 4;
/// How long a held partial word waits for more bytes before the stage
/// flushes it anyway — so a prompt with no trailing newline reaches the
/// caller while the command waits for an answer.
const IDLE_FLUSH: std::time::Duration = std::time::Duration::from_millis(150);

/// Drain one pipe into the raw channel, one chunk per read, with no ceiling.
///
/// A full channel parks this reader, and that IS the backpressure: the OS
/// pipe fills and the child blocks on `write`. Once the receiver is gone the
/// rest is read and discarded, so the child can still finish — or be killed —
/// rather than hang forever on a pipe nobody drains. The return shape matches
/// [`read_capped`] so the two are interchangeable at the join.
async fn read_streamed<R>(
    reader: Option<R>,
    stream: OutStream,
    raw: tokio::sync::mpsc::Sender<Chunk>,
) -> (Vec<u8>, bool)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut reader) = reader else {
        return (Vec::new(), false);
    };
    let mut buf = vec![0u8; stream_read_buf_size()];
    let mut delivering = true;
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if delivering
                    && raw
                        .send(Chunk {
                            stream,
                            bytes: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                {
                    delivering = false;
                }
            }
        }
    }
    (Vec::new(), false)
}

/// The one place a streamed run's bytes are redacted: raw chunks in, masked
/// chunks out, one [`StreamRedactor`] per stream. Returns the bytes it sent.
///
/// Sitting between the readers and the sink keeps it platform-neutral — the
/// tokio pipes and the Windows console-user drain threads feed the same
/// channel — and gives the idle flush one timer instead of one per reader.
/// Ends when the raw channel closes (every reader is done) or when the sink
/// is gone, in which case it stops at once: a consumer that left is not
/// worth masking for, and dropping the raw receiver is what tells the
/// readers to discard.
async fn redact_stage(
    mut raw: tokio::sync::mpsc::Receiver<Chunk>,
    redactor: Redactor,
    sink: ChunkSink,
) -> u64 {
    let mut out = StreamRedactor::new(&redactor);
    let mut err = StreamRedactor::new(&redactor);
    let mut sent = 0u64;
    loop {
        let next = if out.is_holding() || err.is_holding() {
            match tokio::time::timeout(IDLE_FLUSH, raw.recv()).await {
                Ok(next) => next,
                Err(_waited) => {
                    for (stream, r) in
                        [(OutStream::Stdout, &mut out), (OutStream::Stderr, &mut err)]
                    {
                        let bytes = r.idle_flush();
                        if !bytes.is_empty() {
                            sent += bytes.len() as u64;
                            if sink.send(Chunk { stream, bytes }).await.is_err() {
                                return sent;
                            }
                        }
                    }
                    continue;
                }
            }
        } else {
            raw.recv().await
        };
        match next {
            Some(Chunk { stream, bytes }) => {
                let r = match stream {
                    OutStream::Stdout => &mut out,
                    OutStream::Stderr => &mut err,
                };
                let bytes = r.push_owned(bytes);
                if !bytes.is_empty() {
                    sent += bytes.len() as u64;
                    if sink.send(Chunk { stream, bytes }).await.is_err() {
                        return sent;
                    }
                }
            }
            None => {
                for (stream, r) in [(OutStream::Stdout, &mut out), (OutStream::Stderr, &mut err)] {
                    let bytes = r.finish();
                    if !bytes.is_empty() {
                        sent += bytes.len() as u64;
                        if sink.send(Chunk { stream, bytes }).await.is_err() {
                            return sent;
                        }
                    }
                }
                return sent;
            }
        }
    }
}

/// Shared buffer populated incrementally by `read_capped_tagged` so bytes
/// captured before a `2,000 ms` inherited-FD drain timeout are preserved.
#[derive(Debug, Default)]
struct PipeCaptureBuffer {
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
    stdout_offset: u64,
    stderr_offset: u64,
    truncated_stdout_bytes: u64,
    truncated_stderr_bytes: u64,
    chunks: Vec<TaggedOutputChunk>,
}

/// Drain one pipe with tagged `stdout`/`stderr` chunks and independent monotonic
/// stream offsets. Once the shared capture budget is exhausted, continues
/// draining to EOF (or until aborted on the `2,000 ms` final drain timeout) so
/// the child NEVER deadlocks on a full pipe, recording exact truncated bytes.
async fn read_capped_tagged<R>(
    reader: Option<R>,
    stream: OutStream,
    budget: Arc<AtomicU64>,
    sink: Arc<std::sync::Mutex<PipeCaptureBuffer>>,
) -> (Vec<u8>, bool)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut reader) = reader else {
        return (Vec::new(), false);
    };
    let mut chunk = [0u8; 8192];
    let mut truncated = false;
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                if truncated {
                    let mut g = sink.lock().unwrap_or_else(|e| e.into_inner());
                    match stream {
                        OutStream::Stdout => {
                            g.truncated_stdout_bytes =
                                g.truncated_stdout_bytes.saturating_add(n as u64);
                        }
                        OutStream::Stderr => {
                            g.truncated_stderr_bytes =
                                g.truncated_stderr_bytes.saturating_add(n as u64);
                        }
                    }
                    continue;
                }
                let allowed = loop {
                    let left = budget.load(Ordering::Relaxed);
                    let take = (n as u64).min(left);
                    if budget
                        .compare_exchange_weak(
                            left,
                            left - take,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        break take as usize;
                    }
                };
                let dropped = n - allowed;
                let mut g = sink.lock().unwrap_or_else(|e| e.into_inner());
                if allowed > 0 {
                    let slice = &chunk[..allowed];
                    let stream_offset = match stream {
                        OutStream::Stdout => {
                            let off = g.stdout_offset;
                            g.stdout_bytes.extend_from_slice(slice);
                            g.stdout_offset = g.stdout_offset.saturating_add(allowed as u64);
                            off
                        }
                        OutStream::Stderr => {
                            let off = g.stderr_offset;
                            g.stderr_bytes.extend_from_slice(slice);
                            g.stderr_offset = g.stderr_offset.saturating_add(allowed as u64);
                            off
                        }
                    };
                    g.chunks.push(TaggedOutputChunk {
                        stream,
                        stream_offset,
                        data: slice.to_vec(),
                    });
                }
                if dropped > 0 {
                    truncated = true;
                    match stream {
                        OutStream::Stdout => {
                            g.truncated_stdout_bytes =
                                g.truncated_stdout_bytes.saturating_add(dropped as u64);
                        }
                        OutStream::Stderr => {
                            g.truncated_stderr_bytes =
                                g.truncated_stderr_bytes.saturating_add(dropped as u64);
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    (Vec::new(), truncated)
}

#[cfg(windows)]
struct WinChildJob(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for WinChildJob {}
#[cfg(windows)]
unsafe impl Sync for WinChildJob {}

#[cfg(windows)]
impl WinChildJob {
    fn attach_child(child: &tokio::process::Child) -> Option<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        let raw_proc = child.raw_handle()?;
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if set_ok == 0 {
                CloseHandle(job);
                return None;
            }
            let assign_ok = AssignProcessToJobObject(job, raw_proc as _);
            if assign_ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }

    fn terminate(&self) -> Result<(), String> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        let ok = unsafe { TerminateJobObject(self.0, 1) };
        if ok != 0 {
            Ok(())
        } else {
            Err(format!(
                "TerminateJobObject failed: {}",
                std::io::Error::last_os_error()
            ))
        }
    }
}

#[cfg(windows)]
impl Drop for WinChildJob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
async fn kill_tree_with_job(
    child: &mut tokio::process::Child,
    pid: Option<u32>,
    job: Option<&WinChildJob>,
) -> Result<ExecContainmentStatus, String> {
    if let Some(j) = job {
        j.terminate()?;
        let _ = child.wait().await;
        return Ok(ExecContainmentStatus::ConfirmedClean);
    }
    kill_tree(child, pid).await?;
    Ok(ExecContainmentStatus::Unconfirmed)
}

// ────────────────────────────────────────────────────────────────────────────
// Durable `mh exec` v2 Jobs & Outbox Replay
// ────────────────────────────────────────────────────────────────────────────

/// Lifecycle state of a durable `mh exec` v2 job (`Starting -> Running ->
/// [Cancelling ->] Exited | Cancelled | Unknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecJobState {
    Starting,
    Running,
    Cancelling,
    Exited,
    Cancelled,
    Unknown,
}

impl ExecJobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Exited => "exited",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Exited | Self::Cancelled | Self::Unknown)
    }
}

/// Default per-job retained log ring cap (2 MiB on normal hosts, 256 KiB on
/// constrained hosts). Child output past this cap is still drained to EOF
/// (drain-past-cap) and rolled cleanly through the ring with monotonic offsets.
const DEFAULT_JOB_LOG_CAP: usize = 2 * 1024 * 1024;
const DEFAULT_JOB_LOG_CAP_CONSTRAINED: usize = 256 * 1024;
/// Maximum number of tracked jobs kept in memory / persisted catalog.
const MAX_RETAINED_JOBS: usize = 128;
/// Maximum single `ExecJobLogs` read window.
const MAX_LOG_READ_BYTES: usize = 1024 * 1024;
/// Bounded outbox capacity for completion results & streaming chunks across WS drops.
const OUTBOX_MAX_RESULTS: usize = 64;
const OUTBOX_MAX_CHUNKS: usize = 256;
const OUTBOX_TTL: std::time::Duration = std::time::Duration::from_secs(300);

fn default_job_log_cap() -> usize {
    if tunnel_core::tcp_perf::is_constrained() {
        DEFAULT_JOB_LOG_CAP_CONSTRAINED
    } else {
        DEFAULT_JOB_LOG_CAP
    }
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Bounded rolling log ring tracking monotonic absolute byte offsets PLUS
/// tagged `stdout`/`stderr` chunks with independent per-stream offsets so
/// streams are never inseparably conflated.
#[derive(Debug, Clone)]
struct JobLogRing {
    cap_bytes: usize,
    base_offset: u64,
    buf: std::collections::VecDeque<u8>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    tagged_chunks: std::collections::VecDeque<TaggedOutputChunk>,
    tagged_retained_bytes: usize,
    truncated: bool,
}

impl JobLogRing {
    fn new(cap_bytes: usize) -> Self {
        let cap = cap_bytes.max(1024);
        Self {
            cap_bytes: cap,
            base_offset: 0,
            buf: std::collections::VecDeque::new(),
            stdout_bytes: 0,
            stderr_bytes: 0,
            tagged_chunks: std::collections::VecDeque::new(),
            tagged_retained_bytes: 0,
            truncated: false,
        }
    }

    fn restore(
        cap_bytes: usize,
        base_offset: u64,
        bytes: Vec<u8>,
        stdout_bytes: u64,
        stderr_bytes: u64,
        truncated: bool,
    ) -> Self {
        let cap = cap_bytes.max(1024);
        let mut ring = Self {
            cap_bytes: cap,
            base_offset,
            buf: std::collections::VecDeque::new(),
            stdout_bytes,
            stderr_bytes,
            tagged_chunks: std::collections::VecDeque::new(),
            tagged_retained_bytes: 0,
            truncated,
        };
        if bytes.len() > cap {
            let skip = bytes.len() - cap;
            ring.base_offset = ring.base_offset.saturating_add(skip as u64);
            ring.buf.extend(&bytes[skip..]);
            ring.truncated = true;
        } else {
            ring.buf.extend(bytes);
        }
        ring
    }

    fn total_bytes(&self) -> u64 {
        self.base_offset.saturating_add(self.buf.len() as u64)
    }

    fn append(&mut self, stream: OutStream, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let stream_offset = match stream {
            OutStream::Stdout => {
                let off = self.stdout_bytes;
                self.stdout_bytes = self.stdout_bytes.saturating_add(bytes.len() as u64);
                off
            }
            OutStream::Stderr => {
                let off = self.stderr_bytes;
                self.stderr_bytes = self.stderr_bytes.saturating_add(bytes.len() as u64);
                off
            }
        };
        let keep_slice = if bytes.len() > self.cap_bytes {
            &bytes[bytes.len() - self.cap_bytes..]
        } else {
            bytes
        };
        let keep_offset = stream_offset.saturating_add((bytes.len() - keep_slice.len()) as u64);
        self.tagged_chunks.push_back(TaggedOutputChunk {
            stream,
            stream_offset: keep_offset,
            data: keep_slice.to_vec(),
        });
        self.tagged_retained_bytes = self.tagged_retained_bytes.saturating_add(keep_slice.len());
        while self.tagged_retained_bytes > self.cap_bytes {
            let Some(dropped) = self.tagged_chunks.pop_front() else {
                break;
            };
            self.tagged_retained_bytes =
                self.tagged_retained_bytes.saturating_sub(dropped.data.len());
        }

        if bytes.len() >= self.cap_bytes {
            let drop_total = self.buf.len() + (bytes.len() - self.cap_bytes);
            self.base_offset = self.base_offset.saturating_add(drop_total as u64);
            self.buf.clear();
            self.buf.extend(&bytes[bytes.len() - self.cap_bytes..]);
            self.truncated = true;
            return;
        }
        let overflow = (self.buf.len() + bytes.len()).saturating_sub(self.cap_bytes);
        if overflow > 0 {
            self.buf.drain(..overflow);
            self.base_offset = self.base_offset.saturating_add(overflow as u64);
            self.truncated = true;
        }
        self.buf.extend(bytes);
    }

    fn read_tagged_chunks(
        &self,
        stream_filter: Option<OutStream>,
        min_offset: u64,
        max_chunks: usize,
    ) -> Vec<TaggedOutputChunk> {
        let cap = max_chunks.max(1);
        self.tagged_chunks
            .iter()
            .filter(|c| stream_filter.is_none_or(|s| c.stream == s))
            .filter(|c| c.stream_offset.saturating_add(c.data.len() as u64) > min_offset)
            .take(cap)
            .cloned()
            .collect()
    }

    /// Read up to `max_bytes` starting at `offset` (clamped up to `base_offset`
    /// if older bytes already rolled off the ring), avoiding splitting trailing
    /// multi-byte UTF-8 sequences across incremental chunk boundaries.
    fn read_chunk(&self, offset: u64, max_bytes: usize) -> (u64, u64, String) {
        let cap = max_bytes.clamp(1, MAX_LOG_READ_BYTES);
        let end_abs = self.total_bytes();
        let start_abs = offset.max(self.base_offset).min(end_abs);
        let rel_start = (start_abs - self.base_offset) as usize;
        let avail = self.buf.len().saturating_sub(rel_start);
        if avail == 0 {
            return (start_abs, start_abs, String::new());
        }
        let take = avail.min(cap);
        let mut raw = Vec::with_capacity(take);
        let (s1, s2) = self.buf.as_slices();
        if rel_start < s1.len() {
            let first = (s1.len() - rel_start).min(take);
            raw.extend_from_slice(&s1[rel_start..rel_start + first]);
            if first < take {
                let rem = take - first;
                raw.extend_from_slice(&s2[..rem]);
            }
        } else {
            let off2 = rel_start - s1.len();
            raw.extend_from_slice(&s2[off2..off2 + take]);
        }

        // If more bytes follow immediately in the ring, avoid cutting a
        // multi-byte UTF-8 sequence in half at the chunk boundary.
        if take < avail && raw.len() > 4 {
            let cut = trim_incomplete_utf8_tail(&raw);
            if cut > 0 {
                raw.truncate(cut);
            }
        }

        let next_offset = start_abs.saturating_add(raw.len() as u64);
        let data = String::from_utf8_lossy(&raw).into_owned();
        (start_abs, next_offset, data)
    }

    fn snapshot_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buf.len());
        let (s1, s2) = self.buf.as_slices();
        out.extend_from_slice(s1);
        out.extend_from_slice(s2);
        out
    }
}

/// If `bytes` ends with a truncated (incomplete) UTF-8 multi-byte sequence,
/// return the index of its lead byte so incremental streaming leaves those
/// 1..=3 bytes for the next chunk.
fn trim_incomplete_utf8_tail(bytes: &[u8]) -> usize {
    let len = bytes.len();
    // Inspect at most the last 3 bytes for an unfinished 2-, 3-, or 4-byte lead.
    let start = len.saturating_sub(3);
    for idx in (start..len).rev() {
        let b = bytes[idx];
        if (b & 0xC0) == 0x80 {
            continue;
        }
        let expected_len = if b < 0x80 {
            1
        } else if (b & 0xE0) == 0xC0 {
            2
        } else if (b & 0xF0) == 0xE0 {
            3
        } else if (b & 0xF8) == 0xF0 {
            4
        } else {
            return len;
        };
        if idx + expected_len > len {
            return idx;
        }
        return len;
    }
    len
}

/// Persisted metadata row for one durable `mh exec` job.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedJobMeta {
    job_id: String,
    node: String,
    command: String,
    state: ExecJobState,
    detached: bool,
    exit_code: Option<i32>,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    base_offset: u64,
    truncated: bool,
    error: Option<String>,
}

/// Boxed future returned by [`RemoteCancelHook`].
pub type RemoteCancelFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>;

/// Async callback invoked when a remote job is cancelled (forwarding
/// `rc:rpc.cancel` with the exact `job_id`). Returns `Ok(())` ONLY once the
/// cancellation control message was actually dispatched over the live control
/// transport; returns `Err(reason)` when offline or delivery fails.
pub type RemoteCancelHook =
    Arc<dyn Fn(String, bool) -> RemoteCancelFuture + Send + Sync + 'static>;

struct ManagedJob {
    job_id: String,
    node: String,
    command: String,
    state: ExecJobState,
    detached: bool,
    is_remote: bool,
    exit_code: Option<i32>,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    error: Option<String>,
    logs: JobLogRing,
    cancel_token: tokio_util::sync::CancellationToken,
    force_cancel: Arc<AtomicBool>,
    remote_cancel: Option<RemoteCancelHook>,
    state_tx: tokio::sync::watch::Sender<ExecJobState>,
}

impl ManagedJob {
    fn view(&self) -> tunnel_core::localapi::ExecJobView {
        tunnel_core::localapi::ExecJobView {
            job_id: self.job_id.clone(),
            node: self.node.clone(),
            command: self.command.clone(),
            state: self.state.as_str().to_string(),
            detached: self.detached,
            exit_code: self.exit_code,
            started_at_ms: self.started_at_ms,
            finished_at_ms: self.finished_at_ms,
            stdout_bytes: self.logs.stdout_bytes,
            stderr_bytes: self.logs.stderr_bytes,
            truncated: self.logs.truncated,
            error: self.error.clone(),
        }
    }

    fn persisted_meta(&self) -> PersistedJobMeta {
        PersistedJobMeta {
            job_id: self.job_id.clone(),
            node: self.node.clone(),
            command: self.command.clone(),
            state: self.state,
            detached: self.detached,
            exit_code: self.exit_code,
            started_at_ms: self.started_at_ms,
            finished_at_ms: self.finished_at_ms,
            stdout_bytes: self.logs.stdout_bytes,
            stderr_bytes: self.logs.stderr_bytes,
            base_offset: self.logs.base_offset,
            truncated: self.logs.truncated,
            error: self.error.clone(),
        }
    }
}

/// One queued completion result waiting to be replayed after a WS reconnect.
#[derive(Debug, Clone)]
pub struct OutboxResult {
    pub request_id: String,
    pub outcome: ExecOutcome,
    pub enqueued_at: std::time::Instant,
}

/// One queued streaming log chunk waiting to be replayed after a WS reconnect.
#[derive(Debug, Clone)]
pub struct OutboxLogChunk {
    pub job_id: String,
    pub offset: u64,
    pub stream: OutStream,
    pub bytes: Vec<u8>,
    pub enqueued_at: std::time::Instant,
}

/// Bounded outbox for replaying `rc:rpc.result` completions and streaming log
/// chunks across WebSocket disconnects without losing job output.
#[derive(Default)]
pub struct ExecOutbox {
    results: std::sync::Mutex<std::collections::VecDeque<OutboxResult>>,
    chunks: std::sync::Mutex<std::collections::VecDeque<OutboxLogChunk>>,
}

impl ExecOutbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a completed `ExecOutcome` for replay on WS reconnect. Replaces any
    /// older queued entry for the same `request_id` and enforces FIFO bounds.
    pub fn enqueue_result(&self, request_id: String, outcome: ExecOutcome) {
        let now = std::time::Instant::now();
        let mut q = self.results.lock().unwrap_or_else(|e| e.into_inner());
        q.retain(|e| {
            e.request_id != request_id && now.saturating_duration_since(e.enqueued_at) < OUTBOX_TTL
        });
        while q.len() >= OUTBOX_MAX_RESULTS {
            q.pop_front();
        }
        q.push_back(OutboxResult {
            request_id,
            outcome,
            enqueued_at: now,
        });
    }

    /// Queue a streaming log chunk for replay on WS reconnect.
    pub fn enqueue_log_chunk(
        &self,
        job_id: String,
        offset: u64,
        stream: OutStream,
        bytes: Vec<u8>,
    ) {
        if bytes.is_empty() {
            return;
        }
        let now = std::time::Instant::now();
        let mut q = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
        q.retain(|e| now.saturating_duration_since(e.enqueued_at) < OUTBOX_TTL);
        while q.len() >= OUTBOX_MAX_CHUNKS {
            q.pop_front();
        }
        q.push_back(OutboxLogChunk {
            job_id,
            offset,
            stream,
            bytes,
            enqueued_at: now,
        });
    }

    pub fn pending_results(&self) -> usize {
        self.results.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn pending_chunks(&self) -> usize {
        self.chunks.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Replay queued completion results in FIFO order using `send`. Entries
    /// are popped ONLY when `send` returns `Ok(())`; on the first failure
    /// replay pauses so remaining entries survive for the next reconnect.
    pub async fn replay_results<F, Fut>(&self, mut send: F) -> usize
    where
        F: FnMut(OutboxResult) -> Fut,
        Fut: std::future::Future<Output = Result<(), ()>>,
    {
        let mut replayed = 0;
        loop {
            let next = {
                let now = std::time::Instant::now();
                let mut q = self.results.lock().unwrap_or_else(|e| e.into_inner());
                while let Some(front) = q.front() {
                    if now.saturating_duration_since(front.enqueued_at) >= OUTBOX_TTL {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                q.front().cloned()
            };
            let Some(item) = next else {
                break;
            };
            if send(item.clone()).await.is_err() {
                break;
            }
            let mut q = self.results.lock().unwrap_or_else(|e| e.into_inner());
            if q.front()
                .is_some_and(|front| front.request_id == item.request_id)
            {
                q.pop_front();
            }
            replayed += 1;
        }
        replayed
    }

    /// Replay queued log chunks in FIFO order using `send`. Stops on first
    /// send error and preserves all unsent chunks.
    pub async fn replay_chunks<F, Fut>(&self, mut send: F) -> usize
    where
        F: FnMut(OutboxLogChunk) -> Fut,
        Fut: std::future::Future<Output = Result<(), ()>>,
    {
        let mut replayed = 0;
        loop {
            let next = {
                let now = std::time::Instant::now();
                let mut q = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
                while let Some(front) = q.front() {
                    if now.saturating_duration_since(front.enqueued_at) >= OUTBOX_TTL {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                q.front().cloned()
            };
            let Some(item) = next else {
                break;
            };
            if send(item.clone()).await.is_err() {
                break;
            }
            let mut q = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
            if q.front()
                .is_some_and(|front| front.job_id == item.job_id && front.offset == item.offset)
            {
                q.pop_front();
            }
            replayed += 1;
        }
        replayed
    }
}

static SHARED_OUTBOX: std::sync::OnceLock<ExecOutbox> = std::sync::OnceLock::new();

/// Process-wide outbox for replaying `rc:rpc.result` / streaming job chunks
/// across control-WS reconnects.
pub fn shared_outbox() -> &'static ExecOutbox {
    SHARED_OUTBOX.get_or_init(ExecOutbox::new)
}

/// Node-side attempt deduplication decision enforcing `7d` tombstone retention,
/// `24h` redelivery limit, atomic persisted `dedup_evicted_cutoff_unix_ms`, and
/// fail-closed persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptDedupDecision {
    Proceed,
    Duplicate,
    CancelledBeforeStart,
    RequestExpired {
        cutoff_unix_ms: u64,
        reason: meshharbor_node_core::session::ExpiryReason,
    },
    PersistenceFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct AttemptTombstone {
    attempt_id: String,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    updated_at_ms: u64,
    cancel_tombstone: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct PersistedAttemptDedup {
    #[serde(default)]
    dedup_evicted_cutoff_unix_ms: u64,
    #[serde(default)]
    tombstones: Vec<AttemptTombstone>,
}

#[derive(Debug)]
enum AttemptDedupStorage {
    /// Durable on-disk file persisted via write + fsync + atomic rename.
    File(std::path::PathBuf),
    /// Persistent storage initialization failed: MUST fail closed for all durable
    /// remote attempts (`P1 #6`) — NEVER silently downgrade to memory-only!
    Unavailable(String),
    /// Explicit in-memory mode reserved exclusively for unit tests (`new_in_memory`).
    InMemoryTestOnly,
}

#[derive(Debug)]
struct AttemptDedupStore {
    storage: AttemptDedupStorage,
    max_entries: usize,
    dedup_evicted_cutoff_unix_ms: u64,
    tombstones: HashMap<String, AttemptTombstone>,
}

impl AttemptDedupStore {
    fn new_in_memory(max_entries: usize) -> Self {
        Self {
            storage: AttemptDedupStorage::InMemoryTestOnly,
            max_entries: max_entries.max(1),
            dedup_evicted_cutoff_unix_ms: 0,
            tombstones: HashMap::new(),
        }
    }

    fn new_unavailable(reason: String, max_entries: usize) -> Self {
        Self {
            storage: AttemptDedupStorage::Unavailable(reason),
            max_entries: max_entries.max(1),
            dedup_evicted_cutoff_unix_ms: 0,
            tombstones: HashMap::new(),
        }
    }

    fn open(path: std::path::PathBuf, max_entries: usize) -> std::io::Result<Self> {
        let mut cutoff = 0u64;
        let mut tombstones = HashMap::new();
        match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let persisted = serde_json::from_str::<PersistedAttemptDedup>(&raw).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("corrupt attempt dedup ledger {}: {e}", path.display()),
                    )
                })?;
                cutoff = persisted.dedup_evicted_cutoff_unix_ms;
                for entry in persisted.tombstones {
                    tombstones.insert(entry.attempt_id.clone(), entry);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            storage: AttemptDedupStorage::File(path),
            max_entries: max_entries.max(1),
            dedup_evicted_cutoff_unix_ms: cutoff,
            tombstones,
        })
    }

    fn is_cancelled(&self, attempt_id: &str) -> bool {
        self.tombstones
            .get(attempt_id)
            .is_some_and(|e| e.cancel_tombstone)
    }

    fn persist_atomic(&self) -> Result<(), String> {
        let path = match &self.storage {
            AttemptDedupStorage::File(p) => p,
            AttemptDedupStorage::Unavailable(reason) => return Err(reason.clone()),
            AttemptDedupStorage::InMemoryTestOnly => return Ok(()),
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create attempt dedup dir: {e}"))?;
        }
        let payload = PersistedAttemptDedup {
            dedup_evicted_cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
            tombstones: self.tombstones.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("serialize attempt dedup: {e}"))?;
        let tmp = path.with_extension(format!(
            "json.{}.{}.tmp",
            std::process::id(),
            now_unix_ms()
        ));
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| format!("create attempt dedup tmp: {e}"))?;
            file.write_all(&bytes)
                .map_err(|e| format!("write attempt dedup tmp: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("fsync attempt dedup tmp: {e}"))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("rename attempt dedup file: {e}")
        })?;
        Ok(())
    }

    fn prune_and_advance_cutoff(&mut self, now_ms: u64, protected_id: Option<&str>) {
        let expired_ids: Vec<String> = self
            .tombstones
            .values()
            .filter(|e| {
                protected_id != Some(e.attempt_id.as_str())
                    && now_ms.saturating_sub(e.updated_at_ms) > ATTEMPT_TOMBSTONE_TTL_MS
            })
            .map(|e| e.attempt_id.clone())
            .collect();
        for id in expired_ids {
            if let Some(evicted) = self.tombstones.remove(&id) {
                self.dedup_evicted_cutoff_unix_ms = self
                    .dedup_evicted_cutoff_unix_ms
                    .max(evicted.issued_at_unix_ms);
            }
        }
        while self.tombstones.len() > self.max_entries {
            let victim = self
                .tombstones
                .values()
                .filter(|e| protected_id != Some(e.attempt_id.as_str()))
                .min_by_key(|e| (e.updated_at_ms, e.issued_at_unix_ms))
                .map(|e| e.attempt_id.clone());
            let Some(id) = victim else {
                break;
            };
            if let Some(evicted) = self.tombstones.remove(&id) {
                self.dedup_evicted_cutoff_unix_ms = self
                    .dedup_evicted_cutoff_unix_ms
                    .max(evicted.issued_at_unix_ms);
            }
        }
    }

    fn begin_attempt(
        &mut self,
        attempt_id: &str,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        now_ms: u64,
    ) -> AttemptDedupDecision {
        use meshharbor_node_core::session::{ExpiryReason, MAX_CLOCK_SKEW_MS};

        if issued_at_unix_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return AttemptDedupDecision::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::ClockSkewExceeded,
            };
        }
        if expires_at_unix_ms < issued_at_unix_ms {
            return AttemptDedupDecision::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::TtlExceeded,
            };
        }
        if expires_at_unix_ms < now_ms
            || now_ms.saturating_sub(issued_at_unix_ms) > ATTEMPT_MAX_REDELIVERY_AGE_MS
        {
            return AttemptDedupDecision::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::PastExpiresAt,
            };
        }
        if issued_at_unix_ms <= self.dedup_evicted_cutoff_unix_ms {
            return AttemptDedupDecision::RequestExpired {
                cutoff_unix_ms: self.dedup_evicted_cutoff_unix_ms,
                reason: ExpiryReason::AtOrBeforeEvictedCutoff,
            };
        }
        if let Some(existing) = self.tombstones.get(attempt_id) {
            if existing.cancel_tombstone {
                return AttemptDedupDecision::CancelledBeforeStart;
            }
            return AttemptDedupDecision::Duplicate;
        }

        let prev_cutoff = self.dedup_evicted_cutoff_unix_ms;
        let prev_map = self.tombstones.clone();

        self.tombstones.insert(
            attempt_id.to_string(),
            AttemptTombstone {
                attempt_id: attempt_id.to_string(),
                issued_at_unix_ms,
                expires_at_unix_ms,
                updated_at_ms: now_ms,
                cancel_tombstone: false,
            },
        );
        self.prune_and_advance_cutoff(now_ms, Some(attempt_id));
        if let Err(e) = self.persist_atomic() {
            self.dedup_evicted_cutoff_unix_ms = prev_cutoff;
            self.tombstones = prev_map;
            return AttemptDedupDecision::PersistenceFailed(e);
        }
        AttemptDedupDecision::Proceed
    }

    fn record_cancel_tombstone(
        &mut self,
        attempt_id: &str,
        issued_at_unix_ms: u64,
        now_ms: u64,
    ) -> Result<(), String> {
        let prev_cutoff = self.dedup_evicted_cutoff_unix_ms;
        let prev_map = self.tombstones.clone();

        let entry = self
            .tombstones
            .entry(attempt_id.to_string())
            .or_insert_with(|| AttemptTombstone {
                attempt_id: attempt_id.to_string(),
                issued_at_unix_ms,
                expires_at_unix_ms: issued_at_unix_ms.saturating_add(ATTEMPT_TOMBSTONE_TTL_MS),
                updated_at_ms: now_ms,
                cancel_tombstone: true,
            });
        entry.cancel_tombstone = true;
        entry.updated_at_ms = now_ms;
        self.prune_and_advance_cutoff(now_ms, Some(attempt_id));
        if let Err(e) = self.persist_atomic() {
            self.dedup_evicted_cutoff_unix_ms = prev_cutoff;
            self.tombstones = prev_map;
            return Err(e);
        }
        Ok(())
    }
}

/// Durable fleet exec job supervisor, tagged output store, and unified
/// `attempt_id` dedup ledger.
///
/// Tracks both local durable jobs (spawned through [`ExecEngine`] with
/// drain-past-cap streaming) and remote jobs originated by this daemon's
/// LocalAPI (`ExecJobStart`, `ExecJobList`, `ExecJobStatus`, `ExecJobLogs`,
/// `ExecJobCancel`).
pub struct ExecJobManager {
    inner: Arc<ExecJobManagerInner>,
}

struct ExecJobManagerInner {
    jobs: Mutex<HashMap<String, ManagedJob>>,
    attempt_dedup: std::sync::Mutex<AttemptDedupStore>,
    store_dir: Option<std::path::PathBuf>,
    log_cap_bytes: usize,
    cancel_confirm_timeout_ms: std::sync::atomic::AtomicU64,
    outbox: ExecOutbox,
}

const DEFAULT_CANCEL_CONFIRM_TIMEOUT_MS: u64 = 3_000;

impl Clone for ExecJobManager {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Default for ExecJobManager {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl ExecJobManager {
    pub fn new_in_memory() -> Self {
        Self::new_in_memory_with_cap(default_job_log_cap())
    }

    pub fn new_in_memory_with_cap(log_cap_bytes: usize) -> Self {
        Self {
            inner: Arc::new(ExecJobManagerInner {
                jobs: Mutex::new(HashMap::new()),
                attempt_dedup: std::sync::Mutex::new(AttemptDedupStore::new_in_memory(
                    MAX_ATTEMPT_TOMBSTONES,
                )),
                store_dir: None,
                log_cap_bytes: log_cap_bytes.max(1024),
                cancel_confirm_timeout_ms: std::sync::atomic::AtomicU64::new(
                    DEFAULT_CANCEL_CONFIRM_TIMEOUT_MS,
                ),
                outbox: ExecOutbox::new(),
            }),
        }
    }

    /// Construct a fail-closed manager when persistent dedup/journal storage
    /// failed to initialize (`P1 #6`): every durable remote `begin_attempt`
    /// returns `AttemptDedupDecision::PersistenceFailed` instead of silently
    /// executing with memory-only state!
    pub fn new_persistence_unavailable(reason: String) -> Self {
        Self {
            inner: Arc::new(ExecJobManagerInner {
                jobs: Mutex::new(HashMap::new()),
                attempt_dedup: std::sync::Mutex::new(AttemptDedupStore::new_unavailable(
                    reason,
                    MAX_ATTEMPT_TOMBSTONES,
                )),
                store_dir: None,
                log_cap_bytes: default_job_log_cap().max(1024),
                cancel_confirm_timeout_ms: std::sync::atomic::AtomicU64::new(
                    DEFAULT_CANCEL_CONFIRM_TIMEOUT_MS,
                ),
                outbox: ExecOutbox::new(),
            }),
        }
    }

    /// Check synchronously whether `attempt_id` holds a cancel tombstone.
    pub fn is_attempt_cancelled(&self, attempt_id: &str) -> bool {
        self.inner
            .attempt_dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_cancelled(attempt_id)
    }

    /// Open (or initialize) a disk-persisted durable job store in `store_dir`.
    /// Any previously persisted `Starting` or `Running` job from a crashed
    /// daemon run is transitioned cleanly to [`ExecJobState::Unknown`].
    pub fn open(store_dir: std::path::PathBuf) -> std::io::Result<Self> {
        Self::open_with_cap(store_dir, default_job_log_cap())
    }

    pub fn open_with_cap(
        store_dir: std::path::PathBuf,
        log_cap_bytes: usize,
    ) -> std::io::Result<Self> {
        Self::open_with_limits(store_dir, log_cap_bytes, MAX_ATTEMPT_TOMBSTONES)
    }

    /// Open a disk-persisted durable job store with an explicit attempt dedup
    /// tombstone cap (useful for deterministic FIFO eviction cutoff tests).
    pub fn open_with_limits(
        store_dir: std::path::PathBuf,
        log_cap_bytes: usize,
        max_attempt_tombstones: usize,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(&store_dir)?;
        let cap = log_cap_bytes.max(1024);
        let mut loaded: HashMap<String, ManagedJob> = HashMap::new();
        let meta_path = store_dir.join("jobs.json");
        let mut dirty = false;

        if let Ok(raw) = std::fs::read_to_string(&meta_path)
            && let Ok(rows) = serde_json::from_str::<Vec<PersistedJobMeta>>(&raw)
        {
            for mut row in rows {
                if !row.state.is_terminal() {
                    row.state = ExecJobState::Unknown;
                    if row.finished_at_ms.is_none() {
                        row.finished_at_ms = Some(now_unix_ms());
                    }
                    if row.error.is_none() {
                        row.error =
                            Some("daemon restarted while job was in flight; state unknown".into());
                    }
                    dirty = true;
                }
                let log_bytes = std::fs::read(Self::log_file_path(&store_dir, &row.job_id))
                    .unwrap_or_default();
                let logs = JobLogRing::restore(
                    cap,
                    row.base_offset,
                    log_bytes,
                    row.stdout_bytes,
                    row.stderr_bytes,
                    row.truncated,
                );
                let (state_tx, _) = tokio::sync::watch::channel(row.state);
                let is_remote = row.node != "local";
                loaded.insert(
                    row.job_id.clone(),
                    ManagedJob {
                        job_id: row.job_id,
                        node: row.node,
                        command: row.command,
                        state: row.state,
                        detached: row.detached,
                        is_remote,
                        exit_code: row.exit_code,
                        started_at_ms: row.started_at_ms,
                        finished_at_ms: row.finished_at_ms,
                        error: row.error,
                        logs,
                        cancel_token: tokio_util::sync::CancellationToken::new(),
                        force_cancel: Arc::new(AtomicBool::new(false)),
                        remote_cancel: None,
                        state_tx,
                    },
                );
            }
        }

        if dirty {
            Self::persist_catalog_to_dir(&store_dir, &loaded);
        }
        let dedup_store =
            AttemptDedupStore::open(store_dir.join("attempt_dedup.json"), max_attempt_tombstones)?;
        let mgr = Self {
            inner: Arc::new(ExecJobManagerInner {
                jobs: Mutex::new(loaded),
                attempt_dedup: std::sync::Mutex::new(dedup_store),
                store_dir: Some(store_dir),
                log_cap_bytes: cap,
                cancel_confirm_timeout_ms: std::sync::atomic::AtomicU64::new(
                    DEFAULT_CANCEL_CONFIRM_TIMEOUT_MS,
                ),
                outbox: ExecOutbox::new(),
            }),
        };
        Ok(mgr)
    }

    /// Deduplicate and claim a durable `attempt_id` with `7d` tombstone
    /// retention, `24h` max redelivery age, and atomic persisted
    /// `dedup_evicted_cutoff_unix_ms`.
    pub async fn begin_attempt(
        &self,
        attempt_id: &str,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
        now_ms: u64,
    ) -> AttemptDedupDecision {
        let mut store = self
            .inner
            .attempt_dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.begin_attempt(attempt_id, issued_at_unix_ms, expires_at_unix_ms, now_ms)
    }

    /// Persist a cancel tombstone for `attempt_id` so delayed dispatches are
    /// rejected before spawn (`CancelledBeforeStart`).
    pub async fn record_cancel_tombstone(
        &self,
        attempt_id: &str,
        issued_at_unix_ms: u64,
        now_ms: u64,
    ) -> Result<(), String> {
        let mut store = self
            .inner
            .attempt_dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        store.record_cancel_tombstone(attempt_id, issued_at_unix_ms, now_ms)
    }

    /// Current persisted `dedup_evicted_cutoff_unix_ms`.
    pub fn evicted_cutoff_unix_ms(&self) -> u64 {
        self.inner
            .attempt_dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dedup_evicted_cutoff_unix_ms
    }

    /// Read tagged `stdout`/`stderr` chunks retained for `job_id` with
    /// independent per-stream monotonic offsets.
    pub async fn job_tagged_chunks(
        &self,
        job_id: &str,
        stream_filter: Option<OutStream>,
        min_offset: u64,
        max_chunks: usize,
    ) -> Result<Vec<TaggedOutputChunk>, String> {
        let jobs = self.inner.jobs.lock().await;
        let job = Self::resolve_job_locked(&jobs, job_id)?;
        Ok(job
            .logs
            .read_tagged_chunks(stream_filter, min_offset, max_chunks))
    }

    /// Override how long [`Self::cancel_job`] waits for remote/local termination
    /// confirmation before returning an explicit unconfirmed status/error.
    pub fn set_cancel_confirm_timeout(&self, timeout: std::time::Duration) {
        let ms = timeout.as_millis().clamp(1, u64::MAX as u128) as u64;
        self.inner
            .cancel_confirm_timeout_ms
            .store(ms, Ordering::SeqCst);
    }

    pub fn outbox(&self) -> &ExecOutbox {
        &self.inner.outbox
    }

    fn log_file_path(dir: &std::path::Path, job_id: &str) -> std::path::PathBuf {
        let safe: String = job_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .take(64)
            .collect();
        dir.join(format!("{safe}.log"))
    }

    fn persist_catalog_locked(&self, jobs: &HashMap<String, ManagedJob>) {
        if let Some(ref dir) = self.inner.store_dir {
            Self::persist_catalog_to_dir(dir, jobs);
        }
    }

    fn persist_catalog_to_dir(dir: &std::path::Path, jobs: &HashMap<String, ManagedJob>) {
        let rows: Vec<PersistedJobMeta> = jobs.values().map(ManagedJob::persisted_meta).collect();
        let Ok(json) = serde_json::to_vec_pretty(&rows) else {
            return;
        };
        let target = dir.join("jobs.json");
        let tmp = dir.join(format!("jobs.{}.tmp", std::process::id()));
        if std::fs::write(&tmp, &json).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp, &target);
        }
    }

    fn persist_job_log(&self, job_id: &str, bytes: &[u8]) {
        let Some(ref dir) = self.inner.store_dir else {
            return;
        };
        let path = Self::log_file_path(dir, job_id);
        let tmp = dir.join(format!(
            "{}.{}.tmp",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("job.log"),
            std::process::id()
        ));
        if std::fs::write(&tmp, bytes).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    fn prune_if_needed_locked(&self, jobs: &mut HashMap<String, ManagedJob>) {
        while jobs.len() > MAX_RETAINED_JOBS {
            let victim = jobs
                .values()
                .filter(|j| j.state.is_terminal())
                .min_by_key(|j| j.finished_at_ms.unwrap_or(j.started_at_ms))
                .map(|j| j.job_id.clone());
            let Some(id) = victim else {
                break;
            };
            jobs.remove(&id);
            if let Some(ref dir) = self.inner.store_dir {
                let _ = std::fs::remove_file(Self::log_file_path(dir, &id));
            }
        }
    }

    /// Pre-commit a remote job in `Starting` state BEFORE dispatching it over WS.
    pub async fn register_remote_job(
        &self,
        job_id: String,
        node: String,
        command: String,
        detached: bool,
    ) -> tunnel_core::localapi::ExecJobView {
        let mut jobs = self.inner.jobs.lock().await;
        let (state_tx, _) = tokio::sync::watch::channel(ExecJobState::Starting);
        let job = ManagedJob {
            job_id: job_id.clone(),
            node,
            command,
            state: ExecJobState::Starting,
            detached,
            is_remote: true,
            exit_code: None,
            started_at_ms: now_unix_ms(),
            finished_at_ms: None,
            error: None,
            logs: JobLogRing::new(self.inner.log_cap_bytes),
            cancel_token: tokio_util::sync::CancellationToken::new(),
            force_cancel: Arc::new(AtomicBool::new(false)),
            remote_cancel: None,
            state_tx,
        };
        let view = job.view();
        jobs.insert(job_id, job);
        self.prune_if_needed_locked(&mut jobs);
        self.persist_catalog_locked(&jobs);
        view
    }

    /// Transition a job from `Starting` -> `Running`.
    pub async fn mark_running(&self, job_id: &str) -> bool {
        let mut jobs = self.inner.jobs.lock().await;
        let Some(job) = jobs.get_mut(job_id) else {
            return false;
        };
        if job.state == ExecJobState::Starting {
            job.state = ExecJobState::Running;
            let _ = job.state_tx.send(ExecJobState::Running);
            self.persist_catalog_locked(&jobs);
            true
        } else {
            false
        }
    }

    /// Attach a remote cancellation callback (invoked by [`Self::cancel_job`]
    /// to forward `RpcCancel` to the target device).
    pub async fn set_remote_cancel_hook(&self, job_id: &str, hook: RemoteCancelHook) {
        let mut jobs = self.inner.jobs.lock().await;
        if let Some(job) = jobs.get_mut(job_id) {
            job.remote_cancel = Some(hook);
        }
    }

    /// Append output bytes to a job's rolling ring buffer (and persist if
    /// disk-backed).
    pub async fn append_output(&self, job_id: &str, stream: OutStream, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return true;
        }
        let snapshot = {
            let mut jobs = self.inner.jobs.lock().await;
            let Some(job) = jobs.get_mut(job_id) else {
                return false;
            };
            job.logs.append(stream, bytes);
            if self.inner.store_dir.is_some() {
                Some(job.logs.snapshot_bytes())
            } else {
                None
            }
        };
        if let Some(raw) = snapshot {
            self.persist_job_log(job_id, &raw);
        }
        true
    }

    /// Settle a job with its final [`ExecOutcome`], preserving any already
    /// streamed bytes if non-empty or ingesting `outcome.stdout`/`stderr`.
    pub async fn complete_job(
        &self,
        job_id: &str,
        outcome: &ExecOutcome,
    ) -> Option<tunnel_core::localapi::ExecJobView> {
        let (view, log_snapshot) = {
            let mut jobs = self.inner.jobs.lock().await;
            let job = jobs.get_mut(job_id)?;
            if job.logs.total_bytes() == 0 {
                if !outcome.stdout_bytes.is_empty() {
                    job.logs.append(OutStream::Stdout, &outcome.stdout_bytes);
                } else if !outcome.stdout.is_empty() {
                    job.logs
                        .append(OutStream::Stdout, outcome.stdout.as_bytes());
                }
                if !outcome.stderr_bytes.is_empty() {
                    job.logs.append(OutStream::Stderr, &outcome.stderr_bytes);
                } else if !outcome.stderr.is_empty() {
                    job.logs
                        .append(OutStream::Stderr, outcome.stderr.as_bytes());
                }
            }
            if outcome.truncated {
                job.logs.truncated = true;
            }
            let was_cancelled = matches!(
                job.state,
                ExecJobState::Cancelled | ExecJobState::Cancelling
            ) || job.cancel_token.is_cancelled()
                || outcome
                    .error
                    .as_deref()
                    .is_some_and(|e| e.to_ascii_lowercase().contains("cancelled"));
            job.state = if was_cancelled {
                ExecJobState::Cancelled
            } else {
                ExecJobState::Exited
            };
            job.exit_code = outcome.exit_code;
            job.error = outcome.error.clone();
            job.finished_at_ms = Some(now_unix_ms());
            let _ = job.state_tx.send(job.state);
            let snap = self
                .inner
                .store_dir
                .is_some()
                .then(|| job.logs.snapshot_bytes());
            let view = job.view();
            self.persist_catalog_locked(&jobs);
            (view, snap)
        };
        if let Some(raw) = log_snapshot {
            self.persist_job_log(job_id, &raw);
        }
        Some(view)
    }

    /// Transition an in-flight job to `Unknown` (e.g., WS dropped before a
    /// final outcome arrived and state cannot be proven).
    pub async fn mark_unknown(
        &self,
        job_id: &str,
        reason: String,
    ) -> Option<tunnel_core::localapi::ExecJobView> {
        let mut jobs = self.inner.jobs.lock().await;
        let (changed, view) = {
            let job = jobs.get_mut(job_id)?;
            let changed = if !job.state.is_terminal() {
                job.state = ExecJobState::Unknown;
                job.finished_at_ms = Some(now_unix_ms());
                job.error = Some(reason);
                let _ = job.state_tx.send(ExecJobState::Unknown);
                true
            } else {
                false
            };
            (changed, job.view())
        };
        if changed {
            self.persist_catalog_locked(&jobs);
        }
        Some(view)
    }

    /// Start a local durable job backed by [`ExecEngine`] with drain-past-cap
    /// streaming into the bounded rolling log ring (zero `SIGPIPE` even when
    /// stdout/stderr vastly exceeds the ring cap).
    pub async fn start_local_job(
        &self,
        engine: Arc<ExecEngine>,
        req: ExecRequest,
        redactor: Redactor,
        detached: bool,
        timeout_secs: Option<u64>,
    ) -> tunnel_core::localapi::ExecJobView {
        let job_id = if req.request_id.trim().is_empty() {
            meshharbor_id::ObjectId::new().to_hex()
        } else {
            req.request_id.clone()
        };
        let mut req = req;
        req.request_id = job_id.clone();

        let (view, cancel_token, force_cancel) = {
            let mut jobs = self.inner.jobs.lock().await;
            let (state_tx, _) = tokio::sync::watch::channel(ExecJobState::Starting);
            let cancel_token = tokio_util::sync::CancellationToken::new();
            let force_cancel = Arc::new(AtomicBool::new(false));
            let job = ManagedJob {
                job_id: job_id.clone(),
                node: "local".to_string(),
                command: req.command.clone(),
                state: ExecJobState::Starting,
                detached,
                is_remote: false,
                exit_code: None,
                started_at_ms: now_unix_ms(),
                finished_at_ms: None,
                error: None,
                logs: JobLogRing::new(self.inner.log_cap_bytes),
                cancel_token: cancel_token.clone(),
                force_cancel: Arc::clone(&force_cancel),
                remote_cancel: None,
                state_tx,
            };
            let view = job.view();
            jobs.insert(job_id.clone(), job);
            self.prune_if_needed_locked(&mut jobs);
            self.persist_catalog_locked(&jobs);
            (view, cancel_token, force_cancel)
        };

        let mgr = self.clone();
        tokio::spawn(async move {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Chunk>(16);
            let mgr_pump = mgr.clone();
            let jid_pump = job_id.clone();
            let pump = tokio::spawn(async move {
                while let Some(chunk) = rx.recv().await {
                    mgr_pump
                        .append_output(&jid_pump, chunk.stream, &chunk.bytes)
                        .await;
                }
            });

            mgr.mark_running(&job_id).await;

            // Optional wall-clock timeout drives the same cancellation token
            // so process-tree kill is uniform across timeout and explicit cancel.
            let timed_out = Arc::new(AtomicBool::new(false));
            let timeout_guard = timeout_secs.filter(|&s| s > 0).map(|secs| {
                let tok = cancel_token.clone();
                let flag = Arc::clone(&timed_out);
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                    flag.store(true, Ordering::SeqCst);
                    tok.cancel();
                })
            });

            let streamed = engine
                .run_streamed(req, &redactor, None, tx, cancel_token.clone())
                .await;
            if let Some(tg) = timeout_guard {
                tg.abort();
            }
            let _ = pump.await;

            let error = if timed_out.load(Ordering::SeqCst) {
                Some(format!(
                    "timed out after {}s",
                    timeout_secs.unwrap_or_default()
                ))
            } else if cancel_token.is_cancelled() {
                let force = force_cancel.load(Ordering::SeqCst);
                Some(if force {
                    "force-cancelled by the caller".to_string()
                } else {
                    "cancelled by the caller".to_string()
                })
            } else {
                streamed.error
            };

            let outcome = ExecOutcome {
                exit_code: streamed.exit_code,
                duration_ms: streamed.duration_ms,
                error,
                ..Default::default()
            };
            mgr.complete_job(&job_id, &outcome).await;
        });

        view
    }

    /// Orchestrate a remote durable job for LocalAPI `Request::ExecJobStart`:
    /// commits `Starting` durably BEFORE calling `dispatch(job_id)`, wires the
    /// remote `RpcCancel` hook, and either returns immediately (`detach || stream`)
    /// or awaits completion (synchronous foreground run).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_remote_job_with<F, Fut, C>(
        &self,
        node: &str,
        command: &str,
        detach: bool,
        stream: bool,
        timeout_secs: Option<u64>,
        dispatch: F,
        on_cancel: C,
    ) -> tunnel_core::localapi::Response
    where
        F: FnOnce(String) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ExecOutcome> + Send + 'static,
        C: Fn(String, bool) -> RemoteCancelFuture + Send + Sync + 'static,
    {
        if command.trim().is_empty() {
            return tunnel_core::localapi::Response::ExecJobStatus {
                job: tunnel_core::localapi::ExecJobView::default(),
                error: Some("command must not be empty".into()),
            };
        }
        let job_id = meshharbor_id::ObjectId::new().to_hex();
        let initial = self
            .register_remote_job(
                job_id.clone(),
                node.to_string(),
                command.to_string(),
                detach,
            )
            .await;
        self.set_remote_cancel_hook(&job_id, Arc::new(on_cancel))
            .await;

        let mgr = self.clone();
        let jid = job_id.clone();
        tokio::spawn(async move {
            mgr.mark_running(&jid).await;
            let outcome = dispatch(jid.clone()).await;
            mgr.complete_job(&jid, &outcome).await;
        });

        if detach || stream {
            return tunnel_core::localapi::Response::ExecJobStatus {
                job: initial,
                error: None,
            };
        }

        let wait_limit = timeout_secs
            .filter(|&s| s > 0)
            .map(|s| std::time::Duration::from_secs(s.saturating_add(30)));
        let final_view = self
            .wait_for_job(&job_id, wait_limit)
            .await
            .unwrap_or(initial);
        let err = final_view.error.clone();
        tunnel_core::localapi::Response::ExecJobStatus {
            job: final_view,
            error: err,
        }
    }

    /// Wait until `job_id` reaches a terminal state (`Exited | Cancelled | Unknown`)
    /// or `timeout` elapses. Returns the latest [`ExecJobView`].
    pub async fn wait_for_job(
        &self,
        job_id: &str,
        timeout: Option<std::time::Duration>,
    ) -> Option<tunnel_core::localapi::ExecJobView> {
        let mut rx = {
            let jobs = self.inner.jobs.lock().await;
            let job = jobs.get(job_id)?;
            if job.state.is_terminal() {
                return Some(job.view());
            }
            job.state_tx.subscribe()
        };
        let wait_fut = async {
            while !rx.borrow().is_terminal() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        };
        match timeout {
            Some(dur) => {
                let _ = tokio::time::timeout(dur, wait_fut).await;
            }
            None => wait_fut.await,
        }
        let jobs = self.inner.jobs.lock().await;
        jobs.get(job_id).map(ManagedJob::view)
    }

    /// LocalAPI `ExecJobList`: list tracked jobs, optionally filtered by `node`
    /// and excluding finished jobs unless `include_finished` is true.
    pub async fn list_jobs(
        &self,
        node: Option<&str>,
        include_finished: bool,
    ) -> Vec<tunnel_core::localapi::ExecJobView> {
        let filter_node = node.map(str::trim).filter(|s| !s.is_empty());
        let jobs = self.inner.jobs.lock().await;
        let mut out: Vec<tunnel_core::localapi::ExecJobView> = jobs
            .values()
            .filter(|j| include_finished || !j.state.is_terminal())
            .filter(|j| filter_node.is_none_or(|n| j.node.eq_ignore_ascii_case(n)))
            .map(ManagedJob::view)
            .collect();
        out.sort_by(|a, b| {
            b.started_at_ms
                .cmp(&a.started_at_ms)
                .then_with(|| a.job_id.cmp(&b.job_id))
        });
        out
    }

    /// LocalAPI `ExecJobStatus`: inspect one job by ID (or unique prefix).
    pub async fn job_status(
        &self,
        job_id: &str,
    ) -> (tunnel_core::localapi::ExecJobView, Option<String>) {
        let jobs = self.inner.jobs.lock().await;
        match Self::resolve_job_locked(&jobs, job_id) {
            Ok(job) => (job.view(), None),
            Err(err) => (tunnel_core::localapi::ExecJobView::default(), Some(err)),
        }
    }

    /// LocalAPI `ExecJobLogs`: read incremental bounded logs from `offset`.
    pub async fn job_logs(
        &self,
        job_id: &str,
        offset: u64,
        max_bytes: usize,
    ) -> tunnel_core::localapi::Response {
        let jobs = self.inner.jobs.lock().await;
        match Self::resolve_job_locked(&jobs, job_id) {
            Ok(job) => {
                let (actual_offset, next_offset, data) = job.logs.read_chunk(offset, max_bytes);
                let eof = job.state.is_terminal() && next_offset >= job.logs.total_bytes();
                tunnel_core::localapi::Response::ExecJobLogs {
                    job_id: job.job_id.clone(),
                    offset: actual_offset,
                    next_offset,
                    data,
                    eof,
                    state: job.state.as_str().to_string(),
                    error: None,
                }
            }
            Err(err) => tunnel_core::localapi::Response::ExecJobLogs {
                job_id: job_id.to_string(),
                offset,
                next_offset: offset,
                data: String::new(),
                eof: true,
                state: "unknown".to_string(),
                error: Some(err),
            },
        }
    }

    /// LocalAPI `ExecJobCancel`: cancel a running local or remote job.
    ///
    /// Transitions the job honestly to [`ExecJobState::Cancelling`], dispatches
    /// the real cancellation trigger (local process-tree `CancellationToken` or
    /// async remote `rc:rpc.cancel` control hook), and awaits termination
    /// confirmation. NEVER silently marks a remote job `Cancelled` when the
    /// cancel hook fails, is absent, or remote termination is unconfirmed!
    pub async fn cancel_job(
        &self,
        job_id: &str,
        force: bool,
    ) -> (tunnel_core::localapi::ExecJobView, Option<String>) {
        enum CancelPlan {
            AlreadyTerminal(tunnel_core::localapi::ExecJobView),
            Local {
                resolved_id: String,
                cancel_token: tokio_util::sync::CancellationToken,
            },
            RemoteNoHook(tunnel_core::localapi::ExecJobView),
            Remote {
                resolved_id: String,
                prev_state: ExecJobState,
                hook: RemoteCancelHook,
            },
        }

        let plan = {
            let mut jobs = self.inner.jobs.lock().await;
            let resolved_id = match Self::resolve_job_locked(&jobs, job_id) {
                Ok(job) => job.job_id.clone(),
                Err(err) => return (tunnel_core::localapi::ExecJobView::default(), Some(err)),
            };
            let (changed, plan) = {
                let job = jobs.get_mut(&resolved_id).expect("just resolved");
                if job.state.is_terminal() {
                    (false, CancelPlan::AlreadyTerminal(job.view()))
                } else {
                    if force {
                        job.force_cancel.store(true, Ordering::SeqCst);
                    }
                    if job.is_remote {
                        match job.remote_cancel.clone() {
                            Some(hook) => {
                                let prev_state = job.state;
                                job.state = ExecJobState::Cancelling;
                                let _ = job.state_tx.send(ExecJobState::Cancelling);
                                (
                                    true,
                                    CancelPlan::Remote {
                                        resolved_id: resolved_id.clone(),
                                        prev_state,
                                        hook,
                                    },
                                )
                            }
                            None => (false, CancelPlan::RemoteNoHook(job.view())),
                        }
                    } else {
                        job.state = ExecJobState::Cancelling;
                        let _ = job.state_tx.send(ExecJobState::Cancelling);
                        (
                            true,
                            CancelPlan::Local {
                                resolved_id: resolved_id.clone(),
                                cancel_token: job.cancel_token.clone(),
                            },
                        )
                    }
                }
            };
            if changed {
                self.persist_catalog_locked(&jobs);
            }
            plan
        };

        let confirm_timeout = std::time::Duration::from_millis(
            self.inner
                .cancel_confirm_timeout_ms
                .load(Ordering::SeqCst)
                .max(1),
        );

        match plan {
            CancelPlan::AlreadyTerminal(view) => (view, None),
            CancelPlan::RemoteNoHook(view) => (
                view,
                Some(
                    "remote job has no active cancellation channel; cannot cancel remote execution"
                        .into(),
                ),
            ),
            CancelPlan::Local {
                resolved_id,
                cancel_token,
            } => {
                cancel_token.cancel();
                let final_view = self
                    .wait_for_job(&resolved_id, Some(confirm_timeout))
                    .await
                    .unwrap_or_default();
                if matches!(
                    final_view.state.as_str(),
                    "cancelled" | "exited" | "unknown"
                ) {
                    (final_view, None)
                } else {
                    (
                        final_view,
                        Some(
                            "local cancellation requested; process termination not yet confirmed"
                                .into(),
                        ),
                    )
                }
            }
            CancelPlan::Remote {
                resolved_id,
                prev_state,
                hook,
            } => {
                if let Err(send_err) = hook(resolved_id.clone(), force).await {
                    let reverted_view = {
                        let mut jobs = self.inner.jobs.lock().await;
                        let view = if let Some(job) = jobs.get_mut(&resolved_id) {
                            if job.state == ExecJobState::Cancelling {
                                job.state = prev_state;
                                let _ = job.state_tx.send(prev_state);
                            }
                            job.view()
                        } else {
                            tunnel_core::localapi::ExecJobView::default()
                        };
                        self.persist_catalog_locked(&jobs);
                        view
                    };
                    return (reverted_view, Some(send_err));
                }

                // Wait for real remote termination confirmation (e.g. RpcExecResponse).
                // NEVER fabricate `Cancelled` if the remote peer did not confirm!
                let final_view = self
                    .wait_for_job(&resolved_id, Some(confirm_timeout))
                    .await
                    .unwrap_or_default();
                if matches!(
                    final_view.state.as_str(),
                    "cancelled" | "exited" | "unknown"
                ) {
                    (final_view, None)
                } else {
                    (
                        final_view,
                        Some(
                            "remote cancellation dispatched, but remote termination is not yet confirmed"
                                .into(),
                        ),
                    )
                }
            }
        }
    }

    fn resolve_job_locked<'a>(
        jobs: &'a HashMap<String, ManagedJob>,
        query: &str,
    ) -> Result<&'a ManagedJob, String> {
        let q = query.trim();
        if q.is_empty() {
            return Err("job_id must not be empty".into());
        }
        if let Some(exact) = jobs.get(q) {
            return Ok(exact);
        }
        let matches: Vec<&ManagedJob> = jobs
            .values()
            .filter(|j| j.job_id.starts_with(q))
            .collect();
        match matches.len() {
            0 => Err(format!("no exec job matching {q:?}")),
            1 => Ok(matches[0]),
            n => Err(format!("job prefix {q:?} is ambiguous ({n} matches)")),
        }
    }
}

static SHARED_JOBS: std::sync::OnceLock<ExecJobManager> = std::sync::OnceLock::new();

/// Process-wide durable `mh exec` job manager.
///
/// Fail-closed (`P1 #6`): if persistent state storage cannot be resolved or
/// initialized, returns a manager whose `AttemptDedupStore` rejects every
/// durable remote attempt with `PersistenceFailed` instead of silently falling
/// back to memory-only admission!
pub fn shared_jobs() -> &'static ExecJobManager {
    SHARED_JOBS.get_or_init(|| match meshharbor_node_core::appdirs::project_dirs() {
        Some(d) => match ExecJobManager::open(d.data_local_dir().join("exec-jobs")) {
            Ok(mgr) => mgr,
            Err(err) => {
                let msg = format!("persistent exec-jobs storage initialization failed: {err}");
                tracing::error!(%msg, "fleet-exec: failing closed for durable remote attempts");
                ExecJobManager::new_persistence_unavailable(msg)
            }
        },
        None => {
            let msg = "persistent exec-jobs directory unavailable (no project_dirs)".to_string();
            tracing::error!(%msg, "fleet-exec: failing closed for durable remote attempts");
            ExecJobManager::new_persistence_unavailable(msg)
        }
    })
}

/// Quote one argument according to Windows `CommandLineToArgvW` rules so direct
/// `Argv` commands on the Windows console-user path never undergo shell parsing (`P2 #4`).
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Build a Windows `CreateProcessAsUserW` command line directly from an `Argv`
/// `(program, args)` vector without invoking a shell (`P2 #4`).
pub(crate) fn build_windows_argv_cmdline(program: &str, args: &[String]) -> Option<String> {
    if program.is_empty() || program.contains('\0') || program.contains('"') {
        return None;
    }
    let mut out = format!("\"{program}\"");
    for arg in args {
        if arg.contains('\0') {
            return None;
        }
        out.push(' ');
        out.push_str(&quote_windows_arg(arg));
    }
    Some(out)
}

/// Kill the child AND everything it spawned. A diagnostic that shells out
/// must not leave a detached process behind when it times out.
/// Kill a process tree by pid alone.
///
/// Split out of [`kill_tree`] for the console-user path, which owns a raw
/// `OwnedProcess` rather than a `tokio::process::Child` — the tree still has to
/// die, and `TerminateProcess` on the parent alone leaves grandchildren behind.
#[cfg(windows)]
async fn kill_tree_pid(pid: u32) -> Result<(), String> {
    let status = tokio::process::Command::new("taskkill.exe")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|e| format!("taskkill could not run: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "taskkill did not confirm process-tree termination: {status}"
        ))
    }
}

async fn kill_tree(child: &mut tokio::process::Child, pid: Option<u32>) -> Result<(), String> {
    let mut failure = None;
    #[cfg(windows)]
    if let Some(pid) = pid {
        failure = kill_tree_pid(pid).await.err();
    }
    #[cfg(unix)]
    if let Some(pid) = pid {
        // Signal only the unreaped child-owned process group, never a recycled PID.
        if unsafe { libc::kill(-(pid as i32), libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                failure = Some(error.to_string());
            }
        }
    }
    #[cfg(not(any(windows, unix)))]
    let _ = pid;
    if let Err(error) = child.kill().await
        && !matches!(child.try_wait(), Ok(Some(_)))
    {
        failure = Some(error.to_string());
    }
    if let Err(error) = child.wait().await {
        failure = Some(error.to_string());
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine() -> ExecEngine {
        ExecEngine::new()
    }

    // ── Privilege: the identity a command runs as ─────────────────────────

    /// The wire spellings the server sends, and the one rule that matters:
    /// anything we do not understand is an ERROR, never a downgrade to the
    /// daemon's identity.
    #[test]
    fn an_unknown_account_mode_is_refused_not_downgraded() {
        assert_eq!(RunAs::from_wire("daemon", None).unwrap(), RunAs::Daemon);
        assert_eq!(
            RunAs::from_wire("console_user", None).unwrap(),
            RunAs::ConsoleUser
        );
        assert_eq!(
            RunAs::from_wire("named", Some("goran")).unwrap(),
            RunAs::Named("goran".into())
        );

        // A newer server naming a mode this agent has never heard of must not
        // have its intent silently reinterpreted as "run as root".
        let e = RunAs::from_wire("some_future_mode", None).unwrap_err();
        assert!(e.contains("unknown account_mode"), "got {e:?}");

        // `named` with nothing to name is unsatisfiable, and says so.
        let e = RunAs::from_wire("named", None).unwrap_err();
        assert!(e.contains("without an account"), "got {e:?}");
        let e = RunAs::from_wire("named", Some("   ")).unwrap_err();
        assert!(e.contains("without an account"), "got {e:?}");
    }

    #[test]
    fn only_daemon_and_explicit_root_report_as_privileged() {
        assert!(RunAs::Daemon.is_privileged());
        assert!(RunAs::Named("root".into()).is_privileged());
        assert!(!RunAs::Named("nobody".into()).is_privileged());
        assert!(!RunAs::ConsoleUser.is_privileged());
        assert_eq!(RunAs::Named("goran".into()).label(), "named:goran");
    }

    /// P0-4 — Configured daemon/Fabric credentials (`MESHHARBOR_FABRIC_TOKEN`, etc.) MUST
    /// NEVER leak into SFTP subprocess environments (neither built-in nor OS `sftp-server`).
    #[cfg(unix)]
    #[tokio::test]
    async fn sanitize_subprocess_credentials_strips_fabric_token_from_child_env() {
        static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = ENV_LOCK.lock().await;

        struct EnvRestore {
            saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    // SAFETY: serialized by `ENV_LOCK` within test.
                    unsafe {
                        match v {
                            Some(val) => std::env::set_var(k, val),
                            None => std::env::remove_var(k),
                        }
                    }
                }
            }
        }
        let keys = [
            "MESHHARBOR_FABRIC_TOKEN",
            "MESHHARBOR_FABRIC_SOCKET",
            "MESHHARBOR_API_KEY",
            "MESHHARBOR_DAEMON_TOKEN",
        ];
        let _restore = EnvRestore {
            saved: keys.iter().map(|&k| (k, std::env::var_os(k))).collect(),
        };
        // SAFETY: serialized by `ENV_LOCK` within test.
        unsafe {
            std::env::set_var("MESHHARBOR_FABRIC_TOKEN", "dummy-super-secret-fabric-token");
            std::env::set_var("MESHHARBOR_FABRIC_SOCKET", "/run/harbor-fabric/fabricd.sock");
            std::env::set_var("MESHHARBOR_API_KEY", "dummy-api-key");
            std::env::set_var("MESHHARBOR_DAEMON_TOKEN", "dummy-daemon-token");
        }

        // 1. Direct `sanitize_subprocess_credentials` (used on built-in & OS `sftp-server` in ssh.rs)
        let mut cmd_direct = tokio::process::Command::new("/bin/sh");
        cmd_direct
            .arg("-c")
            .arg(r#"printf "%s|%s|%s|%s" "$MESHHARBOR_FABRIC_TOKEN" "$MESHHARBOR_FABRIC_SOCKET" "$MESHHARBOR_API_KEY" "$MESHHARBOR_DAEMON_TOKEN""#);
        sanitize_subprocess_credentials(&mut cmd_direct);
        let out_direct = cmd_direct
            .output()
            .await
            .expect("spawn sanitized direct child");
        assert!(out_direct.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out_direct.stdout),
            "|||",
            "direct SFTP subprocess must NOT inherit MESHHARBOR_FABRIC_TOKEN or daemon secrets"
        );

        // 2. Through `apply_run_as(RunAs::Daemon)` (used by OS `sftp-server` & built-in SFTP launch)
        let mut cmd_runas = tokio::process::Command::new("/bin/sh");
        cmd_runas
            .arg("-c")
            .arg(r#"printf "%s|%s" "$MESHHARBOR_FABRIC_TOKEN" "$MESHHARBOR_API_KEY""#);
        apply_run_as(&mut cmd_runas, &RunAs::Daemon).expect("apply_run_as(Daemon)");
        let out_runas = cmd_runas
            .output()
            .await
            .expect("spawn apply_run_as child");
        assert!(out_runas.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out_runas.stdout),
            "|",
            "apply_run_as subprocess must NOT inherit MESHHARBOR_FABRIC_TOKEN or daemon secrets"
        );
    }

    /// A command that cannot be run as the requested identity must FAIL, and
    /// the failure must reach the caller as an error rather than as output
    /// from a process that ran as somebody else.
    #[tokio::test]
    async fn an_unavailable_identity_refuses_instead_of_running_as_the_daemon() {
        let engine = ExecEngine::new();

        // `named` on Windows is structurally impossible. On Unix (FR-97 P5a)
        // `console_user` is impossible wherever nobody is at the screen,
        // which is every CI runner; a desktop running the tests as the
        // person at it can honour it, so there this half proves nothing and
        // says so rather than pass.
        #[cfg(unix)]
        if console_account().is_ok() {
            eprintln!("skipped: someone is at this machine's screen, so console_user can run");
            return;
        }
        let impossible = if cfg!(windows) {
            RunAs::Named("nobody".into())
        } else {
            RunAs::ConsoleUser
        };

        let mut r = req("echo should-never-run");
        r.run_as = impossible;
        let outcome = engine.run(r, &Redactor::default()).await;

        assert!(
            outcome.error.is_some(),
            "an unavailable identity must be an error, got {outcome:?}"
        );
        assert!(
            outcome.exit_code.is_none(),
            "nothing should have been spawned"
        );
        assert!(
            !outcome.stdout.contains("should-never-run"),
            "the command ran despite an unavailable identity — this is the silent-escalation bug"
        );
    }

    /// The default is unchanged, so Fleet RPC behaves exactly as before.
    #[tokio::test]
    async fn the_daemon_identity_still_runs_normally() {
        let engine = ExecEngine::new();
        let outcome = engine
            .run(req("echo run-as-daemon-ok"), &Redactor::default())
            .await;
        assert!(outcome.error.is_none(), "{outcome:?}");
        assert!(outcome.stdout.contains("run-as-daemon-ok"), "{outcome:?}");
    }

    /// On Unix, naming an account that does not exist must be refused BEFORE
    /// anything is spawned — not discovered as a confusing exec failure in the
    /// child.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_nonexistent_unix_account_refuses_before_spawning() {
        let engine = ExecEngine::new();
        let mut r = req("echo should-never-run");
        r.run_as = RunAs::Named("definitely-not-a-real-account-xyz".into());
        let outcome = engine.run(r, &Redactor::default()).await;

        assert!(outcome.error.is_some(), "{outcome:?}");
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("no local account"),
            "the refusal should name the problem, got {:?}",
            outcome.error
        );
        assert!(!outcome.stdout.contains("should-never-run"));
    }

    /// Naming `"root"` runs as root when the daemon itself runs as euid 0, and
    /// is refused when running unprivileged.
    #[cfg(unix)]
    #[tokio::test]
    async fn naming_root_runs_only_when_daemon_is_root() {
        let engine = ExecEngine::new();
        let mut r = req("id -u");
        r.run_as = RunAs::Named("root".into());
        let outcome = engine.run(r, &Redactor::default()).await;

        if unsafe { libc::geteuid() } == 0 {
            assert!(outcome.error.is_none(), "{outcome:?}");
            assert_eq!(outcome.stdout.trim(), "0");
        } else {
            assert!(outcome.error.is_some(), "{outcome:?}");
            assert!(outcome.stdout.trim().is_empty());
        }
    }

    fn req(command: &str) -> ExecRequest {
        ExecRequest {
            request_id: "t1".into(),
            shell: String::new(),
            command: command.into(),
            timeout_ms: 10_000,
            max_output_bytes: 0,
            cwd: None,
            caller: "test".into(),
            run_as: RunAs::Daemon,
            start_in_home: false,
            ..Default::default()
        }
    }

    /// A command that prints `hello` on either platform's auto shell.
    fn echo_hello() -> &'static str {
        if cfg!(windows) {
            "Write-Output hello"
        } else {
            "echo hello"
        }
    }

    /// A command that prints its whole stdin, on either platform's auto shell.
    fn cat_stdin() -> &'static str {
        if cfg!(windows) {
            "[Console]::In.ReadToEnd()"
        } else {
            "cat"
        }
    }

    /// The caller's stdin reaches the command in order, and the caller's
    /// end-of-input ends it (meshharbor SSH's `ssh node 'cat > f' < file`).
    #[tokio::test]
    async fn a_fed_stdin_reaches_the_command_in_order() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(b"meshharbor-".to_vec()).await.unwrap();
        tx.send(b"stdin-ok".to_vec()).await.unwrap();
        drop(tx); // end-of-input
        let out = engine()
            .run_fed(req(cat_stdin()), &Redactor::default(), Some(rx))
            .await;
        assert_eq!(out.error, None, "stderr was: {}", out.stderr);
        assert!(
            out.stdout.contains("meshharbor-stdin-ok"),
            "the fed bytes never reached the command: stdout {:?}",
            out.stdout
        );
    }

    /// The control, and Fleet RPC's contract: with no feed the command reads
    /// NUL, sees end-of-input at once and prints nothing.
    #[tokio::test]
    async fn without_a_feed_the_command_reads_nothing() {
        let out = engine().run(req(cat_stdin()), &Redactor::default()).await;
        assert_eq!(out.error, None, "stderr was: {}", out.stderr);
        assert_eq!(out.stdout.trim(), "", "stdout was: {:?}", out.stdout);
    }

    /// A feed whose sender stays open must not hold up a command that never
    /// reads it: the command exits and the engine returns.
    #[tokio::test]
    async fn an_open_feed_does_not_hold_up_a_command_that_ignores_it() {
        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let started = std::time::Instant::now();
        let out = engine()
            .run_fed(req(echo_hello()), &Redactor::default(), Some(rx))
            .await;
        assert_eq!(out.error, None, "stderr was: {}", out.stderr);
        assert!(out.stdout.contains("hello"), "stdout was: {:?}", out.stdout);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(8),
            "the engine waited on the feed: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn runs_a_command_and_captures_stdout() {
        let out = engine().run(req(echo_hello()), &Redactor::default()).await;
        assert_eq!(out.error, None, "stderr was: {}", out.stderr);
        assert_eq!(out.exit_code, Some(0));
        assert!(out.stdout.contains("hello"), "stdout was: {:?}", out.stdout);
        assert!(!out.truncated);
    }

    #[tokio::test]
    async fn reports_a_nonzero_exit_code() {
        // `exit 3` happens to be spelled the same in PowerShell and bash.
        let out = engine().run(req("exit 3"), &Redactor::default()).await;
        assert_eq!(out.exit_code, Some(3));
        assert_eq!(out.error, None);
    }

    #[tokio::test]
    async fn timeout_kills_and_reports() {
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let mut r = req(cmd);
        r.timeout_ms = 500;
        let out = engine().run(r, &Redactor::default()).await;
        assert_eq!(out.exit_code, None);
        assert!(
            out.error
                .as_deref()
                .unwrap_or_default()
                .contains("timed out"),
            "error was {:?}",
            out.error
        );
        // The bound is what's promised — a 30 s sleep must not have run to
        // completion.
        assert!(out.duration_ms < 10_000, "took {}ms", out.duration_ms);
    }

    #[tokio::test]
    async fn system_policy_direct_exec_preserves_daemon_scope() {
        let (identity, _) = crate::exec_service::run_as_of("system").unwrap();
        assert!(matches!(identity, RunAs::Daemon));
        let mut request = req("hostname");
        request.run_as = identity;
        let result = engine().run(request, &Redactor::default()).await;
        let expected = std::process::Command::new("hostname").output().unwrap();
        assert!(expected.status.success());
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(
            result.stdout.trim(),
            String::from_utf8(expected.stdout).unwrap().trim()
        );
        assert!(result.error.is_none(), "{:?}", result.error);
        println!(
            "system-policy direct hostname: inherits daemon identity; exit=0; matches local hostname"
        );
    }

    #[tokio::test]
    async fn cleanup_wait_error_and_panicked_execution_never_acknowledge_close() {
        let eng = engine();
        eng.observed_child_exit(Err(std::io::Error::other("injected child.wait failure")));
        assert!(eng.close_all_and_wait().await.is_err());
        assert!(eng.resume_after_close().is_err());

        let panicked = Arc::new(engine());
        let task = {
            let eng = panicked.clone();
            tokio::spawn(async move {
                let _completion = ExecCompletion::new(&eng.cleanup_failed);
                panic!("injected running task panic");
            })
        };
        assert!(task.await.is_err());
        assert!(panicked.close_all_and_wait().await.is_err());
        assert!(panicked.resume_after_close().is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn aborted_live_execution_is_not_mistaken_for_cleanup_completion() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("aborted.pid");
        let eng = Arc::new(engine());
        let request = req(&format!(
            "echo $$ > '{}'; exec sleep 30",
            pid_file.display()
        ));
        let task = {
            let eng = eng.clone();
            tokio::spawn(async move { eng.run(request, &Redactor::default()).await })
        };
        for _ in 0..100 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(eng.close_all_and_wait().await.is_err());
        assert!(eng.resume_after_close().is_err());
        // The fixture's child still gets kill_on_drop cleanup, but the close
        // API must not turn that best-effort destructor into a positive ACK.
        for _ in 0..100 {
            if unsafe { libc::kill(pid, 0) } == -1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn close_does_not_claim_to_undo_deliberately_detached_command_effects() {
        use std::os::fd::{AsRawFd, FromRawFd};
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("detached.pid");
        let eng = engine();
        let command = format!(
            r#"setsid sh -c 'echo $$ > "{}"; exec sleep 30' >/dev/null 2>&1 &"#,
            pid_file.display()
        );
        assert_eq!(
            eng.run(req(&command), &Redactor::default()).await.exit_code,
            Some(0)
        );
        for _ in 0..100 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) as i32 };
        assert!(
            fd >= 0,
            "test needs a PIDfd so cleanup cannot signal a recycled PID"
        );
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        eng.close_all_and_wait().await.unwrap();
        let alive = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                owned.as_raw_fd(),
                0,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        // This is a fixture-owned detached process, not a product cleanup path.
        let killed = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                owned.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        assert_eq!(killed, 0);
        assert_eq!(
            alive, 0,
            "detached completed-command effects are outside managed-session revocation"
        );
        println!(
            "boundary: deliberately detached task survived managed close; test-owned PIDfd cleanup completed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn close_all_reaps_a_live_exec_process_before_completion() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("exec.pid");
        let eng = Arc::new(engine());
        let mut request = req(&format!(
            "echo $$ > '{}'; exec sleep 30",
            pid_file.display()
        ));
        request.request_id = "live-close-all".into();
        request.timeout_ms = 30_000;
        let runner = {
            let eng = eng.clone();
            tokio::spawn(async move { eng.run(request, &Redactor::default()).await })
        };
        for _ in 0..100 {
            if pid_file.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            0,
            "process must actually be running before close"
        );
        eng.close_all_and_wait().await.unwrap();
        assert_eq!(
            unsafe { libc::kill(pid, 0) },
            -1,
            "completion must wait for reaping"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        assert!(runner.await.unwrap().error.unwrap().contains("cancelled"));
        println!(
            "exec process: observed running -> close_all awaited -> ESRCH; admission remains frozen"
        );
    }

    #[tokio::test]
    async fn close_all_waits_for_long_commands_and_refuses_new_admission() {
        let eng = Arc::new(engine());
        let mut request = req(if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        });
        request.request_id = "close-all".into();
        request.timeout_ms = 30_000;
        let runner = {
            let eng = eng.clone();
            tokio::spawn(async move { eng.run(request, &Redactor::default()).await })
        };
        for _ in 0..100 {
            if eng.inflight.lock().await.active.contains_key("close-all") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(eng.inflight.lock().await.active.contains_key("close-all"));
        eng.close_all_and_wait().await.unwrap();
        assert_eq!(
            eng.sem.available_permits(),
            exec_limits::MAX_CONCURRENT_PER_AGENT
        );
        assert!(runner.await.unwrap().error.unwrap().contains("cancelled"));
        assert!(
            eng.run(req("echo denied"), &Redactor::default())
                .await
                .error
                .unwrap()
                .contains("paused")
        );
        eng.resume_after_close().unwrap();
        assert_eq!(
            eng.run(req("echo reopened"), &Redactor::default())
                .await
                .exit_code,
            Some(0)
        );
    }

    #[tokio::test]
    async fn cancel_stops_an_inflight_command() {
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let eng = Arc::new(engine());
        let mut r = req(cmd);
        r.request_id = "cancel-me".into();
        r.timeout_ms = 30_000;

        let runner = {
            let eng = eng.clone();
            tokio::spawn(async move { eng.run(r, &Redactor::default()).await })
        };
        // Let it get as far as registering itself.
        for _ in 0..100 {
            if eng.inflight.lock().await.active.contains_key("cancel-me") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(eng.cancel("cancel-me").await, "request should be in flight");

        let out = runner.await.unwrap();
        assert!(
            out.error
                .as_deref()
                .unwrap_or_default()
                .contains("cancelled"),
            "error was {:?}",
            out.error
        );
        assert!(out.duration_ms < 10_000, "took {}ms", out.duration_ms);
        assert!(!eng.cancel("cancel-me").await, "should be deregistered");
    }

    #[tokio::test]
    async fn output_is_capped_and_flagged() {
        // Emit far more than the cap allows.
        let cmd = if cfg!(windows) {
            "1..2000 | ForEach-Object { 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' }"
        } else {
            "for i in $(seq 1 2000); do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done"
        };
        let mut r = req(cmd);
        r.max_output_bytes = 4096;
        let out = engine().run(r, &Redactor::default()).await;
        assert!(out.truncated, "expected truncation");
        assert!(
            out.output_bytes() <= 4096,
            "captured {} bytes, cap was 4096",
            out.output_bytes()
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn non_ascii_output_survives_a_non_utf8_console_codepage() {
        // Field-caught on WINHOST-A (German locale): `whoami` returns
        // `nt-autorität\system`, which PowerShell wrote in the host ANSI
        // codepage and our lossy decode turned into `nt-autorit<?>t\system`.
        // A diagnostic that garbles the machine's own output is worse than
        // useless — it invites the reader to doubt the tool, not the finding.
        let out = engine()
            .run(req("Write-Output 'ä ö ü ß — 日本'"), &Redactor::default())
            .await;
        assert_eq!(out.error, None, "stderr: {}", out.stderr);
        assert!(
            out.stdout.contains("ä ö ü ß"),
            "non-ASCII was mangled: {:?}",
            out.stdout
        );
        assert!(
            !out.stdout.contains('\u{FFFD}'),
            "replacement chars in output: {:?}",
            out.stdout
        );
    }

    #[cfg(windows)]
    #[test]
    fn utf8_prefix_is_shell_appropriate() {
        assert!(utf8_wrapped("powershell.exe", "X").starts_with("[Console]::OutputEncoding"));
        assert!(utf8_wrapped("pwsh.exe", "X").starts_with("[Console]::OutputEncoding"));
        assert!(utf8_wrapped("cmd.exe", "X").starts_with("chcp 65001"));
        // The caller's command is still there, unmodified, at the end.
        assert!(utf8_wrapped("cmd.exe", "echo hi").ends_with("echo hi"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn utf8_prefix_does_not_disturb_the_exit_code() {
        // The prefix is an assignment before the caller's command; PowerShell
        // must still report the command's own exit code.
        let out = engine().run(req("exit 7"), &Redactor::default()).await;
        assert_eq!(out.exit_code, Some(7), "error: {:?}", out.error);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_device_without_bash_runs_sh() {
        let root = std::env::temp_dir().join(format!("mh-nobash-{}", std::process::id()));
        let (bare, full) = (root.join("bare"), root.join("full"));
        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&full).unwrap();
        std::fs::write(full.join("bash"), "").unwrap();
        let both = std::env::join_paths([&bare, &full]).unwrap();
        assert_eq!(bash_or_sh(Some(bare.as_os_str())), "sh");
        assert_eq!(bash_or_sh(Some(&both)), "bash");
        assert_eq!(bash_or_sh(None), "bash");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn unknown_shell_is_a_clean_error_not_a_panic() {
        let mut r = req("whatever");
        r.shell = "zsh-from-buildhost".into();
        let out = engine().run(r, &Redactor::default()).await;
        assert!(
            out.error
                .as_deref()
                .unwrap_or_default()
                .contains("unsupported shell"),
            "error was {:?}",
            out.error
        );
        assert_eq!(out.exit_code, None);
    }

    #[tokio::test]
    async fn concurrency_cap_refuses_rather_than_queues() {
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 5"
        } else {
            "sleep 5"
        };
        let eng = Arc::new(engine());
        let mut runners = Vec::new();
        for i in 0..exec_limits::MAX_CONCURRENT_PER_AGENT {
            let eng = eng.clone();
            let mut r = req(cmd);
            r.request_id = format!("hog-{i}");
            runners.push(tokio::spawn(async move {
                eng.run(r, &Redactor::default()).await
            }));
        }
        // Wait for the slots to actually be taken.
        for _ in 0..200 {
            if eng.inflight.lock().await.active.len() == exec_limits::MAX_CONCURRENT_PER_AGENT {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let mut extra = req(echo_hello());
        extra.request_id = "one-too-many".into();
        let refused = eng.run(extra, &Redactor::default()).await;
        assert!(
            refused
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("already running"),
            "error was {:?}",
            refused.error
        );

        for i in 0..exec_limits::MAX_CONCURRENT_PER_AGENT {
            eng.cancel(&format!("hog-{i}")).await;
        }
        for r in runners {
            let _ = r.await;
        }
    }

    // ─── Redaction ───────────────────────────────────────────────────
    //
    // Every fixture below is ASSEMBLED AT RUNTIME rather than written as a
    // string literal. These tests are about secret-SHAPED text by definition,
    // and a secret-shaped literal in the source trips repo scanners on every
    // push — a permanently red security check trains people to ignore
    // security checks. The shape is what the tests need, never the payload.

    /// A secret-shaped string of `n` characters, built so no literal in this
    /// file ever looks like a credential.
    fn shaped(seed: &str, n: usize) -> String {
        seed.chars().cycle().take(n).collect()
    }

    #[test]
    fn apply_bytes_leaves_binary_output_byte_exact() {
        // The 2026-10-06 bug: an MP4 fetched with `ssh <node> cat f > f`
        // arrived as U+FFFD noise, because the output was decoded to text
        // before it went down the channel.
        let r = Redactor::new(["a-registered-secret".to_string()]);
        let binary: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
        assert_eq!(r.apply_bytes(&binary), binary);
    }

    #[test]
    fn apply_bytes_masks_text_exactly_like_apply() {
        let r = Redactor::new(["a-registered-secret".to_string()]);
        // Built at run time, as in `redacts_jwt_shaped_strings`: a token-shaped
        // LITERAL in the source is what a secret scanner flags on every commit.
        let jwt = [
            shaped("headerpart", 20),
            shaped("payloadpart", 19),
            shaped("signaturepart", 28),
        ]
        .join(".");
        for sample in [
            "plain output".to_string(),
            "token a-registered-secret here".to_string(),
            format!("Authorization: Bearer {}", shaped("bearertoken", 24)),
            format!("token: {jwt} end"),
        ] {
            assert_eq!(
                r.apply_bytes(sample.as_bytes()),
                r.apply(&sample).into_bytes(),
                "{sample}"
            );
        }
    }

    #[test]
    fn apply_bytes_masks_a_secret_between_binary_bytes() {
        let r = Redactor::new(["a-registered-secret".to_string()]);
        let mut input = vec![0xff, 0xfe, 0x00];
        input.extend_from_slice(b"key=a-registered-secret;");
        input.extend_from_slice(&[0x80, 0xc3]);
        let mut want = vec![0xff, 0xfe, 0x00];
        want.extend_from_slice(b"key=[redacted];");
        want.extend_from_slice(&[0x80, 0xc3]);
        assert_eq!(r.apply_bytes(&input), want);
    }

    /// End to end: the byte view of a real run is what the command wrote, and
    /// the text view is its lossy decode for the JSON wire.
    #[cfg(unix)]
    #[tokio::test]
    async fn binary_output_survives_the_engine_byte_exact() {
        let engine = ExecEngine::new();
        let outcome = engine
            .run(req(r"printf '\377\000\200ok'"), &Redactor::default())
            .await;
        assert_eq!(outcome.stdout_bytes, b"\xff\x00\x80ok", "{outcome:?}");
        assert!(outcome.stdout.contains('\u{fffd}'), "{outcome:?}");
    }

    #[test]
    fn redacts_literal_secrets() {
        let token = shaped("agenttoken", 24);
        let r = Redactor::new([token.clone()]);
        let out = r.apply(&format!("token={token} trailing"));
        assert!(!out.contains(&token), "{out}");
        assert!(out.contains(MASK), "{out}");
        assert!(out.contains("trailing"), "surrounding text survives: {out}");
    }

    #[test]
    fn short_literals_are_not_masked() {
        // Masking a 3-char "secret" would shred ordinary output for no gain.
        let r = Redactor::new(["abc".to_string()]);
        assert_eq!(r.apply("abc def"), "abc def");
    }

    #[test]
    fn redacts_bearer_tokens_case_insensitively() {
        let r = Redactor::default();
        let token = shaped("bearervalue", 16);
        let out = r.apply(&format!("Authorization: Bearer {token}\nnext line"));
        assert!(!out.contains(&token), "{out}");
        assert!(out.contains("Bearer [redacted]"), "{out}");
        assert!(out.contains("next line"), "{out}");

        let out = r.apply(&format!("authorization: bearer {token}"));
        assert!(!out.contains(&token), "{out}");
    }

    #[test]
    fn redacts_jwt_shaped_strings() {
        let r = Redactor::default();
        let jwt = [
            shaped("headerpart", 20),
            shaped("payloadpart", 19),
            shaped("signaturepart", 28),
        ]
        .join(".");
        let out = r.apply(&format!("token: {jwt} end"));
        assert!(!out.contains(&jwt), "{out}");
        assert!(out.contains(MASK), "{out}");
        assert!(out.contains("end"), "{out}");
    }

    #[test]
    fn ordinary_output_survives_redaction() {
        // The redactor is over-eager by design; it still must not mangle a
        // route table or a version string.
        let r = Redactor::default();
        for sample in [
            "0.0.0.0/0 via 192.168.68.1 dev eth0",
            "meshharbord 0.3.0-rc.310",
            "Ethernet 2   Up   00-15-5D-01-02-03",
            "a.b.c",
            "file.tar.gz",
        ] {
            assert_eq!(r.apply(sample), sample, "mangled: {sample}");
        }
    }

    // ─── Streaming redaction (FR-89) ─────────────────────────────────────
    //
    // The one property that matters: a secret must not slip through the gap
    // between two chunks. So every case drives a secret through a 2-chunk
    // split at EVERY offset and through fine chunking, and asserts the
    // concatenated stream equals the whole-input redaction.

    /// Feed `input` to a fresh `StreamRedactor` in pieces of `size`, then
    /// finish; return everything it emitted.
    fn stream_in_pieces(r: &Redactor, input: &[u8], size: usize) -> Vec<u8> {
        let mut sr = StreamRedactor::new(r);
        let mut out = Vec::new();
        for piece in input.chunks(size.max(1)) {
            out.extend_from_slice(&sr.push(piece));
        }
        out.extend_from_slice(&sr.finish());
        out
    }

    /// Feed `input` as exactly two chunks split at `at`.
    fn stream_split_at(r: &Redactor, input: &[u8], at: usize) -> Vec<u8> {
        let mut sr = StreamRedactor::new(r);
        let mut out = sr.push(&input[..at]);
        out.extend_from_slice(&sr.push(&input[at..]));
        out.extend_from_slice(&sr.finish());
        out
    }

    #[test]
    fn stream_masks_a_literal_split_at_every_offset() {
        let token = shaped("agenttoken", 24);
        let r = Redactor::new([token.clone()]);
        let whole = format!("prefix {token} suffix");
        let want = r.apply_bytes(whole.as_bytes());
        assert!(!want.windows(token.len()).any(|w| w == token.as_bytes()));
        for at in 0..=whole.len() {
            assert_eq!(
                stream_split_at(&r, whole.as_bytes(), at),
                want,
                "a 2-chunk split at offset {at} leaked or mangled the secret"
            );
        }
    }

    #[test]
    fn stream_masks_a_bearer_token_split_at_every_offset() {
        let r = Redactor::default();
        let token = shaped("bearervalue", 20);
        // The space after `Bearer` is the exact boundary the pull-back
        // exists for: settled alone, the token would reach the next chunk
        // with no prefix to key on.
        let whole = format!("Authorization: Bearer {token}\r\nnext");
        let want = r.apply_bytes(whole.as_bytes());
        assert!(want.windows(token.len()).all(|w| w != token.as_bytes()));
        for at in 0..=whole.len() {
            assert_eq!(
                stream_split_at(&r, whole.as_bytes(), at),
                want,
                "bearer token leaked at split offset {at}"
            );
        }
    }

    #[test]
    fn stream_masks_a_jwt_split_at_every_offset() {
        let r = Redactor::default();
        let jwt = [
            shaped("headerpart", 20),
            shaped("payloadpart", 19),
            shaped("signaturepart", 28),
        ]
        .join(".");
        let whole = format!("token: {jwt} end");
        let want = r.apply_bytes(whole.as_bytes());
        assert!(want.windows(16).all(|w| w != &jwt.as_bytes()[..16]));
        for at in 0..=whole.len() {
            assert_eq!(
                stream_split_at(&r, whole.as_bytes(), at),
                want,
                "jwt leaked at split offset {at}"
            );
        }
        // And through 1..7-byte chunking, the worst case for a carry.
        for size in 1..=7 {
            assert_eq!(
                stream_in_pieces(&r, whole.as_bytes(), size),
                want,
                "size {size}"
            );
        }
    }

    #[test]
    fn stream_leaves_binary_byte_exact_through_a_split() {
        let r = Redactor::new([shaped("agenttoken", 16)]);
        // Every byte value, no whitespace run a cut could settle on cleanly,
        // and not valid UTF-8 — the passthrough path.
        let binary: Vec<u8> = (0u8..=255).cycle().take(5000).collect();
        let want = r.apply_bytes(&binary);
        assert_eq!(want, binary, "binary must be identity under redaction");
        for size in [1usize, 7, 64, 4096] {
            assert_eq!(
                stream_in_pieces(&r, &binary, size),
                binary,
                "binary mangled at chunk size {size}"
            );
        }
    }

    #[test]
    fn stream_force_settles_a_long_whitespace_free_run_without_leaking_a_literal() {
        // A run longer than CARRY_CAP must settle in pieces rather than grow
        // the carry forever — and a literal inside it, wherever it falls,
        // must still be masked.
        let token = shaped("agenttoken", 24);
        let r = Redactor::new([token.clone()]);
        let mut whole = vec![b'x'; CARRY_CAP + 50_000];
        // Drop the token in two places: early (settled in an early forced
        // cut) and late (still in the carry at EOF).
        whole[10_000..10_000 + token.len()].copy_from_slice(token.as_bytes());
        let tail = whole.len() - token.len();
        whole[tail..].copy_from_slice(token.as_bytes());
        let streamed = stream_in_pieces(&r, &whole, 8192);
        assert_eq!(
            streamed,
            r.apply_bytes(&whole),
            "the forced-cut path diverged from a whole-input redaction"
        );
        assert!(
            streamed.windows(token.len()).all(|w| w != token.as_bytes()),
            "a literal leaked through a forced cut"
        );
    }

    #[test]
    fn stream_holds_a_partial_literal_at_a_forced_cut() {
        // The test above never ends a forcing push mid-literal: both of its
        // tokens are complete by the time a cut happens, so the literal pass
        // masks them and the hold-back is never consulted. Here the first
        // part of a literal ENDS the push that forces the cut, at every split
        // offset. Only the hold-back keeps that part off the wire: the
        // literal pass can mask only what is complete.
        let token = shaped("agenttoken", 24);
        let r = Redactor::new([token.clone()]);
        for k in 1..token.len() {
            let mut first = vec![b'x'; CARRY_CAP + 100];
            first.extend_from_slice(&token.as_bytes()[..k]);
            let mut rest = token.as_bytes()[k..].to_vec();
            rest.extend_from_slice(b" tail\n");

            let mut sr = StreamRedactor::new(&r);
            let mut out = sr.push(&first);
            assert!(
                !out.is_empty(),
                "the push did not force a cut, so this case proves nothing"
            );
            out.extend_from_slice(&sr.push(&rest));
            out.extend_from_slice(&sr.finish());

            let mut whole = first.clone();
            whole.extend_from_slice(&rest);
            assert_eq!(out, r.apply_bytes(&whole), "split at {k}");
            assert!(
                !out.windows(token.len()).any(|w| w == token.as_bytes()),
                "the literal leaked through a forced cut split at {k}"
            );
        }
    }

    #[test]
    fn stream_idle_flush_releases_a_prompt_but_holds_a_partial_secret() {
        let token = shaped("agenttoken", 24);
        let r = Redactor::new([token.clone()]);
        let mut sr = StreamRedactor::new(&r);

        // A prompt whose last word has no trailing whitespace would sit in
        // the carry forever without the idle flush. `push` settles only up to
        // the last whitespace — here, up to and including the space after
        // "Continue?" — and holds the trailing "[y/N]"; the idle flush then
        // releases the rest, so the whole prompt reaches the caller.
        let prompt = b"Continue? [y/N]";
        let mut got = sr.push(prompt);
        assert!(
            sr.is_holding(),
            "the trailing word with no whitespace after it must wait"
        );
        got.extend_from_slice(&sr.idle_flush());
        assert_eq!(
            got,
            r.apply_bytes(prompt),
            "the prompt must reach the caller whole after an idle flush"
        );
        assert!(!sr.is_holding(), "a second idle timer would be pointless");

        // But a token still arriving is held: the first half of the literal
        // must NOT be flushed, or the second half arrives unmatched.
        let mut sr = StreamRedactor::new(&r);
        let half = &token.as_bytes()[..token.len() / 2];
        let shown = sr.push(half);
        let flushed = sr.idle_flush();
        let mut got = shown;
        got.extend_from_slice(&flushed);
        assert!(
            !got.windows(half.len()).any(|w| w == half),
            "the idle flush emitted the start of a secret: it must hold a literal prefix"
        );
        // …and it completes correctly once the rest arrives: the whole token
        // ends up masked, with no half of it left in the clear.
        let rest = &token.as_bytes()[token.len() / 2..];
        got.extend_from_slice(&sr.push(rest));
        got.extend_from_slice(&sr.finish());
        let got_text = String::from_utf8_lossy(&got);
        assert!(
            got_text.contains(MASK),
            "the completed token should have been masked: {got_text:?}"
        );
        assert!(
            !got.windows(token.len()).any(|w| w == token.as_bytes()),
            "the token leaked across the idle flush: {got_text:?}"
        );
    }

    #[test]
    fn stream_matches_apply_bytes_on_ordinary_output() {
        // The redactor is over-eager by design; streaming it must not mangle
        // a route table, a version string or a path any worse than `apply`.
        let r = Redactor::new([shaped("agenttoken", 16)]);
        for sample in [
            "0.0.0.0/0 via 192.168.68.1 dev eth0\nmeshharbord 0.4.116\n".as_bytes(),
            b"a.b.c file.tar.gz\n",
            b"line one\nline two\nline three\n",
        ] {
            let want = r.apply_bytes(sample);
            for size in [1usize, 3, 13, 64] {
                assert_eq!(
                    stream_in_pieces(&r, sample, size),
                    want,
                    "ordinary output diverged at chunk size {size}"
                );
            }
        }
    }

    /// Reference unoptimized pattern masker (mirrors the pre-fast-scan
    /// implementation verbatim) used solely to verify 100% behavioral parity.
    fn ref_mask_patterns(input: &str) -> String {
        fn ref_mask_bearer(input: &str) -> String {
            let mut out = String::with_capacity(input.len());
            let mut rest = input;
            loop {
                let h = rest.as_bytes();
                let n = b"bearer ";
                let pos = if h.len() < n.len() {
                    None
                } else {
                    (0..=h.len() - n.len())
                        .find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
                };
                let Some(pos) = pos else {
                    out.push_str(rest);
                    return out;
                };
                let after = pos + n.len();
                out.push_str(&rest[..after]);
                let tail = &rest[after..];
                let end = tail.find(|c: char| c.is_whitespace()).unwrap_or(tail.len());
                if end >= MIN_LITERAL_LEN {
                    out.push_str(MASK);
                } else {
                    out.push_str(&tail[..end]);
                }
                rest = &tail[end..];
            }
        }
        fn ref_mask_jwt(input: &str) -> String {
            const MIN_SEG: usize = 8;
            let is_b64 = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
            let mut out = String::with_capacity(input.len());
            let chars: Vec<char> = input.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                if !is_b64(chars[i]) {
                    out.push(chars[i]);
                    i += 1;
                    continue;
                }
                let start = i;
                let mut cursor = i;
                let mut segs = 0;
                let mut ok = true;
                while segs < 3 {
                    let seg_start = cursor;
                    while cursor < chars.len() && is_b64(chars[cursor]) {
                        cursor += 1;
                    }
                    if cursor - seg_start < MIN_SEG {
                        ok = false;
                        break;
                    }
                    segs += 1;
                    if segs < 3 {
                        if cursor < chars.len() && chars[cursor] == '.' {
                            cursor += 1;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && segs == 3 {
                    out.push_str(MASK);
                    i = cursor;
                } else {
                    let mut run_end = start;
                    while run_end < chars.len() && is_b64(chars[run_end]) {
                        run_end += 1;
                    }
                    out.extend(&chars[start..run_end]);
                    i = run_end;
                }
            }
            out
        }
        ref_mask_jwt(&ref_mask_bearer(input))
    }

    fn ref_apply_bytes(literals: &[String], input: &[u8]) -> Vec<u8> {
        map_utf8_runs(input, |s| {
            let mut out = s.to_string();
            for lit in literals {
                if out.contains(lit.as_str()) {
                    out = out.replace(lit.as_str(), MASK);
                }
            }
            ref_mask_patterns(&out)
        })
    }

    fn stream_owned_in_pieces(r: &Redactor, input: &[u8], size: usize) -> Vec<u8> {
        let mut sr = StreamRedactor::new(r);
        let mut out = Vec::new();
        for piece in input.chunks(size.max(1)) {
            out.extend_from_slice(&sr.push_owned(piece.to_vec()));
        }
        out.extend_from_slice(&sr.finish());
        out
    }

    #[test]
    fn stream_redactor_fast_scan_has_exact_parity_across_text_binary_utf8_and_boundaries() {
        let lit_plain = shaped("secretlit", 20);
        let lit_space = format!("{} {}", shaped("partone", 10), shaped("parttwo", 10));
        let eyj_jwt = [
            format!("eyJ{}", shaped("hbGciOiJIUzI1NiJ9", 17)),
            format!("eyJ{}", shaped("zdWIiOiIxMjM0NTY3", 19)),
            shaped("sig_part-1234", 24),
        ]
        .join(".");
        let generic_jwt = [
            shaped("abcdefgh", 8),
            shaped("12345678", 8),
            shaped("zyxwvuts", 8),
        ]
        .join(".");
        let near_miss = format!(
            "{}.{}.{}.{}.{}",
            shaped("aaaaaaaa", 8),
            shaped("bbbbbbbb", 8),
            "1234567",
            shaped("cccccccc", 8),
            shaped("dddddddd", 8)
        );
        let bearer_val = shaped("tokvalue", 18);

        // 1. Empty literal list MUST still mask Bearer + eyJ JWT + generic JWT
        //    even inside raw binary payloads!
        let empty_r = Redactor::default();
        let mut mixed_empty = Vec::new();
        mixed_empty.extend_from_slice(&[0xff, 0x00, 0x80, 0xfe]);
        mixed_empty.extend_from_slice(format!("Authorization: bEaReR {bearer_val}\n").as_bytes());
        mixed_empty.extend_from_slice(b"short bearer abcdefg stays\n");
        mixed_empty.extend_from_slice(format!("eyj={eyj_jwt} gen={generic_jwt} near={near_miss}\n").as_bytes());
        mixed_empty.extend_from_slice("multi-byte UTF-8: ä ö ü ß — 中文 🚀\n".as_bytes());
        mixed_empty.extend_from_slice(&[0xc3, 0xa4, 0xf0, 0x9f, 0x9a, 0x80, 0xff, 0xc2]);
        let want_empty = ref_apply_bytes(&[], &mixed_empty);
        assert!(want_empty.windows(bearer_val.len()).all(|w| w != bearer_val.as_bytes()));
        assert!(want_empty.windows(16).all(|w| w != &eyj_jwt.as_bytes()[..16]));
        assert!(want_empty.windows(16).all(|w| w != &generic_jwt.as_bytes()[..16]));
        assert!(want_empty.windows(near_miss.len()).any(|w| w == near_miss.as_bytes()));
        assert_eq!(empty_r.apply_bytes(&mixed_empty), want_empty);
        for chunk_sz in [1usize, 5, 32, 64, 128 * 1024] {
            assert_eq!(
                stream_in_pieces(&empty_r, &mixed_empty, chunk_sz),
                want_empty,
                "empty-literal push diverged at chunk_sz={chunk_sz}"
            );
            assert_eq!(
                stream_owned_in_pieces(&empty_r, &mixed_empty, chunk_sz),
                want_empty,
                "empty-literal push_owned diverged at chunk_sz={chunk_sz}"
            );
        }

        // 2. Populated literals (including whitespace-bearing literal) + Bearer
        //    + JWT split across 32B and 128KiB boundaries + trailing partial UTF-8.
        let lits = vec![lit_plain.clone(), lit_space.clone()];
        let r = Redactor::new(lits.clone());
        let mut big = Vec::with_capacity(260 * 1024);
        // Deterministic pseudo-random binary prefix (128 KiB - 10 bytes) so the
        // embedded secrets straddle the exact 128 KiB chunk boundary!
        let mut x: u64 = 0xdead_beef_cafe_babe;
        for _ in 0..(128 * 1024 - 10) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            big.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        big.extend_from_slice(format!(" Bearer {bearer_val} ").as_bytes());
        big.extend_from_slice(format!("jwt={eyj_jwt} lit={lit_plain} sp={lit_space} 🚀\n").as_bytes());
        // Add another 128 KiB pure random binary tail.
        for _ in 0..(128 * 1024) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            big.push((x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8);
        }
        // Trailing partial UTF-8 lead bytes at EOF.
        big.extend_from_slice(&[0xe4, 0xb8]);

        let want_big = ref_apply_bytes(&lits, &big);
        assert_eq!(r.apply_bytes(&big), want_big);
        assert!(want_big.windows(bearer_val.len()).all(|w| w != bearer_val.as_bytes()));
        assert!(want_big.windows(lit_plain.len()).all(|w| w != lit_plain.as_bytes()));
        assert!(want_big.windows(lit_space.len()).all(|w| w != lit_space.as_bytes()));
        for chunk_sz in [32usize, 4096, 128 * 1024] {
            assert_eq!(
                stream_in_pieces(&r, &big, chunk_sz),
                want_big,
                "push diverged on 256KiB mixed stream at chunk_sz={chunk_sz}"
            );
            assert_eq!(
                stream_owned_in_pieces(&r, &big, chunk_sz),
                want_big,
                "push_owned diverged on 256KiB mixed stream at chunk_sz={chunk_sz}"
            );
        }

        // 3. Prove `push_owned` performs true zero-copy pass-through on clean
        //    line-terminated chunks when no whitespace-bearing literal requires
        //    hold-back (same backing heap pointer, full length, zero realloc).
        let normal_r = Redactor::new([lit_plain.clone()]);
        let mut sr = StreamRedactor::new(&normal_r);
        let clean = b"clean log line with no secrets or tokens\n".to_vec();
        let orig_ptr = clean.as_ptr();
        let orig_len = clean.len();
        let emitted = sr.push_owned(clean);
        assert_eq!(
            emitted.as_ptr(),
            orig_ptr,
            "clean settled chunk with empty carry must pass through zero-copy"
        );
        assert_eq!(emitted.len(), orig_len);
        assert!(!sr.is_holding());

        // With a whitespace-bearing literal registered, hold-back MUST still
        // hold the trailing window so a secret straddling a space never leaks.
        let mut sr_ws = StreamRedactor::new(&r);
        let ws_clean = b"clean log line with no secrets or tokens\n".to_vec();
        let ws_ptr = ws_clean.as_ptr();
        let ws_emitted = sr_ws.push_owned(ws_clean);
        assert_eq!(ws_emitted.as_ptr(), ws_ptr);
        assert!(sr_ws.is_holding());
        assert_eq!(
            [ws_emitted, sr_ws.finish()].concat(),
            b"clean log line with no secrets or tokens\n"
        );
    }

    // ─── The streaming engine (FR-89) ────────────────────────────────────

    /// Collect a streamed run's output and outcome, with no abort.
    async fn run_streamed_collect(
        eng: &ExecEngine,
        req: ExecRequest,
    ) -> (StreamedOutcome, Vec<u8>, Vec<u8>) {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Chunk>(8);
        let collector = tokio::spawn(async move {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            while let Some(c) = rx.recv().await {
                match c.stream {
                    OutStream::Stdout => out.extend_from_slice(&c.bytes),
                    OutStream::Stderr => err.extend_from_slice(&c.bytes),
                }
            }
            (out, err)
        });
        let outcome = eng
            .run_streamed(
                req,
                &Redactor::default(),
                None,
                tx,
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        let (out, err) = collector.await.unwrap();
        (outcome, out, err)
    }

    #[tokio::test]
    async fn streamed_run_delivers_stdout_and_a_zero_exit() {
        let (outcome, out, _err) = run_streamed_collect(&engine(), req(echo_hello())).await;
        assert_eq!(outcome.error, None, "{outcome:?}");
        assert_eq!(outcome.exit_code, Some(0));
        assert!(
            String::from_utf8_lossy(&out).contains("hello"),
            "stdout was {out:?}"
        );
        assert!(outcome.bytes > 0);
    }

    #[tokio::test]
    async fn streamed_run_ignores_the_output_ceiling() {
        // Far more than MAX_OUTPUT_BYTES: the buffered path would truncate at
        // 1 MiB, the streamed path must deliver all of it.
        let cmd = if cfg!(windows) {
            "1..40000 | ForEach-Object { 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' }"
        } else {
            "for i in $(seq 1 40000); do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done"
        };
        let mut r = req(cmd);
        // Even a tiny requested ceiling must be ignored by the streamed path.
        r.max_output_bytes = 4096;
        let (outcome, out, _err) = run_streamed_collect(&engine(), r).await;
        assert_eq!(outcome.error, None, "{outcome:?}");
        assert!(
            out.len() > 1024 * 1024,
            "streamed output was capped at {} bytes — the ceiling was not ignored",
            out.len()
        );
    }

    #[tokio::test]
    async fn streamed_run_has_no_wall_clock() {
        // A command that sleeps well past MAX_TIMEOUT_MS would be killed by
        // the buffered path; the streamed path must let it finish. (Kept
        // short in wall-clock terms — the point is that `timeout_ms` is not
        // consulted, which a 2 s sleep with a 10 ms requested timeout proves.)
        let cmd = if cfg!(windows) {
            "Start-Sleep -Milliseconds 1500; Write-Output done"
        } else {
            "sleep 1.5; echo done"
        };
        let mut r = req(cmd);
        r.timeout_ms = 10; // would kill it instantly if it were honoured
        let (outcome, out, _err) = run_streamed_collect(&engine(), r).await;
        assert_eq!(outcome.error, None, "{outcome:?}");
        assert_eq!(outcome.exit_code, Some(0));
        assert!(String::from_utf8_lossy(&out).contains("done"), "{out:?}");
    }

    #[tokio::test]
    async fn streamed_run_is_redacted() {
        let token = shaped("agenttoken", 24);
        let redactor = Redactor::new([token.clone()]);
        let cmd = if cfg!(windows) {
            format!("Write-Output 'tok={token} end'")
        } else {
            format!("echo 'tok={token} end'")
        };
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Chunk>(8);
        let collector = tokio::spawn(async move {
            let mut out = Vec::new();
            while let Some(c) = rx.recv().await {
                out.extend_from_slice(&c.bytes);
            }
            out
        });
        let outcome = engine()
            .run_streamed(
                req(&cmd),
                &redactor,
                None,
                tx,
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        let out = collector.await.unwrap();
        assert_eq!(outcome.error, None, "{outcome:?}");
        assert!(
            !out.windows(token.len()).any(|w| w == token.as_bytes()),
            "the secret reached the sink unredacted: {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(String::from_utf8_lossy(&out).contains(MASK));
    }

    #[tokio::test]
    async fn streamed_run_aborts_and_kills_the_command() {
        let cmd = if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "sleep 30"
        };
        let (tx, _rx) = tokio::sync::mpsc::channel::<Chunk>(8);
        let abort = tokio_util::sync::CancellationToken::new();
        let eng = Arc::new(engine());
        let runner = {
            let eng = eng.clone();
            let abort = abort.clone();
            tokio::spawn(async move {
                eng.run_streamed(req(cmd), &Redactor::default(), None, tx, abort)
                    .await
            })
        };
        // Let it reach the process, then abort as the SSH channel-close path
        // does.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        abort.cancel();
        let started = std::time::Instant::now();
        let outcome = runner.await.unwrap();
        assert!(
            outcome
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("cancelled"),
            "error was {:?}",
            outcome.error
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "abort did not stop the 30 s sleep promptly ({:?})",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_streamed_run_refuses_an_already_cancelled_caller() {
        // The SSH channel closed during the consent wait: the command must
        // not start at all.
        let (tx, _rx) = tokio::sync::mpsc::channel::<Chunk>(8);
        let abort = tokio_util::sync::CancellationToken::new();
        abort.cancel();
        let outcome = engine()
            .run_streamed(req(echo_hello()), &Redactor::default(), None, tx, abort)
            .await;
        assert!(
            outcome.error.is_some(),
            "a cancelled caller must not run the command"
        );
        assert_eq!(outcome.exit_code, None, "nothing should have been spawned");
    }

    #[tokio::test]
    async fn streamed_stdin_reaches_the_command() {
        let (sin_tx, sin_rx) = tokio::sync::mpsc::channel(4);
        sin_tx.send(b"streamed-".to_vec()).await.unwrap();
        sin_tx.send(b"stdin-ok".to_vec()).await.unwrap();
        drop(sin_tx);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Chunk>(8);
        let collector = tokio::spawn(async move {
            let mut out = Vec::new();
            while let Some(c) = rx.recv().await {
                if c.stream == OutStream::Stdout {
                    out.extend_from_slice(&c.bytes);
                }
            }
            out
        });
        let outcome = engine()
            .run_streamed(
                req(cat_stdin()),
                &Redactor::default(),
                Some(sin_rx),
                tx,
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        let out = collector.await.unwrap();
        assert_eq!(outcome.error, None, "{outcome:?}");
        assert!(
            String::from_utf8_lossy(&out).contains("streamed-stdin-ok"),
            "fed stdin did not reach the command: {out:?}"
        );
    }

    #[test]
    fn outcome_hash_separates_the_two_streams() {
        let a = ExecOutcome {
            stdout: "one".into(),
            stderr: "two".into(),
            ..Default::default()
        };
        let b = ExecOutcome {
            stdout: "onetwo".into(),
            stderr: String::new(),
            ..Default::default()
        };
        // Identical concatenation, materially different runs: "printed two on
        // stderr" vs "printed nothing on stderr". The audit hash must tell
        // them apart.
        assert_eq!(a.output_bytes(), b.output_bytes());
        assert_ne!(a.output_sha256(), b.output_sha256());
        assert_eq!(a.output_sha256().len(), 64);
    }

    // ─── Durable `mh exec` v2: drain-past-cap, ExecJobManager & Outbox ───

    #[cfg(unix)]
    #[tokio::test]
    async fn buffered_read_capped_drains_past_cap_without_sigpipe() {
        // Emit >2 MiB stdout into a 4 KiB capture cap, followed by an explicit
        // exit 0. Before drain-past-cap, closing the pipe at 4 KiB sent SIGPIPE
        // (exit_code = None / 141) to the child!
        let mut r = req("dd if=/dev/zero bs=65536 count=40 2>/dev/null | tr '\\0' 'A'; exit 0");
        r.max_output_bytes = 4096;
        let out = engine().run(r, &Redactor::default()).await;
        assert_eq!(out.error, None, "unexpected error: {:?}", out.error);
        assert_eq!(
            out.exit_code,
            Some(0),
            "child must exit 0 cleanly without SIGPIPE (drain-past-cap)"
        );
        assert!(out.truncated, "output exceeding cap must set truncated=true");
        assert!(
            out.output_bytes() <= 4096,
            "captured {} bytes > 4096 cap",
            out.output_bytes()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exec_job_manager_handles_over_2mib_without_sigpipe_and_streams_offsets() {
        let dir = tempfile::tempdir().unwrap();
        // Use a 128 KiB ring cap so a >2.5 MiB stdout stream exercises rolling
        // drain-past-cap AND monotonic offset pagination.
        let mgr = ExecJobManager::open_with_cap(dir.path().to_path_buf(), 128 * 1024).unwrap();
        let eng = Arc::new(engine());

        let mut r = req(
            "dd if=/dev/zero bs=65536 count=40 2>/dev/null | tr '\\0' 'B'; printf 'TAIL-MARKER-OK\\n'",
        );
        r.request_id = "job-big-stdout-1".into();
        let started = mgr
            .start_local_job(eng, r, Redactor::default(), true, Some(30))
            .await;
        assert_eq!(started.job_id, "job-big-stdout-1");
        assert!(matches!(started.state.as_str(), "starting" | "running"));

        let finished = mgr
            .wait_for_job("job-big-stdout-1", Some(std::time::Duration::from_secs(20)))
            .await
            .expect("job must exist");
        assert_eq!(finished.state, "exited", "unexpected state: {finished:?}");
        assert_eq!(
            finished.exit_code,
            Some(0),
            "job producing >2.5 MiB stdout must exit 0 without SIGPIPE"
        );
        assert!(
            finished.stdout_bytes > 2 * 1024 * 1024,
            "expected >2 MiB total stdout_bytes, got {}",
            finished.stdout_bytes
        );
        assert!(
            finished.truncated,
            "ring rollover must report truncated=true"
        );

        // Stream logs incrementally in 16 KiB chunks from offset 0; ring
        // clamps offset to retained base_offset and delivers every retained
        // byte cleanly up to EOF.
        let mut cursor = 0u64;
        let mut assembled = String::new();
        let mut chunks = 0usize;
        loop {
            match mgr.job_logs("job-big-stdout-1", cursor, 16 * 1024).await {
                tunnel_core::localapi::Response::ExecJobLogs {
                    offset,
                    next_offset,
                    data,
                    eof,
                    state,
                    error,
                    ..
                } => {
                    assert_eq!(error, None);
                    assert_eq!(state, "exited");
                    assert!(next_offset >= offset);
                    assembled.push_str(&data);
                    cursor = next_offset;
                    chunks += 1;
                    if eof {
                        break;
                    }
                }
                other => panic!("unexpected response: {other:?}"),
            }
            assert!(chunks < 128, "incremental log pagination did not reach EOF");
        }
        assert!(
            assembled.ends_with("TAIL-MARKER-OK\n"),
            "retained tail missing marker (len={})",
            assembled.len()
        );
        assert!(chunks >= 8, "expected multiple incremental reads, got {chunks}");

        // Reloading from disk preserves finished job metadata and retained log tail.
        let reopened = ExecJobManager::open_with_cap(dir.path().to_path_buf(), 128 * 1024).unwrap();
        let (reloaded, err) = reopened.job_status("job-big-stdout-1").await;
        assert_eq!(err, None);
        assert_eq!(reloaded.state, "exited");
        assert_eq!(reloaded.exit_code, Some(0));
        match reopened.job_logs("job-big-stdout-1", 0, 256 * 1024).await {
            tunnel_core::localapi::Response::ExecJobLogs { data, eof, .. } => {
                assert!(eof);
                assert!(data.ends_with("TAIL-MARKER-OK\n"));
            }
            other => panic!("unexpected response after reload: {other:?}"),
        }
    }

    #[tokio::test]
    async fn exec_job_manager_state_transitions_cancel_and_crash_unknown_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ExecJobManager::open_with_cap(dir.path().to_path_buf(), 64 * 1024).unwrap();

        // 1. Running local job transitions Starting -> Running -> Cancelled.
        let eng = Arc::new(engine());
        let mut r = req(if cfg!(windows) {
            "Start-Sleep -Seconds 30"
        } else {
            "echo started; sleep 30"
        });
        r.request_id = "job-cancel-1".into();
        let _ = mgr
            .start_local_job(eng, r, Redactor::default(), true, Some(30))
            .await;

        // Wait until Running.
        for _ in 0..50 {
            let (st, _) = mgr.job_status("job-cancel-1").await;
            if st.state == "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let (cancelled, err) = mgr.cancel_job("job-cancel-1", true).await;
        assert_eq!(err, None);
        assert_eq!(cancelled.state, "cancelled");
        assert!(
            cancelled
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("force-cancelled")
        );

        // 2. Remote job triggers real RpcCancel hook with exact job_id and awaits remote confirmation.
        let cancel_seen_id = Arc::new(std::sync::Mutex::new(None::<String>));
        let cancel_seen_clone = Arc::clone(&cancel_seen_id);
        let remote_cancel_notify = Arc::new(tokio::sync::Notify::new());
        let remote_wait = Arc::clone(&remote_cancel_notify);
        let resp = mgr
            .start_remote_job_with(
                "gpu-box",
                "train.py",
                true,
                false,
                Some(60),
                move |_jid| async move {
                    remote_wait.notified().await;
                    ExecOutcome {
                        error: Some("cancelled by remote RpcCancel".into()),
                        ..Default::default()
                    }
                },
                move |jid, _force| {
                    let seen = Arc::clone(&cancel_seen_clone);
                    let notify = Arc::clone(&remote_cancel_notify);
                    Box::pin(async move {
                        *seen.lock().unwrap() = Some(jid);
                        notify.notify_one();
                        Ok(())
                    })
                },
            )
            .await;
        let remote_id = match resp {
            tunnel_core::localapi::Response::ExecJobStatus { job, error } => {
                assert_eq!(error, None);
                job.job_id
            }
            other => panic!("expected ExecJobStatus, got {other:?}"),
        };
        let (st_c, err_c) = mgr.cancel_job(&remote_id, false).await;
        assert_eq!(err_c, None);
        assert_eq!(st_c.state, "cancelled");
        assert_eq!(
            cancel_seen_id.lock().unwrap().as_deref(),
            Some(remote_id.as_str()),
            "remote cancel hook must receive the exact job_id for RpcCancel"
        );

        // 3. Simulated daemon crash while a job is in-flight transitions to Unknown on reopen.
        let _ = mgr
            .register_remote_job("job-crashed-1".into(), "node-b".into(), "long".into(), true)
            .await;
        mgr.mark_running("job-crashed-1").await;
        drop(mgr);

        let reopened = ExecJobManager::open_with_cap(dir.path().to_path_buf(), 64 * 1024).unwrap();
        let (st_unk, err_unk) = reopened.job_status("job-crashed-1").await;
        assert_eq!(err_unk, None);
        assert_eq!(st_unk.state, "unknown");
        assert!(
            st_unk
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("daemon restarted")
        );
    }

    #[tokio::test]
    async fn remote_cancel_noop_or_failed_hook_never_marks_job_cancelled() {
        let mgr = ExecJobManager::new_in_memory();
        mgr.set_cancel_confirm_timeout(std::time::Duration::from_millis(40));

        // Case A: Failed cancel hook (e.g. remote agent / signaling offline) MUST NOT mark Cancelled!
        let hold_a = Arc::new(tokio::sync::Notify::new());
        let hold_a_wait = Arc::clone(&hold_a);
        let resp_a = mgr
            .start_remote_job_with(
                "offline-node",
                "sleep 60",
                true,
                false,
                Some(60),
                move |_jid| async move {
                    hold_a_wait.notified().await;
                    ExecOutcome::default()
                },
                |_jid, _force| {
                    Box::pin(async move {
                        Err("signaling control connection is offline; cannot cancel remote job".into())
                    })
                },
            )
            .await;
        let id_a = match resp_a {
            tunnel_core::localapi::Response::ExecJobStatus { job, error } => {
                assert_eq!(error, None);
                job.job_id
            }
            other => panic!("unexpected response: {other:?}"),
        };
        // Wait briefly for background task to reach `running`.
        for _ in 0..20 {
            let (st, _) = mgr.job_status(&id_a).await;
            if st.state == "running" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let (st_a, err_a) = mgr.cancel_job(&id_a, false).await;
        assert!(
            err_a.as_deref().unwrap_or_default().contains("offline"),
            "failed cancel hook must return explicit error, got {err_a:?}"
        );
        assert_ne!(
            st_a.state, "cancelled",
            "failed cancel hook MUST NEVER mark remote job Cancelled"
        );
        assert_eq!(st_a.state, "running");
        hold_a.notify_one();

        // Case B: No-op cancel hook (returns Ok(()) without terminating remote job) MUST stay
        // `cancelling` with explicit unconfirmed error and MUST NOT silently mark `cancelled`!
        let hold_b = Arc::new(tokio::sync::Notify::new());
        let hold_b_wait = Arc::clone(&hold_b);
        let resp_b = mgr
            .start_remote_job_with(
                "noop-node",
                "sleep 60",
                true,
                false,
                Some(60),
                move |_jid| async move {
                    hold_b_wait.notified().await;
                    ExecOutcome {
                        error: Some("cancelled after late confirmation".into()),
                        ..Default::default()
                    }
                },
                |_jid, _force| Box::pin(async move { Ok(()) }),
            )
            .await;
        let id_b = match resp_b {
            tunnel_core::localapi::Response::ExecJobStatus { job, error } => {
                assert_eq!(error, None);
                job.job_id
            }
            other => panic!("unexpected response: {other:?}"),
        };
        let (st_b, err_b) = mgr.cancel_job(&id_b, true).await;
        assert!(
            err_b.as_deref().unwrap_or_default().contains("not yet confirmed"),
            "unconfirmed/no-op cancel hook must return explicit unconfirmed error, got {err_b:?}"
        );
        assert_eq!(
            st_b.state, "cancelling",
            "no-op cancel hook MUST NOT mark remote job Cancelled before confirmation"
        );
        // Once remote peer actually completes later, state transitions honestly to `cancelled`.
        hold_b.notify_one();
        let settled_b = mgr
            .wait_for_job(&id_b, Some(std::time::Duration::from_secs(2)))
            .await
            .unwrap();
        assert_eq!(settled_b.state, "cancelled");

        // Case C: Remote job registered without any cancel hook returns explicit error and stays running.
        let _ = mgr
            .register_remote_job("job-no-hook".into(), "node-c".into(), "work".into(), true)
            .await;
        mgr.mark_running("job-no-hook").await;
        let (st_c, err_c) = mgr.cancel_job("job-no-hook", false).await;
        assert!(err_c.is_some());
        assert_eq!(st_c.state, "running");
    }

    #[tokio::test]
    async fn exec_outbox_replays_results_and_chunks_in_order_across_disconnects() {
        let outbox = ExecOutbox::new();
        outbox.enqueue_result(
            "r1".into(),
            ExecOutcome {
                exit_code: Some(0),
                stdout: "first".into(),
                ..Default::default()
            },
        );
        outbox.enqueue_result(
            "r2".into(),
            ExecOutcome {
                exit_code: Some(2),
                stderr: "second".into(),
                ..Default::default()
            },
        );
        outbox.enqueue_log_chunk("j1".into(), 0, OutStream::Stdout, b"chunk-a".to_vec());
        outbox.enqueue_log_chunk("j1".into(), 7, OutStream::Stdout, b"chunk-b".to_vec());
        assert_eq!(outbox.pending_results(), 2);
        assert_eq!(outbox.pending_chunks(), 2);

        // First replay attempt succeeds on r1, then WS drops on r2 -> r2 must stay queued!
        let mut delivered = Vec::new();
        let sent = outbox
            .replay_results(|item| {
                let id = item.request_id.clone();
                let allow = id == "r1";
                if allow {
                    delivered.push(id);
                }
                async move { if allow { Ok(()) } else { Err(()) } }
            })
            .await;
        assert_eq!(sent, 1);
        assert_eq!(delivered, vec!["r1"]);
        assert_eq!(outbox.pending_results(), 1);

        // Second replay after reconnect delivers r2 cleanly.
        let sent2 = outbox
            .replay_results(|item| {
                delivered.push(item.request_id);
                async { Ok(()) }
            })
            .await;
        assert_eq!(sent2, 1);
        assert_eq!(delivered, vec!["r1", "r2"]);
        assert_eq!(outbox.pending_results(), 0);

        // Log chunks replay in order.
        let mut chunks = Vec::new();
        let c_sent = outbox
            .replay_chunks(|ch| {
                chunks.push((ch.offset, String::from_utf8_lossy(&ch.bytes).into_owned()));
                async { Ok(()) }
            })
            .await;
        assert_eq!(c_sent, 2);
        assert_eq!(
            chunks,
            vec![(0, "chunk-a".to_string()), (7, "chunk-b".to_string())]
        );
        assert_eq!(outbox.pending_chunks(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tagged_stdout_and_stderr_preserve_independent_monotonic_offsets() {
        let mut r = req("printf 'OUT-ONE\\n'; printf 'ERR-ONE\\n' >&2; printf 'OUT-TWO\\n'; printf 'ERR-TWO\\n' >&2");
        r.max_output_bytes = 64 * 1024;
        let out = engine().run(r, &Redactor::default()).await;
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.process_outcome, ExecProcessOutcome::Exited);
        assert_eq!(out.containment_status, ExecContainmentStatus::ConfirmedClean);
        assert_eq!(out.output_drain_status, ExecOutputDrainStatus::Complete);
        assert_eq!(out.stdout, "OUT-ONE\nOUT-TWO\n");
        assert_eq!(out.stderr, "ERR-ONE\nERR-TWO\n");

        // Reconstruct stdout and stderr independently from tagged chunks and
        // verify independent monotonic offsets per stream!
        let mut stdout_rebuilt = Vec::new();
        let mut stderr_rebuilt = Vec::new();
        let mut expected_out_off = 0u64;
        let mut expected_err_off = 0u64;
        for chunk in &out.output_chunks {
            match chunk.stream {
                OutStream::Stdout => {
                    assert_eq!(chunk.stream_offset, expected_out_off);
                    expected_out_off += chunk.data.len() as u64;
                    stdout_rebuilt.extend_from_slice(&chunk.data);
                }
                OutStream::Stderr => {
                    assert_eq!(chunk.stream_offset, expected_err_off);
                    expected_err_off += chunk.data.len() as u64;
                    stderr_rebuilt.extend_from_slice(&chunk.data);
                }
            }
        }
        assert_eq!(String::from_utf8_lossy(&stdout_rebuilt), "OUT-ONE\nOUT-TWO\n");
        assert_eq!(String::from_utf8_lossy(&stderr_rebuilt), "ERR-ONE\nERR-TWO\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_final_drain_times_out_at_two_seconds_on_inherited_fd() {
        // Spawn a child that writes to stdout, launches a detached background
        // sleeper inheriting stdout FD, and exits immediately! Without the
        // 2,000 ms bounded final drain, `run()` would hang for 15 seconds.
        let started = std::time::Instant::now();
        let mut r = req("printf 'BEFORE-EXIT\\n'; (sleep 15) & exit 0");
        r.timeout_ms = 15_000;
        r.max_output_bytes = 64 * 1024;
        let out = engine().run(r, &Redactor::default()).await;
        let elapsed = started.elapsed();

        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.process_outcome, ExecProcessOutcome::Exited);
        assert_eq!(
            out.output_drain_status,
            ExecOutputDrainStatus::IncompleteInheritedFd,
            "inherited FD held past 2,000 ms must report IncompleteInheritedFd: {out:?}"
        );
        assert_eq!(
            out.containment_status,
            ExecContainmentStatus::Unconfirmed,
            "escaped descendant holding pipe FD must report Unconfirmed containment"
        );
        assert!(
            out.stdout.contains("BEFORE-EXIT"),
            "bytes written prior to exit must still be preserved: {:?}",
            out.stdout
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(1_800)
                && elapsed < std::time::Duration::from_secs(6),
            "expected ~2,000 ms bounded final drain, actual elapsed={elapsed:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn exact_truncated_stream_byte_counts_and_argv_plus_secret_redaction() {
        // 1. Exact per-stream truncation count with drain-past-cap.
        let mut r = req("dd if=/dev/zero bs=1024 count=20 2>/dev/null | tr '\\0' 'X'; exit 0");
        r.max_output_bytes = 4096;
        let out = engine().run(r, &Redactor::default()).await;
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.output_drain_status, ExecOutputDrainStatus::Truncated);
        assert_eq!(out.stdout_bytes.len(), 4096);
        assert_eq!(
            out.truncated_stdout_bytes,
            (20 * 1024 - 4096) as u64,
            "must track exact truncated stdout byte count"
        );
        assert_eq!(out.truncated_stderr_bytes, 0);

        // 2. Direct `argv` execution: zero shell parsing even with metacharacters.
        let mut argv_req = ExecRequest {
            request_id: "argv-test".into(),
            argv: Some((
                "/bin/echo".into(),
                vec!["literal-$(id); uname".into(), "safe-arg".into()],
            )),
            timeout_ms: 5_000,
            max_output_bytes: 4096,
            caller: "test".into(),
            ..Default::default()
        };
        let argv_out = engine().run(argv_req.clone(), &Redactor::default()).await;
        assert_eq!(argv_out.exit_code, Some(0));
        assert_eq!(argv_out.stdout.trim(), "literal-$(id); uname safe-arg");

        // 3. Per-attempt secret env binding + automatic redaction in stdout & chunks.
        let mut sec_req = req("printf 'TOKEN=%s\\n' \"$MH_SECRET_API\"");
        sec_req
            .env
            .insert("MH_SECRET_API".into(), "super-secret-xyz-789".into());
        sec_req.secret_values.push("super-secret-xyz-789".into());
        let sec_out = engine().run(sec_req, &Redactor::default()).await;
        assert_eq!(sec_out.exit_code, Some(0));
        assert!(!sec_out.stdout.contains("super-secret-xyz-789"));
        assert!(sec_out.stdout.contains("[redacted]"));
        for chunk in &sec_out.output_chunks {
            assert!(!String::from_utf8_lossy(&chunk.data).contains("super-secret-xyz-789"));
        }

        // 4. Pre-spawn refusals for cancel_tombstone and secret_expired.
        argv_req.cancel_tombstone = true;
        let cancelled = engine().run(argv_req.clone(), &Redactor::default()).await;
        assert_eq!(
            cancelled.process_outcome,
            ExecProcessOutcome::CancelledBeforeStart
        );
        assert_eq!(cancelled.exit_code, None);

        argv_req.cancel_tombstone = false;
        argv_req.requires_secrets = true;
        argv_req.secrets_available = false;
        let expired = engine().run(argv_req, &Redactor::default()).await;
        assert_eq!(expired.process_outcome, ExecProcessOutcome::SecretExpired);
        assert_eq!(expired.exit_code, None);
    }

    #[tokio::test]
    async fn exec_job_manager_attempt_dedup_persists_cutoff_and_enforces_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ExecJobManager::open_with_limits(dir.path().to_path_buf(), 64 * 1024, 2).unwrap();

        let base = 1_700_000_000_000u64;
        // Claim two attempts so the 2-entry store is full.
        assert_eq!(
            mgr.begin_attempt("att-a", base + 1_000, base + 60_000, base + 2_000)
                .await,
            AttemptDedupDecision::Proceed
        );
        assert_eq!(
            mgr.begin_attempt("att-a", base + 1_000, base + 60_000, base + 2_000)
                .await,
            AttemptDedupDecision::Duplicate
        );
        assert_eq!(
            mgr.begin_attempt("att-b", base + 2_000, base + 60_000, base + 2_500)
                .await,
            AttemptDedupDecision::Proceed
        );
        // Third attempt evicts oldest (`att-a`, issued_at = base + 1_000) and
        // advances `dedup_evicted_cutoff_unix_ms` atomically to `base + 1_000`.
        assert_eq!(
            mgr.begin_attempt("att-c", base + 3_000, base + 60_000, base + 3_500)
                .await,
            AttemptDedupDecision::Proceed
        );
        assert_eq!(mgr.evicted_cutoff_unix_ms(), base + 1_000);

        // Reload from disk and verify cutoff survived restart and inclusive `<=` rejects!
        let reloaded =
            ExecJobManager::open_with_limits(dir.path().to_path_buf(), 64 * 1024, 2).unwrap();
        assert_eq!(reloaded.evicted_cutoff_unix_ms(), base + 1_000);
        assert!(matches!(
            reloaded
                .begin_attempt("att-a", base + 1_000, base + 60_000, base + 4_000)
                .await,
            AttemptDedupDecision::RequestExpired {
                cutoff_unix_ms,
                reason: meshharbor_node_core::session::ExpiryReason::AtOrBeforeEvictedCutoff,
            } if cutoff_unix_ms == base + 1_000
        ));

        // Redelivery > 24h old MUST be rejected as RequestExpired.
        let over_24h = base + ATTEMPT_MAX_REDELIVERY_AGE_MS + 10_000;
        assert!(matches!(
            reloaded
                .begin_attempt(
                    "att-stale",
                    base + 5_000,
                    over_24h + 60_000,
                    over_24h,
                )
                .await,
            AttemptDedupDecision::RequestExpired {
                reason: meshharbor_node_core::session::ExpiryReason::PastExpiresAt,
                ..
            }
        ));

        // Cancel tombstone blocks delayed spawn.
        reloaded
            .record_cancel_tombstone("att-cancel", base + 6_000, base + 6_500)
            .await
            .expect("persist cancel tombstone");
        assert_eq!(
            reloaded
                .begin_attempt("att-cancel", base + 6_000, base + 60_000, base + 7_000)
                .await,
            AttemptDedupDecision::CancelledBeforeStart
        );
    }

    /// P1 #4: Cancellation arriving while consent is pending (before `run_fed` enters process
    /// admission) MUST persist a pre-admission cancel fence so `run_fed` refuses admission with
    /// `CancelledBeforeStart` and spawns ZERO child processes!
    #[tokio::test]
    async fn cancel_during_pending_consent_prevents_spawn_with_cancelled_before_start() {
        let eng = Arc::new(engine());
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("must-never-exist.txt");
        let req_id = uuid::Uuid::new_v4().to_string();

        // Cancel arrives BEFORE `run_fed` reaches process admission (e.g. during owner consent wait).
        let _ = eng.cancel(&req_id).await;

        let mut r = req(&format!("echo PWNED > '{}'", marker.display()));
        r.request_id = req_id.clone();
        let out = eng.run_fed(r, &Redactor::default(), None).await;
        assert_eq!(
            out.process_outcome,
            ExecProcessOutcome::CancelledBeforeStart,
            "pre-admission cancel must return CancelledBeforeStart, got {out:?}"
        );
        assert!(
            !marker.exists(),
            "child process MUST NEVER spawn when cancelled during pending consent"
        );
    }

    /// P1 #6: When persistent attempt storage fails to initialize, `ExecJobManager` MUST fail
    /// closed on durable remote attempts instead of silently degrading to in-memory admission!
    #[tokio::test]
    async fn persistence_unavailable_job_manager_fails_closed_for_durable_attempts() {
        let mgr = ExecJobManager::new_persistence_unavailable("disk readonly".into());
        let now = now_unix_ms();
        let dec = mgr
            .begin_attempt("durable-att-1", now, now + 60_000, now)
            .await;
        assert!(
            matches!(dec, AttemptDedupDecision::PersistenceFailed(ref m) if m.contains("disk readonly")),
            "durable attempt MUST fail closed when persistence is unavailable, got {dec:?}"
        );
    }

    /// P2 #4: Windows direct `Argv` command-line quoting preserves spaces, quotes, and
    /// trailing backslashes while rejecting NUL bytes and quoted executable paths.
    #[test]
    fn windows_argv_cmdline_quotes_spaces_backslashes_and_rejects_nul() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(quote_windows_arg("hello world"), "\"hello world\"");
        assert_eq!(quote_windows_arg(r#"a"b"#), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote_windows_arg(""), "\"\"");

        let line = build_windows_argv_cmdline(
            r"C:\Program Files\App\tool.exe",
            &[
                "--flag".into(),
                "two words".into(),
                r#"say "hi""#.into(),
            ],
        )
        .expect("valid argv cmdline");
        assert_eq!(
            line,
            r#""C:\Program Files\App\tool.exe" --flag "two words" "say \"hi\"""#
        );
        assert!(build_windows_argv_cmdline(r#"C:\bad"path.exe"#, &[]).is_none());
        assert!(build_windows_argv_cmdline("ok.exe", &["has\0nul".into()]).is_none());
    }

    /// P2 #7: `Redactor::with_attempt_secrets` redacts EVERY nonempty secret including `< 4` bytes!
    #[test]
    fn redactor_masks_short_nonempty_attempt_secrets_longest_first() {
        let base = Redactor::default();
        let red = base.with_attempt_secrets(&[
            "a".into(),
            "pw".into(),
            "pw123".into(),
            "x9z".into(),
        ]);
        let masked = red.apply("first=pw123 second=pw third=x9z fourth=a");
        assert!(!masked.contains("pw123"));
        assert!(!masked.contains("pw"));
        assert!(!masked.contains("x9z"));
        assert!(!masked.contains("=a"));
        assert!(masked.contains("[redacted]"));
    }
}

/// Running a command as the signed-in console user (meshharbor SSH P5b).
///
/// Windows has no way to hand `tokio::process::Command` a token — the identity
/// is chosen at `CreateProcessAsUserW` time — so this path cannot reuse the
/// ordinary spawn. It reuses everything else: the caller has already taken the
/// concurrency permit and registered the cancel channel, and it enforces the
/// same wall-clock timeout, the same COMBINED output ceiling and the same
/// process-tree kill, so a session here is bounded exactly like Fleet RPC.
///
/// Requires the caller to be SYSTEM (`WTSQueryUserToken` returns
/// `ERROR_PRIVILEGE_NOT_HELD` otherwise): the SYSTEM service, or a
/// SystemContext worker. An attended worker runs as the signed-in user even
/// under a perMachine install (FR-94 §2), so on such a device Fleet RPC
/// reaches this through the anchored service (`crate::exec_service`). That is
/// reported as a refusal, not a fallback — see [`RunAs`].
#[cfg(windows)]
mod win_console {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;

    use super::{Chunk, ExecOutcome, OutStream, Output};
    use crate::win_service::supervisor;

    /// Build the command line `CreateProcessAsUserW` receives.
    ///
    /// Quoting matters more here than in the ordinary path: there is no argv
    /// array, only one string the child re-parses. The command itself is
    /// wrapped in double quotes with any embedded `"` doubled, which is what
    /// both `cmd` and PowerShell expect for a single argument.
    pub(super) fn build_cmdline(program: &str, args: &[&str], command: &str) -> String {
        let mut s = String::with_capacity(program.len() + command.len() + 32);
        s.push('"');
        s.push_str(program);
        s.push('"');
        for a in args {
            s.push(' ');
            s.push_str(a);
        }
        s.push(' ');
        s.push('"');
        s.push_str(&command.replace('"', "\"\""));
        s.push('"');
        s
    }

    /// FR-97 P4b — the command line for running `program` itself: the quoted
    /// path and nothing else. No shell stands in front of it and no command
    /// argument follows, so nothing a caller sends can become an argument. A
    /// path that holds a `"` (Windows allows none) is refused rather than
    /// escaped.
    ///
    /// The one exception is `fixed_arg`, and it is a `&'static str`: a
    /// constant of this binary (the built-in SFTP server's subcommand), so a
    /// caller still cannot put anything after the program. It must be a bare
    /// word, which needs no quoting.
    #[cfg(feature = "ssh-server")]
    pub(super) fn build_program_cmdline(
        program: &str,
        fixed_arg: Option<&'static str>,
    ) -> Option<String> {
        if program.contains('"') {
            return None;
        }
        match fixed_arg {
            None => Some(format!("\"{program}\"")),
            Some(arg)
                if !arg.is_empty()
                    && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                Some(format!("\"{program}\" {arg}"))
            }
            Some(_) => None,
        }
    }

    /// Where the child starts.
    pub(super) enum StartIn {
        /// The caller's directory, or (`None`) this process's own.
        Dir(Option<String>),
        /// FR-97 P4b — the console user's profile, read from the token the
        /// child runs under. OpenSSH starts `sftp-server` in the user's home,
        /// and an SFTP client resolves every relative path against wherever
        /// it started: inheriting this process's directory (System32, for a
        /// service) would send a bare `put` somewhere the user cannot write.
        /// P5b: an SSH command with no directory of its own starts there too.
        Profile,
    }

    /// The console user, as [`run_cmdline`] does for a shell command, but for
    /// `program` itself (FR-97 P4b, `sftp-server`), started in their profile.
    #[cfg(feature = "ssh-server")]
    pub(super) async fn run_program(
        program: &str,
        fixed_arg: Option<&'static str>,
        output: Output,
        cancel: impl std::future::Future<Output = ()>,
        stdin: Option<super::StdinFeed>,
    ) -> ExecOutcome {
        let Some(cmdline) = build_program_cmdline(program, fixed_arg) else {
            return ExecOutcome::failed(format!("not a program path: {program}"));
        };
        let empty_env = std::collections::BTreeMap::new();
        run_cmdline(
            cmdline,
            &empty_env,
            StartIn::Profile,
            None,
            output,
            cancel,
            stdin,
        )
        .await
    }

    /// Spawn a shell command OR direct typed `Argv` + validated environment as
    /// the console user ([`run_cmdline`]), started in `start_in` (`P2 #4`).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run(
        program: &str,
        args: &[&str],
        command: &str,
        argv: Option<&(String, Vec<String>)>,
        env: &std::collections::BTreeMap<String, String>,
        start_in: StartIn,
        timeout_ms: Option<u64>,
        output: Output,
        cancel: impl std::future::Future<Output = ()>,
        stdin: Option<super::StdinFeed>,
    ) -> ExecOutcome {
        let cmdline = if let Some((prog, argv_args)) = argv {
            let Some(line) = super::build_windows_argv_cmdline(prog, argv_args) else {
                return ExecOutcome::failed(format!("invalid direct argv program or args: {prog:?}"));
            };
            line
        } else {
            build_cmdline(program, args, command)
        };
        run_cmdline(cmdline, env, start_in, timeout_ms, output, cancel, stdin).await
    }

    /// Spawn as the console user, drain both pipes, enforce the bounds.
    ///
    /// FR-89: `output` decides the drain — to a `Vec` against the combined
    /// budget (Fleet RPC), or chunk by chunk into the redaction stage's raw
    /// channel (MeshHarbor SSH), through the very same three pipes. The
    /// `docs/meshharbor-ssh.md` note that `CreateProcessAsUserW` had "no pipes
    /// variant" was outdated the day this module shipped (P5b); what was
    /// missing was a drain that hands bytes on instead of collecting them.
    async fn run_cmdline(
        cmdline: String,
        extra_env: &std::collections::BTreeMap<String, String>,
        start_in: StartIn,
        timeout_ms: Option<u64>,
        output: Output,
        cancel: impl std::future::Future<Output = ()>,
        stdin: Option<super::StdinFeed>,
    ) -> ExecOutcome {
        let with_stdin = stdin.is_some();
        let extra_env_owned = extra_env.clone();

        let Some(session) = supervisor::active_console_session_id() else {
            return ExecOutcome::failed(
                "no user is signed in at the console, so there is no session to run as. \
                 Set the device's SSH policy to `daemon` if a SYSTEM session is intended.",
            );
        };

        let token = match supervisor::query_user_token(session) {
            Ok(Some(t)) => t,
            Ok(None) => {
                return ExecOutcome::failed(format!(
                    "console session {session} has no user token (nobody is signed in at the \
                     console); nothing to run as"
                ));
            }
            Err(e) => {
                // The overwhelmingly likely cause is this process not running
                // as SYSTEM, so say that rather than echoing a bare error
                // number — and not "install perMachine": an attended
                // perMachine worker is the signed-in user too (FR-94 §2).
                return ExecOutcome::failed(format!(
                    "cannot obtain the console user's token ({e}): only a process running as \
                     SYSTEM may. On an attended Windows install the worker runs as the signed-in \
                     user; anchor the device (`meshharbord anchor create`) so commands run through \
                     its SYSTEM service."
                ));
            }
        };

        let cwd = match start_in {
            StartIn::Dir(dir) => dir,
            // The same token, so the directory is the profile of the account
            // the child becomes even if the console changes hands meanwhile.
            // Unreadable, it starts where this process is: the child is still
            // the user, so that costs a relative path, never a privilege.
            StartIn::Profile => {
                let dir = crate::win_identity::profile_dir_of_token(token.raw());
                if dir.is_none() {
                    tracing::warn!(session, "console user's profile directory unreadable");
                }
                dir
            }
        };

        // Everything Win32 happens on ONE blocking thread that owns the child,
        // and hands back the pieces the async side needs. `spawn_blocking`
        // rather than inline: `CreateProcessAsUserW`, `ReadFile` and
        // `WaitForSingleObject` all block, and blocking the runtime here would
        // stall every other session on this device.
        let spawned = tokio::task::spawn_blocking(move || {
            // SAFETY: `token` is a live user token, alive for the call.
            let child = unsafe {
                supervisor::spawn_in_session_captured_with_env(
                    token.raw(),
                    &cmdline,
                    cwd.as_deref().map(std::path::Path::new),
                    with_stdin,
                    &extra_env_owned,
                )
            }?;
            let supervisor::CapturedChild {
                process,
                stdout,
                stderr,
                stdin: stdin_pipe,
            } = child;
            let pid = process.pid;

            // BOTH pipes must be drained concurrently. Reading one to EOF
            // first deadlocks as soon as the child fills the other's buffer —
            // the classic two-pipe hang, and it would look like a timeout.
            // Both drains return `read_pipe_to_end`'s shape; the streamed one
            // carries nothing back because it handed everything on.
            let (out_t, err_t) = match output {
                Output::Buffered { max_output } => {
                    let budget = Arc::new(AtomicU64::new(max_output));
                    let budget_err = budget.clone();
                    // Drain-past-cap via `read_pipe_streamed`: once the shared
                    // capture budget reaches 0 we return `false` so
                    // `read_pipe_streamed` discards the remaining bytes to EOF
                    // without closing the pipe handle (zero broken-pipe abort).
                    let drain_buffered =
                        |pipe: supervisor::OwnedHandle, cap: Arc<AtomicU64>| -> (Vec<u8>, bool) {
                            let mut collected = Vec::new();
                            let mut truncated = false;
                            supervisor::read_pipe_streamed(&pipe, |chunk| {
                                let n = chunk.len();
                                let allowed = loop {
                                    let left = cap.load(std::sync::atomic::Ordering::Relaxed);
                                    let take = (n as u64).min(left);
                                    if cap
                                        .compare_exchange_weak(
                                            left,
                                            left - take,
                                            std::sync::atomic::Ordering::Relaxed,
                                            std::sync::atomic::Ordering::Relaxed,
                                        )
                                        .is_ok()
                                    {
                                        break take as usize;
                                    }
                                };
                                if allowed > 0 {
                                    collected.extend_from_slice(&chunk[..allowed]);
                                }
                                if allowed < n {
                                    truncated = true;
                                    false
                                } else {
                                    true
                                }
                            });
                            (collected, truncated)
                        };
                    (
                        std::thread::spawn(move || drain_buffered(stdout, budget)),
                        std::thread::spawn(move || drain_buffered(stderr, budget_err)),
                    )
                }
                // `blocking_send` is legal here — these are plain threads,
                // not runtime workers — and it is the backpressure: a full
                // raw channel parks the thread, the pipe fills, the child
                // blocks on `WriteFile`.
                Output::Streamed { raw } => {
                    let raw_err = raw.clone();
                    (
                        std::thread::spawn(move || {
                            supervisor::read_pipe_streamed(&stdout, |bytes| {
                                raw.blocking_send(Chunk {
                                    stream: OutStream::Stdout,
                                    bytes,
                                })
                                .is_ok()
                            });
                            (Vec::new(), false)
                        }),
                        std::thread::spawn(move || {
                            supervisor::read_pipe_streamed(&stderr, |bytes| {
                                raw_err
                                    .blocking_send(Chunk {
                                        stream: OutStream::Stderr,
                                        bytes,
                                    })
                                    .is_ok()
                            });
                            (Vec::new(), false)
                        }),
                    )
                }
            };

            Ok::<_, anyhow::Error>((process, pid, out_t, err_t, stdin_pipe))
        })
        .await;

        let (process, pid, out_t, err_t, stdin_pipe) = match spawned {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return ExecOutcome::failed(format!("spawn as console user failed: {e}")),
            Err(e) => return ExecOutcome::failed(format!("spawn task panicked: {e}")),
        };

        // The caller's stdin, into the pipe the child reads. Anonymous pipes
        // are synchronous, so each write is a short blocking call; the
        // forwarder itself stays async so it can be aborted below.
        let feeder = match (stdin, stdin_pipe) {
            (Some(feed), Some(pipe)) => Some(tokio::spawn(feed_pipe(Arc::new(pipe), feed))),
            _ => None,
        };

        let process = Arc::new(process);
        let waiter = process.clone();
        // The blocking wait is a BACKSTOP, not the deadline: the `select!`
        // below owns the timeout and the cancel, and every one of its exits
        // either saw the process end or terminated it — so this thread always
        // returns, and waiting in hour-long slices only bounds how long one
        // call sits. It used to give up after ONE hour, sized against
        // `MAX_TIMEOUT_MS`; a streamed command (FR-89) has no wall clock and
        // may run longer, and a waiter that returned early would report an
        // exit that had not happened.
        let wait = tokio::task::spawn_blocking(move || {
            while !waiter.wait_for_exit(std::time::Duration::from_secs(3600)) {}
        });
        tokio::pin!(wait);

        // `None` is an arm that never fires — see `spawn_and_wait`.
        let timeout = async move {
            match timeout_ms {
                Some(ms) => tokio::time::sleep(std::time::Duration::from_millis(ms)).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(timeout);
        tokio::pin!(cancel);

        let mut reaped = false;
        let mut error = tokio::select! {
            result = &mut wait => { reaped = true; result.err().map(|e| format!("cleanup unconfirmed: process waiter failed: {e}")) },
            _ = &mut timeout => {
                let cleanup = super::kill_tree_pid(pid).await;
                process.terminate();
                Some(cleanup.err().map(|e| format!("cleanup unconfirmed: {e}"))
                    .unwrap_or_else(|| format!("timed out after {}ms", timeout_ms.unwrap_or_default())))
            }
            _ = &mut cancel => {
                let cleanup = super::kill_tree_pid(pid).await;
                process.terminate();
                Some(cleanup.err().map(|e| format!("cleanup unconfirmed: {e}"))
                    .unwrap_or_else(|| "cancelled by the caller".to_string()))
            }
        };
        if !reaped && let Err(failure) = wait.await {
            error = Some(format!(
                "cleanup unconfirmed: process waiter failed: {failure}"
            ));
        }
        // As on the other path: the command is gone, so a feeder still
        // waiting for the client's EOF ends here. A write in flight fails on
        // its own (the reader died) and drops the last copy of the pipe.
        if let Some(feeder) = feeder {
            feeder.abort();
        }

        // Enforce the `2,000 ms` bounded final drain timeout on Windows console
        // runs too so an escaped descendant holding pipe handles cannot hang.
        let join_task = tokio::task::spawn_blocking(move || {
            let (o, ot) = out_t.join().unwrap_or_default();
            let (e, et) = err_t.join().unwrap_or_default();
            (o, ot, e, et)
        });
        let (drain_completed, (out_bytes, out_trunc, err_bytes, err_trunc)) =
            match tokio::time::timeout(super::FINAL_OUTPUT_DRAIN_TIMEOUT, join_task).await {
                Ok(Ok(tuple)) => (true, tuple),
                Ok(Err(_)) | Err(_) => (false, (Vec::new(), false, Vec::new(), false)),
            };

        let exit_code = match process.try_wait() {
            Ok(Some(code)) => Some(code as i32),
            _ => None,
        };
        if exit_code.is_none() {
            error = Some("cleanup unconfirmed: console process exit was not observed".into());
        }

        let output_drain_status = if !drain_completed {
            super::ExecOutputDrainStatus::IncompleteInheritedFd
        } else if out_trunc || err_trunc {
            super::ExecOutputDrainStatus::Truncated
        } else {
            super::ExecOutputDrainStatus::Complete
        };
        let process_outcome = if error
            .as_deref()
            .is_some_and(|e| e.starts_with("timed out after"))
        {
            super::ExecProcessOutcome::TimedOut
        } else if error
            .as_deref()
            .is_some_and(|e| e.contains("cancelled"))
        {
            super::ExecProcessOutcome::Killed
        } else if error.is_some() {
            super::ExecProcessOutcome::Unknown
        } else {
            super::ExecProcessOutcome::Exited
        };
        let containment_status = if !drain_completed
            || error
                .as_deref()
                .is_some_and(|e| e.starts_with("cleanup unconfirmed:"))
        {
            super::ExecContainmentStatus::Unconfirmed
        } else {
            super::ExecContainmentStatus::ConfirmedClean
        };

        // The text views are filled after redaction (`run_fed`).
        ExecOutcome {
            exit_code: if error.is_some() { None } else { exit_code },
            stdout: String::new(),
            stderr: String::new(),
            stdout_bytes: out_bytes,
            stderr_bytes: err_bytes,
            truncated: out_trunc || err_trunc,
            duration_ms: 0,
            error,
            process_outcome,
            containment_status,
            output_drain_status,
            ..Default::default()
        }
    }

    /// Copy `feed` into the child's stdin pipe, then let the pipe close
    /// (end-of-input) when the last reference drops. Each write is its own
    /// short blocking call, so this task stays abortable.
    async fn feed_pipe(pipe: Arc<supervisor::OwnedHandle>, mut feed: super::StdinFeed) {
        while let Some(chunk) = feed.recv().await {
            let p = pipe.clone();
            let wrote =
                tokio::task::spawn_blocking(move || supervisor::write_all_to_pipe(&p, &chunk))
                    .await;
            if !matches!(wrote, Ok(Ok(()))) {
                // The child stopped reading (exited, or closed its stdin).
                return;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_command_is_one_quoted_argument() {
            let line = build_cmdline("powershell", &["-NoProfile", "-Command"], "echo hi");
            assert_eq!(line, r#""powershell" -NoProfile -Command "echo hi""#);
        }

        /// There is no argv array here — only a string the child re-parses — so
        /// an embedded quote that escaped the wrapper would let the caller's
        /// text become additional ARGUMENTS to the shell rather than its
        /// command. Doubling is what both cmd and PowerShell expect.
        #[test]
        fn embedded_quotes_cannot_break_out_of_the_argument() {
            let line = build_cmdline("cmd", &["/c"], r#"echo "a" & whoami"#);
            assert_eq!(line, r#""cmd" /c "echo ""a"" & whoami""#);
            // The payload stays inside exactly one quoted run: count the quote
            // characters after the program+flags and confirm they pair up.
            let payload = &line[line.find("/c ").unwrap() + 3..];
            assert!(payload.starts_with('"') && payload.ends_with('"'));
            assert_eq!(payload.matches('"').count() % 2, 0);
        }

        /// FR-97 P4b — `sftp-server` runs itself: its quoted path, no shell, no
        /// argument. A path with a quote in it is refused, never escaped.
        #[cfg(feature = "ssh-server")]
        #[test]
        fn a_program_runs_itself_with_nothing_after_it() {
            assert_eq!(
                build_program_cmdline(r"C:\Windows\System32\OpenSSH\sftp-server.exe", None)
                    .as_deref(),
                Some(r#""C:\Windows\System32\OpenSSH\sftp-server.exe""#)
            );
            assert_eq!(build_program_cmdline(r#"C:\a" -x "b.exe"#, None), None);
            // The built-in server: the binary's own constant, and only a bare word.
            assert_eq!(
                build_program_cmdline(
                    r"C:\Program Files\MeshHarbor\meshharbord.exe",
                    Some("sftp-server")
                )
                .as_deref(),
                Some(r#""C:\Program Files\MeshHarbor\meshharbord.exe" sftp-server"#)
            );
            assert_eq!(build_program_cmdline(r"C:\m.exe", Some("a b")), None);
            assert_eq!(build_program_cmdline(r"C:\m.exe", Some("")), None);
        }
    }
}
