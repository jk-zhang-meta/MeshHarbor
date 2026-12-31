// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh` — TeamViewer-style native tunnel client.
//!
//! Forwards a local TCP port over a WebRTC P2P data channel to an
//! enrolled `meshharbord`, which dials the corresponding intranet
//! destination. The MeshHarbor API is signalling-only — payload never
//! touches the server.
//!
//! CLI surface:
//!
//!   mh enroll --server <url> --token <enrollment-jwt> --name <label>
//!   mh forward --agent <agent_id> --local <port> --remote <host:port>
//!   mh run [--config <path>]
//!   mh diagnose [--agent <agent_id>]
//!   mh status [--json]     # local daemon's node state (LocalAPI)
//!   mh peers  [--json] [--display-name] [NAME…]   # peers + connection types (LocalAPI)
//!   mh devices [--json]    # the devices this one may see, server-listed (LocalAPI)
//!   mh grants pair [--tenant ID] [--json] # one-time code for a local enrollment
//!   mh flows  [--json]     # active forwards / SOCKS5 (LocalAPI)

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

use crate::{config, forward, localclient, mesh, update};

/// CLI transport shim — the parsed `--transport` value. The real preference
/// enum (`tunnel_core::driver::TransportPref`) is clap-free (so the driver
/// crate needn't depend on clap); this mirrors its variants for the CLI and
/// converts into it at dispatch. Wire values are lowercase (`auto`/`quic`/
/// `webrtc`), matching the pre-refactor `#[value(rename_all = "lowercase")]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
enum CliTransport {
    #[default]
    Auto,
    Quic,
    Webrtc,
}

impl From<CliTransport> for forward::TransportPref {
    fn from(t: CliTransport) -> Self {
        match t {
            CliTransport::Auto => forward::TransportPref::Auto,
            CliTransport::Quic => forward::TransportPref::Quic,
            CliTransport::Webrtc => forward::TransportPref::Webrtc,
        }
    }
}

impl CliTransport {
    /// The lowercase wire word the daemon's LocalAPI `create_*` verbs expect.
    fn as_word(self) -> &'static str {
        match self {
            CliTransport::Auto => "auto",
            CliTransport::Quic => "quic",
            CliTransport::Webrtc => "webrtc",
        }
    }
}

/// `--scope` values accepted by `mh devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
enum CliDeviceScope {
    Own,
    All,
    Others,
    Guests,
}

impl CliDeviceScope {
    fn as_word(self) -> &'static str {
        match self {
            CliDeviceScope::Own => "own",
            CliDeviceScope::All => "all",
            CliDeviceScope::Others => "others",
            CliDeviceScope::Guests => "guests",
        }
    }
}

fn resolve_device_scope(scope: Option<CliDeviceScope>, all: bool) -> Option<String> {
    if all {
        Some("all".to_string())
    } else {
        scope.map(|s| s.as_word().to_string())
    }
}

/// `--access` values accepted by `mh devices`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
enum CliDeviceAccess {
    Owned,
    Guest,
    Invited,
    Ephemeral,
    Shared,
}

impl CliDeviceAccess {
    fn as_word(self) -> &'static str {
        match self {
            CliDeviceAccess::Owned => "owned",
            CliDeviceAccess::Guest => "guest",
            CliDeviceAccess::Invited => "invited",
            CliDeviceAccess::Ephemeral => "ephemeral",
            CliDeviceAccess::Shared => "shared",
        }
    }
}

fn resolve_device_access(
    access: Option<CliDeviceAccess>,
    guest: bool,
    shared: bool,
) -> Option<String> {
    if guest {
        Some("guest".to_string())
    } else if shared {
        Some("shared".to_string())
    } else {
        access.map(|a| a.as_word().to_string())
    }
}

#[derive(Debug, Parser)]
#[command(name = "mh", version, about, long_about = None)]
struct Cli {
    // RETIRED-NAME-ANCHOR(4): the config segment is frozen — it holds the
    // ENROLLED credential on tunnel-only hosts, and renaming it strands
    // every one of them. agents/meshharbor-cli/src/config.rs
    /// Override config file location. Defaults to the platform config dir
    /// (`%APPDATA%\meshharbor\meshharbor-tunnel\config.toml` on Windows,
    /// `~/.config/meshharbor-tunnel/config.toml` on Linux, the equivalent on
    /// macOS via the `directories` crate).
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Enroll this laptop against a MeshHarbor server using an admin-issued
    /// tunnel-enrollment token. Writes the long-lived `TunnelClient` JWT
    /// to the config file. Mirrors `meshharbord enroll`.
    Enroll {
        /// Base URL of the MeshHarbor API (e.g. https://meshharbor.itachi.fans).
        #[arg(long)]
        server: String,
        /// Tunnel-enrollment token, as printed by the admin UI.
        #[arg(long)]
        token: String,
        /// Friendly name shown in the admin tunnel-clients list.
        #[arg(long)]
        name: String,
    },
    /// Manage private `127.0.0.1` mesh port forwards (`list`, `add`, `rm`), or
    /// open one foreground/daemon TCP forward (`--agent`, `--local`, `--remote`).
    #[command(args_conflicts_with_subcommands = true)]
    Forward {
        /// Private mesh port-forward subcommand (`list`, `add`, `rm`).
        #[command(subcommand)]
        subcommand: Option<crate::forward::ForwardSubcommand>,
        /// Hex `agent_id` of the target agent (visible in the admin UI).
        #[arg(long)]
        agent: Option<String>,
        /// Local TCP port to listen on (bound to 127.0.0.1).
        #[arg(long)]
        local: Option<u16>,
        /// Remote destination `host:port` that the agent dials. Subject
        /// to the agent's allowlist + the tenant's tunnel_policies.
        #[arg(long)]
        remote: Option<String>,
        /// Data-plane transport. `auto` (default) prefers QUIC and
        /// transparently falls back to WebRTC if QUIC setup fails;
        /// `quic` forces QUIC (no fallback); `webrtc` forces the proven
        /// WebRTC DataChannel path. Server-side QUIC negotiation is
        /// deployed and gates on the agent's reported version, so `auto`
        /// only attempts QUIC against agents that actually support it.
        #[arg(long, value_enum, default_value = "auto")]
        transport: CliTransport,
        /// Hand the forward to the LOCAL daemon over the LocalAPI instead of
        /// running it in this process: the daemon opens it over its own agent
        /// WS (no tunnel-client token needed) + supervises it, and this command
        /// returns immediately. The flow survives this CLI's exit — manage it
        /// with `flows` / `kill`.
        #[arg(long)]
        daemon: bool,
        /// FR-86 P2 TEST LEVER (`--daemon` only) — force the daemon's FIRST
        /// session onto this transport (e.g. `webrtc`) so an `auto` flow starts
        /// on a below-best carrier the make-before-break re-upgrade probe then
        /// upgrades, without restarting any daemon. Later sessions and the probe
        /// behave as `auto`. Omit for normal operation.
        #[arg(long, value_enum)]
        start_transport: Option<CliTransport>,
        /// Diagnostic switch: disable resumable TCP stream framing on this
        /// forward and use raw carrier passthrough.
        #[arg(long, hide = true)]
        no_stream_v2: bool,
    },
    /// Run a local SOCKS5 proxy ("userspace mode"): apps point at
    /// `127.0.0.1:<local>` and each connection's SOCKS5 CONNECT target is dialed
    /// by the named agent over the tunnel. Needs NO OS routing, so it works on
    /// strict full-tunnel corporate VPNs (Check Point, etc.) where the L3 overlay
    /// can't win the routing table. Same server policy + agent allowlist as
    /// `forward`. Stays in the foreground; Ctrl-C tears down. TCP CONNECT only.
    Socks5 {
        /// Hex `agent_id` of the target agent. OMIT for **mesh mode**: one proxy
        /// reaches the whole tenant, addressing an agent by its 24-hex id as the
        /// SOCKS hostname (`--socks5-hostname <agent-id>:<port>`).
        #[arg(long)]
        agent: Option<String>,
        /// Local TCP port for the SOCKS5 listener (bound to 127.0.0.1).
        #[arg(long)]
        local: u16,
        /// Data-plane transport — same semantics as `forward` (`auto` prefers
        /// QUIC with WebRTC-DC fallback).
        #[arg(long, value_enum, default_value = "auto")]
        transport: CliTransport,
        /// Hand the listener to the LOCAL daemon over the LocalAPI (see
        /// `forward --daemon`). Requires `--agent` (daemon mesh mode is a later
        /// slice); returns immediately, manage with `flows` / `kill`.
        #[arg(long)]
        daemon: bool,
        /// Diagnostic switch: disable resumable TCP stream framing on this
        /// SOCKS5 proxy and use raw carrier passthrough.
        #[arg(long, hide = true)]
        no_stream_v2: bool,
    },
    /// Stop a daemon-run forward / SOCKS5 listener by its flow id (from
    /// `flows`). Talks to the LOCAL daemon over the LocalAPI — no config/token.
    Kill {
        /// Flow id to stop (as shown in the `flows` `ID` column).
        id: String,
    },
    /// Manage DECLARED routes — daemon-supervised forwards / SOCKS5
    /// listeners persisted in the daemon's config: they come back on
    /// every daemon start (and reboot) until removed. The persistent
    /// counterpart of the ephemeral `forward --daemon` flow (P6).
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },
    /// Probe path-MTU, ICE candidate reachability, and TURN-relay status
    /// against the named agent. Prints a structured diagnostic dump.
    /// T3 implementation.
    Diagnose {
        #[arg(long)]
        agent: Option<String>,
    },
    /// Check for a newer meshharbor CLI release and self-replace the running
    /// binary (Windows). Mirrors `meshharbord self-update`.
    SelfUpdate {
        /// Only check + report whether an update is available; don't install.
        #[arg(long)]
        check: bool,
    },
    /// Show the local daemon's node state (id, version, mode, overlay IP,
    /// server connection) over the LocalAPI. Read-only; needs no config/token —
    /// the OS pipe/socket ACL is the trust boundary.
    Status {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Tail a daemon log, resolved BY the daemon — the path differs per process
    /// and per platform, and two of the candidates on a Windows host are decoys.
    /// Pairs with Fleet RPC: `mh exec <host> -- mh logs --grep ICE`.
    Logs {
        /// Which log: `daemon` (this process's rolling log — the one with the
        /// overlay/media events), `service` (the SCM host log), or `panic`
        /// (the newest panic dump).
        #[arg(long, default_value = "daemon")]
        source: String,
        /// Tail size in bytes; the daemon clamps it (≤64 KiB).
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Case-insensitive substring filter applied to the returned tail.
        #[arg(long)]
        grep: Option<String>,
        /// Keep only the last N lines (applied after `--grep`; the transport
        /// stays byte-bounded, so N is capped by `--max-bytes` worth of log).
        #[arg(short = 'n', long)]
        lines: Option<usize>,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// List the peers the local daemon currently sees, with each peer's live
    /// connection type (direct / relay / tunnel / blocked / offline).
    ///
    /// `mh peers --display-name` puts the dashboard display names in
    /// NAME; `mh peers laptop "Office PC"` shows only those two, in
    /// that order — each a mesh name or a display name.
    Peers {
        /// FR-49 - show only this enrollment (`meshharbord org ls`; `primary` for
        /// the scalar identity). Without it every org's peers are printed
        /// together, which on a device enrolled in a customer org and a
        /// personal one is unusable on a shared screen or in a bug report.
        #[arg(long)]
        org: Option<String>,
        /// Show each peer's dashboard display name in NAME (the mesh name
        /// where a device has none), joined from the org's device list. When
        /// that list is unavailable the mesh names are shown and one warning
        /// says so. With `--json`, adds a `display_name` field to every peer
        /// (null when unknown); without this flag the JSON is unchanged.
        #[arg(long)]
        display_name: bool,
        /// Only these peers — each a mesh name or a dashboard display name,
        /// case-insensitive — in the order given. A name that matches nothing
        /// is warned about; the command fails only when none matched.
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// List the devices this device's private network lets it see — itself
    /// included — as the SERVER records them: display names, OS, version,
    /// presence, overlay IP and MagicDNS, with this node's live carrier in
    /// CONN. Search, sort and paging run on the server; the local daemon asks
    /// it with this device's own credentials (FR-84).
    ///
    ///   mh devices
    ///   mh devices --guest
    ///   mh devices -q build --sort last_seen_at --desc
    Devices {
        /// Enrollment to list (`meshharbord org ls`; `primary` for the scalar
        /// identity). Default: the primary.
        #[arg(long)]
        org: Option<String>,
        /// Search text (name, display name, tags, OS, version, overlay IP,
        /// MagicDNS), matched by the server.
        #[arg(short = 'q', long = "query")]
        q: Option<String>,
        /// Filter by enrollment access type: owned | guest | invited | ephemeral | shared.
        #[arg(long, value_enum, value_name = "ACCESS")]
        access: Option<CliDeviceAccess>,
        /// Shorthand for `--access guest` (list auto-enrolled Guest devices).
        #[arg(long, conflicts_with_all = ["access", "shared"])]
        guest: bool,
        /// Shorthand for `--access shared` (list received cross-account shared devices).
        #[arg(long, conflicts_with_all = ["access", "guest"])]
        shared: bool,
        /// Shorthand for `--scope all` (superadmin management devices: list all accounts and guests).
        #[arg(long, conflicts_with = "scope")]
        all: bool,
        /// Visibility scope on superadmin management devices: `own` (default) | `all` | `others` | `guests`.
        #[arg(long, value_enum, value_name = "SCOPE")]
        scope: Option<CliDeviceScope>,
        /// Filter by owner username, email, or organization ID (superadmin scope).
        #[arg(long, value_name = "OWNER")]
        owner: Option<String>,
        /// Sort key: name | kind | os | status | version | overlay_ip |
        /// magic_dns | last_seen_at. Default: online first, then name.
        #[arg(long)]
        sort: Option<String>,
        /// Sort descending.
        #[arg(long)]
        desc: bool,
        /// Page number (1-based).
        #[arg(long, default_value_t = 1)]
        page: u64,
        /// Rows per page (the server caps it at 100).
        #[arg(long, default_value_t = 50)]
        per_page: u64,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// FR-139 — GPU servers at a glance: live fleet view, interactive `-w` TUI,
    /// `users` GPU·h usage table, and `free` GPU picker.
    #[command(visible_alias = "gpu")]
    Nvitop(crate::nvitop::NvitopArgs),
    /// Explain why a peer or service behaves as it does, or run unified
    /// diagnostics for `--ssh` / `--cp` / `--service` / `--rc`.
    ///
    /// Without capability flags, preserves peer route diagnostics (tier ladder,
    /// scores, hold-downs) and also checks whether TARGET matches a published
    /// org service.
    Why {
        /// Target to explain: peer name / fragment / overlay IP / node id, or published service name / FQDN / VIP.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Diagnose SSH connectivity, guest isolation, and grant posture toward TARGET.
        #[arg(long, group = "why_mode")]
        ssh: bool,
        /// Diagnose file transfer (`mh cp`) connectivity and grant posture toward TARGET.
        #[arg(long, group = "why_mode")]
        cp: bool,
        /// Diagnose published org service VIP, MagicDNS/SOCKS5, and gateway health for TARGET.
        #[arg(long, group = "why_mode")]
        service: bool,
        /// Diagnose remote-control connectivity and access policy posture toward TARGET.
        #[arg(long, group = "why_mode")]
        rc: bool,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Publish a local loopback, Unix socket, or LAN service into the
    /// organization's private mesh (`<name>.svc.<domain>` + VIP).
    Expose(crate::servicecmd::ExposeArgs),
    /// Inspect, connect to, or remove published org services.
    Service {
        #[command(subcommand)]
        action: crate::servicecmd::ServiceAction,
    },
    /// Show this node's measured network capability vector (overlay v3
    /// netcheck): STUN reachability, the raw relay-band verdict the dialer
    /// role keys on, `/derp` floor health, NAT class, and the measurement's
    /// age. `None`/absent until the first probe completes (~45 s after the
    /// daemon starts).
    Netcheck {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// List the local daemon's active forwards / SOCKS5 listeners + throughput.
    /// (Empty until the tunnel data plane folds into the daemon — P3b.)
    Flows {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Rename this device via the running daemon: the daemon persists the new
    /// name to its OWN config (profile-correct even under a SYSTEM service —
    /// no elevation needed) and announces it on the next server reconnect.
    Rename {
        /// The new device name (trimmed; max 64 characters).
        name: String,
    },
    /// Read / edit this device's advanced configuration via the running
    /// daemon (S2 config surface): overlay knobs, subnet routes, update
    /// policy, encoder preference. The daemon validates per key and
    /// persists to its OWN config (profile-correct even under a SYSTEM
    /// service). Most changes take effect on the next daemon restart; `ls`
    /// shows which apply at once.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Record this device's screen to an HQ MP4 in the recordings folder
    /// (FR-85). Change the folder with `mh config set record_dir <path>`.
    /// The daemon runs the recorder; only the person at the console may
    /// start, stop or delete a recording.
    Record {
        #[command(subcommand)]
        action: RecordAction,
    },
    /// Keep busy (FR-92): moves this computer's pointer in a pattern to keep
    /// it active (no screensaver, idle lock or "Away"), and pauses by itself
    /// whenever someone uses the computer. Turn it on from a remote-desktop
    /// session, or here as the person at this computer; anyone may stop it.
    #[command(name = "keep-busy")]
    KeepBusy {
        #[command(subcommand)]
        action: KeepBusyAction,
    },
    /// Restart the local daemon through the service manager that runs it —
    /// the companion's "Apply now" (FR-84), for changes `config ls` marks as
    /// needing a restart.
    ///
    /// The daemon decides, and this exits non-zero when it refuses: it
    /// restarts only under a supervisor it can prove (a Windows service or
    /// scheduled task, systemd, launchd) — a hand-started `meshharbord run` is
    /// never taken offline — at most once every 30 s, and never while
    /// `local_restart_enabled` is off or a recording is running. Then waits
    /// (up to 60 s) until the NEW daemon answers, starting the scheduled task
    /// itself where that is how the daemon comes back.
    ///
    ///   mh restart --reason "applied overlay settings"
    Restart {
        /// Why — written to the daemon's log and its restart record.
        #[arg(long, default_value = "")]
        reason: String,
        /// Return as soon as the daemon has accepted, without waiting for the
        /// new one (the relaunch is then the supervisor's alone).
        #[arg(long)]
        no_wait: bool,
    },
    /// Remote-control settings for THIS device — the gates whose last word
    /// belongs to whoever is at the machine, not to the organization.
    Rc {
        #[command(subcommand)]
        action: RcAction,
    },
    /// Manage grants for this device's enrolled organizations.
    Grants {
        #[command(subcommand)]
        action: GrantsAction,
    },
    /// ICMP-ping an overlay peer (by name or IP) over the userspace netstack —
    /// the OS-free reachability probe. Only meaningful when the local daemon runs
    /// in netstack mode (a locked-down host with no OS route to the mesh).
    ///
    /// `mh ping build-box` — or, by dashboard display name,
    /// `mh ping "Office PC"`.
    Ping {
        /// Overlay peer to ping — a mesh name (e.g. `build-box`), a dashboard
        /// display name, or an overlay IP (either family;
        /// `fd72:6f6f:6d6c::<v4>` is the derived overlay IPv6). A display name
        /// is looked up in the org's device list only when no mesh name
        /// matches it, and refused when two devices share it; the typed name
        /// is what the output line shows.
        target: String,
        /// Round-trip timeout in milliseconds.
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
        /// Ping the peer's derived overlay IPv6 instead of its IPv4 (name
        /// targets only; a literal IP already picks its own family).
        #[arg(short = '6', long = "ipv6")]
        prefer_v6: bool,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Run a command on another device in this organization (Fleet RPC), or
    /// inspect/attach/cancel durable remote exec jobs (`ls`, `status`, `logs`,
    /// `attach`, `cancel`).
    ///
    /// `mh exec build-box -- uptime`
    /// `mh exec build-box --stream -- python3 train.py`
    /// `mh exec build-box --detach -- ./long-job.sh`
    /// `mh exec ls` / `mh exec logs <job-id> -f` / `mh exec cancel <job-id>`
    Exec(crate::execcmd::ExecArgs),
    /// Manage and run typed Fleet Exec snippets (`ls`, `add`, `show`, `run`, `rm`).
    Snippet(crate::fleet_exec::SnippetArgs),
    /// Open a durable SSH session, launch Mission Control (`mh ssh`), or manage
    /// saved sessions (`new`, `ls`, `resume`, `attach`, `watch`, `peek`, `tail`,
    /// `inspect`, `detach`, `rename`, `tag`, `untag`, `set-ttl`, `signal`,
    /// `kill`, `delete`, `forget`, `prune`, `pin`, `replay`, `search`, `doctor`).
    ///
    ///   mh ssh
    ///   mh ssh winhost-a
    ///   mh ssh winhost-a -c
    ///   mh ssh winhost-a -r
    ///   mh ssh --device ls
    ///   mh ssh alice@winhost-a --name train --tag gpu --ttl forever
    ///   mh ssh winhost-a -- uptime
    #[command(args_conflicts_with_subcommands = true)]
    Ssh {
        /// Durable SSH session management subcommand.
        #[command(subcommand)]
        subcommand: Option<SshSubcommand>,
        /// Target device (`[user@]<device>`, `<owner>/<device>`, or `<share-id>`).
        device: Option<String>,
        /// Explicit target device flag (disambiguates device names colliding with verbs).
        #[arg(long = "device", value_name = "DEV", conflicts_with = "device")]
        explicit_device: Option<String>,
        /// Session lifetime in seconds. 0 = the server's ceiling.
        #[arg(long, default_value_t = 0)]
        session_secs: u64,
        /// Friendly name for this new durable SSH session.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Repeatable tag attached to this new durable SSH session.
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        /// Detached session retention TTL (`7d`, `24h`, `30m`, `forever`).
        #[arg(long, value_name = "TTL")]
        ttl: Option<String>,
        /// Preferred interactive carrier (`auto`, `quic`, `tcp`, `kwg`).
        #[arg(long, value_name = "CARRIER")]
        carrier: Option<String>,
        /// Start the new durable session detached without attaching immediately.
        #[arg(long)]
        detach: bool,
        /// Enable long-running / non-zero completion alerts for this session.
        #[arg(long, conflicts_with = "no_notify")]
        notify: bool,
        /// Disable completion alerts for this session.
        #[arg(long = "no-notify", conflicts_with = "notify")]
        no_notify: bool,
        /// Opt out of terminal session recording for this session.
        #[arg(long = "no-record")]
        no_record: bool,
        /// Explicitly opt in to advisory OSC 2 window-title status updates (default OFF).
        #[arg(long = "title-status")]
        title_status: bool,
        /// East Asian Ambiguous character width mode (`auto`, `narrow`, `wide`).
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON (e.g. non-TTY `mh ssh --json`).
        #[arg(long)]
        json: bool,
        /// Explicitly force creating a fresh session (mutually exclusive with `-r`/`-c`).
        #[arg(long = "new", conflicts_with_all = ["resume", "continue_latest"])]
        force_new: bool,
        /// Bypass built-in durable SSH and exec system OpenSSH directly.
        #[arg(long)]
        no_resume: bool,
        /// Keep resumable session credentials in memory only (do not save to disk).
        #[arg(long)]
        ephemeral: bool,
        /// List saved resumable SSH sessions for this device.
        #[arg(long)]
        sessions: bool,
        /// Reattach to a detached session (opens filtered picker if ref omitted).
        #[arg(short = 'r', long, num_args = 0..=1, default_missing_value = "", conflicts_with_all = ["continue_latest", "force_new"])]
        resume: Option<String>,
        /// Continue the deterministic latest session (`max(last_activity_at, created_at, session_id)`).
        #[arg(short = 'c', long = "continue", conflicts_with_all = ["resume", "force_new"])]
        continue_latest: bool,
        /// Terminate a detached remote resumable SSH session by ID prefix.
        #[arg(long, value_name = "SESSION_ID")]
        kill: Option<String>,
        /// Extra OpenSSH flags or remote command passed verbatim.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Unified file transfer, directory sync (`--sync`), remote-to-remote copy,
    /// and remote filesystem operations (`--ls`, `--stat`, `--tree`, `--hash`,
    /// `--mkdir`, `--mv`, `--rm`) over MeshHarbor SSH grants (`mh cp`).
    ///
    /// Replaces legacy `mh scp` and `mh sftp` with pipelined SFTP, disconnect
    /// resume, SHA-256 verification, and atomic commit:
    ///
    ///   mh cp model.bin gpu-box:/data/
    ///   mh cp -r --sync ./site build-box:www
    ///   mh cp --ls build-box:/var/log
    Cp(crate::cpcmd::CpCliArgs),
    /// Manage auto-synced `~/.ssh/config` (`~/.ssh/meshharbor/config` +
    /// `known_hosts`) so stock `ssh`, `git`, `rsync`, VS Code Remote-SSH, and
    /// JetBrains can connect to `<device>` and `<device>.mh` cleanly.
    SshConfig {
        #[command(subcommand)]
        action: SshConfigAction,
    },
    /// stdio↔TCP pipe for OpenSSH's `ProxyCommand`, so stock `ssh`, `rsync`,
    /// `git`, VS Code Remote-SSH, and JetBrains can reach mesh devices BY NAME.
    ///
    ///   # ~/.ssh/config (or generated via `mh ssh-config enable`)
    ///   Host *.mh *.meshharbor
    ///     ProxyCommand mh proxy %h %p
    ///     Port 2222
    ///
    /// A device is matched by bare name, `<name>.mh`, `<name>.meshharbor`,
    /// MagicDNS name, or overlay IP across both TUN and netstack SOCKS5.
    /// `2222` is MeshHarbor SSH's default port; pass `22` (or drop `Port 2222`)
    /// to reach a device's own `sshd`. Pass `--grant` to authorize an SSH
    /// session grant and pin its verified host key before connecting.
    ///
    /// ⚠️ OpenSSH applies a `HostName` line BEFORE substituting `%h`. Using
    /// `mh ssh-config enable` avoids this trap automatically.
    Proxy {
        /// Authorize a MeshHarbor SSH grant and record the device's verified
        /// host key before connecting.
        #[arg(long)]
        grant: bool,
        /// Diagnostic switch: disable resumable TCP stream probing and pipe
        /// raw TCP stdio directly.
        #[arg(long, hide = true)]
        no_stream_v2: bool,
        /// Device name (bare, `<name>.mh`, `<name>.meshharbor`, or MagicDNS) or
        /// overlay address (OpenSSH passes `%h`).
        host: String,
        /// Port (OpenSSH passes `%p`, defaults to 2222).
        #[arg(default_value_t = 2222)]
        port: u16,
    },
    /// Collect a standard diagnostic bundle from one or two devices and
    /// print it side by side.
    ///
    /// Distinct from `diagnose`, which probes MTU/ICE from THIS host. This
    /// one runs a canned, OS-appropriate evidence set ON the target devices
    /// via Fleet RPC — adapters, routes, firewall posture, overlay carrier
    /// state, recent overlay warnings — which is the evidence set a
    /// "why is this pair on relay?" question actually needs.
    Diag {
        #[command(subcommand)]
        action: DiagAction,
    },
    /// Control and inspect the local Smart Mesh VPN gateway and Game Boost (`proxy`, `tun`, `router-mix`, `game-boost`).
    Vpn {
        #[command(subcommand)]
        action: crate::vpncmd::VpnAction,
    },
    /// Send a Wake-on-LAN magic packet via same-subnet server relay or local daemon (`mh wol`).
    Wol(crate::wolcmd::WolArgs),
    /// Send a file or text snippet to another device via encrypted Quick Drop (`mh drop`).
    Drop(crate::quick_drop::DropArgs),
    /// Universal Encrypted Clipboard sync (`push`, `pull`, `history`, `status`, `enable`, `disable`).
    Clip {
        #[command(subcommand)]
        action: crate::clipcmd::ClipAction,
    },
    /// Unified 7-section terminal menu & OpenWrt router tools (`mh menu`, `mh router lan-policy`, `mh router shellcrash-preview`).
    #[command(visible_aliases = ["menu", "router-menu"])]
    Router(crate::routermenu::RouterMenuArgs),
    /// Inspect overlay exit-node and Smart VPN exit-path status.
    Exit {
        #[command(subcommand)]
        action: crate::vpncmd::ExitAction,
    },
}

/// `mh ssh <subcommand>` — durable SSH session management surface.
#[derive(Debug, Clone, Subcommand, PartialEq, Eq)]
enum SshSubcommand {
    /// Explicitly create a fresh durable session (disambiguates colliding device names).
    New {
        /// Target device (`[user@]<device>`).
        device: String,
        /// Session lifetime in seconds. 0 = the server's ceiling.
        #[arg(long, default_value_t = 0)]
        session_secs: u64,
        /// Friendly name for this new durable SSH session.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Repeatable tag attached to this new durable SSH session.
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        /// Detached session retention TTL (`7d`, `24h`, `30m`, `forever`).
        #[arg(long, value_name = "TTL")]
        ttl: Option<String>,
        /// Preferred interactive carrier (`auto`, `quic`, `tcp`, `kwg`).
        #[arg(long, value_name = "CARRIER")]
        carrier: Option<String>,
        /// Start detached without attaching immediately.
        #[arg(long)]
        detach: bool,
        /// Enable completion alerts.
        #[arg(long, conflicts_with = "no_notify")]
        notify: bool,
        /// Disable completion alerts.
        #[arg(long = "no-notify", conflicts_with = "notify")]
        no_notify: bool,
        /// Opt out of terminal session recording.
        #[arg(long = "no-record")]
        no_record: bool,
        /// Opt in to advisory OSC 2 window-title status updates.
        #[arg(long = "title-status")]
        title_status: bool,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Keep resumable credentials in memory only.
        #[arg(long)]
        ephemeral: bool,
        /// Optional command or OpenSSH args after `--`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List durable SSH sessions grouped by device with responsive layout.
    Ls {
        /// Filter by target device name or agent id.
        #[arg(long = "device", alias = "host")]
        host: Option<String>,
        /// Filter by session tag.
        #[arg(long)]
        tag: Option<String>,
        /// Filter by session state (`attached`, `detached`, `exited`, `offline`).
        #[arg(long)]
        state: Option<String>,
        /// Display hierarchical session tree grouped by device.
        #[arg(long)]
        tree: bool,
        /// Force full wide table layout regardless of terminal width.
        #[arg(long)]
        wide: bool,
        /// Include exited/terminated historical sessions.
        #[arg(long)]
        all: bool,
        /// Read only the local catalog without querying remote hosts.
        #[arg(long = "local", alias = "local-only")]
        local_only: bool,
        /// Reconcile live metadata from remote hosts before rendering.
        #[arg(long)]
        refresh: bool,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Explicitly resume a detached durable SSH session (or open the interactive picker).
    Resume {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: Option<String>,
        /// Resume the most recently active session without opening the picker.
        #[arg(long)]
        last: bool,
        /// Narrow session selection to one device.
        #[arg(long = "device", alias = "host")]
        host: Option<String>,
        /// Attach in read-only watch mode.
        #[arg(long)]
        watch: bool,
        /// Force writer takeover from an already attached client.
        #[arg(long = "steal", alias = "takeover")]
        takeover: bool,
    },
    /// Attach to a specific durable SSH session by reference.
    Attach {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// Attach in read-only watch mode.
        #[arg(long)]
        watch: bool,
        /// Force writer takeover (`--steal` / `--takeover`).
        #[arg(long = "steal", alias = "takeover", conflicts_with = "handoff")]
        takeover: bool,
        /// Request graceful writer handoff from the incumbent client.
        #[arg(long, conflicts_with = "takeover")]
        handoff: bool,
    },
    /// Attach as a read-only live observer to a durable SSH session.
    Watch {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
    },
    /// Print a non-attaching scrollback snapshot from a session.
    Peek {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// Number of trailing lines to show (default 40).
        #[arg(short = 'n', long, default_value_t = 40)]
        lines: usize,
    },
    /// Tail recent output from a session without attaching (optional `-f` follow).
    Tail {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// Number of trailing lines to show (default 40).
        #[arg(short = 'n', long, default_value_t = 40)]
        lines: usize,
        /// Continuously follow new output until interrupted.
        #[arg(short = 'f', long)]
        follow: bool,
    },
    /// Inspect identity, 5-axis persistence caps, process tree, latency, and recording manifest.
    Inspect {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Detach any active controller from a session without killing its PTY.
    Detach {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
    },
    /// Rename a durable SSH session.
    Rename {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// New friendly session name.
        new_name: String,
    },
    /// Add one or more tags to a durable SSH session.
    Tag {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// One or more tags to add.
        #[arg(required = true, num_args = 1..)]
        tags: Vec<String>,
    },
    /// Remove one or more tags from a durable SSH session.
    Untag {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// One or more tags to remove.
        #[arg(required = true, num_args = 1..)]
        tags: Vec<String>,
    },
    /// Update a session's detached retention TTL (`7d`, `24h`, `30m`, `forever`).
    #[command(name = "set-ttl")]
    SetTtl {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// New TTL (`7d`, `24h`, `30m`, `forever`).
        ttl: String,
    },
    /// Send a POSIX signal (`INT`, `TERM`, `HUP`, `KILL`, …) to a session.
    Signal {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// Signal name (`INT`, `TERM`, `HUP`, `KILL`, …).
        signal: String,
    },
    /// Terminate a remote durable SSH session without attaching (verifies process exit).
    Kill {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
        /// Force-kill immediately (`SIGKILL`).
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Kill if live (verified) and remove a session from both target and local catalog.
    Delete {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
    },
    /// Remove a session only from the local client catalog (does not kill target).
    Forget {
        /// Session ID prefix, name, or `<host>/<name>`.
        reference: String,
    },
    /// Clean up exited and/or stale finite-TTL detached sessions (never auto-prunes `forever`).
    Prune {
        /// Prune exited/terminated sessions.
        #[arg(long)]
        exited: bool,
        /// Prune detached finite-TTL sessions inactive for at least `<DUR>` (e.g. `7d`, `24h`).
        #[arg(long, value_name = "DUR")]
        stale: Option<String>,
        /// Show candidate sessions without deleting anything.
        #[arg(long)]
        dry_run: bool,
        /// Skip interactive confirmation prompt.
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Pin or unpin a session so Control Plane metadata retention preserves it.
    Pin {
        /// Session UUID, prefix, or name.
        reference: String,
        /// Unpin instead of pinning.
        #[arg(long)]
        unpin: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Replay a recorded session interactively or export `.cast` / `.mhrec`.
    Replay {
        /// Session ID, name, or local `.mhrec`/`.cast` recording path.
        reference: String,
        /// Start playback at timestamp (`MM:SS`, `HH:MM:SS`, or seconds).
        #[arg(long, value_name = "MM:SS")]
        at: Option<String>,
        /// Dump clean ANSI-stripped plain text transcript.
        #[arg(long)]
        text: bool,
        /// Export recording to `.cast` (reports UTF-8 loss count) or `.mhrec`.
        #[arg(long, value_name = "FILE")]
        export: Option<PathBuf>,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
    },
    /// Two-Tier Search across Control Plane session directory and bounded mesh recordings.
    Search {
        /// Search query string.
        query: String,
        /// Enable bounded Tier 2 mesh recording scan alongside Tier 1 directory search.
        #[arg(long)]
        deep: bool,
        /// Narrow search to one device or agent ID.
        #[arg(long = "device", alias = "host")]
        device: Option<String>,
        /// Limit matches to sessions active within duration (e.g. `7d`, `24h`).
        #[arg(long)]
        since: Option<String>,
        /// Match case sensitively.
        #[arg(long)]
        case_sensitive: bool,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Actionable diagnostic checklist for durable SSH persistence, directory, and peer protocol.
    Doctor {
        /// Optional target device or session reference to diagnose.
        host: Option<String>,
        /// East Asian Ambiguous character width mode.
        #[arg(long = "cjk-width", value_enum, default_value_t = crate::ui_kit::width::CjkWidthMode::Auto)]
        cjk_width: crate::ui_kit::width::CjkWidthMode,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Internal zero-credential-on-argv Native Terminal Handoff rendezvous client.
    #[command(name = "_handoff", hide = true)]
    Handoff {
        /// Non-authorizing handoff rendezvous UUID tracked by local `meshharbord`.
        #[arg(long)]
        id: uuid::Uuid,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

async fn dispatch_ssh_subcommand(sub: SshSubcommand) -> Result<i32> {
    use crate::sshcmd::ssh_sessions::SshManageCommand as M;
    match sub {
        SshSubcommand::New {
            device,
            session_secs,
            name,
            tags,
            ttl,
            carrier,
            detach,
            notify,
            no_notify,
            no_record,
            title_status,
            cjk_width,
            ephemeral,
            args,
        } => {
            let notify_opt = if notify {
                Some(true)
            } else if no_notify {
                Some(false)
            } else {
                None
            };
            crate::sshcmd::run_durable_open(
                &device,
                session_secs,
                &args,
                crate::ssh_session::SessionOpenOptions {
                    name,
                    tags,
                    ttl,
                    carrier,
                    detach,
                    notify: notify_opt,
                    no_record,
                    title_status,
                    cjk_width,
                    ephemeral,
                    no_resume: false,
                },
            )
            .await
        }
        SshSubcommand::Ls {
            host,
            tag,
            state,
            tree,
            wide,
            all,
            local_only,
            refresh,
            cjk_width,
            json,
        } => {
            if refresh {
                return crate::sshcmd::ssh_sessions::run_command(M::Ls {
                    host,
                    tag,
                    all,
                    local_only,
                    refresh,
                    json,
                })
                .await;
            }
            crate::ssh_session::cmd_ls_responsive(
                host.as_deref(),
                tag.as_deref(),
                state.as_deref(),
                tree,
                wide,
                all,
                local_only,
                cjk_width,
                json,
            )
            .await
        }
        SshSubcommand::Resume {
            reference,
            last,
            host,
            watch,
            takeover,
        } => {
            if reference.is_none() && !last && !watch && !takeover {
                return crate::ssh_session::cmd_mission_control(
                    host.as_deref(),
                    crate::ui_kit::width::CjkWidthMode::Auto,
                    false,
                )
                .await;
            }
            crate::sshcmd::ssh_sessions::run_command(M::Resume {
                reference,
                last,
                host,
                watch,
                takeover,
            })
            .await
        }
        SshSubcommand::Attach {
            reference,
            watch,
            takeover,
            handoff,
        } => {
            if handoff {
                if watch || takeover {
                    bail!(
                        "mutually exclusive flags: `--handoff` cannot be combined with `--watch` or `--takeover`"
                    );
                }
                return crate::ssh_session::cmd_attach_handoff(&reference).await;
            }
            crate::sshcmd::ssh_sessions::run_command(M::Attach {
                reference,
                watch,
                takeover,
            })
            .await
        }
        SshSubcommand::Watch { reference } => {
            crate::sshcmd::ssh_sessions::run_command(M::Watch { reference }).await
        }
        SshSubcommand::Peek { reference, lines } => {
            crate::sshcmd::ssh_sessions::run_command(M::Peek { reference, lines }).await
        }
        SshSubcommand::Tail {
            reference,
            lines,
            follow,
        } => {
            crate::sshcmd::ssh_sessions::run_command(M::Tail {
                reference,
                lines,
                follow,
            })
            .await
        }
        SshSubcommand::Inspect {
            reference,
            cjk_width,
            json,
        } => crate::ssh_session::cmd_inspect_card(&reference, cjk_width, json).await,
        SshSubcommand::Detach { reference } => {
            crate::sshcmd::ssh_sessions::run_command(M::Detach { reference }).await
        }
        SshSubcommand::Rename {
            reference,
            new_name,
        } => {
            crate::sshcmd::ssh_sessions::run_command(M::Rename {
                reference,
                new_name,
            })
            .await
        }
        SshSubcommand::Tag { reference, tags } => {
            crate::sshcmd::ssh_sessions::run_command(M::Tag { reference, tags }).await
        }
        SshSubcommand::Untag { reference, tags } => {
            crate::sshcmd::ssh_sessions::run_command(M::Untag { reference, tags }).await
        }
        SshSubcommand::SetTtl { reference, ttl } => {
            crate::sshcmd::ssh_sessions::run_command(M::SetTtl { reference, ttl }).await
        }
        SshSubcommand::Signal { reference, signal } => {
            crate::sshcmd::ssh_sessions::run_command(M::Signal { reference, signal }).await
        }
        SshSubcommand::Kill { reference, force } => {
            crate::sshcmd::ssh_sessions::run_command(M::Kill { reference, force }).await
        }
        SshSubcommand::Delete { reference } => {
            crate::sshcmd::ssh_sessions::run_command(M::Delete { reference }).await
        }
        SshSubcommand::Forget { reference } => {
            crate::sshcmd::ssh_sessions::run_command(M::Forget { reference }).await
        }
        SshSubcommand::Prune {
            exited,
            stale,
            dry_run,
            yes,
        } => {
            crate::sshcmd::ssh_sessions::run_command(M::Prune {
                exited,
                stale,
                dry_run,
                yes,
            })
            .await
        }
        SshSubcommand::Pin {
            reference,
            unpin,
            json,
        } => crate::ssh_session::cmd_pin(&reference, unpin, json).await,
        SshSubcommand::Replay {
            reference,
            at,
            text,
            export,
            cjk_width,
        } => {
            crate::ssh_session::cmd_replay(&reference, at.as_deref(), text, export, cjk_width).await
        }
        SshSubcommand::Search {
            query,
            deep,
            device,
            since,
            case_sensitive,
            cjk_width,
            json,
        } => {
            crate::ssh_session::cmd_search(
                &query,
                deep,
                device.as_deref(),
                since.as_deref(),
                case_sensitive,
                cjk_width,
                json,
            )
            .await
        }
        SshSubcommand::Doctor {
            host,
            cjk_width,
            json,
        } => crate::ssh_session::cmd_doctor_checklist(host.as_deref(), cjk_width, json).await,
        SshSubcommand::Handoff { id, json } => {
            crate::ssh_session::handoff::run_handoff_command(id, json).await
        }
    }
}

/// `mh diag …` — remote evidence bundles over Fleet RPC.
#[derive(Debug, Subcommand)]
enum DiagAction {
    /// Bundle from one device.
    Host {
        device: String,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Bundle from BOTH ends of a pair — the shape of the question
    /// "why can't these two reach each other directly?".
    Pair {
        a: String,
        b: String,
        #[command(flatten)]
        fmt: OutputFmt,
    },
}

/// `mh ssh-config …` — zero-config `~/.ssh/meshharbor/` auto-sync.
#[derive(Debug, Subcommand)]
enum SshConfigAction {
    /// Add the managed Include block to `~/.ssh/config` and sync devices.
    Enable,
    /// Remove the managed Include block from `~/.ssh/config` and delete `~/.ssh/meshharbor/`.
    Disable,
    /// Sync mesh devices and verified host keys into `~/.ssh/meshharbor/`.
    Sync,
    /// Show enabled state, managed host count, and file paths.
    Status,
}

/// Shared output flag for commands with structured output.
#[derive(Debug, Args)]
struct OutputFmt {
    /// Emit JSON for scripting.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum GrantsAction {
    /// Print a one-time pairing code for this device. Keep it private.
    ///
    /// For the person at this device's own screen, the daemon owner or an
    /// elevated administrator. The JSON result contains `code` and
    /// `expires_in` (seconds).
    Pair {
        /// Exact tenant ID of a local enrollment. Defaults to the primary enrollment.
        #[arg(long, value_name = "ID", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        tenant: Option<String>,
        #[command(flatten)]
        fmt: OutputFmt,
    },
}

/// `mh config …` — the S2 editable config surface. All verbs talk
/// to the LOCAL daemon over the LocalAPI; secrets are excluded by
/// construction, and the daemon says per key whether a change applies at
/// once or on the next restart.
#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// List every editable key with its current value, type and whether a
    /// change applies live or on restart, grouped the way Settings shows them.
    Ls {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Set one key. Value formats: `true`/`false` for switches,
    /// comma-separated CIDRs for route lists, a JSON document for the
    /// structured keys (`forward_acl`, `virtual_desktop_apps`).
    Set {
        /// Config key (as shown by `config ls`).
        key: String,
        /// The new value.
        value: String,
    },
    /// Clear one key back to its built-in default.
    Clear {
        /// Config key (as shown by `config ls`).
        key: String,
    },
}

/// `mh record …` — FR-85 local screen recording. Every verb talks to the
/// LOCAL daemon; `start`, `stop` and `rm` are refused unless the caller is the
/// console user (an RDP guest must not record the console user's desktop).
#[derive(Debug, Subcommand)]
enum RecordAction {
    /// Start recording the screen. Answers once the recorder is encoding.
    Start {
        /// Frames per second (1–60). Default: 30.
        #[arg(long)]
        fps: Option<u32>,
        /// `auto` (hardware, then software) | `hardware` | `software`.
        #[arg(long)]
        encoder: Option<String>,
        /// Stop by itself after this many minutes. Default: 240.
        #[arg(long)]
        max_minutes: Option<u32>,
        /// Also record what the computer plays (Windows, Linux).
        #[arg(long)]
        system_audio: bool,
        /// Also record the microphone.
        #[arg(long)]
        microphone: bool,
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Stop the recording. Answers once the file is final.
    Stop {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Whether a recording is running, and how the last one ended.
    Status {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// The recordings folder and the recordings in it, newest first.
    Ls {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Delete a recording (and its sidecar) by file name.
    Rm {
        /// File name, as `record ls` shows it.
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeepBusyAction {
    /// Whether keep busy is on, what it is doing, and who turned it on.
    Status {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Stop keep busy on this computer.
    Off {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Turn keep busy on, as the person at this computer. Root, SYSTEM and
    /// services are refused, so `sudo mh keep-busy on` is, and so is a
    /// SYSTEM shell. It stays on until someone turns it off, and resumes at
    /// your next login.
    On {
        /// The pattern: circle, triangle, square, star, figure8, heart,
        /// spirograph, lissajous, rose, wave, wander (the most human),
        /// subtle (an invisible nudge every ~45 s) or shuffle.
        #[arg(long)]
        pattern: Option<String>,
        /// The pattern's size: s, m or l.
        #[arg(long)]
        size: Option<String>,
        /// slow, normal or fast.
        #[arg(long)]
        speed: Option<String>,
        /// Seconds the computer must be left alone before it resumes after
        /// someone used it (default 30).
        #[arg(long = "resume-after", value_name = "SECONDS")]
        resume_after: Option<u64>,
        /// Turn itself off after this many minutes (default: never).
        #[arg(long = "auto-off", value_name = "MINUTES")]
        auto_off: Option<u64>,
        #[command(flatten)]
        fmt: OutputFmt,
    },
}

/// `mh rc …` — this device's own remote-control settings.
#[derive(Debug, Subcommand)]
enum RcAction {
    /// The external-access password (FR-52 gate 4) — what lets someone
    /// OUTSIDE this device's organization control it, the way TeamViewer's
    /// unattended password does.
    Password {
        #[command(subcommand)]
        action: RcPasswordAction,
    },
}

/// `mh rc password …` — set, clear or inspect the device-held password.
///
/// The password is registered by the daemon as an OPAQUE record and is not
/// readable back, by anyone, including this CLI and including the server. There
/// is deliberately no way to set it from the dashboard: a password typed into a
/// web form has already crossed the server, which is the one thing gate 4
/// exists to prevent.
#[derive(Debug, Subcommand)]
enum RcPasswordAction {
    /// Set (or change) it. Prompted twice and never echoed.
    ///
    /// ⚠️ There is deliberately **no** `--password <value>` flag. A process's
    /// argv is readable by other local users through `/proc/<pid>/cmdline` on
    /// Linux, and it lands in shell history; a flag would make the documented
    /// way to use this command the insecure one. Unattended setup pipes the
    /// password on stdin instead.
    Set {
        /// Read the password from stdin (one line) instead of prompting, for
        /// unattended setup: `printf '%s' "$PW" | mh rc password set --stdin`.
        /// Only the line terminator is stripped.
        #[arg(long)]
        stdin: bool,
    },
    /// Forget it — closes gate 4 on this device. Nothing outside the
    /// organization can connect afterwards, whatever the org has approved.
    Clear,
    /// What this device believes about the gates it owns: is a password set, is
    /// external access switched on, and can this build hold one at all.
    Status {
        #[command(flatten)]
        fmt: OutputFmt,
    },
}

/// `mh route …` — declared-route management (P6). All verbs talk to
/// the LOCAL daemon over the LocalAPI; the daemon persists changes into
/// its own config and reconciles them into live flows.
#[derive(Debug, Subcommand)]
enum RouteAction {
    /// Declare a supervised route. With `--remote` it's a static forward;
    /// without, a SOCKS5 listener toward the node.
    Add {
        /// Target agent id (24-hex) to reach.
        #[arg(long)]
        agent: String,
        /// Local loopback port to listen on.
        #[arg(long)]
        local: u16,
        /// Forward target `host:port` (as reachable FROM the agent).
        /// Omit for a SOCKS5 route.
        #[arg(long)]
        remote: Option<String>,
        /// Transport preference: auto (default) | quic | webrtc.
        #[arg(long, value_enum, default_value_t = CliTransport::Auto)]
        transport: CliTransport,
        /// Route id (slug shown in `route ls`); generated when omitted.
        #[arg(long)]
        id: Option<String>,
        /// Declare disabled (enable later with `route enable`).
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a declared route (kills its live flow, deletes it from the
    /// daemon config).
    Rm {
        /// Route id (from `route ls`).
        id: String,
    },
    /// List declared routes with their live state (pending / connecting /
    /// active / retrying / backoff / failed / disabled). `active` means the
    /// local port is bound and serving.
    Ls {
        #[command(flatten)]
        fmt: OutputFmt,
    },
    /// Enable a declared route (also clears a terminal `failed` state).
    Enable {
        /// Route id (from `route ls`).
        id: String,
    },
    /// Disable a declared route without deleting it (kills its live flow).
    Disable {
        /// Route id (from `route ls`).
        id: String,
    },
    /// Edit a declared route in place (FR-84). The daemon replaces it in
    /// ONE step: an invalid edit is refused and the old route keeps
    /// running; a valid one restarts the route with the new settings.
    Edit {
        /// Route id (from `route ls`).
        id: String,
        /// New target agent id (24-hex).
        #[arg(long)]
        agent: Option<String>,
        /// New local loopback port.
        #[arg(long)]
        local: Option<u16>,
        /// New forward target `host:port` (turns a SOCKS5 route into a forward).
        #[arg(long, conflicts_with = "socks5")]
        remote: Option<String>,
        /// Make it a SOCKS5 route (drops the forward target).
        #[arg(long)]
        socks5: bool,
        /// New transport preference: auto | quic | webrtc.
        #[arg(long, value_enum)]
        transport: Option<CliTransport>,
    },
}

/// Which binary is hosting this command surface.
///
/// Only `self-update` branches on it today (see that arm), but it is the
/// honest place to hang any future "the daemon owns this concern" divergence
/// rather than sniffing argv[0] or an env var.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The standalone `mh` binary on a tunnel-only host.
    Standalone,
    /// Dispatched from `meshharbord cli` on a daemon host.
    EmbeddedInDaemon,
}

/// FR-84 D3 — the `meshharbord` binary `mh restart` runs `service start`
/// with, when bringing the daemon back is the caller's job (the Windows
/// Scheduled Task). Embedded in the daemon — `meshharbord cli`, which is what the
/// installed `mh` shim re-execs — that is this very executable;
/// standalone, a sibling, else whatever `meshharbord` PATH finds.
fn daemon_exe(origin: Origin) -> Option<PathBuf> {
    let me = std::env::current_exe().ok();
    if origin == Origin::EmbeddedInDaemon {
        return me;
    }
    let name = if cfg!(windows) {
        "meshharbord.exe"
    } else {
        "meshharbord"
    };
    if let Some(sibling) = me
        .as_deref()
        .and_then(std::path::Path::parent)
        .map(|dir| dir.join(name))
        .filter(|p| p.is_file())
    {
        return Some(sibling);
    }
    Some(PathBuf::from(name))
}

/// Entry point for the standalone `mh` binary — parses the process's
/// own argv.
pub async fn run() -> Result<()> {
    run_from(std::env::args_os(), Origin::Standalone).await
}

/// Entry point for an EMBEDDED caller (P3e lever D): `meshharbord cli -- <args>`
/// dispatches here so a daemon host ships ONE copy of this CLI's code instead
/// of a second 22 MiB binary that is ~92 % the same crates. `args` follows the
/// usual convention — element 0 is the program name.
///
/// Logging init is `try_init` (not `init`) precisely because of that embedded
/// caller: `meshharbord` has already installed a global subscriber by the time it
/// reaches this dispatch, and `init()` PANICS on a second install. Ignoring an
/// `Err` here means "someone else already set logging up", which is exactly
/// right for both callers.
pub async fn run_from<I, T>(args: I, origin: Origin) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    // Rust starts with SIGPIPE ignored, so `mh peers | head` PANICS with
    // "failed printing to stdout: Broken pipe" the moment `head` closes the
    // pipe (field-hit on buildhost, rc.368, via `meshharbord cli`). Restore the
    // normal Unix CLI contract — die quietly on EPIPE — for BOTH callers:
    // this entry is only ever a CLI invocation (the daemon's `run` path never
    // comes through here), so the process-wide reset is exactly scoped.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let cli = Cli::parse_from(args);
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
    meshharbor_node_core::http_client::read_device_opt_in();
    match cli.command {
        Command::Enroll {
            server,
            token,
            name,
        } => enroll_cmd(cli.config, server, token, name).await,
        Command::Forward {
            subcommand,
            agent,
            local,
            remote,
            transport,
            daemon,
            start_transport,
            no_stream_v2,
        } => {
            if let Some(sub) = subcommand {
                forward::run_subcommand(sub).await
            } else {
                let Some(agent) = agent else {
                    bail!(
                        "usage: `mh forward <list|add|rm>` or \
                         `mh forward --agent <id> --local <port> --remote <host:port>`"
                    );
                };
                let Some(local) = local else {
                    bail!("--local <port> is required when using `mh forward --agent`");
                };
                let Some(remote) = remote else {
                    bail!("--remote <host:port> is required when using `mh forward --agent`");
                };
                if daemon {
                    // Thin-client path: hand it to the local daemon over the
                    // LocalAPI (no config/token — the pipe ACL is the boundary).
                    // FR-86 P2 — the start-transport lever is a word ("" = none).
                    localclient::create_forward(
                        &agent,
                        local,
                        &remote,
                        transport.as_word(),
                        start_transport.map(CliTransport::as_word).unwrap_or(""),
                    )
                    .await
                } else {
                    if start_transport.is_some() {
                        anyhow::bail!(
                            "--start-transport requires --daemon (it is a daemon re-upgrade test lever)"
                        );
                    }
                    let mut cfg =
                        config::load(cli.config.clone()).context("loading tunnel config")?;
                    // FR-103 — renew a token that is due before dialling with it.
                    crate::credential::renew_if_due(&mut cfg, cli.config.as_deref()).await;
                    forward::run_with_options(
                        cfg,
                        &agent,
                        local,
                        &remote,
                        transport.into(),
                        no_stream_v2,
                    )
                    .await
                }
            }
        }
        Command::Socks5 {
            agent,
            local,
            transport,
            daemon,
            no_stream_v2,
        } => {
            if daemon {
                let node = agent.context(
                    "--daemon socks5 requires --agent (daemon mesh mode is a later slice)",
                )?;
                localclient::create_socks5(&node, local, transport.as_word()).await
            } else {
                let mut cfg = config::load(cli.config.clone()).context("loading tunnel config")?;
                // FR-103 — renew a token that is due before dialling with it.
                crate::credential::renew_if_due(&mut cfg, cli.config.as_deref()).await;
                let transport = transport.into();
                match agent {
                    Some(agent) => {
                        forward::run_socks5_with_options(
                            cfg,
                            &agent,
                            local,
                            transport,
                            no_stream_v2,
                        )
                        .await
                    }
                    None => mesh::run_mesh(cfg, local, transport).await,
                }
            }
        }
        Command::Kill { id } => localclient::kill(&id).await,
        Command::Route { action } => match action {
            RouteAction::Add {
                agent,
                local,
                remote,
                transport,
                id,
                disabled,
            } => {
                localclient::route_add(
                    id.unwrap_or_default(),
                    &agent,
                    local,
                    remote,
                    transport.as_word(),
                    !disabled,
                )
                .await
            }
            RouteAction::Rm { id } => localclient::route_rm(&id).await,
            RouteAction::Ls { fmt } => localclient::route_ls(fmt.json).await,
            RouteAction::Enable { id } => localclient::route_set_enabled(&id, true).await,
            RouteAction::Disable { id } => localclient::route_set_enabled(&id, false).await,
            RouteAction::Edit {
                id,
                agent,
                local,
                remote,
                socks5,
                transport,
            } => {
                localclient::route_edit(localclient::RouteEdit {
                    id,
                    agent,
                    local,
                    remote,
                    socks5,
                    transport: transport.map(CliTransport::as_word),
                })
                .await
            }
        },
        Command::Diagnose { agent } => {
            bail!("T3: diagnose not yet wired (agent={:?})", agent);
        }
        Command::SelfUpdate { check } => {
            // "One updater per role" (see CLAUDE.md, P4c-2): tunnel-ONLY hosts
            // self-update this binary; daemon hosts get the whole node stack
            // refreshed by the MSI. Before P3e lever D that distinction was
            // only a convention — a daemon host running `mh self-update`
            // would happily overwrite the MSI-owned mh.exe out from under
            // the installer. Now it would ALSO swap the 150 KB shim for a
            // 22 MiB standalone CLI, silently undoing the lever. Refuse, and
            // name the right updater instead.
            if origin == Origin::EmbeddedInDaemon {
                bail!(
                    "`self-update` is not available on a daemon host — this `mh` is a shim \
                     over the installed daemon, and the MSI updates the whole node stack \
                     (daemon + CLI + desktop companion) as a unit.\n\
                     Update with:  meshharbord self-update"
                );
            }
            let cfg = update::config_for_self_update(cli.config)?;
            update::self_update(&cfg, check).await
        }
        // Read-only LocalAPI verbs: no config/token — talk straight to the
        // local daemon over its ACL-gated pipe/socket.
        Command::Status { fmt } => localclient::status(fmt.json).await,
        Command::Logs {
            source,
            max_bytes,
            grep,
            lines,
            fmt,
        } => localclient::logs(source, max_bytes, grep, lines, fmt.json).await,
        Command::Peers {
            org,
            display_name,
            names,
            fmt,
        } => {
            localclient::peers(localclient::PeersArgs {
                org,
                display_name,
                names,
                json: fmt.json,
            })
            .await
        }
        Command::Devices {
            org,
            q,
            access,
            guest,
            shared,
            all,
            scope,
            owner,
            sort,
            desc,
            page,
            per_page,
            fmt,
        } => {
            localclient::devices(localclient::DevicesArgs {
                org,
                q,
                access: resolve_device_access(access, guest, shared),
                scope: resolve_device_scope(scope, all),
                owner,
                sort,
                desc,
                page,
                per_page,
                json: fmt.json,
            })
            .await
        }
        Command::Nvitop(args) => crate::nvitop::run(args).await,
        Command::Why {
            target,
            ssh,
            cp,
            service,
            rc,
            fmt,
        } => {
            let mode = if ssh {
                Some(tunnel_core::localapi::WhyMode::Ssh)
            } else if cp {
                Some(tunnel_core::localapi::WhyMode::Cp)
            } else if service {
                Some(tunnel_core::localapi::WhyMode::Service)
            } else if rc {
                Some(tunnel_core::localapi::WhyMode::Rc)
            } else {
                None
            };
            localclient::why(&target, mode, fmt.json).await
        }
        Command::Expose(args) => crate::servicecmd::run_expose(args).await,
        Command::Service { action } => crate::servicecmd::run_service(action).await,
        Command::Netcheck { fmt } => localclient::netcheck(fmt.json).await,
        Command::Flows { fmt } => localclient::flows(fmt.json).await,
        Command::Rename { name } => localclient::rename(&name).await,
        Command::Config { action } => match action {
            ConfigAction::Ls { fmt } => localclient::config_ls(fmt.json).await,
            ConfigAction::Set { key, value } => localclient::config_set(&key, Some(&value)).await,
            ConfigAction::Clear { key } => localclient::config_set(&key, None).await,
        },
        Command::Record { action } => match action {
            RecordAction::Start {
                fps,
                encoder,
                max_minutes,
                system_audio,
                microphone,
                fmt,
            } => {
                localclient::record_start(
                    fps,
                    encoder,
                    max_minutes,
                    system_audio,
                    microphone,
                    fmt.json,
                )
                .await
            }
            RecordAction::Stop { fmt } => localclient::record_stop(fmt.json).await,
            RecordAction::Status { fmt } => localclient::record_status(fmt.json).await,
            RecordAction::Ls { fmt } => localclient::recordings_ls(fmt.json).await,
            RecordAction::Rm { name } => localclient::recording_rm(&name).await,
        },
        Command::KeepBusy { action } => match action {
            KeepBusyAction::Status { fmt } => localclient::keep_busy_status(fmt.json).await,
            KeepBusyAction::Off { fmt } => localclient::keep_busy_off(fmt.json).await,
            KeepBusyAction::On {
                pattern,
                size,
                speed,
                resume_after,
                auto_off,
                fmt,
            } => {
                localclient::keep_busy_on(
                    localclient::KeepBusyStart {
                        pattern,
                        size,
                        speed,
                        resume_after_s: resume_after,
                        auto_off_min: auto_off,
                    },
                    fmt.json,
                )
                .await
            }
        },
        Command::Restart { reason, no_wait } => {
            localclient::restart(&reason, no_wait, daemon_exe(origin)).await
        }
        Command::Grants { action } => match action {
            GrantsAction::Pair { tenant, fmt } => localclient::grants_pair(tenant, fmt.json).await,
        },
        Command::Rc { action } => match action {
            RcAction::Password { action } => match action {
                RcPasswordAction::Set { stdin } => localclient::rc_password_set(stdin).await,
                RcPasswordAction::Clear => localclient::rc_password_clear().await,
                RcPasswordAction::Status { fmt } => localclient::rc_password_status(fmt.json).await,
            },
        },
        Command::Ping {
            target,
            timeout_ms,
            prefer_v6,
            fmt,
        } => localclient::ping(&target, timeout_ms, prefer_v6, fmt.json).await,
        Command::Exec(args) => crate::execcmd::run(args).await,
        Command::Snippet(args) => match crate::fleet_exec::snippet::run(args).await? {
            0 => Ok(()),
            code => std::process::exit(code),
        },
        Command::Ssh {
            subcommand,
            device,
            explicit_device,
            session_secs,
            name,
            tags,
            ttl,
            carrier,
            detach,
            notify,
            no_notify,
            no_record,
            title_status,
            cjk_width,
            json,
            force_new,
            no_resume,
            ephemeral,
            sessions,
            resume,
            continue_latest,
            kill,
            args,
        } => {
            let code = if let Some(sub) = subcommand {
                dispatch_ssh_subcommand(sub).await?
            } else {
                crate::ssh_session::validate_ssh_mode_flags(
                    resume.is_some(),
                    continue_latest,
                    force_new,
                )?;
                let target_device = explicit_device.or(device);
                match target_device {
                    None => {
                        if let Some(prefix) = resume {
                            let ref_opt = (!prefix.trim().is_empty()).then_some(prefix);
                            if let Some(r) = ref_opt {
                                crate::sshcmd::ssh_sessions::run_command(
                                    crate::sshcmd::ssh_sessions::SshManageCommand::Attach {
                                        reference: r,
                                        watch: false,
                                        takeover: false,
                                    },
                                )
                                .await?
                            } else {
                                crate::ssh_session::cmd_mission_control(None, cjk_width, json)
                                    .await?
                            }
                        } else {
                            // Bare `mh ssh` launches Mission Control TUI (or crisp non-TTY hint / JSON).
                            crate::ssh_session::cmd_mission_control(None, cjk_width, json).await?
                        }
                    }
                    Some(device) => {
                        let parsed = crate::sshcmd::parse_ssh_target(&device)?;
                        if sessions {
                            crate::ssh_resume::print_sessions(parsed.device)?
                        } else if let Some(prefix) = kill {
                            crate::ssh_resume::client::run_kill(parsed.device, &prefix).await?
                        } else if continue_latest {
                            crate::ssh_session::cmd_continue(parsed.device).await?
                        } else if let Some(prefix) = resume {
                            let id_opt = (!prefix.trim().is_empty()).then_some(prefix.as_str());
                            if id_opt.is_none() {
                                crate::ssh_session::cmd_mission_control(
                                    Some(parsed.device),
                                    cjk_width,
                                    json,
                                )
                                .await?
                            } else {
                                crate::ssh_resume::client::run_resume(parsed.device, id_opt).await?
                            }
                        } else {
                            let notify_opt = if notify {
                                Some(true)
                            } else if no_notify {
                                Some(false)
                            } else {
                                None
                            };
                            crate::sshcmd::run_durable_open(
                                &device,
                                session_secs,
                                &args,
                                crate::ssh_session::SessionOpenOptions {
                                    name,
                                    tags,
                                    ttl,
                                    carrier,
                                    detach,
                                    notify: notify_opt,
                                    no_record,
                                    title_status,
                                    cjk_width,
                                    ephemeral,
                                    no_resume,
                                },
                            )
                            .await?
                        }
                    }
                }
            };
            match code {
                0 => Ok(()),
                code => std::process::exit(code),
            }
        }
        Command::Cp(args) => match crate::cpcmd::run_args(args).await? {
            0 => Ok(()),
            code => std::process::exit(code),
        },
        Command::SshConfig { action } => match action {
            SshConfigAction::Enable => crate::ssh_config::enable().await,
            SshConfigAction::Disable => crate::ssh_config::disable(),
            SshConfigAction::Sync => crate::ssh_config::sync().await,
            SshConfigAction::Status => crate::ssh_config::status(),
        },
        Command::Proxy {
            grant,
            no_stream_v2,
            host,
            port,
        } => crate::sshcmd::proxy_with_options(&host, port, grant, no_stream_v2).await,
        Command::Diag { action } => match action {
            DiagAction::Host { device, fmt } => localclient::diag_bundle(&[device], fmt.json).await,
            DiagAction::Pair { a, b, fmt } => localclient::diag_bundle(&[a, b], fmt.json).await,
        },
        Command::Vpn { action } => crate::vpncmd::run_vpn(action).await,
        Command::Wol(args) => crate::wolcmd::run(args).await,
        Command::Drop(args) => crate::quick_drop::run(args).await,
        Command::Clip { action } => crate::clipcmd::run(action).await,
        Command::Router(args) => crate::routermenu::run(args).await,
        Command::Exit { action } => crate::vpncmd::run_exit(action).await,
    }
}

/// `mh enroll` — exchange a tunnel-enrollment JWT for a
/// long-lived `TunnelClient` JWT via the server, then persist server
/// URL + token to the local config file.
async fn enroll_cmd(
    cfg_path: Option<PathBuf>,
    server_url: String,
    enrollment_token: String,
    machine_name: String,
) -> Result<()> {
    // FR-101 P1b — the enrollment token travels over TLS, as the agent's does:
    // a remote `http://` URL is posted to, and saved, as `https://`.
    let server_url = config::enrollment_server_url(&server_url);
    let enroll_url = format!("{server_url}/api/tunnel-client/enroll");
    let body = serde_json::json!({
        "enrollment_token": enrollment_token,
        "machine_name": machine_name,
        "machine_id": derive_machine_id(&machine_name),
        // The server's TunnelEnrollRequest requires `os` (OsKind,
        // snake_case) + `client_version`. `std::env::consts::OS` already
        // yields the exact wire values ("windows" / "linux" / "macos").
        // Without these the enroll fails with HTTP 422 "missing field".
        "os": std::env::consts::OS,
        "client_version": env!("CARGO_PKG_VERSION"),
    });
    let resp = meshharbor_node_core::http_client::client()
        .post(&enroll_url)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST {enroll_url}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        bail!("enrollment failed (HTTP {status}): {body}");
    }
    #[derive(serde::Deserialize)]
    struct EnrollResponse {
        tunnel_client_token: String,
    }
    let parsed: EnrollResponse = resp.json().await.context("parsing enrollment response")?;

    let cfg = config::TunnelConfig {
        server_url,
        tunnel_client_token: parsed.tunnel_client_token,
        machine_name,
        allow_plaintext_server: false,
    };
    let path = config::save(&cfg, cfg_path.as_deref()).context("saving tunnel config")?;
    println!("Enrolled. Config written to {}", path.display());
    Ok(())
}

/// Hash `machine_name` + the hostname to a hex-encoded blob the server
/// uses to dedupe re-enrollments from the same host. Mirrors the
/// agent's `derive_machine_id` shape (lowercase 16-hex of the SHA-256).
fn derive_machine_id(machine_name: &str) -> String {
    use sha2::{Digest, Sha256};
    let hostname = hostname_lossy();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let mut h = Sha256::new();
    h.update(machine_name.as_bytes());
    h.update(b"\0");
    h.update(hostname.as_bytes());
    h.update(b"\0");
    h.update(os.as_bytes());
    h.update(b"\0");
    h.update(arch.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

fn hostname_lossy() -> String {
    #[cfg(unix)]
    {
        std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string())
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".to_string())
    }
    #[cfg(not(any(unix, windows)))]
    {
        "unknown".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_forward() {
        let cli = Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
        ])
        .unwrap();
        match cli.command {
            Command::Forward {
                subcommand,
                agent,
                local,
                remote,
                transport,
                daemon,
                start_transport,
                no_stream_v2,
            } => {
                assert_eq!(subcommand, None);
                assert_eq!(agent.as_deref(), Some("507f1f77bcf86cd799439011"));
                assert_eq!(local, Some(5432));
                assert_eq!(remote.as_deref(), Some("10.0.0.5:5432"));
                // No --transport given → default is auto (prefer QUIC,
                // fall back to WebRTC on setup failure).
                assert_eq!(transport, CliTransport::Auto);
                // No --daemon → in-process standalone (the current default).
                assert!(!daemon);
                // No --start-transport → no FR-86 P2 first-session override.
                assert_eq!(start_transport, None);
                assert!(!no_stream_v2);
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn parses_forward_transport_quic() {
        let cli = Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
            "--transport",
            "quic",
        ])
        .unwrap();
        match cli.command {
            Command::Forward { transport, .. } => {
                assert_eq!(transport, CliTransport::Quic);
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn parses_forward_transport_auto() {
        let cli = Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
            "--transport",
            "auto",
        ])
        .unwrap();
        match cli.command {
            Command::Forward { transport, .. } => {
                assert_eq!(transport, CliTransport::Auto);
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn parses_socks5() {
        let cli = Cli::try_parse_from([
            "mh",
            "socks5",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "1080",
        ])
        .unwrap();
        match cli.command {
            Command::Socks5 {
                agent,
                local,
                transport,
                daemon,
                no_stream_v2,
            } => {
                assert_eq!(agent.as_deref(), Some("507f1f77bcf86cd799439011"));
                assert_eq!(local, 1080);
                assert_eq!(transport, CliTransport::Auto);
                assert!(!daemon);
                assert!(!no_stream_v2);
            }
            other => panic!("expected Socks5, got {other:?}"),
        }
    }

    #[test]
    fn parses_socks5_mesh_without_agent() {
        let cli = Cli::try_parse_from(["mh", "socks5", "--local", "1080"]).unwrap();
        match cli.command {
            Command::Socks5 { agent, local, .. } => {
                assert_eq!(agent, None); // mesh mode
                assert_eq!(local, 1080);
            }
            other => panic!("expected Socks5, got {other:?}"),
        }
    }

    #[test]
    fn parses_forward_daemon_flag() {
        let cli = Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
            "--daemon",
        ])
        .unwrap();
        match cli.command {
            Command::Forward { daemon, .. } => assert!(daemon),
            other => panic!("expected Forward, got {other:?}"),
        }
    }

    #[test]
    fn parses_kill_verb() {
        let cli = Cli::try_parse_from(["mh", "kill", "fl-7"]).unwrap();
        match cli.command {
            Command::Kill { id } => assert_eq!(id, "fl-7"),
            other => panic!("expected Kill, got {other:?}"),
        }
    }

    #[test]
    fn transport_as_word_matches_localapi_wire() {
        assert_eq!(CliTransport::Auto.as_word(), "auto");
        assert_eq!(CliTransport::Quic.as_word(), "quic");
        assert_eq!(CliTransport::Webrtc.as_word(), "webrtc");
    }

    #[test]
    fn parses_enroll() {
        let cli = Cli::try_parse_from([
            "mh",
            "enroll",
            "--server",
            "https://meshharbor.itachi.fans",
            "--token",
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "--name",
            "example-laptop",
        ])
        .unwrap();
        match cli.command {
            Command::Enroll {
                server,
                token,
                name,
            } => {
                assert_eq!(server, "https://meshharbor.itachi.fans");
                assert_eq!(token, "eyJhbGciOiJIUzI1NiJ9.payload.sig");
                assert_eq!(name, "example-laptop");
            }
            other => panic!("expected Enroll, got {other:?}"),
        }
    }

    #[test]
    fn derive_machine_id_is_deterministic() {
        let a = derive_machine_id("test-name");
        let b = derive_machine_id("test-name");
        assert_eq!(a, b);
        assert_eq!(a.len(), 32); // 16 bytes hex-encoded
    }

    #[test]
    fn derive_machine_id_changes_with_name() {
        assert_ne!(derive_machine_id("a"), derive_machine_id("b"));
    }

    #[test]
    fn parses_status_peers_flows() {
        for verb in ["status", "peers", "flows"] {
            let cli = Cli::try_parse_from(["mh", verb]).unwrap();
            match (verb, cli.command) {
                ("status", Command::Status { fmt }) => assert!(!fmt.json),
                (
                    "peers",
                    Command::Peers {
                        org,
                        display_name,
                        names,
                        fmt,
                    },
                ) => {
                    assert!(!fmt.json);
                    // FR-49 - absent means "every org", never "the primary".
                    assert!(org.is_none());
                    // The default table is the mesh-name table, unfiltered.
                    assert!(!display_name);
                    assert!(names.is_empty());
                }
                ("flows", Command::Flows { fmt }) => assert!(!fmt.json),
                (v, other) => panic!("verb {v} parsed as {other:?}"),
            }
        }
    }

    /// `peers --display-name NAME…` — the flag, the positional filter (in
    /// order, spaces and all), `--org` and `--json` together; and the filter
    /// alone, without the flag.
    #[test]
    fn parses_peers_display_names_and_filter() {
        let cli = Cli::try_parse_from([
            "mh",
            "peers",
            "--org",
            "acme",
            "--display-name",
            "laptop",
            "Office PC",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Peers {
                org,
                display_name,
                names,
                fmt,
            } => {
                assert_eq!(org.as_deref(), Some("acme"));
                assert!(display_name);
                assert_eq!(names, ["laptop", "Office PC"]);
                assert!(fmt.json);
            }
            other => panic!("expected Peers, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "peers", "home-server"])
            .unwrap()
            .command
        {
            Command::Peers {
                display_name,
                names,
                ..
            } => {
                assert!(!display_name, "a filter does not switch the column");
                assert_eq!(names, ["home-server"]);
            }
            other => panic!("expected Peers, got {other:?}"),
        }
    }

    /// FR-84 D5b — `devices` with every flag, and with none (the primary,
    /// page 1, the server's default order).
    #[test]
    fn parses_devices() {
        let cli = Cli::try_parse_from([
            "mh",
            "devices",
            "--org",
            "acme",
            "-q",
            "build box",
            "--sort",
            "last_seen_at",
            "--desc",
            "--page",
            "2",
            "--per-page",
            "10",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Devices {
                org,
                q,
                access,
                guest,
                shared,
                all,
                scope,
                owner,
                sort,
                desc,
                page,
                per_page,
                fmt,
            } => {
                assert_eq!(org.as_deref(), Some("acme"));
                assert_eq!(q.as_deref(), Some("build box"));
                assert_eq!(access, None);
                assert!(!all);
                assert_eq!(scope, None);
                assert_eq!(owner, None);
                assert!(!guest && !shared);
                assert_eq!(sort.as_deref(), Some("last_seen_at"));
                assert!(desc);
                assert_eq!((page, per_page), (2, 10));
                assert!(fmt.json);
            }
            other => panic!("expected Devices, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "devices", "--scope", "own"])
            .unwrap()
            .command
        {
            Command::Devices { scope, all, .. } => {
                assert_eq!(scope, Some(CliDeviceScope::Own));
                assert!(!all);
            }
            other => panic!("expected Devices, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "devices", "--all", "--owner", "alice"])
            .unwrap()
            .command
        {
            Command::Devices {
                all, scope, owner, ..
            } => {
                assert!(all);
                assert_eq!(scope, None);
                assert_eq!(resolve_device_scope(scope, all).as_deref(), Some("all"));
                assert_eq!(owner.as_deref(), Some("alice"));
            }
            other => panic!("expected Devices, got {other:?}"),
        }
        for (raw, expected) in [
            ("others", CliDeviceScope::Others),
            ("guests", CliDeviceScope::Guests),
            ("all", CliDeviceScope::All),
        ] {
            match Cli::try_parse_from(["mh", "devices", "--scope", raw])
                .unwrap()
                .command
            {
                Command::Devices { scope, all, .. } => {
                    assert_eq!(scope, Some(expected));
                    assert_eq!(resolve_device_scope(scope, all).as_deref(), Some(raw));
                }
                other => panic!("expected Devices, got {other:?}"),
            }
        }
        assert!(Cli::try_parse_from(["mh", "devices", "--all", "--scope", "others"]).is_err());
        match Cli::try_parse_from(["mh", "devices"]).unwrap().command {
            Command::Devices {
                org,
                q,
                access,
                guest,
                shared,
                all,
                scope,
                owner,
                sort,
                desc,
                page,
                per_page,
                fmt,
            } => {
                assert!(
                    org.is_none()
                        && q.is_none()
                        && access.is_none()
                        && scope.is_none()
                        && owner.is_none()
                        && sort.is_none()
                );
                assert!(!all && !guest && !shared && !desc && !fmt.json);
                assert_eq!((page, per_page), (1, 50));
            }
            other => panic!("expected Devices, got {other:?}"),
        }
    }

    /// FR-92 — `status` and `off`, and deliberately no `on`: only a
    /// remote-desktop session with input turns keep busy on.
    #[test]
    fn parses_keep_busy_verbs_including_a_local_on() {
        let cli = Cli::try_parse_from(["mh", "keep-busy", "status", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::KeepBusy {
                action: KeepBusyAction::Status { .. }
            }
        ));
        let cli = Cli::try_parse_from(["mh", "keep-busy", "off"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::KeepBusy {
                action: KeepBusyAction::Off { .. }
            }
        ));
        // FR-92 P10 — a bare `on` is the product default…
        let cli = Cli::try_parse_from(["mh", "keep-busy", "on"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::KeepBusy {
                action: KeepBusyAction::On {
                    pattern: None,
                    resume_after: None,
                    ..
                }
            }
        ));
        // …and every setting is a flag. The values are the agent's to check.
        let cli = Cli::try_parse_from([
            "mh",
            "keep-busy",
            "on",
            "--pattern",
            "wander",
            "--size",
            "l",
            "--resume-after",
            "10",
            "--auto-off",
            "60",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::KeepBusy {
                action:
                    KeepBusyAction::On {
                        pattern,
                        size,
                        resume_after,
                        auto_off,
                        fmt,
                        ..
                    },
            } => {
                assert_eq!(pattern.as_deref(), Some("wander"));
                assert_eq!(size.as_deref(), Some("l"));
                assert_eq!(
                    (resume_after, auto_off, fmt.json),
                    (Some(10), Some(60), true)
                );
            }
            other => panic!("expected keep-busy on, got {other:?}"),
        }
    }

    #[test]
    fn parses_record_verbs() {
        let cli = Cli::try_parse_from([
            "mh",
            "record",
            "start",
            "--fps",
            "60",
            "--encoder",
            "software",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Record {
                action:
                    RecordAction::Start {
                        fps,
                        encoder,
                        max_minutes,
                        system_audio,
                        microphone,
                        fmt,
                    },
            } => {
                assert_eq!(fps, Some(60));
                assert_eq!(encoder.as_deref(), Some("software"));
                assert_eq!(max_minutes, None, "absent = the daemon's default");
                assert!(
                    !system_audio && !microphone,
                    "audio is OFF unless asked for"
                );
                assert!(fmt.json);
            }
            other => panic!("expected record start, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["mh", "record", "start", "--system-audio", "--microphone"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Command::Record {
                action: RecordAction::Start {
                    system_audio: true,
                    microphone: true,
                    ..
                }
            }
        ));
        let cli = Cli::try_parse_from(["mh", "record", "rm", "a.mp4"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Record {
                action: RecordAction::Rm { ref name }
            } if name == "a.mp4"
        ));
        for verb in ["stop", "status", "ls"] {
            let cli = Cli::try_parse_from(["mh", "record", verb]).unwrap();
            assert!(matches!(cli.command, Command::Record { .. }), "{verb}");
        }
        // Audio flags belong to `start` alone.
        assert!(Cli::try_parse_from(["mh", "record", "stop", "--microphone"]).is_err());
    }

    #[test]
    fn grants_pair_accepts_only_tenant_and_output_options() {
        for json in [false, true] {
            let mut args = vec!["mh", "grants", "pair"];
            if json {
                args.push("--json");
            }
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(matches!(cli.command, Command::Grants {
                action: GrantsAction::Pair { tenant: None, fmt }
            } if fmt.json == json));
        }
        let id = "507f1f77bcf86cd799439011";
        let cli = Cli::try_parse_from(["mh", "grants", "pair", "--tenant", id, "--json"]).unwrap();
        assert!(matches!(cli.command, Command::Grants {
            action: GrantsAction::Pair { tenant: Some(tenant), fmt }
        } if tenant == id && fmt.json));
        assert!(Cli::try_parse_from(["mh", "grants", "pair", "--tenant", ""]).is_err());
        for flag in ["--org", "--server", "--token", "--device"] {
            assert!(Cli::try_parse_from(["mh", "grants", "pair", flag, "other"]).is_err());
        }
    }

    #[test]
    fn parses_status_json_flag() {
        let cli = Cli::try_parse_from(["mh", "status", "--json"]).unwrap();
        match cli.command {
            Command::Status { fmt } => assert!(fmt.json),
            other => panic!("expected Status, got {other:?}"),
        }
    }

    #[test]
    fn json_flag_is_not_global() {
        // A fully-valid `forward` + `--json` must fail: `--json` belongs only to
        // the read verbs (flattened there), not globally.
        let r = Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
            "--json",
        ]);
        assert!(r.is_err(), "--json must not be accepted on `forward`");
    }

    #[test]
    fn ssh_cp_ssh_config_and_proxy_parse_and_retired_commands_fail() {
        let cli = Cli::try_parse_from(["mh", "ssh", "alice@devbox", "--", "-v", "uptime"]).unwrap();
        match cli.command {
            Command::Ssh {
                subcommand,
                device,
                args,
                ..
            } => {
                assert_eq!(subcommand, None);
                assert_eq!(device.as_deref(), Some("alice@devbox"));
                assert_eq!(args, ["-v", "uptime"]);
            }
            other => panic!("expected Command::Ssh, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["mh", "cp", "-r", "--sync", "./src", "box:dst"]).unwrap();
        match cli.command {
            Command::Cp(args) => {
                assert!(args.recursive);
                assert!(args.sync);
                assert_eq!(args.paths, ["./src", "box:dst"]);
            }
            other => panic!("expected Command::Cp, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["mh", "cp", "--ls", "box:/var/log"]).unwrap();
        match cli.command {
            Command::Cp(args) => {
                assert!(args.ls);
                assert_eq!(args.paths, ["box:/var/log"]);
            }
            other => panic!("expected Command::Cp, got {other:?}"),
        }

        for (verb, expected) in [
            ("enable", "Enable"),
            ("disable", "Disable"),
            ("sync", "Sync"),
            ("status", "Status"),
        ] {
            let cli = Cli::try_parse_from(["mh", "ssh-config", verb]).unwrap();
            match cli.command {
                Command::SshConfig { action } => {
                    assert!(format!("{action:?}").starts_with(expected));
                }
                other => panic!("expected Command::SshConfig, got {other:?}"),
            }
        }

        let cli = Cli::try_parse_from(["mh", "proxy", "devbox.mh"]).unwrap();
        match cli.command {
            Command::Proxy {
                grant,
                no_stream_v2,
                host,
                port,
            } => {
                assert!(!grant);
                assert!(!no_stream_v2);
                assert_eq!(host, "devbox.mh");
                assert_eq!(port, 2222);
            }
            other => panic!("expected Command::Proxy, got {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "mh",
            "proxy",
            "--grant",
            "--no-stream-v2",
            "devbox.mh",
            "22",
        ])
        .unwrap();
        match cli.command {
            Command::Proxy {
                grant,
                no_stream_v2,
                host,
                port,
            } => {
                assert!(grant);
                assert!(no_stream_v2);
                assert_eq!(host, "devbox.mh");
                assert_eq!(port, 22);
            }
            other => panic!("expected Command::Proxy, got {other:?}"),
        }

        for retired in ["scp", "sftp", "rdp", "share-ssh", "return-ssh"] {
            assert!(
                Cli::try_parse_from(["mh", retired, "devbox"]).is_err(),
                "`mh {retired}` should be rejected"
            );
        }
    }

    #[test]
    fn shared_ssh_ui_instruction_uses_unified_mh_ssh() {
        let vue = include_str!("../../../ui/src/views/account/DeviceSharesView.vue");
        let marker = r#"data-testid="shared-ssh-command">"#;
        let start = vue.find(marker).expect("shared-ssh-command in Vue view") + marker.len();
        let end = vue[start..].find("</pre>").expect("closing pre") + start;
        let rendered = vue[start..end]
            .replace("{{ sshShare?.id }}", "65f000000000000000000001")
            .trim()
            .to_string();
        assert!(
            !rendered.contains("share-ssh") && !rendered.contains("return-ssh"),
            "shared SSH command must use unified `mh ssh`: {rendered}"
        );
        let tokens: Vec<&str> = rendered.split_whitespace().collect();
        let parsed = Cli::try_parse_from(tokens).expect("rendered UI command must parse");
        match parsed.command {
            Command::Ssh {
                subcommand, device, ..
            } => {
                assert_eq!(subcommand, None);
                assert_eq!(device.as_deref(), Some("65f000000000000000000001"));
            }
            other => panic!("expected Command::Ssh, got {other:?}"),
        }
    }

    #[test]
    fn expose_service_and_why_flags_parse_correctly() {
        let cli = Cli::try_parse_from(["mh", "expose", "3000", "--name", "web"]).unwrap();
        match cli.command {
            Command::Expose(args) => {
                assert_eq!(args.target, "3000");
                assert_eq!(args.name, "web");
                assert_eq!(args.port, None);
                assert_eq!(args.proto, crate::servicecmd::CliServiceProto::Tcp);
                assert!(!args.json);
            }
            other => panic!("expected Expose, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "mh",
            "expose",
            "unix:///var/run/app.sock",
            "--name",
            "sockapp",
            "--port",
            "8080",
            "--proto",
            "udp",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Expose(args) => {
                assert_eq!(args.target, "unix:///var/run/app.sock");
                assert_eq!(args.name, "sockapp");
                assert_eq!(args.port, Some(8080));
                assert_eq!(args.proto, crate::servicecmd::CliServiceProto::Udp);
                assert!(args.json);
            }
            other => panic!("expected Expose, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["mh", "service", "ls", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Service {
                action: crate::servicecmd::ServiceAction::Ls { json: true }
            }
        ));

        let cli = Cli::try_parse_from(["mh", "service", "status", "pg", "--json"]).unwrap();
        match cli.command {
            Command::Service {
                action: crate::servicecmd::ServiceAction::Status { name, json },
            } => {
                assert_eq!(name, "pg");
                assert!(json);
            }
            other => panic!("expected Service::Status, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "mh",
            "service",
            "connect",
            "pg",
            "--listen",
            "127.0.0.1:15432",
        ])
        .unwrap();
        match cli.command {
            Command::Service {
                action: crate::servicecmd::ServiceAction::Connect { name, listen },
            } => {
                assert_eq!(name, "pg");
                assert_eq!(listen.as_deref(), Some("127.0.0.1:15432"));
            }
            other => panic!("expected Service::Connect, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["mh", "service", "rm", "pg", "--json"]).unwrap();
        match cli.command {
            Command::Service {
                action: crate::servicecmd::ServiceAction::Rm { name, json },
            } => {
                assert_eq!(name, "pg");
                assert!(json);
            }
            other => panic!("expected Service::Rm, got {other:?}"),
        }

        // Backward-compatible bare `mh why <peer>` and new capability flags
        let cli = Cli::try_parse_from(["mh", "why", "devbox", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Why {
                ref target,
                ssh: false,
                cp: false,
                service: false,
                rc: false,
                ref fmt,
            } if target == "devbox" && fmt.json
        ));

        for (flag, expect) in [
            ("--ssh", (true, false, false, false)),
            ("--cp", (false, true, false, false)),
            ("--service", (false, false, true, false)),
            ("--rc", (false, false, false, true)),
        ] {
            let cli = Cli::try_parse_from(["mh", "why", "box", flag]).unwrap();
            match cli.command {
                Command::Why {
                    target,
                    ssh,
                    cp,
                    service,
                    rc,
                    ..
                } => {
                    assert_eq!(target, "box");
                    assert_eq!((ssh, cp, service, rc), expect);
                }
                other => panic!("expected Why, got {other:?}"),
            }
        }

        // Capability flags must be mutually exclusive
        for (a, b) in [
            ("--ssh", "--cp"),
            ("--ssh", "--service"),
            ("--cp", "--rc"),
            ("--service", "--rc"),
        ] {
            assert!(
                Cli::try_parse_from(["mh", "why", "box", a, b]).is_err(),
                "{a} and {b} must conflict"
            );
        }
    }

    #[test]
    fn vpn_and_exit_subcommands_parse_correctly() {
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "status"])
                .unwrap()
                .command,
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Status { json: false }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "json"]).unwrap().command,
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Json
            }
        ));
        match Cli::try_parse_from([
            "mh",
            "vpn",
            "on",
            "--mode",
            "rule",
            "--transport",
            "router-mix",
            "--port",
            "7890",
            "--allow-lan",
            "true",
            "--json",
        ])
        .unwrap()
        .command
        {
            Command::Vpn {
                action:
                    crate::vpncmd::VpnAction::On {
                        mode,
                        transport,
                        port,
                        allow_lan,
                        json,
                        ..
                    },
            } => {
                assert_eq!(mode.as_deref(), Some("rule"));
                assert_eq!(transport.as_deref(), Some("router-mix"));
                assert_eq!(port, Some(7890));
                assert_eq!(allow_lan, Some(true));
                assert!(json);
            }
            other => panic!("expected Vpn::On, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "off"]).unwrap().command,
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Off { json: false }
            }
        ));
        match Cli::try_parse_from(["mh", "vpn", "mode", "global"])
            .unwrap()
            .command
        {
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Mode { mode, json: false },
            } => assert_eq!(mode, "global"),
            other => panic!("expected Vpn::Mode, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "vpn", "transport", "proxy"])
            .unwrap()
            .command
        {
            Command::Vpn {
                action:
                    crate::vpncmd::VpnAction::Transport {
                        transport,
                        json: false,
                    },
            } => assert_eq!(transport, "proxy"),
            other => panic!("expected Vpn::Transport, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "groups", "--json"])
                .unwrap()
                .command,
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Groups { json: true }
            }
        ));
        match Cli::try_parse_from(["mh", "vpn", "select", "🚀 节点选择", "🇭🇰 香港"])
            .unwrap()
            .command
        {
            Command::Vpn {
                action:
                    crate::vpncmd::VpnAction::Select {
                        group,
                        target,
                        json: false,
                    },
            } => {
                assert_eq!(group, "🚀 节点选择");
                assert_eq!(target, "🇭🇰 香港");
            }
            other => panic!("expected Vpn::Select, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "vpn", "probe", "💬 OpenAI"])
            .unwrap()
            .command
        {
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Probe { group, json: false },
            } => assert_eq!(group.as_deref(), Some("💬 OpenAI")),
            other => panic!("expected Vpn::Probe, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "probe"]).unwrap().command,
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Probe {
                    group: None,
                    json: false,
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "exit", "status", "--json"])
                .unwrap()
                .command,
            Command::Exit {
                action: crate::vpncmd::ExitAction::Status { json: true }
            }
        ));
    }

    #[test]
    fn devices_access_and_guest_flags_parse_and_conflict_cleanly() {
        // Default: no access filter.
        match Cli::try_parse_from(["mh", "devices"]).unwrap().command {
            Command::Devices {
                access,
                guest,
                shared,
                ..
            } => {
                assert_eq!(access, None);
                assert!(!guest && !shared);
                assert_eq!(resolve_device_access(access, guest, shared), None);
            }
            other => panic!("expected Devices, got {other:?}"),
        }

        // `--guest` shorthand maps to `Some("guest")`.
        match Cli::try_parse_from(["mh", "devices", "--guest"])
            .unwrap()
            .command
        {
            Command::Devices {
                access,
                guest,
                shared,
                ..
            } => {
                assert_eq!(access, None);
                assert!(guest);
                assert!(!shared);
                assert_eq!(
                    resolve_device_access(access, guest, shared).as_deref(),
                    Some("guest")
                );
            }
            other => panic!("expected Devices, got {other:?}"),
        }

        // `--shared` shorthand resolves to `shared`.
        match Cli::try_parse_from(["mh", "devices", "--shared"])
            .unwrap()
            .command
        {
            Command::Devices {
                access,
                guest,
                shared,
                ..
            } => {
                assert_eq!(access, None);
                assert!(!guest);
                assert!(shared);
                assert_eq!(
                    resolve_device_access(access, guest, shared).as_deref(),
                    Some("shared")
                );
            }
            other => panic!("expected Devices, got {other:?}"),
        }

        // Every explicit `--access` value parses and forwards verbatim.
        for (raw, expected) in [
            ("owned", CliDeviceAccess::Owned),
            ("guest", CliDeviceAccess::Guest),
            ("invited", CliDeviceAccess::Invited),
            ("ephemeral", CliDeviceAccess::Ephemeral),
            ("shared", CliDeviceAccess::Shared),
        ] {
            match Cli::try_parse_from(["mh", "devices", "--access", raw])
                .unwrap()
                .command
            {
                Command::Devices {
                    access,
                    guest,
                    shared,
                    ..
                } => {
                    assert_eq!(access, Some(expected));
                    assert!(!guest);
                    assert!(!shared);
                    assert_eq!(
                        resolve_device_access(access, guest, shared).as_deref(),
                        Some(raw)
                    );
                }
                other => panic!("expected Devices, got {other:?}"),
            }
        }

        // Invalid `--access` value is rejected, and `--guest`/`--shared` conflict with `--access` and each other.
        assert!(Cli::try_parse_from(["mh", "devices", "--access", "bogus"]).is_err());
        assert!(Cli::try_parse_from(["mh", "devices", "--guest", "--access", "owned"]).is_err());
        assert!(Cli::try_parse_from(["mh", "devices", "--guest", "--access", "guest"]).is_err());
        assert!(Cli::try_parse_from(["mh", "devices", "--shared", "--access", "shared"]).is_err());
        assert!(Cli::try_parse_from(["mh", "devices", "--shared", "--guest"]).is_err());
    }

    #[test]
    fn ssh_v2_creation_flags_and_all_management_subcommands_parse() {
        // Creation flags before or after target (both bare device and user@device).
        match Cli::try_parse_from([
            "mh",
            "ssh",
            "--name",
            "train",
            "--tag",
            "gpu",
            "--tag",
            "prod",
            "--ttl",
            "forever",
            "--ephemeral",
            "--carrier",
            "quic",
            "alice@gpu-box",
        ])
        .unwrap()
        .command
        {
            Command::Ssh {
                subcommand,
                device,
                name,
                tags,
                ttl,
                ephemeral,
                carrier,
                ..
            } => {
                assert_eq!(subcommand, None);
                assert_eq!(device.as_deref(), Some("alice@gpu-box"));
                assert_eq!(name.as_deref(), Some("train"));
                assert_eq!(tags, vec!["gpu", "prod"]);
                assert_eq!(ttl.as_deref(), Some("forever"));
                assert!(ephemeral);
                assert_eq!(carrier.as_deref(), Some("quic"));
            }
            other => panic!("expected Command::Ssh, got {other:?}"),
        }

        match Cli::try_parse_from([
            "mh",
            "ssh",
            "gpu-box",
            "--name",
            "eval",
            "--tag",
            "ml",
            "--ttl",
            "24h",
            "--carrier",
            "tcp",
            "--",
            "-t",
            "htop",
        ])
        .unwrap()
        .command
        {
            Command::Ssh {
                subcommand,
                device,
                name,
                tags,
                ttl,
                carrier,
                args,
                ..
            } => {
                assert_eq!(subcommand, None);
                assert_eq!(device.as_deref(), Some("gpu-box"));
                assert_eq!(name.as_deref(), Some("eval"));
                assert_eq!(tags, vec!["ml"]);
                assert_eq!(ttl.as_deref(), Some("24h"));
                assert_eq!(carrier.as_deref(), Some("tcp"));
                assert_eq!(args, vec!["-t", "htop"]);
            }
            other => panic!("expected Command::Ssh, got {other:?}"),
        }

        // All 18 SSH v2 management subcommands parse cleanly.
        let cases: Vec<Vec<&str>> = vec![
            vec!["mh", "ssh", "ls", "--host", "box", "--tag", "gpu", "--all", "--local", "--refresh", "--json"],
            vec!["mh", "ssh", "resume", "--last", "--host", "box", "--takeover"],
            vec!["mh", "ssh", "attach", "train", "--watch"],
            vec!["mh", "ssh", "watch", "train"],
            vec!["mh", "ssh", "peek", "train", "--lines", "80"],
            vec!["mh", "ssh", "tail", "train", "-n", "25", "-f"],
            vec!["mh", "ssh", "inspect", "train", "--json"],
            vec!["mh", "ssh", "detach", "train"],
            vec!["mh", "ssh", "rename", "train", "train-v2"],
            vec!["mh", "ssh", "tag", "train", "gpu", "a100"],
            vec!["mh", "ssh", "untag", "train", "gpu"],
            vec!["mh", "ssh", "set-ttl", "train", "7d"],
            vec!["mh", "ssh", "signal", "train", "TERM"],
            vec!["mh", "ssh", "kill", "train", "--force"],
            vec!["mh", "ssh", "delete", "train"],
            vec!["mh", "ssh", "forget", "train"],
            vec!["mh", "ssh", "prune", "--exited", "--stale", "7d", "--dry-run", "-y"],
            vec!["mh", "ssh", "doctor", "box", "--json"],
        ];
        for argv in cases {
            match Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed {argv:?}: {e}")).command {
                Command::Ssh {
                    subcommand: Some(_),
                    device: None,
                    ..
                } => {}
                other => panic!("expected Ssh subcommand for {argv:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn cp_v2_subcommands_and_durable_exec_and_stream_v2_flags_parse() {
        use crate::cpcmd::cp::CpSubcommand;
        use crate::execcmd::ExecSubcommand;

        // `mh cp` subcommands (`ls`, `resume`, `cancel`, `clean`) + positional copy preserved.
        match Cli::try_parse_from(["mh", "cp", "ls", "--all", "--json"])
            .unwrap()
            .command
        {
            Command::Cp(args) => assert_eq!(
                args.subcommand,
                Some(CpSubcommand::Ls {
                    all: true,
                    json: true
                })
            ),
            other => panic!("expected Cp::Ls, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "cp", "resume", "abc123", "--wait-online"])
            .unwrap()
            .command
        {
            Command::Cp(args) => assert_eq!(
                args.subcommand,
                Some(CpSubcommand::Resume {
                    target: "abc123".into(),
                    wait_online: true,
                    json: false,
                })
            ),
            other => panic!("expected Cp::Resume, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "cp", "cancel", "abc123", "--json"])
            .unwrap()
            .command
        {
            Command::Cp(args) => assert_eq!(
                args.subcommand,
                Some(CpSubcommand::Cancel {
                    id: "abc123".into(),
                    json: true,
                })
            ),
            other => panic!("expected Cp::Cancel, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "cp", "clean", "--all", "--max-age-secs", "3600"])
            .unwrap()
            .command
        {
            Command::Cp(args) => assert_eq!(
                args.subcommand,
                Some(CpSubcommand::Clean {
                    all: true,
                    max_age_secs: 3600,
                    json: false,
                })
            ),
            other => panic!("expected Cp::Clean, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "cp", "model.bin", "gpu-box:/data/"])
            .unwrap()
            .command
        {
            Command::Cp(args) => {
                assert_eq!(args.subcommand, None);
                assert_eq!(args.paths, vec!["model.bin", "gpu-box:/data/"]);
            }
            other => panic!("expected positional Cp, got {other:?}"),
        }

        // `mh exec` backward-compatible one-shot + durable subcommands.
        match Cli::try_parse_from(["mh", "exec", "build-box", "--", "uptime"])
            .unwrap()
            .command
        {
            Command::Exec(args) => {
                assert_eq!(args.subcommand, None);
                assert_eq!(args.node.as_deref(), Some("build-box"));
                assert_eq!(args.command, vec!["uptime"]);
            }
            other => panic!("expected positional Exec, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "exec", "logs", "job123", "-f"])
            .unwrap()
            .command
        {
            Command::Exec(args) => assert!(matches!(
                args.subcommand,
                Some(ExecSubcommand::Logs {
                    ref job_id,
                    follow: true,
                    ..
                }) if job_id == "job123"
            )),
            other => panic!("expected Exec::Logs, got {other:?}"),
        }

        // `--no-stream-v2` diagnostic flag on `forward` and `socks5`.
        match Cli::try_parse_from([
            "mh",
            "forward",
            "--agent",
            "507f1f77bcf86cd799439011",
            "--local",
            "5432",
            "--remote",
            "10.0.0.5:5432",
            "--no-stream-v2",
        ])
        .unwrap()
        .command
        {
            Command::Forward { no_stream_v2, .. } => assert!(no_stream_v2),
            other => panic!("expected Forward, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "socks5", "--local", "1080", "--no-stream-v2"])
            .unwrap()
            .command
        {
            Command::Socks5 { no_stream_v2, .. } => assert!(no_stream_v2),
            other => panic!("expected Socks5, got {other:?}"),
        }
    }

    #[test]
    fn parses_router_menu_aliases_and_vpn_menu() {
        use crate::routermenu::RouterMenuAction;
        match Cli::try_parse_from(["mh", "router"]).unwrap().command {
            Command::Router(args) => {
                assert_eq!(args.action, None);
                assert!(!args.json);
            }
            other => panic!("expected Router, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "menu", "--action", "validate", "--json"])
            .unwrap()
            .command
        {
            Command::Router(args) => {
                assert_eq!(args.action, Some(RouterMenuAction::Validate));
                assert!(args.json);
            }
            other => panic!("expected Router via `menu` alias, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "vpn", "menu", "--action", "rollback"])
            .unwrap()
            .command
        {
            Command::Vpn {
                action: crate::vpncmd::VpnAction::Menu(args),
            } => {
                assert_eq!(args.action, Some(RouterMenuAction::Rollback));
            }
            other => panic!("expected Vpn::Menu, got {other:?}"),
        }
        match Cli::try_parse_from(["mh", "router-menu", "--no-color"])
            .unwrap()
            .command
        {
            Command::Router(args) => assert!(args.no_color),
            other => panic!("expected Router via `router-menu` alias, got {other:?}"),
        }
    }

    #[test]
    fn parses_8_0_wol_game_boost_router_drop_clip_forward_and_rejects_dropped_m5_m6() {
        use crate::clipcmd::ClipAction;
        use crate::forward::ForwardSubcommand;
        use crate::routercmd::{LanPolicyAction, RouterSubcommand};
        use crate::vpncmd::{VpnAction, VpnAppRulesAction, VpnGameBoostAction};

        // User-dropped M5 (`vpn auto-switch`) & M6 (`doctor`) MUST NOT exist on CLI.
        assert!(
            Cli::try_parse_from(["mh", "doctor"]).is_err(),
            "`mh doctor` must be removed"
        );
        assert!(
            Cli::try_parse_from(["mh", "vpn", "auto-switch", "list"]).is_err(),
            "`mh vpn auto-switch` must be removed"
        );

        // `mh wol` (server relay + local broadcast).
        match Cli::try_parse_from([
            "mh",
            "wol",
            "gpu-rig",
            "--mac",
            "aa:bb:cc:dd:ee:ff",
            "--broadcast",
            "192.168.31.255",
            "--port",
            "7",
            "--local",
            "--json",
        ])
        .unwrap()
        .command
        {
            Command::Wol(args) => {
                assert_eq!(args.device, "gpu-rig");
                assert_eq!(args.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
                assert_eq!(args.broadcast.as_deref(), Some("192.168.31.255"));
                assert_eq!(args.port, 7);
                assert!(args.local);
                assert!(args.json);
            }
            other => panic!("expected Wol, got {other:?}"),
        }

        // `mh vpn game-boost` (`status`, `enable`, `disable`).
        match Cli::try_parse_from([
            "mh",
            "vpn",
            "game-boost",
            "enable",
            "--preset",
            "cs2",
            "--region",
            "jp",
            "--fec",
            "xor4",
            "--json",
        ])
        .unwrap()
        .command
        {
            Command::Vpn {
                action:
                    VpnAction::GameBoost {
                        action:
                            Some(VpnGameBoostAction::Enable {
                                preset,
                                region,
                                fec,
                                json,
                            }),
                        ..
                    },
            } => {
                assert_eq!(preset.as_deref(), Some("cs2"));
                assert_eq!(region.as_deref(), Some("jp"));
                assert_eq!(fec.as_deref(), Some("xor4"));
                assert!(json);
            }
            other => panic!("expected Vpn::GameBoost::Enable, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "game-boost", "status", "--json"])
                .unwrap()
                .command,
            Command::Vpn {
                action: VpnAction::GameBoost {
                    action: Some(VpnGameBoostAction::Status { json: true }),
                    ..
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "game-boost", "disable"])
                .unwrap()
                .command,
            Command::Vpn {
                action: VpnAction::GameBoost {
                    action: Some(VpnGameBoostAction::Disable { json: false }),
                    ..
                }
            }
        ));

        // `mh router lan-policy` (`list`, `add`, `rm`) & `mh router shellcrash-preview`.
        assert!(matches!(
            Cli::try_parse_from(["mh", "router", "lan-policy", "list", "--json"])
                .unwrap()
                .command,
            Command::Router(args) if matches!(
                args.subcommand,
                Some(RouterSubcommand::LanPolicy {
                    action: Some(LanPolicyAction::List { json: true }),
                    ..
                })
            )
        ));
        match Cli::try_parse_from([
            "mh",
            "router",
            "lan-policy",
            "add",
            "aa:bb:cc:dd:ee:01",
            "game-nat-a",
            "--kind",
            "ps5",
            "--region",
            "jp",
            "--label",
            "PS5",
        ])
        .unwrap()
        .command
        {
            Command::Router(args) => match args.subcommand {
                Some(RouterSubcommand::LanPolicy {
                    action:
                        Some(LanPolicyAction::Add {
                            mac,
                            action,
                            kind,
                            region,
                            label,
                            ..
                        }),
                    ..
                }) => {
                    assert_eq!(mac, "aa:bb:cc:dd:ee:01");
                    assert_eq!(action, "game-nat-a");
                    assert_eq!(kind, "ps5");
                    assert_eq!(region.as_deref(), Some("jp"));
                    assert_eq!(label.as_deref(), Some("PS5"));
                }
                other => panic!("expected LanPolicy::Add, got {other:?}"),
            },
            other => panic!("expected Router, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "router", "lan-policy", "rm", "PS5"])
                .unwrap()
                .command,
            Command::Router(args) if matches!(
                args.subcommand,
                Some(RouterSubcommand::LanPolicy {
                    action: Some(LanPolicyAction::Rm { ref target, json: false }),
                    ..
                }) if target == "PS5"
            )
        ));
        match Cli::try_parse_from([
            "mh",
            "router",
            "shellcrash-preview",
            "--others",
            "/data/ShellCrash/yamls/others.yaml",
            "--rules",
            "/data/ShellCrash/yamls/rules.yaml",
            "--json",
        ])
        .unwrap()
        .command
        {
            Command::Router(args) => match args.subcommand {
                Some(RouterSubcommand::ShellcrashPreview(sc)) => {
                    assert_eq!(
                        sc.others.as_deref(),
                        Some(std::path::Path::new("/data/ShellCrash/yamls/others.yaml"))
                    );
                    assert_eq!(
                        sc.rules.as_deref(),
                        Some(std::path::Path::new("/data/ShellCrash/yamls/rules.yaml"))
                    );
                    assert!(sc.json);
                }
                other => panic!("expected ShellcrashPreview, got {other:?}"),
            },
            other => panic!("expected Router, got {other:?}"),
        }

        match Cli::try_parse_from(["mh", "drop", "macbook", "hello world", "--text", "--wait"])
            .unwrap()
            .command
        {
            Command::Drop(args) => {
                assert_eq!(args.device, "macbook");
                assert_eq!(args.file_or_text, "hello world");
                assert!(args.text);
                assert!(args.wait);
            }
            other => panic!("expected Drop, got {other:?}"),
        }

        assert!(matches!(
            Cli::try_parse_from(["mh", "clip", "push", "hello"])
                .unwrap()
                .command,
            Command::Clip {
                action: ClipAction::Push {
                    ref text,
                    stdin: false,
                    json: false,
                }
            } if text.as_deref() == Some("hello")
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "clip", "push", "--stdin"])
                .unwrap()
                .command,
            Command::Clip {
                action: ClipAction::Push {
                    text: None,
                    stdin: true,
                    json: false,
                }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "clip", "pull", "--id", "clip-1"])
                .unwrap()
                .command,
            Command::Clip {
                action: ClipAction::Pull { ref id, stdout: false, json: false }
            } if id.as_deref() == Some("clip-1")
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "clip", "history", "--json"])
                .unwrap()
                .command,
            Command::Clip {
                action: ClipAction::History { json: true }
            }
        ));

        match Cli::try_parse_from([
            "mh", "forward", "add", "siat63", "8888", "--local", "18888", "--name", "Jupyter",
        ])
        .unwrap()
        .command
        {
            Command::Forward {
                subcommand:
                    Some(ForwardSubcommand::Add {
                        device,
                        remote_port,
                        local,
                        name,
                        ..
                    }),
                ..
            } => {
                assert_eq!(device, "siat63");
                assert_eq!(remote_port, 8888);
                assert_eq!(local, 18888);
                assert_eq!(name.as_deref(), Some("Jupyter"));
            }
            other => panic!("expected Forward::Add, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "forward", "list", "--json"])
                .unwrap()
                .command,
            Command::Forward {
                subcommand: Some(ForwardSubcommand::List { json: true }),
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "forward", "rm", "fwd-1"])
                .unwrap()
                .command,
            Command::Forward {
                subcommand: Some(ForwardSubcommand::Rm { ref id, json: false }),
                ..
            } if id == "fwd-1"
        ));

        assert!(matches!(
            Cli::try_parse_from(["mh", "vpn", "app-rules", "add", "WeChat.exe", "DIRECT"])
                .unwrap()
                .command,
            Command::Vpn {
                action: VpnAction::AppRules {
                    action: Some(VpnAppRulesAction::Add { .. }),
                    ..
                }
            }
        ));

        // Verify zero user-facing v1/v2 labels and zero doctor/auto-switch in 8.0.0 subcommand help outputs.
        use clap::CommandFactory;
        let cmd = Cli::command();
        assert!(cmd.find_subcommand("doctor").is_none());
        let vpn_help = cmd
            .find_subcommand("vpn")
            .unwrap()
            .clone()
            .render_help()
            .to_string()
            .to_ascii_lowercase();
        assert!(
            !vpn_help.contains("auto-switch"),
            "vpn help must not reference dropped auto-switch:\n{vpn_help}"
        );
        for name in ["wol", "drop", "clip", "router", "vpn"] {
            let sub = cmd.find_subcommand(name).unwrap();
            let help = sub.clone().render_help().to_string().to_ascii_lowercase();
            assert!(
                !help.contains("v1") && !help.contains("v2"),
                "subcommand `{name}` help must not expose v1/v2 labels:\n{help}"
            );
        }
    }

    #[test]
    fn agent_style_ssh_grammar_openssh_routing_and_fleet_exec_snippet_parse() {
        use crate::execcmd::ExecSubcommand;
        use crate::fleet_exec::SnippetAction;

        // 1. Bare `mh ssh` parses cleanly to Mission Control (no device, no subcommand).
        match Cli::try_parse_from(["mh", "ssh"]).unwrap().command {
            Command::Ssh {
                subcommand: None,
                device: None,
                explicit_device: None,
                ..
            } => {}
            other => panic!("expected bare Mission Control Ssh, got {other:?}"),
        }

        // 2. Disambiguation for device names colliding with verbs (`--device ls` and `mh ssh new ls`).
        match Cli::try_parse_from(["mh", "ssh", "--device", "ls", "--name", "ops", "--detach", "--no-record", "--title-status", "--cjk-width", "wide"])
            .unwrap()
            .command
        {
            Command::Ssh {
                subcommand: None,
                explicit_device,
                name,
                detach,
                no_record,
                title_status,
                cjk_width,
                ..
            } => {
                assert_eq!(explicit_device.as_deref(), Some("ls"));
                assert_eq!(name.as_deref(), Some("ops"));
                assert!(detach);
                assert!(no_record);
                assert!(title_status);
                assert_eq!(cjk_width, crate::ui_kit::width::CjkWidthMode::Wide);
            }
            other => panic!("expected explicit --device disambiguation, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "new", "ls", "--no-notify"])
                .unwrap()
                .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::New { ref device, no_notify: true, .. }),
                ..
            } if device == "ls"
        ));

        // 3. `-r`/`--resume`, `-c`/`--continue`, and `--new` are strictly mutually exclusive.
        assert!(Cli::try_parse_from(["mh", "ssh", "gpu-box", "-r", "-c"]).is_err());
        assert!(Cli::try_parse_from(["mh", "ssh", "gpu-box", "--resume", "--continue"]).is_err());
        assert!(Cli::try_parse_from(["mh", "ssh", "gpu-box", "-r", "--new"]).is_err());
        assert!(Cli::try_parse_from(["mh", "ssh", "gpu-box", "-c", "--new"]).is_err());
        assert!(Cli::try_parse_from(["mh", "ssh", "gpu-box", "--notify", "--no-notify"]).is_err());

        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "alice@gpu-box", "-c"]).unwrap().command,
            Command::Ssh {
                device: Some(ref d),
                continue_latest: true,
                ..
            } if d == "alice@gpu-box"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "gpu-box", "-r"]).unwrap().command,
            Command::Ssh {
                device: Some(ref d),
                resume: Some(ref r),
                ..
            } if d == "gpu-box" && r.is_empty()
        ));

        // 4. Non-interactive OpenSSH routing preserved verbatim (`cmd`, `-J/-W/-N/-X/-o`, ProxyCommand).
        let openshh_cases: Vec<Vec<&str>> = vec![
            vec!["mh", "ssh", "box-b", "uptime"],
            vec!["mh", "ssh", "box-b", "tar", "x"],
            vec!["mh", "ssh", "box-b", "-J", "jump-host"],
            vec!["mh", "ssh", "box-b", "-W", "10.0.0.2:22"],
            vec!["mh", "ssh", "box-b", "-N"],
            vec!["mh", "ssh", "box-b", "-X"],
            vec!["mh", "ssh", "box-b", "-o", "BatchMode=yes"],
        ];
        for argv in openshh_cases {
            match Cli::try_parse_from(&argv)
                .unwrap_or_else(|e| panic!("failed OpenSSH parse {argv:?}: {e}"))
                .command
            {
                Command::Ssh {
                    subcommand: None,
                    device: Some(dev),
                    args,
                    ..
                } => {
                    assert_eq!(dev, "box-b");
                    let parsed = crate::sshcmd::parse_ssh_target(&dev).unwrap();
                    assert!(
                        crate::sshcmd::should_use_builtin_durable_route(&parsed, &args, false, true)
                            .is_none(),
                        "OpenSSH route MUST stay preserved for {argv:?} (parsed args={args:?})"
                    );
                }
                other => panic!("expected positional OpenSSH Ssh for {argv:?}, got {other:?}"),
            }
        }
        // Piped stdin (`stdin_is_tty = false`) MUST always route to lossless OpenSSH!
        let target_b = crate::sshcmd::parse_ssh_target("box-b").unwrap();
        assert!(
            crate::sshcmd::should_use_builtin_durable_route(&target_b, &[], false, false).is_none()
        );
        // ProxyCommand stays untouched.
        assert!(matches!(
            Cli::try_parse_from(["mh", "proxy", "box-b", "2222"]).unwrap().command,
            Command::Proxy { ref host, port: 2222, .. } if host == "box-b"
        ));

        // 5. New SSH subcommands: `_handoff`, `replay`, `search`, `pin`, `ls --tree --wide`, `attach --steal/--handoff`.
        let hid = uuid::Uuid::new_v4();
        let hid_str = hid.to_string();
        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "_handoff", "--id", &hid_str, "--json"])
                .unwrap()
                .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::Handoff { id, json: true }),
                ..
            } if id == hid
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mh", "ssh", "replay", "train", "--at", "01:30", "--text", "--export", "out.cast"
            ])
            .unwrap()
            .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::Replay {
                    ref reference,
                    at: Some(ref at),
                    text: true,
                    export: Some(_),
                    ..
                }),
                ..
            } if reference == "train" && at == "01:30"
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mh", "ssh", "search", "CUDA error", "--deep", "--device", "gpu-box", "--since", "7d", "--json"
            ])
            .unwrap()
            .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::Search {
                    ref query,
                    deep: true,
                    device: Some(ref d),
                    since: Some(ref s),
                    json: true,
                    ..
                }),
                ..
            } if query == "CUDA error" && d == "gpu-box" && s == "7d"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "pin", "train", "--json"])
                .unwrap()
                .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::Pin { ref reference, unpin: false, json: true }),
                ..
            } if reference == "train"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "ssh", "ls", "--tree", "--wide", "--device", "gpu-box", "--state", "attached"])
                .unwrap()
                .command,
            Command::Ssh {
                subcommand: Some(SshSubcommand::Ls { tree: true, wide: true, .. }),
                ..
            }
        ));
        assert!(Cli::try_parse_from(["mh", "ssh", "attach", "train", "--steal", "--handoff"]).is_err());

        // 6. Buildx-style `mh exec` & `mh snippet` grammar.
        match Cli::try_parse_from([
            "mh",
            "exec",
            "@prod",
            "--snippet",
            "restart-svc",
            "--param",
            "service=api",
            "--secret-param",
            "token=topsecret",
            "--parallel",
            "4",
            "--timeout",
            "120",
            "--fail-fast",
            "--failed-only",
            "--json",
        ])
        .unwrap()
        .command
        {
            Command::Exec(args) => {
                assert_eq!(args.node.as_deref(), Some("@prod"));
                assert_eq!(args.snippet.as_deref(), Some("restart-svc"));
                assert_eq!(args.params, vec!["service=api"]);
                assert_eq!(args.secret_params, vec!["token=topsecret"]);
                assert_eq!(args.parallel, 4);
                assert_eq!(args.timeout, Some(120));
                assert!(args.fail_fast);
                assert!(args.failed_only);
                assert!(args.json);
            }
            other => panic!("expected Fleet Exec, got {other:?}"),
        }
        assert!(matches!(
            Cli::try_parse_from(["mh", "exec", "show", "job-1", "--failed-only", "--json"])
                .unwrap()
                .command,
            Command::Exec(args) if matches!(
                args.subcommand,
                Some(ExecSubcommand::Show { ref job_id, failed_only: true, json: true, .. })
                if job_id == "job-1"
            )
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mh", "exec", "rerun", "job-1", "--failed", "--include-unknown", "--force"
            ])
            .unwrap()
            .command,
            Command::Exec(args) if matches!(
                args.subcommand,
                Some(ExecSubcommand::Rerun {
                    ref job_id,
                    failed: true,
                    include_unknown: true,
                    force: true,
                    ..
                }) if job_id == "job-1"
            )
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "snippet", "ls", "--json"]).unwrap().command,
            Command::Snippet(args) if args.action == SnippetAction::Ls { json: true }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mh", "snippet", "add", "disk-check", "--mode", "argv", "--program", "df", "--arg", "-h"
            ])
            .unwrap()
            .command,
            Command::Snippet(args) if matches!(args.action, SnippetAction::Add { ref name, .. } if name == "disk-check")
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "mh", "snippet", "run", "disk-check", "--all", "--param", "dir=/data", "--secret-param", "k=v"
            ])
            .unwrap()
            .command,
            Command::Snippet(args) if matches!(args.action, SnippetAction::Run { ref reference, all: true, .. } if reference == "disk-check")
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "snippet", "show", "disk-check"]).unwrap().command,
            Command::Snippet(args) if matches!(args.action, SnippetAction::Show { ref reference, .. } if reference == "disk-check")
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "snippet", "rm", "disk-check"]).unwrap().command,
            Command::Snippet(args) if matches!(args.action, SnippetAction::Rm { ref reference, .. } if reference == "disk-check")
        ));

        // 7. `mh devices` default own + `--all` / `--scope own|all|others|guests` / `--owner`.
        assert!(matches!(
            Cli::try_parse_from(["mh", "devices"]).unwrap().command,
            Command::Devices {
                all: false,
                scope: None,
                owner: None,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "devices", "--all"]).unwrap().command,
            Command::Devices {
                all: true,
                scope: None,
                owner: None,
                ..
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "devices", "--scope", "others", "--owner", "alice"])
                .unwrap()
                .command,
            Command::Devices {
                all: false,
                scope: Some(CliDeviceScope::Others),
                owner: Some(ref o),
                ..
            } if o == "alice"
        ));
        assert!(matches!(
            Cli::try_parse_from(["mh", "devices", "--scope", "guests"])
                .unwrap()
                .command,
            Command::Devices {
                all: false,
                scope: Some(CliDeviceScope::Guests),
                ..
            }
        ));
        assert!(
            Cli::try_parse_from(["mh", "devices", "--all", "--scope", "own"]).is_err(),
            "--all must conflict with --scope"
        );
    }
}
