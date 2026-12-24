// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh expose` & `mh service` — org-internal service exposure, discovery,
//! status inspection, and local TCP forwarding (`mh service connect`).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Args, Subcommand};
use tokio::net::{TcpListener, TcpStream};
use tunnel_core::localapi::{
    self, DEFAULT_PUBLIC_INGRESS_RATE_LIMIT_RPM, PublicIngressExposeParams,
    PublicIngressExposedInfo, ServiceExposeParams, ServiceExposedInfo, ServiceStatusInfo,
    ServiceView, ServiceTargetWire,
};

use crate::localclient::daemon_err;

/// Default bounded retry policy for transient 5xx / timeout / LocalAPI errors
/// during `mh service connect`.
const CONNECT_RETRY_MAX_ATTEMPTS: u32 = 6;
const CONNECT_RETRY_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const CONNECT_RETRY_MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Proactive scoped lease TTL before triggering a background refresh.
const SERVICE_LEASE_TTL: Duration = Duration::from_secs(30);
/// Maximum stale-lease grace window when the central API is suffering a
/// transient 5xx / timeout outage while the local overlay path stays healthy.
const SERVICE_LEASE_STALE_GRACE: Duration = Duration::from_secs(120);
/// Proactive background refresh cadence (also refreshes dynamic `socks5_port`).
const SERVICE_LEASE_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Bounded exponential-backoff + jitter policy for resilient `mh service connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectRetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// Upper bound of additive jitter as a percentage (`0..=50`) of the
    /// computed exponential delay.
    pub jitter_pct: u32,
}

impl Default for ConnectRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: CONNECT_RETRY_MAX_ATTEMPTS,
            initial_backoff: CONNECT_RETRY_INITIAL_BACKOFF,
            max_backoff: CONNECT_RETRY_MAX_BACKOFF,
            jitter_pct: 25,
        }
    }
}

impl ConnectRetryPolicy {
    /// Compute deterministic jittered delay for 1-based failed `attempt`.
    pub fn delay_for_attempt(&self, attempt: u32, jitter_seed: u64) -> Duration {
        let shift = attempt.saturating_sub(1).min(16);
        let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let base = self
            .initial_backoff
            .saturating_mul(mult)
            .min(self.max_backoff);
        let base_ms = base.as_millis() as u64;
        if base_ms == 0 || self.jitter_pct == 0 {
            return base;
        }
        let max_jitter = (base_ms.saturating_mul(u64::from(self.jitter_pct.min(50)))) / 100;
        if max_jitter == 0 {
            return base;
        }
        // Deterministic LCG mixing attempt + seed so tests stay reproducible.
        let mixed = jitter_seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(u64::from(attempt).wrapping_mul(1442695040888963407));
        let jitter_ms = mixed % (max_jitter + 1);
        Duration::from_millis(base_ms.saturating_add(jitter_ms)).min(self.max_backoff)
    }
}

/// Classify whether a service lookup / verification error is transient (5xx,
/// rate-limit, timeout, transport blip) vs permanent (404/removed, 401/403,
/// service identity or VIP change).
pub fn is_transient_service_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    // Fail-closed permanent signals never retry.
    if lower.contains("identity changed")
        || lower.contains("endpoint changed")
        || lower.contains("replacement service")
        || lower.contains("not found")
        || lower.contains("404")
        || lower.contains("removed")
        || lower.contains("revoked")
        || lower.contains("forbidden")
        || lower.contains("403")
        || lower.contains("unauthorized")
        || lower.contains("401")
        || lower.contains("temporary guest")
    {
        return false;
    }
    lower.contains("500")
        || lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
        || lower.contains("5xx")
        || lower.contains("bad gateway")
        || lower.contains("service unavailable")
        || lower.contains("gateway timeout")
        || lower.contains("internal server error")
        || lower.contains("429")
        || lower.contains("too many requests")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("connection refused")
        || lower.contains("temporarily unavailable")
        || lower.contains("reconnecting")
        || lower.contains("daemon")
}

/// Execute `op` with bounded exponential backoff + jitter on transient errors.
async fn retry_transient_async<T, Op, Fut, OnRetry>(
    policy: ConnectRetryPolicy,
    jitter_seed: u64,
    mut op: Op,
    mut on_retry: OnRetry,
) -> Result<T>
where
    Op: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
    OnRetry: FnMut(u32, u32, Duration, &anyhow::Error),
{
    let max_attempts = policy.max_attempts.max(1);
    let mut attempt = 1u32;
    loop {
        match op(attempt).await {
            Ok(val) => return Ok(val),
            Err(err) => {
                let msg = format!("{err:#}");
                if attempt >= max_attempts || !is_transient_service_error(&msg) {
                    return Err(err);
                }
                let delay = policy.delay_for_attempt(attempt, jitter_seed);
                on_retry(attempt, max_attempts, delay, &err);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                attempt += 1;
            }
        }
    }
}

/// Transport protocol for an exposed service (`tcp` or `udp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum CliServiceProto {
    #[default]
    Tcp,
    Udp,
}

impl CliServiceProto {
    pub fn as_str(self) -> &'static str {
        match self {
            CliServiceProto::Tcp => "tcp",
            CliServiceProto::Udp => "udp",
        }
    }
}

/// Access gate mode for `mh expose --public`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum CliPublicAccessMode {
    Public,
    Password,
    Account,
}

impl CliPublicAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CliPublicAccessMode::Public => "public",
            CliPublicAccessMode::Password => "password",
            CliPublicAccessMode::Account => "account",
        }
    }
}

/// Upstream scheme used by the forwarding edge when dialing the service VIP for `mh expose --public`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum CliUpstreamScheme {
    #[default]
    Http,
    Https,
    #[value(alias = "https-insecure")]
    HttpsInsecure,
}

impl CliUpstreamScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            CliUpstreamScheme::Http => "http",
            CliUpstreamScheme::Https => "https",
            CliUpstreamScheme::HttpsInsecure => "https_insecure",
        }
    }
}

/// Arguments for `mh expose <TARGET> --name <NAME> [--port <LISTEN_PORT>] [--proto tcp|udp] [--public ...] [--json]`.
#[derive(Debug, Args)]
pub struct ExposeArgs {
    /// Target to expose:
    /// - `<PORT>`, `:<PORT>`, `127.0.0.1:<PORT>`, `localhost:<PORT>` -> loopback
    /// - `unix:///path/to.sock` or `unix:/path/to.sock` -> unix_socket (requires `--port`)
    /// - `<LAN_HOST_OR_IP>:<PORT>` or `[<IPV6>]:<PORT>` -> LAN backend
    #[arg(value_name = "TARGET")]
    pub target: String,
    /// Service name (becomes `<name>.svc.<magic_domain>`).
    #[arg(long)]
    pub name: String,
    /// Mesh-facing listen port on the service VIP (defaults to target port; required for `unix://`).
    #[arg(long = "port", value_name = "LISTEN_PORT")]
    pub port: Option<u16>,
    /// Service transport protocol (`tcp` or `udp`).
    #[arg(long, value_enum, default_value_t = CliServiceProto::Tcp)]
    pub proto: CliServiceProto,
    /// Expose publicly via edge-forwarded HTTPS ingress (`https://<base>/s/<slug>/`).
    #[arg(long)]
    pub public: bool,
    /// Public URL path slug (defaults to `--name` when `--public` is passed).
    #[arg(long, value_name = "SLUG")]
    pub slug: Option<String>,
    /// Optional custom domain FQDN for `--public` (e.g. `jupyter.example.com`).
    #[arg(long, value_name = "FQDN")]
    pub domain: Option<String>,
    /// Optional forwarding edge node name or agent ID for `--public`.
    #[arg(long, value_name = "EDGE_NAME_OR_ID")]
    pub edge: Option<String>,
    /// Access gate for `--public` (`public`, `password`, or `account`; defaults to `password` if `--password` is set, otherwise `public`).
    #[arg(long, value_enum, value_name = "MODE")]
    pub access: Option<CliPublicAccessMode>,
    /// Passphrase for `--public` password gate (auto-selects `--access password` when `--access` is omitted).
    #[arg(long, value_name = "SECRET")]
    pub password: Option<String>,
    /// Upstream scheme dialed by the forwarding edge (`http`, `https`, or `https_insecure`).
    #[arg(long = "upstream-scheme", value_enum, default_value_t = CliUpstreamScheme::Http)]
    pub upstream_scheme: CliUpstreamScheme,
    /// Keep the `/meshharbor/s/<slug>` path prefix when forwarding to the upstream backend.
    #[arg(long = "no-strip-prefix")]
    pub no_strip_prefix: bool,
    /// Restrict `--public` access to one or more client IP/CIDR ranges (repeatable).
    #[arg(long = "allow-ip", value_name = "CIDR")]
    pub allow_ip: Vec<String>,
    /// Auto-expire the `--public` route after a human duration (e.g. `1h`, `24h`, `7d`, `30d`, `3600s`).
    #[arg(long, value_name = "DURATION")]
    pub expires: Option<String>,
    /// Emit raw JSON instead of a human-readable summary.
    #[arg(long)]
    pub json: bool,
}

/// Subcommands under `mh service`.
#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// List published org services visible to this device.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Inspect one published service's VIP, FQDN, and gateway endpoints.
    Status {
        /// Service name, FQDN, or service id.
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Open a local TCP forwarder for a published TCP service (for devices without OS TUN/MagicDNS).
    Connect {
        /// Service name, FQDN, or service id.
        name: String,
        /// Local listen address (e.g. `127.0.0.1:5432` or `5432`). Defaults to `127.0.0.1:<service_port>` when available.
        #[arg(long, value_name = "127.0.0.1:PORT")]
        listen: Option<String>,
    },
    /// Unpublish a service and release its VIP.
    Rm {
        /// Service name to remove.
        name: String,
        #[arg(long)]
        json: bool,
    },
}

/// Parsed backend target ready for [`ServiceExposeParams`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExposeTarget {
    pub target_kind: &'static str,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub target_path: Option<String>,
    pub listen_port: u16,
}

/// Parse `<TARGET>` and optional `--port <LISTEN_PORT>` for `mh expose`.
pub fn parse_expose_target(raw: &str, listen_port: Option<u16>) -> Result<ParsedExposeTarget> {
    parse_expose_target_for_proto(raw, listen_port, CliServiceProto::Tcp)
}

/// Parse `<TARGET>`, optional `--port <LISTEN_PORT>`, and `--proto <tcp|udp>` for `mh expose`.
pub fn parse_expose_target_for_proto(
    raw: &str,
    listen_port: Option<u16>,
    proto: CliServiceProto,
) -> Result<ParsedExposeTarget> {
    if listen_port == Some(0) {
        bail!("--port must be between 1 and 65535");
    }
    let s = raw.trim();
    if s.is_empty() {
        bail!("target cannot be empty");
    }
    if s.chars().any(char::is_control) {
        bail!("target {raw:?} contains invalid control characters");
    }

    if let Some(path) = s.strip_prefix("unix://").or_else(|| s.strip_prefix("unix:")) {
        if proto == CliServiceProto::Udp {
            bail!("UDP services cannot target a unix_socket backend (use --proto tcp)");
        }
        let trimmed = path.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            bail!("invalid unix_socket target {raw:?}: socket path cannot be empty");
        }
        let lp = listen_port.ok_or_else(|| {
            anyhow!("unix_socket target {raw:?} requires --port <LISTEN_PORT>")
        })?;
        return Ok(ParsedExposeTarget {
            target_kind: "unix_socket",
            target_host: None,
            target_port: None,
            target_path: Some(trimmed.to_string()),
            listen_port: lp,
        });
    }

    if s.starts_with('[') {
        let Some(close_idx) = s.find(']') else {
            bail!("invalid IPv6 target {raw:?}: expected [<ipv6>]:<port>");
        };
        let ip_str = &s[1..close_idx];
        let rest = &s[close_idx + 1..];
        let Some(port_str) = rest.strip_prefix(':') else {
            bail!("invalid IPv6 target {raw:?}: expected [<ipv6>]:<port>");
        };
        let ip: Ipv6Addr = ip_str
            .parse()
            .with_context(|| format!("invalid IPv6 address in target {raw:?}"))?;
        let port = parse_nonzero_port(port_str, raw)?;
        if ip.is_unspecified() {
            bail!("cannot expose unspecified IPv6 address [::]; use [::1] or a specific address");
        }
        if ip.is_loopback() {
            return Ok(ParsedExposeTarget {
                target_kind: "loopback",
                target_host: Some(ip.to_string()),
                target_port: Some(port),
                target_path: None,
                listen_port: listen_port.unwrap_or(port),
            });
        }
        return Ok(ParsedExposeTarget {
            target_kind: "lan",
            target_host: Some(ip.to_string()),
            target_port: Some(port),
            target_path: None,
            listen_port: listen_port.unwrap_or(port),
        });
    }

    if let Some(port_str) = s.strip_prefix(':') {
        if port_str.contains(':') {
            bail!("invalid target {raw:?}: expected :<PORT> or [<ipv6>]:<port>");
        }
        let port = parse_nonzero_port(port_str, raw)?;
        return Ok(ParsedExposeTarget {
            target_kind: "loopback",
            target_host: None,
            target_port: Some(port),
            target_path: None,
            listen_port: listen_port.unwrap_or(port),
        });
    }

    if !s.contains(':') {
        let port = s.parse::<u16>().map_err(|_| {
            anyhow!(
                "invalid target {raw:?}: expected <PORT>, :<PORT>, <HOST>:<PORT>, [ipv6]:<PORT>, or unix://<PATH>"
            )
        })?;
        if port == 0 {
            bail!("target port in {raw:?} must be between 1 and 65535");
        }
        return Ok(ParsedExposeTarget {
            target_kind: "loopback",
            target_host: None,
            target_port: Some(port),
            target_path: None,
            listen_port: listen_port.unwrap_or(port),
        });
    }

    let (host_raw, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid target {raw:?}"))?;
    if host_raw.contains(':') {
        bail!("IPv6 targets must be bracketed as [<ipv6>]:<port>: {raw:?}");
    }
    let host = host_raw.trim();
    if host.is_empty()
        || host.chars().any(char::is_whitespace)
        || host.contains(['/', '?', '#', '@', '\\'])
    {
        bail!("invalid host in target {raw:?}");
    }
    let port = parse_nonzero_port(port_str, raw)?;

    if host.eq_ignore_ascii_case("localhost") {
        return Ok(ParsedExposeTarget {
            target_kind: "loopback",
            target_host: None,
            target_port: Some(port),
            target_path: None,
            listen_port: listen_port.unwrap_or(port),
        });
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>()
        && ip.is_loopback()
    {
        return Ok(ParsedExposeTarget {
            target_kind: "loopback",
            target_host: Some(ip.to_string()),
            target_port: Some(port),
            target_path: None,
            listen_port: listen_port.unwrap_or(port),
        });
    }
    if host
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified())
    {
        bail!("cannot expose unspecified address {host:?}; use 127.0.0.1 or a LAN host");
    }

    Ok(ParsedExposeTarget {
        target_kind: "lan",
        target_host: Some(host.to_string()),
        target_port: Some(port),
        target_path: None,
        listen_port: listen_port.unwrap_or(port),
    })
}

fn parse_nonzero_port(port_str: &str, whole_input: &str) -> Result<u16> {
    let p_str = port_str.trim();
    if p_str.is_empty() {
        bail!("missing port in target {whole_input:?}");
    }
    let port = p_str
        .parse::<u16>()
        .with_context(|| format!("invalid port in target {whole_input:?}"))?;
    if port == 0 {
        bail!("port in {whole_input:?} must be between 1 and 65535");
    }
    Ok(port)
}

fn validate_service_name(raw: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        bail!("service --name cannot be empty");
    }
    if name.chars().any(char::is_whitespace)
        || name.chars().any(char::is_control)
        || name.contains(['/', '\\', '?', '#', '@'])
    {
        bail!("invalid service name {raw:?}");
    }
    Ok(name.to_string())
}

/// Parse `--listen` for `mh service connect` (`127.0.0.1:5432`, `[::1]:5432`, `:5432`, or `5432`).
pub fn parse_listen_addr(raw: &str) -> Result<SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("--listen cannot be empty");
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let port_str = s.strip_prefix(':').unwrap_or(s);
    if !port_str.is_empty() && port_str.bytes().all(|b| b.is_ascii_digit()) {
        let port = port_str
            .parse::<u16>()
            .with_context(|| format!("invalid port in --listen {raw:?}"))?;
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    bail!("invalid --listen address {raw:?}: expected <IP>:<PORT>, :<PORT>, or <PORT>");
}

/// Parse a human-friendly `--expires` duration (`3600s`, `15m`, `1h`, `24h`, `7d`, `30d`, `2w`)
/// into seconds.
pub fn parse_expires_duration(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("--expires duration cannot be empty");
    }
    let unit = s.chars().last().unwrap();
    if !unit.is_ascii_alphabetic() {
        bail!(
            "invalid --expires duration {raw:?}: expected a positive integer followed by s, m, h, d, or w (e.g. 1h, 24h, 7d, 30d, 3600s)"
        );
    }
    let num_str = &s[..s.len() - unit.len_utf8()];
    if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "invalid --expires duration {raw:?}: expected a positive integer followed by s, m, h, d, or w"
        );
    }
    let value = num_str
        .parse::<u64>()
        .with_context(|| format!("invalid --expires duration {raw:?}"))?;
    if value == 0 {
        bail!("--expires duration {raw:?} must be greater than zero");
    }
    let mult: u64 = match unit.to_ascii_lowercase() {
        's' => 1,
        'm' => 60,
        'h' => 3_600,
        'd' => 86_400,
        'w' => 604_800,
        _ => bail!(
            "unsupported --expires unit in {raw:?}: expected s, m, h, d, or w (e.g. 1h, 24h, 7d, 30d, 3600s)"
        ),
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| anyhow!("--expires duration {raw:?} overflows maximum supported duration"))
}

fn parsed_target_to_wire(parsed: &ParsedExposeTarget) -> Result<ServiceTargetWire> {
    match parsed.target_kind {
        "loopback" => Ok(ServiceTargetWire::Loopback {
            port: parsed.target_port.unwrap_or(parsed.listen_port),
            bind_ip: parsed.target_host.clone(),
        }),
        "unix_socket" => Ok(ServiceTargetWire::UnixSocket {
            path: parsed
                .target_path
                .clone()
                .ok_or_else(|| anyhow!("missing unix_socket path"))?,
        }),
        "lan" => Ok(ServiceTargetWire::Lan {
            host: parsed
                .target_host
                .clone()
                .ok_or_else(|| anyhow!("missing LAN target host"))?,
            port: parsed.target_port.unwrap_or(parsed.listen_port),
        }),
        other => bail!("unsupported target kind {other:?}"),
    }
}

fn validate_private_expose_args(args: &ExposeArgs) -> Result<()> {
    if args.slug.is_some()
        || args.domain.is_some()
        || args.edge.is_some()
        || args.access.is_some()
        || args.password.is_some()
        || args.upstream_scheme != CliUpstreamScheme::Http
        || args.no_strip_prefix
        || !args.allow_ip.is_empty()
        || args.expires.is_some()
    {
        bail!(
            "--slug, --domain, --edge, --access, --password, --upstream-scheme, --no-strip-prefix, --allow-ip, and --expires require --public"
        );
    }
    Ok(())
}

/// Validate and build [`PublicIngressExposeParams`] from `mh expose --public` CLI flags.
pub fn build_public_ingress_expose_params(
    args: &ExposeArgs,
) -> Result<(PublicIngressExposeParams, ParsedExposeTarget)> {
    if args.proto == CliServiceProto::Udp {
        bail!(
            "--public cannot be used with --proto udp (Public Ingress only supports HTTP/HTTPS/WS/SSE over TCP)"
        );
    }
    let name = validate_service_name(&args.name)?;
    let parsed = parse_expose_target_for_proto(&args.target, args.port, args.proto)?;
    let target = parsed_target_to_wire(&parsed)?;

    let slug = match args.slug.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("--slug cannot be empty");
            }
            if trimmed.chars().any(char::is_whitespace)
                || trimmed.chars().any(char::is_control)
                || trimmed.contains(['/', '\\', '?', '#', '@'])
            {
                bail!("invalid --slug {raw:?}");
            }
            trimmed.to_string()
        }
        None => name.clone(),
    };

    let custom_domain = match args.domain.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("--domain cannot be empty");
            }
            if trimmed.contains("://")
                || trimmed.contains(['/', '\\', '?', '#', '@'])
                || trimmed.chars().any(char::is_whitespace)
                || trimmed.chars().any(char::is_control)
            {
                bail!("invalid --domain {raw:?}: expected a bare FQDN like app.example.com");
            }
            Some(trimmed.to_ascii_lowercase())
        }
        None => None,
    };

    let edge = match args.edge.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                bail!("invalid --edge {raw:?}");
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    if let Some(ref pw) = args.password
        && pw.is_empty()
    {
        bail!("--password cannot be empty");
    }

    let (access_mode, password) = match (args.access, args.password.clone()) {
        (None, None) => (CliPublicAccessMode::Public, None),
        (None, Some(pw)) => (CliPublicAccessMode::Password, Some(pw)),
        (Some(CliPublicAccessMode::Public), None) => (CliPublicAccessMode::Public, None),
        (Some(CliPublicAccessMode::Public), Some(_)) => {
            bail!(
                "--password cannot be combined with --access public (omit --access or pass --access password)"
            );
        }
        (Some(CliPublicAccessMode::Password), Some(pw)) => (CliPublicAccessMode::Password, Some(pw)),
        (Some(CliPublicAccessMode::Password), None) => {
            bail!("--access password requires --password <SECRET>");
        }
        (Some(CliPublicAccessMode::Account), None) => (CliPublicAccessMode::Account, None),
        (Some(CliPublicAccessMode::Account), Some(_)) => {
            bail!("--password cannot be combined with --access account");
        }
    };

    let mut ip_allowlist = Vec::with_capacity(args.allow_ip.len());
    for raw in &args.allow_ip {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.chars().any(char::is_whitespace)
            || trimmed.chars().any(char::is_control)
        {
            bail!("invalid --allow-ip entry {raw:?}");
        }
        ip_allowlist.push(trimmed.to_string());
    }

    let expires_in_secs = args
        .expires
        .as_deref()
        .map(parse_expires_duration)
        .transpose()?;

    Ok((
        PublicIngressExposeParams {
            service_name: name.clone(),
            display_name: name,
            slug,
            custom_domain,
            target,
            listen_port: parsed.listen_port,
            edge,
            upstream_scheme: args.upstream_scheme.as_str().to_string(),
            strip_prefix: !args.no_strip_prefix,
            access_mode: access_mode.as_str().to_string(),
            password,
            ip_allowlist,
            rate_limit_rpm: DEFAULT_PUBLIC_INGRESS_RATE_LIMIT_RPM,
            expires_in_secs,
        },
        parsed,
    ))
}

/// Execute `mh expose`.
pub async fn run_expose(args: ExposeArgs) -> Result<()> {
    if args.public {
        let (params, parsed) = build_public_ingress_expose_params(&args)?;
        let mut client = localapi::connect().await.map_err(daemon_err)?;
        let info = client
            .public_ingress_expose(params)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if args.json {
            println!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            print!("{}", format_public_expose_summary(&info, &parsed));
        }
        return Ok(());
    }

    validate_private_expose_args(&args)?;
    let name = validate_service_name(&args.name)?;
    let parsed = parse_expose_target_for_proto(&args.target, args.port, args.proto)?;
    let mut client = localapi::connect().await.map_err(daemon_err)?;
    let info = client
        .service_expose(ServiceExposeParams {
            name,
            proto: args.proto.as_str().to_string(),
            listen_port: parsed.listen_port,
            target_kind: parsed.target_kind.to_string(),
            target_host: parsed.target_host.clone(),
            target_port: parsed.target_port,
            target_path: parsed.target_path.clone(),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&info)?);
    } else {
        print!("{}", format_expose_summary(&info, &parsed));
    }
    Ok(())
}

/// Execute `mh service <ACTION>`.
pub async fn run_service(action: ServiceAction) -> Result<()> {
    match action {
        ServiceAction::Ls { json } => {
            let mut client = localapi::connect().await.map_err(daemon_err)?;
            let list = client.service_list().await.map_err(|e| anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                print!("{}", format_services_table(&list.services, list.cached));
            }
            Ok(())
        }
        ServiceAction::Status { name, json } => {
            let svc_name = validate_service_name(&name)?;
            let mut client = localapi::connect().await.map_err(daemon_err)?;
            let status = client
                .service_status(&svc_name)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print!("{}", format_service_status(&status));
            }
            Ok(())
        }
        ServiceAction::Connect { name, listen } => run_connect(&name, listen.as_deref()).await,
        ServiceAction::Rm { name, json } => {
            let svc_name = validate_service_name(&name)?;
            let mut client = localapi::connect().await.map_err(daemon_err)?;
            let res = client
                .service_remove(&svc_name)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.removed {
                println!("service removed: {} (VIP released)", res.name);
            } else {
                println!("service not found: {}", res.name);
            }
            Ok(())
        }
    }
}

async fn run_connect(name: &str, listen: Option<&str>) -> Result<()> {
    let needle = name.trim();
    if needle.is_empty() {
        bail!("service name cannot be empty");
    }
    let policy = ConnectRetryPolicy::default();
    let jitter_seed = needle
        .bytes()
        .fold(0x9e37_79b9_7f4a_7c15u64, |acc, b| acc.rotate_left(7) ^ u64::from(b));

    let (client, status, svc) = retry_transient_async(
        policy,
        jitter_seed,
        |_attempt| async {
            let mut client = localapi::connect().await.map_err(daemon_err)?;
            let status = client.status().await.map_err(daemon_err)?;

            let is_guest = status.is_guest
                || status.personal_enrolled == Some(false)
                || status.orgs.iter().any(|o| o.primary && o.temporary);
            if is_guest {
                bail!("temporary guest devices cannot connect to org published services");
            }

            let socks5_port = status
                .overlay_socks5_port
                .or_else(|| status.exit_node.as_ref().and_then(|e| e.socks5_port));
            if socks5_port == Some(0) {
                bail!("daemon reported an invalid overlay SOCKS5 port");
            }
            if socks5_port.is_none()
                && status
                    .orgs
                    .iter()
                    .any(|o| o.primary && o.overlay_mode == "netstack")
            {
                bail!(
                    "temporarily unavailable: the overlay netstack SOCKS5 proxy is not ready yet; wait for overlay join (`mh status`)"
                );
            }

            let list = client.service_list().await.map_err(|e| anyhow!("{e}"))?;
            let svc = match find_matching_service(&list.services, needle) {
                Some(s) => s,
                None => {
                    let detail = client
                        .service_status(needle)
                        .await
                        .map_err(|e| anyhow!("service {needle:?} lookup failed ({e})"))?;
                    ServiceView {
                        service_id: detail.service_id,
                        name: detail.name,
                        fqdn: detail.fqdn,
                        vip_v4: detail.vip_v4,
                        vip_v6: detail.vip_v6,
                        listen_port: detail.listen_port,
                        proto: detail.proto,
                        healthy: !detail.endpoints.is_empty()
                            && detail.endpoints.iter().any(|e| e.enabled && e.online),
                        gateway_count: detail.endpoints.len(),
                        is_local_gateway: false,
                        revision: detail.revision,
                    }
                }
            };
            Ok((client, status, svc))
        },
        |attempt, max, delay, err| {
            eprintln!(
                "mh service connect {needle}: transient error ({err:#}); retrying in {}ms ({attempt}/{max})...",
                delay.as_millis()
            );
        },
    )
    .await?;

    let socks5_port = status
        .overlay_socks5_port
        .or_else(|| status.exit_node.as_ref().and_then(|e| e.socks5_port));

    if svc.service_id.trim().is_empty() {
        bail!("service '{}' did not report a service_id; cannot pin identity", svc.name);
    }
    if !svc.proto.eq_ignore_ascii_case("tcp") {
        bail!(
            "service '{}' uses '{}' (local forwarder supports TCP services only)",
            svc.name,
            svc.proto
        );
    }

    let pinned = PinnedServiceTarget {
        service_id: svc.service_id,
        name: svc.name,
        vip_v4: svc.vip_v4,
        listen_port: svc.listen_port,
        proto: svc.proto,
    };

    let listener = bind_connect_listener(listen, pinned.listen_port).await?;
    let bound = listener.local_addr()?;
    println!(
        "listening on {} -> {} ({}:{})",
        bound, svc.fqdn, pinned.vip_v4, pinned.listen_port
    );
    if let Some(sp) = socks5_port {
        println!("  via local overlay netstack SOCKS5 127.0.0.1:{sp}");
    } else {
        println!("  via local OS overlay TUN route");
    }

    run_tcp_forwarder(listener, pinned, socks5_port, client).await
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PinnedServiceTarget {
    service_id: String,
    name: String,
    vip_v4: String,
    listen_port: u16,
    proto: String,
}

fn verify_pinned_service_match(
    pinned: &PinnedServiceTarget,
    current: Result<ServiceStatusInfo, String>,
) -> Result<()> {
    let status = current.map_err(|err| {
        anyhow!(
            "service '{}' (id {}) is no longer available: {err}",
            pinned.name,
            pinned.service_id
        )
    })?;
    if status.service_id != pinned.service_id {
        bail!(
            "service '{}' identity changed (expected service_id {}, got {}); refusing to forward to replacement service",
            pinned.name,
            pinned.service_id,
            status.service_id
        );
    }
    if status.vip_v4 != pinned.vip_v4 || !status.proto.eq_ignore_ascii_case("tcp") {
        bail!(
            "service '{}' endpoint changed unexpectedly (vip={} proto={}); stopping forwarder",
            pinned.name,
            status.vip_v4,
            status.proto
        );
    }
    Ok(())
}

async fn fetch_service_status_with_reconnect(
    client: &mut Option<localapi::Client>,
    name: &str,
) -> Result<ServiceStatusInfo, String> {
    if client.is_none() {
        *client = Some(localapi::connect().await.map_err(|e| e.to_string())?);
    }
    let res = client.as_mut().unwrap().service_status(name).await;
    match res {
        Ok(info) => Ok(info),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            *client = None;
            let mut reconnected = localapi::connect().await.map_err(|err| err.to_string())?;
            let retry = reconnected.service_status(name).await;
            *client = Some(reconnected);
            retry.map_err(|err| err.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn find_matching_service(services: &[ServiceView], needle: &str) -> Option<ServiceView> {
    let low = needle.trim().trim_end_matches('.').to_ascii_lowercase();
    services
        .iter()
        .find(|s| {
            s.name.eq_ignore_ascii_case(&low)
                || s.fqdn.eq_ignore_ascii_case(&low)
                || s.vip_v4 == needle.trim()
                || s.service_id.eq_ignore_ascii_case(&low)
        })
        .cloned()
}

async fn bind_connect_listener(explicit: Option<&str>, service_port: u16) -> Result<TcpListener> {
    if let Some(raw) = explicit {
        let addr = parse_listen_addr(raw)?;
        return TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding local forwarder on {addr}"));
    }
    if service_port >= 1024 {
        let preferred = SocketAddr::from((Ipv4Addr::LOCALHOST, service_port));
        if let Ok(l) = TcpListener::bind(preferred).await {
            return Ok(l);
        }
    }
    let fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    TcpListener::bind(fallback)
        .await
        .context("binding local forwarder on ephemeral loopback port")
}

/// Dial `(vip_v4, port)` either through the local overlay netstack SOCKS5 proxy
/// (`Some(socks5_port)`) or directly over the OS TUN route (`None`).
pub async fn connect_service_stream(
    vip_v4: &str,
    port: u16,
    socks5_port: Option<u16>,
) -> Result<TcpStream> {
    if let Some(sp) = socks5_port {
        let proxy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, sp));
        let mut stream = TcpStream::connect(proxy_addr)
            .await
            .with_context(|| format!("connecting to local overlay SOCKS5 at {proxy_addr}"))?;
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        tunnel_core::socks5::client_connect(&mut stream, vip_v4, port)
            .await
            .with_context(|| format!("SOCKS5 CONNECT to {vip_v4}:{port} via {proxy_addr}"))?;
        Ok(stream)
    } else {
        let stream = TcpStream::connect((vip_v4, port))
            .await
            .with_context(|| format!("connecting directly to {vip_v4}:{port}"))?;
        tunnel_core::tcp_perf::tune_tcp_stream(&stream, true);
        Ok(stream)
    }
}

/// Shared proactive lease & dynamic `socks5_port` cache decoupled from
/// per-connection synchronous central HTTP calls.
struct ServiceLeaseCache {
    last_verified: Instant,
    permanent_error: Option<String>,
    lease_ttl: Duration,
    stale_grace: Duration,
}

impl ServiceLeaseCache {
    fn new(lease_ttl: Duration, stale_grace: Duration) -> Self {
        Self {
            last_verified: Instant::now(),
            permanent_error: None,
            lease_ttl,
            stale_grace,
        }
    }

    fn is_fresh(&self) -> bool {
        self.permanent_error.is_none() && self.last_verified.elapsed() < self.lease_ttl
    }

    fn within_stale_grace(&self) -> bool {
        self.permanent_error.is_none() && self.last_verified.elapsed() < self.stale_grace
    }

    fn mark_verified(&mut self) {
        self.last_verified = Instant::now();
        self.permanent_error = None;
    }

    fn mark_permanent_error(&mut self, err: String) {
        self.permanent_error = Some(err);
    }
}

async fn refresh_daemon_socks5_port(client: &mut Option<localapi::Client>) -> Option<u16> {
    if client.is_none() {
        *client = localapi::connect().await.ok();
    }
    let st = match client.as_mut() {
        Some(c) => match c.status().await {
            Ok(s) => Some(s),
            Err(_) => {
                *client = localapi::connect().await.ok();
                match client.as_mut() {
                    Some(c2) => c2.status().await.ok(),
                    None => None,
                }
            }
        },
        None => None,
    }?;
    st.overlay_socks5_port
        .or_else(|| st.exit_node.as_ref().and_then(|e| e.socks5_port))
        .filter(|&p| p > 0)
}

async fn run_tcp_forwarder(
    listener: TcpListener,
    pinned: PinnedServiceTarget,
    socks5_port: Option<u16>,
    client: localapi::Client,
) -> Result<()> {
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let client_slot = Arc::new(tokio::sync::Mutex::new(Some(client)));
    let live_socks5 = Arc::new(AtomicU16::new(socks5_port.unwrap_or(0)));
    let lease = Arc::new(tokio::sync::Mutex::new(ServiceLeaseCache::new(
        SERVICE_LEASE_TTL,
        SERVICE_LEASE_STALE_GRACE,
    )));

    // Proactive background refresher: keeps the pinned service lease warm AND
    // dynamically updates `overlay_socks5_port` if the daemon restarts netstack.
    let bg_client = Arc::clone(&client_slot);
    let bg_socks5 = Arc::clone(&live_socks5);
    let bg_lease = Arc::clone(&lease);
    let bg_pinned = pinned.clone();
    let refresher = tokio::spawn(async move {
        let mut tick = tokio::time::interval(SERVICE_LEASE_REFRESH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let mut guard = bg_client.lock().await;
            if let Some(port) = refresh_daemon_socks5_port(&mut guard).await {
                let prev = bg_socks5.swap(port, Ordering::Relaxed);
                if prev != 0 && prev != port {
                    eprintln!(
                        "mh service connect {}: overlay SOCKS5 port updated {prev} -> {port}",
                        bg_pinned.name
                    );
                }
            }
            let status = fetch_service_status_with_reconnect(&mut guard, &bg_pinned.name).await;
            drop(guard);
            match verify_pinned_service_match(&bg_pinned, status) {
                Ok(()) => bg_lease.lock().await.mark_verified(),
                Err(err) => {
                    let msg = format!("{err:#}");
                    if !is_transient_service_error(&msg) {
                        bg_lease.lock().await.mark_permanent_error(msg);
                        break;
                    }
                    tracing::warn!(
                        service = %bg_pinned.name,
                        error = %err,
                        "proactive service lease refresh hit transient error; keeping pinned lease during grace"
                    );
                }
            }
        }
    });

    let verify_client = Arc::clone(&client_slot);
    let verify_lease = Arc::clone(&lease);
    let verify_socks5 = Arc::clone(&live_socks5);
    let res = run_tcp_forwarder_with_policy(
        listener,
        pinned,
        live_socks5,
        ConnectRetryPolicy::default(),
        move |target| {
            let target = target.clone();
            let slot = Arc::clone(&verify_client);
            let lease_arc = Arc::clone(&verify_lease);
            let socks_arc = Arc::clone(&verify_socks5);
            async move {
                {
                    let l = lease_arc.lock().await;
                    if let Some(ref perm) = l.permanent_error {
                        bail!("{perm}");
                    }
                    if l.is_fresh() {
                        return Ok(());
                    }
                }
                let mut guard = slot.lock().await;
                if let Some(port) = refresh_daemon_socks5_port(&mut guard).await {
                    socks_arc.store(port, Ordering::Relaxed);
                }
                let status = fetch_service_status_with_reconnect(&mut guard, &target.name).await;
                drop(guard);
                match verify_pinned_service_match(&target, status) {
                    Ok(()) => {
                        lease_arc.lock().await.mark_verified();
                        Ok(())
                    }
                    Err(err) => {
                        let msg = format!("{err:#}");
                        if is_transient_service_error(&msg)
                            && lease_arc.lock().await.within_stale_grace()
                        {
                            tracing::warn!(
                                service = %target.name,
                                error = %err,
                                "transient service check error within stale lease grace; allowing connection"
                            );
                            return Ok(());
                        }
                        if !is_transient_service_error(&msg) {
                            lease_arc.lock().await.mark_permanent_error(msg);
                        }
                        Err(err)
                    }
                }
            }
        },
        shutdown,
    )
    .await;
    refresher.abort();
    res
}

#[cfg(test)]
async fn run_tcp_forwarder_until<F, V, Fut>(
    listener: TcpListener,
    pinned: PinnedServiceTarget,
    socks5_port: Option<u16>,
    verify_service: V,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()>,
    V: FnMut(&PinnedServiceTarget) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    run_tcp_forwarder_with_policy(
        listener,
        pinned,
        Arc::new(AtomicU16::new(socks5_port.unwrap_or(0))),
        ConnectRetryPolicy {
            max_attempts: 4,
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(20),
            jitter_pct: 20,
        },
        verify_service,
        shutdown,
    )
    .await
}

async fn run_tcp_forwarder_with_policy<F, V, Fut>(
    listener: TcpListener,
    pinned: PinnedServiceTarget,
    live_socks5: Arc<AtomicU16>,
    retry_policy: ConnectRetryPolicy,
    mut verify_service: V,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()>,
    V: FnMut(&PinnedServiceTarget) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    tokio::pin!(shutdown);
    let mut conn_seq = 0u64;
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (mut inbound, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "service connect accept failed");
                        continue;
                    }
                };
                conn_seq = conn_seq.wrapping_add(1);
                tunnel_core::tcp_perf::tune_tcp_stream(&inbound, true);

                let verify_res = retry_transient_async(
                    retry_policy,
                    conn_seq,
                    |_attempt| verify_service(&pinned),
                    |attempt, max, delay, err| {
                        eprintln!(
                            "mh service connect {}: transient verify error ({err:#}); retrying in {}ms ({attempt}/{max})...",
                            pinned.name,
                            delay.as_millis()
                        );
                    },
                )
                .await;

                if let Err(err) = verify_res {
                    drop(inbound);
                    let msg = format!("{err:#}");
                    if is_transient_service_error(&msg) {
                        // Do NOT kill the forwarder or existing live TCP streams on a
                        // transient control-plane 5xx/timeout blip!
                        tracing::warn!(
                            %peer,
                            service = %pinned.name,
                            error = %err,
                            "transient verification error exhausted retries for one connection; keeping forwarder alive"
                        );
                        continue;
                    }
                    tracing::error!(
                        %peer,
                        service = %pinned.name,
                        service_id = %pinned.service_id,
                        error = %err,
                        "service identity verification failed; refusing connection and stopping forwarder"
                    );
                    return Err(err);
                }

                let target_vip = pinned.vip_v4.clone();
                let port = pinned.listen_port;
                let socks_arc = Arc::clone(&live_socks5);
                let dial_policy = retry_policy;
                let seed = conn_seq;
                tokio::spawn(async move {
                    let dial_res = retry_transient_async(
                        dial_policy,
                        seed,
                        |_attempt| {
                            let vip = target_vip.clone();
                            let sp = match socks_arc.load(Ordering::Relaxed) {
                                0 => None,
                                p => Some(p),
                            };
                            async move { connect_service_stream(&vip, port, sp).await }
                        },
                        |attempt, max, delay, err| {
                            tracing::debug!(
                                %peer,
                                target = %format!("{target_vip}:{port}"),
                                attempt,
                                max,
                                delay_ms = delay.as_millis(),
                                error = %err,
                                "transient service dial error; retrying"
                            );
                        },
                    )
                    .await;
                    match dial_res {
                        Ok(mut upstream) => {
                            if let Err(e) =
                                tunnel_core::tcp_perf::copy_bidirectional_tcp_zero_copy(
                                    &mut inbound,
                                    &mut upstream,
                                )
                                .await
                            {
                                tracing::debug!(%peer, error = %e, "service forward stream ended");
                            }
                        }
                        Err(e) => {
                            tracing::warn!(%peer, target = %format!("{target_vip}:{port}"), error = %e, "service forward dial failed");
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

fn format_parsed_target_desc(parsed: &ParsedExposeTarget, listen_port: u16) -> String {
    match parsed.target_kind {
        "loopback" => match parsed.target_host.as_deref() {
            Some(h) if h.contains(':') && !h.starts_with('[') => {
                format!("[{h}]:{}", parsed.target_port.unwrap_or(listen_port))
            }
            Some(h) => format!("{h}:{}", parsed.target_port.unwrap_or(listen_port)),
            None => format!("127.0.0.1:{}", parsed.target_port.unwrap_or(listen_port)),
        },
        "unix_socket" => format!("unix:{}", parsed.target_path.as_deref().unwrap_or("")),
        "lan" => format!(
            "{}:{}",
            parsed.target_host.as_deref().unwrap_or(""),
            parsed.target_port.unwrap_or(listen_port)
        ),
        other => other.to_string(),
    }
}

/// Format concise `mh expose` output (pure).
pub fn format_expose_summary(info: &ServiceExposedInfo, parsed: &ParsedExposeTarget) -> String {
    let target_desc = format_parsed_target_desc(parsed, info.listen_port);
    let mut out = String::new();
    let _ = writeln!(out, "service exposed: {} (rev {})", info.name, info.revision);
    let _ = writeln!(out, "  fqdn       {}:{}", info.fqdn, info.listen_port);
    if let Some(ref v6) = info.vip_v6 {
        let _ = writeln!(out, "  vip        {} ({v6})", info.vip_v4);
    } else {
        let _ = writeln!(out, "  vip        {}", info.vip_v4);
    }
    let _ = writeln!(
        out,
        "  backend    {} ({}: {} -> :{})",
        info.proto, parsed.target_kind, target_desc, info.listen_port
    );
    let _ = writeln!(
        out,
        "  isolation  permanent org devices only (temporary guests excluded)"
    );
    out
}

/// Format concise `mh expose --public` output (pure).
pub fn format_public_expose_summary(
    info: &PublicIngressExposedInfo,
    parsed: &ParsedExposeTarget,
) -> String {
    let target_desc = format_parsed_target_desc(parsed, info.listen_port);
    let edge_label = if info.edge_display_name.trim().is_empty() {
        "default edge"
    } else {
        info.edge_display_name.trim()
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "public ingress exposed: {} (rev {})",
        info.slug, info.revision
    );
    let _ = writeln!(out, "  public url {}", info.public_url);
    if let Some(domain_url) = info
        .custom_domain_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            info.custom_domain
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("https://{d}/"))
        })
    {
        let _ = writeln!(out, "  domain     {domain_url}");
    }
    if let Some(domain) = info
        .custom_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(edge_ip) = info
            .edge_public_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = writeln!(
                out,
                "  dns hint   point A record {domain} -> {edge_ip} (or CNAME to edge host)"
            );
        } else {
            let _ = writeln!(
                out,
                "  dns hint   point DNS A/CNAME for {domain} to edge {edge_label}"
            );
        }
    }
    let _ = writeln!(
        out,
        "  path       Public HTTPS → Edge ({edge_label}) → Overlay VIP ({}:{}) → {target_desc}",
        info.vip_v4, info.listen_port
    );
    let expiry = match info
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ts) => format!("expires {ts}"),
        None => "permanent".to_string(),
    };
    let _ = writeln!(out, "  access     {} ({expiry})", info.access_mode);
    out
}

/// Format `mh service ls` table (pure).
pub fn format_services_table(services: &[ServiceView], cached: bool) -> String {
    if services.is_empty() {
        if cached {
            return "No published services (offline cache).\n".to_string();
        }
        return "No published services. Expose one with `mh expose <TARGET> --name <NAME>`.\n"
            .to_string();
    }

    let name_w = services
        .iter()
        .map(|s| s.name.chars().count())
        .max()
        .unwrap_or(4)
        .max(12);
    let fqdn_w = services
        .iter()
        .map(|s| s.fqdn.chars().count())
        .max()
        .unwrap_or(4)
        .max(24);
    let vip_w = services
        .iter()
        .map(|s| s.vip_v4.chars().count())
        .max()
        .unwrap_or(3)
        .max(14);

    let mut out = String::new();
    if cached {
        let _ = writeln!(out, "(offline cache from live overlay view)");
    }
    let _ = writeln!(
        out,
        "{:<name_w$} {:<fqdn_w$} {:<vip_w$} {:<12} {:<12} {}",
        "NAME", "FQDN", "VIP", "PORT/PROTO", "GATEWAYS", "STATE"
    );
    for s in services {
        let port_proto = format!("{}/{}", s.listen_port, s.proto);
        let gateways = if s.is_local_gateway {
            format!("{} (local)", s.gateway_count)
        } else {
            s.gateway_count.to_string()
        };
        let state = if s.healthy && s.gateway_count > 0 {
            "healthy"
        } else if s.gateway_count == 0 {
            "no gateways"
        } else {
            "unhealthy"
        };
        let _ = writeln!(
            out,
            "{:<name_w$} {:<fqdn_w$} {:<vip_w$} {:<12} {:<12} {}",
            s.name, s.fqdn, s.vip_v4, port_proto, gateways, state
        );
    }
    out
}

/// Format `mh service status <NAME>` (pure).
pub fn format_service_status(s: &ServiceStatusInfo) -> String {
    let online_count = s.endpoints.iter().filter(|e| e.enabled && e.online).count();
    let total = s.endpoints.len();
    let health = if online_count > 0 {
        "healthy"
    } else if total == 0 {
        "no gateways"
    } else {
        "unhealthy"
    };
    let mut out = String::new();
    let _ = writeln!(out, "{}  ({health}, rev {})", s.name, s.revision);
    let _ = writeln!(out, "  service id {}", s.service_id);
    let _ = writeln!(out, "  fqdn       {}:{}", s.fqdn, s.listen_port);
    if let Some(ref v6) = s.vip_v6 {
        let _ = writeln!(out, "  vip        {} ({v6})", s.vip_v4);
    } else {
        let _ = writeln!(out, "  vip        {}", s.vip_v4);
    }
    let _ = writeln!(out, "  port/proto {}/{}", s.listen_port, s.proto);
    let _ = writeln!(out, "  gateways   {online_count}/{total} online");
    if s.endpoints.is_empty() {
        let _ = writeln!(out, "  (no gateway endpoints registered)");
        return out;
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  {:<20} {:<14} {:<16} {:<8} {}",
        "GATEWAY", "NODE-ID", "OVERLAY-IP", "ENABLED", "STATE"
    );
    for ep in &s.endpoints {
        let gw_name = if ep.gateway_name.is_empty() {
            "—"
        } else {
            ep.gateway_name.as_str()
        };
        let gw_ip = if ep.gateway_overlay_ip.is_empty() {
            "—"
        } else {
            ep.gateway_overlay_ip.as_str()
        };
        let node_short = if ep.gateway_node_id.chars().count() > 12 {
            let p: String = ep.gateway_node_id.chars().take(12).collect();
            format!("{p}…")
        } else {
            ep.gateway_node_id.clone()
        };
        let enabled = if ep.enabled { "yes" } else { "no" };
        let state = if !ep.enabled {
            "disabled"
        } else if ep.online {
            "online"
        } else {
            "offline"
        };
        let _ = writeln!(
            out,
            "  {:<20} {:<14} {:<16} {:<8} {}",
            gw_name, node_short, gw_ip, enabled, state
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tunnel_core::localapi::ServiceEndpointStatus;

    #[test]
    fn parse_expose_target_accepts_all_documented_forms() {
        // Bare port
        let p = parse_expose_target("3000", None).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 3000);
        assert_eq!(p.target_host, None);
        assert_eq!(p.target_path, None);

        // :port with explicit --port override
        let p = parse_expose_target(":3000", Some(8080)).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 8080);

        // 127.0.0.1:port, 127.0.0.2:port, and localhost:port
        let p = parse_expose_target("127.0.0.1:3000", None).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 3000);

        let p = parse_expose_target("127.0.0.2:3000", None).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_host.as_deref(), Some("127.0.0.2"));
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 3000);

        let p = parse_expose_target("localhost:3000", None).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_host, None);
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 3000);

        // Bracketed IPv6 loopback and LAN
        let p = parse_expose_target("[::1]:3000", None).unwrap();
        assert_eq!(p.target_kind, "loopback");
        assert_eq!(p.target_host.as_deref(), Some("::1"));
        assert_eq!(p.target_port, Some(3000));
        assert_eq!(p.listen_port, 3000);

        // UDP + Unix socket must be rejected by CLI parser
        let err = parse_expose_target_for_proto(
            "unix:///var/run/app.sock",
            Some(8080),
            CliServiceProto::Udp,
        )
        .unwrap_err();
        assert!(err.to_string().contains("UDP"), "{err}");

        let p = parse_expose_target("[fd72:6f6f:6d6c::2]:5432", None).unwrap();
        assert_eq!(p.target_kind, "lan");
        assert_eq!(p.target_host.as_deref(), Some("fd72:6f6f:6d6c::2"));
        assert_eq!(p.target_port, Some(5432));
        assert_eq!(p.listen_port, 5432);

        // Unix socket (unix:/// and unix:/)
        let p = parse_expose_target("unix:///var/run/app.sock", Some(8080)).unwrap();
        assert_eq!(p.target_kind, "unix_socket");
        assert_eq!(p.target_path.as_deref(), Some("/var/run/app.sock"));
        assert_eq!(p.listen_port, 8080);

        let p = parse_expose_target("unix:/var/run/app.sock", Some(9000)).unwrap();
        assert_eq!(p.target_kind, "unix_socket");
        assert_eq!(p.target_path.as_deref(), Some("/var/run/app.sock"));
        assert_eq!(p.listen_port, 9000);

        // LAN IPv4 and hostname
        let p = parse_expose_target("192.168.10.50:5432", None).unwrap();
        assert_eq!(p.target_kind, "lan");
        assert_eq!(p.target_host.as_deref(), Some("192.168.10.50"));
        assert_eq!(p.target_port, Some(5432));
        assert_eq!(p.listen_port, 5432);

        let p = parse_expose_target("nas.lan:443", Some(8443)).unwrap();
        assert_eq!(p.target_kind, "lan");
        assert_eq!(p.target_host.as_deref(), Some("nas.lan"));
        assert_eq!(p.target_port, Some(443));
        assert_eq!(p.listen_port, 8443);
    }

    #[test]
    fn parse_expose_target_rejects_invalid_inputs() {
        for (raw, port) in [
            ("", None),
            ("   ", None),
            ("0", None),
            (":0", None),
            ("70000", None),
            ("not-a-port", None),
            ("nas.lan", None),
            ("192.168.1.50:", None),
            ("192.168.1.50:0", None),
            ("192.168.1.50:99999", None),
            ("unix:///var/run/app.sock", None), // missing --port
            ("unix://", Some(8080)),
            ("unix:", Some(8080)),
            ("[::1", None),
            ("[::1]", None),
            ("[::]:3000", None),
            ("0.0.0.0:3000", None),
            ("::1:3000", None),
            ("3000", Some(0)),
            ("127.0.0.1:80/path", None),
        ] {
            assert!(
                parse_expose_target(raw, port).is_err(),
                "expected invalid target ({raw:?}, {port:?}) to fail"
            );
        }
    }

    #[test]
    fn parse_listen_addr_handles_sockaddr_and_ports() {
        assert_eq!(
            parse_listen_addr("127.0.0.1:15432").unwrap(),
            "127.0.0.1:15432".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr("15432").unwrap(),
            "127.0.0.1:15432".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr(":15432").unwrap(),
            "127.0.0.1:15432".parse().unwrap()
        );
        assert_eq!(
            parse_listen_addr("[::1]:15432").unwrap(),
            "[::1]:15432".parse().unwrap()
        );
        assert!(parse_listen_addr("").is_err());
        assert!(parse_listen_addr("bad-host").is_err());
    }

    #[test]
    fn formats_service_tables_and_status_cleanly() {
        let services = vec![ServiceView {
            service_id: "65f000000000000000000001".into(),
            name: "pg".into(),
            fqdn: "pg.svc.acme.meshharbor.net".into(),
            vip_v4: "100.127.0.1".into(),
            vip_v6: None,
            listen_port: 5432,
            proto: "tcp".into(),
            healthy: true,
            gateway_count: 2,
            is_local_gateway: true,
            revision: 4,
        }];
        let table = format_services_table(&services, false);
        assert!(table.contains("NAME"), "{table}");
        assert!(table.contains("FQDN"), "{table}");
        assert!(table.contains("VIP"), "{table}");
        assert!(table.contains("PORT/PROTO"), "{table}");
        assert!(table.contains("GATEWAYS"), "{table}");
        assert!(table.contains("STATE"), "{table}");
        assert!(table.contains("pg.svc.acme.meshharbor.net"), "{table}");
        assert!(table.contains("5432/tcp"), "{table}");
        assert!(table.contains("2 (local)"), "{table}");
        assert!(table.contains("healthy"), "{table}");

        let status = ServiceStatusInfo {
            service_id: "65f000000000000000000001".into(),
            name: "pg".into(),
            fqdn: "pg.svc.acme.meshharbor.net".into(),
            vip_v4: "100.127.0.1".into(),
            vip_v6: Some("fd72:6f6f:6d6c::7f00:1".into()),
            listen_port: 5432,
            proto: "tcp".into(),
            revision: 4,
            endpoints: vec![ServiceEndpointStatus {
                gateway_node_id: "node-1234567890abcd".into(),
                gateway_name: "db-gw-1".into(),
                gateway_overlay_ip: "100.64.0.5".into(),
                enabled: true,
                online: true,
            }],
        };
        let rendered = format_service_status(&status);
        assert!(rendered.contains("1/1 online"), "{rendered}");
        assert!(rendered.contains("db-gw-1"), "{rendered}");
        assert!(rendered.contains("100.64.0.5"), "{rendered}");
        assert!(rendered.contains("online"), "{rendered}");
    }

    #[tokio::test]
    async fn tcp_forwarder_relays_through_mock_socks5_proxy() {
        // Echo backend server
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = backend.accept().await {
                let mut buf = [0u8; 32];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // Mock netstack SOCKS5 proxy
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut c, _)) = socks.accept().await {
                let (host, port) = tunnel_core::socks5::accept_connect(&mut c).await.unwrap();
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, backend_port);
                let mut up = TcpStream::connect((host.as_str(), port)).await.unwrap();
                tunnel_core::socks5::reply(&mut c, tunnel_core::socks5::REP_SUCCESS).await;
                let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
            }
        });

        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr = fwd_listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let pinned = PinnedServiceTarget {
            service_id: "svc-echo-1".into(),
            name: "echo".into(),
            vip_v4: "127.0.0.1".into(),
            listen_port: backend_port,
            proto: "tcp".into(),
        };
        let fwd_task = tokio::spawn(run_tcp_forwarder_until(
            fwd_listener,
            pinned,
            Some(socks_port),
            |_t| std::future::ready(Ok(())),
            async move {
                let _ = rx.await;
            },
        ));

        let mut client = TcpStream::connect(fwd_addr).await.unwrap();
        client.write_all(b"ping-svc").await.unwrap();
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-svc");

        let _ = tx.send(());
        fwd_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn tcp_forwarder_pins_service_id_and_stops_on_replacement_or_removal() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1: first connection sees svc-1 (dials upstream); second connection sees svc-2
        // (replacement service on same VIP) -> refuses connection without dialing upstream and
        // terminates forwarder cleanly with Err.
        let dials = Arc::new(AtomicUsize::new(0));
        let dials_srv = Arc::clone(&dials);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                dials_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 16];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr = fwd_listener.local_addr().unwrap();
        let pinned = PinnedServiceTarget {
            service_id: "svc-1".into(),
            name: "pg".into(),
            vip_v4: "127.0.0.1".into(),
            listen_port: backend_port,
            proto: "tcp".into(),
        };
        let checks = Arc::new(AtomicUsize::new(0));
        let checks_ref = Arc::clone(&checks);
        let fwd_task = tokio::spawn(run_tcp_forwarder_until(
            fwd_listener,
            pinned,
            None,
            move |target| {
                let n = checks_ref.fetch_add(1, Ordering::SeqCst);
                let current = if n == 0 {
                    Ok(ServiceStatusInfo {
                        service_id: "svc-1".into(),
                        name: target.name.clone(),
                        fqdn: "pg.svc.acme.meshharbor.net".into(),
                        vip_v4: target.vip_v4.clone(),
                        vip_v6: None,
                        listen_port: target.listen_port,
                        proto: "tcp".into(),
                        revision: 1,
                        endpoints: vec![],
                    })
                } else {
                    Ok(ServiceStatusInfo {
                        service_id: "svc-2".into(),
                        name: target.name.clone(),
                        fqdn: "pg.svc.acme.meshharbor.net".into(),
                        vip_v4: target.vip_v4.clone(),
                        vip_v6: None,
                        listen_port: target.listen_port,
                        proto: "tcp".into(),
                        revision: 1,
                        endpoints: vec![],
                    })
                };
                let target = target.clone();
                async move { verify_pinned_service_match(&target, current) }
            },
            std::future::pending::<()>(),
        ));

        let mut c1 = TcpStream::connect(fwd_addr).await.unwrap();
        c1.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        c1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        // Second connection triggers replacement detection and terminates forwarder.
        let mut c2 = TcpStream::connect(fwd_addr).await.unwrap();
        let mut eof_buf = [0u8; 4];
        let _ = c2.read(&mut eof_buf).await;
        let err = fwd_task.await.unwrap().unwrap_err();
        assert!(err.to_string().contains("svc-2"), "{err}");
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "replacement service must never be dialed"
        );

        // Case 2: service removed -> forwarder terminates without dialing upstream.
        let fwd_listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr2 = fwd_listener2.local_addr().unwrap();
        let pinned2 = PinnedServiceTarget {
            service_id: "svc-1".into(),
            name: "pg".into(),
            vip_v4: "127.0.0.1".into(),
            listen_port: backend_port,
            proto: "tcp".into(),
        };
        let fwd_task2 = tokio::spawn(run_tcp_forwarder_until(
            fwd_listener2,
            pinned2,
            None,
            |target| {
                let target = target.clone();
                async move {
                    verify_pinned_service_match(
                        &target,
                        Err("Not found: service 'pg' not found".into()),
                    )
                }
            },
            std::future::pending::<()>(),
        ));
        let mut c3 = TcpStream::connect(fwd_addr2).await.unwrap();
        let _ = c3.read(&mut eof_buf).await;
        let err2 = fwd_task2.await.unwrap().unwrap_err();
        assert!(err2.to_string().contains("no longer available"), "{err2}");
        assert_eq!(dials.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn parse_expires_duration_accepts_valid_and_rejects_invalid() {
        assert_eq!(parse_expires_duration("3600s").unwrap(), 3_600);
        assert_eq!(parse_expires_duration("15m").unwrap(), 900);
        assert_eq!(parse_expires_duration("1h").unwrap(), 3_600);
        assert_eq!(parse_expires_duration("24h").unwrap(), 86_400);
        assert_eq!(parse_expires_duration("7d").unwrap(), 604_800);
        assert_eq!(parse_expires_duration("30d").unwrap(), 2_592_000);
        assert_eq!(parse_expires_duration("2w").unwrap(), 1_209_600);
        assert_eq!(parse_expires_duration(" 1H ").unwrap(), 3_600);

        for invalid in [
            "",
            "   ",
            "0s",
            "0h",
            "0d",
            "-1h",
            "1.5h",
            "3600",
            "7x",
            "abc",
            "h",
            "99999999999999999999d",
        ] {
            assert!(
                parse_expires_duration(invalid).is_err(),
                "expected invalid duration {invalid:?} to fail"
            );
        }
    }

    #[test]
    fn expose_cli_parses_public_flags_and_validates_combinations() {
        use clap::Parser;

        #[derive(Debug, Parser)]
        struct TestExposeCli {
            #[command(flatten)]
            expose: ExposeArgs,
        }

        // Private expose stays 100% backwards-compatible.
        let priv_cli =
            TestExposeCli::try_parse_from(["mh-expose", "5432", "--name", "pg"]).unwrap();
        assert!(!priv_cli.expose.public);
        validate_private_expose_args(&priv_cli.expose).unwrap();

        // Public-only flags without --public must be rejected cleanly.
        let missing_public = TestExposeCli::try_parse_from([
            "mh-expose",
            "8888",
            "--name",
            "jupyter",
            "--password",
            "secret",
        ])
        .unwrap();
        assert!(validate_private_expose_args(&missing_public.expose).is_err());

        // --public + --password without --access auto-defaults to "password" and slug defaults to name.
        let pw_cli = TestExposeCli::try_parse_from([
            "mh-expose",
            "8888",
            "--name",
            "jupyter",
            "--public",
            "--password",
            "s3cr3t",
        ])
        .unwrap();
        let (params, parsed) = build_public_ingress_expose_params(&pw_cli.expose).unwrap();
        assert_eq!(params.service_name, "jupyter");
        assert_eq!(params.display_name, "jupyter");
        assert_eq!(params.slug, "jupyter");
        assert_eq!(params.access_mode, "password");
        assert_eq!(params.password.as_deref(), Some("s3cr3t"));
        assert_eq!(params.upstream_scheme, "http");
        assert!(params.strip_prefix);
        assert_eq!(params.listen_port, 8888);
        assert_eq!(
            params.target,
            ServiceTargetWire::Loopback {
                port: 8888,
                bind_ip: None,
            }
        );
        assert_eq!(parsed.target_kind, "loopback");

        // Full flag set.
        let full_cli = TestExposeCli::try_parse_from([
            "mh-expose",
            "192.168.10.50:8443",
            "--name",
            "grafana",
            "--port",
            "443",
            "--public",
            "--slug",
            "ops-grafana",
            "--domain",
            "Grafana.Itachi.Fans",
            "--edge",
            "isvoro-hk",
            "--access",
            "account",
            "--upstream-scheme",
            "https_insecure",
            "--no-strip-prefix",
            "--allow-ip",
            "203.0.113.0/24",
            "--allow-ip",
            "198.51.100.10/32",
            "--expires",
            "7d",
        ])
        .unwrap();
        let (full_params, _) = build_public_ingress_expose_params(&full_cli.expose).unwrap();
        assert_eq!(full_params.slug, "ops-grafana");
        assert_eq!(
            full_params.custom_domain.as_deref(),
            Some("grafana.itachi.fans")
        );
        assert_eq!(full_params.edge.as_deref(), Some("isvoro-hk"));
        assert_eq!(full_params.access_mode, "account");
        assert_eq!(full_params.password, None);
        assert_eq!(full_params.upstream_scheme, "https_insecure");
        assert!(!full_params.strip_prefix);
        assert_eq!(full_params.listen_port, 443);
        assert_eq!(
            full_params.target,
            ServiceTargetWire::Lan {
                host: "192.168.10.50".into(),
                port: 8443,
            }
        );
        assert_eq!(
            full_params.ip_allowlist,
            vec!["203.0.113.0/24".to_string(), "198.51.100.10/32".to_string()]
        );
        assert_eq!(full_params.expires_in_secs, Some(604_800));

        // Reject --public with --proto udp.
        let udp_cli = TestExposeCli::try_parse_from([
            "mh-expose",
            "5353",
            "--name",
            "dns",
            "--proto",
            "udp",
            "--public",
        ])
        .unwrap();
        let udp_err = build_public_ingress_expose_params(&udp_cli.expose).unwrap_err();
        assert!(udp_err.to_string().contains("udp"), "{udp_err}");

        // Reject --access password without --password.
        let no_pw_cli = TestExposeCli::try_parse_from([
            "mh-expose",
            "8888",
            "--name",
            "jupyter",
            "--public",
            "--access",
            "password",
        ])
        .unwrap();
        let no_pw_err = build_public_ingress_expose_params(&no_pw_cli.expose).unwrap_err();
        assert!(no_pw_err.to_string().contains("--password"), "{no_pw_err}");

        // Reject --access public paired with --password.
        let conflict_cli = TestExposeCli::try_parse_from([
            "mh-expose",
            "8888",
            "--name",
            "jupyter",
            "--public",
            "--access",
            "public",
            "--password",
            "oops",
        ])
        .unwrap();
        assert!(build_public_ingress_expose_params(&conflict_cli.expose).is_err());
    }

    #[test]
    fn format_public_expose_summary_renders_url_domain_dns_hint_path_and_access() {
        let parsed = parse_expose_target("8888", None).unwrap();
        let info = PublicIngressExposedInfo {
            id: "676000000000000000000001".into(),
            slug: "siat63-jupyter".into(),
            public_url: "https://www.itachi.fans/meshharbor/s/siat63-jupyter/".into(),
            custom_domain: Some("jupyter.itachi.fans".into()),
            custom_domain_url: Some("https://jupyter.itachi.fans/".into()),
            edge_display_name: "Isvoro(HK)".into(),
            edge_public_ip: Some("38.76.210.186".into()),
            vip_v4: "100.65.72.41".into(),
            listen_port: 8888,
            access_mode: "password".into(),
            expires_at: Some("2026-12-24T12:00:00Z".into()),
            revision: 4,
        };
        let rendered = format_public_expose_summary(&info, &parsed);
        assert!(
            rendered.contains("https://www.itachi.fans/meshharbor/s/siat63-jupyter/"),
            "{rendered}"
        );
        assert!(rendered.contains("https://jupyter.itachi.fans/"), "{rendered}");
        assert!(rendered.contains("38.76.210.186"), "{rendered}");
        assert!(
            rendered.contains(
                "Public HTTPS → Edge (Isvoro(HK)) → Overlay VIP (100.65.72.41:8888) → 127.0.0.1:8888"
            ),
            "{rendered}"
        );
        assert!(
            rendered.contains("password (expires 2026-12-24T12:00:00Z)"),
            "{rendered}"
        );

        // Minimal public route without custom domain or expiry.
        let minimal = PublicIngressExposedInfo {
            id: "676000000000000000000002".into(),
            slug: "demo".into(),
            public_url: "https://www.itachi.fans/meshharbor/s/demo/".into(),
            custom_domain: None,
            custom_domain_url: None,
            edge_display_name: "Isvoro(HK)".into(),
            edge_public_ip: None,
            vip_v4: "100.65.72.42".into(),
            listen_port: 3000,
            access_mode: "public".into(),
            expires_at: None,
            revision: 1,
        };
        let parsed_min = parse_expose_target("3000", None).unwrap();
        let min_out = format_public_expose_summary(&minimal, &parsed_min);
        assert!(!min_out.contains("dns hint"), "{min_out}");
        assert!(min_out.contains("public (permanent)"), "{min_out}");
    }

    #[tokio::test]
    async fn service_connect_retries_transient_5xx_and_succeeds() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let policy = ConnectRetryPolicy {
            max_attempts: 5,
            initial_backoff: Duration::from_millis(2),
            max_backoff: Duration::from_millis(16),
            jitter_pct: 25,
        };

        // Two transient 5xx failures followed by success -> succeeds on attempt 3!
        let calls = Arc::new(AtomicU32::new(0));
        let retry_notices = Arc::new(std::sync::Mutex::new(Vec::<u32>::new()));
        let calls_ref = Arc::clone(&calls);
        let notices_ref = Arc::clone(&retry_notices);
        let val = retry_transient_async(
            policy,
            42,
            move |attempt| {
                let c = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    match c {
                        1 => bail!("HTTP 503 Service Unavailable"),
                        2 => bail!("HTTP 502 Bad Gateway"),
                        _ => Ok(format!("ok-on-{attempt}")),
                    }
                }
            },
            move |attempt, _max, delay, _err| {
                assert!(delay <= policy.max_backoff);
                notices_ref.lock().unwrap().push(attempt);
            },
        )
        .await
        .expect("transient 5xx must retry and succeed");

        assert_eq!(val, "ok-on-3");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(*retry_notices.lock().unwrap(), vec![1, 2]);

        // Permanent 404/identity errors fail immediately without retry.
        let perm_calls = Arc::new(AtomicU32::new(0));
        let perm_ref = Arc::clone(&perm_calls);
        let err = retry_transient_async::<(), _, _, _>(
            policy,
            42,
            move |_attempt| {
                perm_ref.fetch_add(1, Ordering::SeqCst);
                async { bail!("HTTP 404 Not found") }
            },
            |_a, _m, _d, _e| panic!("permanent 404 must not retry"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("404"));
        assert_eq!(perm_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tcp_forwarder_retries_transient_5xx_during_verify_without_dropping_forwarder() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = backend.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 32];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let fwd_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr = fwd_listener.local_addr().unwrap();
        let pinned = PinnedServiceTarget {
            service_id: "svc-5xx-ok".into(),
            name: "api".into(),
            vip_v4: "127.0.0.1".into(),
            listen_port: backend_port,
            proto: "tcp".into(),
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = Arc::clone(&attempts);
        let task = tokio::spawn(run_tcp_forwarder_until(
            fwd_listener,
            pinned,
            None,
            move |target| {
                let n = attempts_ref.fetch_add(1, Ordering::SeqCst) + 1;
                let target = target.clone();
                async move {
                    if n <= 2 {
                        verify_pinned_service_match(
                            &target,
                            Err("HTTP 503 Service Unavailable (control plane blip)".into()),
                        )
                    } else {
                        verify_pinned_service_match(
                            &target,
                            Ok(ServiceStatusInfo {
                                service_id: target.service_id.clone(),
                                name: target.name.clone(),
                                fqdn: "api.svc.acme.meshharbor.net".into(),
                                vip_v4: target.vip_v4.clone(),
                                vip_v6: None,
                                listen_port: target.listen_port,
                                proto: "tcp".into(),
                                revision: 1,
                                endpoints: vec![],
                            }),
                        )
                    }
                }
            },
            async move {
                let _ = stop_rx.await;
            },
        ));

        let mut c = TcpStream::connect(fwd_addr).await.unwrap();
        c.write_all(b"after-5xx").await.unwrap();
        let mut reply = [0u8; 9];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"after-5xx");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }
}
