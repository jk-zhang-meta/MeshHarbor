// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! `mh expose` & `mh service` — org-internal service exposure, discovery,
//! status inspection, and local TCP forwarding (`mh service connect`).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Args, Subcommand};
use tokio::net::{TcpListener, TcpStream};
use tunnel_core::localapi::{
    self, ServiceExposeParams, ServiceExposedInfo, ServiceStatusInfo, ServiceView,
};

use crate::localclient::daemon_err;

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

/// Arguments for `mh expose <TARGET> --name <NAME> [--port <LISTEN_PORT>] [--proto tcp|udp] [--json]`.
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

/// Execute `mh expose`.
pub async fn run_expose(args: ExposeArgs) -> Result<()> {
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
    let mut client = localapi::connect().await.map_err(daemon_err)?;
    let status = client.status().await.map_err(daemon_err)?;

    let is_guest = status.personal_enrolled == Some(false)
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
            "the overlay netstack SOCKS5 proxy is not ready yet; wait for overlay join (`mh status`)"
        );
    }

    let list = client.service_list().await.map_err(|e| anyhow!("{e}"))?;
    let svc = match find_matching_service(&list.services, needle) {
        Some(s) => s,
        None => {
            let detail = client
                .service_status(needle)
                .await
                .map_err(|e| anyhow!("service {needle:?} not found ({e})"))?;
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

async fn run_tcp_forwarder(
    listener: TcpListener,
    pinned: PinnedServiceTarget,
    socks5_port: Option<u16>,
    client: localapi::Client,
) -> Result<()> {
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let client_slot = std::sync::Arc::new(tokio::sync::Mutex::new(Some(client)));
    run_tcp_forwarder_until(
        listener,
        pinned,
        socks5_port,
        move |target| {
            let target = target.clone();
            let slot = std::sync::Arc::clone(&client_slot);
            async move {
                let mut guard = slot.lock().await;
                let status = fetch_service_status_with_reconnect(&mut guard, &target.name).await;
                verify_pinned_service_match(&target, status)
            }
        },
        shutdown,
    )
    .await
}

async fn run_tcp_forwarder_until<F, V, Fut>(
    listener: TcpListener,
    pinned: PinnedServiceTarget,
    socks5_port: Option<u16>,
    mut verify_service: V,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()>,
    V: FnMut(&PinnedServiceTarget) -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    tokio::pin!(shutdown);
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
                tunnel_core::tcp_perf::tune_tcp_stream(&inbound, true);
                if let Err(err) = verify_service(&pinned).await {
                    drop(inbound);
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
                tokio::spawn(async move {
                    match connect_service_stream(&target_vip, port, socks5_port).await {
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

/// Format concise `mh expose` output (pure).
pub fn format_expose_summary(info: &ServiceExposedInfo, parsed: &ParsedExposeTarget) -> String {
    let target_desc = match parsed.target_kind {
        "loopback" => match parsed.target_host.as_deref() {
            Some(h) if h.contains(':') && !h.starts_with('[') => {
                format!("[{h}]:{}", parsed.target_port.unwrap_or(info.listen_port))
            }
            Some(h) => format!("{h}:{}", parsed.target_port.unwrap_or(info.listen_port)),
            None => format!("127.0.0.1:{}", parsed.target_port.unwrap_or(info.listen_port)),
        },
        "unix_socket" => format!("unix:{}", parsed.target_path.as_deref().unwrap_or("")),
        "lan" => format!(
            "{}:{}",
            parsed.target_host.as_deref().unwrap_or(""),
            parsed.target_port.unwrap_or(info.listen_port)
        ),
        other => other.to_string(),
    };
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
}
