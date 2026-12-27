// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Exit / Hybrid Node Telemetry Reporters:
//! 1. Periodic (120 s) verified public IPv4/IPv6 egress observation reporter
//!    (`POST /api/agent/self/vpn/exit-observations`) keeping confirmed Exit-IP groups
//!    (`📍 City [IP]`) fresh within the strict 5-minute TTL.
//! 2. Periodic (30 s) directional per-user `(up_bytes, down_bytes)` usage batch reporter
//!    (`POST /api/agent/self/vpn/usage-batches`) with monotonic `(exit_id, writer_epoch, seq)`
//!    idempotency keys so `Subscription-Userinfo` and `vpn_usage_events` stay accurate
//!    with zero double-billing on retry.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(feature = "vpn-ingress")]
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

#[cfg(feature = "vpn-ingress")]
use meshharbor_vpn_core::flow_proto::NodeAuthTable;
#[cfg(feature = "vpn-ingress")]
use meshharbor_vpn_core::quota::UserUsageDelta;

/// Periodic public exit-IP observation interval (must stay well under the 300 s TTL).
pub const EXIT_OBSERVATION_INTERVAL: Duration = Duration::from_secs(120);

/// Periodic directional usage-batch flush interval.
pub const USAGE_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Bounded per-probe HTTP timeout for public IP discovery.
pub const EGRESS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded HTTP timeout for authenticated agent self-API posts.
pub const SELF_API_POST_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum buffered unacked usage events kept in memory across transient outages.
pub const MAX_PENDING_USAGE_EVENTS: usize = 4096;

/// Maximum events sent in a single `POST /api/agent/self/vpn/usage-batches` request.
pub const MAX_EVENTS_PER_POST: usize = 512;

/// Default direct HTTPS IPv4 public-egress probe endpoints.
pub const DEFAULT_IPV4_PROBE_URLS: &[&str] = &[
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
];

/// Default direct HTTPS IPv6 public-egress probe endpoints.
pub const DEFAULT_IPV6_PROBE_URLS: &[&str] = &[
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
];

/// Wire payload matching `PostExitObservationRequest` on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitObservationPayload {
    pub exit_id: String,
    pub routing_rev: u64,
    pub address_family: String,
    pub observed_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

/// Wire payload matching `UsageBatchEventInput` on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBatchEventPayload {
    pub exit_id: String,
    pub writer_epoch: u64,
    pub seq: u64,
    pub user_id: String,
    pub cell_id: String,
    pub rate_rev: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_client_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at_ms: Option<i64>,
}

/// Wire wrapper matching `PostUsageBatchesRequest` on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostUsageBatchesPayload {
    pub events: Vec<UsageBatchEventPayload>,
}

/// Lightweight directional usage sample (decoupled from `vpn-ingress` feature for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectionalUsageSample {
    pub user_id: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub active_client_ips: Vec<String>,
}

#[cfg(feature = "vpn-ingress")]
impl From<UserUsageDelta> for DirectionalUsageSample {
    fn from(d: UserUsageDelta) -> Self {
        Self {
            user_id: d.user_id,
            tx_bytes: d.tx_bytes,
            rx_bytes: d.rx_bytes,
            active_client_ips: d.active_client_ips,
        }
    }
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT / overlay
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 Fake-IP / benchmark
        || o[0] >= 240)
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA + Fake-IPv6
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || ip.to_ipv4_mapped().is_some())
}

/// Strictly parse and validate a probed public egress IP matching the requested family.
pub fn parse_verified_public_ip(raw: &str, expect_ipv6: bool) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    match (ip, expect_ipv6) {
        (IpAddr::V4(v4), false) if is_public_ipv4(v4) => Some(IpAddr::V4(v4)),
        (IpAddr::V6(v6), true) if is_public_ipv6(v6) => Some(IpAddr::V6(v6)),
        _ => None,
    }
}

/// Stateful idempotent usage-batch accumulator assigning strictly monotonic
/// `(exit_id, writer_epoch, seq)` keys and retaining unacknowledged batches for retry.
#[derive(Debug, Clone)]
pub struct ExitUsageBatcher {
    exit_id: String,
    default_cell_id: String,
    writer_epoch: u64,
    next_seq: u64,
    pending: Vec<UsageBatchEventPayload>,
}

impl ExitUsageBatcher {
    pub fn new(exit_id: String, default_cell_id: String, writer_epoch: u64) -> Self {
        Self {
            exit_id,
            default_cell_id,
            writer_epoch: writer_epoch.max(1),
            next_seq: 1,
            pending: Vec::new(),
        }
    }

    pub fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Convert directional per-user deltas into monotonic idempotent usage events.
    pub fn enqueue_samples(
        &mut self,
        samples: Vec<DirectionalUsageSample>,
        recorded_at_ms: i64,
    ) {
        for sample in samples {
            let uid = sample.user_id.trim();
            if uid.is_empty()
                || (sample.tx_bytes == 0
                    && sample.rx_bytes == 0
                    && sample.active_client_ips.is_empty())
            {
                continue;
            }
            if self.pending.len() >= MAX_PENDING_USAGE_EVENTS {
                // Drop oldest event to keep memory strictly bounded during prolonged outage.
                self.pending.remove(0);
            }
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.pending.push(UsageBatchEventPayload {
                exit_id: self.exit_id.clone(),
                writer_epoch: self.writer_epoch,
                seq,
                user_id: uid.to_string(),
                cell_id: self.default_cell_id.clone(),
                rate_rev: 0,
                up_bytes: sample.tx_bytes,
                down_bytes: sample.rx_bytes,
                active_client_ips: sample.active_client_ips,
                recorded_at_ms: Some(recorded_at_ms),
            });
        }
    }

    /// Borrow the next slice of pending events to POST without removing them yet.
    pub fn next_chunk(&self) -> Vec<UsageBatchEventPayload> {
        let take = self.pending.len().min(MAX_EVENTS_PER_POST);
        self.pending[..take].to_vec()
    }

    /// Acknowledge `count` events after the server returns HTTP 2xx.
    pub fn ack_sent(&mut self, count: usize) {
        let drop_n = count.min(self.pending.len());
        self.pending.drain(..drop_n);
    }

    /// Drain any remaining unacknowledged events (used on shutdown/demotion if HTTP
    /// flush fails so the control-plane WS usage reporter can deliver them without loss).
    pub fn drain_unacked(&mut self) -> Vec<DirectionalUsageSample> {
        self.pending
            .drain(..)
            .map(|ev| DirectionalUsageSample {
                user_id: ev.user_id,
                tx_bytes: ev.up_bytes,
                rx_bytes: ev.down_bytes,
                active_client_ips: ev.active_client_ips,
            })
            .collect()
    }
}

/// Probe live public IPv4 or IPv6 egress directly via `.no_proxy()` (`fr135` compliant),
/// returning the first validated global unicast IP.
pub async fn probe_public_egress_ip(
    probe_urls: &[String],
    expect_ipv6: bool,
    timeout: Duration,
) -> Option<IpAddr> {
    let client = meshharbor_node_core::http_client::builder_with(false)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    for url in probe_urls {
        let Ok(resp) = client.get(url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.text().await else {
            continue;
        };
        let snippet: String = body.chars().take(128).collect();
        if let Some(ip) = parse_verified_public_ip(&snippet, expect_ipv6) {
            return Some(ip);
        }
    }
    None
}

/// Post one verified exit-IP observation to `POST /api/agent/self/vpn/exit-observations`.
pub async fn post_exit_observation_http(
    server_url: &str,
    agent_token: &str,
    payload: &ExitObservationPayload,
) -> Result<()> {
    let url = format!(
        "{}/api/agent/self/vpn/exit-observations",
        server_url.trim().trim_end_matches('/')
    );
    let client = meshharbor_node_core::http_client::builder()
        .timeout(SELF_API_POST_TIMEOUT)
        .build()
        .context("build HTTP client for exit-observations")?;
    let resp = client
        .post(&url)
        .bearer_auth(agent_token)
        .json(payload)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let snippet: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        bail!("POST /api/agent/self/vpn/exit-observations returned HTTP {status}: {snippet}");
    }
    Ok(())
}

/// Post a batch of directional idempotent usage events to `POST /api/agent/self/vpn/usage-batches`.
pub async fn post_usage_batches_http(
    server_url: &str,
    agent_token: &str,
    events: &[UsageBatchEventPayload],
) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let url = format!(
        "{}/api/agent/self/vpn/usage-batches",
        server_url.trim().trim_end_matches('/')
    );
    let client = meshharbor_node_core::http_client::builder()
        .timeout(SELF_API_POST_TIMEOUT)
        .build()
        .context("build HTTP client for usage-batches")?;
    let body = PostUsageBatchesPayload {
        events: events.to_vec(),
    };
    let resp = client
        .post(&url)
        .bearer_auth(agent_token)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let snippet: String = resp
            .text()
            .await
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        bail!("POST /api/agent/self/vpn/usage-batches returned HTTP {status}: {snippet}");
    }
    Ok(())
}

/// Flush all queued batches in `batcher` against the server, retaining unacked chunks on error.
pub async fn flush_usage_batcher_once(
    server_url: &str,
    agent_token: &str,
    batcher: &Mutex<ExitUsageBatcher>,
) -> Result<usize> {
    let mut flushed = 0usize;
    loop {
        let chunk = {
            let g = batcher.lock().await;
            g.next_chunk()
        };
        if chunk.is_empty() {
            return Ok(flushed);
        }
        let count = chunk.len();
        post_usage_batches_http(server_url, agent_token, &chunk).await?;
        {
            let mut g = batcher.lock().await;
            g.ack_sent(count);
        }
        flushed += count;
    }
}

/// Run one IPv4 + IPv6 public egress probe cycle and report discovered IPs to the server.
pub async fn observe_and_report_exit_ips_once(
    server_url: &str,
    agent_token: &str,
    exit_id: &str,
    routing_rev: u64,
    ipv4_probe_urls: &[String],
    ipv6_probe_urls: &[String],
) -> (Option<IpAddr>, Option<IpAddr>) {
    let observed_v4 =
        probe_public_egress_ip(ipv4_probe_urls, false, EGRESS_PROBE_TIMEOUT).await;
    if let Some(ip) = observed_v4 {
        let now_ms = now_unix_ms();
        let payload = ExitObservationPayload {
            exit_id: exit_id.to_string(),
            routing_rev,
            address_family: "ipv4".to_string(),
            observed_ip: ip.to_string(),
            observer_proof: Some("direct-https-no-proxy".to_string()),
            observed_at_ms: Some(now_ms),
            expires_at_ms: Some(now_ms + 300_000),
        };
        if let Err(e) = post_exit_observation_http(server_url, agent_token, &payload).await {
            tracing::debug!(%e, exit_id, ip = %ip, "exit_telemetry: failed posting IPv4 exit observation");
        }
    }

    let observed_v6 =
        probe_public_egress_ip(ipv6_probe_urls, true, EGRESS_PROBE_TIMEOUT).await;
    if let Some(ip) = observed_v6 {
        let now_ms = now_unix_ms();
        let payload = ExitObservationPayload {
            exit_id: exit_id.to_string(),
            routing_rev,
            address_family: "ipv6".to_string(),
            observed_ip: ip.to_string(),
            observer_proof: Some("direct-https-no-proxy".to_string()),
            observed_at_ms: Some(now_ms),
            expires_at_ms: Some(now_ms + 300_000),
        };
        if let Err(e) = post_exit_observation_http(server_url, agent_token, &payload).await {
            tracing::debug!(%e, exit_id, ip = %ip, "exit_telemetry: failed posting IPv6 exit observation");
        }
    }

    (observed_v4, observed_v6)
}

/// Active background Exit/Hybrid telemetry tasks managed by `VpnRuntimeManager`.
#[cfg(feature = "vpn-ingress")]
pub struct ExitTelemetryHandle {
    server_url: String,
    agent_token: String,
    auth_table: Arc<NodeAuthTable>,
    batcher: Arc<Mutex<ExitUsageBatcher>>,
    obs_task: Option<tokio::task::JoinHandle<()>>,
    usage_task: Option<tokio::task::JoinHandle<()>>,
}

#[cfg(feature = "vpn-ingress")]
impl ExitTelemetryHandle {
    /// Spawn periodic exit-IP observation (120 s) and directional usage-batch (30 s) reporters.
    pub fn spawn(
        server_url: String,
        agent_token: String,
        node_id: String,
        routing_rev: u64,
        auth_table: Arc<NodeAuthTable>,
    ) -> Self {
        let writer_epoch = (now_unix_ms().max(1)) as u64;
        // Pass the authenticated node's ID for `exit_id` and empty `cell_id`; the server
        // resolves both strictly within the authenticated agent's owned `VpnExit` + `VpnCell`.
        let batcher = Arc::new(Mutex::new(ExitUsageBatcher::new(
            node_id.clone(),
            String::new(),
            writer_epoch,
        )));

        let obs_server = server_url.clone();
        let obs_token = agent_token.clone();
        let obs_node_id = node_id.clone();
        let ipv4_urls: Vec<String> = DEFAULT_IPV4_PROBE_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let ipv6_urls: Vec<String> = DEFAULT_IPV6_PROBE_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let obs_task = tokio::spawn(async move {
            // Brief startup delay so overlay/networking stabilizes, then report immediately.
            tokio::time::sleep(Duration::from_secs(2)).await;
            observe_and_report_exit_ips_once(
                &obs_server,
                &obs_token,
                &obs_node_id,
                routing_rev,
                &ipv4_urls,
                &ipv6_urls,
            )
            .await;

            let mut ticker = tokio::time::interval(EXIT_OBSERVATION_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                observe_and_report_exit_ips_once(
                    &obs_server,
                    &obs_token,
                    &obs_node_id,
                    routing_rev,
                    &ipv4_urls,
                    &ipv6_urls,
                )
                .await;
            }
        });

        let usage_server = server_url.clone();
        let usage_token = agent_token.clone();
        let usage_auth = Arc::clone(&auth_table);
        let usage_batcher = Arc::clone(&batcher);
        let usage_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(USAGE_BATCH_FLUSH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let samples: Vec<DirectionalUsageSample> = usage_auth
                    .drain_usage_deltas()
                    .into_iter()
                    .map(DirectionalUsageSample::from)
                    .collect();
                if !samples.is_empty() {
                    let mut g = usage_batcher.lock().await;
                    g.enqueue_samples(samples, now_unix_ms());
                }
                if let Err(e) =
                    flush_usage_batcher_once(&usage_server, &usage_token, &usage_batcher).await
                {
                    tracing::debug!(%e, "exit_telemetry: usage-batches flush deferred for retry");
                }
            }
        });

        Self {
            server_url,
            agent_token,
            auth_table,
            batcher,
            obs_task: Some(obs_task),
            usage_task: Some(usage_task),
        }
    }

    /// Stop background loops and perform a bounded final directional usage flush.
    /// Returns any unacknowledged directional usage samples if the final HTTP flush
    /// could not complete, so the caller can preserve them on the WS fallback path
    /// (empty when HTTP succeeded — zero double-billing, zero lost usage).
    pub async fn flush_and_stop(mut self) -> Vec<DirectionalUsageSample> {
        if let Some(t) = self.obs_task.take() {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = self.usage_task.take() {
            t.abort();
            let _ = t.await;
        }
        let samples: Vec<DirectionalUsageSample> = self
            .auth_table
            .drain_usage_deltas()
            .into_iter()
            .map(DirectionalUsageSample::from)
            .collect();
        if !samples.is_empty() {
            let mut g = self.batcher.lock().await;
            g.enqueue_samples(samples, now_unix_ms());
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            flush_usage_batcher_once(&self.server_url, &self.agent_token, &self.batcher),
        )
        .await;
        let mut g = self.batcher.lock().await;
        g.drain_unacked()
    }
}

#[cfg(feature = "vpn-ingress")]
impl Drop for ExitTelemetryHandle {
    fn drop(&mut self) {
        if let Some(t) = self.obs_task.take() {
            t.abort();
        }
        if let Some(t) = self.usage_task.take() {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn public_ip_parser_accepts_global_and_rejects_private_overlay_and_wrong_family() {
        assert_eq!(
            parse_verified_public_ip("103.21.244.77\n", false),
            Some("103.21.244.77".parse().unwrap())
        );
        assert_eq!(
            parse_verified_public_ip("2408:8207:100::1\n", true),
            Some("2408:8207:100::1".parse().unwrap())
        );
        // Reject wrong address family
        assert_eq!(parse_verified_public_ip("103.21.244.77", true), None);
        assert_eq!(parse_verified_public_ip("2408:8207:100::1", false), None);
        // Reject private, loopback, CGNAT/overlay, Fake-IP, RFC5737 doc, ULA, link-local
        for bad_v4 in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.10",
            "198.18.0.1",
            "203.0.113.77",
            "not-an-ip",
        ] {
            assert_eq!(parse_verified_public_ip(bad_v4, false), None, "{bad_v4}");
        }
        for bad_v6 in ["::1", "fe80::1", "fc00::1", "fd72:6f6f:6d6c::1", "2001:db8::1"] {
            assert_eq!(parse_verified_public_ip(bad_v6, true), None, "{bad_v6}");
        }
    }

    #[test]
    fn usage_batcher_assigns_monotonic_seq_and_preserves_unacked_events_for_retry() {
        let mut batcher = ExitUsageBatcher::new("exit-a".into(), "cell-1".into(), 42);
        batcher.enqueue_samples(
            vec![
                DirectionalUsageSample {
                    user_id: "user-1".into(),
                    tx_bytes: 1200,
                    rx_bytes: 9800,
                    active_client_ips: vec!["198.51.100.5".into()],
                },
                DirectionalUsageSample {
                    user_id: "user-2".into(),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    active_client_ips: vec![],
                },
                DirectionalUsageSample {
                    user_id: "user-3".into(),
                    tx_bytes: 500,
                    rx_bytes: 600,
                    active_client_ips: vec![],
                },
            ],
            1_700_000_000_000,
        );
        // Zero-byte idle sample is skipped cleanly.
        assert_eq!(batcher.pending_len(), 2);
        let chunk = batcher.next_chunk();
        assert_eq!(chunk.len(), 2);
        assert_eq!((chunk[0].writer_epoch, chunk[0].seq), (42, 1));
        assert_eq!((chunk[0].up_bytes, chunk[0].down_bytes), (1200, 9800));
        assert_eq!((chunk[1].writer_epoch, chunk[1].seq), (42, 2));
        // Unacked chunk stays intact for idempotent retry with identical (exit_id, epoch, seq).
        assert_eq!(batcher.next_chunk(), chunk);
        batcher.ack_sent(2);
        assert_eq!(batcher.pending_len(), 0);
    }

    #[tokio::test]
    async fn end_to_end_observation_and_usage_batch_posts_with_idempotent_retry() {
        let probe_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_srv.local_addr().unwrap();
        let probe_task = tokio::spawn(async move {
            let (mut sock, _) = probe_srv.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "103.21.244.88\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let api_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api_srv.local_addr().unwrap();
        let api_task = tokio::spawn(async move {
            let mut captured = Vec::new();
            // Request 1: exit-observations -> 200 OK
            // Request 2: usage-batches (first attempt) -> 503 Service Unavailable (trigger retry!)
            // Request 3: usage-batches (retry with identical seq=1!) -> 200 OK
            for idx in 0..3 {
                let (mut sock, _) = api_srv.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                captured.push(req);
                let (status, body) = if idx == 1 {
                    ("503 Service Unavailable", r#"{"error":"transient"}"#)
                } else {
                    ("200 OK", r#"{"accepted":true}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            captured
        });

        let server_url = format!("http://{api_addr}");
        let (v4, v6) = observe_and_report_exit_ips_once(
            &server_url,
            "tok-exit-1",
            "exit-tokyo",
            7,
            &[format!("http://{probe_addr}/ip")],
            &[],
        )
        .await;
        assert_eq!(v4, Some("103.21.244.88".parse().unwrap()));
        assert_eq!(v6, None);

        let batcher = Mutex::new(ExitUsageBatcher::new(
            "exit-tokyo".into(),
            "cell-1".into(),
            99,
        ));
        batcher.lock().await.enqueue_samples(
            vec![DirectionalUsageSample {
                user_id: "u-alice".into(),
                tx_bytes: 4096,
                rx_bytes: 8192,
                active_client_ips: vec!["198.51.100.10".into()],
            }],
            1_700_000_000_000,
        );

        // First flush fails with 503 -> MUST retain event for retry!
        assert!(flush_usage_batcher_once(&server_url, "tok-exit-1", &batcher).await.is_err());
        assert_eq!(batcher.lock().await.pending_len(), 1);

        // Retry succeeds with 200 -> drains event!
        let flushed = flush_usage_batcher_once(&server_url, "tok-exit-1", &batcher)
            .await
            .unwrap();
        assert_eq!(flushed, 1);
        assert_eq!(batcher.lock().await.pending_len(), 0);

        probe_task.await.unwrap();
        let reqs = api_task.await.unwrap();
        assert!(reqs[0].contains("POST /api/agent/self/vpn/exit-observations"));
        assert!(reqs[0].contains("authorization: Bearer tok-exit-1") || reqs[0].contains("Authorization: Bearer tok-exit-1"));
        assert!(reqs[0].contains("\"observed_ip\":\"103.21.244.88\""));
        assert!(reqs[1].contains("POST /api/agent/self/vpn/usage-batches"));
        assert!(reqs[2].contains("POST /api/agent/self/vpn/usage-batches"));
        assert!(reqs[1].contains("\"writer_epoch\":99"));
        assert!(reqs[1].contains("\"seq\":1"));
        assert!(reqs[2].contains("\"writer_epoch\":99"));
        assert!(reqs[2].contains("\"seq\":1"));
        assert!(reqs[2].contains("\"up_bytes\":4096"));
        assert!(reqs[2].contains("\"down_bytes\":8192"));
    }
}
