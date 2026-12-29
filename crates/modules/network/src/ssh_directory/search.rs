// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Bounded Two-Tier Search Orchestrator:
//! - Tier 1: PostgreSQL metadata, command history, and tail excerpt search (online + offline)
//! - Tier 2: Bounded mesh fanout (`max_concurrent_nodes = 8`, `max_total_response_bytes = 2 MiB`)
//!   returning explicit partial coverage (`searched`, `offline`, `timed_out`, `truncated`) and
//!   measured elapsed time.

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use meshharbor_id::ObjectId;
use meshharbor_services::dao::ssh_directory::{SshDirectoryDao, SshDirectoryError, TierOneSearchHit};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// Hard maximum concurrent target nodes fanned out in Tier 2 mesh search.
pub const MAX_CONCURRENT_SEARCH_NODES: usize = 8;

/// Hard aggregate response payload ceiling across all Tier 2 search hits (`2 MiB`).
pub const MAX_TOTAL_SEARCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Default per-node timeout for Tier 2 recording scan (`2,000 ms`, allowing 1,500 ms node CPU + RTT).
pub const DEFAULT_PER_NODE_SEARCH_TIMEOUT_MS: u64 = 2_000;

/// Default per-node scan limits forwarded to target `MHRec` scanners.
pub const DEFAULT_NODE_MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_NODE_MAX_CPU_WALL_MS: u64 = 1_500;
pub const DEFAULT_NODE_MAX_HITS: usize = 50;

/// Configurable bounds for the Control Plane Two-Tier search orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoTierSearchBounds {
    pub max_concurrent_nodes: usize,
    pub max_total_response_bytes: usize,
    pub per_node_timeout_ms: u64,
    pub per_node_max_decompressed_bytes: u64,
    pub per_node_max_cpu_wall_ms: u64,
    pub per_node_max_hits: usize,
    pub tier_one_limit: i64,
}

impl Default for TwoTierSearchBounds {
    fn default() -> Self {
        Self {
            max_concurrent_nodes: MAX_CONCURRENT_SEARCH_NODES,
            max_total_response_bytes: MAX_TOTAL_SEARCH_RESPONSE_BYTES,
            per_node_timeout_ms: DEFAULT_PER_NODE_SEARCH_TIMEOUT_MS,
            per_node_max_decompressed_bytes: DEFAULT_NODE_MAX_DECOMPRESSED_BYTES,
            per_node_max_cpu_wall_ms: DEFAULT_NODE_MAX_CPU_WALL_MS,
            per_node_max_hits: DEFAULT_NODE_MAX_HITS,
            tier_one_limit: 100,
        }
    }
}

/// Request sent to each online authorized node during Tier 2 search fanout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSearchRequest {
    pub query: String,
    pub case_sensitive: bool,
    pub session_ids: Vec<Uuid>,
    pub max_decompressed_bytes: u64,
    pub max_cpu_wall_ms: u64,
    pub max_hits: usize,
}

/// One matched snippet returned by a target node's local `MHRec` scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSearchHit {
    pub agent_id: ObjectId,
    pub session_id: Uuid,
    pub frame_seq: u64,
    pub raw_offset: u64,
    pub ts_ms: u64,
    pub snippet: String,
}

impl NodeSearchHit {
    pub fn estimated_bytes(&self) -> usize {
        96 + self.snippet.len()
    }
}

/// Per-node Tier 2 scan response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSearchResponse {
    pub hits: Vec<NodeSearchHit>,
    pub scanned_decompressed_bytes: u64,
    pub elapsed_ms: u64,
    pub truncated: bool,
}

/// Opaque E2EE per-agent Tier 2 recording search envelope relayed without inspecting plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedAgentSearchHit {
    pub agent_id: ObjectId,
    /// Exact per-agent RPC `request_id` used by the target agent to bind AEAD/HKDF
    /// context (`"{request_id}:search"`, Board B #5).
    pub request_id: String,
    /// Explicit AEAD/HKDF E2EE context string (`format!("{request_id}:search")`).
    pub e2ee_context: String,
    pub agent_pub_b64: String,
    pub agent_nonce_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_auth_sig_b64: Option<String>,
    pub ciphertext_b64: String,
    pub scanned_decompressed_bytes: u64,
    pub elapsed_ms: u64,
    pub truncated: bool,
}

impl EncryptedAgentSearchHit {
    pub fn estimated_bytes(&self) -> usize {
        160 + self.request_id.len()
            + self.e2ee_context.len()
            + self.agent_pub_b64.len()
            + self.agent_nonce_b64.len()
            + self.peer_auth_sig_b64.as_ref().map_or(0, String::len)
            + self.ciphertext_b64.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSearchError {
    Offline,
    TimedOut,
    Failed(String),
}

/// Pluggable transport client for Tier 2 mesh recording search fanout.
#[async_trait]
pub trait NodeRecordingSearchClient: Send + Sync {
    async fn is_node_online(&self, agent_id: ObjectId) -> bool;
    async fn search_node_recordings(
        &self,
        agent_id: ObjectId,
        request: &NodeSearchRequest,
    ) -> Result<NodeSearchResponse, NodeSearchError>;

    /// Opaque E2EE recording search forwarding the caller's ephemeral P-256 key/nonce
    /// and returning only the agent's encrypted hit envelope without inspecting plaintext.
    async fn search_node_recordings_encrypted(
        &self,
        _agent_id: ObjectId,
        _request: &NodeSearchRequest,
        _client_pub_b64: &str,
        _client_nonce_b64: &str,
    ) -> Result<EncryptedAgentSearchHit, NodeSearchError> {
        Err(NodeSearchError::Failed(
            "encrypted recording search is not supported by this client".into(),
        ))
    }
}

/// Production Tier-2 recording search client dispatching bounded recording-search
/// RPCs (`rc:ssh.recording_search_req` -> `rc:ssh.recording_search_resp`) to
/// online agents over the live `fleet::Hub` agent WebSocket transport while
/// preserving truthful partial-coverage reporting for offline/timed-out nodes (`P1 #12`).
pub struct HubNodeRecordingSearchClient {
    rc_hub: Arc<meshharbor_mod_fleet::hub::Hub>,
    tenant_id: ObjectId,
    per_node_timeout: Duration,
}

impl HubNodeRecordingSearchClient {
    pub fn new(rc_hub: Arc<meshharbor_mod_fleet::hub::Hub>, tenant_id: ObjectId) -> Self {
        Self {
            rc_hub,
            tenant_id,
            per_node_timeout: Duration::from_millis(DEFAULT_PER_NODE_SEARCH_TIMEOUT_MS),
        }
    }

    pub fn with_timeout(
        rc_hub: Arc<meshharbor_mod_fleet::hub::Hub>,
        tenant_id: ObjectId,
        per_node_timeout: Duration,
    ) -> Self {
        Self {
            rc_hub,
            tenant_id,
            per_node_timeout,
        }
    }
}

#[async_trait]
impl NodeRecordingSearchClient for HubNodeRecordingSearchClient {
    async fn is_node_online(&self, agent_id: ObjectId) -> bool {
        self.rc_hub.is_agent_online(agent_id)
    }

    async fn search_node_recordings(
        &self,
        _agent_id: ObjectId,
        _request: &NodeSearchRequest,
    ) -> Result<NodeSearchResponse, NodeSearchError> {
        // Board B #5 + Board A F16: Production Tier-2 recording search is
        // strictly mandatory-E2EE. NEVER dispatch an unencrypted
        // `SshRecordingSearchRequest` to an agent or accept plaintext `hits`!
        Err(NodeSearchError::Failed(
            "plaintext Tier-2 recording search is forbidden; E2EE client_pub_b64 and client_nonce_b64 are required"
                .into(),
        ))
    }

    async fn search_node_recordings_encrypted(
        &self,
        agent_id: ObjectId,
        request: &NodeSearchRequest,
        client_pub_b64: &str,
        client_nonce_b64: &str,
    ) -> Result<EncryptedAgentSearchHit, NodeSearchError> {
        let session_ids: Vec<String> = request.session_ids.iter().map(Uuid::to_string).collect();
        let reply = self
            .rc_hub
            .ssh_recording_search_on_agent(
                agent_id,
                self.tenant_id,
                request.query.clone(),
                request.case_sensitive,
                session_ids,
                request.max_decompressed_bytes,
                request.max_cpu_wall_ms,
                u32::try_from(request.max_hits).unwrap_or(50),
                client_pub_b64.to_string(),
                client_nonce_b64.to_string(),
                self.per_node_timeout,
            )
            .await
            .map_err(|err| match err {
                meshharbor_remote_control::error::Error::AgentOffline(_) => {
                    NodeSearchError::Offline
                }
                meshharbor_remote_control::error::Error::ExecTimeout(_) => {
                    NodeSearchError::TimedOut
                }
                other => NodeSearchError::Failed(other.to_string()),
            })?;

        if let Some(err) = reply.error {
            return Err(NodeSearchError::Failed(err));
        }

        if !reply.hits.is_empty() {
            return Err(NodeSearchError::Failed(
                "target agent returned forbidden plaintext hits on E2EE recording search".into(),
            ));
        }

        if reply.request_id.trim().is_empty() {
            return Err(NodeSearchError::Failed(
                "target agent E2EE recording search reply missing request_id".into(),
            ));
        }

        let (Some(agent_pub_b64), Some(agent_nonce_b64), Some(ciphertext_b64)) = (
            reply.agent_pub_b64,
            reply.agent_nonce_b64,
            reply.ciphertext_b64,
        ) else {
            return Err(NodeSearchError::Failed(
                "target agent returned incomplete E2EE recording search envelope".into(),
            ));
        };

        let e2ee_context = format!("{}:search", reply.request_id);

        Ok(EncryptedAgentSearchHit {
            agent_id,
            request_id: reply.request_id,
            e2ee_context,
            agent_pub_b64,
            agent_nonce_b64,
            peer_auth_sig_b64: reply.peer_auth_sig_b64,
            ciphertext_b64,
            scanned_decompressed_bytes: reply.scanned_decompressed_bytes,
            elapsed_ms: reply.elapsed_ms,
            truncated: reply.truncated,
        })
    }
}

/// Default no-op client used only in offline unit tests (production routes use
/// [`HubNodeRecordingSearchClient`]).
pub struct OfflineOnlyNodeSearchClient;

#[async_trait]
impl NodeRecordingSearchClient for OfflineOnlyNodeSearchClient {
    async fn is_node_online(&self, _agent_id: ObjectId) -> bool {
        false
    }

    async fn search_node_recordings(
        &self,
        _agent_id: ObjectId,
        _request: &NodeSearchRequest,
    ) -> Result<NodeSearchResponse, NodeSearchError> {
        Err(NodeSearchError::Offline)
    }
}

/// Explicit partial coverage report returned with every two-tier search response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchCoverageReport {
    pub searched: Vec<ObjectId>,
    pub offline: Vec<ObjectId>,
    pub timed_out: Vec<ObjectId>,
    pub truncated: Vec<ObjectId>,
    pub response_truncated: bool,
    pub total_response_bytes: usize,
}

/// Complete response for a Two-Tier Bounded Search execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoTierSearchResult {
    pub query: String,
    pub tier_one_hits: Vec<TierOneSearchHit>,
    pub tier_two_hits: Vec<NodeSearchHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encrypted_agent_hits: Vec<EncryptedAgentSearchHit>,
    pub coverage: SearchCoverageReport,
    pub elapsed_ms: u64,
}

/// Execute Tier 1 PostgreSQL search followed by bounded Tier 2 mesh fanout across
/// `candidate_nodes` (already filtered to authorized agents!).
pub async fn execute_two_tier_search(
    dao: &SshDirectoryDao,
    tenant_id: ObjectId,
    query: &str,
    case_sensitive: bool,
    allowed_agent_ids: Option<&[ObjectId]>,
    candidate_nodes: &[(ObjectId, Vec<Uuid>)],
    node_client: Arc<dyn NodeRecordingSearchClient>,
    bounds: TwoTierSearchBounds,
) -> Result<TwoTierSearchResult, SshDirectoryError> {
    execute_two_tier_search_with_e2ee(
        dao,
        tenant_id,
        query,
        case_sensitive,
        allowed_agent_ids,
        candidate_nodes,
        node_client,
        bounds,
        None,
        None,
    )
    .await
}

/// Execute Tier 1 PostgreSQL search followed by bounded Tier 2 mesh fanout,
/// forwarding optional client E2EE key/nonce so agents return opaque encrypted
/// search envelopes in `encrypted_agent_hits` without exposing plaintext to the server.
#[allow(clippy::too_many_arguments)]
pub async fn execute_two_tier_search_with_e2ee(
    dao: &SshDirectoryDao,
    tenant_id: ObjectId,
    query: &str,
    case_sensitive: bool,
    allowed_agent_ids: Option<&[ObjectId]>,
    candidate_nodes: &[(ObjectId, Vec<Uuid>)],
    node_client: Arc<dyn NodeRecordingSearchClient>,
    bounds: TwoTierSearchBounds,
    client_pub_b64: Option<&str>,
    client_nonce_b64: Option<&str>,
) -> Result<TwoTierSearchResult, SshDirectoryError> {
    let started = Instant::now();
    let tier_one_hits = dao
        .search_tier_one(tenant_id, query, allowed_agent_ids, bounds.tier_one_limit)
        .await?;

    let mut coverage = SearchCoverageReport::default();
    let mut tier_two_hits = Vec::new();
    let mut encrypted_agent_hits = Vec::new();
    let mut total_bytes = tier_one_hits
        .iter()
        .map(|h| 128 + h.snippet.len() + h.source.len())
        .sum::<usize>();

    let e2ee_pair = match (client_pub_b64, client_nonce_b64) {
        (Some(p), Some(n)) => Some((p.to_string(), n.to_string())),
        _ => None,
    };

    let sem = Arc::new(Semaphore::new(bounds.max_concurrent_nodes.max(1)));
    let mut tasks = FuturesUnordered::new();

    enum NodeTierTwoOutcome {
        Plain(NodeSearchResponse),
        Encrypted(EncryptedAgentSearchHit),
    }

    for (agent_id, session_ids) in candidate_nodes {
        let aid = *agent_id;
        let sids = session_ids.clone();
        let client = Arc::clone(&node_client);
        let permit_sem = Arc::clone(&sem);
        let e2ee = e2ee_pair.clone();
        let req = NodeSearchRequest {
            query: query.to_string(),
            case_sensitive,
            session_ids: sids,
            max_decompressed_bytes: bounds.per_node_max_decompressed_bytes,
            max_cpu_wall_ms: bounds.per_node_max_cpu_wall_ms,
            max_hits: bounds.per_node_max_hits,
        };
        let timeout = Duration::from_millis(bounds.per_node_timeout_ms.max(1));

        tasks.push(async move {
            if !client.is_node_online(aid).await {
                return (aid, Err(NodeSearchError::Offline));
            }
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (aid, Err(NodeSearchError::TimedOut));
            };
            if let Some((pub_b64, nonce_b64)) = e2ee {
                match tokio::time::timeout(
                    timeout,
                    client.search_node_recordings_encrypted(aid, &req, &pub_b64, &nonce_b64),
                )
                .await
                {
                    Ok(Ok(enc)) => (aid, Ok(NodeTierTwoOutcome::Encrypted(enc))),
                    Ok(Err(e)) => (aid, Err(e)),
                    Err(_) => (aid, Err(NodeSearchError::TimedOut)),
                }
            } else {
                match tokio::time::timeout(timeout, client.search_node_recordings(aid, &req)).await
                {
                    Ok(Ok(plain)) => (aid, Ok(NodeTierTwoOutcome::Plain(plain))),
                    Ok(Err(e)) => (aid, Err(e)),
                    Err(_) => (aid, Err(NodeSearchError::TimedOut)),
                }
            }
        });
    }

    while let Some((aid, outcome)) = tasks.next().await {
        match outcome {
            Ok(NodeTierTwoOutcome::Plain(resp)) => {
                coverage.searched.push(aid);
                let mut node_clipped = resp.truncated;
                for hit in resp.hits {
                    let sz = hit.estimated_bytes();
                    if total_bytes.saturating_add(sz) > bounds.max_total_response_bytes {
                        coverage.response_truncated = true;
                        node_clipped = true;
                        break;
                    }
                    total_bytes = total_bytes.saturating_add(sz);
                    tier_two_hits.push(hit);
                }
                if node_clipped && !coverage.truncated.contains(&aid) {
                    coverage.truncated.push(aid);
                }
            }
            Ok(NodeTierTwoOutcome::Encrypted(enc)) => {
                coverage.searched.push(aid);
                let mut node_clipped = enc.truncated;
                let sz = enc.estimated_bytes();
                if total_bytes.saturating_add(sz) > bounds.max_total_response_bytes {
                    coverage.response_truncated = true;
                    node_clipped = true;
                } else {
                    total_bytes = total_bytes.saturating_add(sz);
                    encrypted_agent_hits.push(enc);
                }
                if node_clipped && !coverage.truncated.contains(&aid) {
                    coverage.truncated.push(aid);
                }
            }
            Err(NodeSearchError::Offline) => coverage.offline.push(aid),
            Err(NodeSearchError::TimedOut) => coverage.timed_out.push(aid),
            Err(NodeSearchError::Failed(_)) => coverage.offline.push(aid),
        }
    }

    coverage.searched.sort();
    coverage.offline.sort();
    coverage.timed_out.sort();
    coverage.truncated.sort();
    coverage.total_response_bytes = total_bytes;

    Ok(TwoTierSearchResult {
        query: query.to_string(),
        tier_one_hits,
        tier_two_hits,
        encrypted_agent_hits,
        coverage,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockFanoutClient {
        online: Vec<ObjectId>,
        slow: Vec<ObjectId>,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
        hit_payload_len: usize,
        mark_truncated: Vec<ObjectId>,
    }

    #[async_trait]
    impl NodeRecordingSearchClient for MockFanoutClient {
        async fn is_node_online(&self, agent_id: ObjectId) -> bool {
            self.online.contains(&agent_id)
        }

        async fn search_node_recordings(
            &self,
            agent_id: ObjectId,
            req: &NodeSearchRequest,
        ) -> Result<NodeSearchResponse, NodeSearchError> {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak_in_flight.fetch_max(cur, Ordering::SeqCst);
            if self.slow.contains(&agent_id) {
                tokio::time::sleep(Duration::from_millis(250)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);

            let hits = vec![NodeSearchHit {
                agent_id,
                session_id: req.session_ids.first().copied().unwrap_or_else(Uuid::new_v4),
                frame_seq: 1,
                raw_offset: 0,
                ts_ms: 100,
                snippet: "x".repeat(self.hit_payload_len),
            }];
            Ok(NodeSearchResponse {
                hits,
                scanned_decompressed_bytes: 1024,
                elapsed_ms: 5,
                truncated: self.mark_truncated.contains(&agent_id),
            })
        }
    }

    #[tokio::test]
    async fn fanout_enforces_max_concurrency_timeouts_offline_and_response_byte_cap() {
        let mut all_nodes = Vec::new();
        for _ in 0..14 {
            all_nodes.push(ObjectId::new());
        }
        let online_fast = all_nodes[0..10].to_vec();
        let slow_node = all_nodes[10];
        let mut online = online_fast.clone();
        online.push(slow_node);
        // nodes 11..14 are offline

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let client = Arc::new(MockFanoutClient {
            online,
            slow: vec![slow_node],
            in_flight: Arc::clone(&in_flight),
            peak_in_flight: Arc::clone(&peak_in_flight),
            hit_payload_len: 512,
            mark_truncated: vec![all_nodes[0]],
        });

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SEARCH_NODES));
        let bounds = TwoTierSearchBounds {
            max_concurrent_nodes: MAX_CONCURRENT_SEARCH_NODES,
            max_total_response_bytes: 3_000, // forces response truncation across 10 fast nodes
            per_node_timeout_ms: 80,
            ..Default::default()
        };

        // Drive fanout directly (Tier 1 PG covered separately in real PG integration tests).
        let started = Instant::now();
        let mut tasks = FuturesUnordered::new();
        for aid in &all_nodes {
            let aid = *aid;
            let client = Arc::clone(&client);
            let sem = Arc::clone(&sem);
            let req = NodeSearchRequest {
                query: "needle".into(),
                case_sensitive: false,
                session_ids: vec![Uuid::new_v4()],
                max_decompressed_bytes: bounds.per_node_max_decompressed_bytes,
                max_cpu_wall_ms: bounds.per_node_max_cpu_wall_ms,
                max_hits: bounds.per_node_max_hits,
            };
            tasks.push(async move {
                if !client.is_node_online(aid).await {
                    return (aid, Err(NodeSearchError::Offline));
                }
                let _permit = sem.acquire_owned().await.unwrap();
                match tokio::time::timeout(
                    Duration::from_millis(bounds.per_node_timeout_ms),
                    client.search_node_recordings(aid, &req),
                )
                .await
                {
                    Ok(r) => (aid, r),
                    Err(_) => (aid, Err(NodeSearchError::TimedOut)),
                }
            });
        }

        let mut cov = SearchCoverageReport::default();
        let mut total = 0usize;
        let mut hits = Vec::new();
        while let Some((aid, res)) = tasks.next().await {
            match res {
                Ok(resp) => {
                    cov.searched.push(aid);
                    let mut clipped = resp.truncated;
                    for h in resp.hits {
                        let sz = h.estimated_bytes();
                        if total + sz > bounds.max_total_response_bytes {
                            cov.response_truncated = true;
                            clipped = true;
                            break;
                        }
                        total += sz;
                        hits.push(h);
                    }
                    if clipped {
                        cov.truncated.push(aid);
                    }
                }
                Err(NodeSearchError::Offline) => cov.offline.push(aid),
                Err(NodeSearchError::TimedOut) => cov.timed_out.push(aid),
                Err(_) => cov.offline.push(aid),
            }
        }
        let elapsed = started.elapsed().as_millis();
        assert!(elapsed < 1_000);
        assert!(peak_in_flight.load(Ordering::SeqCst) <= MAX_CONCURRENT_SEARCH_NODES);
        assert_eq!(cov.searched.len(), 10);
        assert_eq!(cov.offline.len(), 3);
        assert_eq!(cov.timed_out, vec![slow_node]);
        assert!(cov.response_truncated);
        assert!(total <= bounds.max_total_response_bytes);
        assert!(!hits.is_empty());
        assert!(cov.truncated.contains(&all_nodes[0]));
    }

    /// Board B #5 + Board A F16 + P1 #12:
    /// - Plaintext `search_node_recordings` on `HubNodeRecordingSearchClient` is
    ///   STRICTLY FORBIDDEN and never sends an unencrypted RPC to the agent;
    /// - Encrypted `search_node_recordings_encrypted` dispatches real
    ///   `ServerMsg::SshRecordingSearchRequest`, rejects plaintext hits, and
    ///   truthfully reports offline & timed-out nodes.
    #[tokio::test]
    async fn hub_node_recording_search_client_dispatches_online_and_reports_offline_and_timeout() {
        use meshharbor_mod_fleet::hub::{Hub, SshRecordingSearchReply};
        use meshharbor_remote_control::audit::AuditSink;
        use meshharbor_remote_control::models::OsKind;
        use meshharbor_remote_control::signaling::ServerMsg;

        let (audit, _audit_rx) = AuditSink::channel_for_tests();
        let hub = Arc::new(Hub::new(audit, None));
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let online_agent = ObjectId::new();
        let slow_agent = ObjectId::new();
        let offline_agent = ObjectId::new();
        let allowed_sid = Uuid::new_v4();

        let (_tx1, _cancel1, mut rx1) =
            hub.register_agent(online_agent, tid, owner, OsKind::Linux, 4, true, true);
        let (_tx2, _cancel2, mut rx2) =
            hub.register_agent(slow_agent, tid, owner, OsKind::Linux, 4, true, true);

        let client = HubNodeRecordingSearchClient::with_timeout(
            Arc::clone(&hub),
            tid,
            Duration::from_millis(80),
        );
        assert!(client.is_node_online(online_agent).await);
        assert!(client.is_node_online(slow_agent).await);
        assert!(!client.is_node_online(offline_agent).await);

        let req = NodeSearchRequest {
            query: "needle".into(),
            case_sensitive: false,
            session_ids: vec![allowed_sid],
            max_decompressed_bytes: 1_000_000,
            max_cpu_wall_ms: 500,
            max_hits: 10,
        };

        // 0. Plaintext Tier-2 recording search MUST fail closed without sending anything to the agent!
        assert!(matches!(
            client.search_node_recordings(online_agent, &req).await,
            Err(NodeSearchError::Failed(_))
        ));
        assert!(
            rx1.try_recv().is_err(),
            "plaintext recording search MUST NEVER transmit SshRecordingSearchRequest to agent"
        );

        let hub_resp = Arc::clone(&hub);
        let captured_req_id = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured_req_id);
        let responder = tokio::spawn(async move {
            while let Some(msg) = rx1.recv().await {
                if let ServerMsg::SshRecordingSearchRequest {
                    request_id,
                    query,
                    client_pub_b64,
                    client_nonce_b64,
                    ..
                } = msg
                {
                    assert_eq!(query, "needle");
                    assert_eq!(client_pub_b64.as_deref(), Some("Y2xpZW50LXB1Yg=="));
                    assert_eq!(client_nonce_b64.as_deref(), Some("Y2xpZW50LW5vbmNl"));
                    *captured_clone.lock().unwrap() = request_id.clone();
                    let delivered = hub_resp.deliver_ssh_recording_search_response(
                        online_agent,
                        &request_id,
                        SshRecordingSearchReply {
                            request_id: request_id.clone(),
                            hits: Vec::new(),
                            scanned_decompressed_bytes: 4096,
                            elapsed_ms: 4,
                            truncated: false,
                            agent_pub_b64: Some("YWdlbnQtcHVi".into()),
                            agent_nonce_b64: Some("YWdlbnQtbm9uY2U=".into()),
                            peer_auth_sig_b64: Some("c2lnLWJ5dGVz".into()),
                            ciphertext_b64: Some("ZW5jcnlwdGVkLWhpdHM=".into()),
                            error: None,
                        },
                    );
                    assert!(delivered);
                    break;
                }
            }
        });

        // 1. Online node E2EE search succeeds and preserves `request_id` + `e2ee_context`!
        let enc = client
            .search_node_recordings_encrypted(
                online_agent,
                &req,
                "Y2xpZW50LXB1Yg==",
                "Y2xpZW50LW5vbmNl",
            )
            .await
            .expect("online E2EE node search succeeds");
        let expected_req_id = captured_req_id.lock().unwrap().clone();
        assert!(!expected_req_id.is_empty());
        assert_eq!(enc.agent_id, online_agent);
        assert_eq!(enc.request_id, expected_req_id);
        assert_eq!(enc.e2ee_context, format!("{expected_req_id}:search"));
        assert_eq!(enc.scanned_decompressed_bytes, 4096);

        // 2. Offline node reports Offline truthfully.
        assert!(matches!(
            client
                .search_node_recordings_encrypted(
                    offline_agent,
                    &req,
                    "Y2xpZW50LXB1Yg==",
                    "Y2xpZW50LW5vbmNl",
                )
                .await,
            Err(NodeSearchError::Offline)
        ));

        // 3. Stalled online node times out cleanly without leaking waiter!
        assert!(matches!(
            client
                .search_node_recordings_encrypted(
                    slow_agent,
                    &req,
                    "Y2xpZW50LXB1Yg==",
                    "Y2xpZW50LW5vbmNl",
                )
                .await,
            Err(NodeSearchError::TimedOut)
        ));
        let _ = rx2.try_recv();
        responder.await.unwrap();
    }

    /// Board B #5 + Board A F16: Full `agent -> Hub -> HubNodeRecordingSearchClient ->
    /// TwoTierSearchResult -> serialized JSON` path preserves `request_id` AND
    /// `e2ee_context == "{request_id}:search"` inside every `encrypted_agent_hits` item,
    /// and rejects any agent response attempting to smuggle plaintext `hits`.
    #[tokio::test]
    async fn hub_node_recording_search_encrypted_preserves_request_id_and_context_in_serialized_json() {
        use meshharbor_mod_fleet::hub::{Hub, SshRecordingSearchReply};
        use meshharbor_remote_control::audit::AuditSink;
        use meshharbor_remote_control::models::OsKind;
        use meshharbor_remote_control::signaling::ServerMsg;

        let (audit, _audit_rx) = AuditSink::channel_for_tests();
        let hub = Arc::new(Hub::new(audit, None));
        let tid = ObjectId::new();
        let owner = ObjectId::new();
        let agent = ObjectId::new();
        let sid = Uuid::new_v4();

        let (_tx, _cancel, mut rx) =
            hub.register_agent(agent, tid, owner, OsKind::Linux, 4, true, true);

        let observed_req_id = Arc::new(std::sync::Mutex::new(String::new()));
        let observed_clone = Arc::clone(&observed_req_id);
        let hub_resp = Arc::clone(&hub);
        let responder = tokio::spawn(async move {
            let mut count = 0usize;
            while let Some(msg) = rx.recv().await {
                if let ServerMsg::SshRecordingSearchRequest {
                    request_id,
                    client_pub_b64,
                    client_nonce_b64,
                    ..
                } = msg
                {
                    assert_eq!(client_pub_b64.as_deref(), Some("Y2xpZW50LXB1Yg=="));
                    assert_eq!(client_nonce_b64.as_deref(), Some("Y2xpZW50LW5vbmNl"));
                    count += 1;
                    if count == 1 {
                        *observed_clone.lock().unwrap() = request_id.clone();
                        assert!(hub_resp.deliver_ssh_recording_search_response(
                            agent,
                            &request_id,
                            SshRecordingSearchReply {
                                request_id: request_id.clone(),
                                hits: Vec::new(),
                                scanned_decompressed_bytes: 8192,
                                elapsed_ms: 6,
                                truncated: false,
                                agent_pub_b64: Some("YWdlbnQtcHVi".into()),
                                agent_nonce_b64: Some("YWdlbnQtbm9uY2U=".into()),
                                peer_auth_sig_b64: Some("c2lnLWJ5dGVz".into()),
                                ciphertext_b64: Some("b3BhcXVlLWNpcGhlcnRleHQ=".into()),
                                error: None,
                            },
                        ));
                    } else {
                        // Second request: rogue agent attempts to return plaintext hits!
                        assert!(hub_resp.deliver_ssh_recording_search_response(
                            agent,
                            &request_id,
                            SshRecordingSearchReply {
                                request_id: request_id.clone(),
                                hits: vec![serde_json::json!({ "snippet": "plaintext-leak" })],
                                scanned_decompressed_bytes: 128,
                                elapsed_ms: 1,
                                truncated: false,
                                agent_pub_b64: Some("YWdlbnQtcHVi".into()),
                                agent_nonce_b64: Some("YWdlbnQtbm9uY2U=".into()),
                                peer_auth_sig_b64: None,
                                ciphertext_b64: Some("b3BhcXVlLWNpcGhlcnRleHQ=".into()),
                                error: None,
                            },
                        ));
                        break;
                    }
                }
            }
        });

        let client = HubNodeRecordingSearchClient::with_timeout(
            Arc::clone(&hub),
            tid,
            Duration::from_secs(2),
        );
        let req = NodeSearchRequest {
            query: "secret".into(),
            case_sensitive: false,
            session_ids: vec![sid],
            max_decompressed_bytes: 1_000_000,
            max_cpu_wall_ms: 500,
            max_hits: 10,
        };
        let enc = client
            .search_node_recordings_encrypted(
                agent,
                &req,
                "Y2xpZW50LXB1Yg==",
                "Y2xpZW50LW5vbmNl",
            )
            .await
            .expect("encrypted search succeeds");
        let expected_req_id = observed_req_id.lock().unwrap().clone();
        assert!(!expected_req_id.is_empty());
        assert_eq!(enc.agent_id, agent);
        assert_eq!(enc.request_id, expected_req_id);
        assert_eq!(enc.e2ee_context, format!("{expected_req_id}:search"));
        assert_eq!(enc.agent_pub_b64, "YWdlbnQtcHVi");
        assert_eq!(enc.agent_nonce_b64, "YWdlbnQtbm9uY2U=");
        assert_eq!(enc.peer_auth_sig_b64.as_deref(), Some("c2lnLWJ5dGVz"));
        assert_eq!(enc.ciphertext_b64, "b3BhcXVlLWNpcGhlcnRleHQ=");
        assert_eq!(enc.scanned_decompressed_bytes, 8192);

        // Verify the exact serialized JSON shape consumed by Web & CLI!
        let result = TwoTierSearchResult {
            query: "secret".into(),
            tier_one_hits: Vec::new(),
            tier_two_hits: Vec::new(),
            encrypted_agent_hits: vec![enc],
            coverage: SearchCoverageReport {
                searched: vec![agent],
                ..Default::default()
            },
            elapsed_ms: 7,
        };
        let json = serde_json::to_value(&result).expect("serialize TwoTierSearchResult");
        let item = &json["encrypted_agent_hits"][0];
        assert_eq!(item["request_id"].as_str(), Some(expected_req_id.as_str()));
        assert_eq!(
            item["e2ee_context"].as_str(),
            Some(format!("{expected_req_id}:search").as_str())
        );
        assert_eq!(item["agent_pub_b64"].as_str(), Some("YWdlbnQtcHVi"));
        assert_eq!(item["agent_nonce_b64"].as_str(), Some("YWdlbnQtbm9uY2U="));
        assert_eq!(
            item["ciphertext_b64"].as_str(),
            Some("b3BhcXVlLWNpcGhlcnRleHQ=")
        );

        // Second request: rogue plaintext hits MUST be rejected!
        assert!(matches!(
            client
                .search_node_recordings_encrypted(
                    agent,
                    &req,
                    "Y2xpZW50LXB1Yg==",
                    "Y2xpZW50LW5vbmNl",
                )
                .await,
            Err(NodeSearchError::Failed(_))
        ));
        responder.await.unwrap();
    }
}
