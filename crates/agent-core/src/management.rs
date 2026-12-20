// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Device-owned, explicit management consent. These requests never use
//! account sessions, redirects, or URLs supplied by the management response.

use crate::{
    config::AgentConfig,
    device_invite::{self, Redeemed},
};
use anyhow::{Result, anyhow, bail, ensure};
use meshharbor_remote_control::models::DeviceAccessFeatures;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::time::Duration;

const ENDPOINT: &str = "/api/agent/self/management";
const MAX_REPLY: usize = 64 * 1024;

/// Require exact canonical base paths. This rejects paths which the HTTP
/// parser would rewrite and plaintext except literal loopback test servers.
pub fn server_base(server: &str) -> Result<String> {
    let raw = device_invite::validate_server_url(server, false)?;
    let parsed = reqwest::Url::parse(&raw).map_err(|_| anyhow!("invalid management server"))?;
    let canonical = parsed.as_str().trim_end_matches('/');
    ensure!(
        server.trim_end_matches('/') == canonical
            && !parsed.path().contains("//")
            && !server.contains(['\\', '%'])
            && !server.ends_with("//"),
        "management requires a canonical server address"
    );
    if parsed.scheme() == "http" {
        ensure!(
            parsed.host_str().is_some_and(|host| host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())),
            "management requires HTTPS"
        );
    }
    Ok(canonical.to_owned())
}

pub(crate) fn client() -> Result<reqwest::Client> {
    crate::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| anyhow!("could not initialize management client"))
}

/// Never copy raw response text or a deserialization error containing secrets
/// into an elevated-helper result or LocalAPI diagnostic.
pub(crate) async fn answer<T: DeserializeOwned>(req: reqwest::RequestBuilder) -> Result<T> {
    let mut res = req
        .send()
        .await
        .map_err(|_| anyhow!("management server unavailable"))?;
    if !res.status().is_success() {
        if res.status() == reqwest::StatusCode::CONFLICT {
            bail!("management changed on this device; refresh before trying again");
        }
        bail!(
            "management request refused (HTTP {})",
            res.status().as_u16()
        );
    }
    let mut body = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|_| anyhow!("incomplete management response"))?
    {
        ensure!(
            chunk.len() <= MAX_REPLY - body.len(),
            "management response too large"
        );
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| anyhow!("invalid management response"))
}

/// Whitelisted wire fields. No unknown field is forwarded to a UI.
#[derive(Clone, Deserialize, Serialize)]
pub struct Status {
    pub agent_id: String,
    pub tenant_id: String,
    pub device_name: String,
    pub operator: String,
    pub kind: String,
    pub active: bool,
    pub can_enable: bool,
    pub can_withdraw: bool,
    pub cleanup_pending: bool,
    pub revision: String,
    #[serde(default, skip_serializing)]
    pub invite_id: Option<String>,
    #[serde(default, skip_serializing)]
    pub device_removed: Option<bool>,
}

pub fn valid_revision(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_id(value: &str) -> bool {
    value.len() == 24 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_status(row: Status, agent: &str, tenant: &str) -> Result<Status> {
    ensure!(
        row.agent_id == agent
            && row.tenant_id == tenant
            && valid_revision(&row.revision)
            && (!row.active || row.can_withdraw)
            && (!(row.active || row.can_enable) || !row.operator.trim().is_empty())
            && (!row.cleanup_pending || (row.can_withdraw && !row.active && !row.can_enable))
            && matches!(row.kind.as_str(), "account" | "invite" | "managed")
            && [row.device_name.as_str(), row.operator.as_str()]
                .iter()
                .all(|s| s.len() <= 512 && !s.chars().any(char::is_control)),
        "management response does not match this enrollment"
    );
    if row.kind == "managed" {
        ensure!(
            row.invite_id.as_deref().is_some_and(valid_id),
            "invalid managed invitation"
        );
    }
    Ok(row)
}

pub async fn status(server: &str, agent: &str, tenant: &str, token: &str) -> Result<Status> {
    ensure!(
        !token.is_empty() && !agent.is_empty() && !tenant.is_empty(),
        "missing management identity"
    );
    let server = server_base(server)?;
    let row = answer(
        client()?
            .get(format!("{server}{ENDPOINT}"))
            .bearer_auth(token),
    )
    .await?;
    validate_status(row, agent, tenant)
}

pub async fn set(
    server: &str,
    token: &str,
    current: &Status,
    revision: &str,
    enabled: bool,
) -> Result<Status> {
    ensure!(
        valid_revision(revision) && revision == current.revision,
        "management revision changed; refresh this device"
    );
    if (enabled && current.active) || (!enabled && !current.can_withdraw) {
        return Ok(current.clone());
    }
    ensure!(
        !enabled || (current.can_enable && !current.can_withdraw && !current.cleanup_pending),
        "management is not available for this enrollment"
    );
    let server = server_base(server)?;
    let row = answer(
        client()?
            .post(format!("{server}{ENDPOINT}"))
            .bearer_auth(token)
            .json(&serde_json::json!({"revision":revision,"enabled":enabled})),
    )
    .await?;
    let row = validate_status(row, &current.agent_id, &current.tenant_id)?;
    ensure!(
        row.kind == current.kind
            && (!enabled || row.operator == current.operator)
            && row.invite_id == current.invite_id
            && (row.device_removed != Some(true) || (!enabled && row.kind == "managed"))
            && (row.kind != "managed" || enabled || row.device_removed.is_some()),
        "management enrollment changed during confirmation"
    );
    ensure!(
        row.active == enabled && !row.cleanup_pending && (enabled || !row.can_withdraw),
        "management change was not confirmed"
    );
    Ok(row)
}

/// The managed access ceiling cannot grant a route to the local network.
pub fn features() -> DeviceAccessFeatures {
    DeviceAccessFeatures {
        network: false,
        ..DeviceAccessFeatures::all()
    }
}

pub fn valid_code(code: &str) -> bool {
    code.len() == 64
        && code
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub async fn redeem(
    server: &str,
    code: &str,
    name: &str,
    machine_id: &str,
) -> Result<(Redeemed, AgentConfig)> {
    ensure!(valid_code(code), "invalid managed enrollment code");
    let server = server_base(server)?;
    let name = device_invite::validate_device_name(name)?;
    let install = crate::enrollment::resolve_install(None, None)?;
    let redeemed:Redeemed=answer(client()?.post(format!("{server}/api/native/managed-devices/redeem"))
        .json(&serde_json::json!({"code":code,"device_name":name,"device_os":std::env::consts::OS}))).await?;
    ensure!(
        !redeemed.attached
            && valid_id(&redeemed.invite_id)
            && valid_id(&redeemed.tenant_id)
            && !redeemed.inviter.trim().is_empty()
            && redeemed.features == Some(features())
            && !redeemed.device_proof.trim().is_empty()
            && redeemed.access_until_ms > 0,
        "invalid managed enrollment offer"
    );
    let token = redeemed
        .enrollment_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("missing managed enrollment proof"))?;
    let cfg = crate::enrollment::enroll_managed(crate::enrollment::EnrollInputs {
        server_url: &server,
        enrollment_token: token,
        machine_id,
        machine_name: &name,
        install: Some(install),
    })
    .await?;
    ensure!(
        cfg.tenant_id == redeemed.tenant_id && valid_id(&cfg.agent_id),
        "managed enrollment identity changed"
    );
    Ok((redeemed, cfg))
}

/// Only a freshly issued, uncommitted enrollment may be rolled back here.
pub async fn abandon(fresh: &AgentConfig, redeemed: &Redeemed) -> Result<()> {
    ensure!(
        !redeemed.attached
            && fresh.tenant_id == redeemed.tenant_id
            && valid_id(&redeemed.invite_id),
        "refusing to remove an unrelated enrollment"
    );
    let server = server_base(&fresh.server_url)?;
    let reply: serde_json::Value = answer(
        client()?
            .post(format!(
                "{server}/api/agent/self/temporary/{}/leave",
                redeemed.invite_id
            ))
            .bearer_auth(&fresh.agent_token)
            .json(&serde_json::json!({})),
    )
    .await?;
    ensure!(
        reply["device_removed"].as_bool() == Some(true),
        "the server has not confirmed removal of the new enrollment"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_requires_a_clean_https_server_and_an_exact_ticket() {
        for invalid in [
            "https://operator@example.invalid/prefix",
            "http://example.invalid",
            "https://example.invalid/prefix?a=b",
            "https://example.invalid/path#fragment",
            "https://example.invalid/a/../b",
            "https://example.invalid/path%2fadmin",
            "https://example.invalid/a//b",
            "http://localhost:8080",
            "http://127.1",
        ] {
            assert!(server_base(invalid).is_err());
        }
        assert_eq!(
            server_base("https://example.invalid/root/").unwrap(),
            "https://example.invalid/root"
        );
        assert_eq!(
            server_base("http://127.0.0.1:8080/root").unwrap(),
            "http://127.0.0.1:8080/root"
        );
        assert!(valid_code(&"a".repeat(64)));
        for bad in [
            "A".repeat(64),
            "1".repeat(63),
            "a".repeat(65),
            format!("{} ", "b".repeat(63)),
        ] {
            assert!(!valid_code(&bad));
        }
        assert!(!features().network);
    }

    #[test]
    fn management_status_is_bound_and_never_relays_remote_credentials() {
        let row: Status = serde_json::from_value(serde_json::json!({
            "agent_id":"agent","tenant_id":"org","device_name":"device","operator":"owner",
            "kind":"managed","active":true,"can_enable":false,"can_withdraw":true,"cleanup_pending":false,"revision":"R",
            "invite_id":"d".repeat(24),"agent_token":"private","device_proof":"secret",
            "server_url":"https://other.invalid"
        }))
        .unwrap();
        assert!(validate_status(row.clone(), "wrong", "org").is_err());
        assert!(validate_status(row.clone(), "agent", "wrong").is_err());
        let visible =
            serde_json::to_value(validate_status(row.clone(), "agent", "org").unwrap()).unwrap();
        for absent in ["invite_id", "agent_token", "device_proof", "server_url"] {
            assert!(visible.get(absent).is_none());
        }
        assert!(
            validate_status(
                Status {
                    invite_id: None,
                    ..row.clone()
                },
                "agent",
                "org"
            )
            .is_err()
        );
        assert!(
            validate_status(
                Status {
                    revision: String::new(),
                    ..row
                },
                "agent",
                "org"
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn management_redirect_never_carries_a_ticket_or_identity_to_another_url() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unrelated = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", source.local_addr().unwrap());
        let remote = async {
            let (mut socket, _) = source.accept().await.unwrap();
            let mut buffer = [0; 4096];
            socket.read(&mut buffer).await.unwrap();
            let reply = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/unrelated\r\nContent-Length: 7\r\nConnection: close\r\n\r\nprivate",
                unrelated.local_addr().unwrap()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        };
        let exercise = async {
            let (_, result) = tokio::join!(
                remote,
                answer::<serde_json::Value>(
                    client()
                        .unwrap()
                        .post(endpoint)
                        .bearer_auth("fixture")
                        .json(&serde_json::json!({"code":"fixture"}))
                )
            );
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("307") && !error.contains("private") && !error.contains("fixture")
            );
            assert!(
                tokio::time::timeout(Duration::from_millis(50), unrelated.accept())
                    .await
                    .is_err()
            );
        };
        tokio::time::timeout(Duration::from_secs(4), exercise)
            .await
            .unwrap();
    }
}
