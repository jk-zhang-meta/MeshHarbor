// SPDX-License-Identifier: MPL-2.0
//! One recipient-approved connection from a live SSH work session.
use crate::native_auth::{bounded_json, server_base};
use anyhow::{Result, anyhow, bail};
use meshharbor_id::ObjectId;
use meshharbor_node_core::{http_client, management_path as mp};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout_at};
use tracing::instrument::WithSubscriber;

pub(crate) const CONTEXT_ENV: &str = "MESHHARBOR_RETURN_CONTEXT";
pub(crate) const SERVER_ENV: &str = "MESHHARBOR_RETURN_SERVER";
const APPROVAL_SECS: u64 = 120;
const POLL_DELAY: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Started {
    request_id: String,
    code: String,
    poll_token: String,
    expires_in_secs: u64,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Poll {
    Pending {},
    Approved {
        id: String,
        name: String,
        host_pubkey: String,
    },
}

struct Approval {
    endpoint: String,
    token: String,
    agent: ObjectId,
    host_pubkey: String,
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn server(raw: &str) -> Result<String> {
    let base = server_base(raw)?;
    // Reject URL parser rewrites of the authority or path (including dot
    // segments, backslashes and alternate spellings of loopback IPs).
    if raw.strip_suffix('/').unwrap_or(raw) != base
        || raw.len() > 2048
        || raw.contains(['@', '%', '\\'])
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || reqwest::Url::parse(&base).is_ok_and(|u| u.port() == Some(0))
    {
        bail!("Invalid return SSH server address");
    }
    Ok(base)
}

fn bearer(token: &str) -> Result<HeaderValue> {
    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| anyhow!("Invalid return SSH authorization"))?;
    value.set_sensitive(true);
    Ok(value)
}

impl Started {
    fn display_code(&self) -> Result<String> {
        if !lower_hex(&self.request_id, 24)
            || self.expires_in_secs != APPROVAL_SECS
            || !self
                .poll_token
                .strip_prefix("mhpol_")
                .is_some_and(|s| lower_hex(s, 64))
            || self.code.len() != 12
            || !self
                .code
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        {
            bail!("Invalid return SSH request response");
        }
        Ok(format!(
            "{}-{}-{}",
            &self.code[..4],
            &self.code[4..8],
            &self.code[8..]
        ))
    }
}

async fn request(
    base: &str,
    context: &str,
    public_key: &str,
    session_secs: u64,
    show_code: impl FnOnce(&str),
) -> Result<Approval> {
    if !lower_hex(context, 64) || !(1..=3600).contains(&session_secs) {
        bail!("Invalid SSH work session or duration");
    }
    let server = server(base)?;
    let requests = reqwest::Url::parse(&format!("{server}/api/return-access/ssh/requests"))?;
    // The work session fixes the origin. Ignore the shared host's proxy
    // preferences and replace its management resolver with direct DNS.
    let client = mp::route_http_candidate(
        http_client::builder_with(false),
        requests
            .host_str()
            .ok_or_else(|| anyhow!("Missing return SSH host"))?,
        mp::Candidate::Direct,
    )
    .redirect(reqwest::redirect::Policy::none())
    .connect_timeout(Duration::from_secs(3))
    .timeout(Duration::from_secs(6))
    .build()
    .map_err(|_| anyhow!("Cannot initialize return SSH client"))?;
    let deadline = Instant::now() + Duration::from_secs(APPROVAL_SECS);
    let response = client
        .post(requests.as_str())
        .header(AUTHORIZATION, bearer(&format!("mhctx_{context}"))?)
        .json(&serde_json::json!({"public_key":public_key,"session_secs":session_secs}))
        .send()
        .await
        .map_err(|_| anyhow!("Return SSH request failed"))?;
    if !response.status().is_success() {
        bail!(
            "Return SSH request refused (HTTP {})",
            response.status().as_u16()
        );
    }
    let started: Started = bounded_json(response).await?;
    show_code(&started.display_code()?);
    let endpoint = format!("{requests}/{}", started.request_id);
    timeout_at(deadline, async {
        loop {
            sleep(POLL_DELAY).await;
            if Instant::now() >= deadline {
                bail!("Return SSH approval expired");
            }
            let response = client
                .get(&endpoint)
                .header(AUTHORIZATION, bearer(&started.poll_token)?)
                .send()
                .await
                .map_err(|_| anyhow!("Return SSH approval lookup failed"))?;
            if !response.status().is_success() {
                bail!(
                    "Return SSH approval refused (HTTP {})",
                    response.status().as_u16()
                );
            }
            match bounded_json(response).await? {
                Poll::Pending {} => continue,
                Poll::Approved {
                    id,
                    name,
                    host_pubkey,
                } => {
                    if !lower_hex(&id, 24)
                        || name.trim().is_empty()
                        || name.chars().any(char::is_control)
                    {
                        bail!("Invalid approved SSH device");
                    }
                    let agent = ObjectId::parse_str(id)
                        .map_err(|_| anyhow!("Invalid approved SSH device"))?;
                    return Ok(Approval {
                        endpoint,
                        token: started.poll_token,
                        agent,
                        host_pubkey,
                    });
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("Return SSH approval expired"))?
}

fn session_key() -> Result<(ssh_key::PrivateKey, String)> {
    let mut key = crate::sshcmd::mint_session_key()?;
    key.set_comment("");
    let public = key.public_key().to_openssh()?;
    Ok((key, public))
}

fn show_approval(code: &str) {
    eprintln!("Return SSH code {code} (valid for 2 minutes)");
    eprintln!(
        "On your own trusted device, sign in to MeshHarbor in a browser. \
         Enter this code, select your intended device and approve this connection."
    );
}

pub(crate) async fn run(session_secs: u64, args: &[String]) -> Result<i32> {
    let session_var = |name| {
        std::env::var(name)
            .map_err(|_| anyhow!("return-ssh requires a live MeshHarbor SSH work session"))
    };
    let context = session_var(CONTEXT_ENV)?;
    let server = session_var(SERVER_ENV)?;
    let (key, public) = session_key()?;
    // Embedded CLI callers may have enabled verbose transport tracing.
    let approval = request(&server, &context, &public, session_secs, show_approval)
        .with_subscriber(tracing::subscriber::NoSubscriber::default())
        .await?;
    drop(context);
    crate::share_sshcmd::run_pinned(&approval.host_pubkey, key, args, move |hook| {
        crate::forward::run_return_ssh_transport(
            approval.endpoint,
            approval.token,
            public,
            approval.agent,
            hook,
        )
        .with_subscriber(tracing::subscriber::NoSubscriber::default())
    })
    .await
    // Signaling errors can contain peer-supplied text. The only returned
    // remote output belongs to the authenticated SSH process itself.
    .map_err(|_| anyhow!("Return SSH connection failed"))
}

#[cfg(test)]
mod tests;
