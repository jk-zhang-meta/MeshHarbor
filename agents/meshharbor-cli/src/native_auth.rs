// SPDX-License-Identifier: MPL-2.0
//! One-shot native shared-SSH password proof. No browser session export, refresh,
//! or storage. A managed login also requires an explicit device code and
//! returns a bearer restricted to one named SSH share.
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::time::Duration;
const MAX_BODY: usize = 32 * 1024;

pub(crate) fn server_base(raw: &str) -> Result<String> {
    let mut url = reqwest::Url::parse(raw).map_err(|_| anyhow::anyhow!("Invalid server URL"))?;
    // HTTP is test-only literal loopback, never a DNS name (even localhost).
    let loopback = url.host_str().is_some_and(|h| {
        h.trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if !(matches!(url.scheme(), "https") || url.scheme() == "http" && loopback) {
        bail!("Native authentication requires HTTPS (only literal loopback IP HTTP is allowed)");
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path().contains('%')
        || url.path().contains("//")
    {
        bail!("Server URL must have an unambiguous prefix and no userinfo/query/fragment");
    }
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Ok(url.to_string().trim_end_matches('/').to_owned())
}
/// Pure normalization: never log raw input before rejecting embedded secrets.
pub(crate) fn legacy_server_base(raw: &str) -> Result<String> {
    let secured = meshharbor_remote_control::server_url::secure(raw, false);
    server_base(&secured.url)
}
pub(crate) fn http_client(server: &str) -> Result<reqwest::Client> {
    let server = server_base(server)?;
    // FR-135 — no proxy, unless the device opted in (`use_system_proxy`).
    let mut builder = meshharbor_node_core::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6));
    // A literal local HTTP request must not escape through HTTP_PROXY/ALL_PROXY,
    // even on a device that opted into its proxies: the password is in plaintext.
    if server.starts_with("http://") {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}
pub(crate) async fn bounded_json<T: DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T> {
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BODY as u64)
    {
        bail!("Server response exceeds native authentication limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("Reading bounded server response failed"))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_BODY {
            bail!("Server response exceeds native authentication limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("Invalid bounded server response"))
}
#[derive(Deserialize)]
struct LoginResponse {
    access_token: String,
    expires_in: u64,
    user_id: String,
}
#[cfg(test)]
async fn login(server: &str, share: &str, email: &str, password: String) -> Result<String> {
    login_with_confirmation(server, share, email, password, || async {
        bail!("Unexpected confirmation request")
    })
    .await
}

/// Never prompt on an arbitrary error or follow a redirect. A single,
/// explicit response from the configured server can request a device code.
async fn login_with_confirmation<F, Fut>(
    server: &str,
    share: &str,
    email: &str,
    password: String,
    prompt: F,
) -> Result<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let server = server_base(server)?;
    let share = meshharbor_id::ObjectId::parse_str(share)
        .map_err(|_| anyhow::anyhow!("Exact share ID required"))?;
    if !valid_email(email) || password.is_empty() || password.len() > 4096 {
        bail!("Account email and nonempty password required");
    }
    let http = http_client(&server)?;
    let endpoint = format!("{server}/api/auth/native/share-ssh/login");
    let mut body = serde_json::json!({"email":email.trim(),"password":password,"share_grant_id":share.to_hex()});
    let send = |body: &serde_json::Value| http.post(&endpoint).json(body).send();
    let mut response = send(&body)
        .await
        .map_err(|_| anyhow::anyhow!("Native authentication request failed"))?;
    if response.status() == reqwest::StatusCode::PRECONDITION_REQUIRED {
        let challenge: serde_json::Value = bounded_json(response).await?;
        if challenge != serde_json::json!({"error":"ssh_pairing_required"}) {
            bail!("Unexpected shared SSH confirmation request");
        }
        let typed = prompt().await?;
        let code = typed.trim().replace([' ', '-'], "");
        if typed.len() > 48 || code.len() != 20 || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("A fresh MeshHarbor device code is required");
        }
        body["pairing_code"] = serde_json::Value::String(code);
        response = send(&body)
            .await
            .map_err(|_| anyhow::anyhow!("Device confirmation request failed"))?;
    }
    if !response.status().is_success() {
        bail!("Native authentication refused (HTTP {})", response.status());
    }
    let body: LoginResponse = bounded_json(response).await?;
    if body.access_token.is_empty()
        || body.access_token.len() > 16 * 1024
        || body.expires_in == 0
        || meshharbor_id::ObjectId::parse_str(&body.user_id).is_err()
    {
        bail!("Invalid native authentication response");
    }
    Ok(body.access_token)
}
fn valid_email(email: &str) -> bool {
    let email = email.trim();
    email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(a, b)| !a.is_empty() && b.contains('.'))
        && !email.chars().any(|c| c.is_control() || c.is_whitespace())
}
pub async fn interactive(
    server: &str,
    share: &str,
    email: &str,
    session_secs: u64,
    args: &[String],
) -> Result<i32> {
    let server = server_base(server)?;
    meshharbor_id::ObjectId::parse_str(share)
        .map_err(|_| anyhow::anyhow!("Exact share ID required"))?;
    if !valid_email(email) {
        bail!("Account email required (--email)");
    }
    eprintln!(
        "One-shot account login: no credential is saved. Required MFA is unsupported and refused. SSH shell is not a sandbox."
    );
    let password =
        tokio::task::spawn_blocking(|| rpassword::prompt_password("MeshHarbor account password: "))
            .await
            .map_err(|_| anyhow::anyhow!("Password prompt failed"))?
            .map_err(|_| anyhow::anyhow!("Password terminal input failed"))?;
    let token = login_with_confirmation(&server, share, email, password, || async {
        eprintln!("Confirm only this SSH share {share} on {server}. Run mh grants pair on your approved device.");
        tokio::task::spawn_blocking(|| rpassword::prompt_password("One-time device code: "))
            .await
            .map_err(|_|anyhow::anyhow!("Device confirmation prompt failed"))?
            .map_err(|_|anyhow::anyhow!("Device confirmation input failed"))
    }).await?;
    crate::share_sshcmd::run_with_token(&server, share, token, session_secs, args).await
}

#[derive(Deserialize)]
struct StartAuthorizationResponse {
    authorization_id: String,
    user_code: String,
    device_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct ExchangeScopeResponse {
    operation: String,
    share_grant_id: String,
    device_id: String,
    recipient_user_id: String,
    public_key: String,
    session_secs: u64,
}

#[derive(Deserialize)]
struct ExchangeAuthorizationResponse {
    grant: String,
    expires_in: u64,
    scope: ExchangeScopeResponse,
}

pub async fn browser_approve(
    server: &str,
    share: &str,
    session_secs: u64,
    args: &[String],
) -> Result<i32> {
    let server = server_base(server)?;
    let share = meshharbor_id::ObjectId::parse_str(share)
        .map_err(|_| anyhow::anyhow!("Exact share ID required"))?;
    let requested_secs = if session_secs == 0 {
        meshharbor_remote_control::models::ssh_limits::MAX_SESSION_SECS
    } else {
        meshharbor_remote_control::models::ssh_limits::clamp_session_secs(session_secs)
    };
    let key = crate::sshcmd::mint_session_key()?;
    let public_key = key.public_key().to_openssh()?;
    let code_verifier = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let client = http_client(&server)?;
    let start_res = client
        .post(format!("{server}/api/native/share-ssh/authorizations"))
        .json(&serde_json::json!({
            "share_grant_id": share.to_hex(),
            "public_key": public_key,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "session_secs": requested_secs,
        }))
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Native SSH authorization start request failed"))?;
    if !start_res.status().is_success() {
        bail!(
            "Native SSH authorization start refused (HTTP {})",
            start_res.status()
        );
    }
    let started: StartAuthorizationResponse = bounded_json(start_res).await?;
    if meshharbor_id::ObjectId::parse_str(&started.authorization_id).is_err()
        || started.user_code.len() != 12
        || started.device_code.len() != 43
        || started.expires_in == 0
        || started.verification_uri.is_empty()
    {
        bail!("Invalid native SSH authorization start response");
    }
    eprintln!(
        "MH_NATIVE_SSH_APPROVAL verification_uri={} authorization_id={} user_code={}",
        started.verification_uri, started.authorization_id, started.user_code
    );
    let poll_sleep = if server.starts_with("http://127.0.0.1") || server.starts_with("http://[::1]")
    {
        Duration::from_millis(200)
    } else {
        Duration::from_secs(started.interval.clamp(1, 5))
    };
    let deadline =
        std::time::Instant::now() + Duration::from_secs(started.expires_in.clamp(1, 300));
    let mut exchanged = None;
    for _ in 0..60 {
        if std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(poll_sleep).await;
        let res = client
            .post(format!(
                "{server}/api/native/share-ssh/authorizations/exchange"
            ))
            .json(&serde_json::json!({
                "device_code": started.device_code,
                "code_verifier": code_verifier,
            }))
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Native SSH authorization exchange request failed"))?;
        if res.status() == reqwest::StatusCode::CONFLICT {
            continue;
        }
        if !res.status().is_success() {
            bail!(
                "Native SSH authorization exchange refused (HTTP {})",
                res.status()
            );
        }
        let body: ExchangeAuthorizationResponse = bounded_json(res).await?;
        if !body.grant.starts_with("mhssh_")
            || body.grant.len() > 256
            || body.expires_in == 0
            || body.scope.operation != "ssh"
            || body.scope.share_grant_id != share.to_hex()
            || body.scope.public_key != public_key
            || meshharbor_id::ObjectId::parse_str(&body.scope.device_id).is_err()
            || meshharbor_id::ObjectId::parse_str(&body.scope.recipient_user_id).is_err()
        {
            bail!("Invalid native SSH authorization exchange response");
        }
        exchanged = Some(body);
        break;
    }
    let Some(exchanged) = exchanged else {
        bail!("Native SSH authorization timed out waiting for browser approval");
    };
    crate::share_sshcmd::run_with_session_key(
        &server,
        &share.to_hex(),
        exchanged.grant,
        key,
        exchanged.scope.session_secs,
        args,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn one_response(response: Vec<u8>) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/meshharbor", listener.local_addr().unwrap());
        let worker = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                assert!(request.len() < 16384);
                if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..at]).to_ascii_lowercase();
                    let size = headers
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length: ")
                                .and_then(|v| v.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if request.len() >= at + 4 + size {
                        break;
                    }
                }
            }
            socket.write_all(&response).await.unwrap();
            request
        });
        (url, worker)
    }
    #[tokio::test]
    async fn native_auth_requires_explicit_one_time_device_confirmation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/meshharbor", listener.local_addr().unwrap());
        let peer = tokio::spawn(async move {
            for confirming in [false, true] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let mut buf = [0u8; 4096];
                let (headers, body) = loop {
                    let n = socket.read(&mut buf).await.unwrap();
                    assert!(n > 0 && bytes.len() < 16384);
                    bytes.extend_from_slice(&buf[..n]);
                    if let Some(i) = bytes.windows(4).position(|h| h == b"\r\n\r\n")
                        && let Ok(body) =
                            serde_json::from_slice::<serde_json::Value>(&bytes[i + 4..])
                    {
                        break (String::from_utf8_lossy(&bytes[..i]).to_lowercase(), body);
                    }
                };
                assert!(headers.starts_with("post /meshharbor/api/auth/native/share-ssh/login "));
                assert!(!headers.contains("cookie:") && !headers.contains("fixture-password"));
                assert_eq!(body["share_grant_id"], "111111111111111111111111");
                assert_eq!(body.get("pairing_code").is_some(), confirming);
                let (status, reply) = if confirming {
                    assert_eq!(body["pairing_code"], "12345678901234567890");
                    (
                        "200 OK",
                        serde_json::json!({"user_id":"222222222222222222222222","expires_in":600,"access_token":"test-only"}),
                    )
                } else {
                    (
                        "428 Precondition Required",
                        serde_json::json!({"error":"ssh_pairing_required"}),
                    )
                };
                let reply = reply.to_string();
                socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",reply.len()).as_bytes()).await.unwrap();
            }
        });
        let token = login_with_confirmation(
            &url,
            "111111111111111111111111",
            "recipient@example.test",
            "fixture-password".into(),
            || async { Ok("12345-67890-12345-67890".into()) },
        )
        .await
        .unwrap();
        assert_eq!(token, "test-only");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn native_auth_never_prompts_on_unexpected_challenges() {
        let body = r#"{"error":"other"}"#;
        let (url,worker)=one_response(format!("HTTP/1.1 428 Precondition Required\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()).await;
        assert!(
            login_with_confirmation(
                &url,
                "111111111111111111111111",
                "recipient@example.test",
                "fixture-password".into(),
                || async { panic!("unexpected prompt") }
            )
            .await
            .is_err()
        );
        worker.await.unwrap();
    }

    #[test]
    fn native_auth_url_prefix_and_transport_guards() {
        assert_eq!(
            server_base("https://www.itachi.fans/meshharbor/").unwrap(),
            "https://www.itachi.fans/meshharbor"
        );
        assert!(server_base("http://127.0.0.1:3000/meshharbor").is_ok());
        for url in [
            "http://remote.example/meshharbor",
            "http://localhost:3000/meshharbor",
            "https://u:p@example.com",
            "https://example.com/?token=x",
            "https://example.com/#x",
            "file:///tmp/a",
            "https://example.com/a%2fb",
            "https://example.com//a",
        ] {
            assert!(server_base(url).is_err(), "{url}");
        }
    }
    #[tokio::test]
    async fn native_auth_real_http_error_does_not_echo_secret_body() {
        let raw=b"HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\nConnection: close\r\n\r\nSECRET_MUST_NOT_LOG".to_vec();
        let (url, worker) = one_response(raw).await;
        let err = login(
            &url,
            "111111111111111111111111",
            "recipient@example.com",
            "fixture-password".into(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("403"));
        assert!(!err.contains("SECRET"));
        assert!(!err.contains("fixture-password"));
        let request = String::from_utf8(worker.await.unwrap()).unwrap();
        assert!(request.starts_with("POST /meshharbor/api/auth/native/share-ssh/login "));
        assert!(!request.to_ascii_lowercase().contains("cookie:"));
        assert!(request.contains("\"email\":\"recipient@example.com\""));
        assert!(!request.contains("\"username\""));
    }
    #[tokio::test]
    async fn native_auth_real_http_redirect_is_not_followed() {
        let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw=format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",trap.local_addr().unwrap()).into_bytes();
        let (url, worker) = one_response(raw).await;
        let err = login(
            &url,
            "111111111111111111111111",
            "recipient@example.com",
            "fixture-password".into(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("307"));
        worker.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(150), trap.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn native_auth_real_http_oversized_and_invalid_json_are_redacted() {
        for (size, body) in [
            (999999, ""),
            (
                "\"SECRET_INVALID_AUTH_BODY\"".len(),
                "\"SECRET_INVALID_AUTH_BODY\"",
            ),
        ] {
            let raw = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n{body}"
            )
            .into_bytes();
            let (url, worker) = one_response(raw).await;
            let err = login(
                &url,
                "111111111111111111111111",
                "recipient@example.com",
                "fixture-password".into(),
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(!err.contains("SECRET"));
            worker.await.unwrap();
        }
    }
    #[tokio::test]
    async fn native_auth_real_http_valid_access_stays_in_memory() {
        let body=serde_json::json!({"access_token":"fixture-access-memory-only","expires_in":60,"user_id":"222222222222222222222222"}).to_string();
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes();
        let (url, worker) = one_response(raw).await;
        assert_eq!(
            login(
                &url,
                "111111111111111111111111",
                "recipient@example.com",
                "fixture-password".into()
            )
            .await
            .unwrap(),
            "fixture-access-memory-only"
        );
        let request = String::from_utf8(worker.await.unwrap()).unwrap();
        assert!(!request.contains("fixture-access-memory-only"));
        assert!(!request.to_ascii_lowercase().contains("cookie:"));
    }
    #[tokio::test]
    async fn native_auth_real_http_timeout_is_bounded_and_redacted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let worker = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let start = std::time::Instant::now();
        let err = login(
            &url,
            "111111111111111111111111",
            "recipient@example.com",
            "fixture-password".into(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(start.elapsed() < Duration::from_secs(8));
        assert!(!err.contains("fixture-password"));
        worker.abort();
    }
    #[tokio::test]
    #[ignore = "isolated child fixture invoked only by native_auth_proxy_bypass_real_child_process"]
    async fn native_auth_proxy_child_fixture() {
        assert_eq!(
            std::env::var("MH_NATIVE_AUTH_PROXY_CHILD").as_deref(),
            Ok("1")
        );
        let server = std::env::var("MH_NATIVE_AUTH_LOCAL_SERVER").unwrap();
        // Positive control: default reqwest really sees the child's hostile proxy.
        // It carries no credential. Patched login must use the actual local server.
        // fr-135: allowed — the positive control must be reqwest's default, proxy-honouring client.
        let control = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .post(format!("{server}/proxy-control"))
            .body("no-credential-proxy-control")
            .send()
            .await
            .unwrap();
        assert_eq!(control.status().as_u16(), 403);
        let token = login(
            &server,
            "111111111111111111111111",
            "recipient@example.com",
            "synthetic-loopback-password".into(),
        )
        .await
        .unwrap();
        assert_eq!(token, "fixture-memory-access");
    }
    #[tokio::test]
    async fn native_auth_proxy_bypass_real_child_process() {
        let body=serde_json::json!({"access_token":"fixture-memory-access","expires_in":60,"user_id":"222222222222222222222222"}).to_string();
        let (server, target) = one_response(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes(),
        )
        .await;
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let proxy_task = tokio::spawn(async move {
            let mut requests = Vec::new();
            loop {
                let accepted = tokio::select! {_=&mut stop_rx=>break,r=proxy.accept()=>r.unwrap()};
                let (mut socket, _) = accepted;
                let mut bytes = Vec::new();
                let mut buf = [0u8; 1024];
                tokio::time::timeout(Duration::from_secs(2),async {
                    loop {let n=socket.read(&mut buf).await.unwrap();if n==0 {break;}bytes.extend_from_slice(&buf[..n]);assert!(bytes.len()<16384);
                        if let Some(at)=bytes.windows(4).position(|w|w==b"\r\n\r\n") {
                            let headers=String::from_utf8_lossy(&bytes[..at]).to_ascii_lowercase();
                            let len=headers.lines().find_map(|l|l.strip_prefix("content-length: ").and_then(|x|x.parse::<usize>().ok())).unwrap_or(0);
                            if bytes.len()>=at+4+len {break;}
                        }
                    }
                    socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                }).await.unwrap();
                requests.push(bytes);
            }
            requests
        });
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "native_auth::tests::native_auth_proxy_child_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env("MH_NATIVE_AUTH_PROXY_CHILD", "1")
            .env("MH_NATIVE_AUTH_LOCAL_SERVER", server)
            .env("HTTP_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("ALL_PROXY", &proxy_url)
            .env("all_proxy", &proxy_url)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .kill_on_drop(true);
        let outcome = tokio::time::timeout(Duration::from_secs(8), command.output()).await;
        let _ = stop_tx.send(());
        let requests = proxy_task.await.unwrap();
        let ok = outcome
            .as_ref()
            .is_ok_and(|r| r.as_ref().is_ok_and(|o| o.status.success()));
        if !ok {
            target.abort();
        }
        assert!(
            ok,
            "isolated native login failed; no parent-process proxy environment was mutated"
        );
        assert_eq!(
            requests.len(),
            1,
            "only credential-free default-client control may reach proxy"
        );
        assert!(!String::from_utf8_lossy(&requests[0]).contains("synthetic-loopback-password"));
        let local = tokio::time::timeout(Duration::from_secs(1), target)
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&local).contains("synthetic-loopback-password"));
    }
    #[test]
    fn native_auth_invalid_legacy_url_never_reflects_into_real_log_sink() {
        #[derive(Clone)]
        struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let capture = output.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .without_time()
            .with_ansi(false)
            .with_writer(move || Sink(capture.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!("native-auth-sink-positive-control");
            for raw in [
                "http://SECRET_USER:SECRET_PASSWORD@example.com/meshharbor",
                "http://example.com/meshharbor?token=SECRET_QUERY",
            ] {
                let error = legacy_server_base(raw).unwrap_err();
                tracing::warn!(error=%error,"native URL refused");
            }
            assert_eq!(
                legacy_server_base("http://example.com/meshharbor").unwrap(),
                "https://example.com/meshharbor"
            );
        });
        let bytes = output.lock().unwrap();
        let logs = String::from_utf8_lossy(&bytes);
        assert!(logs.contains("native-auth-sink-positive-control"));
        assert!(!logs.contains("SECRET_"));
        assert!(!logs.contains("token="));
        assert!(!logs.contains("example.com"));
    }
}
