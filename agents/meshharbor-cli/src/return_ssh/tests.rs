// SPDX-License-Identifier: MPL-2.0
//! Loopback protocol fixtures. Every proof is generated for one test.
use super::*;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
};

fn random_hex() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}

fn public_key() -> String {
    let (key, wire) = session_key().unwrap();
    assert!(wire.starts_with("ssh-ed25519 ") && wire.matches(char::is_whitespace).count() == 1);
    let parsed = ssh_key::PublicKey::from_openssh(&wire).unwrap();
    assert!(parsed.key_data() == key.public_key().key_data());
    wire
}

fn response() -> Value {
    json!({
        "request_id":ObjectId::new().to_hex(),
        "code":hex::encode_upper(rand::random::<[u8;6]>()),
        "poll_token":format!("mhpol_{}",random_hex()),
        "expires_in_secs":120,
    })
}

#[test]
fn return_ssh_requires_a_canonical_secure_base() {
    for base in [
        "https://example.invalid/mesh",
        "http://127.0.0.1:8080",
        "http://[::1]:8080/prefix",
    ] {
        assert_eq!(server(&format!("{base}/")).unwrap(), base);
    }
    for raw in [
        "http://example.invalid",
        "http://localhost",
        "http://127.1",
        "http://2130706433",
        "https://user@example.invalid",
        "https://@example.invalid",
        "https://example.invalid:0",
        "https://example.invalid/a/../b",
        "https://example.invalid/a//b",
        "https://example.invalid/a%2fb",
        "https://example.invalid\\a",
        "https://example.invalid/\na",
        "https://example.invalid?a",
        "https://example.invalid/#a",
    ] {
        assert!(server(raw).is_err());
    }
}

#[test]
fn return_ssh_checks_every_field_before_display_and_rejects_extra_data() {
    let valid = response();
    let parsed: Started = serde_json::from_value(valid.clone()).unwrap();
    let shown = parsed.display_code().unwrap();
    assert!(shown.len() == 14 && shown.replace('-', "") == parsed.code);
    assert!(bearer(&parsed.poll_token).unwrap().is_sensitive());
    for (field, value) in [
        ("code", json!("a".repeat(12))),
        ("code", json!(format!("{}\x1b", "F".repeat(11)))),
        ("code", json!("F".repeat(13))),
        ("request_id", json!("A".repeat(24))),
        ("request_id", json!("../other")),
        ("poll_token", json!(format!("mhctx_{}", random_hex()))),
        ("poll_token", json!(format!("mhpol_{}\r", random_hex()))),
        ("expires_in_secs", json!(121)),
    ] {
        let mut raw = valid.clone();
        raw[field] = value;
        let started: Started = serde_json::from_value(raw).unwrap();
        assert!(started.display_code().is_err());
    }
    let mut unknown = valid;
    unknown["redirect"] = json!("https://example.invalid");
    assert!(serde_json::from_value::<Started>(unknown).is_err());
    for invalid in [
        json!({"state":"denied"}),
        json!({"state":"pending","extra":true}),
        json!({"state":"approved","id":ObjectId::new().to_hex(),"name":"work"}),
        json!({"state":"approved","id":ObjectId::new().to_hex(),"name":"work","host_pubkey":public_key(),"session_secs":120}),
    ] {
        assert!(serde_json::from_value::<Poll>(invalid).is_err());
    }
}

#[tokio::test]
async fn return_ssh_does_not_contact_a_server_for_invalid_context() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", peer.local_addr().unwrap());
    for context in [
        String::new(),
        "F".repeat(64),
        random_hex()[..63].to_owned(),
        format!("{}\n", random_hex()),
    ] {
        let err = request(&base, &context, &public_key(), 900, |_| {
            panic!("unexpected approval")
        })
        .await
        .err()
        .unwrap();
        assert!(err.to_string() == "Invalid SSH work session or duration");
    }
    assert!(
        timeout(Duration::from_millis(50), peer.accept())
            .await
            .is_err()
    );
}

/// Check the request without printing headers or bodies on a failed assertion.
async fn reply(
    peer: &TcpListener,
    expected: &str,
    token: &str,
    status: &str,
    extra: &str,
    response: &str,
) -> Option<Value> {
    let (socket, _) = timeout(Duration::from_secs(8), peer.accept())
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.trim_end() == format!("{expected} HTTP/1.1"));
    let mut authorization = 0;
    let mut length = 0;
    loop {
        line.clear();
        assert!(reader.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').unwrap();
        match key.to_ascii_lowercase().as_str() {
            "authorization" => {
                authorization += 1;
                assert!(value.trim() == format!("Bearer {token}"));
            }
            "content-length" => length = value.trim().parse::<usize>().unwrap(),
            "cookie" | "referer" | "proxy-authorization" => {
                panic!("ambient authority in return request")
            }
            _ => {}
        }
    }
    assert_eq!(authorization, 1);
    assert!(length < 4096);
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await.unwrap();
    let body = (!data.is_empty()).then(|| serde_json::from_slice(&data).unwrap());
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{response}",
        response.len()
    );
    reader.get_mut().write_all(text.as_bytes()).await.unwrap();
    body
}

#[tokio::test]
async fn return_ssh_posts_only_key_and_duration_then_polls_with_a_separate_proof() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/subpath", peer.local_addr().unwrap());
    let context = random_hex();
    let key = public_key();
    let start = response();
    let target = ObjectId::new();
    let host = public_key();
    let endpoint = format!(
        "/subpath/api/return-access/ssh/requests/{}",
        start["request_id"].as_str().unwrap()
    );
    let poll = start["poll_token"].as_str().unwrap();
    let service = async {
        let body = reply(
            &peer,
            "POST /subpath/api/return-access/ssh/requests",
            &format!("mhctx_{context}"),
            "201 Created",
            "Set-Cookie: ignored=1\r\n",
            &start.to_string(),
        )
        .await
        .unwrap();
        assert!(body == json!({"public_key":key,"session_secs":901}));
        for response in [
            json!({"state":"pending"}),
            json!({"state":"approved","id":target,"name":"Work","host_pubkey":host}),
        ] {
            let before = Instant::now();
            let body = reply(
                &peer,
                &format!("GET {endpoint}"),
                poll,
                "200 OK",
                "",
                &response.to_string(),
            )
            .await;
            assert!(body.is_none());
            assert!(before.elapsed() >= Duration::from_millis(1950));
        }
    };
    let mut shown = String::new();
    let (result, ()) = tokio::join!(
        request(&base, &context, &key, 901, |code| shown = code.to_owned()),
        service
    );
    let approved = result.unwrap();
    assert!(shown.replace('-', "") == start["code"].as_str().unwrap());
    assert!(approved.endpoint == format!("http://{}{endpoint}", peer.local_addr().unwrap()));
    assert!(approved.token == poll && approved.agent == target && approved.host_pubkey == host);
}

#[tokio::test]
async fn return_ssh_refuses_redirects_and_never_displays_response_contents() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("Location: http://{}/other\r\n", trap.local_addr().unwrap());
    let base = format!("http://{}", peer.local_addr().unwrap());
    let context = random_hex();
    let auth = format!("mhctx_{context}");
    let key = public_key();
    let (result, _) = tokio::join!(
        request(&base, &context, &key, 900, |_| panic!("unexpected code")),
        reply(
            &peer,
            "POST /api/return-access/ssh/requests",
            &auth,
            "307 Temporary Redirect",
            &location,
            &context
        )
    );
    let message = format!("{:?}", result.err().unwrap());
    assert!(message.contains("307") && !message.contains(&context));
    assert!(
        timeout(Duration::from_millis(50), trap.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn return_ssh_upgrade_sends_only_the_key_and_never_follows_redirects() {
    let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let location = format!("Location: ws://{}/other\r\n", trap.local_addr().unwrap());
    let path = format!("/prefix/api/return-access/ssh/requests/{}", ObjectId::new());
    let endpoint = format!("http://{}{path}", peer.local_addr().unwrap());
    let key = public_key();
    let encoded = key
        .replace(' ', "%20")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let expected = format!("GET {path}/ws?public_key={encoded}");
    let token = format!("mhpol_{}", random_hex());
    let (result, body) = tokio::join!(
        crate::forward::run_return_ssh_transport(
            endpoint,
            token.clone(),
            key,
            ObjectId::new(),
            std::sync::Arc::new(|_| panic!("unexpected tunnel")),
        ),
        reply(
            &peer,
            &expected,
            &token,
            "307 Temporary Redirect",
            &location,
            &token
        )
    );
    assert!(body.is_none());
    let message = format!("{:?}", result.err().unwrap());
    assert!(!message.contains(&token) && !message.contains(&location));
    assert!(
        timeout(Duration::from_millis(50), trap.accept())
            .await
            .is_err()
    );
}

// Stop at the ClientHello. The fixture needs no certificate, trusted root or
// relaxation of either client's production TLS verification.
async fn reject_tls(origin: &TcpListener) {
    let (mut stream, _) = origin.accept().await.unwrap();
    let mut header = [0; 6];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[22, 3]);
    assert_eq!(header[5], 1);
    stream.write_all(&[21, 3, 3, 0, 2, 2, 40]).await.unwrap();
}

#[tokio::test]
async fn return_ssh_https_and_wss_ignore_cached_management_entries() {
    const ENTRY: &str = "MH_RETURN_TEST_MANAGEMENT_ENTRY";
    let Ok(entry) = std::env::var(ENTRY) else {
        // Isolate both the process-wide route cache and the synthetic proxy
        // environment from concurrent tests of ordinary management failover.
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = trap.local_addr().unwrap().to_string();
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "return_ssh::tests::return_ssh_https_and_wss_ignore_cached_management_entries",
            ])
            .env_clear()
            .env(ENTRY, &address)
            .env(http_client::OPT_IN_ENV, "1")
            .env("HTTPS_PROXY", format!("http://{address}"))
            .kill_on_drop(true);
        let result = tokio::select! {
            biased;
            _ = trap.accept() => panic!("return SSH contacted a shared-host management entry or proxy"),
            result = timeout(Duration::from_secs(10), child.output()) => result.unwrap().unwrap(),
        };
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed")
        );
        return;
    };
    let address = entry.parse::<std::net::SocketAddr>().unwrap();
    assert!(address.ip().is_loopback() && http_client::use_system_proxy());
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("https://{}/prefix", origin.local_addr().unwrap());
    let endpoint = format!("{base}/api/return-access/ssh/requests/{}", ObjectId::new());
    let wss = crate::config::derive_ws_url(&endpoint).unwrap();
    assert!(wss.starts_with("wss://"));
    mp::note_config(&base, &[entry]);
    mp::note_pushed(
        "127.0.0.1",
        &mp::Pushed {
            direct: false,
            entries: vec![],
        },
    );
    let conflict = mp::Candidate::Entry(address);
    assert_eq!(
        mp::candidates_for_url(&wss, &mp::local_entries()).0[0],
        conflict
    );
    assert_eq!(mp::http_candidates_for_url(&base).0[0], conflict);

    let context = random_hex();
    let key = public_key();
    let (post, ()) = tokio::join!(
        request(&base, &context, &key, 900, |_| panic!(
            "unexpected approval"
        )),
        reject_tls(&origin),
    );
    assert!(post.is_err());
    let (upgrade, ()) = tokio::join!(
        crate::forward::run_return_ssh_transport(
            endpoint,
            format!("mhpol_{}", random_hex()),
            key,
            ObjectId::new(),
            std::sync::Arc::new(|_| panic!("unexpected tunnel")),
        ),
        reject_tls(&origin),
    );
    assert!(upgrade.is_err());
}
