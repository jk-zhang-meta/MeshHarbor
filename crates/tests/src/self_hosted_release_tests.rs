// SPDX-License-Identifier: AGPL-3.0-only
//! Item 17 — releases served from the center's own directory
//! (`releases.local_dir`, `docs/self-hosted-releases.md`), against a real
//! server: the manifest the updater reads lists the directory with the
//! center's own URLs and a digest of the exact bytes, the artifact route
//! streams those bytes, and an artifact published without its `.asc` is not
//! served at all.

use axum::{
    Json, Router,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use sha2::{Digest, Sha256};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use crate::fixtures::test_app::TestApp;

const DEB: &str = "meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb";
const MSI: &str = "meshharbor-9.6.0-x86_64-pc-windows-msvc.msi";
const BASE: &str = "https://center.test/meshharbor";

struct Dir(std::path::PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn release_dir(files: &[(&str, &[u8])]) -> Dir {
    let root = std::env::temp_dir().join(format!("mh-rel-it-{}", uuid::Uuid::new_v4().simple()));
    for (rel, bytes) in files {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    Dir(root)
}

async fn app_on(dir: &Dir) -> TestApp {
    let d = dir.0.to_str().unwrap().to_string();
    TestApp::spawn_with_settings(move |s| {
        s.releases.local_dir = Some(d);
        // `own_urls` builds client-facing URLs from this, and refuses
        // anything but explicit HTTPS.
        s.app.frontend_url = BASE.to_string();
    })
    .await
}

#[tokio::test]
async fn the_updater_manifest_lists_the_local_directory_with_own_urls_and_digests() {
    let payload: &[u8] = b"a daemon package from the center's own disk";
    let dir = release_dir(&[
        (&format!("agent-v0.4.152/{DEB}"), payload),
        (&format!("agent-v0.4.152/{DEB}.asc"), b"detached signature"),
        // Another family in the same directory: never listed as an agent.
        (
            "tunnel-v0.4.152/mh-0.4.152-x86_64-unknown-linux-gnu.tar.gz",
            b"t",
        ),
        (
            "tunnel-v0.4.152/mh-0.4.152-x86_64-unknown-linux-gnu.tar.gz.asc",
            b"s",
        ),
    ]);
    let app = app_on(&dir).await;

    let resp = app
        .client
        .get(app.url("/api/agent/latest-release"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let releases: serde_json::Value = resp.json().await.unwrap();
    let list = releases.as_array().unwrap();
    assert_eq!(list.len(), 1, "{releases}");
    assert_eq!(list[0]["tag_name"], "agent-v0.4.152");
    let deb = list[0]["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == DEB)
        .unwrap();
    assert_eq!(
        deb["browser_download_url"],
        format!("{BASE}/api/agent/artifacts/agent-v0.4.152/{DEB}")
    );
    assert_eq!(
        deb["digest"],
        format!("sha256:{}", hex::encode(Sha256::digest(payload)))
    );
    assert_eq!(deb["size"], payload.len());
    let text = releases.to_string();
    assert!(
        !text.contains(dir.0.to_str().unwrap()),
        "a server path leaked: {text}"
    );
    assert!(!text.contains("local_path"), "{text}");

    // The bytes behind that URL are exactly the bytes the digest names.
    let got = app
        .client
        .get(app.url(&format!("/api/agent/artifacts/agent-v0.4.152/{DEB}")))
        .send()
        .await
        .unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(got.bytes().await.unwrap().as_ref(), payload);
    let sig = app
        .client
        .get(app.url(&format!("/api/agent/artifacts/agent-v0.4.152/{DEB}.asc")))
        .send()
        .await
        .unwrap();
    assert_eq!(sig.status(), 200);
    assert_eq!(sig.bytes().await.unwrap().as_ref(), b"detached signature");
}

/// The agents refuse an artifact without its `.asc`; the center refuses to
/// serve one, so a publishing mistake is a 404, not a fleet-wide refusal storm.
#[tokio::test]
async fn an_artifact_without_its_signature_is_not_served() {
    let dir = release_dir(&[(&format!("agent-v0.4.152/{DEB}"), b"unsigned")]);
    let app = app_on(&dir).await;
    let resp = app
        .client
        .get(app.url(&format!("/api/agent/artifacts/agent-v0.4.152/{DEB}")))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

/// Path tokens are validated before the directory is touched, exactly as on
/// the GitHub path: no traversal out of the release directory.
#[tokio::test]
async fn traversal_out_of_the_release_directory_is_refused() {
    let dir = release_dir(&[
        (&format!("agent-v0.4.152/{DEB}"), b"x"),
        (&format!("agent-v0.4.152/{DEB}.asc"), b"y"),
    ]);
    let app = app_on(&dir).await;
    for path in [
        "/api/agent/artifacts/agent-v0.4.152/..%2F..%2Fetc%2Fpasswd",
        "/api/agent/artifacts/..%2F..%2Fetc/passwd",
        "/api/agent/artifacts/agent-v0.4.152/.hidden",
    ] {
        let status = app.client.get(app.url(path)).send().await.unwrap().status();
        assert!(status == 400 || status == 404, "{path} answered {status}");
    }
}

fn edge_manifest_dir(tag: &str, deb_bytes: &[u8], msi_bytes: &[u8]) -> Dir {
    let deb_asc = b"detached deb signature";
    let msi_asc = b"detached msi signature";
    let manifest = serde_json::json!({
        "schema_version": 1,
        "tag_name": tag,
        "published_at": "2026-12-31T08:00:00Z",
        "namespace": "meshharbor-releases",
        "assets": [
            {
                "name": DEB,
                "size": deb_bytes.len() as u64,
                "sha256": hex::encode(Sha256::digest(deb_bytes)),
                "object_key": format!("{tag}/{DEB}"),
                "asc_sha256": hex::encode(Sha256::digest(deb_asc)),
            },
            {
                "name": MSI,
                "size": msi_bytes.len() as u64,
                "sha256": hex::encode(Sha256::digest(msi_bytes)),
                "object_key": format!("{tag}/{MSI}"),
                "asc_sha256": hex::encode(Sha256::digest(msi_asc)),
            }
        ]
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    release_dir(&[
        (&format!("{tag}/release-manifest.json"), &manifest_bytes),
        (&format!("{tag}/{DEB}.asc"), deb_asc),
        (&format!("{tag}/{MSI}.asc"), msi_asc),
    ])
}

fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn edge_manifest_redirects_modern_clients_installers_and_serves_asc_locally() {
    let deb_payload = b"edge-hosted debian package bytes";
    let msi_payload = b"edge-hosted windows msi installer bytes";
    let tag = "agent-v9.6.0";
    let dir = edge_manifest_dir(tag, deb_payload, msi_payload);

    let grant_calls = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let grant_calls_srv = Arc::clone(&grant_calls);
    let deb_sha = hex::encode(Sha256::digest(deb_payload));
    let msi_sha = hex::encode(Sha256::digest(msi_payload));

    let grant_router = Router::new().route(
        "/api/internal/downloads/grant",
        post(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
            let calls = Arc::clone(&grant_calls_srv);
            let deb_sha = deb_sha.clone();
            let msi_sha = msi_sha.clone();
            async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer internal-edge-secret")
                );
                let object_key = body["object_key"].as_str().unwrap_or("").to_string();
                let filename = object_key.rsplit('/').next().unwrap_or("");
                let (sha, size) = if filename == MSI {
                    (msi_sha, msi_payload.len())
                } else {
                    (deb_sha, deb_payload.len())
                };
                calls.lock().await.push(body);
                Json(serde_json::json!({
                    "code": 0,
                    "data": {
                        "url": format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{filename}"),
                        "sha256": sha,
                        "size": size,
                        "edge": { "edge_id": "vps-tokyo-gen2" }
                    }
                }))
            }
        }),
    );
    let grant_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grant_addr = grant_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(grant_listener, grant_router).await;
    });

    let dir_str = dir.0.to_str().unwrap().to_string();
    let app = TestApp::spawn_with_settings(move |s| {
        s.releases.local_dir = Some(dir_str);
        s.releases.edge_grant_url = Some(format!(
            "http://{grant_addr}/api/internal/downloads/grant"
        ));
        s.releases.edge_grant_token = Some("internal-edge-secret".into());
        s.releases.edge_allowed_host_suffixes = vec!["dl.itachi.fans".into()];
        s.app.frontend_url = BASE.to_string();
        s.app.business_trusted_proxy_cidrs = vec!["127.0.0.1/32".into()];
        s.app.rate_limit_trusted_hops = 0;
    })
    .await;

    // 1. Manifest endpoint preserves exact JSON shape and never leaks edge_object/local_path.
    let manifest_resp = app
        .client
        .get(app.url("/api/agent/latest-release"))
        .send()
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), 200);
    let manifest_json: serde_json::Value = manifest_resp.json().await.unwrap();
    let manifest_text = manifest_json.to_string();
    assert!(!manifest_text.contains("edge_object"), "{manifest_text}");
    assert!(!manifest_text.contains("object_key"), "{manifest_text}");
    assert!(!manifest_text.contains("meshharbor-releases"), "{manifest_text}");
    assert!(!manifest_text.contains("local_path"), "{manifest_text}");

    let client = no_redirect_client();

    // 2. Modern 9.6.0 agent receives 302 Found with X-MeshHarbor-Edge-Id + exclude_edge forwarded.
    let resp = client
        .get(app.url(&format!(
            "/api/agent/artifacts/{tag}/{DEB}?exclude_edge=po0-gz,tencent-sh"
        )))
        .header("User-Agent", "meshharbord/9.6.0")
        .header("X-MeshHarbor-Edge-Redirect", "1")
        .header("X-Forwarded-For", "114.114.114.114")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(
        resp.headers().get(header::LOCATION).unwrap(),
        &format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{DEB}")
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    assert_eq!(
        resp.headers().get("Referrer-Policy").unwrap(),
        "no-referrer"
    );
    assert_eq!(
        resp.headers().get(header::VARY).unwrap(),
        "User-Agent, X-MeshHarbor-Edge-Redirect"
    );
    assert_eq!(
        resp.headers().get("X-MeshHarbor-Edge-Id").unwrap(),
        "vps-tokyo-gen2"
    );

    // 3. HEAD on artifact (e.g. `curl -sI`) also returns 302 Found.
    let head_resp = client
        .head(app.url(&format!("/api/agent/artifacts/{tag}/{DEB}")))
        .header("User-Agent", "curl/8.7.1")
        .header("X-Forwarded-For", "114.114.114.114")
        .send()
        .await
        .unwrap();
    assert_eq!(head_resp.status(), 302);

    // 4. `/api/agent/installer/peruser` (Windows install.ps1) also returns 302 Found.
    let msi_resp = client
        .get(app.url(&format!("/api/agent/installer/peruser?version={tag}")))
        .header("User-Agent", "WindowsPowerShell/5.1")
        .header("X-Forwarded-For", "114.114.114.114")
        .send()
        .await
        .unwrap();
    assert_eq!(msi_resp.status(), 302);
    assert_eq!(
        msi_resp.headers().get(header::LOCATION).unwrap(),
        &format!("https://hnd.dl.itachi.fans/d/v1.tok.sig/{MSI}")
    );

    // 5. `.asc` is served 200 OK locally WITHOUT calling the grant API!
    let before_asc = grant_calls.lock().await.len();
    assert_eq!(before_asc, 3);
    let asc_resp = client
        .get(app.url(&format!("/api/agent/artifacts/{tag}/{DEB}.asc")))
        .send()
        .await
        .unwrap();
    assert_eq!(asc_resp.status(), 200);
    assert_eq!(asc_resp.bytes().await.unwrap().as_ref(), b"detached deb signature");
    assert_eq!(
        grant_calls.lock().await.len(),
        before_asc,
        ".asc must never hit the internal edge grant API"
    );

    let calls = grant_calls.lock().await;
    assert_eq!(calls[0]["client_ip"], "114.114.114.114");
    assert_eq!(
        calls[0]["exclude_edges"],
        serde_json::json!(["po0-gz", "tencent-sh"])
    );
    assert_eq!(calls[0]["proxy_mode"], false);
    assert_eq!(calls[0]["entrypoint"], "direct");
    assert_eq!(calls[0]["rate_profile"], "fleet_release");
}

#[tokio::test]
async fn edge_grant_429_503_propagate_retry_after_and_evil_grant_url_fails_closed() {
    let deb_payload = b"edge-hosted payload";
    let msi_payload = b"edge-hosted msi";
    let tag = "agent-v9.6.0";
    let dir = edge_manifest_dir(tag, deb_payload, msi_payload);
    let mode = Arc::new(AtomicUsize::new(0));
    let mode_srv = Arc::clone(&mode);

    let grant_router = Router::new().route(
        "/api/internal/downloads/grant",
        post(move || {
            let m = mode_srv.load(Ordering::SeqCst);
            async move {
                match m {
                    0 => Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .header(header::RETRY_AFTER, "7")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"error":"limited"}"#))
                        .unwrap(),
                    1 => Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header(header::RETRY_AFTER, "5")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"error":"warming"}"#))
                        .unwrap(),
                    _ => Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "code": 0,
                                "data": {
                                    "url": "https://evil.example/d/v1.t.s/a.deb",
                                    "edge": { "edge_id": "evil" }
                                }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                }
            }
        }),
    );
    let grant_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grant_addr = grant_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(grant_listener, grant_router).await;
    });

    let dir_str = dir.0.to_str().unwrap().to_string();
    let app = TestApp::spawn_with_settings(move |s| {
        s.releases.local_dir = Some(dir_str);
        s.releases.edge_grant_url = Some(format!(
            "http://{grant_addr}/api/internal/downloads/grant"
        ));
        s.releases.edge_grant_token = Some("tok".into());
        s.releases.edge_allowed_host_suffixes = vec!["dl.itachi.fans".into()];
        s.app.frontend_url = BASE.to_string();
    })
    .await;

    let client = no_redirect_client();
    let url = app.url(&format!("/api/agent/artifacts/{tag}/{DEB}"));

    mode.store(0, Ordering::SeqCst);
    let r429 = client.get(&url).send().await.unwrap();
    assert_eq!(r429.status(), 429);
    assert_eq!(r429.headers().get(header::RETRY_AFTER).unwrap(), "7");

    mode.store(1, Ordering::SeqCst);
    let r503 = client.get(&url).send().await.unwrap();
    assert_eq!(r503.status(), 503);
    assert_eq!(r503.headers().get(header::RETRY_AFTER).unwrap(), "5");

    mode.store(2, Ordering::SeqCst);
    let revil = client.get(&url).send().await.unwrap();
    assert_eq!(revil.status(), 503);
    assert!(revil.headers().get(header::LOCATION).is_none());
}

#[tokio::test]
async fn legacy_meshharbord_streams_via_bounded_zero_disk_bridge_with_semaphore_cap() {
    let deb_payload = b"legacy-bridge-streamed-deb-bytes";
    let msi_payload = b"legacy-bridge-streamed-msi-bytes";
    let tag = "agent-v9.6.0";
    let dir = edge_manifest_dir(tag, deb_payload, msi_payload);

    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_srv = Arc::clone(&gate);
    let hold_slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hold_slow_srv = Arc::clone(&hold_slow);
    let slow_started = Arc::new(AtomicUsize::new(0));
    let slow_started_srv = Arc::clone(&slow_started);
    let edge_payload = deb_payload.to_vec();

    let edge_router = Router::new().route(
        "/d/{token}/{filename}",
        get(move |method: Method| {
            let data = edge_payload.clone();
            let gate = Arc::clone(&gate_srv);
            let slow = hold_slow_srv.load(Ordering::SeqCst);
            let started = Arc::clone(&slow_started_srv);
            async move {
                if method == Method::HEAD {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, data.len())
                        .body(Body::empty())
                        .unwrap();
                }
                if !slow {
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, data.len())
                        .body(Body::from(data))
                        .unwrap();
                }
                let first = data[..8].to_vec();
                let rest = data[8..].to_vec();
                let body_stream = futures::stream::once(async move {
                    started.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(first))
                })
                .chain(futures::stream::once(async move {
                    gate.notified().await;
                    Ok::<_, std::io::Error>(axum::body::Bytes::from(rest))
                }));
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, data.len())
                    .body(Body::from_stream(body_stream))
                    .unwrap()
            }
        }),
    );
    use futures::StreamExt as _;
    let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edge_port = edge_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(edge_listener, edge_router).await;
    });

    let deb_sha = hex::encode(Sha256::digest(deb_payload));
    let grant_router = Router::new().route(
        "/api/internal/downloads/grant",
        post(move |Json(body): Json<serde_json::Value>| {
            let sha = deb_sha.clone();
            async move {
                assert_eq!(body["proxy_mode"], true);
                Json(serde_json::json!({
                    "code": 0,
                    "data": {
                        "url": format!("http://127.0.0.1:{edge_port}/d/v1.tok.sig/{DEB}"),
                        "sha256": sha,
                        "size": deb_payload.len(),
                        "edge": { "edge_id": "hyonix-hk" }
                    }
                }))
            }
        }),
    );
    let grant_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grant_addr = grant_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(grant_listener, grant_router).await;
    });

    let dir_str = dir.0.to_str().unwrap().to_string();
    let app = TestApp::spawn_with_settings(move |s| {
        s.releases.local_dir = Some(dir_str);
        s.releases.edge_grant_url = Some(format!(
            "http://{grant_addr}/api/internal/downloads/grant"
        ));
        s.releases.edge_grant_token = Some("tok".into());
        s.releases.edge_allowed_host_suffixes = vec!["dl.itachi.fans".into(), "127.0.0.1".into()];
        s.app.frontend_url = BASE.to_string();
    })
    .await;

    let client = no_redirect_client();
    let url = app.url(&format!("/api/agent/artifacts/{tag}/{DEB}"));

    // 1. Legacy 9.5.0 GET streams 200 OK with X-Accel-Buffering: no.
    let resp = client
        .get(&url)
        .header("User-Agent", "meshharbord/9.5.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("X-Accel-Buffering").unwrap(), "no");
    assert_eq!(resp.headers().get("X-MeshHarbor-Edge-Id").unwrap(), "hyonix-hk");
    assert_eq!(resp.bytes().await.unwrap().as_ref(), deb_payload);

    // 2. Legacy HEAD returns 200 OK + Content-Length with empty body.
    let head = client
        .head(&url)
        .header("User-Agent", "meshharbord/9.5.0")
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);
    assert_eq!(
        head.headers().get(header::CONTENT_LENGTH).unwrap(),
        &deb_payload.len().to_string()
    );
    assert_eq!(head.headers().get("X-Accel-Buffering").unwrap(), "no");

    // 3. Semaphore cap (4 concurrent streams): 5th gets 503 Retry-After: 30 immediately.
    hold_slow.store(true, Ordering::SeqCst);
    let mut holders = Vec::new();
    for _ in 0..4 {
        let c = client.clone();
        let u = url.clone();
        holders.push(tokio::spawn(async move {
            let r = c
                .get(&u)
                .header("User-Agent", "meshharbord/9.5.0")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            r.bytes().await.unwrap()
        }));
    }
    // Wait until all 4 slow streams have begun streaming on the edge.
    let wait_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while slow_started.load(Ordering::SeqCst) < 4 {
        assert!(
            tokio::time::Instant::now() < wait_deadline,
            "timed out waiting for 4 concurrent legacy bridge streams"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let overflow = client
        .get(&url)
        .header("User-Agent", "meshharbord/9.5.0")
        .send()
        .await
        .unwrap();
    assert_eq!(overflow.status(), 503);
    assert_eq!(overflow.headers().get(header::RETRY_AFTER).unwrap(), "30");

    gate.notify_waiters();
    for h in holders {
        assert_eq!(h.await.unwrap().as_ref(), deb_payload);
    }
}
