// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_api::{build_router, state::AppState};
use meshharbor_config::Settings;
use meshharbor_db::Database;
use std::{
    io::Read as _,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, task::AbortHandle};

/// Default PostgreSQL 17 connection URL for integration tests when neither
/// `MESHHARBOR__DATABASE__URL` nor a local config override is supplied.
const DEFAULT_TEST_PG_URL: &str = "postgres://postgres:postgres@127.0.0.1:5432/meshharbor_test";

/// Built-in default from `Settings::load()` (production-shaped `meshharbor` role).
const SETTINGS_DEFAULT_PG_URL: &str = "postgres://meshharbor:meshharbor@127.0.0.1:5432/meshharbor";

/// Per-`TestApp` loopback TCP gate in front of PostgreSQL.
///
/// `TestApp::drop` blocks the test thread while the test's Tokio runtime is
/// paused, so calling async `PgPool::close().await` would deadlock waiting on
/// tasks parked on that runtime. Routing this `TestApp`'s `Database` pool
/// through a local gate lets `Drop` synchronously `SHUT_RDWR` every client
/// socket at the OS level before `DROP SCHEMA ... CASCADE` runs — preventing
/// detached `axum::serve` connection tasks or background loops from racing with
/// schema teardown or keeping locks alive.
struct DbGate {
    accept_abort: AbortHandle,
    conn_aborts: Arc<Mutex<Vec<AbortHandle>>>,
    downstream_sockets: Arc<Mutex<Vec<std::net::TcpStream>>>,
    upstream_sockets: Arc<Mutex<Vec<std::net::TcpStream>>>,
}

impl DbGate {
    async fn spawn(upstream_host: String, upstream_port: u16) -> (u16, Self) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind PostgreSQL gate listener");
        let port = listener.local_addr().unwrap().port();
        let conn_aborts = Arc::new(Mutex::new(Vec::new()));
        let downstream_sockets = Arc::new(Mutex::new(Vec::new()));
        let upstream_sockets = Arc::new(Mutex::new(Vec::new()));
        let aborts_ref = Arc::clone(&conn_aborts);
        let down_ref = Arc::clone(&downstream_sockets);
        let up_ref = Arc::clone(&upstream_sockets);
        let accept_task = tokio::spawn(async move {
            while let Ok((downstream, _)) = listener.accept().await {
                let Ok(upstream) =
                    tokio::net::TcpStream::connect((upstream_host.as_str(), upstream_port)).await
                else {
                    continue;
                };
                let Ok(std_down) = downstream.into_std() else {
                    continue;
                };
                if let Ok(dup) = std_down.try_clone() {
                    down_ref.lock().unwrap().push(dup);
                }
                let Ok(mut downstream) = tokio::net::TcpStream::from_std(std_down) else {
                    continue;
                };
                let Ok(std_up) = upstream.into_std() else {
                    continue;
                };
                if let Ok(dup) = std_up.try_clone() {
                    up_ref.lock().unwrap().push(dup);
                }
                let Ok(mut upstream) = tokio::net::TcpStream::from_std(std_up) else {
                    continue;
                };
                let fwd = tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                });
                aborts_ref.lock().unwrap().push(fwd.abort_handle());
            }
        });
        (
            port,
            Self {
                accept_abort: accept_task.abort_handle(),
                conn_aborts,
                downstream_sockets,
                upstream_sockets,
            },
        )
    }

    fn sever(&self) -> Vec<std::net::TcpStream> {
        self.accept_abort.abort();
        for h in self.conn_aborts.lock().unwrap().drain(..) {
            h.abort();
        }
        for s in self.downstream_sockets.lock().unwrap().drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        let upstreams: Vec<std::net::TcpStream> =
            self.upstream_sockets.lock().unwrap().drain(..).collect();
        for s in &upstreams {
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
        upstreams
    }
}

/// RAII lease over one `TestApp`'s PostgreSQL gate and shared-schema reference
/// count. Armed BEFORE `run_migrations` so a mid-boot panic still drops the
/// partial schema, and refcounted across `spawn_pair` so pod 1's drop keeps the
/// shared schema alive for pod 2 while pod 2's drop removes it once zero
/// writers remain.
struct DbLease {
    upstream_url: String,
    schema: String,
    owners: Arc<AtomicUsize>,
    gate: Option<DbGate>,
}

impl DbLease {
    fn new(
        upstream_url: String,
        schema: String,
        owners: Arc<AtomicUsize>,
        gate: DbGate,
    ) -> Self {
        owners.fetch_add(1, Ordering::Relaxed);
        Self {
            upstream_url,
            schema,
            owners,
            gate: Some(gate),
        }
    }

    fn teardown(&mut self) {
        let Some(gate) = self.gate.take() else {
            return;
        };
        let upstreams = gate.sever();
        let is_last_owner = self.owners.fetch_sub(1, Ordering::AcqRel) == 1;
        if !is_last_owner {
            for s in upstreams {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            return;
        }
        let upstream_url = self.upstream_url.clone();
        let schema = self.schema.clone();
        let _ = std::thread::spawn(move || {
            // Wait (bounded) for PostgreSQL backends to observe our TCP FIN and
            // release locks on this pod's connections before we issue
            // `DROP SCHEMA ... CASCADE` on a fresh connection.
            let drain_deadline = Instant::now() + Duration::from_millis(250);
            let mut buf = [0u8; 64];
            for mut s in upstreams {
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            if Instant::now() >= drain_deadline {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= drain_deadline {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
            }

            if meshharbor_db::validate_schema_ident(&schema).is_err() {
                return;
            }
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async {
                // Bound the wait so a down PostgreSQL instance fails teardown
                // quickly rather than stalling every test on drop.
                let Ok(pool) = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(1)
                    .acquire_timeout(Duration::from_secs(3))
                    .connect(&upstream_url)
                    .await
                else {
                    return;
                };
                // Safety belt alongside `DbGate::sever`: terminate any backend still
                // holding a lock in this test's isolated schema before dropping it,
                // and bound the lock wait so teardown can never hang.
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid) \
                     FROM ( \
                         SELECT DISTINCT l.pid \
                         FROM pg_locks l \
                         JOIN pg_class c ON c.oid = l.relation \
                         JOIN pg_namespace n ON n.oid = c.relnamespace \
                         WHERE n.nspname = $1 AND l.pid <> pg_backend_pid() \
                     ) stuck",
                )
                .bind(&schema)
                .execute(&pool)
                .await;
                let _ = sqlx::query("SET lock_timeout = '5s'").execute(&pool).await;
                let drop_sql = format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE");
                let _ = sqlx::query(&drop_sql).execute(&pool).await;
                pool.close().await;
            });
        })
        .join();
    }
}

impl Drop for DbLease {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// A running test application with its own isolated PostgreSQL 17 schema.
pub struct TestApp {
    pub addr: SocketAddr,
    pub base_url: String,
    pub db: Database,
    pub settings: Settings,
    pub client: reqwest::Client,
    /// The server's own state — lets tests drive in-process surfaces the
    /// HTTP API doesn't expose (rc-hub introspection, `shutdown_cleanup`).
    pub state: AppState,
    server_abort: AbortHandle,
    db_lease: DbLease,
}

/// Install a tracing subscriber ONCE per test binary, only when `RUST_LOG`
/// is set.
///
/// Without this the harness has no subscriber at all, so every `info!` and
/// `warn!` the server emits is discarded — and several of those lines exist
/// precisely to explain a refusal. `/derp` registration is the worst case: it
/// refuses with `info!` and returns, so the symptom is a directory record that
/// silently never appears, and `RUST_LOG=info` does nothing to help you (it
/// cost a long diagnosis in #612). Failures like that are meant to be readable.
///
/// Opt-in rather than always-on: the suite is chatty and most runs don't want
/// it. `with_test_writer` routes through the harness capture, so output shows
/// up under `--nocapture` and stays attached to the failing test otherwise.
fn init_tracing() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if std::env::var("RUST_LOG").is_ok() {
            // `try_init` because a global default may already exist; a second
            // install must never abort a test run.
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
                .with_test_writer()
                .try_init();
        }
    });
}

impl TestApp {
    /// Spawn a new test server connected to the test PostgreSQL 17 instance.
    ///
    /// Defaults to `postgres://postgres:postgres@127.0.0.1:5432/meshharbor_test`.
    /// Set `MESHHARBOR__DATABASE__URL` env var to override the connection string.
    /// Each test gets a unique PostgreSQL schema (`mh_test_<uuid>`) for isolation.
    pub async fn spawn() -> Self {
        Self::spawn_with_settings(|_| {}).await
    }

    pub fn pool(&self) -> &sqlx::PgPool {
        self.db.pool()
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    /// Phase A-1 — model TWO pods: two servers over ONE PostgreSQL schema (and
    /// the one shared Redis at :6379), each with its own pod-local in-memory
    /// state (rc-hub, room manager, …). The second app shortens nothing;
    /// pass a `mutator` applied to BOTH apps' settings for e.g. short
    /// liveness deadlines. A closure works too (FR-130's tests hand both pods
    /// the window they run under).
    pub async fn spawn_pair(mutator: impl Fn(&mut Settings) + Clone) -> (Self, Self) {
        init_tracing();
        let shared_schema = format!("mh_test_{}", uuid::Uuid::new_v4().simple());
        let owners = Arc::new(AtomicUsize::new(0));
        let run = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
        let (schema1, pod1) = (shared_schema.clone(), format!("testpod1-{run}"));
        let first = mutator.clone();
        let app1 = Box::pin(Self::spawn_inner(
            move |s| {
                s.database.schema = Some(schema1.clone());
                // C-1: distinct stable pod identities per in-process app (env
                // vars are process-global, so identity must ride Settings).
                s.app.pod_id = Some(pod1.clone());
                first(s);
            },
            reqwest::Client::builder().cookie_store(true),
            Arc::clone(&owners),
        ))
        .await;
        let (schema2, pod2) = (shared_schema, format!("testpod2-{run}"));
        let app2 = Box::pin(Self::spawn_inner(
            move |s| {
                s.database.schema = Some(schema2.clone());
                s.app.pod_id = Some(pod2.clone());
                mutator(s);
            },
            reqwest::Client::builder().cookie_store(true),
            owners,
        ))
        .await;
        (app1, app2)
    }

    /// Sever this pod's loopback PostgreSQL gate while keeping the shared schema
    /// lease alive until `Drop`, allowing deterministic storage-failure tests.
    pub fn sever_db(&self) {
        if let Some(gate) = &self.db_lease.gate {
            for s in gate.sever() {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    /// Spawn a test server with customized settings.
    ///
    /// The `mutator` closure receives a `&mut Settings` after defaults are applied,
    /// allowing tests to tweak specific fields (e.g., TURN config).
    pub async fn spawn_with_settings(mutator: impl FnOnce(&mut Settings)) -> Self {
        Self::spawn_inner(
            mutator,
            reqwest::Client::builder().cookie_store(true),
            Arc::new(AtomicUsize::new(0)),
        )
        .await
    }

    /// Spawn a test server with OAuth providers configured (fake client IDs).
    /// Uses a no-redirect reqwest client so we can inspect the 302/307 Location header.
    pub async fn spawn_with_oauth() -> Self {
        // No-redirect client for OAuth redirect tests
        let client_builder = reqwest::Client::builder()
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none());
        Self::spawn_inner(
            |settings| {
                // Configure fake OAuth provider credentials
                settings.oauth.base_url = "http://localhost:5001".to_string();
                settings.oauth.google.client_id = "test-google-id".to_string();
                settings.oauth.google.client_secret = "test-google-secret".to_string();
                settings.oauth.facebook.client_id = "test-facebook-id".to_string();
                settings.oauth.facebook.client_secret = "test-facebook-secret".to_string();
                settings.oauth.github.client_id = "test-github-id".to_string();
                settings.oauth.github.client_secret = "test-github-secret".to_string();
                settings.oauth.linkedin.client_id = "test-linkedin-id".to_string();
                settings.oauth.linkedin.client_secret = "test-linkedin-secret".to_string();
                settings.oauth.microsoft.client_id = "test-microsoft-id".to_string();
                settings.oauth.microsoft.client_secret = "test-microsoft-secret".to_string();
            },
            client_builder,
            Arc::new(AtomicUsize::new(0)),
        )
        .await
    }

    async fn spawn_inner(
        mutator: impl FnOnce(&mut Settings),
        client_builder: reqwest::ClientBuilder,
        db_owners: Arc<AtomicUsize>,
    ) -> Self {
        init_tracing();
        let schema_name = format!("mh_test_{}", uuid::Uuid::new_v4().simple());

        let mut settings = Settings::load().unwrap_or_else(|_| {
            // Fallback to minimal settings for tests
            test_settings()
        });
        // Allow env var override for database URL; fall back from Settings::load()'s
        // prod-shaped default to the local test PostgreSQL URL.
        if let Ok(url) = std::env::var("MESHHARBOR__DATABASE__URL") {
            settings.database.url = url;
        } else if settings.database.url == SETTINGS_DEFAULT_PG_URL {
            settings.database.url = DEFAULT_TEST_PG_URL.to_string();
        }
        settings.database.name = meshharbor_db::derive_db_name_from_url(&settings.database.url);
        settings.database.schema = Some(schema_name);
        settings.database.max_pool_size = Some(4);
        settings.database.min_pool_size = Some(1);

        // Apply caller's customizations (`spawn_pair` overrides `database.schema`
        // so both pods share one isolated schema).
        mutator(&mut settings);

        let upstream_url = settings.database.url.clone();
        let mut gated_url =
            url::Url::parse(&upstream_url).expect("Failed to parse PostgreSQL URL");
        let upstream_host = gated_url
            .host_str()
            .expect("PostgreSQL URL must contain a host")
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let upstream_port = gated_url.port().unwrap_or(5432);
        let (gate_port, gate) = DbGate::spawn(upstream_host, upstream_port).await;
        gated_url
            .set_host(Some("127.0.0.1"))
            .expect("Failed to rewrite PostgreSQL gate host");
        gated_url
            .set_port(Some(gate_port))
            .expect("Failed to rewrite PostgreSQL gate port");

        let active_schema = settings
            .database
            .schema
            .clone()
            .expect("TestApp requires settings.database.schema to be set");
        meshharbor_db::validate_schema_ident(&active_schema)
            .expect("Invalid TestApp PostgreSQL schema identifier");
        // Partition logical DB name by active schema so Redis keys/pubsub and
        // multi-DB authority checks never collide across sibling TestApps.
        settings.database.name = active_schema.clone();
        let db_lease = DbLease::new(upstream_url, active_schema, db_owners, gate);

        let mut gated_db_settings = settings.database.clone();
        gated_db_settings.url = gated_url.to_string();
        let db = Database::connect(&gated_db_settings)
            .await
            .expect("Failed to connect to PostgreSQL");

        db.run_migrations()
            .await
            .expect("Failed to run PG migrations");
        db.ensure_multi_block_index(settings.overlay.multi_block_enabled)
            .await
            .expect("Failed to set multi-block index");

        // FR-69 P4 — boxed: the server-construction future (every module init,
        // the mediasoup worker pool) is the largest state machine in the crate,
        // and a test that builds several servers in one body carried it inline
        // on the test thread (2 MiB) until `peer_relay_mint_tests` overflowed.
        let app_state = Box::pin(AppState::new(db.clone(), settings.clone()))
            .await
            .expect("Failed to create AppState");
        // FR-69 — the module crates' index sets, after the core plan (the
        // same two steps `main.rs` runs).
        meshharbor_db::indexes::apply_index_sets(&db, &app_state.modules.index_sets())
            .await
            .expect("Failed to create module indexes");
        let state = app_state.clone();
        let app = build_router(app_state);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind to random port");
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let server_abort = server_task.abort_handle();

        let base_url = format!("http://{}", addr);
        let client = client_builder.build().expect("Failed to build HTTP client");

        Self {
            addr,
            base_url,
            db,
            settings,
            client,
            state,
            server_abort,
            db_lease,
        }
    }
}

impl TestApp {
    /// Activate a user by email (bypass email verification for tests).
    pub async fn activate_user(&self, email: &str) {
        sqlx::query("UPDATE users SET is_verified = TRUE WHERE email = $1")
            .bind(email)
            .execute(self.db.pool())
            .await
            .expect("Failed to activate user");
    }
}

impl Drop for TestApp {
    /// Drop this test's PostgreSQL schema — **synchronously**.
    ///
    /// A detached `tokio::spawn` never runs when the current-thread test runtime
    /// exits, and reusing `self.db` inside `Drop` would deadlock because the
    /// test thread blocks on `join()` while the runtime's IO driver is parked.
    /// The cleanup therefore severs the loopback gate and opens its own
    /// 1-connection pool on a dedicated runtime thread to execute
    /// `DROP SCHEMA IF EXISTS "<schema>" CASCADE`.
    fn drop(&mut self) {
        self.server_abort.abort();
        self.db_lease.teardown();
    }
}

fn test_settings() -> Settings {
    Settings {
        public_ingress: Default::default(),
        app: meshharbor_config::AppSettings {
            rate_limit_per_sec: 1,
            rate_limit_burst: 60,
            // Tests talk to the server directly, so no proxy prepends a
            // hop — trust the peer address, not any client-sent header.
            rate_limit_trusted_hops: 0,
            business_trusted_proxy_cidrs: vec![],
            business_zone_pins: Default::default(),
            business_isolation: "warn".to_string(),
            business_unknown_role: "warn".to_string(),
            relay_auto_links: true,
            management_entries: true,
            device_two_factor: true,
            // Off by default here (production defaults to `warn`): the gate
            // resolves the public STUN hostnames over DNS at boot, which no
            // ordinary test needs. The relay-locality tests set it explicitly.
            rc_ice_zone_mode: "off".to_string(),
            auth_rate_limit_per_min: 10,
            auth_rate_limit_burst: 20,
            host: "127.0.0.1".to_string(),
            port: 0,
            static_dir: None,
            cors_origins: vec![],
            frontend_url: "http://localhost:5173".to_string(),
            environment: "development".to_string(),
            pod_id: None,
        },
        database: meshharbor_config::DatabaseSettings {
            url: DEFAULT_TEST_PG_URL.to_string(),
            name: "meshharbor_test".to_string(),
            schema: None,
            max_pool_size: Some(4),
            min_pool_size: Some(1),
        },
        jwt: meshharbor_config::JwtSettings {
            secret: "test-secret-key-for-jwt-signing-minimum-32-chars".to_string(),
            previous_secrets: String::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604800,
            issuer: "meshharbor".to_string(),
        },
        redis: meshharbor_config::RedisSettings {
            url: "redis://127.0.0.1:6379".to_string(),
        },
        s3: meshharbor_config::S3Settings {
            // Tests run on the local-disk backend — the file_tests suite
            // must pass without a MinIO container.
            enabled: false,
            endpoint: "http://localhost:9000".to_string(),
            access_key: "minioadmin".to_string(),
            secret_key: "minioadmin".to_string(),
            bucket: "meshharbor-test".to_string(),
            region: "us-east-1".to_string(),
        },
        mediasoup: meshharbor_config::MediasoupSettings {
            num_workers: 1,
            listen_ip: "0.0.0.0".to_string(),
            announced_ip: "127.0.0.1".to_string(),
            announced_ip_map: None,
            rtc_min_port: 40000,
            rtc_max_port: 40100,
        },
        turn: meshharbor_config::TurnSettings {
            worker_urls: None,
            url: None,
            username: None,
            password: None,
            shared_secret: None,
            force_relay: None,
            ttl_secs: None,
            stun_urls: None,
        },
        relay: meshharbor_config::RelaySettings::default(),
        releases: meshharbor_config::ReleasesSettings::default(),
        // Stats collection ON (the prod default) so collector-path tests
        // exercise the real write path; platform_admins is set per-test
        // via `spawn_with_settings`.
        stats: meshharbor_config::StatsSettings::default(),
        // FR-102 — the growth routes on, the digest OFF (the shipped
        // default); a digest test drives the job directly.
        growth: meshharbor_config::GrowthSettings::default(),
        // FR-20 P5 - no prices configured, which is what a test deployment
        // (and any deployment without the toml) actually looks like. Every
        // cost therefore reads "not priced" rather than 0.00.
        relay_costs: meshharbor_config::RelayCosts::default(),
        modules: meshharbor_config::ModulesSettings::default(),
        // FR-90 P1g — every organization, as a deployment without `[hive]`.
        hive: meshharbor_config::HiveSettings::default(),
        // FR-90 P3-1 — every organization and no KEK, as a deployment
        // without `[vault]`; a vault test makes its own KEK.
        vault: meshharbor_config::VaultSettings::default(),
        // #1731 — inert here: the stall watchdog is armed by the binary's
        // `main`, which these in-process servers never run.
        diag: meshharbor_config::DiagSettings::default(),
        // FR-115 P5 — the meeting cap ON, as a deployment without
        // `[meetings]`; the tests drive its sweep by hand.
        meetings: meshharbor_config::MeetingsSettings::default(),
        // FR-115 P4a — the relay allowance OFF, as a deployment without
        // `[relay_allowance]`; its tests switch it on and drive the job by hand.
        relay_allowance: meshharbor_config::RelayAllowanceSettings::default(),
        // P2b — blocks OFF by default, exactly like a fresh deployment. The
        // renumber tests carve explicitly; the block-carve test flips the
        // flag via `spawn_with_settings`.
        overlay: meshharbor_config::OverlaySettings::default(),
        oauth: meshharbor_config::OAuthSettings {
            base_url: "http://localhost:5001".to_string(),
            google: meshharbor_config::OAuthProviderSettings {
                client_id: String::new(),
                client_secret: String::new(),
            },
            facebook: meshharbor_config::OAuthProviderSettings {
                client_id: String::new(),
                client_secret: String::new(),
            },
            github: meshharbor_config::OAuthProviderSettings {
                client_id: String::new(),
                client_secret: String::new(),
            },
            linkedin: meshharbor_config::OAuthProviderSettings {
                client_id: String::new(),
                client_secret: String::new(),
            },
            microsoft: meshharbor_config::OAuthProviderSettings {
                client_id: String::new(),
                client_secret: String::new(),
            },
        },
        stripe: meshharbor_config::StripeSettings {
            secret_key: String::new(),
            webhook_secret: String::new(),
            price_pro: String::new(),
            price_business: String::new(),
            // FR-115 — annual off, real Stripe, and the seat sync as the
            // config default has it (on); a test that needs a fake Stripe
            // or annual prices sets them.
            seat_sync: true,
            ..Default::default()
        },
        giphy: meshharbor_config::GiphySettings {
            api_key: String::new(),
        },
        email: meshharbor_config::EmailSettings {
            api_key: String::new(),
            from_email: "test@meshharbor.itachi.fans".to_string(),
            from_name: "MeshHarbor Test".to_string(),
            activation_token_ttl_minutes: 5,
            smtp_host: None,
            smtp_port: None,
        },
        newsletter: Default::default(),
        push: meshharbor_config::PushSettings {
            vapid_public_key: String::new(),
            vapid_private_key: String::new(),
            contact: "mailto:test@meshharbor.itachi.fans".to_string(),
        },
        auth: meshharbor_config::AuthSettings::default(),
        // Prod-shaped liveness (90 s — an in-process agent heartbeats every
        // 30 s, so existing tests never trip it). The reap test shortens it
        // via `spawn_with_settings`.
        rc: meshharbor_config::RcSettings::default(),
        gpu: meshharbor_config::GpuSettings::default(),
    }
}
