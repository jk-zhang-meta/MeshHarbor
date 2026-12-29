// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
pub mod cluster;
pub mod compose;
pub mod core_state;
pub mod extractors;
pub mod logging;
pub mod middleware;
pub mod routes;
pub mod stall_watchdog;
pub mod state;
pub mod stats_rollup;
pub mod ws;

// FR-69 P1b/P1d — these moved into `meshharbor-core` unchanged (they hold or
// serve `Core`'s fields, or are the request-side primitives a module's
// handlers need: the error type, the session cookie helpers, the origin
// policy); re-exported so every `crate::…` path in this crate reads as before.
pub use meshharbor_core::{
    cookies, error, origin, rate_limit, relay_load, storage, user_analytics,
};

use axum::{
    Router,
    routing::{delete, get, post, put},
};
use middleware::{
    api_rate_limit::{ApiRateLimitState, api_rate_limit},
    auth_rate_limit::{AuthRateLimitState, AuthRateLimiter},
};
use state::AppState;
use std::sync::Arc;
use tower_http::{
    cors::{Any, CorsLayer},
    trace::TraceLayer,
};

fn build_cors_layer(origins: &[String], frontend_url: &str) -> CorsLayer {
    // The allow-list is computed by `origin::origin_policy`, which the `/ws`
    // upgrade also consults before honouring a session COOKIE. Sharing the
    // answer is the point: two hand-rolled copies of "an origin we trust"
    // would drift, and the copy that drifts loose is an authenticated socket
    // for somebody else's page.
    //
    // Tightened default (2026-07-28, closes the "Any-origin fallback"
    // Known Issue): with no cors_origins configured, allow only the
    // frontend's own origin instead of every origin. Same-origin app
    // traffic never needed CORS; native clients (agent, tunnel CLI,
    // desktop) don't enforce it — so nothing legitimate relied on Any.
    let policy = crate::origin::origin_policy(origins, frontend_url);

    // Explicit "*" = the operator deliberately chose permissive mode.
    let allowed_strs = match policy {
        crate::origin::OriginPolicy::AnyOrigin => {
            tracing::warn!("CORS is configured fully permissive (cors_origins contains \"*\")");
            return CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any);
        }
        crate::origin::OriginPolicy::Only(list) => list,
    };

    let allowed: Vec<axum::http::HeaderValue> =
        allowed_strs.iter().filter_map(|o| o.parse().ok()).collect();
    if allowed.is_empty() {
        // Nothing parseable — fail open rather than brick every browser
        // client, but say so loudly.
        tracing::warn!("CORS origin list resolved empty; falling back to permissive");
        return CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any);
    }
    // NOTE: with allow_credentials(true), tower-http (0.6+) rejects
    // wildcard methods/headers at request time — the old
    // `.allow_methods(Any)` here is why the two cors_tests sat in the
    // known-failing baseline. Enumerate instead.
    use axum::http::{Method, header};
    CorsLayer::new()
        .allow_origin(allowed)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT, axum::http::HeaderName::from_static(meshharbor_core::grants::platform::HEADER)])
        .allow_credentials(true)
}

pub fn build_router(state: AppState) -> Router {
    #[cfg(feature = "fleet")]
    if let Some(fleet) = state.modules.fleet.as_ref() {
        meshharbor_mod_fleet::alerts::spawn_unified_alert_evaluator(fleet.clone());
    }

    let cors = build_cors_layer(
        &state.settings.app.cors_origins,
        &state.settings.app.frontend_url,
    );

    // Capacity limiting for `/api`: per client address, for requests that carry no
    // credential this server signed (`middleware::api_rate_limit` says why a signed-in
    // caller is exempt). Keyed on the server's one address rule, never on a
    // client-supplied `X-Forwarded-For` entry.
    let api_rate_limit_state = ApiRateLimitState {
        limiter: Arc::new(AuthRateLimiter::new(
            state.settings.app.rate_limit_period_ms(),
            state.settings.app.rate_limit_burst,
        )),
        trusted_hops: state.settings.app.rate_limit_trusted_hops,
        auth: state.auth.clone(),
    };

    // Brute-force gate for the credential endpoints, keyed on
    // (client address, account) so it can be strict without locking out
    // everyone sharing an address.
    let auth_rate_limit_state = AuthRateLimitState {
        limiter: Arc::new(AuthRateLimiter::new(
            state.settings.app.auth_rate_limit_period_ms(),
            state.settings.app.auth_rate_limit_burst,
        )),
        trusted_hops: state.settings.app.rate_limit_trusted_hops,
    };

    // Password endpoints — the ones actually worth guessing at — carry the
    // per-(address, account) brute-force gate on top of the general limiter.
    //
    // `/refresh` is deliberately NOT here: a refresh token is a signed,
    // high-entropy secret rather than something guessable, so the gate would
    // buy nothing, and refreshes carry no account field to key on. Every
    // refresh from one address would share a single bucket, which turns a
    // token-expiry stampede in a shared office into a self-inflicted outage.
    let credential_routes = Router::new()
        .route("/register", post(routes::auth::register))
        .route("/login", post(routes::auth::login))
        .route("/email-change/request", post(routes::email_change::request))
        .route("/approval/status", post(routes::account_approval::status))
        .layer(axum::middleware::from_fn_with_state(
            auth_rate_limit_state,
            middleware::auth_rate_limit::auth_rate_limit,
        ));

    // Auth routes (no tenant prefix)
    let auth_routes = Router::new()
        .route("/approval/access", get(routes::account_approval::access))
        .route("/approval", get(routes::account_approval::list))
        .route(
            "/approval/{user_id}",
            post(routes::account_approval::review),
        )
        .route("/logout", post(routes::auth::logout))
        .route("/refresh", post(routes::auth::refresh))
        .route("/activate", post(routes::auth::activate))
        .route("/email-change/confirm", post(routes::email_change::confirm))
        .route("/me", get(routes::auth::me))
        .route("/me", put(routes::auth::me))
        .merge(credential_routes);

    // Tenant routes
    let tenant_routes = Router::new()
        .route("/", get(routes::tenant::list))
        .route("/", post(routes::tenant::create))
        .route("/{tenant_id}", get(routes::tenant::get))
        // Owner-only. Archiving revokes every device's enrollment and
        // releases the org's mesh — see `routes::tenant::archive`.
        .route("/{tenant_id}/archive", post(routes::tenant::archive))
        .route("/{tenant_id}/unarchive", post(routes::tenant::unarchive));

    // Member routes (under tenant)
    let member_routes = Router::new()
        .route(
            "/",
            get(routes::user::list_members).post(routes::invite::add_member),
        )
        .route("/me", get(routes::user::my_membership))
        // FR-10 — matchit gives the static `/me` above precedence over this
        // parameterised segment.
        .route("/{user_id}", delete(routes::user::remove_member));

    // Room CRUD, messages, reactions, files, search, the xlsx export and
    // Giphy are the `chat` module's (FR-69 P3); the call lifecycle and the
    // recording routes under the same `/room` prefix are `conference`'s (P4).

    // Background task routes (under tenant)
    let task_routes = Router::new()
        .route("/", get(routes::background_task::list))
        .route("/{task_id}", get(routes::background_task::get))
        .route(
            "/{task_id}/download",
            get(routes::background_task::download),
        );

    // Public invite routes (no auth required for info, auth required for accept)
    let public_invite_routes = Router::new()
        .route("/{code}", get(routes::invite::get_invite_info))
        .route("/{code}/accept", post(routes::invite::accept_invite));

    // Role routes (under tenant)
    let role_routes = Router::new()
        .route("/", get(routes::role::list))
        .route("/", post(routes::role::create))
        .route("/{role_id}", put(routes::role::update))
        .route("/{role_id}", delete(routes::role::delete))
        .route("/{role_id}/assign/{user_id}", post(routes::role::assign))
        .route(
            "/{role_id}/assign/{user_id}",
            delete(routes::role::unassign),
        );

    // Tenant-scoped invite routes
    let tenant_invite_routes = Router::new()
        .route("/", get(routes::invite::list_invites))
        .route("/", post(routes::invite::create_invite))
        .route("/batch", post(routes::invite::batch_create_invite))
        .route("/{invite_id}", delete(routes::invite::revoke_invite));

    // OAuth routes (no auth required)
    let oauth_routes = Router::new()
        .route("/{provider}", get(routes::oauth::oauth_redirect))
        .route("/callback/{provider}", get(routes::oauth::oauth_callback));

    // Stripe routes are the `saas` module's (FR-69 P2), including the
    // webhook, which that module mounts un-governed at the root.

    // Push notification routes (user-scoped, no tenant prefix)
    let push_routes = Router::new()
        .route("/config", get(routes::push::config))
        .route("/subscribe", post(routes::push::subscribe))
        .route("/unsubscribe", post(routes::push::unsubscribe));

    // Notification routes (user-scoped, no tenant prefix)
    let notification_routes = Router::new()
        .route("/", get(routes::notification::list))
        .route("/unread", get(routes::notification::unread))
        .route("/unread-count", get(routes::notification::unread_count))
        .route(
            "/{notification_id}/read",
            put(routes::notification::mark_read),
        )
        .route("/read-all", post(routes::notification::mark_all_read));

    // User profile routes
    let user_routes = Router::new()
        .route("/me", put(routes::user::update_profile))
        // P4 — `/user/unread-summary` is the `chat` module's (it counts
        // messages); a static segment, it still wins over the capture.
        // FR-12 P3 — likewise static, likewise above the capture.
        .route("/tutorial", put(routes::user::update_tutorial))
        .route("/unread-summary", get(routes::notification::unread_summary))
        .route("/{user_id}", get(routes::user::get_profile));

    // rc.58 — browser console log batch ingest. User-authed (the
    // controller user's JWT). The body MUST include an explicit
    // `tenant_id` field since the user JWT doesn't pin a tenant; the
    // route handler verifies membership before persisting.
    // The per-device network sub-routes under the fleet module's `/agent`
    // prefix (`overlay-key/rotate`, `ssh`, `ssh-policy`, `peer-relay-policy`)
    // are the `network` module's (FR-69 P7a), merged in by
    // `state.modules.mount` below — as is the rest of pillar 2's HTTP
    // surface: tunnel clients + policies, overlay nodes / ACL / MagicDNS /
    // blocks, peer relays, SSH audit + activity + settings, the public
    // `/tunnel-client/*` enrollment pair and the two `/admin/overlay-*`
    // platform operations.

    // `/tenant/{tenant_id}/session/*`, `/turn/credentials` and
    // `/relay/regions` are the `remote` module's (FR-69 P6), merged in by
    // `state.modules.mount` below.

    // Stats PR-3 — observability queries. The /admin family is gated by
    // the platform_admins ObjectId allowlist (404 on miss); the tenant
    // family gates in-handler (member for overview, MANAGE_AGENTS for
    // the queryable series — also 404, so a polled panel degrades to
    // empty rather than erroring; see stats.rs for why it is not the
    // "the client logs out on 403" reason this used to give, FR-82).
    let admin_stats_routes = Router::new()
        .route("/relay/current", get(routes::stats::admin_relay_current))
        .route("/relay/history", get(routes::stats::admin_relay_history))
        .route("/orgs", get(routes::stats::admin_orgs))
        .route("/cost", get(routes::cost::admin_cost))
        .route("/users", get(routes::stats::admin_users))
        .route("/machines", get(routes::stats::admin_machines))
        .route("/usage", get(routes::usage::admin_usage))
        .route("/usage/{user_id}", get(routes::usage::admin_usage_detail));
    let tenant_stats_routes = Router::new()
        .route("/overview", get(routes::stats::tenant_overview))
        .route("/mesh", get(routes::stats::tenant_mesh))
        .route("/machines", get(routes::stats::tenant_machines))
        .route("/tunnels", get(routes::stats::tenant_tunnels))
        .route("/resources", get(routes::cost::tenant_resources))
        .route("/usage", get(routes::usage::tenant_usage))
        .route("/usage/{user_id}", get(routes::usage::tenant_usage_detail));

    // Compose API
    let api = Router::new()
        .route("/capabilities", get(routes::capabilities::get))
        .route("/platform/access", get(routes::platform_access::get)
            .post(routes::platform_access::confirm)
            .delete(routes::platform_access::leave))
        .route(
            "/platform/accounts",
            get(routes::platform_accounts::list).post(routes::platform_accounts::create),
        )
        .route(
            "/platform/accounts/{user_id}",
            delete(routes::platform_accounts::delete_account),
        )
        .route(
            "/platform/accounts/{user_id}/review",
            post(routes::platform_accounts::review),
        )
        .route(
            "/platform/accounts/{user_id}/reset-password",
            post(routes::platform_accounts::reset_password),
        )
        .route(
            "/platform/accounts/{user_id}/resend-activation",
            post(routes::platform_accounts::resend_activation),
        )
        // MeshHarbor 8.0.0 — Account-scoped SSH snippets & private port-forward bookmarks.
        .route(
            "/account/snippets",
            get(routes::account_workspace::list_snippets)
                .post(routes::account_workspace::create_snippet),
        )
        .route(
            "/account/snippets/{id}",
            delete(routes::account_workspace::delete_snippet),
        )
        .route(
            "/account/port-forwards",
            get(routes::account_workspace::list_port_forwards)
                .post(routes::account_workspace::create_port_forward),
        )
        .route(
            "/account/port-forwards/{id}",
            delete(routes::account_workspace::delete_port_forward),
        )
        // MeshHarbor 8.0.0 — Encrypted account clipboard & Quick Drop relay (5 MiB cap -> 8 MiB body limit).
        .route(
            "/account/clipboard/push",
            post(routes::account_relay::account_clipboard_push)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route(
            "/account/clipboard/history",
            get(routes::account_relay::account_clipboard_history),
        )
        .route(
            "/account/clipboard/blobs/{item_id}/{file_index}",
            put(routes::account_relay::account_clipboard_blob_put)
                .get(routes::account_relay::account_clipboard_blob_get)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024 + 4096)),
        )
        .route(
            "/account/quick-drop/relay",
            post(routes::account_relay::account_quick_drop_relay)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route(
            "/account/quick-drop/relay/{transfer_id}",
            get(routes::account_relay::account_quick_drop_status),
        )
        .route(
            "/account/quick-drop/resolve-recipient",
            post(routes::account_relay::account_quick_drop_resolve_recipient),
        )
        .route(
            "/account/quick-drop/settings",
            get(routes::account_relay::account_quick_drop_get_settings)
                .put(routes::account_relay::account_quick_drop_put_settings),
        )
        // MeshHarbor 8.0.0 — Super-Admin 3-Axis Platform Management (`?user_id=...&agent_id=...`,
        // strictly gated on `trusted_superadmin_home` PersonalWeb `:57006`).
        .route(
            "/platform/clipboard/history",
            get(routes::account_relay::platform_clipboard_history),
        )
        .route(
            "/platform/clipboard/push",
            post(routes::account_relay::platform_clipboard_push)
                .layer(axum::extract::DefaultBodyLimit::max(8 * 1024 * 1024)),
        )
        .route(
            "/platform/clipboard/history/{user_id}",
            delete(routes::account_relay::platform_clipboard_clear),
        )
        .route(
            "/platform/port-forwards",
            get(routes::account_workspace::platform_list_port_forwards)
                .post(routes::account_workspace::platform_create_port_forward),
        )
        .route(
            "/platform/port-forwards/{id}",
            delete(routes::account_workspace::platform_delete_port_forward),
        )
        .route(
            "/platform/snippets",
            get(routes::account_workspace::platform_list_snippets)
                .post(routes::account_workspace::platform_create_snippet),
        )
        .route(
            "/platform/snippets/{id}",
            delete(routes::account_workspace::platform_delete_snippet),
        )
        .route("/cluster/status", get(routes::cluster::status))
        .nest("/auth", auth_routes)
        .nest("/user", user_routes)
        .nest("/oauth", oauth_routes)
        .nest("/invite", public_invite_routes)
        .nest("/push", push_routes)
        .nest("/notification", notification_routes)
        .nest("/admin/stats", admin_stats_routes)
        .route("/stats/pageview", post(routes::stats::page_view))
        .nest("/tenant", tenant_routes)
        .nest("/tenant/{tenant_id}/member", member_routes)
        .nest("/tenant/{tenant_id}/role", role_routes)
        .nest("/tenant/{tenant_id}/invite", tenant_invite_routes)
        .nest("/tenant/{tenant_id}/task", task_routes)
        .nest("/tenant/{tenant_id}/stats", tenant_stats_routes);

    // FR-69 — the unified device listing is the host's composition view:
    // fleet's agents (required) joined with network's tunnel clients and
    // overlay nodes (optional). Mounted wherever `fleet` is compiled in, so
    // a `remote` profile keeps its devices page; the handler answers 503
    // when the module is switched off at runtime.
    #[cfg(feature = "fleet")]
    let api = api.nest(
        "/tenant/{tenant_id}/device",
        Router::new().route("/", get(routes::device::list_devices)),
    );

    // 0.5.0 — Unified SSH & Remote Control monitoring console (live + history,
    // dual-party account/invite/share attribution, active disconnect, and
    // silent admin RC watch/takeover status).
    #[cfg(feature = "fleet")]
    let api = api.nest(
        "/tenant/{tenant_id}/monitoring",
        Router::new()
            .route("/live", get(routes::monitoring::live))
            .route("/history", get(routes::monitoring::history))
            .route(
                "/ssh-grant/{grant_id}/activities",
                get(routes::monitoring::ssh_grant_activities),
            )
            .route("/disconnect", post(routes::monitoring::disconnect))
            .route("/takeover", post(routes::monitoring::takeover)),
    );

    // User-only personal directory: actual ownership + nonpending membership,
    // never a tenant-wide/platform-admin device inventory.
    #[cfg(feature = "fleet")]
    let api = if state.modules.fleet.is_some() {
        api.route("/account/devices", get(routes::account_devices::list))
            .route(
                "/account/devices/summary",
                get(routes::account_devices::summary),
            )
            .route(
                "/account/devices/{id}/local-accounts",
                get(routes::local_accounts::list).post(routes::local_accounts::create),
            )
            .route(
                "/platform/alerts/rules",
                get(routes::account_relay::platform_alerts_rules)
                    .post(routes::account_relay::platform_create_alert_rule),
            )
            .route(
                "/platform/alerts/rules/{id}",
                axum::routing::patch(routes::account_relay::platform_patch_alert_rule)
                    .delete(routes::account_relay::platform_delete_alert_rule),
            )
            .route(
                "/platform/alerts/events",
                get(routes::account_relay::platform_alerts_events),
            )
            .route(
                "/platform/shares",
                get(routes::account_relay::platform_list_shares)
                    .post(routes::account_relay::platform_create_share),
            )
            .route(
                "/platform/shares/{share_id}/revoke",
                post(routes::account_relay::platform_revoke_share),
            )
            .route(
                "/platform/invites/{invite_id}",
                delete(routes::account_relay::platform_revoke_invite),
            )
            .route(
                "/platform/agents/{agent_id}/vpn/command",
                post(routes::account_relay::platform_agent_vpn_command),
            )
    } else {
        api
    };

    // Explicit account-to-single-device shares never create tenant membership.
    #[cfg(feature = "fleet")]
    let api = if state.modules.fleet.is_some() {
        api.nest(
            "/device-shares",
            Router::new()
                .route(
                    "/",
                    get(routes::device_share::list).post(routes::device_share::create),
                )
                .route("/{share_id}/revoke", post(routes::device_share::revoke))
                .route("/{share_id}/check", post(routes::device_share::check)),
        )
    } else {
        api
    };

    // FR-84 D5a — a device's OWN view of its org, agent-token authenticated:
    // the devices its overlay netmap already carries (plus itself) and the
    // mesh graph over the same set, for the desktop companion. The same
    // composition (fleet required, network optional) and the same owner as
    // the listing above. Plain routes rather than a nest: the fleet module
    // already serves `/agent/self/unenroll` under its own `/agent` nest.
    #[cfg(feature = "fleet")]
    let api = api
        .route("/agent/self/devices", get(routes::agent_self::devices))
        .route("/agent/self/gpu/fleet", get(routes::agent_self::gpu_fleet))
        .route("/agent/self/gpu/users", get(routes::agent_self::gpu_users))
        .route(
            "/agent/self/egress-probe",
            post(routes::agent_self::egress_probe),
        )
        .route("/agent/self/mesh", get(routes::agent_self::mesh));

    // Health check. `/health` stays a cheap process-alive 200 (liveness /
    // startup probes — must NOT flap on dependency blips or k8s restarts the
    // pod during a Redis outage); `/health/ready` checks the dependencies
    // (readiness probe + operators).
    let health = Router::new()
        .route("/health", get(health_check))
        .route("/health/ready", get(readiness_check));

    let api = api.nest("/native", routes::native_session::router());

    // FR-69 — the module crates' governed routes join the host's under
    // `/api` (`crates/api/src/compose.rs`).
    let api = state.modules.mount(api);

    // Apply rate limiting + bounded HTTP concurrency / load-shedding ONLY to
    // HTTP API routes — NEVER to `/ws`, `/derp`, or `/health` so long-lived
    // WebSockets and health probes are never charged against HTTP permits.
    let max_inflight_http = std::env::var("MESHHARBOR_MAX_INFLIGHT_HTTP")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(512);
    let http_concurrency_sem = Arc::new(tokio::sync::Semaphore::new(max_inflight_http));

    let rate_limited_api = Router::new()
        .nest("/api", api)
        .layer(axum::middleware::from_fn_with_state(
            state.core.clone(), meshharbor_core::grants::scope_browser,
        ))
        .layer(axum::middleware::from_fn_with_state(
            api_rate_limit_state,
            api_rate_limit,
        ))
        .layer(axum::middleware::from_fn_with_state(
            http_concurrency_sem.clone(),
            http_concurrency_limit,
        ));

    // FR-69 — the module crates' ungoverned HTTP routes join at the root:
    // signature-authed webhooks bypass the per-IP rate limiter, but still sit
    // behind the bounded HTTP concurrency guard so HTTP floods cannot starve
    // WebSockets or health checks.
    let unlimited_http = state
        .modules
        .mount_unlimited(Router::new())
        .layer(axum::middleware::from_fn_with_state(
            http_concurrency_sem,
            http_concurrency_limit,
        ));
    let root = Router::new()
        .merge(rate_limited_api)
        .merge(unlimited_http)
        .merge(health);
    // FR-69 P7b — a module's own upgrade endpoints join the root too: `/derp`
    // is the network module's, mounted at the path it has always had — NEVER
    // behind the HTTP concurrency semaphore.
    let root = state.modules.mount_upgrades(root);

    // Apply MeshHarbor's `CorsLayer` to MeshHarbor's own API, health, and
    // upgrade routes BEFORE merging `public_ingress_proxy_router()` so
    // upstream `OPTIONS` preflight/custom requests on `/s/{slug}*` flow
    // untouched to the proxied app.
    let root = root.route("/ws", get(ws::handler::ws_upgrade));

    #[cfg(feature = "network")]
    let proxy_router = state
        .modules
        .network
        .as_ref()
        .map(|network| network.public_ingress_proxy_router().with_state(()));
    #[cfg(not(feature = "network"))]
    let proxy_router: Option<Router<AppState>> = None;

    merge_public_ingress_outside_cors(root, cors, proxy_router)
        // Security — never let a bearer-carrying query string into the logs:
        // `/ws?token=<jwt>&role=agent` and `/derp?token=<jwt>` authenticate
        // via the query (WS clients can't set headers), and TraceLayer's
        // default span records the FULL uri at DEBUG — pod logs held live
        // long-lived agent JWTs (field 2026-08-18, task #15). Queries that
        // carry no token stay logged verbatim (pagination etc. is useful).
        .layer(TraceLayer::new_for_http().make_span_with(
            |req: &axum::http::Request<axum::body::Body>| {
                let uri = req.uri();
                let shown = match uri.query() {
                    Some(q) if q.contains("token") => {
                        format!("{}?<token redacted>", uri.path())
                    }
                    _ => uri.to_string(),
                };
                tracing::debug_span!("request", method = %req.method(), uri = %shown)
            },
        ))
        .with_state(state)
}

/// Apply MeshHarbor's `CorsLayer` to `meshharbor_routes` BEFORE merging the
/// Public Ingress reverse proxy router (`/s/{slug}`, `/s/{slug}/`,
/// `/s/{slug}/{*rest}`), keeping upstream `OPTIONS` requests unintercepted.
fn merge_public_ingress_outside_cors<S>(
    meshharbor_routes: Router<S>,
    cors: CorsLayer,
    proxy_router: Option<Router<S>>,
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let layered = meshharbor_routes.layer(cors);
    match proxy_router {
        Some(proxy) => layered.merge(proxy),
        None => layered,
    }
}

/// Bounded in-flight HTTP concurrency / load-shedding guard for non-WS HTTP
/// routes. Immediately returns 503 when saturated instead of queueing unbounded
/// requests onto PostgreSQL and worker threads. Long-lived `/ws` and `/derp`
/// upgrades and `/health*` probes are mounted outside this layer.
async fn http_concurrency_limit(
    axum::extract::State(sem): axum::extract::State<Arc<tokio::sync::Semaphore>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(_permit) = sem.try_acquire_owned() else {
        tracing::warn!(
            path = %req.uri().path(),
            "HTTP concurrency limit reached; shedding load with 503"
        );
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            [
                (axum::http::header::RETRY_AFTER, "1"),
                (axum::http::header::CONTENT_TYPE, "application/json"),
            ],
            r#"{"error":"service_unavailable","message":"Server is temporarily overloaded. Please retry shortly."}"#,
        )
            .into_response();
    };
    next.run(req).await
}

async fn health_check(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        // FR-69 P8 — the modules THIS binary mounts, which is what a profile
        // boot smoke asserts. `compiled` is the set the build linked
        // (`compose::EXTRACTED`); the two differ only by `[modules]`
        // switches. ⚠️ Not `graph::MODULES` — that is the DAG every build
        // knows about, and a `mesh` image answering all six would be exactly
        // the lie the smoke exists to catch.
        "modules": state.modules.mounted(),
        "compiled": compose::EXTRACTED,
    }))
}

/// Readiness: 200 only when PostgreSQL answers `SELECT 1`, the Redis publisher
/// round-trips a PING, and the pub/sub subscriber currently holds a live
/// subscription. 503 otherwise, with per-check detail in the body. A pod
/// that booted without Redis (`redis_pubsub: None`) reports not-ready —
/// cross-instance delivery is silently broken in that state and the old
/// static 200 hid it.
async fn readiness_check(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    use std::time::Duration;

    let postgres_ok = tokio::time::timeout(Duration::from_secs(2), state.core.db.ping())
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);

    let (redis_ok, subscriber_ok) = match &state.redis_pubsub {
        Some(pubsub) => {
            let ok = tokio::time::timeout(Duration::from_secs(2), pubsub.ping())
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
            (
                ok,
                state
                    .redis_sub_alive
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
        }
        None => (false, false),
    };

    let ready = postgres_ok && redis_ok && subscriber_ok;
    let status = if ready {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "checks": {
                "postgres": postgres_ok,
                "redis": redis_ok,
                "redis_subscriber": subscriber_ok,
            },
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

#[cfg(all(test, feature = "network"))]
mod public_ingress_cors_tests {
    use super::*;
    use axum::{
        extract::Request,
        http::{HeaderValue, Method, StatusCode, header},
        response::IntoResponse,
        routing::any,
    };
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn public_ingress_options_requests_bypass_meshharbor_cors_layer() {
        // Spawn a mock upstream edge returning a custom status + custom CORS
        // headers for `OPTIONS` requests.
        let upstream_app = Router::new().fallback(any(|req: Request| async move {
            let path = req.uri().path().to_string();
            if *req.method() == Method::OPTIONS {
                (
                    StatusCode::ACCEPTED,
                    [
                        (
                            header::ACCESS_CONTROL_ALLOW_ORIGIN,
                            HeaderValue::from_static("https://upstream-app.example"),
                        ),
                        (
                            header::ACCESS_CONTROL_ALLOW_METHODS,
                            HeaderValue::from_static("GET, PUT, OPTIONS"),
                        ),
                        (
                            axum::http::HeaderName::from_static("x-upstream-options"),
                            HeaderValue::from_str(&path).unwrap(),
                        ),
                    ],
                    "upstream-options-ok",
                )
                    .into_response()
            } else {
                (StatusCode::OK, path).into_response()
            }
        }));
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(upstream_listener, upstream_app).await.unwrap();
        });
        let edge_url = Arc::new(format!("http://{upstream_addr}"));

        let cors = build_cors_layer(&[], "https://www.itachi.fans");
        let api_routes = Router::new().route("/api/ping", get(|| async { "pong" }));

        let e1 = edge_url.clone();
        let e2 = edge_url.clone();
        let e3 = edge_url.clone();
        let proxy_routes = Router::new()
            .route(
                "/s/{slug}",
                any(move |req: Request| {
                    let edge_url = e1.clone();
                    async move {
                        meshharbor_mod_network::routes::public_ingress_proxy::forward_to_edge_url(
                            &edge_url,
                            req,
                            "198.51.100.9",
                            "https",
                            "/meshharbor/s/demo",
                            None,
                            false,
                        )
                        .await
                    }
                }),
            )
            .route(
                "/s/{slug}/",
                any(move |req: Request| {
                    let edge_url = e2.clone();
                    async move {
                        meshharbor_mod_network::routes::public_ingress_proxy::forward_to_edge_url(
                            &edge_url,
                            req,
                            "198.51.100.9",
                            "https",
                            "/meshharbor/s/demo",
                            None,
                            false,
                        )
                        .await
                    }
                }),
            )
            .route(
                "/s/{slug}/{*rest}",
                any(move |req: Request| {
                    let edge_url = e3.clone();
                    async move {
                        meshharbor_mod_network::routes::public_ingress_proxy::forward_to_edge_url(
                            &edge_url,
                            req,
                            "198.51.100.9",
                            "https",
                            "/meshharbor/s/demo",
                            None,
                            false,
                        )
                        .await
                    }
                }),
            );

        let app = merge_public_ingress_outside_cors(api_routes, cors, Some(proxy_routes));
        let route_entries = meshharbor_core::composition::routes_of(&app);
        let paths: Vec<&str> = route_entries.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["/api/ping", "/s/{slug}", "/s/{slug}/", "/s/{slug}/{*rest}"]
        );

        let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(gw_listener, app).await.unwrap();
        });

        let client = reqwest::Client::new();

        // 1. MeshHarbor's own `/api/ping` preflight IS handled by MeshHarbor's CorsLayer.
        let api_preflight = client
            .request(Method::OPTIONS, format!("http://{gw_addr}/api/ping"))
            .header(header::ORIGIN, "https://www.itachi.fans")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .send()
            .await
            .unwrap();
        assert_eq!(api_preflight.status(), StatusCode::OK);
        assert_eq!(
            api_preflight
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://www.itachi.fans")
        );

        // 2. Public Ingress `/s/demo`, `/s/demo/`, and `/s/demo/v1/items` OPTIONS
        //    requests MUST bypass MeshHarbor's CorsLayer and reach the upstream untouched.
        for path in ["/s/demo", "/s/demo/", "/s/demo/v1/items"] {
            let resp = client
                .request(Method::OPTIONS, format!("http://{gw_addr}{path}"))
                .header(header::ORIGIN, "https://upstream-app.example")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "PUT")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::ACCEPTED,
                "upstream OPTIONS status must pass through untouched for {path}"
            );
            assert_eq!(
                resp.headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .and_then(|v| v.to_str().ok()),
                Some("https://upstream-app.example"),
                "upstream CORS headers must pass through untouched for {path}"
            );
            assert_eq!(
                resp.headers()
                    .get("x-upstream-options")
                    .and_then(|v| v.to_str().ok()),
                Some(path),
                "upstream custom header must pass through untouched for {path}"
            );
            assert_eq!(resp.text().await.unwrap(), "upstream-options-ok");
        }
    }
}
