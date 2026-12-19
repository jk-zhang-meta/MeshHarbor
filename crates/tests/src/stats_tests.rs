// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Stats PR-1 — collector + rollup integration tests (real PostgreSQL).
//!
//! Locks the three storage invariants the multi-pod design leans on:
//! deterministic-`id` upserts are idempotent, the relay healthy-vote is
//! monotonic (a failure can never clobber a success in the same bucket),
//! and the rollup compactor is re-runnable without drift.

use chrono::{DateTime, Utc};
use meshharbor_id::{ObjectId, from_millis, now_ms_truncated};
use serde_json::{Value, json};
use sqlx::Row;

use crate::fixtures::test_app::TestApp;
use meshharbor_api::stats_rollup::{pass_count, run_stats_rollup_once};
use meshharbor_services::dao::stats::{RelaySample, bucket_start};

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn insert_synthetic_agent(
    app: &TestApp,
    id: ObjectId,
    tenant_id: ObjectId,
    name: &str,
    display_name: Option<&str>,
    last_presence: Option<&str>,
    capabilities: Value,
    deleted_at: Option<DateTime<Utc>>,
) {
    let now = now_ms_truncated();
    let status = last_presence.unwrap_or("offline");
    sqlx::query(
        "INSERT INTO agents (
             id, tenant_id, owner_user_id, machine_id, name, display_name,
             os, agent_version, agent_token_hash, status, last_seen_at,
             last_presence, capabilities, created_at, updated_at, deleted_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, 'linux', '0.0.0-test', 'test-hash', $7, $8, $9, $10, $8, $8, $11)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(ObjectId::new())
    .bind(format!("machine-{name}"))
    .bind(name)
    .bind(display_name)
    .bind(status)
    .bind(now)
    .bind(last_presence)
    .bind(capabilities)
    .bind(deleted_at)
    .execute(app.db.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn machine_sample_upserts_are_idempotent() {
    let app = TestApp::spawn().await;
    let tenant = ObjectId::new();
    let agent = ObjectId::new();
    let unix = unix_now();

    // Two heartbeats inside the same minute bucket (30 s cadence) → ONE
    // row, last write's gauge wins.
    app.state
        .stats
        .upsert_machine_sample(tenant, agent, unix, 1, None)
        .await
        .expect("first upsert");
    app.state
        .stats
        .upsert_machine_sample(tenant, agent, unix, 2, None)
        .await
        .expect("second upsert");

    let bucket = bucket_start(unix, 60);
    let id = format!("{}:{}", agent.to_hex(), bucket);
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM stats_machine")
        .fetch_one(app.db.pool())
        .await
        .expect("count");
    assert_eq!(total, 1);
    let (active_sessions, online): (i32, bool) =
        sqlx::query_as("SELECT active_sessions, online FROM stats_machine WHERE id = $1")
            .bind(&id)
            .fetch_one(app.db.pool())
            .await
            .expect("bucket row");
    assert_eq!(active_sessions, 2);
    assert!(online);
}

#[tokio::test]
async fn relay_healthy_vote_failure_never_clobbers_success() {
    let app = TestApp::spawn().await;
    let unix = unix_now();
    let sample = RelaySample {
        region: "us-east".into(),
        unix,
        poll_rtt_ms: 42,
        cpus: 2.0,
        load1: 0.5,
        load5: 0.4,
        mem_total_kb: 4_000_000.0,
        mem_available_kb: 2_000_000.0,
        rx_mbps: 1.0,
        tx_mbps: 2.0,
        allocations: 3.0,
        coturn_sessions: 1.0,
        derp_registrations: 5.0,
        uptime_s: 1000.0,
    };
    let id = format!("us-east:{}", bucket_start(unix, 30));

    // Pod A succeeds, pod B fails the SAME bucket → healthy must stay true
    // (ON CONFLICT DO NOTHING failure path).
    app.state
        .stats
        .upsert_relay_sample(&sample)
        .await
        .expect("success upsert");
    app.state
        .stats
        .upsert_relay_unreachable("us-east", unix)
        .await
        .expect("failure upsert");
    let (healthy, poll_rtt_ms): (bool, Option<i64>) =
        sqlx::query_as("SELECT healthy, poll_rtt_ms FROM stats_relay WHERE id = $1")
            .bind(&id)
            .fetch_one(app.db.pool())
            .await
            .expect("bucket");
    assert!(healthy);
    assert_eq!(poll_rtt_ms, Some(42));

    // Reverse order in a DIFFERENT bucket: failure first inserts
    // healthy:false, the late success overwrites it.
    let unix2 = unix + 30;
    let id2 = format!("us-east:{}", bucket_start(unix2, 30));
    app.state
        .stats
        .upsert_relay_unreachable("us-east", unix2)
        .await
        .expect("failure first");
    let healthy2: bool = sqlx::query_scalar("SELECT healthy FROM stats_relay WHERE id = $1")
        .bind(&id2)
        .fetch_one(app.db.pool())
        .await
        .expect("failure bucket");
    assert!(!healthy2);
    let late = RelaySample {
        unix: unix2,
        ..sample.clone()
    };
    app.state
        .stats
        .upsert_relay_sample(&late)
        .await
        .expect("late success");
    let healed: bool = sqlx::query_scalar("SELECT healthy FROM stats_relay WHERE id = $1")
        .bind(&id2)
        .fetch_one(app.db.pool())
        .await
        .expect("healed bucket");
    assert!(healed);
}

#[tokio::test]
async fn rollup_builds_hourly_and_daily_buckets_idempotently() {
    let app = TestApp::spawn().await;
    let tenant = ObjectId::new();
    let agent = ObjectId::new();
    let room = ObjectId::new();
    let call = ObjectId::new();

    // Seed into the PREVIOUS (closed) hour so the assertion set is stable
    // across the two rollup runs.
    let hour = bucket_start(unix_now(), 3600) - 3600;

    // 3 machine minute-buckets in that hour.
    for i in 0..3i64 {
        app.state
            .stats
            .upsert_machine_sample(tenant, agent, hour + i * 60, 1, None)
            .await
            .expect("machine seed");
    }
    // 2 relay buckets: one healthy, one unreachable.
    let s = RelaySample {
        region: "eu-north".into(),
        unix: hour,
        poll_rtt_ms: 50,
        cpus: 2.0,
        load1: 0.2,
        load5: 0.1,
        mem_total_kb: 4_000_000.0,
        mem_available_kb: 3_000_000.0,
        rx_mbps: 1.0,
        tx_mbps: 2.0,
        allocations: 0.0,
        coturn_sessions: 0.0,
        derp_registrations: 2.0,
        uptime_s: 10.0,
    };
    app.state
        .stats
        .upsert_relay_sample(&s)
        .await
        .expect("relay seed");
    app.state
        .stats
        .upsert_relay_unreachable("eu-north", hour + 30)
        .await
        .expect("relay unreachable seed");
    // 2 call buckets (shape written by the PR-2 sampler): 3 then 5
    // participants, 1 relayed each.
    for (i, participants) in [(0i64, 3i32), (1, 5)] {
        sqlx::query(
            "INSERT INTO stats_call (id, tenant_id, room_id, ts, payload)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(format!("{}:{}", room.to_hex(), hour + i * 30))
        .bind(tenant)
        .bind(room)
        .bind(from_millis((hour + i * 30) * 1000))
        .bind(json!({
            "call_id": call.to_hex(),
            "participants": participants,
            "relayed": 1,
            "direct": participants - 1,
            "send_bps": 500_000.0,
            "recv_bps": 400_000.0,
            "loss_pct": 0.5,
        }))
        .execute(app.db.pool())
        .await
        .expect("call seed");
    }

    let first = run_stats_rollup_once(&app.state).await;
    // Against the table, not a literal. This asserted `6` from the day it was
    // written and stayed there when the `call_user` usage ledger took the real
    // count to 8 — a stale expectation, never a rollup bug, and invisible
    // because `crates/tests` had stopped compiling. `pass_count()` keeps the
    // check honest (a pass that silently fails still trips it) while a new
    // family updates it automatically.
    assert_eq!(
        first,
        pass_count(),
        "every merge pass in the rollup table should run"
    );

    let mid = format!("{}:{}", agent.to_hex(), hour);
    let (m1h_online, m1h_samples): (i64, i64) =
        sqlx::query_as("SELECT online_minutes, sample_count FROM stats_machine_1h WHERE id = $1")
            .bind(&mid)
            .fetch_one(app.db.pool())
            .await
            .expect("machine 1h bucket");
    assert_eq!(m1h_online, 3);
    assert_eq!(m1h_samples, 3);

    let rid = format!("eu-north:{hour}");
    let (r1h_samples, r1h_healthy): (i64, i64) =
        sqlx::query_as("SELECT sample_count, healthy_count FROM stats_relay_1h WHERE id = $1")
            .bind(&rid)
            .fetch_one(app.db.pool())
            .await
            .expect("relay 1h bucket");
    assert_eq!(r1h_samples, 2);
    assert_eq!(r1h_healthy, 1);

    let cid = format!("{}:{}", tenant.to_hex(), hour);
    let c1h: Value = sqlx::query_scalar("SELECT payload FROM stats_call_1h WHERE id = $1")
        .bind(&cid)
        .fetch_one(app.db.pool())
        .await
        .expect("call 1h bucket");
    // (3 + 5) participants × 30 s buckets.
    assert_eq!(c1h["participant_seconds"].as_i64().unwrap(), 240);
    assert_eq!(c1h["relayed_seconds"].as_i64().unwrap(), 60);
    assert_eq!(c1h["call_seconds"].as_i64().unwrap(), 60);
    assert_eq!(c1h["distinct_rooms"].as_i64().unwrap(), 1);

    // Daily buckets exist and carry the sums.
    let day = hour - hour.rem_euclid(86_400);
    let m1d_online: i64 =
        sqlx::query_scalar("SELECT online_minutes FROM stats_machine_1d WHERE id = $1")
            .bind(format!("{}:{}", agent.to_hex(), day))
            .fetch_one(app.db.pool())
            .await
            .expect("machine 1d bucket");
    assert_eq!(m1d_online, 3);

    // Re-running must not drift any counter (whole-bucket replace).
    let second = run_stats_rollup_once(&app.state).await;
    assert_eq!(second, pass_count());
    let (m1h_online_again, m1h_samples_again): (i64, i64) =
        sqlx::query_as("SELECT online_minutes, sample_count FROM stats_machine_1h WHERE id = $1")
            .bind(&mid)
            .fetch_one(app.db.pool())
            .await
            .expect("machine 1h after rerun");
    assert_eq!(m1h_online_again, 3);
    assert_eq!(m1h_samples_again, 3);
    let c1h_again: Value = sqlx::query_scalar("SELECT payload FROM stats_call_1h WHERE id = $1")
        .bind(&cid)
        .fetch_one(app.db.pool())
        .await
        .expect("call 1h after rerun");
    assert_eq!(c1h_again["participant_seconds"].as_i64().unwrap(), 240);
}

#[tokio::test]
async fn presence_events_ledger_appends() {
    let app = TestApp::spawn().await;
    let tenant = ObjectId::new();
    let agent = ObjectId::new();
    app.state
        .stats
        .append_presence_event(tenant, agent, "online")
        .await
        .expect("append online");
    app.state
        .stats
        .append_presence_event(tenant, agent, "offline")
        .await
        .expect("append offline");
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM stats_events WHERE agent_id = $1")
        .bind(agent)
        .fetch_one(app.db.pool())
        .await
        .expect("count");
    assert_eq!(total, 2);
}

// ── Stats PR-2 — call lifecycle + orphan sweep ──────────────────────────

#[tokio::test]
async fn call_lifecycle_books_call_session_and_fills_dead_fields() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant_with_rooms("statscall").await;
    let tid = &seeded.tenant_id;
    let rid_hex = &seeded.rooms[0].id;
    let token = &seeded.admin.access_token;
    let rid = ObjectId::parse_str(rid_hex).unwrap();
    let base = format!("/api/tenant/{tid}/room/{rid_hex}");

    // start ×2 → exactly ONE call instance, started_at stable (the
    // transition gate: a re-invoked start must not reset the clock).
    let r = app
        .auth_post(&format!("{base}/call/start"), token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let started_first: DateTime<Utc> =
        sqlx::query_scalar("SELECT started_at FROM call_sessions WHERE room_id = $1 LIMIT 1")
            .bind(rid)
            .fetch_one(app.db.pool())
            .await
            .expect("call row created");
    let r = app
        .auth_post(&format!("{base}/call/start"), token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let call_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM call_sessions WHERE room_id = $1")
            .bind(rid)
            .fetch_one(app.db.pool())
            .await
            .expect("count");
    assert_eq!(call_count, 1);
    let call_id: ObjectId =
        sqlx::query_scalar::<_, Option<ObjectId>>("SELECT current_call_id FROM rooms WHERE id = $1")
            .bind(rid)
            .fetch_one(app.db.pool())
            .await
            .unwrap()
            .expect("current_call_id set");
    let started_again: DateTime<Utc> =
        sqlx::query_scalar("SELECT started_at FROM call_sessions WHERE id = $1")
            .bind(call_id)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    assert_eq!(started_again, started_first);

    // join → previously-dead rooms.peak_participant_count fills.
    let r = app
        .auth_post(&format!("{base}/call/join"), token)
        .json(&serde_json::json!({ "connection_id": "c1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let peak: i64 =
        sqlx::query_scalar("SELECT peak_participant_count::bigint FROM rooms WHERE id = $1")
            .bind(rid)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    assert!(peak >= 1);

    // Hold the session >1 s so the booked seconds are non-zero.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // leave (last participant) → session closed WITH duration (dead field),
    // total_duration incremented, call minutes booked, call auto-ended.
    let r = app
        .auth_post(&format!("{base}/call/leave"), token)
        .json(&serde_json::json!({ "connection_id": "c1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    let total_duration: Option<i64> = sqlx::query_scalar(
        "SELECT total_duration::bigint FROM room_members
         WHERE room_id = $1
           AND EXISTS (
               SELECT 1 FROM jsonb_array_elements(sessions) s
               WHERE (s->>'duration')::bigint >= 1
           )
         LIMIT 1",
    )
    .bind(rid)
    .fetch_optional(app.db.pool())
    .await
    .unwrap();
    assert!(
        total_duration.is_some(),
        "closed session should carry a duration"
    );
    assert!(total_duration.unwrap() >= 1);

    let call = sqlx::query(
        "SELECT participant_seconds, ended_at, end_reason FROM call_sessions WHERE id = $1",
    )
    .bind(call_id)
    .fetch_one(app.db.pool())
    .await
    .unwrap();
    let participant_seconds: i64 = call.get("participant_seconds");
    let ended_at: Option<DateTime<Utc>> = call.get("ended_at");
    let end_reason: Option<String> = call.get("end_reason");
    assert!(participant_seconds >= 1);
    assert!(
        ended_at.is_some(),
        "last leaver must auto-end the call instance"
    );
    assert_eq!(end_reason.as_deref(), Some("last_left"));
    let cleared_call_id: Option<ObjectId> =
        sqlx::query_scalar("SELECT current_call_id FROM rooms WHERE id = $1")
            .bind(rid)
            .fetch_one(app.db.pool())
            .await
            .unwrap();
    assert!(cleared_call_id.is_none(), "current_call_id cleared on end");
}

// ── Stats PR-3 — platform admin + query APIs ────────────────────────────

#[tokio::test]
async fn admin_stats_gate_is_objectid_allowlist_with_404_miss() {
    let admin_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.stats.platform_admins = Some(admin_id.to_hex());
    })
    .await;
    // The admin endpoints never read the users collection — a minted
    // token for the allowlisted id suffices to exercise the gate.
    let tokens = app
        .state
        .auth
        .generate_tokens(admin_id, "padmin@test.io", "padmin")
        .unwrap();
    let r = app
        .auth_get("/api/admin/stats/relay/current", &tokens.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["enabled"], serde_json::json!(true));
    let r = app
        .auth_get("/api/admin/stats/orgs", &tokens.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    // Any other authed user → 404 (NEVER 403: the platform-admin allowlist
    // is itself what is being hidden, so a 403 would confirm the surface).
    let user = app
        .register_user(
            "nobody@test.io",
            "nobody",
            "No Body",
            "Password123!",
            None,
            None,
        )
        .await;
    let r = app
        .auth_get("/api/admin/stats/relay/current", &user.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

#[tokio::test]
async fn tenant_stats_visibility_member_vs_admin_vs_outsider() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("statsvis").await;
    let tid = &seeded.tenant_id;

    // overview: any member 200.
    let r = app
        .auth_get(
            &format!("/api/tenant/{tid}/stats/overview"),
            &seeded.member.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["enabled"], serde_json::json!(true));
    assert!(body["machines"]["total"].is_number());

    // Queryable series: plain member (no MANAGE_AGENTS) → 404; owner → 200.
    let r = app
        .auth_get(
            &format!("/api/tenant/{tid}/stats/machines?range=7d"),
            &seeded.member.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
    let r = app
        .auth_get(
            &format!("/api/tenant/{tid}/stats/machines?range=7d"),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let r = app
        .auth_get(
            &format!("/api/tenant/{tid}/stats/tunnels"),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    // Outsider (authed, not a member): overview → 404.
    let outsider = app
        .register_user(
            "out@statsvis.io",
            "outsider",
            "Out Sider",
            "Password123!",
            None,
            None,
        )
        .await;
    let r = app
        .auth_get(
            &format!("/api/tenant/{tid}/stats/overview"),
            &outsider.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}

#[tokio::test]
async fn me_payload_carries_platform_admin_flag() {
    let app = TestApp::spawn().await;
    let user = app
        .register_user(
            "flag@test.io",
            "flaguser",
            "Flag User",
            "Password123!",
            None,
            None,
        )
        .await;
    let r = app
        .auth_get("/api/auth/me", &user.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["is_platform_admin"], serde_json::json!(false));
}

#[tokio::test]
async fn tenant_calls_series_reads_rollups() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("statsq").await;
    let tid_oid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let hour = bucket_start(unix_now(), 3600) - 3600;
    sqlx::query(
        "INSERT INTO stats_call_1h (id, tenant_id, ts, payload)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(format!("{}:{}", tid_oid.to_hex(), hour))
    .bind(tid_oid)
    .bind(from_millis(hour * 1000))
    .bind(json!({
        "sample_count": 10,
        "participant_seconds": 600,
        "relayed_seconds": 60,
        "direct_seconds": 540,
        "call_seconds": 300,
        "peak_participants": 4,
        "send_bps": 1_000_000.0,
        "recv_bps": 800_000.0,
        "loss_pct": 0.2,
        "distinct_rooms": 1,
    }))
    .execute(app.db.pool())
    .await
    .unwrap();
    let r = app
        .auth_get(
            &format!("/api/tenant/{}/stats/calls?range=7d", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    let series = body["series"].as_array().unwrap();
    assert_eq!(series.len(), 1);
    assert_eq!(series[0]["participant_seconds"], serde_json::json!(600));
    assert!(series[0]["t"].is_number());
    assert!(body["totals"]["calls"].is_number());
}

// ── FR-93 P2b — Linux desktops and the arm serving each (AC13) ──────────

#[tokio::test]
async fn desktops_are_counted_by_type_and_arm_per_org_and_fleet_wide() {
    let admin_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.stats.platform_admins = Some(admin_id.to_hex());
    })
    .await;
    let seeded = app.seed_tenant("statsdesk").await;
    let other = app.seed_tenant("statsdesk2").await;
    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let other_tid = ObjectId::parse_str(&other.tenant_id).unwrap();
    let brief = |kind: &str, arm: &str| {
        json!({
            "session": "user", "type": kind, "capture_arm": arm, "input_reach": "none",
        })
    };
    let rows = [
        // (tenant, name, presence, desktop brief, deleted)
        (
            tid,
            "gnome-user",
            "online",
            Some(brief("wayland", "mutter")),
            false,
        ),
        (
            tid,
            "kde-user",
            "offline",
            Some(brief("wayland", "none")),
            false,
        ),
        (tid, "xorg", "online", Some(brief("x11", "x11")), false),
        // Never sent a brief (Windows, an older agent): not counted.
        (tid, "windows", "online", None, false),
        // Removed: not counted.
        (
            tid,
            "gone",
            "online",
            Some(brief("wayland", "mutter")),
            true,
        ),
        // Another org: in the fleet-wide count only.
        (
            other_tid,
            "elsewhere",
            "online",
            Some(brief("wayland", "mutter")),
            false,
        ),
    ];
    for (tenant, name, presence, desktop, deleted) in rows {
        let mut caps = json!({ "codecs": ["h264"] });
        if let Some(d) = desktop {
            caps["desktop"] = d;
        }
        let deleted_at = deleted.then(now_ms_truncated);
        insert_synthetic_agent(
            &app,
            ObjectId::new(),
            tenant,
            name,
            None,
            Some(presence),
            caps,
            deleted_at,
        )
        .await;
    }

    let r = app
        .auth_get(
            &format!("/api/tenant/{}/stats/overview", seeded.tenant_id),
            &seeded.member.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        body["desktops"],
        serde_json::json!([
            { "type": "wayland", "capture_arm": "mutter", "total": 1, "online": 1 },
            { "type": "wayland", "capture_arm": "none", "total": 1, "online": 0 },
            { "type": "x11", "capture_arm": "x11", "total": 1, "online": 1 },
        ]),
        "{body}"
    );

    let tokens = app
        .state
        .auth
        .generate_tokens(admin_id, "padmin@test.io", "padmin")
        .unwrap();
    let r = app
        .auth_get("/api/admin/stats/orgs", &tokens.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    let mutter = body["desktops"]
        .as_array()
        .expect("desktops array")
        .iter()
        .find(|d| d["type"] == "wayland" && d["capture_arm"] == "mutter")
        .cloned()
        .expect("a wayland/mutter row");
    // Both orgs' GNOME devices, never the removed one.
    assert_eq!(mutter["total"], serde_json::json!(2), "{body}");
}

// ── Stats follow-up — uptime strips from the presence ledger ────────────

#[tokio::test]
async fn uptime_intervals_reconstruct_presence_and_admit_ignorance() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("statsup").await;
    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let now = unix_now();

    // Two devices: one that transitioned inside the window, one that has
    // never transitioned since the ledger began.
    let flappy = ObjectId::new();
    let quiet = ObjectId::new();
    // FR-116 D4 — `flappy` has a friendly name, `quiet` none.
    for (id, name, display, presence) in [
        (flappy, "flappy", Some("Flappy build box"), "offline"),
        (quiet, "quiet", None, "online"),
    ] {
        insert_synthetic_agent(
            &app,
            id,
            tid,
            name,
            display,
            Some(presence),
            json!({}),
            None,
        )
        .await;
    }
    // Ledger begins 6 h ago (the feature's own start), flappy goes
    // offline 2 h ago. `quiet` never appears in the ledger.
    for (agent, secs_ago, presence) in [(flappy, 6 * 3600, "online"), (flappy, 2 * 3600, "offline")]
    {
        sqlx::query(
            "INSERT INTO stats_events (id, tenant_id, agent_id, ts, presence)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(ObjectId::new())
        .bind(tid)
        .bind(agent)
        .bind(from_millis((now - secs_ago) * 1000))
        .bind(presence)
        .execute(app.db.pool())
        .await
        .unwrap();
    }

    let r = app
        .auth_get(
            &format!("/api/tenant/{}/stats/machines?range=24h", seeded.tenant_id),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    let uptime = body["uptime"].as_array().expect("uptime array");

    let row = |name: &str| -> serde_json::Value {
        uptime
            .iter()
            .find(|u| u["name"] == serde_json::json!(name))
            .cloned()
            .unwrap_or_else(|| panic!("no uptime row for {name}"))
    };

    // flappy: unknown before the ledger existed → online → offline (tail).
    let f = row("flappy");
    let ivs = f["intervals"].as_array().unwrap();
    let seq: Vec<&str> = ivs
        .iter()
        .map(|i| i["presence"].as_str().unwrap())
        .collect();
    assert_eq!(seq, vec!["unknown", "online", "offline"], "got {seq:?}");
    // Intervals tile the window contiguously.
    for w in ivs.windows(2) {
        assert_eq!(w[0]["to"], w[1]["from"], "intervals must be contiguous");
    }
    assert!(ivs.last().unwrap()["to"].as_i64().unwrap() >= now - 5);

    // quiet: never transitioned. The stretch BEFORE the ledger existed is
    // `unknown` — not back-filled with today's state — and only the
    // recorded era claims its current presence.
    let q = row("quiet");
    let ivs = q["intervals"].as_array().unwrap();
    let seq: Vec<&str> = ivs
        .iter()
        .map(|i| i["presence"].as_str().unwrap())
        .collect();
    assert_eq!(seq, vec!["unknown", "online"], "got {seq:?}");
    let boundary = ivs[0]["to"].as_i64().unwrap();
    assert!(
        (boundary - (now - 6 * 3600)).abs() <= 5,
        "the unknown stretch must end where the ledger starts, got {boundary}"
    );

    // FR-116 D4 — the friendly name rides beside the machine name (additive:
    // `name` keeps meaning the machine's), and a device without one says null.
    assert_eq!(f["display_name"], serde_json::json!("Flappy build box"));
    assert!(q["display_name"].is_null(), "got {:?}", q["display_name"]);
}

// FR-116 D4 — a person's usage names each device by its friendly name too.
// The machine name stays in `agent_name` (additive), and a device without a
// friendly name says null rather than repeating the machine's.
#[tokio::test]
async fn usage_detail_names_each_device_by_its_display_name() {
    let app = TestApp::spawn().await;
    let seeded = app.seed_tenant("statsusage").await;
    let tid = ObjectId::parse_str(&seeded.tenant_id).unwrap();
    let uid = ObjectId::parse_str(&seeded.admin.id).unwrap();
    let now = unix_now();

    let named = ObjectId::new();
    let unnamed = ObjectId::new();
    for (id, name, display) in [
        (named, "build-01", Some("Build server")),
        (unnamed, "kiosk-03", None),
    ] {
        insert_synthetic_agent(&app, id, tid, name, display, None, json!({}), None).await;
    }
    // One finished remote session against each device, both inside the window.
    let at = |secs_ago: i64| from_millis((now - secs_ago) * 1000);
    for (agent, from, to) in [(named, 3 * 3600, 2 * 3600), (unnamed, 3600, 1800)] {
        let started = at(from);
        sqlx::query(
            "INSERT INTO remote_sessions (
                 id, tenant_id, agent_id, controller_user_id, permissions, phase,
                 created_at, started_at, ended_at
             )
             VALUES ($1, $2, $3, $4, $5, 'ended', $6, $6, $7)",
        )
        .bind(ObjectId::new())
        .bind(tid)
        .bind(agent)
        .bind(uid)
        .bind(json!("VIEW"))
        .bind(started)
        .bind(at(to))
        .execute(app.db.pool())
        .await
        .unwrap();
    }

    let r = app
        .auth_get(
            &format!(
                "/api/tenant/{}/stats/usage/{}?range=24h",
                seeded.tenant_id, seeded.admin.id
            ),
            &seeded.admin.access_token,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    let viewing = body["viewing"].as_array().expect("viewing array");
    let window = |agent: ObjectId| -> serde_json::Value {
        viewing
            .iter()
            .find(|w| w["agent_id"] == serde_json::json!(agent.to_hex()))
            .cloned()
            .unwrap_or_else(|| panic!("no window for {agent}: {body}"))
    };

    let n = window(named);
    assert_eq!(n["agent_name"], serde_json::json!("build-01"));
    assert_eq!(n["agent_display_name"], serde_json::json!("Build server"));
    let u = window(unnamed);
    assert_eq!(u["agent_name"], serde_json::json!("kiosk-03"));
    assert!(
        u["agent_display_name"].is_null(),
        "got {:?}",
        u["agent_display_name"]
    );
}

// ── Wave 2 — platform user analytics ────────────────────────────────────

#[tokio::test]
async fn page_view_beacon_normalizes_paths_and_admin_reads_them_back() {
    let admin_id = ObjectId::new();
    let app = TestApp::spawn_with_settings(move |s| {
        s.stats.platform_admins = Some(admin_id.to_hex());
    })
    .await;
    let user = app
        .register_user(
            "beacon@test.io",
            "beacon",
            "Beacon User",
            "Password123!",
            None,
            None,
        )
        .await;

    // A real SPA path carrying two ObjectIds plus a query string.
    let r = app
        .auth_post("/api/stats/pageview", &user.access_token)
        .json(&serde_json::json!({
            "paths": [
                "/tenant/69a1dbbad2000f26adc875ce/room/69a1dbc8d2000f26adc875d5?tab=all",
                "/observability",
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);

    // Stored paths must carry NO identifiers.
    let mut stored: Vec<String> = sqlx::query_scalar("SELECT path FROM page_views")
        .fetch_all(app.db.pool())
        .await
        .unwrap();
    stored.sort();
    assert_eq!(
        stored,
        vec![
            "/observability".to_string(),
            "/tenant/:id/room/:id".to_string()
        ],
        "ids and query strings must never reach an analytics row"
    );

    // The platform view reads them back, and is platform-admin gated.
    let tokens = app
        .state
        .auth
        .generate_tokens(admin_id, "padmin@test.io", "padmin")
        .unwrap();
    let r = app
        .auth_get("/api/admin/stats/users?range=24h", &tokens.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["enabled"], serde_json::json!(true));
    // No GeoIP database in tests ⇒ the flag says so rather than the
    // payload pretending it resolved countries.
    assert_eq!(body["geoip"], serde_json::json!(false));
    // ...and names no database, so the dashboard credits no data source
    // (#1896: the credit follows the database actually loaded). `.get`, not
    // indexing: `body["…"]` reads `Null` for a MISSING key too, and then
    // this could not fail.
    assert_eq!(body.get("geoip_database"), Some(&serde_json::Value::Null));
    let pages = body["pages"].as_array().unwrap();
    assert!(
        pages.iter().any(|p| p["path"] == "/tenant/:id/room/:id"),
        "normalised page should be reported: {pages:?}"
    );

    // A non-admin must not see the platform analytics (404, never 403 — a
    // 403 would confirm the surface exists).
    let r = app
        .auth_get("/api/admin/stats/users?range=24h", &user.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);
}
