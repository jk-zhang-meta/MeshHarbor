// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
use meshharbor_id::{ObjectId, now_ms_truncated};
use serde_json::Value;

use super::test_app::TestApp;

/// Result of seeding a test tenant with users and rooms.
pub struct SeededTenant {
    pub tenant_id: String,
    pub tenant_slug: String,
    pub admin: SeededUser,
    pub member: SeededUser,
    pub rooms: Vec<SeededRoom>,
}

pub struct SeededUser {
    pub id: String,
    pub email: String,
    pub username: String,
    pub access_token: String,
    pub refresh_token: String,
}

pub struct SeededRoom {
    pub id: String,
    pub name: String,
    pub path: String,
}

impl TestApp {
    /// Register a user and return their auth info.
    pub async fn register_user(
        &self,
        email: &str,
        username: &str,
        display_name: &str,
        password: &str,
        tenant_name: Option<&str>,
        tenant_slug: Option<&str>,
    ) -> SeededUser {
        let mut body = serde_json::json!({
            "email": email,
            "username": username,
            "display_name": display_name,
            "password": password,
        });

        if let (Some(tn), Some(ts)) = (tenant_name, tenant_slug) {
            body["tenant_name"] = serde_json::json!(tn);
            body["tenant_slug"] = serde_json::json!(ts);
        }

        let resp = self
            .client
            .post(self.url("/api/auth/register"))
            .json(&body)
            .send()
            .await
            .expect("Register request failed");

        let status = resp.status().as_u16();
        let body_text = resp.text().await.unwrap_or_default();
        assert_eq!(status, 201, "Register failed: {}", body_text);

        // Auto-activate the user (bypass email verification for tests)
        self.activate_user(email).await;

        // Login to get tokens
        let resp = self
            .client
            .post(self.url("/api/auth/login"))
            .json(&serde_json::json!({
                "email": email,
                "password": password,
            }))
            .send()
            .await
            .expect("Login request failed");

        let json: Value = resp.json().await.expect("Failed to parse login response");

        SeededUser {
            id: json["user"]["id"].as_str().unwrap().to_string(),
            email: email.to_string(),
            username: username.to_string(),
            access_token: json["access_token"].as_str().unwrap().to_string(),
            refresh_token: json["refresh_token"].as_str().unwrap().to_string(),
        }
    }

    /// Login a user and return their auth info.
    pub async fn login_user(&self, email: &str, password: &str) -> SeededUser {
        let resp = self
            .client
            .post(self.url("/api/auth/login"))
            .json(&serde_json::json!({
                "email": email,
                "password": password,
            }))
            .send()
            .await
            .expect("Login request failed");

        assert!(
            resp.status().is_success(),
            "Login failed: {}",
            resp.text().await.unwrap_or_default()
        );

        let json: Value = resp.json().await.expect("Failed to parse login response");

        SeededUser {
            id: json["user"]["id"].as_str().unwrap().to_string(),
            email: email.to_string(),
            username: json["user"]["username"].as_str().unwrap().to_string(),
            access_token: json["access_token"].as_str().unwrap().to_string(),
            refresh_token: json["refresh_token"].as_str().unwrap().to_string(),
        }
    }

    /// Create an authenticated request with the given token.
    pub fn auth_get(&self, path: &str, token: &str) -> reqwest::RequestBuilder {
        self.client
            .get(self.url(path))
            .header("Authorization", format!("Bearer {}", token))
    }

    pub fn auth_post(&self, path: &str, token: &str) -> reqwest::RequestBuilder {
        self.client
            .post(self.url(path))
            .header("Authorization", format!("Bearer {}", token))
    }

    pub fn auth_put(&self, path: &str, token: &str) -> reqwest::RequestBuilder {
        self.client
            .put(self.url(path))
            .header("Authorization", format!("Bearer {}", token))
    }

    pub fn auth_delete(&self, path: &str, token: &str) -> reqwest::RequestBuilder {
        self.client
            .delete(self.url(path))
            .header("Authorization", format!("Bearer {}", token))
    }

    /// FR-115 P3 — put an org on `plan` (`"free"`, `"pro"`, `"business"`),
    /// straight in the database. A seeded org is Free, and Free runs one
    /// remote session at a time: a test that holds several at once in one org
    /// needs a plan without that cap (`"business"`).
    pub async fn set_plan(&self, tenant_id: &str, plan: &str) {
        let tid = ObjectId::parse_str(tenant_id).unwrap();
        sqlx::query("UPDATE tenants SET plan = $1 WHERE id = $2")
            .bind(plan)
            .bind(tid)
            .execute(self.db.pool())
            .await
            .expect("the org's plan is set");
    }

    /// Seed a tenant with admin + member users (no chat rooms). Use this for
    /// 0.5.0+ fleet/network/invite tests that do not mount the retired rooms module.
    pub async fn seed_tenant_users(&self, slug: &str) -> SeededTenant {
        let tenant_name = format!("{} Corp", slug);

        // Register admin (creates tenant)
        let admin = self
            .register_user(
                &format!("admin@{}.test", slug),
                &format!("{}_admin", slug),
                &format!("{} Admin", slug),
                "Admin123!",
                Some(&tenant_name),
                Some(slug),
            )
            .await;

        // Get tenant ID
        let resp = self
            .auth_get("/api/tenant", &admin.access_token)
            .send()
            .await
            .expect("List tenants failed");
        let tenants: Vec<Value> = resp.json().await.unwrap();
        let tenant_id = tenants
            .iter()
            .find(|t| t["slug"].as_str() == Some(slug))
            .expect("Tenant not found")["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Register a regular member
        let member = self
            .register_user(
                &format!("member@{}.test", slug),
                &format!("{}_member", slug),
                &format!("{} Member", slug),
                "Member123!",
                None,
                None,
            )
            .await;

        // Add member to tenant (via direct DB for simplicity)
        {
            let tid = ObjectId::parse_str(&tenant_id).unwrap();
            let uid = ObjectId::parse_str(&member.id).unwrap();

            // Get the "member" role
            let role_id: ObjectId = sqlx::query_scalar(
                "SELECT id FROM roles WHERE tenant_id = $1 AND name = 'member'",
            )
            .bind(tid)
            .fetch_one(self.db.pool())
            .await
            .expect("member role not found");

            let member_id = ObjectId::new();
            let now = now_ms_truncated();
            let role_ids = vec![role_id];
            sqlx::query(
                "INSERT INTO tenant_members \
                     (id, tenant_id, user_id, security_rev, nickname, role_ids, joined_at, \
                      is_pending, is_muted, notification_override, invited_by, last_seen_at, \
                      created_at, updated_at) \
                 VALUES ($1, $2, $3, 1, NULL, $4, $5, FALSE, FALSE, NULL, NULL, NULL, $5, $5)",
            )
            .bind(member_id)
            .bind(tid)
            .bind(uid)
            .bind(&role_ids)
            .bind(now)
            .execute(self.db.pool())
            .await
            .expect("Failed to add member to tenant");
        }

        SeededTenant {
            tenant_id,
            tenant_slug: slug.to_string(),
            admin,
            member,
            rooms: Vec::new(),
        }
    }

    /// Most integration tests exercise a fleet tenant. Creating chat rooms
    /// requires a separate API which the access profile does not mount.
    pub async fn seed_tenant(&self, slug: &str) -> SeededTenant {
        self.seed_tenant_users(slug).await
    }

    /// Only tests which explicitly rely on the legacy room API use this fixture.
    pub async fn seed_tenant_with_rooms(&self, slug: &str) -> SeededTenant {
        let mut seeded = self.seed_tenant_users(slug).await;
        let tenant_id = seeded.tenant_id.clone();
        let admin = &seeded.admin;

        // Create rooms
        let room_names = ["general", "engineering", "random"];
        let mut rooms = Vec::new();

        for name in &room_names {
            let resp = self
                .auth_post(
                    &format!("/api/tenant/{}/room", tenant_id),
                    &admin.access_token,
                )
                .json(&serde_json::json!({
                    "name": name,
                    "is_open": true,
                }))
                .send()
                .await
                .expect("Create room failed");

            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            assert!(
                status.is_success(),
                "Create room '{}' failed (status {}): {}",
                name,
                status,
                body
            );

            let json: Value = serde_json::from_str(&body).unwrap_or_else(|e| {
                panic!(
                    "Failed to parse room response for '{}': {} body='{}'",
                    name, e, body
                )
            });
            rooms.push(SeededRoom {
                id: json["id"].as_str().unwrap().to_string(),
                name: name.to_string(),
                path: json["path"].as_str().unwrap().to_string(),
            });
        }

        seeded.rooms = rooms;
        seeded
    }
}
