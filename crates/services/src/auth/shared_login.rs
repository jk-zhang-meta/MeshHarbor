// SPDX-License-Identifier: AGPL-3.0-only
//! Short-lived, single-use, key-bound bearer ticket for opening the isolated
//! single-device shared SSH WebSocket bridge (`/api/device-shares/{id}/ssh/ws`).
//!
//! Minted ONLY by the server after authenticating a live recipient device over
//! its enrolled agent WebSocket (`ClientMsg::SshRequest`) and passing both the
//! share PDP and the recipient's source-device `management_grants` ceiling.
//! Never accepted by `AuthUser`, `AuthAgent`, or any other API extractor.
use super::*;
use sha2::{Digest, Sha256};

/// Bridge tickets are redeemed immediately by the local CLI over WebSocket.
pub const SHARED_SSH_BRIDGE_TTL_SECS: u64 = 60;

#[derive(Clone, Serialize, Deserialize)]
pub struct SharedSshBridgeClaims {
    pub sub: String, // recipient_user_id (24-hex ObjectId)
    pub jti: String, // single-use claim key recorded in `used_tokens`
    pub share_grant_id: ObjectId,
    pub device_id: ObjectId,
    pub origin_agent_id: ObjectId,
    pub origin_tenant_id: ObjectId,
    pub public_key_sha256: String,
    pub session_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_revision: Option<i64>,
    pub grant_revision: u32,
    pub iat: i64,
    pub exp: i64,
    pub iss: String,
    pub token_type: TokenType,
}

pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

pub struct SharedSshBridgeMint {
    pub recipient_user_id: ObjectId,
    pub share_grant_id: ObjectId,
    pub device_id: ObjectId,
    pub origin_agent_id: ObjectId,
    pub origin_tenant_id: ObjectId,
    pub public_key: String,
    pub session_secs: u64,
    pub grants_revision: Option<i64>,
    pub grant_revision: u32,
}

impl AuthService {
    pub fn issue_shared_ssh_bridge_token(
        &self,
        req: SharedSshBridgeMint,
    ) -> Result<(String, u64), AuthError> {
        let now = Utc::now().timestamp();
        let ttl = SHARED_SSH_BRIDGE_TTL_SECS;
        let claims = SharedSshBridgeClaims {
            sub: req.recipient_user_id.to_hex(),
            jti: format!("ssb_{}", uuid::Uuid::new_v4().simple()),
            share_grant_id: req.share_grant_id,
            device_id: req.device_id,
            origin_agent_id: req.origin_agent_id,
            origin_tenant_id: req.origin_tenant_id,
            public_key_sha256: sha256_hex(&req.public_key),
            session_secs: req.session_secs,
            grants_revision: req.grants_revision,
            grant_revision: req.grant_revision,
            iat: now,
            exp: now + ttl as i64,
            iss: self.jwt_settings.issuer.clone(),
            token_type: TokenType::SharedSsh,
        };
        let token = encode(&self.header(), &claims, &self.signing.encoding)
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;
        Ok((token, ttl))
    }

    /// Verify a short-lived shared SSH bridge ticket. Rejects access tokens,
    /// refresh tokens, agent tokens, and expired or malformed tickets.
    pub fn verify_shared_ssh_bridge_token(
        &self,
        token: &str,
    ) -> Result<SharedSshBridgeClaims, AuthError> {
        let claims: SharedSshBridgeClaims = self.decode_any(token, &self.validation())?;
        if claims.token_type != TokenType::SharedSsh
            || claims.exp <= Utc::now().timestamp()
            || !claims.jti.starts_with("ssb_")
            || claims.jti.len() < 16
            || claims.public_key_sha256.len() != 64
        {
            return Err(AuthError::InvalidToken(
                "Not a valid shared SSH bridge token".into(),
            ));
        }
        Ok(claims)
    }

    pub fn issue_superadmin_ssh_bridge_token(
        &self,
        req: SuperadminSshBridgeMint,
    ) -> Result<(String, u64), AuthError> {
        let now = Utc::now().timestamp();
        let ttl = SUPERADMIN_SSH_BRIDGE_TTL_SECS;
        let claims = SuperadminSshBridgeClaims {
            sub: req.operator_user_id.to_hex(),
            jti: format!("sasb_{}", uuid::Uuid::new_v4().simple()),
            device_id: req.device_id,
            target_tenant_id: req.target_tenant_id,
            origin_agent_id: req.origin_agent_id,
            origin_tenant_id: req.origin_tenant_id,
            public_key_sha256: sha256_hex(&req.public_key),
            session_secs: req.session_secs,
            grants_revision: req.grants_revision,
            requested_account: req.requested_account,
            iat: now,
            exp: now + ttl as i64,
            iss: self.jwt_settings.issuer.clone(),
            token_type: TokenType::SuperadminSsh,
        };
        let token = encode(&self.header(), &claims, &self.signing.encoding)
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;
        Ok((token, ttl))
    }

    /// Verify a short-lived single-use superadmin SSH/SFTP bridge ticket.
    /// Rejects access, refresh, agent, shared-SSH, and expired/malformed tokens.
    pub fn verify_superadmin_ssh_bridge_token(
        &self,
        token: &str,
    ) -> Result<SuperadminSshBridgeClaims, AuthError> {
        let claims: SuperadminSshBridgeClaims = self.decode_any(token, &self.validation())?;
        if claims.token_type != TokenType::SuperadminSsh
            || claims.exp <= Utc::now().timestamp()
            || !claims.jti.starts_with("sasb_")
            || claims.jti.len() < 16
            || claims.public_key_sha256.len() != 64
            || ObjectId::parse_str(&claims.sub).is_err()
        {
            return Err(AuthError::InvalidToken(
                "Not a valid superadmin SSH bridge token".into(),
            ));
        }
        Ok(claims)
    }
}

/// Superadmin SSH/SFTP bridge tickets are single-use and redeemed immediately.
pub const SUPERADMIN_SSH_BRIDGE_TTL_SECS: u64 = 60;

#[derive(Clone, Serialize, Deserialize)]
pub struct SuperadminSshBridgeClaims {
    pub sub: String, // operator_user_id (24-hex ObjectId)
    pub jti: String, // single-use claim key (`sasb_` prefix) recorded in `used_tokens`
    pub device_id: ObjectId,
    pub target_tenant_id: ObjectId,
    pub origin_agent_id: ObjectId,
    pub origin_tenant_id: ObjectId,
    pub public_key_sha256: String,
    pub session_secs: u64,
    pub grants_revision: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_account: Option<String>,
    pub iat: i64,
    pub exp: i64,
    pub iss: String,
    pub token_type: TokenType,
}

pub struct SuperadminSshBridgeMint {
    pub operator_user_id: ObjectId,
    pub device_id: ObjectId,
    pub target_tenant_id: ObjectId,
    pub origin_agent_id: ObjectId,
    pub origin_tenant_id: ObjectId,
    pub public_key: String,
    pub session_secs: u64,
    pub grants_revision: i64,
    pub requested_account: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_auth() -> AuthService {
        AuthService::new(JwtSettings {
            secret: "superadmin-bridge-test-secret-0123456789".into(),
            previous_secrets: String::new(),
            issuer: "meshharbor-test".into(),
            access_token_ttl_secs: 900,
            refresh_token_ttl_secs: 3600,
        })
    }

    #[test]
    fn superadmin_ssh_bridge_token_is_strictly_audience_isolated() {
        let auth = test_auth();
        let operator = ObjectId::new();
        let device = ObjectId::new();
        let target_tenant = ObjectId::new();
        let origin_agent = ObjectId::new();
        let origin_tenant = ObjectId::new();
        let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial";

        let (sa_tok, ttl) = auth
            .issue_superadmin_ssh_bridge_token(SuperadminSshBridgeMint {
                operator_user_id: operator,
                device_id: device,
                target_tenant_id: target_tenant,
                origin_agent_id: origin_agent,
                origin_tenant_id: origin_tenant,
                public_key: pubkey.into(),
                session_secs: 1800,
                grants_revision: 4,
                requested_account: Some("alice".into()),
            })
            .unwrap();
        assert_eq!(ttl, SUPERADMIN_SSH_BRIDGE_TTL_SECS);

        let claims = auth.verify_superadmin_ssh_bridge_token(&sa_tok).unwrap();
        assert_eq!(claims.sub, operator.to_hex());
        assert!(claims.jti.starts_with("sasb_"));
        assert_eq!(claims.device_id, device);
        assert_eq!(claims.target_tenant_id, target_tenant);
        assert_eq!(claims.origin_agent_id, origin_agent);
        assert_eq!(claims.origin_tenant_id, origin_tenant);
        assert_eq!(claims.public_key_sha256, sha256_hex(pubkey));
        assert_eq!(claims.session_secs, 1800);
        assert_eq!(claims.grants_revision, 4);
        assert_eq!(claims.requested_account.as_deref(), Some("alice"));
        assert_eq!(claims.token_type, TokenType::SuperadminSsh);

        // Must be rejected by every other verifier.
        assert!(auth.verify_access_token(&sa_tok).is_err());
        assert!(auth.verify_refresh_token(&sa_tok).is_err());
        assert!(auth.verify_agent_token(&sa_tok).is_err());
        assert!(auth.verify_shared_ssh_bridge_token(&sa_tok).is_err());

        // Other tokens must be rejected by verify_superadmin_ssh_bridge_token.
        let pair = auth
            .generate_tokens(operator, "admin@example.com", "admin")
            .unwrap();
        assert!(auth.verify_superadmin_ssh_bridge_token(&pair.access_token).is_err());
        let agent_tok = auth
            .issue_agent_token(origin_agent, origin_tenant, 0, Some(300))
            .unwrap();
        assert!(auth.verify_superadmin_ssh_bridge_token(&agent_tok).is_err());
        let (share_tok, _) = auth
            .issue_shared_ssh_bridge_token(SharedSshBridgeMint {
                recipient_user_id: operator,
                share_grant_id: ObjectId::new(),
                device_id: device,
                origin_agent_id: origin_agent,
                origin_tenant_id: origin_tenant,
                public_key: pubkey.into(),
                session_secs: 600,
                grants_revision: Some(4),
                grant_revision: 1,
            })
            .unwrap();
        assert!(auth.verify_superadmin_ssh_bridge_token(&share_tok).is_err());
    }
}
