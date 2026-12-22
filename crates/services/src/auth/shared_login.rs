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
}
