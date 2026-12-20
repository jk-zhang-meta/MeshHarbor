// SPDX-License-Identifier: AGPL-3.0-only
//! Login audiences for the named SSH transport. The paired audience has
//! no account access or refresh authority. Only the issuer sees the nonce
//! before signing and the database holds its namespaced digest.
use super::*;

pub const SSH_PAIR_SECONDS: u32 = 3600;

#[derive(Clone, Serialize, Deserialize)]
pub struct SharedPairing {
    pub grant_id: ObjectId,
    pub revision: u32,
    pub nonce: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SharedLogin {
    #[serde(flatten)]
    pub claims: Claims,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_pairing: Option<SharedPairing>,
}

impl AuthService {
    pub fn issue_shared_login(
        &self,
        user_id: ObjectId,
        email: &str,
        username: &str,
        approval_revision: u32,
        pairing: SharedPairing,
    ) -> Result<(String, u64), AuthError> {
        let now = Utc::now().timestamp();
        let ttl = self
            .jwt_settings
            .access_token_ttl_secs
            .min(u64::from(SSH_PAIR_SECONDS));
        let claims = SharedLogin {
            claims: Claims {
                sub: user_id.to_hex(),
                email: email.into(),
                username: username.into(),
                iat: now,
                exp: now + ttl as i64,
                iss: self.jwt_settings.issuer.clone(),
                token_type: TokenType::SharedSsh,
                approval_revision,
                native_sid: None,
            },
            ssh_pairing: Some(pairing),
        };
        let token = encode(&self.header(), &claims, &self.signing.encoding)
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;
        Ok((token, ttl))
    }

    /// Used only by shared SSH. A browser cookie never carries the paired
    /// terminal audience. Verification uses the normal issuer and key ring.
    pub fn verify_shared_login(
        &self,
        token: &str,
        explicit_bearer: bool,
    ) -> Result<SharedLogin, AuthError> {
        let login: SharedLogin = self.decode_any(token, &self.validation())?;
        match (&login.claims.token_type, &login.ssh_pairing) {
            (TokenType::Access, None) => Ok(login),
            (TokenType::SharedSsh, Some(_))
                if explicit_bearer
                    && login.claims.native_sid.is_none()
                    && login.claims.exp > Utc::now().timestamp() =>
            {
                Ok(login)
            }
            _ => Err(AuthError::InvalidToken("Not a shared SSH login".into())),
        }
    }
}
