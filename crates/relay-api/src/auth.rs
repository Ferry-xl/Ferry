//! API key and admin token authentication.
//!
//! Key format: `rk_<16 hex prefix>_<64 hex secret>`. We store sha256 of the
//! whole key; the prefix is the lookup index. Keys carry 256 bits of entropy,
//! so a fast hash is sufficient.

use axum::{extract::FromRequestParts, http::request::Parts};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

/// The authenticated tenant.
#[derive(Debug, Clone, Copy)]
pub struct TenantAuth(pub Uuid);

/// Proof the caller presented the admin token.
#[derive(Debug, Clone, Copy)]
pub struct AdminAuth;

pub struct NewKey {
    pub token: String,
    pub prefix: String,
    pub hash: Vec<u8>,
}

pub fn generate_key() -> NewKey {
    let prefix = hex::encode(rand::random::<[u8; 8]>());
    let secret = hex::encode(rand::random::<[u8; 32]>());
    let token = format!("rk_{prefix}_{secret}");
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    NewKey {
        token,
        prefix,
        hash,
    }
}

fn bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl FromRequestParts<AppState> for TenantAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts).ok_or_else(ApiError::unauthorized)?;
        let mut it = token.splitn(3, '_');
        let (Some("rk"), Some(prefix), Some(_)) = (it.next(), it.next(), it.next()) else {
            return Err(ApiError::unauthorized());
        };
        let found = relay_db::tenants::find_api_key(&state.pool, prefix)
            .await?
            .ok_or_else(ApiError::unauthorized)?;
        let hash = Sha256::digest(token.as_bytes());
        if !ct_eq(&hash, &found.key_hash) {
            return Err(ApiError::unauthorized());
        }
        if !found.tenant_active {
            return Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "tenant_suspended",
                "tenant is suspended",
            ));
        }
        Ok(Self(found.tenant_id))
    }
}

impl FromRequestParts<AppState> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts).ok_or_else(ApiError::unauthorized)?;
        let expected = state.admin_token.expose_secret().as_bytes();
        // Compare hashes so length differences don't leak through timing.
        if expected.is_empty()
            || !ct_eq(&Sha256::digest(token.as_bytes()), &Sha256::digest(expected))
        {
            return Err(ApiError::unauthorized());
        }
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_format() {
        let k = generate_key();
        assert!(k.token.starts_with(&format!("rk_{}_", k.prefix)));
        assert_eq!(k.token.len(), 3 + 16 + 1 + 64);
        assert_eq!(k.hash, Sha256::digest(k.token.as_bytes()).to_vec());
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
