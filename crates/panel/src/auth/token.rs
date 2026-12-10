//! Access tokens (short HS256 JWT) and refresh tokens (random, stored as a hash).

use serde::{Deserialize, Serialize};

/// Claims of an access token.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccessClaims {
    /// Admin id.
    pub sub: i64,
    /// Session id.
    pub sid: String,
    /// `owner` or `admin`.
    pub role: String,
    pub iat: i64,
    pub exp: i64,
}

/// HS256 JWT of `AccessClaims { sub: admin_id, sid, role, iat: now, exp: now + minutes * 60 }`
/// (`jsonwebtoken::encode` with `Header::default()` and `EncodingKey::from_secret`).
pub fn create_access_token(secret: &str, admin_id: i64, sid: &str, role: &str, now: i64, minutes: i64) -> anyhow::Result<String> {
    todo!()
}

/// Decodes and checks an access token: signature (HS256 only) and `exp` against `now` with
/// no leeway (`exp <= now` is expired). Use `Validation::new(Algorithm::HS256)` with
/// `validate_exp = false`, then compare `exp` with `now` yourself. `None` when invalid.
pub fn decode_access_token(secret: &str, token: &str, now: i64) -> Option<AccessClaims> {
    todo!()
}

/// A new refresh token: 32 random bytes as URL-safe base64 without padding (43 characters).
pub fn new_refresh_token() -> String {
    todo!()
}

/// Lowercase hex SHA-256 of a refresh token: what the database keeps.
pub fn hash_refresh_token(token: &str) -> String {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_tokens_round_trip_and_expire() {
        let t = create_access_token("k", 7, "s1", "owner", 1_000, 15).unwrap();
        let c = decode_access_token("k", &t, 1_000 + 899).unwrap();
        assert_eq!(c, AccessClaims { sub: 7, sid: "s1".into(), role: "owner".into(), iat: 1_000, exp: 1_900 });
        assert_eq!(decode_access_token("k", &t, 1_900), None);
        assert_eq!(decode_access_token("other", &t, 1_000), None);
        assert_eq!(decode_access_token("k", "garbage", 1_000), None);
    }

    #[test]
    fn refresh_tokens_are_random_and_hashed() {
        let (a, b) = (new_refresh_token(), new_refresh_token());
        assert_eq!(a.len(), 43);
        assert_ne!(a, b);
        assert_eq!(hash_refresh_token("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
