//! Passwords, admin tokens and subscription tokens, as Marzban makes them
//! (`app/utils/jwt.py`, passlib bcrypt), and the extractors of the current admin.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::error::ApiError;
use crate::models::admin::Admin;

/// Claims of an admin token: `{"sub": username, "access": "sudo"|"admin", "iat", "exp"?}`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AdminClaims {
    pub sub: String,
    pub access: String,
    pub iat: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
}

/// A decoded, valid admin token.
#[derive(Debug, Clone, PartialEq)]
pub struct AdminPayload {
    pub username: String,
    pub is_sudo: bool,
    /// From `iat`: tokens made before the admin's last password change are refused.
    pub created_at: Option<NaiveDateTime>,
}

/// bcrypt hash (cost 12), the `$2b$` form passlib writes and reads.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    todo!()
}

/// Whether `password` matches a bcrypt `hashed` (also passlib's `$2b$`); false on a malformed hash.
pub fn verify_password(password: &str, hashed: &str) -> bool {
    todo!()
}

/// HS256 token with claims `sub`, `access` ("sudo" or "admin"), `iat` = `now` (unix seconds),
/// and `exp` = `now + expire_minutes * 60` only when `expire_minutes > 0`.
pub fn create_admin_token(secret: &str, username: &str, is_sudo: bool, expire_minutes: i64, now: i64) -> anyhow::Result<String> {
    todo!()
}

/// Decodes an admin token (HS256, `exp` checked when present, no `exp` required). `None`
/// when invalid, expired, `sub` empty or `access` not "admin"/"sudo". `created_at` is
/// `iat` as a naive UTC datetime.
pub fn decode_admin_token(secret: &str, token: &str) -> Option<AdminPayload> {
    todo!()
}

/// Marzban's subscription token: `b64(username + "," + now)` (URL-safe alphabet `-_`, no
/// `=` padding) followed by the first 10 characters of URL-safe base64 (with padding) of
/// SHA-256 of `that_b64 + secret`.
pub fn create_subscription_token(secret: &str, username: &str, now: i64) -> String {
    todo!()
}

/// Reads a token of [`create_subscription_token`]: `(username, created_at unix seconds)`;
/// `None` when shorter than 15 characters, badly encoded or the 10-character signature
/// does not match.
pub fn decode_subscription_token(secret: &str, token: &str) -> Option<(String, i64)> {
    todo!()
}

/// The `Bearer` token of the request.
fn bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// The admin a request is made by (Marzban `Admin.get_admin`): a sudoer from the
/// environment needs no database row; a password changed after the token was made
/// invalidates it.
async fn admin_of(parts: &Parts, state: &AppState) -> Result<Admin, ApiError> {
    let invalid = || ApiError::unauthorized("Could not validate credentials");
    let token = bearer(parts).ok_or_else(invalid)?;
    let payload = decode_admin_token(&state.jwt_secret, token).ok_or_else(invalid)?;
    if payload.is_sudo && state.cfg.sudoers.contains_key(&payload.username) {
        return Ok(Admin {
            username: payload.username,
            is_sudo: true,
            telegram_id: None,
            discord_webhook: None,
            users_usage: None,
        });
    }
    let db = crate::db::admins::get_admin(&state.db, &payload.username).await?.ok_or_else(invalid)?;
    if let Some(reset) = db.password_reset_at {
        match payload.created_at {
            Some(made) if made >= reset => {}
            _ => return Err(invalid()),
        }
    }
    Ok(Admin::from(&db))
}

/// Any logged-in admin (`Admin.get_current`).
pub struct CurrentAdmin(pub Admin);

/// A sudo admin (`Admin.check_sudo_admin`): 403 "You're not allowed" otherwise.
pub struct SudoAdmin(pub Admin);

impl FromRequestParts<AppState> for CurrentAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        Ok(CurrentAdmin(admin_of(parts, state).await?))
    }
}

impl FromRequestParts<AppState> for SudoAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let admin = admin_of(parts, state).await?;
        if !admin.is_sudo {
            return Err(ApiError::forbidden("You're not allowed"));
        }
        Ok(SudoAdmin(admin))
    }
}
