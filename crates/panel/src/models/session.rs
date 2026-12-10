//! Admin sessions: one per login, refreshed by a rotating refresh token.

use serde::Serialize;

/// A row of `sessions`.
#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct DbSession {
    pub id: String,
    pub admin_id: i64,
    pub refresh_hash: String,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// A session as the API shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct SessionView {
    pub id: String,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// The session the request is made with.
    pub current: bool,
}

/// Answer of login and refresh.
#[derive(Clone, Debug, Serialize)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    /// Seconds the access token lives.
    pub expires_in: i64,
    pub token_type: &'static str,
}
