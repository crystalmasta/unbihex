//! Login, refresh and logout. A refresh token is `{session id}.{random}`; the database
//! keeps only its SHA-256, and every refresh replaces it (an old token reused after a
//! rotation revokes the session).

use crate::AppState;
use crate::auth::{password, token, totp};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::{DbAdmin, Role};
use crate::models::audit::NewAudit;
use crate::models::session::{DbSession, Tokens};

/// What a login brings.
#[derive(Clone, Debug, Default)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
    pub totp: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// `"owner"` / `"admin"`.
pub fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Admin => "admin",
    }
}

/// Access and refresh tokens for a new or rotated session.
fn tokens(state: &AppState, admin: &DbAdmin, sid: &str, refresh: String, now: i64) -> ApiResult<Tokens> {
    let access = token::create_access_token(&state.jwt_secret, admin.id, sid, role_name(admin.role), now, state.cfg.access_minutes)?;
    Ok(Tokens { access_token: access, refresh_token: refresh, expires_in: state.cfg.access_minutes * 60, token_type: "bearer" })
}

/// Login:
/// 1. key = `"{ip or -}|{username lowercased}"`; `state.limiter.check(key, now)` failing is
///    429 `ApiError::too_many(seconds)`.
/// 2. Unknown name, disabled admin or wrong password: `limiter.fail(key, now)`, audit
///    `auth.login_failed` (no admin_id, `admin_username` = the given name, ip), and 401 code
///    `invalid_credentials` "Wrong user name or password".
/// 3. TOTP enabled: no code — 401 `totp_required` "A TOTP code is required" (not a
///    failure); a wrong code — `limiter.fail`, 401 `invalid_totp` "Wrong TOTP code".
/// 4. `limiter.succeed(key)`; new session: id = `uuid::Uuid::new_v4()`, refresh token =
///    `"{id}.{token::new_refresh_token()}"`, stored hash `token::hash_refresh_token` of the
///    whole refresh token, `created_at = last_used_at = now`, `expires_at = now +
///    cfg.refresh_days * 86400`, ip and user agent; audit `auth.login` by the admin, target
///    `session:{id}`.
/// 5. Returns `tokens(..)` and the admin.
pub async fn login(state: &AppState, input: &LoginInput, now: i64) -> ApiResult<(Tokens, DbAdmin)> {
    todo!()
}

/// Refresh: the session id is the part before the first `.`; 401 `invalid_refresh`
/// "Session expired" when the session is missing, revoked, expired (`expires_at <= now`) or
/// its admin is missing or disabled. A token whose hash differs from the stored one
/// revokes the session (reuse of an old token) and is 401 `invalid_refresh` too. Otherwise
/// a new refresh token for the same id, `db::sessions::rotate` with
/// `expires_at = now + refresh_days * 86400`, and new `tokens(..)`.
pub async fn refresh(state: &AppState, refresh_token: &str, now: i64) -> ApiResult<Tokens> {
    todo!()
}

/// Revokes the admin's session `sid` and records `auth.logout`.
pub async fn logout(state: &AppState, admin: &DbAdmin, sid: &str, ip: Option<&str>, now: i64) -> ApiResult<()> {
    todo!()
}

/// Makes `NewAudit` entries of this module.
fn audit(admin: Option<&DbAdmin>, username: &str, action: &str, target: Option<String>, ip: Option<&str>) -> NewAudit {
    NewAudit {
        admin_id: admin.map(|a| a.id),
        admin_username: Some(admin.map_or(username, |a| a.username.as_str()).to_owned()),
        action: action.into(),
        target,
        details: None,
        ip: ip.map(str::to_owned),
    }
}
