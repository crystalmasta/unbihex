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
    let key = format!("{}|{}", input.ip.as_deref().unwrap_or("-"), input.username.to_lowercase());
    state.limiter.check(&key, now).map_err(ApiError::too_many)?;

    let found = db::admins::get_by_username(&state.db, &input.username).await?;
    let admin = match found {
        Some(a) if !a.disabled && password::verify_password(&input.password, &a.password_hash) => a,
        _ => {
            state.limiter.fail(&key, now);
            let e = audit(None, &input.username, "auth.login_failed", None, input.ip.as_deref());
            db::audit::record(&state.db, &e, now).await?;
            return Err(ApiError::unauthorized("invalid_credentials", "Wrong user name or password"));
        }
    };

    if admin.totp_enabled {
        let Some(code) = input.totp.as_deref().filter(|c| !c.trim().is_empty()) else {
            return Err(ApiError::unauthorized("totp_required", "A TOTP code is required"));
        };
        let secret = admin.totp_secret.as_deref().unwrap_or_default();
        if !totp::verify(secret, code, now) {
            state.limiter.fail(&key, now);
            return Err(ApiError::unauthorized("invalid_totp", "Wrong TOTP code"));
        }
    }
    state.limiter.succeed(&key);

    let sid = uuid::Uuid::new_v4().to_string();
    let refresh = format!("{sid}.{}", token::new_refresh_token());
    let session = DbSession {
        id: sid.clone(),
        admin_id: admin.id,
        refresh_hash: token::hash_refresh_token(&refresh),
        created_at: now,
        last_used_at: now,
        expires_at: now + state.cfg.refresh_days * 86400,
        revoked_at: None,
        ip: input.ip.clone(),
        user_agent: input.user_agent.clone(),
    };
    db::sessions::insert(&state.db, &session).await?;
    let e = audit(Some(&admin), &admin.username, "auth.login", Some(format!("session:{sid}")), input.ip.as_deref());
    db::audit::record(&state.db, &e, now).await?;

    let t = tokens(state, &admin, &sid, refresh, now)?;
    Ok((t, admin))
}

/// Refresh: the session id is the part before the first `.`; 401 `invalid_refresh`
/// "Session expired" when the session is missing, revoked, expired (`expires_at <= now`) or
/// its admin is missing or disabled. A token whose hash differs from the stored one
/// revokes the session (reuse of an old token) and is 401 `invalid_refresh` too. Otherwise
/// a new refresh token for the same id, `db::sessions::rotate` with
/// `expires_at = now + refresh_days * 86400`, and new `tokens(..)`.
pub async fn refresh(state: &AppState, refresh_token: &str, now: i64) -> ApiResult<Tokens> {
    let invalid = || ApiError::unauthorized("invalid_refresh", "Session expired");
    let (sid, _) = refresh_token.split_once('.').ok_or_else(invalid)?;
    let session = db::sessions::get(&state.db, sid).await?.ok_or_else(invalid)?;
    if session.revoked_at.is_some() || session.expires_at <= now {
        return Err(invalid());
    }
    if token::hash_refresh_token(refresh_token) != session.refresh_hash {
        db::sessions::revoke(&state.db, session.admin_id, sid, now).await?;
        tracing::warn!(session = sid, "refresh token reused, session revoked");
        return Err(invalid());
    }
    let admin = match db::admins::get(&state.db, session.admin_id).await? {
        Some(a) if !a.disabled => a,
        _ => return Err(invalid()),
    };

    let new_refresh = format!("{sid}.{}", token::new_refresh_token());
    let expires_at = now + state.cfg.refresh_days * 86400;
    let hash = token::hash_refresh_token(&new_refresh);
    if !db::sessions::rotate(&state.db, sid, &hash, now, expires_at).await? {
        return Err(invalid());
    }
    tokens(state, &admin, sid, new_refresh, now)
}

/// Revokes the admin's session `sid` and records `auth.logout`.
pub async fn logout(state: &AppState, admin: &DbAdmin, sid: &str, ip: Option<&str>, now: i64) -> ApiResult<()> {
    db::sessions::revoke(&state.db, admin.id, sid, now).await?;
    let e = audit(Some(admin), &admin.username, "auth.logout", Some(format!("session:{sid}")), ip);
    db::audit::record(&state.db, &e, now).await?;
    Ok(())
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
