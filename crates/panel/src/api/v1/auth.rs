use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::{AppState, now};
use crate::auth::extract::{ClientIp, CurrentAdmin};
use crate::auth::{password, totp};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::AdminView;
use crate::models::session::{SessionView, Tokens};
use crate::service::auth::LoginInput;
use crate::service::{admins, auth};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/auth/logout", post(logout))
        .route("/auth/sessions", get(sessions))
        .route("/auth/sessions/{id}", delete(revoke_session))
        .route("/auth/totp/setup", post(totp_setup))
        .route("/auth/totp/enable", post(totp_enable))
        .route("/auth/totp/disable", post(totp_disable))
        .route("/me", get(me))
        .route("/me/password", post(change_password))
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp: Option<String>,
}

/// Answer of login: the tokens and the admin.
#[derive(Serialize)]
pub struct LoginAnswer {
    #[serde(flatten)]
    pub tokens: Tokens,
    pub admin: AdminView,
}

#[derive(Deserialize)]
pub struct RefreshBody {
    pub refresh_token: String,
}

#[derive(Serialize)]
pub struct TotpSetup {
    pub secret: String,
    pub otpauth_url: String,
}

#[derive(Deserialize)]
pub struct TotpCode {
    pub code: String,
}

#[derive(Deserialize)]
pub struct TotpDisableBody {
    pub password: String,
    pub code: String,
}

#[derive(Deserialize)]
pub struct PasswordBody {
    pub current: String,
    pub new: String,
}

/// `POST /auth/login`: `auth::login` with the body, the client IP and the `User-Agent`
/// header; answers `LoginAnswer`.
async fn login(State(state): State<AppState>, ClientIp(ip): ClientIp, headers: HeaderMap, Json(body): Json<LoginBody>) -> ApiResult<Json<LoginAnswer>> {
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let input = LoginInput { username: body.username, password: body.password, totp: body.totp, ip, user_agent };
    let (tokens, admin) = auth::login(&state, &input, now()).await?;
    Ok(Json(LoginAnswer { tokens, admin: AdminView::from(&admin) }))
}

/// `POST /auth/refresh`: `auth::refresh`.
async fn refresh(State(state): State<AppState>, Json(body): Json<RefreshBody>) -> ApiResult<Json<Tokens>> {
    Ok(Json(auth::refresh(&state, &body.refresh_token, now()).await?))
}

/// `POST /auth/logout`: `auth::logout` of the current session; 204.
async fn logout(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin) -> ApiResult<StatusCode> {
    auth::logout(&state, &me.admin, &me.sid, ip.as_deref(), now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /auth/sessions`: the current admin's active sessions (`db::sessions::list_active`)
/// as `SessionView`, `current` true for `me.sid`.
async fn sessions(State(state): State<AppState>, me: CurrentAdmin) -> ApiResult<Json<Vec<SessionView>>> {
    let rows = db::sessions::list_active(&state.db, me.admin.id, now()).await?;
    let views = rows
        .into_iter()
        .map(|s| SessionView {
            current: s.id == me.sid,
            id: s.id,
            created_at: s.created_at,
            last_used_at: s.last_used_at,
            expires_at: s.expires_at,
            ip: s.ip,
            user_agent: s.user_agent,
        })
        .collect();
    Ok(Json(views))
}

/// `DELETE /auth/sessions/{id}`: revokes one of the current admin's sessions; 404 "Session
/// not found" when nothing was revoked; 204.
async fn revoke_session(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<String>) -> ApiResult<StatusCode> {
    if db::sessions::revoke(&state.db, me.admin.id, &id, now()).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("Session not found"))
    }
}

/// `POST /auth/totp/setup`: 409 "TOTP is already enabled" when enabled; otherwise a new
/// `totp::generate_secret()` stored with `enabled = false`, answered with
/// `totp::otpauth_url(secret, "Unbihex Panel", username)`.
async fn totp_setup(State(state): State<AppState>, me: CurrentAdmin) -> ApiResult<Json<TotpSetup>> {
    if me.admin.totp_enabled {
        return Err(ApiError::conflict("TOTP is already enabled"));
    }
    let secret = totp::generate_secret();
    let otpauth_url = totp::otpauth_url(&secret, "Unbihex Panel", &me.admin.username);
    db::admins::set_totp(&state.db, me.admin.id, Some(&secret), false, now()).await?;
    Ok(Json(TotpSetup { secret, otpauth_url }))
}

/// `POST /auth/totp/enable`: 400 "Set up TOTP first" without a stored secret; 400 "Wrong
/// TOTP code" when `totp::verify` fails; else enabled. Records `auth.totp_enable`; 204.
async fn totp_enable(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<TotpCode>) -> ApiResult<StatusCode> {
    let Some(secret) = me.admin.totp_secret.as_deref() else {
        return Err(ApiError::bad_request("Set up TOTP first"));
    };
    if !totp::verify(secret, &body.code, now()) {
        return Err(ApiError::bad_request("Wrong TOTP code"));
    }
    db::admins::set_totp(&state.db, me.admin.id, Some(secret), true, now()).await?;
    let e = admins::audit_by(&me.admin, ip.as_deref(), "auth.totp_enable", Some(format!("admin:{}", me.admin.id)), None);
    db::audit::record(&state.db, &e, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/totp/disable`: needs the password (`password::verify_password`, 400 "Wrong
/// password") and a valid code (400 "Wrong TOTP code"); clears the secret. Records
/// `auth.totp_disable`; 204.
async fn totp_disable(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<TotpDisableBody>) -> ApiResult<StatusCode> {
    if !password::verify_password(&body.password, &me.admin.password_hash) {
        return Err(ApiError::bad_request("Wrong password"));
    }
    let secret = me.admin.totp_secret.as_deref().unwrap_or_default();
    if !me.admin.totp_enabled || !totp::verify(secret, &body.code, now()) {
        return Err(ApiError::bad_request("Wrong TOTP code"));
    }
    db::admins::set_totp(&state.db, me.admin.id, None, false, now()).await?;
    let e = admins::audit_by(&me.admin, ip.as_deref(), "auth.totp_disable", Some(format!("admin:{}", me.admin.id)), None);
    db::audit::record(&state.db, &e, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /me`.
async fn me(me: CurrentAdmin) -> Json<AdminView> {
    Json(AdminView::from(&me.admin))
}

/// `POST /me/password`: `admins::change_own_password`; 204.
async fn change_password(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<PasswordBody>) -> ApiResult<StatusCode> {
    admins::change_own_password(&state.db, &me.admin, ip.as_deref(), &me.sid, &body.current, &body.new, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}
