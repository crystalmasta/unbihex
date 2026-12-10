//! `/api/v1/auth/*` and `/api/v1/me*`.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::auth::extract::{ClientIp, CurrentAdmin};
use crate::auth::{password, totp};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::AdminView;
use crate::models::session::{SessionView, Tokens};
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
    todo!()
}

/// `POST /auth/refresh`: `auth::refresh`.
async fn refresh(State(state): State<AppState>, Json(body): Json<RefreshBody>) -> ApiResult<Json<Tokens>> {
    todo!()
}

/// `POST /auth/logout`: `auth::logout` of the current session; 204.
async fn logout(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin) -> ApiResult<StatusCode> {
    todo!()
}

/// `GET /auth/sessions`: the current admin's active sessions (`db::sessions::list_active`)
/// as `SessionView`, `current` true for `me.sid`.
async fn sessions(State(state): State<AppState>, me: CurrentAdmin) -> ApiResult<Json<Vec<SessionView>>> {
    todo!()
}

/// `DELETE /auth/sessions/{id}`: revokes one of the current admin's sessions; 404 "Session
/// not found" when nothing was revoked; 204.
async fn revoke_session(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<String>) -> ApiResult<StatusCode> {
    todo!()
}

/// `POST /auth/totp/setup`: 409 "TOTP is already enabled" when enabled; otherwise a new
/// `totp::generate_secret()` stored with `enabled = false`, answered with
/// `totp::otpauth_url(secret, "Unbihex Panel", username)`.
async fn totp_setup(State(state): State<AppState>, me: CurrentAdmin) -> ApiResult<Json<TotpSetup>> {
    todo!()
}

/// `POST /auth/totp/enable`: 400 "Set up TOTP first" without a stored secret; 400 "Wrong
/// TOTP code" when `totp::verify` fails; else enabled. Records `auth.totp_enable`; 204.
async fn totp_enable(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<TotpCode>) -> ApiResult<StatusCode> {
    todo!()
}

/// `POST /auth/totp/disable`: needs the password (`password::verify_password`, 400 "Wrong
/// password") and a valid code (400 "Wrong TOTP code"); clears the secret. Records
/// `auth.totp_disable`; 204.
async fn totp_disable(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<TotpDisableBody>) -> ApiResult<StatusCode> {
    todo!()
}

/// `GET /me`.
async fn me(me: CurrentAdmin) -> Json<AdminView> {
    todo!()
}

/// `POST /me/password`: `admins::change_own_password`; 204.
async fn change_password(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<PasswordBody>) -> ApiResult<StatusCode> {
    todo!()
}
