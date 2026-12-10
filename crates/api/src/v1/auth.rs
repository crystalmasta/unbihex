//! `/auth/*` and `/me`.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use panel_app::iam::LoginInput;

use crate::dto::{self, AdminView, LoginAnswer, LoginBody, PasswordBody, RefreshBody, SessionView, TokensView, TotpCodeBody, TotpDisableBody, TotpSetupView};
use crate::{ApiResult, Auth, ClientIp, Shared};

pub fn routes() -> axum::Router<Shared> {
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

/// `app.login(&LoginInput { username, password, totp, ip, user_agent })` with the `User-Agent`
/// header (`headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned)`);
/// answers `LoginAnswer { tokens: dto::tokens_view(tokens), admin: dto::admin_view(&admin) }`.
async fn login(State(app): State<Shared>, ClientIp(ip): ClientIp, headers: HeaderMap, Json(b): Json<LoginBody>) -> ApiResult<Json<LoginAnswer>> {
    todo!()
}

/// `app.refresh(&b.refresh_token)` → `dto::tokens_view`.
async fn refresh(State(app): State<Shared>, Json(b): Json<RefreshBody>) -> ApiResult<Json<TokensView>> {
    todo!()
}

/// `app.logout(&actor)`; 204.
async fn logout(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.sessions_of(&actor)`, each through `dto::session_view`.
async fn sessions(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<SessionView>>> {
    todo!()
}

/// `app.revoke_session(&actor, &id)`; 204.
async fn revoke_session(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.totp_setup(&actor)` gives `(secret, otpauth_url)`.
async fn totp_setup(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<TotpSetupView>> {
    todo!()
}

/// `app.totp_enable(&actor, &b.code)`; 204.
async fn totp_enable(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<TotpCodeBody>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.totp_disable(&actor, &b.password, &b.code)`; 204.
async fn totp_disable(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<TotpDisableBody>) -> ApiResult<StatusCode> {
    todo!()
}

/// `dto::admin_view(&actor.admin)`.
async fn me(Auth(actor): Auth) -> Json<AdminView> {
    todo!()
}

/// `app.change_own_password(&actor, &b.current, &b.new)`; 204.
async fn change_password(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PasswordBody>) -> ApiResult<StatusCode> {
    todo!()
}
