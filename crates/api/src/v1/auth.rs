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
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let input = LoginInput {
        username: b.username,
        password: b.password,
        totp: b.totp,
        ip,
        user_agent,
    };
    let (tokens, admin) = app.login(&input).await?;
    Ok(Json(LoginAnswer {
        tokens: dto::tokens_view(tokens),
        admin: dto::admin_view(&admin),
    }))
}

/// `app.refresh(&b.refresh_token)` → `dto::tokens_view`.
async fn refresh(State(app): State<Shared>, Json(b): Json<RefreshBody>) -> ApiResult<Json<TokensView>> {
    let tokens = app.refresh(&b.refresh_token).await?;
    Ok(Json(dto::tokens_view(tokens)))
}

/// `app.logout(&actor)`; 204.
async fn logout(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<StatusCode> {
    app.logout(&actor).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.sessions_of(&actor)`, each through `dto::session_view`.
async fn sessions(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<SessionView>>> {
    let sessions = app.sessions_of(&actor).await?;
    let views = sessions.iter().map(dto::session_view).collect();
    Ok(Json(views))
}

/// `app.revoke_session(&actor, &id)`; 204.
async fn revoke_session(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    app.revoke_session(&actor, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.totp_setup(&actor)` gives `(secret, otpauth_url)`.
async fn totp_setup(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<TotpSetupView>> {
    let (secret, otpauth_url) = app.totp_setup(&actor).await?;
    Ok(Json(TotpSetupView {
        secret,
        otpauth_url,
    }))
}

/// `app.totp_enable(&actor, &b.code)`; 204.
async fn totp_enable(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<TotpCodeBody>) -> ApiResult<StatusCode> {
    app.totp_enable(&actor, &b.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.totp_disable(&actor, &b.password, &b.code)`; 204.
async fn totp_disable(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<TotpDisableBody>) -> ApiResult<StatusCode> {
    app.totp_disable(&actor, &b.password, &b.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `dto::admin_view(&actor.admin)`.
async fn me(Auth(actor): Auth) -> Json<AdminView> {
    axum::Json(dto::admin_view(&actor.admin))
}

/// `app.change_own_password(&actor, &b.current, &b.new)`; 204.
async fn change_password(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PasswordBody>) -> ApiResult<StatusCode> {
    app.change_own_password(&actor, &b.current, &b.new).await?;
    Ok(StatusCode::NO_CONTENT)
}
