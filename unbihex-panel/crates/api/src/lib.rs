//! HTTP layer: API v1 on the admin listener and the public listener (subscriptions and the
//! client portal come in stage 4). Handlers turn JSON into app inputs, call one use case and
//! turn the result back into JSON; errors keep the `{"error", "message"}` shape (and `ref` on
//! a 500).

mod access_convert;
pub mod compat;
mod convert;
pub mod dto;
mod metrics;
mod net_convert;
mod public;
pub mod ratelimit;
mod ui;
pub mod observe;
mod v1;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use panel_app::{Actor, App, AppError, ErrorKind};

/// The state of both routers.
pub type Shared = Arc<App>;

/// An app error on its way out as HTTP.
#[derive(Debug)]
pub struct ApiError(pub AppError);

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn internal() -> Self {
        ApiError(AppError::from(anyhow::anyhow!("internal error")))
    }
}

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        ApiError(e)
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(AppError::from(e))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let e = self.0;
        let status = match e.kind {
            ErrorKind::Invalid => StatusCode::BAD_REQUEST,
            ErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorKind::Forbidden => StatusCode::FORBIDDEN,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Conflict => StatusCode::CONFLICT,
            ErrorKind::TooMany(_) => StatusCode::TOO_MANY_REQUESTS,
            ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let mut body = serde_json::json!({ "error": e.code, "message": e.message });
        if status.is_server_error() {
            // Logged once, here, inside the request span (so with its id).
            let cause = e.source.as_ref().map(|s| format!("{s:#}")).unwrap_or_default();
            tracing::error!(error = cause, "internal");
            body["ref"] = observe::request_id().into();
        }
        let mut resp = (status, Json(body)).into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let ErrorKind::TooMany(secs) = e.kind
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

/// The peer address; the admin listener does not trust proxy headers.
pub struct ClientIp(pub Option<String>);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string())))
    }
}

/// The admin making the request (a live session of an enabled admin), else 401.
pub struct Auth(pub Actor);

impl FromRequestParts<Shared> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Self::Rejection> {
        let ip = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
        let token = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        Ok(Auth(app.authenticate(token, ip).await?))
    }
}

/// The admin listener: API v1 (the admin UI comes in stage 9).
pub fn admin_router(app: Shared) -> Router {
    admin_router_with(app, false)
}

/// The admin listener; `marzban_compat` adds the Marzban API under `/api` (see [`compat`]).
pub fn admin_router_with(app: Shared, marzban_compat: bool) -> Router {
    let mut r = Router::new().nest("/api/v1", v1::routes()).merge(ui::admin_routes()).merge(metrics::routes());
    if marzban_compat {
        r = r.nest("/api", compat::routes());
    }
    observe::layer(r.with_state(app))
}

/// The public listener: subscriptions and the client portal, `per_minute` requests per client
/// address (`trust_proxy`: behind a reverse proxy, its `X-Forwarded-For` names the client).
/// Anything else is a bare 404 that says nothing about what runs here.
pub fn public_router(app: Shared, per_minute: u32, trust_proxy: bool) -> Router {
    let limits = ratelimit::RateLimit::new(per_minute, trust_proxy);
    let routes = public::routes().merge(ui::portal_routes()).fallback(|| async { StatusCode::NOT_FOUND }).with_state(app);
    observe::layer(routes.layer(axum::middleware::from_fn(move |req, next| ratelimit::limit(limits.clone(), req, next))))
}

/// A user logged into the portal (bearer token of a portal session), else 401.
pub struct PortalAuth(pub panel_app::portal::PortalActor);

impl FromRequestParts<Shared> for PortalAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Self::Rejection> {
        let token = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        Ok(PortalAuth(app.portal_authenticate(token).await?))
    }
}
