//! The public listener: `/sub/{token}` for clients and `/portal/api/*` for users.

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use panel_app::subscription::SubRequest;
use panel_subscribers::DeviceInfo;
use serde_json::Value;

use crate::dto::{self, DeviceView, LinkView, LinksView, PortalInfoView, PortalLinkBody, PortalLoginView, PortalMeView, SubInfoView, SubQuery};
use crate::ratelimit::PeerIp;
use crate::{ApiError, ApiResult, PortalAuth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/sub/{token}", get(subscription))
        .route("/sub/{token}/info", get(subscription_info))
        .route("/portal/api/info", get(info))
        .route("/portal/api/login", post(login_link))
        .route("/portal/api/login/telegram", post(login_telegram))
        .route("/portal/api/logout", post(logout))
        .route("/portal/api/me", get(me))
        .route("/portal/api/devices", get(devices))
        .route("/portal/api/devices/{id}", delete(delete_device))
        .route("/portal/api/subscription", get(links))
        .route("/portal/api/subscription/reissue", post(reissue))
}

/// A header as trimmed text; `None` when missing, empty or not text.
fn text(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// The device of a request: `None` without `x-hwid`; else `DeviceInfo { hwid, os: x-device-os,
/// os_version: x-ver-os, model: x-device-model, app_version: x-app-version, user_agent: User-Agent,
/// ip: the peer address as text }` (each through [`text`]).
pub fn device_of(h: &HeaderMap, ip: &PeerIp) -> Option<DeviceInfo> {
    todo!()
}

/// `GET /sub/{token}`: `app.serve_subscription(&token, SubRequest { format: q.format, user_agent:
/// text(&headers, "user-agent"), device: device_of(&headers, &ip) })`, then a 200 response with the
/// body, `content-type` from the answer and every `(name, value)` header (skip a value that is not a
/// valid `HeaderValue`), plus `cache-control: no-store`.
async fn subscription(State(app): State<Shared>, Extension(ip): Extension<PeerIp>, Path(token): Path<String>, Query(q): Query<SubQuery>, headers: HeaderMap) -> ApiResult<Response> {
    todo!()
}

/// `GET /sub/{token}/info`: `app.subscription_info(&token)` → `dto::sub_info_view`.
async fn subscription_info(State(app): State<Shared>, Path(token): Path<String>) -> ApiResult<Json<SubInfoView>> {
    todo!()
}

/// `GET /portal/api/info` (no login): `app.panel_settings()` → `dto::portal_info_view`.
async fn info(State(app): State<Shared>) -> ApiResult<Json<PortalInfoView>> {
    todo!()
}

/// `POST /portal/api/login`: `app.portal_login_link(&b.link, ip.0.map(|i| i.to_string()).as_deref())` → `dto::portal_login_view`.
async fn login_link(State(app): State<Shared>, Extension(ip): Extension<PeerIp>, Json(b): Json<PortalLinkBody>) -> ApiResult<Json<PortalLoginView>> {
    todo!()
}

/// `POST /portal/api/login/telegram`: `app.portal_login_telegram(&dto::telegram_fields(b))` → `dto::portal_login_view`.
async fn login_telegram(State(app): State<Shared>, Json(b): Json<HashMap<String, Value>>) -> ApiResult<Json<PortalLoginView>> {
    todo!()
}

/// `app.portal_logout(&p)`; 204.
async fn logout(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<StatusCode> {
    todo!()
}

/// `dto::portal_me_view(&p.user)`.
async fn me(PortalAuth(p): PortalAuth) -> Json<PortalMeView> {
    todo!()
}

/// `app.portal_devices(&p)`, each through `dto::device_view`.
async fn devices(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<Vec<DeviceView>>> {
    todo!()
}

/// `app.portal_delete_device(&p, id)`; 204.
async fn delete_device(State(app): State<Shared>, PortalAuth(p): PortalAuth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.portal_links(&p)` → `LinksView { links }`.
async fn links(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<LinksView>> {
    todo!()
}

/// `app.portal_reissue(&p)` → `LinkView { link }`.
async fn reissue(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<LinkView>> {
    todo!()
}
