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
use crate::{ApiResult, PortalAuth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/sub/{token}", get(subscription))
        .route("/sub/{token}/info", get(subscription_info))
        .route("/portal/api/info", get(info))
        .route("/portal/api/login", post(login_link))
        .route("/portal/api/login/telegram", post(login_telegram))
        .route("/portal/api/login/password", post(login_password))
        .route("/portal/api/password", post(set_password))
        .route("/portal/api/logout", post(logout))
        .route("/portal/api/me", get(me))
        .route("/portal/api/devices", get(devices))
        .route("/portal/api/devices/{id}", delete(delete_device))
        .route("/portal/api/subscription", get(links))
        .route("/portal/api/subscription/reissue", post(reissue))
        .route("/portal/api/usage", get(usage))
        .route("/portal/api/subscription/qr", get(qr))
}

/// A header as trimmed text; `None` when missing, empty or not text.
fn text(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// The device of a request: `None` without `x-hwid`; else `DeviceInfo { hwid, os: x-device-os,
/// os_version: x-ver-os, model: x-device-model, app_version: x-app-version, user_agent: User-Agent,
/// ip: the peer address as text }` (each through [`text`]).
pub fn device_of(h: &HeaderMap, ip: &PeerIp) -> Option<DeviceInfo> {
    let hwid = text(h, "x-hwid");
    let os = text(h, "x-device-os");
    let os_version = text(h, "x-ver-os");
    let model = text(h, "x-device-model");
    let app_version = text(h, "x-app-version");
    let user_agent = text(h, "user-agent");
    let ip = ip.0.map(|i| i.to_string());
    hwid.map(|hwid| DeviceInfo { hwid, os, os_version, model, app_version, user_agent, ip })
}

/// `GET /sub/{token}`: `app.serve_subscription(&token, SubRequest { format: q.format, user_agent:
/// text(&headers, "user-agent"), device: device_of(&headers, &ip) })`, then a 200 response with the
/// body, `content-type` from the answer and every `(name, value)` header (skip a value that is not a
/// valid `HeaderValue`), plus `cache-control: no-store`.
async fn subscription(State(app): State<Shared>, Extension(ip): Extension<PeerIp>, Path(token): Path<String>, Query(q): Query<SubQuery>, headers: HeaderMap) -> ApiResult<Response> {
    let req = SubRequest {
        format: q.format,
        user_agent: text(&headers, "user-agent"),
        device: device_of(&headers, &ip),
    };
    let resp = app.serve_subscription(&token, req).await?;
    let mut r = (StatusCode::OK, resp.body).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(resp.content_type));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for (name, value) in resp.headers {
        if let Ok(v) = HeaderValue::from_str(&value) {
            r.headers_mut().insert(HeaderName::from_static(name), v);
        }
    }
    Ok(r)
}

/// `GET /sub/{token}/info`: `app.subscription_info(&token)` → `dto::sub_info_view`.
async fn subscription_info(State(app): State<Shared>, Path(token): Path<String>) -> ApiResult<Json<SubInfoView>> {
    let info = app.subscription_info(&token).await?;
    Ok(Json(dto::sub_info_view(info)))
}

/// `GET /portal/api/info` (no login): `app.panel_settings()` → `dto::portal_info_view`.
async fn info(State(app): State<Shared>) -> ApiResult<Json<PortalInfoView>> {
    let settings = app.panel_settings().await?;
    Ok(Json(dto::portal_info_view(&settings)))
}

/// `POST /portal/api/login`: `app.portal_login_link(&b.link, ip.0.map(|i| i.to_string()).as_deref())` → `dto::portal_login_view`.
async fn login_link(State(app): State<Shared>, Extension(ip): Extension<PeerIp>, Json(b): Json<PortalLinkBody>) -> ApiResult<Json<PortalLoginView>> {
    let link = app.portal_login_link(&b.link, ip.0.map(|i| i.to_string()).as_deref()).await?;
    Ok(Json(dto::portal_login_view(link)))
}

/// `POST /portal/api/login/telegram`: `app.portal_login_telegram(&dto::telegram_fields(b))` → `dto::portal_login_view`.
async fn login_telegram(State(app): State<Shared>, Json(b): Json<HashMap<String, Value>>) -> ApiResult<Json<PortalLoginView>> {
    let fields = dto::telegram_fields(b);
    let link = app.portal_login_telegram(&fields).await?;
    Ok(Json(dto::portal_login_view(link)))
}

/// `app.portal_logout(&p)`; 204.
async fn logout(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<StatusCode> {
    app.portal_logout(&p).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `dto::portal_me_view(&p.user)`.
async fn me(PortalAuth(p): PortalAuth) -> Json<PortalMeView> {
    Json(dto::portal_me_view(&p.user))
}

/// `app.portal_devices(&p)`, each through `dto::device_view`.
async fn devices(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<Vec<DeviceView>>> {
    let devices = app.portal_devices(&p).await?;
    let views = devices.into_iter().map(|d| dto::device_view(&d)).collect();
    Ok(Json(views))
}

/// `app.portal_delete_device(&p, id)`; 204.
async fn delete_device(State(app): State<Shared>, PortalAuth(p): PortalAuth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.portal_delete_device(&p, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.portal_links(&p)` → `LinksView { links }`.
async fn links(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<LinksView>> {
    let links = app.portal_links(&p).await?;
    Ok(Json(LinksView { links }))
}

/// `app.portal_reissue(&p)` → `LinkView { link }`.
async fn reissue(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<LinkView>> {
    let link = app.portal_reissue(&p).await?;
    Ok(Json(LinkView { link }))
}

/// `app.portal_usage(&p, days)` (default 30), each through `dto::daily_view`.
async fn usage(State(app): State<Shared>, PortalAuth(p): PortalAuth, Query(q): Query<dto::UsageQuery>) -> ApiResult<Json<Vec<dto::DailyUsageView>>> {
    let days = app.portal_usage(&p, q.days.unwrap_or(30)).await?;
    Ok(Json(days.iter().map(dto::daily_view).collect()))
}

/// The QR code of the user's newest link.
async fn qr(State(app): State<Shared>, PortalAuth(p): PortalAuth) -> ApiResult<Json<dto::QrView>> {
    let link = app.portal_links(&p).await?.into_iter().next().ok_or_else(|| panel_app::AppError::not_found("No subscription link"))?;
    let svg = dto::qr_svg(&link)?;
    Ok(Json(dto::QrView { link, svg }))
}

/// `POST /portal/api/login/password`.
async fn login_password(State(app): State<Shared>, Extension(ip): Extension<PeerIp>, Json(b): Json<dto::PortalPasswordLoginBody>) -> ApiResult<Json<PortalLoginView>> {
    let login = app.portal_login_password(&b.username, &b.password, ip.0.map(|i| i.to_string()).as_deref()).await?;
    Ok(Json(dto::portal_login_view(login)))
}

/// The logged-in user sets or removes its password; 204.
async fn set_password(State(app): State<Shared>, PortalAuth(p): PortalAuth, Json(b): Json<dto::PortalPasswordBody>) -> ApiResult<StatusCode> {
    app.portal_set_password(&p, b.password.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}
