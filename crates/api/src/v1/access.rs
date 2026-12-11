//! `/users/{id}/subscriptions`, `/users/{id}/devices`, `/settings`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use panel_app::prefs::PanelSettings;
use panel_kernel::UserId;

use crate::dto::{self, DeviceView, LinkView, LinksView};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/users/{id}/subscriptions", get(links))
        .route("/users/{id}/subscriptions/reissue", post(reissue))
        .route("/users/{id}/subscriptions/qr", get(qr))
        .route("/users/{id}/portal-password", post(portal_password))
        .route("/users/{id}/devices", get(devices))
        .route("/users/{id}/devices/{did}", delete(delete_device))
        .route("/settings", get(get_settings).put(put_settings))
}

/// `app.user_subscriptions(&actor, UserId(id))` → `LinksView { links }`.
async fn links(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<LinksView>> {
    let links = app.user_subscriptions(&actor, UserId(id)).await?;
    Ok(Json(LinksView { links }))
}

/// `app.reissue_subscription(&actor, UserId(id))` → `LinkView { link }`.
async fn reissue(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<LinkView>> {
    let link = app.reissue_subscription(&actor, UserId(id)).await?;
    Ok(Json(LinkView { link }))
}

/// `app.user_devices(&actor, UserId(id))`, each through `dto::device_view`.
async fn devices(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<Vec<DeviceView>>> {
    let devices = app.user_devices(&actor, UserId(id)).await?;
    let device_views = devices.into_iter().map(|d| dto::device_view(&d)).collect();
    Ok(Json(device_views))
}

/// `app.delete_user_device(&actor, UserId(id), did)`; 204.
async fn delete_device(State(app): State<Shared>, Auth(actor): Auth, Path((id, did)): Path<(i64, i64)>) -> ApiResult<StatusCode> {
    app.delete_user_device(&actor, UserId(id), did).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.get_panel_settings(&actor)`.
async fn get_settings(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<PanelSettings>> {
    let settings = app.get_panel_settings(&actor).await?;
    Ok(Json(settings))
}

/// `app.set_panel_settings(&actor, b)`.
async fn put_settings(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PanelSettings>) -> ApiResult<Json<PanelSettings>> {
    let settings = app.set_panel_settings(&actor, b).await?;
    Ok(Json(settings))
}

/// The QR code of the user's newest link; 404 without one.
async fn qr(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<dto::QrView>> {
    let link = app.user_subscriptions(&actor, UserId(id)).await?.into_iter().next().ok_or_else(|| panel_app::AppError::not_found("No subscription link"))?;
    let svg = dto::qr_svg(&link)?;
    Ok(Json(dto::QrView { link, svg }))
}

/// Sets or (with `null`) removes the user's portal password; 204.
async fn portal_password(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<dto::PortalPasswordBody>) -> ApiResult<axum::http::StatusCode> {
    app.set_user_portal_password(&actor, UserId(id), b.password.as_deref()).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
