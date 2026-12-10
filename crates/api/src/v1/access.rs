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
        .route("/users/{id}/devices", get(devices))
        .route("/users/{id}/devices/{did}", delete(delete_device))
        .route("/settings", get(get_settings).put(put_settings))
}

/// `app.user_subscriptions(&actor, UserId(id))` → `LinksView { links }`.
async fn links(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<LinksView>> {
    todo!()
}

/// `app.reissue_subscription(&actor, UserId(id))` → `LinkView { link }`.
async fn reissue(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<LinkView>> {
    todo!()
}

/// `app.user_devices(&actor, UserId(id))`, each through `dto::device_view`.
async fn devices(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<Vec<DeviceView>>> {
    todo!()
}

/// `app.delete_user_device(&actor, UserId(id), did)`; 204.
async fn delete_device(State(app): State<Shared>, Auth(actor): Auth, Path((id, did)): Path<(i64, i64)>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.get_panel_settings(&actor)`.
async fn get_settings(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<PanelSettings>> {
    todo!()
}

/// `app.set_panel_settings(&actor, b)`.
async fn put_settings(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PanelSettings>) -> ApiResult<Json<PanelSettings>> {
    todo!()
}
