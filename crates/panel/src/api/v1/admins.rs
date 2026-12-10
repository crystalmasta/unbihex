//! `/api/v1/admins*` (owners only).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use super::Paging;
use crate::AppState;
use crate::auth::extract::{ClientIp, Owner};
use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::Page;
use crate::models::admin::{AdminCreate, AdminPatch, AdminView};
use crate::service::admins;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/admins", get(list).post(create))
        .route("/admins/{id}", get(get_one).patch(patch).delete(remove))
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub search: Option<String>,
}

/// `GET /admins`: `db::admins::list` with `Paging { offset, limit }.get()` and search, as `Page<AdminView>`.
async fn list(State(state): State<AppState>, _: Owner, Query(q): Query<ListQuery>) -> ApiResult<Json<Page<AdminView>>> {
    todo!()
}

/// `POST /admins`: `admins::create`; 201 with the `AdminView`.
async fn create(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Json(body): Json<AdminCreate>) -> ApiResult<(StatusCode, Json<AdminView>)> {
    todo!()
}

/// `GET /admins/{id}`: 404 "Admin not found" when missing.
async fn get_one(State(state): State<AppState>, _: Owner, Path(id): Path<i64>) -> ApiResult<Json<AdminView>> {
    todo!()
}

/// `PATCH /admins/{id}`: `admins::patch`.
async fn patch(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>, Json(body): Json<AdminPatch>) -> ApiResult<Json<AdminView>> {
    todo!()
}

/// `DELETE /admins/{id}`: `admins::delete`; 204.
async fn remove(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}
