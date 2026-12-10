use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;

use super::Paging;
use crate::auth::extract::{ClientIp, CurrentAdmin};
use crate::error::ApiResult;
use crate::models::Page;
use crate::models::user::{BulkRequest, BulkResult, QueuePlanBody, QueuedPlan, UserBulkCreate, UserCreate, UserFilter, UserPatch, UserSort, UserStatus, UserView};
use crate::service::{user_ops, users};
use crate::{AppState, db, now};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/users", get(list).post(create))
        .route("/users/bulk", post(bulk))
        .route("/users/bulk-create", post(bulk_create))
        .route("/users/{id}", get(get_one).patch(patch).delete(remove))
        .route("/users/{id}/reset", post(reset))
        .route("/users/{id}/revoke", post(revoke))
        .route("/users/{id}/plans", get(queue).post(queue_push))
        .route("/users/{id}/plans/{qid}", delete(queue_remove))
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub status: Option<UserStatus>,
    pub owner_id: Option<i64>,
    pub plan_id: Option<i64>,
    pub search: Option<String>,
    pub sort: Option<UserSort>,
}

/// `GET /users`: `db::users::list` with a `UserFilter` from the query (`sort` default
/// `Id`) and `Paging { offset, limit }.get()`; a non-owner's `owner_id` is always its own
/// id. Each row becomes `users::view`; answers `Page<UserView>`.
async fn list(State(state): State<AppState>, me: CurrentAdmin, Query(q): Query<ListQuery>) -> ApiResult<Json<Page<UserView>>> {
    todo!()
}

/// `POST /users`: `users::create`; 201 with `users::view`.
async fn create(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<UserCreate>) -> ApiResult<(StatusCode, Json<UserView>)> {
    todo!()
}

/// `GET /users/{id}`: `users::load`, `users::view`.
async fn get_one(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `PATCH /users/{id}`: `users::patch`, then `users::view`.
async fn patch(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>, Json(body): Json<UserPatch>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `DELETE /users/{id}`: `users::delete`; 204.
async fn remove(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}

/// `POST /users/{id}/reset`: `user_ops::reset_traffic`, then `users::view`.
async fn reset(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `POST /users/{id}/revoke`: `user_ops::revoke_credentials`, then `users::view`.
async fn revoke(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `GET /users/{id}/plans`: `users::load` (visibility), then `db::user_plans::list`.
async fn queue(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<Vec<QueuedPlan>>> {
    todo!()
}

/// `POST /users/{id}/plans`: `user_ops::queue_plan`; 201 with the entry.
async fn queue_push(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>, Json(body): Json<QueuePlanBody>) -> ApiResult<(StatusCode, Json<QueuedPlan>)> {
    todo!()
}

/// `DELETE /users/{id}/plans/{qid}`: `user_ops::unqueue_plan`; 204.
async fn queue_remove(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path((id, qid)): Path<(i64, i64)>) -> ApiResult<StatusCode> {
    todo!()
}

/// `POST /users/bulk`: `user_ops::bulk`.
async fn bulk(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<BulkRequest>) -> ApiResult<Json<BulkResult>> {
    todo!()
}

/// `POST /users/bulk-create`: `user_ops::bulk_create`; 201 with every `users::view`.
async fn bulk_create(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<UserBulkCreate>) -> ApiResult<(StatusCode, Json<Vec<UserView>>)> {
    todo!()
}
