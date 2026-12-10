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
    let filter = UserFilter {
        owner_id: if crate::service::admins::is_owner(&me.admin) {
            q.owner_id
        } else {
            Some(me.admin.id)
        },
        status: q.status,
        plan_id: q.plan_id,
        search: q.search.clone(),
        sort: q.sort.unwrap_or_default(),
    };
    let (offset, limit) = Paging { offset: q.offset, limit: q.limit }.get();
    let (rows, total) = db::users::list(&state.db, &filter, offset, limit).await?;
    let mut items = Vec::with_capacity(rows.len());
    for u in &rows {
        items.push(users::view(&state.db, u).await?);
    }
    Ok(Json(Page { items, total }))
}

/// `POST /users`: `users::create`; 201 with `users::view`.
async fn create(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<UserCreate>) -> ApiResult<(StatusCode, Json<UserView>)> {
    let u = users::create(&state.db, &me.admin, ip.as_deref(), &body, now()).await?;
    let view = users::view(&state.db, &u).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

/// `GET /users/{id}`: `users::load`, `users::view`.
async fn get_one(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    let u = users::load(&state.db, &me.admin, id).await?;
    let view = users::view(&state.db, &u).await?;
    Ok(Json(view))
}

/// `PATCH /users/{id}`: `users::patch`, then `users::view`.
async fn patch(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>, Json(body): Json<UserPatch>) -> ApiResult<Json<UserView>> {
    let u = users::patch(&state.db, &me.admin, ip.as_deref(), id, &body, now()).await?;
    let view = users::view(&state.db, &u).await?;
    Ok(Json(view))
}

/// `DELETE /users/{id}`: `users::delete`; 204.
async fn remove(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    users::delete(&state.db, &me.admin, ip.as_deref(), id, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /users/{id}/reset`: `user_ops::reset_traffic`, then `users::view`.
async fn reset(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    let u = user_ops::reset_traffic(&state.db, &me.admin, ip.as_deref(), id, now()).await?;
    let view = users::view(&state.db, &u).await?;
    Ok(Json(view))
}

/// `POST /users/{id}/revoke`: `user_ops::revoke_credentials`, then `users::view`.
async fn revoke(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    let u = user_ops::revoke_credentials(&state.db, &me.admin, ip.as_deref(), id, now()).await?;
    let view = users::view(&state.db, &u).await?;
    Ok(Json(view))
}

/// `GET /users/{id}/plans`: `users::load` (visibility), then `db::user_plans::list`.
async fn queue(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<Vec<QueuedPlan>>> {
    users::load(&state.db, &me.admin, id).await?;
    let rows = db::user_plans::list(&state.db, id).await?;
    Ok(Json(rows))
}

/// `POST /users/{id}/plans`: `user_ops::queue_plan`; 201 with the entry.
async fn queue_push(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path(id): Path<i64>, Json(body): Json<QueuePlanBody>) -> ApiResult<(StatusCode, Json<QueuedPlan>)> {
    let q = user_ops::queue_plan(&state.db, &me.admin, ip.as_deref(), id, body.plan_id, body.carry_over, now()).await?;
    Ok((StatusCode::CREATED, Json(q)))
}

/// `DELETE /users/{id}/plans/{qid}`: `user_ops::unqueue_plan`; 204.
async fn queue_remove(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Path((id, qid)): Path<(i64, i64)>) -> ApiResult<StatusCode> {
    user_ops::unqueue_plan(&state.db, &me.admin, ip.as_deref(), id, qid, now()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /users/bulk`: `user_ops::bulk`.
async fn bulk(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<BulkRequest>) -> ApiResult<Json<BulkResult>> {
    let result = user_ops::bulk(&state.db, &me.admin, ip.as_deref(), &body, now()).await?;
    Ok(Json(result))
}

/// `POST /users/bulk-create`: `user_ops::bulk_create`; 201 with every `users::view`.
async fn bulk_create(State(state): State<AppState>, ClientIp(ip): ClientIp, me: CurrentAdmin, Json(body): Json<UserBulkCreate>) -> ApiResult<(StatusCode, Json<Vec<UserView>>)> {
    let created = user_ops::bulk_create(&state.db, &me.admin, ip.as_deref(), &body, now()).await?;
    let mut views = Vec::with_capacity(created.len());
    for u in &created {
        views.push(users::view(&state.db, u).await?);
    }
    Ok((StatusCode::CREATED, Json(views)))
}
