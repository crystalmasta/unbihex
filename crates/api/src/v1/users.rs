//! `/users`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use panel_kernel::{PlanId, UserId};

use crate::dto::{self, BulkBody, BulkCreateBody, BulkResultView, Page, QueuePlanBody, QueuedPlanView, UserCreateBody, UserPatchBody, UserView, UsersQuery};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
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

/// `dto::paging(q.offset, q.limit)`, `app.list_users(&actor, dto::user_query(&q), offset, limit)`
/// → `Page` of `dto::user_view`.
async fn list(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<UsersQuery>) -> ApiResult<Json<Page<UserView>>> {
    todo!()
}

/// `app.create_user(&actor, &dto::user_input(b))`; 201.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<UserCreateBody>) -> ApiResult<(StatusCode, Json<UserView>)> {
    todo!()
}

/// `app.get_user(&actor, UserId(id))`.
async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `app.patch_user(&actor, UserId(id), &dto::user_patch(b))`.
async fn patch(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<UserPatchBody>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `app.delete_user(&actor, UserId(id))`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.reset_traffic(&actor, UserId(id))`.
async fn reset(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `app.revoke_credentials(&actor, UserId(id))`.
async fn revoke(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<UserView>> {
    todo!()
}

/// `app.plan_queue(&actor, UserId(id))` → `dto::queue_view(&queue)`.
async fn queue(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<Vec<QueuedPlanView>>> {
    todo!()
}

/// `app.queue_plan(&actor, UserId(id), PlanId(b.plan_id), b.carry_over)`, then the whole queue
/// (`app.plan_queue`) to find the entry's position: answer the `dto::queue_view` element whose
/// `id` is the new entry's; 201.
async fn queue_push(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<QueuePlanBody>) -> ApiResult<(StatusCode, Json<QueuedPlanView>)> {
    todo!()
}

/// `app.unqueue_plan(&actor, UserId(id), qid)`; 204.
async fn queue_remove(State(app): State<Shared>, Auth(actor): Auth, Path((id, qid)): Path<(i64, i64)>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.bulk(&actor, &b.ids, &dto::bulk_action(b.action))` → `dto::bulk_view`.
async fn bulk(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<BulkBody>) -> ApiResult<Json<BulkResultView>> {
    todo!()
}

/// `app.bulk_create(&actor, &b.prefix, b.start, b.count, &dto::user_input(b.template))`; 201
/// with every `dto::user_view`.
async fn bulk_create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<BulkCreateBody>) -> ApiResult<(StatusCode, Json<Vec<UserView>>)> {
    todo!()
}
