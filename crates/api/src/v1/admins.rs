//! `/admins`.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use panel_kernel::AdminId;

use crate::dto::{self, AdminCreateBody, AdminPatchBody, AdminView, ListQuery, Page};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new().route("/admins", get(list).post(create)).route("/admins/{id}", get(get_one).patch(patch).delete(remove))
}

/// `let (offset, limit) = dto::paging(q.offset, q.limit);` `app.list_admins(&actor, offset, limit,
/// q.search.as_deref())` → `Page { items: admin views, total }`.
async fn list(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<ListQuery>) -> ApiResult<Json<Page<AdminView>>> {
    todo!()
}

/// `app.create_admin(&actor, &dto::admin_input(b))`; 201 with `dto::admin_view`.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<AdminCreateBody>) -> ApiResult<(StatusCode, Json<AdminView>)> {
    todo!()
}

/// `app.get_admin(&actor, AdminId(id))`.
async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<AdminView>> {
    todo!()
}

/// `app.patch_admin(&actor, AdminId(id), &dto::admin_patch(b))`.
async fn patch(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<AdminPatchBody>) -> ApiResult<Json<AdminView>> {
    todo!()
}

/// `app.delete_admin(&actor, AdminId(id))`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}
