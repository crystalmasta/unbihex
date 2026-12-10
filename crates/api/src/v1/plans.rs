//! `/plans` and `/admins/{id}/plans`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use panel_kernel::{AdminId, PlanId};

use crate::dto::{self, AllowedPlansBody, PlanCreateBody, PlanPatchBody, PlanView};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/plans", get(list).post(create))
        .route("/plans/{id}", get(get_one).patch(patch).delete(remove))
        .route("/admins/{id}/plans", get(allowed).put(set_allowed))
}

/// `app.list_plans(&actor)`, each through `dto::plan_view`.
async fn list(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<PlanView>>> {
    todo!()
}

/// `app.create_plan(&actor, &dto::plan_input(b))`; 201.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PlanCreateBody>) -> ApiResult<(StatusCode, Json<PlanView>)> {
    todo!()
}

/// `app.usable_plan(&actor, PlanId(id))`.
async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<PlanView>> {
    todo!()
}

/// `app.patch_plan(&actor, PlanId(id), &dto::plan_patch(b))`.
async fn patch(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<PlanPatchBody>) -> ApiResult<Json<PlanView>> {
    todo!()
}

/// `app.delete_plan(&actor, PlanId(id))`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}

/// `app.allowed_plans(&actor, AdminId(id))` → `AllowedPlansBody { plan_ids: ids .0 }`.
async fn allowed(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<AllowedPlansBody>> {
    todo!()
}

/// `app.set_allowed_plans(&actor, AdminId(id), b.plan_ids into PlanId)`; 204.
async fn set_allowed(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<AllowedPlansBody>) -> ApiResult<StatusCode> {
    todo!()
}
