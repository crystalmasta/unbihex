use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::auth::extract::{ClientIp, CurrentAdmin, Owner};
use crate::error::{ApiError, ApiResult};
use crate::models::plan::{Plan, PlanCreate, PlanPatch};
use crate::service::{plans, users};
use crate::{AppState, db, now};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/plans", get(list).post(create))
        .route("/plans/{id}", get(get_one).patch(patch).delete(remove))
        .route("/admins/{id}/plans", get(allowed).put(set_allowed))
}

/// Body and answer of `/admins/{id}/plans`: the plans the admin may use (empty: all).
#[derive(Deserialize, Serialize)]
pub struct AllowedPlans {
    pub plan_ids: Vec<i64>,
}

/// `GET /plans`: `plans::list` for the current admin.
async fn list(State(state): State<AppState>, me: CurrentAdmin) -> ApiResult<Json<Vec<Plan>>> {
    todo!()
}

/// `POST /plans`: `plans::create`; 201 with the plan.
async fn create(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Json(body): Json<PlanCreate>) -> ApiResult<(StatusCode, Json<Plan>)> {
    todo!()
}

/// `GET /plans/{id}`: `users::usable_plan` (a reseller sees only plans it may use).
async fn get_one(State(state): State<AppState>, me: CurrentAdmin, Path(id): Path<i64>) -> ApiResult<Json<Plan>> {
    todo!()
}

/// `PATCH /plans/{id}`: `plans::patch`.
async fn patch(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>, Json(body): Json<PlanPatch>) -> ApiResult<Json<Plan>> {
    todo!()
}

/// `DELETE /plans/{id}`: `plans::delete`; 204.
async fn remove(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    todo!()
}

/// `GET /admins/{id}/plans`: 404 "Admin not found" when `db::admins::get` is `None`, else
/// `db::plans::allowed_for`.
async fn allowed(State(state): State<AppState>, _: Owner, Path(id): Path<i64>) -> ApiResult<Json<AllowedPlans>> {
    todo!()
}

/// `PUT /admins/{id}/plans`: `plans::set_allowed`; 204.
async fn set_allowed(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>, Json(body): Json<AllowedPlans>) -> ApiResult<StatusCode> {
    todo!()
}
