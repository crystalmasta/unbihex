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
    let plans = app.list_plans(&actor).await?;
    let views = plans.iter().map(dto::plan_view).collect();
    Ok(Json(views))
}

/// `app.create_plan(&actor, &dto::plan_input(b))`; 201.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<PlanCreateBody>) -> ApiResult<(StatusCode, Json<PlanView>)> {
    let input = dto::plan_input(b);
    let plan = app.create_plan(&actor, &input).await?;
    let view = dto::plan_view(&plan);
    Ok((StatusCode::CREATED, Json(view)))
}

/// `app.usable_plan(&actor, PlanId(id))`.
async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<PlanView>> {
    let plan = app.usable_plan(&actor, PlanId(id)).await?;
    let view = dto::plan_view(&plan);
    Ok(Json(view))
}

/// `app.patch_plan(&actor, PlanId(id), &dto::plan_patch(b))`.
async fn patch(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<PlanPatchBody>) -> ApiResult<Json<PlanView>> {
    let input = dto::plan_patch(b);
    let plan = app.patch_plan(&actor, PlanId(id), &input).await?;
    let view = dto::plan_view(&plan);
    Ok(Json(view))
}

/// `app.delete_plan(&actor, PlanId(id))`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.delete_plan(&actor, PlanId(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.allowed_plans(&actor, AdminId(id))` → `AllowedPlansBody { plan_ids: ids .0 }`.
async fn allowed(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<AllowedPlansBody>> {
    let plans = app.allowed_plans(&actor, AdminId(id)).await?;
    let body = AllowedPlansBody { plan_ids: plans.0.iter().map(|p| p.0).collect() };
    Ok(Json(body))
}

/// `app.set_allowed_plans(&actor, AdminId(id), b.plan_ids into PlanId)`; 204.
async fn set_allowed(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<AllowedPlansBody>) -> ApiResult<StatusCode> {
    let plan_ids = b.plan_ids.into_iter().map(PlanId).collect();
    app.set_allowed_plans(&actor, AdminId(id), plan_ids).await?;
    Ok(StatusCode::NO_CONTENT)
}
