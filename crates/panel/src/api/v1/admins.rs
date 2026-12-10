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
    let (offset, limit) = Paging { offset: q.offset, limit: q.limit }.get();
    let (rows, total) = db::admins::list(&state.db, offset, limit, q.search.as_deref()).await?;
    let items = rows.iter().map(AdminView::from).collect();
    Ok(Json(Page { items, total }))
}

/// `POST /admins`: `admins::create`; 201 with the `AdminView`.
async fn create(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Json(body): Json<AdminCreate>) -> ApiResult<(StatusCode, Json<AdminView>)> {
    let admin = admins::create(&state.db, &me.admin, ip.as_deref(), &body, crate::now()).await?;
    Ok((StatusCode::CREATED, Json(AdminView::from(&admin))))
}

/// `GET /admins/{id}`: 404 "Admin not found" when missing.
async fn get_one(State(state): State<AppState>, _: Owner, Path(id): Path<i64>) -> ApiResult<Json<AdminView>> {
    match db::admins::get(&state.db, id).await? {
        Some(admin) => Ok(Json(AdminView::from(&admin))),
        None => Err(ApiError::not_found("Admin not found")),
    }
}

/// `PATCH /admins/{id}`: `admins::patch`.
async fn patch(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>, Json(body): Json<AdminPatch>) -> ApiResult<Json<AdminView>> {
    let admin = admins::patch(&state.db, &me.admin, ip.as_deref(), id, &body, crate::now()).await?;
    Ok(Json(AdminView::from(&admin)))
}

/// `DELETE /admins/{id}`: `admins::delete`; 204.
async fn remove(State(state): State<AppState>, ClientIp(ip): ClientIp, Owner(me): Owner, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    admins::delete(&state.db, &me.admin, ip.as_deref(), id, crate::now()).await?;
    Ok(StatusCode::NO_CONTENT)
}
