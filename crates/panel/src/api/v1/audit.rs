//! `/api/v1/audit` (owners only).

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;

use super::Paging;
use crate::AppState;
use crate::auth::extract::Owner;
use crate::db;
use crate::error::ApiResult;
use crate::models::Page;
use crate::models::audit::AuditEntry;

pub fn routes() -> Router<AppState> {
    Router::new().route("/audit", get(list))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub admin_id: Option<i64>,
    pub action: Option<String>,
}

/// `GET /audit`: `db::audit::list` with `Paging { offset, limit }.get()` and filters, as `Page<AuditEntry>`.
async fn list(State(state): State<AppState>, _: Owner, Query(q): Query<AuditQuery>) -> ApiResult<Json<Page<AuditEntry>>> {
    todo!()
}
