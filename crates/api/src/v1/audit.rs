//! `/audit`.

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use panel_kernel::AdminId;

use crate::dto::{self, AuditQuery, AuditView, Page};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new().route("/audit", get(list))
}

/// Owners only: `actor.owner_only("read the audit log")?;` then `dto::paging` and
/// `app.audit.list(offset, limit, q.admin_id.map(AdminId), q.action.as_deref()).await?` →
/// `Page` of `dto::audit_view`.
async fn list(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<AuditQuery>) -> ApiResult<Json<Page<AuditView>>> {
    actor.owner_only("read the audit log")?;
    let (items, total) = app.audit.list(q.offset.unwrap_or(0), q.limit.unwrap_or(10), q.admin_id.map(AdminId), q.action.as_deref()).await?;
    let items = items.iter().map(dto::audit_view).collect();
    Ok(Json(Page { items, total }))
}
