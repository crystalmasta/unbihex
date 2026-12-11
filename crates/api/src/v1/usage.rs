//! `/usage` and `/users/{id}/usage`: traffic history by UTC day.

use axum::extract::{Path, Query, State};
use axum::routing::get;
use axum::{Json, Router};
use panel_kernel::UserId;

use crate::dto::{self, DailyUsageView, UsageQuery};
use crate::{ApiResult, Auth, Shared};

/// Days of history when the query names none.
const DEFAULT_DAYS: i64 = 30;

pub fn routes() -> Router<Shared> {
    Router::new().route("/usage", get(panel)).route("/users/{id}/usage", get(user))
}

/// `app.panel_usage(&actor, q.days.unwrap_or(DEFAULT_DAYS))`, each through `dto::daily_view`.
async fn panel(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<UsageQuery>) -> ApiResult<Json<Vec<DailyUsageView>>> {
    let days = q.days.unwrap_or(DEFAULT_DAYS);
    let usage = app.panel_usage(&actor, days).await?;
    let views = usage.into_iter().map(|d| dto::daily_view(&d)).collect();
    Ok(Json(views))
}

/// `app.user_usage(&actor, UserId(id), q.days.unwrap_or(DEFAULT_DAYS))`, each through `dto::daily_view`.
async fn user(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Query(q): Query<UsageQuery>) -> ApiResult<Json<Vec<DailyUsageView>>> {
    let days = q.days.unwrap_or(DEFAULT_DAYS);
    let usage = app.user_usage(&actor, UserId(id), days).await?;
    let views = usage.into_iter().map(|d| dto::daily_view(&d)).collect();
    Ok(Json(views))
}
