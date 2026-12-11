//! `/webhooks` and `/deliveries` (owners only).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};

use crate::dto::{self, DeliveryView, ListQuery, Page, WebhookCreateBody, WebhookPatchBody, WebhookView};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/webhooks", get(list).post(create))
        .route("/webhooks/{id}", patch(change).delete(remove))
        .route("/webhooks/{id}/test", post(test))
        .route("/deliveries", get(deliveries))
}

/// `app.list_webhooks(&actor)`, each through `dto::webhook_view`.
async fn list(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<WebhookView>>> {
    let webhooks = app.list_webhooks(&actor).await?;
    let items = webhooks.iter().map(dto::webhook_view).collect();
    Ok(Json(items))
}

/// `app.create_webhook(&actor, &dto::webhook_input(b))`; 201 with `dto::webhook_view`.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<WebhookCreateBody>) -> ApiResult<(StatusCode, Json<WebhookView>)> {
    let webhook = app.create_webhook(&actor, &dto::webhook_input(b)).await?;
    Ok((StatusCode::CREATED, Json(dto::webhook_view(&webhook))))
}

/// `app.patch_webhook(&actor, id, &dto::webhook_patch(b))` through `dto::webhook_view`.
async fn change(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<WebhookPatchBody>) -> ApiResult<Json<WebhookView>> {
    let webhook = app.patch_webhook(&actor, id, &dto::webhook_patch(b)).await?;
    Ok(Json(dto::webhook_view(&webhook)))
}

/// `app.delete_webhook(&actor, id)`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.delete_webhook(&actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.test_webhook(&actor, id)`; 202.
async fn test(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.test_webhook(&actor, id).await?;
    Ok(StatusCode::ACCEPTED)
}

/// `dto::paging(q.offset, q.limit)`, `app.list_deliveries(&actor, offset, limit)` → `Page` of `dto::delivery_view`.
async fn deliveries(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<ListQuery>) -> ApiResult<Json<Page<DeliveryView>>> {
    let paging = dto::paging(q.offset, q.limit);
    let (deliveries, total) = app.list_deliveries(&actor, paging.0, paging.1).await?;
    let items = deliveries.iter().map(dto::delivery_view).collect();
    Ok(Json(Page { items, total }))
}
