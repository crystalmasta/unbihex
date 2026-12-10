//! `/inbounds`, `/hosts`, `/system/online` (owners only; the app checks).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use panel_kernel::{HostId, InboundId};

use crate::dto::{self, HostBody, HostView, HostsQuery, InboundBody, InboundView, OnlineView};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/inbounds", get(list_inbounds).post(create_inbound))
        .route("/inbounds/{id}", get(get_inbound).put(replace_inbound).delete(delete_inbound))
        .route("/hosts", get(list_hosts).post(create_host))
        .route("/hosts/{id}", axum::routing::put(replace_host).delete(delete_host))
        .route("/system/online", get(online))
}

/// `app.list_inbounds(&actor)`, each through `dto::inbound_view`.
async fn list_inbounds(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<InboundView>>> {
    let inbounds = app.list_inbounds(&actor).await?;
    let views = inbounds.iter().map(dto::inbound_view).collect();
    Ok(Json(views))
}

/// `app.create_inbound(&actor, dto::inbound_spec(b))`; 201.
async fn create_inbound(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<InboundBody>) -> ApiResult<(StatusCode, Json<InboundView>)> {
    let spec = dto::inbound_spec(b);
    let inbound = app.create_inbound(&actor, spec).await?;
    Ok((StatusCode::CREATED, Json(dto::inbound_view(&inbound))))
}

/// `app.get_inbound(&actor, InboundId(id))`.
async fn get_inbound(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<InboundView>> {
    let inbound = app.get_inbound(&actor, InboundId(id)).await?;
    Ok(Json(dto::inbound_view(&inbound)))
}

/// `app.replace_inbound(&actor, InboundId(id), dto::inbound_spec(b))`.
async fn replace_inbound(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<InboundBody>) -> ApiResult<Json<InboundView>> {
    let spec = dto::inbound_spec(b);
    let inbound = app.replace_inbound(&actor, InboundId(id), spec).await?;
    Ok(Json(dto::inbound_view(&inbound)))
}

/// `app.delete_inbound(&actor, InboundId(id))`; 204.
async fn delete_inbound(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.delete_inbound(&actor, InboundId(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.list_hosts(&actor, q.inbound_id.map(InboundId))`, each through `dto::host_view`.
async fn list_hosts(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<HostsQuery>) -> ApiResult<Json<Vec<HostView>>> {
    let hosts = app.list_hosts(&actor, q.inbound_id.map(InboundId)).await?;
    let views = hosts.iter().map(dto::host_view).collect();
    Ok(Json(views))
}

/// `app.create_host(&actor, dto::host_spec(b))`; 201.
async fn create_host(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<HostBody>) -> ApiResult<(StatusCode, Json<HostView>)> {
    let spec = dto::host_spec(b);
    let host = app.create_host(&actor, spec).await?;
    Ok((StatusCode::CREATED, Json(dto::host_view(&host))))
}

/// `app.replace_host(&actor, HostId(id), dto::host_spec(b))`.
async fn replace_host(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<HostBody>) -> ApiResult<Json<HostView>> {
    let spec = dto::host_spec(b);
    let host = app.replace_host(&actor, HostId(id), spec).await?;
    Ok(Json(dto::host_view(&host)))
}

/// `app.delete_host(&actor, HostId(id))`; 204.
async fn delete_host(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.delete_host(&actor, HostId(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `app.online(&actor)`, each through `dto::online_view`.
async fn online(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<OnlineView>>> {
    let online = app.online(&actor).await?;
    let views = online.iter().map(dto::online_view).collect();
    Ok(Json(views))
}
