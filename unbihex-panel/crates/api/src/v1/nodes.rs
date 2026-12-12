//! `/nodes` (owners only).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use panel_app::nodes::NodeView as AppNodeView;
use panel_kernel::NodeId;

use crate::dto::{self, NodeBody, NodeView, PanelCertView};
use crate::{ApiResult, Auth, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/nodes", get(list).post(create))
        .route("/nodes/panel-cert", get(panel_cert))
        .route("/nodes/{id}", get(get_one).put(replace).delete(remove))
}

/// `app.list_nodes(&actor)`, each through `dto::node_view`.
async fn list(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Vec<NodeView>>> {
    let nodes = app.list_nodes(&actor).await?;
    let items = nodes.iter().map(dto::node_view).collect();
    Ok(Json(items))
}

/// `app.get_node(&actor, NodeId(id))` through `dto::node_view`.
async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<Json<NodeView>> {
    let node = app.get_node(&actor, NodeId(id)).await?;
    Ok(Json(dto::node_view(&node)))
}

/// `app.create_node(&actor, dto::node_spec(b))`; 201 with `dto::node_view(&AppNodeView { node, health: None })`.
async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<NodeBody>) -> ApiResult<(StatusCode, Json<NodeView>)> {
    let node = app.create_node(&actor, dto::node_spec(b)).await?;
    let view = dto::node_view(&AppNodeView { node, health: None });
    Ok((StatusCode::CREATED, Json(view)))
}

/// `app.replace_node(&actor, NodeId(id), dto::node_spec(b))`, then `app.get_node(&actor, NodeId(id))` through `dto::node_view`.
async fn replace(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>, Json(b): Json<NodeBody>) -> ApiResult<Json<NodeView>> {
    app.replace_node(&actor, NodeId(id), dto::node_spec(b)).await?;
    let node = app.get_node(&actor, NodeId(id)).await?;
    Ok(Json(dto::node_view(&node)))
}

/// `app.delete_node(&actor, NodeId(id))`; 204.
async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    app.delete_node(&actor, NodeId(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PanelCertView { sha256: app.panel_fingerprint(&actor)? }`.
async fn panel_cert(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<PanelCertView>> {
    let sha256 = app.panel_fingerprint(&actor)?;
    Ok(Json(PanelCertView { sha256 }))
}
