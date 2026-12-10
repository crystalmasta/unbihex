//! REST API with Marzban's paths (`app/routers`).

mod admin;

use axum::Router;

use crate::AppState;

/// Every route, with the state.
pub fn router(state: AppState) -> Router {
    Router::new().merge(admin::routes()).with_state(state)
}
