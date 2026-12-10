//! Routers of the two listeners.

pub mod observe;
pub mod v1;

use axum::Router;
use axum::http::StatusCode;

use crate::AppState;

/// The admin listener: API v1 (the admin UI comes in stage 9).
pub fn admin_router(state: AppState) -> Router {
    observe::layer(Router::new().nest("/api/v1", v1::routes()).with_state(state))
}

/// The public listener: subscriptions and the client portal (stage 4). Anything else is a
/// bare 404 that says nothing about what runs here.
pub fn public_router(state: AppState) -> Router {
    observe::layer(Router::new().fallback(|| async { StatusCode::NOT_FOUND }).with_state(state))
}

#[cfg(test)]
mod tests;
