//! API v1 of the admin listener.

mod admins;
mod audit;
mod auth;
mod plans;
mod users;

use axum::Router;
use serde::Deserialize;

use crate::AppState;

pub fn routes() -> Router<AppState> {
    Router::new().merge(auth::routes()).merge(admins::routes()).merge(audit::routes())
        .merge(plans::routes())
        .merge(users::routes())
}

/// Paging of lists: `offset` 0 by default, `limit` 50 by default and at most 500.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Paging {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
}

impl Paging {
    /// `(offset >= 0, 1 <= limit <= 500)`.
    pub fn get(self) -> (i64, i64) {
        (self.offset.unwrap_or(0).max(0), self.limit.unwrap_or(50).clamp(1, 500))
    }
}
