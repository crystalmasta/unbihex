//! API v1 of the admin listener.

mod access;
mod admins;
mod audit;
mod auth;
mod network;
mod nodes;
mod notify;
mod plans;
mod usage;
mod users;

use axum::Router;

use crate::Shared;

pub fn routes() -> Router<Shared> {
    Router::new()
        .merge(auth::routes())
        .merge(admins::routes())
        .merge(audit::routes())
        .merge(plans::routes())
        .merge(users::routes())
        .merge(network::routes())
        .merge(access::routes())
        .merge(usage::routes())
        .merge(notify::routes())
        .merge(nodes::routes())
}
