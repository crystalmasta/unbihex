//! unbihex-panel: users, subscriptions and nodes for the Unbihex core, with the
//! REST API of Marzban 0.8.4 (see PLAN.md).

mod api;
mod auth;
mod config;
mod db;
mod error;
mod models;

use std::sync::Arc;

/// What every request handler shares.
#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub cfg: Arc<config::Config>,
    /// HS256 key of admin and subscription tokens (table `jwt`, made once).
    pub jwt_secret: Arc<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cfg = Arc::new(config::Config::from_env()?);
    let db = db::open(&cfg.database_url).await?;
    let jwt_secret = Arc::new(db::jwt_secret(&db).await?);
    let state = AppState { db, cfg: cfg.clone(), jwt_secret };
    let app = api::router(state);
    let listener = tokio::net::TcpListener::bind((cfg.host.as_str(), cfg.port)).await?;
    tracing::info!("unbihex-panel on http://{}:{}", cfg.host, cfg.port);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
