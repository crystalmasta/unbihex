//! unbihex-panel: users, subscriptions and nodes for the Unbihex core (see PLAN.md).
//! Two listeners: the admin one (API v1, admin UI) and the public one (subscriptions,
//! client portal), so nothing of the admin side is reachable from the internet.

mod api;
mod auth;
mod config;
mod db;
mod error;
mod models;
mod service;

use std::sync::Arc;

use clap::{Parser, ValueEnum};

/// What every request handler shares.
#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub cfg: Arc<config::Config>,
    /// HS256 key of access tokens (setting `jwt_secret`, made once).
    pub jwt_secret: Arc<String>,
    /// Failed logins per IP and user name.
    pub limiter: Arc<auth::ratelimit::LoginLimiter>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Role {
    /// Only the admin listener.
    Admin,
    /// Only the public listener.
    Public,
    /// Both (default).
    All,
}

#[derive(Parser)]
#[command(version, about = "Unbihex panel")]
struct Args {
    /// Which listeners to run.
    #[arg(long, value_enum, default_value_t = Role::All)]
    role: Role,
}

/// Unix seconds now.
pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    // LOG_FORMAT=json: one JSON object per line with the request span (id, method, path).
    if std::env::var("LOG_FORMAT").is_ok_and(|f| f == "json") {
        tracing_subscriber::fmt().json().with_current_span(true).with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    let args = Args::parse();
    let cfg = Arc::new(config::Config::from_env()?);
    let db = db::open(&cfg.database_url).await?;
    let state = AppState {
        jwt_secret: Arc::new(db::settings::jwt_secret(&db).await?),
        db,
        cfg: cfg.clone(),
        limiter: Arc::new(auth::ratelimit::LoginLimiter::new(5, 15 * 60)),
    };
    if let Some((user, pass)) = &cfg.owner {
        service::admins::bootstrap_owner(&state.db, user, pass, now()).await?;
    }
    let mut servers = tokio::task::JoinSet::new();
    if args.role != Role::Public {
        let l = tokio::net::TcpListener::bind(cfg.admin_listen).await?;
        tracing::info!("admin API on http://{}", cfg.admin_listen);
        let app = api::admin_router(state.clone());
        servers.spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await });
    }
    if args.role != Role::Admin {
        let l = tokio::net::TcpListener::bind(cfg.public_listen).await?;
        tracing::info!("public listener on http://{}", cfg.public_listen);
        let app = api::public_router(state.clone());
        servers.spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await });
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        Some(done) = servers.join_next() => done??,
    }
    Ok(())
}
