//! unbihex-panel: users, subscriptions and nodes for the Unbihex core (see PLAN.md and
//! docs/ARCHITECTURE.md). This crate is the composition root: it reads the settings, builds the
//! app from the infrastructure adapters and runs the two listeners — the admin one (API v1)
//! and the public one (subscriptions, client portal), so nothing of the admin side is
//! reachable from the internet.

mod config;
mod jobs;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use clap::{Parser, ValueEnum};
use panel_app::alerts::Alerts;
use panel_app::limiter::LoginLimiter;
use panel_app::ports::{AlertSink, Core, NodeConnector, Sender};
use panel_core_remote::HttpConnector;
use panel_app::{App, Settings};
use panel_kernel::Clock;
use panel_infra::{BcryptHasher, HttpSender, JwtTokens, OsRandom, Repos, SystemClock, X25519Keys};
use sqlx::SqlitePool;

/// Unix seconds now.
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The app on a database: SQLite repositories, bcrypt, HS256 tokens with `jwt_secret`, the
/// system clock and the OS random source, X25519 keys; 5 failed logins per 15 minutes.
pub async fn build(pool: &SqlitePool, jwt_secret: String, settings: Settings, core: Arc<dyn Core>, alerts: Vec<Arc<dyn AlertSink>>) -> anyhow::Result<Arc<App>> {
    let sender = Arc::new(HttpSender::new(settings.telegram_bot_token.clone())?);
    let connector = Arc::new(HttpConnector::new(panel_infra::node_identity(pool).await?));
    Ok(build_with(pool, jwt_secret, settings, Outside { core, alerts, clock: Arc::new(SystemClock), sender, connector }))
}

/// What the app talks to outside the database.
pub struct Outside {
    pub core: Arc<dyn Core>,
    pub alerts: Vec<Arc<dyn AlertSink>>,
    pub clock: Arc<dyn Clock>,
    pub sender: Arc<dyn Sender>,
    pub connector: Arc<dyn NodeConnector>,
}

/// [`build`] with the outside given (tests move time forward, catch messages, run nodes).
pub fn build_with(pool: &SqlitePool, jwt_secret: String, settings: Settings, o: Outside) -> Arc<App> {
    let Outside { core, alerts, clock, sender, connector } = o;
    let r = Repos::new(pool);
    Arc::new(App {
        admins: r.admins,
        sessions: r.sessions,
        plans: r.plans,
        users: r.users,
        audit: r.audit,
        inbounds: r.inbounds,
        hosts: r.hosts,
        outbox: r.outbox,
        core,
        keys: Arc::new(X25519Keys),
        access: r.access,
        usage: r.usage,
        webhooks: r.webhooks,
        deliveries: r.deliveries,
        sender,
        nodes: r.nodes,
        connector,
        fleet: Default::default(),
        legacy: r.legacy,
        metrics: r.metrics,
        prefs: r.settings,
        alerts: Alerts::new(alerts),
        hasher: Arc::new(BcryptHasher),
        tokens: Arc::new(JwtTokens::new(jwt_secret)),
        clock,
        random: Arc::new(OsRandom),
        limiter: LoginLimiter::new(5, 15 * 60),
        settings,
    })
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
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Brings a Marzban 0.8 database (SQLite) in and exits; the panel's database is the usual one.
    ImportMarzban {
        /// Path of Marzban's `db.sqlite3`.
        path: String,
    },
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
    let cfg = config::Config::from_env()?;
    let pool = panel_infra::open(&cfg.database_url).await?;
    let settings = Settings {
        access_minutes: cfg.access_minutes,
        refresh_days: cfg.refresh_days,
        telegram_bot_token: cfg.telegram_bot_token.clone(),
        local_core: cfg.local_core,
        ..Settings::default()
    };
    let core = Arc::new(panel_core_local::LocalCore::start().await?);
    let mut sinks: Vec<Arc<dyn AlertSink>> = Vec::new();
    if let Some(token) = &cfg.telegram_bot_token {
        sinks.push(Arc::new(panel_infra::TelegramAlerts::new(token.clone(), pool.clone())?));
    }
    let app = build(&pool, panel_infra::jwt_secret(&pool).await?, settings, core.clone(), sinks).await?;
    if let Some((user, pass)) = &cfg.owner {
        app.bootstrap_owner(user, pass).await.map_err(|e| anyhow::anyhow!("owner {user}: {}", e.message))?;
    }
    if let Some(Command::ImportMarzban { path }) = &args.command {
        let dump = panel_infra::read_marzban(path).await?;
        let report = app.import_marzban(&dump, None).await.map_err(|e| anyhow::anyhow!("{}", e.message))?;
        println!("imported: {} admins, {} plans, {} users", report.admins, report.plans, report.users);
        for (name, why) in &report.skipped {
            println!("skipped {name}: {why}");
        }
        core.shutdown().await;
        return Ok(());
    }
    // The core starts from the whole desired state; the jobs keep it there.
    if let Err(e) = app.sync_core().await {
        tracing::warn!("first core sync: {}", e.message);
    }
    let _jobs = jobs::start(app.clone());

    let mut servers = tokio::task::JoinSet::new();
    if args.role != Role::Public {
        let l = tokio::net::TcpListener::bind(cfg.admin_listen).await?;
        tracing::info!("admin API on http://{}", cfg.admin_listen);
        let router = panel_api::admin_router_with(app.clone(), cfg.marzban_compat);
        servers.spawn(async move { axum::serve(l, router.into_make_service_with_connect_info::<std::net::SocketAddr>()).await });
    }
    if args.role != Role::Admin {
        let l = tokio::net::TcpListener::bind(cfg.public_listen).await?;
        tracing::info!("public listener on http://{}", cfg.public_listen);
        let router = panel_api::public_router(app.clone(), cfg.public_rate_per_minute, cfg.public_trust_proxy);
        servers.spawn(async move { axum::serve(l, router.into_make_service_with_connect_info::<std::net::SocketAddr>()).await });
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        Some(done) = servers.join_next() => done??,
    }
    core.shutdown().await;
    Ok(())
}
