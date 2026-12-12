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
    /// Admins, from the server's shell (passwords from ADMIN_PASSWORD or asked for).
    Admin {
        #[command(subcommand)]
        cmd: AdminCmd,
    },
    /// Prints a user's subscription links.
    UserLinks { username: String },
    /// A consistent copy of the database into a new file (safe while the panel runs).
    Backup { path: std::path::PathBuf },
}

#[derive(clap::Subcommand)]
enum AdminCmd {
    /// A new admin (a reseller; `--owner` for an owner).
    Create {
        username: String,
        #[arg(long)]
        owner: bool,
    },
    /// A new password; the admin's sessions end.
    Passwd { username: String },
    /// Two-factor login off (a lost phone).
    Reset2fa { username: String },
    Disable { username: String },
    Enable { username: String },
    List,
}

/// The core of the command line: there is none, and nothing asks it anything.
struct NoCore;

#[async_trait::async_trait]
impl Core for NoCore {
    async fn set_inbounds(&self, _: &[panel_network::InboundSpec]) -> anyhow::Result<()> {
        Ok(())
    }
    async fn set_users(&self, _: &[panel_app::ports::CoreUser]) -> anyhow::Result<()> {
        Ok(())
    }
    async fn upsert_user(&self, _: &panel_app::ports::CoreUser) -> anyhow::Result<()> {
        Ok(())
    }
    async fn remove_user(&self, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    async fn take_traffic(&self) -> anyhow::Result<panel_app::ports::CoreTraffic> {
        Ok(Default::default())
    }
    async fn online(&self) -> anyhow::Result<Vec<panel_app::ports::CoreOnline>> {
        Ok(Vec::new())
    }
}

/// `ADMIN_PASSWORD`, or asked for on the terminal without echo.
fn password() -> anyhow::Result<String> {
    if let Ok(p) = std::env::var("ADMIN_PASSWORD") {
        return Ok(p);
    }
    let p = rpassword::prompt_password("Password: ")?;
    let again = rpassword::prompt_password("Again: ")?;
    if p != again {
        anyhow::bail!("the passwords differ");
    }
    Ok(p)
}

/// Runs a command of the command line; the core is not used.
async fn run_command(app: &App, pool: &SqlitePool, cmd: &Command) -> anyhow::Result<()> {
    let e = |e: panel_app::AppError| anyhow::anyhow!("{}", e.message);
    match cmd {
        Command::ImportMarzban { path } => {
            let dump = panel_infra::read_marzban(path).await?;
            let report = app.import_marzban(&dump, None).await.map_err(e)?;
            println!("imported: {} admins, {} plans, {} users", report.admins, report.plans, report.users);
            for (name, why) in &report.skipped {
                println!("skipped {name}: {why}");
            }
            for note in &report.notes {
                println!("note: {note}");
            }
        }
        Command::Admin { cmd } => match cmd {
            AdminCmd::Create { username, owner } => {
                app.cli_create_admin(username, &password()?, *owner).await.map_err(e)?;
                println!("admin {username} created");
            }
            AdminCmd::Passwd { username } => {
                app.cli_set_password(username, &password()?).await.map_err(e)?;
                println!("password of {username} changed, its sessions ended");
            }
            AdminCmd::Reset2fa { username } => {
                let was = app.cli_reset_totp(username).await.map_err(e)?;
                println!("{}", if was { "two-factor login is off" } else { "two-factor login was off already" });
            }
            AdminCmd::Disable { username } => {
                app.cli_set_disabled(username, true).await.map_err(e)?;
                println!("{username} disabled");
            }
            AdminCmd::Enable { username } => {
                app.cli_set_disabled(username, false).await.map_err(e)?;
                println!("{username} enabled");
            }
            AdminCmd::List => {
                for a in app.cli_admins().await.map_err(e)? {
                    let s = a.state();
                    println!("{}\t{}\t{}{}", s.username, s.role.as_str(), if s.disabled { "disabled" } else { "active" }, if s.totp_enabled { "\t2fa" } else { "" });
                }
            }
        },
        Command::UserLinks { username } => {
            for l in app.cli_user_links(username).await.map_err(e)? {
                println!("{l}");
            }
        }
        Command::Backup { path } => {
            panel_infra::backup_to(pool, path).await?;
            println!("backup written to {}", path.display());
        }
    }
    Ok(())
}

/// Automatic backups into `dir` every `hours`, keeping the newest `keep`.
async fn backups(pool: SqlitePool, dir: std::path::PathBuf, hours: u64, keep: usize, alerts: Arc<App>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(hours.max(1) * 3600));
    loop {
        tick.tick().await;
        let r = async {
            std::fs::create_dir_all(&dir)?;
            let name = chrono::Utc::now().format("panel-%Y%m%d-%H%M%S.sqlite3").to_string();
            panel_infra::backup_to(&pool, &dir.join(&name)).await?;
            let removed = panel_infra::prune_backups(&dir, keep)?;
            tracing::info!(file = name, removed, "backup done");
            anyhow::Ok(())
        }
        .await;
        match r {
            Ok(()) => {
                alerts.alerts.clear("backup", "Backups work again").await;
            }
            Err(err) => {
                alerts.alerts.raise("backup", &format!("Backup failed: {err:#}")).await;
            }
        }
    }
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
        metrics_token: cfg.metrics_token.clone(),
        ..Settings::default()
    };
    let mut sinks: Vec<Arc<dyn AlertSink>> = Vec::new();
    if let Some(token) = &cfg.telegram_bot_token {
        sinks.push(Arc::new(panel_infra::TelegramAlerts::new(token.clone(), pool.clone())?));
    }
    if let Some(cmd) = &args.command {
        // The command line changes the database only: no core, no listeners. A running panel
        // takes the changes from the outbox.
        let app = build(&pool, panel_infra::jwt_secret(&pool).await?, settings, Arc::new(NoCore), sinks).await?;
        if let Some((user, pass)) = &cfg.owner {
            app.bootstrap_owner(user, pass).await.map_err(|e| anyhow::anyhow!("owner {user}: {}", e.message))?;
        }
        return run_command(&app, &pool, cmd).await;
    }
    let core = Arc::new(panel_core_local::LocalCore::start().await?);
    let app = build(&pool, panel_infra::jwt_secret(&pool).await?, settings, core.clone(), sinks).await?;
    if let Some((user, pass)) = &cfg.owner {
        app.bootstrap_owner(user, pass).await.map_err(|e| anyhow::anyhow!("owner {user}: {}", e.message))?;
    }
    if let Some(dir) = cfg.backup_dir.clone() {
        tokio::spawn(backups(pool.clone(), dir, cfg.backup_every_hours, cfg.backup_keep, app.clone()));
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
