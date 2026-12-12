//! Settings from the environment.

use std::net::SocketAddr;

/// Panel settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// `ADMIN_LISTEN`, `127.0.0.1:8000` by default: API v1 and the admin UI.
    pub admin_listen: SocketAddr,
    /// `PUBLIC_LISTEN`, `0.0.0.0:8080` by default: subscriptions and the client portal.
    pub public_listen: SocketAddr,
    /// sqlx URL of `DATABASE_PATH` (`panel.sqlite3` by default), created when missing.
    pub database_url: String,
    /// `ACCESS_TOKEN_MINUTES`, 15 by default.
    pub access_minutes: i64,
    /// `REFRESH_TOKEN_DAYS`, 30 by default.
    pub refresh_days: i64,
    /// `OWNER_USERNAME` / `OWNER_PASSWORD`: the first owner, made at start when there is none.
    pub owner: Option<(String, String)>,
    /// `TELEGRAM_BOT_TOKEN`: alarms go to owners with a `telegram_id` through this bot; users
    /// log into the portal with Telegram through it.
    pub telegram_bot_token: Option<String>,
    /// `PUBLIC_RATE_PER_MINUTE`, 120 by default: requests per client address on the public listener.
    pub public_rate_per_minute: u32,
    /// `PUBLIC_TRUST_PROXY=true` behind a reverse proxy: its `X-Forwarded-For` names the client.
    pub public_trust_proxy: bool,
    /// `PANEL_LOCAL_CORE=false` when only nodes run the core; `true` by default.
    pub local_core: bool,
    /// `MARZBAN_COMPAT_API=true`: the Marzban API under `/api` on the admin listener.
    pub marzban_compat: bool,
    /// `METRICS_TOKEN`: `/metrics` asks for it as a bearer token; unset: no token.
    pub metrics_token: Option<String>,
    /// `BACKUP_DIR`: automatic backups go there (`panel-YYYYMMDD-HHMMSS.sqlite3`); unset: none.
    pub backup_dir: Option<std::path::PathBuf>,
    /// `BACKUP_EVERY_HOURS`, 24 by default.
    pub backup_every_hours: u64,
    /// `BACKUP_KEEP`, the newest 7 by default.
    pub backup_keep: usize,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn parsed<T: std::str::FromStr>(name: &str, default: T) -> anyhow::Result<T>
where
    T::Err: std::fmt::Display,
{
    match var(name) {
        Some(v) => v.parse().map_err(|e| anyhow::anyhow!("{name}={v}: {e}")),
        None => Ok(default),
    }
}

impl Config {
    /// Reads the environment; a value that does not parse is an error.
    pub fn from_env() -> anyhow::Result<Config> {
        let path = var("DATABASE_PATH").unwrap_or_else(|| "panel.sqlite3".into());
        Ok(Config {
            admin_listen: parsed("ADMIN_LISTEN", SocketAddr::from(([127, 0, 0, 1], 8000)))?,
            public_listen: parsed("PUBLIC_LISTEN", SocketAddr::from(([0, 0, 0, 0], 8080)))?,
            database_url: format!("sqlite://{path}?mode=rwc"),
            access_minutes: parsed("ACCESS_TOKEN_MINUTES", 15)?,
            refresh_days: parsed("REFRESH_TOKEN_DAYS", 30)?,
            owner: var("OWNER_USERNAME").zip(var("OWNER_PASSWORD")),
            telegram_bot_token: var("TELEGRAM_BOT_TOKEN"),
            public_rate_per_minute: parsed("PUBLIC_RATE_PER_MINUTE", 120)?,
            public_trust_proxy: parsed("PUBLIC_TRUST_PROXY", false)?,
            local_core: parsed("PANEL_LOCAL_CORE", true)?,
            marzban_compat: parsed("MARZBAN_COMPAT_API", false)?,
            metrics_token: var("METRICS_TOKEN"),
            backup_dir: var("BACKUP_DIR").map(std::path::PathBuf::from),
            backup_every_hours: parsed("BACKUP_EVERY_HOURS", 24)?,
            backup_keep: parsed("BACKUP_KEEP", 7)?,
        })
    }
}
