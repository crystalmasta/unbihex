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
        })
    }

    /// Settings for tests: an in-memory database is opened separately.
    #[cfg(test)]
    pub fn test() -> Config {
        Config {
            admin_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            database_url: String::new(),
            access_minutes: 15,
            refresh_days: 30,
            owner: None,
        }
    }
}
