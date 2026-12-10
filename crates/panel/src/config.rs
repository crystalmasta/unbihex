//! Settings from the environment, with Marzban's variable names (its `config.py`).

use std::collections::HashMap;

/// Panel settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// `UVICORN_HOST`, `0.0.0.0` by default.
    pub host: String,
    /// `UVICORN_PORT`, 8000 by default.
    pub port: u16,
    /// sqlx URL from `SQLALCHEMY_DATABASE_URL` (`sqlite:///db.sqlite3` by default, as Marzban).
    pub database_url: String,
    /// `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`, 1440 by default; 0: admin tokens never expire.
    pub jwt_expire_minutes: i64,
    /// Sudo admins from the environment (`SUDO_USERNAME` / `SUDO_PASSWORD`): not in the database.
    pub sudoers: HashMap<String, String>,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Config {
    /// Reads the environment; unparsable numbers are an error, missing ones take the defaults.
    pub fn from_env() -> anyhow::Result<Config> {
        let port = var("UVICORN_PORT").map(|p| p.parse()).transpose()?.unwrap_or(8000);
        let jwt_expire_minutes = var("JWT_ACCESS_TOKEN_EXPIRE_MINUTES").map(|v| v.parse()).transpose()?.unwrap_or(1440);
        let url = var("SQLALCHEMY_DATABASE_URL").unwrap_or_else(|| "sqlite:///db.sqlite3".into());
        let mut sudoers = HashMap::new();
        if let (Some(u), Some(p)) = (var("SUDO_USERNAME"), var("SUDO_PASSWORD")) {
            sudoers.insert(u, p);
        }
        Ok(Config {
            host: var("UVICORN_HOST").unwrap_or_else(|| "0.0.0.0".into()),
            port,
            database_url: sqlx_url(&url)?,
            jwt_expire_minutes,
            sudoers,
        })
    }
}

/// SQLAlchemy's `sqlite:///relative.db` / `sqlite:////abs/path.db` as an sqlx URL that
/// creates the file when missing.
pub fn sqlx_url(url: &str) -> anyhow::Result<String> {
    let path = url
        .strip_prefix("sqlite:///")
        .ok_or_else(|| anyhow::anyhow!("only SQLite is supported for now: {url}"))?;
    Ok(format!("sqlite://{path}?mode=rwc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlalchemy_urls_become_sqlx_urls() {
        assert_eq!(sqlx_url("sqlite:///db.sqlite3").unwrap(), "sqlite://db.sqlite3?mode=rwc");
        assert_eq!(sqlx_url("sqlite:////var/lib/marzban/db.sqlite3").unwrap(), "sqlite:///var/lib/marzban/db.sqlite3?mode=rwc");
        assert!(sqlx_url("mysql+pymysql://u:p@h/db").is_err());
    }
}
