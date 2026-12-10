//! SQLite (WAL) with the panel's schema (`migrations/`), queries by area.

pub mod admins;
pub mod audit;
pub mod credentials;
pub mod plans;
pub mod sessions;
pub mod settings;
pub mod user_plans;
pub mod users;

use std::str::FromStr;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// Opens (creating when missing) and migrates the database.
pub async fn open(url: &str) -> anyhow::Result<SqlitePool> {
    let opts = SqliteConnectOptions::from_str(url)?
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(8).connect_with(opts).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// A fresh in-memory database for tests, shared by the pool's connections.
#[cfg(test)]
pub async fn test_pool() -> SqlitePool {
    let url = format!("sqlite:file:test{}?mode=memory&cache=shared", rand::random::<u64>());
    let opts = SqliteConnectOptions::from_str(&url).unwrap().foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(4).connect_with(opts).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    pool
}
