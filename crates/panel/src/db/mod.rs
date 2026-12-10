//! The database: SQLite with Marzban's schema (`migrations/`), and the queries by area.

pub mod admins;

use sqlx::SqlitePool;
use sqlx::sqlite::SqlitePoolOptions;

/// Opens (creating when missing) and migrates the database.
pub async fn open(url: &str) -> anyhow::Result<SqlitePool> {
    let pool = SqlitePoolOptions::new().max_connections(8).connect(url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// The JWT key from table `jwt`; the first start makes one (32 random bytes, hex), as Marzban.
pub async fn jwt_secret(db: &SqlitePool) -> anyhow::Result<String> {
    if let Some((key,)) = sqlx::query_as::<_, (String,)>("SELECT secret_key FROM jwt LIMIT 1").fetch_optional(db).await? {
        return Ok(key);
    }
    let key: String = (0..32).map(|_| format!("{:02x}", rand::random::<u8>())).collect();
    sqlx::query("INSERT INTO jwt (secret_key) VALUES (?)").bind(&key).execute(db).await?;
    Ok(key)
}

/// A fresh in-memory database for tests.
#[cfg(test)]
pub async fn test_pool() -> SqlitePool {
    // One shared in-memory database per test, seen by every connection of the pool.
    open(&format!("sqlite:file:test{}?mode=memory&cache=shared", rand::random::<u64>())).await.unwrap()
}
