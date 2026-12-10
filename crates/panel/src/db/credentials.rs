//! Protocol credentials of users.

use sqlx::SqlitePool;

use crate::models::user::{Credential, Protocol};

/// The user's credentials ordered by protocol name.
pub async fn list(db: &SqlitePool, user_id: i64) -> sqlx::Result<Vec<Credential>> {
    sqlx::query_as::<_, Credential>("SELECT user_id, protocol, secret, created_at FROM user_credentials WHERE user_id = ? ORDER BY protocol")
        .bind(user_id)
        .fetch_all(db)
        .await
}

/// Replaces every credential of the user with `items` (`DELETE ... WHERE user_id = ?`, then
/// one `INSERT` per item with `created_at = now`).
pub async fn replace(db: &SqlitePool, user_id: i64, items: &[(Protocol, String)], now: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM user_credentials WHERE user_id = ?")
        .bind(user_id)
        .execute(db)
        .await?;

    for (protocol, secret) in items {
        sqlx::query("INSERT INTO user_credentials (user_id, protocol, secret, created_at) VALUES (?, ?, ?, ?)")
            .bind(user_id)
            .bind(protocol)
            .bind(secret)
            .bind(now)
            .execute(db)
            .await?;
    }

    Ok(())
}
