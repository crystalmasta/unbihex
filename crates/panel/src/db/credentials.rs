//! Protocol credentials of users.

use sqlx::SqlitePool;

use crate::models::user::{Credential, Protocol};

/// The user's credentials ordered by protocol name.
pub async fn list(db: &SqlitePool, user_id: i64) -> sqlx::Result<Vec<Credential>> {
    todo!()
}

/// Replaces every credential of the user with `items` (`DELETE ... WHERE user_id = ?`, then
/// one `INSERT` per item with `created_at = now`).
pub async fn replace(db: &SqlitePool, user_id: i64, items: &[(Protocol, String)], now: i64) -> sqlx::Result<()> {
    todo!()
}
