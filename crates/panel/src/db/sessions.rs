//! Session queries.

use sqlx::SqlitePool;

use crate::models::session::DbSession;

/// Every column of `sessions`, in [`DbSession`]'s order.
pub const COLUMNS: &str = "id, admin_id, refresh_hash, created_at, last_used_at, expires_at, revoked_at, ip, user_agent";

/// Inserts `s` as it is.
pub async fn insert(db: &SqlitePool, s: &DbSession) -> sqlx::Result<()> {
    sqlx::query(&format!("INSERT INTO sessions ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", COLUMNS))
        .bind(&s.id)
        .bind(s.admin_id)
        .bind(&s.refresh_hash)
        .bind(s.created_at)
        .bind(s.last_used_at)
        .bind(s.expires_at)
        .bind(s.revoked_at)
        .bind(&s.ip)
        .bind(&s.user_agent)
        .execute(db)
        .await?;
    Ok(())
}

/// The session with this id.
pub async fn get(db: &SqlitePool, id: &str) -> sqlx::Result<Option<DbSession>> {
    sqlx::query_as::<_, DbSession>(&format!("SELECT {COLUMNS} FROM sessions WHERE id = ?"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Refresh rotation: sets `refresh_hash = new_hash`, `last_used_at = now`,
/// `expires_at = expires_at` for session `id`, only while it is not revoked
/// (`WHERE id = ? AND revoked_at IS NULL`); true when a row changed.
pub async fn rotate(db: &SqlitePool, id: &str, new_hash: &str, now: i64, expires_at: i64) -> sqlx::Result<bool> {
    let rows_affected = sqlx::query("UPDATE sessions SET refresh_hash = ?, last_used_at = ?, expires_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(new_hash)
        .bind(now)
        .bind(expires_at)
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(rows_affected > 0)
}

/// Revokes session `id` of admin `admin_id` (`revoked_at = now` where still NULL); true when
/// a row changed.
pub async fn revoke(db: &SqlitePool, admin_id: i64, id: &str, now: i64) -> sqlx::Result<bool> {
    let rows_affected = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND id = ? AND revoked_at IS NULL")
        .bind(now)
        .bind(admin_id)
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(rows_affected > 0)
}

/// Revokes every not yet revoked session of the admin except `keep` (when `Some`); returns
/// how many were revoked.
pub async fn revoke_all(db: &SqlitePool, admin_id: i64, keep: Option<&str>, now: i64) -> sqlx::Result<u64> {
    let keep_id = keep.unwrap_or("");
    let rows_affected = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL AND id != ?")
        .bind(now)
        .bind(admin_id)
        .bind(keep_id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(rows_affected)
}

/// The admin's sessions that are neither revoked nor expired (`expires_at > now`), newest
/// `last_used_at` first.
pub async fn list_active(db: &SqlitePool, admin_id: i64, now: i64) -> sqlx::Result<Vec<DbSession>> {
    sqlx::query_as::<_, DbSession>(&format!("SELECT {COLUMNS} FROM sessions WHERE admin_id = ? AND expires_at > ? AND revoked_at IS NULL ORDER BY last_used_at DESC"))
        .bind(admin_id)
        .bind(now)
        .fetch_all(db)
        .await
}
