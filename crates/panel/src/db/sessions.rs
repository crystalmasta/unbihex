//! Session queries.

use sqlx::SqlitePool;

use crate::models::session::DbSession;

/// Every column of `sessions`, in [`DbSession`]'s order.
pub const COLUMNS: &str = "id, admin_id, refresh_hash, created_at, last_used_at, expires_at, revoked_at, ip, user_agent";

/// Inserts `s` as it is.
pub async fn insert(db: &SqlitePool, s: &DbSession) -> sqlx::Result<()> {
    todo!()
}

/// The session with this id.
pub async fn get(db: &SqlitePool, id: &str) -> sqlx::Result<Option<DbSession>> {
    todo!()
}

/// Refresh rotation: sets `refresh_hash = new_hash`, `last_used_at = now`,
/// `expires_at = expires_at` for session `id`, only while it is not revoked
/// (`WHERE id = ? AND revoked_at IS NULL`); true when a row changed.
pub async fn rotate(db: &SqlitePool, id: &str, new_hash: &str, now: i64, expires_at: i64) -> sqlx::Result<bool> {
    todo!()
}

/// Revokes session `id` of admin `admin_id` (`revoked_at = now` where still NULL); true when
/// a row changed.
pub async fn revoke(db: &SqlitePool, admin_id: i64, id: &str, now: i64) -> sqlx::Result<bool> {
    todo!()
}

/// Revokes every not yet revoked session of the admin except `keep` (when `Some`); returns
/// how many were revoked.
pub async fn revoke_all(db: &SqlitePool, admin_id: i64, keep: Option<&str>, now: i64) -> sqlx::Result<u64> {
    todo!()
}

/// The admin's sessions that are neither revoked nor expired (`expires_at > now`), newest
/// `last_used_at` first.
pub async fn list_active(db: &SqlitePool, admin_id: i64, now: i64) -> sqlx::Result<Vec<DbSession>> {
    todo!()
}
