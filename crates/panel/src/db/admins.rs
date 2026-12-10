//! Admin queries.

use sqlx::SqlitePool;

use crate::models::admin::{DbAdmin, Role};

/// Every column of `admins`, in [`DbAdmin`]'s order.
pub const COLUMNS: &str = "id, username, password_hash, role, disabled, totp_secret, totp_enabled, max_users, max_traffic, telegram_id, created_at, updated_at, password_changed_at";

/// A new admin row.
#[derive(Clone, Debug)]
pub struct NewAdmin<'a> {
    pub username: &'a str,
    pub password_hash: &'a str,
    pub role: Role,
    pub max_users: Option<i64>,
    pub max_traffic: Option<i64>,
    pub telegram_id: Option<i64>,
}

/// The admin with this id.
pub async fn get(db: &SqlitePool, id: i64) -> sqlx::Result<Option<DbAdmin>> {
    todo!()
}

/// The admin with this user name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_username(db: &SqlitePool, username: &str) -> sqlx::Result<Option<DbAdmin>> {
    todo!()
}

/// Inserts an admin with `created_at = updated_at = password_changed_at = now`,
/// `disabled = 0`, no TOTP; returns the new row. A taken user name is sqlx's unique
/// violation error.
pub async fn insert(db: &SqlitePool, new: &NewAdmin<'_>, now: i64) -> sqlx::Result<DbAdmin> {
    todo!()
}

/// Writes every editable column of `a` (`role, disabled, max_users, max_traffic,
/// telegram_id`) and `updated_at = now` for row `a.id`; returns the stored row.
pub async fn update(db: &SqlitePool, a: &DbAdmin, now: i64) -> sqlx::Result<DbAdmin> {
    todo!()
}

/// Sets `password_hash`, and `password_changed_at = updated_at = now`.
pub async fn set_password(db: &SqlitePool, id: i64, password_hash: &str, now: i64) -> sqlx::Result<()> {
    todo!()
}

/// Sets `totp_secret` and `totp_enabled` (and `updated_at = now`).
pub async fn set_totp(db: &SqlitePool, id: i64, secret: Option<&str>, enabled: bool, now: i64) -> sqlx::Result<()> {
    todo!()
}

/// Deletes the admin (its sessions go by `ON DELETE CASCADE`).
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<()> {
    todo!()
}

/// Owners that are not disabled.
pub async fn count_active_owners(db: &SqlitePool) -> sqlx::Result<i64> {
    todo!()
}

/// Admins ordered by id, `search` a case-insensitive substring of the user name
/// (`username LIKE '%' || ? || '%'`), `LIMIT ? OFFSET ?`; with the total count of matches
/// (a second `SELECT COUNT(*)` with the same filter).
pub async fn list(db: &SqlitePool, offset: i64, limit: i64, search: Option<&str>) -> sqlx::Result<(Vec<DbAdmin>, i64)> {
    todo!()
}
