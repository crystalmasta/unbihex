//! Admin queries (Marzban `app/db/crud.py`: get_admin … reset_admin_usage).

use chrono::NaiveDateTime;
use sqlx::SqlitePool;

use crate::models::admin::{AdminCreate, AdminModify, DbAdmin};

/// Every column of `admins`, in [`DbAdmin`]'s order.
const COLUMNS: &str = "id, username, hashed_password, created_at, is_sudo, password_reset_at, telegram_id, discord_webhook, users_usage";

/// The admin with this username (exact match), if any.
pub async fn get_admin(db: &SqlitePool, username: &str) -> sqlx::Result<Option<DbAdmin>> {
    todo!()
}

/// Inserts an admin: `hashed_password` is given already hashed, `created_at` = `now`,
/// `users_usage` 0, a `telegram_id` of 0 and an empty `discord_webhook` are stored as NULL.
/// A taken username is the database's unique-constraint error. Returns the new row.
pub async fn create_admin(db: &SqlitePool, new: &AdminCreate, hashed_password: &str, now: NaiveDateTime) -> sqlx::Result<DbAdmin> {
    todo!()
}

/// Marzban `update_admin`: `is_sudo` is set only when `modified.is_sudo` is true; when
/// `new_hash` is `Some` and differs from the stored hash it replaces it and
/// `password_reset_at` becomes `now`; `telegram_id` and `discord_webhook` change only when
/// given and not 0 / empty. Returns the updated row.
pub async fn update_admin(db: &SqlitePool, admin: &DbAdmin, modified: &AdminModify, new_hash: Option<&str>, now: NaiveDateTime) -> sqlx::Result<DbAdmin> {
    todo!()
}

/// Deletes the admin row by id.
pub async fn remove_admin(db: &SqlitePool, id: i64) -> sqlx::Result<()> {
    todo!()
}

/// Admins ordered by id; `username` filters by a case-insensitive substring
/// (`LIKE '%x%'`); `offset` and `limit` apply only when `Some` and greater than 0.
pub async fn get_admins(db: &SqlitePool, offset: Option<i64>, limit: Option<i64>, username: Option<&str>) -> sqlx::Result<Vec<DbAdmin>> {
    todo!()
}

/// Marzban `reset_admin_usage`: with `users_usage` 0 nothing changes; otherwise a row
/// `(admin_id, used_traffic_at_reset = users_usage, reset_at = now)` goes into
/// `admin_usage_logs` and `users_usage` becomes 0, in one transaction. Returns the row.
pub async fn reset_admin_usage(db: &SqlitePool, admin: &DbAdmin, now: NaiveDateTime) -> sqlx::Result<DbAdmin> {
    todo!()
}
