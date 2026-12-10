//! User queries.

use sqlx::SqlitePool;

use crate::models::user::{DbUser, UserFilter, UserSort};

/// Every column of `users`, in [`DbUser`]'s order.
pub const COLUMNS: &str = "id, username, owner_id, status, plan_id, data_limit, reset_strategy, expire_at, on_hold_duration, on_hold_until, device_limit, ip_limit, note, used_traffic, lifetime_traffic, traffic_reset_at, online_at, created_at, updated_at";

/// The user with this id.
pub async fn get(db: &SqlitePool, id: i64) -> sqlx::Result<Option<DbUser>> {
    todo!()
}

/// The user with this name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_username(db: &SqlitePool, username: &str) -> sqlx::Result<Option<DbUser>> {
    todo!()
}

/// Inserts every column of `u` but `id`, `RETURNING` the stored row. A taken name is sqlx's
/// unique violation error.
pub async fn insert(db: &SqlitePool, u: &DbUser) -> sqlx::Result<DbUser> {
    todo!()
}

/// Writes every column of `u` but `id` and `created_at` to row `u.id` (`updated_at` as it is
/// in `u`), `RETURNING` the stored row.
pub async fn update(db: &SqlitePool, u: &DbUser) -> sqlx::Result<DbUser> {
    todo!()
}

/// Deletes the user; true when a row was deleted.
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<bool> {
    todo!()
}

/// `ORDER BY` of a sort: `Id` → `id`, `IdDesc` → `id DESC`, `Username` → `username`,
/// `ExpireAt` → `expire_at IS NULL, expire_at, id` (never-expiring last), `UsedTraffic` →
/// `used_traffic, id`, `UsedTrafficDesc` → `used_traffic DESC, id`, `OnlineAtDesc` →
/// `online_at IS NULL, online_at DESC, id`.
pub fn order_by(sort: UserSort) -> &'static str {
    todo!()
}

/// A page of users matching `f`, with the total number of matches. One fixed `WHERE` for
/// both queries, every filter bound even when `None`:
/// `(?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3)
/// AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')`; the page adds
/// `ORDER BY {order_by(f.sort)} LIMIT ?5 OFFSET ?6`.
pub async fn list(db: &SqlitePool, f: &UserFilter, offset: i64, limit: i64) -> sqlx::Result<(Vec<DbUser>, i64)> {
    todo!()
}

/// What an admin's users take from its quota, other than user `except` (when `Some`):
/// `(number of users, sum of their Some data_limit, number with data_limit NULL)` from
/// `SELECT COUNT(*), COALESCE(SUM(data_limit), 0), COALESCE(SUM(data_limit IS NULL), 0) FROM users
/// WHERE owner_id = ? AND (? IS NULL OR id != ?)`.
pub async fn quota_usage(db: &SqlitePool, owner_id: i64, except: Option<i64>) -> sqlx::Result<(i64, i64, i64)> {
    todo!()
}
