//! User queries.

use sqlx::SqlitePool;

use crate::models::user::{DbUser, UserFilter, UserSort};

/// Every column of `users`, in [`DbUser`]'s order.
pub const COLUMNS: &str = "id, username, owner_id, status, plan_id, data_limit, reset_strategy, expire_at, on_hold_duration, on_hold_until, device_limit, ip_limit, note, used_traffic, lifetime_traffic, traffic_reset_at, online_at, created_at, updated_at";

/// The user with this id.
pub async fn get(db: &SqlitePool, id: i64) -> sqlx::Result<Option<DbUser>> {
    sqlx::query_as::<_, DbUser>(&format!("SELECT {COLUMNS} FROM users WHERE id = ?")).bind(id).fetch_optional(db).await
}

/// The user with this name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_username(db: &SqlitePool, username: &str) -> sqlx::Result<Option<DbUser>> {
    sqlx::query_as::<_, DbUser>(&format!("SELECT {COLUMNS} FROM users WHERE username COLLATE NOCASE = ?")).bind(username).fetch_optional(db).await
}

/// Inserts every column of `u` but `id`, `RETURNING` the stored row. A taken name is sqlx's
/// unique violation error.
pub async fn insert(db: &SqlitePool, u: &DbUser) -> sqlx::Result<DbUser> {
    sqlx::query_as::<_, DbUser>(&format!(
        "INSERT INTO users (username, owner_id, status, plan_id, data_limit, reset_strategy, expire_at, on_hold_duration,          on_hold_until, device_limit, ip_limit, note, used_traffic, lifetime_traffic, traffic_reset_at, online_at, created_at,          updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}"
    ))
    .bind(&u.username)
    .bind(u.owner_id)
    .bind(u.status)
    .bind(u.plan_id)
    .bind(u.data_limit)
    .bind(u.reset_strategy)
    .bind(u.expire_at)
    .bind(u.on_hold_duration)
    .bind(u.on_hold_until)
    .bind(u.device_limit)
    .bind(u.ip_limit)
    .bind(&u.note)
    .bind(u.used_traffic)
    .bind(u.lifetime_traffic)
    .bind(u.traffic_reset_at)
    .bind(u.online_at)
    .bind(u.created_at)
    .bind(u.updated_at)
    .fetch_one(db)
    .await
}

/// Writes every column of `u` but `id` and `created_at` to row `u.id` (`updated_at` as it is
/// in `u`), `RETURNING` the stored row.
pub async fn update(db: &SqlitePool, u: &DbUser) -> sqlx::Result<DbUser> {
    sqlx::query_as::<_, DbUser>(&format!(
        "UPDATE users SET username = ?, owner_id = ?, status = ?, plan_id = ?, data_limit = ?, reset_strategy = ?,          expire_at = ?, on_hold_duration = ?, on_hold_until = ?, device_limit = ?, ip_limit = ?, note = ?, used_traffic = ?,          lifetime_traffic = ?, traffic_reset_at = ?, online_at = ?, updated_at = ? WHERE id = ? RETURNING {COLUMNS}"
    ))
    .bind(&u.username)
    .bind(u.owner_id)
    .bind(u.status)
    .bind(u.plan_id)
    .bind(u.data_limit)
    .bind(u.reset_strategy)
    .bind(u.expire_at)
    .bind(u.on_hold_duration)
    .bind(u.on_hold_until)
    .bind(u.device_limit)
    .bind(u.ip_limit)
    .bind(&u.note)
    .bind(u.used_traffic)
    .bind(u.lifetime_traffic)
    .bind(u.traffic_reset_at)
    .bind(u.online_at)
    .bind(u.updated_at)
    .bind(u.id)
    .fetch_one(db)
    .await
}

/// Deletes the user; true when a row was deleted.
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<bool> {
    let result = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(db)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// `ORDER BY` of a sort: `Id` → `id`, `IdDesc` → `id DESC`, `Username` → `username`,
/// `ExpireAt` → `expire_at IS NULL, expire_at, id` (never-expiring last), `UsedTraffic` →
/// `used_traffic, id`, `UsedTrafficDesc` → `used_traffic DESC, id`, `OnlineAtDesc` →
/// `online_at IS NULL, online_at DESC, id`.
pub fn order_by(sort: UserSort) -> &'static str {
    match sort {
        UserSort::Id => "id",
        UserSort::IdDesc => "id DESC",
        UserSort::Username => "username",
        UserSort::ExpireAt => "expire_at IS NULL, expire_at, id",
        UserSort::UsedTraffic => "used_traffic, id",
        UserSort::UsedTrafficDesc => "used_traffic DESC, id",
        UserSort::OnlineAtDesc => "online_at IS NULL, online_at DESC, id",
    }
}

/// A page of users matching `f`, with the total number of matches. One fixed `WHERE` for
/// both queries, every filter bound even when `None`:
/// `(?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3)
/// AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')`; the page adds
/// `ORDER BY {order_by(f.sort)} LIMIT ?5 OFFSET ?6`.
pub async fn list(db: &SqlitePool, f: &UserFilter, offset: i64, limit: i64) -> sqlx::Result<(Vec<DbUser>, i64)> {
    let w = "(?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3) AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')";
    let query = format!("SELECT {COLUMNS} FROM users WHERE {w} ORDER BY {} LIMIT ?5 OFFSET ?6", order_by(f.sort));
    let users = sqlx::query_as::<_, DbUser>(&query)
        .bind(f.owner_id)
        .bind(f.status)
        .bind(f.plan_id)
        .bind(f.search.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(db)
        .await?;
    let count_query = format!("SELECT COUNT(*) FROM users WHERE {w}", w = w);
    let count = sqlx::query_scalar::<_, i64>(&count_query)
        .bind(f.owner_id)
        .bind(f.status)
        .bind(f.plan_id)
        .bind(f.search.as_deref())
        .fetch_one(db)
        .await?;
    Ok((users, count))
}

/// What an admin's users take from its quota, other than user `except` (when `Some`):
/// `(number of users, sum of their Some data_limit, number with data_limit NULL)` from
/// `SELECT COUNT(*), COALESCE(SUM(data_limit), 0), COALESCE(SUM(data_limit IS NULL), 0) FROM users
/// WHERE owner_id = ? AND (? IS NULL OR id != ?)`.
pub async fn quota_usage(db: &SqlitePool, owner_id: i64, except: Option<i64>) -> sqlx::Result<(i64, i64, i64)> {
    sqlx::query_as::<_, (i64, i64, i64)>(
        "SELECT COUNT(*), COALESCE(SUM(data_limit), 0), COALESCE(SUM(CASE WHEN data_limit IS NULL THEN 1 ELSE 0 END), 0) FROM users WHERE owner_id = ? AND (? IS NULL OR id != ?)",
    )
    .bind(owner_id)
    .bind(except)
    .bind(except)
    .fetch_one(db)
    .await
}
