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
    sqlx::query_as::<_, DbAdmin>(&format!("SELECT {COLUMNS} FROM admins WHERE id = ?")).bind(id).fetch_optional(db).await
}

/// The admin with this user name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_username(db: &SqlitePool, username: &str) -> sqlx::Result<Option<DbAdmin>> {
    sqlx::query_as::<_, DbAdmin>(&format!("SELECT {COLUMNS} FROM admins WHERE username COLLATE NOCASE = ?")).bind(username).fetch_optional(db).await
}

/// Inserts an admin with `created_at = updated_at = password_changed_at = now`,
/// `disabled = 0`, no TOTP; returns the new row. A taken user name is sqlx's unique
/// violation error.
pub async fn insert(db: &SqlitePool, new: &NewAdmin<'_>, now: i64) -> sqlx::Result<DbAdmin> {
    sqlx::query_as::<_, DbAdmin>(&format!(
        "INSERT INTO admins (username, password_hash, role, disabled, totp_enabled, max_users, max_traffic, telegram_id, created_at, updated_at, password_changed_at)          VALUES (?, ?, ?, 0, 0, ?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}"
    ))
    .bind(new.username)
    .bind(new.password_hash)
    .bind(new.role)
    .bind(new.max_users)
    .bind(new.max_traffic)
    .bind(new.telegram_id)
    .bind(now)
    .bind(now)
    .bind(now)
    .fetch_one(db)
    .await
}

/// Writes every editable column of `a` (`role, disabled, max_users, max_traffic,
/// telegram_id`) and `updated_at = now` for row `a.id`; returns the stored row.
pub async fn update(db: &SqlitePool, a: &DbAdmin, now: i64) -> sqlx::Result<DbAdmin> {
    sqlx::query_as::<_, DbAdmin>(&format!(
        "UPDATE admins SET role = ?, disabled = ?, max_users = ?, max_traffic = ?, telegram_id = ?, updated_at = ? WHERE id = ? RETURNING {COLUMNS}"
    ))
    .bind(a.role)
    .bind(a.disabled)
    .bind(a.max_users)
    .bind(a.max_traffic)
    .bind(a.telegram_id)
    .bind(now)
    .bind(a.id)
    .fetch_one(db)
    .await
}

/// Sets `password_hash`, and `password_changed_at = updated_at = now`.
pub async fn set_password(db: &SqlitePool, id: i64, password_hash: &str, now: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE admins SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?")
        .bind(password_hash)
        .bind(now)
        .bind(now)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Sets `totp_secret` and `totp_enabled` (and `updated_at = now`).
pub async fn set_totp(db: &SqlitePool, id: i64, secret: Option<&str>, enabled: bool, now: i64) -> sqlx::Result<()> {
    sqlx::query("UPDATE admins SET totp_secret = ?, totp_enabled = ?, updated_at = ? WHERE id = ?")
        .bind(secret)
        .bind(enabled)
        .bind(now)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Deletes the admin (its sessions go by `ON DELETE CASCADE`).
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM admins WHERE id = ?")
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Owners that are not disabled.
pub async fn count_active_owners(db: &SqlitePool) -> sqlx::Result<i64> {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM admins WHERE role = 'owner' AND disabled = 0")
        .fetch_one(db)
        .await
}

/// Admins ordered by id, `search` a case-insensitive substring of the user name
/// (`username LIKE '%' || ? || '%'`), `LIMIT ? OFFSET ?`; with the total count of matches
/// (a second `SELECT COUNT(*)` with the same filter).
pub async fn list(db: &SqlitePool, offset: i64, limit: i64, search: Option<&str>) -> sqlx::Result<(Vec<DbAdmin>, i64)> {
    let search = search.unwrap_or("");
    let rows = sqlx::query_as::<_, DbAdmin>(&format!(
        "SELECT {COLUMNS} FROM admins WHERE username LIKE '%' || ? || '%' ORDER BY id LIMIT ? OFFSET ?"
    ))
    .bind(search)
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await?;
    let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM admins WHERE username LIKE '%' || ? || '%'")
        .bind(search)
        .fetch_one(db)
        .await?;
    Ok((rows, total))
}
