//! The audit log.

use sqlx::SqlitePool;

use crate::models::audit::{AuditEntry, NewAudit};

/// Every column of `audit_log`, in [`AuditEntry`]'s order.
pub const COLUMNS: &str = "id, at, admin_id, admin_username, action, target, details, ip";

/// Appends `e` at time `now` (`details` stored as JSON text, `None` as NULL).
pub async fn record(db: &SqlitePool, e: &NewAudit, now: i64) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO audit_log (at, admin_id, admin_username, action, target, details, ip) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(now)
        .bind(e.admin_id)
        .bind(&e.admin_username)
        .bind(&e.action)
        .bind(&e.target)
        .bind(e.details.as_ref().map(|d| d.to_string()))
        .bind(&e.ip)
        .execute(db)
        .await?;
    Ok(())
}

/// Entries newest first (`ORDER BY id DESC`), filtered by `admin_id` and `action` when
/// `Some` (`action` exact or, ending with `.*`, a prefix: `admin.*` matches `admin.create`),
/// `LIMIT ? OFFSET ?`; with the total count of matches.
pub async fn list(db: &SqlitePool, offset: i64, limit: i64, admin_id: Option<i64>, action: Option<&str>) -> sqlx::Result<(Vec<AuditEntry>, i64)> {
    let (exact, prefix) = match action {
        Some(a) if a.ends_with(".*") => (None, Some(format!("{}.%", &a[..a.len() - 2]))),
        Some(a) => (Some(a), None),
        None => (None, None),
    };
    const FILTER: &str = "(?1 IS NULL OR admin_id = ?1) AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR action LIKE ?3)";
    let items = sqlx::query_as::<_, AuditEntry>(&format!(
        "SELECT {COLUMNS} FROM audit_log WHERE {FILTER} ORDER BY id DESC LIMIT ?4 OFFSET ?5"
    ))
    .bind(admin_id)
    .bind(exact)
    .bind(prefix.as_deref())
    .bind(limit)
    .bind(offset)
    .fetch_all(db)
    .await?;
    let total = sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM audit_log WHERE {FILTER}"))
        .bind(admin_id)
        .bind(exact)
        .bind(prefix.as_deref())
        .fetch_one(db)
        .await?;
    Ok((items, total))
}
