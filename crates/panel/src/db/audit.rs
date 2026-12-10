//! The audit log.

use sqlx::SqlitePool;

use crate::models::audit::{AuditEntry, NewAudit};

/// Every column of `audit_log`, in [`AuditEntry`]'s order.
pub const COLUMNS: &str = "id, at, admin_id, admin_username, action, target, details, ip";

/// Appends `e` at time `now` (`details` stored as JSON text, `None` as NULL).
pub async fn record(db: &SqlitePool, e: &NewAudit, now: i64) -> sqlx::Result<()> {
    todo!()
}

/// Entries newest first (`ORDER BY id DESC`), filtered by `admin_id` and `action` when
/// `Some` (`action` exact or, ending with `.*`, a prefix: `admin.*` matches `admin.create`),
/// `LIMIT ? OFFSET ?`; with the total count of matches.
pub async fn list(db: &SqlitePool, offset: i64, limit: i64, admin_id: Option<i64>, action: Option<&str>) -> sqlx::Result<(Vec<AuditEntry>, i64)> {
    todo!()
}
