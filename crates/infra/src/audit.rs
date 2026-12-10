//! The audit log on SQLite (written by `write_events`, read here).

use anyhow::Result;
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::{AuditEntry, AuditLog};
use panel_kernel::{AdminId, UnixTime};
use sqlx::SqlitePool;

use crate::write_events;

pub struct SqliteAudit(pub SqlitePool);

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    at: i64,
    admin_id: Option<i64>,
    admin_username: Option<String>,
    action: String,
    target: Option<String>,
    details: Option<String>,
    ip: Option<String>,
}

/// Row → `AuditEntry` (`details` parsed with `serde_json::from_str(&d).ok()`).
fn entry(r: Row) -> AuditEntry {
    todo!()
}

#[async_trait]
impl AuditLog for SqliteAudit {
    /// `write_events` in its own transaction.
    async fn record(&self, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `action` ending with `.*` is a prefix: bind `format!("{}.%", &a[..a.len() - 2])` as `?3`,
    /// otherwise bind it as `?2`. One filter for both queries:
    /// `(?1 IS NULL OR admin_id = ?1) AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR action LIKE ?3)`;
    /// the page: `SELECT id, at, admin_id, admin_username, action, target, details, ip FROM audit_log
    /// WHERE {filter} ORDER BY id DESC LIMIT ?4 OFFSET ?5`; the total: `SELECT COUNT(*) FROM audit_log WHERE {filter}`.
    async fn list(&self, offset: i64, limit: i64, admin: Option<AdminId>, action: Option<&str>) -> Result<(Vec<AuditEntry>, i64)> {
        todo!()
    }
}
