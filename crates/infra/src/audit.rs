//! The audit log on SQLite (written by `write_events`, read here).

use anyhow::{Context, Result};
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
    AuditEntry {
        id: r.id,
        at: UnixTime(r.at),
        admin_id: r.admin_id.map(AdminId),
        admin_username: r.admin_username,
        action: r.action,
        target: r.target,
        details: r.details.and_then(|d| serde_json::from_str(&d).ok()),
        ip: r.ip,
    }
}

#[async_trait]
impl AuditLog for SqliteAudit {
    /// `write_events` in its own transaction.
    async fn record(&self, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `action` ending with `.*` is a prefix: bind `format!("{}.%", &a[..a.len() - 2])` as `?3`,
    /// otherwise bind it as `?2`. One filter for both queries:
    /// `(?1 IS NULL OR admin_id = ?1) AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR action LIKE ?3)`;
    /// the page: `SELECT id, at, admin_id, admin_username, action, target, details, ip FROM audit_log
    /// WHERE {filter} ORDER BY id DESC LIMIT ?4 OFFSET ?5`; the total: `SELECT COUNT(*) FROM audit_log WHERE {filter}`.
    async fn list(&self, offset: i64, limit: i64, admin: Option<AdminId>, action: Option<&str>) -> Result<(Vec<AuditEntry>, i64)> {
        let (exact, prefix) = match action {
            Some(a) if a.ends_with(".*") => (None, Some(format!("{}.%", &a[..a.len() - 2]))),
            Some(a) => (Some(a), None),
            None => (None, None),
        };
        const FILTER: &str = "(?1 IS NULL OR admin_id = ?1) AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR action LIKE ?3)";
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT id, at, admin_id, admin_username, action, target, details, ip FROM audit_log WHERE {FILTER} ORDER BY id DESC LIMIT ?4 OFFSET ?5"
        ))
        .bind(admin.map(|a| a.0))
        .bind(exact)
        .bind(prefix.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.0)
        .await?;
        let total: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM audit_log WHERE {FILTER}"))
            .bind(admin.map(|a| a.0))
            .bind(exact)
            .bind(prefix.as_deref())
            .fetch_one(&self.0)
            .await?;
        Ok((rows.into_iter().map(entry).collect(), total))
    }
}
