//! The audit log: who did what.

use serde::Serialize;

/// A row of `audit_log`.
#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub admin_id: Option<i64>,
    pub admin_username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    /// JSON text.
    pub details: Option<String>,
    pub ip: Option<String>,
}

/// A new entry (id and time are given by [`crate::db::audit::record`]).
#[derive(Clone, Debug, Default)]
pub struct NewAudit {
    pub admin_id: Option<i64>,
    pub admin_username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub details: Option<serde_json::Value>,
    pub ip: Option<String>,
}
