//! Admin sessions on SQLite.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::SessionRepo;
use panel_iam::{Session, SessionState};
use panel_kernel::{AdminId, UnixTime};
use sqlx::SqlitePool;

use crate::write_events;

pub struct SqliteSessions(pub SqlitePool);

/// Every column of `sessions`, in [`Row`]'s order.
const COLUMNS: &str = "id, admin_id, refresh_hash, created_at, last_used_at, expires_at, revoked_at, ip, user_agent";

#[derive(sqlx::FromRow)]
struct Row {
    id: String,
    admin_id: i64,
    refresh_hash: String,
    created_at: i64,
    last_used_at: i64,
    expires_at: i64,
    revoked_at: Option<i64>,
    ip: Option<String>,
    user_agent: Option<String>,
}

/// Row → `Session::restore(SessionState { .. })` (`AdminId(..)`, `UnixTime(..)`).
fn restore(r: Row) -> Session {
    todo!()
}

#[async_trait]
impl SessionRepo for SqliteSessions {
    /// `SELECT {COLUMNS} FROM sessions WHERE id = ?`.
    async fn get(&self, id: &str) -> Result<Option<Session>> {
        todo!()
    }

    /// In one transaction: `INSERT INTO sessions ({COLUMNS}) VALUES (9 x ?) ON CONFLICT(id) DO
    /// UPDATE SET refresh_hash = excluded.refresh_hash, last_used_at = excluded.last_used_at,
    /// expires_at = excluded.expires_at, revoked_at = excluded.revoked_at`, then
    /// `write_events(&mut tx, events)`, `commit`.
    async fn save(&self, session: &Session, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL AND id != ?`
    /// binding `now.secs()`, `admin.0`, `keep.unwrap_or("")`; `rows_affected()`.
    async fn revoke_all(&self, admin: AdminId, keep: Option<&str>, now: UnixTime) -> Result<u64> {
        todo!()
    }

    /// `WHERE admin_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_used_at DESC`.
    async fn list_live(&self, admin: AdminId, now: UnixTime) -> Result<Vec<Session>> {
        todo!()
    }
}
