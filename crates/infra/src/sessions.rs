//! Admin sessions on SQLite.

use anyhow::{Context, Result};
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
    let state = SessionState {
        id: r.id,
        admin: AdminId(r.admin_id),
        refresh_hash: r.refresh_hash,
        created_at: UnixTime(r.created_at),
        last_used_at: UnixTime(r.last_used_at),
        expires_at: UnixTime(r.expires_at),
        revoked_at: r.revoked_at.map(UnixTime),
        ip: r.ip,
        user_agent: r.user_agent,
    };
    Session::restore(state)
}

#[async_trait]
impl SessionRepo for SqliteSessions {
    /// `SELECT {COLUMNS} FROM sessions WHERE id = ?`.
    async fn get(&self, id: &str) -> Result<Option<Session>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM sessions WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.0)
            .await?;
        Ok(row.map(restore))
    }

    /// In one transaction: `INSERT INTO sessions ({COLUMNS}) VALUES (9 x ?) ON CONFLICT(id) DO
    /// UPDATE SET refresh_hash = excluded.refresh_hash, last_used_at = excluded.last_used_at,
    /// expires_at = excluded.expires_at, revoked_at = excluded.revoked_at`, then
    /// `write_events(&mut tx, events)`, `commit`.
    async fn save(&self, session: &Session, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query(&format!(
            "INSERT INTO sessions ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             refresh_hash = excluded.refresh_hash, last_used_at = excluded.last_used_at, \
             expires_at = excluded.expires_at, revoked_at = excluded.revoked_at"
        ))
        .bind(session.state().id.clone())
        .bind(session.state().admin.0)
        .bind(session.state().refresh_hash.clone())
        .bind(session.state().created_at.secs())
        .bind(session.state().last_used_at.secs())
        .bind(session.state().expires_at.secs())
        .bind(session.state().revoked_at.map(|t| t.secs()))
        .bind(session.state().ip.clone())
        .bind(session.state().user_agent.clone())
        .execute(&mut *tx)
        .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL AND id != ?`
    /// binding `now.secs()`, `admin.0`, `keep.unwrap_or("")`; `rows_affected()`.
    async fn revoke_all(&self, admin: AdminId, keep: Option<&str>, now: UnixTime) -> Result<u64> {
        let done = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE admin_id = ? AND revoked_at IS NULL AND id != ?")
            .bind(now.secs())
            .bind(admin.0)
            .bind(keep.unwrap_or(""))
            .execute(&self.0)
            .await?;
        Ok(done.rows_affected())
    }

    /// `WHERE admin_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_used_at DESC`.
    async fn list_live(&self, admin: AdminId, now: UnixTime) -> Result<Vec<Session>> {
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM sessions WHERE admin_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_used_at DESC"
        ))
        .bind(admin.0)
        .bind(now.secs())
        .fetch_all(&self.0)
        .await?;
        Ok(rows.into_iter().map(restore).collect())
    }
}
