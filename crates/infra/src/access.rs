//! Subscription links, devices and portal sessions on SQLite.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::AccessRepo;
use panel_kernel::{UnixTime, UserId};
use panel_subscribers::{Device, DeviceInfo, PortalSession, Subscription};
use sqlx::SqlitePool;

use crate::next_id;

pub struct SqliteAccess(pub SqlitePool);

#[derive(sqlx::FromRow)]
struct SubRow {
    id: i64,
    user_id: i64,
    token: String,
    created_at: i64,
    revoked_at: Option<i64>,
    last_used_at: Option<i64>,
    last_user_agent: Option<String>,
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: i64,
    user_id: i64,
    hwid: String,
    os: Option<String>,
    os_version: Option<String>,
    model: Option<String>,
    app_version: Option<String>,
    user_agent: Option<String>,
    ip: Option<String>,
    first_seen: i64,
    last_seen: i64,
}

#[derive(sqlx::FromRow)]
struct PortalRow {
    id: String,
    user_id: i64,
    secret_hash: String,
    created_at: i64,
    expires_at: i64,
    revoked_at: Option<i64>,
}

/// Field by field: ids `UserId(..)`, times `UnixTime(..)` (`Option`s with `.map(UnixTime)`).
fn subscription(r: SubRow) -> Subscription {
    todo!()
}

/// `Device { id, user: UserId(..), info: DeviceInfo { hwid, os, os_version, model, app_version, user_agent, ip }, first_seen, last_seen }`.
fn device(r: DeviceRow) -> Device {
    todo!()
}

/// Field by field, like [`subscription`].
fn portal(r: PortalRow) -> PortalSession {
    todo!()
}

#[async_trait]
impl AccessRepo for SqliteAccess {
    async fn next_subscription_id(&self) -> Result<i64> {
        next_id(&self.0, "subscriptions").await
    }

    /// `SELECT id, user_id, token, created_at, revoked_at, last_used_at, last_user_agent FROM subscriptions
    /// WHERE user_id = ? ORDER BY id DESC`, each through `subscription`.
    async fn subscriptions(&self, user: UserId) -> Result<Vec<Subscription>> {
        todo!()
    }

    /// The same columns `WHERE token = ?`, `fetch_optional`, `.map(subscription)`.
    async fn subscription_by_token(&self, token: &str) -> Result<Option<Subscription>> {
        todo!()
    }

    /// `INSERT INTO subscriptions (id, user_id, token, created_at, revoked_at, last_used_at, last_user_agent)
    /// VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET revoked_at = excluded.revoked_at,
    /// last_used_at = excluded.last_used_at, last_user_agent = excluded.last_user_agent`; times with
    /// `.secs()` (`Option`s with `.map(|t| t.secs())`).
    async fn save_subscription(&self, s: &Subscription) -> Result<()> {
        todo!()
    }

    /// `SELECT id, user_id, hwid, os, os_version, model, app_version, user_agent, ip, first_seen, last_seen
    /// FROM devices WHERE user_id = ? ORDER BY id`, each through `device`.
    async fn devices(&self, user: UserId) -> Result<Vec<Device>> {
        todo!()
    }

    /// `d.id == 0`: `let id = next_id(&self.0, "devices").await?;` and `INSERT INTO devices (id, user_id,
    /// hwid, os, os_version, model, app_version, user_agent, ip, first_seen, last_seen) VALUES
    /// (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`; otherwise `UPDATE devices SET os = ?, os_version = ?, model = ?,
    /// app_version = ?, user_agent = ?, ip = ?, last_seen = ? WHERE id = ?` with `id = d.id`. Returns `id`.
    async fn save_device(&self, d: &Device) -> Result<i64> {
        todo!()
    }

    /// `DELETE FROM devices WHERE id = ? AND user_id = ?`; `rows_affected() > 0`.
    async fn delete_device(&self, user: UserId, id: i64) -> Result<bool> {
        todo!()
    }

    /// `SELECT id, user_id, secret_hash, created_at, expires_at, revoked_at FROM portal_sessions WHERE id = ?`.
    async fn portal_session(&self, id: &str) -> Result<Option<PortalSession>> {
        todo!()
    }

    /// `INSERT INTO portal_sessions (id, user_id, secret_hash, created_at, expires_at, revoked_at) VALUES
    /// (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET revoked_at = excluded.revoked_at`.
    async fn save_portal_session(&self, s: &PortalSession) -> Result<()> {
        todo!()
    }
}
