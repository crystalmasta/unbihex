//! Subscription links, devices and portal sessions on SQLite.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::AccessRepo;
use panel_iam::PasswordHash;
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
    Subscription {
        id: r.id,
        user: UserId(r.user_id),
        token: r.token,
        created_at: UnixTime(r.created_at),
        revoked_at: r.revoked_at.map(UnixTime),
        last_used_at: r.last_used_at.map(UnixTime),
        last_user_agent: r.last_user_agent,
    }
}

/// `Device { id, user: UserId(..), info: DeviceInfo { hwid, os, os_version, model, app_version, user_agent, ip }, first_seen, last_seen }`.
fn device(r: DeviceRow) -> Device {
    Device {
        id: r.id,
        user: UserId(r.user_id),
        info: DeviceInfo {
            hwid: r.hwid,
            os: r.os,
            os_version: r.os_version,
            model: r.model,
            app_version: r.app_version,
            user_agent: r.user_agent,
            ip: r.ip,
        },
        first_seen: UnixTime(r.first_seen),
        last_seen: UnixTime(r.last_seen),
    }
}

/// Field by field, like [`subscription`].
fn portal(r: PortalRow) -> PortalSession {
    PortalSession {
        id: r.id,
        user: UserId(r.user_id),
        secret_hash: r.secret_hash,
        created_at: UnixTime(r.created_at),
        expires_at: UnixTime(r.expires_at),
        revoked_at: r.revoked_at.map(UnixTime),
    }
}

const SUB_COLUMNS: &str = "id, user_id, token, created_at, revoked_at, last_used_at, last_user_agent";
const DEVICE_COLUMNS: &str = "id, user_id, hwid, os, os_version, model, app_version, user_agent, ip, first_seen, last_seen";

#[async_trait]
impl AccessRepo for SqliteAccess {
    async fn next_subscription_id(&self) -> Result<i64> {
        next_id(&self.0, "subscriptions").await
    }

    async fn subscriptions(&self, user: UserId) -> Result<Vec<Subscription>> {
        let rows = sqlx::query_as::<_, SubRow>(&format!("SELECT {SUB_COLUMNS} FROM subscriptions WHERE user_id = ? ORDER BY id DESC"))
            .bind(user.0)
            .fetch_all(&self.0)
            .await?;
        Ok(rows.into_iter().map(subscription).collect())
    }

    async fn subscription_by_token(&self, token: &str) -> Result<Option<Subscription>> {
        let row = sqlx::query_as::<_, SubRow>(&format!("SELECT {SUB_COLUMNS} FROM subscriptions WHERE token = ?")).bind(token).fetch_optional(&self.0).await?;
        Ok(row.map(subscription))
    }

    async fn save_subscription(&self, s: &Subscription) -> Result<()> {
        sqlx::query(&format!(
            "INSERT INTO subscriptions ({SUB_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             revoked_at = excluded.revoked_at, last_used_at = excluded.last_used_at, last_user_agent = excluded.last_user_agent"
        ))
        .bind(s.id)
        .bind(s.user.0)
        .bind(&s.token)
        .bind(s.created_at.secs())
        .bind(s.revoked_at.map(|t| t.secs()))
        .bind(s.last_used_at.map(|t| t.secs()))
        .bind(&s.last_user_agent)
        .execute(&self.0)
        .await?;
        Ok(())
    }

    async fn devices(&self, user: UserId) -> Result<Vec<Device>> {
        let rows = sqlx::query_as::<_, DeviceRow>(&format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE user_id = ? ORDER BY id"))
            .bind(user.0)
            .fetch_all(&self.0)
            .await?;
        Ok(rows.into_iter().map(device).collect())
    }

    async fn save_device(&self, d: &Device) -> Result<i64> {
        let i = &d.info;
        if d.id == 0 {
            let id = next_id(&self.0, "devices").await?;
            sqlx::query(&format!("INSERT INTO devices ({DEVICE_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"))
                .bind(id)
                .bind(d.user.0)
                .bind(&i.hwid)
                .bind(&i.os)
                .bind(&i.os_version)
                .bind(&i.model)
                .bind(&i.app_version)
                .bind(&i.user_agent)
                .bind(&i.ip)
                .bind(d.first_seen.secs())
                .bind(d.last_seen.secs())
                .execute(&self.0)
                .await?;
            return Ok(id);
        }
        sqlx::query("UPDATE devices SET os = ?, os_version = ?, model = ?, app_version = ?, user_agent = ?, ip = ?, last_seen = ? WHERE id = ?")
            .bind(&i.os)
            .bind(&i.os_version)
            .bind(&i.model)
            .bind(&i.app_version)
            .bind(&i.user_agent)
            .bind(&i.ip)
            .bind(d.last_seen.secs())
            .bind(d.id)
            .execute(&self.0)
            .await?;
        Ok(d.id)
    }

    async fn delete_device(&self, user: UserId, id: i64) -> Result<bool> {
        let r = sqlx::query("DELETE FROM devices WHERE id = ? AND user_id = ?").bind(id).bind(user.0).execute(&self.0).await?;
        Ok(r.rows_affected() > 0)
    }

    async fn portal_session(&self, id: &str) -> Result<Option<PortalSession>> {
        let row = sqlx::query_as::<_, PortalRow>("SELECT id, user_id, secret_hash, created_at, expires_at, revoked_at FROM portal_sessions WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.0)
            .await?;
        Ok(row.map(portal))
    }

    async fn save_portal_session(&self, s: &PortalSession) -> Result<()> {
        sqlx::query(
            "INSERT INTO portal_sessions (id, user_id, secret_hash, created_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET revoked_at = excluded.revoked_at",
        )
        .bind(&s.id)
        .bind(s.user.0)
        .bind(&s.secret_hash)
        .bind(s.created_at.secs())
        .bind(s.expires_at.secs())
        .bind(s.revoked_at.map(|t| t.secs()))
        .execute(&self.0)
        .await?;
        Ok(())
    }

    async fn portal_password(&self, user: UserId) -> Result<Option<PasswordHash>> {
        let h: Option<String> = sqlx::query_scalar("SELECT hash FROM portal_passwords WHERE user_id = ?").bind(user.0).fetch_optional(&self.0).await?;
        Ok(h.map(PasswordHash))
    }

    async fn set_portal_password(&self, user: UserId, hash: Option<&PasswordHash>, now: UnixTime) -> Result<()> {
        match hash {
            Some(h) => {
                sqlx::query("INSERT INTO portal_passwords (user_id, hash, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET hash = excluded.hash, updated_at = excluded.updated_at")
                    .bind(user.0)
                    .bind(&h.0)
                    .bind(now.secs())
                    .execute(&self.0)
                    .await?;
            }
            None => {
                sqlx::query("DELETE FROM portal_passwords WHERE user_id = ?").bind(user.0).execute(&self.0).await?;
            }
        }
        Ok(())
    }
}
