//! Admins on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::AdminRepo;
use panel_iam::{Admin, AdminQuota, AdminState, PasswordHash, Role};
use panel_kernel::{AdminId, Bytes, UnixTime, Username};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteAdmins(pub SqlitePool);

/// Every column of `admins`, in [`Row`]'s order.
const COLUMNS: &str = "id, username, password_hash, role, disabled, totp_secret, totp_enabled, max_users, max_traffic, telegram_id, created_at, updated_at, password_changed_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    username: String,
    password_hash: String,
    role: String,
    disabled: bool,
    totp_secret: Option<String>,
    totp_enabled: bool,
    max_users: Option<i64>,
    max_traffic: Option<i64>,
    telegram_id: Option<i64>,
    created_at: i64,
    updated_at: i64,
    password_changed_at: i64,
}

/// Row → aggregate: `Username::new(&r.username).context("stored admin name")?`,
/// `Role::parse(&r.role).context("stored admin role")?`, `max_traffic` through `Bytes::new`
/// (`.transpose()?`), times as `UnixTime(..)`, then `Admin::restore(AdminState { .. })`.
fn restore(r: Row) -> Result<Admin> {
    let username = Username::new(&r.username).context("stored admin name")?;
    let role = Role::parse(&r.role).context("stored admin role")?;
    let max_traffic = r.max_traffic.map(|b| Bytes::new(b)).transpose()?;
    let created_at = UnixTime(r.created_at);
    let updated_at = UnixTime(r.updated_at);
    let password_changed_at = UnixTime(r.password_changed_at);
    Ok(Admin::restore(AdminState {
        id: AdminId(r.id),
        username,
        password_hash: PasswordHash(r.password_hash),
        role,
        disabled: r.disabled,
        totp_secret: r.totp_secret,
        totp_enabled: r.totp_enabled,
        quota: AdminQuota {
            max_users: r.max_users,
            max_traffic,
        },
        telegram_id: r.telegram_id,
        created_at,
        updated_at,
        password_changed_at,
    }))
}

#[async_trait]
impl AdminRepo for SqliteAdmins {
    async fn next_id(&self) -> Result<AdminId> {
        Ok(AdminId(next_id(&self.0, "admins").await?))
    }

    /// `SELECT {COLUMNS} FROM admins WHERE id = ?`, `fetch_optional`, `restore`.
    async fn get(&self, id: AdminId) -> Result<Option<Admin>> {
        sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM admins WHERE id = ?")).bind(id.0).fetch_optional(&self.0).await?.map(restore).transpose()
    }

    /// `... WHERE username = ? COLLATE NOCASE`.
    async fn by_username(&self, username: &str) -> Result<Option<Admin>> {
        sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM admins WHERE username = ? COLLATE NOCASE")).bind(username).fetch_optional(&self.0).await?.map(restore).transpose()
    }

    /// `SELECT COUNT(*) FROM admins WHERE role = 'owner' AND disabled = 0`.
    async fn count_active_owners(&self) -> Result<i64> {
        Ok(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM admins WHERE role = 'owner' AND disabled = 0").fetch_one(&self.0).await?)
    }

    /// `WHERE username LIKE '%' || ? || '%' ORDER BY id LIMIT ? OFFSET ?` binding
    /// `search.unwrap_or("")`, and `SELECT COUNT(*)` with the same `WHERE`.
    async fn list(&self, offset: i64, limit: i64, search: Option<&str>) -> Result<(Vec<Admin>, i64)> {
        let search = search.unwrap_or("");
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM admins WHERE username LIKE '%' || ? || '%' ORDER BY id LIMIT ? OFFSET ?"))
            .bind(search)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.0)
            .await?;
        let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM admins WHERE username LIKE '%' || ? || '%'").bind(search).fetch_one(&self.0).await?;
        Ok((rows.into_iter().map(restore).collect::<Result<_>>()?, total))
    }

    /// In one transaction (`let mut tx = self.0.begin().await?;` … `.execute(&mut *tx)` …
    /// `write_events(&mut tx, events).await?; tx.commit().await?;`):
    /// `INSERT INTO admins ({COLUMNS}) VALUES (13 x ?) ON CONFLICT(id) DO UPDATE SET` every
    /// column but `id` and `created_at` `= excluded.<column>`. Binds from `admin.state()`:
    /// `s.id.0`, `s.username.as_str()`, `&s.password_hash.0`, `s.role.as_str()`, `s.disabled`,
    /// `&s.totp_secret`, `s.totp_enabled`, `s.quota.max_users`, `s.quota.max_traffic.map(|b| b.get())`,
    /// `s.telegram_id`, `s.created_at.secs()`, `s.updated_at.secs()`, `s.password_changed_at.secs()`.
    async fn save(&self, admin: &Admin, events: &[Envelope]) -> Result<()> {
        let s = admin.state();
        let mut tx = self.0.begin().await?;
        sqlx::query(&format!("INSERT INTO admins ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET username = excluded.username, password_hash = excluded.password_hash, role = excluded.role, disabled = excluded.disabled, totp_secret = excluded.totp_secret, totp_enabled = excluded.totp_enabled, max_users = excluded.max_users, max_traffic = excluded.max_traffic, telegram_id = excluded.telegram_id, updated_at = excluded.updated_at, password_changed_at = excluded.password_changed_at")).bind(s.id.0).bind(s.username.as_str()).bind(&s.password_hash.0).bind(s.role.as_str()).bind(s.disabled).bind(&s.totp_secret).bind(s.totp_enabled).bind(s.quota.max_users).bind(s.quota.max_traffic.map(|b| b.get())).bind(s.telegram_id).bind(s.created_at.secs()).bind(s.updated_at.secs()).bind(s.password_changed_at.secs()).execute(&mut *tx).await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `DELETE FROM admins WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: AdminId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM admins WHERE id = ?").bind(id.0).execute(&mut *tx).await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }
}
