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
    todo!()
}

#[async_trait]
impl AdminRepo for SqliteAdmins {
    async fn next_id(&self) -> Result<AdminId> {
        Ok(AdminId(next_id(&self.0, "admins").await?))
    }

    /// `SELECT {COLUMNS} FROM admins WHERE id = ?`, `fetch_optional`, `restore`.
    async fn get(&self, id: AdminId) -> Result<Option<Admin>> {
        todo!()
    }

    /// `... WHERE username = ? COLLATE NOCASE`.
    async fn by_username(&self, username: &str) -> Result<Option<Admin>> {
        todo!()
    }

    /// `SELECT COUNT(*) FROM admins WHERE role = 'owner' AND disabled = 0`.
    async fn count_active_owners(&self) -> Result<i64> {
        todo!()
    }

    /// `WHERE username LIKE '%' || ? || '%' ORDER BY id LIMIT ? OFFSET ?` binding
    /// `search.unwrap_or("")`, and `SELECT COUNT(*)` with the same `WHERE`.
    async fn list(&self, offset: i64, limit: i64, search: Option<&str>) -> Result<(Vec<Admin>, i64)> {
        todo!()
    }

    /// In one transaction (`let mut tx = self.0.begin().await?;` … `.execute(&mut *tx)` …
    /// `write_events(&mut tx, events).await?; tx.commit().await?;`):
    /// `INSERT INTO admins ({COLUMNS}) VALUES (13 x ?) ON CONFLICT(id) DO UPDATE SET` every
    /// column but `id` and `created_at` `= excluded.<column>`. Binds from `admin.state()`:
    /// `s.id.0`, `s.username.as_str()`, `&s.password_hash.0`, `s.role.as_str()`, `s.disabled`,
    /// `&s.totp_secret`, `s.totp_enabled`, `s.quota.max_users`, `s.quota.max_traffic.map(|b| b.get())`,
    /// `s.telegram_id`, `s.created_at.secs()`, `s.updated_at.secs()`, `s.password_changed_at.secs()`.
    async fn save(&self, admin: &Admin, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `DELETE FROM admins WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: AdminId, events: &[Envelope]) -> Result<()> {
        todo!()
    }
}
