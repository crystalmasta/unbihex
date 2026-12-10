//! Users with their credentials and plan queue on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::{UserQuery, UserRepo, UserSort};
use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime, UserId, Username};
use panel_subscribers::{Credential, Protocol, QueuedPlan, QuotaUsage, User, UserState, UserStatus};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteUsers(pub SqlitePool);

/// Every column of `users`, in [`Row`]'s order.
const COLUMNS: &str = "id, username, owner_id, status, plan_id, data_limit, reset_strategy, expire_at, on_hold_duration, on_hold_until, device_limit, ip_limit, note, used_traffic, lifetime_traffic, traffic_reset_at, online_at, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    username: String,
    owner_id: Option<i64>,
    status: String,
    plan_id: Option<i64>,
    data_limit: Option<i64>,
    reset_strategy: String,
    expire_at: Option<i64>,
    on_hold_duration: Option<i64>,
    on_hold_until: Option<i64>,
    device_limit: Option<i64>,
    ip_limit: Option<i64>,
    note: Option<String>,
    used_traffic: i64,
    lifetime_traffic: i64,
    traffic_reset_at: i64,
    online_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
}

#[derive(sqlx::FromRow)]
struct CredentialRow {
    protocol: String,
    secret: String,
    created_at: i64,
}

#[derive(sqlx::FromRow)]
struct QueueRow {
    id: i64,
    plan_id: i64,
    carry_over: bool,
    created_at: i64,
}

/// `ORDER BY` of a sort: `Id` → `id`, `IdDesc` → `id DESC`, `Username` → `username`,
/// `ExpireAt` → `expire_at IS NULL, expire_at, id`, `UsedTraffic` → `used_traffic, id`,
/// `UsedTrafficDesc` → `used_traffic DESC, id`, `OnlineAtDesc` → `online_at IS NULL, online_at DESC, id`.
fn order_by(sort: UserSort) -> &'static str {
    todo!()
}

/// Rows → `User::restore(UserState { .. })`: `Username::new(..).context("stored user name")?`,
/// `UserStatus::parse(..).context("stored status")?`, `ResetStrategy::parse(..).context(..)?`,
/// `Protocol::parse(..).context("stored protocol")?` for each credential, `Bytes::new(..)?` for
/// `used_traffic`/`lifetime_traffic` and `.transpose()?` for `data_limit`, ids wrapped in
/// `AdminId`/`PlanId`/`UserId`, times in `UnixTime`.
fn restore(r: Row, credentials: Vec<CredentialRow>, queue: Vec<QueueRow>) -> Result<User> {
    todo!()
}

impl SqliteUsers {
    /// One user with its credentials (`SELECT protocol, secret, created_at FROM user_credentials
    /// WHERE user_id = ? ORDER BY protocol`) and queue (`SELECT id, plan_id, carry_over, created_at
    /// FROM user_plans WHERE user_id = ? ORDER BY position`).
    async fn load(&self, r: Row) -> Result<User> {
        todo!()
    }
}

#[async_trait]
impl UserRepo for SqliteUsers {
    async fn next_id(&self) -> Result<UserId> {
        Ok(UserId(next_id(&self.0, "users").await?))
    }

    async fn next_queue_id(&self) -> Result<i64> {
        next_id(&self.0, "user_plans").await
    }

    /// `SELECT {COLUMNS} FROM users WHERE id = ?`, then `self.load(row)`.
    async fn get(&self, id: UserId) -> Result<Option<User>> {
        todo!()
    }

    /// `WHERE username = ? COLLATE NOCASE`.
    async fn by_username(&self, username: &str) -> Result<Option<User>> {
        todo!()
    }

    /// In one transaction:
    /// 1. `INSERT INTO users ({COLUMNS}) VALUES (19 x ?) ON CONFLICT(id) DO UPDATE SET` every column
    ///    but `id` and `created_at` `= excluded.<column>`; binds from `user.state()` in COLUMNS order
    ///    (`s.status.as_str()`, `s.reset.as_str()`, `s.data_limit.map(|b| b.get())`, `s.used.get()`,
    ///    `s.owner.map(|a| a.0)`, `s.plan.map(|p| p.0)`, times `.secs()`, `Option` times `.map(|t| t.secs())`);
    /// 2. `DELETE FROM user_credentials WHERE user_id = ?`, then for each credential
    ///    `INSERT INTO user_credentials (user_id, protocol, secret, created_at) VALUES (?, ?, ?, ?)`;
    /// 3. `DELETE FROM user_plans WHERE user_id = ?`, then for each queue entry `(i, q)`
    ///    `INSERT INTO user_plans (id, user_id, plan_id, position, carry_over, created_at) VALUES (?, ?, ?, ?, ?, ?)`
    ///    with position `i as i64 + 1`;
    /// 4. `write_events(&mut tx, events)`, `commit`.
    async fn save(&self, user: &User, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `DELETE FROM users WHERE id = ?` (credentials and queue go by cascade) and `write_events`
    /// in one transaction.
    async fn delete(&self, id: UserId, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// One filter for both queries, every value bound even when `None`:
    /// `(?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3)
    /// AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')` binding `q.owner.map(|a| a.0)`,
    /// `q.status.map(|s| s.as_str())`, `q.plan.map(|p| p.0)`, `q.search.as_deref()`; the page adds
    /// `ORDER BY {order_by(q.sort)} LIMIT ?5 OFFSET ?6`; each row through `self.load`.
    async fn list(&self, q: &UserQuery, offset: i64, limit: i64) -> Result<(Vec<User>, i64)> {
        todo!()
    }

    /// `SELECT COUNT(*), COALESCE(SUM(data_limit), 0) FROM users WHERE owner_id = ? AND (? IS NULL OR id != ?)`
    /// as `(i64, i64)`, binding `owner.0`, `except.map(|u| u.0)` twice; `QuotaUsage { users, traffic: Bytes::new(sum)? }`.
    async fn quota_usage(&self, owner: AdminId, except: Option<UserId>) -> Result<QuotaUsage> {
        todo!()
    }
}
