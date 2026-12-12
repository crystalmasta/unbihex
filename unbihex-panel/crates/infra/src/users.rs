//! Users with their credentials and plan queue on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::{UserQuery, UserRepo, UserSort};
use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime, UserId, Username};
use panel_subscribers::{Credential, Protocol, QueuedPlan, QuotaUsage, Reminder, ReminderKind, User, UserState, UserStatus};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteUsers(pub SqlitePool);

/// Every column of `users`, in [`Row`]'s order.
const COLUMNS: &str = "id, username, owner_id, status, plan_id, data_limit, reset_strategy, expire_at, on_hold_duration, on_hold_until, device_limit, ip_limit, note, telegram_id, used_traffic, lifetime_traffic, traffic_reset_at, online_at, created_at, updated_at, auto_delete_days, status_at";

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
    telegram_id: Option<i64>,
    used_traffic: i64,
    lifetime_traffic: i64,
    traffic_reset_at: i64,
    online_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
    auto_delete_days: Option<i64>,
    status_at: i64,
}

#[derive(sqlx::FromRow)]
struct ReminderRow {
    kind: String,
    threshold: i64,
    at: i64,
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
    match sort {
        UserSort::Id => "id",
        UserSort::IdDesc => "id DESC",
        UserSort::Username => "username",
        UserSort::ExpireAt => "expire_at IS NULL, expire_at, id",
        UserSort::UsedTraffic => "used_traffic, id",
        UserSort::UsedTrafficDesc => "used_traffic DESC, id",
        UserSort::OnlineAtDesc => "online_at IS NULL, online_at DESC, id",
    }
}

/// Rows → `User::restore(UserState { .. })`: `Username::new(..).context("stored user name")?`,
/// `UserStatus::parse(..).context("stored status")?`, `ResetStrategy::parse(..).context(..)?`,
/// `Protocol::parse(..).context("stored protocol")?` for each credential, `Bytes::new(..)?` for
/// `used_traffic`/`lifetime_traffic` and `.transpose()?` for `data_limit`, ids wrapped in
/// `AdminId`/`PlanId`/`UserId`, times in `UnixTime`.
fn restore(r: Row, credentials: Vec<CredentialRow>, queue: Vec<QueueRow>, reminders: Vec<ReminderRow>) -> Result<User> {
    let state = UserState {
        id: UserId(r.id),
        username: Username::new(&r.username).context("stored user name")?,
        owner: r.owner_id.map(AdminId),
        status: UserStatus::parse(&r.status).context("stored status")?,
        plan: r.plan_id.map(PlanId),
        data_limit: r.data_limit.map(Bytes::new).transpose()?,
        reset: ResetStrategy::parse(&r.reset_strategy).context("stored reset strategy")?,
        expire_at: r.expire_at.map(UnixTime),
        on_hold_duration: r.on_hold_duration,
        on_hold_until: r.on_hold_until.map(UnixTime),
        device_limit: r.device_limit,
        ip_limit: r.ip_limit,
        note: r.note,
        telegram_id: r.telegram_id,
        auto_delete_days: r.auto_delete_days,
        status_at: UnixTime(r.status_at),
        reminded: reminders
            .into_iter()
            .map(|m| Ok(Reminder { kind: ReminderKind::parse(&m.kind).context("stored reminder kind")?, threshold: m.threshold, at: UnixTime(m.at) }))
            .collect::<Result<_>>()?,
        used: Bytes::new(r.used_traffic)?,
        lifetime: Bytes::new(r.lifetime_traffic)?,
        traffic_reset_at: UnixTime(r.traffic_reset_at),
        online_at: r.online_at.map(UnixTime),
        created_at: UnixTime(r.created_at),
        updated_at: UnixTime(r.updated_at),
        credentials: credentials
            .into_iter()
            .map(|c| {
                Ok(Credential { protocol: Protocol::parse(&c.protocol).context("stored protocol")?, secret: c.secret, created_at: UnixTime(c.created_at) })
            })
            .collect::<Result<_>>()?,
        queue: queue
            .into_iter()
            .map(|q| QueuedPlan {
                id: q.id,
                plan: PlanId(q.plan_id),
                carry_over: q.carry_over,
                created_at: UnixTime(q.created_at),
            })
            .collect(),
    };
    Ok(User::restore(state))
}

impl SqliteUsers {
    /// One user with its credentials (`SELECT protocol, secret, created_at FROM user_credentials
    /// WHERE user_id = ? ORDER BY protocol`) and queue (`SELECT id, plan_id, carry_over, created_at
    /// FROM user_plans WHERE user_id = ? ORDER BY position`).
    async fn load(&self, r: Row) -> Result<User> {
        let credentials = sqlx::query_as::<_, CredentialRow>("SELECT protocol, secret, created_at FROM user_credentials WHERE user_id = ? ORDER BY protocol")
            .bind(r.id)
            .fetch_all(&self.0)
            .await?;
        let queue = sqlx::query_as::<_, QueueRow>("SELECT id, plan_id, carry_over, created_at FROM user_plans WHERE user_id = ? ORDER BY position")
            .bind(r.id)
            .fetch_all(&self.0)
            .await?;
        let reminders = sqlx::query_as::<_, ReminderRow>("SELECT kind, threshold, at FROM user_reminders WHERE user_id = ? ORDER BY kind")
            .bind(r.id)
            .fetch_all(&self.0)
            .await?;
        restore(r, credentials, queue, reminders)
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
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM users WHERE id = ?"))
            .bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        match row {
            Some(r) => Ok(Some(self.load(r).await?)),
            None => Ok(None),
        }
    }

    /// `WHERE username = ? COLLATE NOCASE`.
    async fn by_username(&self, username: &str) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM users WHERE username = ? COLLATE NOCASE"))
            .bind(username)
            .fetch_optional(&self.0)
            .await?;
        match row {
            Some(r) => Ok(Some(self.load(r).await?)),
            None => Ok(None),
        }
    }

    async fn by_telegram(&self, telegram_id: i64) -> Result<Option<User>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM users WHERE telegram_id = ?")).bind(telegram_id).fetch_optional(&self.0).await?;
        match row {
            Some(r) => Ok(Some(self.load(r).await?)),
            None => Ok(None),
        }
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
        let mut tx = self.0.begin().await?;
        let s = user.state();
        sqlx::query(&format!(
            "INSERT INTO users ({COLUMNS}, next_reset_at, delete_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             username = excluded.username, owner_id = excluded.owner_id, status = excluded.status, plan_id = excluded.plan_id, \
             data_limit = excluded.data_limit, reset_strategy = excluded.reset_strategy, expire_at = excluded.expire_at, \
             on_hold_duration = excluded.on_hold_duration, on_hold_until = excluded.on_hold_until, device_limit = excluded.device_limit, \
             ip_limit = excluded.ip_limit, note = excluded.note, telegram_id = excluded.telegram_id, used_traffic = excluded.used_traffic, \
             lifetime_traffic = excluded.lifetime_traffic, traffic_reset_at = excluded.traffic_reset_at, \
             online_at = excluded.online_at, updated_at = excluded.updated_at, auto_delete_days = excluded.auto_delete_days, \
             status_at = excluded.status_at, next_reset_at = excluded.next_reset_at, delete_at = excluded.delete_at"
        ))
            .bind(s.id.0)
            .bind(s.username.as_str())
            .bind(s.owner.map(|a| a.0))
            .bind(s.status.as_str())
            .bind(s.plan.map(|p| p.0))
            .bind(s.data_limit.map(|b| b.get()))
            .bind(s.reset.as_str())
            .bind(s.expire_at.map(|t| t.secs()))
            .bind(s.on_hold_duration)
            .bind(s.on_hold_until.map(|t| t.secs()))
            .bind(s.device_limit)
            .bind(s.ip_limit)
            .bind(s.note.as_deref())
            .bind(s.telegram_id)
            .bind(s.used.get())
            .bind(s.lifetime.get())
            .bind(s.traffic_reset_at.secs())
            .bind(s.online_at.map(|t| t.secs()))
            .bind(s.created_at.secs())
            .bind(s.updated_at.secs())
            .bind(s.auto_delete_days)
            .bind(s.status_at.secs())
            .bind(user.next_reset_at().map(|t| t.secs()))
            .bind(user.delete_at().map(|t| t.secs()))
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM user_credentials WHERE user_id = ?")
            .bind(s.id.0)
            .execute(&mut *tx)
            .await?;

        for credential in &s.credentials {
            sqlx::query(
                "INSERT INTO user_credentials (user_id, protocol, secret, created_at) VALUES (?, ?, ?, ?)",
            )
            .bind(s.id.0)
            .bind(credential.protocol.as_str())
            .bind(&credential.secret)
            .bind(credential.created_at.secs())
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("DELETE FROM user_plans WHERE user_id = ?")
            .bind(s.id.0)
            .execute(&mut *tx)
            .await?;

        for (i, q) in s.queue.iter().enumerate() {
            sqlx::query(
                "INSERT INTO user_plans (id, user_id, plan_id, position, carry_over, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(q.id)
            .bind(s.id.0)
            .bind(q.plan.0)
            .bind(i as i64 + 1)
            .bind(q.carry_over)
            .bind(q.created_at.secs())
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("DELETE FROM user_reminders WHERE user_id = ?").bind(s.id.0).execute(&mut *tx).await?;
        for m in &s.reminded {
            sqlx::query("INSERT INTO user_reminders (user_id, kind, threshold, at) VALUES (?, ?, ?, ?)")
                .bind(s.id.0)
                .bind(m.kind.as_str())
                .bind(m.threshold)
                .bind(m.at.secs())
                .execute(&mut *tx)
                .await?;
        }

        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `DELETE FROM users WHERE id = ?` (credentials and queue go by cascade) and `write_events`
    /// in one transaction.
    async fn delete(&self, id: UserId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// One filter for both queries, every value bound even when `None`:
    /// `(?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3)
    /// AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')` binding `q.owner.map(|a| a.0)`,
    /// `q.status.map(|s| s.as_str())`, `q.plan.map(|p| p.0)`, `q.search.as_deref()`; the page adds
    /// `ORDER BY {order_by(q.sort)} LIMIT ?5 OFFSET ?6`; each row through `self.load`.
    async fn list(&self, q: &UserQuery, offset: i64, limit: i64) -> Result<(Vec<User>, i64)> {
        let rows = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLUMNS} FROM users WHERE (?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3) AND (?4 IS NULL OR username LIKE '%' || ?4 || '%') ORDER BY {} LIMIT ?5 OFFSET ?6",
            order_by(q.sort)
        ))
        .bind(q.owner.map(|a| a.0))
        .bind(q.status.map(|s| s.as_str()))
        .bind(q.plan.map(|p| p.0))
        .bind(q.search.as_deref())
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.0)
        .await?;

        let total = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE (?1 IS NULL OR owner_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR plan_id = ?3) AND (?4 IS NULL OR username LIKE '%' || ?4 || '%')")
        .bind(q.owner.map(|a| a.0))
        .bind(q.status.map(|s| s.as_str()))
        .bind(q.plan.map(|p| p.0))
        .bind(q.search.as_deref())
        .fetch_one(&self.0)
        .await?;

        let mut users = Vec::with_capacity(rows.len());
        for r in rows {
            users.push(self.load(r).await?);
        }

        Ok((users, total))
    }

    /// `SELECT COUNT(*), COALESCE(SUM(data_limit), 0) FROM users WHERE owner_id = ? AND (? IS NULL OR id != ?)`
    /// as `(i64, i64)`, binding `owner.0`, `except.map(|u| u.0)` twice; `QuotaUsage { users, traffic: Bytes::new(sum)? }`.
    async fn quota_usage(&self, owner: AdminId, except: Option<UserId>) -> Result<QuotaUsage> {
        let (users, sum) = sqlx::query_as::<_, (i64, i64)>("SELECT COUNT(*), COALESCE(SUM(data_limit), 0) FROM users WHERE owner_id = ? AND (? IS NULL OR id != ?)")
        .bind(owner.0)
        .bind(except.map(|u| u.0))
        .bind(except.map(|u| u.0))
        .fetch_one(&self.0)
        .await?;

        Ok(QuotaUsage {
            users,
            traffic: Bytes::new(sum).context("sum of data limits")?,
        })
    }

    async fn connectable(&self) -> Result<Vec<User>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM users WHERE status IN ('active', 'on_hold') ORDER BY id"))
            .fetch_all(&self.0)
            .await?;
        let mut users = Vec::with_capacity(rows.len());
        for r in rows {
            users.push(self.load(r).await?);
        }
        Ok(users)
    }

    async fn expiring(&self, now: UnixTime, until: UnixTime) -> Result<Vec<UserId>> {
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM users WHERE status = 'active' AND expire_at > ? AND expire_at <= ? ORDER BY id")
            .bind(now.secs())
            .bind(until.secs())
            .fetch_all(&self.0)
            .await?;
        Ok(ids.into_iter().map(UserId).collect())
    }

    async fn due(&self, now: UnixTime) -> Result<Vec<UserId>> {
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM users WHERE (status = 'active' AND expire_at <= ?1) \
             OR (status = 'on_hold' AND on_hold_until <= ?1) \
             OR (status IN ('limited', 'expired') AND EXISTS (SELECT 1 FROM user_plans q WHERE q.user_id = users.id)) \
             OR next_reset_at <= ?1 OR delete_at <= ?1 \
             ORDER BY id",
        )
        .bind(now.secs())
        .fetch_all(&self.0)
        .await?;
        Ok(ids.into_iter().map(UserId).collect())
    }
}
