//! Ports: what the application needs from the outside world. `panel-infra` implements them
//! on SQLite, bcrypt and JWT. Every `save`/`delete` stores the aggregate and the envelopes
//! (audit log, outbox) in one transaction.

use anyhow::Result;
use async_trait::async_trait;
use panel_catalog::{AllowedPlans, Plan};
use panel_iam::{Admin, PasswordHash, PlainPassword, Role, Session};
use panel_kernel::{AdminId, PlanId, UnixTime, UserId};
use panel_subscribers::{QuotaUsage, User, UserStatus};
use serde_json::Value;

use crate::events::Envelope;

#[async_trait]
pub trait AdminRepo: Send + Sync {
    /// A fresh id (never handed out twice).
    async fn next_id(&self) -> Result<AdminId>;
    async fn get(&self, id: AdminId) -> Result<Option<Admin>>;
    /// Case-insensitive.
    async fn by_username(&self, username: &str) -> Result<Option<Admin>>;
    async fn count_active_owners(&self) -> Result<i64>;
    /// Ordered by id; `search` is a case-insensitive substring of the name. With the total.
    async fn list(&self, offset: i64, limit: i64, search: Option<&str>) -> Result<(Vec<Admin>, i64)>;
    /// Inserts or updates.
    async fn save(&self, admin: &Admin, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: AdminId, events: &[Envelope]) -> Result<()>;
}

#[async_trait]
pub trait SessionRepo: Send + Sync {
    async fn get(&self, id: &str) -> Result<Option<Session>>;
    /// Inserts or updates.
    async fn save(&self, session: &Session, events: &[Envelope]) -> Result<()>;
    /// Revokes every live session of the admin but `keep`; how many.
    async fn revoke_all(&self, admin: AdminId, keep: Option<&str>, now: UnixTime) -> Result<u64>;
    /// Live sessions, most recently used first.
    async fn list_live(&self, admin: AdminId, now: UnixTime) -> Result<Vec<Session>>;
}

#[async_trait]
pub trait PlanRepo: Send + Sync {
    async fn next_id(&self) -> Result<PlanId>;
    async fn get(&self, id: PlanId) -> Result<Option<Plan>>;
    /// Case-insensitive.
    async fn by_name(&self, name: &str) -> Result<Option<Plan>>;
    /// Ordered by id; `Some(ids)` keeps only those.
    async fn list(&self, only: Option<&[PlanId]>) -> Result<Vec<Plan>>;
    async fn save(&self, plan: &Plan, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: PlanId, events: &[Envelope]) -> Result<()>;
    async fn allowed(&self, admin: AdminId) -> Result<AllowedPlans>;
    async fn set_allowed(&self, admin: AdminId, plans: &AllowedPlans, events: &[Envelope]) -> Result<()>;
}

/// Sort orders of the user list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UserSort {
    #[default]
    Id,
    IdDesc,
    Username,
    /// Never-expiring last.
    ExpireAt,
    UsedTraffic,
    UsedTrafficDesc,
    /// Never-online last.
    OnlineAtDesc,
}

/// Filters of the user list; `None` matches everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserQuery {
    pub owner: Option<AdminId>,
    pub status: Option<UserStatus>,
    pub plan: Option<PlanId>,
    /// Case-insensitive substring of the name.
    pub search: Option<String>,
    pub sort: UserSort,
}

#[async_trait]
pub trait UserRepo: Send + Sync {
    async fn next_id(&self) -> Result<UserId>;
    /// A fresh id for a plan-queue entry.
    async fn next_queue_id(&self) -> Result<i64>;
    async fn get(&self, id: UserId) -> Result<Option<User>>;
    async fn by_username(&self, username: &str) -> Result<Option<User>>;
    /// The user with its credentials and queue; inserts or updates.
    async fn save(&self, user: &User, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: UserId, events: &[Envelope]) -> Result<()>;
    async fn list(&self, q: &UserQuery, offset: i64, limit: i64) -> Result<(Vec<User>, i64)>;
    /// What the users of `owner` take from its quota, user `except` left out.
    async fn quota_usage(&self, owner: AdminId, except: Option<UserId>) -> Result<QuotaUsage>;
}

/// A line of the audit log as it is read back.
#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub id: i64,
    pub at: UnixTime,
    pub admin_id: Option<AdminId>,
    pub admin_username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub details: Option<Value>,
    pub ip: Option<String>,
}

#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Events that change no aggregate (a failed login).
    async fn record(&self, events: &[Envelope]) -> Result<()>;
    /// Newest first; `action` exact or, ending with `.*`, a prefix. With the total.
    async fn list(&self, offset: i64, limit: i64, admin: Option<AdminId>, action: Option<&str>) -> Result<(Vec<AuditEntry>, i64)>;
}

/// bcrypt behind a port: slow on purpose, so implementations run it off the async threads.
#[async_trait]
pub trait PasswordHasher: Send + Sync {
    async fn hash(&self, password: &PlainPassword) -> Result<PasswordHash>;
    async fn verify(&self, password: &str, hash: &PasswordHash) -> bool;
}

/// What an access token says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessClaims {
    pub admin: AdminId,
    pub session: String,
    pub role: Role,
}

/// Short-lived signed access tokens.
pub trait TokenService: Send + Sync {
    fn issue(&self, claims: &AccessClaims, now: UnixTime, ttl_secs: i64) -> Result<String>;
    /// `None` for a bad signature, a wrong shape or an expired token.
    fn verify(&self, token: &str, now: UnixTime) -> Option<AccessClaims>;
}
