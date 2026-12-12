//! Ports: what the application needs from the outside world. `panel-infra` implements them
//! on SQLite, bcrypt and JWT. Every `save`/`delete` stores the aggregate and the envelopes
//! (audit log, outbox) in one transaction.

use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use panel_catalog::{AllowedPlans, Plan};
use panel_iam::{Admin, PasswordHash, PlainPassword, Role, Session};
use panel_kernel::{AdminId, HostId, InboundId, NodeId, PlanId, UnixTime, UserId};
use panel_network::{Host, Inbound, InboundSpec, Node, NodeSpec};
use panel_subscribers::{Device, PortalSession, QuotaUsage, Subscription, User, UserStatus};
use serde_json::Value;

use crate::events::Envelope;
use crate::notify::{Delivery, NewDelivery, Webhook};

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
    async fn by_telegram(&self, telegram_id: i64) -> Result<Option<User>>;
    /// The user with its credentials and queue; inserts or updates.
    async fn save(&self, user: &User, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: UserId, events: &[Envelope]) -> Result<()>;
    async fn list(&self, q: &UserQuery, offset: i64, limit: i64) -> Result<(Vec<User>, i64)>;
    /// What the users of `owner` take from its quota, user `except` left out.
    async fn quota_usage(&self, owner: AdminId, except: Option<UserId>) -> Result<QuotaUsage>;
    /// Users the core lets in (`active` and `on_hold`), with their credentials.
    async fn connectable(&self) -> Result<Vec<User>>;
    /// Users a time check may change at `now`: active ones whose time is over, on_hold ones
    /// whose `on_hold_until` passed, limited or expired ones with a queued plan, and those
    /// whose scheduled reset or auto-delete is due.
    async fn due(&self, now: UnixTime) -> Result<Vec<UserId>>;
    /// Active users expiring after `now` and by `until` (for reminders).
    async fn expiring(&self, now: UnixTime, until: UnixTime) -> Result<Vec<UserId>>;
}

/// Traffic of one user on one UTC day (`day` = unix seconds / 86400).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DailyUsage {
    pub day: i64,
    pub up: u64,
    pub down: u64,
}

/// Daily traffic history; kept after users are deleted.
#[async_trait]
pub trait UsageRepo: Send + Sync {
    /// Adds `(user, up, down)` to `day` of `node` (0: the panel's own core), in one transaction.
    async fn add(&self, node: i64, day: i64, items: &[(UserId, u64, u64)]) -> Result<()>;
    /// One user's days from `from` to `to` inclusive, oldest first; days without traffic left out.
    async fn user_daily(&self, user: UserId, from: i64, to: i64) -> Result<Vec<DailyUsage>>;
    /// Every user's traffic summed per day, `owner` keeping only that admin's current users.
    async fn total_daily(&self, owner: Option<AdminId>, from: i64, to: i64) -> Result<Vec<DailyUsage>>;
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

#[async_trait]
pub trait InboundRepo: Send + Sync {
    async fn next_id(&self) -> Result<InboundId>;
    async fn get(&self, id: InboundId) -> Result<Option<Inbound>>;
    async fn by_tag(&self, tag: &str) -> Result<Option<Inbound>>;
    /// Ordered by id.
    async fn list(&self) -> Result<Vec<Inbound>>;
    async fn save(&self, inbound: &Inbound, events: &[Envelope]) -> Result<()>;
    /// Its hosts go with it.
    async fn delete(&self, id: InboundId, events: &[Envelope]) -> Result<()>;
}

#[async_trait]
pub trait HostRepo: Send + Sync {
    async fn next_id(&self) -> Result<HostId>;
    async fn get(&self, id: HostId) -> Result<Option<Host>>;
    /// Ordered by id; `Some(inbound)` keeps that inbound's hosts.
    async fn list(&self, inbound: Option<InboundId>) -> Result<Vec<Host>>;
    async fn save(&self, host: &Host, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: HostId, events: &[Envelope]) -> Result<()>;
}

/// A user as the core needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUser {
    /// The panel's user id.
    pub key: String,
    /// VLESS UUID.
    pub uuid: String,
    pub flow: String,
    pub max_ips: Option<u32>,
    /// Trojan password.
    pub trojan: Option<String>,
    /// Shadowsocks 2022 user key (32 bytes, base64).
    pub ss: Option<String>,
    /// VMess UUID.
    pub vmess: Option<String>,
}

/// Traffic since the previous batch: `(key, up, down)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoreTraffic {
    pub seq: u64,
    pub items: Vec<(String, u64, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreOnline {
    pub key: String,
    pub connections: u32,
    pub ips: Vec<String>,
}

/// A core the panel drives to the desired state: the in-process one (`LocalCore`) or, from
/// stage 7, a node.
#[async_trait]
pub trait Core: Send + Sync {
    /// Runs exactly these inbounds; others stop, changed ones restart.
    async fn set_inbounds(&self, inbounds: &[InboundSpec]) -> Result<()>;
    /// Exactly these users; unchanged ones keep their connections.
    async fn set_users(&self, users: &[CoreUser]) -> Result<()>;
    async fn upsert_user(&self, user: &CoreUser) -> Result<()>;
    /// Cuts the user's connections; an unknown key is fine.
    async fn remove_user(&self, key: &str) -> Result<()>;
    async fn take_traffic(&self) -> Result<CoreTraffic>;
    async fn online(&self) -> Result<Vec<CoreOnline>>;
    /// How the machine is doing; the in-process core knows nothing of it.
    async fn info(&self) -> Result<CoreInfo> {
        Ok(CoreInfo::default())
    }
}

/// What a node says about itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CoreInfo {
    pub version: String,
    pub uptime_secs: u64,
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
}

/// How a node answered the last time the panel asked.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeHealth {
    pub connected: bool,
    /// Why it did not answer.
    pub error: Option<String>,
    pub checked_at: UnixTime,
    /// When it last answered.
    pub seen_at: Option<UnixTime>,
    pub info: Option<CoreInfo>,
}

#[async_trait]
pub trait NodeRepo: Send + Sync {
    async fn next_id(&self) -> Result<NodeId>;
    async fn get(&self, id: NodeId) -> Result<Option<Node>>;
    /// Ordered by id.
    async fn list(&self) -> Result<Vec<Node>>;
    async fn save(&self, node: &Node, events: &[Envelope]) -> Result<()>;
    async fn delete(&self, id: NodeId, events: &[Envelope]) -> Result<()>;
    /// The last traffic batch the panel took from the node (0 at first).
    async fn last_seq(&self, id: NodeId) -> Result<u64>;
    async fn set_last_seq(&self, id: NodeId, seq: u64) -> Result<()>;
    async fn health(&self, id: NodeId) -> Result<Option<NodeHealth>>;
    async fn set_health(&self, id: NodeId, h: &NodeHealth) -> Result<()>;
}

/// Opens links to nodes with the panel's client certificate, pinning each node's certificate.
pub trait NodeConnector: Send + Sync {
    /// A core on the node; traffic batches up to `last_seq` count as taken. Links are reused
    /// while the address and fingerprint stay the same.
    fn connect(&self, id: NodeId, spec: &NodeSpec, last_seq: u64) -> Result<Arc<dyn Core>>;
    /// SHA-256 of the panel's client certificate: nodes are started with it.
    fn panel_fingerprint(&self) -> String;
}

/// An outbox row as a consumer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: i64,
    pub at: UnixTime,
    pub kind: String,
    pub user: Option<UserId>,
    /// [`Envelope::payload`].
    pub payload: Value,
}

/// The outbox read by consumers, each with its own cursor.
#[async_trait]
pub trait Outbox: Send + Sync {
    /// Rows after the consumer's cursor, oldest first.
    async fn pending(&self, consumer: &str, limit: i64) -> Result<Vec<OutboxItem>>;
    /// Moves the consumer's cursor to `up_to`.
    async fn ack(&self, consumer: &str, up_to: i64) -> Result<()>;
}

/// X25519 keys of REALITY, base64url.
pub trait RealityKeys: Send + Sync {
    /// `(private, public)`.
    fn generate(&self) -> (String, String);
    /// The public key of a private one; `None` for a key that is not 32 bytes of base64.
    fn public_of(&self, private: &str) -> Option<String>;
}

/// Where owner alarms go (Telegram, the log).
#[async_trait]
pub trait AlertSink: Send + Sync {
    async fn send(&self, text: &str) -> Result<()>;
}

/// Subscription links, devices and portal sessions of users.
#[async_trait]
pub trait AccessRepo: Send + Sync {
    async fn next_subscription_id(&self) -> Result<i64>;
    /// The user's links, newest first.
    async fn subscriptions(&self, user: UserId) -> Result<Vec<Subscription>>;
    async fn subscription_by_token(&self, token: &str) -> Result<Option<Subscription>>;
    /// Inserts or updates.
    async fn save_subscription(&self, s: &Subscription) -> Result<()>;
    /// Ordered by id.
    async fn devices(&self, user: UserId) -> Result<Vec<Device>>;
    /// A device with id 0 is inserted under a fresh id; returns the id.
    async fn save_device(&self, d: &Device) -> Result<i64>;
    /// False when the user has no such device.
    async fn delete_device(&self, user: UserId, id: i64) -> Result<bool>;
    async fn portal_session(&self, id: &str) -> Result<Option<PortalSession>>;
    async fn save_portal_session(&self, s: &PortalSession) -> Result<()>;
    /// The user's portal password (bcrypt), if set.
    async fn portal_password(&self, user: UserId) -> Result<Option<PasswordHash>>;
    /// `None` removes it.
    async fn set_portal_password(&self, user: UserId, hash: Option<&PasswordHash>, now: UnixTime) -> Result<()>;
}

/// Panel-wide settings, stored as JSON by key.
#[async_trait]
pub trait SettingsRepo: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Value>>;
    async fn set(&self, key: &str, value: &Value) -> Result<()>;
}

#[async_trait]
pub trait WebhookRepo: Send + Sync {
    async fn next_id(&self) -> Result<i64>;
    async fn get(&self, id: i64) -> Result<Option<Webhook>>;
    /// Ordered by id.
    async fn list(&self) -> Result<Vec<Webhook>>;
    /// Inserts or updates.
    async fn save(&self, w: &Webhook) -> Result<()>;
    /// False when there was no such webhook; its deliveries go with it.
    async fn delete(&self, id: i64) -> Result<bool>;
}

#[async_trait]
pub trait DeliveryRepo: Send + Sync {
    /// Stores the deliveries (due at `now`) and, when given, moves the consumer's outbox cursor
    /// to `up_to`, in one transaction.
    async fn enqueue(&self, items: &[NewDelivery], now: UnixTime, ack: Option<(&str, i64)>) -> Result<()>;
    /// Unfinished deliveries due by `now`, the longest waiting first.
    async fn due(&self, now: UnixTime, limit: i64) -> Result<Vec<Delivery>>;
    /// It went: one more attempt, finished at `now`, ok.
    async fn sent(&self, id: i64, now: UnixTime) -> Result<()>;
    /// It failed: one more attempt and the error; tried again at `next_at`, or finished (not ok)
    /// at `now` when `None`.
    async fn failed(&self, id: i64, error: &str, next_at: Option<UnixTime>, now: UnixTime) -> Result<()>;
    /// Newest first, with the total.
    async fn list(&self, offset: i64, limit: i64) -> Result<(Vec<Delivery>, i64)>;
    /// Deletes deliveries finished before `before`; how many.
    async fn purge(&self, before: UnixTime) -> Result<u64>;
}

/// Where notifications leave the panel.
#[async_trait]
pub trait Sender: Send + Sync {
    /// POSTs a JSON body with extra headers; an answer other than 2xx is an error. Errors never
    /// carry the URL (Discord webhook URLs are secrets).
    async fn post_json(&self, url: &str, body: &str, headers: &[(String, String)]) -> Result<()>;
    /// A message from the panel's bot; an error when no bot token is set. Errors never carry
    /// the token.
    async fn telegram(&self, chat_id: i64, text: &str) -> Result<()>;
}

/// What stays of Marzban after an import: the secret of its links and which users may still
/// use them.
#[async_trait]
pub trait LegacyRepo: Send + Sync {
    async fn marzban_secret(&self) -> Result<Option<String>>;
    async fn set_marzban_secret(&self, secret: &str) -> Result<()>;
    /// `None`: the user has no Marzban links; `Some(t)`: links made before `t` were revoked
    /// in Marzban (`Some(None)`: none were).
    async fn marzban_user(&self, user: UserId) -> Result<Option<Option<UnixTime>>>;
    async fn set_marzban_user(&self, user: UserId, revoked_at: Option<UnixTime>) -> Result<()>;
    async fn forget_marzban_user(&self, user: UserId) -> Result<()>;
}

/// What the database says for the metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DbMetrics {
    /// `(status, users)` for every status that has users.
    pub users_by_status: Vec<(String, i64)>,
    /// Sum of `used_traffic` (since the last resets) of every user.
    pub used_traffic: i64,
    /// Sum of `lifetime_traffic` of every user.
    pub lifetime_traffic: i64,
    pub deliveries_pending: i64,
    pub deliveries_failed: i64,
    /// Outbox rows the core sync has not taken yet.
    pub outbox_lag: i64,
    pub nodes_enabled: i64,
    pub nodes_connected: i64,
}

#[async_trait]
pub trait MetricsRepo: Send + Sync {
    async fn snapshot(&self) -> Result<DbMetrics>;
}
