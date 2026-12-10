//! VPN users, their protocol credentials, plan queues and bulk operations.

use serde::{Deserialize, Serialize};

use super::double_option;
use super::plan::ResetStrategy;

/// `disabled` and `on_hold` are set by people (and `on_hold` ends by itself); `limited`,
/// `expired` and `active` follow from the limits (see `service::lifecycle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Disabled,
    Limited,
    Expired,
    OnHold,
}

/// A row of `users`.
#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct DbUser {
    pub id: i64,
    pub username: String,
    pub owner_id: Option<i64>,
    pub status: UserStatus,
    pub plan_id: Option<i64>,
    pub data_limit: Option<i64>,
    pub reset_strategy: ResetStrategy,
    pub expire_at: Option<i64>,
    pub on_hold_duration: Option<i64>,
    pub on_hold_until: Option<i64>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub used_traffic: i64,
    pub lifetime_traffic: i64,
    pub traffic_reset_at: i64,
    pub online_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Protocols a user has credentials for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl Protocol {
    #[allow(dead_code)] // used by the jobs (stage 5)
    pub const ALL: [Protocol; 4] = [Protocol::Vless, Protocol::Vmess, Protocol::Trojan, Protocol::Shadowsocks];
}

/// A row of `user_credentials`.
#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow)]
pub struct Credential {
    #[serde(skip)]
    pub user_id: i64,
    pub protocol: Protocol,
    pub secret: String,
    pub created_at: i64,
}

/// A row of `user_plans`.
#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow)]
pub struct QueuedPlan {
    pub id: i64,
    #[serde(skip)]
    pub user_id: i64,
    pub plan_id: i64,
    pub position: i64,
    pub carry_over: bool,
    pub created_at: i64,
}

/// A user as the API shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct UserView {
    pub id: i64,
    pub username: String,
    pub owner_id: Option<i64>,
    pub status: UserStatus,
    pub plan_id: Option<i64>,
    pub data_limit: Option<i64>,
    pub reset_strategy: ResetStrategy,
    pub expire_at: Option<i64>,
    pub on_hold_duration: Option<i64>,
    pub on_hold_until: Option<i64>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub used_traffic: i64,
    pub lifetime_traffic: i64,
    pub traffic_reset_at: i64,
    pub online_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub credentials: Vec<Credential>,
}

impl UserView {
    pub fn new(u: &DbUser, credentials: Vec<Credential>) -> Self {
        UserView {
            id: u.id,
            username: u.username.clone(),
            owner_id: u.owner_id,
            status: u.status,
            plan_id: u.plan_id,
            data_limit: u.data_limit,
            reset_strategy: u.reset_strategy,
            expire_at: u.expire_at,
            on_hold_duration: u.on_hold_duration,
            on_hold_until: u.on_hold_until,
            device_limit: u.device_limit,
            ip_limit: u.ip_limit,
            note: u.note.clone(),
            used_traffic: u.used_traffic,
            lifetime_traffic: u.lifetime_traffic,
            traffic_reset_at: u.traffic_reset_at,
            online_at: u.online_at,
            created_at: u.created_at,
            updated_at: u.updated_at,
            credentials,
        }
    }
}

/// Body of `POST /users` (and the template of a bulk create, without `username`).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct UserCreate {
    #[serde(default)]
    pub username: String,
    /// Owner admin; only owners may set it (default: the creator).
    #[serde(default)]
    pub owner_id: Option<i64>,
    /// Applied after the fields below, so it overrides them.
    #[serde(default)]
    pub plan_id: Option<i64>,
    #[serde(default)]
    pub data_limit: Option<i64>,
    #[serde(default)]
    pub reset_strategy: ResetStrategy,
    #[serde(default)]
    pub expire_at: Option<i64>,
    /// Makes the user `on_hold`: valid this many seconds from its first connection.
    #[serde(default)]
    pub on_hold_duration: Option<i64>,
    #[serde(default)]
    pub on_hold_until: Option<i64>,
    #[serde(default)]
    pub device_limit: Option<i64>,
    #[serde(default)]
    pub ip_limit: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
    /// Created disabled.
    #[serde(default)]
    pub disabled: bool,
}

/// Body of `PATCH /users/{id}`: absent fields stay, `null` clears.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct UserPatch {
    /// `true` disables; `false` enables (the status then follows from the limits).
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub owner_id: Option<i64>,
    #[serde(default, deserialize_with = "double_option")]
    pub data_limit: Option<Option<i64>>,
    #[serde(default)]
    pub reset_strategy: Option<ResetStrategy>,
    #[serde(default, deserialize_with = "double_option")]
    pub expire_at: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub device_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub ip_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub note: Option<Option<String>>,
}

/// Sort orders of the user list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserSort {
    #[default]
    Id,
    IdDesc,
    Username,
    ExpireAt,
    UsedTraffic,
    UsedTrafficDesc,
    OnlineAtDesc,
}

/// Filters of the user list; `None` matches everything.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UserFilter {
    pub owner_id: Option<i64>,
    pub status: Option<UserStatus>,
    pub plan_id: Option<i64>,
    /// Case-insensitive substring of the user name.
    pub search: Option<String>,
    pub sort: UserSort,
}

/// What a bulk request does to every listed user.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BulkAction {
    Disable,
    Enable,
    Delete,
    ResetTraffic,
    RevokeCredentials,
    AddDays { days: i64 },
    AddTraffic { bytes: i64 },
    SetPlan { plan_id: i64, #[serde(default)] carry_over: bool },
}

/// Body of `POST /users/bulk`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct BulkRequest {
    pub ids: Vec<i64>,
    #[serde(flatten)]
    pub action: BulkAction,
}

/// One user a bulk request could not change.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BulkFailure {
    pub id: i64,
    pub error: &'static str,
    pub message: String,
}

/// Answer of `POST /users/bulk`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct BulkResult {
    pub done: Vec<i64>,
    pub failed: Vec<BulkFailure>,
}

/// Body of `POST /users/bulk-create`: users `{prefix}{start}`, `{prefix}{start+1}`, …
#[derive(Clone, Debug, Deserialize)]
pub struct UserBulkCreate {
    pub prefix: String,
    #[serde(default = "one")]
    pub start: i64,
    pub count: i64,
    #[serde(flatten)]
    pub template: UserCreate,
}

fn one() -> i64 {
    1
}

/// Body of `POST /users/{id}/plans`.
#[derive(Clone, Debug, Deserialize)]
pub struct QueuePlanBody {
    pub plan_id: i64,
    #[serde(default)]
    pub carry_over: bool,
}
