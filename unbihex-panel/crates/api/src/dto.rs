//! JSON of API v1: request bodies (turned into app inputs) and answers (made from aggregates).
//! The shapes are the API contract: field names and value forms must not change.

use panel_app::ports::UserSort;
use panel_iam::Role;
use panel_kernel::ResetStrategy;
use panel_subscribers::UserStatus;

pub use crate::convert::*;
pub use crate::access_convert::*;
pub use crate::net_convert::*;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// For `Option<Option<T>>` patch fields: `Some(None)` for an explicit `null`, `None` (with
/// `#[serde(default)]`) for an absent field.
fn double_option<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

// ---------------------------------------------------------------- enums on the wire

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleDto {
    Owner,
    Admin,
}

impl From<RoleDto> for Role {
    fn from(r: RoleDto) -> Role {
        match r {
            RoleDto::Owner => Role::Owner,
            RoleDto::Admin => Role::Admin,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetDto {
    #[default]
    NoReset,
    Day,
    Week,
    Month,
    Year,
}

impl From<ResetDto> for ResetStrategy {
    fn from(r: ResetDto) -> ResetStrategy {
        match r {
            ResetDto::NoReset => ResetStrategy::NoReset,
            ResetDto::Day => ResetStrategy::Day,
            ResetDto::Week => ResetStrategy::Week,
            ResetDto::Month => ResetStrategy::Month,
            ResetDto::Year => ResetStrategy::Year,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusDto {
    Active,
    Disabled,
    Limited,
    Expired,
    OnHold,
}

impl From<StatusDto> for UserStatus {
    fn from(s: StatusDto) -> UserStatus {
        match s {
            StatusDto::Active => UserStatus::Active,
            StatusDto::Disabled => UserStatus::Disabled,
            StatusDto::Limited => UserStatus::Limited,
            StatusDto::Expired => UserStatus::Expired,
            StatusDto::OnHold => UserStatus::OnHold,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDto {
    #[default]
    Id,
    IdDesc,
    Username,
    ExpireAt,
    UsedTraffic,
    UsedTrafficDesc,
    OnlineAtDesc,
}

impl From<SortDto> for UserSort {
    fn from(s: SortDto) -> UserSort {
        match s {
            SortDto::Id => UserSort::Id,
            SortDto::IdDesc => UserSort::IdDesc,
            SortDto::Username => UserSort::Username,
            SortDto::ExpireAt => UserSort::ExpireAt,
            SortDto::UsedTraffic => UserSort::UsedTraffic,
            SortDto::UsedTrafficDesc => UserSort::UsedTrafficDesc,
            SortDto::OnlineAtDesc => UserSort::OnlineAtDesc,
        }
    }
}

// ---------------------------------------------------------------- answers

/// One page of a list with the total number of matches.
#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
}

#[derive(Debug, Serialize)]
pub struct TokensView {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    /// Always `"bearer"`.
    pub token_type: &'static str,
}

/// An admin without its hash and TOTP secret.
#[derive(Debug, Serialize)]
pub struct AdminView {
    pub id: i64,
    pub username: String,
    /// `"owner"` / `"admin"`.
    pub role: &'static str,
    pub disabled: bool,
    pub totp_enabled: bool,
    pub max_users: Option<i64>,
    /// Bytes.
    pub max_traffic: Option<i64>,
    pub telegram_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Serialize)]
pub struct LoginAnswer {
    #[serde(flatten)]
    pub tokens: TokensView,
    pub admin: AdminView,
}

#[derive(Debug, Serialize)]
pub struct SessionView {
    pub id: String,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// The session the request is made with.
    pub current: bool,
}

#[derive(Debug, Serialize)]
pub struct TotpSetupView {
    pub secret: String,
    pub otpauth_url: String,
}

#[derive(Debug, Serialize)]
pub struct PlanView {
    pub id: i64,
    pub name: String,
    pub data_limit: Option<i64>,
    pub duration_days: Option<i64>,
    /// `no_reset`, `day`, `week`, `month`, `year`.
    pub reset_strategy: &'static str,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AllowedPlansBody {
    pub plan_ids: Vec<i64>,
}

#[derive(Debug, Serialize)]
pub struct CredentialView {
    /// `vless`, `vmess`, `trojan`, `shadowsocks`.
    pub protocol: &'static str,
    pub secret: String,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct UserView {
    pub id: i64,
    pub username: String,
    pub owner_id: Option<i64>,
    /// `active`, `disabled`, `limited`, `expired`, `on_hold`.
    pub status: &'static str,
    pub plan_id: Option<i64>,
    pub data_limit: Option<i64>,
    pub reset_strategy: &'static str,
    pub expire_at: Option<i64>,
    pub on_hold_duration: Option<i64>,
    pub on_hold_until: Option<i64>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub telegram_id: Option<i64>,
    pub auto_delete_days: Option<i64>,
    /// When the status last changed.
    pub status_at: i64,
    /// The next scheduled traffic reset.
    pub next_reset_at: Option<i64>,
    /// When auto-delete removes the user.
    pub delete_at: Option<i64>,
    pub used_traffic: i64,
    pub lifetime_traffic: i64,
    pub traffic_reset_at: i64,
    pub online_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub credentials: Vec<CredentialView>,
}

#[derive(Debug, Serialize)]
pub struct QueuedPlanView {
    pub id: i64,
    pub plan_id: i64,
    /// 1 for the plan that comes next.
    pub position: i64,
    pub carry_over: bool,
    pub created_at: i64,
}

#[derive(Debug, Serialize)]
pub struct BulkFailureView {
    pub id: i64,
    pub error: &'static str,
    pub message: String,
}

#[derive(Debug, Serialize)]
pub struct BulkResultView {
    pub done: Vec<i64>,
    pub failed: Vec<BulkFailureView>,
}

#[derive(Debug, Serialize)]
pub struct AuditView {
    pub id: i64,
    pub at: i64,
    pub admin_id: Option<i64>,
    pub admin_username: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub details: Option<Value>,
    pub ip: Option<String>,
}

// ---------------------------------------------------------------- requests

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RefreshBody {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpCodeBody {
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct TotpDisableBody {
    pub password: String,
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordBody {
    pub current: String,
    pub new: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminCreateBody {
    pub username: String,
    pub password: String,
    pub role: RoleDto,
    #[serde(default)]
    pub max_users: Option<i64>,
    #[serde(default)]
    pub max_traffic: Option<i64>,
    #[serde(default)]
    pub telegram_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AdminPatchBody {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub role: Option<RoleDto>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    pub max_users: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub max_traffic: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub telegram_id: Option<Option<i64>>,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub search: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PlanCreateBody {
    pub name: String,
    #[serde(default)]
    pub data_limit: Option<i64>,
    #[serde(default)]
    pub duration_days: Option<i64>,
    #[serde(default)]
    pub reset_strategy: ResetDto,
    #[serde(default)]
    pub device_limit: Option<i64>,
    #[serde(default)]
    pub ip_limit: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PlanPatchBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    pub data_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub duration_days: Option<Option<i64>>,
    #[serde(default)]
    pub reset_strategy: Option<ResetDto>,
    #[serde(default, deserialize_with = "double_option")]
    pub device_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub ip_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub note: Option<Option<String>>,
}

/// Also the template of a bulk create (then without `username`).
#[derive(Clone, Debug, Default, Deserialize)]
pub struct UserCreateBody {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub owner_id: Option<i64>,
    #[serde(default)]
    pub plan_id: Option<i64>,
    #[serde(default)]
    pub data_limit: Option<i64>,
    #[serde(default)]
    pub reset_strategy: ResetDto,
    #[serde(default)]
    pub expire_at: Option<i64>,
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
    #[serde(default)]
    pub telegram_id: Option<i64>,
    #[serde(default)]
    pub auto_delete_days: Option<i64>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct UserPatchBody {
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub owner_id: Option<i64>,
    #[serde(default, deserialize_with = "double_option")]
    pub data_limit: Option<Option<i64>>,
    #[serde(default)]
    pub reset_strategy: Option<ResetDto>,
    #[serde(default, deserialize_with = "double_option")]
    pub expire_at: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub device_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub ip_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub note: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub telegram_id: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub auto_delete_days: Option<Option<i64>>,
}

#[derive(Debug, Deserialize)]
pub struct UsersQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub status: Option<StatusDto>,
    pub owner_id: Option<i64>,
    pub plan_id: Option<i64>,
    pub search: Option<String>,
    pub sort: Option<SortDto>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BulkActionBody {
    Disable,
    Enable,
    Delete,
    ResetTraffic,
    RevokeCredentials,
    AddDays { days: i64 },
    AddTraffic { bytes: i64 },
    SetPlan { plan_id: i64, #[serde(default)] carry_over: bool },
}

#[derive(Debug, Deserialize)]
pub struct BulkBody {
    pub ids: Vec<i64>,
    #[serde(flatten)]
    pub action: BulkActionBody,
}

#[derive(Debug, Deserialize)]
pub struct BulkCreateBody {
    pub prefix: String,
    #[serde(default = "one")]
    pub start: i64,
    pub count: i64,
    #[serde(flatten)]
    pub template: UserCreateBody,
}

fn one() -> i64 {
    1
}

#[derive(Debug, Deserialize)]
pub struct QueuePlanBody {
    pub plan_id: i64,
    #[serde(default)]
    pub carry_over: bool,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub admin_id: Option<i64>,
    pub action: Option<String>,
}

/// `(offset >= 0, 1 <= limit <= 500)`, defaults 0 and 50.
pub fn paging(offset: Option<i64>, limit: Option<i64>) -> (i64, i64) {
    (offset.unwrap_or(0).max(0), limit.unwrap_or(50).clamp(1, 500))
}

// ---------------------------------------------------------------- network (stage 3)

fn any_address() -> String {
    "0.0.0.0".into()
}

fn yes() -> bool {
    true
}

/// How an inbound is secured; `type` tells which.
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SecurityBody {
    Reality {
        dest: String,
        server_names: Vec<String>,
        /// Empty: the panel makes a key pair.
        #[serde(default)]
        private_key: String,
        /// Empty: the panel makes one random id.
        #[serde(default)]
        short_ids: Vec<String>,
    },
    Tls {
        certificate_file: String,
        key_file: String,
    },
    /// Shadowsocks 2022; an empty key: the panel makes one.
    Shadowsocks {
        #[serde(default)]
        server_key: String,
    },
}

/// Body of `POST /inbounds` and `PUT /inbounds/{id}` (the whole inbound).
#[derive(Clone, Debug, Deserialize)]
pub struct InboundBody {
    pub tag: String,
    /// `vless` (default) or `trojan`.
    #[serde(default)]
    pub protocol: ProtocolDto,
    #[serde(default = "any_address")]
    pub listen: String,
    pub port: u16,
    pub security: SecurityBody,
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// The private key never leaves the panel.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SecurityView {
    Reality { dest: String, server_names: Vec<String>, public_key: String, short_ids: Vec<String> },
    Tls { certificate_file: String, key_file: String },
    /// Clients have the server key in their password anyway.
    Shadowsocks { server_key: String },
}

#[derive(Debug, Serialize)]
pub struct InboundView {
    pub id: i64,
    pub tag: String,
    /// `vless` or `trojan`.
    pub protocol: &'static str,
    pub listen: String,
    pub port: u16,
    pub security: SecurityView,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Body of `POST /hosts` and `PUT /hosts/{id}`.
#[derive(Clone, Debug, Deserialize)]
pub struct HostBody {
    pub inbound_id: i64,
    pub remark: String,
    pub address: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct HostView {
    pub id: i64,
    pub inbound_id: i64,
    pub remark: String,
    pub address: String,
    pub port: Option<u16>,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct HostsQuery {
    pub inbound_id: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct OnlineView {
    /// The user's id.
    pub user_id: i64,
    pub connections: u32,
    pub ips: Vec<String>,
}

// ---------------------------------------------------------------- subscriptions and portal (stage 4)

#[derive(Debug, Deserialize)]
pub struct SubQuery {
    /// `links`, `singbox` or `clash`; else by User-Agent.
    pub format: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SubInfoView {
    pub username: String,
    pub status: &'static str,
    pub used_traffic: i64,
    pub data_limit: Option<i64>,
    pub expire_at: Option<i64>,
    pub online_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PortalLinkBody {
    /// A subscription link or its token.
    pub link: String,
}

#[derive(Debug, Serialize)]
pub struct PortalLoginView {
    pub token: String,
    pub expires_in: i64,
    /// Always `"bearer"`.
    pub token_type: &'static str,
}

/// The user as the portal shows it: no credentials, no notes.
#[derive(Debug, Serialize)]
pub struct PortalMeView {
    pub username: String,
    pub status: &'static str,
    pub used_traffic: i64,
    pub data_limit: Option<i64>,
    pub expire_at: Option<i64>,
    pub online_at: Option<i64>,
    pub plan_id: Option<i64>,
    pub device_limit: Option<i64>,
    pub created_at: i64,
}

/// A device; its hwid is not shown.
#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub id: i64,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub model: Option<String>,
    pub app_version: Option<String>,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Serialize)]
pub struct LinksView {
    pub links: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LinkView {
    pub link: String,
}

#[derive(Debug, Serialize)]
pub struct PortalInfoView {
    pub title: String,
    pub support_url: Option<String>,
    pub announcements: Vec<String>,
    pub link_login: bool,
    pub telegram_login: bool,
    pub password_login: bool,
    /// The bot of the Telegram Login Widget.
    pub telegram_bot: Option<String>,
}

/// `?days=` of usage history; default 30.
#[derive(Debug, Deserialize)]
pub struct UsageQuery {
    pub days: Option<i64>,
}

/// Traffic of one UTC day.
#[derive(Debug, Serialize)]
pub struct DailyUsageView {
    /// `YYYY-MM-DD`.
    pub date: String,
    pub up: u64,
    pub down: u64,
}

/// A webhook with its secret (owners only see it).
#[derive(Debug, Serialize)]
pub struct WebhookView {
    pub id: i64,
    pub url: String,
    /// Key of the `x-unbihex-signature` HMAC.
    pub secret: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct WebhookCreateBody {
    pub url: String,
    /// Kinds (`user.created`) or prefixes (`user.`); empty: every event.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct WebhookPatchBody {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub events: Option<Vec<String>>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub rotate_secret: bool,
}

/// A delivery without its body; Discord targets are hidden (their URL is a secret).
#[derive(Debug, Serialize)]
pub struct DeliveryView {
    pub id: i64,
    pub outbox_id: i64,
    /// `webhook`, `telegram`, `discord`.
    pub channel: &'static str,
    pub target: String,
    pub webhook_id: Option<i64>,
    pub attempts: i64,
    pub next_at: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub done_at: Option<i64>,
    pub ok: bool,
}

/// A node as owners set it.
#[derive(Debug, Deserialize)]
pub struct NodeBody {
    pub name: String,
    pub address: String,
    #[serde(default = "default_node_port")]
    pub api_port: u16,
    /// SHA-256 of the node's certificate (the node prints it at start).
    pub cert_sha256: String,
    /// Traffic counts times this / 1000; 1000 by default.
    #[serde(default = "default_permille")]
    pub usage_permille: i64,
    #[serde(default)]
    pub inbound_ids: Vec<i64>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn default_node_port() -> u16 {
    62050
}

fn default_permille() -> i64 {
    1000
}

#[derive(Debug, Serialize)]
pub struct NodeInfoView {
    pub version: String,
    pub uptime_secs: u64,
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
}

#[derive(Debug, Serialize)]
pub struct NodeView {
    pub id: i64,
    pub name: String,
    pub address: String,
    pub api_port: u16,
    pub cert_sha256: String,
    pub usage_permille: i64,
    pub inbound_ids: Vec<i64>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// `null` until the first check.
    pub connected: Option<bool>,
    pub error: Option<String>,
    pub checked_at: Option<i64>,
    pub seen_at: Option<i64>,
    pub info: Option<NodeInfoView>,
}

#[derive(Debug, Serialize)]
pub struct PanelCertView {
    /// Goes into `NODE_PANEL_CERT_SHA256` of every node.
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtocolDto {
    #[default]
    Vless,
    Trojan,
    Shadowsocks,
    Vmess,
}

impl From<ProtocolDto> for panel_network::InboundProtocol {
    fn from(p: ProtocolDto) -> Self {
        match p {
            ProtocolDto::Vless => panel_network::InboundProtocol::Vless,
            ProtocolDto::Trojan => panel_network::InboundProtocol::Trojan,
            ProtocolDto::Shadowsocks => panel_network::InboundProtocol::Shadowsocks,
            ProtocolDto::Vmess => panel_network::InboundProtocol::Vmess,
        }
    }
}

/// A QR code of a subscription link, as SVG.
#[derive(Debug, Serialize)]
pub struct QrView {
    pub link: String,
    pub svg: String,
}

/// The QR code of `text` as SVG (dark modules on white, at least 256 px).
pub fn qr_svg(text: &str) -> Result<String, crate::ApiError> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| crate::ApiError::from(panel_app::AppError::invalid("The link is too long for a QR code")))?;
    Ok(code.render::<qrcode::render::svg::Color<'_>>().min_dimensions(256, 256).dark_color(qrcode::render::svg::Color("#000000")).light_color(qrcode::render::svg::Color("#ffffff")).build())
}

#[derive(Debug, Deserialize)]
pub struct PortalPasswordLoginBody {
    pub username: String,
    pub password: String,
}

/// A new portal password; `null` removes it.
#[derive(Debug, Deserialize)]
pub struct PortalPasswordBody {
    pub password: Option<String>,
}
