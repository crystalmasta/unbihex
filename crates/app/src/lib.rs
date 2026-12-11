//! Application layer: use cases over the domain crates. It checks who may do what, moves data
//! between contexts (plan terms from the catalog into a user, reseller quotas from iam into
//! subscribers), wraps domain events into envelopes and hands everything to the ports.

pub mod alerts;
pub mod catalog;
pub mod core;
pub mod error;
pub mod events;
pub mod formats;
pub mod iam;
pub mod limiter;
pub mod maintenance;
pub mod marzban;
pub mod metrics;
pub mod network;
pub mod nodes;
pub mod notices;
pub mod notify;
pub mod portal;
pub mod prefs;
pub mod subscription;
pub mod ports;
pub mod subscribers;
pub mod usage;

use std::sync::Arc;

use panel_iam::{Admin, Role};
use panel_kernel::{Clock, Random, UnixTime};
use panel_subscribers::{ResellerQuota, Viewer};

pub use error::{AppError, AppResult, ErrorKind};
pub use events::{DomainEvent, Envelope};

use crate::alerts::Alerts;
use crate::limiter::LoginLimiter;
use crate::ports::{AccessRepo, AdminRepo, AuditLog, Core, SettingsRepo, HostRepo, InboundRepo, Outbox, PasswordHasher, PlanRepo, RealityKeys, SessionRepo, TokenService, UsageRepo, UserRepo, WebhookRepo, DeliveryRepo, Sender, NodeRepo, NodeConnector, LegacyRepo, MetricsRepo};

/// Lifetimes of tokens and other knobs.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Access tokens, minutes.
    pub access_minutes: i64,
    /// Sessions (refresh tokens), days since the last refresh.
    pub refresh_days: i64,
    /// Issuer shown by authenticator apps.
    pub totp_issuer: String,
    /// VLESS flow every user gets in the core (`xtls-rprx-vision` or empty).
    pub vless_flow: String,
    /// Bot token for Telegram logins into the portal (and alarms).
    pub telegram_bot_token: Option<String>,
    /// Portal sessions, days.
    pub portal_days: i64,
    /// The panel runs a core itself (with every enabled inbound); off when only nodes do.
    pub local_core: bool,
    /// Bearer token `/metrics` asks for; `None`: no token (the admin listener is local).
    pub metrics_token: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { access_minutes: 15, refresh_days: 30, totp_issuer: "Unbihex Panel".into(), vless_flow: "xtls-rprx-vision".into(), telegram_bot_token: None, portal_days: 30, local_core: true, metrics_token: None }
    }
}

/// Everything the use cases need; built once by the binary (composition root).
pub struct App {
    pub admins: Arc<dyn AdminRepo>,
    pub sessions: Arc<dyn SessionRepo>,
    pub plans: Arc<dyn PlanRepo>,
    pub users: Arc<dyn UserRepo>,
    pub audit: Arc<dyn AuditLog>,
    pub inbounds: Arc<dyn InboundRepo>,
    pub hosts: Arc<dyn HostRepo>,
    pub outbox: Arc<dyn Outbox>,
    pub core: Arc<dyn Core>,
    pub keys: Arc<dyn RealityKeys>,
    pub access: Arc<dyn AccessRepo>,
    /// Daily traffic history.
    pub usage: Arc<dyn UsageRepo>,
    pub webhooks: Arc<dyn WebhookRepo>,
    pub deliveries: Arc<dyn DeliveryRepo>,
    /// HTTP and the panel's Telegram bot, for notifications.
    pub sender: Arc<dyn Sender>,
    pub nodes: Arc<dyn NodeRepo>,
    pub connector: Arc<dyn NodeConnector>,
    /// Which nodes answer (in memory).
    pub fleet: crate::nodes::Fleet,
    /// Marzban links after an import.
    pub legacy: Arc<dyn LegacyRepo>,
    pub metrics: Arc<dyn MetricsRepo>,
    /// Panel settings (`prefs::PanelSettings`).
    pub prefs: Arc<dyn SettingsRepo>,
    pub alerts: Alerts,
    pub hasher: Arc<dyn PasswordHasher>,
    pub tokens: Arc<dyn TokenService>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn Random>,
    pub limiter: LoginLimiter,
    pub settings: Settings,
}

/// A logged-in, enabled admin with a live session, and where the request came from.
#[derive(Clone, Debug)]
pub struct Actor {
    pub admin: Admin,
    pub session: String,
    pub ip: Option<String>,
}

impl Actor {
    pub fn is_owner(&self) -> bool {
        self.admin.role() == Role::Owner
    }

    pub fn viewer(&self) -> Viewer {
        if self.is_owner() { Viewer::Owner } else { Viewer::Reseller(self.admin.id()) }
    }

    /// Owners have no quota.
    pub fn quota(&self) -> ResellerQuota {
        if self.is_owner() {
            return ResellerQuota::default();
        }
        let q = self.admin.quota();
        ResellerQuota { max_users: q.max_users, max_traffic: q.max_traffic }
    }

    pub fn owner_only(&self, what: &str) -> AppResult<()> {
        if self.is_owner() { Ok(()) } else { Err(AppError::forbidden(format!("Only owners {what}"))) }
    }

    /// Wraps events this admin caused.
    pub fn envelopes(&self, at: UnixTime, events: impl IntoIterator<Item = DomainEvent>) -> Vec<Envelope> {
        events
            .into_iter()
            .map(|event| Envelope {
                at,
                actor: Some(self.admin.id()),
                actor_name: Some(self.admin.username().to_string()),
                ip: self.ip.clone(),
                event,
            })
            .collect()
    }
}

/// Wraps events of the system (no admin).
pub fn system_envelopes(at: UnixTime, events: impl IntoIterator<Item = DomainEvent>) -> Vec<Envelope> {
    events.into_iter().map(|event| Envelope { at, actor: None, actor_name: None, ip: None, event }).collect()
}

impl App {
    pub fn now(&self) -> UnixTime {
        self.clock.now()
    }
}
