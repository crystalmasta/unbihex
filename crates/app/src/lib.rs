//! Application layer: use cases over the domain crates. It checks who may do what, moves data
//! between contexts (plan terms from the catalog into a user, reseller quotas from iam into
//! subscribers), wraps domain events into envelopes and hands everything to the ports.

pub mod catalog;
pub mod error;
pub mod events;
pub mod iam;
pub mod limiter;
pub mod ports;
pub mod subscribers;

use std::sync::Arc;

use panel_iam::{Admin, Role};
use panel_kernel::{Clock, Random, UnixTime};
use panel_subscribers::{ResellerQuota, Viewer};

pub use error::{AppError, AppResult, ErrorKind};
pub use events::{DomainEvent, Envelope};

use crate::limiter::LoginLimiter;
use crate::ports::{AdminRepo, AuditLog, PasswordHasher, PlanRepo, SessionRepo, TokenService, UserRepo};

/// Lifetimes of tokens and other knobs.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Access tokens, minutes.
    pub access_minutes: i64,
    /// Sessions (refresh tokens), days since the last refresh.
    pub refresh_days: i64,
    /// Issuer shown by authenticator apps.
    pub totp_issuer: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings { access_minutes: 15, refresh_days: 30, totp_issuer: "Unbihex Panel".into() }
    }
}

/// Everything the use cases need; built once by the binary (composition root).
pub struct App {
    pub admins: Arc<dyn AdminRepo>,
    pub sessions: Arc<dyn SessionRepo>,
    pub plans: Arc<dyn PlanRepo>,
    pub users: Arc<dyn UserRepo>,
    pub audit: Arc<dyn AuditLog>,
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
