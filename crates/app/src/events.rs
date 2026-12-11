//! Domain events of every context in one envelope (when, by whom, from where) and the audit
//! projection: the only place that decides what the audit log says about an event.

use panel_catalog::CatalogEvent;
use panel_iam::IamEvent;
use panel_kernel::{AdminId, UnixTime, UserId};
use panel_network::NetworkEvent;
use panel_subscribers::UserEvent;
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainEvent {
    Iam(IamEvent),
    Catalog(CatalogEvent),
    Subscribers(UserEvent),
    Network(NetworkEvent),
    Notify(WebhookEvent),
}

/// Changes of webhooks (they are not aggregates of a domain crate, but where events go is
/// worth an audit line).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebhookEvent {
    /// `host`: the URL's host only (paths may hold tokens).
    Created { webhook: i64, host: String },
    Updated { webhook: i64, host: String, secret_rotated: bool },
    Deleted { webhook: i64 },
}

/// An event with its circumstances; repositories store envelopes (audit log and outbox) in the
/// same transaction as the aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub at: UnixTime,
    /// The admin who did it; `None` for the system.
    pub actor: Option<AdminId>,
    /// The actor's name, or the name typed in a failed login.
    pub actor_name: Option<String>,
    pub ip: Option<String>,
    pub event: DomainEvent,
}

impl Envelope {
    /// Stable name of the event in the outbox: `iam.logged_in`, `user.status_changed`, …
    pub fn kind(&self) -> &'static str {
        match &self.event {
            DomainEvent::Iam(e) => match e {
                IamEvent::AdminBootstrapped { .. } => "iam.admin_bootstrapped",
                IamEvent::AdminCreated { .. } => "iam.admin_created",
                IamEvent::AdminUpdated { .. } => "iam.admin_updated",
                IamEvent::AdminDeleted { .. } => "iam.admin_deleted",
                IamEvent::PasswordChanged { .. } => "iam.password_changed",
                IamEvent::TotpEnabled { .. } => "iam.totp_enabled",
                IamEvent::TotpDisabled { .. } => "iam.totp_disabled",
                IamEvent::LoggedIn { .. } => "iam.logged_in",
                IamEvent::LoginFailed { .. } => "iam.login_failed",
                IamEvent::LoggedOut { .. } => "iam.logged_out",
                IamEvent::RefreshReused { .. } => "iam.refresh_reused",
            },
            DomainEvent::Catalog(e) => match e {
                CatalogEvent::PlanCreated { .. } => "catalog.plan_created",
                CatalogEvent::PlanUpdated { .. } => "catalog.plan_updated",
                CatalogEvent::PlanDeleted { .. } => "catalog.plan_deleted",
                CatalogEvent::AllowedPlansSet { .. } => "catalog.allowed_plans_set",
            },
            DomainEvent::Subscribers(e) => match e {
                UserEvent::Created { .. } => "user.created",
                UserEvent::Updated { .. } => "user.updated",
                UserEvent::Deleted { .. } => "user.deleted",
                UserEvent::TrafficReset { .. } => "user.traffic_reset",
                UserEvent::CredentialsRevoked { .. } => "user.credentials_revoked",
                UserEvent::Extended { .. } => "user.extended",
                UserEvent::TrafficAdded { .. } => "user.traffic_added",
                UserEvent::PlanApplied { .. } => "user.plan_applied",
                UserEvent::PlanQueued { .. } => "user.plan_queued",
                UserEvent::PlanUnqueued { .. } => "user.plan_unqueued",
                UserEvent::NextPlanStarted { .. } => "user.next_plan_started",
                UserEvent::StatusChanged { .. } => "user.status_changed",
                UserEvent::Reminded { .. } => "user.reminded",
                UserEvent::Imported { .. } => "user.imported",
            },
            DomainEvent::Notify(e) => match e {
                WebhookEvent::Created { .. } => "notify.webhook_created",
                WebhookEvent::Updated { .. } => "notify.webhook_updated",
                WebhookEvent::Deleted { .. } => "notify.webhook_deleted",
            },
            DomainEvent::Network(e) => match e {
                NetworkEvent::InboundCreated { .. } => "network.inbound_created",
                NetworkEvent::InboundUpdated { .. } => "network.inbound_updated",
                NetworkEvent::InboundDeleted { .. } => "network.inbound_deleted",
                NetworkEvent::HostCreated { .. } => "network.host_created",
                NetworkEvent::HostUpdated { .. } => "network.host_updated",
                NetworkEvent::HostDeleted { .. } => "network.host_deleted",
                NetworkEvent::NodeCreated { .. } => "network.node_created",
                NetworkEvent::NodeUpdated { .. } => "network.node_updated",
                NetworkEvent::NodeDeleted { .. } => "network.node_deleted",
            },
        }
    }

    /// The user an event is about, for consumers of the outbox (the core sync).
    pub fn user(&self) -> Option<UserId> {
        match &self.event {
            DomainEvent::Subscribers(e) => Some(match e {
                UserEvent::Created { user, .. }
                | UserEvent::Updated { user, .. }
                | UserEvent::Deleted { user, .. }
                | UserEvent::TrafficReset { user }
                | UserEvent::CredentialsRevoked { user }
                | UserEvent::Extended { user, .. }
                | UserEvent::TrafficAdded { user, .. }
                | UserEvent::PlanApplied { user, .. }
                | UserEvent::PlanQueued { user, .. }
                | UserEvent::PlanUnqueued { user, .. }
                | UserEvent::NextPlanStarted { user, .. }
                | UserEvent::StatusChanged { user, .. }
                | UserEvent::Reminded { user, .. }
                | UserEvent::Imported { user, .. } => *user,
            }),
            _ => None,
        }
    }

    /// The event as JSON for the outbox and webhooks: `kind`, `at`, `user_id`, `actor_id`,
    /// `actor` (name), `target` and `details` (what the audit log says, the statuses of a
    /// status change, the threshold of a reminder). Never secrets, never addresses.
    pub fn payload(&self) -> Value {
        let (target, mut details) = match audit_record(&self.event) {
            Some(r) => (r.target, r.details.unwrap_or_else(|| json!({}))),
            None => (None, json!({})),
        };
        match &self.event {
            DomainEvent::Subscribers(UserEvent::StatusChanged { from, to, .. }) => details = json!({ "from": from.as_str(), "to": to.as_str() }),
            DomainEvent::Subscribers(UserEvent::Reminded { kind, threshold, .. }) => details = json!({ "kind": kind.as_str(), "threshold": threshold }),
            _ => {}
        }
        json!({
            "kind": self.kind(),
            "at": self.at.secs(),
            "user_id": self.user().map(|u| u.0),
            "actor_id": self.actor.map(|a| a.0),
            "actor": self.actor_name,
            "target": target,
            "details": details,
        })
    }
}

/// One line of the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub action: &'static str,
    pub target: Option<String>,
    pub details: Option<Value>,
}

fn rec(action: &'static str, target: String, details: Option<Value>) -> Option<AuditRecord> {
    Some(AuditRecord { action, target: Some(target), details })
}

/// What the audit log says about an event; `None` for events it does not record (status
/// changes the limits caused, for example).
pub fn audit_record(e: &DomainEvent) -> Option<AuditRecord> {
    match e {
        DomainEvent::Iam(e) => match e {
            IamEvent::AdminBootstrapped { admin } => rec("admin.bootstrap", format!("admin:{admin}"), None),
            IamEvent::AdminCreated { admin, username, role } => {
                rec("admin.create", format!("admin:{admin}"), Some(json!({ "username": username, "role": role.as_str() })))
            }
            IamEvent::AdminUpdated { admin, fields } => rec("admin.update", format!("admin:{admin}"), Some(json!({ "fields": fields }))),
            IamEvent::AdminDeleted { admin, username } => rec("admin.delete", format!("admin:{admin}"), Some(json!({ "username": username }))),
            IamEvent::PasswordChanged { admin } => rec("auth.password", format!("admin:{admin}"), None),
            IamEvent::TotpEnabled { admin } => rec("auth.totp_enable", format!("admin:{admin}"), None),
            IamEvent::TotpDisabled { admin } => rec("auth.totp_disable", format!("admin:{admin}"), None),
            IamEvent::LoggedIn { session, .. } => rec("auth.login", format!("session:{session}"), None),
            IamEvent::LoginFailed { .. } => Some(AuditRecord { action: "auth.login_failed", target: None, details: None }),
            IamEvent::LoggedOut { session, .. } => rec("auth.logout", format!("session:{session}"), None),
            IamEvent::RefreshReused { session, .. } => rec("auth.refresh_reused", format!("session:{session}"), None),
        },
        DomainEvent::Catalog(e) => match e {
            CatalogEvent::PlanCreated { plan, name } => rec("plan.create", format!("plan:{plan}"), Some(json!({ "name": name }))),
            CatalogEvent::PlanUpdated { plan, fields } => rec("plan.update", format!("plan:{plan}"), Some(json!({ "fields": fields }))),
            CatalogEvent::PlanDeleted { plan } => rec("plan.delete", format!("plan:{plan}"), None),
            CatalogEvent::AllowedPlansSet { admin, plans } => {
                let ids: Vec<i64> = plans.iter().map(|p| p.0).collect();
                rec("admin.plans", format!("admin:{admin}"), Some(json!({ "plan_ids": ids })))
            }
        },
        DomainEvent::Subscribers(e) => match e {
            UserEvent::Created { user, username } => rec("user.create", format!("user:{user}"), Some(json!({ "username": username }))),
            UserEvent::Updated { user, fields } => rec("user.update", format!("user:{user}"), Some(json!({ "fields": fields }))),
            UserEvent::Deleted { user, username } => rec("user.delete", format!("user:{user}"), Some(json!({ "username": username }))),
            UserEvent::TrafficReset { user } => rec("user.reset", format!("user:{user}"), None),
            UserEvent::CredentialsRevoked { user } => rec("user.revoke", format!("user:{user}"), None),
            UserEvent::Extended { user, days } => rec("user.extend", format!("user:{user}"), Some(json!({ "days": days }))),
            UserEvent::TrafficAdded { user, bytes } => rec("user.add_traffic", format!("user:{user}"), Some(json!({ "bytes": bytes }))),
            UserEvent::PlanApplied { user, plan, carry_over } => {
                rec("user.plan", format!("user:{user}"), Some(json!({ "plan_id": plan.0, "carry_over": carry_over })))
            }
            UserEvent::PlanQueued { user, plan, .. } => rec("user.plan_queue", format!("user:{user}"), Some(json!({ "plan_id": plan.0 }))),
            UserEvent::PlanUnqueued { user, queued } => rec("user.plan_unqueue", format!("user:{user}"), Some(json!({ "queued_id": queued }))),
            UserEvent::NextPlanStarted { user, plan } => rec("user.plan_next", format!("user:{user}"), Some(json!({ "plan_id": plan.0 }))),
            UserEvent::Imported { user, username } => rec("user.import", format!("user:{user}"), Some(json!({ "username": username }))),
            UserEvent::StatusChanged { .. } | UserEvent::Reminded { .. } => None,
        },
        DomainEvent::Notify(e) => match e {
            WebhookEvent::Created { webhook, host } => rec("webhook.create", format!("webhook:{webhook}"), Some(json!({ "host": host }))),
            WebhookEvent::Updated { webhook, host, secret_rotated } => {
                rec("webhook.update", format!("webhook:{webhook}"), Some(json!({ "host": host, "secret_rotated": secret_rotated })))
            }
            WebhookEvent::Deleted { webhook } => rec("webhook.delete", format!("webhook:{webhook}"), None),
        },
        DomainEvent::Network(e) => match e {
            NetworkEvent::InboundCreated { inbound, tag } => rec("inbound.create", format!("inbound:{inbound}"), Some(json!({ "tag": tag }))),
            NetworkEvent::InboundUpdated { inbound, tag } => rec("inbound.update", format!("inbound:{inbound}"), Some(json!({ "tag": tag }))),
            NetworkEvent::InboundDeleted { inbound, tag } => rec("inbound.delete", format!("inbound:{inbound}"), Some(json!({ "tag": tag }))),
            NetworkEvent::HostCreated { host, inbound } => rec("host.create", format!("host:{host}"), Some(json!({ "inbound_id": inbound.0 }))),
            NetworkEvent::HostUpdated { host } => rec("host.update", format!("host:{host}"), None),
            NetworkEvent::HostDeleted { host } => rec("host.delete", format!("host:{host}"), None),
            NetworkEvent::NodeCreated { node, name } => rec("node.create", format!("node:{node}"), Some(json!({ "name": name }))),
            NetworkEvent::NodeUpdated { node, name } => rec("node.update", format!("node:{node}"), Some(json!({ "name": name }))),
            NetworkEvent::NodeDeleted { node, name } => rec("node.delete", format!("node:{node}"), Some(json!({ "name": name }))),
        },
    }
}
