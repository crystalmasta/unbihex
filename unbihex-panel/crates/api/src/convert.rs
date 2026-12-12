//! Conversions between the JSON of API v1 (`dto`) and the app: aggregates into views, bodies
//! into use-case inputs.

use panel_app::catalog::{NewPlanInput, PlanPatchInput};
use panel_app::iam::{AdminPatchInput, NewAdminInput, SessionInfo, Tokens};
use panel_app::ports::{AuditEntry, UserQuery};
use panel_app::subscribers::{BulkAction, BulkResult, NewUserInput, UserPatchInput};
use panel_catalog::Plan;
use panel_iam::Admin;
use panel_kernel::{AdminId, PlanId};
use panel_subscribers::{QueuedPlan, User};

use crate::dto::*;

/// `TokensView` with `token_type: "bearer"`.
pub fn tokens_view(t: Tokens) -> TokensView {
    TokensView {
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        expires_in: t.expires_in,
        token_type: "bearer",
    }
}

/// Every field from `a.state()`: `s.id.0`, `s.username.to_string()`, `s.role.as_str()`,
/// `s.quota.max_users`, `s.quota.max_traffic.map(|b| b.get())`, times `.secs()`.
pub fn admin_view(a: &Admin) -> AdminView {
    let s = a.state();
    AdminView {
        id: s.id.0,
        username: s.username.to_string(),
        role: s.role.as_str(),
        disabled: s.disabled,
        totp_enabled: s.totp_enabled,
        max_users: s.quota.max_users,
        max_traffic: s.quota.max_traffic.map(|b| b.get()),
        telegram_id: s.telegram_id,
        created_at: s.created_at.secs(),
        updated_at: s.updated_at.secs(),
    }
}

/// From `info.state` (times `.secs()`) and `info.current`.
pub fn session_view(info: &SessionInfo) -> SessionView {
    let state = &info.state;
    SessionView {
        id: state.id.clone(),
        created_at: state.created_at.secs(),
        last_used_at: state.last_used_at.secs(),
        expires_at: state.expires_at.secs(),
        ip: state.ip.clone(),
        user_agent: state.user_agent.clone(),
        current: info.current,
    }
}

/// From `p.state()`: `s.id.0`, `s.spec.name.clone()`, `s.spec.data_limit.map(|b| b.get())`,
/// `s.spec.reset.as_str()`, the other spec fields as they are, times `.secs()`.
pub fn plan_view(p: &Plan) -> PlanView {
    let s = p.state();
    let spec = &s.spec;
    PlanView {
        id: s.id.0,
        name: spec.name.clone(),
        data_limit: spec.data_limit.map(|b| b.get()),
        duration_days: spec.duration_days,
        reset_strategy: spec.reset.as_str(),
        device_limit: spec.device_limit,
        ip_limit: spec.ip_limit,
        note: spec.note.clone(),
        created_at: s.created_at.secs(),
        updated_at: s.updated_at.secs(),
    }
}

/// Every field from `u.state()` in [`UserView`]'s order: ids `.0`, `status.as_str()`,
/// `reset.as_str()`, `Bytes` `.get()`, times `.secs()` (`Option`s with `.map`); credentials
/// as `CredentialView { protocol: c.protocol.as_str(), secret: c.secret.clone(), created_at }`.
pub fn user_view(u: &User) -> UserView {
    let s = u.state();
    let credentials = s.credentials.iter().map(|c| CredentialView {
        protocol: c.protocol.as_str(),
        secret: c.secret.clone(),
        created_at: c.created_at.secs(),
    }).collect();
    UserView {
        id: s.id.0,
        username: s.username.to_string(),
        owner_id: s.owner.map(|o| o.0),
        status: s.status.as_str(),
        plan_id: s.plan.map(|p| p.0),
        data_limit: s.data_limit.map(|b| b.get()),
        reset_strategy: s.reset.as_str(),
        expire_at: s.expire_at.map(|t| t.secs()),
        on_hold_duration: s.on_hold_duration,
        on_hold_until: s.on_hold_until.map(|t| t.secs()),
        device_limit: s.device_limit,
        ip_limit: s.ip_limit,
        note: s.note.clone(),
        telegram_id: s.telegram_id,
        auto_delete_days: s.auto_delete_days,
        status_at: s.status_at.secs(),
        next_reset_at: u.next_reset_at().map(|t| t.secs()),
        delete_at: u.delete_at().map(|t| t.secs()),
        used_traffic: s.used.get(),
        lifetime_traffic: s.lifetime.get(),
        traffic_reset_at: s.traffic_reset_at.secs(),
        online_at: s.online_at.map(|t| t.secs()),
        created_at: s.created_at.secs(),
        updated_at: s.updated_at.secs(),
        credentials,
    }
}

/// Queue entries with `position` = index + 1.
pub fn queue_view(queue: &[QueuedPlan]) -> Vec<QueuedPlanView> {
    queue.iter().enumerate().map(|(i, q)| QueuedPlanView {
        id: q.id,
        plan_id: q.plan.0,
        position: i as i64 + 1,
        carry_over: q.carry_over,
        created_at: q.created_at.secs(),
    }).collect()
}

pub fn bulk_view(r: BulkResult) -> BulkResultView {
    BulkResultView {
        done: r.done,
        failed: r.failed.into_iter().map(|f| BulkFailureView {
            id: f.id,
            error: f.error,
            message: f.message,
        }).collect(),
    }
}

/// `admin_id.map(|a| a.0)`, `at.secs()`, the rest as it is.
pub fn audit_view(e: &AuditEntry) -> AuditView {
    AuditView {
        id: e.id,
        at: e.at.secs(),
        admin_id: e.admin_id.map(|a| a.0),
        admin_username: e.admin_username.clone(),
        action: e.action.clone(),
        target: e.target.clone(),
        details: e.details.clone(),
        ip: e.ip.clone(),
    }
}

/// Field by field; `role.into()`.
pub fn admin_input(b: AdminCreateBody) -> NewAdminInput {
    NewAdminInput {
        username: b.username,
        password: b.password,
        role: b.role.into(),
        max_users: b.max_users,
        max_traffic: b.max_traffic,
        telegram_id: b.telegram_id,
    }
}

/// Field by field; `role.map(Into::into)`.
pub fn admin_patch(b: AdminPatchBody) -> AdminPatchInput {
    AdminPatchInput {
        password: b.password,
        role: b.role.map(Into::into),
        disabled: b.disabled,
        max_users: b.max_users,
        max_traffic: b.max_traffic,
        telegram_id: b.telegram_id,
    }
}

/// `reset: b.reset_strategy.into()`, the rest field by field.
pub fn plan_input(b: PlanCreateBody) -> NewPlanInput {
    NewPlanInput {
        name: b.name,
        data_limit: b.data_limit,
        duration_days: b.duration_days,
        reset: b.reset_strategy.into(),
        device_limit: b.device_limit,
        ip_limit: b.ip_limit,
        note: b.note,
    }
}

/// `reset: b.reset_strategy.map(Into::into)`, the rest field by field.
pub fn plan_patch(b: PlanPatchBody) -> PlanPatchInput {
    PlanPatchInput {
        name: b.name,
        data_limit: b.data_limit,
        duration_days: b.duration_days,
        reset: b.reset_strategy.map(Into::into),
        device_limit: b.device_limit,
        ip_limit: b.ip_limit,
        note: b.note,
    }
}

/// `owner: b.owner_id.map(AdminId)`, `plan: b.plan_id.map(PlanId)`, `reset: b.reset_strategy.into()`,
/// the rest field by field.
pub fn user_input(b: UserCreateBody) -> NewUserInput {
    NewUserInput {
        username: b.username,
        owner: b.owner_id.map(AdminId),
        plan: b.plan_id.map(PlanId),
        data_limit: b.data_limit,
        reset: b.reset_strategy.into(),
        expire_at: b.expire_at,
        on_hold_duration: b.on_hold_duration,
        on_hold_until: b.on_hold_until,
        device_limit: b.device_limit,
        ip_limit: b.ip_limit,
        note: b.note,
        telegram_id: b.telegram_id,
        auto_delete_days: b.auto_delete_days,
        disabled: b.disabled,
    }
}

/// `owner: b.owner_id.map(AdminId)`, `reset: b.reset_strategy.map(Into::into)`, the rest field by field.
pub fn user_patch(b: UserPatchBody) -> UserPatchInput {
    UserPatchInput {
        owner: b.owner_id.map(AdminId),
        data_limit: b.data_limit,
        reset: b.reset_strategy.map(Into::into),
        expire_at: b.expire_at,
        device_limit: b.device_limit,
        ip_limit: b.ip_limit,
        note: b.note,
        telegram_id: b.telegram_id,
        auto_delete_days: b.auto_delete_days,
        disabled: b.disabled,
    }
}

/// `UserQuery { owner, status, plan, search, sort }` from the query (`sort` default `Id`).
pub fn user_query(q: &UsersQuery) -> UserQuery {
    UserQuery {
        owner: q.owner_id.map(AdminId),
        status: q.status.map(Into::into),
        plan: q.plan_id.map(PlanId),
        search: q.search.clone(),
        sort: q.sort.unwrap_or(SortDto::Id).into(),
    }
}

/// `AddDays { days }` → `BulkAction::AddDays(days)`, `AddTraffic { bytes }` → `AddTraffic(bytes)`,
/// `SetPlan { plan_id, carry_over }` → `SetPlan { plan: PlanId(plan_id), carry_over }`, the rest by name.
pub fn bulk_action(b: BulkActionBody) -> BulkAction {
    match b {
        BulkActionBody::Disable => BulkAction::Disable,
        BulkActionBody::Enable => BulkAction::Enable,
        BulkActionBody::Delete => BulkAction::Delete,
        BulkActionBody::ResetTraffic => BulkAction::ResetTraffic,
        BulkActionBody::RevokeCredentials => BulkAction::RevokeCredentials,
        BulkActionBody::AddDays { days } => BulkAction::AddDays(days),
        BulkActionBody::AddTraffic { bytes } => BulkAction::AddTraffic(bytes),
        BulkActionBody::SetPlan { plan_id, carry_over } => BulkAction::SetPlan {
            plan: PlanId(plan_id),
            carry_over,
        },
    }
}

/// `YYYY-MM-DD` of a UTC day number (days since 1970-01-01), by the civil-from-days formula.
pub fn date_of_day(day: i64) -> String {
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn daily_view(d: &panel_app::ports::DailyUsage) -> DailyUsageView {
    DailyUsageView { date: date_of_day(d.day), up: d.up, down: d.down }
}

pub fn webhook_view(w: &panel_app::notify::Webhook) -> WebhookView {
    WebhookView {
        id: w.id,
        url: w.url.clone(),
        secret: w.secret.clone(),
        events: w.events.clone(),
        enabled: w.enabled,
        created_at: w.created_at.secs(),
        updated_at: w.updated_at.secs(),
    }
}

pub fn webhook_input(b: WebhookCreateBody) -> panel_app::notify::WebhookInput {
    panel_app::notify::WebhookInput { url: b.url, events: b.events, enabled: b.enabled }
}

pub fn webhook_patch(b: WebhookPatchBody) -> panel_app::notify::WebhookPatch {
    panel_app::notify::WebhookPatch { url: b.url, events: b.events, enabled: b.enabled, rotate_secret: b.rotate_secret }
}

pub fn delivery_view(d: &panel_app::notify::Delivery) -> DeliveryView {
    use panel_app::notify::Channel;
    DeliveryView {
        id: d.id,
        outbox_id: d.outbox_id,
        channel: d.channel.as_str(),
        target: if d.channel == Channel::Discord { "discord".into() } else { d.target.clone() },
        webhook_id: d.webhook_id,
        attempts: d.attempts,
        next_at: d.next_at.secs(),
        last_error: d.last_error.clone(),
        created_at: d.created_at.secs(),
        done_at: d.done_at.map(|t| t.secs()),
        ok: d.ok,
    }
}

pub fn node_spec(b: NodeBody) -> panel_network::NodeSpec {
    panel_network::NodeSpec {
        name: b.name,
        address: b.address,
        api_port: b.api_port,
        cert_sha256: b.cert_sha256,
        usage_permille: b.usage_permille,
        inbounds: b.inbound_ids.into_iter().map(panel_kernel::InboundId).collect(),
        enabled: b.enabled,
    }
}

pub fn node_view(v: &panel_app::nodes::NodeView) -> NodeView {
    let s = v.node.state();
    let h = v.health.as_ref();
    NodeView {
        id: s.id.0,
        name: s.spec.name.clone(),
        address: s.spec.address.clone(),
        api_port: s.spec.api_port,
        cert_sha256: s.spec.cert_sha256.clone(),
        usage_permille: s.spec.usage_permille,
        inbound_ids: s.spec.inbounds.iter().map(|i| i.0).collect(),
        enabled: s.spec.enabled,
        created_at: s.created_at.secs(),
        updated_at: s.updated_at.secs(),
        connected: h.map(|h| h.connected),
        error: h.and_then(|h| h.error.clone()),
        checked_at: h.map(|h| h.checked_at.secs()),
        seen_at: h.and_then(|h| h.seen_at.map(|t| t.secs())),
        info: h.and_then(|h| h.info.as_ref()).map(|i| NodeInfoView {
            version: i.version.clone(),
            uptime_secs: i.uptime_secs,
            cpu_percent: i.cpu_percent,
            mem_used: i.mem_used,
            mem_total: i.mem_total,
            net_rx: i.net_rx,
            net_tx: i.net_tx,
        }),
    }
}

#[cfg(test)]
mod date_tests {
    use super::date_of_day;

    #[test]
    fn days_become_dates() {
        assert_eq!(date_of_day(0), "1970-01-01");
        assert_eq!(date_of_day(19_782), "2024-02-29");
        assert_eq!(date_of_day(20_798), "2026-12-11");
        assert_eq!(date_of_day(-1), "1969-12-31");
    }
}
