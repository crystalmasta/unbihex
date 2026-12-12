//! The `User` aggregate.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Months};
use panel_kernel::{AdminId, Bytes, PlanId, Random, ResetStrategy, UnixTime, UserId, Username, random_bytes, random_uuid};
use thiserror::Error;

/// `Disabled` and `OnHold` are set by people (`OnHold` also ends by itself); `Limited`,
/// `Expired` and `Active` follow from the limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UserStatus {
    Active,
    Disabled,
    Limited,
    Expired,
    OnHold,
}

impl UserStatus {
    pub const ALL: [UserStatus; 5] = [Self::Active, Self::Disabled, Self::Limited, Self::Expired, Self::OnHold];

    /// The stored and wire name: `active`, `disabled`, `limited`, `expired`, `on_hold`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Limited => "limited",
            Self::Expired => "expired",
            Self::OnHold => "on_hold",
        }
    }

    pub fn parse(s: &str) -> Option<UserStatus> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// Protocols a user has credentials for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl Protocol {
    pub const ALL: [Protocol; 4] = [Self::Vless, Self::Vmess, Self::Trojan, Self::Shadowsocks];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
        }
    }

    pub fn parse(s: &str) -> Option<Protocol> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// The secret of one protocol: a uuid (VLESS, VMess), a password (Trojan) or a base64 key of
/// 32 bytes (Shadowsocks 2022).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub protocol: Protocol,
    pub secret: String,
    pub created_at: UnixTime,
}

/// Fresh credentials, one per protocol.
pub fn generate_credentials(r: &dyn Random, now: UnixTime) -> Vec<Credential> {
    let secret = |p| match p {
        Protocol::Vless | Protocol::Vmess => random_uuid(r),
        Protocol::Trojan => URL_SAFE_NO_PAD.encode(random_bytes::<24>(r)),
        Protocol::Shadowsocks => STANDARD.encode(random_bytes::<32>(r)),
    };
    Protocol::ALL.into_iter().map(|protocol| Credential { protocol, secret: secret(protocol), created_at: now }).collect()
}

/// What a plan gives a user: a snapshot the application takes from the catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanTerms {
    pub plan: PlanId,
    pub data_limit: Option<Bytes>,
    pub duration_days: Option<i64>,
    pub reset: ResetStrategy,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
}

/// A plan waiting to follow the current one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedPlan {
    pub id: i64,
    pub plan: PlanId,
    /// Add the unused traffic of the plan before.
    pub carry_over: bool,
    pub created_at: UnixTime,
}

/// The whole state of a user as repositories store it. Only [`User`] changes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserState {
    pub id: UserId,
    pub username: Username,
    pub owner: Option<AdminId>,
    pub status: UserStatus,
    pub plan: Option<PlanId>,
    pub data_limit: Option<Bytes>,
    pub reset: ResetStrategy,
    pub expire_at: Option<UnixTime>,
    /// `OnHold`: seconds of validity counted from the start.
    pub on_hold_duration: Option<i64>,
    /// `OnHold`: starts by itself at this time.
    pub on_hold_until: Option<UnixTime>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    /// Telegram account that may log into the portal.
    pub telegram_id: Option<i64>,
    /// Days after the plan ran out (limited for good or expired) the user is deleted.
    pub auto_delete_days: Option<i64>,
    /// When the status last changed.
    pub status_at: UnixTime,
    /// Reminders sent whose condition still holds.
    pub reminded: Vec<Reminder>,
    /// Since the last reset.
    pub used: Bytes,
    pub lifetime: Bytes,
    pub traffic_reset_at: UnixTime,
    pub online_at: Option<UnixTime>,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
    pub credentials: Vec<Credential>,
    /// Lowest position first.
    pub queue: Vec<QueuedPlan>,
}

/// What a new user starts with.
#[derive(Clone, Debug)]
pub struct NewUser {
    pub id: UserId,
    pub username: Username,
    pub owner: AdminId,
    pub data_limit: Option<Bytes>,
    pub reset: ResetStrategy,
    pub expire_at: Option<UnixTime>,
    /// Makes the user `OnHold`.
    pub on_hold_duration: Option<i64>,
    pub on_hold_until: Option<UnixTime>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub telegram_id: Option<i64>,
    pub auto_delete_days: Option<i64>,
    pub disabled: bool,
}

/// A change by a person: `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct UserChanges {
    pub owner: Option<AdminId>,
    pub data_limit: Option<Option<Bytes>>,
    pub reset: Option<ResetStrategy>,
    pub expire_at: Option<Option<UnixTime>>,
    pub device_limit: Option<Option<i64>>,
    pub ip_limit: Option<Option<i64>>,
    pub note: Option<Option<String>>,
    /// Telegram account that may log into the portal.
    pub telegram_id: Option<Option<i64>>,
    pub auto_delete_days: Option<Option<i64>>,
    /// `true` disables; `false` enables a disabled user (its status then follows the limits).
    pub disabled: Option<bool>,
}

/// What happened to a user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserEvent {
    Created { user: UserId, username: String },
    Updated { user: UserId, fields: Vec<&'static str> },
    Deleted { user: UserId, username: String },
    TrafficReset { user: UserId },
    CredentialsRevoked { user: UserId },
    Extended { user: UserId, days: i64 },
    TrafficAdded { user: UserId, bytes: i64 },
    PlanApplied { user: UserId, plan: PlanId, carry_over: bool },
    PlanQueued { user: UserId, plan: PlanId, queued: i64 },
    PlanUnqueued { user: UserId, queued: i64 },
    NextPlanStarted { user: UserId, plan: PlanId },
    /// The status changed by itself or as a result of another change; the core follows it.
    StatusChanged { user: UserId, from: UserStatus, to: UserStatus },
    /// A threshold was reached: `threshold` is a percent of the traffic or days left.
    Reminded { user: UserId, kind: ReminderKind, threshold: i64 },
    /// Brought over from another panel (Marzban) as it was.
    Imported { user: UserId, username: String },
}

/// What a reminder is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReminderKind {
    /// Percent of the traffic limit used.
    Usage,
    /// Days left until expiry.
    Expiry,
}

impl ReminderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usage => "usage",
            Self::Expiry => "expiry",
        }
    }

    pub fn parse(s: &str) -> Option<ReminderKind> {
        [Self::Usage, Self::Expiry].into_iter().find(|v| v.as_str() == s)
    }

    /// Whether a reminder sent at threshold `sent` already says what one at `t` would: more
    /// traffic used, or fewer days left.
    fn covers(self, sent: i64, t: i64) -> bool {
        match self {
            Self::Usage => sent >= t,
            Self::Expiry => sent <= t,
        }
    }
}

/// A reminder that was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reminder {
    pub kind: ReminderKind,
    pub threshold: i64,
    pub at: UnixTime,
}

/// When users are reminded: percents of the traffic used and days left. Empty: never.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReminderRules {
    pub usage_percent: Vec<i64>,
    pub days_left: Vec<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum UserError {
    #[error("Limits cannot be negative")]
    NegativeLimit,
    #[error("Queued plan not found")]
    QueuedPlanNotFound,
    #[error("The next plan starts only after the current one runs out")]
    PlanNotRunOut,
}

/// When the traffic of a user last reset at `last` resets next: day and week by seconds,
/// month and year by the UTC calendar (Jan 31 + 1 month = Feb 28/29).
pub fn next_reset_at(strategy: ResetStrategy, last: UnixTime) -> Option<UnixTime> {
    let months = match strategy {
        ResetStrategy::NoReset => return None,
        ResetStrategy::Day => return Some(last.plus_days(1)),
        ResetStrategy::Week => return Some(last.plus_days(7)),
        ResetStrategy::Month => 1,
        ResetStrategy::Year => 12,
    };
    let t = DateTime::from_timestamp(last.secs(), 0)?.checked_add_months(Months::new(months))?;
    Some(UnixTime(t.timestamp()))
}

/// A VPN user with every rule of its life.
#[derive(Clone, Debug)]
pub struct User {
    s: UserState,
    events: Vec<UserEvent>,
}

fn check_limits(values: &[Option<i64>]) -> Result<(), UserError> {
    if values.iter().flatten().any(|v| *v < 0) { Err(UserError::NegativeLimit) } else { Ok(()) }
}

impl User {
    /// A new user: `Disabled` when asked, else `OnHold` with an on_hold duration, else its
    /// status follows the limits. A plan, when given, overrides the limits of `n`. The only
    /// event is `Created`.
    pub fn create(n: NewUser, plan: Option<&PlanTerms>, credentials: Vec<Credential>, now: UnixTime) -> Result<User, UserError> {
        check_limits(&[n.device_limit, n.ip_limit, n.on_hold_duration, n.auto_delete_days])?;
        let status = if n.disabled {
            UserStatus::Disabled
        } else if n.on_hold_duration.is_some() {
            UserStatus::OnHold
        } else {
            UserStatus::Active
        };
        let mut u = User {
            s: UserState {
                id: n.id,
                username: n.username,
                owner: Some(n.owner),
                status,
                plan: None,
                data_limit: n.data_limit,
                reset: n.reset,
                expire_at: n.expire_at,
                on_hold_duration: n.on_hold_duration,
                on_hold_until: n.on_hold_until,
                device_limit: n.device_limit,
                ip_limit: n.ip_limit,
                note: n.note,
                telegram_id: n.telegram_id,
                auto_delete_days: n.auto_delete_days,
                status_at: now,
                reminded: Vec::new(),
                used: Bytes::ZERO,
                lifetime: Bytes::ZERO,
                traffic_reset_at: now,
                online_at: None,
                created_at: now,
                updated_at: now,
                credentials,
                queue: Vec::new(),
            },
            events: Vec::new(),
        };
        if let Some(t) = plan {
            u.apply_terms(t, now, false);
        }
        u.s.status = u.computed_status(now);
        u.events = vec![UserEvent::Created { user: u.s.id, username: u.s.username.to_string() }];
        Ok(u)
    }

    /// A user from another panel with its whole state (traffic, dates, status); the limits are
    /// checked and the status follows them like any change would. The only event is `Imported`.
    pub fn import(s: UserState, now: UnixTime) -> Result<User, UserError> {
        check_limits(&[s.device_limit, s.ip_limit, s.on_hold_duration, s.auto_delete_days])?;
        let mut u = User { s, events: Vec::new() };
        if !matches!(u.s.status, UserStatus::Disabled | UserStatus::OnHold) {
            u.s.status = u.status_if(UserStatus::Active, now);
        }
        u.events = vec![UserEvent::Imported { user: u.s.id, username: u.s.username.to_string() }];
        Ok(u)
    }

    /// A stored user, as it is (no events).
    pub fn restore(s: UserState) -> User {
        User { s, events: Vec::new() }
    }

    pub fn state(&self) -> &UserState {
        &self.s
    }
    pub fn id(&self) -> UserId {
        self.s.id
    }
    pub fn owner(&self) -> Option<AdminId> {
        self.s.owner
    }
    pub fn status(&self) -> UserStatus {
        self.s.status
    }
    pub fn data_limit(&self) -> Option<Bytes> {
        self.s.data_limit
    }

    /// The events recorded since the last call.
    pub fn take_events(&mut self) -> Vec<UserEvent> {
        std::mem::take(&mut self.events)
    }

    /// `Disabled` and `OnHold` stay; else `Limited` when the traffic is used up, `Expired` when
    /// the time is over, otherwise `Active`.
    fn computed_status(&self, now: UnixTime) -> UserStatus {
        match self.s.status {
            UserStatus::Disabled | UserStatus::OnHold => self.s.status,
            _ if self.s.data_limit.is_some_and(|l| self.s.used >= l) => UserStatus::Limited,
            _ if self.s.expire_at.is_some_and(|e| e <= now) => UserStatus::Expired,
            _ => UserStatus::Active,
        }
    }

    /// The status the limits would give if the user were `base` now (`Active` when enabling
    /// or starting an on_hold user).
    fn status_if(&mut self, base: UserStatus, now: UnixTime) -> UserStatus {
        let was = std::mem::replace(&mut self.s.status, base);
        let to = self.computed_status(now);
        self.s.status = was;
        to
    }

    fn set_status(&mut self, to: UserStatus, now: UnixTime) {
        let from = self.s.status;
        if from != to {
            self.s.status = to;
            self.s.status_at = now;
            self.events.push(UserEvent::StatusChanged { user: self.s.id, from, to });
        }
    }

    /// Follows the limits; reminders whose condition no longer holds are forgotten, so they
    /// come again (after a reset or an extension, say).
    fn refresh_status(&mut self, now: UnixTime) {
        let to = self.computed_status(now);
        self.set_status(to, now);
        let mut kept = std::mem::take(&mut self.s.reminded);
        kept.retain(|r| self.reminder_holds(r.kind, r.threshold, now));
        self.s.reminded = kept;
    }

    fn touch(&mut self, now: UnixTime) {
        self.s.updated_at = now;
    }

    fn apply_terms(&mut self, t: &PlanTerms, now: UnixTime, carry_over: bool) {
        let remaining = match (carry_over, self.s.data_limit) {
            (true, Some(l)) => l.saturating_sub(self.s.used),
            _ => Bytes::ZERO,
        };
        self.s.plan = Some(t.plan);
        self.s.data_limit = t.data_limit.map(|l| l.saturating_add(remaining));
        self.s.reset = t.reset;
        self.s.device_limit = t.device_limit;
        self.s.ip_limit = t.ip_limit;
        self.s.used = Bytes::ZERO;
        self.s.traffic_reset_at = now;
        if self.s.status == UserStatus::OnHold {
            self.s.on_hold_duration = t.duration_days.map(|d| d.saturating_mul(UnixTime::DAY));
            self.s.expire_at = None;
        } else {
            self.s.expire_at = t.duration_days.map(|d| now.plus_days(d));
        }
        self.refresh_status(now);
        self.touch(now);
    }

    /// Replaces the limits with a plan's; `carry_over` adds what is left of the old traffic.
    pub fn apply_plan(&mut self, t: &PlanTerms, now: UnixTime, carry_over: bool) {
        self.apply_terms(t, now, carry_over);
        self.events.push(UserEvent::PlanApplied { user: self.s.id, plan: t.plan, carry_over });
    }

    /// Applies a person's changes; returns the names of the changed fields.
    pub fn change(&mut self, c: &UserChanges, now: UnixTime) -> Result<Vec<&'static str>, UserError> {
        check_limits(&[c.device_limit.flatten(), c.ip_limit.flatten(), c.auto_delete_days.flatten()])?;
        let mut fields = Vec::new();
        if let Some(o) = c.owner
            && self.s.owner != Some(o)
        {
            self.s.owner = Some(o);
            fields.push("owner_id");
        }
        if let Some(v) = c.data_limit {
            self.s.data_limit = v;
            fields.push("data_limit");
        }
        if let Some(v) = c.reset {
            self.s.reset = v;
            fields.push("reset_strategy");
        }
        if let Some(v) = c.expire_at {
            self.s.expire_at = v;
            fields.push("expire_at");
        }
        if let Some(v) = c.device_limit {
            self.s.device_limit = v;
            fields.push("device_limit");
        }
        if let Some(v) = c.ip_limit {
            self.s.ip_limit = v;
            fields.push("ip_limit");
        }
        if let Some(v) = c.telegram_id {
            self.s.telegram_id = v;
            fields.push("telegram_id");
        }
        if let Some(v) = c.auto_delete_days {
            self.s.auto_delete_days = v;
            fields.push("auto_delete_days");
        }
        if let Some(v) = &c.note {
            self.s.note = v.clone();
            fields.push("note");
        }
        match c.disabled {
            Some(true) => self.set_status(UserStatus::Disabled, now),
            Some(false) if self.s.status == UserStatus::Disabled => {
                let to = self.status_if(UserStatus::Active, now);
                self.set_status(to, now);
            }
            _ => {}
        }
        if c.disabled.is_some() {
            fields.push("disabled");
        }
        self.refresh_status(now);
        self.touch(now);
        self.events.push(UserEvent::Updated { user: self.s.id, fields: fields.clone() });
        Ok(fields)
    }

    /// Starts the traffic counter over; lifts `Limited`.
    pub fn reset_traffic(&mut self, now: UnixTime) {
        self.s.used = Bytes::ZERO;
        self.s.traffic_reset_at = now;
        self.refresh_status(now);
        self.touch(now);
        self.events.push(UserEvent::TrafficReset { user: self.s.id });
    }

    /// Whether the reset strategy says the counter is due to start over.
    pub fn reset_due(&self, now: UnixTime) -> bool {
        next_reset_at(self.s.reset, self.s.traffic_reset_at).is_some_and(|t| t <= now)
    }

    /// When the traffic resets next by the strategy.
    pub fn next_reset_at(&self) -> Option<UnixTime> {
        next_reset_at(self.s.reset, self.s.traffic_reset_at)
    }

    /// The reset the strategy schedules, when due. The new period starts at the scheduled time
    /// (so periods do not drift), or at `now` when more than one period was missed.
    pub fn reset_on_schedule(&mut self, now: UnixTime) -> bool {
        let Some(at) = self.next_reset_at().filter(|t| *t <= now) else { return false };
        let anchor = if next_reset_at(self.s.reset, at).is_some_and(|t| t <= now) { now } else { at };
        self.reset_traffic(now);
        self.s.traffic_reset_at = anchor;
        true
    }

    /// When the user is to be deleted: `auto_delete_days` after the plan ran out for good —
    /// expired, or limited with no reset to come — and with no plan queued.
    pub fn delete_at(&self) -> Option<UnixTime> {
        let ran_out = match self.s.status {
            UserStatus::Expired => true,
            UserStatus::Limited => self.s.reset == ResetStrategy::NoReset,
            _ => false,
        };
        if !ran_out || !self.s.queue.is_empty() {
            return None;
        }
        self.s.auto_delete_days.map(|d| self.s.status_at.plus_days(d))
    }

    pub fn delete_due(&self, now: UnixTime) -> bool {
        self.delete_at().is_some_and(|t| t <= now)
    }

    /// Whether the condition of a reminder holds at `now`, whatever the status.
    fn reminder_holds(&self, kind: ReminderKind, threshold: i64, now: UnixTime) -> bool {
        match kind {
            ReminderKind::Usage => self
                .s
                .data_limit
                .is_some_and(|l| l.get() > 0 && i128::from(self.s.used.get()) * 100 >= i128::from(threshold) * i128::from(l.get())),
            ReminderKind::Expiry => self.s.expire_at.is_some_and(|e| e > now && e.secs() - now.secs() <= threshold.saturating_mul(UnixTime::DAY)),
        }
    }

    /// Reminds an active user once per kind of the most pressing threshold reached, unless a
    /// reminder sent before already said as much. True when a reminder was recorded.
    pub fn remind(&mut self, rules: &ReminderRules, now: UnixTime) -> bool {
        self.refresh_status(now);
        if self.s.status != UserStatus::Active {
            return false;
        }
        let mut any = false;
        for (kind, list) in [(ReminderKind::Usage, &rules.usage_percent), (ReminderKind::Expiry, &rules.days_left)] {
            let reached = list.iter().copied().filter(|t| self.reminder_holds(kind, *t, now));
            let pressing = match kind {
                ReminderKind::Usage => reached.max(),
                ReminderKind::Expiry => reached.min(),
            };
            let Some(t) = pressing else { continue };
            if self.s.reminded.iter().any(|r| r.kind == kind && kind.covers(r.threshold, t)) {
                continue;
            }
            self.s.reminded.retain(|r| r.kind != kind);
            self.s.reminded.push(Reminder { kind, threshold: t, at: now });
            self.events.push(UserEvent::Reminded { user: self.s.id, kind, threshold: t });
            any = true;
        }
        any
    }

    /// New secrets for every protocol; the old ones stop working.
    pub fn revoke_credentials(&mut self, credentials: Vec<Credential>, now: UnixTime) {
        self.s.credentials = credentials;
        self.touch(now);
        self.events.push(UserEvent::CredentialsRevoked { user: self.s.id });
    }

    /// Extends by `days` (may be negative). An expired user counts from now; a user that never
    /// expires stays so; an `OnHold` user gets a longer on_hold duration.
    pub fn add_days(&mut self, days: i64, now: UnixTime) {
        let delta = days.saturating_mul(UnixTime::DAY);
        if self.s.status == UserStatus::OnHold {
            self.s.on_hold_duration = self.s.on_hold_duration.map(|d| d.saturating_add(delta));
        } else if let Some(e) = self.s.expire_at {
            self.s.expire_at = Some(e.max(now).plus_secs(delta));
        }
        self.refresh_status(now);
        self.touch(now);
        self.events.push(UserEvent::Extended { user: self.s.id, days });
    }

    /// Adds `bytes` (may be negative) to a limited user's traffic, never below zero.
    pub fn add_traffic(&mut self, bytes: i64, now: UnixTime) {
        self.s.data_limit = self.s.data_limit.map(|l| l.offset(bytes));
        self.refresh_status(now);
        self.touch(now);
        self.events.push(UserEvent::TrafficAdded { user: self.s.id, bytes });
    }

    /// Starts an `OnHold` user (first connection or `on_hold_until` reached); false for
    /// others.
    pub fn start_on_hold(&mut self, now: UnixTime) -> bool {
        if self.s.status != UserStatus::OnHold {
            return false;
        }
        self.s.expire_at = self.s.on_hold_duration.map(|d| now.plus_secs(d));
        self.s.on_hold_duration = None;
        self.s.on_hold_until = None;
        self.s.traffic_reset_at = now;
        let to = self.status_if(UserStatus::Active, now);
        self.set_status(to, now);
        self.touch(now);
        true
    }

    /// The core sees the user connected now.
    pub fn mark_online(&mut self, now: UnixTime) {
        self.s.online_at = Some(now);
    }

    /// Time-based changes at `now`: an `OnHold` user whose `on_hold_until` passed starts; an
    /// active user whose time is over becomes `Expired`. True when the status changed.
    pub fn check_time(&mut self, now: UnixTime) -> bool {
        let before = self.s.status;
        if self.s.status == UserStatus::OnHold {
            if self.s.on_hold_until.is_some_and(|t| t <= now) {
                self.start_on_hold(now);
            }
        } else {
            self.refresh_status(now);
        }
        before != self.s.status
    }

    /// Whether the core lets this user in: active or waiting for its first connection.
    pub fn may_connect(&self) -> bool {
        matches!(self.s.status, UserStatus::Active | UserStatus::OnHold)
    }

    /// Counts traffic the core reports.
    pub fn record_usage(&mut self, bytes: Bytes, now: UnixTime) {
        self.s.used = self.s.used.saturating_add(bytes);
        self.s.lifetime = self.s.lifetime.saturating_add(bytes);
        self.s.online_at = Some(now);
        self.refresh_status(now);
    }

    /// Puts a plan at the end of the queue under the id the repository gave.
    pub fn queue_plan(&mut self, id: i64, plan: PlanId, carry_over: bool, now: UnixTime) -> &QueuedPlan {
        self.s.queue.push(QueuedPlan { id, plan, carry_over, created_at: now });
        self.touch(now);
        self.events.push(UserEvent::PlanQueued { user: self.s.id, plan, queued: id });
        &self.s.queue[self.s.queue.len() - 1]
    }

    pub fn unqueue_plan(&mut self, id: i64, now: UnixTime) -> Result<(), UserError> {
        let pos = self.s.queue.iter().position(|q| q.id == id).ok_or(UserError::QueuedPlanNotFound)?;
        self.s.queue.remove(pos);
        self.touch(now);
        self.events.push(UserEvent::PlanUnqueued { user: self.s.id, queued: id });
        Ok(())
    }

    /// The plan to start next: the first queued one, once the current plan ran out.
    pub fn next_plan_due(&self) -> Option<&QueuedPlan> {
        match self.s.status {
            UserStatus::Limited | UserStatus::Expired => self.s.queue.first(),
            _ => None,
        }
    }

    /// Moves to the first queued plan (its terms from the catalog).
    pub fn start_next_plan(&mut self, t: &PlanTerms, now: UnixTime) -> Result<(), UserError> {
        let first = self.next_plan_due().ok_or(UserError::PlanNotRunOut)?;
        if first.plan != t.plan {
            return Err(UserError::QueuedPlanNotFound);
        }
        let carry_over = first.carry_over;
        self.s.queue.remove(0);
        self.apply_terms(t, now, carry_over);
        self.events.push(UserEvent::NextPlanStarted { user: self.s.id, plan: t.plan });
        Ok(())
    }

    /// The user is about to be deleted.
    pub fn mark_deleted(&mut self) {
        self.events.push(UserEvent::Deleted { user: self.s.id, username: self.s.username.to_string() });
    }
}

#[cfg(test)]
mod tests {
    use panel_kernel::testing::CountingRandom;

    use super::*;

    const NOW: UnixTime = UnixTime(1_800_000_000);
    const DAY: i64 = UnixTime::DAY;
    const GB: i64 = 1 << 30;

    fn gb(n: i64) -> Bytes {
        Bytes::new(n * GB).unwrap()
    }

    fn new_user() -> NewUser {
        NewUser {
            id: UserId(1),
            username: Username::new("alice").unwrap(),
            owner: AdminId(1),
            data_limit: Some(gb(10)),
            reset: ResetStrategy::NoReset,
            expire_at: Some(NOW.plus_days(10)),
            on_hold_duration: None,
            on_hold_until: None,
            device_limit: None,
            ip_limit: None,
            note: None,
            telegram_id: None,
            auto_delete_days: None,
            disabled: false,
        }
    }

    fn user() -> User {
        let mut u = User::create(new_user(), None, Vec::new(), NOW).unwrap();
        u.take_events();
        u
    }

    fn with(mut u: User, f: impl FnOnce(&mut UserState)) -> User {
        f(&mut u.s);
        u
    }

    fn plan() -> PlanTerms {
        PlanTerms {
            plan: PlanId(7),
            data_limit: Some(gb(50)),
            duration_days: Some(30),
            reset: ResetStrategy::Month,
            device_limit: Some(3),
            ip_limit: Some(2),
        }
    }

    fn statuses(events: &[UserEvent]) -> Vec<(UserStatus, UserStatus)> {
        events
            .iter()
            .filter_map(|e| match e {
                UserEvent::StatusChanged { from, to, .. } => Some((*from, *to)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_new_user_gets_its_status_and_one_event() {
        let mut u = User::create(new_user(), None, Vec::new(), NOW).unwrap();
        assert_eq!(u.status(), UserStatus::Active);
        assert_eq!(u.take_events(), vec![UserEvent::Created { user: UserId(1), username: "alice".into() }]);

        let hold = User::create(NewUser { on_hold_duration: Some(DAY), ..new_user() }, None, Vec::new(), NOW).unwrap();
        assert_eq!(hold.status(), UserStatus::OnHold);
        let off = User::create(NewUser { disabled: true, on_hold_duration: Some(DAY), ..new_user() }, None, Vec::new(), NOW).unwrap();
        assert_eq!(off.status(), UserStatus::Disabled);
        let gone = User::create(NewUser { expire_at: Some(NOW), ..new_user() }, None, Vec::new(), NOW).unwrap();
        assert_eq!(gone.status(), UserStatus::Expired);
        let bad = User::create(NewUser { device_limit: Some(-1), ..new_user() }, None, Vec::new(), NOW);
        assert_eq!(bad.unwrap_err(), UserError::NegativeLimit);
    }

    #[test]
    fn a_plan_at_creation_overrides_the_limits_quietly() {
        let mut u = User::create(new_user(), Some(&plan()), Vec::new(), NOW).unwrap();
        assert_eq!((u.s.plan, u.data_limit(), u.s.expire_at), (Some(PlanId(7)), Some(gb(50)), Some(NOW.plus_days(30))));
        assert_eq!(u.take_events().len(), 1, "only Created");
        let h = User::create(NewUser { on_hold_duration: Some(DAY), ..new_user() }, Some(&plan()), Vec::new(), NOW).unwrap();
        assert_eq!((h.status(), h.s.on_hold_duration), (UserStatus::OnHold, Some(30 * DAY)));
    }

    #[test]
    fn status_follows_the_limits() {
        let u = user();
        assert_eq!(u.computed_status(NOW), UserStatus::Active);
        let u = with(u, |s| s.used = gb(10));
        assert_eq!(u.computed_status(NOW), UserStatus::Limited);
        assert_eq!(u.computed_status(NOW.plus_days(10)), UserStatus::Limited, "limited wins");
        let u = with(u, |s| s.used = Bytes::ZERO);
        assert_eq!(u.computed_status(NOW.plus_days(10)), UserStatus::Expired);
        let u = with(u, |s| (s.data_limit, s.expire_at) = (None, None));
        assert_eq!(u.computed_status(UnixTime(i64::MAX)), UserStatus::Active);
    }

    #[test]
    fn on_hold_starts_with_its_duration() {
        let mut u = with(user(), |s| {
            s.status = UserStatus::OnHold;
            s.expire_at = None;
            s.on_hold_duration = Some(30 * DAY);
            s.on_hold_until = Some(NOW.plus_days(1));
        });
        assert!(u.start_on_hold(NOW));
        assert_eq!(u.status(), UserStatus::Active);
        assert_eq!(u.s.expire_at, Some(NOW.plus_days(30)));
        assert_eq!((u.s.on_hold_duration, u.s.on_hold_until), (None, None));
        assert_eq!(statuses(&u.take_events()), vec![(UserStatus::OnHold, UserStatus::Active)]);

        let mut a = user();
        assert!(!a.start_on_hold(NOW));
        assert!(a.take_events().is_empty());
    }

    #[test]
    fn resets_follow_the_calendar() {
        assert_eq!(next_reset_at(ResetStrategy::NoReset, NOW), None);
        assert_eq!(next_reset_at(ResetStrategy::Day, NOW), Some(NOW.plus_days(1)));
        assert_eq!(next_reset_at(ResetStrategy::Week, NOW), Some(NOW.plus_days(7)));
        // 2026-01-31 10:00 → 2026-02-28 10:00; 2026-03-15 → 2026-04-15; 2024-02-29 → 2025-02-28
        assert_eq!(next_reset_at(ResetStrategy::Month, UnixTime(1_769_853_600)), Some(UnixTime(1_772_272_800)));
        assert_eq!(next_reset_at(ResetStrategy::Month, UnixTime(1_773_532_800)), Some(UnixTime(1_776_211_200)));
        assert_eq!(next_reset_at(ResetStrategy::Year, UnixTime(1_709_208_000)), Some(UnixTime(1_740_744_000)));

        let u = with(user(), |s| s.reset = ResetStrategy::Day);
        assert!(!u.reset_due(NOW.plus_secs(DAY - 1)));
        assert!(u.reset_due(NOW.plus_days(1)));
    }

    #[test]
    fn a_reset_lifts_only_the_traffic_limit() {
        let mut u = with(user(), |s| (s.used, s.status) = (gb(10), UserStatus::Limited));
        u.reset_traffic(NOW);
        assert_eq!((u.s.used, u.s.traffic_reset_at, u.status()), (Bytes::ZERO, NOW, UserStatus::Active));
        let events = u.take_events();
        assert_eq!(statuses(&events), vec![(UserStatus::Limited, UserStatus::Active)]);
        assert!(events.contains(&UserEvent::TrafficReset { user: UserId(1) }));

        let mut d = with(user(), |s| (s.used, s.status) = (gb(1), UserStatus::Disabled));
        d.reset_traffic(NOW);
        assert_eq!((d.s.used, d.status()), (Bytes::ZERO, UserStatus::Disabled));
    }

    #[test]
    fn plans_replace_the_limits() {
        let mut u = with(user(), |s| (s.used, s.status) = (gb(4), UserStatus::Limited));
        u.apply_plan(&plan(), NOW, true);
        assert_eq!(u.s.plan, Some(PlanId(7)));
        assert_eq!(u.data_limit(), Some(gb(56)), "6 GB left over");
        assert_eq!(u.s.expire_at, Some(NOW.plus_days(30)));
        assert_eq!((u.s.used, u.s.traffic_reset_at), (Bytes::ZERO, NOW));
        assert_eq!((u.s.reset, u.s.device_limit, u.s.ip_limit), (ResetStrategy::Month, Some(3), Some(2)));
        assert_eq!(u.status(), UserStatus::Active);

        let mut over = with(user(), |s| s.used = gb(12));
        over.apply_plan(&plan(), NOW, true);
        assert_eq!(over.data_limit(), Some(gb(50)), "nothing left to carry");

        let mut h = with(user(), |s| s.status = UserStatus::OnHold);
        h.apply_plan(&plan(), NOW, false);
        assert_eq!((h.status(), h.s.expire_at, h.s.on_hold_duration), (UserStatus::OnHold, None, Some(30 * DAY)));
    }

    #[test]
    fn extensions_count_from_now_when_expired() {
        let mut u = user();
        u.add_days(5, NOW);
        assert_eq!(u.s.expire_at, Some(NOW.plus_days(15)));

        let mut e = with(user(), |s| (s.expire_at, s.status) = (Some(NOW.plus_days(-1)), UserStatus::Expired));
        e.add_days(5, NOW);
        assert_eq!((e.s.expire_at, e.status()), (Some(NOW.plus_days(5)), UserStatus::Active));

        let mut never = with(user(), |s| s.expire_at = None);
        never.add_days(5, NOW);
        assert_eq!(never.s.expire_at, None);

        let mut h = with(user(), |s| (s.status, s.on_hold_duration) = (UserStatus::OnHold, Some(DAY)));
        h.add_days(2, NOW);
        assert_eq!((h.s.on_hold_duration, h.status()), (Some(3 * DAY), UserStatus::OnHold));
    }

    #[test]
    fn traffic_can_be_added_and_taken() {
        let mut u = with(user(), |s| (s.used, s.status) = (gb(10), UserStatus::Limited));
        u.add_traffic(5 * GB, NOW);
        assert_eq!((u.data_limit(), u.status()), (Some(gb(15)), UserStatus::Active));
        u.add_traffic(-20 * GB, NOW);
        assert_eq!((u.data_limit(), u.status()), (Some(Bytes::ZERO), UserStatus::Limited));

        let mut free = with(user(), |s| s.data_limit = None);
        free.add_traffic(GB, NOW);
        assert_eq!(free.data_limit(), None);
    }

    #[test]
    fn changes_name_their_fields_and_follow_disabling() {
        let mut u = user();
        let c = UserChanges { data_limit: Some(None), note: Some(Some("vip".into())), disabled: Some(true), ..Default::default() };
        assert_eq!(u.change(&c, NOW).unwrap(), vec!["data_limit", "note", "disabled"]);
        assert_eq!((u.status(), u.data_limit()), (UserStatus::Disabled, None));
        let events = u.take_events();
        assert_eq!(statuses(&events), vec![(UserStatus::Active, UserStatus::Disabled)]);

        u.change(&UserChanges { disabled: Some(false), ..Default::default() }, NOW).unwrap();
        assert_eq!(u.status(), UserStatus::Active);

        let mut h = with(user(), |s| s.status = UserStatus::OnHold);
        h.change(&UserChanges { disabled: Some(false), ..Default::default() }, NOW).unwrap();
        assert_eq!(h.status(), UserStatus::OnHold, "enabling never starts on_hold");

        let bad = UserChanges { ip_limit: Some(Some(-1)), ..Default::default() };
        assert_eq!(u.change(&bad, NOW).unwrap_err(), UserError::NegativeLimit);
    }

    #[test]
    fn the_queue_starts_the_next_plan_when_this_one_runs_out() {
        let mut u = user();
        u.queue_plan(41, PlanId(7), true, NOW);
        assert_eq!(u.next_plan_due(), None, "still active");
        assert_eq!(u.start_next_plan(&plan(), NOW).unwrap_err(), UserError::PlanNotRunOut);

        let mut u = with(u, |s| (s.used, s.status) = (gb(10), UserStatus::Limited));
        assert_eq!(u.next_plan_due().map(|q| q.id), Some(41));
        u.start_next_plan(&plan(), NOW).unwrap();
        assert_eq!((u.s.plan, u.data_limit(), u.status()), (Some(PlanId(7)), Some(gb(50)), UserStatus::Active));
        assert!(u.s.queue.is_empty());
        assert!(u.take_events().contains(&UserEvent::NextPlanStarted { user: UserId(1), plan: PlanId(7) }));

        let mut q = user();
        assert_eq!(q.unqueue_plan(5, NOW).unwrap_err(), UserError::QueuedPlanNotFound);
        q.queue_plan(5, PlanId(7), false, NOW);
        q.unqueue_plan(5, NOW).unwrap();
        assert!(q.s.queue.is_empty());
    }

    #[test]
    fn time_runs_out_and_on_hold_starts_by_itself() {
        let mut u = user();
        assert!(!u.check_time(NOW));
        assert!(u.check_time(NOW.plus_days(10)));
        assert_eq!(u.status(), UserStatus::Expired);
        assert!(!u.may_connect());

        let mut h = with(user(), |s| {
            s.status = UserStatus::OnHold;
            (s.on_hold_duration, s.on_hold_until, s.expire_at) = (Some(5 * DAY), Some(NOW.plus_days(2)), None);
        });
        assert!(h.may_connect(), "on_hold users may connect to start");
        assert!(!h.check_time(NOW.plus_days(1)));
        assert!(h.check_time(NOW.plus_days(2)));
        assert_eq!((h.status(), h.s.expire_at), (UserStatus::Active, Some(NOW.plus_days(7))));
    }

    #[test]
    fn usage_counts_and_limits() {
        let mut u = user();
        u.record_usage(gb(10), NOW);
        assert_eq!((u.s.used, u.s.lifetime, u.s.online_at, u.status()), (gb(10), gb(10), Some(NOW), UserStatus::Limited));
    }

    #[test]
    fn scheduled_resets_keep_their_rhythm() {
        let mut u = with(user(), |s| (s.reset, s.used, s.status) = (ResetStrategy::Day, gb(10), UserStatus::Limited));
        assert!(!u.reset_on_schedule(NOW.plus_secs(DAY - 1)));
        assert!(u.reset_on_schedule(NOW.plus_secs(DAY + 25)));
        assert_eq!((u.s.used, u.status(), u.s.traffic_reset_at), (Bytes::ZERO, UserStatus::Active, NOW.plus_days(1)), "the scheduled time");
        assert_eq!(u.next_reset_at(), Some(NOW.plus_days(2)));
        assert!(u.reset_on_schedule(NOW.plus_days(5)));
        assert_eq!(u.s.traffic_reset_at, NOW.plus_days(5), "missed periods start over from now");
        assert!(!with(user(), |s| s.used = gb(1)).reset_on_schedule(UnixTime(i64::MAX / 2)), "no_reset never resets");
    }

    #[test]
    fn users_are_deleted_only_once_their_plan_ran_out_for_good() {
        let ended = NOW.plus_days(10);
        let mut u = with(user(), |s| s.auto_delete_days = Some(3));
        assert_eq!(u.delete_at(), None, "active");
        u.check_time(ended);
        assert_eq!((u.status(), u.s.status_at), (UserStatus::Expired, ended));
        assert_eq!(u.delete_at(), Some(ended.plus_days(3)));
        assert!(!u.delete_due(ended.plus_days(3).plus_secs(-1)));
        assert!(u.delete_due(ended.plus_days(3)));

        u.queue_plan(1, PlanId(7), false, ended);
        assert_eq!(u.delete_at(), None, "a plan is queued");

        let limited = with(user(), |s| (s.auto_delete_days, s.status, s.status_at) = (Some(0), UserStatus::Limited, NOW));
        assert_eq!(limited.delete_at(), Some(NOW));
        let resets = with(limited, |s| s.reset = ResetStrategy::Month);
        assert_eq!(resets.delete_at(), None, "the traffic comes back");
        let off = with(user(), |s| (s.auto_delete_days, s.status) = (Some(0), UserStatus::Disabled));
        assert_eq!(off.delete_at(), None);
        assert_eq!(User::create(NewUser { auto_delete_days: Some(-1), ..new_user() }, None, Vec::new(), NOW).unwrap_err(), UserError::NegativeLimit);
    }

    fn reminded(events: &[UserEvent]) -> Vec<(ReminderKind, i64)> {
        events
            .iter()
            .filter_map(|e| match e {
                UserEvent::Reminded { kind, threshold, .. } => Some((*kind, *threshold)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn reminders_come_once_per_threshold_and_again_after_a_reset() {
        let rules = ReminderRules { usage_percent: vec![80, 95], days_left: vec![3, 1] };
        let mut u = user(); // 10 GB, expires in 10 days
        assert!(!u.remind(&rules, NOW));

        u.record_usage(Bytes::new(8 * GB).unwrap(), NOW);
        assert!(u.remind(&rules, NOW));
        assert!(!u.remind(&rules, NOW), "once");
        u.record_usage(Bytes::new(GB + GB / 2).unwrap(), NOW); // 9.5 GB = 95%
        assert!(u.remind(&rules, NOW));
        assert_eq!(reminded(&u.take_events()), vec![(ReminderKind::Usage, 80), (ReminderKind::Usage, 95)]);

        u.reset_traffic(NOW);
        u.record_usage(gb(9).saturating_add(Bytes::new(GB / 2).unwrap()), NOW);
        u.remind(&rules, NOW);
        assert_eq!(reminded(&u.take_events()), vec![(ReminderKind::Usage, 95)], "the most pressing only, again after the reset");

        let mut e = user();
        e.remind(&rules, NOW.plus_days(9)); // 1 day left: skips 3
        assert!(!e.remind(&rules, NOW.plus_days(9).plus_secs(60)));
        e.add_days(30, NOW.plus_days(9));
        assert!(e.s.reminded.is_empty(), "the extension forgets it");
        e.remind(&rules, NOW.plus_days(37));
        assert_eq!(reminded(&e.take_events()), vec![(ReminderKind::Expiry, 1), (ReminderKind::Expiry, 3)]);

        let mut off = with(user(), |s| (s.used, s.status) = (gb(9), UserStatus::Disabled));
        assert!(!off.remind(&rules, NOW), "only active users");
    }

    #[test]
    fn credentials_cover_every_protocol() {
        let r = CountingRandom::default();
        let c = generate_credentials(&r, NOW);
        assert_eq!(c.iter().map(|c| c.protocol).collect::<Vec<_>>(), Protocol::ALL.to_vec());
        assert_ne!(c[0].secret, c[1].secret, "vless and vmess differ");
        assert_eq!(c[2].secret.len(), 32);
        assert_eq!(STANDARD.decode(&c[3].secret).unwrap().len(), 32);
    }
}
