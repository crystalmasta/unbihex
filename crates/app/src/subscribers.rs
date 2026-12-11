//! Use cases of subscribers: users, their limits, plans and bulk requests. Rights (who sees a
//! user) and reseller quotas are checked here, the rules of a user's life in the aggregate.

use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime, UserId, Username};
use panel_subscribers::{NewUser, QueuedPlan, User, UserChanges, UserEvent, generate_credentials};

use crate::catalog::plan_terms;
use crate::error::bytes;
use crate::events::DomainEvent;
use crate::ports::UserQuery;
use crate::{Actor, App, AppError, AppResult, system_envelopes};

/// A new user (and the template of a bulk create, without `username`).
#[derive(Clone, Debug, Default)]
pub struct NewUserInput {
    pub username: String,
    /// Only owners may give a user to another admin; default: the creator.
    pub owner: Option<AdminId>,
    /// Applied over the limits below.
    pub plan: Option<PlanId>,
    pub data_limit: Option<i64>,
    pub reset: ResetStrategy,
    pub expire_at: Option<i64>,
    /// Makes the user `on_hold`: valid this many seconds from its first connection.
    pub on_hold_duration: Option<i64>,
    pub on_hold_until: Option<i64>,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    /// Telegram account that may log into the portal.
    pub telegram_id: Option<i64>,
    /// Deleted this many days after the plan ran out.
    pub auto_delete_days: Option<i64>,
    pub disabled: bool,
}

/// `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct UserPatchInput {
    pub owner: Option<AdminId>,
    pub data_limit: Option<Option<i64>>,
    pub reset: Option<ResetStrategy>,
    pub expire_at: Option<Option<i64>>,
    pub device_limit: Option<Option<i64>>,
    pub ip_limit: Option<Option<i64>>,
    pub note: Option<Option<String>>,
    pub telegram_id: Option<Option<i64>>,
    pub auto_delete_days: Option<Option<i64>>,
    /// `true` disables; `false` enables a disabled user.
    pub disabled: Option<bool>,
}

/// What a bulk request does to every listed user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BulkAction {
    Disable,
    Enable,
    Delete,
    ResetTraffic,
    RevokeCredentials,
    AddDays(i64),
    AddTraffic(i64),
    SetPlan { plan: PlanId, carry_over: bool },
}

/// One user a bulk request could not change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkFailure {
    pub id: i64,
    pub error: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BulkResult {
    pub done: Vec<i64>,
    pub failed: Vec<BulkFailure>,
}

fn subs(events: Vec<UserEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Subscribers)
}

fn user_not_found() -> AppError {
    AppError::not_found("User not found")
}

fn time(t: Option<i64>) -> Option<UnixTime> {
    t.map(UnixTime)
}

impl App {
    /// A user the actor may manage; 404 for missing users and for other resellers' users alike.
    pub async fn get_user(&self, actor: &Actor, id: UserId) -> AppResult<User> {
        let user = self.users.get(id).await?.ok_or_else(user_not_found)?;
        if !actor.viewer().can_manage(&user) {
            return Err(user_not_found());
        }
        Ok(user)
    }

    /// The actor's quota with a user of limit `new_limit` (`except`: the user being changed).
    async fn check_quota(&self, actor: &Actor, except: Option<UserId>, new_limit: Option<Bytes>, adding_user: bool) -> AppResult<()> {
        let quota = actor.quota();
        if quota == Default::default() {
            return Ok(());
        }
        let usage = self.users.quota_usage(actor.admin.id(), except).await?;
        Ok(quota.check(usage, new_limit, adding_user)?)
    }

    async fn save_user(&self, actor: &Actor, user: &mut User) -> AppResult<()> {
        let events = actor.envelopes(self.now(), subs(user.take_events()));
        Ok(self.users.save(user, &events).await?)
    }

    /// A reseller always sees only its own users, whatever owner it asks for.
    pub async fn list_users(&self, actor: &Actor, mut q: UserQuery, offset: i64, limit: i64) -> AppResult<(Vec<User>, i64)> {
        q.owner = actor.viewer().owner_filter(q.owner);
        Ok(self.users.list(&q, offset, limit).await?)
    }

    pub async fn create_user(&self, actor: &Actor, input: &NewUserInput) -> AppResult<User> {
        let now = self.now();
        let username = Username::new(&input.username)?;
        let owner = input.owner.unwrap_or(actor.admin.id());
        if owner != actor.admin.id() {
            actor.owner_only("assign users to other admins")?;
            self.admins.get(owner).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        }
        if self.users.by_username(username.as_str()).await?.is_some() {
            return Err(AppError::conflict("User already exists"));
        }
        let terms = match input.plan {
            Some(id) => Some(plan_terms(&self.usable_plan(actor, id).await?)),
            None => None,
        };
        let n = NewUser {
            id: self.users.next_id().await?,
            username,
            owner,
            data_limit: bytes(input.data_limit)?,
            reset: input.reset,
            expire_at: time(input.expire_at),
            on_hold_duration: input.on_hold_duration,
            on_hold_until: time(input.on_hold_until),
            device_limit: input.device_limit,
            ip_limit: input.ip_limit,
            note: input.note.clone(),
            telegram_id: input.telegram_id,
            auto_delete_days: input.auto_delete_days,
            disabled: input.disabled,
        };
        let credentials = generate_credentials(self.random.as_ref(), now);
        let mut user = User::create(n, terms.as_ref(), credentials, now)?;
        if let Some(tg) = input.telegram_id
            && self.users.by_telegram(tg).await?.is_some()
        {
            return Err(AppError::conflict("This Telegram account belongs to another user"));
        }
        self.check_quota(actor, None, user.data_limit(), true).await?;
        self.save_user(actor, &mut user).await?;
        self.issue_subscription(user.id()).await?;
        Ok(user)
    }

    pub async fn patch_user(&self, actor: &Actor, id: UserId, input: &UserPatchInput) -> AppResult<User> {
        let now = self.now();
        let mut user = self.get_user(actor, id).await?;
        if let Some(o) = input.owner
            && user.owner() != Some(o)
        {
            actor.owner_only("move users")?;
            self.admins.get(o).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        }
        let data_limit = match input.data_limit {
            Some(v) => Some(bytes(v)?),
            None => None,
        };
        let changes = UserChanges {
            owner: input.owner,
            data_limit,
            reset: input.reset,
            expire_at: input.expire_at.map(time),
            device_limit: input.device_limit,
            ip_limit: input.ip_limit,
            note: input.note.clone(),
            telegram_id: input.telegram_id,
            auto_delete_days: input.auto_delete_days,
            disabled: input.disabled,
        };
        if let Some(Some(tg)) = input.telegram_id
            && self.users.by_telegram(tg).await?.is_some_and(|other| other.id() != id)
        {
            return Err(AppError::conflict("This Telegram account belongs to another user"));
        }
        user.change(&changes, now)?;
        if input.data_limit.is_some() {
            self.check_quota(actor, Some(id), user.data_limit(), false).await?;
        }
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn delete_user(&self, actor: &Actor, id: UserId) -> AppResult<()> {
        let mut user = self.get_user(actor, id).await?;
        user.mark_deleted();
        let events = actor.envelopes(self.now(), subs(user.take_events()));
        Ok(self.users.delete(id, &events).await?)
    }

    pub async fn reset_traffic(&self, actor: &Actor, id: UserId) -> AppResult<User> {
        let mut user = self.get_user(actor, id).await?;
        user.reset_traffic(self.now());
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn revoke_credentials(&self, actor: &Actor, id: UserId) -> AppResult<User> {
        let now = self.now();
        let mut user = self.get_user(actor, id).await?;
        user.revoke_credentials(generate_credentials(self.random.as_ref(), now), now);
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn add_days(&self, actor: &Actor, id: UserId, days: i64) -> AppResult<User> {
        let mut user = self.get_user(actor, id).await?;
        user.add_days(days, self.now());
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn add_traffic(&self, actor: &Actor, id: UserId, delta: i64) -> AppResult<User> {
        let mut user = self.get_user(actor, id).await?;
        user.add_traffic(delta, self.now());
        self.check_quota(actor, Some(id), user.data_limit(), false).await?;
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn set_plan(&self, actor: &Actor, id: UserId, plan: PlanId, carry_over: bool) -> AppResult<User> {
        let mut user = self.get_user(actor, id).await?;
        let terms = plan_terms(&self.usable_plan(actor, plan).await?);
        user.apply_plan(&terms, self.now(), carry_over);
        self.check_quota(actor, Some(id), user.data_limit(), false).await?;
        self.save_user(actor, &mut user).await?;
        Ok(user)
    }

    pub async fn plan_queue(&self, actor: &Actor, id: UserId) -> AppResult<Vec<QueuedPlan>> {
        Ok(self.get_user(actor, id).await?.state().queue.clone())
    }

    pub async fn queue_plan(&self, actor: &Actor, id: UserId, plan: PlanId, carry_over: bool) -> AppResult<QueuedPlan> {
        let mut user = self.get_user(actor, id).await?;
        self.usable_plan(actor, plan).await?;
        let qid = self.users.next_queue_id().await?;
        let entry = user.queue_plan(qid, plan, carry_over, self.now()).clone();
        self.save_user(actor, &mut user).await?;
        Ok(entry)
    }

    pub async fn unqueue_plan(&self, actor: &Actor, id: UserId, qid: i64) -> AppResult<()> {
        let mut user = self.get_user(actor, id).await?;
        user.unqueue_plan(qid, self.now())?;
        self.save_user(actor, &mut user).await
    }

    /// For jobs: a user whose plan ran out moves to its first queued plan. False when there
    /// is nothing to do (or the queued plan was deleted meanwhile).
    pub async fn advance_plan(&self, id: UserId) -> AppResult<bool> {
        let Some(mut user) = self.users.get(id).await? else { return Ok(false) };
        let Some(next) = user.next_plan_due().map(|q| q.plan) else { return Ok(false) };
        let Some(plan) = self.plans.get(next).await? else { return Ok(false) };
        let now = self.now();
        user.start_next_plan(&plan_terms(&plan), now)?;
        let events = system_envelopes(now, subs(user.take_events()));
        self.users.save(&user, &events).await?;
        Ok(true)
    }

    /// Each id in order; a failure is reported and the rest go on.
    pub async fn bulk(&self, actor: &Actor, ids: &[i64], action: &BulkAction) -> AppResult<BulkResult> {
        if ids.len() > 1000 {
            return Err(AppError::invalid("Too many users in one request"));
        }
        let mut result = BulkResult::default();
        for &raw in ids {
            let id = UserId(raw);
            let outcome = match action {
                BulkAction::Disable | BulkAction::Enable => {
                    let input = UserPatchInput { disabled: Some(*action == BulkAction::Disable), ..Default::default() };
                    self.patch_user(actor, id, &input).await.map(drop)
                }
                BulkAction::Delete => self.delete_user(actor, id).await,
                BulkAction::ResetTraffic => self.reset_traffic(actor, id).await.map(drop),
                BulkAction::RevokeCredentials => self.revoke_credentials(actor, id).await.map(drop),
                BulkAction::AddDays(days) => self.add_days(actor, id, *days).await.map(drop),
                BulkAction::AddTraffic(delta) => self.add_traffic(actor, id, *delta).await.map(drop),
                BulkAction::SetPlan { plan, carry_over } => self.set_plan(actor, id, *plan, *carry_over).await.map(drop),
            };
            match outcome {
                Ok(()) => result.done.push(raw),
                Err(e) => result.failed.push(BulkFailure { id: raw, error: e.code, message: e.message }),
            }
        }
        Ok(result)
    }

    /// Users `{prefix}{start}` … `{prefix}{start + count - 1}` from a template; stops at the first
    /// error (users made before it stay).
    pub async fn bulk_create(&self, actor: &Actor, prefix: &str, start: i64, count: i64, template: &NewUserInput) -> AppResult<Vec<User>> {
        if !(1..=500).contains(&count) {
            return Err(AppError::invalid("Count must be 1 to 500"));
        }
        let mut made = Vec::with_capacity(count as usize);
        for n in start..start + count {
            let input = NewUserInput { username: format!("{prefix}{n}"), ..template.clone() };
            made.push(self.create_user(actor, &input).await?);
        }
        Ok(made)
    }
}
