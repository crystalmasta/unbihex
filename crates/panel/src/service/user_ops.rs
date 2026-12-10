//! Operations on existing users: resets, revokes, extensions, plans and their queue, bulk
//! requests.

use sqlx::SqlitePool;

use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::DbAdmin;
use crate::models::audit::NewAudit;
use crate::models::user::{BulkAction, BulkFailure, BulkRequest, BulkResult, DbUser, QueuedPlan, UserBulkCreate, UserCreate, UserPatch, UserStatus};
use crate::service::admins::audit_by;
use crate::service::lifecycle;
use crate::service::users::{self, check_quota, load, new_credentials, usable_plan};

/// Saves `u` with `updated_at = now` (`db::users::update`) and records `action` by `actor`
/// with target `user:{id}` and `details`; returns the stored row.
async fn save(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, mut u: DbUser, action: &str, details: Option<serde_json::Value>, now: i64) -> ApiResult<DbUser> {
    u.updated_at = now;
    let stored = db::users::update(db, &u).await?;
    let e = audit_by(actor, ip, action, Some(format!("user:{}", u.id)), details);
    db::audit::record(db, &e, now).await?;
    Ok(stored)
}

/// `load`, `lifecycle::reset_traffic`, `save` as `user.reset`.
pub async fn reset_traffic(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<DbUser> {
    let mut u = load(db, actor, id).await?;
    lifecycle::reset_traffic(&mut u, now);
    save(db, actor, ip, u, "user.reset", None, now).await
}

/// `load`, `db::credentials::replace(id, &new_credentials(), now)`, `save` as `user.revoke`.
pub async fn revoke_credentials(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<DbUser> {
    let u = load(db, actor, id).await?;
    db::credentials::replace(db, u.id, &new_credentials(), now).await?;
    save(db, actor, ip, u, "user.revoke", None, now).await
}

/// `load`, `lifecycle::add_days`, `save` as `user.extend` with details `{"days": days}`.
pub async fn add_days(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, days: i64, now: i64) -> ApiResult<DbUser> {
    let mut u = load(db, actor, id).await?;
    lifecycle::add_days(&mut u, days, now);
    save(db, actor, ip, u, "user.extend", Some(serde_json::json!({"days": days})), now).await
}

/// `load`, `lifecycle::add_traffic`, `check_quota(actor, Some(id), u.data_limit, false)`,
/// `save` as `user.add_traffic` with details `{"bytes": bytes}`.
pub async fn add_traffic(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, bytes: i64, now: i64) -> ApiResult<DbUser> {
    let mut u = load(db, actor, id).await?;
    lifecycle::add_traffic(&mut u, bytes, now);
    check_quota(db, actor, Some(id), u.data_limit, false).await?;
    save(db, actor, ip, u, "user.add_traffic", Some(serde_json::json!({"bytes": bytes})), now).await
}

/// `load`, `usable_plan`, `lifecycle::apply_plan`, `check_quota(actor, Some(id), u.data_limit,
/// false)`, `save` as `user.plan` with details `{"plan_id": .., "carry_over": ..}`.
pub async fn set_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, plan_id: i64, carry_over: bool, now: i64) -> ApiResult<DbUser> {
    let mut u = load(db, actor, id).await?;
    let plan = usable_plan(db, actor, plan_id).await?;
    lifecycle::apply_plan(&mut u, &plan, now, carry_over);
    check_quota(db, actor, Some(id), u.data_limit, false).await?;
    save(db, actor, ip, u, "user.plan", Some(serde_json::json!({"plan_id": plan.id, "carry_over": carry_over})), now).await
}

/// `load`, `usable_plan`, `db::user_plans::push`; records `user.plan_queue`, target
/// `user:{id}`, details `{"plan_id": ..}`.
pub async fn queue_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, plan_id: i64, carry_over: bool, now: i64) -> ApiResult<QueuedPlan> {
    load(db, actor, id).await?;
    usable_plan(db, actor, plan_id).await?;
    let q = db::user_plans::push(db, id, plan_id, carry_over, now).await?;
    let e = audit_by(actor, ip, "user.plan_queue", Some(format!("user:{id}")), Some(serde_json::json!({ "plan_id": plan_id })));
    db::audit::record(db, &e, now).await?;
    Ok(q)
}

/// `load`; `db::user_plans::remove` returning false is 404 "Queued plan not found"; records
/// `user.plan_unqueue`, target `user:{id}`, details `{"queued_id": qid}`.
pub async fn unqueue_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, qid: i64, now: i64) -> ApiResult<()> {
    load(db, actor, id).await?;
    if !db::user_plans::remove(db, id, qid).await? {
        return Err(ApiError::not_found("Queued plan not found"));
    }
    let e = audit_by(actor, ip, "user.plan_unqueue", Some(format!("user:{id}")), Some(serde_json::json!({ "queued_id": qid })));
    db::audit::record(db, &e, now).await?;
    Ok(())
}

/// For jobs: a `Limited` or `Expired` user moves to the first queued plan. `pop_first`;
/// none, or its plan gone (`db::plans::get` is `None`): `Ok(false)`. Otherwise
/// `lifecycle::apply_plan` with the entry's `carry_over`, `updated_at = now`,
/// `db::users::update` (the stored row goes back into `*u`), a system audit entry
/// (`NewAudit` with no admin) `user.plan_next`, target `user:{id}`, details `{"plan_id": ..}`;
/// `Ok(true)`. Users with other statuses: `Ok(false)` without touching the queue.
#[allow(dead_code)] // used by the jobs (stage 5)
pub async fn advance_plan(db: &SqlitePool, u: &mut DbUser, now: i64) -> ApiResult<bool> {
    if matches!(u.status, UserStatus::Limited | UserStatus::Expired)
        && let Some(q) = db::user_plans::pop_first(db, u.id).await? {
            let plan = db::plans::get(db, q.plan_id).await?;
            if let Some(plan) = plan {
                lifecycle::apply_plan(u, &plan, now, q.carry_over);
                u.updated_at = now;
                *u = db::users::update(db, u).await?;
                let e = NewAudit {
                    admin_id: None,
                    admin_username: None,
                    action: "user.plan_next".into(),
                    target: Some(format!("user:{}", u.id)),
                    details: Some(serde_json::json!({"plan_id": plan.id})),
                    ip: None,
                };
                db::audit::record(db, &e, now).await?;
                return Ok(true);
            }
        }
    Ok(false)
}

/// More than 1000 ids: 400 "Too many users in one request". Each id in order runs its action
/// — `Disable` / `Enable`: `users::patch` with only `disabled` set; `Delete`: `users::delete`;
/// `ResetTraffic`, `RevokeCredentials`, `AddDays`, `AddTraffic`, `SetPlan`: the functions
/// above — `Ok` pushes the id to `done`, `Err(e)` pushes `BulkFailure { id, error: e.code,
/// message: e.message }` and goes on.
pub async fn bulk(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, req: &BulkRequest, now: i64) -> ApiResult<BulkResult> {
    if req.ids.len() > 1000 {
        return Err(ApiError::bad_request("Too many users in one request"));
    }
    let mut result = BulkResult::default();
    for &id in &req.ids {
        let outcome = match &req.action {
            BulkAction::Disable | BulkAction::Enable => {
                let disabled = matches!(req.action, BulkAction::Disable);
                users::patch(db, actor, ip, id, &UserPatch { disabled: Some(disabled), ..Default::default() }, now).await.map(drop)
            }
            BulkAction::Delete => users::delete(db, actor, ip, id, now).await,
            BulkAction::ResetTraffic => reset_traffic(db, actor, ip, id, now).await.map(drop),
            BulkAction::RevokeCredentials => revoke_credentials(db, actor, ip, id, now).await.map(drop),
            BulkAction::AddDays { days } => add_days(db, actor, ip, id, *days, now).await.map(drop),
            BulkAction::AddTraffic { bytes } => add_traffic(db, actor, ip, id, *bytes, now).await.map(drop),
            BulkAction::SetPlan { plan_id, carry_over } => set_plan(db, actor, ip, id, *plan_id, *carry_over, now).await.map(drop),
        };
        match outcome {
            Ok(()) => result.done.push(id),
            Err(e) => result.failed.push(BulkFailure { id, error: e.code, message: e.message }),
        }
    }
    Ok(result)
}

/// `count` outside 1..=500: 400 "Count must be 1 to 500". Creates users named
/// `format!("{prefix}{n}")` for `n` in `start..start + count` with `users::create` and a
/// clone of the template (username replaced); the first error is returned (users created
/// before it stay). Returns the created rows.
pub async fn bulk_create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, req: &UserBulkCreate, now: i64) -> ApiResult<Vec<DbUser>> {
    if !(1..=500).contains(&req.count) {
        return Err(ApiError::bad_request("Count must be 1 to 500"));
    }
    let mut created = Vec::with_capacity(req.count as usize);
    for n in req.start..req.start + req.count {
        let input = UserCreate { username: format!("{}{n}", req.prefix), ..req.template.clone() };
        created.push(users::create(db, actor, ip, &input, now).await?);
    }
    Ok(created)
}
