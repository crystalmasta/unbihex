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
    todo!()
}

/// `load`, `db::credentials::replace(id, &new_credentials(), now)`, `save` as `user.revoke`.
pub async fn revoke_credentials(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<DbUser> {
    todo!()
}

/// `load`, `lifecycle::add_days`, `save` as `user.extend` with details `{"days": days}`.
pub async fn add_days(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, days: i64, now: i64) -> ApiResult<DbUser> {
    todo!()
}

/// `load`, `lifecycle::add_traffic`, `check_quota(actor, Some(id), u.data_limit, false)`,
/// `save` as `user.add_traffic` with details `{"bytes": bytes}`.
pub async fn add_traffic(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, bytes: i64, now: i64) -> ApiResult<DbUser> {
    todo!()
}

/// `load`, `usable_plan`, `lifecycle::apply_plan`, `check_quota(actor, Some(id), u.data_limit,
/// false)`, `save` as `user.plan` with details `{"plan_id": .., "carry_over": ..}`.
pub async fn set_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, plan_id: i64, carry_over: bool, now: i64) -> ApiResult<DbUser> {
    todo!()
}

/// `load`, `usable_plan`, `db::user_plans::push`; records `user.plan_queue`, target
/// `user:{id}`, details `{"plan_id": ..}`.
pub async fn queue_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, plan_id: i64, carry_over: bool, now: i64) -> ApiResult<QueuedPlan> {
    todo!()
}

/// `load`; `db::user_plans::remove` returning false is 404 "Queued plan not found"; records
/// `user.plan_unqueue`, target `user:{id}`, details `{"queued_id": qid}`.
pub async fn unqueue_plan(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, qid: i64, now: i64) -> ApiResult<()> {
    todo!()
}

/// For jobs: a `Limited` or `Expired` user moves to the first queued plan. `pop_first`;
/// none, or its plan gone (`db::plans::get` is `None`): `Ok(false)`. Otherwise
/// `lifecycle::apply_plan` with the entry's `carry_over`, `updated_at = now`,
/// `db::users::update` (the stored row goes back into `*u`), a system audit entry
/// (`NewAudit` with no admin) `user.plan_next`, target `user:{id}`, details `{"plan_id": ..}`;
/// `Ok(true)`. Users with other statuses: `Ok(false)` without touching the queue.
pub async fn advance_plan(db: &SqlitePool, u: &mut DbUser, now: i64) -> ApiResult<bool> {
    todo!()
}

/// More than 1000 ids: 400 "Too many users in one request". Each id in order runs its action
/// — `Disable` / `Enable`: `users::patch` with only `disabled` set; `Delete`: `users::delete`;
/// `ResetTraffic`, `RevokeCredentials`, `AddDays`, `AddTraffic`, `SetPlan`: the functions
/// above — `Ok` pushes the id to `done`, `Err(e)` pushes `BulkFailure { id, error: e.code,
/// message: e.message }` and goes on.
pub async fn bulk(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, req: &BulkRequest, now: i64) -> ApiResult<BulkResult> {
    todo!()
}

/// `count` outside 1..=500: 400 "Count must be 1 to 500". Creates users named
/// `format!("{prefix}{n}")` for `n` in `start..start + count` with `users::create` and a
/// clone of the template (username replaced); the first error is returned (users created
/// before it stay). Returns the created rows.
pub async fn bulk_create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, req: &UserBulkCreate, now: i64) -> ApiResult<Vec<DbUser>> {
    todo!()
}
