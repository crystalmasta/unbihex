//! Plans: owners manage them; resellers use the plans they are allowed (all when none are
//! listed for them).

use sqlx::SqlitePool;

use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::DbAdmin;
use crate::models::plan::{Plan, PlanCreate, PlanPatch};
use crate::service::admins::{audit_by, is_owner};

/// Name of 1 to 64 characters after `trim()` (400 "Invalid plan name"); `duration_days`, when
/// `Some`, at least 1 (400 "Duration must be at least one day"); `data_limit`,
/// `device_limit`, `ip_limit` not negative when `Some` (400 "Limits cannot be negative").
pub fn validate(p: &Plan) -> ApiResult<()> {
    todo!()
}

/// 403 "Only owners manage plans" for a non-owner.
fn owner_only(actor: &DbAdmin) -> ApiResult<()> {
    if is_owner(actor) { Ok(()) } else { Err(ApiError::forbidden("Only owners manage plans")) }
}

/// The plans `actor` may use: owners every plan; an admin the ids of
/// `db::plans::allowed_for` (every plan when that list is empty).
pub async fn list(db: &SqlitePool, actor: &DbAdmin) -> ApiResult<Vec<Plan>> {
    todo!()
}

/// Owner only. Builds a `Plan` (id 0, trimmed name, fields of `input`, times `now`),
/// `validate`s it; a taken name (`db::plans::get_by_name`) is 409 "Plan already exists".
/// `db::plans::insert`, records `plan.create`, target `plan:{id}`, details `{"name": ..}`.
pub async fn create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, input: &PlanCreate, now: i64) -> ApiResult<Plan> {
    todo!()
}

/// Owner only; 404 "Plan not found". Applies the present fields (`name` trimmed), validates;
/// a new name taken by another plan is 409 "Plan already exists". `db::plans::update`,
/// records `plan.update`, target `plan:{id}`, details `{"fields": [names of present fields]}`.
/// Users keep the limits they got from the plan before.
pub async fn patch(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, p: &PlanPatch, now: i64) -> ApiResult<Plan> {
    todo!()
}

/// Owner only; `db::plans::delete` returning false is 404 "Plan not found". Records
/// `plan.delete`, target `plan:{id}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    todo!()
}

/// Owner only. 404 "Admin not found" for a missing admin; every id must be a plan
/// (`db::plans::get`), else 400 "Unknown plan {id}". `db::plans::set_allowed`, records
/// `admin.plans`, target `admin:{admin_id}`, details `{"plan_ids": [...]}`.
pub async fn set_allowed(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, admin_id: i64, plan_ids: &[i64], now: i64) -> ApiResult<()> {
    todo!()
}
