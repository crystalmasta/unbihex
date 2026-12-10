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
    if p.name.trim().is_empty() || p.name.trim().len() > 64 {
        return Err(ApiError::bad_request("Invalid plan name"));
    }
    if let Some(duration_days) = p.duration_days
        && duration_days < 1 {
            return Err(ApiError::bad_request("Duration must be at least one day"));
        }
    if let Some(data_limit) = p.data_limit
        && data_limit < 0 {
            return Err(ApiError::bad_request("Limits cannot be negative"));
        }
    if let Some(device_limit) = p.device_limit
        && device_limit < 0 {
            return Err(ApiError::bad_request("Limits cannot be negative"));
        }
    if let Some(ip_limit) = p.ip_limit
        && ip_limit < 0 {
            return Err(ApiError::bad_request("Limits cannot be negative"));
        }
    Ok(())
}

/// 403 "Only owners manage plans" for a non-owner.
fn owner_only(actor: &DbAdmin) -> ApiResult<()> {
    if is_owner(actor) { Ok(()) } else { Err(ApiError::forbidden("Only owners manage plans")) }
}

/// The plans `actor` may use: owners every plan; an admin the ids of
/// `db::plans::allowed_for` (every plan when that list is empty).
pub async fn list(db: &SqlitePool, actor: &DbAdmin) -> ApiResult<Vec<Plan>> {
    let allowed = if is_owner(actor) { Vec::new() } else { db::plans::allowed_for(db, actor.id).await? };
    let only = if allowed.is_empty() { None } else { Some(allowed.as_slice()) };
    Ok(db::plans::list(db, only).await?)
}

/// Owner only. Builds a `Plan` (id 0, trimmed name, fields of `input`, times `now`),
/// `validate`s it; a taken name (`db::plans::get_by_name`) is 409 "Plan already exists".
/// `db::plans::insert`, records `plan.create`, target `plan:{id}`, details `{"name": ..}`.
pub async fn create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, input: &PlanCreate, now: i64) -> ApiResult<Plan> {
    owner_only(actor)?;
    let plan = Plan {
        id: 0,
        name: input.name.trim().to_string(),
        data_limit: input.data_limit,
        duration_days: input.duration_days,
        reset_strategy: input.reset_strategy,
        device_limit: input.device_limit,
        ip_limit: input.ip_limit,
        note: input.note.clone(),
        created_at: now,
        updated_at: now,
    };
    validate(&plan)?;
    if db::plans::get_by_name(db, &plan.name).await?.is_some() {
        return Err(ApiError::conflict("Plan already exists"));
    }
    let plan = db::plans::insert(db, &plan, now).await?;
    let e = audit_by(actor, ip, "plan.create", Some(format!("plan:{}", plan.id)), Some(serde_json::json!({ "name": plan.name })));
    db::audit::record(db, &e, now).await?;
    Ok(plan)
}

/// Owner only; 404 "Plan not found". Applies the present fields (`name` trimmed), validates;
/// a new name taken by another plan is 409 "Plan already exists". `db::plans::update`,
/// records `plan.update`, target `plan:{id}`, details `{"fields": [names of present fields]}`.
/// Users keep the limits they got from the plan before.
pub async fn patch(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, p: &PlanPatch, now: i64) -> ApiResult<Plan> {
    owner_only(actor)?;
    let mut plan = db::plans::get(db, id).await?.ok_or_else(|| ApiError::not_found("Plan not found"))?;
    let mut fields: Vec<&str> = Vec::new();
    if let Some(name) = &p.name {
        plan.name = name.trim().to_string();
        fields.push("name");
    }
    if let Some(v) = p.data_limit {
        plan.data_limit = v;
        fields.push("data_limit");
    }
    if let Some(v) = p.duration_days {
        plan.duration_days = v;
        fields.push("duration_days");
    }
    if let Some(v) = p.reset_strategy {
        plan.reset_strategy = v;
        fields.push("reset_strategy");
    }
    if let Some(v) = p.device_limit {
        plan.device_limit = v;
        fields.push("device_limit");
    }
    if let Some(v) = p.ip_limit {
        plan.ip_limit = v;
        fields.push("ip_limit");
    }
    if let Some(v) = &p.note {
        plan.note = v.clone();
        fields.push("note");
    }
    validate(&plan)?;
    if p.name.is_some() && db::plans::get_by_name(db, &plan.name).await?.is_some_and(|other| other.id != id) {
        return Err(ApiError::conflict("Plan already exists"));
    }
    let plan = db::plans::update(db, &plan, now).await?;
    let e = audit_by(actor, ip, "plan.update", Some(format!("plan:{id}")), Some(serde_json::json!({ "fields": fields })));
    db::audit::record(db, &e, now).await?;
    Ok(plan)
}

/// Owner only; `db::plans::delete` returning false is 404 "Plan not found". Records
/// `plan.delete`, target `plan:{id}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    owner_only(actor)?;
    if !db::plans::delete(db, id).await? {
        return Err(ApiError::not_found("Plan not found"));
    }
    let e = audit_by(actor, ip, "plan.delete", Some(format!("plan:{}", id)), None);
    db::audit::record(db, &e, now).await?;
    Ok(())
}

/// Owner only. 404 "Admin not found" for a missing admin; every id must be a plan
/// (`db::plans::get`), else 400 "Unknown plan {id}". `db::plans::set_allowed`, records
/// `admin.plans`, target `admin:{admin_id}`, details `{"plan_ids": [...]}`.
pub async fn set_allowed(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, admin_id: i64, plan_ids: &[i64], now: i64) -> ApiResult<()> {
    owner_only(actor)?;
    if db::admins::get(db, admin_id).await?.is_none() {
        return Err(ApiError::not_found("Admin not found"));
    }
    for &id in plan_ids {
        if db::plans::get(db, id).await?.is_none() {
            return Err(ApiError::bad_request(format!("Unknown plan {id}")));
        }
    }
    db::plans::set_allowed(db, admin_id, plan_ids).await?;
    let e = audit_by(actor, ip, "admin.plans", Some(format!("admin:{admin_id}")), Some(serde_json::json!({ "plan_ids": plan_ids })));
    db::audit::record(db, &e, now).await?;
    Ok(())
}
