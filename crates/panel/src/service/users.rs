//! Users: who sees them (owners all, admins their own), creation within quotas, changes.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sqlx::SqlitePool;

use crate::db;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::DbAdmin;
use crate::models::plan::Plan;
use crate::models::user::{DbUser, Protocol, UserCreate, UserPatch, UserStatus, UserView};
use crate::service::admins::{audit_by, is_owner, validate_username};
use crate::service::lifecycle;

/// New credentials, one per protocol: `Vless` and `Vmess` `uuid::Uuid::new_v4().to_string()`
/// (two different uuids); `Trojan` `URL_SAFE_NO_PAD.encode` of 24 `rand::random` bytes;
/// `Shadowsocks` `STANDARD.encode` of 32 `rand::random` bytes.
pub fn new_credentials() -> Vec<(Protocol, String)> {
    vec![
        (Protocol::Vless, uuid::Uuid::new_v4().to_string()),
        (Protocol::Vmess, uuid::Uuid::new_v4().to_string()),
        (Protocol::Trojan, URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>())),
        (Protocol::Shadowsocks, STANDARD.encode(rand::random::<[u8; 32]>())),
    ]
}

/// Owners see every user; an admin only users with `owner_id == Some(actor.id)`.
pub fn visible(actor: &DbAdmin, u: &DbUser) -> bool {
    is_owner(actor) || u.owner_id == Some(actor.id)
}

/// Every `Some` value at least 0, else 400 "Limits cannot be negative".
pub fn validate_limits(values: &[Option<i64>]) -> ApiResult<()> {
    if values.iter().flatten().any(|v| *v < 0) {
        return Err(ApiError::bad_request("Limits cannot be negative"));
    }
    Ok(())
}

/// The user `id` when `actor` sees it; 404 "User not found" when missing or not visible.
pub async fn load(db: &SqlitePool, actor: &DbAdmin, id: i64) -> ApiResult<DbUser> {
    let u = db::users::get(db, id).await?;
    match u {
        Some(u) if visible(actor, &u) => Ok(u),
        _ => Err(ApiError::not_found("User not found")),
    }
}

/// `UserView::new(u, db::credentials::list(u.id))`.
pub async fn view(db: &SqlitePool, u: &DbUser) -> ApiResult<UserView> {
    let credentials = db::credentials::list(db, u.id).await?;
    Ok(UserView::new(u, credentials))
}

/// Plan `plan_id` when `actor` may use it: 404 "Plan not found" when missing; for a
/// non-owner whose `db::plans::allowed_for` list is not empty and lacks the id, 403 "This
/// plan is not allowed".
pub async fn usable_plan(db: &SqlitePool, actor: &DbAdmin, plan_id: i64) -> ApiResult<Plan> {
    let plan = db::plans::get(db, plan_id).await?.ok_or_else(|| ApiError::not_found("Plan not found"))?;
    if !is_owner(actor) {
        let allowed = db::plans::allowed_for(db, actor.id).await?;
        if !allowed.is_empty() && !allowed.contains(&plan_id) {
            return Err(ApiError::forbidden("This plan is not allowed"));
        }
    }
    Ok(plan)
}

/// The quota of a non-owner `actor` (owners: always Ok). `(count, sum, unlimited) =
/// db::users::quota_usage(actor.id, except)`; then:
/// - `adding_user` and `max_users` is `Some(m)` with `count >= m`: 403 "User quota reached";
/// - `max_traffic` is `Some(t)`: `new_limit` `None` is 403 "Unlimited traffic is outside your
///   quota"; `sum + new_limit > t` is 403 "Traffic quota reached".
pub async fn check_quota(db: &SqlitePool, actor: &DbAdmin, except: Option<i64>, new_limit: Option<i64>, adding_user: bool) -> ApiResult<()> {
    if is_owner(actor) || (actor.max_users.is_none() && actor.max_traffic.is_none()) {
        return Ok(());
    }
    let (count, sum, _unlimited) = db::users::quota_usage(db, actor.id, except).await?;
    if adding_user && actor.max_users.is_some_and(|m| count >= m) {
        return Err(ApiError::forbidden("User quota reached"));
    }
    if let Some(t) = actor.max_traffic {
        let Some(limit) = new_limit else {
            return Err(ApiError::forbidden("Unlimited traffic is outside your quota"));
        };
        if sum + limit > t {
            return Err(ApiError::forbidden("Traffic quota reached"));
        }
    }
    Ok(())
}

/// Creates a user:
/// 1. `validate_username`, `validate_limits([data_limit, device_limit, ip_limit, on_hold_duration])`.
/// 2. Owner: `input.owner_id` other than `actor.id` from a non-owner is 403 "Only owners assign
///    users to other admins"; an owner's `Some(o)` must be an admin (`db::admins::get`, else
///    404 "Admin not found"); default `actor.id`.
/// 3. A taken name (`db::users::get_by_username`) is 409 "User already exists".
/// 4. `DbUser` with id 0, status `Disabled` when `input.disabled`, else `OnHold` when
///    `on_hold_duration` is `Some`, else `Active`; the input's fields; `used_traffic` and
///    `lifetime_traffic` 0, `traffic_reset_at`, `created_at`, `updated_at` = `now`,
///    `online_at` None.
/// 5. `input.plan_id` `Some`: `usable_plan`, then `lifecycle::apply_plan(&mut u, &plan, now, false)`.
/// 6. Unless `Disabled`/`OnHold`: `status = lifecycle::computed_status(&u, now)`.
/// 7. `check_quota(actor, None, u.data_limit, true)`.
/// 8. `db::users::insert`, `db::credentials::replace(id, &new_credentials(), now)`; records
///    `user.create`, target `user:{id}`, details `{"username": ..}`. Returns the stored row.
pub async fn create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, input: &UserCreate, now: i64) -> ApiResult<DbUser> {
    validate_username(&input.username)?;
    validate_limits(&[input.data_limit, input.device_limit, input.ip_limit, input.on_hold_duration])?;
    let owner = input.owner_id.unwrap_or(actor.id);
    if owner != actor.id {
        if !is_owner(actor) {
            return Err(ApiError::forbidden("Only owners assign users to other admins"));
        }
        if db::admins::get(db, owner).await?.is_none() {
            return Err(ApiError::not_found("Admin not found"));
        }
    }
    if db::users::get_by_username(db, &input.username).await?.is_some() {
        return Err(ApiError::conflict("User already exists"));
    }
    let status = if input.disabled { UserStatus::Disabled } else if input.on_hold_duration.is_some() { UserStatus::OnHold } else { UserStatus::Active };
    let mut u = DbUser {
        id: 0,
        username: input.username.clone(),
        owner_id: Some(owner),
        status,
        plan_id: None,
        data_limit: input.data_limit,
        reset_strategy: input.reset_strategy,
        expire_at: input.expire_at,
        on_hold_duration: input.on_hold_duration,
        on_hold_until: input.on_hold_until,
        device_limit: input.device_limit,
        ip_limit: input.ip_limit,
        note: input.note.clone(),
        used_traffic: 0,
        lifetime_traffic: 0,
        traffic_reset_at: now,
        online_at: None,
        created_at: now,
        updated_at: now,
    };
    if let Some(plan_id) = input.plan_id {
        let plan = usable_plan(db, actor, plan_id).await?;
        lifecycle::apply_plan(&mut u, &plan, now, false);
    }
    if !matches!(status, UserStatus::Disabled | UserStatus::OnHold) {
        u.status = lifecycle::computed_status(&u, now);
    }
    check_quota(db, actor, None, u.data_limit, true).await?;
    let u = db::users::insert(db, &u).await?;
    db::credentials::replace(db, u.id, &new_credentials(), now).await?;
    let audit = audit_by(actor, ip, "user.create", Some(format!("user:{}", u.id)), Some(serde_json::json!({ "username": u.username })));
    db::audit::record(db, &audit, now).await?;
    Ok(u)
}

/// Changes a user:
/// 1. `load`; `validate_limits` of the present number fields.
/// 2. `owner_id` `Some(o)` different from the current owner: non-owners 403 "Only owners move
///    users"; `o` must be an admin (404 "Admin not found").
/// 3. Applies present fields: `owner_id`, `data_limit`, `reset_strategy`, `expire_at`,
///    `device_limit`, `ip_limit`, `note`.
/// 4. `disabled: Some(true)` → `Disabled`; `Some(false)` on a `Disabled` user → `Active`.
/// 5. Unless `Disabled`/`OnHold`: `status = lifecycle::computed_status`.
/// 6. `data_limit` present: `check_quota(actor, Some(id), u.data_limit, false)`.
/// 7. `updated_at = now`, `db::users::update`; records `user.update`, target `user:{id}`,
///    details `{"fields": [names of present fields]}`. Returns the stored row.
pub async fn patch(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, p: &UserPatch, now: i64) -> ApiResult<DbUser> {
    let mut u = load(db, actor, id).await?;
    validate_limits(&[p.data_limit.flatten(), p.device_limit.flatten(), p.ip_limit.flatten()])?;
    let mut fields: Vec<&str> = Vec::new();
    if let Some(o) = p.owner_id
        && u.owner_id != Some(o)
    {
        if !is_owner(actor) {
            return Err(ApiError::forbidden("Only owners move users"));
        }
        if db::admins::get(db, o).await?.is_none() {
            return Err(ApiError::not_found("Admin not found"));
        }
        u.owner_id = Some(o);
        fields.push("owner_id");
    }
    if let Some(v) = p.data_limit {
        u.data_limit = v;
        fields.push("data_limit");
    }
    if let Some(v) = p.reset_strategy {
        u.reset_strategy = v;
        fields.push("reset_strategy");
    }
    if let Some(v) = p.expire_at {
        u.expire_at = v;
        fields.push("expire_at");
    }
    if let Some(v) = p.device_limit {
        u.device_limit = v;
        fields.push("device_limit");
    }
    if let Some(v) = p.ip_limit {
        u.ip_limit = v;
        fields.push("ip_limit");
    }
    if let Some(v) = &p.note {
        u.note = v.clone();
        fields.push("note");
    }
    match p.disabled {
        Some(true) => u.status = UserStatus::Disabled,
        Some(false) if u.status == UserStatus::Disabled => u.status = UserStatus::Active,
        _ => {}
    }
    if p.disabled.is_some() {
        fields.push("disabled");
    }
    if !matches!(u.status, UserStatus::Disabled | UserStatus::OnHold) {
        u.status = lifecycle::computed_status(&u, now);
    }
    if p.data_limit.is_some() {
        check_quota(db, actor, Some(id), u.data_limit, false).await?;
    }
    u.updated_at = now;
    let u = db::users::update(db, &u).await?;
    let e = audit_by(actor, ip, "user.update", Some(format!("user:{id}")), Some(serde_json::json!({ "fields": fields })));
    db::audit::record(db, &e, now).await?;
    Ok(u)
}

/// `load`, `db::users::delete`; records `user.delete`, target `user:{id}`, details
/// `{"username": ..}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    let u = load(db, actor, id).await?;
    db::users::delete(db, id).await?;
    let audit = audit_by(actor, ip, "user.delete", Some(format!("user:{}", u.id)), Some(serde_json::json!({ "username": u.username })));
    db::audit::record(db, &audit, now).await?;
    Ok(())
}
