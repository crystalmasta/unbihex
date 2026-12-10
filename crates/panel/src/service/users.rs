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
    todo!()
}

/// Owners see every user; an admin only users with `owner_id == Some(actor.id)`.
pub fn visible(actor: &DbAdmin, u: &DbUser) -> bool {
    todo!()
}

/// Every `Some` value at least 0, else 400 "Limits cannot be negative".
pub fn validate_limits(values: &[Option<i64>]) -> ApiResult<()> {
    todo!()
}

/// The user `id` when `actor` sees it; 404 "User not found" when missing or not visible.
pub async fn load(db: &SqlitePool, actor: &DbAdmin, id: i64) -> ApiResult<DbUser> {
    todo!()
}

/// `UserView::new(u, db::credentials::list(u.id))`.
pub async fn view(db: &SqlitePool, u: &DbUser) -> ApiResult<UserView> {
    todo!()
}

/// Plan `plan_id` when `actor` may use it: 404 "Plan not found" when missing; for a
/// non-owner whose `db::plans::allowed_for` list is not empty and lacks the id, 403 "This
/// plan is not allowed".
pub async fn usable_plan(db: &SqlitePool, actor: &DbAdmin, plan_id: i64) -> ApiResult<Plan> {
    todo!()
}

/// The quota of a non-owner `actor` (owners: always Ok). `(count, sum, unlimited) =
/// db::users::quota_usage(actor.id, except)`; then:
/// - `adding_user` and `max_users` is `Some(m)` with `count >= m`: 403 "User quota reached";
/// - `max_traffic` is `Some(t)`: `new_limit` `None` is 403 "Unlimited traffic is outside your
///   quota"; `sum + new_limit > t` is 403 "Traffic quota reached".
pub async fn check_quota(db: &SqlitePool, actor: &DbAdmin, except: Option<i64>, new_limit: Option<i64>, adding_user: bool) -> ApiResult<()> {
    todo!()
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
    todo!()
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
    todo!()
}

/// `load`, `db::users::delete`; records `user.delete`, target `user:{id}`, details
/// `{"username": ..}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    todo!()
}
