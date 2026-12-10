//! Admin management rules: owners manage admins; the last active owner stays; nobody
//! disables or deletes themself; a new password ends the admin's sessions. Every change
//! goes to the audit log.

use sqlx::SqlitePool;

use crate::auth::password::{MIN_PASSWORD_LEN, hash_password, verify_password};
use crate::db::{self, admins::NewAdmin};
use crate::error::{ApiError, ApiResult};
use crate::models::admin::{AdminCreate, AdminPatch, DbAdmin, Role};
use crate::models::audit::NewAudit;

/// 3 to 32 characters of `A-Z a-z 0-9 _ . @ -`; otherwise 400 "Invalid user name".
pub fn validate_username(name: &str) -> ApiResult<()> {
    todo!()
}

/// At least [`MIN_PASSWORD_LEN`] characters; otherwise 400 "Password is too short".
pub fn validate_password(password: &str) -> ApiResult<()> {
    todo!()
}

/// Audit entry made by `actor` (`admin_id`, `admin_username`, `ip` filled in).
pub fn audit_by(actor: &DbAdmin, ip: Option<&str>, action: &str, target: Option<String>, details: Option<serde_json::Value>) -> NewAudit {
    NewAudit {
        admin_id: Some(actor.id),
        admin_username: Some(actor.username.clone()),
        action: action.into(),
        target,
        details,
        ip: ip.map(str::to_owned),
    }
}

/// At start: when there is no active owner and no admin named `username`, creates owner
/// `username` with `password` and records `admin.bootstrap` (system entry: no admin_id,
/// target `admin:{id}`). Otherwise does nothing.
pub async fn bootstrap_owner(db: &SqlitePool, username: &str, password: &str, now: i64) -> anyhow::Result<()> {
    todo!()
}

/// Owner only (403 "Only owners manage admins"). Validates the user name and password,
/// quotas must be `>= 0` when given (400 "Quotas cannot be negative"); a taken name is 409
/// "Admin already exists". Records `admin.create`, target `admin:{id}`, details
/// `{"username": .., "role": ..}`.
pub async fn create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, new: &AdminCreate, now: i64) -> ApiResult<DbAdmin> {
    todo!()
}

/// Owner only. 404 "Admin not found". Rules, checked before any write:
/// - `disabled: true` on oneself: 403 "You cannot disable yourself";
/// - making the target not an active owner (role `admin` or `disabled: true`) when it is
///   the last active owner (`count_active_owners() == 1` and it is an active owner):
///   409 "The last owner must stay";
/// - quotas `>= 0` (400 as in `create`); a password is validated.
///
/// Applies the fields that are present (`Some`), writes with `db::admins::update`; a new
/// password: `hash_password`, `db::admins::set_password`, then `db::sessions::revoke_all`
/// of the target with no session kept. Records `admin.update`, target `admin:{id}`, details
/// `{"fields": [names of the present fields, "password" included but never its value]}`.
/// Returns the stored row.
pub async fn patch(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, patch: &AdminPatch, now: i64) -> ApiResult<DbAdmin> {
    todo!()
}

/// Owner only. 404 when missing; oneself: 403 "You cannot delete yourself"; the last
/// active owner: 409 "The last owner must stay". Records `admin.delete`, target
/// `admin:{id}`, details `{"username": ..}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    todo!()
}

/// The actor's own password: `current` must verify (400 "Wrong current password"), `new`
/// is validated, stored with `set_password`; every other session of the actor is revoked
/// (`revoke_all` keeping `sid`). Records `auth.password`, target `admin:{id}`.
pub async fn change_own_password(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, sid: &str, current: &str, new: &str, now: i64) -> ApiResult<()> {
    todo!()
}

/// Whether `role` is `Owner`.
pub fn is_owner(a: &DbAdmin) -> bool {
    a.role == Role::Owner
}
