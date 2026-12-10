//! Admin management rules: owners manage admins; the last active owner stays; nobody
//! disables or deletes themself; a new password ends the admin's sessions. Every change
//! goes to the audit log.

use sqlx::SqlitePool;

use crate::auth::password::{MIN_PASSWORD_LEN, hash_password, verify_password};
use crate::db::{self, admins::NewAdmin};
use crate::db::admins::count_active_owners;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::{AdminCreate, AdminPatch, DbAdmin, Role};
use crate::models::audit::NewAudit;

/// 3 to 32 characters of `A-Z a-z 0-9 _ . @ -`; otherwise 400 "Invalid user name".
pub fn validate_username(name: &str) -> ApiResult<()> {
    if name.len() < 3 || name.len() > 32 || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '@' || c == '-') {
        Err(ApiError::bad_request("Invalid user name"))
    } else {
        Ok(())
    }
}

/// At least [`MIN_PASSWORD_LEN`] characters; otherwise 400 "Password is too short".
pub fn validate_password(password: &str) -> ApiResult<()> {
    if password.len() < MIN_PASSWORD_LEN {
        Err(ApiError::bad_request("Password is too short"))
    } else {
        Ok(())
    }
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
    if count_active_owners(db).await? > 0 || db::admins::get_by_username(db, username).await?.is_some() {
        return Ok(());
    }
    let password_hash = hash_password(password)?;
    let new = NewAdmin { username, password_hash: &password_hash, role: Role::Owner, max_users: None, max_traffic: None, telegram_id: None };
    let admin = db::admins::insert(db, &new, now).await?;
    let e = NewAudit {
        admin_id: None,
        admin_username: None,
        action: "admin.bootstrap".into(),
        target: Some(format!("admin:{}", admin.id)),
        details: None,
        ip: None,
    };
    db::audit::record(db, &e, now).await?;
    tracing::info!(username, "owner created");
    Ok(())
}

/// Owner only (403 "Only owners manage admins"). Validates the user name and password,
/// quotas must be `>= 0` when given (400 "Quotas cannot be negative"); a taken name is 409
/// "Admin already exists". Records `admin.create`, target `admin:{id}`, details
/// `{"username": .., "role": ..}`.
pub async fn create(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, new: &AdminCreate, now: i64) -> ApiResult<DbAdmin> {
    owner_only(actor)?;
    validate_username(&new.username)?;
    validate_password(&new.password)?;
    check_quotas(new.max_users, new.max_traffic)?;
    if db::admins::get_by_username(db, &new.username).await?.is_some() {
        return Err(ApiError::conflict("Admin already exists"));
    }
    let password_hash = hash_password(&new.password)?;
    let row = NewAdmin {
        username: &new.username,
        password_hash: &password_hash,
        role: new.role,
        max_users: new.max_users,
        max_traffic: new.max_traffic,
        telegram_id: new.telegram_id,
    };
    let admin = db::admins::insert(db, &row, now).await?;
    let details = serde_json::json!({ "username": admin.username, "role": admin.role });
    db::audit::record(db, &audit_by(actor, ip, "admin.create", Some(format!("admin:{}", admin.id)), Some(details)), now).await?;
    Ok(admin)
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
    owner_only(actor)?;
    let mut admin = db::admins::get(db, id).await?.ok_or_else(|| ApiError::not_found("Admin not found"))?;
    if admin.id == actor.id && patch.disabled == Some(true) {
        return Err(ApiError::forbidden("You cannot disable yourself"));
    }
    let was_active_owner = admin.role == Role::Owner && !admin.disabled;
    let stays_active_owner = patch.role.unwrap_or(admin.role) == Role::Owner && !patch.disabled.unwrap_or(admin.disabled);
    if was_active_owner && !stays_active_owner && count_active_owners(db).await? <= 1 {
        return Err(ApiError::conflict("The last owner must stay"));
    }
    check_quotas(patch.max_users.flatten(), patch.max_traffic.flatten())?;
    if let Some(p) = &patch.password {
        validate_password(p)?;
    }

    let mut fields: Vec<&str> = Vec::new();
    if let Some(r) = patch.role {
        admin.role = r;
        fields.push("role");
    }
    if let Some(d) = patch.disabled {
        admin.disabled = d;
        fields.push("disabled");
    }
    if let Some(v) = patch.max_users {
        admin.max_users = v;
        fields.push("max_users");
    }
    if let Some(v) = patch.max_traffic {
        admin.max_traffic = v;
        fields.push("max_traffic");
    }
    if let Some(v) = patch.telegram_id {
        admin.telegram_id = v;
        fields.push("telegram_id");
    }
    let mut admin = db::admins::update(db, &admin, now).await?;
    if let Some(p) = &patch.password {
        db::admins::set_password(db, id, &hash_password(p)?, now).await?;
        db::sessions::revoke_all(db, id, None, now).await?;
        fields.push("password");
        admin = db::admins::get(db, id).await?.ok_or_else(|| ApiError::not_found("Admin not found"))?;
    }
    if admin.disabled {
        db::sessions::revoke_all(db, id, None, now).await?;
    }
    let details = serde_json::json!({ "fields": fields });
    db::audit::record(db, &audit_by(actor, ip, "admin.update", Some(format!("admin:{id}")), Some(details)), now).await?;
    Ok(admin)
}

/// Owner only. 404 when missing; oneself: 403 "You cannot delete yourself"; the last
/// active owner: 409 "The last owner must stay". Records `admin.delete`, target
/// `admin:{id}`, details `{"username": ..}`.
pub async fn delete(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, id: i64, now: i64) -> ApiResult<()> {
    owner_only(actor)?;
    let admin = db::admins::get(db, id).await?.ok_or_else(|| ApiError::not_found("Admin not found"))?;
    if admin.id == actor.id {
        return Err(ApiError::forbidden("You cannot delete yourself"));
    }
    if admin.role == Role::Owner && !admin.disabled && count_active_owners(db).await? <= 1 {
        return Err(ApiError::conflict("The last owner must stay"));
    }
    db::admins::delete(db, id).await?;
    let details = serde_json::json!({ "username": admin.username });
    db::audit::record(db, &audit_by(actor, ip, "admin.delete", Some(format!("admin:{id}")), Some(details)), now).await?;
    Ok(())
}

/// The actor's own password: `current` must verify (400 "Wrong current password"), `new`
/// is validated, stored with `set_password`; every other session of the actor is revoked
/// (`revoke_all` keeping `sid`). Records `auth.password`, target `admin:{id}`.
pub async fn change_own_password(db: &SqlitePool, actor: &DbAdmin, ip: Option<&str>, sid: &str, current: &str, new: &str, now: i64) -> ApiResult<()> {
    if !verify_password(current, &actor.password_hash) {
        return Err(ApiError::bad_request("Wrong current password"));
    }
    validate_password(new)?;
    db::admins::set_password(db, actor.id, &hash_password(new)?, now).await?;
    db::sessions::revoke_all(db, actor.id, Some(sid), now).await?;
    db::audit::record(db, &audit_by(actor, ip, "auth.password", Some(format!("admin:{}", actor.id)), None), now).await?;
    Ok(())
}

fn owner_only(actor: &DbAdmin) -> ApiResult<()> {
    if is_owner(actor) { Ok(()) } else { Err(ApiError::forbidden("Only owners manage admins")) }
}

fn check_quotas(max_users: Option<i64>, max_traffic: Option<i64>) -> ApiResult<()> {
    if max_users.unwrap_or(0) < 0 || max_traffic.unwrap_or(0) < 0 {
        return Err(ApiError::bad_request("Quotas cannot be negative"));
    }
    Ok(())
}

/// Whether `role` is `Owner`.
pub fn is_owner(a: &DbAdmin) -> bool {
    a.role == Role::Owner
}
