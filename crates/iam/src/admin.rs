//! The `Admin` aggregate.

use panel_kernel::{AdminId, Bytes, UnixTime, Username};
use thiserror::Error;

use crate::IamEvent;
use crate::totp;

/// `Owner` manages admins, plans and settings; `Admin` is a reseller with quotas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Owner,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        [Role::Owner, Role::Admin].into_iter().find(|r| r.as_str() == s)
    }
}

/// A stored password hash (bcrypt); made and checked by the app's `PasswordHasher` port.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash(pub String);

impl std::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordHash(..)")
    }
}

/// A new password as typed: at least 8 characters.
pub struct PlainPassword(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PasswordError {
    #[error("Password is too short")]
    TooShort,
}

impl PlainPassword {
    pub const MIN_LEN: usize = 8;

    pub fn new(s: &str) -> Result<PlainPassword, PasswordError> {
        if s.chars().count() < Self::MIN_LEN { Err(PasswordError::TooShort) } else { Ok(PlainPassword(s.to_owned())) }
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// A reseller's limits (`None`: no limit).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdminQuota {
    pub max_users: Option<i64>,
    pub max_traffic: Option<Bytes>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AdminError {
    #[error("The last owner must stay")]
    LastOwner,
    #[error("You cannot disable yourself")]
    CannotDisableSelf,
    #[error("You cannot delete yourself")]
    CannotDeleteSelf,
    #[error("Quotas cannot be negative")]
    NegativeQuota,
    #[error("TOTP is already enabled")]
    TotpAlreadyEnabled,
    #[error("Set up TOTP first")]
    TotpNotSetUp,
    #[error("Wrong TOTP code")]
    WrongTotpCode,
}

/// The whole state of an admin as repositories store it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminState {
    pub id: AdminId,
    pub username: Username,
    pub password_hash: PasswordHash,
    pub role: Role,
    pub disabled: bool,
    /// Set up but not yet enabled while `totp_enabled` is false.
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub quota: AdminQuota,
    pub telegram_id: Option<i64>,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
    pub password_changed_at: UnixTime,
}

pub struct NewAdmin {
    pub id: AdminId,
    pub username: Username,
    pub password_hash: PasswordHash,
    pub role: Role,
    pub quota: AdminQuota,
    pub telegram_id: Option<i64>,
}

/// A change by an owner: `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct AdminChanges {
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub max_users: Option<Option<i64>>,
    pub max_traffic: Option<Option<Bytes>>,
    pub telegram_id: Option<Option<i64>>,
    /// Already hashed by the app.
    pub password_hash: Option<PasswordHash>,
}

/// What a change did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeOutcome {
    pub fields: Vec<&'static str>,
    /// A new password or disabling: every session of the admin ends.
    pub end_sessions: bool,
}

/// An admin.
#[derive(Clone, Debug)]
pub struct Admin {
    s: AdminState,
    events: Vec<IamEvent>,
}

fn check_quota(max_users: Option<i64>) -> Result<(), AdminError> {
    if max_users.is_some_and(|m| m < 0) { Err(AdminError::NegativeQuota) } else { Ok(()) }
}

impl Admin {
    /// A new admin; `bootstrap` marks the first owner made at start (a system event).
    pub fn create(n: NewAdmin, now: UnixTime, bootstrap: bool) -> Result<Admin, AdminError> {
        check_quota(n.quota.max_users)?;
        let event = if bootstrap {
            IamEvent::AdminBootstrapped { admin: n.id }
        } else {
            IamEvent::AdminCreated { admin: n.id, username: n.username.to_string(), role: n.role }
        };
        let s = AdminState {
            id: n.id,
            username: n.username,
            password_hash: n.password_hash,
            role: n.role,
            disabled: false,
            totp_secret: None,
            totp_enabled: false,
            quota: n.quota,
            telegram_id: n.telegram_id,
            created_at: now,
            updated_at: now,
            password_changed_at: now,
        };
        Ok(Admin { s, events: vec![event] })
    }

    pub fn restore(s: AdminState) -> Admin {
        Admin { s, events: Vec::new() }
    }

    pub fn state(&self) -> &AdminState {
        &self.s
    }
    pub fn id(&self) -> AdminId {
        self.s.id
    }
    pub fn username(&self) -> &Username {
        &self.s.username
    }
    pub fn role(&self) -> Role {
        self.s.role
    }
    pub fn is_owner(&self) -> bool {
        self.s.role == Role::Owner
    }
    pub fn is_disabled(&self) -> bool {
        self.s.disabled
    }
    pub fn is_active_owner(&self) -> bool {
        self.is_owner() && !self.s.disabled
    }
    pub fn password_hash(&self) -> &PasswordHash {
        &self.s.password_hash
    }
    pub fn quota(&self) -> AdminQuota {
        self.s.quota
    }

    pub fn take_events(&mut self) -> Vec<IamEvent> {
        std::mem::take(&mut self.events)
    }

    /// An owner's change. `actor` is the owner making it; `active_owners` counts active owners
    /// now (this admin included when it is one). Nothing changes on an error.
    pub fn change(&mut self, c: &AdminChanges, actor: AdminId, active_owners: i64, now: UnixTime) -> Result<ChangeOutcome, AdminError> {
        if c.disabled == Some(true) && self.s.id == actor {
            return Err(AdminError::CannotDisableSelf);
        }
        let stays_active_owner = c.role.unwrap_or(self.s.role) == Role::Owner && !c.disabled.unwrap_or(self.s.disabled);
        if self.is_active_owner() && !stays_active_owner && active_owners <= 1 {
            return Err(AdminError::LastOwner);
        }
        check_quota(c.max_users.flatten())?;

        let mut fields = Vec::new();
        if let Some(v) = c.role {
            self.s.role = v;
            fields.push("role");
        }
        if let Some(v) = c.disabled {
            self.s.disabled = v;
            fields.push("disabled");
        }
        if let Some(v) = c.max_users {
            self.s.quota.max_users = v;
            fields.push("max_users");
        }
        if let Some(v) = c.max_traffic {
            self.s.quota.max_traffic = v;
            fields.push("max_traffic");
        }
        if let Some(v) = c.telegram_id {
            self.s.telegram_id = v;
            fields.push("telegram_id");
        }
        if let Some(h) = &c.password_hash {
            self.s.password_hash = h.clone();
            self.s.password_changed_at = now;
            fields.push("password");
        }
        self.s.updated_at = now;
        let end_sessions = c.password_hash.is_some() || self.s.disabled;
        self.events.push(IamEvent::AdminUpdated { admin: self.s.id, fields: fields.clone() });
        Ok(ChangeOutcome { fields, end_sessions })
    }

    /// Checks that `actor` may delete this admin and records the deletion.
    pub fn delete(&mut self, actor: AdminId, active_owners: i64) -> Result<(), AdminError> {
        if self.s.id == actor {
            return Err(AdminError::CannotDeleteSelf);
        }
        if self.is_active_owner() && active_owners <= 1 {
            return Err(AdminError::LastOwner);
        }
        self.events.push(IamEvent::AdminDeleted { admin: self.s.id, username: self.s.username.to_string() });
        Ok(())
    }

    /// The admin's own new password (the app checked the current one).
    pub fn change_own_password(&mut self, hash: PasswordHash, now: UnixTime) {
        self.s.password_hash = hash;
        self.s.password_changed_at = now;
        self.s.updated_at = now;
        self.events.push(IamEvent::PasswordChanged { admin: self.s.id });
    }

    /// Whether a login needs a TOTP code.
    pub fn needs_totp(&self) -> bool {
        self.s.totp_enabled
    }

    /// Whether `code` is the admin's current TOTP code.
    pub fn totp_matches(&self, code: &str, now: UnixTime) -> bool {
        self.s.totp_secret.as_deref().is_some_and(|s| totp::verify(s, code, now))
    }

    /// Stores a new secret, not enabled until a code proves the app has it.
    pub fn begin_totp_setup(&mut self, secret: String, now: UnixTime) -> Result<(), AdminError> {
        if self.s.totp_enabled {
            return Err(AdminError::TotpAlreadyEnabled);
        }
        self.s.totp_secret = Some(secret);
        self.s.updated_at = now;
        Ok(())
    }

    pub fn enable_totp(&mut self, code: &str, now: UnixTime) -> Result<(), AdminError> {
        if self.s.totp_secret.is_none() {
            return Err(AdminError::TotpNotSetUp);
        }
        if !self.totp_matches(code, now) {
            return Err(AdminError::WrongTotpCode);
        }
        self.s.totp_enabled = true;
        self.s.updated_at = now;
        self.events.push(IamEvent::TotpEnabled { admin: self.s.id });
        Ok(())
    }

    /// Turns TOTP off with a valid code (the app checked the password).
    pub fn disable_totp(&mut self, code: &str, now: UnixTime) -> Result<(), AdminError> {
        if !self.s.totp_enabled || !self.totp_matches(code, now) {
            return Err(AdminError::WrongTotpCode);
        }
        self.s.totp_enabled = false;
        self.s.totp_secret = None;
        self.s.updated_at = now;
        self.events.push(IamEvent::TotpDisabled { admin: self.s.id });
        Ok(())
    }

    /// Turns TOTP off without a code: only for whoever runs the panel on its server (a lost
    /// phone). False when it was off.
    pub fn reset_totp(&mut self, now: UnixTime) -> bool {
        if !self.s.totp_enabled && self.s.totp_secret.is_none() {
            return false;
        }
        self.s.totp_enabled = false;
        self.s.totp_secret = None;
        self.s.updated_at = now;
        self.events.push(IamEvent::TotpDisabled { admin: self.s.id });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: UnixTime = UnixTime(1_800_000_000);

    fn admin(id: i64, role: Role) -> Admin {
        let n = NewAdmin {
            id: AdminId(id),
            username: Username::new(&format!("admin{id}")).unwrap(),
            password_hash: PasswordHash("h".into()),
            role,
            quota: AdminQuota::default(),
            telegram_id: None,
        };
        let mut a = Admin::create(n, NOW, false).unwrap();
        a.take_events();
        a
    }

    #[test]
    fn the_last_owner_stays() {
        let mut root = admin(1, Role::Owner);
        let demote = AdminChanges { role: Some(Role::Admin), ..Default::default() };
        let disable = AdminChanges { disabled: Some(true), ..Default::default() };
        assert_eq!(root.change(&demote, AdminId(2), 1, NOW), Err(AdminError::LastOwner));
        assert_eq!(root.change(&disable, AdminId(2), 1, NOW), Err(AdminError::LastOwner));
        assert_eq!(root.delete(AdminId(2), 1), Err(AdminError::LastOwner));
        assert_eq!(root.role(), Role::Owner, "nothing changed");
        assert!(root.change(&demote, AdminId(2), 2, NOW).is_ok(), "another owner is left");
    }

    #[test]
    fn nobody_disables_or_deletes_themself() {
        let mut root = admin(1, Role::Owner);
        let disable = AdminChanges { disabled: Some(true), ..Default::default() };
        assert_eq!(root.change(&disable, AdminId(1), 5, NOW), Err(AdminError::CannotDisableSelf));
        assert_eq!(root.delete(AdminId(1), 5), Err(AdminError::CannotDeleteSelf));
    }

    #[test]
    fn passwords_and_disabling_end_sessions() {
        let mut a = admin(2, Role::Admin);
        let quota = AdminChanges { max_users: Some(Some(10)), ..Default::default() };
        assert_eq!(a.change(&quota, AdminId(1), 1, NOW).unwrap(), ChangeOutcome { fields: vec!["max_users"], end_sessions: false });
        let pass = AdminChanges { password_hash: Some(PasswordHash("new".into())), ..Default::default() };
        assert_eq!(a.change(&pass, AdminId(1), 1, NOW).unwrap(), ChangeOutcome { fields: vec!["password"], end_sessions: true });
        let off = AdminChanges { disabled: Some(true), ..Default::default() };
        assert!(a.change(&off, AdminId(1), 1, NOW).unwrap().end_sessions);
        let bad = AdminChanges { max_users: Some(Some(-1)), ..Default::default() };
        assert_eq!(a.change(&bad, AdminId(1), 1, NOW), Err(AdminError::NegativeQuota));
    }

    #[test]
    fn passwords_are_at_least_eight_characters() {
        assert_eq!(PlainPassword::new("1234567").err(), Some(PasswordError::TooShort));
        assert!(PlainPassword::new("12345678").is_ok());
    }

    #[test]
    fn totp_needs_a_code_to_turn_on_and_off() {
        let mut a = admin(1, Role::Owner);
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string();
        assert_eq!(a.enable_totp("000000", NOW), Err(AdminError::TotpNotSetUp));
        a.begin_totp_setup(secret.clone(), NOW).unwrap();
        assert!(!a.needs_totp());
        assert_eq!(a.enable_totp("000000", NOW), Err(AdminError::WrongTotpCode));
        let code = totp::code_at(&secret, NOW).unwrap();
        a.enable_totp(&code, NOW).unwrap();
        assert!(a.needs_totp() && a.totp_matches(&code, NOW));
        assert_eq!(a.begin_totp_setup("X".into(), NOW), Err(AdminError::TotpAlreadyEnabled));
        assert_eq!(a.disable_totp("000000", NOW), Err(AdminError::WrongTotpCode));
        a.disable_totp(&code, NOW).unwrap();
        assert!(!a.needs_totp() && a.state().totp_secret.is_none());
        assert_eq!(a.take_events(), vec![IamEvent::TotpEnabled { admin: AdminId(1) }, IamEvent::TotpDisabled { admin: AdminId(1) }]);
    }
}
