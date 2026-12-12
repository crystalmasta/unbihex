//! Identity and access: admins (owners and resellers), their sessions and second factor.
//! Rules that live here: the last active owner stays, nobody disables or deletes themself, a
//! reused refresh token ends its session, TOTP codes match within one step of drift.

mod admin;
mod session;
pub mod totp;

pub use admin::{Admin, AdminChanges, AdminError, AdminQuota, AdminState, ChangeOutcome, NewAdmin, PasswordHash, PlainPassword, PasswordError, Role};
pub use session::{RefreshError, Session, SessionState, hash_refresh_token, issue_refresh_token, session_of};

use panel_kernel::AdminId;

/// What happened in identity and access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IamEvent {
    /// The first owner, made at start from the environment.
    AdminBootstrapped { admin: AdminId },
    AdminCreated { admin: AdminId, username: String, role: Role },
    AdminUpdated { admin: AdminId, fields: Vec<&'static str> },
    AdminDeleted { admin: AdminId, username: String },
    PasswordChanged { admin: AdminId },
    TotpEnabled { admin: AdminId },
    TotpDisabled { admin: AdminId },
    LoggedIn { admin: AdminId, session: String },
    LoginFailed { username: String },
    LoggedOut { admin: AdminId, session: String },
    /// An old refresh token came back: someone has a copy, so the session ended.
    RefreshReused { admin: AdminId, session: String },
}
