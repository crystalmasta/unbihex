//! What the command line does on the server. It runs as whoever can read the database and the
//! panel's files, so it is trusted like an owner; the rules of the domain still hold (the last
//! owner stays, passwords are checked for length). Its events are the system's.

use panel_iam::{Admin, AdminChanges, AdminQuota, NewAdmin, PlainPassword, Role};
use panel_kernel::{AdminId, Username};

use crate::events::DomainEvent;
use crate::{App, AppError, AppResult, system_envelopes};

/// The command line acts as nobody: `change` sees an actor that is no admin.
const NOBODY: AdminId = AdminId(0);

fn iam(events: Vec<panel_iam::IamEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Iam)
}

impl App {
    async fn admin_named(&self, username: &str) -> AppResult<Admin> {
        self.admins.by_username(username).await?.ok_or_else(|| AppError::not_found(format!("No admin {username}")))
    }

    async fn save_admin_as_system(&self, admin: &mut Admin) -> AppResult<()> {
        let now = self.now();
        let events = system_envelopes(now, iam(admin.take_events()));
        Ok(self.admins.save(admin, &events).await?)
    }

    pub async fn cli_create_admin(&self, username: &str, password: &str, owner: bool) -> AppResult<Admin> {
        let username = Username::new(username)?;
        if self.admins.by_username(username.as_str()).await?.is_some() {
            return Err(AppError::conflict("This admin exists"));
        }
        let n = NewAdmin {
            id: self.admins.next_id().await?,
            username,
            password_hash: self.hasher.hash(&PlainPassword::new(password)?).await?,
            role: if owner { Role::Owner } else { Role::Admin },
            quota: AdminQuota::default(),
            telegram_id: None,
        };
        let mut admin = Admin::create(n, self.now(), false)?;
        self.save_admin_as_system(&mut admin).await?;
        Ok(admin)
    }

    /// A new password; every session of the admin ends.
    pub async fn cli_set_password(&self, username: &str, password: &str) -> AppResult<()> {
        let mut admin = self.admin_named(username).await?;
        let now = self.now();
        let changes = AdminChanges { password_hash: Some(self.hasher.hash(&PlainPassword::new(password)?).await?), ..Default::default() };
        let active_owners = self.admins.count_active_owners().await?;
        admin.change(&changes, NOBODY, active_owners, now)?;
        self.save_admin_as_system(&mut admin).await?;
        self.sessions.revoke_all(admin.id(), None, now).await?;
        Ok(())
    }

    /// Two-factor login off (a lost phone); true when it was on.
    pub async fn cli_reset_totp(&self, username: &str) -> AppResult<bool> {
        let mut admin = self.admin_named(username).await?;
        let was = admin.reset_totp(self.now());
        if was {
            self.save_admin_as_system(&mut admin).await?;
        }
        Ok(was)
    }

    /// Disabling ends every session; the last active owner cannot be disabled.
    pub async fn cli_set_disabled(&self, username: &str, disabled: bool) -> AppResult<()> {
        let mut admin = self.admin_named(username).await?;
        let now = self.now();
        let active_owners = self.admins.count_active_owners().await?;
        admin.change(&AdminChanges { disabled: Some(disabled), ..Default::default() }, NOBODY, active_owners, now)?;
        self.save_admin_as_system(&mut admin).await?;
        if disabled {
            self.sessions.revoke_all(admin.id(), None, now).await?;
        }
        Ok(())
    }

    pub async fn cli_admins(&self) -> AppResult<Vec<Admin>> {
        Ok(self.admins.list(0, 100_000, None).await?.0)
    }

    /// The user's subscription links.
    pub async fn cli_user_links(&self, username: &str) -> AppResult<Vec<String>> {
        let user = self.users.by_username(username).await?.ok_or_else(|| AppError::not_found(format!("No user {username}")))?;
        self.active_links(user.id()).await
    }
}
