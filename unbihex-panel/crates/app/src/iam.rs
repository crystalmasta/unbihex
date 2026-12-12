//! Use cases of identity and access: login, refresh, sessions, TOTP, passwords, admins.

use panel_iam::{
    Admin, AdminChanges, AdminQuota, IamEvent, NewAdmin, PlainPassword, RefreshError, Role, Session, SessionState, issue_refresh_token,
    session_of, totp,
};
use panel_kernel::{AdminId, UnixTime, Username, random_uuid};

use crate::error::bytes;
use crate::events::{DomainEvent, Envelope};
use crate::ports::AccessClaims;
use crate::{Actor, App, AppError, AppResult, system_envelopes};

/// What a login brings.
#[derive(Clone, Debug, Default)]
pub struct LoginInput {
    pub username: String,
    pub password: String,
    pub totp: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// Access and refresh tokens of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    /// Seconds the access token lives.
    pub expires_in: i64,
}

/// A new admin as an owner asks for it.
#[derive(Clone, Debug)]
pub struct NewAdminInput {
    pub username: String,
    pub password: String,
    pub role: Role,
    pub max_users: Option<i64>,
    pub max_traffic: Option<i64>,
    pub telegram_id: Option<i64>,
}

/// An owner's change of an admin: `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct AdminPatchInput {
    pub password: Option<String>,
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    pub max_users: Option<Option<i64>>,
    pub max_traffic: Option<Option<i64>>,
    pub telegram_id: Option<Option<i64>>,
}

/// A live session; `current` for the one the request is made with.
#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub state: SessionState,
    pub current: bool,
}

fn iam(events: Vec<IamEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Iam)
}

fn denied() -> AppError {
    AppError::unauthorized("unauthorized", "Not logged in or the session ended")
}

fn invalid_refresh() -> AppError {
    AppError::unauthorized("invalid_refresh", "Session expired")
}

impl App {
    fn refresh_ttl(&self) -> i64 {
        self.settings.refresh_days * UnixTime::DAY
    }

    fn issue_tokens(&self, admin: &Admin, session: &str, refresh_token: String, now: UnixTime) -> AppResult<Tokens> {
        let ttl = self.settings.access_minutes * 60;
        let claims = AccessClaims { admin: admin.id(), session: session.to_owned(), role: admin.role() };
        let access_token = self.tokens.issue(&claims, now, ttl)?;
        Ok(Tokens { access_token, refresh_token, expires_in: ttl })
    }

    /// At start: makes owner `username` when there is no active owner and no admin of that name.
    pub async fn bootstrap_owner(&self, username: &str, password: &str) -> AppResult<()> {
        if self.admins.count_active_owners().await? > 0 || self.admins.by_username(username).await?.is_some() {
            return Ok(());
        }
        let now = self.now();
        let password_hash = self.hasher.hash(&PlainPassword::new(password)?).await?;
        let n = NewAdmin {
            id: self.admins.next_id().await?,
            username: Username::new(username)?,
            password_hash,
            role: Role::Owner,
            quota: AdminQuota::default(),
            telegram_id: None,
        };
        let mut admin = Admin::create(n, now, true)?;
        let events = system_envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        tracing::info!(username, "owner created");
        Ok(())
    }

    /// Login with the failed-attempt limit, the password and, when enabled, a TOTP code.
    pub async fn login(&self, input: &LoginInput) -> AppResult<(Tokens, Admin)> {
        let now = self.now();
        let key = format!("{}|{}", input.ip.as_deref().unwrap_or("-"), input.username.to_lowercase());
        self.limiter.check(&key, now).map_err(AppError::too_many)?;

        let found = self.admins.by_username(&input.username).await?;
        let admin = match found {
            Some(a) if !a.is_disabled() && self.hasher.verify(&input.password, a.password_hash()).await => a,
            _ => {
                self.limiter.fail(&key, now);
                let failed = Envelope {
                    at: now,
                    actor: None,
                    actor_name: Some(input.username.clone()),
                    ip: input.ip.clone(),
                    event: DomainEvent::Iam(IamEvent::LoginFailed { username: input.username.clone() }),
                };
                self.audit.record(&[failed]).await?;
                return Err(AppError::unauthorized("invalid_credentials", "Wrong user name or password"));
            }
        };
        if admin.needs_totp() {
            let Some(code) = input.totp.as_deref().filter(|c| !c.trim().is_empty()) else {
                return Err(AppError::unauthorized("totp_required", "A TOTP code is required"));
            };
            if !admin.totp_matches(code, now) {
                self.limiter.fail(&key, now);
                return Err(AppError::unauthorized("invalid_totp", "Wrong TOTP code"));
            }
        }
        self.limiter.succeed(&key);

        let sid = random_uuid(self.random.as_ref());
        let refresh_token = issue_refresh_token(&sid, self.random.as_ref());
        let mut session = Session::open(sid.clone(), admin.id(), &refresh_token, now, self.refresh_ttl(), input.ip.clone(), input.user_agent.clone());
        let actor = Actor { admin: admin.clone(), session: sid.clone(), ip: input.ip.clone() };
        let events = actor.envelopes(now, iam(session.take_events()));
        self.sessions.save(&session, &events).await?;
        let tokens = self.issue_tokens(&admin, &sid, refresh_token, now)?;
        Ok((tokens, admin))
    }

    /// A new pair of tokens for a refresh token; an old token used again ends its session.
    pub async fn refresh(&self, refresh_token: &str) -> AppResult<Tokens> {
        let now = self.now();
        let sid = session_of(refresh_token).ok_or_else(invalid_refresh)?;
        let mut session = self.sessions.get(sid).await?.ok_or_else(invalid_refresh)?;
        let admin = match self.admins.get(session.admin()).await? {
            Some(a) if !a.is_disabled() => a,
            _ => return Err(invalid_refresh()),
        };
        let new_token = issue_refresh_token(sid, self.random.as_ref());
        match session.refresh(refresh_token, &new_token, now, self.refresh_ttl()) {
            Ok(()) => {
                self.sessions.save(&session, &[]).await?;
                self.issue_tokens(&admin, sid, new_token, now)
            }
            Err(RefreshError::Reused) => {
                tracing::warn!(session = sid, "refresh token reused, session revoked");
                let actor = Actor { admin, session: sid.to_owned(), ip: None };
                let events = actor.envelopes(now, iam(session.take_events()));
                self.sessions.save(&session, &events).await?;
                Err(invalid_refresh())
            }
            Err(RefreshError::Ended) => Err(invalid_refresh()),
        }
    }

    /// The admin of an access token: a live session of an enabled admin, else 401.
    pub async fn authenticate(&self, access_token: Option<&str>, ip: Option<String>) -> AppResult<Actor> {
        let now = self.now();
        let claims = access_token.and_then(|t| self.tokens.verify(t, now)).ok_or_else(denied)?;
        let session = self.sessions.get(&claims.session).await?.ok_or_else(denied)?;
        if session.admin() != claims.admin || !session.is_live(now) {
            return Err(denied());
        }
        let admin = self.admins.get(claims.admin).await?.ok_or_else(denied)?;
        if admin.is_disabled() {
            return Err(denied());
        }
        Ok(Actor { admin, session: claims.session, ip })
    }

    pub async fn logout(&self, actor: &Actor) -> AppResult<()> {
        let now = self.now();
        let Some(mut session) = self.sessions.get(&actor.session).await? else { return Ok(()) };
        session.log_out(now);
        let events = actor.envelopes(now, iam(session.take_events()));
        self.sessions.save(&session, &events).await?;
        Ok(())
    }

    pub async fn sessions_of(&self, actor: &Actor) -> AppResult<Vec<SessionInfo>> {
        let live = self.sessions.list_live(actor.admin.id(), self.now()).await?;
        Ok(live.into_iter().map(|s| SessionInfo { current: s.id() == actor.session, state: s.state().clone() }).collect())
    }

    /// Ends one of the actor's own sessions; 404 for others' or ended ones.
    pub async fn revoke_session(&self, actor: &Actor, id: &str) -> AppResult<()> {
        let not_found = || AppError::not_found("Session not found");
        let mut session = self.sessions.get(id).await?.ok_or_else(not_found)?;
        if session.admin() != actor.admin.id() || !session.revoke(self.now()) {
            return Err(not_found());
        }
        self.sessions.save(&session, &[]).await?;
        Ok(())
    }

    /// A new TOTP secret, stored but not enabled; the secret and its `otpauth://` URL.
    pub async fn totp_setup(&self, actor: &Actor) -> AppResult<(String, String)> {
        let now = self.now();
        let mut admin = actor.admin.clone();
        let secret = totp::generate_secret(self.random.as_ref());
        admin.begin_totp_setup(secret.clone(), now)?;
        self.admins.save(&admin, &[]).await?;
        let url = totp::otpauth_url(&secret, &self.settings.totp_issuer, admin.username().as_str());
        Ok((secret, url))
    }

    pub async fn totp_enable(&self, actor: &Actor, code: &str) -> AppResult<()> {
        let now = self.now();
        let mut admin = actor.admin.clone();
        admin.enable_totp(code, now)?;
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        Ok(())
    }

    /// Needs the password and a valid code.
    pub async fn totp_disable(&self, actor: &Actor, password: &str, code: &str) -> AppResult<()> {
        let now = self.now();
        if !self.hasher.verify(password, actor.admin.password_hash()).await {
            return Err(AppError::invalid("Wrong password"));
        }
        let mut admin = actor.admin.clone();
        admin.disable_totp(code, now)?;
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        Ok(())
    }

    /// The actor's own password; every other session of the actor ends.
    pub async fn change_own_password(&self, actor: &Actor, current: &str, new: &str) -> AppResult<()> {
        let now = self.now();
        if !self.hasher.verify(current, actor.admin.password_hash()).await {
            return Err(AppError::invalid("Wrong current password"));
        }
        let hash = self.hasher.hash(&PlainPassword::new(new)?).await?;
        let mut admin = actor.admin.clone();
        admin.change_own_password(hash, now);
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        self.sessions.revoke_all(admin.id(), Some(&actor.session), now).await?;
        Ok(())
    }

    pub async fn list_admins(&self, actor: &Actor, offset: i64, limit: i64, search: Option<&str>) -> AppResult<(Vec<Admin>, i64)> {
        actor.owner_only("manage admins")?;
        Ok(self.admins.list(offset, limit, search).await?)
    }

    pub async fn get_admin(&self, actor: &Actor, id: AdminId) -> AppResult<Admin> {
        actor.owner_only("manage admins")?;
        self.admins.get(id).await?.ok_or_else(|| AppError::not_found("Admin not found"))
    }

    pub async fn create_admin(&self, actor: &Actor, input: &NewAdminInput) -> AppResult<Admin> {
        actor.owner_only("manage admins")?;
        let now = self.now();
        let username = Username::new(&input.username)?;
        let password = PlainPassword::new(&input.password)?;
        let quota = AdminQuota { max_users: input.max_users, max_traffic: bytes(input.max_traffic)? };
        if self.admins.by_username(username.as_str()).await?.is_some() {
            return Err(AppError::conflict("Admin already exists"));
        }
        let n = NewAdmin {
            id: self.admins.next_id().await?,
            username,
            password_hash: self.hasher.hash(&password).await?,
            role: input.role,
            quota,
            telegram_id: input.telegram_id,
        };
        let mut admin = Admin::create(n, now, false)?;
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        Ok(admin)
    }

    /// A new password or disabling ends every session of that admin.
    pub async fn patch_admin(&self, actor: &Actor, id: AdminId, input: &AdminPatchInput) -> AppResult<Admin> {
        actor.owner_only("manage admins")?;
        let now = self.now();
        let mut admin = self.admins.get(id).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        let password_hash = match &input.password {
            Some(p) => Some(self.hasher.hash(&PlainPassword::new(p)?).await?),
            None => None,
        };
        let max_traffic = match input.max_traffic {
            Some(v) => Some(bytes(v)?),
            None => None,
        };
        let changes = AdminChanges {
            role: input.role,
            disabled: input.disabled,
            max_users: input.max_users,
            max_traffic,
            telegram_id: input.telegram_id,
            password_hash,
        };
        let active_owners = self.admins.count_active_owners().await?;
        let outcome = admin.change(&changes, actor.admin.id(), active_owners, now)?;
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.save(&admin, &events).await?;
        if outcome.end_sessions {
            self.sessions.revoke_all(id, None, now).await?;
        }
        Ok(admin)
    }

    pub async fn delete_admin(&self, actor: &Actor, id: AdminId) -> AppResult<()> {
        actor.owner_only("manage admins")?;
        let now = self.now();
        let mut admin = self.admins.get(id).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        let active_owners = self.admins.count_active_owners().await?;
        admin.delete(actor.admin.id(), active_owners)?;
        let events = actor.envelopes(now, iam(admin.take_events()));
        self.admins.delete(id, &events).await?;
        Ok(())
    }
}
