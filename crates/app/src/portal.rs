//! The client portal: a user logs in with its subscription link or with Telegram and sees
//! only itself: state, devices, links. Its sessions are its own, apart from admin sessions.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use panel_iam::{PasswordHash, PlainPassword};
use panel_kernel::{UnixTime, UserId};
use panel_subscribers::{Device, PortalSession, User};
use sha2::{Digest, Sha256};

use crate::{Actor, App, AppError, AppResult};

/// A logged-in user of the portal.
#[derive(Clone, Debug)]
pub struct PortalActor {
    pub user: User,
    pub session: String,
}

/// A new portal session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalLogin {
    /// Bearer token `{id}.{secret}`.
    pub token: String,
    pub expires_in: i64,
}

/// Hex SHA-256: what portal sessions store of their secret.
pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks a Telegram Login Widget answer (core.telegram.org/widgets/login): the `hash` is the
/// HMAC-SHA256 of the other fields as sorted `key=value` lines, keyed by SHA-256 of the bot
/// token, and `auth_date` is at most a day old. Returns the Telegram user id.
pub fn verify_telegram(fields: &BTreeMap<String, String>, bot_token: &str, now: UnixTime) -> AppResult<i64> {
    let bad = || AppError::unauthorized("invalid_telegram", "Telegram login could not be checked");
    let hash = fields.get("hash").ok_or_else(bad)?;
    let auth_date: i64 = fields.get("auth_date").and_then(|d| d.parse().ok()).ok_or_else(bad)?;
    if now.secs() - auth_date > 86_400 || auth_date > now.secs() + 300 {
        return Err(AppError::unauthorized("invalid_telegram", "This Telegram login is too old: log in again"));
    }
    let check: Vec<String> = fields.iter().filter(|(k, _)| k.as_str() != "hash").map(|(k, v)| format!("{k}={v}")).collect();
    let key = Sha256::digest(bot_token.as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| bad())?;
    mac.update(check.join("\n").as_bytes());
    let expected = hex_decode(hash).ok_or_else(bad)?;
    // Constant time.
    mac.verify_slice(&expected).map_err(|_| bad())?;
    fields.get("id").and_then(|i| i.parse().ok()).ok_or_else(bad)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The token of a subscription link, a bare token, or a link with a query.
fn token_of(link: &str) -> &str {
    let no_query = link.trim().split(['?', '#']).next().unwrap_or("");
    no_query.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

fn denied() -> AppError {
    AppError::unauthorized("unauthorized", "Not logged in or the session ended")
}

impl App {
    async fn open_portal(&self, user: UserId) -> AppResult<PortalLogin> {
        let ttl = self.settings.portal_days * UnixTime::DAY;
        let (session, token) = PortalSession::open(user, self.random.as_ref(), sha256_hex, self.now(), ttl);
        self.access.save_portal_session(&session).await?;
        Ok(PortalLogin { token, expires_in: ttl })
    }

    /// Login with a subscription link (when the owner allows it). Failed attempts from one
    /// address are limited like admin logins.
    pub async fn portal_login_link(&self, link: &str, ip: Option<&str>) -> AppResult<PortalLogin> {
        if !self.panel_settings().await?.portal_link_login {
            return Err(AppError::forbidden("Login with a link is off"));
        }
        let now = self.now();
        let key = format!("portal|{}", ip.unwrap_or("-"));
        self.limiter.check(&key, now).map_err(AppError::too_many)?;
        match self.active_subscription(token_of(link)).await {
            Ok((_, user)) => {
                self.limiter.succeed(&key);
                self.open_portal(user.id()).await
            }
            Err(e) if e.kind == crate::ErrorKind::NotFound => {
                self.limiter.fail(&key, now);
                Err(AppError::unauthorized("invalid_link", "Unknown subscription link"))
            }
            Err(e) => Err(e),
        }
    }

    /// Login with the Telegram Login Widget (when the owner allows it and a bot is set).
    pub async fn portal_login_telegram(&self, fields: &BTreeMap<String, String>) -> AppResult<PortalLogin> {
        let (true, Some(token)) = (self.panel_settings().await?.portal_telegram_login, self.settings.telegram_bot_token.as_deref()) else {
            return Err(AppError::forbidden("Login with Telegram is off"));
        };
        let tg = verify_telegram(fields, token, self.now())?;
        let user = self.users.by_telegram(tg).await?.ok_or_else(|| AppError::unauthorized("unknown_account", "No user has this Telegram account"))?;
        self.open_portal(user.id()).await
    }

    /// Login with the user name and the portal password (when the owner allows it). Failed
    /// attempts are limited per address and name, and an unknown name or a user without a
    /// password costs one bcrypt check like a wrong password, so timing does not tell them apart.
    pub async fn portal_login_password(&self, username: &str, password: &str, ip: Option<&str>) -> AppResult<PortalLogin> {
        if !self.panel_settings().await?.portal_password_login {
            return Err(AppError::forbidden("Login with a password is off"));
        }
        let now = self.now();
        let key = format!("portal-pw|{}|{}", ip.unwrap_or("-"), username.to_lowercase());
        self.limiter.check(&key, now).map_err(AppError::too_many)?;
        let user = self.users.by_username(username).await?;
        let hash = match &user {
            Some(u) => self.access.portal_password(u.id()).await?,
            None => None,
        };
        let ok = match &hash {
            Some(h) => self.hasher.verify(password, h).await,
            None => {
                let dummy = self.dummy_hash().await?;
                self.hasher.verify(password, &dummy).await;
                false
            }
        };
        match user.filter(|_| ok) {
            Some(u) => {
                self.limiter.succeed(&key);
                self.open_portal(u.id()).await
            }
            None => {
                self.limiter.fail(&key, now);
                Err(AppError::unauthorized("invalid_credentials", "Wrong name or password"))
            }
        }
    }

    /// A bcrypt hash of nothing anyone knows, made once: what a missing password is checked against.
    async fn dummy_hash(&self) -> AppResult<PasswordHash> {
        static DUMMY: std::sync::OnceLock<PasswordHash> = std::sync::OnceLock::new();
        if let Some(h) = DUMMY.get() {
            return Ok(h.clone());
        }
        let secret: String = panel_kernel::random_bytes::<24>(self.random.as_ref()).iter().map(|b| format!("{b:02x}")).collect();
        let h = self.hasher.hash(&PlainPassword::new(&secret)?).await?;
        Ok(DUMMY.get_or_init(|| h).clone())
    }

    /// The portal user sets (or, with `None`, removes) its own password.
    pub async fn portal_set_password(&self, p: &PortalActor, password: Option<&str>) -> AppResult<()> {
        self.store_portal_password(p.user.id(), password).await
    }

    /// An admin who sees the user sets or removes its portal password.
    pub async fn set_user_portal_password(&self, actor: &Actor, id: UserId, password: Option<&str>) -> AppResult<()> {
        self.get_user(actor, id).await?;
        self.store_portal_password(id, password).await?;
        tracing::info!(user = id.0, admin = actor.admin.username().as_str(), set = password.is_some(), "portal password changed");
        Ok(())
    }

    async fn store_portal_password(&self, id: UserId, password: Option<&str>) -> AppResult<()> {
        let hash = match password {
            Some(p) => Some(self.hasher.hash(&PlainPassword::new(p)?).await?),
            None => None,
        };
        Ok(self.access.set_portal_password(id, hash.as_ref(), self.now()).await?)
    }

    /// The user of a bearer token, else 401.
    pub async fn portal_authenticate(&self, bearer: Option<&str>) -> AppResult<PortalActor> {
        let (id, secret) = bearer.and_then(|b| b.split_once('.')).ok_or_else(denied)?;
        let session = self.access.portal_session(id).await?.ok_or_else(denied)?;
        if !session.admits(&sha256_hex(secret), self.now()) {
            return Err(denied());
        }
        let user = self.users.get(session.user).await?.ok_or_else(denied)?;
        Ok(PortalActor { user, session: session.id })
    }

    pub async fn portal_logout(&self, p: &PortalActor) -> AppResult<()> {
        if let Some(mut s) = self.access.portal_session(&p.session).await? {
            s.revoked_at.get_or_insert(self.now());
            self.access.save_portal_session(&s).await?;
        }
        Ok(())
    }

    pub async fn portal_links(&self, p: &PortalActor) -> AppResult<Vec<String>> {
        self.active_links(p.user.id()).await
    }

    /// A new link; the old ones stop working (a leaked link is cut off this way).
    pub async fn portal_reissue(&self, p: &PortalActor) -> AppResult<String> {
        let link = self.reissue(p.user.id()).await?;
        tracing::info!(user = p.user.id().0, "subscription reissued in the portal");
        Ok(link)
    }

    pub async fn portal_devices(&self, p: &PortalActor) -> AppResult<Vec<Device>> {
        Ok(self.access.devices(p.user.id()).await?)
    }

    /// Frees a place under the device limit.
    pub async fn portal_delete_device(&self, p: &PortalActor, id: i64) -> AppResult<()> {
        if !self.access.delete_device(p.user.id(), id).await? {
            return Err(AppError::not_found("Device not found"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOT: &str = "123456:ABC-test-token";

    fn signed(now: i64) -> BTreeMap<String, String> {
        let mut f: BTreeMap<String, String> =
            [("id", "42"), ("first_name", "Alice"), ("username", "alice"), ("auth_date", &now.to_string())].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        // Independent of verify_telegram: the widget's own recipe.
        let data = format!("auth_date={now}\nfirst_name=Alice\nid=42\nusername=alice");
        let mut mac = Hmac::<Sha256>::new_from_slice(&Sha256::digest(BOT.as_bytes())).unwrap();
        mac.update(data.as_bytes());
        let hash: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        f.insert("hash".into(), hash);
        f
    }

    #[test]
    fn telegram_logins_are_checked() {
        let now = UnixTime(1_800_000_000);
        assert_eq!(verify_telegram(&signed(now.secs()), BOT, now).unwrap(), 42);
        let mut tampered = signed(now.secs());
        tampered.insert("id".into(), "43".into());
        assert!(verify_telegram(&tampered, BOT, now).is_err(), "a changed field breaks the hash");
        assert!(verify_telegram(&signed(now.secs()), "other:token", now).is_err(), "another bot");
        assert!(verify_telegram(&signed(now.secs() - 86_401), BOT, now).is_err(), "too old");
        let mut no_hash = signed(now.secs());
        no_hash.remove("hash");
        assert!(verify_telegram(&no_hash, BOT, now).is_err());
    }

    #[test]
    fn links_give_their_token() {
        assert_eq!(token_of("https://sub.example.com/sub/AbC_-123?format=clash"), "AbC_-123");
        assert_eq!(token_of("AbC_-123"), "AbC_-123");
        assert_eq!(token_of(" /sub/AbC_-123/ "), "AbC_-123");
        assert_eq!(sha256_hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
