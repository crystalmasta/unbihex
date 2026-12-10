//! How a user gets its configuration: subscription links (random tokens, several per user,
//! each revocable), the devices that fetched them (counted against the device limit) and the
//! user's own sessions in the client portal.

use panel_kernel::{Random, UnixTime, UserId, random_bytes};
use thiserror::Error;

/// URL-safe text of `n` random bytes.
fn random_text<const N: usize>(r: &dyn Random) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    random_bytes::<N>(r).iter().map(|b| ALPHABET[(b & 63) as usize] as char).collect()
}

/// A subscription link: `/sub/{token}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub id: i64,
    pub user: UserId,
    /// 32 characters of `A-Z a-z 0-9 - _` (192 bits).
    pub token: String,
    pub created_at: UnixTime,
    pub revoked_at: Option<UnixTime>,
    pub last_used_at: Option<UnixTime>,
    pub last_user_agent: Option<String>,
}

impl Subscription {
    /// A new link with a fresh token, under the id the repository gave.
    pub fn issue(id: i64, user: UserId, r: &dyn Random, now: UnixTime) -> Subscription {
        Subscription { id, user, token: random_text::<32>(r), created_at: now, revoked_at: None, last_used_at: None, last_user_agent: None }
    }

    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    pub fn revoke(&mut self, now: UnixTime) {
        self.revoked_at.get_or_insert(now);
    }

    /// A client fetched the link.
    pub fn used(&mut self, user_agent: Option<&str>, now: UnixTime) {
        self.last_used_at = Some(now);
        self.last_user_agent = user_agent.map(|ua| ua.chars().take(200).collect());
    }
}

/// What a client says about itself (headers `x-hwid`, `x-device-os`, …).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    pub hwid: String,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub model: Option<String>,
    pub app_version: Option<String>,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
}

/// A device that fetched the user's subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: i64,
    pub user: UserId,
    pub info: DeviceInfo,
    pub first_seen: UnixTime,
    pub last_seen: UnixTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AccessError {
    #[error("Device limit reached: remove a device in the portal")]
    DeviceLimit,
    #[error("A device id is 1 to 128 printable characters")]
    BadHwid,
}

/// Header text kept to printable characters and a sane length.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_owned()
}

impl DeviceInfo {
    /// Cleans what came in headers; the hwid must stay non-empty.
    pub fn cleaned(mut self) -> Result<DeviceInfo, AccessError> {
        self.hwid = clean(&self.hwid, 128);
        if self.hwid.is_empty() {
            return Err(AccessError::BadHwid);
        }
        for f in [&mut self.os, &mut self.os_version, &mut self.model, &mut self.app_version, &mut self.user_agent] {
            *f = f.as_deref().map(|v| clean(v, 100)).filter(|v| !v.is_empty());
        }
        Ok(self)
    }
}

/// Lets `info` fetch the subscription: a known device is updated, a new one is added when the
/// user is under its device limit. Returns the device's index in `devices` (new ones get id 0
/// for the repository to fill).
pub fn admit_device(devices: &mut Vec<Device>, user: UserId, info: DeviceInfo, limit: Option<i64>, now: UnixTime) -> Result<usize, AccessError> {
    let info = info.cleaned()?;
    if let Some(i) = devices.iter().position(|d| d.info.hwid == info.hwid) {
        devices[i].info = info;
        devices[i].last_seen = now;
        return Ok(i);
    }
    if limit.is_some_and(|l| devices.len() as i64 >= l) {
        return Err(AccessError::DeviceLimit);
    }
    devices.push(Device { id: 0, user, info, first_seen: now, last_seen: now });
    Ok(devices.len() - 1)
}

/// A user's session in the client portal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalSession {
    /// Random; the bearer token is `{id}.{secret}` and only the secret's hash is stored.
    pub id: String,
    pub user: UserId,
    pub secret_hash: String,
    pub created_at: UnixTime,
    pub expires_at: UnixTime,
    pub revoked_at: Option<UnixTime>,
}

impl PortalSession {
    /// A new session and its bearer token; `hash` makes the stored hash of the secret.
    pub fn open(user: UserId, r: &dyn Random, hash: impl Fn(&str) -> String, now: UnixTime, ttl: i64) -> (PortalSession, String) {
        let id = random_text::<16>(r);
        let secret = random_text::<32>(r);
        let token = format!("{id}.{secret}");
        let s = PortalSession { id, user, secret_hash: hash(&secret), created_at: now, expires_at: now.plus_secs(ttl), revoked_at: None };
        (s, token)
    }

    /// Whether `secret` opens this session at `now`.
    pub fn admits(&self, secret_hash: &str, now: UnixTime) -> bool {
        self.revoked_at.is_none() && self.expires_at > now && self.secret_hash == secret_hash
    }
}

#[cfg(test)]
mod tests {
    use panel_kernel::testing::CountingRandom;

    use super::*;

    const NOW: UnixTime = UnixTime(1_000);

    fn info(hwid: &str) -> DeviceInfo {
        DeviceInfo { hwid: hwid.into(), os: Some("Android\n".into()), model: Some("  ".into()), ..Default::default() }
    }

    #[test]
    fn tokens_are_long_and_url_safe() {
        let r = CountingRandom::default();
        let s = Subscription::issue(1, UserId(1), &r, NOW);
        assert_eq!(s.token.len(), 32);
        assert!(s.token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(s.token, Subscription::issue(2, UserId(1), &r, NOW).token);
        let mut s = s;
        s.revoke(NOW);
        s.revoke(UnixTime(5_000));
        assert_eq!(s.revoked_at, Some(NOW), "the first revocation stays");
        assert!(!s.is_active());
    }

    #[test]
    fn devices_count_against_the_limit() {
        let mut d = Vec::new();
        assert_eq!(admit_device(&mut d, UserId(1), info("a"), Some(2), NOW), Ok(0));
        assert_eq!(d[0].info.os.as_deref(), Some("Android"), "control characters dropped");
        assert_eq!(d[0].info.model, None, "blank becomes none");
        assert_eq!(admit_device(&mut d, UserId(1), info("b"), Some(2), NOW), Ok(1));
        assert_eq!(admit_device(&mut d, UserId(1), info("c"), Some(2), NOW), Err(AccessError::DeviceLimit));
        assert_eq!(admit_device(&mut d, UserId(1), info("a"), Some(2), UnixTime(2_000)), Ok(0), "a known device always");
        assert_eq!(d[0].last_seen, UnixTime(2_000));
        assert_eq!(admit_device(&mut d, UserId(1), info("c"), None, NOW), Ok(2), "no limit");
        assert_eq!(admit_device(&mut d, UserId(1), info(" \n"), None, NOW), Err(AccessError::BadHwid));
    }

    #[test]
    fn portal_sessions_check_secret_and_time() {
        let r = CountingRandom::default();
        let hash = |s: &str| format!("h:{s}");
        let (s, token) = PortalSession::open(UserId(1), &r, hash, NOW, 100);
        let (id, secret) = token.split_once('.').unwrap();
        assert_eq!(id, s.id);
        assert!(s.admits(&hash(secret), NOW));
        assert!(!s.admits(&hash("other"), NOW));
        assert!(!s.admits(&hash(secret), NOW.plus_secs(100)));
    }
}
