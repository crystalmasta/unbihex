//! Admin sessions: a short access token points at a session; the session's refresh token is
//! stored only as a hash and replaced on every refresh. A refresh token used twice means a
//! copy exists, so the session ends.

use panel_kernel::{AdminId, Random, UnixTime, random_bytes};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::IamEvent;

/// A refresh token for session `sid`: `"{sid}.{64 hex chars of 32 random bytes}"`.
pub fn issue_refresh_token(sid: &str, r: &dyn Random) -> String {
    let rnd: String = random_bytes::<32>(r).iter().map(|b| format!("{b:02x}")).collect();
    format!("{sid}.{rnd}")
}

/// Hex SHA-256 of a whole refresh token; only this is stored.
pub fn hash_refresh_token(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// The session id a refresh token belongs to.
pub fn session_of(token: &str) -> Option<&str> {
    token.split_once('.').map(|(sid, _)| sid).filter(|s| !s.is_empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum RefreshError {
    #[error("Session expired")]
    Ended,
    /// The token was replaced before: the session is revoked now.
    #[error("Session expired")]
    Reused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionState {
    pub id: String,
    pub admin: AdminId,
    pub refresh_hash: String,
    pub created_at: UnixTime,
    pub last_used_at: UnixTime,
    pub expires_at: UnixTime,
    pub revoked_at: Option<UnixTime>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Session {
    s: SessionState,
    events: Vec<IamEvent>,
}

impl Session {
    /// A session opened by a login, living `ttl` seconds from its last refresh.
    pub fn open(id: String, admin: AdminId, refresh_token: &str, now: UnixTime, ttl: i64, ip: Option<String>, user_agent: Option<String>) -> Session {
        let s = SessionState {
            id: id.clone(),
            admin,
            refresh_hash: hash_refresh_token(refresh_token),
            created_at: now,
            last_used_at: now,
            expires_at: now.plus_secs(ttl),
            revoked_at: None,
            ip,
            user_agent,
        };
        Session { s, events: vec![IamEvent::LoggedIn { admin, session: id }] }
    }

    pub fn restore(s: SessionState) -> Session {
        Session { s, events: Vec::new() }
    }
    pub fn state(&self) -> &SessionState {
        &self.s
    }
    pub fn id(&self) -> &str {
        &self.s.id
    }
    pub fn admin(&self) -> AdminId {
        self.s.admin
    }
    pub fn take_events(&mut self) -> Vec<IamEvent> {
        std::mem::take(&mut self.events)
    }

    /// Not revoked and not expired.
    pub fn is_live(&self, now: UnixTime) -> bool {
        self.s.revoked_at.is_none() && self.s.expires_at > now
    }

    /// Exchanges `presented` for `new_token`. A presented token that is not the current one
    /// revokes the session.
    pub fn refresh(&mut self, presented: &str, new_token: &str, now: UnixTime, ttl: i64) -> Result<(), RefreshError> {
        if !self.is_live(now) {
            return Err(RefreshError::Ended);
        }
        if hash_refresh_token(presented) != self.s.refresh_hash {
            self.s.revoked_at = Some(now);
            self.events.push(IamEvent::RefreshReused { admin: self.s.admin, session: self.s.id.clone() });
            return Err(RefreshError::Reused);
        }
        self.s.refresh_hash = hash_refresh_token(new_token);
        self.s.last_used_at = now;
        self.s.expires_at = now.plus_secs(ttl);
        Ok(())
    }

    /// Ends the session; false when it had ended already.
    pub fn revoke(&mut self, now: UnixTime) -> bool {
        if self.s.revoked_at.is_some() {
            return false;
        }
        self.s.revoked_at = Some(now);
        true
    }

    /// The admin logged out of this session.
    pub fn log_out(&mut self, now: UnixTime) {
        self.revoke(now);
        self.events.push(IamEvent::LoggedOut { admin: self.s.admin, session: self.s.id.clone() });
    }
}

#[cfg(test)]
mod tests {
    use panel_kernel::testing::CountingRandom;

    use super::*;

    const NOW: UnixTime = UnixTime(1_000);

    #[test]
    fn hashes_are_sha256_hex() {
        assert_eq!(hash_refresh_token("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn tokens_name_their_session() {
        let r = CountingRandom::default();
        let t = issue_refresh_token("s-1", &r);
        assert_eq!(session_of(&t), Some("s-1"));
        assert_eq!(t.len(), 4 + 64);
        assert_ne!(t, issue_refresh_token("s-1", &r));
        assert_eq!(session_of("nodot"), None);
        assert_eq!(session_of(".x"), None);
    }

    #[test]
    fn refresh_rotates_and_reuse_ends_the_session() {
        let mut s = Session::open("s".into(), AdminId(1), "s.one", NOW, 100, None, None);
        s.take_events();
        s.refresh("s.one", "s.two", NOW.plus_secs(10), 100).unwrap();
        assert_eq!(s.state().expires_at, NOW.plus_secs(110));
        assert_eq!(s.refresh("s.one", "s.three", NOW.plus_secs(20), 100), Err(RefreshError::Reused));
        assert!(!s.is_live(NOW.plus_secs(20)));
        assert_eq!(s.take_events(), vec![IamEvent::RefreshReused { admin: AdminId(1), session: "s".into() }]);
        assert_eq!(s.refresh("s.two", "s.four", NOW.plus_secs(30), 100), Err(RefreshError::Ended));
    }

    #[test]
    fn sessions_expire() {
        let mut s = Session::open("s".into(), AdminId(1), "s.one", NOW, 100, None, None);
        assert!(s.is_live(NOW.plus_secs(99)));
        assert!(!s.is_live(NOW.plus_secs(100)));
        assert_eq!(s.refresh("s.one", "s.two", NOW.plus_secs(100), 100), Err(RefreshError::Ended));
        assert!(s.revoke(NOW));
        assert!(!s.revoke(NOW));
    }
}
