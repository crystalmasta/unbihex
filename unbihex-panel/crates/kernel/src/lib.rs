//! Shared kernel: what every bounded context of the panel speaks. Kept small on purpose;
//! no I/O, no infrastructure crates.

use std::fmt;

use thiserror::Error;

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub i64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

id_type!(
    /// An admin (owner or reseller).
    AdminId
);
id_type!(
    /// A VPN user.
    UserId
);
id_type!(
    /// A plan (tariff).
    PlanId
);
id_type!(
    /// An inbound of the core.
    InboundId
);
id_type!(
    /// A host clients use to reach an inbound.
    HostId
);
id_type!(
    /// A remote node running the core.
    NodeId
);

/// Seconds since the Unix epoch, UTC. The server's time zone never matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnixTime(pub i64);

impl UnixTime {
    pub const DAY: i64 = 86_400;

    pub fn secs(self) -> i64 {
        self.0
    }
    pub fn plus_secs(self, secs: i64) -> UnixTime {
        UnixTime(self.0.saturating_add(secs))
    }
    pub fn plus_days(self, days: i64) -> UnixTime {
        self.plus_secs(days.saturating_mul(Self::DAY))
    }
}

/// An amount of traffic; never negative.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes(i64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("an amount of bytes cannot be negative")]
pub struct NegativeBytes;

impl Bytes {
    pub const ZERO: Bytes = Bytes(0);

    pub fn new(n: i64) -> Result<Bytes, NegativeBytes> {
        if n < 0 { Err(NegativeBytes) } else { Ok(Bytes(n)) }
    }
    pub fn get(self) -> i64 {
        self.0
    }
    pub fn saturating_add(self, other: Bytes) -> Bytes {
        Bytes(self.0.saturating_add(other.0))
    }
    /// `self - other`, never below zero.
    pub fn saturating_sub(self, other: Bytes) -> Bytes {
        Bytes(self.0.saturating_sub(other.0).max(0))
    }
    /// Adds a signed amount, never below zero.
    pub fn offset(self, delta: i64) -> Bytes {
        Bytes(self.0.saturating_add(delta).max(0))
    }
}

/// When a user's traffic counter returns to zero by itself; plans and users share it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ResetStrategy {
    #[default]
    NoReset,
    Day,
    Week,
    Month,
    Year,
}

impl ResetStrategy {
    pub const ALL: [ResetStrategy; 5] = [Self::NoReset, Self::Day, Self::Week, Self::Month, Self::Year];

    /// The stored and wire name: `no_reset`, `day`, `week`, `month`, `year`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoReset => "no_reset",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Year => "year",
        }
    }

    pub fn parse(s: &str) -> Option<ResetStrategy> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

/// A login name of an admin or a user: 3 to 32 characters of `A-Z a-z 0-9 _ . @ -`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Username(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("a user name is 3 to 32 characters of letters, digits and _ . @ -")]
pub struct InvalidUsername;

impl Username {
    pub fn new(s: &str) -> Result<Username, InvalidUsername> {
        let ok_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-');
        if (3..=32).contains(&s.len()) && s.chars().all(ok_char) { Ok(Username(s.to_owned())) } else { Err(InvalidUsername) }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Port: what time it is.
pub trait Clock: Send + Sync {
    fn now(&self) -> UnixTime;
}

/// Port: secure random bytes (keys, tokens, uuids).
pub trait Random: Send + Sync {
    fn fill(&self, buf: &mut [u8]);
}

/// `N` random bytes from a [`Random`].
pub fn random_bytes<const N: usize>(r: &dyn Random) -> [u8; N] {
    let mut b = [0u8; N];
    r.fill(&mut b);
    b
}

/// A random version-4 UUID in its usual text form.
pub fn random_uuid(r: &dyn Random) -> String {
    let mut b: [u8; 16] = random_bytes(r);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// Deterministic ports for tests of every crate.
pub mod testing {
    use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};

    use super::{Clock, Random, UnixTime};

    /// A clock that stays where it is set.
    pub struct FixedClock(pub AtomicI64);

    impl FixedClock {
        pub fn at(secs: i64) -> Self {
            FixedClock(AtomicI64::new(secs))
        }
        pub fn advance(&self, secs: i64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
    }

    impl Clock for FixedClock {
        fn now(&self) -> UnixTime {
            UnixTime(self.0.load(Ordering::SeqCst))
        }
    }

    /// Bytes 1, 2, 3, … (wrapping): different on every call, the same in every run.
    #[derive(Default)]
    pub struct CountingRandom(AtomicU8);

    impl Random for CountingRandom {
        fn fill(&self, buf: &mut [u8]) {
            for b in buf {
                *b = self.0.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names() {
        assert!(Username::new("alice").is_ok());
        assert!(Username::new("a.b@c-d_e").is_ok());
        assert_eq!(Username::new("ab"), Err(InvalidUsername));
        assert_eq!(Username::new(&"x".repeat(33)), Err(InvalidUsername));
        assert_eq!(Username::new("имя"), Err(InvalidUsername));
        assert_eq!(Username::new("a b c"), Err(InvalidUsername));
    }

    #[test]
    fn bytes_never_go_negative() {
        assert_eq!(Bytes::new(-1), Err(NegativeBytes));
        let ten = Bytes::new(10).unwrap();
        assert_eq!(ten.saturating_sub(Bytes::new(25).unwrap()), Bytes::ZERO);
        assert_eq!(ten.offset(-20), Bytes::ZERO);
        assert_eq!(ten.offset(5).get(), 15);
    }

    #[test]
    fn uuids_are_version_4() {
        let r = testing::CountingRandom::default();
        let u = random_uuid(&r);
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
        assert_ne!(u, random_uuid(&r));
    }
}
