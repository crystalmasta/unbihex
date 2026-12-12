//! Who may manage a user and how much a reseller may hand out.

use panel_kernel::{AdminId, Bytes};
use thiserror::Error;

use crate::User;

/// The admin looking at users: owners manage everyone, a reseller only its own users.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Viewer {
    Owner,
    Reseller(AdminId),
}

impl Viewer {
    pub fn can_manage(&self, u: &User) -> bool {
        match self {
            Viewer::Owner => true,
            Viewer::Reseller(id) => u.owner() == Some(*id),
        }
    }

    /// The owner filter of a user list: a reseller always sees only its own users.
    pub fn owner_filter(&self, asked: Option<AdminId>) -> Option<AdminId> {
        match self {
            Viewer::Owner => asked,
            Viewer::Reseller(id) => Some(*id),
        }
    }
}

/// A reseller's limits (`None`: no limit).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResellerQuota {
    pub max_users: Option<i64>,
    /// Over the `data_limit` of all its users.
    pub max_traffic: Option<Bytes>,
}

/// What a reseller's users take now (the user being changed left out).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuotaUsage {
    pub users: i64,
    pub traffic: Bytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum QuotaError {
    #[error("User quota reached")]
    UsersReached,
    #[error("Traffic quota reached")]
    TrafficReached,
    #[error("Unlimited traffic is outside your quota")]
    UnlimitedNotAllowed,
}

impl ResellerQuota {
    /// Whether one more user (`adding_user`) or a user with limit `new_limit` fits.
    pub fn check(&self, usage: QuotaUsage, new_limit: Option<Bytes>, adding_user: bool) -> Result<(), QuotaError> {
        if adding_user && self.max_users.is_some_and(|m| usage.users >= m) {
            return Err(QuotaError::UsersReached);
        }
        if let Some(max) = self.max_traffic {
            let limit = new_limit.ok_or(QuotaError::UnlimitedNotAllowed)?;
            if usage.traffic.saturating_add(limit) > max {
                return Err(QuotaError::TrafficReached);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use panel_kernel::{ResetStrategy, UnixTime, UserId, Username};

    use super::*;
    use crate::{NewUser, User};

    fn b(n: i64) -> Bytes {
        Bytes::new(n).unwrap()
    }

    #[test]
    fn resellers_manage_only_their_users() {
        let n = NewUser {
            id: UserId(1),
            username: Username::new("alice").unwrap(),
            owner: AdminId(5),
            data_limit: None,
            reset: ResetStrategy::NoReset,
            expire_at: None,
            on_hold_duration: None,
            on_hold_until: None,
            device_limit: None,
            ip_limit: None,
            note: None,
            telegram_id: None,
            auto_delete_days: None,
            disabled: false,
        };
        let u = User::create(n, None, Vec::new(), UnixTime(0)).unwrap();
        assert!(Viewer::Owner.can_manage(&u));
        assert!(Viewer::Reseller(AdminId(5)).can_manage(&u));
        assert!(!Viewer::Reseller(AdminId(6)).can_manage(&u));
        assert_eq!(Viewer::Reseller(AdminId(6)).owner_filter(Some(AdminId(5))), Some(AdminId(6)));
        assert_eq!(Viewer::Owner.owner_filter(None), None);
    }

    #[test]
    fn quotas() {
        let q = ResellerQuota { max_users: Some(1), max_traffic: Some(b(1000)) };
        let used = QuotaUsage { users: 1, traffic: b(600) };
        assert_eq!(q.check(QuotaUsage::default(), Some(b(600)), true), Ok(()));
        assert_eq!(q.check(used, Some(b(100)), true), Err(QuotaError::UsersReached));
        assert_eq!(q.check(used, Some(b(400)), false), Ok(()));
        assert_eq!(q.check(used, Some(b(401)), false), Err(QuotaError::TrafficReached));
        assert_eq!(q.check(used, None, false), Err(QuotaError::UnlimitedNotAllowed));
        assert_eq!(ResellerQuota::default().check(used, None, true), Ok(()), "no limits");
    }
}
