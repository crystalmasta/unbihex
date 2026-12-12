//! Traffic history: per user and per panel, by UTC day.

use panel_kernel::{UnixTime, UserId};

use crate::portal::PortalActor;
use crate::ports::DailyUsage;
use crate::{Actor, App, AppError, AppResult};

/// The node id of the panel's own core in the traffic history.
pub const LOCAL_NODE: i64 = 0;

/// The longest history one request returns, days.
pub const MAX_DAYS: i64 = 366;

/// The UTC day of a time: unix seconds / 86400.
pub fn day_of(t: UnixTime) -> i64 {
    t.secs().div_euclid(UnixTime::DAY)
}

impl App {
    /// The last `days` days, today included.
    fn day_range(&self, days: i64) -> AppResult<(i64, i64)> {
        if !(1..=MAX_DAYS).contains(&days) {
            return Err(AppError::invalid(format!("days must be 1 to {MAX_DAYS}")));
        }
        let today = day_of(self.now());
        Ok((today - days + 1, today))
    }

    /// A user's traffic per day, for admins who see the user.
    pub async fn user_usage(&self, actor: &Actor, id: UserId, days: i64) -> AppResult<Vec<DailyUsage>> {
        self.get_user(actor, id).await?;
        let (from, to) = self.day_range(days)?;
        Ok(self.usage.user_daily(id, from, to).await?)
    }

    /// Traffic of the panel per day: owners see every user, other admins their own.
    pub async fn panel_usage(&self, actor: &Actor, days: i64) -> AppResult<Vec<DailyUsage>> {
        let (from, to) = self.day_range(days)?;
        let owner = if actor.is_owner() { None } else { Some(actor.admin.id()) };
        Ok(self.usage.total_daily(owner, from, to).await?)
    }

    /// The portal user's own traffic per day.
    pub async fn portal_usage(&self, p: &PortalActor, days: i64) -> AppResult<Vec<DailyUsage>> {
        let (from, to) = self.day_range(days)?;
        Ok(self.usage.user_daily(p.user.id(), from, to).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc() {
        assert_eq!(day_of(UnixTime(0)), 0);
        assert_eq!(day_of(UnixTime(86_399)), 0);
        assert_eq!(day_of(UnixTime(86_400)), 1);
        assert_eq!(day_of(UnixTime(-1)), -1);
    }
}
