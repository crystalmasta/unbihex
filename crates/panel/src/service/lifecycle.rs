//! Pure rules of a user's life: status from limits, on_hold start, traffic resets, plans and
//! extensions. No I/O: callers load the user, apply these and save it.

use chrono::{DateTime, Months};

use crate::models::plan::{Plan, ResetStrategy};
use crate::models::user::{DbUser, UserStatus};

const DAY: i64 = 86_400;

/// The status `u` has at `now`. `Disabled` and `OnHold` stay as they are. Otherwise:
/// `Limited` when `data_limit` is `Some(l)` and `used_traffic >= l`; else `Expired` when
/// `expire_at` is `Some(e)` and `e <= now`; else `Active`.
pub fn computed_status(u: &DbUser, now: i64) -> UserStatus {
    match u.status {
        UserStatus::Disabled | UserStatus::OnHold => u.status,
        _ if u.data_limit.is_some_and(|l| u.used_traffic >= l) => UserStatus::Limited,
        _ if u.expire_at.is_some_and(|e| e <= now) => UserStatus::Expired,
        _ => UserStatus::Active,
    }
}

/// Starts an `on_hold` user (first connection, or `on_hold_until` reached): `expire_at =
/// on_hold_duration.map(|d| now + d)`, both on_hold fields `None`, `status =
/// computed_status` (as if it were `Active`). Users not `OnHold` are left unchanged.
#[allow(dead_code)] // used by the jobs (stage 5)
pub fn start_on_hold(u: &mut DbUser, now: i64) {
    if u.status != UserStatus::OnHold {
        return;
    }
    u.expire_at = u.on_hold_duration.map(|d| now + d);
    u.on_hold_duration = None;
    u.on_hold_until = None;
    u.status = UserStatus::Active;
    u.status = computed_status(u, now);
}

/// When the traffic of a user last reset at `last` resets next: `NoReset` → `None`; `Day` →
/// `last + 86400`; `Week` → `last + 7 * 86400`; `Month` / `Year` → the same UTC time 1 / 12
/// calendar months later (`chrono::DateTime::from_timestamp(last, 0)` then
/// `checked_add_months(Months::new(n))`, which moves Jan 31 to Feb 28/29), as unix seconds.
#[allow(dead_code)] // used by the jobs (stage 5)
pub fn next_reset_at(strategy: ResetStrategy, last: i64) -> Option<i64> {
    match strategy {
        ResetStrategy::NoReset => None,
        ResetStrategy::Day => Some(last + DAY),
        ResetStrategy::Week => Some(last + 7 * DAY),
        ResetStrategy::Month | ResetStrategy::Year => {
            let months = if strategy == ResetStrategy::Month { 1 } else { 12 };
            Some(DateTime::from_timestamp(last, 0)?.checked_add_months(Months::new(months))?.timestamp())
        }
    }
}

/// Resets the traffic counter: `used_traffic = 0`, `traffic_reset_at = now`; a `Limited`
/// user gets `computed_status` (so it becomes `Active` or `Expired`).
pub fn reset_traffic(u: &mut DbUser, now: i64) {
    u.used_traffic = 0;
    u.traffic_reset_at = now;
    if u.status == UserStatus::Limited {
        u.status = computed_status(u, now);
    }
}

/// Applies plan `p`:
/// - `remaining` = when `carry_over` and `u.data_limit` is `Some(l)`: `(l - used_traffic).max(0)`,
///   else 0;
/// - `plan_id = Some(p.id)`, `data_limit = p.data_limit.map(|l| l + remaining)`,
///   `reset_strategy`, `device_limit`, `ip_limit` copied from `p`;
/// - `used_traffic = 0`, `traffic_reset_at = now`;
/// - an `OnHold` user: `on_hold_duration = p.duration_days.map(|d| d * 86400)`, `expire_at =
///   None`; any other: `expire_at = p.duration_days.map(|d| now + d * 86400)`;
/// - unless `Disabled` or `OnHold`: `status = computed_status`.
pub fn apply_plan(u: &mut DbUser, p: &Plan, now: i64, carry_over: bool) {
    let remaining = if carry_over && let Some(data_limit) = u.data_limit {
        (data_limit - u.used_traffic).max(0)
    } else {
        0
    };
    u.plan_id = Some(p.id);
    u.data_limit = p.data_limit.map(|l| l + remaining);
    u.reset_strategy = p.reset_strategy;
    u.device_limit = p.device_limit;
    u.ip_limit = p.ip_limit;
    u.used_traffic = 0;
    u.traffic_reset_at = now;
    if u.status == UserStatus::OnHold {
        u.on_hold_duration = p.duration_days.map(|d| d * DAY);
        u.expire_at = None;
    } else {
        u.expire_at = p.duration_days.map(|d| now + d * DAY);
    }
    if u.status != UserStatus::Disabled && u.status != UserStatus::OnHold {
        u.status = computed_status(u, now);
    }
}

/// Extends by `days` (may be negative): an `OnHold` user with `on_hold_duration: Some(d)`
/// gets `d + days * 86400`; otherwise `expire_at: Some(e)` becomes `e.max(now) + days *
/// 86400` (an expired user counts from now), `None` (never expires) stays `None`. Then,
/// unless `Disabled` or `OnHold`, `status = computed_status`.
pub fn add_days(u: &mut DbUser, days: i64, now: i64) {
    match u.status {
        UserStatus::OnHold => {
            if let Some(on_hold_duration) = u.on_hold_duration {
                u.on_hold_duration = Some(on_hold_duration + days * DAY);
            }
        }
        _ => {
            if let Some(expire_at) = u.expire_at {
                u.expire_at = Some(expire_at.max(now) + days * DAY);
            }
        }
    }
    if u.status != UserStatus::Disabled && u.status != UserStatus::OnHold {
        u.status = computed_status(u, now);
    }
}

/// Adds `bytes` (may be negative) to a `Some` `data_limit`, never below 0; `None` stays
/// unlimited. Then, unless `Disabled` or `OnHold`, `status = computed_status`.
pub fn add_traffic(u: &mut DbUser, bytes: i64, now: i64) {
    if let Some(data_limit) = &mut u.data_limit {
        *data_limit = (*data_limit + bytes).max(0);
    }
    if u.status != UserStatus::Disabled && u.status != UserStatus::OnHold {
        u.status = computed_status(u, now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const GB: i64 = 1 << 30;

    fn user() -> DbUser {
        DbUser {
            id: 1,
            username: "u".into(),
            owner_id: Some(1),
            status: UserStatus::Active,
            plan_id: None,
            data_limit: Some(10 * GB),
            reset_strategy: ResetStrategy::NoReset,
            expire_at: Some(NOW + 10 * DAY),
            on_hold_duration: None,
            on_hold_until: None,
            device_limit: None,
            ip_limit: None,
            note: None,
            used_traffic: 0,
            lifetime_traffic: 0,
            traffic_reset_at: NOW - DAY,
            online_at: None,
            created_at: NOW - DAY,
            updated_at: NOW - DAY,
        }
    }

    fn plan() -> Plan {
        Plan {
            id: 7,
            name: "month".into(),
            data_limit: Some(50 * GB),
            duration_days: Some(30),
            reset_strategy: ResetStrategy::Month,
            device_limit: Some(3),
            ip_limit: Some(2),
            note: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn status_follows_the_limits() {
        let mut u = user();
        assert_eq!(computed_status(&u, NOW), UserStatus::Active);
        u.used_traffic = 10 * GB;
        assert_eq!(computed_status(&u, NOW), UserStatus::Limited);
        u.used_traffic = 0;
        assert_eq!(computed_status(&u, NOW + 10 * DAY), UserStatus::Expired);
        u.used_traffic = 10 * GB;
        assert_eq!(computed_status(&u, NOW + 10 * DAY), UserStatus::Limited, "limited wins");
        u.data_limit = None;
        u.expire_at = None;
        assert_eq!(computed_status(&u, i64::MAX), UserStatus::Active);
        u.status = UserStatus::Disabled;
        assert_eq!(computed_status(&u, NOW), UserStatus::Disabled);
        u.status = UserStatus::OnHold;
        assert_eq!(computed_status(&u, NOW), UserStatus::OnHold);
    }

    #[test]
    fn on_hold_starts_with_its_duration() {
        let mut u = user();
        u.status = UserStatus::OnHold;
        u.expire_at = None;
        u.on_hold_duration = Some(30 * DAY);
        u.on_hold_until = Some(NOW + DAY);
        start_on_hold(&mut u, NOW);
        assert_eq!(u.status, UserStatus::Active);
        assert_eq!(u.expire_at, Some(NOW + 30 * DAY));
        assert_eq!((u.on_hold_duration, u.on_hold_until), (None, None));

        let mut a = user();
        start_on_hold(&mut a, NOW);
        assert_eq!(a, user(), "only on_hold users start");
    }

    #[test]
    fn resets_follow_the_calendar() {
        assert_eq!(next_reset_at(ResetStrategy::NoReset, NOW), None);
        assert_eq!(next_reset_at(ResetStrategy::Day, NOW), Some(NOW + DAY));
        assert_eq!(next_reset_at(ResetStrategy::Week, NOW), Some(NOW + 7 * DAY));
        // 2026-01-31 10:00 → 2026-02-28 10:00; 2026-03-15 → 2026-04-15
        assert_eq!(next_reset_at(ResetStrategy::Month, 1_769_853_600), Some(1_772_272_800));
        assert_eq!(next_reset_at(ResetStrategy::Month, 1_773_532_800), Some(1_776_211_200));
        // 2024-02-29 12:00 → 2025-02-28 12:00
        assert_eq!(next_reset_at(ResetStrategy::Year, 1_709_208_000), Some(1_740_744_000));
    }

    #[test]
    fn a_reset_lifts_only_the_traffic_limit() {
        let mut u = user();
        u.used_traffic = 10 * GB;
        u.status = UserStatus::Limited;
        reset_traffic(&mut u, NOW);
        assert_eq!((u.used_traffic, u.traffic_reset_at, u.status), (0, NOW, UserStatus::Active));

        let mut d = user();
        d.status = UserStatus::Disabled;
        d.used_traffic = GB;
        reset_traffic(&mut d, NOW);
        assert_eq!((d.used_traffic, d.status), (0, UserStatus::Disabled));
    }

    #[test]
    fn plans_replace_the_limits() {
        let mut u = user();
        u.used_traffic = 4 * GB;
        u.status = UserStatus::Limited;
        apply_plan(&mut u, &plan(), NOW, true);
        assert_eq!(u.plan_id, Some(7));
        assert_eq!(u.data_limit, Some(56 * GB), "6 GB left over");
        assert_eq!(u.expire_at, Some(NOW + 30 * DAY));
        assert_eq!((u.used_traffic, u.traffic_reset_at), (0, NOW));
        assert_eq!((u.reset_strategy, u.device_limit, u.ip_limit), (ResetStrategy::Month, Some(3), Some(2)));
        assert_eq!(u.status, UserStatus::Active);

        let mut over = user();
        over.used_traffic = 12 * GB;
        apply_plan(&mut over, &plan(), NOW, true);
        assert_eq!(over.data_limit, Some(50 * GB), "nothing left to carry");

        let mut h = user();
        h.status = UserStatus::OnHold;
        apply_plan(&mut h, &plan(), NOW, false);
        assert_eq!((h.status, h.expire_at, h.on_hold_duration), (UserStatus::OnHold, None, Some(30 * DAY)));
    }

    #[test]
    fn extensions_count_from_now_when_expired() {
        let mut u = user();
        add_days(&mut u, 5, NOW);
        assert_eq!(u.expire_at, Some(NOW + 15 * DAY));

        let mut e = user();
        e.expire_at = Some(NOW - DAY);
        e.status = UserStatus::Expired;
        add_days(&mut e, 5, NOW);
        assert_eq!((e.expire_at, e.status), (Some(NOW + 5 * DAY), UserStatus::Active));

        let mut never = user();
        never.expire_at = None;
        add_days(&mut never, 5, NOW);
        assert_eq!(never.expire_at, None);

        let mut h = user();
        h.status = UserStatus::OnHold;
        h.on_hold_duration = Some(DAY);
        add_days(&mut h, 2, NOW);
        assert_eq!((h.on_hold_duration, h.status), (Some(3 * DAY), UserStatus::OnHold));
    }

    #[test]
    fn traffic_can_be_added_and_taken() {
        let mut u = user();
        u.used_traffic = 10 * GB;
        u.status = UserStatus::Limited;
        add_traffic(&mut u, 5 * GB, NOW);
        assert_eq!((u.data_limit, u.status), (Some(15 * GB), UserStatus::Active));
        add_traffic(&mut u, -20 * GB, NOW);
        assert_eq!((u.data_limit, u.status), (Some(0), UserStatus::Limited));

        let mut free = user();
        free.data_limit = None;
        add_traffic(&mut free, GB, NOW);
        assert_eq!(free.data_limit, None);
    }
}
