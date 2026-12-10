//! Failed-login limiter: after `max_failures` failures of one key within `window`
//! seconds, logins with that key wait until the oldest of them leaves the window.

use std::collections::HashMap;

use parking_lot::Mutex;

/// Failures per key (`ip|username`).
pub struct LoginLimiter {
    max_failures: usize,
    window: i64,
    failures: Mutex<HashMap<String, Vec<i64>>>,
}

impl LoginLimiter {
    pub fn new(max_failures: usize, window_secs: i64) -> Self {
        LoginLimiter { max_failures, window: window_secs, failures: Mutex::new(HashMap::new()) }
    }

    /// `Err(seconds to wait)` when `key` has `max_failures` failures newer than
    /// `now - window`; the wait is `oldest_kept + window - now` (at least 1). Drops
    /// failures older than the window while at it.
    pub fn check(&self, key: &str, now: i64) -> Result<(), i64> {
        let mut failures = self.failures.lock();
        if let Some(fail_list) = failures.get_mut(key) {
            fail_list.retain(|&t| t > now - self.window);
            if fail_list.len() >= self.max_failures {
                let oldest = *fail_list.iter().min().unwrap_or(&0);
                return Err((oldest + self.window - now).max(1));
            }
        }
        Ok(())
    }

    /// Records a failure of `key` at `now`.
    pub fn fail(&self, key: &str, now: i64) {
        let mut failures = self.failures.lock();
        failures.entry(key.to_string()).or_default().push(now);
    }

    /// Forgets `key` after a successful login.
    pub fn succeed(&self, key: &str) {
        let mut failures = self.failures.lock();
        failures.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_until_the_oldest_ages_out() {
        let l = LoginLimiter::new(5, 900);
        for t in [100, 110, 120, 130] {
            l.fail("k", t);
            assert_eq!(l.check("k", t), Ok(()));
        }
        l.fail("k", 140);
        assert_eq!(l.check("k", 150), Err(850)); // 100 + 900 - 150
        assert_eq!(l.check("other", 150), Ok(()));
        assert_eq!(l.check("k", 1_000), Ok(())); // 100 left the window
        l.succeed("k");
        assert_eq!(l.check("k", 1_000), Ok(()));
    }
}
