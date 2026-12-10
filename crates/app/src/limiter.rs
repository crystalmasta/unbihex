//! Failed-login limiter: after `max_failures` failures of one key within `window` seconds,
//! logins with that key wait until the oldest of them leaves the window. In memory: a restart
//! forgets it, which is fine for slowing down guessing.

use std::collections::HashMap;

use parking_lot::Mutex;
use panel_kernel::UnixTime;

pub struct LoginLimiter {
    max_failures: usize,
    window: i64,
    failures: Mutex<HashMap<String, Vec<i64>>>,
}

impl LoginLimiter {
    pub fn new(max_failures: usize, window: i64) -> Self {
        LoginLimiter { max_failures, window, failures: Mutex::new(HashMap::new()) }
    }

    /// `Err(seconds to wait)` while the key is locked.
    pub fn check(&self, key: &str, now: UnixTime) -> Result<(), i64> {
        let now = now.secs();
        let mut all = self.failures.lock();
        let Some(times) = all.get_mut(key) else { return Ok(()) };
        times.retain(|&t| t > now - self.window);
        if times.is_empty() {
            all.remove(key);
            return Ok(());
        }
        if times.len() >= self.max_failures {
            let oldest = times.iter().copied().min().unwrap_or(now);
            return Err((oldest + self.window - now).max(1));
        }
        Ok(())
    }

    pub fn fail(&self, key: &str, now: UnixTime) {
        self.failures.lock().entry(key.to_owned()).or_default().push(now.secs());
    }

    pub fn succeed(&self, key: &str) {
        self.failures.lock().remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_failures_lock_until_the_oldest_ages_out() {
        let l = LoginLimiter::new(5, 900);
        for t in 0..5 {
            assert_eq!(l.check("k", UnixTime(50 + t)), Ok(()));
            l.fail("k", UnixTime(50 + t));
        }
        assert_eq!(l.check("k", UnixTime(100)), Err(850));
        assert_eq!(l.check("other", UnixTime(100)), Ok(()));
        assert_eq!(l.check("k", UnixTime(951)), Ok(()));
        l.succeed("k");
        assert_eq!(l.check("k", UnixTime(100)), Ok(()));
    }
}
