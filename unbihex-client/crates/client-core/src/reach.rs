//! "Does traffic get through the server" (issue #68): the VPN may run while
//! nothing passes. Two sources: bytes arriving through the server (the proxy
//! download counter grows) and an active request through the running proxy.
//! After another network the old results are stale until a new one arrives.

use parking_lot::Mutex;
use serde::Serialize;

/// A failed check is repeated after this many seconds.
pub const RETRY_FAILED_SECS: u64 = 15;
/// Without traffic for this long (and no check for as long) a new check is due.
pub const RECHECK_SECS: u64 = 60;

/// What the window shows next to "Подключено".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachState {
    /// Nothing known yet.
    Unknown,
    /// The first check runs.
    Checking,
    /// Traffic got through (a check or bytes from the server).
    Ok,
    /// The last check failed and no traffic came since.
    Failing,
    /// Another network: earlier results are stale, a check is due or running.
    NetworkChanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReachStatus {
    pub state: ReachState,
    /// Unix seconds when traffic last got through; None after another network.
    pub last_ok: Option<u64>,
    /// Delay of the last successful check, ms.
    pub delay_ms: Option<u32>,
    /// Error of the last failed check.
    pub error: Option<String>,
    /// A check runs now.
    pub checking: bool,
}

#[derive(Default)]
struct State {
    checking: bool,
    last_ok: Option<u64>,
    last_check: Option<u64>,
    delay_ms: Option<u32>,
    error: Option<String>,
    network_changed: bool,
    last_down: Option<u64>,
}

#[derive(Default)]
pub struct Reach {
    state: Mutex<State>,
}

impl Reach {
    /// A new run (connect) or its end: forget everything (State::default()).
    pub fn reset(&self) {
        let mut s = self.state.lock();
        *s = State::default();
    }
    /// Another physical network: last_ok, delay_ms, error and last_check become None,
    /// network_changed = true. `checking` and `last_down` stay.
    pub fn network_changed(&self) {
        let mut s = self.state.lock();
        s.last_ok = None;
        s.delay_ms = None;
        s.error = None;
        s.last_check = None;
        s.network_changed = true;
    }
    /// The proxy download counter seen by a status poll. The first call only stores it
    /// (last_down = Some). Later, if proxy_down > stored value: last_ok = Some(now),
    /// error = None, network_changed = false. Always store the new value.
    pub fn saw_download(&self, proxy_down: u64, now: u64) {
        let mut s = self.state.lock();
        if s.last_down.is_some_and(|before| proxy_down > before) {
            s.last_ok = Some(now);
            s.error = None;
            s.network_changed = false;
        }
        s.last_down = Some(proxy_down);
    }
    /// Whether a check should start now. Returns false while checking. Otherwise true when:
    /// last_check is None; or error is Some and now - last_check >= RETRY_FAILED_SECS;
    /// or error is None and now - last_ok.unwrap_or(0) >= RECHECK_SECS and
    /// now - last_check >= RECHECK_SECS. When it returns true it sets checking = true.
    /// Use saturating_sub for all differences.
    pub fn begin_check(&self, now: u64) -> bool {
        let mut s = self.state.lock();
        if s.checking {
            return false;
        }
        let due = match s.last_check {
            None => true,
            Some(last) if s.error.is_some() => now.saturating_sub(last) >= RETRY_FAILED_SECS,
            Some(last) => {
                now.saturating_sub(s.last_ok.unwrap_or(0)) >= RECHECK_SECS
                    && now.saturating_sub(last) >= RECHECK_SECS
            }
        };
        s.checking = due;
        due
    }
    /// Result of the check started by begin_check: checking = false, last_check = Some(now),
    /// network_changed = false. Ok(ms): last_ok = Some(now), delay_ms = Some(ms), error = None.
    /// Err(e): error = Some(e), delay_ms = None, last_ok unchanged.
    pub fn finish(&self, now: u64, result: Result<u32, String>) {
        let mut s = self.state.lock();
        s.checking = false;
        s.last_check = Some(now);
        s.network_changed = false;
        match result {
            Ok(ms) => {
                s.last_ok = Some(now);
                s.delay_ms = Some(ms);
                s.error = None;
            }
            Err(e) => {
                s.error = Some(e);
                s.delay_ms = None;
            }
        }
    }
    /// The state for the window. state, first rule that matches:
    /// network_changed -> NetworkChanged; error.is_some() -> Failing;
    /// last_ok.is_some() -> Ok; checking -> Checking; else Unknown.
    /// Other fields are copied from State.
    pub fn status(&self) -> ReachStatus {
        let s = self.state.lock();
        let state = if s.network_changed {
            ReachState::NetworkChanged
        } else if s.error.is_some() {
            ReachState::Failing
        } else if s.last_ok.is_some() {
            ReachState::Ok
        } else if s.checking {
            ReachState::Checking
        } else {
            ReachState::Unknown
        };
        ReachStatus {
            state,
            last_ok: s.last_ok,
            delay_ms: s.delay_ms,
            error: s.error.clone(),
            checking: s.checking,
        }
    }
}

#[cfg(test)] mod tests {
    use super::*;

    #[test]
    fn test_fresh_is_unknown_and_due() {
        let r = Reach::default();
        assert_eq!(r.status().state, ReachState::Unknown);
        assert!(r.begin_check(100));
        assert_eq!(r.status().state, ReachState::Checking);
        assert!(r.status().checking);
        assert!(!r.begin_check(101));
    }

    #[test]
    fn test_ok_check_then_quiet() {
        let r = Reach::default();
        assert!(r.begin_check(100));
        r.finish(100, Ok(80));
        let st = r.status();
        assert_eq!(st.state, ReachState::Ok);
        assert_eq!(st.last_ok, Some(100));
        assert_eq!(st.delay_ms, Some(80));
        assert_eq!(st.error, None);
        assert!(!st.checking);
        assert!(!r.begin_check(150));
        assert!(r.begin_check(160));
    }

    #[test]
    fn test_failed_check_retries_sooner() {
        let r = Reach::default();
        assert!(r.begin_check(100));
        r.finish(100, Err("timeout".into()));
        let st = r.status();
        assert_eq!(st.state, ReachState::Failing);
        assert_eq!(st.error.as_deref(), Some("timeout"));
        assert!(!r.begin_check(110));
        assert!(r.begin_check(115));
    }

    #[test]
    fn test_traffic_clears_failure() {
        let r = Reach::default();
        assert!(r.begin_check(100));
        r.finish(100, Err("x".into()));
        r.saw_download(1000, 101);
        r.saw_download(1500, 105);
        let st = r.status();
        assert_eq!(st.state, ReachState::Ok);
        assert_eq!(st.last_ok, Some(105));
        assert_eq!(st.error, None);
    }

    #[test]
    fn test_network_change_makes_results_stale() {
        let r = Reach::default();
        assert!(r.begin_check(100));
        r.finish(100, Ok(50));
        r.network_changed();
        let st = r.status();
        assert_eq!(st.state, ReachState::NetworkChanged);
        assert_eq!(st.last_ok, None);
        assert_eq!(st.delay_ms, None);
        assert!(r.begin_check(101));
        r.finish(103, Ok(70));
        let st = r.status();
        assert_eq!(st.state, ReachState::Ok);
        assert_eq!(st.last_ok, Some(103));
    }

    #[test]
    fn test_reset_forgets() {
        let r = Reach::default();
        assert!(r.begin_check(100));
        r.finish(100, Ok(50));
        r.reset();
        let st = r.status();
        assert_eq!(st.state, ReachState::Unknown);
        assert_eq!(st.last_ok, None);
    }
}
