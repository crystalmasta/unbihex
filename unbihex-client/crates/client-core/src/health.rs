//! "The server does not answer" detector. It reads the same engine events as the
//! connection journal (through the journal's [`crate::devlog::Tap`], so it works
//! with developer mode off) and the proxy traffic counter.
//!
//! The server is taken for dead when, within the last [`WINDOW_MS`], at least
//! [`THRESHOLD`] connections through the proxy ended without a single byte from
//! the server (`down` = 0, reason `timeout`, `handshake`, `refused` or `error`,
//! or "no response header") and nothing succeeded: no connection closed with
//! `down` > 0 and the proxy download counter did not grow. The first success
//! clears the state. With auto-select the engine moves between members itself,
//! so a success through any member clears it, and the verdict is about the pool.
//! Nothing here changes the server: the client only tells.

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use serde::Serialize;
use unbihex_engine::events::{now_ms, ConnClose, Event};
use unbihex_engine::stats::Counters;

use crate::controller::ConnectionInfo;

/// Failures are counted over this period, ms.
pub const WINDOW_MS: u64 = 30_000;
/// Failed proxy connections within the window that make the verdict.
pub const THRESHOLD: usize = 10;
/// A notification is sent at most this often, ms.
pub const NOTICE_EVERY_MS: u64 = 5 * 60_000;
/// Without a new failure for this long the verdict is stale (no traffic to tell), ms.
const STALE_MS: u64 = 2 * 60_000;

/// Thresholds of the detector (developer mode can change them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Failures are counted over this period, ms.
    pub window_ms: u64,
    /// Failed proxy connections within the window that make the verdict.
    pub threshold: usize,
    /// A notification is sent at most this often, ms.
    pub notice_every_ms: u64,
}

impl Default for Params {
    fn default() -> Self {
        Params { window_ms: WINDOW_MS, threshold: THRESHOLD, notice_every_ms: NOTICE_EVERY_MS }
    }
}

/// The server (or the whole auto-select pool) does not answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ServerDown {
    /// Unix seconds of the first failure of the run.
    pub since: u64,
    /// The server in use; empty for a pool.
    pub server_name: String,
    /// Auto-select: none of the group's servers works.
    pub pool: bool,
}

/// A change of the verdict, for the UI and the system notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthChange {
    /// The verdict now.
    pub down: Option<ServerDown>,
    /// Tell the user (notification, tray): the server just went down and no
    /// notice went out in the last [`NOTICE_EVERY_MS`].
    pub notify: bool,
}

/// Called on every change of the verdict.
pub type Listener = Arc<dyn Fn(HealthChange) + Send + Sync>;

#[derive(Default)]
struct State {
    params: Params,
    active: bool,
    server: String,
    pool: bool,
    counters: Option<Arc<Counters>>,
    /// `proxy_down` at the last look.
    seen_down: u64,
    /// End times (ms) of the failures in the window.
    fails: VecDeque<u64>,
    /// Start (ms) of the oldest failure counted.
    first_fail: u64,
    down: Option<ServerDown>,
    last_fail: u64,
    last_notice: Option<u64>,
}

impl State {
    fn ok(&mut self) -> bool {
        self.fails.clear();
        self.down.take().is_some()
    }

    fn fail(&mut self, start: u64, end: u64) {
        while self
            .fails
            .front()
            .is_some_and(|t| end.saturating_sub(*t) > self.params.window_ms)
        {
            self.fails.pop_front();
            self.first_fail = self.fails.front().copied().unwrap_or(start);
        }
        if self.fails.is_empty() {
            self.first_fail = start;
        }
        self.fails.push_back(end);
        self.last_fail = end;
        if self.down.is_none() && self.fails.len() >= self.params.threshold {
            self.down = Some(ServerDown {
                since: self.first_fail / 1000,
                server_name: if self.pool {
                    String::new()
                } else {
                    self.server.clone()
                },
                pool: self.pool,
            });
        }
    }

    /// Download traffic since the last look counts as a success.
    fn traffic(&mut self, down: u64) -> bool {
        let grew = down > self.seen_down;
        self.seen_down = down;
        grew && self.ok()
    }
}

/// Whether a closed connection shows a server that does not answer.
fn failed(c: &ConnClose) -> bool {
    c.route == "proxy"
        && c.down == 0
        && (matches!(c.reason, "timeout" | "handshake" | "refused" | "error")
            || c.error
                .as_deref()
                .is_some_and(|e| e.contains("no response header")))
}

/// The detector of one app.
#[derive(Default)]
pub struct Health {
    state: Mutex<State>,
    listener: Mutex<Option<Listener>>,
}

impl Health {
    /// Who hears about changes.
    pub fn set_listener(&self, listener: Listener) {
        *self.listener.lock() = Some(listener);
    }

    /// The thresholds from now on (set before an engine starts).
    pub fn set_params(&self, params: Params) {
        self.state.lock().params = params;
    }

    /// A new engine started: forget the old one.
    pub fn begin(&self, info: &ConnectionInfo, counters: Option<Arc<Counters>>) {
        let mut s = self.state.lock();
        let seen_down = counters.as_ref().map_or(0, |c| c.snapshot().1);
        *s = State {
            active: true,
            server: info.server_name.clone(),
            pool: info.group.len() >= 2,
            counters,
            seen_down,
            last_notice: s.last_notice,
            params: s.params,
            ..State::default()
        };
    }

    /// The engine stopped.
    pub fn end(&self) {
        let was = {
            let mut s = self.state.lock();
            let was = s.down.is_some();
            let last_notice = s.last_notice;
            *s = State {
                last_notice,
                params: s.params,
                ..State::default()
            };
            was
        };
        if was {
            self.emit(HealthChange {
                down: None,
                notify: false,
            });
        }
    }

    /// The verdict now, for the status. Fresh traffic clears it.
    pub fn current(&self) -> Option<ServerDown> {
        let now = now_ms();
        let mut s = self.state.lock();
        if !s.active {
            return None;
        }
        if let Some(c) = s.counters.clone() {
            s.traffic(c.snapshot().1);
        }
        if s.down.is_some() && now.saturating_sub(s.last_fail) > STALE_MS {
            s.ok();
        }
        s.down.clone()
    }

    /// Engine events, the journal's tap.
    pub fn feed(&self, events: &[Event]) {
        let down = self
            .state
            .lock()
            .counters
            .as_ref()
            .map_or(0, |c| c.snapshot().1);
        self.feed_at(events, now_ms(), down);
    }

    fn feed_at(&self, events: &[Event], now: u64, proxy_down: u64) {
        let change = {
            let mut s = self.state.lock();
            if !s.active {
                return;
            }
            let before = s.down.is_some();
            for ev in events {
                let Event::Close(c) = ev else { continue };
                if c.route == "proxy" && c.down > 0 {
                    s.ok();
                } else if failed(c) {
                    s.fail(c.start, c.end);
                }
            }
            // Bytes that arrived meanwhile (a long-lived connection) beat the failures.
            s.traffic(proxy_down);
            let after = s.down.is_some();
            if before == after {
                return;
            }
            let notify = after
                && s.last_notice
                    .is_none_or(|t| now.saturating_sub(t) >= s.params.notice_every_ms);
            if notify {
                s.last_notice = Some(now);
            }
            HealthChange {
                down: s.down.clone(),
                notify,
            }
        };
        self.emit(change);
    }

    fn emit(&self, change: HealthChange) {
        let l = self.listener.lock().clone();
        if let Some(l) = l {
            l(change);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(group: &[&str]) -> ConnectionInfo {
        ConnectionInfo {
            server_id: uuid::Uuid::nil(),
            server_name: "Server A".into(),
            mode: "proxy_only".into(),
            since: 0,
            socks_port: None,
            http_port: None,
            external: false,
            group: group.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn close(
        end: u64,
        route: &'static str,
        down: u64,
        reason: &'static str,
        member: &str,
    ) -> Event {
        Event::Close(ConnClose {
            conn: end,
            start: end.saturating_sub(5000),
            end,
            net: "tcp",
            inbound: "http-in".into(),
            src: None,
            dst: "example.com:443".into(),
            host: None,
            rule: None,
            outbound: Some("proxy".into()),
            route,
            member: Some(member.into()),
            up: 0,
            down,
            ms: 5000,
            reason,
            error: Some("timed out".into()),
        })
    }

    fn timeout(end: u64) -> Event {
        close(end, "proxy", 0, "timeout", "proxy-0")
    }

    fn setup(group: &[&str]) -> (Health, Arc<Mutex<Vec<HealthChange>>>) {
        let h = Health::default();
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        h.set_listener(Arc::new(move |c| l.lock().push(c)));
        h.begin(&info(group), None);
        (h, log)
    }

    #[test]
    fn ten_timeouts_in_thirty_seconds_fire() {
        let (h, log) = setup(&[]);
        let evs: Vec<_> = (0..10).map(|i| timeout(100_000 + i * 2000)).collect();
        h.feed_at(&evs[..9], 118_000, 0);
        assert!(log.lock().is_empty());
        h.feed_at(&evs[9..], 118_000, 0);
        let log = log.lock();
        assert_eq!(log.len(), 1);
        let d = log[0].down.as_ref().unwrap();
        assert_eq!(
            (d.server_name.as_str(), d.pool, d.since),
            ("Server A", false, 95)
        );
        assert!(log[0].notify);
    }

    #[test]
    fn the_thresholds_can_be_changed() {
        let (h, log) = setup(&[]);
        h.set_params(Params { window_ms: 60_000, threshold: 3, notice_every_ms: 1000 });
        h.begin(&info(&[]), None);
        let evs: Vec<_> = (0..3).map(|i| timeout(100_000 + i * 20_000)).collect();
        h.feed_at(&evs, 160_000, 0);
        assert_eq!(log.lock().len(), 1, "3 failures in 60 s");
    }

    #[test]
    fn slow_failures_do_not_add_up() {
        let (h, log) = setup(&[]);
        // Ten failures, but never more than five inside 30 s.
        let evs: Vec<_> = (0..10).map(|i| timeout(100_000 + i * 7000)).collect();
        h.feed_at(&evs, 170_000, 0);
        assert!(log.lock().is_empty());
        assert!(h.state.lock().down.is_none());
    }

    #[test]
    fn one_success_resets() {
        let (h, log) = setup(&[]);
        let mut evs: Vec<_> = (0..9).map(|i| timeout(100_000 + i * 1000)).collect();
        evs.push(close(109_000, "proxy", 512, "closed", "proxy-0"));
        evs.push(timeout(110_000));
        h.feed_at(&evs, 110_000, 0);
        assert!(log.lock().is_empty(), "the success wiped the nine failures");
        // Down, then a success: the verdict is withdrawn.
        let evs: Vec<_> = (0..10).map(|i| timeout(120_000 + i * 1000)).collect();
        h.feed_at(&evs, 130_000, 0);
        assert!(h.state.lock().down.is_some());
        h.feed_at(
            &[close(131_000, "proxy", 1, "closed", "proxy-0")],
            131_000,
            0,
        );
        assert!(h.state.lock().down.is_none());
        assert_eq!(log.lock().last().unwrap().down, None);
    }

    #[test]
    fn live_traffic_counts_as_success() {
        let (h, log) = setup(&[]);
        let evs: Vec<_> = (0..10).map(|i| timeout(100_000 + i * 1000)).collect();
        // A long-lived connection keeps receiving: the counter grows.
        h.feed_at(&evs, 110_000, 4096);
        assert!(log.lock().is_empty());
    }

    #[test]
    fn no_traffic_or_no_proxy_never_fires() {
        let (h, log) = setup(&[]);
        h.feed_at(&[], 100_000, 0);
        // Direct connections and benign proxy endings are not failures.
        let mut evs: Vec<_> = (0..20)
            .map(|i| close(100_000 + i * 100, "direct", 0, "timeout", ""))
            .collect();
        evs.extend((0..20).map(|i| close(100_000 + i * 100, "proxy", 0, "idle", "proxy-0")));
        evs.extend((0..20).map(|i| close(100_000 + i * 100, "proxy", 0, "cancelled", "proxy-0")));
        h.feed_at(&evs, 103_000, 0);
        assert!(log.lock().is_empty());
        assert!(h.current().is_none());
    }

    #[test]
    fn notice_not_more_often_than_every_five_minutes() {
        let (h, log) = setup(&[]);
        let burst = |t: u64| -> Vec<Event> { (0..10).map(|i| timeout(t + i * 1000)).collect() };
        h.feed_at(&burst(100_000), 110_000, 0);
        h.feed_at(
            &[close(111_000, "proxy", 9, "closed", "proxy-0")],
            111_000,
            0,
        );
        // Down again two minutes later: the verdict changes, the notice is held back.
        h.feed_at(&burst(230_000), 240_000, 0);
        h.feed_at(
            &[close(241_000, "proxy", 9, "closed", "proxy-0")],
            241_000,
            0,
        );
        // And once five minutes have passed since the first notice.
        h.feed_at(&burst(420_000), 430_000, 0);
        let notes: Vec<bool> = log
            .lock()
            .iter()
            .filter(|c| c.down.is_some())
            .map(|c| c.notify)
            .collect();
        assert_eq!(notes, [true, false, true]);
    }

    #[test]
    fn pool_is_down_only_when_no_member_works() {
        let (h, log) = setup(&["A", "B"]);
        // Member 0 fails, member 1 works in between: the pool is fine.
        let mut evs: Vec<_> = (0..9)
            .map(|i| close(100_000 + i * 1000, "proxy", 0, "timeout", "proxy-0"))
            .collect();
        evs.push(close(109_500, "proxy", 2048, "closed", "proxy-1"));
        evs.extend((0..9).map(|i| close(110_000 + i * 1000, "proxy", 0, "timeout", "proxy-0")));
        h.feed_at(&evs, 119_000, 0);
        assert!(log.lock().is_empty());
        // Failures through both members, no success at all.
        let evs: Vec<_> = (0..10)
            .map(|i| {
                close(
                    125_000 + i * 1000,
                    "proxy",
                    0,
                    "handshake",
                    if i % 2 == 0 { "proxy-0" } else { "proxy-1" },
                )
            })
            .collect();
        h.feed_at(&evs, 135_000, 0);
        let log = log.lock();
        let d = log.last().unwrap().down.as_ref().unwrap();
        assert!(d.pool && d.server_name.is_empty());
    }

    #[test]
    fn no_response_header_error_counts_even_as_reset() {
        let (h, log) = setup(&[]);
        let evs: Vec<_> = (0..10)
            .map(|i| {
                let Event::Close(mut c) = close(100_000 + i * 1000, "proxy", 0, "reset", "proxy-0")
                else {
                    unreachable!()
                };
                c.error = Some("no response header".into());
                Event::Close(c)
            })
            .collect();
        h.feed_at(&evs, 110_000, 0);
        assert_eq!(log.lock().len(), 1);
    }

    #[test]
    fn stopping_the_engine_clears_the_verdict() {
        let (h, log) = setup(&[]);
        let evs: Vec<_> = (0..10).map(|i| timeout(100_000 + i * 1000)).collect();
        h.feed_at(&evs, 110_000, 0);
        h.end();
        assert_eq!(log.lock().last().unwrap().down, None);
        // Events of a stopped engine are ignored.
        h.feed_at(&evs, 110_000, 0);
        assert_eq!(log.lock().len(), 2);
    }
}
