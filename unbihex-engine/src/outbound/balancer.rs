//! Balancer (SPEC §11.16): a group of outbounds that picks one for each new
//! connection. `fallback` takes the first live member in the configured order,
//! `leastPing` the live member with the lowest delay. Every member is checked
//! with an HTTP(S) request through it, every `probe_interval_secs` and soon
//! after a connection through it fails; a failed connection moves on to the
//! next member at once. Connections already open stay where they are. With a
//! latency threshold, a member over it for two checks in a row gives way to a
//! clearly faster member below it.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::tls::TlsClient;
use super::{BoxStream, Outbound, PacketStream};
use crate::address::{Address, TargetAddr};
use crate::config::{BalancerConfig, BalancerStrategy, TlsConfig};
use crate::error::{Error, Result};
use crate::session::{Network, Session};

/// A connection through a member that has not answered within this long moves
/// on to the next member (the last one gets the dispatcher's whole timeout).
const MEMBER_TIMEOUT: Duration = Duration::from_secs(4);
/// `leastPing` keeps the current member unless another is faster by at least
/// this much (and by `switch_ratio_percent`), so close delays do not make it flap.
const TOLERANCE: Duration = Duration::from_millis(50);
/// Checks after a failure are at least this far apart.
const MIN_RECHECK: Duration = Duration::from_secs(5);
/// Checks in a row over the latency threshold before a member counts as slow.
const SLOW_CHECKS: u8 = 2;
/// Longest status line read from the probe URL.
const MAX_STATUS_LINE: usize = 1024;
/// `inbound_tag` of probe sessions (no rule sees them: they go to a member directly).
const PROBE_INBOUND: &str = "balancer-probe";

/// What a balancer knows about one member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberState {
    /// The member's outbound tag.
    pub tag: String,
    /// Whether the last check or connection through it worked; `None` before any.
    pub alive: Option<bool>,
    /// Delay of the last successful check.
    pub delay_ms: Option<u32>,
    /// Delay smoothed over checks: what `leastPing` compares.
    pub smooth_ms: Option<u32>,
}

/// One change of a balancer's current member, for the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalancerSwitch {
    /// Unix ms.
    pub at_ms: u64,
    /// The member before.
    pub from: String,
    /// The member after.
    pub to: String,
    /// Whether the member before worked then (`None`: not checked yet).
    pub from_alive: Option<bool>,
    /// Smoothed delay of the member before, then.
    pub from_ms: Option<u32>,
    /// Smoothed delay of the member after, then.
    pub to_ms: Option<u32>,
}

/// Switches a balancer remembers (since its last build: a hot reload starts over).
const HISTORY: usize = 20;

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// A balancer's view of its members, for the UI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalancerState {
    /// The balancer's tag.
    pub tag: String,
    /// The member new connections go to now.
    pub current: Option<String>,
    /// Members in the configured order.
    pub members: Vec<MemberState>,
    /// The last changes of `current`, oldest first.
    pub switches: Vec<BalancerSwitch>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Health {
    alive: Option<bool>,
    delay: Option<Duration>,
    /// Delay smoothed over checks (EWMA, alpha 0.3); what `leastPing` compares.
    smooth: Option<Duration>,
    /// Checks in a row over the latency threshold or failed.
    over: u8,
}

impl Health {
    /// Records one check: its delay, or `None` when it failed.
    fn checked(&mut self, delay: Option<Duration>, threshold: Option<Duration>) {
        self.alive = Some(delay.is_some());
        self.delay = delay;
        self.smooth = delay.map(|d| match self.smooth {
            Some(old) => (d.mul_f64(0.3) + old.mul_f64(0.7)).max(Duration::from_micros(1)),
            None => d,
        });
        let over = match (delay, threshold) {
            (_, None) => false,
            (Some(d), Some(t)) => d > t,
            (None, Some(_)) => true,
        };
        self.over = if over { self.over.saturating_add(1) } else { 0 };
    }
}

/// How much faster a member below the threshold must be than a slow one to take
/// its place: a fifth of the threshold, at least [`TOLERANCE`].
fn switch_margin(threshold: Duration) -> Duration {
    (threshold / 5).max(TOLERANCE)
}

/// One probe address, ready to request.
struct ProbeTarget {
    target: TargetAddr,
    tls: Option<TlsClient>,
    request: Vec<u8>,
}

/// The probe: the main address, the one tried when it fails, and timing.
struct Probe {
    primary: ProbeTarget,
    fallback: Option<ProbeTarget>,
    interval: Duration,
    timeout: Duration,
}

/// Whether a probe answer counts as alive: any 2xx (204, or Apple's 200).
fn probe_status_ok(status: u16) -> bool {
    (200..300).contains(&status)
}

/// Hysteresis settings (`min_dwell_secs`, `switch_ratio_percent`).
#[derive(Clone, Copy)]
struct Tuning {
    min_dwell: Duration,
    switch_ratio: u32,
}

struct Inner {
    tag: String,
    members: Vec<Arc<dyn Outbound>>,
    strategy: BalancerStrategy,
    /// See [`BalancerConfig::latency_threshold_ms`].
    threshold: Option<Duration>,
    /// Hysteresis of `leastPing`.
    tuning: Tuning,
    health: Mutex<Vec<Health>>,
    /// The member the last connection went to.
    current: AtomicUsize,
    /// When `current` last changed; `None` until the first change (the
    /// starting choice is not held).
    since: Mutex<Option<Instant>>,
    /// The last [`HISTORY`] changes of `current`.
    switches: Mutex<std::collections::VecDeque<BalancerSwitch>>,
    probe: Probe,
    /// Wakes the checker early: a connection through a member failed.
    recheck: Arc<Notify>,
}

impl ProbeTarget {
    fn new(tag: &str, url: &str) -> Result<ProbeTarget> {
        let url = url::Url::parse(url)
            .map_err(|e| Error::config(format!("balancer {tag}: probe_url: {e}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| Error::config(format!("balancer {tag}: probe_url has no host")))?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let tls = match url.scheme() {
            "https" => {
                let tls = TlsConfig {
                    enabled: true,
                    sni: Some(host.clone()),
                    alpn: vec!["http/1.1".into()],
                    pinned_sha256: Vec::new(),
                    allow_insecure: false,
                    trusted_sha256: Vec::new(),
                    fingerprint: Some("none".into()),
                };
                Some(TlsClient::new(&tls, &host)?)
            }
            "http" => None,
            s => {
                return Err(Error::config(format!(
                    "balancer {tag}: probe_url must be http:// or https://, not {s}://"
                )));
            }
        };
        let port = url.port_or_known_default().unwrap_or(443);
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or(&host)),
            None => url.host_str().unwrap_or(&host).to_string(),
        };
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: unbihex\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();
        Ok(ProbeTarget {
            target: TargetAddr {
                addr: Address::parse_host(&host)?,
                port,
            },
            tls,
            request,
        })
    }
}

/// The balancer outbound.
pub struct BalancerOutbound {
    inner: Arc<Inner>,
}

impl BalancerOutbound {
    /// A balancer over `members` (in the order of `cfg.outbounds`). Starts the
    /// checker, which stops when the balancer is dropped (hot reload).
    pub fn new(cfg: &BalancerConfig, members: Vec<Arc<dyn Outbound>>) -> Result<BalancerOutbound> {
        if members.is_empty() {
            return Err(Error::config(format!("balancer {}: no outbounds", cfg.tag)));
        }
        let probe = Probe {
            primary: ProbeTarget::new(&cfg.tag, &cfg.probe_url)?,
            fallback: cfg
                .probe_url_fallback
                .as_deref()
                .map(|u| ProbeTarget::new(&cfg.tag, u))
                .transpose()?,
            interval: Duration::from_secs(cfg.probe_interval_secs.max(1)),
            timeout: Duration::from_secs(cfg.probe_timeout_secs.max(1)),
        };
        let inner = Arc::new(Inner {
            tag: cfg.tag.clone(),
            health: Mutex::new(vec![Health::default(); members.len()]),
            members,
            strategy: cfg.strategy,
            threshold: (cfg.latency_threshold_ms > 0)
                .then(|| Duration::from_millis(cfg.latency_threshold_ms.into())),
            tuning: Tuning {
                min_dwell: Duration::from_secs(cfg.min_dwell_secs),
                switch_ratio: cfg.switch_ratio_percent.clamp(1, 100),
            },
            current: AtomicUsize::new(0),
            since: Mutex::new(None),
            switches: Mutex::default(),
            probe,
            recheck: Arc::new(Notify::new()),
        });
        spawn_checker(Arc::downgrade(&inner));
        Ok(BalancerOutbound { inner })
    }
}

fn spawn_checker(inner: Weak<Inner>) {
    tokio::spawn(async move {
        loop {
            let Some(b) = inner.upgrade() else { return };
            b.check_all().await;
            let (interval, recheck) = (b.probe.interval, b.recheck.clone());
            // Not held while waiting: the balancer may be dropped meanwhile.
            drop(b);
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = recheck.notified() => tokio::time::sleep(MIN_RECHECK).await,
            }
        }
    });
}

/// Members to try for a new connection, best first. Members known to be down
/// come last: when everything is down, they are still tried. `current` is the
/// member the last connection went to.
fn order(
    health: &[Health],
    strategy: BalancerStrategy,
    current: usize,
    threshold: Option<Duration>,
    dwell_over: bool,
    switch_ratio: u32,
) -> Vec<usize> {
    let down = |i: usize| health[i].alive == Some(false);
    let mut up: Vec<usize> = (0..health.len()).filter(|&i| !down(i)).collect();
    let to_front = |up: &mut Vec<usize>, i: usize| {
        if let Some(pos) = up.iter().position(|&x| x == i) {
            up.remove(pos);
            up.insert(0, i);
        }
    };
    if strategy == BalancerStrategy::LeastPing {
        // Measured ones by delay, then the not yet measured in order.
        up.sort_by_key(|&i| (health[i].delay.is_none(), health[i].delay));
        if let (Some(&best), Some(cur)) = (up.first(), health.get(current))
            && best != current
            && !down(current)
            && let (Some(b), Some(c)) = (health[best].smooth, cur.smooth)
            && !(threshold.is_some() && cur.over >= SLOW_CHECKS)
            && (!dwell_over || !clearly_faster(b, c, switch_ratio))
        {
            to_front(&mut up, current);
        }
    }
    if let (Some(t), Some(&first)) = (threshold, up.first()) {
        apply_threshold(health, &mut up, first, current, t, to_front);
    }
    up.extend((0..health.len()).filter(|&i| down(i)));
    up
}

/// Whether delay `b` beats `c` by `ratio` percent and by [`TOLERANCE`].
fn clearly_faster(b: Duration, c: Duration, ratio: u32) -> bool {
    b * 100 <= c * ratio && b + TOLERANCE <= c
}

/// The latency threshold over the strategy's choice `first`: a member over it
/// for [`SLOW_CHECKS`] checks in a row gives way to the fastest member below it,
/// if that one is faster by [`switch_margin`]. A current member that is fine
/// stays; with nothing better below the threshold, the current one stays too,
/// so a group that is slow all over does not go round in circles.
fn apply_threshold(
    health: &[Health],
    up: &mut Vec<usize>,
    first: usize,
    current: usize,
    threshold: Duration,
    to_front: impl Fn(&mut Vec<usize>, usize),
) {
    let slow = |i: usize| health[i].over >= SLOW_CHECKS;
    if !slow(first) {
        return;
    }
    let live_current = current != first && up.contains(&current);
    if live_current && !slow(current) {
        return to_front(up, current);
    }
    let first_delay = health[first].delay.unwrap_or(Duration::MAX);
    let margin = switch_margin(threshold);
    let better = up
        .iter()
        .copied()
        .filter(|&i| i != first)
        .filter_map(|i| Some((health[i].delay?, i)))
        .filter(|&(d, _)| d < threshold && d.saturating_add(margin) <= first_delay)
        .min();
    match better {
        Some((_, i)) => to_front(up, i),
        None if live_current => to_front(up, current),
        None => {}
    }
}

impl Inner {
    fn order(&self) -> Vec<usize> {
        let health = self.health.lock().clone();
        order(
            &health,
            self.strategy,
            self.current.load(Ordering::Relaxed),
            self.threshold,
            self.since
                .lock()
                .is_none_or(|t| t.elapsed() >= self.tuning.min_dwell),
            self.tuning.switch_ratio,
        )
    }

    /// Makes `i` the current member; a change starts the dwell time.
    fn set_current(&self, i: usize) {
        let prev = self.current.swap(i, Ordering::Relaxed);
        if prev == i {
            return;
        }
        *self.since.lock() = Some(Instant::now());
        let tag = |n: usize| self.members.get(n).map_or_else(String::new, |m| m.tag().to_string());
        let switch = {
            let health = self.health.lock();
            let smooth = |n: usize| health.get(n).and_then(|h| h.smooth).map(millis);
            BalancerSwitch {
                at_ms: crate::events::now_ms(),
                from: tag(prev),
                to: tag(i),
                from_alive: health.get(prev).and_then(|h| h.alive),
                from_ms: smooth(prev),
                to_ms: smooth(i),
            }
        };
        let mut switches = self.switches.lock();
        if switches.len() == HISTORY {
            switches.pop_front();
        }
        switches.push_back(switch);
    }

    fn failed(&self, i: usize, e: &Error) {
        tracing::debug!(
            "balancer {}: {} failed: {e}",
            self.tag,
            self.members[i].tag()
        );
        let mut health = self.health.lock();
        health[i].alive = Some(false);
        health[i].delay = None;
        health[i].smooth = None;
        drop(health);
        self.recheck.notify_one();
    }

    async fn check_all(&self) {
        // All members at once (no futures crate: polled by hand).
        let mut checks: Vec<_> = self
            .members
            .iter()
            .map(|m| Some(Box::pin(self.check(m.as_ref()))))
            .collect();
        let mut results: Vec<Result<Duration>> = Vec::new();
        results.resize_with(checks.len(), || Err(Error::Timeout));
        std::future::poll_fn(|cx| {
            let mut pending = false;
            for (i, c) in checks.iter_mut().enumerate() {
                if let Some(f) = c {
                    match f.as_mut().poll(cx) {
                        Poll::Ready(r) => {
                            results[i] = r;
                            *c = None;
                        }
                        Poll::Pending => pending = true,
                    }
                }
            }
            if pending {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        let mut health = self.health.lock();
        for (i, r) in results.into_iter().enumerate() {
            if let Err(e) = &r {
                tracing::debug!(
                    "balancer {}: check through {}: {e}",
                    self.tag,
                    self.members[i].tag()
                );
            }
            health[i].checked(r.ok(), self.threshold);
        }
        drop(health);
        // A move the checks decided is the current member from now on, also
        // for UI and while no new connection has gone out yet.
        if self.threshold.is_some()
            && let Some(&best) = self.order().first()
        {
            self.set_current(best);
        }
    }

    /// One request to the probe URL through `member`; the delay is the time to
    /// the status line. When the main address fails and a fallback is set, the
    /// fallback decides (each attempt has its own time limit).
    async fn check(&self, member: &dyn Outbound) -> Result<Duration> {
        let p = &self.probe;
        match self.check_one(member, &p.primary).await {
            Err(e) => match &p.fallback {
                Some(f) => self.check_one(member, f).await.map_err(|_| e),
                None => Err(e),
            },
            ok => ok,
        }
    }

    async fn check_one(&self, member: &dyn Outbound, p: &ProbeTarget) -> Result<Duration> {
        let start = Instant::now();
        let sess = Session {
            network: Network::Tcp,
            source: None,
            target: p.target.clone(),
            inbound_tag: PROBE_INBOUND.into(),
            sniffed: None,
        };
        let run = async {
            let s = member.connect_tcp(&sess).await?;
            let mut s: BoxStream = match &p.tls {
                Some(tls) => Box::new(tls.connect(s).await?),
                None => s,
            };
            s.write_all(&p.request).await?;
            s.flush().await?;
            let mut line = Vec::new();
            let mut buf = [0u8; 256];
            while !line.windows(2).any(|w| w == b"\r\n") {
                let n = s.read(&mut buf).await?;
                if n == 0 || line.len() > MAX_STATUS_LINE {
                    return Err(Error::protocol("probe: no HTTP status line"));
                }
                line.extend_from_slice(&buf[..n]);
            }
            let status = std::str::from_utf8(&line)
                .ok()
                .and_then(|l| l.split(' ').nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| Error::protocol("probe: bad HTTP status line"))?;
            if !probe_status_ok(status) {
                return Err(Error::protocol(format!("probe: HTTP {status}")));
            }
            Ok(start.elapsed())
        };
        tokio::time::timeout(self.probe.timeout, run)
            .await
            .unwrap_or(Err(Error::Timeout))
    }

    fn state(&self) -> BalancerState {
        let health = self.health.lock().clone();
        let current = self.current.load(Ordering::Relaxed);
        BalancerState {
            tag: self.tag.clone(),
            current: self.members.get(current).map(|m| m.tag().to_string()),
            members: self
                .members
                .iter()
                .zip(health)
                .map(|(m, h)| MemberState {
                    tag: m.tag().to_string(),
                    alive: h.alive,
                    delay_ms: h.delay.map(millis),
                    smooth_ms: h.smooth.map(millis),
                })
                .collect(),
            switches: self.switches.lock().iter().cloned().collect(),
        }
    }
}

#[async_trait::async_trait]
impl Outbound for BalancerOutbound {
    fn tag(&self) -> &str {
        &self.inner.tag
    }

    fn udp_capable(&self) -> bool {
        self.inner.members.iter().all(|m| m.udp_capable())
    }

    fn direct_member(&self) -> Option<&str> {
        self.inner.members.iter().find_map(|m| m.direct_member())
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream> {
        let b = &self.inner;
        let order = b.order();
        let mut last = Error::protocol(format!("balancer {}: no outbounds", b.tag));
        for (n, &i) in order.iter().enumerate() {
            let connect = b.members[i].connect_tcp(sess);
            let r = if n + 1 < order.len() {
                tokio::time::timeout(MEMBER_TIMEOUT, connect)
                    .await
                    .unwrap_or(Err(Error::Timeout))
            } else {
                connect.await
            };
            match r {
                Ok(s) => {
                    b.set_current(i);
                    return Ok(s);
                }
                Err(e) => {
                    b.failed(i, &e);
                    last = e;
                }
            }
        }
        Err(last)
    }

    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>> {
        let b = &self.inner;
        let order = b.order();
        let mut last = Error::protocol(format!("balancer {}: no outbounds", b.tag));
        for (n, &i) in order.iter().enumerate() {
            let connect = b.members[i].connect_udp(sess);
            let r = if n + 1 < order.len() {
                tokio::time::timeout(MEMBER_TIMEOUT, connect)
                    .await
                    .unwrap_or(Err(Error::Timeout))
            } else {
                connect.await
            };
            match r {
                Ok(s) => {
                    b.set_current(i);
                    return Ok(s);
                }
                // A member without UDP is not broken.
                Err(e @ Error::Unsupported(_)) => last = e,
                Err(e) => {
                    b.failed(i, &e);
                    last = e;
                }
            }
        }
        Err(last)
    }

    // By Pavel Shakhmin (github.com/pshakhmin), PR #53: the retry on the plain path
    // is the member's to allow, the one that just carried the flow.
    fn udp_retry_legacy(&self) -> bool {
        let b = &self.inner;
        b.members.get(b.current.load(Ordering::Relaxed)).is_some_and(|m| m.udp_retry_legacy())
    }

    fn balancer(&self) -> Option<BalancerState> {
        Some(self.inner.state())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::block::BlockOutbound;

    /// A member that dials a local address instead of the target and counts
    /// its connections; `down` makes it fail.
    struct Fake {
        tag: String,
        to: std::net::SocketAddr,
        down: std::sync::atomic::AtomicBool,
        conns: AtomicUsize,
        retry: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl Outbound for Fake {
        fn tag(&self) -> &str {
            &self.tag
        }
        async fn connect_tcp(&self, _sess: &Session) -> Result<BoxStream> {
            if self.down.load(Ordering::SeqCst) {
                return Err(Error::protocol("down"));
            }
            self.conns.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(tokio::net::TcpStream::connect(self.to).await?))
        }
        async fn connect_udp(&self, _sess: &Session) -> Result<Box<dyn PacketStream>> {
            Err(Error::Unsupported("udp".into()))
        }
        fn udp_retry_legacy(&self) -> bool {
            self.retry.load(Ordering::SeqCst)
        }
    }

    /// An HTTP server answering 204 after `delay`.
    async fn http(delay: Duration) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    fn fake(tag: &str, to: std::net::SocketAddr) -> Arc<Fake> {
        Arc::new(Fake {
            tag: tag.into(),
            to,
            down: Default::default(),
            conns: AtomicUsize::new(0),
            retry: Default::default(),
        })
    }

    fn config(strategy: BalancerStrategy) -> BalancerConfig {
        BalancerConfig {
            tag: "auto".into(),
            outbounds: Vec::new(),
            strategy,
            probe_url: "http://probe.test/generate_204".into(),
            probe_url_fallback: None,
            min_dwell_secs: 60,
            switch_ratio_percent: 70,
            probe_interval_secs: 3600,
            probe_timeout_secs: 2,
            latency_threshold_ms: 0,
        }
    }

    #[allow(non_snake_case)]
    fn MS(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    /// Members measured at `delays` (ms; `None`: the check failed), `checks`
    /// times in a row, through the threshold logic.
    fn measured(delays: &[Option<u64>], checks: u8, threshold: u64) -> Vec<Health> {
        let mut h = vec![Health::default(); delays.len()];
        for _ in 0..checks {
            for (h, d) in h.iter_mut().zip(delays) {
                h.checked(d.map(MS), Some(MS(threshold)));
            }
        }
        h
    }

    #[test]
    fn threshold_moves_after_two_slow_checks_only() {
        let fb = BalancerStrategy::Fallback;
        // One check over 500 ms: no move yet (a single slow answer is noise).
        let h = measured(&[Some(800), Some(100)], 1, 500);
        assert_eq!(order(&h, fb, 0, Some(MS(500)), true, 70)[0], 0);
        // Two in a row: the member below the threshold takes over.
        let h = measured(&[Some(800), Some(100)], 2, 500);
        assert_eq!(order(&h, fb, 0, Some(MS(500)), true, 70)[0], 1);
        // Without a threshold the fallback order stays.
        assert_eq!(order(&h, fb, 0, None, true, 70)[0], 0);
        // A good check in between starts the count again.
        let mut h = measured(&[Some(800), Some(100)], 1, 500);
        for (h, d) in h.iter_mut().zip([300, 100]) {
            h.checked(Some(MS(d)), Some(MS(500)));
        }
        for (h, d) in h.iter_mut().zip([800, 100]) {
            h.checked(Some(MS(d)), Some(MS(500)));
        }
        assert_eq!(h[0].over, 1);
        assert_eq!(order(&h, fb, 0, Some(MS(500)), true, 70)[0], 0);
    }

    #[test]
    fn threshold_needs_a_clearly_better_member_below_it() {
        let fb = BalancerStrategy::Fallback;
        let t = Some(MS(500));
        // 520 ms against 490 ms: below the threshold, but not better by 100 ms.
        let h = measured(&[Some(520), Some(490)], 3, 500);
        assert_eq!(order(&h, fb, 0, t, true, 70)[0], 0);
        // 520 against 400: clearly better.
        let h = measured(&[Some(520), Some(400)], 3, 500);
        assert_eq!(order(&h, fb, 0, t, true, 70)[0], 1);
        // Everything over the threshold: stay on the current member, wherever
        // the fallback order would go.
        let h = measured(&[Some(900), Some(700), Some(600)], 3, 500);
        assert_eq!(order(&h, fb, 0, t, true, 70)[0], 0);
        assert_eq!(order(&h, fb, 1, t, true, 70)[0], 1);
        let lp = BalancerStrategy::LeastPing;
        assert_eq!(
            order(&h, lp, 0, t, true, 70)[0],
            0,
            "leastPing does not hop either"
        );
        assert_eq!(order(&h, lp, 0, None, true, 70)[0], 2);
        // The fastest one below the threshold wins; slow and down ones are not candidates.
        let h = measured(&[Some(900), Some(450), None, Some(200)], 2, 500);
        let o = order(&h, fb, 0, t, true, 70);
        assert_eq!(o[0], 3);
        assert_eq!(*o.last().unwrap(), 2, "down comes last");
    }

    #[test]
    fn threshold_keeps_a_current_member_that_is_fine() {
        let fb = BalancerStrategy::Fallback;
        let t = Some(MS(500));
        // The first one is slow, the current (second) one is fine: no hop to
        // the even faster third one.
        let h = measured(&[Some(900), Some(300), Some(50)], 2, 500);
        assert_eq!(order(&h, fb, 1, t, true, 70)[0], 1);
        // The first one is back below the threshold: fallback returns to it.
        let h = measured(&[Some(200), Some(300), Some(50)], 1, 500);
        assert_eq!(order(&h, fb, 1, t, true, 70)[0], 0);
        // A check that fails counts as over the threshold; the member is down
        // anyway and the next one takes over at once.
        let h = measured(&[None, Some(300)], 1, 500);
        assert_eq!(h[0].over, 1);
        assert_eq!(order(&h, fb, 0, t, true, 70)[0], 1);
    }

    #[tokio::test]
    async fn threshold_moves_the_current_member_after_checks() {
        let slow = http(Duration::from_millis(400)).await;
        let fast = http(Duration::ZERO).await;
        let members: Vec<Arc<dyn Outbound>> = vec![fake("slow", slow), fake("fast", fast)];
        let mut cfg = config(BalancerStrategy::Fallback);
        cfg.latency_threshold_ms = 250;
        let lb = BalancerOutbound::new(&cfg, members).unwrap();
        // Two checks over the threshold (the checker may add a third).
        lb.inner.check_all().await;
        lb.inner.check_all().await;
        assert_eq!(lb.balancer().unwrap().current.as_deref(), Some("fast"));
        lb.connect_tcp(&sess()).await.unwrap();
        assert_eq!(lb.balancer().unwrap().current.as_deref(), Some("fast"));
    }

    /// Feeds noisy rounds (10 s apart) to `leastPing`; returns the switches.
    fn flaps(rounds: &[[u64; 3]], dwell_rounds: usize) -> usize {
        let lp = BalancerStrategy::LeastPing;
        let mut h = vec![Health::default(); 3];
        let (mut cur, mut since, mut switches) = (0, usize::MAX, 0);
        for (n, r) in rounds.iter().enumerate() {
            for (h, d) in h.iter_mut().zip(r) {
                h.checked(Some(MS(*d)), None);
            }
            let dwell_over = since == usize::MAX || n - since >= dwell_rounds;
            let next = order(&h, lp, cur, None, dwell_over, 70)[0];
            if next != cur {
                (cur, since, switches) = (next, n, switches + 1);
            }
        }
        switches
    }

    #[test]
    fn least_ping_does_not_flap_on_noise() {
        // Three members of about the same speed, each answer jittering by 150 ms.
        let rounds: Vec<[u64; 3]> = (0..24)
            .map(|n| {
                let j = |k: usize| [291, 150, 285, 263, 246, 307, 218, 165][(n * 3 + k * 5) % 8];
                [j(0), j(1), j(2)]
            })
            .collect();
        // Without smoothing and dwell (the old rule), it hops a lot.
        let old = {
            let (mut cur, mut sw) = (0, 0);
            for r in &rounds {
                let best = (0..3).min_by_key(|&i| r[i]).unwrap();
                if best != cur && r[cur] > r[best] + 50 {
                    (cur, sw) = (best, sw + 1);
                }
            }
            sw
        };
        assert!(old >= 5, "old rule: {old}");
        assert!(flaps(&rounds, 6) <= 1, "{}", flaps(&rounds, 6));
    }

    #[test]
    fn least_ping_dwell_and_ratio() {
        let lp = BalancerStrategy::LeastPing;
        // Twice as fast: switches after the dwell time, not before.
        let h = measured(&[Some(300), Some(150)], 3, 5000);
        assert_eq!(order(&h, lp, 0, None, false, 70)[0], 0);
        assert_eq!(order(&h, lp, 0, None, true, 70)[0], 1);
        // 246 against 291 is not clearly faster, even after the dwell time.
        let h = measured(&[Some(291), Some(246)], 3, 5000);
        assert_eq!(order(&h, lp, 0, None, true, 70)[0], 0);
        // A current member that failed is left at once.
        let h = measured(&[None, Some(246)], 1, 5000);
        assert_eq!(order(&h, lp, 0, None, false, 70)[0], 1);
        // A slow one (over the threshold twice) too.
        let h = measured(&[Some(900), Some(600)], 2, 500);
        assert_eq!(
            order(&h, lp, 0, Some(MS(500)), false, 70)[0],
            0,
            "all slow: stays"
        );
        let h = measured(&[Some(900), Some(300)], 2, 500);
        assert_eq!(order(&h, lp, 0, Some(MS(500)), false, 70)[0], 1);
    }

    fn sess() -> Session {
        Session {
            network: Network::Tcp,
            source: None,
            target: TargetAddr {
                addr: Address::Domain("example.com".into()),
                port: 80,
            },
            inbound_tag: "in".into(),
            sniffed: None,
        }
    }

    #[tokio::test]
    async fn fallback_moves_on_and_comes_back() {
        let server = http(Duration::ZERO).await;
        let (a, b) = (fake("a", server), fake("b", server));
        let members: Vec<Arc<dyn Outbound>> = vec![a.clone(), b.clone()];
        let lb = BalancerOutbound::new(&config(BalancerStrategy::Fallback), members).unwrap();
        lb.connect_tcp(&sess()).await.unwrap();
        assert_eq!(lb.balancer().unwrap().current.as_deref(), Some("a"));

        // The first one breaks: the same connection goes through the second.
        a.down.store(true, Ordering::SeqCst);
        let open = lb.connect_tcp(&sess()).await.unwrap();
        let st = lb.balancer().unwrap();
        assert_eq!(st.current.as_deref(), Some("b"));
        assert_eq!(st.members[0].alive, Some(false));
        // The move is remembered with why: the one before did not answer.
        assert_eq!(st.switches.len(), 1);
        assert_eq!((st.switches[0].from.as_str(), st.switches[0].to.as_str()), ("a", "b"));
        assert_eq!(st.switches[0].from_alive, Some(false));
        assert!(st.switches[0].at_ms > 0);
        let before = a.conns.load(Ordering::SeqCst);
        lb.connect_tcp(&sess()).await.unwrap();
        assert_eq!(
            a.conns.load(Ordering::SeqCst),
            before,
            "a member known to be down is skipped"
        );

        // Back up: the check finds it, and new connections return to it.
        a.down.store(false, Ordering::SeqCst);
        lb.inner.check_all().await;
        lb.connect_tcp(&sess()).await.unwrap();
        assert_eq!(lb.balancer().unwrap().current.as_deref(), Some("a"));
        drop(open);
    }

    /// The plain-UDP retry after a failed Mux.Cool flow is the current member's call.
    #[tokio::test]
    async fn udp_retry_follows_the_current_member() {
        let server = http(Duration::ZERO).await;
        let (a, b) = (fake("a", server), fake("b", server));
        b.retry.store(true, Ordering::SeqCst);
        let members: Vec<Arc<dyn Outbound>> = vec![a.clone(), b.clone()];
        let lb = BalancerOutbound::new(&config(BalancerStrategy::Fallback), members).unwrap();
        lb.connect_tcp(&sess()).await.unwrap();
        assert!(!lb.udp_retry_legacy());
        a.down.store(true, Ordering::SeqCst);
        lb.connect_tcp(&sess()).await.unwrap();
        assert!(lb.udp_retry_legacy(), "b carries the flows now");
    }

    #[tokio::test]
    async fn least_ping_takes_the_fastest_member() {
        let slow = http(Duration::from_millis(300)).await;
        let fast = http(Duration::ZERO).await;
        let members: Vec<Arc<dyn Outbound>> = vec![fake("slow", slow), fake("fast", fast)];
        let lb = BalancerOutbound::new(&config(BalancerStrategy::LeastPing), members).unwrap();
        lb.inner.check_all().await;
        let st = lb.balancer().unwrap();
        assert!(
            st.members
                .iter()
                .all(|m| m.alive == Some(true) && m.delay_ms.is_some()),
            "{st:?}"
        );
        lb.connect_tcp(&sess()).await.unwrap();
        assert_eq!(lb.balancer().unwrap().current.as_deref(), Some("fast"));
    }

    #[tokio::test]
    async fn everything_down_still_tries_and_reports_the_error() {
        let members: Vec<Arc<dyn Outbound>> = vec![
            Arc::new(BlockOutbound::new("x")),
            Arc::new(BlockOutbound::new("y")),
        ];
        let lb = BalancerOutbound::new(&config(BalancerStrategy::Fallback), members).unwrap();
        assert!(lb.connect_tcp(&sess()).await.is_err());
        assert!(lb.connect_tcp(&sess()).await.is_err());
        let st = lb.balancer().unwrap();
        assert!(st.members.iter().all(|m| m.alive == Some(false)));
    }

    #[tokio::test]
    async fn a_member_that_cannot_be_built_is_left_out() {
        use crate::config::Config;
        use crate::dns::{DnsClient, Resolver};
        // A DNS server that never answers: "bad.example" does not resolve.
        let dns = DnsClient::new(vec!["127.0.0.1:9".parse().unwrap()], Arc::default());
        let resolver = Arc::new(Resolver::Upstream(Arc::new(dns)));
        let ctx = crate::outbound::OutboundContext {
            sockets: Arc::default(),
            resolver: resolver.clone(),
            server_resolver: resolver,
            fakeip: None,
        };
        let cfg = Config::from_json(
            r#"{"outbounds":[{"type":"socks","tag":"bad","server":"bad.example","port":1080},
                {"type":"direct","tag":"good"},
                {"type":"balancer","tag":"auto","outbounds":["bad","good"]}]}"#,
        )
        .unwrap();
        let built = crate::outbound::build_outbounds(&cfg.outbounds, &ctx)
            .await
            .unwrap();
        let tags: Vec<&str> = built.iter().map(|o| o.tag()).collect();
        assert_eq!(tags, ["good", "auto"]);
        assert_eq!(built[1].balancer().unwrap().members.len(), 1);
        // Outside a balancer the same failure stops the start.
        let cfg = Config::from_json(
            r#"{"outbounds":[{"type":"socks","tag":"bad","server":"bad.example","port":1080}]}"#,
        )
        .unwrap();
        assert!(
            crate::outbound::build_outbounds(&cfg.outbounds, &ctx)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_checker_stops_with_the_balancer() {
        let members: Vec<Arc<dyn Outbound>> = vec![Arc::new(BlockOutbound::new("x"))];
        let lb = BalancerOutbound::new(&config(BalancerStrategy::Fallback), members).unwrap();
        let weak = Arc::downgrade(&lb.inner);
        drop(lb);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(weak.upgrade().is_none());
    }

    /// A server answering 200 to `/ok`, 500 to `/err` and 204 to anything else.
    async fn http_by_path() -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let line = if req.starts_with("GET /ok ") {
                        "HTTP/1.1 200 OK"
                    } else if req.starts_with("GET /err ") {
                        "HTTP/1.1 500 Oops"
                    } else if req.starts_with("GET /redir ") {
                        "HTTP/1.1 302 Found"
                    } else {
                        "HTTP/1.1 204 No Content"
                    };
                    let _ = s
                        .write_all(format!("{line}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                        .await;
                });
            }
        });
        addr
    }

    async fn check_with(probe: &str, fallback: Option<&str>) -> bool {
        let srv = http_by_path().await;
        let m = fake("m", srv);
        let mut cfg = config(BalancerStrategy::Fallback);
        cfg.probe_url = probe.into();
        cfg.probe_url_fallback = fallback.map(Into::into);
        let lb = BalancerOutbound::new(&cfg, vec![m.clone() as Arc<dyn Outbound>]).unwrap();
        lb.inner.check(m.as_ref()).await.is_ok()
    }

    #[test]
    fn only_2xx_is_alive() {
        assert!(probe_status_ok(204) && probe_status_ok(200));
        assert!(!probe_status_ok(302) && !probe_status_ok(404) && !probe_status_ok(500));
    }

    #[tokio::test]
    async fn probe_accepts_200_and_204_and_uses_the_fallback() {
        assert!(check_with("http://probe.test/ok", None).await, "200");
        assert!(check_with("http://probe.test/generate_204", None).await, "204");
        assert!(!check_with("http://probe.test/err", None).await, "500");
        assert!(!check_with("http://probe.test/redir", None).await, "302");
        // The main address fails, the fallback answers: the member is alive.
        assert!(check_with("http://probe.test/err", Some("http://fb.test/ok")).await);
        // Both fail.
        assert!(!check_with("http://probe.test/err", Some("http://fb.test/err")).await);
        // The main address answers: the fallback is not needed.
        assert!(check_with("http://probe.test/ok", Some("http://fb.test/err")).await);
    }

    #[test]
    fn switch_ratio_is_configurable() {
        let (b, c) = (MS(400), MS(500));
        assert!(!clearly_faster(b, c, 70));
        assert!(clearly_faster(b, c, 90));
    }
}
