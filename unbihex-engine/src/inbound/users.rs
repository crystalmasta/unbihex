//! Live users of the server inbounds (the `server` feature, SPEC §16.4): one table shared
//! by every VLESS inbound, changed while connections run. A panel adds, removes and
//! replaces users, reads per-user traffic as numbered batches of increments, sees who is
//! online from which addresses, and ends a user's connections when it disables the user.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::atomic::AtomicU64;
use crate::config::FLOW_VISION;
use crate::error::{Error, Result};

/// A user as the panel gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserSpec {
    /// Stable name for traffic and online reports (the panel's user id).
    pub key: String,
    /// VLESS UUID.
    pub id: String,
    /// `xtls-rprx-vision` or empty.
    pub flow: String,
    /// Distinct source addresses allowed at once; `None`: no limit.
    pub max_ips: Option<u32>,
    /// Trojan password; `None`: the user cannot use Trojan inbounds.
    pub trojan: Option<String>,
    /// Shadowsocks 2022 user key (32 bytes, base64); `None`: no Shadowsocks inbounds.
    pub ss: Option<String>,
    /// VMess UUID; `None`: no VMess inbounds.
    pub vmess: Option<String>,
}

/// Traffic of one user since the batch before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTraffic {
    /// The user's [`UserSpec::key`].
    pub key: String,
    /// From the client.
    pub up: u64,
    /// To the client.
    pub down: u64,
}

/// Increments since the last batch; `seq` grows by one per batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficBatch {
    /// 1 for the first batch of this table.
    pub seq: u64,
    /// One item per user with traffic, by key.
    pub items: Vec<UserTraffic>,
}

/// A user with open connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserOnline {
    /// The user's [`UserSpec::key`].
    pub key: String,
    /// Open connections.
    pub connections: u32,
    /// Sorted.
    pub ips: Vec<IpAddr>,
}

/// One user in the table. Counters live as long as connections hold the entry, so bytes
/// of a removed user's last moments still reach the next batch.
pub(crate) struct Entry {
    pub(crate) spec: UserSpec,
    pub(crate) uuid: [u8; 16],
    pub(crate) vision: bool,
    /// hex(SHA-224(Trojan password)), as clients send it.
    pub(crate) trojan: Option<[u8; 56]>,
    /// The Shadowsocks 2022 user key.
    pub(crate) ss: Option<[u8; 32]>,
    /// VMess keys of `UserSpec::vmess`.
    pub(crate) vmess: Option<super::vmess::VmessKeys>,
    up: AtomicU64,
    down: AtomicU64,
    /// Cancelled when the user is kicked or removed; connections watch it.
    cancel: Mutex<CancellationToken>,
    conns: Mutex<HashMap<IpAddr, u32>>,
}

impl Entry {
    pub(crate) fn new(spec: UserSpec) -> Result<Entry> {
        let uuid = uuid::Uuid::parse_str(&spec.id).map_err(|_| Error::config(format!("user {}: invalid id", spec.key)))?;
        if !(spec.flow.is_empty() || spec.flow == FLOW_VISION || spec.flow == "xtls-rprx-vision-udp443") {
            return Err(Error::config(format!("user {}: flow {:?}", spec.key, spec.flow)));
        }
        if spec.trojan.as_deref() == Some("") {
            return Err(Error::config(format!("user {}: empty trojan password", spec.key)));
        }
        Ok(Entry {
            vision: !spec.flow.is_empty(),
            trojan: spec.trojan.as_deref().map(crate::outbound::trojan::password_hash),
            vmess: spec
                .vmess
                .as_deref()
                .map(|v| uuid::Uuid::parse_str(v).map(|u| super::vmess::VmessKeys::new(u.as_bytes())))
                .transpose()
                .map_err(|_| Error::config(format!("user {}: invalid vmess id", spec.key)))?,
            ss: spec.ss.as_deref().map(super::ss2022::parse_key).transpose().map_err(|_| Error::config(format!("user {}: shadowsocks key is not 32 bytes of base64", spec.key)))?,
            uuid: *uuid.as_bytes(),
            spec,
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            cancel: Mutex::new(CancellationToken::new()),
            conns: Mutex::new(HashMap::new()),
        })
    }

    /// The token a new connection of this user watches.
    pub(crate) fn token(&self) -> CancellationToken {
        self.cancel.lock().clone()
    }

    /// Ends every open connection; later ones get a fresh token.
    fn kick(&self) {
        let old = std::mem::replace(&mut *self.cancel.lock(), CancellationToken::new());
        old.cancel();
    }

    /// Counts a connection from `ip`; `None` when it would exceed the user's address limit.
    pub(crate) fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut conns = self.conns.lock();
        if !conns.contains_key(&ip) && self.spec.max_ips.is_some_and(|m| conns.len() >= m as usize) {
            return None;
        }
        *conns.entry(ip).or_insert(0) += 1;
        Some(ConnGuard { entry: self.clone(), ip })
    }

    fn take(&self) -> (u64, u64) {
        (self.up.swap(0, Ordering::Relaxed), self.down.swap(0, Ordering::Relaxed))
    }
}

/// An open connection of a user; dropping it ends the count.
pub(crate) struct ConnGuard {
    entry: Arc<Entry>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut conns = self.entry.conns.lock();
        if let Some(n) = conns.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                conns.remove(&self.ip);
            }
        }
    }
}

/// The live user table.
pub struct UserRegistry {
    /// Readers (every handshake) take a snapshot without locking.
    table: ArcSwap<Vec<Arc<Entry>>>,
    /// Users by hex(SHA-224(Trojan password)), stored together with `table`.
    trojan: ArcSwap<HashMap<[u8; 56], Arc<Entry>>>,
    /// Users by the identity of their Shadowsocks 2022 key, stored together with `table`.
    ss: ArcSwap<HashMap<[u8; 16], Arc<Entry>>>,
    /// Serialises writers.
    write: Mutex<()>,
    /// Removed or replaced entries whose last bytes are not yet reported.
    retired: Mutex<Vec<Arc<Entry>>>,
    seq: AtomicU64,
}

impl Default for UserRegistry {
    fn default() -> Self {
        UserRegistry { table: ArcSwap::from_pointee(Vec::new()), trojan: ArcSwap::from_pointee(HashMap::new()), ss: ArcSwap::from_pointee(HashMap::new()), write: Mutex::new(()), retired: Mutex::new(Vec::new()), seq: AtomicU64::new(0) }
    }
}

impl UserRegistry {
    /// An empty table.
    pub fn new() -> UserRegistry {
        UserRegistry::default()
    }

    pub(crate) fn snapshot(&self) -> Arc<Vec<Arc<Entry>>> {
        self.table.load_full()
    }

    /// The user whose Shadowsocks 2022 key has this identity.
    pub(crate) fn ss_user(&self, id: &[u8; 16]) -> Option<Arc<Entry>> {
        self.ss.load().get(id).cloned()
    }

    /// The user whose Trojan password hashes to `hash`: one map lookup, however many users.
    pub(crate) fn trojan_user(&self, hash: &[u8; 56]) -> Option<Arc<Entry>> {
        self.trojan.load().get(hash).cloned()
    }

    /// Makes `specs` the whole table. Users whose spec did not change keep their
    /// connections and counters; changed and missing ones are kicked. Nothing changes on
    /// an error (a bad id or flow, a key or id given twice).
    pub fn replace(&self, specs: &[UserSpec]) -> Result<()> {
        let _w = self.write.lock();
        self.replace_locked(specs)
    }

    /// [`UserRegistry::replace`] with the writer lock held.
    fn replace_locked(&self, specs: &[UserSpec]) -> Result<()> {
        let old = self.table.load_full();
        let by_key: HashMap<&str, &Arc<Entry>> = old.iter().map(|e| (e.spec.key.as_str(), e)).collect();
        let mut next = Vec::with_capacity(specs.len());
        let (mut keys, mut ids, mut trojans, mut sss, mut vmess) = (HashMap::new(), HashMap::new(), HashMap::new(), HashMap::new(), HashMap::new());
        for spec in specs {
            let entry = match by_key.get(spec.key.as_str()) {
                Some(e) if e.spec == *spec => (*e).clone(),
                _ => Arc::new(Entry::new(spec.clone())?),
            };
            if keys.insert(spec.key.clone(), ()).is_some() {
                return Err(Error::config(format!("user {}: given twice", spec.key)));
            }
            if ids.insert(entry.uuid, ()).is_some() {
                return Err(Error::config(format!("user {}: id used by another user", spec.key)));
            }
            if let Some(h) = entry.trojan
                && trojans.insert(h, ()).is_some()
            {
                return Err(Error::config(format!("user {}: trojan password used by another user", spec.key)));
            }
            if let Some(k) = entry.ss
                && sss.insert(super::ss2022::user_id(&k), ()).is_some()
            {
                return Err(Error::config(format!("user {}: shadowsocks key used by another user", spec.key)));
            }
            if let Some(v) = &entry.vmess
                && vmess.insert(v.cmd, ()).is_some()
            {
                return Err(Error::config(format!("user {}: vmess id used by another user", spec.key)));
            }
            next.push(entry);
        }
        let kept: std::collections::HashSet<*const Entry> = next.iter().map(Arc::as_ptr).collect();
        let mut retired = self.retired.lock();
        for e in old.iter() {
            if !kept.contains(&Arc::as_ptr(e)) {
                e.kick();
                retired.push(e.clone());
            }
        }
        let index: HashMap<[u8; 56], Arc<Entry>> = next.iter().filter_map(|e| e.trojan.map(|h| (h, e.clone()))).collect();
        let ss: HashMap<[u8; 16], Arc<Entry>> = next.iter().filter_map(|e| e.ss.map(|k| (super::ss2022::user_id(&k), e.clone()))).collect();
        self.table.store(Arc::new(next));
        self.trojan.store(Arc::new(index));
        self.ss.store(Arc::new(ss));
        Ok(())
    }

    /// Adds a user or replaces the one with the same key.
    pub fn upsert(&self, spec: UserSpec) -> Result<()> {
        let _w = self.write.lock();
        let mut specs: Vec<UserSpec> = self.table.load().iter().filter(|e| e.spec.key != spec.key).map(|e| e.spec.clone()).collect();
        specs.push(spec);
        self.replace_locked(&specs)
    }

    /// Removes a user and ends its connections; false for an unknown key.
    pub fn remove(&self, key: &str) -> bool {
        let _w = self.write.lock();
        let table = self.table.load_full();
        let specs: Vec<UserSpec> = table.iter().filter(|e| e.spec.key != key).map(|e| e.spec.clone()).collect();
        // The remaining specs were valid together already.
        specs.len() != table.len() && self.replace_locked(&specs).is_ok()
    }

    /// Ends a user's open connections; it may connect again. False for an unknown key.
    pub fn kick(&self, key: &str) -> bool {
        match self.table.load().iter().find(|e| e.spec.key == key) {
            Some(e) => {
                e.kick();
                true
            }
            None => false,
        }
    }

    /// Every user as it was given.
    pub fn specs(&self) -> Vec<UserSpec> {
        self.table.load().iter().map(|e| e.spec.clone()).collect()
    }

    /// Traffic since the last batch, users without traffic left out.
    pub fn take_traffic(&self) -> TrafficBatch {
        let mut sums: HashMap<String, (u64, u64)> = HashMap::new();
        let mut add = |e: &Entry| {
            let (up, down) = e.take();
            if up > 0 || down > 0 {
                let s = sums.entry(e.spec.key.clone()).or_default();
                s.0 += up;
                s.1 += down;
            }
        };
        for e in self.table.load().iter() {
            add(e);
        }
        let mut retired = self.retired.lock();
        for e in retired.iter() {
            add(e);
        }
        // Entries nobody holds any more cannot count anything again.
        retired.retain(|e| Arc::strong_count(e) > 1);
        let mut items: Vec<UserTraffic> = sums.into_iter().map(|(key, (up, down))| UserTraffic { key, up, down }).collect();
        items.sort_by(|a, b| a.key.cmp(&b.key));
        TrafficBatch { seq: self.seq.fetch_add(1, Ordering::Relaxed) + 1, items }
    }

    /// Users with open connections.
    pub fn online(&self) -> Vec<UserOnline> {
        let mut out: Vec<UserOnline> = self
            .table
            .load()
            .iter()
            .filter_map(|e| {
                let conns = e.conns.lock();
                if conns.is_empty() {
                    return None;
                }
                let mut ips: Vec<IpAddr> = conns.keys().copied().collect();
                ips.sort();
                Some(UserOnline { key: e.spec.key.clone(), connections: conns.values().sum(), ips })
            })
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }
}

/// A stream that adds what passes to its user's counters: reads are uplink, writes downlink.
pub(crate) struct Counted<S> {
    inner: S,
    entry: Arc<Entry>,
}

impl<S> Counted<S> {
    pub(crate) fn new(inner: S, entry: Arc<Entry>) -> Self {
        Counted { inner, entry }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = (buf.filled().len() - before) as u64;
        if n > 0 {
            self.entry.up.fetch_add(n, Ordering::Relaxed);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &r {
            self.entry.down.fetch_add(*n as u64, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const A: &str = "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6";
    const B: &str = "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9";

    fn spec(key: &str, id: &str) -> UserSpec {
        UserSpec { key: key.into(), id: id.into(), flow: String::new(), max_ips: None, trojan: None, ss: None, vmess: None }
    }

    fn entry(r: &UserRegistry, key: &str) -> Arc<Entry> {
        r.snapshot().iter().find(|e| e.spec.key == key).unwrap().clone()
    }

    #[test]
    fn users_change_while_unchanged_ones_keep_their_connections() {
        let r = UserRegistry::new();
        r.replace(&[spec("1", A), spec("2", B)]).unwrap();
        let a = entry(&r, "1");
        let tok = a.token();
        r.upsert(UserSpec { flow: FLOW_VISION.into(), ..spec("2", B) }).unwrap();
        assert!(!tok.is_cancelled(), "user 1 untouched");
        assert!(Arc::ptr_eq(&a, &entry(&r, "1")));
        assert!(entry(&r, "2").vision);
        assert!(r.remove("1"));
        assert!(tok.is_cancelled(), "removal ends the connections");
        assert!(!r.remove("1"));
        assert_eq!(r.specs().len(), 1);
    }

    #[test]
    fn bad_tables_change_nothing() {
        let r = UserRegistry::new();
        r.replace(&[spec("1", A)]).unwrap();
        assert!(r.replace(&[spec("1", A), spec("1", B)]).is_err(), "key twice");
        assert!(r.replace(&[spec("1", A), spec("2", A)]).is_err(), "id twice");
        assert!(r.replace(&[spec("3", "not-a-uuid")]).is_err());
        assert!(r.upsert(UserSpec { flow: "xtls-rprx-direct".into(), ..spec("4", B) }).is_err());
        assert_eq!(r.specs(), vec![spec("1", A)]);
    }

    #[test]
    fn big_tables_change_quickly() {
        let r = UserRegistry::new();
        let specs: Vec<UserSpec> = (0..20_000u32).map(|i| spec(&i.to_string(), &uuid::Uuid::from_u128(u128::from(i) + 1).to_string())).collect();
        let t = std::time::Instant::now();
        r.replace(&specs).unwrap();
        r.replace(&specs).unwrap();
        assert!(t.elapsed() < std::time::Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(r.specs().len(), 20_000);
    }

    #[test]
    fn kicked_users_may_come_back() {
        let r = UserRegistry::new();
        r.replace(&[spec("1", A)]).unwrap();
        let first = entry(&r, "1").token();
        assert!(r.kick("1"));
        assert!(first.is_cancelled());
        assert!(!entry(&r, "1").token().is_cancelled());
        assert!(!r.kick("2"));
    }

    #[test]
    fn address_limits_count_distinct_sources() {
        let r = UserRegistry::new();
        r.replace(&[UserSpec { max_ips: Some(1), ..spec("1", A) }]).unwrap();
        let e = entry(&r, "1");
        let (x, y): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let g1 = e.enter(x).unwrap();
        let g2 = e.enter(x).unwrap();
        assert!(e.enter(y).is_none(), "a second address is over the limit");
        assert_eq!(r.online(), vec![UserOnline { key: "1".into(), connections: 2, ips: vec![x] }]);
        drop((g1, g2));
        assert!(r.online().is_empty());
        assert!(e.enter(y).is_some(), "free again once x left");
    }

    #[tokio::test]
    async fn traffic_comes_in_numbered_batches_even_after_removal() {
        let r = UserRegistry::new();
        r.replace(&[spec("1", A), spec("2", B)]).unwrap();
        let (client, server) = tokio::io::duplex(1024);
        let mut counted = Counted::new(server, entry(&r, "1"));
        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        counted.read_exact(&mut buf).await.unwrap();
        counted.write_all(b"0123456789").await.unwrap();

        let b1 = r.take_traffic();
        assert_eq!(b1, TrafficBatch { seq: 1, items: vec![UserTraffic { key: "1".into(), up: 5, down: 10 }] });
        assert_eq!(r.take_traffic(), TrafficBatch { seq: 2, items: vec![] });

        r.remove("1");
        counted.write_all(b"xyz").await.unwrap();
        assert_eq!(r.take_traffic().items, vec![UserTraffic { key: "1".into(), up: 0, down: 3 }], "late bytes of a removed user");
        drop(counted);
        r.take_traffic();
        assert!(r.retired.lock().is_empty(), "nobody holds the removed entry any more");
    }
}
