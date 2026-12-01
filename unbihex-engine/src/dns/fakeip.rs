//! Fake-IP pool (SPEC §8.1): stable domain ↔ IPv4 mapping with LRU eviction.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use lru::LruCache;
use parking_lot::Mutex;

const MAX_ENTRIES: usize = 65_536;
/// Addresses skipped at each end of the range.
const RESERVED: u32 = 2;
/// An address is recycled only after it has been unused this long. Apps and OS
/// caches may keep a fake IP well past its TTL; recycling it sooner would send their
/// next connection to whatever name took it over (a page that floods the pool with
/// its own names could pick the victims).
pub const DEFAULT_QUARANTINE: Duration = Duration::from_secs(300);

struct Inner {
    by_domain: LruCache<String, u32>,
    /// Domain and last use of every allocated offset.
    by_offset: HashMap<u32, (String, Instant)>,
    next: u32,
}

/// One mapping of the pool, for carrying it over to another run (SPEC §8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeIpEntry {
    /// The name the address was given for.
    pub domain: String,
    /// The fake address.
    pub ip: Ipv4Addr,
    /// Seconds since the address was last used.
    pub idle_secs: u64,
}

/// Longest domain name an imported entry may have.
const MAX_DOMAIN: usize = 253;

/// Hands out stable fake IPv4 addresses for domains.
pub struct FakeIpPool {
    net: Ipv4Net,
    base: u32,
    capacity: u32,
    quarantine: Duration,
    inner: Mutex<Inner>,
}

impl FakeIpPool {
    /// Creates a pool over `net`.
    pub fn new(net: Ipv4Net) -> FakeIpPool {
        let size = 1u64 << (32 - net.prefix_len());
        let usable = size.saturating_sub(2 * RESERVED as u64);
        let capacity = usable.min(MAX_ENTRIES as u64).max(1) as u32;
        FakeIpPool {
            net,
            base: u32::from(net.network()) + RESERVED,
            capacity,
            quarantine: DEFAULT_QUARANTINE,
            inner: Mutex::new(Inner {
                by_domain: LruCache::new(
                    NonZeroUsize::new(capacity as usize).unwrap_or(NonZeroUsize::MIN),
                ),
                by_offset: HashMap::new(),
                next: 0,
            }),
        }
    }

    /// Overrides how long an address must be unused before it is recycled.
    pub fn with_quarantine(mut self, quarantine: Duration) -> FakeIpPool {
        self.quarantine = quarantine;
        self
    }

    /// The range the pool hands addresses from.
    pub fn net(&self) -> Ipv4Net {
        self.net
    }

    /// Whether `ip` belongs to the pool.
    pub fn is_fake(&self, ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if self.net.contains(&v4))
    }

    /// Returns the fake address for `domain`, allocating (or recycling the least
    /// recently used one) if needed. None when every address was used too recently
    /// to be recycled.
    pub fn alloc(&self, domain: &str) -> Option<Ipv4Addr> {
        let mut g = self.inner.lock();
        let now = Instant::now();
        if let Some(off) = g.by_domain.get(domain).copied() {
            if let Some(e) = g.by_offset.get_mut(&off) {
                e.1 = now;
            }
            return Some(Ipv4Addr::from(self.base + off));
        }
        // Offsets taken by an import are skipped.
        while g.next < self.capacity && g.by_offset.contains_key(&g.next) {
            g.next += 1;
        }
        let off = if g.next < self.capacity {
            g.next += 1;
            g.next - 1
        } else {
            let (_, off) = g.by_domain.peek_lru()?;
            let off = *off;
            let last_use = g.by_offset.get(&off).map(|e| e.1)?;
            if now.duration_since(last_use) < self.quarantine {
                return None;
            }
            if let Some((old, _)) = g.by_domain.pop_lru() {
                tracing::trace!("fake-ip: recycled address of {old}");
            }
            off
        };
        g.by_domain.put(domain.to_string(), off);
        g.by_offset.insert(off, (domain.to_string(), now));
        Some(Ipv4Addr::from(self.base + off))
    }

    /// The whole table, least recently used first.
    pub fn export(&self) -> Vec<FakeIpEntry> {
        let g = self.inner.lock();
        let now = Instant::now();
        let mut out: Vec<FakeIpEntry> = g
            .by_offset
            .iter()
            .map(|(off, (domain, used))| FakeIpEntry {
                domain: domain.clone(),
                ip: Ipv4Addr::from(self.base + off),
                idle_secs: now.saturating_duration_since(*used).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| b.idle_secs.cmp(&a.idle_secs).then(a.ip.cmp(&b.ip)));
        out
    }

    /// Takes over mappings of an earlier run: apps may still hold their fake
    /// addresses. Entries outside the pool's range or not valid names are
    /// dropped, as are those colliding with a mapping that already exists, and
    /// at most the pool's capacity is read. Returns how many were taken.
    pub fn import(&self, entries: &[FakeIpEntry]) -> usize {
        let mut g = self.inner.lock();
        let now = Instant::now();
        let mut order: Vec<&FakeIpEntry> = entries.iter().take(self.capacity as usize).collect();
        order.sort_by_key(|a| std::cmp::Reverse(a.idle_secs));
        let mut taken = 0;
        for e in order {
            let Some(off) = u32::from(e.ip).checked_sub(self.base) else {
                continue;
            };
            if off >= self.capacity
                || !self.net.contains(&e.ip)
                || !valid_domain(&e.domain)
                || g.by_offset.contains_key(&off)
                || g.by_domain.contains(&e.domain)
            {
                continue;
            }
            let used = now
                .checked_sub(Duration::from_secs(e.idle_secs))
                .unwrap_or(now);
            g.by_domain.put(e.domain.clone(), off);
            g.by_offset.insert(off, (e.domain.clone(), used));
            taken += 1;
        }
        taken
    }

    /// The domain behind a fake address, if still mapped.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else { return None };
        let off = u32::from(v4).checked_sub(self.base)?;
        let mut g = self.inner.lock();
        let entry = g.by_offset.get_mut(&off)?;
        entry.1 = Instant::now();
        let domain = entry.0.clone();
        g.by_domain.promote(&domain);
        Some(domain)
    }
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= MAX_DOMAIN && d.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_reversible() {
        let p = FakeIpPool::new("198.18.0.0/15".parse().unwrap());
        let a = p.alloc("a.com").unwrap();
        assert_eq!(a, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(p.alloc("a.com"), Some(a));
        let b = p.alloc("b.com").unwrap();
        assert_ne!(a, b);
        assert_eq!(p.lookup(IpAddr::V4(b)).as_deref(), Some("b.com"));
        assert!(p.is_fake(IpAddr::V4(a)));
        assert!(!p.is_fake("8.8.8.8".parse().unwrap()));
        assert_eq!(p.lookup("198.18.0.1".parse().unwrap()), None);
        assert_eq!(p.lookup("198.19.255.255".parse().unwrap()), None);
    }

    #[test]
    fn evicts_least_recently_used() {
        // /29 = 8 addresses, 4 usable after reserving 2 at each end.
        let p = FakeIpPool::new("10.0.0.0/29".parse().unwrap()).with_quarantine(Duration::ZERO);
        let ips: Vec<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|d| p.alloc(d).unwrap())
            .collect();
        assert!(
            ips.iter()
                .all(|ip| u32::from(*ip) <= u32::from(Ipv4Addr::new(10, 0, 0, 5)))
        );
        p.lookup(IpAddr::V4(ips[0])); // touch "a"
        let e = p.alloc("e").unwrap();
        assert_eq!(e, ips[1], "b was the least recently used");
        assert_eq!(p.lookup(IpAddr::V4(e)).as_deref(), Some("e"));
        assert_eq!(p.alloc("a"), Some(ips[0]));
    }

    #[test]
    fn recently_used_addresses_are_not_recycled() {
        let p = FakeIpPool::new("10.0.0.0/29".parse().unwrap());
        let ips: Vec<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|d| p.alloc(d).unwrap())
            .collect();
        // A flood of new names cannot take over addresses clients may still hold.
        assert_eq!(p.alloc("attacker.example"), None);
        for (ip, d) in ips.iter().zip(["a", "b", "c", "d"]) {
            assert_eq!(p.lookup(IpAddr::V4(*ip)).as_deref(), Some(d));
        }
    }

    #[test]
    fn export_import_keeps_old_addresses() {
        let net: Ipv4Net = "198.18.0.0/15".parse().unwrap();
        let old = FakeIpPool::new(net);
        let a = old.alloc("a.com").unwrap();
        let b = old.alloc("b.com").unwrap();
        let table = old.export();
        let new = FakeIpPool::new(net);
        assert_eq!(new.import(&table), 2);
        assert_eq!(new.lookup(IpAddr::V4(a)).as_deref(), Some("a.com"));
        assert_eq!(new.lookup(IpAddr::V4(b)).as_deref(), Some("b.com"));
        assert_eq!(new.alloc("a.com"), Some(a));
        // A new name does not take an imported address.
        let c = new.alloc("c.com").unwrap();
        assert!(c != a && c != b);
    }

    #[test]
    fn import_drops_junk() {
        let p = FakeIpPool::new("198.18.0.0/24".parse().unwrap());
        let e = |d: &str, ip: [u8; 4]| FakeIpEntry {
            domain: d.into(),
            ip: Ipv4Addr::from(ip),
            idle_secs: 5,
        };
        let table = [
            e("outside.com", [10, 0, 0, 5]),
            e("reserved.com", [198, 18, 0, 0]),
            e("last.com", [198, 18, 0, 255]),
            e("", [198, 18, 0, 10]),
            e("bad name", [198, 18, 0, 11]),
            e("ok.com", [198, 18, 0, 12]),
            e("dup.com", [198, 18, 0, 12]),
            e("ok.com", [198, 18, 0, 13]),
        ];
        assert_eq!(p.import(&table), 1);
        assert_eq!(
            p.lookup(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 12)))
                .as_deref(),
            Some("ok.com")
        );
        assert_eq!(p.import(&[]), 0);
    }

    #[test]
    fn import_is_bounded_by_the_pool() {
        let p = FakeIpPool::new("198.18.0.0/29".parse().unwrap());
        // 8 addresses, 2 reserved at each end: 4 usable.
        let table: Vec<FakeIpEntry> = (0..100u32)
            .map(|i| FakeIpEntry {
                domain: format!("d{i}.com"),
                ip: Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + i % 8),
                idle_secs: 0,
            })
            .collect();
        assert!(p.import(&table) <= 4);
        assert!(p.export().len() <= 4);
    }
}
