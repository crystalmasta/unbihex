//! The fake-IP table across a restart of the engine (SPEC §8.1).
//!
//! Apps cache the fake addresses they were given, so a new run must know them.
//! The file holds domains the user visited: it lives in the profile only, is
//! removed as soon as it has been read, and nothing of it is logged.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use unbihex_engine::Instance;
use unbihex_engine::dns::fakeip::FakeIpEntry;

/// File name in the profile directory.
pub const FILE: &str = "fakeip.json";
/// A table older than this is not restored. Apps keep a fake IP in their own cache
/// for an hour and more whatever the TTL (WhatsApp, Yandex in the 0.2.14 journals,
/// 30–70 minutes after the VPN was off), so a day.
pub const MAX_AGE_SECS: u64 = 24 * 60 * 60;
/// Larger files are junk.
const MAX_FILE: u64 = 16 << 20;

#[derive(Serialize, Deserialize)]
struct Saved {
    range: String,
    saved_at: u64,
    entries: Vec<Item>,
}

#[derive(Serialize, Deserialize)]
struct Item {
    domain: String,
    ip: std::net::Ipv4Addr,
    idle_secs: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Writes the table (atomically); an empty one removes the file.
pub fn save(dir: &Path, range: Ipv4Net, entries: &[FakeIpEntry], now: u64) -> std::io::Result<()> {
    use std::io::Write;

    let path = dir.join(FILE);
    if entries.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    let data = Saved {
        range: range.to_string(),
        saved_at: now,
        entries: entries
            .iter()
            .map(|e| Item {
                domain: e.domain.clone(),
                ip: e.ip,
                idle_secs: e.idle_secs,
            })
            .collect(),
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let mut w = std::io::BufWriter::new(tmp.as_file_mut());
    serde_json::to_writer(&mut w, &data)?;
    w.flush()?;
    drop(w);
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| e.error)?;
    Ok(())
}

/// Reads the saved table and removes the file, whatever it held. Empty when it
/// is missing, damaged, older than [`MAX_AGE_SECS`] or for another range.
pub fn take(dir: &Path, range: Ipv4Net, now: u64) -> Vec<FakeIpEntry> {
    let path = dir.join(FILE);
    let big = std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_FILE);
    let bytes = if big { None } else { std::fs::read(&path).ok() };
    let _ = std::fs::remove_file(&path);
    let Some(saved) = bytes.and_then(|b| serde_json::from_slice::<Saved>(&b).ok()) else {
        return Vec::new();
    };
    let age = now.saturating_sub(saved.saved_at);
    if saved.saved_at > now.saturating_add(60)
        || age > MAX_AGE_SECS
        || saved.range.parse::<Ipv4Net>().ok() != Some(range)
    {
        return Vec::new();
    }
    saved
        .entries
        .into_iter()
        .map(|i| FakeIpEntry {
            domain: i.domain,
            ip: i.ip,
            idle_secs: i.idle_secs.saturating_add(age),
        })
        .collect()
}

/// On stop: keeps the engine's table for the next start. Failures are not
/// worth stopping for.
pub fn save_from(dir: &Path, instance: &Instance) {
    if let Some(range) = instance.fakeip_range() {
        let _ = save(dir, range, &instance.export_fakeip(), unix_now());
    }
}

/// On start: loads the table kept by [`save_from`] into the new engine.
pub fn restore_into(dir: &Path, instance: &Instance) {
    if let Some(range) = instance.fakeip_range() {
        let entries = take(dir, range, unix_now());
        if !entries.is_empty() {
            instance.import_fakeip(&entries);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn net() -> Ipv4Net {
        "198.18.0.0/15".parse().unwrap()
    }

    fn entry(d: &str, last: u8) -> FakeIpEntry {
        FakeIpEntry {
            domain: d.into(),
            ip: Ipv4Addr::new(198, 18, 0, last),
            idle_secs: 3,
        }
    }

    #[test]
    fn saved_on_stop_restored_on_start_then_removed() {
        let dir = tempfile::tempdir().unwrap();
        save(
            dir.path(),
            net(),
            &[entry("a.com", 2), entry("b.com", 3)],
            1000,
        )
        .unwrap();
        assert!(dir.path().join(FILE).exists());
        let got = take(dir.path(), net(), 1100);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].domain, "a.com");
        assert_eq!(
            got[0].idle_secs, 103,
            "idle time keeps running while stopped"
        );
        assert!(!dir.path().join(FILE).exists());
        assert!(take(dir.path(), net(), 1100).is_empty());
    }

    #[test]
    fn an_old_file_is_ignored_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), net(), &[entry("a.com", 2)], 1000).unwrap();
        assert!(take(dir.path(), net(), 1000 + MAX_AGE_SECS + 1).is_empty());
        assert!(!dir.path().join(FILE).exists());
        save(dir.path(), net(), &[entry("a.com", 2)], 1000).unwrap();
        assert_eq!(take(dir.path(), net(), 1000 + MAX_AGE_SECS).len(), 1);
    }

    #[test]
    fn another_range_or_junk_is_ignored_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), net(), &[entry("a.com", 2)], 1000).unwrap();
        let other: Ipv4Net = "198.19.0.0/16".parse().unwrap();
        assert!(take(dir.path(), other, 1001).is_empty());
        assert!(!dir.path().join(FILE).exists());
        std::fs::write(dir.path().join(FILE), b"{not json").unwrap();
        assert!(take(dir.path(), net(), 1001).is_empty());
        assert!(!dir.path().join(FILE).exists());
        // A file from the future is not trusted either.
        save(dir.path(), net(), &[entry("a.com", 2)], 9000).unwrap();
        assert!(take(dir.path(), net(), 1000).is_empty());
    }

    #[test]
    fn an_empty_table_leaves_no_file() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), net(), &[entry("a.com", 2)], 1000).unwrap();
        save(dir.path(), net(), &[], 1001).unwrap();
        assert!(!dir.path().join(FILE).exists());
    }
}
