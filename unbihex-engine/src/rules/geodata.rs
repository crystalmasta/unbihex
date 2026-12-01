//! `geosite.dat` / `geoip.dat` (v2fly/Xray protobuf format).
//!
//! The files hold many categories, but a config uses a few. Entries are streamed:
//! each top-level entry is read, its code checked, and only requested categories are
//! decoded. Domains end up in a compact [`DomainSet`], addresses in an [`IpSet`].
//!
//! ```text
//! GeoSiteList { repeated GeoSite entry = 1 }
//! GeoSite     { string country_code = 1; repeated Domain domain = 2 }
//! Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3 }
//!             Type: 0 keyword, 1 regex, 2 domain (with subdomains), 3 full
//! Attribute   { string key = 1; ... }
//! GeoIPList   { repeated GeoIP entry = 1 }
//! GeoIP       { string country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3 }
//! CIDR        { bytes ip = 1; uint32 prefix = 2 }
//! ```

use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ipnet::IpNet;
use regex_lite::Regex;

use super::ipset::IpSet;
use super::succinct::{DomainSet, read_uvarint};
use crate::error::{Error, Result};

/// Domains of the requested geosite categories.
#[derive(Debug, Default)]
pub struct SiteList {
    /// Exact and suffix domains.
    pub domains: Option<DomainSet>,
    /// Substrings.
    pub keywords: Vec<String>,
    /// Regular expressions.
    pub regexes: Vec<Regex>,
}

impl SiteList {
    /// Whether `domain` matches.
    pub fn matches(&self, domain: &str) -> bool {
        self.domains.as_ref().is_some_and(|d| d.matches(domain))
            || self.keywords.iter().any(|k| domain.contains(k.as_str()))
            || self.regexes.iter().any(|r| r.is_match(domain))
    }
}

/// Addresses of the requested geoip codes.
#[derive(Debug, Default)]
pub struct IpList {
    /// Matching ranges.
    pub set: IpSet,
    /// Ranges whose complement matches (`reverse_match`).
    pub reversed: Vec<IpSet>,
}

impl IpList {
    /// Whether `ip` matches.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.set.contains(ip) || self.reversed.iter().any(|s| !s.contains(ip))
    }
}

/// A protobuf field: (number, wire type).
fn read_key<R: Read>(r: &mut R) -> Result<Option<(u64, u8)>> {
    let mut first = [0u8; 1];
    if r.read(&mut first)? == 0 {
        return Ok(None);
    }
    let mut v = u64::from(first[0] & 0x7f);
    if first[0] & 0x80 != 0 {
        let rest = read_uvarint(r)?;
        v |= rest << 7;
    }
    Ok(Some((v >> 3, (v & 7) as u8)))
}

const MAX_ENTRY: u64 = 256 << 20;

#[cfg(test)]
fn read_len_delimited<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let n = read_uvarint(r)?;
    if n > MAX_ENTRY {
        return Err(Error::config("geodata: entry too large"));
    }
    let mut v = vec![0u8; n as usize];
    r.read_exact(&mut v)?;
    Ok(v)
}

fn skip<R: Read>(r: &mut R, wire: u8) -> Result<()> {
    match wire {
        0 => {
            read_uvarint(r)?;
        }
        1 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
        }
        2 => {
            let n = read_uvarint(r)?;
            std::io::copy(&mut r.take(n), &mut std::io::sink())?;
        }
        5 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
        }
        _ => return Err(Error::config("geodata: bad protobuf wire type")),
    }
    Ok(())
}

/// Iterates the fields of one message held in memory.
fn fields(mut msg: &[u8]) -> impl Iterator<Item = Result<(u64, Field<'_>)>> {
    std::iter::from_fn(move || {
        if msg.is_empty() {
            return None;
        }
        let res = (|| {
            let (num, wire) =
                read_key(&mut msg)?.ok_or_else(|| Error::config("geodata: truncated"))?;
            let f = match wire {
                0 => Field::Varint(read_uvarint(&mut msg)?),
                2 => {
                    let n = read_uvarint(&mut msg)? as usize;
                    if n > msg.len() {
                        return Err(Error::config("geodata: truncated field"));
                    }
                    let (a, b) = msg.split_at(n);
                    msg = b;
                    Field::Bytes(a)
                }
                w => {
                    skip(&mut msg, w)?;
                    Field::Other
                }
            };
            Ok((num, f))
        })();
        if res.is_err() {
            msg = &[];
        }
        Some(res)
    })
}

enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Other,
}

/// Codes (lowercase) of all entries in a geosite/geoip file.
pub fn list_codes(path: &Path) -> Result<Vec<String>> {
    let mut codes = Vec::new();
    scan_open(path, None, false, |code, _| {
        codes.push(code);
        Ok(())
    })?;
    Ok(codes)
}

/// Calls `f(code, entry)` for every top-level entry whose code is wanted.
fn scan<F: FnMut(String, &[u8]) -> Result<()>>(
    path: &Path,
    wanted: &HashSet<String>,
    f: F,
) -> Result<()> {
    scan_filtered(path, Some(wanted), f)
}

/// Longest accepted `country_code`; anything bigger is garbage.
const MAX_CODE: u64 = 4096;

fn scan_filtered<F: FnMut(String, &[u8]) -> Result<()>>(
    path: &Path,
    wanted: Option<&HashSet<String>>,
    f: F,
) -> Result<()> {
    scan_open(path, wanted, true, f)
}

/// `bodies: false` never reads entry bodies: `f` gets an empty slice.
fn scan_open<F: FnMut(String, &[u8]) -> Result<()>>(
    path: &Path,
    wanted: Option<&HashSet<String>>,
    bodies: bool,
    f: F,
) -> Result<()> {
    let file =
        std::fs::File::open(path).map_err(|e| Error::config(format!("{}: {e}", path.display())))?;
    let len = file.metadata()?.len();
    scan_stream(
        BufReader::with_capacity(64 * 1024, file),
        len,
        wanted,
        bodies,
        f,
    )
}

/// Streaming scan: only `country_code` of each top-level entry is read; the body
/// is read into memory (once) only when the category is wanted, everything else
/// is skipped by seeking, so peak memory is one wanted entry, not the largest one.
fn scan_stream<R: Read + Seek, F: FnMut(String, &[u8]) -> Result<()>>(
    mut r: R,
    total: u64,
    wanted: Option<&HashSet<String>>,
    bodies: bool,
    mut f: F,
) -> Result<()> {
    let trunc = || Error::config("geodata: truncated");
    while let Some((num, wire)) = read_key(&mut r)? {
        if num != 1 || wire != 2 {
            skip_seek(&mut r, wire, total)?;
            continue;
        }
        let n = read_uvarint(&mut r)?;
        if n > MAX_ENTRY {
            return Err(Error::config("geodata: entry too large"));
        }
        let start = r.stream_position()?;
        let end = start
            .checked_add(n)
            .filter(|&e| e <= total)
            .ok_or_else(trunc)?;
        let mut code: Option<String> = None;
        let mut pos = start;
        while pos < end && code.is_none() {
            let (fnum, fwire) = read_key(&mut r)?.ok_or_else(trunc)?;
            if fnum == 1 && fwire == 2 {
                let m = read_uvarint(&mut r)?;
                let here = r.stream_position()?;
                if m > MAX_CODE || here + m > end {
                    return Err(Error::config("geodata: bad country_code"));
                }
                let mut b = vec![0u8; m as usize];
                r.read_exact(&mut b)?;
                code = Some(String::from_utf8_lossy(&b).to_ascii_lowercase());
            } else {
                skip_seek(&mut r, fwire, total)?;
            }
            pos = r.stream_position()?;
        }
        if pos > end {
            return Err(trunc());
        }
        match code {
            Some(code) if wanted.is_none_or(|w| w.contains(&code)) => {
                if !bodies {
                    r.seek(SeekFrom::Start(end))?;
                    f(code, &[])?;
                    continue;
                }
                r.seek(SeekFrom::Start(start))?;
                let mut entry = vec![0u8; n as usize];
                r.read_exact(&mut entry)?;
                f(code, &entry)?;
            }
            _ => {
                r.seek(SeekFrom::Start(end))?;
            }
        }
    }
    Ok(())
}

/// Like [`skip`], but jumps over length-delimited bodies without reading them
/// and fails when the body runs past the end of the file.
fn skip_seek<R: Read + Seek>(r: &mut R, wire: u8, total: u64) -> Result<()> {
    if wire != 2 {
        return skip(r, wire);
    }
    let n = read_uvarint(r)?;
    let here = r.stream_position()?;
    let to = here.checked_add(n).filter(|&e| e <= total);
    let Some(to) = to else {
        return Err(Error::config("geodata: truncated field"));
    };
    r.seek(SeekFrom::Start(to))?;
    Ok(())
}

/// `"category"` or `"category@attribute"`.
fn split_attr(name: &str) -> (String, Option<String>) {
    let name = name.trim().to_ascii_lowercase();
    match name.split_once('@') {
        Some((c, a)) => (c.to_string(), Some(a.to_string())),
        None => (name, None),
    }
}

/// Loads the given geosite categories (case-insensitive, `name@attr` supported).
pub fn load_geosite(path: &Path, names: &[String]) -> Result<SiteList> {
    let wanted_attrs: Vec<(String, Option<String>)> = names.iter().map(|n| split_attr(n)).collect();
    let wanted: HashSet<String> = wanted_attrs.iter().map(|(c, _)| c.clone()).collect();
    let mut exact = Vec::new();
    let mut suffix = Vec::new();
    let mut keywords = Vec::new();
    let mut regex_src = Vec::new();
    let mut found = HashSet::new();
    scan(path, &wanted, |code, entry| {
        found.insert(code.clone());
        let attrs: Vec<&Option<String>> = wanted_attrs
            .iter()
            .filter(|(c, _)| *c == code)
            .map(|(_, a)| a)
            .collect();
        for field in fields(entry) {
            let (2, Field::Bytes(domain)) = field? else {
                continue;
            };
            let mut kind = 0u64;
            let mut value = String::new();
            let mut domain_attrs: Vec<String> = Vec::new();
            for f in fields(domain) {
                match f? {
                    (1, Field::Varint(v)) => kind = v,
                    (2, Field::Bytes(b)) => value = String::from_utf8_lossy(b).into_owned(),
                    (3, Field::Bytes(a)) => {
                        for af in fields(a) {
                            if let (1, Field::Bytes(k)) = af? {
                                domain_attrs.push(String::from_utf8_lossy(k).to_ascii_lowercase());
                            }
                        }
                    }
                    _ => {}
                }
            }
            let wanted_here = attrs.iter().any(|a| match a {
                None => true,
                Some(a) => domain_attrs.contains(a),
            });
            if !wanted_here || value.is_empty() {
                continue;
            }
            match kind {
                0 => keywords.push(value.to_ascii_lowercase()),
                1 => regex_src.push(value),
                2 => suffix.push(value.to_ascii_lowercase()),
                3 => exact.push(value.to_ascii_lowercase()),
                _ => {}
            }
        }
        Ok(())
    })?;
    if let Some(missing) = wanted.iter().find(|c| !found.contains(*c)) {
        return Err(Error::config(format!(
            "geosite {}: no category {missing:?}",
            path.display()
        )));
    }
    let regexes = regex_src
        .iter()
        .map(|r| Regex::new(r).map_err(|e| Error::config(format!("geosite regex {r:?}: {e}"))))
        .collect::<Result<Vec<_>>>()?;
    let domains = (!exact.is_empty() || !suffix.is_empty()).then(|| {
        DomainSet::new(
            exact.iter().map(String::as_str),
            suffix.iter().map(String::as_str),
        )
    });
    keywords.sort_unstable();
    keywords.dedup();
    Ok(SiteList {
        domains,
        keywords,
        regexes,
    })
}

/// Loads the given geoip codes (case-insensitive).
pub fn load_geoip(path: &Path, codes: &[String]) -> Result<IpList> {
    let wanted: HashSet<String> = codes
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect();
    let mut list = IpList::default();
    let mut found = HashSet::new();
    scan(path, &wanted, |code, entry| {
        found.insert(code);
        let mut set = IpSet::default();
        let mut reverse = false;
        for field in fields(entry) {
            match field? {
                (2, Field::Bytes(cidr)) => {
                    let mut ip: Option<IpAddr> = None;
                    let mut prefix = 0u64;
                    for f in fields(cidr) {
                        match f? {
                            (1, Field::Bytes(b)) => {
                                ip = match b.len() {
                                    4 => <[u8; 4]>::try_from(b)
                                        .ok()
                                        .map(|a| IpAddr::V4(Ipv4Addr::from(a))),
                                    16 => <[u8; 16]>::try_from(b)
                                        .ok()
                                        .map(|a| IpAddr::V6(Ipv6Addr::from(a))),
                                    _ => None,
                                }
                            }
                            (2, Field::Varint(p)) => prefix = p,
                            _ => {}
                        }
                    }
                    if let Some(ip) = ip
                        && let Ok(net) = IpNet::new(ip, prefix.min(128) as u8)
                    {
                        set.add_net(net);
                    }
                }
                (3, Field::Varint(v)) => reverse = v != 0,
                _ => {}
            }
        }
        set.finish();
        if reverse {
            list.reversed.push(set);
        } else {
            list.set.extend(&set);
        }
        Ok(())
    })?;
    if let Some(missing) = wanted.iter().find(|c| !found.contains(*c)) {
        return Err(Error::config(format!(
            "geoip {}: no code {missing:?}",
            path.display()
        )));
    }
    list.set.finish();
    Ok(list)
}

type CacheKey = (
    std::path::PathBuf,
    Option<std::time::SystemTime>,
    Vec<String>,
);

fn cache_key(path: &Path, names: &[String]) -> CacheKey {
    let mut names = names.to_vec();
    names.sort();
    let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    (path.to_path_buf(), mtime, names)
}

/// Caches loaded geodata between router rebuilds (hot reload). Entries are keyed by
/// file modification time, so an updated file is read again.
#[derive(Debug, Default)]
pub struct GeoCache {
    sites: HashMap<CacheKey, std::sync::Arc<SiteList>>,
    ips: HashMap<CacheKey, std::sync::Arc<IpList>>,
}

impl GeoCache {
    /// Loads (or reuses) a geosite selection.
    pub fn site(&mut self, path: &Path, names: &[String]) -> Result<std::sync::Arc<SiteList>> {
        let key = cache_key(path, names);
        if let Some(s) = self.sites.get(&key) {
            return Ok(s.clone());
        }
        let s = std::sync::Arc::new(load_geosite(path, names)?);
        self.sites.retain(|k, _| k.0 != key.0 || k.1 == key.1);
        self.sites.insert(key, s.clone());
        Ok(s)
    }

    /// Loads (or reuses) a geoip selection.
    pub fn ip(&mut self, path: &Path, codes: &[String]) -> Result<std::sync::Arc<IpList>> {
        let key = cache_key(path, codes);
        if let Some(s) = self.ips.get(&key) {
            return Ok(s.clone());
        }
        let s = std::sync::Arc::new(load_geoip(path, codes)?);
        self.ips.retain(|k, _| k.0 != key.0 || k.1 == key.1);
        self.ips.insert(key, s.clone());
        Ok(s)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn bytes_field(out: &mut Vec<u8>, num: u64, b: &[u8]) {
        varint(out, num << 3 | 2);
        varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }

    fn varint_field(out: &mut Vec<u8>, num: u64, v: u64) {
        varint(out, num << 3);
        varint(out, v);
    }

    /// A small geosite.dat: CATEGORY-RU and GOOGLE (one domain tagged @cn).
    pub fn geosite_bytes() -> Vec<u8> {
        let domain = |kind: u64, value: &str, attr: Option<&str>| {
            let mut d = Vec::new();
            varint_field(&mut d, 1, kind);
            bytes_field(&mut d, 2, value.as_bytes());
            if let Some(a) = attr {
                let mut at = Vec::new();
                bytes_field(&mut at, 1, a.as_bytes());
                varint_field(&mut at, 2, 1);
                bytes_field(&mut d, 3, &at);
            }
            d
        };
        let site = |code: &str, domains: Vec<Vec<u8>>| {
            let mut s = Vec::new();
            bytes_field(&mut s, 1, code.as_bytes());
            for d in domains {
                bytes_field(&mut s, 2, &d);
            }
            s
        };
        let mut file = Vec::new();
        bytes_field(
            &mut file,
            1,
            &site(
                "CATEGORY-RU",
                vec![
                    domain(2, "yandex.ru", None),
                    domain(3, "vk.com", None),
                    domain(0, "sberbank", None),
                    domain(1, r"^gosuslugi\d?\.", None),
                ],
            ),
        );
        bytes_field(
            &mut file,
            1,
            &site(
                "GOOGLE",
                vec![
                    domain(2, "google.com", None),
                    domain(2, "google.cn", Some("cn")),
                ],
            ),
        );
        file
    }

    /// A small geoip.dat: RU (one range) and PRIVATE.
    pub fn geoip_bytes() -> Vec<u8> {
        let cidr = |ip: &[u8], prefix: u64| {
            let mut c = Vec::new();
            bytes_field(&mut c, 1, ip);
            varint_field(&mut c, 2, prefix);
            c
        };
        let geo = |code: &str, cidrs: Vec<Vec<u8>>| {
            let mut g = Vec::new();
            bytes_field(&mut g, 1, code.as_bytes());
            for c in cidrs {
                bytes_field(&mut g, 2, &c);
            }
            g
        };
        let mut file = Vec::new();
        bytes_field(
            &mut file,
            1,
            &geo(
                "RU",
                vec![
                    cidr(&[5, 3, 0, 0], 16),
                    cidr(
                        &[0x2a, 0x00, 0x1f, 0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        32,
                    ),
                ],
            ),
        );
        bytes_field(&mut file, 1, &geo("PRIVATE", vec![cidr(&[10, 0, 0, 0], 8)]));
        file
    }

    fn tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("unbihex-{name}-{}", rand::random::<u64>()));
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn geosite_categories_and_attributes() {
        let p = tmp("geosite", &geosite_bytes());
        let ru = load_geosite(&p, &["category-ru".into()]).unwrap();
        assert!(ru.matches("music.yandex.ru"));
        assert!(ru.matches("vk.com"));
        assert!(!ru.matches("m.vk.com"));
        assert!(ru.matches("online.sberbank.example"));
        assert!(ru.matches("gosuslugi2.ru"));
        assert!(!ru.matches("google.com"));
        let cn = load_geosite(&p, &["google@cn".into()]).unwrap();
        assert!(cn.matches("google.cn") && !cn.matches("google.com"));
        assert!(load_geosite(&p, &["nope".into()]).is_err());
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn listing() {
        let p = tmp("list", &geosite_bytes());
        assert_eq!(list_codes(&p).unwrap(), ["category-ru", "google"]);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn geoip_codes() {
        let p = tmp("geoip", &geoip_bytes());
        let ru = load_geoip(&p, &["ru".into()]).unwrap();
        assert!(ru.contains("5.3.200.1".parse().unwrap()));
        assert!(!ru.contains("5.4.0.1".parse().unwrap()));
        assert!(ru.contains("2a00:1fa0::1".parse().unwrap()));
        assert!(!ru.contains("10.0.0.1".parse().unwrap()));
        assert!(load_geoip(&p, &["xx".into()]).is_err());
        let _ = std::fs::remove_file(p);
    }

    /// The previous implementation: every top-level entry is read into memory.
    fn scan_filtered_reference<F: FnMut(String, &[u8]) -> Result<()>>(
        path: &Path,
        wanted: Option<&HashSet<String>>,
        mut f: F,
    ) -> Result<()> {
        let file = std::fs::File::open(path)
            .map_err(|e| Error::config(format!("{}: {e}", path.display())))?;
        let mut r = BufReader::with_capacity(64 * 1024, file);
        while let Some((num, wire)) = read_key(&mut r)? {
            if num != 1 || wire != 2 {
                skip(&mut r, wire)?;
                continue;
            }
            let entry = read_len_delimited(&mut r)?;
            let mut code = None;
            for field in fields(&entry) {
                if let (1, Field::Bytes(b)) = field? {
                    code = Some(String::from_utf8_lossy(b).to_ascii_lowercase());
                    break;
                }
            }
            if let Some(code) = code
                && wanted.is_none_or(|w| w.contains(&code))
            {
                f(code, &entry)?;
            }
        }
        Ok(())
    }

    type Scanned = Vec<(String, Vec<u8>)>;

    fn collect_new(p: &Path, w: Option<&HashSet<String>>) -> Result<Scanned> {
        let mut v = Vec::new();
        scan_filtered(p, w, |c, e| {
            v.push((c, e.to_vec()));
            Ok(())
        })?;
        Ok(v)
    }

    fn collect_ref(p: &Path, w: Option<&HashSet<String>>) -> Result<Scanned> {
        let mut v = Vec::new();
        scan_filtered_reference(p, w, |c, e| {
            v.push((c, e.to_vec()));
            Ok(())
        })?;
        Ok(v)
    }

    fn same_scan(p: &Path, w: Option<&HashSet<String>>) {
        let (a, b) = (collect_new(p, w).unwrap(), collect_ref(p, w).unwrap());
        assert_eq!(a, b);
    }

    fn set_of(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// Rich geosite: every domain kind, attributes, a big filler category.
    fn rich_geosite() -> Vec<u8> {
        let domain = |kind: u64, value: &str, attrs: &[&str]| {
            let mut d = Vec::new();
            varint_field(&mut d, 1, kind);
            bytes_field(&mut d, 2, value.as_bytes());
            for a in attrs {
                let mut at = Vec::new();
                bytes_field(&mut at, 1, a.as_bytes());
                varint_field(&mut at, 2, 1);
                bytes_field(&mut d, 3, &at);
            }
            d
        };
        let entry = |code: &str, domains: Vec<Vec<u8>>| {
            let mut e = Vec::new();
            bytes_field(&mut e, 1, code.as_bytes());
            for d in domains {
                bytes_field(&mut e, 2, &d);
            }
            e
        };
        let mut file = Vec::new();
        let kinds = vec![
            domain(0, "Tracker", &[]),
            domain(1, r"^ads\d+\.example$", &["ads"]),
            domain(2, "Example.COM", &["cn"]),
            domain(2, "global.example", &["!cn"]),
            domain(3, "full.example.org", &["cn", "ads"]),
        ];
        bytes_field(&mut file, 1, &entry("MIXED", kinds));
        let filler: Vec<Vec<u8>> = (0..3000)
            .map(|i| domain(2, &format!("host{i}.filler.example"), &[]))
            .collect();
        bytes_field(&mut file, 1, &entry("filler", filler));
        bytes_field(&mut file, 1, &entry("empty", vec![]));
        bytes_field(
            &mut file,
            1,
            &entry("google", vec![domain(2, "google.com", &["cn"])]),
        );
        file
    }

    #[test]
    fn stream_scan_matches_reference_on_fixtures() {
        for bytes in [geosite_bytes(), geoip_bytes(), rich_geosite()] {
            let p = tmp("same", &bytes);
            let codes = list_codes(&p).unwrap();
            same_scan(&p, None);
            for c in &codes {
                same_scan(&p, Some(&set_of(&[c])));
            }
            same_scan(&p, Some(&set_of(&["nope"])));
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn rich_geosite_decodes() {
        let p = tmp("rich", &rich_geosite());
        let all = load_geosite(&p, &["mixed".into()]).unwrap();
        assert!(all.matches("sub.example.com") && all.matches("x.global.example"));
        assert!(all.matches("full.example.org") && !all.matches("a.full.example.org"));
        assert!(all.matches("a-tracker-b.net") && all.matches("ads42.example"));
        let cn = load_geosite(&p, &["MIXED@cn".into()]).unwrap();
        assert!(cn.matches("example.com") && cn.matches("full.example.org"));
        assert!(!cn.matches("global.example") && !cn.matches("ads42.example"));
        let ncn = load_geosite(&p, &["mixed@!cn".into()]).unwrap();
        assert!(ncn.matches("global.example") && !ncn.matches("example.com"));
        let two = load_geosite(&p, &["mixed".into(), "filler".into()]).unwrap();
        assert!(two.matches("host7.filler.example"));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn rich_geoip_reverse_match() {
        let cidr = |ip: &[u8], prefix: u64| {
            let mut c = Vec::new();
            bytes_field(&mut c, 1, ip);
            varint_field(&mut c, 2, prefix);
            c
        };
        let mut file = Vec::new();
        for (code, rev) in [("A", false), ("B", true)] {
            let mut e = Vec::new();
            bytes_field(&mut e, 1, code.as_bytes());
            bytes_field(&mut e, 2, &cidr(&[10, 0, 0, 0], 8));
            if rev {
                varint_field(&mut e, 3, 1);
            }
            bytes_field(&mut file, 1, &e);
        }
        let p = tmp("ipr", &file);
        same_scan(&p, None);
        let b = load_geoip(&p, &["b".into()]).unwrap();
        assert!(
            !b.contains("10.1.1.1".parse().unwrap()) && b.contains("11.1.1.1".parse().unwrap())
        );
        let a = load_geoip(&p, &["a".into()]).unwrap();
        assert!(a.contains("10.1.1.1".parse().unwrap()));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn code_not_first_and_unknown_fields() {
        let mut e = Vec::new();
        varint_field(&mut e, 5, 7); // unknown varint
        bytes_field(&mut e, 9, &[1, 2, 3, 4]); // unknown bytes
        varint(&mut e, 6 << 3 | 1); // unknown fixed64
        e.extend_from_slice(&[0; 8]);
        varint(&mut e, 7 << 3 | 5); // unknown fixed32
        e.extend_from_slice(&[0; 4]);
        varint_field(&mut e, 1, 99); // field 1 with the wrong wire type
        bytes_field(&mut e, 1, b"LATE");
        bytes_field(&mut e, 1, b"second"); // only the first code counts
        let mut d = Vec::new();
        varint_field(&mut d, 1, 2);
        bytes_field(&mut d, 2, b"late.example");
        bytes_field(&mut e, 2, &d);
        let mut file = Vec::new();
        varint_field(&mut file, 3, 1); // unknown top-level fields
        bytes_field(&mut file, 4, b"junk");
        bytes_field(&mut file, 1, &e);
        let p = tmp("late", &file);
        same_scan(&p, None);
        assert_eq!(list_codes(&p).unwrap(), ["late"]);
        assert!(
            load_geosite(&p, &["late".into()])
                .unwrap()
                .matches("x.late.example")
        );
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn hostile_files_fail_without_panic() {
        let mut ok = Vec::new();
        bytes_field(&mut ok, 1, b"abc");
        let mut file = Vec::new();
        bytes_field(&mut file, 1, &ok);
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for cut in 1..file.len() {
            cases.push(file[..cut].to_vec());
        }
        let mut huge = vec![0x0a];
        varint(&mut huge, u64::MAX);
        cases.push(huge);
        let mut huge = vec![0x0a];
        varint(&mut huge, MAX_ENTRY);
        huge.extend_from_slice(b"short");
        cases.push(huge);
        cases.push(vec![0x0a, 0x05, 0x0a, 0x7f, b'a']);
        let mut big = Vec::new();
        bytes_field(&mut big, 1, &vec![b'a'; 5000]);
        let mut f = Vec::new();
        bytes_field(&mut f, 1, &big);
        cases.push(f);
        cases.push(vec![0x0a, 0x01, 0x0b]); // bad wire type inside an entry
        cases.push([vec![0x0a, 0x0b], vec![0x80; 11]].concat()); // endless varint
        cases.push(vec![0x22, 0x40, 1, 2]); // top-level field overruns the file
        for c in cases {
            let p = tmp("bad", &c);
            assert!(collect_new(&p, None).is_err(), "accepted {c:?}");
            let _ = std::fs::remove_file(p);
        }
    }

    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    /// A random well-formed protobuf file: unknown fields, `country_code` anywhere.
    fn arb_file() -> impl Strategy<Value = Vec<u8>> {
        let junk = (
            10u64..20,
            0u8..4,
            proptest::collection::vec(any::<u8>(), 0..12),
        )
            .prop_map(|(num, kind, body)| {
                let mut o = Vec::new();
                match kind {
                    0 => varint_field(&mut o, num, body.len() as u64),
                    1 => {
                        varint(&mut o, num << 3 | 1);
                        o.extend_from_slice(&[7; 8]);
                    }
                    2 => bytes_field(&mut o, num, &body),
                    _ => {
                        varint(&mut o, num << 3 | 5);
                        o.extend_from_slice(&[9; 4]);
                    }
                }
                o
            });
        let domain = (
            0u64..5,
            "[a-z]{1,6}\\.[a-z]{2,3}",
            proptest::option::of("[a-z]{1,3}"),
        )
            .prop_map(|(k, v, a)| {
                let mut d = Vec::new();
                varint_field(&mut d, 1, k);
                bytes_field(&mut d, 2, v.as_bytes());
                if let Some(a) = a {
                    let mut at = Vec::new();
                    bytes_field(&mut at, 1, a.as_bytes());
                    bytes_field(&mut d, 3, &at);
                }
                let mut o = Vec::new();
                bytes_field(&mut o, 2, &d);
                o
            });
        let entry = (
            proptest::option::weighted(0.9, "[A-Za-z]{1,4}"),
            proptest::collection::vec(prop_oneof![domain, junk.clone()], 0..8),
            0usize..8,
        )
            .prop_map(|(code, mut parts, at)| {
                if let Some(c) = code {
                    let mut o = Vec::new();
                    bytes_field(&mut o, 1, c.as_bytes());
                    let at = at.min(parts.len());
                    parts.insert(at, o);
                }
                let e = parts.concat();
                let mut o = Vec::new();
                bytes_field(&mut o, 1, &e);
                o
            });
        proptest::collection::vec(prop_oneof![4 => entry, 1 => junk], 0..12)
            .prop_map(|v| v.concat())
    }

    fn runner(cases: u32, seed: u8) -> TestRunner {
        let cfg = Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        };
        TestRunner::new_with_rng(cfg, TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]))
    }

    #[test]
    fn stream_scan_matches_reference_random() {
        runner(300, 3)
            .run(
                &(arb_file(), proptest::collection::vec("[a-z]{1,4}", 0..4)),
                |(bytes, w)| {
                    let p = tmp("prop", &bytes);
                    let wanted: HashSet<String> = w.into_iter().collect();
                    let a = collect_new(&p, None).unwrap();
                    let reference = collect_ref(&p, None).unwrap();
                    let codes: Vec<String> = reference.iter().map(|(c, _)| c.clone()).collect();
                    prop_assert_eq!(a, reference);
                    prop_assert_eq!(list_codes(&p).unwrap(), codes);
                    let a = collect_new(&p, Some(&wanted)).unwrap();
                    prop_assert_eq!(a, collect_ref(&p, Some(&wanted)).unwrap());
                    let _ = std::fs::remove_file(p);
                    Ok(())
                },
            )
            .unwrap();
    }

    #[test]
    fn stream_scan_random_garbage_never_panics() {
        runner(500, 5)
            .run(&proptest::collection::vec(any::<u8>(), 0..200), |bytes| {
                let p = tmp("garb", &bytes);
                let _ = collect_new(&p, None);
                let _ = std::fs::remove_file(p);
                Ok(())
            })
            .unwrap();
    }

    /// Real files: `UNBIHEX_GEODATA_DIR=<dir with geosite.dat, geoip.dat> cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_files_match_reference() {
        let Ok(dir) = std::env::var("UNBIHEX_GEODATA_DIR") else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let site = dir.join("geosite.dat");
        let ip = dir.join("geoip.dat");
        same_scan(&site, None);
        same_scan(&site, Some(&set_of(&["category-ru"])));
        same_scan(&site, Some(&set_of(&["ru-blocked"])));
        same_scan(&site, Some(&set_of(&["category-ru", "ru-blocked"])));
        same_scan(&ip, Some(&set_of(&["ru", "ru-blocked", "cn"])));
        assert_eq!(
            list_codes(&site).unwrap().len(),
            collect_ref(&site, None).unwrap().len()
        );
    }
}
