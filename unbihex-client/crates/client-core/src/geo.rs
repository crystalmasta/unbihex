//! Rule databases: per-category `.srs` rule sets downloaded on demand (the engine
//! loads only those the config mentions), with the full `geosite.dat` /
//! `geoip.dat` as a fallback for categories that have no `.srs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use unbihex_engine::rules::geodata::list_codes;
use unbihex_engine::rules::srs::RuleSet;

use crate::error::{ClientError, Result};
use crate::model::{now_secs, GeoFile, GeoSource, GeoStatus, Settings};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::subscription::{is_safe_url, redirect_policy, request_error};

/// Lists maintained for Russia (based on v2fly, plus blocked/inside-only lists).
pub const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat";
/// Matching geoip database.
pub const DEFAULT_GEOIP_URL: &str =
    "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat";
/// Base of the per-category `.srs` files (`rule-set-geosite/geosite-<name>.srs`,
/// `rule-set-geoip/geoip-<code>.srs`).
pub const DEFAULT_SRS_BASE: &str =
    "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box";

/// Refresh interval for automatic updates.
pub const UPDATE_EVERY: u64 = 7 * 24 * 3600;

/// Largest single `.srs` file.
const MAX_SRS: u64 = 32 << 20;

/// Categories the routing presets use: their files are kept when unused.
const PRESETS: [(Kind, &str); 4] = [
    (Kind::Site, "category-ru"),
    (Kind::Site, "ru-blocked"),
    (Kind::Ip, "ru"),
    (Kind::Ip, "ru-blocked"),
];

/// Geosite categories or geoip codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `geosite:<category>`.
    Site,
    /// `geoip:<code>`.
    Ip,
}

impl Kind {
    pub(crate) fn prefix(self) -> &'static str {
        match self {
            Kind::Site => "geosite",
            Kind::Ip => "geoip",
        }
    }

    /// Rule-set tag and file stem: `geosite-<name>` / `geoip-<code>`.
    pub fn tag(self, name: &str) -> String {
        format!("{}-{name}", self.prefix())
    }
}

/// A category name that is safe in a file name and a URL: lowercase
/// `[a-z0-9@!._-]`, at most 64 characters, no `..`.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.contains("..")
        && n.bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'@' | b'!' | b'.' | b'_' | b'-'))
}

/// Address of the `.srs` of one category under `base`; `@` and `!` are encoded.
pub fn srs_url(base: &str, kind: Kind, name: &str) -> Result<String> {
    if !valid_name(name) {
        return Err(ClientError::Input(format!(
            "недопустимое имя категории «{name}»"
        )));
    }
    let enc: String = name
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let p = kind.prefix();
    Ok(format!(
        "{}/rule-set-{p}/{p}-{enc}.srs",
        base.trim().trim_end_matches('/')
    ))
}

/// Where the databases live and what they contain.
#[derive(Clone, Debug, Default)]
pub struct Geo {
    /// `geosite.dat`, when downloaded.
    pub geosite: Option<PathBuf>,
    /// `geoip.dat`, when downloaded.
    pub geoip: Option<PathBuf>,
    /// Available categories of the `.dat` (lowercase).
    pub sites: Vec<String>,
    /// Available codes of the `.dat` (lowercase).
    pub ips: Vec<String>,
    /// The merged ad-blocking domains (`adblock.txt`), when downloaded.
    pub adblock: Option<PathBuf>,
    /// Cached `.srs` files by rule-set tag.
    pub srs: BTreeMap<String, PathBuf>,
    /// Tags whose `.srs` the server does not have.
    pub not_found: BTreeSet<String>,
}

/// Cache directory of the `.srs` files.
pub fn srs_dir(dir: &Path) -> PathBuf {
    dir.join("geo")
}

impl Geo {
    /// Paths in `dir` plus the recorded contents.
    pub fn from_status(dir: &Path, status: &GeoStatus) -> Geo {
        let site = dir.join("geosite.dat");
        let ip = dir.join("geoip.dat");
        let adblock = dir.join(crate::adblock::FILE);
        let mut srs = BTreeMap::new();
        let mut not_found = BTreeSet::new();
        for (tag, f) in &status.files {
            if f.not_found {
                not_found.insert(tag.clone());
            }
            let path = srs_dir(dir).join(format!("{tag}.srs"));
            let valid = tag
                .split_once('-')
                .is_some_and(|(p, n)| matches!(p, "geosite" | "geoip") && valid_name(n));
            if valid && path.is_file() {
                srs.insert(tag.clone(), path);
            }
        }
        Geo {
            geosite: site.exists().then_some(site),
            geoip: ip.exists().then_some(ip),
            sites: status.sites.clone(),
            ips: status.ips.clone(),
            adblock: adblock.exists().then_some(adblock),
            srs,
            not_found,
        }
    }

    /// Whether the rules of `name` are available (`.srs`, or the `.dat` ignoring
    /// an `@attr` suffix).
    pub fn has(&self, kind: Kind, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        if self.srs.contains_key(&kind.tag(&name)) {
            return true;
        }
        let base = name.split('@').next().unwrap_or(&name).to_string();
        match kind {
            Kind::Site => self.geosite.is_some() && self.sites.contains(&base),
            Kind::Ip => self.geoip.is_some() && self.ips.contains(&base),
        }
    }

    /// Whether the geosite rules have `name`.
    pub fn has_site(&self, name: &str) -> bool {
        self.has(Kind::Site, name)
    }

    /// Whether the geoip rules have `code`.
    pub fn has_ip(&self, code: &str) -> bool {
        self.has(Kind::Ip, code)
    }

    /// Why a rule naming `name` cannot be built.
    pub fn unavailable(&self, kind: Kind, name: &str) -> String {
        let p = kind.prefix();
        if !valid_name(name) {
            return format!("недопустимое имя категории {p}:{name}");
        }
        if self.not_found.contains(&kind.tag(name)) {
            format!(
                "категории «{p}:{name}» нет в базах — скачайте полные базы (.dat, ~108 МБ) в настройках (Базы правил)"
            )
        } else {
            format!("нет категории {p}:{name} — скачайте или обновите базы правил в настройках")
        }
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        // HTTP(S)_PROXY or system proxies may point at our own or a dead local port; TUN captures us when connected.
        .no_proxy()
        // A stalled transfer fails; a slow one may take its time over a large file.
        .read_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(30 * 60))
        .connect_timeout(Duration::from_secs(15))
        .user_agent(crate::model::DEFAULT_USER_AGENT)
        .redirect(redirect_policy())
        .build()
        .map_err(|e| ClientError::Subscription(e.to_string()))
}

/// Largest database file (runetfreedom's geosite.dat was about 74 MB in October 2026).
const MAX_FILE: u64 = 256 << 20;

/// Attempts per file: phones lose connections in the middle of a large transfer,
/// and every retry resumes where the last one stopped (`Range`).
const ATTEMPTS: u32 = 4;

/// The error with its causes: reqwest's own text ("error decoding response body")
/// hides why the transfer broke.
fn with_causes(e: &reqwest::Error) -> String {
    let mut msg = request_error(e);
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        let text = c.to_string();
        if !msg.contains(&text) {
            msg = format!("{msg}: {text}");
        }
        cause = c.source();
    }
    msg
}

/// Downloads `url` (https only) to `dest`, resuming broken transfers.
pub(crate) async fn download(url: &str, dest: &Path) -> Result<()> {
    let parsed = url::Url::parse(url.trim())
        .map_err(|_| ClientError::Subscription(format!("{url}: неверный адрес")))?;
    if !is_safe_url(&parsed) {
        return Err(ClientError::Subscription(format!(
            "{url}: базы правил можно скачивать только по https://"
        )));
    }
    let client = http_client()?;
    let too_large =
        || ClientError::Subscription(format!("{url}: файл больше {} МБ", MAX_FILE >> 20));
    // Straight to disk: the file is large, and phones should not hold it in memory.
    let mut file = tokio::fs::File::create(dest).await?;
    let mut written = 0u64;
    let mut last_error = String::new();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            tracing::info!("{url}: attempt {attempt}/{ATTEMPTS} from byte {written}: {last_error}");
            tokio::time::sleep(Duration::from_secs(2 * u64::from(attempt - 1))).await;
        }
        let mut req = client.get(parsed.clone());
        if written > 0 {
            req = req.header(reqwest::header::RANGE, format!("bytes={written}-"));
        }
        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_error = with_causes(&e);
                continue;
            }
        };
        let status = resp.status();
        if status.is_server_error() {
            last_error = format!("HTTP {status}");
            continue;
        }
        if !status.is_success() {
            return Err(ClientError::Subscription(format!("{url}: HTTP {status}")));
        }
        if written > 0 && status != reqwest::StatusCode::PARTIAL_CONTENT {
            // The server ignored the range: start over.
            written = 0;
            file.set_len(0).await?;
            file.seek(std::io::SeekFrom::Start(0)).await?;
        }
        if resp
            .content_length()
            .is_some_and(|n| written + n > MAX_FILE)
        {
            return Err(too_large());
        }
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if written > MAX_FILE {
                        return Err(too_large());
                    }
                    file.write_all(&chunk).await?;
                }
                Ok(None) => {
                    file.flush().await?;
                    if written < 16 {
                        return Err(ClientError::Subscription(format!("{url}: пустой файл")));
                    }
                    return Ok(());
                }
                Err(e) => {
                    last_error = with_causes(&e);
                    break;
                }
            }
        }
    }
    Err(ClientError::Subscription(format!(
        "{url}: {last_error} (попыток: {ATTEMPTS})"
    )))
}

/// Answer to a conditional request for one `.srs`.
enum Fetched {
    NotModified,
    NotFound,
    Downloaded { etag: Option<String> },
}

/// Fetches one `.srs` into `dest` (at most [`MAX_SRS`]); `etag` makes it conditional.
async fn fetch_srs(url: &str, dest: &Path, etag: Option<&str>) -> Result<Fetched> {
    let parsed = url::Url::parse(url.trim())
        .map_err(|_| ClientError::Subscription(format!("{url}: неверный адрес")))?;
    if !is_safe_url(&parsed) {
        return Err(ClientError::Subscription(format!(
            "{url}: базы правил можно скачивать только по https://"
        )));
    }
    let client = http_client()?;
    let too_large =
        || ClientError::Subscription(format!("{url}: файл больше {} МБ", MAX_SRS >> 20));
    let mut last_error = String::new();
    for attempt in 1..=3u32 {
        if attempt > 1 {
            tokio::time::sleep(Duration::from_secs(2 * u64::from(attempt - 1))).await;
        }
        let mut req = client.get(parsed.clone());
        if let Some(t) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, t);
        }
        let mut resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                last_error = with_causes(&e);
                continue;
            }
        };
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Fetched::NotFound);
        }
        if status.is_server_error() {
            last_error = format!("HTTP {status}");
            continue;
        }
        if !status.is_success() {
            return Err(ClientError::Subscription(format!("{url}: HTTP {status}")));
        }
        if resp.content_length().is_some_and(|n| n > MAX_SRS) {
            return Err(too_large());
        }
        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut file = tokio::fs::File::create(dest).await?;
        let mut written = 0u64;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    written += chunk.len() as u64;
                    if written > MAX_SRS {
                        return Err(too_large());
                    }
                    file.write_all(&chunk).await?;
                }
                Ok(None) => {
                    file.flush().await?;
                    return Ok(Fetched::Downloaded { etag: new_etag });
                }
                Err(e) => {
                    last_error = with_causes(&e);
                    break;
                }
            }
        }
    }
    Err(ClientError::Subscription(format!(
        "{url}: {last_error} (попыток: 3)"
    )))
}

/// Parses a downloaded `.srs` with the engine's loader: the number of rules.
async fn check_srs(path: &Path) -> Result<u64> {
    let p = path.to_path_buf();
    let rs = tokio::task::spawn_blocking(move || RuleSet::load(&p))
        .await
        .map_err(|e| ClientError::State(e.to_string()))?
        .map_err(|e| ClientError::Subscription(format!("повреждённый .srs: {e}")))?;
    if rs.is_empty() {
        return Err(ClientError::Subscription("пустой набор правил".into()));
    }
    Ok(rs.len() as u64)
}

/// Where each recorded category gets its rules now: its `.srs`, else the `.dat`.
fn resolve_sources(dir: &Path, st: &mut GeoStatus) {
    let dat_site = dir.join("geosite.dat").exists();
    let dat_ip = dir.join("geoip.dat").exists();
    let (sites, ips) = (st.sites.clone(), st.ips.clone());
    for (tag, f) in &mut st.files {
        let name = tag.split_once('-').map_or("", |(_, n)| n);
        let base = name.split('@').next().unwrap_or(name);
        f.source = if srs_dir(dir).join(format!("{tag}.srs")).is_file() {
            GeoSource::Srs
        } else if (tag.starts_with("geosite-") && dat_site && sites.iter().any(|s| s == base))
            || (tag.starts_with("geoip-") && dat_ip && ips.iter().any(|s| s == base))
        {
            GeoSource::Dat
        } else {
            GeoSource::None
        };
    }
}

/// Brings the `.srs` of every category in use up to date (conditional requests),
/// drops files nobody uses and, once everything in use has a `.srs`, the old
/// `.dat` files. Fails only when nothing at all could be fetched.
pub async fn update(dir: &Path, settings: &Settings, prev: &GeoStatus) -> Result<GeoStatus> {
    let (sites, ips) = crate::plan::used_categories(settings);
    let used: Vec<(Kind, String)> = sites
        .into_iter()
        .map(|n| (Kind::Site, n))
        .chain(ips.into_iter().map(|n| (Kind::Ip, n)))
        .collect();
    let base = if settings.geo_srs_url.trim().is_empty() {
        DEFAULT_SRS_BASE
    } else {
        settings.geo_srs_url.trim()
    };
    let gdir = srs_dir(dir);
    tokio::fs::create_dir_all(&gdir).await?;
    let now = now_secs();
    let mut st = prev.clone();
    let mut files = BTreeMap::new();
    let mut errors: Vec<String> = Vec::new();
    let mut net_failed = 0usize;
    for (kind, name) in &used {
        let tag = kind.tag(name);
        let dest = gdir.join(format!("{tag}.srs"));
        let part = gdir.join(format!("{tag}.srs.part"));
        let mut e = prev.files.get(&tag).cloned().unwrap_or_default();
        let have = dest.is_file();
        let url = srs_url(base, *kind, name)?;
        let etag = if have {
            e.rejected_etag.clone().or_else(|| e.etag.clone())
        } else {
            None
        };
        match fetch_srs(&url, &part, etag.as_deref()).await {
            Ok(Fetched::NotModified) => {
                e.updated_at = Some(now);
                // A refused version stays refused: its error is kept.
                if e.rejected_etag.is_none() {
                    e.error = None;
                }
                e.not_found = false;
            }
            // A working file is not dropped over a 404 (a CDN may answer it wrongly).
            Ok(Fetched::NotFound) if have => {
                let msg = "сервер ответил 404: оставлена прежняя версия".to_string();
                errors.push(format!("{tag}: {msg}"));
                e.not_found = true;
                e.error = Some(msg);
            }
            Ok(Fetched::NotFound) => {
                e = GeoFile {
                    updated_at: Some(now),
                    not_found: true,
                    ..GeoFile::default()
                };
            }
            Ok(Fetched::Downloaded { etag }) => match check_srs(&part).await {
                // A drop of more than half the rules looks like a broken release.
                Ok(n) if have && n * 2 < e.max_rules.max(e.rules) => {
                    let _ = tokio::fs::remove_file(&part).await;
                    let msg = format!(
                        "правил стало {n} вместо {}: оставлена прежняя версия",
                        e.max_rules.max(e.rules)
                    );
                    errors.push(format!("{tag}: {msg}"));
                    e.max_rules = e.max_rules.max(e.rules);
                    e.rejected_etag = etag;
                    e.error = Some(msg);
                }
                Ok(n) => match tokio::fs::rename(&part, &dest).await {
                    Ok(()) => {
                        e = GeoFile {
                            updated_at: Some(now),
                            etag,
                            rules: n,
                            max_rules: e.max_rules.max(n),
                            ..GeoFile::default()
                        };
                    }
                    Err(err) => {
                        let _ = tokio::fs::remove_file(&part).await;
                        errors.push(format!("{tag}: {err}"));
                        e.error = Some(err.to_string());
                    }
                },
                Err(err) => {
                    let _ = tokio::fs::remove_file(&part).await;
                    errors.push(format!("{tag}: {err}"));
                    e.error = Some(err.to_string());
                }
            },
            Err(err) => {
                let _ = tokio::fs::remove_file(&part).await;
                net_failed += 1;
                errors.push(format!("{tag}: {err}"));
                e.error = Some(err.to_string());
            }
        }
        files.insert(tag, e);
    }
    if !used.is_empty() && net_failed == used.len() {
        return Err(ClientError::Subscription(errors.join("; ")));
    }
    // Files nobody uses go, except the presets' (switching the mode back is cheap).
    let mut keep: BTreeSet<String> = files.keys().cloned().collect();
    keep.extend(PRESETS.iter().map(|(k, n)| k.tag(n)));
    if let Ok(mut rd) = tokio::fs::read_dir(&gdir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname
                .strip_suffix(".srs")
                .is_some_and(|stem| keep.contains(stem))
            {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
    for (tag, f) in &prev.files {
        if !files.contains_key(tag)
            && keep.contains(tag)
            && gdir.join(format!("{tag}.srs")).is_file()
        {
            files.insert(tag.clone(), f.clone());
        }
    }
    st.files = files;
    resolve_sources(dir, &mut st);
    // Migration: the full databases go once every category in use has a `.srs`.
    let all_srs = !used.is_empty()
        && used.iter().all(|(k, n)| {
            st.files
                .get(&k.tag(n))
                .is_some_and(|f| f.source == GeoSource::Srs)
        });
    if all_srs && !st.dat_manual {
        let _ = tokio::fs::remove_file(dir.join("geosite.dat")).await;
        let _ = tokio::fs::remove_file(dir.join("geoip.dat")).await;
        st.sites.clear();
        st.ips.clear();
        resolve_sources(dir, &mut st);
    }
    if net_failed == 0 {
        st.updated_at = Some(now);
    }
    st.last_error = (!errors.is_empty()).then(|| errors.join("; "));
    Ok(st)
}

/// Downloads the full `geosite.dat` / `geoip.dat` (the fallback for categories
/// without a `.srs`), checks them and replaces the old ones atomically.
pub async fn update_full(dir: &Path, settings: &Settings, prev: &GeoStatus) -> Result<GeoStatus> {
    let site_tmp = dir.join("geosite.dat.part");
    let ip_tmp = dir.join("geoip.dat.part");
    download(&settings.geosite_url, &site_tmp).await?;
    download(&settings.geoip_url, &ip_tmp).await?;
    let (sites, ips) = {
        let (s, i) = (site_tmp.clone(), ip_tmp.clone());
        tokio::task::spawn_blocking(move || -> Result<(Vec<String>, Vec<String>)> {
            let sites = list_codes(&s)
                .map_err(|e| ClientError::Subscription(format!("geosite.dat: {e}")))?;
            let ips =
                list_codes(&i).map_err(|e| ClientError::Subscription(format!("geoip.dat: {e}")))?;
            Ok((sites, ips))
        })
        .await
        .map_err(|e| ClientError::State(e.to_string()))??
    };
    if sites.is_empty() || ips.is_empty() {
        let _ = tokio::fs::remove_file(&site_tmp).await;
        let _ = tokio::fs::remove_file(&ip_tmp).await;
        return Err(ClientError::Subscription(
            "базы правил пустые или повреждены".into(),
        ));
    }
    tokio::fs::rename(&site_tmp, dir.join("geosite.dat")).await?;
    tokio::fs::rename(&ip_tmp, dir.join("geoip.dat")).await?;
    let mut st = prev.clone();
    st.sites = sites;
    st.ips = ips;
    st.dat_manual = true;
    st.last_error = None;
    st.updated_at.get_or_insert_with(now_secs);
    resolve_sources(dir, &mut st);
    Ok(st)
}

/// Whether an automatic update is due: `every` seconds since the last one
/// ([`UPDATE_EVERY`] unless developer mode sets another).
pub fn is_due(status: &GeoStatus, now: u64, every: u64) -> bool {
    status
        .updated_at
        .is_none_or(|t| now.saturating_sub(t) >= every)
}

/// Minimal `.srs` files for tests.
#[cfg(test)]
pub(crate) mod test_support {
    use std::io::Write;

    /// A rule set of `n` rules, each one keyword (`kw0`, `kw1`, ...).
    pub fn srs(n: u8) -> Vec<u8> {
        let mut body = vec![n];
        for i in 0..n {
            body.extend_from_slice(&[0, 3, 1]);
            let kw = format!("kw{i}");
            body.push(kw.len() as u8);
            body.extend_from_slice(kw.as_bytes());
            body.extend_from_slice(&[0xFF, 0]);
        }
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(&body).unwrap();
        let mut out = b"SRS".to_vec();
        out.extend(z.finish().unwrap());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that cuts the first transfer off halfway: the second request asks
    /// for the rest with `Range` and the file comes out whole.
    #[tokio::test]
    async fn a_broken_transfer_is_resumed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = body.clone();
        tokio::spawn(async move {
            for n in 0.. {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let mut req = vec![0u8; 4096];
                let len = s.read(&mut req).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req[..len]).to_ascii_lowercase();
                let from = req
                    .split("range: bytes=")
                    .nth(1)
                    .and_then(|r| r.split('-').next())
                    .and_then(|v| v.parse::<usize>().ok());
                let head = match from {
                    Some(f) => format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {f}-{}/{}\r\nConnection: close\r\n\r\n",
                        served.len() - f,
                        served.len() - 1,
                        served.len()
                    ),
                    None => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        served.len()
                    ),
                };
                let _ = s.write_all(head.as_bytes()).await;
                let part = &served[from.unwrap_or(0)..];
                // The first answer stops halfway and drops the connection.
                let part = if n == 0 {
                    &part[..part.len() / 2]
                } else {
                    part
                };
                let _ = s.write_all(part).await;
                let _ = s.shutdown().await;
            }
        });
        let dest = std::env::temp_dir().join(format!("unbihex-geo-{}", uuid::Uuid::new_v4()));
        download(&format!("http://{addr}/geosite.dat"), &dest)
            .await
            .unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), body);
        let _ = std::fs::remove_file(&dest);
    }

    #[tokio::test]
    async fn public_http_is_refused() {
        let dest = std::env::temp_dir().join(format!("unbihex-geo-{}", uuid::Uuid::new_v4()));
        let e = download("http://example.com/geosite.dat", &dest)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("только по https://"), "{e}");
        assert!(!dest.exists());
    }

    use crate::model::RoutingMode;
    use std::sync::{Arc, Mutex};

    /// What the mock server knows about one path: status, body, `ETag`.
    type Route = (u16, Vec<u8>, Option<String>);
    type Routes = Arc<Mutex<BTreeMap<String, Route>>>;
    /// `(path, had If-None-Match)` of every request.
    type Log = Arc<Mutex<Vec<(String, bool)>>>;

    async fn mock() -> (String, Routes, Log) {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes: Routes = Arc::default();
        let log: Log = Arc::default();
        let (r, l) = (routes.clone(), log.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
                let inm_val = req.lines().find_map(|ln| {
                    let (k, v) = ln.split_once(':')?;
                    k.eq_ignore_ascii_case("if-none-match")
                        .then(|| v.trim().to_string())
                });
                l.lock().unwrap().push((path.clone(), inm_val.is_some()));
                let route = r.lock().unwrap().get(&path).cloned();
                let (status, body, etag) = route.unwrap_or((404, Vec::new(), None));
                let (status, body) = if inm_val.is_some() && inm_val == etag && status == 200 {
                    (304, Vec::new())
                } else {
                    (status, body)
                };
                let tag = etag.map(|t| format!("ETag: {t}\r\n")).unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {status} X\r\n{tag}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            }
        });
        (base, routes, log)
    }

    fn put(routes: &Routes, kind: Kind, name: &str, body: Vec<u8>, etag: &str) {
        let url = srs_url("", kind, name).unwrap();
        routes
            .lock()
            .unwrap()
            .insert(url, (200, body, Some(etag.into())));
    }

    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("unbihex-geo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn settings(base: &str, direct: &[&str]) -> Settings {
        Settings {
            routing: RoutingMode::OnlyListed,
            geo_srs_url: base.into(),
            direct_list: direct.iter().map(|s| s.to_string()).collect(),
            ..Settings::default()
        }
    }

    #[test]
    fn category_names_are_checked_and_encoded() {
        assert!(valid_name("category-ru@cn"));
        assert!(valid_name("a!b.c_d"));
        for bad in [
            "",
            "A",
            "../x",
            "a/b",
            "a\\b",
            "a..b",
            "a b",
            "a?b",
            "ü",
            &"a".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad:?}");
            assert!(
                srs_url(DEFAULT_SRS_BASE, Kind::Site, bad).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            srs_url("https://h/x/", Kind::Site, "category-ru@cn").unwrap(),
            "https://h/x/rule-set-geosite/geosite-category-ru%40cn.srs"
        );
        assert_eq!(
            srs_url(DEFAULT_SRS_BASE, Kind::Ip, "ru-blocked!").unwrap(),
            format!("{DEFAULT_SRS_BASE}/rule-set-geoip/geoip-ru-blocked%21.srs")
        );
    }

    #[tokio::test]
    async fn used_categories_are_downloaded_checked_and_revalidated_by_etag() {
        let (base, routes, log) = mock().await;
        put(
            &routes,
            Kind::Site,
            "category-ru@cn",
            test_support::srs(3),
            "\"a\"",
        );
        put(&routes, Kind::Ip, "cn", test_support::srs(2), "\"b\"");
        let dir = temp_dir();
        let s = settings(
            &base,
            &["geosite:category-ru@cn", "geoip:cn", "geosite:../evil"],
        );
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        assert_eq!(
            st.files.len(),
            2,
            "the invalid name is not fetched: {:?}",
            st.files.keys()
        );
        let f = &st.files["geosite-category-ru@cn"];
        assert_eq!(
            (f.source, f.rules, f.etag.as_deref()),
            (GeoSource::Srs, 3, Some("\"a\""))
        );
        assert!(st.last_error.is_none() && st.updated_at.is_some());
        let geo = Geo::from_status(&dir, &st);
        assert!(geo.has_site("category-ru@cn") && geo.has_ip("cn") && !geo.has_ip("us"));
        assert!(!log.lock().unwrap().iter().any(|(p, _)| p.contains("evil")));
        // The second run asks with the ETag and gets "not modified".
        let st2 = update(&dir, &s, &st).await.unwrap();
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .rev()
            .take(2)
            .all(|(_, inm)| *inm));
        assert_eq!(st2.files["geoip-cn"].rules, 2);
        assert_eq!(st2.files["geoip-cn"].source, GeoSource::Srs);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_missing_category_falls_back_to_the_dat_or_fails_clearly() {
        let (base, routes, _) = mock().await;
        put(&routes, Kind::Site, "known", test_support::srs(1), "\"k\"");
        let dir = temp_dir();
        let s = settings(
            &base,
            &["geosite:known", "geosite:only-in-dat", "geosite:nowhere"],
        );
        // A `.dat` that has one of the two missing categories.
        std::fs::write(dir.join("geosite.dat"), b"x").unwrap();
        let prev = GeoStatus {
            sites: vec!["only-in-dat".into()],
            ..GeoStatus::default()
        };
        let st = update(&dir, &s, &prev).await.unwrap();
        assert_eq!(st.files["geosite-known"].source, GeoSource::Srs);
        assert_eq!(st.files["geosite-only-in-dat"].source, GeoSource::Dat);
        assert_eq!(st.files["geosite-nowhere"].source, GeoSource::None);
        assert!(st.files["geosite-nowhere"].not_found);
        // Not every category has a `.srs`: the `.dat` stays.
        assert!(dir.join("geosite.dat").exists());
        let geo = Geo::from_status(&dir, &st);
        assert!(geo.has_site("only-in-dat") && !geo.has_site("nowhere"));
        let msg = geo.unavailable(Kind::Site, "nowhere");
        assert!(msg.contains("нет в базах") && msg.contains(".dat"), "{msg}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_broken_or_empty_srs_is_refused_and_the_old_one_stays() {
        let (base, routes, _) = mock().await;
        let dir = temp_dir();
        let s = settings(&base, &["geosite:a", "geosite:b"]);
        put(&routes, Kind::Site, "a", test_support::srs(1), "\"1\"");
        put(
            &routes,
            Kind::Site,
            "b",
            b"not an srs at all".to_vec(),
            "\"2\"",
        );
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        assert_eq!(st.files["geosite-a"].source, GeoSource::Srs);
        assert_eq!(st.files["geosite-b"].source, GeoSource::None);
        assert!(
            !dir.join("geo/geosite-b.srs").exists() && !dir.join("geo/geosite-b.srs.part").exists()
        );
        let err = st.last_error.clone().unwrap();
        assert!(err.contains("geosite-b"), "{err}");
        // A set without rules is refused too.
        put(&routes, Kind::Site, "b", test_support::srs(0), "\"3\"");
        let st = update(&dir, &s, &st).await.unwrap();
        assert!(
            st.files["geosite-b"].error.is_some()
                && st.files["geosite-b"].source == GeoSource::None
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_sharp_drop_in_rules_keeps_the_previous_version() {
        let (base, routes, _) = mock().await;
        let dir = temp_dir();
        let s = settings(&base, &["geosite:big"]);
        put(&routes, Kind::Site, "big", test_support::srs(10), "\"1\"");
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        put(&routes, Kind::Site, "big", test_support::srs(4), "\"2\"");
        let st = update(&dir, &s, &st).await.unwrap();
        let f = &st.files["geosite-big"];
        assert_eq!(
            (f.rules, f.etag.as_deref(), f.source),
            (10, Some("\"1\""), GeoSource::Srs)
        );
        assert!(st
            .last_error
            .as_deref()
            .unwrap()
            .contains("оставлена прежняя"));
        // A moderate change is accepted.
        put(&routes, Kind::Site, "big", test_support::srs(6), "\"3\"");
        let st = update(&dir, &s, &st).await.unwrap();
        assert_eq!(st.files["geosite-big"].rules, 6);
        assert!(st.last_error.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_old_profile_moves_from_dat_to_srs_and_unused_files_go() {
        let (base, routes, _) = mock().await;
        let dir = temp_dir();
        std::fs::write(dir.join("geosite.dat"), b"x").unwrap();
        std::fs::write(dir.join("geoip.dat"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("geo")).unwrap();
        std::fs::write(dir.join("geo/geosite-stale.srs"), b"x").unwrap();
        std::fs::write(dir.join("geo/geoip-ru.srs"), b"x").unwrap();
        let old = GeoStatus {
            updated_at: Some(1),
            sites: vec!["a".into(), "b".into()],
            ips: vec!["ru".into()],
            ..GeoStatus::default()
        };
        let s = settings(&base, &["geosite:a", "geosite:b"]);
        // No network for one of them: still on the `.dat`.
        put(&routes, Kind::Site, "a", test_support::srs(1), "\"a\"");
        let st = update(&dir, &s, &old).await.unwrap();
        assert!(st.files["geosite-b"].not_found);
        assert_eq!(st.files["geosite-b"].source, GeoSource::Dat);
        assert!(dir.join("geosite.dat").exists(), "b is only in the dat");
        assert!(!dir.join("geo/geosite-stale.srs").exists());
        assert!(dir.join("geo/geoip-ru.srs").exists(), "preset files stay");
        // Now every used category has a `.srs`: the old databases are removed.
        put(&routes, Kind::Site, "b", test_support::srs(1), "\"b\"");
        let st = update(&dir, &s, &st).await.unwrap();
        assert!(!dir.join("geosite.dat").exists() && !dir.join("geoip.dat").exists());
        assert!(st.sites.is_empty() && st.ips.is_empty());
        assert!(st.files.values().all(|f| f.source == GeoSource::Srs));
        // Databases the user asked for explicitly are kept.
        std::fs::write(dir.join("geosite.dat"), b"x").unwrap();
        let manual = GeoStatus {
            dat_manual: true,
            sites: vec!["a".into()],
            ..st
        };
        let st = update(&dir, &s, &manual).await.unwrap();
        assert!(dir.join("geosite.dat").exists() && st.sites == ["a"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn nothing_reachable_is_an_error_and_http_to_the_internet_is_refused() {
        let dir = temp_dir();
        let s = settings("http://example.com", &["geosite:a"]);
        let e = update(&dir, &s, &GeoStatus::default()).await.unwrap_err();
        assert!(e.to_string().contains("только по https://"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The plan built from downloaded rule sets passes the engine's checks, loads
    /// through `RuleSet::load` and matches.
    #[tokio::test]
    async fn the_plan_uses_rule_sets_the_engine_can_load() {
        use unbihex_engine::Config;
        let (base, routes, _) = mock().await;
        put(
            &routes,
            Kind::Site,
            "my-list",
            test_support::srs(2),
            "\"1\"",
        );
        let dir = temp_dir();
        let s = settings(&base, &["geosite:my-list", "example.org"]);
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        let geo = Geo::from_status(&dir, &st);
        let server =
            crate::links::parse_server("trojan://pw@example.com:443?sni=example.com#t").unwrap();
        let text =
            crate::plan::build_config_json(&[server], &s, &geo, crate::plan::Target::DesktopProxy)
                .unwrap();
        let cfg = Config::from_json(&text).unwrap();
        assert_eq!(cfg.route.rule_sets.len(), 1);
        assert_eq!(cfg.route.rule_sets[0].tag, "geosite-my-list");
        assert_eq!(
            cfg.route
                .rules
                .iter()
                .filter(|r| r.rule_set == ["geosite-my-list"])
                .count(),
            1
        );
        let rs = RuleSet::load(&cfg.route.rule_sets[0].path).unwrap();
        assert_eq!(rs.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn stepwise_shrinking_is_refused_against_the_maximum_and_not_refetched() {
        let (base, routes, log) = mock().await;
        let dir = temp_dir();
        let s = settings(&base, &["geosite:big"]);
        put(&routes, Kind::Site, "big", test_support::srs(10), "\"1\"");
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        put(&routes, Kind::Site, "big", test_support::srs(6), "\"2\"");
        let st = update(&dir, &s, &st).await.unwrap();
        assert_eq!(st.files["geosite-big"].rules, 6);
        assert_eq!(st.files["geosite-big"].max_rules, 10);
        // 60% of the previous version, but 30% of the maximum.
        put(&routes, Kind::Site, "big", test_support::srs(3), "\"3\"");
        let st = update(&dir, &s, &st).await.unwrap();
        let f = &st.files["geosite-big"];
        assert_eq!((f.rules, f.etag.as_deref()), (6, Some("\"2\"")));
        assert_eq!(f.rejected_etag.as_deref(), Some("\"3\""));
        assert!(st.last_error.is_some());
        // The refused version is asked for with its ETag: "not modified".
        let n = log.lock().unwrap().len();
        let st = update(&dir, &s, &st).await.unwrap();
        let l = log.lock().unwrap();
        assert_eq!(l.len(), n + 1);
        assert!(l[n].1, "conditional request");
        drop(l);
        let f = &st.files["geosite-big"];
        assert_eq!(f.rules, 6);
        assert!(f.error.is_some() && f.source == GeoSource::Srs);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_false_404_keeps_the_working_srs() {
        let (base, routes, _) = mock().await;
        let dir = temp_dir();
        let s = settings(&base, &["geosite:a"]);
        put(&routes, Kind::Site, "a", test_support::srs(2), "\"1\"");
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        routes.lock().unwrap().clear();
        let st = update(&dir, &s, &st).await.unwrap();
        let f = &st.files["geosite-a"];
        assert!(f.not_found && f.error.is_some());
        assert_eq!((f.source, f.rules), (GeoSource::Srs, 2));
        assert!(dir.join("geo/geosite-a.srs").exists());
        assert!(Geo::from_status(&dir, &st).has_site("a"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_failed_rename_does_not_stop_the_other_categories() {
        let (base, routes, _) = mock().await;
        let dir = temp_dir();
        let s = settings(&base, &["geosite:a", "geosite:b"]);
        put(&routes, Kind::Site, "a", test_support::srs(1), "\"a\"");
        put(&routes, Kind::Site, "b", test_support::srs(1), "\"b\"");
        // A directory in place of the file: the rename fails for `a` only.
        std::fs::create_dir_all(dir.join("geo/geosite-a.srs/x")).unwrap();
        let st = update(&dir, &s, &GeoStatus::default()).await.unwrap();
        assert!(st.files["geosite-a"].error.is_some());
        assert_eq!(st.files["geosite-b"].source, GeoSource::Srs);
        let _ = std::fs::remove_dir_all(dir);
    }
}
