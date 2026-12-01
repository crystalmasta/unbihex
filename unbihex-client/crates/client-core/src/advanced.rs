//! Developer mode, "Расширенные" tab: engine limits, auto-select tuning, the
//! "server does not answer" detector, the rule update interval, and a JSON merge
//! patch (RFC 7396) laid over the generated engine config.
//!
//! Everything here applies only while developer mode is on
//! ([`crate::model::Settings::advanced_effective`], [`apply_patch`] is called
//! by the plan only then). With the mode off the stored values stay but the
//! defaults rule.
//!
//! The client's own fail-closed pieces are outside the engine config and a
//! patch cannot reach them: the bypass routes for the server addresses
//! (`platform::apply_routes`, fed by the server addresses of the *patched*
//! outbounds, so they follow the servers the engine really dials), the system
//! DNS switch and the TUN routes (`Settings::tun_routes`). There is no separate
//! Kill Switch in the client. A patch can still weaken protection by changing
//! the config itself (`route.final`, rules, inbounds), which the UI warns about.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{ClientError, Result};

/// Largest accepted patch, bytes.
pub const MAX_PATCH_BYTES: usize = 64 * 1024;

/// Default `limits.max_connections`.
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
/// Default `limits.tcp_idle_secs` and `limits.udp_idle_secs`.
pub const DEFAULT_IDLE_SECS: u64 = 300;
/// Default `limits.handshake_timeout_secs`.
pub const DEFAULT_HANDSHAKE_SECS: u64 = 10;
/// Default `dns.fakeip_range`.
pub const DEFAULT_FAKEIP_RANGE: &str = "198.18.0.0/15";
/// Default balancer check interval, seconds.
pub const DEFAULT_PROBE_INTERVAL_SECS: u64 = 60;
/// Default balancer check time limit, seconds.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 5;
/// Default failure window of the "server does not answer" detector, seconds.
pub const DEFAULT_HEALTH_WINDOW_SECS: u64 = 30;
/// Default failures within the window.
pub const DEFAULT_HEALTH_FAILURES: u32 = 10;
/// Default minutes between "server does not answer" notifications.
pub const DEFAULT_HEALTH_NOTICE_MINS: u32 = 5;
/// Default days between automatic rule database updates.
pub const DEFAULT_GEO_UPDATE_DAYS: u32 = 7;

/// Values of the "Расширенные" tab; every field has a range ([`Advanced::validate`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Advanced {
    /// `limits.tcp_idle_secs`: 10–86400.
    pub tcp_idle_secs: u64,
    /// `limits.udp_idle_secs`: 10–86400.
    pub udp_idle_secs: u64,
    /// `limits.handshake_timeout_secs`: 1–120.
    pub handshake_timeout_secs: u64,
    /// `limits.max_connections`: 64–65536.
    pub max_connections: usize,
    /// `limits.socket_buffer`, bytes: 0 (the kernel decides) or 65536–16777216.
    pub socket_buffer: usize,
    /// `dns.fakeip_range`: an IPv4 network /8–/24 that does not touch the TUN's.
    pub fakeip_range: String,
    /// Balancer `probe_interval_secs`: 5–3600.
    pub probe_interval_secs: u64,
    /// Balancer `probe_timeout_secs`: 1–60.
    pub probe_timeout_secs: u64,
    /// Balancer `min_dwell_secs`: 0–86400.
    pub min_dwell_secs: u64,
    /// Balancer `switch_ratio_percent`: 1–100.
    pub switch_ratio_percent: u32,
    /// "Server does not answer": failure window, seconds: 5–600.
    pub health_window_secs: u64,
    /// Failed connections within the window that make the verdict: 2–1000.
    pub health_failures: u32,
    /// Minutes between notifications: 1–1440.
    pub health_notice_mins: u32,
    /// Days between automatic rule database updates: 1–90.
    pub geo_update_days: u32,
}

impl Default for Advanced {
    fn default() -> Self {
        Advanced {
            tcp_idle_secs: DEFAULT_IDLE_SECS,
            udp_idle_secs: DEFAULT_IDLE_SECS,
            handshake_timeout_secs: DEFAULT_HANDSHAKE_SECS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            socket_buffer: unbihex_engine::net::socket::DEFAULT_SOCKET_BUFFER,
            fakeip_range: DEFAULT_FAKEIP_RANGE.into(),
            probe_interval_secs: DEFAULT_PROBE_INTERVAL_SECS,
            probe_timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
            min_dwell_secs: unbihex_engine::config::DEFAULT_MIN_DWELL_SECS,
            switch_ratio_percent: unbihex_engine::config::DEFAULT_SWITCH_RATIO_PERCENT,
            health_window_secs: DEFAULT_HEALTH_WINDOW_SECS,
            health_failures: DEFAULT_HEALTH_FAILURES,
            health_notice_mins: DEFAULT_HEALTH_NOTICE_MINS,
            geo_update_days: DEFAULT_GEO_UPDATE_DAYS,
        }
    }
}

fn in_range<T: PartialOrd + std::fmt::Display>(name: &str, v: T, lo: T, hi: T) -> Result<()> {
    if v < lo || v > hi {
        return Err(ClientError::Input(format!(
            "{name}: допустимо от {lo} до {hi}, указано {v}"
        )));
    }
    Ok(())
}

impl Advanced {
    /// Checks every field against its range.
    pub fn validate(&self) -> Result<()> {
        in_range("Простой TCP, с", self.tcp_idle_secs, 10, 86_400)?;
        in_range("Простой UDP, с", self.udp_idle_secs, 10, 86_400)?;
        in_range(
            "Тайм-аут рукопожатия, с",
            self.handshake_timeout_secs,
            1,
            120,
        )?;
        in_range("Лимит соединений", self.max_connections, 64, 65_536)?;
        if self.socket_buffer != 0 {
            in_range(
                "Буфер сокета, байт (0 — решает система)",
                self.socket_buffer,
                65_536,
                16_777_216,
            )?;
        }
        check_fakeip_range(&self.fakeip_range)?;
        in_range(
            "Интервал проверок автовыбора, с",
            self.probe_interval_secs,
            5,
            3600,
        )?;
        in_range(
            "Тайм-аут проверки автовыбора, с",
            self.probe_timeout_secs,
            1,
            60,
        )?;
        in_range(
            "Минимальное время на сервере, с",
            self.min_dwell_secs,
            0,
            86_400,
        )?;
        in_range(
            "Доля задержки для смены, %",
            self.switch_ratio_percent,
            1,
            100,
        )?;
        in_range(
            "Окно «Сервер не отвечает», с",
            self.health_window_secs,
            5,
            600,
        )?;
        in_range(
            "Число сбоев «Сервер не отвечает»",
            self.health_failures,
            2,
            1000,
        )?;
        in_range(
            "Пауза между уведомлениями, мин",
            self.health_notice_mins,
            1,
            1440,
        )?;
        in_range("Обновление баз правил, дней", self.geo_update_days, 1, 90)?;
        Ok(())
    }

    /// The `limits` object of the engine config: only what differs from the default.
    pub fn limits_json(&self) -> Option<Value> {
        let d = Advanced::default();
        let mut m = Map::new();
        let mut put = |k: &str, differs: bool, v: Value| {
            if differs {
                m.insert(k.into(), v);
            }
        };
        put(
            "tcp_idle_secs",
            self.tcp_idle_secs != d.tcp_idle_secs,
            self.tcp_idle_secs.into(),
        );
        put(
            "udp_idle_secs",
            self.udp_idle_secs != d.udp_idle_secs,
            self.udp_idle_secs.into(),
        );
        put(
            "handshake_timeout_secs",
            self.handshake_timeout_secs != d.handshake_timeout_secs,
            self.handshake_timeout_secs.into(),
        );
        put(
            "max_connections",
            self.max_connections != d.max_connections,
            self.max_connections.into(),
        );
        put(
            "socket_buffer",
            self.socket_buffer != d.socket_buffer,
            self.socket_buffer.into(),
        );
        (!m.is_empty()).then_some(Value::Object(m))
    }

    /// `true` when the fake IP range is not the default.
    pub fn custom_fakeip(&self) -> bool {
        self.fakeip_range.trim() != DEFAULT_FAKEIP_RANGE
    }

    /// The detector's parameters.
    pub fn health(&self) -> crate::health::Params {
        crate::health::Params {
            window_ms: self.health_window_secs * 1000,
            threshold: self.health_failures as usize,
            notice_every_ms: u64::from(self.health_notice_mins) * 60_000,
        }
    }

    /// Seconds between automatic rule database updates.
    pub fn geo_update_secs(&self) -> u64 {
        u64::from(self.geo_update_days) * 24 * 3600
    }
}

/// Special-purpose ranges a fake-IP network must not touch, with the reason.
const FAKEIP_FORBIDDEN: &[(&str, &str)] = &[
    ("0.0.0.0/8", "«этой сети» 0.0.0.0/8"),
    ("127.0.0.0/8", "loopback 127.0.0.0/8"),
    ("224.0.0.0/4", "multicast 224.0.0.0/4"),
    ("240.0.0.0/4", "зарезервированным 240.0.0.0/4 (и broadcast)"),
    ("169.254.0.0/16", "link-local 169.254.0.0/16"),
    ("10.0.0.0/8", "частной сетью 10.0.0.0/8"),
    ("172.16.0.0/12", "частной сетью 172.16.0.0/12"),
    ("192.168.0.0/16", "частной сетью 192.168.0.0/16"),
    ("100.64.0.0/10", "CGNAT 100.64.0.0/10"),
];

/// The only blocks a fake-IP network may lie in: not routed on the public
/// Internet (benchmarking and the documentation ranges).
const FAKEIP_ALLOWED: &[&str] = &["198.18.0.0/15", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"];

fn net(s: &str) -> Ipv4Net {
    s.parse().expect("constant network")
}

fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// An IPv4 network /8–/24 that does not overlap the TUN's address, the special
/// ranges (loopback, multicast, link-local, private, CGNAT) and is not routed
/// on the public Internet.
pub fn check_fakeip_range(s: &str) -> Result<()> {
    let n: Ipv4Net = s.trim().parse().map_err(|_| {
        ClientError::Input(format!(
            "Диапазон fake-IP: «{s}» не похоже на IPv4-сеть вида 198.18.0.0/15"
        ))
    })?;
    if !(8..=24).contains(&n.prefix_len()) {
        return Err(ClientError::Input(
            "Диапазон fake-IP: длина префикса от /8 до /24".into(),
        ));
    }
    if n.trunc() != n {
        return Err(ClientError::Input(format!(
            "Диапазон fake-IP: сеть должна начинаться с {}",
            n.trunc()
        )));
    }
    let tun: Ipv4Addr = crate::plan::TUN_ADDRESS
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 199, 233, 1));
    if n.contains(&tun) || n.contains(&Ipv4Addr::new(10, 199, 233, 2)) {
        return Err(ClientError::Input(
            "Диапазон fake-IP пересекается с адресами туннеля".into(),
        ));
    }
    for (range, what) in FAKEIP_FORBIDDEN {
        if overlaps(&n, &net(range)) {
            return Err(ClientError::Input(format!(
                "Диапазон fake-IP пересекается с {what}; используйте 198.18.0.0/15 или его подсеть"
            )));
        }
    }
    if !FAKEIP_ALLOWED.iter().any(|a| net(a).contains(&n)) {
        return Err(ClientError::Input(
            "Диапазон fake-IP: нужна сеть, не маршрутизируемая в интернете (198.18.0.0/15 или его подсеть)".into(),
        ));
    }
    Ok(())
}

/// [`check_fakeip_range`] plus: the range holds none of the servers' IP
/// literals (`host` of a server), or their traffic would loop into fake IPs.
pub fn check_fakeip_servers<'a>(s: &str, hosts: impl IntoIterator<Item = &'a str>) -> Result<()> {
    check_fakeip_range(s)?;
    let n: Ipv4Net = s.trim().parse().map_err(|_| ClientError::Input("Диапазон fake-IP: неверная сеть".into()))?;
    for h in hosts {
        if let Ok(ip) = h.trim().trim_matches(['[', ']']).parse::<Ipv4Addr>()
            && n.contains(&ip)
        {
            return Err(ClientError::Input(format!(
                "Диапазон fake-IP содержит адрес сервера {ip}"
            )));
        }
    }
    Ok(())
}

/// Checks the text of a merge patch: empty, or a JSON object of a sane size.
pub fn check_patch_text(text: &str) -> Result<Option<Value>> {
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    if t.len() > MAX_PATCH_BYTES {
        return Err(ClientError::Input(format!(
            "Переопределения конфига: больше {} КиБ",
            MAX_PATCH_BYTES / 1024
        )));
    }
    let v: Value = serde_json::from_str(t)
        .map_err(|e| ClientError::Input(format!("Переопределения конфига: неверный JSON: {e}")))?;
    if !v.is_object() {
        return Err(ClientError::Input(
            "Переопределения конфига: нужен JSON-объект ({…}); иное заменило бы весь конфиг".into(),
        ));
    }
    Ok(Some(v))
}

/// RFC 7396 JSON Merge Patch: `patch` over `target`. `null` removes a key;
/// objects merge, anything else (arrays included) replaces.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(p) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    if let Value::Object(t) = target {
        for (k, v) in p {
            if v.is_null() {
                t.remove(k);
            } else {
                merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
    }
}

/// `config` with the patch text laid over it, when there is one.
pub fn apply_patch(config: Value, patch_text: &str) -> Result<Value> {
    let Some(patch) = check_patch_text(patch_text)? else {
        return Ok(config);
    };
    let mut config = config;
    merge_patch(&mut config, &patch);
    Ok(config)
}

/// What a patch weakens: differences between the config before and after it that
/// let traffic past the server or drop the blocking, as messages for the user.
/// Empty when the patch weakens nothing.
pub fn patch_weakenings(before: &Value, after: &Value) -> Vec<String> {
    const LEAK: &str = "Патч пустит трафик мимо сервера";
    let mut out = Vec::new();
    let final_of = |v: &Value| v["route"]["final"].as_str().map(str::to_string);
    if final_of(after).as_deref() == Some("direct") && final_of(before).as_deref() != Some("direct") {
        out.push(format!("{LEAK}: route.final = direct"));
    }
    let rules = |v: &Value| v["route"]["rules"].as_array().cloned().unwrap_or_default();
    let (rb, ra) = (rules(before), rules(after));
    let outbound = |r: &Value| r["outbound"].as_str().unwrap_or("").to_string();
    let blocks = |rs: &[Value]| rs.iter().filter(|r| outbound(r) == "block").count();
    let emptied = |rs: &[Value]| {
        rs.iter()
            .filter(|r| outbound(r) == "block")
            .filter(|r| r.as_object().is_none_or(|o| o.len() <= 1))
            .count()
    };
    if blocks(&ra) < blocks(&rb) {
        out.push(format!(
            "Патч отключит блокировку: правил с outbound block было {}, стало {}",
            blocks(&rb),
            blocks(&ra)
        ));
    } else if emptied(&ra) > emptied(&rb) {
        out.push("Патч отключит блокировку: правило block лишено условий".into());
    }
    // The same match, the outbound changed from a proxy to direct.
    let key = |r: &Value| {
        let mut r = r.clone();
        if let Some(o) = r.as_object_mut() {
            o.remove("outbound");
        }
        r.to_string()
    };
    let is_proxy = |o: &str| !matches!(o, "" | "direct" | "block");
    let mut seen = std::collections::HashSet::new();
    for r in rb.iter().filter(|r| is_proxy(&outbound(r))) {
        let k = key(r);
        if ra.iter().any(|a| key(a) == k && outbound(a) == "direct") && seen.insert(k.clone()) {
            out.push(format!("{LEAK}: правило {k} теперь ведёт в direct"));
        }
    }
    let tun_routes = |v: &Value| {
        v["inbounds"]
            .as_array()
            .is_some_and(|a| a.iter().any(|i| i["type"] == "tun" && i["auto_route"].as_bool().unwrap_or(false)))
    };
    if tun_routes(before) && !tun_routes(after) {
        out.push(format!("{LEAK}: у туннеля выключен auto_route"));
    }
    let detours = |v: &Value| -> Vec<(String, String)> {
        let Some(obs) = v["outbounds"].as_array() else {
            return Vec::new();
        };
        let direct: Vec<&str> = obs
            .iter()
            .filter(|o| o["type"] == "direct")
            .filter_map(|o| o["tag"].as_str())
            .collect();
        obs.iter()
            .filter_map(|o| Some((o["tag"].as_str()?.to_string(), o["detour"].as_str()?.to_string())))
            .filter(|(_, d)| direct.contains(&d.as_str()))
            .collect()
    };
    let old = detours(before);
    for (tag, d) in detours(after) {
        if !old.contains(&(tag.clone(), d.clone())) {
            out.push(format!("{LEAK}: outbound «{tag}» ведёт через {d} (detour)"));
        }
    }
    out
}

/// Keys whose values are secrets in an engine config.
const SECRET_KEYS: &[&str] = &[
    "uuid",
    "password",
    "salamander_password",
    "private_key",
    "public_key",
    "short_id",
    "short_ids",
    "pbk",
    "sid",
    "username",
    "id",
    "key",
    "token",
    "auth",
    "secret",
    "psk",
    "obfs",
    "obfs_password",
];

/// Keys holding a share link (`link` outbound): kept readable except for what is secret in it.
const LINK_KEYS: &[&str] = &["url", "link"];

/// Query parameters of a share link that are secrets.
const LINK_SECRET_PARAMS: &[&str] = &[
    "pbk",
    "sid",
    "password",
    "obfs-password",
    "obfs",
    "key",
    "id",
    "uuid",
    "token",
    "psk",
    "auth",
    "seed",
    "pqv",
    "spx",
    "secret",
    "user",
    "username",
    "path",
    "servicename",
    "service_name",
    "host",
    "authority",
    "headers",
];

/// A share link with the login part and the secret parameters masked, so the
/// scheme, host, port and the rest of the options still show. A link without a
/// readable host (`vmess://` base64) is masked whole.
pub fn mask_link(s: &str) -> String {
    let Some((scheme, rest)) = s.split_once("://") else {
        return "***".into();
    };
    let (body, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };
    let (main, query) = match body.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (body, None),
    };
    let main = match main.rsplit_once('@') {
        Some((_, host)) => format!("***@{host}"),
        None if main.contains(':') || scheme.starts_with("http") => main.to_string(),
        None => "***".to_string(),
    };
    let mut out = format!("{scheme}://{main}");
    if let Some(q) = query {
        let masked: Vec<String> = q
            .split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, _)) if LINK_SECRET_PARAMS.contains(&k.to_ascii_lowercase().as_str()) => {
                    format!("{k}=***")
                }
                _ => kv.to_string(),
            })
            .collect();
        out.push('?');
        out.push_str(&masked.join("&"));
    }
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// A copy of `v` with the values of secret keys replaced by `***` (strings, and
/// the strings of arrays or objects under such a key).
pub fn mask_secrets(v: &Value) -> Value {
    fn all(v: &Value) -> Value {
        match v {
            Value::String(_) => Value::String("***".into()),
            Value::Array(a) => Value::Array(a.iter().map(all).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), all(v))).collect()),
            other => other.clone(),
        }
    }
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    let key = k.to_ascii_lowercase();
                    let masked = match v {
                        Value::String(s) if LINK_KEYS.contains(&key.as_str()) => {
                            Value::String(mask_link(s))
                        }
                        _ if SECRET_KEYS.contains(&key.as_str()) => all(v),
                        _ => mask_secrets(v),
                    };
                    (k.clone(), masked)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(mask_secrets).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_valid_and_change_nothing() {
        let a = Advanced::default();
        a.validate().unwrap();
        assert!(a.limits_json().is_none());
        assert!(!a.custom_fakeip());
        assert_eq!(a.geo_update_secs(), crate::geo::UPDATE_EVERY);
        let h = a.health();
        assert_eq!(
            (h.window_ms, h.threshold, h.notice_every_ms),
            (
                crate::health::WINDOW_MS,
                crate::health::THRESHOLD,
                crate::health::NOTICE_EVERY_MS
            )
        );
    }

    /// The tab's `def` values in the UI (`advanced-fields.js`) are the Rust defaults.
    #[test]
    fn the_ui_defaults_match_the_rust_ones() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../app/ui/pages/settings/advanced-fields.js");
        let Ok(js) = std::fs::read_to_string(&path) else {
            return; // a build without the UI sources next to the crate
        };
        let adv = serde_json::to_value(Advanced::default()).unwrap();
        for (key, v) in adv.as_object().unwrap() {
            let def = match v {
                Value::String(s) => format!("\"{s}\""),
                other => other.to_string(),
            };
            let line = format!("key: \"{key}\", def: {def},");
            assert!(js.contains(&line), "advanced-fields.js lacks `{line}`");
        }
        let s = crate::model::Settings::default();
        for line in [
            format!("key: \"tun_name\", def: \"{}\",", s.tun_name),
            format!("key: \"tun_routes\", def: {},", s.tun_routes),
            "key: \"default_interface\", def: null,".to_string(),
            "key: \"default_mark\", def: null,".to_string(),
        ] {
            assert!(js.contains(&line), "advanced-fields.js lacks `{line}`");
        }
        assert!(s.default_interface.is_none() && s.default_mark.is_none());
        // And the fields of the tab are exactly the struct's.
        let keys = js.matches("{ key: \"").count();
        assert_eq!(keys, adv.as_object().unwrap().len() + 4);
    }

    #[test]
    fn ranges_are_enforced() {
        type Change = Box<dyn Fn(&mut Advanced)>;
        let bad: Vec<Change> = vec![
            Box::new(|a| a.tcp_idle_secs = 9),
            Box::new(|a| a.udp_idle_secs = 86_401),
            Box::new(|a| a.handshake_timeout_secs = 0),
            Box::new(|a| a.max_connections = 63),
            Box::new(|a| a.socket_buffer = 1000),
            Box::new(|a| a.socket_buffer = 20_000_000),
            Box::new(|a| a.fakeip_range = "198.18.0.0/25".into()),
            Box::new(|a| a.fakeip_range = "198.18.0.1/15".into()),
            Box::new(|a| a.fakeip_range = "10.0.0.0/8".into()),
            Box::new(|a| a.fakeip_range = "nope".into()),
            Box::new(|a| a.probe_interval_secs = 4),
            Box::new(|a| a.probe_timeout_secs = 61),
            Box::new(|a| a.min_dwell_secs = 86_401),
            Box::new(|a| a.switch_ratio_percent = 0),
            Box::new(|a| a.switch_ratio_percent = 101),
            Box::new(|a| a.health_window_secs = 4),
            Box::new(|a| a.health_failures = 1),
            Box::new(|a| a.health_notice_mins = 0),
            Box::new(|a| a.geo_update_days = 91),
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut a = Advanced::default();
            f(&mut a);
            assert!(a.validate().is_err(), "case {i}");
        }
        let mut a = Advanced {
            socket_buffer: 131_072,
            fakeip_range: "198.18.0.0/16".into(),
            ..Advanced::default()
        };
        a.min_dwell_secs = 0;
        a.validate().unwrap();
        let l = a.limits_json().unwrap();
        assert_eq!(l, json!({"socket_buffer": 131_072}));
        assert!(a.custom_fakeip());
    }

    #[test]
    fn merge_patch_follows_rfc_7396() {
        // The examples of RFC 7396, appendix A.
        let cases = [
            (json!({"a":"b"}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"b"}), json!({"b":"c"}), json!({"a":"b","b":"c"})),
            (json!({"a":"b"}), json!({"a":null}), json!({})),
            (
                json!({"a":"b","b":"c"}),
                json!({"a":null}),
                json!({"b":"c"}),
            ),
            (json!({"a":["b"]}), json!({"a":"c"}), json!({"a":"c"})),
            (json!({"a":"c"}), json!({"a":["b"]}), json!({"a":["b"]})),
            (
                json!({"a":{"b":"c"}}),
                json!({"a":{"b":"d","c":null}}),
                json!({"a":{"b":"d"}}),
            ),
            (json!({"a":[{"b":"c"}]}), json!({"a":[1]}), json!({"a":[1]})),
            (json!(["a", "b"]), json!(["c", "d"]), json!(["c", "d"])),
            (json!({"a":"b"}), json!(["c"]), json!(["c"])),
            (json!({"a":"foo"}), json!(null), json!(null)),
            (json!({"e":null}), json!({"a":1}), json!({"e":null,"a":1})),
            (json!([1, 2]), json!({"a":"b","c":null}), json!({"a":"b"})),
            (
                json!({}),
                json!({"a":{"bb":{"ccc":null}}}),
                json!({"a":{"bb":{}}}),
            ),
        ];
        for (mut target, patch, want) in cases {
            merge_patch(&mut target, &patch);
            assert_eq!(target, want, "patch {patch}");
        }
    }

    #[test]
    fn a_patch_text_must_be_a_small_json_object() {
        assert!(check_patch_text("  ").unwrap().is_none());
        assert!(check_patch_text(r#"{"limits":{"max_connections":100}}"#)
            .unwrap()
            .is_some());
        for bad in ["[1]", "null", "7", "{", r#"{"a":"#] {
            assert!(check_patch_text(bad).is_err(), "{bad}");
        }
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_PATCH_BYTES));
        assert!(check_patch_text(&big).is_err());
    }

    #[test]
    fn share_links_keep_the_host_and_lose_the_secrets() {
        let l = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443?security=reality&pbk=PUB&sid=ab12&sni=x.example&flow=xtls-rprx-vision#My%20server";
        assert_eq!(
            mask_link(l),
            "vless://***@a.example:443?security=reality&pbk=***&sid=***&sni=x.example&flow=xtls-rprx-vision#My%20server"
        );
        assert_eq!(mask_link("vmess://eyJhZGQiOiJ4In0="), "vmess://***");
        assert_eq!(mask_link("not a link"), "***");
        assert_eq!(
            mask_link("https://example.com/rules.srs"),
            "https://example.com/rules.srs"
        );
    }

    #[test]
    fn fakeip_special_and_private_ranges_are_refused() {
        for ok in ["198.18.0.0/15", "198.18.0.0/16", "198.19.0.0/24", "192.0.2.0/24", "203.0.113.0/24"] {
            check_fakeip_range(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "127.0.0.0/8",
            "0.0.0.0/8",
            "224.0.0.0/8",
            "239.1.0.0/16",
            "240.0.0.0/8",
            "255.255.255.0/24",
            "169.254.0.0/16",
            "10.0.0.0/8",
            "10.5.0.0/16",
            "172.16.0.0/12",
            "172.20.0.0/16",
            "192.168.0.0/16",
            "192.168.5.0/24",
            "100.64.0.0/10",
            "100.100.0.0/16",
            "8.8.0.0/16",
        ] {
            let e = check_fakeip_range(bad).expect_err(bad).to_string();
            assert!(e.contains("fake-IP"), "{bad}: {e}");
        }
    }

    #[test]
    fn fakeip_range_avoids_server_addresses() {
        check_fakeip_servers("198.18.0.0/15", ["example.com", "203.0.113.9", "::1"]).unwrap();
        let e = check_fakeip_servers("198.18.0.0/15", ["example.com", "198.19.4.4"]).unwrap_err();
        assert!(e.to_string().contains("198.19.4.4"));
        assert!(check_fakeip_servers("198.18.0.0/16", ["198.19.4.4"]).is_ok());
    }

    #[test]
    fn links_mask_path_and_service_name_tokens() {
        assert_eq!(
            mask_link("vless://u@a.example:443?type=ws&path=%2Fsecret-tok&host=h.example&sni=x.example#Name"),
            "vless://***@a.example:443?type=ws&path=***&host=***&sni=x.example#Name"
        );
        assert_eq!(
            mask_link("vless://u@a.example:443?type=grpc&serviceName=tok123&mode=gun#gRPC"),
            "vless://***@a.example:443?type=grpc&serviceName=***&mode=gun#gRPC"
        );
        assert_eq!(
            mask_link("trojan://pw@a.example:443?type=ws&path=/tok&sni=x#T"),
            "trojan://***@a.example:443?type=ws&path=***&sni=x#T"
        );
        assert_eq!(mask_link("vmess://eyJwYXRoIjoiL3RvayJ9"), "vmess://***");
    }

    fn cfg() -> Value {
        json!({
            "inbounds": [{"type": "tun", "auto_route": true}],
            "outbounds": [
                {"type": "vless", "tag": "proxy"},
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {"final": "proxy", "rules": [
                {"domain": ["ads.example"], "outbound": "block"},
                {"domain": ["a.example"], "outbound": "proxy"}
            ]}
        })
    }

    fn weaken(patch: Value) -> Vec<String> {
        let mut after = cfg();
        merge_patch(&mut after, &patch);
        patch_weakenings(&cfg(), &after)
    }

    #[test]
    fn harmless_patches_have_no_warnings() {
        assert!(weaken(json!({"limits": {"max_connections": 99}})).is_empty());
        assert!(weaken(json!({"route": {"final": "proxy"}})).is_empty());
        assert!(weaken(json!({"inbounds": [{"type": "tun", "auto_route": true}]})).is_empty());
    }

    #[test]
    fn weakening_patches_are_named() {
        let w = weaken(json!({"route": {"final": "direct"}}));
        assert_eq!(w, ["Патч пустит трафик мимо сервера: route.final = direct"]);
        let w = weaken(json!({"route": {"rules": []}}));
        assert!(w.iter().any(|m| m.contains("блокировку") && m.contains("было 1, стало 0")), "{w:?}");
        let w = weaken(json!({"route": {"rules": [{"outbound": "block"}, {"domain": ["a.example"], "outbound": "proxy"}]}}));
        assert!(w.iter().any(|m| m.contains("лишено условий")), "{w:?}");
        let w = weaken(json!({"route": {"rules": [
            {"domain": ["ads.example"], "outbound": "block"},
            {"domain": ["a.example"], "outbound": "direct"}
        ]}}));
        assert!(w.len() == 1 && w[0].contains("мимо сервера") && w[0].contains("direct"), "{w:?}");
        let w = weaken(json!({"inbounds": [{"type": "tun", "auto_route": false}]}));
        assert!(w.iter().any(|m| m.contains("auto_route")), "{w:?}");
        let w = weaken(json!({"outbounds": [
            {"type": "vless", "tag": "proxy", "detour": "direct"},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"}
        ]}));
        assert!(w.iter().any(|m| m.contains("detour")), "{w:?}");
        // An already weak config is not reported again.
        let mut weak = cfg();
        weak["route"]["final"] = json!("direct");
        assert!(patch_weakenings(&weak, &weak).is_empty());
    }

    #[test]
    fn secrets_are_masked_everywhere() {
        let v = json!({
            "outbounds": [{
                "type": "vless", "tag": "proxy", "server": "a.example", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                "reality": {"public_key": "PBK", "short_id": "abcd", "server_name": "x.example"},
                "tls": {"enabled": true}
            }, {"type": "trojan", "password": "hunter2hunter2"}, {"type": "x", "short_ids": ["a", "b"]}],
            "route": {"final": "proxy"}
        });
        let m = mask_secrets(&v);
        let text = m.to_string();
        for s in ["b831381d", "PBK", "abcd", "hunter2", "\"a\",\"b\""] {
            assert!(!text.contains(s), "{s} in {text}");
        }
        assert_eq!(m["outbounds"][0]["server"], "a.example");
        assert_eq!(m["outbounds"][0]["reality"]["server_name"], "x.example");
        assert_eq!(m["outbounds"][0]["uuid"], "***");
        assert_eq!(m["outbounds"][2]["short_ids"], json!(["***", "***"]));
        assert_eq!(m["route"]["final"], "proxy");
    }
}
