//! Builds the engine config (SPEC §5) for a server, the settings and the platform.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::{Value, json};
use uuid::Uuid;
use unbihex_engine::Config;
use unbihex_engine::config::DnsUpstream;

use crate::chain::hop_tag;
use crate::error::{ClientError, Result};
use crate::geo::{Geo, Kind};
use crate::links::outbound_json_with;
use crate::model::{AutoSelect, RoutingMode, Server, Settings};

/// Where the config will run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Desktop, local SOCKS/HTTP proxy only (system proxy or manual).
    DesktopProxy,
    /// Desktop, TUN device plus the local proxy ports.
    DesktopTun,
    /// Android/iOS: the OS gives a TUN descriptor.
    Mobile,
    /// Android without the VPN service: one SOCKS5/HTTP port (#55).
    MobileProxy,
}

impl Target {
    fn has_tun(self) -> bool {
        matches!(self, Target::DesktopTun | Target::Mobile)
    }
}

/// TUN addresses shared with the mobile VPN services (SPEC §5.3).
pub const TUN_ADDRESS: &str = "10.199.233.1";
/// Prefix length of [`TUN_ADDRESS`].
pub const TUN_PREFIX: u8 = 30;
/// IPv6 TUN address, so IPv6 traffic goes into the tunnel too.
pub const TUN_ADDRESS6: &str = "fdb5:2f3c:9a17::1";
/// Prefix length of [`TUN_ADDRESS6`].
pub const TUN_PREFIX6: u8 = 126;
/// The fake DNS server inside the TUN.
pub const TUN_DNS: &str = "10.199.233.2";
/// Desktop TUN interface name.
pub const TUN_NAME: &str = "unbihex0";

/// Russian top-level domains.
const RU_TLDS: &[&str] = &["ru", "su", "рф", "москва", "moscow", "рус", "дети", "tatar"];

/// Russian services that live on other TLDs or CDNs.
const RU_SERVICES: &[&str] = &[
    "yandex.net",
    "yandex.com",
    "yandex.by",
    "yandex.kz",
    "yastatic.net",
    "yandexcloud.net",
    "ya.cc",
    "vk.com",
    "vk.me",
    "vkuser.net",
    "vkuseraudio.net",
    "vkuservideo.net",
    "userapi.com",
    "vk-cdn.net",
    "mycdn.me",
    "ok.me",
    "sberbank.com",
    "tinkoff.com",
    "avito.st",
    "kaspersky.com",
    "1c.com",
];

/// A list entry: domain (with subdomains), `full:domain`, `keyword:text`, IP or CIDR,
/// `geosite:category`, `geoip:code`.
#[derive(Default)]
struct Matchers {
    domain: Vec<String>,
    suffix: Vec<String>,
    keyword: Vec<String>,
    cidr: Vec<String>,
    geosite: Vec<String>,
    geoip: Vec<String>,
}

impl Matchers {
    fn from_entries<'a>(entries: impl IntoIterator<Item = &'a str>) -> Self {
        let mut m = Matchers::default();
        for raw in entries {
            let e = raw.trim();
            if e.is_empty() || e.starts_with('#') {
                continue;
            }
            if let Ok(net) = e.parse::<IpNet>() {
                m.cidr.push(net.to_string());
            } else if let Ok(ip) = e.parse::<IpAddr>() {
                m.cidr.push(IpNet::from(ip).to_string());
            } else if let Some(c) = e.strip_prefix("geosite:") {
                m.geosite.push(c.trim().to_lowercase());
            } else if let Some(c) = e.strip_prefix("geoip:") {
                m.geoip.push(c.trim().to_lowercase());
            } else if let Some(k) = e.strip_prefix("keyword:") {
                m.keyword.push(k.trim().to_lowercase());
            } else if let Some(d) = e.strip_prefix("full:") {
                m.domain.push(clean_domain(d));
            } else {
                let d = e.strip_prefix("domain:").unwrap_or(e);
                // Accept pasted URLs too: https://www.example.com/path → example.com.
                let d = d.split("://").last().unwrap_or(d);
                let d = d.split(['/', '?', '#']).next().unwrap_or(d);
                let d = d.rsplit_once(':').map_or(d, |(h, p)| {
                    if p.chars().all(|c| c.is_ascii_digit()) { h } else { d }
                });
                let d = clean_domain(d);
                if !d.is_empty() {
                    m.suffix.push(d);
                }
            }
        }
        m
    }

    /// Up to two rules (domains, then networks) sending matches to `outbound`.
    fn rules(&self, outbound: &str, geo: &Geo) -> Vec<Value> {
        let mut out = Vec::new();
        if !(self.domain.is_empty() && self.suffix.is_empty() && self.keyword.is_empty()) {
            let mut r = json!({ "outbound": outbound });
            if !self.domain.is_empty() {
                r["domain"] = json!(self.domain);
            }
            if !self.suffix.is_empty() {
                r["domain_suffix"] = json!(self.suffix);
            }
            if !self.keyword.is_empty() {
                r["domain_keyword"] = json!(self.keyword);
            }
            out.push(r);
        }
        if !self.cidr.is_empty() {
            out.push(json!({ "ip_cidr": self.cidr, "outbound": outbound }));
        }
        // A category with a cached `.srs` goes through `rule_set`, the rest through the `.dat`.
        let mut sets = Vec::new();
        let (mut dat_sites, mut dat_ips) = (Vec::new(), Vec::new());
        for (kind, names, dat) in [
            (Kind::Site, &self.geosite, &mut dat_sites),
            (Kind::Ip, &self.geoip, &mut dat_ips),
        ] {
            for c in names {
                let tag = kind.tag(c);
                if geo.srs.contains_key(&tag) {
                    sets.push(tag);
                } else {
                    dat.push(c.clone());
                }
            }
        }
        if !dat_sites.is_empty() {
            out.push(json!({ "geosite": dat_sites, "outbound": outbound }));
        }
        if !dat_ips.is_empty() {
            out.push(json!({ "geoip": dat_ips, "outbound": outbound }));
        }
        if !sets.is_empty() {
            out.push(json!({ "rule_set": sets, "outbound": outbound }));
        }
        out
    }

    /// Checks that the databases have every referenced category.
    fn check(&self, geo: &Geo) -> Result<()> {
        for (kind, names) in [(Kind::Site, &self.geosite), (Kind::Ip, &self.geoip)] {
            if let Some(c) = names.iter().find(|c| !geo.has(kind, c)) {
                return Err(ClientError::Input(geo.unavailable(kind, c)));
            }
        }
        Ok(())
    }
}

/// The categories the current settings refer to: the user's lists and the
/// routing preset. Only these are downloaded.
pub fn used_categories(settings: &Settings) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut sites = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let lists = [&settings.block_list, &settings.proxy_list, &settings.direct_list];
    for list in lists {
        let m = Matchers::from_entries(list.iter().map(String::as_str));
        sites.extend(m.geosite);
        ips.extend(m.geoip);
    }
    match settings.routing {
        RoutingMode::BypassRu => {
            sites.insert("category-ru".into());
            ips.insert("ru".into());
        }
        RoutingMode::BlockedOnly => {
            sites.insert("ru-blocked".into());
            ips.insert("ru-blocked".into());
        }
        RoutingMode::Global | RoutingMode::OnlyListed => {}
    }
    sites.retain(|n| crate::geo::valid_name(n));
    ips.retain(|n| crate::geo::valid_name(n));
    (sites, ips)
}

fn clean_domain(d: &str) -> String {
    d.trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_lowercase()
}

/// `1.1.1.1` or `1.1.1.1:53` or `[2606:4700::1111]:53` → socket address.
pub fn parse_dns(s: &str) -> Option<DnsUpstream> {
    s.trim().parse().ok()
}

fn push_list<'a>(
    rules: &mut Vec<Value>,
    geo: &Geo,
    entries: impl IntoIterator<Item = &'a str>,
    outbound: &str,
) -> Result<()> {
    let m = Matchers::from_entries(entries);
    m.check(geo)?;
    rules.extend(m.rules(outbound, geo));
    Ok(())
}

/// The user's private-answer names, without blank lines.
fn private_names(settings: &Settings) -> Vec<&str> {
    settings
        .private_names
        .iter()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .collect()
}

/// The preset's categories that are missing: its rules are skipped (more goes
/// through the VPN, or less of the blocked is reached), the connection is kept.
pub fn preset_warnings(settings: &Settings, geo: &Geo) -> Vec<String> {
    let wanted: &[(Kind, &str)] = match settings.routing {
        RoutingMode::BypassRu => &[(Kind::Site, "category-ru"), (Kind::Ip, "ru")],
        RoutingMode::BlockedOnly => &[(Kind::Site, "ru-blocked"), (Kind::Ip, "ru-blocked")],
        RoutingMode::Global | RoutingMode::OnlyListed => &[],
    };
    wanted
        .iter()
        .filter(|(k, n)| !geo.has(*k, n))
        .map(|(k, n)| format!("правила пресета не применены: категория {}:{n} недоступна", k.prefix()))
        .collect()
}

fn routing_rules(
    settings: &Settings,
    geo: &Geo,
    target: Target,
) -> Result<(Vec<Value>, &'static str)> {
    let mut rules = Vec::new();
    fn list(v: &[String]) -> impl Iterator<Item = &str> {
        v.iter().map(String::as_str)
    }
    // The user's lists first (issue #24): block, always through VPN, always direct;
    // then the LAN and other private addresses, then the routing mode.
    push_list(&mut rules, geo, list(&settings.block_list), "block")?;
    push_list(&mut rules, geo, list(&settings.proxy_list), "proxy")?;
    push_list(&mut rules, geo, list(&settings.direct_list), "direct")?;
    rules.push(json!({ "ip_private": true, "outbound": "direct" }));
    // After the user's own lists: a site sent direct or through the proxy stays
    // reachable. Exact names, as hosts lists mean them.
    if settings.adblock
        && let Some(path) = &geo.adblock
    {
        let domains = crate::adblock::load(path);
        if !domains.is_empty() {
            rules.push(json!({ "domain": domains, "outbound": "block" }));
        }
    }
    match settings.routing {
        RoutingMode::BypassRu => {
            push_list(&mut rules, geo, RU_TLDS.iter().chain(RU_SERVICES).copied(), "direct")?;
            // The databases cover many more Russian sites and all Russian addresses.
            if geo.has_site("category-ru") {
                push_list(&mut rules, geo, ["geosite:category-ru"], "direct")?;
            }
            if geo.has_ip("ru") {
                push_list(&mut rules, geo, ["geoip:ru"], "direct")?;
            }
        }
        RoutingMode::BlockedOnly => {
            let mut any = false;
            for (have, entry) in [
                (geo.has_site("ru-blocked"), "geosite:ru-blocked"),
                (geo.has_ip("ru-blocked"), "geoip:ru-blocked"),
            ] {
                if have {
                    push_list(&mut rules, geo, [entry], "proxy")?;
                    any = true;
                }
            }
            if !any {
                return Err(ClientError::Input(
                    "для режима «Только заблокированные» скачайте базы правил (Настройки → Базы правил)"
                        .into(),
                ));
            }
        }
        RoutingMode::Global | RoutingMode::OnlyListed => {}
    }
    let final_outbound = match settings.routing {
        RoutingMode::OnlyListed | RoutingMode::BlockedOnly => "direct",
        RoutingMode::Global | RoutingMode::BypassRu => "proxy",
    };
    // QUIC through a TCP tunnel is slow; blocking it makes browsers fall back to TCP.
    if target.has_tun() && final_outbound == "proxy" {
        rules.push(json!({ "network": "udp", "port": [443], "outbound": "block" }));
    }
    Ok((rules, final_outbound))
}

/// The proxy outbound, with ClientHello fragmentation when enabled.
/// Most servers in an auto-select group: each one is checked every minute.
pub const MAX_GROUP: usize = 20;

/// Tag of the `n`-th server of an auto-select group; the balancer itself is `proxy`.
pub fn member_tag(n: usize) -> String {
    format!("proxy-{n}")
}

/// The servers that go into the engine: the first one, or with auto-select on
/// up to [`MAX_GROUP`] of them.
pub fn auto_group<'a>(servers: &'a [Server], settings: &Settings) -> &'a [Server] {
    let n = match settings.auto_select {
        AutoSelect::Off => 1,
        AutoSelect::Fallback | AutoSelect::LeastPing => MAX_GROUP,
    };
    &servers[..servers.len().min(n)]
}

/// The `proxy` outbound: one server, or a balancer over the group (SPEC §11.16).
/// A member reached through other servers brings their outbounds (`via-<id>`,
/// one per server however many members use it) and a `detour` to them
/// (SPEC §11.19). Those are not balancer members.
fn proxy_outbounds(servers: &[Server], settings: &Settings) -> Result<Vec<Value>> {
    let group = auto_group(servers, settings);
    let mut hops = Vec::new();
    let mut seen = HashSet::new();
    let mut out = match group {
        [] => return Err(ClientError::State("выберите сервер".into())),
        [one] => vec![proxy_outbound(one, settings, &mut hops, &mut seen)?],
        _ => {
            let mut out = Vec::with_capacity(group.len() + 1);
            for (n, s) in group.iter().enumerate() {
                let mut ob = proxy_outbound(s, settings, &mut hops, &mut seen)?;
                ob["tag"] = json!(member_tag(n));
                out.push(ob);
            }
            let strategy = match settings.auto_select {
                AutoSelect::LeastPing => "leastPing",
                _ => "fallback",
            };
            let members: Vec<String> = (0..group.len()).map(member_tag).collect();
            let adv = settings.advanced_effective();
            let probe = settings.probe();
            let mut balancer = json!({
                "type": "balancer",
                "tag": "proxy",
                "outbounds": members,
                "strategy": strategy,
                "latency_threshold_ms": settings.auto_threshold_ms,
                "probe_url": probe.primary,
                "probe_interval_secs": adv.probe_interval_secs,
                "probe_timeout_secs": adv.probe_timeout_secs,
                "min_dwell_secs": adv.min_dwell_secs,
                "switch_ratio_percent": adv.switch_ratio_percent,
            });
            if let Some(fallback) = probe.fallback {
                balancer["probe_url_fallback"] = json!(fallback);
            }
            out.push(balancer);
            out
        }
    };
    out.extend(hops);
    Ok(out)
}

/// The outbound of one server. With `via`, `server.hops` must hold the chain
/// (`chain::chain_hops`): their outbounds go to `hops` (once per id, `seen`) and
/// `detour` points at the nearest one. A `via` without its chain is refused:
/// the server must never be reached directly instead.
fn proxy_outbound(
    server: &Server,
    settings: &Settings,
    hops: &mut Vec<Value>,
    seen: &mut HashSet<Uuid>,
) -> Result<Value> {
    if server.via.is_some() && server.hops.is_empty() {
        return Err(ClientError::Unsupported("цепочка не раскрыта".into()));
    }
    let mut ob = outbound_json_with(server, settings.mux, &settings.tls_fingerprint)?;
    // Only the entry server (the one that opens a socket) is fragmented; a chained
    // one rides inside another connection, where the engine ignores it anyway.
    if server.hops.is_empty() {
        fragment(server, settings, &mut ob);
    }
    for (i, hop) in server.hops.iter().enumerate() {
        let tag = hop_tag(hop.id);
        let detour = server.hops.get(i + 1).map(|next| hop_tag(next.id));
        if i == 0 {
            ob["detour"] = json!(tag);
        }
        if !seen.insert(hop.id) {
            continue;
        }
        let mut h = outbound_json_with(hop, settings.mux, &settings.tls_fingerprint)?;
        h["tag"] = json!(tag);
        match detour {
            Some(d) => h["detour"] = json!(d),
            None => fragment(hop, settings, &mut h),
        }
        hops.push(h);
    }
    Ok(ob)
}

/// ClientHello fragmentation when enabled and the server has TLS or REALITY.
fn fragment(server: &Server, settings: &Settings, ob: &mut Value) {
    let tls_like = server.transport.contains("tls") || server.transport.contains("reality");
    // The engine keeps a link's own fragmentation (`fm`) over this one.
    let fragmentable = matches!(server.protocol.as_str(), "vless" | "vmess" | "trojan" | "trusttunnel");
    if tls_like
        && fragmentable
        && let Some(f) = settings.fragment_config()
    {
        ob["fragment"] = f;
    }
}

/// The outbounds of a delay test through `server`: its chain's outbounds, then
/// the server itself tagged `proxy` (last).
pub(crate) fn test_outbounds(server: &Server) -> Result<Vec<Value>> {
    let mut hops = Vec::new();
    let settings = Settings { mux: true, ..Settings::default() };
    let b = proxy_outbound(server, &settings, &mut hops, &mut HashSet::new())?;
    hops.push(b);
    Ok(hops)
}

/// The TUN MTU for a target. Mobile: the same value goes to `VpnService` and to
/// the engine, so the stack never sends segments larger than the interface.
/// Jumbo sizes are measured on Linux only; elsewhere the ceiling stays 9000.
// By Pavel Shakhmin (github.com/pshakhmin), PR #45.
pub fn tun_mtu(settings: &Settings, target: Target) -> u16 {
    let max = if target != Target::Mobile && cfg!(target_os = "linux") { 65_535 } else { 9000 };
    settings.mtu.clamp(1280, max)
}

/// Android without the VPN: one SOCKS5/HTTP port. Any app on the phone may
/// connect to localhost, so it logs in unless the user turned that off (#55);
/// LAN devices always log in.
fn mobile_proxy_inbound(settings: &Settings, listen_ip: &str) -> Result<Value> {
    if settings.socks_port == 0 {
        return Err(ClientError::Input("порт прокси должен быть от 1 до 65535".into()));
    }
    let mut inbound = json!({
        "type": "mixed", "tag": "socks-in",
        "listen": format!("{listen_ip}:{}", settings.socks_port),
    });
    if settings.android_proxy_auth || settings.allow_lan {
        if settings.lan_username.trim().is_empty() || settings.lan_password.is_empty() {
            return Err(ClientError::Input("укажите логин и пароль прокси".into()));
        }
        inbound["users"] = json!([{
            "username": settings.lan_username,
            "password": settings.lan_password,
        }]);
        inbound["loopback_without_auth"] = json!(!settings.android_proxy_auth);
    }
    Ok(inbound)
}

pub(crate) fn validate_proxy_ports(settings: &Settings) -> Result<()> {
    if settings.socks_port == 0 || settings.http_port == 0 {
        return Err(ClientError::Input("порты локального прокси должны быть от 1 до 65535".into()));
    }
    if settings.socks_port == settings.http_port {
        return Err(ClientError::Input(
            "порты локального прокси SOCKS5/HTTP и HTTP должны отличаться".into(),
        ));
    }
    Ok(())
}

/// The engine config as JSON text, validated by the engine. `servers`: the
/// selected server first, then the rest of its auto-select group. In developer
/// mode the advanced values and the merge patch are in it
/// ([`crate::advanced`]).
pub fn build_config_json(
    servers: &[Server],
    settings: &Settings,
    geo: &Geo,
    target: Target,
) -> Result<String> {
    let text = serde_json::to_string(&patched_config(servers, settings, geo, target)?)?;
    Ok(text)
}

/// The config as generated from the settings, then the developer-mode merge
/// patch over it. Both the generated config and the patched one pass the
/// engine's own validation, so a bad patch is told apart from a bad setting.
pub fn patched_config(servers: &[Server], settings: &Settings, geo: &Geo, target: Target) -> Result<Value> {
    let base = base_config(servers, settings, geo, target)?;
    let Some(patch) = settings.patch_effective() else {
        return Ok(base);
    };
    let patched = crate::advanced::apply_patch(base, patch)?;
    Config::from_json(&serde_json::to_string(&patched)?)
        .map_err(|e| ClientError::Input(format!("Переопределения конфига не прошли проверку ядра: {e}")))?;
    Ok(patched)
}

/// The generated config without the patch, validated by the engine.
pub fn base_config(servers: &[Server], settings: &Settings, geo: &Geo, target: Target) -> Result<Value> {
    let listen_ip = if settings.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let mut inbounds = Vec::new();
    if target.has_tun() {
        let mut tun = json!({
            "type": "tun",
            "tag": "tun-in",
            "mtu": tun_mtu(settings, target),
            "ipv4": format!("{TUN_ADDRESS}/{TUN_PREFIX}"),
            "ipv6": format!("{TUN_ADDRESS6}/{TUN_PREFIX6}"),
            "auto_route": target == Target::DesktopTun && settings.tun_routes,
            "dns_hijack": true,
        });
        if target == Target::DesktopTun {
            let name = settings.tun_name.trim();
            tun["name"] = json!(if name.is_empty() { TUN_NAME } else { name });
        }
        inbounds.push(tun);
    }
    if target == Target::MobileProxy {
        inbounds.push(mobile_proxy_inbound(settings, listen_ip)?);
    } else if target != Target::Mobile {
        validate_proxy_ports(settings)?;
        // The SOCKS port also serves HTTP clients (HTTP_PROXY=http://127.0.0.1:<socks_port>).
        let ports = [("mixed", "socks-in", settings.socks_port), ("http", "http-in", settings.http_port)];
        for (kind, tag, port) in ports {
            let mut inbound = json!({
                "type": kind, "tag": tag,
                "listen": format!("{listen_ip}:{port}"),
            });
            // LAN devices log in; local apps and the system proxy cannot send a password.
            if settings.allow_lan {
                inbound["users"] = json!([{
                    "username": settings.lan_username,
                    "password": settings.lan_password,
                }]);
                inbound["loopback_without_auth"] = json!(true);
            }
            inbounds.push(inbound);
        }
    }
    let (rules, final_outbound) = routing_rules(settings, geo, target)?;
    let uses = |field: &str| rules.iter().any(|r| r.get(field).is_some());
    let mut route = json!({ "rules": rules, "final": final_outbound });
    // Android protects its sockets through the VPN service instead.
    if matches!(target, Target::DesktopProxy | Target::DesktopTun) {
        if let Some(i) = settings.default_interface.as_deref().map(str::trim).filter(|i| !i.is_empty()) {
            route["default_interface"] = json!(i);
        }
        if let Some(m) = settings.default_mark {
            route["default_mark"] = json!(m);
        }
    }
    // Rule sets of the categories that came from `.srs` files.
    let mut sets: Vec<Value> = Vec::new();
    for tag in rules
        .iter()
        .filter_map(|r| r.get("rule_set").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
    {
        if let Some(path) = geo.srs.get(tag)
            && !sets.iter().any(|s| s["tag"] == tag)
        {
            sets.push(json!({ "tag": tag, "path": path }));
        }
    }
    if !sets.is_empty() {
        route["rule_sets"] = json!(sets);
    }
    if uses("geosite")
        && let Some(p) = &geo.geosite
    {
        route["geosite"] = json!(p);
    }
    if uses("geoip")
        && let Some(p) = &geo.geoip
    {
        route["geoip"] = json!(p);
    }
    let mut upstream: Vec<String> = settings
        .dns_upstream
        .iter()
        .filter_map(|s| parse_dns(s))
        .map(|a| a.to_string())
        .collect();
    if upstream.is_empty() {
        upstream = vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()];
    }
    let direct: Vec<String> = settings.dns_direct.iter().filter_map(|s| parse_dns(s)).map(|a| a.to_string()).collect();
    let level = match settings.log_level.as_str() {
        l @ ("error" | "warn" | "info" | "debug" | "trace") => l,
        _ => "info",
    };
    let mut outbounds = proxy_outbounds(servers, settings)?;
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block", "tag": "block" }));
    let mut config = json!({
        "log": { "level": level },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": route,
        "dns": { "upstream": upstream, "direct": direct, "allow_private_answers": private_names(settings) },
    });
    let adv = settings.advanced_effective();
    if let Some(limits) = adv.limits_json() {
        config["limits"] = limits;
    }
    if adv.custom_fakeip() {
        config["dns"]["fakeip_range"] = json!(adv.fakeip_range.trim());
    }
    Config::from_json(&serde_json::to_string(&config)?)?;
    Ok(config)
}

/// The parsed engine config.
pub fn build_config(servers: &[Server], settings: &Settings, geo: &Geo, target: Target) -> Result<Config> {
    let text = build_config_json(servers, settings, geo, target)?;
    Config::from_json(&text).map_err(ClientError::from)
}

/// The target a desktop or mobile client runs the engine with, for a preview.
pub fn preview_target(settings: &Settings) -> Target {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        Target::Mobile
    } else if settings.mode == crate::model::ProxyMode::Tun {
        Target::DesktopTun
    } else {
        Target::DesktopProxy
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_preset_categories_warn_but_do_not_block() {
        let mut s = Settings { routing: RoutingMode::BypassRu, ..Settings::default() };
        let geo = Geo::default();
        assert_eq!(preset_warnings(&s, &geo).len(), 2);
        assert!(build_config(&[server()], &s, &geo, Target::DesktopProxy).is_ok());
        s.routing = RoutingMode::Global;
        assert!(preset_warnings(&s, &geo).is_empty());
        // Both categories of the blocked-only preset missing stays an error.
        s.routing = RoutingMode::BlockedOnly;
        assert_eq!(preset_warnings(&s, &geo).len(), 2);
        assert!(build_config(&[server()], &s, &geo, Target::DesktopProxy).is_err());
    }

    use super::*;
    use crate::links::parse_server;
    use crate::model::FragmentPreset;
    use unbihex_engine::config::InboundConfig;

    fn server() -> Server {
        parse_server("vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.com:443?security=tls#A")
            .unwrap()
    }

    fn cfg_json_has_ipv6(target: Target) -> bool {
        let text = build_config_json(&[server()], &Settings::default(), &Geo::default(), target).unwrap();
        text.contains("\"ipv6\"")
    }

    #[test]
    fn desktop_proxy_config() {
        let cfg = build_config(&[server()], &Settings::default(), &Geo::default(), Target::DesktopProxy).unwrap();
        assert_eq!(cfg.inbounds.len(), 2);
        assert!(cfg.tun().is_none());
        assert!(!cfg_json_has_ipv6(Target::DesktopProxy));
        assert_eq!(cfg.final_outbound(), "proxy");
        assert!(matches!(&cfg.inbounds[0], InboundConfig::Mixed(h) if h.listen.port() == 10808));
        assert_eq!(cfg.inbounds[0].tag(), "socks-in");
        assert!(matches!(&cfg.inbounds[1], InboundConfig::Http(h) if h.listen.port() == 10809));
        assert_eq!(cfg.dns.upstream[0].to_string(), "1.1.1.1:53");
    }

    #[test]
    fn desktop_default_mtu_matches_the_platform() {
        // Jumbo is measured on Linux only; elsewhere the default stays 1500.
        let expected = if cfg!(target_os = "linux") { 16_384 } else { 1500 };
        assert_eq!(Settings::default().mtu, expected);
    }

    #[test]
    fn mobile_uses_the_user_mtu_for_both_the_os_and_the_engine() {
        // VpnService gets `tun_mtu` too, so the stack matches the interface.
        let s = Settings { mtu: 1350, ..Settings::default() };
        assert_eq!(tun_mtu(&s, Target::Mobile), 1350);
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::Mobile).unwrap();
        assert_eq!(cfg.tun().unwrap().mtu, 1350);
        let big = Settings { mtu: 16_384, ..Settings::default() };
        assert_eq!(tun_mtu(&big, Target::Mobile), 9000);
        let cfg = build_config(&[server()], &big, &Geo::default(), Target::DesktopTun).unwrap();
        let desktop = if cfg!(target_os = "linux") { 16_384 } else { 9000 };
        assert_eq!(cfg.tun().unwrap().mtu, desktop);
    }

    #[test]
    fn a_clean_tunnel_leaves_routing_alone() {
        let s = Settings {
            tun_routes: false,
            tun_name: "utun-vpn".into(),
            default_interface: Some("eth1".into()),
            ..Settings::default()
        };
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopTun).unwrap();
        let tun = cfg.tun().unwrap();
        assert!(!tun.auto_route);
        assert_eq!(tun.name.as_deref(), Some("utun-vpn"));
        assert_eq!(cfg.route.default_interface.as_deref(), Some("eth1"));
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::Mobile).unwrap();
        assert_eq!(cfg.route.default_interface, None);
        let cfg = build_config(&[server()], &Settings::default(), &Geo::default(), Target::DesktopTun).unwrap();
        assert!(cfg.tun().unwrap().auto_route);
        assert_eq!(cfg.route.default_interface, None);
    }

    #[test]
    fn tun_and_mobile_configs() {
        let cfg = build_config(&[server()], &Settings::default(), &Geo::default(), Target::DesktopTun).unwrap();
        let tun = cfg.tun().unwrap();
        assert_eq!(tun.name.as_deref(), Some(TUN_NAME));
        assert_eq!(tun.dns_addr().to_string(), TUN_DNS);
        let v6 = format!("{TUN_ADDRESS6}/{TUN_PREFIX6}");
        assert_eq!(tun.ipv6.map(|n| n.to_string()), Some(v6.clone()));
        assert_eq!(cfg.inbounds.len(), 3);
        let cfg = build_config(&[server()], &Settings::default(), &Geo::default(), Target::Mobile).unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert!(!cfg.tun().unwrap().auto_route);
        assert_eq!(cfg.tun().unwrap().ipv6.map(|n| n.to_string()), Some(v6));
        // QUIC is blocked so browsers use TCP through the tunnel.
        assert!(cfg.route.rules.iter().any(|r| r.outbound == "block"));
    }

    #[test]
    fn routing_presets_and_lists() {
        let mut s = Settings {
            routing: RoutingMode::BypassRu,
            direct_list: vec!["https://www.example.org/page".into(), "10.9.0.0/16".into()],
            proxy_list: vec!["*.youtube.com".into(), "keyword:google".into(), "192.168.50.0/24".into(), "corp.lan".into()],
            block_list: vec!["full:ads.example".into()],
            ..Default::default()
        };
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap();
        let tags: Vec<&str> = cfg.route.rules.iter().map(|r| r.outbound.as_str()).collect();
        // Issue #24: block, always through VPN, always direct, then the LAN, then the mode.
        assert_eq!(tags, ["block", "proxy", "proxy", "direct", "direct", "direct", "direct"]);
        assert_eq!(cfg.route.rules[0].domain, ["ads.example"]);
        assert_eq!(cfg.route.rules[1].domain_suffix, ["youtube.com", "corp.lan"]);
        assert_eq!(cfg.route.rules[1].domain_keyword, ["google"]);
        assert_eq!(cfg.route.rules[3].domain_suffix, ["www.example.org"]);
        assert_eq!(cfg.route.rules[5].ip_private, Some(true));
        assert!(cfg.route.rules[6].domain_suffix.contains(&"ru".to_string()));
        assert_eq!(cfg.final_outbound(), "proxy");
        let router = unbihex_engine::router::Router::new(&cfg).unwrap();
        let pick = |target: &str| {
            router
                .pick(&unbihex_engine::session::Session {
                    network: unbihex_engine::session::Network::Tcp,
                    source: None,
                    target: target.parse().unwrap(),
                    inbound_tag: "tun-in".into(),
                    sniffed: None,
                })
                .to_string()
        };
        // A private network listed "through VPN" goes there; other private addresses stay direct.
        assert_eq!(pick("192.168.50.7:443"), "proxy");
        assert_eq!(pick("192.168.1.1:80"), "direct");
        assert_eq!(pick("10.9.1.1:80"), "direct");
        assert_eq!(pick("nas.corp.lan:445"), "proxy");
        s.private_names = vec!["*.plex.direct".into(), " ".into()];
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap();
        assert_eq!(cfg.dns.private_answer_suffixes(false).unwrap().len(), 1);
        s.routing = RoutingMode::OnlyListed;
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopTun).unwrap();
        assert_eq!(cfg.final_outbound(), "direct");
        assert!(!cfg.route.rules.iter().any(|r| r.network.is_some()));
    }

    #[test]
    fn auto_select_builds_a_balancer() {
        let other = parse_server("vless://b831381d-6324-4d53-ad4f-8cda48b30811@b.com:443?security=tls#B").unwrap();
        let servers = [server(), other];
        // Off: only the selected server, even when more are given.
        let cfg = build_config(&servers, &Settings::default(), &Geo::default(), Target::DesktopProxy).unwrap();
        assert_eq!(cfg.outbounds.len(), 3);
        assert_eq!(cfg.outbounds[0].tag(), "proxy");
        let s = Settings {
            auto_select: AutoSelect::LeastPing,
            ..Default::default()
        };
        let cfg = build_config(&servers, &s, &Geo::default(), Target::DesktopProxy).unwrap();
        let tags: Vec<&str> = cfg.outbounds.iter().map(|o| o.tag()).collect();
        assert_eq!(tags, ["proxy-0", "proxy-1", "proxy", "direct", "block"]);
        let unbihex_engine::config::OutboundConfig::Balancer(b) = &cfg.outbounds[2] else {
            panic!("expected a balancer")
        };
        assert_eq!(b.outbounds, ["proxy-0", "proxy-1"]);
        assert_eq!(b.strategy, unbihex_engine::config::BalancerStrategy::LeastPing);
        assert_eq!(b.latency_threshold_ms, 500, "on by default");
        assert_eq!(cfg.final_outbound(), "proxy");
        // Settings saved before the threshold existed get the default; 0 turns it off.
        let old: Settings = serde_json::from_str(r#"{"auto_select":"fallback"}"#).unwrap();
        assert_eq!(old.auto_threshold_ms, crate::model::DEFAULT_AUTO_THRESHOLD_MS);
        let s = Settings { auto_threshold_ms: 0, ..s };
        let cfg = build_config(&servers, &s, &Geo::default(), Target::DesktopProxy).unwrap();
        let unbihex_engine::config::OutboundConfig::Balancer(b) = &cfg.outbounds[2] else {
            panic!("expected a balancer")
        };
        assert_eq!(b.latency_threshold_ms, 0);
        // A group of one is just that server.
        let cfg = build_config(&servers[..1], &s, &Geo::default(), Target::DesktopProxy).unwrap();
        assert_eq!(cfg.outbounds[0].tag(), "proxy");
    }

    fn balancer_of(cfg: &Config) -> unbihex_engine::config::BalancerConfig {
        let unbihex_engine::config::OutboundConfig::Balancer(b) = &cfg.outbounds[2] else {
            panic!("expected a balancer")
        };
        b.clone()
    }

    fn group_settings() -> Settings {
        Settings { auto_select: AutoSelect::LeastPing, ..Default::default() }
    }

    fn group() -> [Server; 2] {
        let other = parse_server("vless://b831381d-6324-4d53-ad4f-8cda48b30811@b.com:443?security=tls#B").unwrap();
        [server(), other]
    }

    #[test]
    fn the_probe_address_and_its_fallback_reach_the_balancer() {
        let g = group();
        let b = balancer_of(&build_config(&g, &group_settings(), &Geo::default(), Target::DesktopProxy).unwrap());
        assert_eq!(b.probe_url, "http://www.gstatic.com/generate_204");
        assert_eq!(b.probe_url_fallback, None);
        let s = Settings {
            probe_url: "http://captive.apple.com/hotspot-detect.html".into(),
            probe_url_fallback: "https://cp.cloudflare.com/generate_204".into(),
            ..group_settings()
        };
        let b = balancer_of(&build_config(&g, &s, &Geo::default(), Target::DesktopProxy).unwrap());
        assert_eq!(b.probe_url, "http://captive.apple.com/hotspot-detect.html");
        assert_eq!(b.probe_url_fallback.as_deref(), Some("https://cp.cloudflare.com/generate_204"));
        // An empty main address means the default.
        let s = Settings { probe_url: String::new(), ..group_settings() };
        let b = balancer_of(&build_config(&g, &s, &Geo::default(), Target::DesktopProxy).unwrap());
        assert_eq!(b.probe_url, crate::ping::DEFAULT_PROBE_URL);
    }

    #[test]
    fn advanced_values_apply_in_developer_mode_only() {
        let g = group();
        let advanced = crate::advanced::Advanced {
            probe_interval_secs: 20,
            probe_timeout_secs: 3,
            min_dwell_secs: 5,
            switch_ratio_percent: 50,
            tcp_idle_secs: 120,
            max_connections: 100,
            fakeip_range: "198.18.0.0/16".into(),
            ..Default::default()
        };
        let s = Settings { dev_mode: true, advanced: advanced.clone(), ..group_settings() };
        let cfg = build_config(&g, &s, &Geo::default(), Target::DesktopProxy).unwrap();
        let b = balancer_of(&cfg);
        assert_eq!((b.probe_interval_secs, b.probe_timeout_secs, b.min_dwell_secs, b.switch_ratio_percent), (20, 3, 5, 50));
        assert_eq!((cfg.limits.tcp_idle_secs, cfg.limits.max_connections), (120, 100));
        assert_eq!(cfg.limits.udp_idle_secs, 300, "the rest stays default");
        assert_eq!(cfg.dns.fakeip_range.to_string(), "198.18.0.0/16");
        // The same values with the mode off change nothing.
        let off = Settings { dev_mode: false, ..s };
        let cfg = build_config(&g, &off, &Geo::default(), Target::DesktopProxy).unwrap();
        let b = balancer_of(&cfg);
        assert_eq!((b.probe_interval_secs, b.min_dwell_secs, b.switch_ratio_percent), (60, 60, 70));
        assert_eq!((cfg.limits.tcp_idle_secs, cfg.limits.max_connections), (300, 4096));
        assert_eq!(cfg.dns.fakeip_range.to_string(), "198.18.0.0/15");
    }

    #[test]
    fn a_config_patch_applies_in_developer_mode_only_and_must_validate() {
        let patch = r#"{"limits":{"max_connections":123},"route":{"final":"direct"},"log":{"level":null}}"#;
        let s = Settings { dev_mode: true, config_patch: patch.into(), ..Settings::default() };
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap();
        assert_eq!(cfg.limits.max_connections, 123);
        assert_eq!(cfg.final_outbound(), "direct");
        // Not in developer mode: ignored, even a broken patch.
        for p in [patch, "{ not json"] {
            let s = Settings { dev_mode: false, config_patch: p.into(), ..Settings::default() };
            let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap();
            assert_eq!(cfg.final_outbound(), "proxy");
            assert_eq!(cfg.limits.max_connections, 4096);
        }
        // Developer mode: what the engine refuses is refused, with the patch named.
        for bad in [
            r#"{"route":{"final":"nowhere"}}"#,
            r#"{"limits":{"max_connections":0}}"#,
            r#"{"bogus_field":1}"#,
            "[1]",
            "{ not json",
        ] {
            let s = Settings { dev_mode: true, config_patch: bad.into(), ..Settings::default() };
            let e = build_config_json(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap_err();
            assert!(matches!(e, ClientError::Input(_)), "{bad}: {e}");
            assert!(e.to_string().contains("Переопределения конфига"), "{bad}: {e}");
        }
        // The server address of the final config feeds the bypass routes: a patch
        // that moves the server moves them with it (the routes read the engine's outbounds).
        let s = Settings {
            dev_mode: true,
            config_patch: r#"{"outbounds":[{"type":"vless","tag":"proxy","server":"moved.example"}]}"#.into(),
            ..Settings::default()
        };
        // Arrays replace as a whole (RFC 7396): the half-written outbound is refused.
        assert!(build_config_json(&[server()], &s, &Geo::default(), Target::DesktopProxy).is_err());
    }

    #[test]
    fn lan_and_dns_settings() {
        let s = Settings {
            allow_lan: true,
            dns_upstream: vec![
                "9.9.9.9".into(),
                "bad".into(),
                "[2606:4700::1111]:53".into(),
                "https://dns.google/dns-query".into(),
                "tls://1.1.1.1".into(),
            ],
            ..Default::default()
        };
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopProxy).unwrap();
        assert!(matches!(&cfg.inbounds[0], InboundConfig::Mixed(h) if h.listen.ip().is_unspecified()));
        assert_eq!(cfg.dns.upstream.len(), 4);
        assert_eq!(cfg.dns.upstream[2].to_string(), "https://dns.google:443/dns-query");
        assert!(cfg.dns.direct.is_empty(), "no home DNS by default");
        let home = Settings { dns_direct: vec!["77.88.8.8".into(), "https://77.88.8.8/dns-query".into()], ..s.clone() };
        let home = build_config(&[server()], &home, &Geo::default(), Target::DesktopTun).unwrap();
        assert_eq!(home.dns.direct.len(), 2);
        assert_eq!(home.dns.direct[0].to_string(), "77.88.8.8:53");
        assert_eq!(home.dns.upstream.len(), 4, "the old servers stay the remote DNS");
        for i in &cfg.inbounds {
            let (InboundConfig::Mixed(p) | InboundConfig::Http(p)) = i else {
                panic!("unexpected inbound {i:?}");
            };
            assert!(p.loopback_without_auth);
            assert!(p.udp, "SOCKS UDP ASSOCIATE for LAN devices");
            assert_eq!(p.users.len(), 1);
            assert_eq!(p.users[0].username, "unbihex");
            assert_eq!(p.users[0].password.expose(), s.lan_password);
        }
        assert_eq!(s.lan_password.len(), 32);

        let cfg = build_config(&[server()], &Settings::default(), &Geo::default(), Target::DesktopProxy).unwrap();
        for i in &cfg.inbounds {
            let (InboundConfig::Mixed(p) | InboundConfig::Http(p)) = i else {
                panic!("unexpected inbound {i:?}");
            };
            assert!(p.listen.ip().is_loopback());
            assert!(p.users.is_empty() && !p.loopback_without_auth);
        }
    }

    #[test]
    fn geodata_rules() {
        let dir = std::env::temp_dir();
        let geo = Geo {
            geosite: Some(dir.join("geosite.dat")),
            geoip: Some(dir.join("geoip.dat")),
            sites: vec!["category-ru".into(), "ru-blocked".into()],
            ips: vec!["ru".into()],
            ..Geo::default()
        };
        let mut s = Settings {
            routing: RoutingMode::BypassRu,
            block_list: vec!["geosite:ru-blocked".into()],
            ..Default::default()
        };
        let json: serde_json::Value =
            serde_json::from_str(&build_config_json(&[server()], &s, &geo, Target::DesktopProxy).unwrap()).unwrap();
        let rules = json["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["geosite"][0], "ru-blocked");
        assert!(rules.iter().any(|r| r["geoip"][0] == "ru" && r["outbound"] == "direct"));
        assert!(json["route"]["geosite"].is_string() && json["route"]["geoip"].is_string());
        s.routing = RoutingMode::BlockedOnly;
        s.block_list.clear();
        let json: serde_json::Value =
            serde_json::from_str(&build_config_json(&[server()], &s, &geo, Target::Mobile).unwrap()).unwrap();
        assert_eq!(json["route"]["final"], "direct");
        // Without databases the mode and geo entries are refused with a hint.
        assert!(build_config_json(&[server()], &s, &Geo::default(), Target::Mobile).is_err());
        s.routing = RoutingMode::Global;
        s.proxy_list = vec!["geoip:cn".into()];
        assert!(build_config_json(&[server()], &s, &geo, Target::Mobile).is_err());
    }

    #[test]
    fn mobile_proxy_is_one_port_that_asks_for_a_login() {
        let inbound = |s: &Settings| -> serde_json::Value {
            let j: serde_json::Value =
                serde_json::from_str(&build_config_json(&[server()], s, &Geo::default(), Target::MobileProxy).unwrap())
                    .unwrap();
            let list = j["inbounds"].as_array().unwrap().clone();
            assert_eq!(list.len(), 1);
            list[0].clone()
        };
        // Logs in by default, also from this phone.
        let mut s = Settings {
            lan_username: "u".into(),
            lan_password: "p".into(),
            ..Default::default()
        };
        let i = inbound(&s);
        assert_eq!(i["type"], "mixed");
        assert_eq!(i["listen"], "127.0.0.1:10808");
        assert_eq!(i["users"][0]["username"], "u");
        assert_eq!(i["users"][0]["password"], "p");
        assert_eq!(i["loopback_without_auth"], false);

        // 2. Test when android_proxy_auth is false
        s.android_proxy_auth = false;
        let i = inbound(&s);
        assert!(i.get("users").is_none());

        // 3. Test when allow_lan is true
        s.allow_lan = true;
        let i = inbound(&s);
        assert_eq!(i["listen"], "0.0.0.0:10808");
        assert_eq!(i["users"][0]["password"], "p");
        assert_eq!(i["loopback_without_auth"], true);

        // 4. Test failure case
        s.android_proxy_auth = true;
        s.allow_lan = false;
        s.lan_password = String::new();
        let result = build_config_json(&[server()], &s, &Geo::default(), Target::MobileProxy);
        assert!(result.is_err());
    }

    #[test]
    fn rule_sets_beat_the_dat_and_a_missing_category_refuses_to_connect() {
        let dir = std::env::temp_dir();
        let mut geo = Geo {
            geosite: Some(dir.join("geosite.dat")),
            sites: vec!["both".into(), "dat-only".into()],
            ..Geo::default()
        };
        geo.srs.insert("geosite-both".into(), dir.join("geosite-both.srs"));
        let mut s = Settings {
            routing: RoutingMode::OnlyListed,
            direct_list: vec!["geosite:both".into(), "geosite:dat-only".into(), "geosite:both".into()],
            ..Default::default()
        };
        let v: serde_json::Value =
            serde_json::from_str(&build_config_json(&[server()], &s, &geo, Target::DesktopProxy).unwrap()).unwrap();
        let rules = &v["route"]["rules"];
        assert_eq!(rules[0]["geosite"], json!(["dat-only"]));
        assert_eq!(rules[1]["rule_set"], json!(["geosite-both", "geosite-both"]));
        assert_eq!(v["route"]["rule_sets"].as_array().unwrap().len(), 1, "one entry per tag");
        assert!(v["route"]["geosite"].is_string());
        // No `.srs` on the server and nowhere else: refused, not skipped.
        s.direct_list = vec!["geosite:nowhere".into()];
        geo.not_found.insert("geosite-nowhere".into());
        let e = build_config_json(&[server()], &s, &geo, Target::DesktopProxy).unwrap_err().to_string();
        assert!(e.contains("«geosite:nowhere» нет в базах"), "{e}");
        s.direct_list = vec!["geosite:../x".into()];
        assert!(build_config_json(&[server()], &s, &geo, Target::DesktopProxy).is_err());
    }

    #[test]
    fn adblock_rule_follows_the_users_lists() {
        let dir = std::env::temp_dir().join(format!("unbihex-adblock-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::adblock::FILE);
        std::fs::write(&path, "ads.example.com\ntracker.example.net\n").unwrap();
        let geo = Geo {
            adblock: Some(path),
            ..Geo::default()
        };
        let mut s = Settings {
            direct_list: vec!["shop.example".into()],
            ..Default::default()
        };
        let cfg = build_config(&[server()], &s, &geo, Target::DesktopTun).unwrap();
        assert!(cfg.route.rules.iter().all(|r| r.domain.is_empty()), "off by default");
        s.adblock = true;
        let cfg = build_config(&[server()], &s, &geo, Target::DesktopTun).unwrap();
        let tags: Vec<&str> = cfg.route.rules.iter().map(|r| r.outbound.as_str()).collect();
        assert_eq!(tags, ["direct", "direct", "block", "block"]);
        assert_eq!(cfg.route.rules[2].domain, ["ads.example.com", "tracker.example.net"]);
        // The DNS server of the TUN answers these names NXDOMAIN.
        let router = unbihex_engine::router::Router::new(&cfg).unwrap();
        assert_eq!(router.pick_by_name("ads.example.com", "tun-in"), Some("block"));
        assert_eq!(router.pick_by_name("www.ads.example.com", "tun-in"), None);
        // Not downloaded yet: connecting still works, without the rule.
        let cfg = build_config(&[server()], &s, &Geo::default(), Target::DesktopTun).unwrap();
        assert!(cfg.route.rules.iter().all(|r| r.domain.is_empty()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fragmentation_setting() {
        let json = |s: &Settings, servers: &[Server]| -> serde_json::Value {
            serde_json::from_str(&build_config_json(servers, s, &Geo::default(), Target::DesktopProxy).unwrap()).unwrap()
        };
        assert!(json(&Settings::default(), &[server()])["outbounds"][0].get("fragment").is_none(), "off by default");
        let s = Settings {
            fragment_preset: FragmentPreset::Custom,
            fragment_sni: true,
            ..Default::default()
        };
        let f = &json(&s, &[server()])["outbounds"][0]["fragment"];
        assert_eq!(
            (f["length"].as_str(), f["interval"].as_str(), f["sni_split"].as_bool()),
            (Some("100-200"), Some("10-20"), Some(true))
        );
        // Every TLS/REALITY server of an auto-select group, not plain ones or QUIC.
        let s = Settings {
            fragment_preset: FragmentPreset::Medium,
            auto_select: AutoSelect::Fallback,
            ..Default::default()
        };
        let servers: Vec<Server> = [
            "vmess://11111111-1111-1111-1111-111111111111@v.example:443?type=ws&security=tls#V",
            "trojan://pw@t.example:443?type=grpc&serviceName=s#T",
            "vless://11111111-1111-1111-1111-111111111111@r.example:443?security=reality&pbk=wqnRlGxDByFn7nl1Wtjcx1811Rcam91h9fkwwUadKCE#R",
            "ss://YWVzLTEyOC1nY206cHc@s.example:8388#S",
            "hy2://pw@h.example:443#H",
        ]
        .iter()
        .map(|l| parse_server(l).unwrap())
        .collect();
        let j = json(&s, &servers);
        let frag: Vec<bool> = (0..5).map(|i| j["outbounds"][i]["fragment"].is_object()).collect();
        assert_eq!(frag, [true, true, true, false, false]);
        assert_eq!(j["outbounds"][0]["fragment"]["length"], "10-100");
        assert_eq!(j["outbounds"][0]["fragment"]["sni_split"], true);
        // A state from 0.2.10 with the switch on: the custom ranges.
        let mut old: Settings = serde_json::from_value(serde_json::json!({"fragment": true, "fragment_length": "20-40"})).unwrap();
        assert!(old.migrate_fragment());
        assert_eq!(old.fragment_preset, FragmentPreset::Custom);
        assert!(serde_json::to_value(&old).unwrap().get("fragment").is_none());
        assert!(!old.migrate_fragment());
        // 0.2.14 wrote the HTTPS default: it moves to HTTP once; a chosen probe stays.
        let mut old: Settings =
            serde_json::from_value(serde_json::json!({"probe_url": crate::ping::OLD_DEFAULT_PROBE_URL})).unwrap();
        assert_eq!(old.probe_rev, 0);
        assert!(old.migrate_probe());
        assert_eq!(old.probe_url, crate::ping::DEFAULT_PROBE_URL);
        assert!(!old.migrate_probe());
        let mut chosen: Settings =
            serde_json::from_value(serde_json::json!({"probe_url": "https://cp.cloudflare.com/generate_204"})).unwrap();
        assert!(chosen.migrate_probe());
        assert_eq!(chosen.probe_url, "https://cp.cloudflare.com/generate_204");
        // Saved after the move: the user may pick HTTPS Google again and keep it.
        let mut again = Settings { probe_url: crate::ping::OLD_DEFAULT_PROBE_URL.into(), ..Default::default() };
        assert!(!again.migrate_probe());
        assert_eq!(again.probe_url, crate::ping::OLD_DEFAULT_PROBE_URL);
        let bad = Settings {
            fragment_preset: FragmentPreset::Custom,
            fragment_length: "0-1".into(),
            ..Default::default()
        };
        assert!(build_config_json(&[server()], &bad, &Geo::default(), Target::DesktopProxy).is_err());
    }

    #[test]
    fn unsupported_server_is_refused() {
        let s = parse_server("hysteria://pw@t.example:443#T").unwrap();
        assert!(build_config(std::slice::from_ref(&s), &Settings::default(), &Geo::default(), Target::DesktopProxy).is_err());
    }
}
