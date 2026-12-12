use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::DateTime;
use panel_kernel::UnixTime;
use serde_json::{Value, json};

/// How a client reaches one inbound through one host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntrySecurity {
    Reality { sni: String, fingerprint: String, public_key: String, short_id: String },
    Tls { sni: String, fingerprint: String },
    /// Shadowsocks: no TLS.
    None,
}

impl EntrySecurity {
    pub fn sni(&self) -> &str {
        match self {
            EntrySecurity::Reality { sni, .. } | EntrySecurity::Tls { sni, .. } => sni,
            EntrySecurity::None => "",
        }
    }
    /// `None` when empty.
    pub fn fingerprint(&self) -> Option<&str> {
        match self {
            EntrySecurity::Reality { fingerprint, .. } | EntrySecurity::Tls { fingerprint, .. } => Some(fingerprint.as_str()).filter(|f| !f.is_empty()),
            EntrySecurity::None => None,
        }
    }
}

/// One server in a subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareEntry {
    pub remark: String,
    /// Domain, IPv4 or IPv6 (without brackets).
    pub address: String,
    pub port: u16,
    pub uuid: String,
    /// `xtls-rprx-vision` or empty.
    pub flow: String,
    /// `Some`: a Trojan server with this password (`uuid` and `flow` are not used).
    pub trojan: Option<String>,
    /// `Some`: a Shadowsocks 2022 server with this password, `iPSK:uPSK` (`uuid` and `flow`
    /// are not used; the security is `None`).
    pub ss: Option<String>,
    /// `Some`: a VMess server with this UUID (`uuid` and `flow` are not used).
    pub vmess: Option<String>,
    pub security: EntrySecurity,
}

/// What a subscription is rendered as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Base64 of share links, one per line (every client).
    Links,
    SingBox,
    Clash,
    /// An array of whole Xray client configs, one per server (Happ, v2rayN, the Unbihex client).
    Xray,
}

/// `?format=` wins (`links`, `singbox`, `clash`); else the User-Agent, lowercased: it contains
/// `sing-box`, `sfa/`, `sfi/` or `sfm/` → `SingBox`; `clash`, `mihomo`, `stash` or `verge` →
/// `Clash`; anything else → `Links`.
pub fn pick_format(query: Option<&str>, user_agent: &str) -> Format {
    match query {
        Some("links") => return Format::Links,
        Some("singbox") => return Format::SingBox,
        Some("clash") => return Format::Clash,
        Some("xray") | Some("json") => return Format::Xray,
        _ => {}
    }
    let ua = user_agent.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| ua.contains(w));
    if has(&["sing-box", "sfa/", "sfi/", "sfm/"]) {
        Format::SingBox
    } else if has(&["clash", "mihomo", "stash", "verge"]) {
        Format::Clash
    } else if has(&["happ/"]) {
        Format::Xray
    } else {
        Format::Links
    }
}

/// Percent-encoding for URL parts: keeps `A-Z a-z 0-9 - . _ ~`, every other byte of the
/// UTF-8 text becomes `%XX` (uppercase hex).
pub fn percent(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `vless://{uuid}@{host}:{port}?{params}#{percent(remark)}` where `host` is the address, in
/// `[...]` when it contains `:` (IPv6). Params in this order, values through [`percent`]:
/// `type=tcp`, `encryption=none`, `flow={flow}` (only when not empty), `security=reality` or
/// `security=tls`, `sni={sni}`, `fp={fingerprint}` (only when not empty), and for REALITY
/// `pbk={public_key}`, `sid={short_id}`.
pub fn vless_link(e: &ShareEntry) -> String {
    let host = if e.address.contains(':') { format!("[{}]", e.address) } else { e.address.clone() };
    let mut params: Vec<(&str, &str)> = vec![("type", "tcp"), ("encryption", "none")];
    if !e.flow.is_empty() {
        params.push(("flow", &e.flow));
    }
    params.push(("security", if matches!(e.security, EntrySecurity::Reality { .. }) { "reality" } else { "tls" }));
    params.push(("sni", e.security.sni()));
    if let Some(fp) = e.security.fingerprint() {
        params.push(("fp", fp));
    }
    if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
        params.push(("pbk", public_key));
        params.push(("sid", short_id));
    }
    let query: Vec<String> = params.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect();
    format!("vless://{}@{host}:{}?{}#{}", e.uuid, e.port, query.join("&"), percent(&e.remark))
}

/// `trojan://{password}@{host}:{port}?type=tcp&security=…&sni=…[&fp=…][&pbk=…&sid=…]#{remark}`, the
/// password and values through [`percent`], an IPv6 host in brackets.
pub fn trojan_link(e: &ShareEntry, password: &str) -> String {
    let host = if e.address.contains(':') { format!("[{}]", e.address) } else { e.address.clone() };
    let mut params: Vec<(&str, &str)> = vec![("type", "tcp")];
    params.push(("security", if matches!(e.security, EntrySecurity::Reality { .. }) { "reality" } else { "tls" }));
    params.push(("sni", e.security.sni()));
    if let Some(fp) = e.security.fingerprint() {
        params.push(("fp", fp));
    }
    if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
        params.push(("pbk", public_key));
        params.push(("sid", short_id));
    }
    let query: Vec<String> = params.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect();
    format!("trojan://{}@{host}:{}?{}#{}", percent(password), e.port, query.join("&"), percent(&e.remark))
}

/// The Shadowsocks method of our servers.
pub const SS_METHOD: &str = "2022-blake3-aes-256-gcm";

/// `ss://{base64url(method:password)}@{host}:{port}#{remark}` (SIP002; IPv6 in brackets).
pub fn ss_link(e: &ShareEntry, password: &str) -> String {
    let host = if e.address.contains(':') { format!("[{}]", e.address) } else { e.address.clone() };
    let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{SS_METHOD}:{password}"));
    format!("ss://{userinfo}@{host}:{}#{}", e.port, percent(&e.remark))
}

/// `vmess://` + base64 of the v2rayN JSON: `v` "2", `ps` remark, `add`, `port` (text), `id`,
/// `aid` "0", `scy` "auto", `net` "tcp", `type` "none", `tls` "tls" or "reality", `sni`, `fp`,
/// and for REALITY `pbk` and `sid`.
pub fn vmess_link(e: &ShareEntry, id: &str) -> String {
    let mut v = json!({
        "v": "2", "ps": e.remark, "add": e.address, "port": e.port.to_string(), "id": id, "aid": "0",
        "scy": "auto", "net": "tcp", "type": "none", "host": "", "path": "",
        "tls": if matches!(e.security, EntrySecurity::Reality { .. }) { "reality" } else { "tls" },
        "sni": e.security.sni(), "fp": e.security.fingerprint().unwrap_or(""),
    });
    if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
        v["pbk"] = json!(public_key);
        v["sid"] = json!(short_id);
    }
    format!("vmess://{}", STANDARD.encode(v.to_string()))
}

/// The share link of an entry: [`ss_link`], [`vmess_link`], [`trojan_link`] or [`vless_link`].
pub fn share_link(e: &ShareEntry) -> String {
    match (&e.ss, &e.vmess, &e.trojan) {
        (Some(p), _, _) => ss_link(e, p),
        (None, Some(id), _) => vmess_link(e, id),
        (None, None, Some(p)) => trojan_link(e, p),
        (None, None, None) => vless_link(e),
    }
}

/// Standard base64 (with padding) of every [`share_link`] joined by `\n`.
pub fn links_body(entries: &[ShareEntry]) -> String {
    STANDARD.encode(entries.iter().map(share_link).collect::<Vec<_>>().join("\n"))
}

/// One sing-box outbound: `{"type": "vless", "tag": remark, "server": address, "server_port": port,
/// "uuid": uuid, "flow": flow, "tls": {"enabled": true, "server_name": sni, "utls": {"enabled": true,
/// "fingerprint": fingerprint}}}`, and for REALITY `"reality": {"enabled": true, "public_key": ..,
/// "short_id": ..}` inside `"tls"`. An empty fingerprint leaves `"utls"` out.
pub fn singbox_outbound(e: &ShareEntry) -> Value {
    if let Some(password) = &e.ss {
        return json!({ "type": "shadowsocks", "tag": e.remark, "server": e.address, "server_port": e.port, "method": SS_METHOD, "password": password });
    }
    let mut tls = json!({
        "enabled": true,
        "server_name": e.security.sni(),
    });
    if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
        tls["reality"] = json!({
            "enabled": true,
            "public_key": public_key,
            "short_id": short_id,
        });
    }
    if let Some(fingerprint) = e.security.fingerprint() {
        tls["utls"] = json!({
            "enabled": true,
            "fingerprint": fingerprint,
        });
    }
    if let Some(id) = &e.vmess {
        return json!({
            "type": "vmess", "tag": e.remark, "server": e.address, "server_port": e.port,
            "uuid": id, "security": "auto", "alter_id": 0, "tls": tls,
        });
    }
    if let Some(password) = &e.trojan {
        return json!({
            "type": "trojan",
            "tag": e.remark,
            "server": e.address,
            "server_port": e.port,
            "password": password,
            "tls": tls,
        });
    }
    json!({
        "type": "vless",
        "tag": e.remark,
        "server": e.address,
        "server_port": e.port,
        "uuid": e.uuid,
        "flow": e.flow,
        "tls": tls,
    })
}

/// A sing-box config: `{"outbounds": [ a `{"type": "selector", "tag": "proxy", "outbounds": [every
/// remark]}`, every [`singbox_outbound`], `{"type": "direct", "tag": "direct"}` ], "route": {"final":
/// "proxy"}}`, pretty-printed (`serde_json::to_string_pretty`).
pub fn singbox_body(entries: &[ShareEntry]) -> String {
    let mut outbounds = vec![
        json!({
            "type": "selector",
            "tag": "proxy",
            "outbounds": entries.iter().map(|e| &e.remark).collect::<Vec<_>>(),
        }),
    ];
    for e in entries {
        outbounds.push(singbox_outbound(e));
    }
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct",
    }));
    let config = json!({ "outbounds": outbounds, "route": { "final": "proxy" } });
    // Serialising a Value cannot fail.
    serde_json::to_string_pretty(&config).unwrap_or_default()
}

/// One clash-meta proxy: `{"name": remark, "type": "vless", "server": address, "port": port, "uuid":
/// uuid, "network": "tcp", "udp": true, "tls": true, "flow": flow, "servername": sni,
/// "client-fingerprint": fingerprint}` (`flow` and `client-fingerprint` only when not empty), and for
/// REALITY `"reality-opts": {"public-key": .., "short-id": ..}`.
pub fn clash_proxy(e: &ShareEntry) -> Value {
    if let Some(password) = &e.ss {
        return json!({ "name": e.remark, "type": "ss", "server": e.address, "port": e.port, "cipher": SS_METHOD, "password": password, "udp": false });
    }
    if let Some(id) = &e.vmess {
        let mut p = json!({
            "name": e.remark, "type": "vmess", "server": e.address, "port": e.port, "uuid": id,
            "alterId": 0, "cipher": "auto", "udp": true, "tls": true, "servername": e.security.sni(),
        });
        if let Some(fp) = e.security.fingerprint() {
            p["client-fingerprint"] = json!(fp);
        }
        if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
            p["reality-opts"] = json!({ "public-key": public_key, "short-id": short_id });
        }
        return p;
    }
    if let Some(password) = &e.trojan {
        let mut p = json!({
            "name": e.remark,
            "type": "trojan",
            "server": e.address,
            "port": e.port,
            "password": password,
            "udp": true,
            "sni": e.security.sni(),
        });
        if let Some(fp) = e.security.fingerprint() {
            p["client-fingerprint"] = json!(fp);
        }
        if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
            p["reality-opts"] = json!({ "public-key": public_key, "short-id": short_id });
        }
        return p;
    }
    let mut p = json!({
        "name": e.remark,
        "type": "vless",
        "server": e.address,
        "port": e.port,
        "uuid": e.uuid,
        "network": "tcp",
        "udp": true,
        "tls": true,
        "servername": e.security.sni(),
    });
    if !e.flow.is_empty() {
        p["flow"] = json!(e.flow);
    }
    if let Some(fp) = e.security.fingerprint() {
        p["client-fingerprint"] = json!(fp);
    }
    if let EntrySecurity::Reality { public_key, short_id, .. } = &e.security {
        p["reality-opts"] = json!({ "public-key": public_key, "short-id": short_id });
    }
    p
}

/// A clash-meta config in YAML whose values are JSON (a YAML 1.2 subset):
/// `proxies:` then one line `  - {json}` per [`clash_proxy`]; `proxy-groups:` then
/// `  - {"name": "PROXY", "type": "select", "proxies": [every remark]}`; `rules:` then `  - MATCH,PROXY`;
/// every line ends with `\n`.
pub fn clash_body(entries: &[ShareEntry]) -> String {
    let mut out = String::from("proxies:\n");
    for e in entries {
        out.push_str(&format!("  - {}\n", clash_proxy(e)));
    }
    let names: Vec<&str> = entries.iter().map(|e| e.remark.as_str()).collect();
    out.push_str(&format!("proxy-groups:\n  - {}\n", json!({ "name": "PROXY", "type": "select", "proxies": names })));
    out.push_str("rules:\n  - MATCH,PROXY\n");
    out
}

/// The Xray outbound of an entry (tag `proxy`): VLESS (`vnext`, with `flow`) or Trojan
/// (`servers`), over TCP with REALITY (`realitySettings`) or TLS (`tlsSettings`).
pub fn xray_outbound(e: &ShareEntry) -> Value {
    if let Some(password) = &e.ss {
        return json!({
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": { "servers": [{ "address": e.address, "port": e.port, "method": SS_METHOD, "password": password }] },
            "streamSettings": { "network": "tcp", "security": "none" },
        });
    }
    let settings = match (&e.vmess, &e.trojan) {
        (Some(id), _) => json!({ "vnext": [{ "address": e.address, "port": e.port, "users": [{ "id": id, "alterId": 0, "security": "auto" }] }] }),
        (None, Some(password)) => json!({ "servers": [{ "address": e.address, "port": e.port, "password": password }] }),
        (None, None) => json!({ "vnext": [{ "address": e.address, "port": e.port, "users": [{ "id": e.uuid, "encryption": "none", "flow": e.flow }] }] }),
    };
    let fingerprint = e.security.fingerprint().unwrap_or("chrome");
    let stream = match &e.security {
        EntrySecurity::Reality { sni, public_key, short_id, .. } => json!({
            "network": "tcp",
            "security": "reality",
            "realitySettings": { "serverName": sni, "fingerprint": fingerprint, "publicKey": public_key, "shortId": short_id },
        }),
        EntrySecurity::Tls { sni, .. } => json!({
            "network": "tcp",
            "security": "tls",
            "tlsSettings": { "serverName": sni, "fingerprint": fingerprint },
        }),
        EntrySecurity::None => json!({ "network": "tcp", "security": "none" }),
    };
    json!({
        "tag": "proxy",
        "protocol": if e.vmess.is_some() { "vmess" } else if e.trojan.is_some() { "trojan" } else { "vless" },
        "settings": settings,
        "streamSettings": stream,
    })
}

/// A whole Xray client config for one server: local SOCKS (10808) and HTTP (10809) inbounds,
/// the server as `proxy`, `direct` and `block`, private addresses direct.
pub fn xray_config(e: &ShareEntry) -> Value {
    json!({
        "remarks": e.remark,
        "log": { "loglevel": "warning" },
        "inbounds": [
            { "tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": { "udp": true },
              "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] } },
            { "tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http" },
        ],
        "outbounds": [
            xray_outbound(e),
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
        ],
        "routing": { "domainStrategy": "AsIs", "rules": [{ "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" }] },
    })
}

/// Every [`xray_config`] in a JSON array, pretty-printed.
pub fn xray_body(entries: &[ShareEntry]) -> String {
    let all: Vec<Value> = entries.iter().map(xray_config).collect();
    serde_json::to_string_pretty(&all).unwrap_or_default()
}

/// What a remark template may say about the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemarkVars {
    pub username: String,
    /// `active`, `limited`, …
    pub status: String,
    /// Bytes left; `None`: unlimited.
    pub data_left: Option<i64>,
    pub expire_at: Option<UnixTime>,
    pub now: UnixTime,
}

/// Replaces `{USERNAME}`, `{STATUS}`, `{DATA_LEFT}` (bytes / 2^30 with one decimal and ` GB`, e.g.
/// `12.5 GB`; `∞` when unlimited), `{DAYS_LEFT}` (whole days until `expire_at`, rounded down, never
/// below 0; `∞` without expiry) and `{EXPIRE_DATE}` (`YYYY-MM-DD` of `expire_at` in UTC, via
/// `DateTime::from_timestamp(secs, 0)` and `format("%Y-%m-%d")`; `∞` without expiry).
pub fn expand_remark(template: &str, v: &RemarkVars) -> String {
    let data_left = v.data_left.map_or_else(|| "∞".into(), |b| format!("{:.1} GB", b as f64 / (1 << 30) as f64));
    let days_left = v.expire_at.map_or_else(|| "∞".into(), |e| ((e.secs() - v.now.secs()) / 86400).max(0).to_string());
    let expire_date = v.expire_at.map_or_else(|| "∞".into(), |e| DateTime::from_timestamp(e.secs(), 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_else(|| "∞".into()));
    template.replace("{USERNAME}", &v.username)
        .replace("{STATUS}", &v.status)
        .replace("{DATA_LEFT}", &data_left)
        .replace("{DAYS_LEFT}", &days_left)
        .replace("{EXPIRE_DATE}", &expire_date)
}

/// `subscription-userinfo`: `upload=0; download={used}; total={limit or 0}; expire={expire or 0}`.
pub fn userinfo_header(used: i64, limit: Option<i64>, expire_at: Option<UnixTime>) -> String {
    format!("upload=0; download={}; total={}; expire={}", used, limit.unwrap_or(0), expire_at.map_or(0, |e| e.secs()))
}

/// `profile-title`: `base64:` and the standard base64 of the title (any language fits a header).
pub fn title_header(title: &str) -> String {
    format!("base64:{}", STANDARD.encode(title))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6";

    fn reality() -> ShareEntry {
        ShareEntry {
            remark: "NL alice".into(),
            address: "nl.example.com".into(),
            port: 443,
            uuid: UUID.into(),
            flow: "xtls-rprx-vision".into(),
            trojan: None,
            ss: None,
            vmess: None,
            security: EntrySecurity::Reality { sni: "www.example.com".into(), fingerprint: "chrome".into(), public_key: "PUBKEY".into(), short_id: "0123abcd".into() },
        }
    }

    fn tls() -> ShareEntry {
        ShareEntry {
            remark: "DE".into(),
            address: "2001:db8::1".into(),
            port: 8443,
            uuid: UUID.into(),
            flow: String::new(),
            trojan: None,
            ss: None,
            vmess: None,
            security: EntrySecurity::Tls { sni: "vpn.example.com".into(), fingerprint: "firefox".into() },
        }
    }

    #[test]
    fn formats_are_picked_by_query_then_user_agent() {
        assert_eq!(pick_format(Some("clash"), "sing-box 1.11"), Format::Clash);
        assert_eq!(pick_format(None, "sing-box 1.11"), Format::SingBox);
        assert_eq!(pick_format(None, "SFA/1.9.0"), Format::SingBox);
        assert_eq!(pick_format(None, "clash-verge/v2.0"), Format::Clash);
        assert_eq!(pick_format(None, "mihomo/1.18"), Format::Clash);
        assert_eq!(pick_format(None, "Unbihex/0.2.17"), Format::Links);
        assert_eq!(pick_format(Some("nonsense"), "v2rayNG/1.9"), Format::Links);
    }

    #[test]
    fn percent_keeps_only_unreserved() {
        assert_eq!(percent("NL alice"), "NL%20alice");
        assert_eq!(percent("a-b.c_d~e"), "a-b.c_d~e");
        assert_eq!(percent("Я#"), "%D0%AF%23");
    }

    #[test]
    fn vless_links() {
        assert_eq!(
            vless_link(&reality()),
            "vless://6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6@nl.example.com:443?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=0123abcd#NL%20alice"
        );
        assert_eq!(
            vless_link(&tls()),
            "vless://6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6@[2001:db8::1]:8443?type=tcp&encryption=none&security=tls&sni=vpn.example.com&fp=firefox#DE"
        );
        let decoded = String::from_utf8(STANDARD.decode(links_body(&[reality(), tls()])).unwrap()).unwrap();
        assert_eq!(decoded, format!("{}\n{}", vless_link(&reality()), vless_link(&tls())));
    }

    #[test]
    fn singbox_configs() {
        let v: Value = serde_json::from_str(&singbox_body(&[reality(), tls()])).unwrap();
        let obs = v["outbounds"].as_array().unwrap();
        assert_eq!(obs.len(), 4);
        assert_eq!(obs[0], json!({ "type": "selector", "tag": "proxy", "outbounds": ["NL alice", "DE"] }));
        assert_eq!(obs[1]["tls"]["reality"], json!({ "enabled": true, "public_key": "PUBKEY", "short_id": "0123abcd" }));
        assert_eq!(obs[1]["tls"]["utls"], json!({ "enabled": true, "fingerprint": "chrome" }));
        assert_eq!((obs[1]["server_port"].clone(), obs[1]["flow"].clone()), (json!(443), json!("xtls-rprx-vision")));
        assert_eq!(obs[2]["server"], "2001:db8::1");
        assert!(obs[2]["tls"].get("reality").is_none());
        assert_eq!(obs[3], json!({ "type": "direct", "tag": "direct" }));
        assert_eq!(v["route"]["final"], "proxy");
    }

    #[test]
    fn clash_configs() {
        let body = clash_body(&[reality(), tls()]);
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines[0], "proxies:");
        let p: Value = serde_json::from_str(lines[1].strip_prefix("  - ").unwrap()).unwrap();
        assert_eq!(p["reality-opts"], json!({ "public-key": "PUBKEY", "short-id": "0123abcd" }));
        assert_eq!((p["servername"].clone(), p["client-fingerprint"].clone(), p["tls"].clone()), (json!("www.example.com"), json!("chrome"), json!(true)));
        let d: Value = serde_json::from_str(lines[2].strip_prefix("  - ").unwrap()).unwrap();
        assert!(d.get("flow").is_none() && d.get("reality-opts").is_none());
        assert_eq!(lines[3], "proxy-groups:");
        let g: Value = serde_json::from_str(lines[4].strip_prefix("  - ").unwrap()).unwrap();
        assert_eq!(g, json!({ "name": "PROXY", "type": "select", "proxies": ["NL alice", "DE"] }));
        assert_eq!(&lines[5..], ["rules:", "  - MATCH,PROXY"]);
        assert!(body.ends_with('\n'));
    }

    #[test]
    fn remark_templates() {
        // 2026-12-10 00:00 UTC = 1_796_860_800; expiry 10.5 days later.
        let v = RemarkVars {
            username: "alice".into(),
            status: "active".into(),
            data_left: Some(13_421_772_800), // 12.5 GB
            expire_at: Some(UnixTime(1_796_860_800 + 10 * 86_400 + 43_200)),
            now: UnixTime(1_796_860_800),
        };
        assert_eq!(expand_remark("{USERNAME} [{STATUS}] {DATA_LEFT} {DAYS_LEFT}d {EXPIRE_DATE}", &v), "alice [active] 12.5 GB 10d 2026-12-20");
        let free = RemarkVars { data_left: None, expire_at: None, ..v.clone() };
        assert_eq!(expand_remark("{DATA_LEFT}/{DAYS_LEFT}/{EXPIRE_DATE}", &free), "∞/∞/∞");
        let past = RemarkVars { expire_at: Some(UnixTime(0)), ..v };
        assert_eq!(expand_remark("{DAYS_LEFT}", &past), "0");
    }

    #[test]
    fn headers() {
        assert_eq!(userinfo_header(1000, Some(5000), Some(UnixTime(1_900_000_000))), "upload=0; download=1000; total=5000; expire=1900000000");
        assert_eq!(userinfo_header(0, None, None), "upload=0; download=0; total=0; expire=0");
        assert_eq!(title_header("Мой VPN"), format!("base64:{}", STANDARD.encode("Мой VPN")));
    }

    #[test]
    fn trojan_entries_in_every_format() {
        let e = ShareEntry { trojan: Some("p@ss word".into()), ..reality() };
        assert_eq!(
            share_link(&e),
            "trojan://p%40ss%20word@nl.example.com:443?type=tcp&security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=0123abcd#NL%20alice"
        );
        let t = ShareEntry { trojan: Some("pw".into()), ..tls() };
        assert_eq!(share_link(&t), "trojan://pw@[2001:db8::1]:8443?type=tcp&security=tls&sni=vpn.example.com&fp=firefox#DE");
        let sb = singbox_outbound(&e);
        assert_eq!((sb["type"].as_str(), sb["password"].as_str(), sb.get("uuid")), (Some("trojan"), Some("p@ss word"), None));
        assert_eq!(sb["tls"]["reality"]["public_key"], "PUBKEY");
        let c = clash_proxy(&t);
        assert_eq!((c["type"].as_str(), c["sni"].as_str(), c["password"].as_str()), (Some("trojan"), Some("vpn.example.com"), Some("pw")));
        assert!(c.get("reality-opts").is_none());
    }

    #[test]
    fn xray_configs_per_server() {
        assert_eq!(pick_format(Some("xray"), ""), Format::Xray);
        assert_eq!(pick_format(None, "Happ/1.6.0"), Format::Xray);
        let v: Value = serde_json::from_str(&xray_body(&[reality(), ShareEntry { trojan: Some("pw".into()), ..tls() }])).unwrap();
        let first = &v[0]["outbounds"][0];
        assert_eq!((v[0]["remarks"].as_str(), first["protocol"].as_str()), (Some("NL alice"), Some("vless")));
        assert_eq!(first["settings"]["vnext"][0]["users"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(first["streamSettings"]["realitySettings"]["publicKey"], "PUBKEY");
        let second = &v[1]["outbounds"][0];
        assert_eq!((second["protocol"].as_str(), second["settings"]["servers"][0]["password"].as_str()), (Some("trojan"), Some("pw")));
        assert_eq!(second["streamSettings"]["tlsSettings"]["serverName"], "vpn.example.com");
    }

    #[test]
    fn shadowsocks_entries_in_every_format() {
        let e = ShareEntry { ss: Some("SERVER:USER".into()), security: EntrySecurity::None, ..tls() };
        let link = share_link(&e);
        assert_eq!(link, format!("ss://{}@[2001:db8::1]:8443#DE", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("2022-blake3-aes-256-gcm:SERVER:USER")));
        let sb = singbox_outbound(&e);
        assert_eq!((sb["type"].as_str(), sb["method"].as_str(), sb["password"].as_str()), (Some("shadowsocks"), Some(SS_METHOD), Some("SERVER:USER")));
        assert_eq!(clash_proxy(&e)["cipher"], SS_METHOD);
        assert_eq!(xray_outbound(&e)["settings"]["servers"][0]["password"], "SERVER:USER");
    }

    #[test]
    fn vmess_entries_in_every_format() {
        let e = ShareEntry { vmess: Some("11111111-2222-4333-8444-555555555555".into()), ..reality() };
        let link = share_link(&e);
        let json: Value = serde_json::from_slice(&STANDARD.decode(link.strip_prefix("vmess://").unwrap()).unwrap()).unwrap();
        assert_eq!((json["id"].as_str(), json["add"].as_str(), json["port"].as_str(), json["tls"].as_str(), json["pbk"].as_str()),
            (Some("11111111-2222-4333-8444-555555555555"), Some("nl.example.com"), Some("443"), Some("reality"), Some("PUBKEY")));
        let sb = singbox_outbound(&e);
        assert_eq!((sb["type"].as_str(), sb["alter_id"].as_i64()), (Some("vmess"), Some(0)));
        assert_eq!(sb["tls"]["reality"]["short_id"], "0123abcd");
        assert_eq!(clash_proxy(&e)["type"], "vmess");
        let x = xray_outbound(&e);
        assert_eq!((x["protocol"].as_str(), x["settings"]["vnext"][0]["users"][0]["id"].as_str()), (Some("vmess"), Some("11111111-2222-4333-8444-555555555555")));
    }
}
