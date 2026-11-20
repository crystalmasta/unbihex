//! Downloading and parsing subscriptions.
//!
//! A subscription is an HTTP(S) URL that returns share links, one per line,
//! usually base64-encoded as a whole. Panels (Marzban, Remnawave, 3x-ui, …) add
//! headers with the title, traffic quota and update interval.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unbihex_engine::address::TargetAddr;
use unbihex_engine::outbound::{BoxStream, Outbound};
use unbihex_engine::session::{Network, Session};
use url::{Host, Url};

use crate::error::{ClientError, Result};
use crate::links::{b64_decode, is_share_link};
use crate::model::SubscriptionInfo;

/// What a subscription returned.
#[derive(Clone, Debug, Default)]
pub struct Fetched {
    /// Share links in the order the panel sent them.
    pub links: Vec<String>,
    /// `profile-title`.
    pub title: Option<String>,
    /// `subscription-userinfo`.
    pub info: Option<SubscriptionInfo>,
    /// `profile-update-interval`, hours.
    pub update_interval_hours: Option<u32>,
    /// `support-url`.
    pub support_url: Option<String>,
    /// `profile-web-page-url`.
    pub web_page_url: Option<String>,
    /// The body was an Xray or sing-box JSON config, not share links.
    pub json: bool,
    /// For a JSON config, per link: the server it goes through (empty otherwise).
    pub via: Vec<Option<crate::jsonsub::ViaRef>>,
}

/// Request options.
#[derive(Clone, Debug)]
pub struct FetchOptions {
    /// User-Agent header.
    pub user_agent: String,
    /// Device headers, when the user lets them be sent.
    pub device: Option<Device>,
    /// Ask once more with [`JSON_USER_AGENT`] when share links came back and some
    /// use WebSocket, HTTPUpgrade or XHTTP (see [`fetch`]).
    pub retry_as_json: bool,
}

/// A User-Agent panels (Remnawave, Marzban, …) answer with an Xray JSON config.
/// Its transport settings carry what share links lose, such as the WebSocket
/// `headers`: some servers answer the Upgrade only with the User-Agent from there.
pub const JSON_USER_AGENT: &str = "v2rayN/7.10.0";

/// What the provider's panel is told about this device (issue #47). Panels
/// such as Remnawave list devices by these headers and count them against the
/// device limit: `x-hwid`, `x-device-os`, `x-ver-os`, `x-device-model`. Only
/// subscription requests carry them, never DNS or proxied traffic.
#[derive(Clone, Debug)]
pub struct Device {
    /// `x-hwid`: random, made once per installation; nothing read from the hardware.
    pub hwid: String,
    /// `x-device-model`: the name the panel shows.
    pub name: String,
}

/// Longest device name sent, in characters.
const MAX_DEVICE_NAME: usize = 64;

/// The name a panel shows when the user set none: the computer's name, the
/// phone's maker and model on Android; the system's name when unknown.
pub fn default_device_name() -> String {
    os_device_name()
        .map(|n| clean_header_text(&n))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| device_os().to_string())
}

/// No control characters (they would end the header), trimmed, at most
/// [`MAX_DEVICE_NAME`] characters. Non-ASCII is sent as UTF-8.
fn clean_header_text(s: &str) -> String {
    let s: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    s.trim().chars().take(MAX_DEVICE_NAME).collect::<String>().trim_end().to_string()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_device_name() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
    // The DNS host name keeps the case the user typed, unlike the NetBIOS name.
    let mut buf = vec![0u16; 256];
    let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is writable for `len` UTF-16 units during the call.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) } != 0;
    if ok {
        buf.truncate(len as usize);
        Some(String::from_utf16_lossy(&buf))
    } else {
        std::env::var("COMPUTERNAME").ok()
    }
}

#[cfg(target_os = "android")]
fn os_device_name() -> Option<String> {
    let model = android_property("ro.product.model")?;
    // "samsung" + "SM-S918B" → "Samsung SM-S918B"; Pixels say "Google Pixel 8" already.
    match android_property("ro.product.manufacturer") {
        Some(maker) if !model.to_lowercase().starts_with(&maker.to_lowercase()) => {
            let mut c = maker.chars();
            let maker: String = c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default();
            Some(format!("{maker} {model}"))
        }
        _ => Some(model),
    }
}

#[cfg(target_os = "linux")]
fn os_device_name() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
}

#[cfg(not(any(windows, target_os = "android", target_os = "linux")))]
fn os_device_name() -> Option<String> {
    None
}

/// Version of the system for `x-ver-os`: "11 24H2", "14" (Android), "24.04".
pub fn os_version() -> Option<String> {
    os_version_raw().map(|v| clean_header_text(&v)).filter(|v| !v.is_empty())
}

#[cfg(windows)]
fn os_version_raw() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ)
        .ok()?;
    let major: u32 = key.get_value("CurrentMajorVersionNumber").ok()?;
    let build: u32 = key.get_value::<String, _>("CurrentBuildNumber").ok()?.parse().ok()?;
    // Windows 11 still calls itself 10.0; its builds start at 22000.
    let major = if major == 10 && build >= 22000 { 11 } else { major };
    Some(match key.get_value::<String, _>("DisplayVersion") {
        Ok(v) if !v.is_empty() => format!("{major} {v}"),
        _ => major.to_string(),
    })
}

#[cfg(target_os = "android")]
fn os_version_raw() -> Option<String> {
    android_property("ro.build.version.release")
}

#[cfg(target_os = "linux")]
fn os_version_raw() -> Option<String> {
    let release = std::fs::read_to_string("/etc/os-release").ok()?;
    release.lines().find_map(|l| l.strip_prefix("VERSION_ID=")).map(|v| v.trim_matches('"').to_string())
}

#[cfg(not(any(windows, target_os = "android", target_os = "linux")))]
fn os_version_raw() -> Option<String> {
    None
}

#[cfg(target_os = "android")]
#[allow(unsafe_code)]
fn android_property(name: &str) -> Option<String> {
    let name = std::ffi::CString::new(name).ok()?;
    // PROP_VALUE_MAX: values are at most 91 bytes plus the NUL.
    let mut buf = [0u8; 92];
    // SAFETY: `name` is NUL-terminated and the buffer holds PROP_VALUE_MAX bytes,
    // the most the call writes.
    let n = unsafe { libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    let n = usize::try_from(n).ok().filter(|&n| n > 0)?.min(buf.len());
    Some(String::from_utf8_lossy(&buf[..n]).trim().to_string()).filter(|v| !v.is_empty())
}

/// Name of the OS for `x-device-os`.
pub fn device_os() -> &'static str {
    if cfg!(target_os = "android") {
        "Android"
    } else if cfg!(target_os = "ios") {
        "iOS"
    } else if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

/// Largest subscription body, after decompression.
const MAX_BODY: usize = 8 << 20;

/// Most redirects followed for one request.
const MAX_REDIRECTS: usize = 5;

const INSECURE_HTTP: &str =
    "подписка по http:// небезопасна: подделав ответ, можно подменить серверы; используйте https://";

/// Whether `url` may be fetched: https anywhere, plain http only from this
/// computer or the local network, where nobody on the way can forge the answer.
pub(crate) fn is_safe_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => is_local_ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => is_local_ip(IpAddr::V6(ip)),
            None => false,
        },
        _ => false,
    }
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// A redirect policy that never leaves https for a public http address.
pub(crate) fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            attempt.error("слишком много перенаправлений")
        } else if !is_safe_url(attempt.url()) {
            let msg = format!("перенаправление на {} отклонено: {INSECURE_HTTP}", attempt.url());
            attempt.error(msg)
        } else {
            attempt.follow()
        }
    })
}

/// Why a size-limited read failed.
pub(crate) enum BodyError {
    /// The body is larger than allowed.
    TooLarge,
    /// The connection failed.
    Read(reqwest::Error),
}

/// Reads the whole body, stopping as soon as it exceeds `max` bytes.
pub(crate) async fn read_limited(
    mut resp: reqwest::Response,
    max: usize,
) -> std::result::Result<Vec<u8>, BodyError> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(BodyError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(BodyError::Read)? {
        if body.len() + chunk.len() > max {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The message of a request error, with the reason a redirect was refused.
pub(crate) fn request_error(e: &reqwest::Error) -> String {
    if e.is_redirect()
        && let Some(why) = std::error::Error::source(e)
    {
        return why.to_string();
    }
    e.to_string()
}

/// Whether some links use a transport whose settings the panel's JSON may carry
/// further than a share link does (WebSocket and HTTPUpgrade headers, XHTTP extras).
fn needs_json(links: &[String]) -> bool {
    links.iter().any(|l| {
        crate::links::parse_server(l).is_ok_and(|s| {
            let net = s.transport.split(['+', ' ']).next().unwrap_or_default();
            matches!(net, "ws" | "websocket" | "httpupgrade" | "xhttp" | "splithttp")
        })
    })
}

const NO_CONNECT: &str = "не удалось подключиться к серверу подписки";
const NO_ANSWER: &str = "сервер подписки не ответил вовремя";

/// Opens a TCP stream to a target through the connected server.
pub type Dial =
    Arc<dyn Fn(TargetAddr) -> Pin<Box<dyn Future<Output = std::result::Result<BoxStream, String>> + Send>> + Send + Sync>;

/// The connected server, for a subscription host the device cannot reach
/// directly: mobile networks in "whitelist" mode let through only allowed
/// addresses, the VPN server among them, but not the panel.
#[derive(Clone)]
pub struct Tunnel {
    /// Server name, for the log.
    pub name: String,
    /// Opens streams through the server.
    pub dial: Dial,
}

impl Tunnel {
    /// Through an engine outbound: the running instance's `proxy` (a balancer
    /// picks its current member for each stream).
    pub fn through(outbound: Arc<dyn Outbound>, name: String) -> Tunnel {
        let dial: Dial = Arc::new(move |target| {
            let outbound = outbound.clone();
            Box::pin(async move {
                let sess = Session {
                    network: Network::Tcp,
                    source: None,
                    target,
                    inbound_tag: "subscription".into(),
                    sniffed: None,
                };
                outbound.connect_tcp(&sess).await.map_err(|e| e.to_string())
            })
        });
        Tunnel { name, dial }
    }
}

const PROXY_USER: &str = "unbihex";

/// An HTTP CONNECT proxy on 127.0.0.1 for one subscription request: reqwest keeps
/// its TLS, headers, redirects and limits, the streams go through a [`Tunnel`].
/// A random password keeps other programs out; it stops when dropped.
struct LocalProxy {
    port: u16,
    password: String,
    task: tokio::task::JoinHandle<()>,
}

impl LocalProxy {
    async fn start(tunnel: Tunnel) -> std::io::Result<LocalProxy> {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let password = uuid::Uuid::new_v4().simple().to_string();
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_USER}:{password}"))
        );
        let task = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let (tunnel, auth) = (tunnel.clone(), auth.clone());
                tokio::spawn(async move {
                    if let Err(e) = serve_connect(conn, &tunnel, &auth).await {
                        tracing::debug!("subscription: proxy through {}: {e}", tunnel.name);
                    }
                });
            }
        });
        Ok(LocalProxy { port, password, task })
    }

    fn proxy(&self) -> reqwest::Result<reqwest::Proxy> {
        Ok(reqwest::Proxy::all(format!("http://127.0.0.1:{}", self.port))?.basic_auth(PROXY_USER, &self.password))
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One `CONNECT host:port` from reqwest: checks the password, dials through the
/// tunnel and relays.
async fn serve_connect(
    mut conn: tokio::net::TcpStream,
    tunnel: &Tunnel,
    auth: &str,
) -> std::result::Result<(), String> {
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    let end = loop {
        let n = conn.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed before the request".into());
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > 8192 {
            return Err("request head too large".into());
        }
    };
    let text = String::from_utf8_lossy(&head[..end]).into_owned();
    let mut lines = text.split("\r\n");
    let request: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
    let authorized = lines
        .filter_map(|l| l.split_once(':'))
        .any(|(k, v)| k.trim().eq_ignore_ascii_case("proxy-authorization") && v.trim() == auth);
    let reply = |status: &str| format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let target = match request[..] {
        ["CONNECT", target, _] if authorized => target,
        ["CONNECT", ..] => {
            let _ = conn.write_all(reply("407 Proxy Authentication Required").as_bytes()).await;
            return Err("wrong proxy password".into());
        }
        _ => {
            let _ = conn.write_all(reply("405 Method Not Allowed").as_bytes()).await;
            return Err("not a CONNECT request".into());
        }
    };
    let target: TargetAddr = target.parse().map_err(|e: unbihex_engine::Error| e.to_string())?;
    let mut remote = match (tunnel.dial)(target).await {
        Ok(s) => s,
        Err(e) => {
            let _ = conn.write_all(reply("502 Bad Gateway").as_bytes()).await;
            return Err(e);
        }
    };
    conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.map_err(|e| e.to_string())?;
    if end < head.len() {
        remote.write_all(&head[end..]).await.map_err(|e| e.to_string())?;
    }
    tokio::io::copy_bidirectional(&mut conn, &mut remote).await.map_err(|e| e.to_string())?;
    Ok(())
}

/// Downloads and parses a subscription directly, see [`fetch_with`].
pub async fn fetch(url: &str, opts: &FetchOptions) -> Result<Fetched> {
    fetch_with(url, opts, None).await
}

/// Downloads and parses a subscription. An https subscription the device cannot
/// reach directly is asked again through `tunnel` (the connected server), with
/// the same headers and the same JSON retry.
pub async fn fetch_with(url: &str, opts: &FetchOptions, tunnel: Option<&Tunnel>) -> Result<Fetched> {
    let direct = fetch_route(url, opts, None).await;
    let https = url.trim().get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"));
    let Some(tunnel) = tunnel.filter(|_| https) else {
        return direct;
    };
    match direct {
        Err(ClientError::Subscription(e)) if e == NO_CONNECT || e == NO_ANSWER => {
            tracing::info!("subscription: direct request failed ({e}); retrying through the proxy {}", tunnel.name);
        }
        other => return other,
    }
    let proxy = LocalProxy::start(tunnel.clone())
        .await
        .map_err(|e| ClientError::Subscription(format!("локальный прокси для подписки: {e}")))?;
    match fetch_route(url, opts, Some(&proxy)).await {
        Ok(f) => {
            tracing::info!("subscription: fetched through the proxy {}", tunnel.name);
            Ok(f)
        }
        Err(ClientError::Subscription(e)) => {
            tracing::info!("subscription: through the proxy {} too: {e}", tunnel.name);
            Err(ClientError::Subscription(format!("{e} (ни напрямую, ни через сервер «{}»)", tunnel.name)))
        }
        Err(e) => Err(e),
    }
}

/// With `retry_as_json`, when the panel sent share links and some of them use
/// WebSocket, HTTPUpgrade or XHTTP, asks once more with [`JSON_USER_AGENT`] and
/// the same device headers (the panel sees the same device) and takes the answer
/// if it is JSON; otherwise keeps the links.
async fn fetch_route(url: &str, opts: &FetchOptions, proxy: Option<&LocalProxy>) -> Result<Fetched> {
    let first = fetch_as(url, opts, &opts.user_agent, proxy).await?;
    if !opts.retry_as_json || first.json || !needs_json(&first.links) {
        return Ok(first);
    }
    match fetch_as(url, opts, JSON_USER_AGENT, proxy).await {
        Ok(mut f) if f.json => {
            tracing::info!("subscription: the panel gave a JSON config for {JSON_USER_AGENT}");
            f.title = f.title.or(first.title);
            f.info = f.info.or(first.info);
            f.update_interval_hours = f.update_interval_hours.or(first.update_interval_hours);
            f.support_url = f.support_url.or(first.support_url);
            f.web_page_url = f.web_page_url.or(first.web_page_url);
            Ok(f)
        }
        Ok(_) => Ok(first),
        Err(e) => {
            tracing::debug!("subscription: no JSON for {JSON_USER_AGENT}: {e}");
            Ok(first)
        }
    }
}

/// One request with User-Agent `ua`, directly or through `proxy`.
async fn fetch_as(url: &str, opts: &FetchOptions, ua: &str, proxy: Option<&LocalProxy>) -> Result<Fetched> {
    let parsed = Url::parse(url.trim())
        .map_err(|_| ClientError::Subscription("неверный адрес подписки".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ClientError::Subscription(
            "адрес подписки должен начинаться с https://".into(),
        ));
    }
    if !is_safe_url(&parsed) {
        return Err(ClientError::Subscription(INSECURE_HTTP.into()));
    }
    let builder = match proxy {
        Some(p) => reqwest::Client::builder().proxy(p.proxy().map_err(|e| ClientError::Subscription(e.to_string()))?),
        // HTTP(S)_PROXY or system proxies may point at our own or a dead local port; TUN captures us when connected.
        None => reqwest::Client::builder().no_proxy(),
    };
    let client = builder
        .user_agent(ua)
        .timeout(Duration::from_secs(25))
        .connect_timeout(Duration::from_secs(10))
        .redirect(redirect_policy())
        .build()
        .map_err(|e| ClientError::Subscription(e.to_string()))?;
    let mut req = client.get(parsed).header("Accept", "*/*");
    if let Some(device) = &opts.device {
        let name = Some(clean_header_text(&device.name)).filter(|n| !n.is_empty()).unwrap_or_else(default_device_name);
        // Byte values, not str: a name may be in Cyrillic (sent as UTF-8).
        let name = reqwest::header::HeaderValue::from_bytes(name.as_bytes())
            .map_err(|e| ClientError::Subscription(format!("имя устройства: {e}")))?;
        req = req
            .header("x-hwid", device.hwid.as_str())
            .header("x-device-os", device_os())
            .header("x-device-model", name)
            .header("x-app-version", env!("CARGO_PKG_VERSION"));
        if let Some(v) = os_version()
            && let Ok(v) = reqwest::header::HeaderValue::from_bytes(v.as_bytes())
        {
            req = req.header("x-ver-os", v);
        }
    }
    let resp = req.send().await.map_err(|e| {
        let msg = if e.is_timeout() {
            NO_ANSWER.to_string()
        } else if e.is_connect() {
            NO_CONNECT.to_string()
        } else {
            request_error(&e)
        };
        ClientError::Subscription(msg)
    })?;
    let status = resp.status();
    if !status.is_success() {
        let hint = match status.as_u16() {
            401 | 403 => " (доступ запрещён: проверьте ссылку или лимит устройств)",
            404 => " (подписка не найдена)",
            _ => "",
        };
        return Err(ClientError::Subscription(format!("HTTP {status}{hint}")));
    }
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let mut out = Fetched {
        title: header("profile-title").map(|t| decode_title(&t)),
        info: header("subscription-userinfo").and_then(|h| parse_userinfo(&h)),
        update_interval_hours: header("profile-update-interval").and_then(|h| h.parse().ok()),
        support_url: header("support-url"),
        web_page_url: header("profile-web-page-url"),
        links: Vec::new(),
        json: false,
        via: Vec::new(),
    };
    if out.title.is_none() {
        out.title = header("content-disposition").and_then(|h| filename_of(&h));
    }
    let body = read_limited(resp, MAX_BODY).await.map_err(|e| {
        ClientError::Subscription(match e {
            BodyError::TooLarge => "ответ подписки больше 8 МБ".into(),
            BodyError::Read(e) => format!("ошибка чтения ответа: {e}"),
        })
    })?;
    let parsed = parse_body_kind(&String::from_utf8_lossy(&body))?;
    (out.links, out.via, out.json) = (parsed.links, parsed.via, parsed.json);
    Ok(out)
}

/// Extracts share links from a subscription body (plain or base64).
pub fn parse_body(body: &str) -> Result<Vec<String>> {
    parse_body_kind(body).map(|p| p.links)
}

/// A parsed subscription body.
struct Parsed {
    links: Vec<String>,
    /// Chains of a JSON config, per link (empty for share links).
    via: Vec<Option<crate::jsonsub::ViaRef>>,
    /// The body was a JSON config.
    json: bool,
}

/// [`parse_body`], and whether the body was a JSON config.
fn parse_body_kind(body: &str) -> Result<Parsed> {
    let body = body.trim_start_matches('\u{feff}').trim();
    if body.is_empty() {
        return Err(ClientError::Subscription("подписка пустая".into()));
    }
    if (body.starts_with('{') || body.starts_with('['))
        && let Some(i) = crate::jsonsub::import_from_json(body)
        && !i.links.is_empty()
    {
        return Ok(Parsed { links: i.links, via: i.via, json: true });
    }
    let plain = |links| Parsed { links, via: Vec::new(), json: false };
    let links = links_in(body);
    if !links.is_empty() {
        return Ok(plain(links));
    }
    if let Some(decoded) = b64_decode(body).and_then(|b| String::from_utf8(b).ok()) {
        let links = links_in(&decoded);
        if !links.is_empty() {
            return Ok(plain(links));
        }
    }
    let kind = if body.starts_with('{') || body.starts_with('[') {
        Some("JSON без поддерживаемых серверов")
    } else if body.contains("proxies:") {
        Some("Clash YAML")
    } else if body.starts_with('<') {
        Some("HTML-страницу")
    } else {
        None
    };
    Err(ClientError::Subscription(match kind {
        Some(k) => format!(
            "сервер вернул {k}, а не список ссылок; укажите другой User-Agent для подписки"
        ),
        None => "в ответе нет ссылок на серверы".into(),
    }))
}

fn links_in(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| is_share_link(l))
        .map(String::from)
        .collect()
}

/// `upload=1; download=2; total=3; expire=4`.
pub fn parse_userinfo(h: &str) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();
    let mut any = false;
    for part in h.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        // Some panels send floats or empty values.
        let v = v.trim();
        let n = v
            .parse::<u64>()
            .ok()
            .or_else(|| v.parse::<f64>().ok().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64));
        let Some(n) = n else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = n,
            "download" => info.download = n,
            "total" => info.total = n,
            "expire" => info.expire = Some(n),
            _ => continue,
        }
        any = true;
    }
    any.then_some(info)
}

/// `profile-title` may be `base64:<b64>`.
fn decode_title(t: &str) -> String {
    if let Some(b) = t.strip_prefix("base64:")
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b.trim())
        && let Ok(s) = String::from_utf8(bytes)
    {
        return s;
    }
    t.to_string()
}

fn filename_of(h: &str) -> Option<String> {
    let (_, rest) = h.split_once("filename=")?;
    let name = rest.split(';').next()?.trim().trim_matches('"');
    (!name.is_empty()).then(|| name.to_string())
}

/// A name for a subscription without `profile-title`: its host.
pub fn fallback_name(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_else(|| "Подписка".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn base64_and_plain_bodies() {
        let plain = format!("vless://{UUID}@a.com:443?security=tls#A\r\n\r\nss://YWVzLTI1Ni1nY206cA@1.2.3.4:1#B\n# comment\n");
        assert_eq!(parse_body(&plain).unwrap().len(), 2);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&plain);
        // Panels often wrap base64 at 76 columns.
        let wrapped: String = b64
            .as_bytes()
            .chunks(76)
            .map(|c| String::from_utf8_lossy(c).into_owned() + "\n")
            .collect();
        assert_eq!(parse_body(&wrapped).unwrap().len(), 2);
        let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&plain);
        assert_eq!(parse_body(&url_safe).unwrap().len(), 2);
    }

    #[test]
    fn other_formats_are_explained() {
        assert!(parse_body("{\"outbounds\":[]}").unwrap_err().to_string().contains("JSON"));
        let xray = r#"{"outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"1.2.3.4","port":1080}]}}]}"#;
        assert_eq!(parse_body(xray).unwrap().len(), 1);
        assert!(parse_body("proxies:\n - name: a").unwrap_err().to_string().contains("Clash"));
        assert!(parse_body("").is_err());
    }

    #[test]
    fn headers() {
        let i = parse_userinfo("upload=100; download=2000; total=10737418240; expire=1767225600").unwrap();
        assert_eq!(i.total, 10737418240);
        assert_eq!(i.expire, Some(1767225600));
        let i = parse_userinfo("upload=0;download=5.0;total=0;expire=0").unwrap();
        assert_eq!((i.download, i.expire), (5, Some(0)));
        assert_eq!(parse_userinfo("upload=1").unwrap().expire, None);
        assert_eq!(parse_userinfo("upload=1;expire=NaN").unwrap().expire, None);
        assert_eq!(parse_userinfo("expire=-1"), None);
        assert!(parse_userinfo("garbage").is_none());
        assert_eq!(decode_title("base64:0JzQvtC5IFZQTg=="), "Мой VPN");
        assert_eq!(decode_title("Plain"), "Plain");
        assert_eq!(filename_of("attachment; filename=\"My Sub\""), Some("My Sub".into()));
        assert_eq!(fallback_name("https://panel.example.com/sub/x"), "panel.example.com");
    }

    #[tokio::test]
    async fn fetch_from_local_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let body = base64::engine::general_purpose::STANDARD
            .encode(format!("vless://{UUID}@a.com:443?security=tls#A\n"));
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
            assert!(req.contains("x-hwid: abc"), "{req}");
            assert!(req.contains("x-device-model: ноутбук  анны"), "{req}");
            assert!(req.contains(&format!("x-device-os: {}", device_os().to_lowercase())), "{req}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nprofile-title: base64:0JzQvtC5IFZQTg==\r\nsubscription-userinfo: upload=1; download=2; total=3; expire=0\r\nprofile-update-interval: 6\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        let f = fetch(
            &format!("http://127.0.0.1:{port}/sub"),
            &FetchOptions {
                user_agent: "test".into(),
                device: Some(Device {
                    hwid: "abc".into(),
                    name: "Ноутбук\r\nАнны".into(),
                }),
                retry_as_json: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(f.links.len(), 1);
        assert_eq!(f.title.as_deref(), Some("Мой VPN"));
        assert_eq!(f.update_interval_hours, Some(6));
        assert_eq!(f.info.unwrap().total, 3);
    }

    #[test]
    fn plain_http_only_to_local_addresses() {
        let safe = |u: &str| is_safe_url(&Url::parse(u).unwrap());
        for ok in [
            "https://example.com/sub",
            "https://8.8.8.8/sub",
            "http://127.0.0.1:2096/sub",
            "http://192.168.1.10/sub",
            "http://10.0.0.1/sub",
            "http://172.16.5.4/sub",
            "http://169.254.1.1/sub",
            "http://[::1]:8080/sub",
            "http://[fd00::1]/sub",
            "http://[fe80::1]/sub",
            "http://[::ffff:192.168.1.10]/sub",
            "http://localhost:8080/sub",
            "http://LOCALHOST/sub",
        ] {
            assert!(safe(ok), "{ok}");
        }
        for bad in [
            "http://example.com/sub",
            "http://8.8.8.8/sub",
            "http://172.32.0.1/sub",
            "http://[2001:db8::1]/sub",
            "http://[::ffff:8.8.8.8]/sub",
            "http://localhost.example.com/sub",
            "ftp://127.0.0.1/sub",
        ] {
            assert!(!safe(bad), "{bad}");
        }
    }

    fn opts() -> FetchOptions {
        FetchOptions {
            user_agent: "test".into(),
            device: None,
            retry_as_json: false,
        }
    }

    type Seen = std::sync::Arc<parking_lot::Mutex<Vec<String>>>;

    /// A panel like Remnawave: share links without headers for most User-Agents, an
    /// Xray JSON with the WebSocket headers for v2rayN. Records each request head.
    async fn panel(links: &'static str, json: Option<&'static str>) -> (u16, Seen) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Seen::default();
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match s.read_u8().await {
                        Ok(b) => head.push(b),
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let body = match json {
                    Some(j) if head.contains(&format!("user-agent: {}\r\n", JSON_USER_AGENT.to_ascii_lowercase())) => j.to_string(),
                    _ => base64::engine::general_purpose::STANDARD.encode(links),
                };
                log.lock().push(head);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nprofile-title: Panel\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        (port, seen)
    }

    const WS_LINK: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@s.example:443?type=ws&security=tls&host=app.example#ws\n";
    const PANEL_JSON: &str = r#"[{"remarks":"ws","outbounds":[{"protocol":"vless","tag":"proxy",
        "settings":{"vnext":[{"address":"s.example","port":443,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811","encryption":"none"}]}]},
        "streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"app.example"},
            "wsSettings":{"path":null,"host":"app.example","headers":{"User-Agent":"Mozilla/5.0 (iPhone) Safari/604.1"}}}}]}]"#;

    #[tokio::test]
    async fn websocket_links_are_asked_again_as_json_from_the_same_device() {
        let (port, seen) = panel(WS_LINK, Some(PANEL_JSON)).await;
        let url = format!("http://127.0.0.1:{port}/sub");
        let mut o = opts();
        o.user_agent = "unbihex-client/0.2.7".into();
        o.device = Some(Device { hwid: "hw-1".into(), name: "PC".into() });
        o.retry_as_json = true;
        let f = fetch(&url, &o).await.unwrap();
        assert!(f.json);
        assert_eq!(f.title.as_deref(), Some("Panel"));
        let Ok(unbihex_engine::config::OutboundConfig::Vless(v)) = unbihex_engine::link::parse_link(&f.links[0], "p") else {
            panic!("not vless");
        };
        assert_eq!(v.ws.unwrap().headers["User-Agent"], "Mozilla/5.0 (iPhone) Safari/604.1");
        {
            let seen = seen.lock();
            assert_eq!(seen.len(), 2);
            assert!(seen[0].contains("user-agent: unbihex-client/0.2.7\r\n"), "{}", seen[0]);
            assert!(seen[1].contains("user-agent: v2rayn/7.10.0\r\n"), "{}", seen[1]);
            for h in seen.iter() {
                assert!(h.contains("x-hwid: hw-1\r\n") && h.contains("x-device-model: pc\r\n"), "{h}");
            }
        }
        // Without permission to retry (an own User-Agent), one request and the links.
        o.retry_as_json = false;
        let f = fetch(&url, &o).await.unwrap();
        assert!(!f.json && f.links[0].starts_with("vless://"));
        assert_eq!(seen.lock().len(), 3);
    }

    #[tokio::test]
    async fn no_retry_without_websocket_or_without_json() {
        // Plain TCP links need nothing from the JSON.
        let (port, seen) = panel("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:8388#ss\n", Some(PANEL_JSON)).await;
        let mut o = opts();
        o.retry_as_json = true;
        let f = fetch(&format!("http://127.0.0.1:{port}/sub"), &o).await.unwrap();
        assert!(!f.json);
        assert_eq!(seen.lock().len(), 1);
        // A panel with links only: the second answer is links again, the first stays.
        let (port, seen) = panel(WS_LINK, None).await;
        let f = fetch(&format!("http://127.0.0.1:{port}/sub"), &o).await.unwrap();
        assert!(!f.json && f.links.len() == 1);
        assert_eq!(seen.lock().len(), 2);
    }

    /// A tunnel that records targets and sends every stream to `127.0.0.1:port`
    /// (`None`: refuses, like a dead server).
    fn stub_tunnel(port: Option<u16>) -> (Tunnel, Seen) {
        let seen = Seen::default();
        let log = seen.clone();
        let dial: Dial = std::sync::Arc::new(move |target: TargetAddr| {
            log.lock().push(target.to_string());
            Box::pin(async move {
                let port = port.ok_or_else(|| "stub refuses".to_string())?;
                let s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.map_err(|e| e.to_string())?;
                Ok(Box::new(s) as BoxStream)
            })
        });
        (Tunnel { name: "stub".into(), dial }, seen)
    }

    #[tokio::test]
    async fn local_proxy_connects_through_the_tunnel_only_with_its_password() {
        let (port, seen) = panel(WS_LINK, None).await;
        let (tunnel, targets) = stub_tunnel(Some(port));
        let proxy = LocalProxy::start(tunnel).await.unwrap();
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_USER}:{}", proxy.password));
        for (header, ok) in [(String::new(), false), (format!("Proxy-Authorization: Basic {auth}\r\n"), true)] {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
            let req = format!("CONNECT sub.example:443 HTTP/1.1\r\nHost: sub.example:443\r\n{header}\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                got.push(s.read_u8().await.unwrap());
            }
            let got = String::from_utf8_lossy(&got).into_owned();
            if !ok {
                assert!(got.starts_with("HTTP/1.1 407"), "{got}");
                continue;
            }
            assert!(got.starts_with("HTTP/1.1 200"), "{got}");
            s.write_all(b"GET /sub HTTP/1.1\r\nHost: sub.example\r\nx-hwid: abc\r\n\r\n").await.unwrap();
            let mut body = String::new();
            s.read_to_string(&mut body).await.unwrap();
            assert!(body.starts_with("HTTP/1.1 200") && body.contains("profile-title: Panel"), "{body}");
        }
        assert_eq!(*targets.lock(), ["sub.example:443"]);
        assert!(seen.lock()[0].contains("x-hwid: abc"));
    }

    #[tokio::test]
    async fn unreachable_https_is_retried_through_the_tunnel() {
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let url = format!("https://127.0.0.1:{closed}/sub");
        let (tunnel, targets) = stub_tunnel(None);
        let e = fetch_with(&url, &opts(), Some(&tunnel)).await.unwrap_err().to_string();
        assert!(e.contains(NO_CONNECT) && e.contains("ни напрямую, ни через сервер «stub»"), "{e}");
        assert_eq!(*targets.lock(), [format!("127.0.0.1:{closed}")]);
        // Without a tunnel, or for plain http, nothing more is tried.
        let e = fetch_with(&url, &opts(), None).await.unwrap_err().to_string();
        assert_eq!(e, format!("подписка: {NO_CONNECT}"));
        let (tunnel, targets) = stub_tunnel(None);
        let _ = fetch_with(&format!("http://127.0.0.1:{closed}/sub"), &opts(), Some(&tunnel)).await.unwrap_err();
        assert!(targets.lock().is_empty());
    }

    #[test]
    fn device_names() {
        assert_eq!(clean_header_text("  Ноутбук\r\nАнны\t"), "Ноутбук  Анны");
        assert_eq!(clean_header_text(&"x".repeat(100)).len(), MAX_DEVICE_NAME);
        // Whatever the system says, the default is a usable header value.
        let name = default_device_name();
        assert!(!name.is_empty() && !name.chars().any(char::is_control), "{name:?}");
        if let Some(v) = os_version() {
            assert!(!v.chars().any(char::is_control), "{v:?}");
        }
    }

    /// Serves one canned response head, then `body_len` bytes of body.
    async fn serve_once(head: String, body_len: usize) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(head.as_bytes()).await;
            let chunk = vec![b'a'; 64 * 1024];
            let mut left = body_len;
            while left > 0 {
                let n = left.min(chunk.len());
                if s.write_all(&chunk[..n]).await.is_err() {
                    return;
                }
                left -= n;
            }
        });
        port
    }

    #[tokio::test]
    async fn public_http_is_refused() {
        let e = fetch("http://example.com/sub", &opts()).await.unwrap_err();
        assert!(e.to_string().contains("небезопасна"), "{e}");
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY + 1
        );
        let port = serve_once(head, 0).await;
        let e = fetch(&format!("http://127.0.0.1:{port}/sub"), &opts()).await.unwrap_err();
        assert!(e.to_string().contains("больше 8 МБ"), "{e}");

        // Without Content-Length the limit is enforced while reading.
        let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string();
        let port = serve_once(head, MAX_BODY + 100).await;
        let e = fetch(&format!("http://127.0.0.1:{port}/sub"), &opts()).await.unwrap_err();
        assert!(e.to_string().contains("больше 8 МБ"), "{e}");
    }

    #[tokio::test]
    async fn redirect_to_public_http_is_refused() {
        let head = "HTTP/1.1 302 Found\r\nLocation: http://example.com/sub\r\n\
                    Content-Length: 0\r\nConnection: close\r\n\r\n"
            .to_string();
        let port = serve_once(head, 0).await;
        let e = fetch(&format!("http://127.0.0.1:{port}/sub"), &opts()).await.unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("example.com") && msg.contains("небезопасна"), "{msg}");
    }
}
