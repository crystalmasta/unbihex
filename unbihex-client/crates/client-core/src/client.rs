//! The client facade used by the app: persistent data plus the controller.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Serialize;
use uuid::Uuid;

use crate::controller::{Controller, Status};
use crate::error::{ClientError, Result};
use crate::geo::Geo;
use crate::links::{b64_decode, is_share_link, parse_server};
use crate::model::{AppData, AutoTemplate, Server, Settings, Subscription, now_secs};
use crate::chain;
use crate::ping::{describe_chain_error, measure};
use crate::trust;
use crate::subscription::{Device, FetchOptions, JSON_USER_AGENT, fallback_name, fetch_with};

const STATE_FILE: &str = "state.json";
/// Shortest LAN proxy password a user may set (generated ones are 32 characters).
const MIN_LAN_PASSWORD: usize = 8;
/// A server to build a config on when a patch is checked with none selected.
const DRY_RUN_SERVER: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?security=tls#check";

/// A TUN interface name the OS takes: up to 15 characters of letters, digits, `_`, `-`, `.`.
fn check_tun_name(name: &str) -> Result<()> {
    let n = name.trim();
    if n.len() > 15 || !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
        return Err(ClientError::Input(
            "имя интерфейса туннеля: до 15 символов, буквы, цифры, «_», «-» и «.»".into(),
        ));
    }
    Ok(())
}
/// Delay tests running at the same time.
/// What trusting a subscription's certificates came to.
#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct TrustReport {
    /// Servers whose certificate was pinned.
    pub pinned: usize,
    /// Eligible servers that could not be probed.
    pub failed: usize,
}

const PING_PARALLEL: usize = 12;
/// Longest auto-select template name, in characters.
const MAX_TEMPLATE_NAME: usize = 60;
/// The whole batch of `ping_chain_candidates` (100+ servers, 8 at once, 8 s each).
const CANDIDATES_DEADLINE: std::time::Duration = std::time::Duration::from_secs(25);

/// Result of [`Client::add_input`].
#[derive(Clone, Debug, Default, Serialize)]
pub struct AddReport {
    /// New subscriptions.
    pub subscriptions: usize,
    /// Servers added (manual links or from the new subscriptions).
    pub servers: usize,
    /// Problems with individual lines.
    pub errors: Vec<String>,
}

/// One delay test result.
#[derive(Clone, Debug, Serialize)]
pub struct PingResult {
    /// Server id.
    pub id: Uuid,
    /// Delay in ms.
    pub ms: Option<u32>,
    /// Error text.
    pub error: Option<String>,
}

/// Client state shared by the UI commands.
pub struct Client {
    dir: PathBuf,
    pub(crate) data: parking_lot::RwLock<AppData>,
    /// The engine controller.
    pub controller: Arc<Controller>,
    /// Operator whitelist detection (checks, their history, wake-ups).
    pub whitelist: crate::whitelist::Watch,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    _profile_lock: std::fs::File,
}

/// The saved state, and whether it must be saved right away: it lacked the LAN
/// password (a new one was generated, LAN devices must keep working after a
/// restart) or had the old auto-select marks (now a template).
fn load(path: &Path) -> Result<(AppData, bool)> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((AppData::default(), false)),
        Err(e) => return Err(e.into()),
    };
    let parsed = serde_json::from_slice::<serde_json::Value>(&bytes).and_then(|v| {
        let fresh = v.pointer("/settings/lan_password").is_none();
        serde_json::from_value::<AppData>(v.clone()).map(|mut d| {
            let migrated = d.migrate_marks(&v) | d.settings.migrate_fragment() | d.settings.migrate_probe();
            (d, fresh || migrated)
        })
    });
    match parsed {
        Ok(state) => Ok(state),
        Err(e) => {
            std::fs::copy(path, path.with_extension("json.bak"))?;
            tracing::error!("state file is damaged ({e}); a backup is kept as state.json.bak");
            Ok((AppData::default(), false))
        }
    }
}

fn save_state(dir: &Path, data: &AppData) -> Result<()> {
    use std::io::Write;

    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let mut writer = std::io::BufWriter::new(tmp.as_file_mut());
    serde_json::to_writer_pretty(&mut writer, data)?;
    writer.flush()?;
    drop(writer);
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(STATE_FILE)).map_err(|e| e.error)?;
    Ok(())
}

impl Client {
    /// Locks the desktop profile before loading state or recovering system settings.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Client> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let profile_lock = {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join("client.lock"))?;
            match fs2::FileExt::try_lock_exclusive(&file) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                    return Err(ClientError::AlreadyRunning);
                }
                Err(e) => return Err(e.into()),
            }
            // Keep the file even after exit: unlinking it can split contenders across two locks.
            crate::platform::recover(&dir);
            file
        };
        let (mut data, mut fresh) = load(&dir.join(STATE_FILE))?;
        // By dubr1k (github.com/dubr1k), PR #32.
        for server in &mut data.servers {
            fresh |= crate::links::refresh_support(server);
        }
        if fresh {
            save_state(&dir, &data)?;
        }
        let client = Client {
            controller: Arc::new(Controller::new(dir.clone())),
            data: parking_lot::RwLock::new(data),
            dir,
            whitelist: crate::whitelist::Watch::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            _profile_lock: profile_lock,
        };
        client.sync_journal();
        Ok(client)
    }

    /// The data folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// A copy of everything for the UI.
    pub fn snapshot(&self) -> AppData {
        let mut d = self.data.read().clone();
        let all = d.servers.clone();
        for s in &mut d.servers {
            s.can_trust = trust::can_hold_pin(s);
            if let Some(v) = s.via {
                s.via_name = all.iter().find(|a| a.id == v).map(|a| a.name.clone());
                // A broken chain shows as the server's own reason; never as "direct".
                if let Some(why) = chain::chain_problem(s, &all, d.settings.max_chain) {
                    s.chain_error = true;
                    s.unsupported.get_or_insert(why);
                }
            }
        }
        d
    }

    /// Current settings.
    pub fn settings(&self) -> Settings {
        self.data.read().settings.clone()
    }

    /// Applies `f` to a copy, writes it to disk, and only then publishes it in memory.
    pub(crate) fn mutate<T>(&self, f: impl FnOnce(&mut AppData) -> Result<T>) -> Result<T> {
        let value = {
            let mut current = self.data.write();
            let mut next = current.clone();
            let value = f(&mut next)?;
            save_state(&self.dir, &next)?;
            *current = next;
            value
        };
        self.sync_journal();
        Ok(value)
    }

    /// Tells the connection journal what it needs of the saved data.
    fn sync_journal(&self) {
        let d = self.data.read();
        let s = &d.settings;
        self.controller.journal.set_context(crate::devlog::JournalContext {
            enabled: s.dev_mode,
            keep: s.report_keep,
            dir: s.report_dir.clone(),
            routing: crate::whitelist::routing_label(s.routing).into(),
            template: if s.auto_select == crate::model::AutoSelect::Off {
                None
            } else {
                d.active_template().map(|t| t.name.clone())
            },
            secrets: if s.dev_mode { crate::redact::secrets(&d) } else { Vec::new() },
        });
    }

    /// Developer mode on or off; a running connection starts or stops being journaled.
    pub async fn set_dev_mode(&self, on: bool) -> Result<()> {
        self.mutate(|d| {
            d.settings.dev_mode = on;
            Ok(())
        })?;
        if !on {
            self.controller.journal.clear();
        }
        self.controller.sync_journal().await;
        Ok(())
    }

    /// The folder for connection reports (a path or an Android tree); empty: the app's own.
    pub fn set_report_dir(&self, dir: &str) -> Result<()> {
        self.mutate(|d| {
            d.settings.report_dir = dir.trim().to_string();
            Ok(())
        })
    }

    /// Adds subscription URLs and/or share links pasted by the user.
    pub async fn add_input(&self, text: &str) -> Result<AddReport> {
        let mut text = text.trim().to_string();
        let mut report = AddReport::default();
        let mut manual = Vec::new();
        // A config pasted from another client: Xray or sing-box JSON (issue #12).
        if text.starts_with('{') || text.starts_with('[') {
            match crate::jsonsub::import_from_json(&text) {
                Some(i) if !i.links.is_empty() => {
                    manual = servers_from_links(&i.links, &i.via, &mut report.errors);
                    text.clear();
                }
                _ => {
                    return Err(ClientError::Input(
                        "в JSON нет серверов: нужен конфиг Xray или sing-box с outbounds".into(),
                    ));
                }
            }
        }
        // A whole base64 subscription body pasted as is.
        if !text.contains("://")
            && let Some(decoded) = b64_decode(&text).and_then(|b| String::from_utf8(b).ok())
            && decoded.contains("://")
        {
            text = decoded;
        }
        let mut sub_urls = Vec::new();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                sub_urls.push(line.to_string());
            } else if is_share_link(line) {
                match parse_server(line) {
                    Ok(s) => manual.push(s),
                    Err(e) => report.errors.push(e.to_string()),
                }
            } else {
                report.errors.push(format!("не распознано: {}", shorten(line)));
            }
        }
        if sub_urls.is_empty() && manual.is_empty() {
            return Err(ClientError::Input(
                "не найдено ни ссылки на подписку (https://…), ни ссылок на серверы".into(),
            ));
        }
        if !manual.is_empty() {
            report.servers += manual.len();
            self.mutate(|d| {
                // A server that is there already keeps its id: the chains of the new
                // ones that go through it follow.
                let mut same: HashMap<Uuid, Uuid> = HashMap::new();
                let mut fresh = Vec::new();
                for s in manual {
                    match d.servers.iter().find(|o| o.subscription_id.is_none() && o.link == s.link) {
                        Some(o) => {
                            same.insert(s.id, o.id);
                        }
                        None => fresh.push(s),
                    }
                }
                for mut s in fresh {
                    s.via = s.via.map(|v| same.get(&v).copied().unwrap_or(v));
                    d.servers.push(s);
                }
                d.ensure_selection();
                Ok(())
            })?;
        }
        for url in sub_urls {
            let exists = self.data.read().subscriptions.iter().any(|s| s.url == url);
            if exists {
                report.errors.push("эта подписка уже добавлена".into());
                continue;
            }
            let sub = Subscription {
                name: fallback_name(&url),
                url,
                ..Default::default()
            };
            let id = sub.id;
            self.mutate(|d| {
                d.subscriptions.push(sub);
                Ok(())
            })?;
            report.subscriptions += 1;
            match self.update_subscription(id).await {
                Ok(n) => report.servers += n,
                Err(e) => report.errors.push(e.to_string()),
            }
        }
        Ok(report)
    }

    /// Downloads a subscription again; returns the number of servers.
    pub async fn update_subscription(&self, id: Uuid) -> Result<usize> {
        let (url, user_agent, opts, as_json) = {
            let d = self.data.read();
            let sub = d
                .subscriptions
                .iter()
                .find(|s| s.id == id)
                .ok_or_else(|| ClientError::NotFound("подписка".into()))?;
            let own = sub.user_agent.clone().filter(|u| !u.trim().is_empty());
            // An own User-Agent is sent as is; otherwise links that lack WebSocket
            // settings make us ask for the panel's JSON (remembered once it works).
            let as_json = own.is_none() && sub.json_user_agent;
            let ua = match own.clone() {
                Some(ua) => ua,
                None if as_json => JSON_USER_AGENT.to_string(),
                None => d.settings.user_agent.clone(),
            };
            let device = d.settings.send_hwid.then(|| Device {
                hwid: d.settings.hwid.clone(),
                name: d.settings.device_name.clone(),
            });
            let retry_as_json = own.is_none() && !as_json;
            (
                sub.url.clone(),
                sub.user_agent.clone(),
                FetchOptions { user_agent: ua, device, retry_as_json },
                as_json,
            )
        };
        // Mobile whitelists may let through only the VPN server: then the panel is
        // asked again through it.
        let tunnel = self.controller.tunnel().await;
        match fetch_with(&url, &opts, tunnel.as_ref()).await {
            Ok(f) => {
                let mut skipped = Vec::new();
                let servers = servers_from_links(&f.links, &f.via, &mut skipped);
                for e in skipped {
                    tracing::debug!("skipped a subscription line: {e}");
                }
                let n = servers.len();
                self.mutate(|d| -> Result<usize> {
                    let sub = subscription_for_update(d, id, &url, user_agent.as_deref())?;
                    if let Some(t) = f.title.filter(|_| !sub.custom_name) {
                        sub.name = t;
                    }
                    sub.info = f.info;
                    if let Some(h) = f.update_interval_hours {
                        sub.update_interval_hours = h;
                    }
                    sub.support_url = f.support_url;
                    sub.web_page_url = f.web_page_url;
                    sub.updated_at = Some(now_secs());
                    sub.last_error = None;
                    // Remembered when the retry got JSON; forgotten when the
                    // panel stops giving it.
                    if f.json || as_json {
                        sub.json_user_agent = f.json && sub.user_agent.is_none();
                    }
                    d.replace_servers(id, servers);
                    d.ensure_selection();
                    Ok(n)
                })?;
                // New eligible servers of a trusting subscription get their pin.
                let trusting = self.data.read().subscriptions.iter().any(|s| s.id == id && s.trust_certs);
                if trusting {
                    let ids = self
                        .data
                        .read()
                        .servers
                        .iter()
                        .filter(|s| s.subscription_id == Some(id))
                        .map(|s| s.id)
                        .collect();
                    self.pin_servers(ids).await;
                }
                Ok(n)
            }
            Err(e) => {
                let msg = e.to_string();
                self.mutate(|d| {
                    let sub = subscription_for_update(d, id, &url, user_agent.as_deref())?;
                    sub.last_error = Some(msg);
                    Ok(())
                })?;
                Err(e)
            }
        }
    }

    /// Updates every subscription whose interval has passed (or all with `force`).
    pub async fn update_all(&self, force: bool) -> Vec<(Uuid, Result<usize>)> {
        let now = now_secs();
        let ids: Vec<Uuid> = self
            .data
            .read()
            .subscriptions
            .iter()
            .filter(|s| force || s.is_due(now))
            .map(|s| s.id)
            .collect();
        let mut out = Vec::new();
        for id in ids {
            out.push((id, self.update_subscription(id).await));
        }
        out
    }

    /// Renames a subscription and/or changes its URL or User-Agent.
    pub fn edit_subscription(
        &self,
        id: Uuid,
        name: Option<String>,
        url: Option<String>,
        user_agent: Option<String>,
    ) -> Result<()> {
        self.mutate(|d| {
            let sub = d
                .subscription_mut(id)
                .ok_or_else(|| ClientError::NotFound("подписка".into()))?;
            if let Some(n) = name.map(|n| n.trim().to_string()).filter(|n| !n.is_empty()) {
                sub.name = n;
                sub.custom_name = true;
            }
            if let Some(u) = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) {
                sub.url = u;
            }
            if let Some(ua) = user_agent {
                sub.user_agent = Some(ua.trim().to_string()).filter(|u| !u.is_empty());
                sub.json_user_agent = false;
            }
            Ok(())
        })
    }

    /// Removes a subscription with its servers.
    pub fn remove_subscription(&self, id: Uuid) -> Result<()> {
        self.mutate(|d| {
            d.subscriptions.retain(|s| s.id != id);
            d.servers.retain(|s| s.subscription_id != Some(id));
            d.prune_templates();
            d.ensure_selection();
            Ok(())
        })
    }

    /// Removes one server.
    pub fn remove_server(&self, id: Uuid) -> Result<()> {
        self.mutate(|d| {
            d.servers.retain(|s| s.id != id);
            d.prune_templates();
            d.ensure_selection();
            Ok(())
        })
    }

    /// Selects a server for the next connection.
    pub fn select(&self, id: Uuid) -> Result<Server> {
        self.mutate(|d| {
            let s = d
                .server(id)
                .cloned()
                .ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            d.selected = Some(id);
            Ok(s)
        })
    }

    /// Replaces the settings (keeps the device id and the LAN password).
    pub fn set_settings(&self, s: Settings) -> Result<()> {
        self.set_settings_confirmed(s, false)
    }

    /// [`Self::set_settings`]; `confirmed` means the user has seen the warnings of a
    /// changed config patch ([`Self::patch_warnings`]) and accepts them.
    pub fn set_settings_confirmed(&self, mut s: Settings, confirmed: bool) -> Result<()> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        crate::plan::validate_proxy_ports(&s)?;
        // The LAN proxy is open to the whole network: no guessable passwords.
        let pass = s.lan_password.trim();
        if !pass.is_empty() && pass.chars().count() < MIN_LAN_PASSWORD {
            return Err(ClientError::Input(format!(
                "пароль для доступа из сети — не короче {MIN_LAN_PASSWORD} символов"
            )));
        }
        let fp = s.tls_fingerprint.trim().to_ascii_lowercase();
        if !fp.is_empty() {
            check_fingerprint(&fp)?;
        }
        s.tls_fingerprint = fp;
        // A mistyped DNS server would be dropped silently when connecting.
        for dns in s.dns_upstream.iter().chain(&s.dns_direct).filter(|d| !d.trim().is_empty()) {
            if let Err(e) = dns.trim().parse::<unbihex_engine::config::DnsUpstream>() {
                return Err(ClientError::Input(format!(
                    "DNS-сервер «{dns}» не распознан: нужен ip, ip:порт, udp://ip:порт, tcp://ip:порт, tls://сервер или https://сервер/путь ({e})"
                )));
            }
        }
        s.probe_url = s.probe_url.trim().to_string();
        if s.probe_url.is_empty() {
            s.probe_url = crate::ping::DEFAULT_PROBE_URL.into();
        }
        crate::ping::parse_probe_url(&s.probe_url)?;
        s.probe_url_fallback = s.probe_url_fallback.trim().to_string();
        if !s.probe_url_fallback.is_empty() {
            crate::ping::parse_probe_url(&s.probe_url_fallback)?;
        }
        s.advanced.fakeip_range = s.advanced.fakeip_range.trim().to_string();
        s.advanced.validate()?;
        if s.advanced.custom_fakeip() {
            let d = self.data.read();
            crate::advanced::check_fakeip_servers(&s.advanced.fakeip_range, d.servers.iter().map(|x| x.host.as_str()))?;
        }
        check_tun_name(&s.tun_name)?;
        if let Some(m) = s.default_mark
            && m == 0
        {
            return Err(ClientError::Input("метка сокетов (fwmark) не может быть 0".into()));
        }
        crate::advanced::check_patch_text(&s.config_patch)?;
        s.config_patch = s.config_patch.trim().to_string();
        if self.data.read().settings.dev_mode && !s.config_patch.is_empty() {
            self.check_patch(&s)?;
            if !confirmed && s.config_patch != self.data.read().settings.config_patch.trim() {
                let warnings = self.patch_warnings(&s)?;
                if !warnings.is_empty() {
                    return Err(ClientError::Input(format!(
                        "Патч ослабляет защиту, нужно подтверждение: {}",
                        warnings.join("; ")
                    )));
                }
            }
        }
        s.geo_srs_url = s.geo_srs_url.trim().to_string();
        if !s.geo_srs_url.is_empty() {
            let ok = url::Url::parse(&s.geo_srs_url).is_ok_and(|u| crate::subscription::is_safe_url(&u));
            if !ok {
                return Err(ClientError::Input(
                    "адрес баз правил: нужен https:// (http:// — только для локальных адресов)".into(),
                ));
            }
        }
        self.mutate(|d| {
            if s.hwid.trim().is_empty() {
                s.hwid = d.settings.hwid.clone();
            }
            if s.user_agent.trim().is_empty() {
                s.user_agent = crate::model::DEFAULT_USER_AGENT.into();
            }
            if s.lan_password.trim().is_empty() {
                s.lan_password = d.settings.lan_password.clone();
            }
            s.lan_username = s.lan_username.trim().to_string();
            if s.lan_username.is_empty() {
                s.lan_username = crate::model::DEFAULT_LAN_USERNAME.into();
            }
            // A template deleted meanwhile (another window): all servers.
            if let Some(t) = s.auto_template
                && !d.auto_templates.iter().any(|x| x.id == t)
            {
                s.auto_template = None;
            }
            if let Some(t) = s.whitelist_template
                && !d.auto_templates.iter().any(|x| x.id == t)
            {
                s.whitelist_template = None;
            }
            if let Some(t) = s.whitelist_servers_template
                && !d.auto_templates.iter().any(|x| x.id == t)
            {
                s.whitelist_servers_template = None;
            }
            for list in [&mut s.whitelist_allowed, &mut s.whitelist_blocked] {
                list.retain(|h| !h.trim().is_empty());
                list.iter_mut().for_each(|h| *h = h.trim().to_string());
            }
            // Changed by their own commands only (seven taps, the folder dialog).
            s.max_chain = chain::clamp_max_chain(s.max_chain);
            s.dev_mode = d.settings.dev_mode;
            s.report_dir = d.settings.report_dir.clone();
            s.report_keep = s.report_keep.clamp(*crate::devlog::KEEP_RANGE.start(), *crate::devlog::KEEP_RANGE.end());
            d.settings = s;
            Ok(())
        })
    }

    /// Dry run of the merge patch of `s` (developer mode) over the config the
    /// selected server would get; with no server to build on, only the syntax is
    /// checked (the engine checks it again at connect).
    fn check_patch(&self, s: &Settings) -> Result<()> {
        self.patch_configs(s).map(|_| ())
    }

    /// The config without and with the patch of `s`; `None` when there is no
    /// server config to build on.
    fn patch_configs(&self, s: &Settings) -> Result<Option<(serde_json::Value, serde_json::Value)>> {
        let probe = Settings { dev_mode: true, ..s.clone() };
        let servers = self
            .connect_servers()
            .ok()
            .or_else(|| crate::links::parse_server(DRY_RUN_SERVER).ok().map(|x| vec![x]))
            .unwrap_or_default();
        let (geo, target) = (self.geo(), crate::plan::preview_target(&probe));
        let Ok(base) = crate::plan::base_config(&servers, &probe, &geo, target) else {
            return Ok(None);
        };
        let patched = crate::plan::patched_config(&servers, &probe, &geo, target)?;
        Ok(Some((base, patched)))
    }

    /// What the config patch of `s` weakens in the resulting config (traffic past
    /// the server, blocking, TUN routes); empty when nothing.
    pub fn patch_warnings(&self, s: &Settings) -> Result<Vec<String>> {
        crate::advanced::check_patch_text(&s.config_patch)?;
        if s.config_patch.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(self
            .patch_configs(s)?
            .map(|(base, patched)| crate::advanced::patch_weakenings(&base, &patched))
            .unwrap_or_default())
    }

    /// Developer mode: the config the engine would run with for `s` (the form's
    /// values, saved or not), secrets masked. Read-only.
    pub fn preview_config(&self, mut s: Settings) -> Result<String> {
        let saved = self.settings();
        if !saved.dev_mode {
            return Err(ClientError::State("доступно только в режиме разработчика".into()));
        }
        s.dev_mode = true;
        s.advanced.fakeip_range = s.advanced.fakeip_range.trim().to_string();
        s.advanced.validate()?;
        crate::advanced::check_patch_text(&s.config_patch)?;
        let servers = self.connect_servers()?;
        let value = crate::plan::patched_config(&servers, &s, &self.geo(), crate::plan::preview_target(&s))?;
        let mut text = serde_json::to_string_pretty(&crate::advanced::mask_secrets(&value))?;
        for secret in crate::redact::secrets(&self.snapshot()) {
            text = text.replace(&secret, "***");
        }
        Ok(text)
    }

    /// Where and how server tests leave the device, with the probe addresses of
    /// the settings.
    pub fn ping_env(&self) -> crate::ping::PingEnv {
        let mut env = self.controller.ping_env();
        env.probe = self.settings().probe();
        env
    }

    /// The selected server, checked for engine support.
    pub fn selected_server(&self) -> Result<Server> {
        let d = self.data.read();
        let s = d
            .selected_server()
            .cloned()
            .ok_or_else(|| ClientError::State("выберите сервер".into()))?;
        if let Some(why) = &s.unsupported {
            return Err(ClientError::Unsupported(why.clone()));
        }
        with_hops(s, &d)
    }

    /// Tests the delay of `ids` (all supported servers when empty), reporting
    /// each result through `on_result` as soon as it is known.
    pub async fn ping(
        &self,
        ids: &[Uuid],
        on_result: impl Fn(PingResult) + Send + Sync + 'static,
    ) -> Vec<PingResult> {
        let servers: Vec<(Server, Option<String>)> = {
            let d = self.data.read();
            // The delay is measured with the fingerprint a connection would send.
            let fp = Some(d.settings.tls_fingerprint.trim().to_string()).filter(|f| !f.is_empty());
            d.servers
                .iter()
                .filter(|s| ids.is_empty() || ids.contains(&s.id))
                .cloned()
                .map(|mut s| {
                    s.fingerprint = s.fingerprint.or_else(|| fp.clone());
                    // Through a chain the servers in front are tested with it.
                    let chain = chain::chain_hops(&s, &d.servers, d.settings.max_chain).map(|hops| {
                        s.hops = hops;
                        for h in &mut s.hops {
                            h.fingerprint = h.fingerprint.take().or_else(|| fp.clone());
                        }
                    });
                    (s, chain.err())
                })
                .collect()
        };
        let env = self.ping_env();
        let method = self.settings().ping_method;
        let sem = Arc::new(tokio::sync::Semaphore::new(PING_PARALLEL));
        let on_result = Arc::new(on_result);
        let mut set = tokio::task::JoinSet::new();
        for (s, chain_error) in servers {
            let (env, sem, cb) = (env.clone(), sem.clone(), on_result.clone());
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                // TCP and ICMP only need the address, so they also test servers whose
                // protocol the engine lacks.
                let r = match &s.unsupported {
                    // A broken chain is never tested around itself.
                    _ if chain_error.is_some() => PingResult { id: s.id, ms: None, error: chain_error },
                    Some(_) if crate::ping::effective_method(&s, method).uses_protocol() => PingResult {
                        id: s.id,
                        ms: None,
                        error: Some("не поддерживается".into()),
                    },
                    _ => match measure(&s, method, &env).await {
                        Ok(ms) => PingResult {
                            id: s.id,
                            ms: Some(ms),
                            error: None,
                        },
                        Err(e) => {
                            tracing::debug!("ping {}: {e}", s.name);
                            PingResult {
                                id: s.id,
                                ms: None,
                                error: Some(describe_chain_error(&e, &s.hops)),
                            }
                        }
                    },
                };
                cb(r.clone());
                r
            });
        }
        let mut results = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(r) = r {
                results.push(r);
            }
        }
        let _ = self.mutate(|d| {
            for r in &results {
                if let Some(s) = d.servers.iter_mut().find(|s| s.id == r.id) {
                    s.ping_ms = r.ms;
                    s.ping_error = r.error.clone();
                }
            }
            Ok(())
        });
        results
    }

    /// The server a delay test of the typed chain `hops` (client first, exit last)
    /// is for: the last one with exactly these servers in front of it. Saved `via`
    /// values are ignored and nothing is stored. `Input` is the Russian reason.
    pub fn chain_ping_target(&self, hops: &[Uuid]) -> Result<Server> {
        if hops.is_empty() || hops.len() > usize::from(chain::ENGINE_MAX_CHAIN) {
            return Err(ClientError::Input("в цепочке от 1 до 3 серверов".into()));
        }
        let d = self.data.read();
        let fp = Some(d.settings.tls_fingerprint.trim().to_string()).filter(|f| !f.is_empty());
        let mut found: Vec<Server> = Vec::with_capacity(hops.len());
        for (i, id) in hops.iter().enumerate() {
            if hops[..i].contains(id) {
                return Err(ClientError::Input("один и тот же сервер нельзя выбрать дважды".into()));
            }
            let s = d
                .servers
                .iter()
                .find(|s| s.id == *id)
                .ok_or_else(|| ClientError::Input("сервер удалён".into()))?;
            if let Some(why) = &s.unsupported {
                return Err(ClientError::Input(format!("сервер «{}» не поддерживается: {why}", s.name)));
            }
            let mut s = s.clone();
            s.fingerprint = s.fingerprint.or_else(|| fp.clone());
            s.via = None;
            s.hops = Vec::new();
            found.push(s);
        }
        let mut target = found.pop().unwrap_or_else(|| unreachable!("hops is not empty"));
        if let Some(entry) = found.last() {
            target.via = Some(entry.id);
            // Nearest to the target first, the entry server last.
            target.hops = found.into_iter().rev().collect();
        }
        Ok(target)
    }

    /// Delay of the typed chain `hops` (client first, exit last) before it is saved.
    /// One server: the usual test; two or three: only through the servers in front
    /// (never a direct TCP or ICMP to a later one).
    pub async fn ping_chain(&self, hops: Vec<Uuid>) -> Result<PingResult> {
        let target = self.chain_ping_target(&hops)?;
        let env = self.ping_env();
        let method = self.settings().ping_method;
        let id = target.id;
        Ok(match measure(&target, method, &env).await {
            Ok(ms) => PingResult { id, ms: Some(ms), error: None },
            Err(e) => PingResult { id, ms: None, error: Some(describe_chain_error(&e, &target.hops)) },
        })
    }

    /// Delay of every chain `prefix + [candidate]`, at most [`trust::PROBE_PARALLEL`]
    /// at once; an empty `prefix` is the usual test of each candidate. Candidates that
    /// are in the prefix are skipped. Results come in the order of `candidates`; a
    /// candidate that cannot be tested gets an error result. Nothing is saved.
    pub async fn ping_chain_candidates(
        &self,
        prefix: Vec<Uuid>,
        candidates: Vec<Uuid>,
    ) -> Result<Vec<(Uuid, PingResult)>> {
        self.ping_chain_candidates_within(prefix, candidates, CANDIDATES_DEADLINE).await
    }

    /// [`Self::ping_chain_candidates`] with a limit for the whole batch: what is not
    /// measured by `deadline` is stopped and reads as a timeout, so a pool of hundreds
    /// of servers never takes minutes.
    #[doc(hidden)]
    pub async fn ping_chain_candidates_within(
        &self,
        prefix: Vec<Uuid>,
        candidates: Vec<Uuid>,
        deadline: std::time::Duration,
    ) -> Result<Vec<(Uuid, PingResult)>> {
        // The prefix itself must be a valid chain with room for one more server.
        if !prefix.is_empty() {
            self.chain_ping_target(&prefix)?;
        }
        if prefix.len() >= usize::from(chain::ENGINE_MAX_CHAIN) {
            return Err(ClientError::Input("в цепочке от 1 до 3 серверов".into()));
        }
        let env = self.ping_env();
        let method = self.settings().ping_method;
        let sem = Arc::new(tokio::sync::Semaphore::new(trust::PROBE_PARALLEL));
        let mut set = tokio::task::JoinSet::new();
        let all: Vec<(usize, Uuid)> =
            candidates.into_iter().enumerate().filter(|(_, c)| !prefix.contains(c)).collect();
        for &(i, cand) in &all {
            let mut hops = prefix.clone();
            hops.push(cand);
            let target = self.chain_ping_target(&hops);
            let (env, sem) = (env.clone(), sem.clone());
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let r = match target {
                    Err(e) => PingResult { id: cand, ms: None, error: Some(e.to_string()) },
                    Ok(t) => match measure(&t, method, &env).await {
                        Ok(ms) => PingResult { id: cand, ms: Some(ms), error: None },
                        Err(e) => PingResult { id: cand, ms: None, error: Some(describe_chain_error(&e, &t.hops)) },
                    },
                };
                (i, cand, r)
            });
        }
        let mut out = Vec::new();
        let _ = tokio::time::timeout(deadline, async {
            while let Some(r) = set.join_next().await {
                if let Ok(r) = r {
                    out.push(r);
                }
            }
        })
        .await;
        // Unfinished tasks are dropped here; they get a timeout result below.
        set.abort_all();
        let mut done: Vec<usize> = out.iter().map(|(i, _, _)| *i).collect();
        done.sort_unstable();
        for (i, cand) in all.into_iter().filter(|(i, _)| done.binary_search(i).is_err()) {
            out.push((i, cand, PingResult { id: cand, ms: None, error: Some("таймаут".into()) }));
        }
        out.sort_by_key(|(i, _, _)| *i);
        Ok(out.into_iter().map(|(_, id, r)| (id, r)).collect())
    }

    /// The selected server and, with auto-select on, the rest of its group the
    /// engine supports, in list order, up to `plan::MAX_GROUP` in all. The group
    /// is the servers of the active template (any subscriptions), or without one
    /// the other servers of its subscription (manual servers: the other manual
    /// ones) except the excluded ones. The selected server always comes first,
    /// even when it is excluded or not in the template.
    pub fn connect_servers(&self) -> Result<Vec<Server>> {
        let first = self.selected_server()?;
        let mut out = vec![first.clone()];
        let d = self.data.read();
        let max_chain = d.settings.max_chain;
        if d.settings.auto_select != crate::model::AutoSelect::Off {
            let template = d.active_template();
            out.extend(
                d.servers
                    .iter()
                    .filter(|s| s.id != first.id && s.is_supported())
                    .filter(|s| match template {
                        Some(t) => t.servers.contains(&s.id),
                        None => s.subscription_id == first.subscription_id && !s.auto_excluded,
                    })
                    // A member whose chain is broken stays out of the group.
                    .filter_map(|s| {
                        let mut s = s.clone();
                        s.hops = chain::chain_hops(&s, &d.servers, max_chain).ok()?;
                        Some(s)
                    })
                    .take(crate::plan::MAX_GROUP - 1),
            );
        }
        Ok(out)
    }

    /// Excludes a server from the auto-select group of its subscription (used
    /// while no template is active) or takes it back.
    pub fn set_server_auto(&self, id: Uuid, excluded: bool) -> Result<Server> {
        self.mutate(|d| {
            let s = d
                .servers
                .iter_mut()
                .find(|s| s.id == id)
                .ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            s.auto_excluded = excluded;
            Ok(s.clone())
        })
    }

    /// Creates an auto-select template; servers that do not exist are left out.
    pub fn create_template(&self, name: &str, servers: Vec<Uuid>) -> Result<AutoTemplate> {
        self.mutate(|d| {
            let name = template_name(d, name, None)?;
            let servers = known_servers(d, servers);
            let t = AutoTemplate { id: Uuid::new_v4(), name, servers };
            d.auto_templates.push(t.clone());
            Ok(t)
        })
    }

    /// Renames a template and/or replaces its servers; `None` leaves that as it is.
    pub fn update_template(&self, id: Uuid, name: Option<String>, servers: Option<Vec<Uuid>>) -> Result<AutoTemplate> {
        self.mutate(|d| {
            let name = name.map(|n| template_name(d, &n, Some(id))).transpose()?;
            let servers = servers.map(|s| known_servers(d, s));
            let t = template_mut(d, id)?;
            if let Some(n) = name {
                t.name = n;
            }
            if let Some(s) = servers {
                t.servers = s;
            }
            Ok(t.clone())
        })
    }

    /// Adds a server to a template or takes it out.
    pub fn set_template_server(&self, id: Uuid, server: Uuid, member: bool) -> Result<AutoTemplate> {
        self.mutate(|d| {
            if d.server(server).is_none() {
                return Err(ClientError::NotFound("сервер".into()));
            }
            let t = template_mut(d, id)?;
            let at = t.servers.iter().position(|s| *s == server);
            match (member, at) {
                (true, None) => t.servers.push(server),
                (false, Some(i)) => {
                    t.servers.remove(i);
                }
                _ => {}
            }
            Ok(t.clone())
        })
    }

    /// Deletes a template; when it was the active one, "all servers" takes over.
    pub fn delete_template(&self, id: Uuid) -> Result<()> {
        self.mutate(|d| {
            let before = d.auto_templates.len();
            d.auto_templates.retain(|t| t.id != id);
            if d.auto_templates.len() == before {
                return Err(ClientError::NotFound("шаблон".into()));
            }
            if d.settings.auto_template == Some(id) {
                d.settings.auto_template = None;
            }
            if d.settings.whitelist_template == Some(id) {
                d.settings.whitelist_template = None;
            }
            if d.settings.whitelist_servers_template == Some(id) {
                d.settings.whitelist_servers_template = None;
            }
            Ok(())
        })
    }

    /// Sets the server `id` is reached through (`None`: directly), checking the
    /// chain as a connection would: no cycle, no deleted or unsupported first server,
    /// no more servers than `Settings::max_chain`. A change that would break the
    /// chain of another server is refused too, so nothing silently stops working.
    pub fn set_server_via(&self, id: Uuid, via: Option<Uuid>) -> Result<Server> {
        self.mutate(|d| {
            if !d.servers.iter().any(|s| s.id == id) {
                return Err(ClientError::NotFound("сервер".into()));
            }
            if via == Some(id) {
                return Err(ClientError::Input("сервер не может идти через самого себя".into()));
            }
            let broken = |servers: &[Server], max: u8| -> Vec<Uuid> {
                servers.iter().filter(|s| chain::chain_problem(s, servers, max).is_some()).map(|s| s.id).collect()
            };
            let max = d.settings.max_chain;
            let before = broken(&d.servers, max);
            let mut next = d.servers.clone();
            if let Some(s) = next.iter_mut().find(|s| s.id == id) {
                s.via = via;
            }
            if let Some(why) = next.iter().find(|s| s.id == id).and_then(|s| chain::chain_problem(s, &next, max)) {
                return Err(ClientError::Input(why));
            }
            if let Some(other) = broken(&next, max).into_iter().find(|b| !before.contains(b)) {
                let name = next.iter().find(|s| s.id == other).map_or("", |s| s.name.as_str());
                return Err(ClientError::Input(format!("цепочка сервера «{name}» стала бы длиннее допустимой или замкнулась")));
            }
            let s = d.servers.iter_mut().find(|s| s.id == id).ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            s.via = via;
            Ok(s.clone())
        })
    }

    /// Sets the TLS fingerprint of one server (`None` or empty: the one from the
    /// settings or the link).
    pub fn set_server_fingerprint(&self, id: Uuid, fingerprint: Option<String>) -> Result<Server> {
        let fingerprint = fingerprint.map(|f| f.trim().to_ascii_lowercase()).filter(|f| !f.is_empty());
        if let Some(f) = &fingerprint {
            check_fingerprint(f)?;
        }
        self.mutate(|d| {
            let s = d
                .servers
                .iter_mut()
                .find(|s| s.id == id)
                .ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            s.fingerprint = fingerprint;
            Ok(s.clone())
        })
    }

    /// Reads the leaf certificate hash of a server (hex SHA-256) the way a ping reaches
    /// it. Saves nothing: the user confirms it, then `set_server_trust` pins it.
    pub async fn probe_server_cert(&self, id: Uuid) -> Result<String> {
        let (server, fp) = {
            let d = self.data.read();
            let s = d.servers.iter().find(|s| s.id == id).ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            let fp = s.fingerprint.clone().or_else(|| Some(d.settings.tls_fingerprint.clone()));
            (s.clone(), fp)
        };
        trust::probe(&server, fp.as_deref(), &self.controller.ping_env())
            .await
            .map_err(|e| {
                tracing::debug!("cert probe {}: {e}", server.name);
                e
            })
    }

    /// Pins the certificate of one server (`None`: removes the pin). A pinned
    /// connection accepts only that certificate; it applies from the next connect.
    pub fn set_server_trust(&self, id: Uuid, sha256: Option<String>) -> Result<Server> {
        let sha256 = sha256.filter(|h| !h.trim().is_empty()).map(|h| trust::normalize_hash(&h)).transpose()?;
        self.mutate(|d| {
            let s = d
                .servers
                .iter_mut()
                .find(|s| s.id == id)
                .ok_or_else(|| ClientError::NotFound("сервер".into()))?;
            if sha256.is_some() && !trust::can_hold_pin(s) {
                return Err(ClientError::Input("для этого сервера нельзя доверять сертификату".into()));
            }
            s.trusted_sha256 = sha256;
            Ok(s.clone())
        })
    }

    /// Probes `ids` (at most [`trust::PROBE_PARALLEL`] at once) and pins what was
    /// read. A server that got a pin meanwhile, or changed its address, is left alone.
    async fn pin_servers(&self, ids: Vec<Uuid>) -> TrustReport {
        let (servers, fp, env) = {
            let d = self.data.read();
            let servers: Vec<Server> =
                d.servers.iter().filter(|s| ids.contains(&s.id) && trust::is_trust_candidate(s)).cloned().collect();
            (servers, d.settings.tls_fingerprint.clone(), self.controller.ping_env())
        };
        let sem = Arc::new(tokio::sync::Semaphore::new(trust::PROBE_PARALLEL));
        let mut set = tokio::task::JoinSet::new();
        for s in servers {
            let (sem, env, fp) = (sem.clone(), env.clone(), fp.clone());
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let own = s.fingerprint.clone().or(Some(fp));
                let r = trust::probe(&s, own.as_deref(), &env).await;
                (s.id, s.host, s.port, r)
            });
        }
        let mut found = Vec::new();
        let mut failed = 0;
        while let Some(done) = set.join_next().await {
            match done {
                Ok((id, host, port, Ok(h))) => found.push((id, host, port, h)),
                Ok((_, _, _, Err(e))) => {
                    tracing::debug!("cert probe: {e}");
                    failed += 1;
                }
                Err(_) => failed += 1,
            }
        }
        let mut pinned = 0;
        let saved = self.mutate(|d| {
            for (id, host, port, h) in found {
                if let Some(s) = d.servers.iter_mut().find(|s| s.id == id)
                    && s.trusted_sha256.is_none()
                    && s.host == host
                    && s.port == port
                {
                    s.trusted_sha256 = Some(h);
                    pinned += 1;
                }
            }
            Ok(())
        });
        if let Err(e) = saved {
            tracing::warn!("saving pins: {e}");
            return TrustReport { pinned: 0, failed: failed + pinned };
        }
        TrustReport { pinned, failed }
    }

    /// Turns trust in a subscription's server certificates on or off. On: every
    /// eligible server is probed and pinned; off: the pins of its servers are removed.
    /// Connections pick the change up the next time they are made.
    pub async fn set_subscription_trust(&self, sub_id: Uuid, on: bool) -> Result<TrustReport> {
        let ids: Vec<Uuid> = self.mutate(|d| {
            let sub = d
                .subscription_mut(sub_id)
                .ok_or_else(|| ClientError::NotFound("подписка".into()))?;
            sub.trust_certs = on;
            let ids: Vec<Uuid> = d.servers.iter().filter(|s| s.subscription_id == Some(sub_id)).map(|s| s.id).collect();
            if !on {
                for s in d.servers.iter_mut().filter(|s| s.subscription_id == Some(sub_id)) {
                    s.trusted_sha256 = None;
                }
            }
            Ok(ids)
        })?;
        if on { Ok(self.pin_servers(ids).await) } else { Ok(TrustReport::default()) }
    }

    /// One-off: probes and pins every server that can still be trusted, manual and
    /// from subscriptions. Subscriptions' `trust_certs` flags are left as they are.
    pub async fn trust_all_servers(&self) -> TrustReport {
        let ids: Vec<Uuid> = self.data.read().servers.iter().map(|s| s.id).collect();
        self.pin_servers(ids).await
    }

    /// Desktop: connects to the selected server (or its auto-select group).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub async fn connect(&self) -> Result<crate::controller::ConnectionInfo> {
        let servers = self.connect_servers()?;
        let settings = self.settings();
        self.controller
            .connect_desktop(&servers, &settings, &self.geo())
            .await
            .map_err(|e| explain_chain(e, &servers))
    }

    /// The rule databases for engine configs.
    pub fn geo(&self) -> Geo {
        Geo::from_status(&self.dir, &self.data.read().geo)
    }

    /// Applies the selected server and current settings to the running engine
    /// without dropping connections. `Ok(None)`: not connected.
    pub async fn reload(&self) -> Result<Option<crate::controller::ConnectionInfo>> {
        if !self.controller.is_connected().await {
            return Ok(None);
        }
        let servers = self.connect_servers()?;
        let settings = self.settings();
        self.controller.reload(&servers, &settings, &self.geo()).await.map_err(|e| explain_chain(e, &servers))
    }

    /// Updates the rule sets of the categories in use (`.srs`, on demand).
    pub async fn update_geodata(&self) -> Result<crate::model::GeoStatus> {
        let settings = self.settings();
        let prev = self.data.read().geo.clone();
        let result = crate::geo::update(&self.dir, &settings, &prev).await;
        self.store_geo(result)
    }

    /// Downloads the full `geosite.dat` / `geoip.dat` for categories without a `.srs`.
    pub async fn update_geodata_full(&self) -> Result<crate::model::GeoStatus> {
        let settings = self.settings();
        let prev = self.data.read().geo.clone();
        let result = crate::geo::update_full(&self.dir, &settings, &prev).await;
        self.store_geo(result)
    }

    fn store_geo(&self, result: Result<crate::model::GeoStatus>) -> Result<crate::model::GeoStatus> {
        match result {
            Ok(status) => {
                self.mutate(|d| {
                    d.geo = status.clone();
                    Ok(())
                })?;
                Ok(status)
            }
            Err(e) => {
                let msg = e.to_string();
                self.mutate(|d| {
                    d.geo.last_error = Some(msg);
                    Ok(())
                })?;
                Err(e)
            }
        }
    }

    /// Downloads the databases when automatic updates are on and a week has passed.
    pub async fn update_geodata_if_due(&self) -> Option<Result<crate::model::GeoStatus>> {
        let (auto, due) = {
            let d = self.data.read();
            (d.settings.geo_auto_update, crate::geo::is_due(&d.geo, now_secs(), d.settings.advanced_effective().geo_update_secs()))
        };
        if auto && due {
            Some(self.update_geodata().await)
        } else {
            None
        }
    }

    /// Downloads the ad-blocking lists.
    pub async fn update_adblock(&self) -> Result<crate::model::AdblockStatus> {
        let settings = self.settings();
        match crate::adblock::update(&self.dir, &settings).await {
            Ok(status) => {
                self.mutate(|d| {
                    d.adblock = status.clone();
                    Ok(())
                })?;
                Ok(status)
            }
            Err(e) => {
                let msg = e.to_string();
                self.mutate(|d| {
                    d.adblock.last_error = Some(msg);
                    Ok(())
                })?;
                Err(e)
            }
        }
    }

    /// Downloads the lists when ad blocking is on and they are missing, a week old
    /// or other lists were picked.
    pub async fn update_adblock_if_due(&self) -> Option<Result<crate::model::AdblockStatus>> {
        let due = {
            let d = self.data.read();
            d.settings.adblock && crate::adblock::is_due(&d.adblock, &d.settings, now_secs())
        };
        if due { Some(self.update_adblock().await) } else { None }
    }

    /// Disconnects.
    pub async fn disconnect(&self) {
        self.controller.disconnect().await;
    }

    /// Connection state.
    pub async fn status(&self) -> Status {
        let mut st = self.controller.status().await;
        st.geo_warnings = self.geo_warnings();
        st
    }

    /// Missing categories of the routing preset ([`crate::plan::preset_warnings`]).
    pub fn geo_warnings(&self) -> Vec<String> {
        crate::plan::preset_warnings(&self.settings(), &self.geo())
    }

    /// Who hears about the server going down or answering again
    /// ([`crate::health`]): the app redraws and, when `notify`, tells the user.
    pub fn on_server_health(&self, listener: impl Fn(crate::health::HealthChange) + Send + Sync + 'static) {
        self.controller.health.set_listener(Arc::new(listener));
    }

    /// The server in use while connected ([`Status::current_server`]).
    pub async fn current_server(&self) -> Option<String> {
        self.status().await.current_server().map(str::to_owned)
    }

    /// The quick settings tile's label: the server in use (with auto-select, the
    /// one working now), else the selected one, else "Unbihex"; see [`short_label`].
    pub async fn tile_label(&self) -> String {
        let name = self
            .current_server()
            .await
            .or_else(|| self.data.read().selected_server().map(|s| s.name.clone()))
            .unwrap_or_default();
        let label = short_label(&name);
        if label.is_empty() { "Unbihex".into() } else { label }
    }
}

/// A server name for a narrow label (the tile has no running text): leading
/// flags, emoji and separators go, so the start of the real name fits; spaces
/// are collapsed. A name of symbols only stays as it is.
pub fn short_label(name: &str) -> String {
    let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let rest = name.trim_start_matches(|c: char| !c.is_alphanumeric());
    if rest.is_empty() { words(name) } else { words(rest) }
}

/// Servers of share `links`; `via` (a JSON import's chains, may be empty) points them
/// at each other by their new ids. A server whose `via` cannot be imported gets the
/// nil id: its chain is broken, and it is refused instead of reached directly.
/// Lines that are no servers are reported in `errors`.
fn servers_from_links(
    links: &[String],
    via: &[Option<crate::jsonsub::ViaRef>],
    errors: &mut Vec<String>,
) -> Vec<Server> {
    use crate::jsonsub::ViaRef;
    let mut parsed: Vec<Option<Server>> = Vec::with_capacity(links.len());
    for l in links {
        match parse_server(l) {
            Ok(s) => parsed.push(Some(s)),
            Err(e) => {
                errors.push(e.to_string());
                parsed.push(None);
            }
        }
    }
    let ids: Vec<Option<Uuid>> = parsed.iter().map(|s| s.as_ref().map(|s| s.id)).collect();
    for (i, s) in parsed.iter_mut().enumerate() {
        let (Some(s), Some(Some(r))) = (s, via.get(i)) else { continue };
        s.via = Some(match r {
            ViaRef::Link(j) => ids.get(*j).copied().flatten().unwrap_or_else(Uuid::nil),
            ViaRef::Missing => Uuid::nil(),
        });
    }
    parsed.into_iter().flatten().collect()
}

/// `server` with the servers it is reached through filled in (`Server::hops`); a
/// chain that cannot be built refuses the server.
fn with_hops(mut server: Server, d: &AppData) -> Result<Server> {
    server.hops = chain::chain_hops(&server, &d.servers, d.settings.max_chain).map_err(ClientError::Unsupported)?;
    Ok(server)
}

/// A connection error caused by a server in a chain says which one:
/// `первый сервер (имя) недоступен: …`.
fn explain_chain(e: ClientError, servers: &[Server]) -> ClientError {
    let text = e.to_string();
    for s in servers {
        if let Some((head, reason)) = chain::explain_hop(&text, &s.hops) {
            return ClientError::State(format!("{head}: {reason}"));
        }
    }
    e
}

/// TLS fingerprints the client offers (`fp` as in Xray).
pub const FINGERPRINTS: &[&str] =
    &["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"];

fn subscription_for_update<'a>(
    data: &'a mut AppData,
    id: Uuid,
    url: &str,
    user_agent: Option<&str>,
) -> Result<&'a mut Subscription> {
    data.subscription_mut(id)
        .filter(|sub| sub.url == url && sub.user_agent.as_deref() == user_agent)
        .ok_or_else(|| ClientError::State("обновление отменено: подписка удалена или изменена".into()))
}

fn check_fingerprint(fp: &str) -> Result<()> {
    if FINGERPRINTS.contains(&fp) {
        Ok(())
    } else {
        Err(ClientError::Input(format!("неизвестный отпечаток TLS «{fp}»: {}", FINGERPRINTS.join(", "))))
    }
}

/// A template name: trimmed, not empty, not too long, not taken by another one.
fn template_name(d: &AppData, name: &str, id: Option<Uuid>) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ClientError::Input("введите название шаблона".into()));
    }
    if name.chars().count() > MAX_TEMPLATE_NAME {
        return Err(ClientError::Input(format!("название шаблона — не длиннее {MAX_TEMPLATE_NAME} символов")));
    }
    if d.auto_templates.iter().any(|t| Some(t.id) != id && t.name == name) {
        return Err(ClientError::Input(format!("шаблон «{name}» уже есть")));
    }
    Ok(name.to_string())
}

/// `servers` without unknown ids and repeats, in the given order.
fn known_servers(d: &AppData, servers: Vec<Uuid>) -> Vec<Uuid> {
    let mut seen = std::collections::HashSet::new();
    servers.into_iter().filter(|id| d.server(*id).is_some() && seen.insert(*id)).collect()
}

fn template_mut(d: &mut AppData, id: Uuid) -> Result<&mut AutoTemplate> {
    d.auto_templates.iter_mut().find(|t| t.id == id).ok_or_else(|| ClientError::NotFound("шаблон".into()))
}

fn shorten(s: &str) -> String {
    let mut out: String = s.chars().take(40).collect();
    if s.chars().count() > 40 {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("unbihex-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn a_weakening_patch_is_saved_only_when_confirmed() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        client.set_dev_mode(true).await.unwrap();
        let base = client.settings();
        let weak = Settings { config_patch: r#"{"route":{"final":"direct"}}"#.into(), ..base.clone() };
        let w = client.patch_warnings(&weak).unwrap();
        assert_eq!(w, ["Патч пустит трафик мимо сервера: route.final = direct"]);
        let e = client.set_settings(weak.clone()).unwrap_err().to_string();
        assert!(e.contains("route.final = direct"), "{e}");
        assert!(client.settings().config_patch.is_empty(), "nothing was applied");
        client.set_settings_confirmed(weak.clone(), true).unwrap();
        assert_eq!(client.settings().config_patch, weak.config_patch);
        // The same patch saved again is not asked about twice.
        client.set_settings(weak).unwrap();
        let ok = Settings { config_patch: r#"{"limits":{"max_connections":200}}"#.into(), ..base };
        assert!(client.patch_warnings(&ok).unwrap().is_empty());
        client.set_settings(ok).unwrap();
    }

    #[tokio::test]
    async fn developer_settings_are_checked_before_they_are_saved() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        let base = client.settings();
        // Probe addresses: http or https only, no login, empty means the default.
        for bad in ["ftp://x/", "example.com", "http://u:p@e.com/", "https://"] {
            let r = client.set_settings(Settings { probe_url: bad.into(), ..base.clone() });
            assert!(matches!(r, Err(ClientError::Input(_))), "{bad}");
            let r = client.set_settings(Settings { probe_url_fallback: bad.into(), ..base.clone() });
            assert!(matches!(r, Err(ClientError::Input(_))), "fallback {bad}");
        }
        client
            .set_settings(Settings {
                probe_url: " http://captive.apple.com/hotspot-detect.html ".into(),
                probe_url_fallback: "https://cp.cloudflare.com/generate_204".into(),
                ..base.clone()
            })
            .unwrap();
        assert_eq!(client.settings().probe_url, "http://captive.apple.com/hotspot-detect.html");
        client.set_settings(Settings { probe_url: String::new(), ..base.clone() }).unwrap();
        assert_eq!(client.settings().probe_url, crate::ping::DEFAULT_PROBE_URL);
        // Ranges.
        let mut adv = base.advanced.clone();
        adv.tcp_idle_secs = 1;
        let r = client.set_settings(Settings { advanced: adv, ..base.clone() });
        assert!(matches!(r, Err(ClientError::Input(_))));
        // A malformed patch is refused at once; a patch the engine refuses only in
        // developer mode (the mode is not set by a settings save).
        let r = client.set_settings(Settings { config_patch: "[1]".into(), ..base.clone() });
        assert!(matches!(r, Err(ClientError::Input(_))));
        let bad = r#"{"route":{"final":"nowhere"}}"#;
        client.set_settings(Settings { config_patch: bad.into(), ..base.clone() }).unwrap();
        client.set_dev_mode(true).await.unwrap();
        let r = client.set_settings(Settings { config_patch: bad.into(), ..base.clone() });
        assert!(r.is_err(), "refused in developer mode");
        let ok = r#"{"limits":{"tcp_idle_secs":99}}"#;
        client.set_settings(Settings { config_patch: ok.into(), ..base.clone() }).unwrap();
        assert_eq!(client.settings().config_patch, ok);
        assert!(client.settings().dev_mode, "a save does not touch the mode");
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn the_preview_masks_secrets_and_needs_developer_mode() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let server = crate::links::parse_server(&format!("vless://{uuid}@a.example:443?security=tls#A")).unwrap();
        client
            .mutate(|d| {
                d.selected = Some(server.id);
                d.servers.push(server);
                Ok(())
            })
            .unwrap();
        let base = client.settings();
        assert!(client.preview_config(base.clone()).is_err(), "not in developer mode");
        client.set_dev_mode(true).await.unwrap();
        let patch = r#"{"limits":{"tcp_idle_secs":99}}"#;
        let text = client.preview_config(Settings { config_patch: patch.into(), ..base }).unwrap();
        assert!(text.contains("\"tcp_idle_secs\": 99"), "{text}");
        assert!(text.contains("a.example"), "the server stays readable: {text}");
        assert!(!text.contains(uuid), "{text}");
        assert!(text.contains("***"));
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // By dubr1k (github.com/dubr1k), PR #32.
    #[tokio::test]
    async fn saved_unsupported_cdn_is_rechecked_without_losing_identity() {
        let dir = tmp();
        let c = Client::open(&dir).unwrap();
        let extra = serde_json::json!({"seqPlacement":"query", "seqKey":"offset", "uplinkHTTPMethod":"GET"});
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("extra", &extra.to_string())
            .finish();
        c.add_input(&format!(
            "vless://{UUID}@cdn.example:443?type=xhttp&mode=packet-up&security=tls&{query}"
        ))
        .await
        .unwrap();
        let id = c.snapshot().servers[0].id;
        c.mutate(|data| {
            data.servers[0].unsupported = Some("XHTTP unsupported".into());
            data.servers[0].ping_error = Some("не поддерживается".into());
            data.servers[0].name = "User label".into();
            Ok(())
        }).unwrap();
        drop(c);
        let c = Client::open(&dir).unwrap();
        let s = c.snapshot().servers.remove(0);
        assert_eq!(s.id, id);
        assert_eq!(s.name, "User label");
        assert!(s.is_supported());
        assert!(s.ping_error.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tile_labels_lose_leading_flags_and_emoji() {
        assert_eq!(short_label("🇩🇪 Германия | Обход"), "Германия | Обход");
        assert_eq!(short_label("🔥⚡️  NL-1   fast"), "NL-1 fast");
        assert_eq!(short_label("| 🇫🇮 Finland"), "Finland");
        assert_eq!(short_label("1️⃣ Server"), "1️⃣ Server");
        assert_eq!(short_label("🚀"), "🚀");
        assert_eq!(short_label("  "), "");
    }

    #[tokio::test]
    async fn tile_label_is_the_selected_server_or_the_app_name() {
        let c = Client::open(tmp()).unwrap();
        assert_eq!(c.tile_label().await, "Unbihex");
        c.add_input(&format!("vless://{UUID}@a.example:443?security=tls#%F0%9F%87%A9%F0%9F%87%AA%20Berlin"))
            .await
            .unwrap();
        assert_eq!(c.tile_label().await, "Berlin");
    }

    #[tokio::test]
    async fn pasted_json_configs_become_servers() {
        let c = Client::open(tmp()).unwrap();
        // The example from issue #12: sing-box, no TLS block.
        let sing_box = format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"{UUID}"}}]}}"#
        );
        let r = c.add_input(&sing_box).await.unwrap();
        assert_eq!(r.servers, 1);
        let s = &c.snapshot().servers[0];
        assert_eq!((s.name.as_str(), s.host.as_str(), s.port), ("proxy", "example.com", 443));
        let xray = format!(
            r#"{{"remarks":"DE","outbounds":[{{"tag":"proxy","protocol":"vless","settings":{{"vnext":[{{"address":"de.example","port":443,"users":[{{"id":"{UUID}","encryption":"none"}}]}}]}}}}]}}"#
        );
        assert_eq!(c.add_input(&xray).await.unwrap().servers, 1);
        assert_eq!(c.snapshot().servers[1].name, "DE");
        assert!(c.add_input(r#"{"log":{"level":"info"}}"#).await.is_err());
    }

    #[tokio::test]
    async fn manual_links_persist_and_select() {
        let dir = tmp();
        let c = Client::open(&dir).unwrap();
        let r = c
            .add_input(&format!(
                "vless://{UUID}@a.com:443?security=tls#A\nhysteria://p@b.com:443#B\nnonsense"
            ))
            .await
            .unwrap();
        assert_eq!(r.servers, 2);
        assert_eq!(r.errors.len(), 1);
        let d = c.snapshot();
        assert_eq!(d.selected_server().unwrap().name, "A");
        drop(c);
        let c = Client::open(&dir).unwrap();
        assert_eq!(c.snapshot().servers.len(), 2);
        let b = c.snapshot().servers[1].id;
        c.select(b).unwrap();
        assert!(matches!(c.selected_server(), Err(ClientError::Unsupported(_))));
        assert!(c.add_input("hello").await.is_err());
    }

    #[test]
    fn replace_keeps_ids() {
        let mut d = AppData::default();
        let sub = Uuid::new_v4();
        let a = parse_server(&format!("vless://{UUID}@a.com:443?security=tls#A")).unwrap();
        d.replace_servers(sub, vec![a.clone()]);
        let id = d.servers[0].id;
        d.selected = Some(id);
        d.servers[0].ping_ms = Some(50);
        let again = parse_server(&format!("vless://{UUID}@a.com:443?security=tls#A")).unwrap();
        let other = parse_server(&format!("vless://{UUID}@c.com:443?security=tls#C")).unwrap();
        d.replace_servers(sub, vec![other, again]);
        assert_eq!(d.servers.len(), 2);
        assert_eq!(d.selected, Some(id));
        assert_eq!(d.server(id).unwrap().ping_ms, Some(50));
        d.replace_servers(sub, vec![]);
        assert_eq!(d.selected, None);
    }

    #[test]
    fn a_pin_survives_updates_at_the_same_address_only() {
        let mut d = AppData::default();
        let sub = Uuid::new_v4();
        let link = |host: &str, port: u16| {
            parse_server(&format!("vless://{UUID}@{host}:{port}?security=tls&type=tcp#A")).unwrap()
        };
        d.replace_servers(sub, vec![link("a.com", 443)]);
        let id = d.servers[0].id;
        d.servers[0].trusted_sha256 = Some("ab".repeat(32));
        d.replace_servers(sub, vec![link("a.com", 443)]);
        assert_eq!((d.servers[0].id, d.servers[0].trusted_sha256.clone()), (id, Some("ab".repeat(32))));
        // The panel moved the server: the same id may stay, the pin does not.
        d.replace_servers(sub, vec![link("a.com", 8443)]);
        assert_eq!(d.servers[0].trusted_sha256, None);
        d.servers[0].trusted_sha256 = Some("cd".repeat(32));
        d.replace_servers(sub, vec![link("b.com", 8443)]);
        assert_eq!(d.servers[0].trusted_sha256, None);
    }

    #[test]
    fn old_state_loads_without_trust_fields() {
        let sub = serde_json::to_value(Subscription::default()).unwrap();
        let mut sub = sub;
        sub.as_object_mut().unwrap().remove("trust_certs");
        assert!(!serde_json::from_value::<Subscription>(sub).unwrap().trust_certs);
        let s = parse_server(&format!("vless://{UUID}@a.com:443?security=tls#A")).unwrap();
        let mut v = serde_json::to_value(&s).unwrap();
        v.as_object_mut().unwrap().remove("trusted_sha256");
        assert_eq!(serde_json::from_value::<Server>(v).unwrap().trusted_sha256, None);
    }

    #[tokio::test]
    async fn trust_commands_pin_reset_and_validate() {
        let c = Client::open(tmp()).unwrap();
        c.add_input(&format!("vless://{UUID}@a.com:443?security=tls#A")).await.unwrap();
        c.add_input(&format!("vless://{UUID}@b.com:443?security=none&type=tcp#B")).await.unwrap();
        let (a, b) = {
            let s = c.snapshot().servers;
            (s[0].id, s[1].id)
        };
        let s = c.set_server_trust(a, Some(format!(" {} ", "AB".repeat(32)))).unwrap();
        assert_eq!(s.trusted_sha256, Some("ab".repeat(32)));
        assert!(c.set_server_trust(a, Some("xyz".into())).is_err());
        assert!(c.set_server_trust(b, Some("ab".repeat(32))).is_err(), "no TLS: nothing to trust");
        assert_eq!(c.set_server_trust(a, None).unwrap().trusted_sha256, None);
        assert!(c.set_server_trust(Uuid::new_v4(), None).is_err());
    }

    #[tokio::test]
    async fn turning_subscription_trust_off_removes_its_pins() {
        let c = Client::open(tmp()).unwrap();
        let sub = Subscription::default();
        let sid = sub.id;
        c.mutate(|d| {
            d.subscriptions.push(sub);
            let mut s = parse_server(&format!("vless://{UUID}@a.com:443?security=tls#A")).unwrap();
            s.subscription_id = Some(sid);
            s.trusted_sha256 = Some("ab".repeat(32));
            let mut own = parse_server(&format!("vless://{UUID}@c.com:443?security=tls#C")).unwrap();
            own.trusted_sha256 = Some("cd".repeat(32));
            d.servers.push(s);
            d.servers.push(own);
            Ok(())
        })
        .unwrap();
        c.set_subscription_trust(sid, false).await.unwrap();
        let snap = c.snapshot();
        assert!(!snap.subscriptions[0].trust_certs);
        assert_eq!(snap.servers[0].trusted_sha256, None);
        assert!(snap.servers[1].trusted_sha256.is_some(), "hand-added servers are not the subscription's");
        assert!(c.set_subscription_trust(Uuid::new_v4(), true).await.is_err());
    }

    #[tokio::test]
    async fn a_delayed_subscription_response_cannot_undo_removal_or_edit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        for remove in [true, false] {
            let dir = tmp();
            let client = Client::open(&dir).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sub = Subscription {
                url: format!("http://{}/subscription", listener.local_addr().unwrap()),
                ..Default::default()
            };
            let id = sub.id;
            client.mutate(|data| {
                data.subscriptions.push(sub);
                Ok(())
            }).unwrap();

            let (request_received, request_started) = oneshot::channel();
            let (edit_finished, release_response) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(socket.read_u8().await.unwrap());
                }
                request_received.send(()).unwrap();
                release_response.await.unwrap();
                let body = "socks://127.0.0.1:10808#late";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let edit = async {
                request_started.await.unwrap();
                if remove {
                    client.remove_subscription(id).unwrap();
                } else {
                    client.edit_subscription(id, None, None, Some("new agent".into())).unwrap();
                }
                edit_finished.send(()).unwrap();
            };
            let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(client.update_subscription(id), edit)
            })
            .await
            .unwrap();
            server.await.unwrap();

            assert!(matches!(result, Err(ClientError::State(_))));
            let state = client.snapshot();
            assert!(state.servers.is_empty());
            assert_eq!(state.subscriptions.len(), usize::from(!remove));
            if let Some(sub) = state.subscriptions.first() {
                assert_eq!(sub.user_agent.as_deref(), Some("new agent"));
                assert!(sub.updated_at.is_none() && sub.last_error.is_none());
            }
            drop(client);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    // By dubr1k (github.com/dubr1k), PR #33.
    #[tokio::test]
    async fn saved_unsupported_hysteria2_is_rechecked_without_losing_identity() {
        let dir = tmp();
        let c = Client::open(&dir).unwrap();
        c.add_input("hy2://pw@hy.example#My%20server")
            .await
            .unwrap();
        let id = c.snapshot().servers[0].id;
        c.mutate(|data| {
            data.servers[0].unsupported = Some("Hysteria пока не поддерживается ядром".into());
            data.servers[0].ping_error = Some("не поддерживается".into());
            data.servers[0].name = "User label".into();
            Ok(())
        }).unwrap();
        drop(c);
        let c = Client::open(&dir).unwrap();
        let s = c.snapshot().servers.remove(0);
        assert_eq!(s.id, id);
        assert_eq!(s.name, "User label");
        assert!(s.is_supported());
        assert_eq!(s.port, 443);
        assert!(s.ping_error.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replace_follows_rewritten_links() {
        // Issue #35: the panel changes sid/spx and names on every fetch.
        let link = |host: &str, path: &str, sid: &str, name: &str| {
            parse_server(&format!(
                "vless://{UUID}@{host}:443?security=tls&type=ws&path={path}&sid={sid}#{name}"
            ))
            .unwrap()
        };
        let mut d = AppData::default();
        let sub = Uuid::new_v4();
        d.replace_servers(
            sub,
            vec![
                link("a.com", "%2Fone", "1", "A"),
                link("b.com", "%2Fone", "1", "B1"),
                link("b.com", "%2Ftwo", "1", "B2"),
            ],
        );
        let ids: Vec<Uuid> = d.servers.iter().map(|s| s.id).collect();
        d.selected = Some(ids[2]);
        d.servers[2].ping_ms = Some(70);
        // Reordered, new sid everywhere, B2 renamed: the path still tells B1 from B2.
        d.replace_servers(
            sub,
            vec![
                link("b.com", "%2Ftwo", "2", "B2 🇩🇪"),
                link("b.com", "%2Fone", "2", "B1"),
                link("a.com", "%2Fone", "2", "A"),
            ],
        );
        assert_eq!(d.selected, Some(ids[2]));
        assert_eq!(d.servers[0].id, ids[2]);
        assert_eq!(d.servers[0].ping_ms, Some(70));
        assert_eq!(d.servers[1].id, ids[1]);
        assert_eq!(d.servers[2].id, ids[0]);
        // The selected server is gone: the selection is dropped, not moved to a neighbour.
        d.replace_servers(sub, vec![link("a.com", "%2Fone", "3", "A")]);
        assert_eq!(d.servers[0].id, ids[0]);
        assert_eq!(d.selected, None);
    }

    #[test]
    fn auto_group_follows_exclusions_and_templates() {
        let link = |host: &str| parse_server(&format!("vless://{UUID}@{host}:443?security=tls&sid=1#{host}")).unwrap();
        let c = Client::open(tmp()).unwrap();
        let (s1, s2) = (Uuid::new_v4(), Uuid::new_v4());
        let ids = c
            .mutate(|d| {
                d.replace_servers(s1, vec![link("a.com"), link("b.com"), link("c.com")]);
                let mut x = parse_server("hysteria://p@x.com:443#X").unwrap();
                x.subscription_id = Some(s2);
                d.servers.push(x);
                d.servers.push(Server { subscription_id: Some(s2), ..link("d.com") });
                d.settings.auto_select = crate::model::AutoSelect::LeastPing;
                Ok(d.servers.iter().map(|s| s.id).collect::<Vec<_>>())
            })
            .unwrap();
        let group = |c: &Client| c.connect_servers().unwrap().iter().map(|s| s.id).collect::<Vec<_>>();
        c.select(ids[1]).unwrap();
        assert_eq!(group(&c), [ids[1], ids[0], ids[2]]);
        // Excluded: out of the group, but still first while selected.
        c.set_server_auto(ids[0], true).unwrap();
        assert_eq!(group(&c), [ids[1], ids[2]]);
        c.set_server_auto(ids[1], true).unwrap();
        assert_eq!(group(&c), [ids[1], ids[2]]);
        // A template: across subscriptions, exclusions ignored, unsupported ones left out.
        let t = c.create_template(" Быстрые ", vec![ids[3], Uuid::new_v4(), ids[3]]).unwrap();
        assert_eq!((t.name.as_str(), t.servers.clone()), ("Быстрые", vec![ids[3]]));
        assert!(c.create_template("Быстрые", vec![]).is_err(), "names are unique");
        assert!(c.create_template("  ", vec![]).is_err());
        assert_eq!(group(&c), [ids[1], ids[2]], "not active yet");
        let mut s = c.settings();
        s.auto_template = Some(t.id);
        c.set_settings(s).unwrap();
        assert_eq!(group(&c), [ids[1]]);
        for i in [0, 4] {
            c.set_template_server(t.id, ids[i], true).unwrap();
        }
        c.set_template_server(t.id, ids[4], true).unwrap();
        assert_eq!(group(&c), [ids[1], ids[0], ids[4]]);
        assert!(c.set_template_server(t.id, Uuid::new_v4(), true).is_err());
        // Another template is not used while this one is active.
        let other = c.create_template("Другой", vec![ids[2]]).unwrap();
        assert!(c.update_template(other.id, Some("Быстрые".into()), None).is_err());
        let other = c.update_template(other.id, Some("Запасные".into()), Some(vec![ids[2], ids[4]])).unwrap();
        assert_eq!(other.servers, [ids[2], ids[4]]);
        assert_eq!(group(&c), [ids[1], ids[0], ids[4]]);
        // So does a server's own TLS fingerprint; an unknown one is refused.
        c.set_server_fingerprint(ids[0], Some(" Firefox ".into())).unwrap();
        assert!(c.set_server_fingerprint(ids[0], Some("netscape".into())).is_err());
        // The flags survive an update with rewritten links.
        let fresh = |host: &str| parse_server(&format!("vless://{UUID}@{host}:443?security=tls&sid=2#{host}")).unwrap();
        c.mutate(|d| {
            d.replace_servers(s1, vec![fresh("c.com"), fresh("a.com"), fresh("b.com")]);
            Ok(())
        }).unwrap();
        let d = c.snapshot();
        let a = d.server(ids[0]).unwrap();
        assert!(a.auto_excluded);
        assert_eq!(a.fingerprint.as_deref(), Some("firefox"));
        assert_eq!(d.active_template().unwrap().servers, [ids[3], ids[0], ids[4]]);
        // Updated servers go after the other subscription's: list order.
        assert_eq!(group(&c), [ids[1], ids[4], ids[0]]);
        // A server gone from the subscription leaves the templates.
        c.mutate(|d| {
            d.replace_servers(s1, vec![fresh("c.com"), fresh("b.com")]);
            Ok(())
        }).unwrap();
        assert_eq!(c.snapshot().active_template().unwrap().servers, [ids[3], ids[4]]);
        c.set_template_server(t.id, ids[4], false).unwrap();
        assert_eq!(group(&c), [ids[1]]);
        // Deleting the active template: all servers of the subscription again.
        c.delete_template(t.id).unwrap();
        assert_eq!(c.settings().auto_template, None);
        assert_eq!(group(&c), [ids[1], ids[2]]);
        assert!(c.delete_template(t.id).is_err());
        // An unknown active template (deleted elsewhere) is dropped on save.
        let mut s = c.settings();
        s.auto_template = Some(t.id);
        c.set_settings(s).unwrap();
        assert_eq!(c.settings().auto_template, None);
        // Off: only the selected server.
        c.mutate(|d| {
            d.settings.auto_select = crate::model::AutoSelect::Off;
            Ok(())
        }).unwrap();
        assert_eq!(group(&c), [ids[1]]);
        assert!(c.set_server_auto(Uuid::new_v4(), true).is_err());
    }

    /// State files from before templates: the marks become the template
    /// "Отмеченные", active when "only the marked servers" was on.
    #[test]
    fn old_marks_become_a_template() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let srv = |id: Uuid, marked: bool| {
            format!(
                r#"{{"id":"{id}","subscription_id":null,"name":"x","link":"vless://{UUID}@x.com:443?security=tls#x","protocol":"vless",
                "host":"x.com","port":443,"transport":"tcp+tls","unsupported":null,"ping_ms":null,"ping_error":null,
                "auto_excluded":{marked},"auto_marked":{marked}}}"#
            )
        };
        let state = |group: &str| {
            format!(
                r#"{{"servers":[{},{},{}],"selected":"{a}","settings":{{"auto_select":"fallback","auto_group":"{group}","lan_password":"0123456789"}}}}"#,
                srv(a, true),
                srv(b, false),
                srv(c, true)
            )
        };
        // Marked mode: the template is active, the group stays the same.
        let dir = tmp();
        std::fs::write(dir.join(STATE_FILE), state("marked")).unwrap();
        let cl = Client::open(&dir).unwrap();
        let d = cl.snapshot();
        assert_eq!(d.auto_templates.len(), 1);
        let t = &d.auto_templates[0];
        assert_eq!((t.name.as_str(), t.servers.clone()), (crate::model::MARKED_TEMPLATE, vec![a, c]));
        assert_eq!(d.settings.auto_template, Some(t.id));
        assert!(d.server(a).unwrap().auto_excluded, "exclusions stay");
        let group: Vec<Uuid> = cl.connect_servers().unwrap().iter().map(|s| s.id).collect();
        assert_eq!(group, [a, c]);
        // Saved at once and only once: opening again keeps the same template.
        let saved = std::fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        assert!(!saved.contains("auto_marked") && !saved.contains("auto_group"), "{saved}");
        drop(cl);
        let again = Client::open(&dir).unwrap().snapshot();
        assert_eq!(again.auto_templates, d.auto_templates);
        assert_eq!(again.settings.auto_template, Some(t.id));
        // Subscription mode: the marks are kept as a template, not active.
        let dir = tmp();
        std::fs::write(dir.join(STATE_FILE), state("subscription")).unwrap();
        let d = Client::open(&dir).unwrap().snapshot();
        assert_eq!(d.auto_templates.len(), 1);
        assert_eq!(d.auto_templates[0].servers, [a, c]);
        assert_eq!(d.settings.auto_template, None);
        // Marked mode without marks: an empty active template, as the group was.
        let dir = tmp();
        let none = state("marked").replace(r#""auto_marked":true"#, r#""auto_marked":false"#);
        std::fs::write(dir.join(STATE_FILE), none).unwrap();
        let d = Client::open(&dir).unwrap().snapshot();
        assert_eq!(d.auto_templates.len(), 1);
        assert!(d.auto_templates[0].servers.is_empty());
        assert_eq!(d.settings.auto_template, Some(d.auto_templates[0].id));
        // No marks, no marked mode: nothing to migrate.
        let dir = tmp();
        let plain = state("subscription").replace(r#""auto_marked":true"#, r#""auto_marked":false"#);
        std::fs::write(dir.join(STATE_FILE), plain).unwrap();
        assert!(Client::open(&dir).unwrap().snapshot().auto_templates.is_empty());
    }

    #[test]
    fn rule_database_url_must_be_safe() {
        let dir = tmp();
        let c = Client::open(&dir).unwrap();
        let base = c.settings();
        for bad in ["http://example.com/x", "ftp://h/x", "not a url", "file:///x"] {
            let r = c.set_settings(Settings { geo_srs_url: bad.into(), ..base.clone() });
            assert!(matches!(r, Err(ClientError::Input(_))), "{bad}");
        }
        for ok in ["https://example.com/x", "http://127.0.0.1:8080/x", ""] {
            c.set_settings(Settings { geo_srs_url: ok.into(), ..base.clone() }).unwrap();
        }
    }

    #[test]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn duplicate_or_zero_proxy_ports_do_not_replace_saved_settings() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        let original = client.settings();
        client.set_settings(original.clone()).unwrap();
        let saved = std::fs::read(dir.join(STATE_FILE)).unwrap();
        for port in [0, original.http_port] {
            let invalid = Settings { socks_port: port, ..original.clone() };
            let message = client.set_settings(invalid.clone()).unwrap_err().to_string();
            assert!(message.contains("порты локального прокси"));
            assert_eq!(client.settings().socks_port, original.socks_port);
            assert_eq!(std::fs::read(dir.join(STATE_FILE)).unwrap(), saved);
            // Applies to existing profiles written by an older version as well.
            let result = crate::plan::build_config_json(
                &[],
                &invalid,
                &client.geo(),
                crate::plan::Target::DesktopProxy,
            );
            assert_eq!(result.unwrap_err().to_string(), message);
        }
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_state_replacement_keeps_last_saved_settings() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        let original = client.settings();
        client.set_settings(original.clone()).unwrap();
        let state = dir.join(STATE_FILE);
        let backup = dir.join("test-state-original.json");
        std::fs::rename(&state, &backup).unwrap();
        // Replacing a directory with a file always fails, even as administrator.
        std::fs::create_dir(&state).unwrap();
        let new_port = original.http_port + 1;
        let result = client.set_settings(Settings { http_port: new_port, ..original.clone() });
        assert!(matches!(result, Err(ClientError::Io(_))));
        assert_eq!(client.settings().http_port, original.http_port);
        std::fs::remove_dir(&state).unwrap();
        std::fs::rename(backup, state).unwrap();
        drop(client);

        let client = Client::open(&dir).unwrap();
        assert_eq!(client.settings().http_port, original.http_port);
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_updates_match_the_state_on_disk() {
        let dir = tmp();
        let client = Client::open(&dir).unwrap();
        let writers = 12;
        let start = std::sync::Barrier::new(writers);
        std::thread::scope(|scope| {
            for i in 0..writers {
                let (client, start) = (&client, &start);
                scope.spawn(move || {
                    start.wait();
                    client.create_template(&format!("Template {i}"), vec![]).unwrap();
                });
            }
        });
        let expected = client.snapshot().auto_templates;
        assert_eq!(expected.len(), writers);
        drop(client);

        let client = Client::open(&dir).unwrap();
        assert_eq!(client.snapshot().auto_templates, expected);
        drop(client);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lan_credentials_survive_restarts_and_empty_input() {
        let dir = tmp();
        // A state file from a version without LAN credentials.
        std::fs::write(dir.join(STATE_FILE), r#"{"settings":{"allow_lan":true}}"#).unwrap();
        let pass = Client::open(&dir).unwrap().settings().lan_password;
        assert_eq!(pass.len(), 32);
        let c = Client::open(&dir).unwrap();
        assert_eq!(c.settings().lan_password, pass);
        c.set_settings(Settings {
            lan_username: " ".into(),
            lan_password: String::new(),
            ..c.settings()
        })
        .unwrap();
        drop(c);
        let s = Client::open(&dir).unwrap().settings();
        assert_eq!((s.lan_username.as_str(), s.lan_password), ("unbihex", pass));
    }
}
