//! Runs the engine for one server and keeps the system settings in step.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use unbihex_engine::stats::Counters;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use unbihex_engine::config::{Config, InboundConfig};
use unbihex_engine::{Instance, PlatformHooks};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::model::{ProxyMode, Server, Settings, now_secs};
use crate::ping::PingEnv;
use crate::geo::Geo;
use crate::plan::{Target, build_config};

/// What is connected right now.
#[derive(Clone, Debug, Serialize)]
pub struct ConnectionInfo {
    /// Server id.
    pub server_id: Uuid,
    /// Server name.
    pub server_name: String,
    /// `system_proxy`, `tun`, `proxy_only` or `vpn` (mobile).
    pub mode: String,
    /// Connected since, Unix seconds.
    pub since: u64,
    /// Local SOCKS5 port (desktop).
    pub socks_port: Option<u16>,
    /// Local HTTP port (desktop).
    pub http_port: Option<u16>,
    /// The engine runs in another process (iOS extension): no live counters.
    pub external: bool,
    /// Auto-select: the group's server names, by member number (`proxy-<n>`);
    /// empty without auto-select.
    pub group: Vec<String>,
}

/// Connection state for the UI.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    /// Something is connected.
    pub connected: bool,
    /// Details when connected.
    pub info: Option<ConnectionInfo>,
    /// Bytes sent through the server.
    pub proxy_up: u64,
    /// Bytes received through the server.
    pub proxy_down: u64,
    /// Bytes sent directly.
    pub direct_up: u64,
    /// Bytes received directly.
    pub direct_down: u64,
    /// Auto-select: the server new connections go to now.
    pub auto_server: Option<String>,
    /// The server (with auto-select, the whole group) does not answer; see [`crate::health`].
    pub server_down: Option<crate::health::ServerDown>,
    /// Whether traffic gets through the server (issue #68); None when not connected.
    pub reach: Option<crate::reach::ReachStatus>,
    /// Auto-select as it goes: the group's servers and the last switches.
    pub auto: Option<AutoView>,
    /// The routing preset's categories are missing from the rule databases: its
    /// rules are not applied (see [`crate::plan::preset_warnings`]).
    pub geo_warnings: Vec<String>,
}

/// One server of the auto-select group, as the balancer sees it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AutoMember {
    /// Server name.
    pub name: String,
    /// New connections go to it now.
    pub current: bool,
    /// The last check or connection through it worked; None before any.
    pub alive: Option<bool>,
    /// Delay of the last successful check, ms.
    pub delay_ms: Option<u32>,
    /// Delay smoothed over checks, ms: what auto-select compares.
    pub smooth_ms: Option<u32>,
}

/// One move of auto-select to another server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AutoSwitch {
    /// Unix seconds.
    pub at: u64,
    /// Server before.
    pub from: String,
    /// Server after.
    pub to: String,
    /// Whether the server before worked then.
    pub from_alive: Option<bool>,
    /// Smoothed delays then, ms.
    pub from_ms: Option<u32>,
    /// Smoothed delay of the server after, ms.
    pub to_ms: Option<u32>,
}

/// Auto-select for the window: the servers and the switches since the last
/// (re)connect or hot reload, oldest first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AutoView {
    /// The group in its configured order.
    pub members: Vec<AutoMember>,
    /// The last switches, oldest first.
    pub switches: Vec<AutoSwitch>,
}

/// The view of the balancer `proxy`, its member tags (`proxy-N`) named by `group`.
fn auto_view(b: &unbihex_engine::outbound::balancer::BalancerState, group: &[String]) -> AutoView {
    let name = |tag: &str| {
        tag.strip_prefix("proxy-")
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| group.get(n).cloned())
            .unwrap_or_else(|| tag.to_string())
    };
    AutoView {
        members: b
            .members
            .iter()
            .map(|m| AutoMember {
                name: name(&m.tag),
                current: b.current.as_deref() == Some(m.tag.as_str()),
                alive: m.alive,
                delay_ms: m.delay_ms,
                smooth_ms: m.smooth_ms,
            })
            .collect(),
        switches: b
            .switches
            .iter()
            .map(|w| AutoSwitch {
                at: w.at_ms / 1000,
                from: name(&w.from),
                to: name(&w.to),
                from_alive: w.from_alive,
                from_ms: w.from_ms,
                to_ms: w.to_ms,
            })
            .collect(),
    }
}

impl Status {
    /// The server in use: with auto-select the one the balancer picked now,
    /// else the connected one. One name for the window, tray, notification and tile.
    pub fn current_server(&self) -> Option<&str> {
        self.auto_server.as_deref().or(self.info.as_ref().map(|i| i.server_name.as_str()))
    }
}

/// The server names of the auto-select group, by member number.
fn group_names(servers: &[Server], settings: &Settings) -> Vec<String> {
    let group = crate::plan::auto_group(servers, settings);
    if group.len() < 2 {
        return Vec::new();
    }
    group.iter().map(|s| s.name.clone()).collect()
}

/// The selected server: the first of `servers`.
fn first(servers: &[Server]) -> Result<&Server> {
    servers.first().ok_or_else(|| ClientError::State("выберите сервер".into()))
}

struct Running {
    instance: Option<Instance>,
    counters: Option<Arc<Counters>>,
    info: ConnectionInfo,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    routes: Option<crate::platform::RouteGuard>,
    /// Desktop TUN: the adapter (index) and IPv4 gateway the session goes out through.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    uplink: Option<(u32, Option<std::net::Ipv4Addr>)>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    proxy: Option<crate::platform::ProxyGuard>,
}

/// Owns the running engine.
pub struct Controller {
    #[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
    data_dir: PathBuf,
    /// Developer mode: the connection journal of the running engine.
    pub journal: Arc<crate::devlog::Journal>,
    /// The "server does not answer" detector, fed by the journal's event tap.
    pub health: Arc<crate::health::Health>,
    /// Whether traffic gets through the server (issue #68).
    pub reach: Arc<crate::reach::Reach>,
    running: tokio::sync::Mutex<Option<Running>>,
    ping_env: parking_lot::Mutex<PingEnv>,
}

#[cfg_attr(any(target_os = "android", target_os = "ios"), allow(dead_code))]
fn mode_name(mode: ProxyMode) -> &'static str {
    match mode {
        ProxyMode::SystemProxy => "system_proxy",
        ProxyMode::Tun => "tun",
        ProxyMode::ProxyOnly => "proxy_only",
    }
}

/// Removes local proxy inbounds whose port another program holds (another
/// VPN client, say), so the TUN still starts. Returns the dropped ports.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn drop_busy_proxy_inbounds(config: &mut Config) -> Vec<u16> {
    let mut dropped = Vec::new();
    config.inbounds.retain(|inbound| {
        let (InboundConfig::Mixed(p) | InboundConfig::Socks(p) | InboundConfig::Http(p)) = inbound else {
            return true;
        };
        // Windows answers 10013 here when another program holds `[::]:port`.
        match std::net::TcpListener::bind(p.listen) {
            Ok(_) => true,
            Err(e) => {
                let port = p.listen.port();
                tracing::warn!("port {port} is busy (another program?); TUN starts without the local proxy on it: {e}");
                dropped.push(port);
                false
            }
        }
    });
    dropped
}

/// Makes engine start errors readable.
fn explain_start(e: unbihex_engine::Error) -> ClientError {
    let s = e.to_string();
    // Windows answers 10013 (access denied) instead of 10048 when another program
    // (e.g. a different Xray-based client) holds the port exclusively.
    if s.contains("in use") || s.contains("10048") || s.contains("10013") || s.contains("AddrInUse") {
        ClientError::State(format!(
            "локальный порт уже занят другой программой (например, другим VPN-клиентом); \
             закройте её или смените порты в настройках ({s})"
        ))
    } else if s.contains("wintun") {
        ClientError::State(format!(
            "не удалось создать TUN: положите wintun.dll рядом с программой и запустите от имени администратора ({s})"
        ))
    } else {
        ClientError::Engine(e)
    }
}

impl Controller {
    /// `data_dir` holds the crash-recovery journals.
    pub fn new(data_dir: PathBuf) -> Self {
        let journal = Arc::new(crate::devlog::Journal::new(data_dir.join("reports")));
        let health = Arc::new(crate::health::Health::default());
        let tap = health.clone();
        journal.set_tap(Arc::new(move |events| tap.feed(events)));
        Controller {
            journal,
            health,
            reach: Arc::default(),
            data_dir,
            running: tokio::sync::Mutex::new(None),
            ping_env: parking_lot::Mutex::new(PingEnv::default()),
        }
    }

    /// How delay tests must open sockets right now.
    pub fn ping_env(&self) -> PingEnv {
        self.ping_env.lock().clone()
    }

    /// Sets the socket protection used by delay tests (Android).
    pub fn set_ping_env(&self, env: PingEnv) {
        *self.ping_env.lock() = env;
    }

    /// Whether the engine is running.
    pub async fn is_connected(&self) -> bool {
        self.running.lock().await.is_some()
    }

    /// Desktop TUN with system routes: the adapter index and IPv4 gateway the
    /// session went out through; `None` otherwise (issue #86).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub async fn tun_uplink(&self) -> Option<(u32, Option<std::net::Ipv4Addr>)> {
        self.running.lock().await.as_ref().and_then(|r| r.uplink)
    }

    /// Android: another physical network is up (issue #66). The next hot reload
    /// resolves server names through `dns` (empty: the configured upstreams).
    /// `Ok(false)` when no engine runs here.
    pub async fn set_network_dns(&self, dns: &[std::net::SocketAddr]) -> Result<bool> {
        let guard = self.running.lock().await;
        let Some(instance) = guard.as_ref().and_then(|r| r.instance.as_ref()) else {
            return Ok(false);
        };
        self.reach.network_changed();
        Ok(instance.set_network_dns(dns)?)
    }

    /// The connected server as a way for the app's own requests (subscriptions
    /// where only the server is reachable directly); auto-select goes through
    /// the group's current server. `None` when nothing runs here.
    pub async fn tunnel(&self) -> Option<crate::subscription::Tunnel> {
        let outbound = {
            let guard = self.running.lock().await;
            guard.as_ref()?.instance.as_ref()?.outbound("proxy")?
        };
        let status = self.status().await;
        let name = status.current_server().unwrap_or_default().to_owned();
        Some(crate::subscription::Tunnel::through(outbound, name))
    }

    /// The running engine's `direct` outbound, for checks around the tunnel:
    /// it leaves through the physical interface (desktop) or a protected socket
    /// (Android) and resolves names the way direct traffic does. `None` when
    /// nothing runs here.
    pub async fn direct(&self) -> Option<crate::subscription::Tunnel> {
        let outbound = {
            let guard = self.running.lock().await;
            guard.as_ref()?.instance.as_ref()?.outbound("direct")?
        };
        Some(crate::subscription::Tunnel::through(outbound, "direct".into()))
    }

    /// The developer journal hears about the preset rules left out.
    fn note_geo(&self, settings: &Settings, geo: &Geo) {
        for w in crate::plan::preset_warnings(settings, geo) {
            self.journal.note("routing", &w);
        }
    }

    /// Current state and traffic counters.
    pub async fn status(&self) -> Status {
        let guard = self.running.lock().await;
        let Some(r) = guard.as_ref() else {
            return Status::default();
        };
        let (pu, pd, du, dd) = r.counters.as_ref().map_or((0, 0, 0, 0), |c| c.snapshot());
        let balancer = r
            .instance
            .as_ref()
            .and_then(|i| i.balancers().into_iter().find(|b| b.tag == "proxy"));
        let auto_server = balancer
            .as_ref()
            .and_then(|b| b.current.as_deref())
            .and_then(|tag| tag.strip_prefix("proxy-")?.parse::<usize>().ok())
            .and_then(|n| r.info.group.get(n).cloned());
        let auto = balancer.as_ref().map(|b| auto_view(b, &r.info.group));
        Status {
            connected: true,
            info: Some(r.info.clone()),
            proxy_up: pu,
            proxy_down: pd,
            direct_up: du,
            direct_down: dd,
            auto_server,
            server_down: self.health.current(),
            reach: {
                self.reach.saw_download(pd, now_secs());
                Some(self.reach.status())
            },
            auto,
            geo_warnings: Vec::new(),
        }
    }

    /// A request through the running proxy when one is due (issue #68); the
    /// window's status polls call it, so it runs while someone looks. At most one
    /// at a time, 10 s at most.
    pub async fn check_reach(&self) {
        let outbound = {
            let guard = self.running.lock().await;
            match guard.as_ref().and_then(|r| r.instance.as_ref()).and_then(|i| i.outbound("proxy")) {
                Some(o) => o,
                None => return,
            }
        };
        if !self.reach.begin_check(now_secs()) {
            return;
        }
        let probe = self.ping_env().probe;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::ping::probe_via(outbound.as_ref(), &probe),
        )
        .await;
        let result = match result {
            Ok(Ok(d)) => Ok(u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
            Ok(Err(e)) => Err(crate::ping::describe_error(&e)),
            Err(_) => Err("нет ответа за 10 с".into()),
        };
        self.reach.finish(now_secs(), result);
    }

    /// Desktop: starts the engine in the configured mode.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub async fn connect_desktop(
        &self,
        servers: &[Server],
        settings: &Settings,
        geo: &Geo,
    ) -> Result<ConnectionInfo> {
        use crate::platform;

        let server = first(servers)?;
        self.health.set_params(settings.advanced_effective().health());
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Err(ClientError::State("уже подключено".into()));
        }
        let mode = settings.mode;
        let mut info = ConnectionInfo {
            server_id: server.id,
            server_name: server.name.clone(),
            group: group_names(servers, settings),
            mode: mode_name(mode).into(),
            since: now_secs(),
            socks_port: Some(settings.socks_port),
            http_port: Some(settings.http_port),
            external: false,
        };
        let running = match mode {
            ProxyMode::Tun => {
                if !platform::is_elevated() {
                    return Err(ClientError::State(
                        "для режима TUN нужны права администратора".into(),
                    ));
                }
                let mut config = build_config(servers, settings, geo, Target::DesktopTun)?;
                self.note_geo(settings, geo);
                // A clean tunnel: the TUN comes up, routes and DNS stay the admin's.
                let uplink = if settings.tun_routes {
                    Some(platform::detect_default()?)
                } else {
                    None
                };
                if !platform::ipv6_available() {
                    tracing::warn!("IPv6 is disabled on this system; the TUN gets IPv4 only");
                    for inbound in &mut config.inbounds {
                        if let InboundConfig::Tun(t) = inbound {
                            t.ipv6 = None;
                        }
                    }
                }
                let dropped = drop_busy_proxy_inbounds(&mut config);
                if dropped.contains(&settings.socks_port) {
                    info.socks_port = None;
                }
                if dropped.contains(&settings.http_port) {
                    info.http_port = None;
                }
                let own_dns = config.dns.clone();
                let hooks = PlatformHooks {
                    bind_interface: uplink.as_ref().map(|u| u.binding.clone()),
                    ..Default::default()
                };
                let instance = Instance::start(config, hooks).await.map_err(explain_start)?;
                crate::fakeip_store::restore_into(&self.data_dir, &instance);
                let routes = match (&uplink, instance.tun_info()) {
                    (None, Some(tun)) => {
                        tracing::info!("TUN {} is up; routes and DNS are left as they are", tun.name);
                        Ok(None)
                    }
                    (Some(uplink), Some(tun)) => {
                        platform::apply_routes(&self.data_dir, tun, &instance.server_ips(), uplink).map(Some)
                    }
                    (_, None) => Err(ClientError::platform("ядро не создало TUN")),
                };
                let routes = match routes {
                    Ok(r) => r,
                    Err(e) => {
                        instance.shutdown().await;
                        return Err(e);
                    }
                };
                let uplink_id = uplink.as_ref().map(|u| (u.binding.index, u.gateway_v4));
                self.set_ping_env(PingEnv {
                    binding: uplink.map(|u| u.binding),
                    protect: None,
                    own_dns: Some(own_dns),
                    probe: Default::default(),
                });
                Running {
                    counters: Some(instance.counters()),
                    instance: Some(instance),
                    info,
                    routes,
                    uplink: uplink_id,
                    proxy: None,
                }
            }
            ProxyMode::SystemProxy | ProxyMode::ProxyOnly => {
                let config = build_config(servers, settings, geo, Target::DesktopProxy)?;
                self.note_geo(settings, geo);
                let instance = Instance::start(config, PlatformHooks::default())
                    .await
                    .map_err(explain_start)?;
                let proxy = if mode == ProxyMode::SystemProxy {
                    match platform::set_system_proxy(
                        &self.data_dir,
                        settings.http_port,
                        settings.socks_port,
                    ) {
                        Ok(g) => Some(g),
                        Err(e) => {
                            instance.shutdown().await;
                            return Err(e);
                        }
                    }
                } else {
                    None
                };
                Running {
                    counters: Some(instance.counters()),
                    instance: Some(instance),
                    info,
                    routes: None,
                    uplink: None,
                    proxy,
                }
            }
        };
        let info = running.info.clone();
        if let Some(i) = &running.instance {
            self.watch(i, &info).await;
        }
        *guard = Some(running);
        tracing::info!("connected ({})", info.mode);
        Ok(info)
    }

    /// Starts or stops journaling the running engine as developer mode is now.
    pub async fn sync_journal(&self) {
        let guard = self.running.lock().await;
        match guard.as_ref().and_then(|r| Some((r.instance.as_ref()?, &r.info))) {
            Some((i, info)) => {
                // Resubscribes: the journal starts or finishes its report; the detector stays on.
                self.journal.detach().await;
                self.journal.attach(i.events(), info).await;
            }
            None => self.journal.detach().await,
        }
    }

    /// Starts reading the new engine's events: the health detector and, in
    /// developer mode, the journal.
    async fn watch(&self, instance: &Instance, info: &ConnectionInfo) {
        self.health.begin(info, Some(instance.counters()));
        self.reach.reset();
        self.journal.attach(instance.events(), info).await;
    }

    /// Android without the VPN service (#55): the engine with one local
    /// SOCKS5/HTTP port; the app's foreground service keeps the process alive.
    pub async fn connect_mobile_proxy(
        &self,
        servers: &[Server],
        settings: &Settings,
        geo: &Geo,
    ) -> Result<ConnectionInfo> {
        let server = first(servers)?;
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Err(ClientError::State("уже подключено".into()));
        }
        self.health.set_params(settings.advanced_effective().health());
        let config = build_config(servers, settings, geo, Target::MobileProxy)?;
        self.note_geo(settings, geo);
        let instance = Instance::start(config, PlatformHooks::default()).await.map_err(explain_start)?;
        let info = ConnectionInfo {
            server_id: server.id,
            server_name: server.name.clone(),
            group: group_names(servers, settings),
            mode: "mobile_proxy".into(),
            since: now_secs(),
            socks_port: Some(settings.socks_port),
            http_port: None,
            external: false,
        };
        self.watch(&instance, &info).await;
        *guard = Some(Running {
            counters: Some(instance.counters()),
            instance: Some(instance),
            info: info.clone(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            routes: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            uplink: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            proxy: None,
        });
        tracing::info!("connected (mobile proxy on port {})", settings.socks_port);
        Ok(info)
    }

    /// Mobile (Android): starts the engine on a TUN descriptor from the VPN service.
    pub async fn connect_tun_fd(
        &self,
        servers: &[Server],
        settings: &Settings,
        geo: &Geo,
        tun_fd: i32,
        protect: Option<unbihex_engine::ProtectFn>,
    ) -> Result<ConnectionInfo> {
        self.connect_tun_fd_with_dns(servers, settings, geo, tun_fd, protect, &[]).await
    }

    // By dubr1k (github.com/dubr1k), PR #36.
    /// Android: start with the physical network's DNS for proxy-server bootstrap.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_tun_fd_with_dns(
        &self,
        servers: &[Server],
        settings: &Settings,
        geo: &Geo,
        tun_fd: i32,
        protect: Option<unbihex_engine::ProtectFn>,
        bootstrap_dns: &[std::net::SocketAddr],
    ) -> Result<ConnectionInfo> {
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Err(ClientError::State("уже подключено".into()));
        }
        let server = first(servers)?;
        self.health.set_params(settings.advanced_effective().health());
        let config = build_config(servers, settings, geo, Target::Mobile)?;
        self.note_geo(settings, geo);
        let hooks = PlatformHooks {
            tun_fd: Some(tun_fd),
            protect: protect.clone(),
            bind_interface: None,
            // UnbihexVpnService excludes the app from its own VPN: the system resolver
            // works for the engine even where 1.1.1.1 / 8.8.8.8 are blocked (issue #14).
            system_dns_bypasses_tun: cfg!(target_os = "android"),
            bootstrap_dns: bootstrap_dns.to_vec(),
        };
        let instance = Instance::start(config, hooks).await.map_err(explain_start)?;
        crate::fakeip_store::restore_into(&self.data_dir, &instance);
        self.set_ping_env(PingEnv {
            binding: None,
            protect,
            own_dns: None,
            probe: Default::default(),
        });
        let info = ConnectionInfo {
            server_id: server.id,
            server_name: server.name.clone(),
            group: group_names(servers, settings),
            mode: "vpn".into(),
            since: now_secs(),
            socks_port: None,
            http_port: None,
            external: false,
        };
        self.watch(&instance, &info).await;
        *guard = Some(Running {
            counters: Some(instance.counters()),
            instance: Some(instance),
            info: info.clone(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            routes: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            uplink: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            proxy: None,
        });
        Ok(info)
    }

    /// Hot reload: applies a new server or new rules to the running engine without
    /// dropping open connections. Returns `Ok(None)` when nothing runs; an error
    /// means the change needs a full reconnect (another mode, ports, DNS…).
    pub async fn reload(
        &self,
        servers: &[Server],
        settings: &Settings,
        geo: &Geo,
    ) -> Result<Option<ConnectionInfo>> {
        let server = first(servers)?;
        let mut guard = self.running.lock().await;
        let Some(running) = guard.as_mut() else {
            return Ok(None);
        };
        let target = match running.info.mode.as_str() {
            "vpn" => Target::Mobile,
            "mobile_proxy" => Target::MobileProxy,
            "tun" => Target::DesktopTun,
            _ => Target::DesktopProxy,
        };
        // Android: the VPN service and the proxy without it are different starts.
        if matches!(running.info.mode.as_str(), "vpn" | "mobile_proxy")
            && (running.info.mode == "mobile_proxy") != (settings.android_proxy_only && cfg!(target_os = "android"))
        {
            return Err(ClientError::State("сменился режим: нужно переподключение".into()));
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if mode_name(settings.mode) != running.info.mode {
            return Err(ClientError::State("сменился режим: нужно переподключение".into()));
        }
        let Some(instance) = running.instance.as_ref() else {
            return Err(ClientError::State("ядро работает в расширении: нужно переподключение".into()));
        };
        let config = build_config(servers, settings, geo, target)?;
        self.note_geo(settings, geo);
        self.health.set_params(settings.advanced_effective().health());
        instance.reload(config).await?;
        running.info.server_id = server.id;
        running.info.server_name = server.name.clone();
        running.info.group = group_names(servers, settings);
        self.journal.reloaded(&running.info);
        tracing::info!("hot reload: {}", server.name);
        Ok(Some(running.info.clone()))
    }

    /// iOS: the engine runs in the Packet Tunnel extension; only remember the state.
    pub async fn mark_external(&self, server: &Server) -> ConnectionInfo {
        let info = ConnectionInfo {
            server_id: server.id,
            server_name: server.name.clone(),
            group: Vec::new(),
            mode: "vpn".into(),
            since: now_secs(),
            socks_port: None,
            http_port: None,
            external: true,
        };
        *self.running.lock().await = Some(Running {
            instance: None,
            counters: None,
            info: info.clone(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            routes: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            uplink: None,
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            proxy: None,
        });
        info
    }

    /// Stops the engine and restores system settings. Idempotent.
    pub async fn disconnect(&self) {
        let running = self.running.lock().await.take();
        if let Some(r) = running {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                // Restore the system first so the user is never left without internet.
                drop(r.proxy);
                drop(r.routes);
            }
            self.journal.detach().await;
            self.health.end();
            self.reach.reset();
            if let Some(i) = r.instance {
                crate::fakeip_store::save_from(&self.data_dir, &i);
                i.shutdown().await;
            }
            self.set_ping_env(PingEnv::default());
            tracing::info!("disconnected");
        }
    }

    /// Blocking variant of [`Controller::disconnect`] for exit hooks.
    pub fn disconnect_blocking(self: &Arc<Self>) {
        let this = self.clone();
        let run = async move { this.disconnect().await };
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                // Inside a runtime: use a helper thread to avoid blocking a worker.
                let _ = std::thread::spawn(move || h.block_on(run)).join();
            }
            Err(_) => {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                    rt.block_on(run);
                }
            }
        }
    }
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;

    #[test]
    fn auto_view_names_members_and_switches() {
        use unbihex_engine::outbound::balancer::*;

        let state = BalancerState {
            tag: "proxy".to_string(),
            current: Some("proxy-1".to_string()),
            members: vec![
                MemberState {
                    tag: "proxy-0".to_string(),
                    alive: Some(false),
                    delay_ms: None,
                    smooth_ms: None,
                },
                MemberState {
                    tag: "proxy-1".to_string(),
                    alive: Some(true),
                    delay_ms: Some(95),
                    smooth_ms: Some(90),
                },
                MemberState {
                    tag: "odd".to_string(),
                    alive: None,
                    delay_ms: None,
                    smooth_ms: None,
                },
            ],
            switches: vec![
                BalancerSwitch {
                    at_ms: 1_765_000_000_500,
                    from: "proxy-0".to_string(),
                    to: "proxy-1".to_string(),
                    from_alive: Some(false),
                    from_ms: None,
                    to_ms: Some(90),
                },
            ],
        };

        let group = vec!["DE".to_string(), "NL".to_string()];

        let v = auto_view(&state, &group);

        assert_eq!(v.members.len(), 3);
        assert_eq!(v.members[0].name, "DE");
        assert!(!v.members[0].current);
        assert_eq!(v.members[0].alive, Some(false));

        assert_eq!(v.members[1].name, "NL");
        assert!(v.members[1].current);
        assert_eq!(v.members[1].smooth_ms, Some(90));
        assert_eq!(v.members[1].delay_ms, Some(95));

        assert_eq!(v.members[2].name, "odd");

        assert_eq!(v.switches.len(), 1);
        assert_eq!(v.switches[0].at, 1_765_000_000);
        assert_eq!(v.switches[0].from, "DE");
        assert_eq!(v.switches[0].to, "NL");
        assert_eq!(v.switches[0].from_alive, Some(false));
        assert_eq!(v.switches[0].to_ms, Some(90));
    }
    use crate::links::parse_server;

    #[test]
    fn current_server_prefers_the_balancer_pick() {
        assert_eq!(Status::default().current_server(), None);
        let info = ConnectionInfo {
            server_id: Uuid::nil(),
            server_name: "Выбранный".into(),
            mode: "vpn".into(),
            since: 0,
            socks_port: None,
            http_port: None,
            external: false,
            group: Vec::new(),
        };
        let mut status = Status { connected: true, info: Some(info), ..Status::default() };
        assert_eq!(status.current_server(), Some("Выбранный"));
        status.auto_server = Some("Работающий".into());
        assert_eq!(status.current_server(), Some("Работающий"));
    }

    #[test]
    fn busy_proxy_ports_are_dropped() {
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let free_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let server = parse_server("vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.com:443?security=tls#A").unwrap();
        let settings = Settings {
            socks_port: busy_port,
            http_port: free_port,
            ..Settings::default()
        };
        let mut config = build_config(std::slice::from_ref(&server), &settings, &Geo::default(), Target::DesktopTun).unwrap();
        assert_eq!(drop_busy_proxy_inbounds(&mut config), vec![busy_port]);
        assert!(config.tun().is_some());
        assert!(!config.inbounds.iter().any(|i| matches!(i, InboundConfig::Mixed(_))));
        assert!(matches!(
            config.inbounds.iter().find(|i| matches!(i, InboundConfig::Http(_))),
            Some(InboundConfig::Http(h)) if h.listen.port() == free_port
        ));
        drop(busy);
    }
}
