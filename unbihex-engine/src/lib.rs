//! Unbihex core: routing, protocols and the TUN inbound. See `SPEC.md`.

pub mod address;
pub mod atomic;
pub mod config;
pub mod dispatcher;
pub mod dns;
/// Engine errors.
pub mod error;
pub mod events;
pub mod inbound;
pub mod link;
mod mux;
/// Outgoing sockets and stream helpers.
pub mod net;
pub mod outbound;
pub mod relay;
pub mod router;
/// Large rule lists: geosite/geoip and sing-box rule-sets.
pub mod rules;
/// Sessions passed from inbounds to the dispatcher.
pub mod session;
pub mod sniff;
pub mod stats;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use config::Config;
pub use error::{Error, Result};
pub use inbound::tun::TunInfo;
pub use net::{InterfaceBinding, ProtectFn};
pub use outbound::tls::probe_leaf_sha256;

use config::InboundConfig;
use dispatcher::{Dispatcher, LocalGuard};
use dns::fakeip::FakeIpPool;
use dns::server::DnsServer;
use dns::{DnsClient, Resolver};
use net::SocketFactory;
use outbound::OutboundContext;
use router::Router;

/// Engine version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the host platform provides (SPEC §4).
#[derive(Clone, Default)]
pub struct PlatformHooks {
    /// Mobile: the TUN descriptor created by the OS. Desktop: None (Unbihex creates the device).
    pub tun_fd: Option<i32>,
    /// Android: `VpnService.protect(fd)`.
    pub protect: Option<ProtectFn>,
    /// Desktop: the physical interface outgoing sockets are pinned to.
    pub bind_interface: Option<InterfaceBinding>,
    /// The OS resolver of this process is not captured by the TUN (Android: the VPN
    /// service excludes the app). Server names and direct targets then resolve
    /// through it first and through `dns.upstream` only if it fails.
    pub system_dns_bypasses_tun: bool,
    /// Mobile: DNS servers of the physical network, captured before the VPN is
    /// established. Used only for proxy-server bootstrap (including hot reload).
    pub bootstrap_dns: Vec<std::net::SocketAddr>,
}

/// Mobile proxy-server bootstrap inputs, kept to follow another physical network.
struct Bootstrap {
    dns: config::DnsConfig,
    sockets: Arc<SocketFactory>,
    system_bypasses_tun: bool,
    /// The resolver when the new network reports no DNS servers.
    fallback: Arc<Resolver>,
}

/// A running engine.
pub struct Instance {
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    tun: Option<TunInfo>,
    server_ips: parking_lot::Mutex<Vec<IpAddr>>,
    counters: Arc<stats::Counters>,
    dispatcher: Arc<Dispatcher>,
    /// Outbound services for hot reload; server names resolve through our own DNS
    /// once traffic is captured. Locked only to copy it or swap the server resolver.
    reload_ctx: parking_lot::Mutex<OutboundContext>,
    /// Mobile: what rebuilds the server resolver for another physical network.
    bootstrap: Option<Bootstrap>,
    /// What a hot reload must not change (inbounds, DNS, limits).
    fixed: String,
    geo: parking_lot::Mutex<rules::GeoCache>,
    #[cfg(feature = "server")]
    server: ServerControl,
}

/// What the `server` feature needs to change users and inbounds while running.
#[cfg(feature = "server")]
struct ServerControl {
    users: Arc<inbound::users::UserRegistry>,
    /// VLESS inbounds by tag: each stops with its own token (a child of the instance's).
    inbounds: parking_lot::Mutex<std::collections::HashMap<String, (CancellationToken, JoinHandle<()>)>>,
    handshake: Duration,
    handshakes: Arc<tokio::sync::Semaphore>,
}

/// The parts of a config that a hot reload cannot change.
fn fixed_part(c: &Config) -> String {
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}",
        c.inbounds, c.dns, c.limits, c.route.default_interface, c.route.default_mark
    )
}

async fn build_outbounds(
    config: &Config,
    ctx: &OutboundContext,
) -> Result<(Vec<Arc<dyn outbound::Outbound>>, Vec<IpAddr>)> {
    let outbounds = outbound::build_outbounds(&config.outbounds, ctx).await?;
    let mut server_ips: Vec<IpAddr> = outbounds
        .iter()
        .filter_map(|o| o.server())
        .flat_map(|s| s.addrs.iter().map(|a| a.ip()))
        .collect();
    server_ips.sort();
    server_ips.dedup();
    Ok((outbounds, server_ips))
}

impl Instance {
    /// Validates `config`, builds outbounds and starts every inbound.
    pub async fn start(config: Config, hooks: PlatformHooks) -> Result<Instance> {
        config.validate()?;
        // By Pavel Shakhmin (github.com/pshakhmin), PR #20.
        // Process-wide: inbounds tune their sockets before any session exists.
        net::socket::set_socket_buffer(config.limits.socket_buffer);
        let binding = match &config.route.default_interface {
            Some(name) => Some(net::find_interface(name)?),
            None => hooks.bind_interface.clone(),
        };
        let sockets = Arc::new(
            SocketFactory::new(binding, hooks.protect.clone()).with_mark(config.route.default_mark),
        );
        let tun_cfg = config.tun().cloned();
        let mobile = hooks.tun_fd.is_some();
        if mobile && tun_cfg.is_none() {
            return Err(Error::config(
                "tun_fd was given but the config has no tun inbound",
            ));
        }
        let dns_client = Arc::new(DnsClient::with_upstreams(
            config.dns.upstream.clone(),
            &config.dns.bootstrap,
            sockets.clone(),
        )?);
        let upstream = Arc::new(if hooks.system_dns_bypasses_tun {
            // Works where the network blocks the upstream servers (issue #14).
            Resolver::SystemThenUpstream(dns_client.clone())
        } else {
            Resolver::Upstream(dns_client.clone())
        });
        let system = Arc::new(Resolver::System);
        // "Home" DNS: names of direct sessions, asked directly (SPEC §8.3).
        let direct_client = match config.dns.direct.is_empty() {
            true => None,
            false => Some(Arc::new(DnsClient::with_upstreams(
                config.dns.direct.clone(),
                &config.dns.bootstrap,
                sockets.clone(),
            )?)),
        };
        // By dubr1k (github.com/dubr1k), PR #36.
        let server_resolver = if mobile && !hooks.bootstrap_dns.is_empty() {
            Arc::new(dns::bootstrap_resolver(
                &hooks.bootstrap_dns,
                &config.dns,
                sockets.clone(),
                hooks.system_dns_bypasses_tun,
            )?)
        } else if mobile {
            upstream.clone()
        } else {
            system.clone()
        };
        let fakeip = tun_cfg.as_ref().map(|_| {
            // Clients may cache an answer for its whole TTL (and often longer).
            let ttl = Duration::from_secs(u64::from(config.dns.ttl) * 4);
            Arc::new(
                FakeIpPool::new(config.dns.fakeip_range)
                    .with_quarantine(dns::fakeip::DEFAULT_QUARANTINE.max(ttl)),
            )
        });
        let ctx = OutboundContext {
            sockets: sockets.clone(),
            // With a TUN the system resolver answers with fake IPs, so use our own client.
            resolver: match (&direct_client, tun_cfg.is_some()) {
                (Some(c), _) => Arc::new(Resolver::Upstream(c.clone())),
                (None, true) => upstream.clone(),
                (None, false) => system.clone(),
            },
            // Server names are resolved before traffic is captured; mobile has no such window.
            server_resolver,
            fakeip: fakeip.clone(),
        };

        let (outbounds, server_ips) = build_outbounds(&config, &ctx).await?;

        let mut geo = rules::GeoCache::default();
        let router = Router::with_cache(&config, &mut geo)?;
        let fakeip_exclude = config.dns.fakeip_exclude_suffixes()?;
        let reload_ctx = OutboundContext {
            // After the TUN is up the system resolver answers with fake IPs.
            server_resolver: if mobile {
                ctx.server_resolver.clone()
            } else if tun_cfg.is_some() {
                ctx.resolver.clone()
            } else {
                ctx.server_resolver.clone()
            },
            ..ctx.clone()
        };
        let counters = Arc::new(stats::Counters::default());
        let listens: Vec<std::net::SocketAddr> = config
            .inbounds
            .iter()
            .filter_map(|i| match i {
                InboundConfig::Socks(c) | InboundConfig::Http(c) | InboundConfig::Mixed(c) => {
                    Some(c.listen)
                }
                #[cfg(feature = "server")]
                InboundConfig::Vless(c) => Some(c.listen),
                InboundConfig::Tun(_) => None,
            })
            .collect();
        let guard = LocalGuard::new(&listens, tun_cfg.as_ref().map(|t| t.tag.clone()));
        // A server's users must not reach its LAN by name: no client-style exceptions.
        #[cfg(feature = "server")]
        let serves = config
            .inbounds
            .iter()
            .any(|i| matches!(i, InboundConfig::Vless(_)));
        #[cfg(not(feature = "server"))]
        let serves = false;
        let private_names = config.dns.private_answer_suffixes(!serves)?;
        let dispatcher = Arc::new(
            Dispatcher::new(
                router,
                outbounds,
                config.limits.clone(),
                fakeip.clone(),
                counters.clone(),
            )
            .with_policy(ctx.resolver.clone(), guard)
            .with_private_names(private_names, !serves),
        );
        let handshake = Duration::from_secs(config.limits.handshake_timeout_secs);
        let handshakes = Arc::new(tokio::sync::Semaphore::new(config.limits.max_connections));
        let cancel = CancellationToken::new();
        let mut instance = Instance {
            cancel: cancel.clone(),
            tasks: Vec::new(),
            tun: None,
            server_ips: parking_lot::Mutex::new(server_ips),
            counters,
            dispatcher: dispatcher.clone(),
            reload_ctx: parking_lot::Mutex::new(reload_ctx),
            bootstrap: mobile.then(|| Bootstrap {
                dns: config.dns.clone(),
                sockets: sockets.clone(),
                system_bypasses_tun: hooks.system_dns_bypasses_tun,
                fallback: upstream.clone(),
            }),
            fixed: fixed_part(&config),
            geo: parking_lot::Mutex::new(geo),
            #[cfg(feature = "server")]
            server: ServerControl {
                users: Arc::new(inbound::users::UserRegistry::new()),
                inbounds: parking_lot::Mutex::new(std::collections::HashMap::new()),
                handshake,
                handshakes: handshakes.clone(),
            },
        };

        for ic in &config.inbounds {
            let started = match ic {
                InboundConfig::Socks(c) => inbound::socks::bind(c).await.map(|l| {
                    tokio::spawn(inbound::socks::serve(
                        l,
                        c.clone(),
                        dispatcher.clone(),
                        handshake,
                        handshakes.clone(),
                        cancel.clone(),
                    ))
                }),
                InboundConfig::Http(c) => inbound::http::bind(c).await.map(|l| {
                    tokio::spawn(inbound::http::serve(
                        l,
                        c.clone(),
                        dispatcher.clone(),
                        handshake,
                        handshakes.clone(),
                        cancel.clone(),
                    ))
                }),
                InboundConfig::Mixed(c) => inbound::mixed::bind(c).await.map(|l| {
                    tokio::spawn(inbound::mixed::serve(
                        l,
                        c.clone(),
                        dispatcher.clone(),
                        handshake,
                        handshakes.clone(),
                        cancel.clone(),
                    ))
                }),
                #[cfg(feature = "server")]
                InboundConfig::Vless(c) => match instance.add_inbound(c.clone()).await {
                    // Tracked with the inbounds added later.
                    Ok(()) => continue,
                    Err(e) => Err(e),
                },
                InboundConfig::Tun(c) => {
                    if !c.dns_hijack {
                        tracing::warn!(
                            "tun {}: dns_hijack is off, so DNS goes to the system resolver as plain \
                             UDP (to the ISP, when the resolver is the router) and domain rules see \
                             no names",
                            c.tag
                        );
                    }
                    // The fake-IP pool always exists when a tun inbound is configured.
                    let dns_server = match (c.dns_hijack, fakeip.clone()) {
                        (true, Some(pool)) => Some(Arc::new(
                            DnsServer::new(pool, dns_client.clone(), config.dns.ttl)
                                .with_dispatcher(dispatcher.clone(), c.tag.clone())
                                .with_direct(direct_client.clone())
                                .with_fakeip_exclude(fakeip_exclude.clone()),
                        )),
                        _ => None,
                    };
                    inbound::tun::start(
                        c,
                        hooks.tun_fd,
                        Duration::from_secs(config.limits.udp_idle_secs),
                        Duration::from_secs(config.limits.tcp_idle_secs),
                        dispatcher.clone(),
                        dns_server,
                        cancel.clone(),
                    )
                    .await
                    .map(|(info, handle)| {
                        instance.tun = Some(info);
                        handle
                    })
                }
            };
            match started {
                Ok(handle) => instance.tasks.push(handle),
                Err(e) => {
                    instance.shutdown().await;
                    return Err(e);
                }
            }
        }
        tracing::info!("unbihex {VERSION} started");
        Ok(instance)
    }

    /// The TUN interface, when a TUN inbound runs.
    pub fn tun_info(&self) -> Option<&TunInfo> {
        self.tun.as_ref()
    }

    /// Resolved addresses of all proxy servers (desktop routes them around the TUN).
    pub fn server_ips(&self) -> Vec<IpAddr> {
        self.server_ips.lock().clone()
    }

    /// Hot reload: replaces outbounds and routing rules without touching inbounds or
    /// open connections. Fails (and changes nothing) if the new config differs in
    /// inbounds, DNS or limits; those need a restart.
    pub async fn reload(&self, config: Config) -> Result<()> {
        config.validate()?;
        if fixed_part(&config) != self.fixed {
            return Err(Error::config(
                "inbounds, dns or limits changed: a restart is required",
            ));
        }
        let ctx = self.reload_ctx.lock().clone();
        let (outbounds, server_ips) = build_outbounds(&config, &ctx).await?;
        let router = {
            let mut geo = self.geo.lock();
            Router::with_cache(&config, &mut geo)?
        };
        self.dispatcher
            .swap_table(dispatcher::Table::new(router, outbounds));
        *self.server_ips.lock() = server_ips;
        tracing::info!("configuration reloaded");
        Ok(())
    }

    /// Mobile: another physical network is up (SPEC §8.3). Proxy-server names of
    /// the next hot reload resolve through `network_dns`, or through the configured
    /// upstreams when it is empty. `Ok(false)` without a mobile TUN: nothing to do.
    pub fn set_network_dns(&self, network_dns: &[std::net::SocketAddr]) -> Result<bool> {
        let Some(b) = &self.bootstrap else {
            return Ok(false);
        };
        let resolver = if network_dns.is_empty() {
            b.fallback.clone()
        } else {
            Arc::new(dns::bootstrap_resolver(
                network_dns,
                &b.dns,
                b.sockets.clone(),
                b.system_bypasses_tun,
            )?)
        };
        self.reload_ctx.lock().server_resolver = resolver;
        Ok(true)
    }

    /// The fake-IP table (SPEC §8.1), to carry over to the next run; empty
    /// without a TUN. It survives a hot reload by itself (the pool is part of
    /// the fixed DNS setup).
    pub fn export_fakeip(&self) -> Vec<dns::fakeip::FakeIpEntry> {
        self.reload_ctx.lock().fakeip.as_ref().map(|p| p.export()).unwrap_or_default()
    }

    /// The fake-IP range of the running pool; `None` without a TUN.
    pub fn fakeip_range(&self) -> Option<ipnet::Ipv4Net> {
        self.reload_ctx.lock().fakeip.as_ref().map(|p| p.net())
    }

    /// Restores a table saved by [`Instance::export_fakeip`]; returns how many
    /// entries were taken (junk and out-of-range ones are dropped).
    pub fn import_fakeip(&self, entries: &[dns::fakeip::FakeIpEntry]) -> usize {
        self.reload_ctx.lock().fakeip.as_ref().map_or(0, |p| p.import(entries))
    }

    /// What the balancers (SPEC §11.16) know about their members, by tag.
    pub fn balancers(&self) -> Vec<outbound::balancer::BalancerState> {
        let mut out: Vec<_> = self.dispatcher.outbounds().iter().filter_map(|o| o.balancer()).collect();
        out.sort_by(|a, b| a.tag.cmp(&b.tag));
        out
    }

    /// The outbound with `tag` (after the last hot reload): lets the app send its
    /// own requests through the connected server, a balancer through its current member.
    pub fn outbound(&self, tag: &str) -> Option<Arc<dyn outbound::Outbound>> {
        self.dispatcher.outbound(tag)
    }

    /// Live traffic counters.
    pub fn counters(&self) -> Arc<stats::Counters> {
        self.counters.clone()
    }

    /// The connection journal (SPEC §7, item 8): silent until subscribed to.
    pub fn events(&self) -> Arc<events::Events> {
        self.dispatcher.events().clone()
    }

    /// The live user table of the VLESS inbounds (SPEC §16.4).
    #[cfg(feature = "server")]
    pub fn users(&self) -> Arc<inbound::users::UserRegistry> {
        self.server.users.clone()
    }

    /// Starts a VLESS inbound while the others keep running. Its config users join the
    /// shared table. A tag in use is an error.
    #[cfg(feature = "server")]
    pub async fn add_inbound(&self, cfg: config::VlessInboundConfig) -> Result<()> {
        cfg.validate()?;
        if self.server.inbounds.lock().contains_key(&cfg.tag) {
            return Err(Error::config(format!("inbound {}: tag in use", cfg.tag)));
        }
        let (listener, server) = inbound::vless::bind(&cfg, self.server.users.clone()).await?;
        let token = self.cancel.child_token();
        let task = tokio::spawn(inbound::vless::serve(
            listener,
            server,
            self.dispatcher.clone(),
            self.server.handshake,
            self.server.handshakes.clone(),
            token.clone(),
        ));
        let mut inbounds = self.server.inbounds.lock();
        if inbounds.contains_key(&cfg.tag) {
            // Lost a race with another add of the same tag.
            token.cancel();
            return Err(Error::config(format!("inbound {}: tag in use", cfg.tag)));
        }
        inbounds.insert(cfg.tag, (token, task));
        Ok(())
    }

    /// Stops a VLESS inbound: its listener closes and its connections end. False for an
    /// unknown tag.
    #[cfg(feature = "server")]
    pub fn remove_inbound(&self, tag: &str) -> bool {
        match self.server.inbounds.lock().remove(tag) {
            Some((token, _task)) => {
                token.cancel();
                true
            }
            None => false,
        }
    }

    /// Tags of the running VLESS inbounds, sorted.
    #[cfg(feature = "server")]
    pub fn inbound_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.server.inbounds.lock().keys().cloned().collect();
        tags.sort();
        tags
    }

    /// Stops all inbounds and waits up to 5 seconds for their tasks.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        #[allow(unused_mut)]
        let mut tasks = self.tasks;
        #[cfg(feature = "server")]
        tasks.extend(self.server.inbounds.into_inner().into_values().map(|(_, t)| t));
        for mut t in tasks {
            if tokio::time::timeout(Duration::from_secs(5), &mut t)
                .await
                .is_err()
            {
                t.abort();
            }
        }
        tracing::info!("unbihex stopped");
    }
}
