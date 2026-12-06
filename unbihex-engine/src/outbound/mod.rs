//! Outbounds: how a routed session leaves the device (SPEC §3, §11).

pub mod balancer;
/// Refuse everything.
pub mod block;
pub mod direct;
pub mod fingerprint;
pub mod fragment;
pub mod grpc;
pub(crate) mod h3conn;
pub mod hysteria2;
pub mod naive;
pub(crate) mod mux;
pub mod pq;
pub mod reality;
pub mod shadowsocks;
pub mod socks;
pub mod tls;
pub mod tls_stream;
pub mod trojan;
pub mod trusttunnel;
pub mod vision;
pub mod vless;
pub mod vmess;
pub mod ws;
pub mod xhttp;
pub mod xudp;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::address::{Address, TargetAddr};
use crate::config::OutboundConfig;
use crate::dns::Resolver;
use crate::error::{Error, Result};
use crate::net::SocketFactory;
use crate::session::Session;

/// A bidirectional byte stream.
pub trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncStream for T {}
/// A boxed [`AsyncStream`].
pub type BoxStream = Box<dyn AsyncStream>;

/// A UDP "stream" bound to ONE fixed destination (`Session::target`).
#[async_trait::async_trait]
pub trait PacketStream: Send + Sync {
    /// Sends one datagram.
    async fn send(&self, payload: &[u8]) -> Result<()>;
    /// Receives one datagram into `buf`; returns its length.
    async fn recv(&self, buf: &mut [u8]) -> Result<usize>;
    /// The largest datagram [`send`](Self::send) can carry whole, when the flow
    /// rides on a datagram path with a known limit (a chained QUIC server needs
    /// 1200 bytes, SPEC §11.19). `None`: no limit known, or the flow fragments.
    fn max_payload(&self) -> Option<usize> {
        None
    }
}

/// A way out of the engine.
#[async_trait::async_trait]
pub trait Outbound: Send + Sync {
    /// The outbound tag.
    fn tag(&self) -> &str;
    /// Opens a TCP stream to the session target.
    async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream>;
    /// Opens a UDP flow to the session target.
    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>>;
    /// Whether a UDP flow that failed before any reply may be retried on the
    /// plain stream path (a server that does not implement the multiplexer).
    fn udp_retry_legacy(&self) -> bool {
        false
    }
    /// Whether this outbound can open a UDP flow (SPEC §11.19): a defence for
    /// outbounds built without config validation. `false` for SOCKS5 and Naive.
    fn udp_capable(&self) -> bool {
        true
    }
    /// The remote proxy server, if any (used to keep its traffic off the TUN).
    fn server(&self) -> Option<&ServerEndpoint> {
        None
    }
    /// Traffic through this outbound counts as direct, not proxied.
    fn is_direct(&self) -> bool {
        false
    }
    /// This outbound refuses everything.
    fn is_block(&self) -> bool {
        false
    }
    /// The tag of a direct or block outbound this one is or may fall back to
    /// (a balancer looks into its members): a chain must never reach one.
    fn direct_member(&self) -> Option<&str> {
        (self.is_direct() || self.is_block()).then(|| self.tag())
    }
    /// A balancer's view of its members (SPEC §11.16); `None` for the rest.
    fn balancer(&self) -> Option<balancer::BalancerState> {
        None
    }
    /// Opens a TCP stream to one of `ips`, already resolved and checked by the
    /// dispatcher. Only the direct outbound dials them itself.
    async fn connect_tcp_resolved(&self, sess: &Session, ips: &[IpAddr]) -> Result<BoxStream> {
        let _ = ips;
        self.connect_tcp(sess).await
    }
    /// Opens a UDP flow to one of `ips` (see [`Outbound::connect_tcp_resolved`]).
    async fn connect_udp_resolved(
        &self,
        sess: &Session,
        ips: &[IpAddr],
    ) -> Result<Box<dyn PacketStream>> {
        let _ = ips;
        self.connect_udp(sess).await
    }
}

/// Puts `fp` in place of a link's own TLS fingerprint (the client's override).
fn force_fingerprint(cfg: &mut OutboundConfig, fp: &str) {
    let fp = Some(fp.to_string());
    match cfg {
        OutboundConfig::Vless(v) => {
            if let Some(t) = &mut v.tls {
                t.fingerprint = fp.clone();
            }
            if let Some(r) = &mut v.reality {
                r.fingerprint = fp;
            }
        }
        OutboundConfig::Vmess(v) => {
            if let Some(t) = &mut v.tls {
                t.fingerprint = fp;
            }
        }
        OutboundConfig::Trojan(t) => {
            if let Some(tls) = &mut t.tls {
                tls.fingerprint = fp.clone();
            }
            if let Some(r) = &mut t.reality {
                r.fingerprint = fp;
            }
        }
        OutboundConfig::Trusttunnel(t) => t.fingerprint = fp,
        OutboundConfig::Naive(n) => n.fingerprint = fp,
        _ => {}
    }
}

/// Adds the user's trusted leaf hashes to a link's TLS (REALITY ignores them).
fn add_trusted_sha256(cfg: &mut OutboundConfig, hashes: &[String]) -> Result<()> {
    tls::parse_hashes("trusted_sha256", hashes)?;
    if hashes.is_empty() {
        return Ok(());
    }
    let tls = match cfg {
        OutboundConfig::Vless(v) => v.tls.as_mut(),
        OutboundConfig::Vmess(v) => v.tls.as_mut(),
        OutboundConfig::Trojan(t) => t.tls.as_mut(),
        _ => None,
    };
    if let Some(t) = tls {
        t.trusted_sha256.extend(hashes.iter().cloned());
    }
    Ok(())
}

/// Shared services every outbound needs.
#[derive(Clone)]
pub struct OutboundContext {
    /// Socket factory that bypasses the TUN.
    pub sockets: Arc<SocketFactory>,
    /// Resolves names of destinations (direct outbound).
    pub resolver: Arc<Resolver>,
    /// Resolves proxy server names once at startup.
    pub server_resolver: Arc<Resolver>,
    /// Fake-IP pool, to refuse dialing unmapped fake addresses.
    pub fakeip: Option<Arc<crate::dns::fakeip::FakeIpPool>>,
}

/// A remote proxy server: addresses resolved once at startup, or a hop reached
/// through another outbound (SPEC §11.19).
#[derive(Clone, Debug)]
pub struct ServerEndpoint {
    /// Host name or IP as configured.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Resolved addresses, tried in order. Empty for a chained server: it is
    /// never dialed directly and never resolved locally.
    pub addrs: Vec<SocketAddr>,
    /// The outbound this server is reached through (`detour`), if any.
    pub via: Option<Via>,
}

/// The outbound a [`ServerEndpoint`] is reached through, with the session that
/// asks it for a stream to the endpoint.
#[derive(Clone)]
pub struct Via {
    outbound: Arc<dyn Outbound>,
    /// The synthetic TCP session to the endpoint, built once so that a connect
    /// allocates nothing. A name stays a name: the hop in front resolves it.
    session: Arc<Session>,
    /// The same endpoint as a UDP session, for [`ServerEndpoint::udp`].
    udp_session: Arc<Session>,
}

impl std::fmt::Debug for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Via").field(&self.outbound.tag()).finish()
    }
}

impl Via {
    /// The outbound in front of this hop.
    pub fn outbound(&self) -> &Arc<dyn Outbound> {
        &self.outbound
    }

    /// A TCP stream to the endpoint through the hop in front. There is no other
    /// way: a failure is reported, never answered by dialing the endpoint.
    async fn connect_tcp(&self) -> Result<BoxStream> {
        self.outbound
            .connect_tcp(&self.session)
            .await
            .map_err(|e| e.in_hop(self.outbound.tag()))
    }

    /// A UDP flow to the endpoint through the hop in front: a channel to this one
    /// address. Never a socket of this device.
    async fn connect_udp(&self) -> Result<Box<dyn PacketStream>> {
        let hop = self.outbound.tag();
        if !self.outbound.udp_capable() {
            return Err(Error::config(format!("detour target {hop} cannot carry UDP")).in_hop(hop));
        }
        self.outbound
            .connect_udp(&self.udp_session)
            .await
            .map_err(|e| e.in_hop(hop))
    }
}

const PER_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The most servers one connection may pass through (SPEC §11.19).
pub const MAX_CHAIN: usize = 3;

/// Builds every outbound of `configs`, what each needs first (see [`build_order`]).
/// The result keeps the order of `configs`. Errors name the outbound.
pub async fn build_outbounds(
    configs: &[OutboundConfig],
    ctx: &OutboundContext,
) -> Result<Vec<Arc<dyn Outbound>>> {
    let order = build_order(configs)?;
    let in_balancer = |tag: &str| {
        configs
            .iter()
            .any(|c| matches!(c, OutboundConfig::Balancer(b) if b.outbounds.iter().any(|m| m == tag)))
    };
    let mut built: HashMap<String, Arc<dyn Outbound>> = HashMap::with_capacity(configs.len());
    for i in order {
        let oc = &configs[i];
        if let OutboundConfig::Balancer(c) = oc {
            let members: Vec<Arc<dyn Outbound>> = c
                .outbounds
                .iter()
                .filter_map(|tag| built.get(tag).cloned())
                .collect();
            built.insert(
                c.tag.clone(),
                Arc::new(balancer::BalancerOutbound::new(c, members)?),
            );
            continue;
        }
        match build_outbound_with(oc, ctx, &built).await {
            Ok(o) => {
                let tcp_hop = oc.hysteria2_detour().filter(|d| {
                    configs
                        .iter()
                        .find(|a| a.tag() == *d)
                        .is_some_and(|a| a.udp_over_tcp(configs))
                });
                if let Some(d) = tcp_hop {
                    tracing::warn!(
                        "outbound {}: hysteria2 over tcp-based detour {d}: expect lower throughput",
                        oc.tag()
                    );
                }
                built.insert(oc.tag().to_string(), o);
            }
            // One server of a group that cannot be built (its name does not
            // resolve, the server it goes through is missing) must not take the
            // others down: the balancer goes without it.
            Err(e) if in_balancer(oc.tag()) => {
                tracing::warn!("outbound {} left out of its balancer: {e}", oc.tag());
            }
            Err(e) => return Err(Error::config(format!("outbound {}: {e}", oc.tag()))),
        }
    }
    Ok(configs
        .iter()
        .filter_map(|c| built.get(c.tag()).cloned())
        .collect())
}

/// An order to build `configs` in: what an outbound needs (the server it goes
/// through, the members of a balancer) comes before it; otherwise the config
/// order stays. Returns indexes into `configs`.
///
/// Refuses what a chain (SPEC §11.19) must not be: a `detour` to an unknown tag,
/// to `direct` or `block`, a cycle (also through a balancer), and more than
/// [`MAX_CHAIN`] servers in a row. Unknown balancer members are not checked here.
pub fn build_order(configs: &[OutboundConfig]) -> Result<Vec<usize>> {
    let mut by_tag: HashMap<&str, usize> = HashMap::with_capacity(configs.len());
    for (i, c) in configs.iter().enumerate() {
        by_tag.entry(c.tag()).or_insert(i);
    }
    // What `i` needs built first.
    let deps = |i: usize| -> Result<Vec<usize>> {
        let oc = &configs[i];
        let mut out = Vec::new();
        if let Some(d) = oc.detour() {
            let Some(&j) = by_tag.get(d) else {
                return Err(Error::config(format!(
                    "outbound {}: detour {d:?} not found",
                    oc.tag()
                )));
            };
            if matches!(configs[j], OutboundConfig::Direct(_) | OutboundConfig::Block(_)) {
                return Err(Error::config(format!(
                    "outbound {}: detour {d:?} is a direct or block outbound",
                    oc.tag()
                )));
            }
            // Also through the members of a balancer, however nested.
            let mut seen = vec![false; configs.len()];
            let mut todo = vec![j];
            while let Some(k) = todo.pop() {
                if std::mem::replace(&mut seen[k], true) {
                    continue;
                }
                match &configs[k] {
                    OutboundConfig::Direct(_) | OutboundConfig::Block(_) if k != j => {
                        return Err(Error::config(format!(
                            "outbound {}: detour {d:?} reaches direct/block outbound {:?}",
                            oc.tag(),
                            configs[k].tag()
                        )));
                    }
                    OutboundConfig::Balancer(b) => todo.extend(
                        b.outbounds.iter().filter_map(|m| by_tag.get(m.as_str()).copied()),
                    ),
                    _ => {}
                }
            }
            out.push(j);
        }
        if let OutboundConfig::Balancer(b) = oc {
            out.extend(b.outbounds.iter().filter_map(|m| by_tag.get(m.as_str()).copied()));
        }
        Ok(out)
    };
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        Open,
        Done,
    }
    // Depth-first with an explicit stack: a hostile config may chain thousands of
    // outbounds, and the thread stack is not ours to spend.
    let mut mark = vec![Mark::New; configs.len()];
    let mut order = Vec::with_capacity(configs.len());
    for root in 0..configs.len() {
        if mark[root] != Mark::New {
            continue;
        }
        mark[root] = Mark::Open;
        let mut stack = vec![(root, deps(root)?.into_iter())];
        while let Some((node, rest)) = stack.last_mut() {
            let node = *node;
            match rest.next() {
                Some(d) => match mark[d] {
                    Mark::New => {
                        mark[d] = Mark::Open;
                        stack.push((d, deps(d)?.into_iter()));
                    }
                    Mark::Open => {
                        return Err(Error::config(format!(
                            "outbound {}: detour cycle through {:?}",
                            configs[node].tag(),
                            configs[d].tag()
                        )));
                    }
                    Mark::Done => {}
                },
                None => {
                    mark[node] = Mark::Done;
                    order.push(node);
                    stack.pop();
                }
            }
        }
    }
    // Servers in a row; what a node needs comes earlier in `order`, so it is counted.
    let mut depth = vec![0usize; configs.len()];
    for &i in &order {
        let oc = &configs[i];
        depth[i] = match oc {
            OutboundConfig::Direct(_) | OutboundConfig::Block(_) => 0,
            OutboundConfig::Balancer(b) => b
                .outbounds
                .iter()
                .filter_map(|m| by_tag.get(m.as_str()))
                .map(|&j| depth[j])
                .max()
                .unwrap_or(0),
            _ => 1 + oc.detour().and_then(|d| by_tag.get(d)).map_or(0, |&j| depth[j]),
        };
        if depth[i] > MAX_CHAIN {
            return Err(Error::config(format!(
                "outbound {}: chain longer than {MAX_CHAIN}",
                oc.tag()
            )));
        }
    }
    Ok(order)
}

impl ServerEndpoint {
    /// Resolves the server once.
    pub async fn resolve(host: &str, port: u16, resolver: &Resolver) -> Result<ServerEndpoint> {
        let ips = resolver.resolve(host).await?;
        if ips.is_empty() {
            return Err(Error::Dns(format!("no addresses for server {host}")));
        }
        Ok(ServerEndpoint {
            host: host.to_string(),
            port,
            addrs: ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            via: None,
        })
    }

    /// A server reached through `via` (SPEC §11.19): `via` gets its name as it is
    /// (a name stays a name, an IP stays an IP). It is never resolved or dialed
    /// here, so no socket of this device ever meets it.
    pub fn chained(host: &str, port: u16, via: Arc<dyn Outbound>) -> Result<ServerEndpoint> {
        let target = TargetAddr::new(Address::parse_host(host)?, port);
        let session = |network| {
            Arc::new(Session {
                network,
                source: None,
                target: target.clone(),
                inbound_tag: String::new(),
                sniffed: None,
            })
        };
        Ok(ServerEndpoint {
            host: host.to_string(),
            port,
            addrs: Vec::new(),
            via: Some(Via {
                outbound: via,
                session: session(crate::session::Network::Tcp),
                udp_session: session(crate::session::Network::Udp),
            }),
        })
    }

    /// Opens a stream to the server: to the first reachable address or, for a
    /// chained server, through the outbound in front of it. Never both.
    pub async fn connect(&self, sockets: &SocketFactory) -> Result<BoxStream> {
        match &self.via {
            Some(via) => via.connect_tcp().await,
            None => Ok(Box::new(connect_any(sockets, &self.addrs).await?)),
        }
    }
}

/// A connected UDP socket as a [`PacketStream`].
struct UdpPacket(tokio::net::UdpSocket);

/// What a datagram to a direct server may carry whole: the Ethernet path MTU
/// less IPv6 and UDP headers, safe for both families.
const DIRECT_UDP_PAYLOAD: usize = 1452;

/// How many ICMP-caused receive errors in a row [`UdpPacket`] skips.
const MAX_UDP_RESETS: u32 = 8;

/// Whether a receive error is an ICMP "port unreachable" for an earlier
/// datagram, reported by the next receive on a connected socket (Windows,
/// Linux): it says nothing about the datagrams that follow, so up to
/// [`MAX_UDP_RESETS`] in a row (`resets`) are skipped. A server that keeps
/// refusing is gone: that error is passed on.
fn skip_udp_reset(resets: &mut u32, e: &std::io::Error) -> bool {
    let icmp = matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
    );
    if icmp && *resets < MAX_UDP_RESETS {
        *resets += 1;
        return true;
    }
    false
}

#[async_trait::async_trait]
impl PacketStream for UdpPacket {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        self.0.send(payload).await?;
        Ok(())
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut resets = 0;
        loop {
            match self.0.recv(buf).await {
                Ok(n) => return Ok(n),
                Err(e) if skip_udp_reset(&mut resets, &e) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    fn max_payload(&self) -> Option<usize> {
        Some(DIRECT_UDP_PAYLOAD)
    }
}

impl ServerEndpoint {
    /// Opens a datagram channel to the server: a connected UDP socket to the
    /// first address of family `v6` or, for a chained server, a UDP flow through
    /// the outbound in front of it (SPEC §11.19). Never both, and a chained
    /// server never gets a socket of its own.
    pub async fn udp(&self, sockets: &SocketFactory, v6: bool) -> Result<Box<dyn PacketStream>> {
        if let Some(via) = &self.via {
            return via.connect_udp().await;
        }
        let addr = self
            .addrs
            .iter()
            .find(|a| a.is_ipv6() == v6)
            .ok_or_else(|| Error::Dns(format!("no address for server {}", self.host)))?;
        let sock = sockets.udp_bind(v6).await?;
        sock.connect(*addr).await?;
        Ok(Box::new(UdpPacket(sock)))
    }
}

/// Tries each address in order with a per-address timeout.
pub async fn connect_any(
    sockets: &SocketFactory,
    addrs: &[SocketAddr],
) -> Result<tokio::net::TcpStream> {
    let mut last = Error::protocol("no addresses to connect to");
    for addr in addrs {
        match tokio::time::timeout(PER_ADDR_CONNECT_TIMEOUT, sockets.tcp_connect(*addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e,
            Err(_) => last = Error::Timeout,
        }
    }
    Err(last)
}

/// Builds an outbound from its config, resolving server names on the way.
/// A balancer needs its members and a server with a `detour` the outbound it
/// goes through: see [`build_outbounds`].
pub async fn build_outbound(
    cfg: &OutboundConfig,
    ctx: &OutboundContext,
) -> Result<Arc<dyn Outbound>> {
    build_outbound_with(cfg, ctx, &HashMap::new()).await
}

/// [`build_outbound`] with the outbounds built so far, by tag: where a `detour`
/// finds its target.
pub async fn build_outbound_with(
    cfg: &OutboundConfig,
    ctx: &OutboundContext,
    built: &HashMap<String, Arc<dyn Outbound>>,
) -> Result<Arc<dyn Outbound>> {
    if let OutboundConfig::Link(c) = cfg {
        let mut parsed = crate::link::parse_link(c.url.expose(), &c.tag)?;
        if let Some(fp) = c.fingerprint.as_deref().filter(|f| !f.trim().is_empty()) {
            fingerprint::Fingerprint::from_name(Some(fp))?;
            force_fingerprint(&mut parsed, fp);
        }
        add_trusted_sha256(&mut parsed, &c.trusted_sha256)?;
        apply_link_settings(&mut parsed, c);
        parsed.set_detour(c.detour.clone());
        return Box::pin(build_outbound_with(&parsed, ctx, built)).await;
    }
    // A chained server is reached through the outbound in front of it, never directly.
    let via = match cfg.detour() {
        None => None,
        Some(tag) => Some(built.get(tag).cloned().ok_or_else(|| {
            Error::config(format!("detour {tag:?} is not built (unknown, or it failed)"))
        })?),
    };
    // Also for a chain built without validation: no fallback to a direct socket.
    if let (Some(v), Some(tag)) = (&via, cfg.detour())
        && let Some(d) = v.direct_member()
    {
        return Err(Error::config(format!(
            "outbound {}: detour {tag:?} reaches direct/block outbound {d:?}",
            cfg.tag()
        )));
    }
    // The ClientHello of a chained server travels inside the stream of the hop in
    // front: fragmenting it would hide nothing.
    let unfragmented;
    let mut cfg = cfg;
    if via.is_some() && cfg.has_fragment() {
        tracing::warn!("outbound {}: fragment ignored, the server is chained", cfg.tag());
        unfragmented = {
            let mut c = cfg.clone();
            c.clear_fragment();
            c
        };
        cfg = &unfragmented;
    }
    let server = |host: &str, port: u16| {
        let host = host.to_string();
        let via = via.clone();
        let resolver = ctx.server_resolver.clone();
        async move {
            match via {
                Some(via) => ServerEndpoint::chained(&host, port, via),
                None => ServerEndpoint::resolve(&host, port, &resolver).await,
            }
        }
    };
    Ok(match cfg {
        OutboundConfig::Direct(c) => Arc::new(direct::DirectOutbound::new(&c.tag, ctx.clone())),
        OutboundConfig::Block(c) => Arc::new(block::BlockOutbound::new(&c.tag)),
        OutboundConfig::Vless(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(vless::VlessOutbound::new(c, server, ctx.sockets.clone())?)
        }
        // By dubr1k (github.com/dubr1k), PR #33.
        OutboundConfig::Hysteria2(c) => {
            // QUIC runs over the UDP flow of the server in front.
            if let Some(a) = via.as_ref().filter(|a| !a.udp_capable()) {
                return Err(Error::config(format!("detour target {} cannot carry UDP", a.tag())));
            }
            let server = server(&c.server, c.port).await?;
            Arc::new(hysteria2::Hysteria2Outbound::new(c, server, ctx.sockets.clone())?)
        }
        OutboundConfig::Vmess(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(vmess::VmessOutbound::new(c, server, ctx.sockets.clone())?)
        }
        OutboundConfig::Trojan(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(trojan::TrojanOutbound::new(c, server, ctx.sockets.clone())?)
        }
        OutboundConfig::Trusttunnel(c) => {
            c.validate()?;
            let server = match via {
                // The first address only: the others are for dialing directly.
                Some(via) => {
                    let (host, port) = trusttunnel::first_endpoint(c)?;
                    ServerEndpoint::chained(host, port, via)?
                }
                None => trusttunnel::resolve(c, &ctx.server_resolver).await?,
            };
            Arc::new(trusttunnel::TrustTunnelOutbound::new(c, server, ctx.sockets.clone())?)
        }
        OutboundConfig::Naive(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(naive::NaiveOutbound::new(c, server, ctx.sockets.clone())?)
        }
        OutboundConfig::Shadowsocks(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(shadowsocks::ShadowsocksOutbound::new(
                c,
                server,
                ctx.sockets.clone(),
            )?)
        }
        OutboundConfig::Socks(c) => {
            let server = server(&c.server, c.port).await?;
            Arc::new(socks::SocksOutbound::new(c, server, ctx.sockets.clone()))
        }
        OutboundConfig::Balancer(c) => {
            return Err(Error::config(format!(
                "balancer {}: built with its members by build_outbounds",
                c.tag
            )));
        }
        OutboundConfig::Link(_) => return Err(Error::config("a link inside a link")),
    })
}

/// The settings of a `link` outbound over what its link says: `allow_plaintext` and
/// `mux` for VLESS, and `fragment` (the client's global fragmentation) where the link
/// has none of its own (`fm`, `fragment`): the link's wins.
fn apply_link_settings(parsed: &mut OutboundConfig, c: &crate::config::LinkConfig) {
    match parsed {
        OutboundConfig::Vless(v) => {
            v.allow_plaintext = c.allow_plaintext;
            if v.fragment.is_none() {
                v.fragment = c.fragment.clone();
            }
            if let Some(mux) = c.mux {
                v.mux = mux;
            }
        }
        OutboundConfig::Vmess(v) if v.tls.is_some() && v.fragment.is_none() => {
            v.fragment = c.fragment.clone()
        }
        OutboundConfig::Trojan(t) if t.fragment.is_none() => t.fragment = c.fragment.clone(),
        OutboundConfig::Trusttunnel(t) if t.fragment.is_none() => {
            t.fragment = c.fragment.clone()
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hop that records what it is asked for and answers with an in-memory stream.
    struct Hop {
        tag: &'static str,
        asked: parking_lot::Mutex<Vec<TargetAddr>>,
        fail: bool,
    }

    impl Hop {
        fn new(tag: &'static str, fail: bool) -> Arc<Hop> {
            Arc::new(Hop { tag, asked: Default::default(), fail })
        }
    }

    #[async_trait::async_trait]
    impl Outbound for Hop {
        fn tag(&self) -> &str {
            self.tag
        }
        async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream> {
            self.asked.lock().push(sess.target.clone());
            if self.fail {
                return Err(Error::protocol("boom"));
            }
            Ok(Box::new(tokio::io::duplex(64).0))
        }
        async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>> {
            self.asked.lock().push(sess.target.clone());
            Err(Error::Unsupported("udp".into()))
        }
    }

    /// A socket factory that counts the sockets it is asked to protect.
    fn counting_sockets() -> (SocketFactory, Arc<std::sync::atomic::AtomicUsize>) {
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = n.clone();
        let protect: crate::net::socket::ProtectFn = Arc::new(move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        });
        (SocketFactory::new(None, Some(protect)), n)
    }

    #[tokio::test]
    async fn a_chained_server_goes_through_its_hop_as_a_name() {
        let hop = Hop::new("a", false);
        let (sockets, protected) = counting_sockets();
        let b = ServerEndpoint::chained("B.Example", 8443, hop.clone()).unwrap();
        assert!(b.addrs.is_empty());
        let _stream = b.connect(&sockets).await.unwrap();
        {
            let asked = hop.asked.lock();
            assert_eq!(asked.len(), 1);
            assert_eq!(asked[0].addr.as_domain(), Some("b.example"), "a name stays a name");
            assert_eq!(asked[0].port, 8443);
        }
        assert_eq!(protected.load(std::sync::atomic::Ordering::SeqCst), 0, "no socket of our own");
        // An IP literal stays an IP, a bracketed IPv6 one too.
        for (host, ip) in [("192.0.2.9", "192.0.2.9"), ("[2001:db8::9]", "2001:db8::9")] {
            let hop = Hop::new("a", false);
            let b = ServerEndpoint::chained(host, 1, hop.clone()).unwrap();
            b.connect(&sockets).await.unwrap();
            assert_eq!(hop.asked.lock()[0].addr.as_ip(), Some(ip.parse().unwrap()));
        }
        assert!(ServerEndpoint::chained("", 1, Hop::new("a", false)).is_err());
    }

    #[tokio::test]
    async fn a_failed_hop_is_named_and_nothing_else_is_tried() {
        let hop = Hop::new("a", true);
        let (sockets, protected) = counting_sockets();
        // Even an address that could be dialed is not: the chain has no fallback.
        let mut b = ServerEndpoint::chained("127.0.0.1", 9, hop.clone()).unwrap();
        b.addrs.push("127.0.0.1:9".parse().unwrap());
        let e = b.connect(&sockets).await.err().expect("the hop failed");
        assert!(matches!(&e, Error::Chain { hop, .. } if hop == "a"), "{e}");
        assert!(e.to_string().contains(r#"hop "a""#) && e.to_string().contains("boom"), "{e}");
        assert_eq!(hop.asked.lock().len(), 1, "no retry");
        assert_eq!(protected.load(std::sync::atomic::Ordering::SeqCst), 0, "no direct dial");
        // A hop that is already named keeps its name when a later hop passes the error on.
        assert!(matches!(e.in_hop("b"), Error::Chain { hop, .. } if hop == "a"));
    }

    fn configs(json: serde_json::Value) -> Vec<OutboundConfig> {
        serde_json::from_value(json).unwrap()
    }

    fn socks(tag: &str, detour: Option<&str>) -> serde_json::Value {
        serde_json::json!({"type":"socks","tag":tag,"server":"192.0.2.1","port":1080,"detour":detour})
    }

    fn tags(cfgs: &[OutboundConfig], order: &[usize]) -> Vec<String> {
        order.iter().map(|&i| cfgs[i].tag().to_string()).collect()
    }

    #[test]
    fn build_order_puts_what_an_outbound_needs_first() {
        // B listed before the A it goes through.
        let c = configs(serde_json::json!([socks("b", Some("a")), socks("x", None), socks("a", None)]));
        assert_eq!(tags(&c, &build_order(&c).unwrap()), ["a", "b", "x"]);
        // Nothing to reorder: the config order stays.
        let c = configs(serde_json::json!([socks("a", None), socks("b", Some("a")), socks("c", None)]));
        assert_eq!(build_order(&c).unwrap(), [0, 1, 2]);
        // B is a member of a group: its A, then B, then the group.
        let c = configs(serde_json::json!([
            {"type":"balancer","tag":"g","outbounds":["b","x"]},
            socks("x", None), socks("b", Some("a")), socks("a", None)
        ]));
        let order = tags(&c, &build_order(&c).unwrap());
        let at = |t: &str| order.iter().position(|o| o == t).unwrap();
        assert!(at("a") < at("b") && at("b") < at("g") && at("x") < at("g"), "{order:?}");
        // A is a group: its members first, then B.
        let c = configs(serde_json::json!([
            socks("b", Some("g")),
            {"type":"balancer","tag":"g","outbounds":["a1","a2"]},
            socks("a1", None), socks("a2", None)
        ]));
        let order = tags(&c, &build_order(&c).unwrap());
        let at = |t: &str| order.iter().position(|o| o == t).unwrap();
        assert!(at("a1") < at("g") && at("a2") < at("g") && at("g") < at("b"), "{order:?}");
        // Every outbound comes out exactly once.
        let mut sorted = build_order(&c).unwrap();
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2, 3]);
    }

    #[test]
    fn build_order_refuses_a_bad_chain() {
        let bad = |json: serde_json::Value| {
            let c = configs(json);
            build_order(&c).unwrap_err().to_string()
        };
        assert!(bad(serde_json::json!([socks("a", Some("zz"))])).contains(r#"detour "zz" not found"#));
        assert!(bad(serde_json::json!([socks("a", Some("a"))])).contains("cycle"));
        assert!(bad(serde_json::json!([socks("a", Some("b")), socks("b", Some("c")), socks("c", Some("a"))]))
            .contains("cycle"));
        assert!(bad(serde_json::json!([
            socks("a", Some("g")),
            {"type":"balancer","tag":"g","outbounds":["a"]}
        ]))
        .contains("cycle"));
        assert!(bad(serde_json::json!([socks("a", Some("d")), {"type":"direct","tag":"d"}]))
            .contains("direct or block"));
        let chain = |n: usize| {
            let v: Vec<_> = (0..n)
                .map(|i| socks(&format!("s{i}"), (i > 0).then(|| format!("s{}", i - 1)).as_deref()))
                .collect();
            configs(serde_json::Value::Array(v))
        };
        assert!(build_order(&chain(3)).is_ok());
        assert!(build_order(&chain(4)).unwrap_err().to_string().contains("chain longer than 3"));
        // A hostile config of thousands of links neither overflows the stack nor passes.
        assert!(build_order(&chain(20_000)).is_err());
        let mut ring = chain(2_000);
        let OutboundConfig::Socks(first) = &mut ring[0] else { panic!("socks") };
        first.detour = Some("s1999".into());
        assert!(build_order(&ring).unwrap_err().to_string().contains("cycle"));
    }

    #[test]
    fn a_detour_that_reaches_direct_or_block_is_refused() {
        for kind in ["direct", "block"] {
            let bad = |json: serde_json::Value| {
                build_order(&configs(json)).unwrap_err().to_string()
            };
            let e = bad(serde_json::json!([
                {"type":kind,"tag":"d"}, socks("a", None),
                {"type":"balancer","tag":"g","outbounds":["a","d"],"strategy":"fallback"},
                socks("b", Some("g"))
            ]));
            assert!(e.contains(r#"outbound b: detour "g" reaches direct/block outbound "d""#), "{e}");
            // Balancer in a balancer in front of a direct one.
            let e = bad(serde_json::json!([
                {"type":kind,"tag":"d"}, socks("a", None),
                {"type":"balancer","tag":"g1","outbounds":["a","d"]},
                {"type":"balancer","tag":"g2","outbounds":["a","g1"]},
                socks("b", Some("g2"))
            ]));
            assert!(e.contains(r#"detour "g2" reaches direct/block outbound "d""#), "{e}");
        }
        // Proxies only: allowed.
        let c = configs(serde_json::json!([
            {"type":"direct","tag":"d"}, socks("a", None), socks("a2", None),
            {"type":"balancer","tag":"g","outbounds":["a","a2"]},
            socks("b", Some("g"))
        ]));
        assert!(build_order(&c).is_ok());
    }

    #[tokio::test]
    async fn a_chain_built_without_validation_never_reaches_direct() {
        struct Leaky(&'static str);
        #[async_trait::async_trait]
        impl Outbound for Leaky {
            fn tag(&self) -> &str {
                "g"
            }
            async fn connect_tcp(&self, _: &Session) -> Result<BoxStream> {
                Err(Error::protocol("tcp"))
            }
            async fn connect_udp(&self, _: &Session) -> Result<Box<dyn PacketStream>> {
                Err(Error::protocol("udp"))
            }
            fn direct_member(&self) -> Option<&str> {
                Some(self.0)
            }
        }
        let ctx = chain_ctx();
        let built = HashMap::from([("g".to_string(), Arc::new(Leaky("d")) as Arc<dyn Outbound>)]);
        let c = configs(serde_json::json!([vless("b", "b.invalid", Some("g"))]));
        let e = build_outbound_with(&c[0], &ctx, &built).await.err().expect("refused").to_string();
        assert!(e.contains(r#"detour "g" reaches direct/block outbound "d""#), "{e}");
    }

    #[test]
    fn udp_receive_errors_in_a_row_are_limited() {
        use std::io::{Error as IoError, ErrorKind};
        let e = IoError::from(ErrorKind::ConnectionRefused);
        let mut n = 0;
        let skipped = (0..100).take_while(|_| skip_udp_reset(&mut n, &e)).count();
        assert_eq!(skipped as u32, MAX_UDP_RESETS);
        // Other errors are never skipped; a datagram in between resets the count.
        assert!(!skip_udp_reset(&mut 0, &IoError::from(ErrorKind::TimedOut)));
        let mut n = 0;
        assert!(skip_udp_reset(&mut n, &IoError::from(ErrorKind::ConnectionReset)));
        n = 0;
        assert!(skip_udp_reset(&mut n, &e));
    }

    fn chain_ctx() -> OutboundContext {
        let resolver = Arc::new(Resolver::System);
        OutboundContext { sockets: Arc::default(), resolver: resolver.clone(), server_resolver: resolver, fakeip: None }
    }

    fn vless(tag: &str, server: &str, detour: Option<&str>) -> serde_json::Value {
        serde_json::json!({"type":"vless","tag":tag,"server":server,"port":443,
            "uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","allow_plaintext":true,"detour":detour})
    }

    #[tokio::test]
    async fn only_the_first_hop_is_dialed_and_resolved() {
        let ctx = chain_ctx();
        // `.invalid` never resolves: building would fail if a chained name were looked up.
        let c = configs(serde_json::json!([
            vless("c", "c.invalid", Some("b")),
            vless("b", "b.invalid", Some("a")),
            vless("a", "192.0.2.10", None),
        ]));
        let built = build_outbounds(&c, &ctx).await.unwrap();
        // The order of the config is kept, whatever the build order was.
        assert_eq!(built.iter().map(|o| o.tag()).collect::<Vec<_>>(), ["c", "b", "a"]);
        // What the platform routes around the TUN: the addresses of A and nobody else.
        let ips: Vec<_> = built
            .iter()
            .filter_map(|o| o.server())
            .flat_map(|s| s.addrs.iter().map(|a| a.ip()))
            .collect();
        assert_eq!(ips, ["192.0.2.10".parse::<IpAddr>().unwrap()]);
        for o in &built[..2] {
            let s = o.server().unwrap();
            assert!(s.via.is_some() && s.addrs.is_empty());
        }
        assert_eq!(built[0].server().unwrap().host, "c.invalid");
    }

    #[tokio::test]
    async fn a_detour_that_was_not_built_is_an_error() {
        let ctx = chain_ctx();
        let c = configs(serde_json::json!([vless("b", "192.0.2.1", Some("a"))]));
        let e = build_outbound(&c[0], &ctx).await.err().expect("no A").to_string();
        assert!(e.contains(r#"detour "a""#), "{e}");
        let e = build_outbounds(&c, &ctx).await.err().expect("no A").to_string();
        assert!(e.contains("detour"), "{e}");
    }

    #[tokio::test]
    async fn a_group_goes_without_a_member_whose_hop_failed() {
        let ctx = chain_ctx();
        // `a` is a group member too, and it cannot be built: the group loses `a` and `b`
        // (which goes through it), and keeps `ok`.
        let broken = |tag: &str| serde_json::json!({"type":"link","tag":tag,"url":"garbage"});
        let c = configs(serde_json::json!([
            broken("a"),
            vless("b", "192.0.2.2", Some("a")),
            vless("ok", "192.0.2.1", None),
            {"type":"balancer","tag":"g","outbounds":["a","b","ok"]},
        ]));
        let built = build_outbounds(&c, &ctx).await.unwrap();
        let tags: Vec<_> = built.iter().map(|o| o.tag()).collect();
        assert_eq!(tags, ["ok", "g"]);
        // An A outside every group that fails to build fails the config.
        let c = configs(serde_json::json!([
            broken("a"),
            vless("b", "192.0.2.2", Some("a")),
            vless("ok", "192.0.2.1", None),
            {"type":"balancer","tag":"g","outbounds":["b","ok"]},
        ]));
        let e = build_outbounds(&c, &ctx).await.err().expect("a failed").to_string();
        assert!(e.contains("outbound a"), "{e}");
    }

    #[tokio::test]
    async fn udp_behind_a_detour_asks_the_hop_and_never_a_socket() {
        let ctx = chain_ctx();
        let hop = Hop::new("a", false);
        let built = HashMap::from([("a".to_string(), hop.clone() as Arc<dyn Outbound>)]);
        let hy = configs(serde_json::json!([{"type":"hysteria2","tag":"h","server":"b.invalid","port":443,
            "password":"p","detour":"a"}]));
        // Built without a socket: QUIC starts when a flow asks for it.
        build_outbound_with(&hy[0], &ctx, &built).await.unwrap();
        // A hop that says it cannot carry UDP stops it at build time.
        struct NoUdp;
        #[async_trait::async_trait]
        impl Outbound for NoUdp {
            fn tag(&self) -> &str {
                "n"
            }
            async fn connect_tcp(&self, _: &Session) -> Result<BoxStream> {
                Err(Error::protocol("tcp"))
            }
            async fn connect_udp(&self, _: &Session) -> Result<Box<dyn PacketStream>> {
                Err(Error::protocol("udp"))
            }
            fn udp_capable(&self) -> bool {
                false
            }
        }
        let none = HashMap::from([("a".to_string(), Arc::new(NoUdp) as Arc<dyn Outbound>)]);
        let e = build_outbound_with(&hy[0], &ctx, &none).await.err().expect("no UDP in front");
        assert!(e.to_string().contains("detour target n cannot carry UDP"), "{e}");
        let ss = configs(serde_json::json!([{"type":"shadowsocks","tag":"s","server":"b.invalid","port":8388,
            "method":"chacha20-ietf-poly1305","password":"p","detour":"a"}]));
        let o = build_outbound_with(&ss[0], &ctx, &built).await.unwrap();
        let sess = Session {
            network: crate::session::Network::Udp,
            source: None,
            target: "192.0.2.5:53".parse().unwrap(),
            inbound_tag: String::new(),
            sniffed: None,
        };
        // The hop is asked for the flow, to B's own address, and its answer is its own.
        let e = o
            .connect_udp(&sess)
            .await
            .err()
            .expect("the hop has no UDP");
        assert!(
            matches!(&e, Error::Chain { hop, source } if hop == "a" && matches!(**source, Error::Unsupported(_))),
            "{e}"
        );
        assert_eq!(hop.asked.lock().len(), 1);
        // TCP goes through the hop, with the name of B.
        let tcp = Session { network: crate::session::Network::Tcp, ..sess };
        o.connect_tcp(&tcp).await.unwrap();
        let asked = hop.asked.lock();
        assert_eq!((asked[0].addr.as_domain(), asked[0].port), (Some("b.invalid"), 8388));
    }

    /// The client's trusted hash joins a link's TLS; REALITY and plain links ignore it.
    #[test]
    fn trusted_hashes_join_the_links_tls_only() {
        let u = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let h = vec!["ab".repeat(32)];
        let tls_of = |link: &str| {
            let mut c = crate::link::parse_link(link, "p").unwrap();
            add_trusted_sha256(&mut c, &h).unwrap();
            match c {
                OutboundConfig::Vless(v) => v.tls.map(|t| t.trusted_sha256),
                _ => None,
            }
        };
        assert_eq!(tls_of(&format!("vless://{u}@h.com:443?security=tls")), Some(h.clone()));
        assert_eq!(tls_of(&format!("vless://{u}@h.com:443?security=none")), None);
    }

    /// The client's global fragmentation reaches every TLS/REALITY link without its
    /// own; a subscription's `fm` wins; plain VMess gets none.
    #[test]
    fn the_links_own_fragmentation_wins_over_the_global_one() {
        let fragment = |link: &str| {
            let c: crate::config::LinkConfig = serde_json::from_value(serde_json::json!({
                "tag": "p", "url": link,
                "fragment": {"length": "10-100", "interval": "10-20", "sni_split": true}
            }))
            .unwrap();
            let mut parsed = crate::link::parse_link(link, "p").unwrap();
            apply_link_settings(&mut parsed, &c);
            match parsed {
                OutboundConfig::Vless(v) => v.fragment,
                OutboundConfig::Vmess(v) => v.fragment,
                OutboundConfig::Trojan(t) => t.fragment,
                other => panic!("{other:?}"),
            }
        };
        const UUID: &str = "11111111-1111-1111-1111-111111111111";
        let global = fragment(&format!("vless://{UUID}@h.example:443?security=tls&type=ws#v")).unwrap();
        assert_eq!((global.length.as_str(), global.interval.as_str(), global.sni_split), ("10-100", "10-20", true));
        assert!(fragment("trojan://pw@h.example:443?type=grpc&serviceName=s#t").unwrap().sni_split);
        assert!(fragment(&format!("vmess://{UUID}@h.example:443?type=ws&security=tls#m")).is_some());
        assert!(fragment(&format!("vmess://{UUID}@h.example:80?type=ws#m")).is_none(), "VMess without TLS");
        let own = fragment(&format!(
            "vless://{UUID}@h.example:443?security=tls&fragment=tlshello%2C1-5%2C0#v"
        ))
        .unwrap();
        assert_eq!((own.length.as_str(), own.interval.as_str(), own.sni_split), ("1-5", "0", false));
    }

    #[test]
    fn a_forced_fingerprint_replaces_the_links_own() {
        let link = "trojan://pw@1.2.3.4:443?security=reality&sni=a.example&fp=ios&pbk=wqnRlGxDByFn7nl1Wtjcx1811Rcam91h9fkwwUadKCE&sid=ab#t";
        let mut cfg = crate::link::parse_link(link, "p").unwrap();
        force_fingerprint(&mut cfg, "firefox");
        let OutboundConfig::Trojan(t) = cfg else { panic!("trojan") };
        assert_eq!(t.reality.unwrap().fingerprint.as_deref(), Some("firefox"));
        let mut cfg = crate::link::parse_link("naive+https://u:p@n.example#n", "p").unwrap();
        force_fingerprint(&mut cfg, "safari");
        let OutboundConfig::Naive(n) = cfg else { panic!("naive") };
        assert_eq!(n.fingerprint.as_deref(), Some("safari"));
    }

    #[tokio::test]
    async fn an_unknown_forced_fingerprint_is_refused() {
        let cfg: OutboundConfig = serde_json::from_value(serde_json::json!({
            "type": "link", "tag": "p", "url": "trojan://pw@1.2.3.4:443?sni=a.example#t", "fingerprint": "netscape"
        }))
        .unwrap();
        let resolver = Arc::new(Resolver::System);
        let ctx = OutboundContext { sockets: Arc::default(), resolver: resolver.clone(), server_resolver: resolver, fakeip: None };
        let e = build_outbound(&cfg, &ctx).await.err().expect("refused");
        assert!(e.to_string().contains("netscape"), "{e}");
    }
}
