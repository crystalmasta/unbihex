//! VLESS server (the `server` feature): TLS or REALITY (`reality.rs`), then the VLESS request; XTLS Vision for
//! users with `flow = xtls-rprx-vision`. Commands: TCP, UDP (`len(be16) | payload`
//! packets to one destination) and Mux.Cool, which carries XUDP (see `mux.rs`).
//!
//! As in Xray, the response header (`version 0, no addons`) goes out together with the
//! first downlink bytes, so it never shows up as a TLS record of its own. A user whose
//! flow is Vision must use it for TCP: plain TLS-in-TLS has a recognisable shape.
//! Vision does not wrap the UDP command, and a Mux.Cool stream of a Vision user may
//! carry UDP only.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use super::ct_eq;
use super::mux::{self, MuxContext};
use super::reality::{Handshake, RealityServer};
use super::users::{Counted, Entry, UserRegistry, UserSpec};
use crate::address::{Address, TargetAddr, normalize_domain};
use crate::config::{FLOW_VISION, ServerProtocol, ServerTlsConfig, VlessInboundConfig};
use crate::dispatcher::Dispatcher;
use crate::error::{Error, Result};
use crate::net::PendingOut;
use crate::outbound::pq::X25519_MLKEM768;
use crate::outbound::tls_stream::TlsRecordStream;
use crate::outbound::vision::{RawSwitch, VisionStream};
use crate::outbound::vless::VlessUdp;
use crate::outbound::{BoxStream, PacketStream};
use crate::session::{Network, Session};

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const CMD_MUX: u8 = 0x03;

/// How the connection is secured.
enum Security {
    Tls(Arc<ServerConfig>),
    Reality(Box<RealityServer>),
    /// Shadowsocks 2022 is its own encryption.
    Shadowsocks(Box<super::ss2022::SsServer>),
}

/// A configured VLESS server, ready to serve its listener.
pub struct VlessServer {
    tag: String,
    protocol: ServerProtocol,
    /// VMess auth IDs seen lately (replays are refused).
    vmess_ids: super::vmess::AuthIdFilter,
    /// Shared by every VLESS inbound and changed while connections run (`users.rs`).
    users: Arc<UserRegistry>,
    security: Security,
}

/// Loads the certificate and binds the listening socket (fails fast on a busy port). The
/// users of the config join `users` (keyed by email, or by id without one).
pub async fn bind(cfg: &VlessInboundConfig, users: Arc<UserRegistry>) -> Result<(TcpListener, VlessServer)> {
    let security = match (&cfg.tls, &cfg.reality) {
        _ if cfg.protocol == ServerProtocol::Shadowsocks => {
            let key = cfg.server_key.as_deref().ok_or_else(|| Error::config(format!("inbound {}: shadowsocks needs server_key", cfg.tag)))?;
            Security::Shadowsocks(Box::new(super::ss2022::SsServer::new(key)?))
        }
        (Some(tls), _) => Security::Tls(server_tls(&cfg.tag, tls)?),
        (None, Some(r)) => Security::Reality(Box::new(
            RealityServer::new(r)
                .map_err(|e| Error::config(format!("vless inbound {}: {e}", cfg.tag)))?,
        )),
        (None, None) => {
            return Err(Error::config(format!(
                "vless inbound {}: neither tls nor reality",
                cfg.tag
            )));
        }
    };
    for u in &cfg.users {
        let key = if u.email.is_empty() { u.id.expose().to_owned() } else { u.email.clone() };
        let spec = UserSpec { key, id: u.id.expose().to_owned(), flow: u.flow.clone(), max_ips: None, trojan: None, ss: None, vmess: None };
        users.upsert(spec).map_err(|e| Error::config(format!("vless inbound {}: {e}", cfg.tag)))?;
    }
    let listener = TcpListener::bind(cfg.listen).await.map_err(|e| {
        Error::config(format!(
            "vless inbound {}: cannot listen on {}: {e}",
            cfg.tag, cfg.listen
        ))
    })?;
    Ok((
        listener,
        VlessServer {
            tag: cfg.tag.clone(),
            protocol: cfg.protocol,
            vmess_ids: Default::default(),
            users,
            security,
        },
    ))
}

fn server_tls(tag: &str, cfg: &ServerTlsConfig) -> Result<Arc<ServerConfig>> {
    let fail = |what: &str, e: String| Error::config(format!("vless inbound {tag}: {what}: {e}"));
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.certificate_file)
        .map_err(|e| fail("certificate_file", e.to_string()))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| fail("certificate_file", e.to_string()))?;
    if certs.is_empty() {
        return Err(fail(
            "certificate_file",
            "no certificate in the file".into(),
        ));
    }
    let key =
        PrivateKeyDer::from_pem_file(&cfg.key_file).map_err(|e| fail("key_file", e.to_string()))?;
    let mut provider = rustls::crypto::ring::default_provider();
    // Browsers and Xray clients offer X25519MLKEM768 first; take it when they do.
    provider.kx_groups.insert(0, &X25519_MLKEM768);
    let mut sc = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| fail("tls", e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| fail("certificate", e.to_string()))?;
    sc.alpn_protocols = if cfg.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        cfg.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    Ok(Arc::new(sc))
}

/// Accepts VLESS clients until `cancel` fires.
pub async fn serve(
    listener: TcpListener,
    server: VlessServer,
    dispatcher: Arc<Dispatcher>,
    handshake_timeout: Duration,
    handshakes: Arc<Semaphore>,
    cancel: CancellationToken,
) {
    let server = Arc::new(server);
    if let Ok(addr) = listener.local_addr() {
        tracing::info!("vless inbound {} listening on {addr}", server.tag);
    }
    loop {
        let (stream, peer) = tokio::select! {
            _ = cancel.cancelled() => return,
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("vless accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        // Unfinished handshakes are capped so slow or hostile clients cannot pile up tasks.
        let Ok(permit) = handshakes.clone().try_acquire_owned() else {
            continue;
        };
        let (server, d) = (server.clone(), dispatcher.clone());
        tokio::spawn(async move {
            // By Pavel Shakhmin (github.com/pshakhmin), PR #18.
            crate::net::socket::tune_tcp(&stream);
            let r = tokio::time::timeout(
                handshake_timeout,
                accept(&server, stream, peer, handshake_timeout / 2),
            )
            .await;
            drop(permit);
            let (accepted, user) = match r {
                Ok(Ok(Accepted::Fallback(tcp, prefix))) => {
                    if let Security::Reality(r) = &server.security {
                        r.forward(tcp, prefix).await;
                    }
                    return;
                }
                Ok(Ok(Accepted::User(a, user))) => (a, user),
                Ok(Err(e)) => return tracing::debug!("vless {peer}: {e}"),
                Err(_) => return tracing::debug!("vless {peer}: handshake timed out"),
            };
            // Online and the address limit; the guard lives as long as the connection.
            let Some(_online) = user.enter(peer.ip()) else {
                return tracing::debug!("vless {peer}: user {}: address limit reached", user.spec.key);
            };
            let kicked = user.token();
            let run = async {
                match accepted {
                    UserConn::Tcp(stream, sess) => d.dispatch_tcp(sess, stream).await,
                    UserConn::Udp(flow, sess) => d.dispatch_udp(sess, flow).await,
                    UserConn::Mux(stream, allow_tcp) => {
                        let ctx = MuxContext { dispatcher: d, source: peer, inbound_tag: server.tag.clone(), allow_tcp };
                        mux::serve(stream, ctx).await;
                    }
                    UserConn::TrojanUdp(stream) => {
                        let ctx = super::trojan::UdpContext { dispatcher: d, source: peer, inbound_tag: server.tag.clone() };
                        super::trojan::serve_udp(stream, ctx).await;
                    }
                }
            };
            tokio::select! {
                _ = kicked.cancelled() => tracing::debug!("vless {peer}: user {} disconnected", user.spec.key),
                _ = run => {}
            }
        });
    }
}

/// What an accepted VLESS connection asks for.
enum Accepted {
    /// A known user's connection; its streams count the user's traffic.
    User(UserConn, Arc<Entry>),
    /// Not a REALITY client of ours: the connection goes to `dest` with these bytes.
    Fallback(TcpStream, Vec<u8>),
}

enum UserConn {
    Tcp(BoxStream, Session),
    Udp(Box<dyn PacketStream>, Session),
    /// The Mux.Cool stream and whether it may carry TCP sessions.
    Mux(BoxStream, bool),
    /// A Trojan connection of UDP packets, each naming its destination.
    TrojanUdp(BoxStream),
}

/// TLS handshake and VLESS request, checked against the user's flow as Xray does.
async fn accept(
    server: &VlessServer,
    tcp: TcpStream,
    peer: SocketAddr,
    hello_wait: Duration,
) -> Result<Accepted> {
    let mut tls = match &server.security {
        Security::Shadowsocks(ss) => {
            let a = super::ss2022::accept(tcp, ss, &server.users).await?;
            tracing::debug!("shadowsocks {peer}: {} -> {}", a.user.spec.key, a.target);
            let sess = Session { network: Network::Tcp, source: Some(peer), target: a.target, inbound_tag: server.tag.clone(), sniffed: None };
            let stream: BoxStream = Box::new(Counted::new(a.stream, a.user.clone()));
            return Ok(Accepted::User(UserConn::Tcp(stream, sess), a.user));
        }
        Security::Tls(cfg) => TlsRecordStream::accept(tcp, cfg.clone()).await?,
        Security::Reality(r) => match r.accept(tcp, hello_wait).await? {
            Handshake::Done(tls) => *tls,
            Handshake::Fallback(tcp, prefix) => return Ok(Accepted::Fallback(tcp, prefix)),
        },
    };
    if server.protocol == ServerProtocol::Trojan {
        return accept_trojan(server, tls, peer).await;
    }
    if server.protocol == ServerProtocol::Vmess {
        return accept_vmess(server, tls, peer).await;
    }
    let users = server.users.snapshot();
    let req = read_request(&mut tls, &users).await?;
    let user = users[req.user].clone();
    if req.vision && !user.vision {
        return Err(Error::protocol(
            "vless: this user may not use flow xtls-rprx-vision",
        ));
    }
    match req.command {
        CMD_TCP if user.vision && !req.vision => {
            return Err(Error::protocol(
                "vless: this user must use flow xtls-rprx-vision",
            ));
        }
        // Xray clients send UDP of Vision users as XUDP.
        CMD_UDP if req.vision => {
            return Err(Error::protocol(
                "vless: xtls-rprx-vision does not carry UDP",
            ));
        }
        CMD_TCP | CMD_UDP | CMD_MUX => {}
        c => return Err(Error::Unsupported(format!("vless command {c}"))),
    }
    let who = user.spec.key.as_str();
    // By Pavel Shakhmin (github.com/pshakhmin), PR #25.
    if !req.vision {
        // No XTLS Vision on this connection, so nothing will switch to a raw
        // read: stop framing reads by hand and read the socket in bulk.
        tls.set_bulk();
    }
    let stream = ResponseFirst::new(tls);
    let session = |network| Session {
        network,
        source: Some(peer),
        target: req.target.clone(),
        inbound_tag: server.tag.clone(),
        sniffed: None,
    };
    let conn = match req.command {
        CMD_UDP => {
            tracing::debug!("vless {peer}: {who} -> udp {}", req.target);
            let counted = Counted::new(stream, user.clone());
            UserConn::Udp(Box::new(VlessUdp::new(counted)), session(Network::Udp))
        }
        cmd => {
            // Counted outside Vision: the user's payload, not its padding.
            let stream: BoxStream = if req.vision {
                Box::new(Counted::new(VisionStream::new_server(stream, user.uuid), user.clone()))
            } else {
                Box::new(Counted::new(stream, user.clone()))
            };
            if cmd == CMD_MUX {
                tracing::debug!("vless {peer}: {who} -> mux");
                UserConn::Mux(stream, !user.vision)
            } else {
                tracing::debug!("vless {peer}: {who} -> {}", req.target);
                UserConn::Tcp(stream, session(Network::Tcp))
            }
        }
    };
    Ok(Accepted::User(conn, user))
}

/// The VMess request after the handshake.
async fn accept_vmess(server: &VlessServer, mut tls: TlsRecordStream, peer: SocketAddr) -> Result<Accepted> {
    let req = super::vmess::read_request(&mut tls, &server.users, &server.vmess_ids).await?;
    tls.set_bulk();
    let user = req.user.clone();
    let sess = |network| Session { network, source: Some(peer), target: req.target.clone(), inbound_tag: server.tag.clone(), sniffed: None };
    let conn = if req.command == super::vmess::CMD_UDP {
        tracing::debug!("vmess {peer}: {} -> udp {}", user.spec.key, req.target);
        // UDP counts with its chunk framing (as Trojan's UDP does).
        UserConn::Udp(Box::new(super::vmess::VmessUdp::new(Counted::new(tls, user.clone()), &req)), sess(Network::Udp))
    } else {
        tracing::debug!("vmess {peer}: {} -> {}", user.spec.key, req.target);
        // TCP counts the payload, as VLESS does.
        let stream: BoxStream = Box::new(Counted::new(super::vmess::VmessStream::new(tls, &req), user.clone()));
        UserConn::Tcp(stream, sess(Network::Tcp))
    };
    Ok(Accepted::User(conn, user))
}

/// The Trojan request after the handshake; Trojan has no response header.
async fn accept_trojan(server: &VlessServer, mut tls: TlsRecordStream, peer: SocketAddr) -> Result<Accepted> {
    let req = super::trojan::read_request(&mut tls, &server.users).await?;
    let user = req.user;
    tls.set_bulk();
    let stream: BoxStream = Box::new(Counted::new(tls, user.clone()));
    let conn = if req.command == super::trojan::CMD_CONNECT {
        tracing::debug!("trojan {peer}: {} -> {}", user.spec.key, req.target);
        let sess = Session { network: Network::Tcp, source: Some(peer), target: req.target, inbound_tag: server.tag.clone(), sniffed: None };
        UserConn::Tcp(stream, sess)
    } else {
        tracing::debug!("trojan {peer}: {} -> udp", user.spec.key);
        UserConn::TrojanUdp(stream)
    };
    Ok(Accepted::User(conn, user))
}

/// A parsed VLESS request header.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    user: usize,
    vision: bool,
    command: u8,
    target: TargetAddr,
}

/// Reads `version | uuid | addons | command | port | atyp | address`, exactly.
async fn read_request<S: AsyncRead + Unpin>(s: &mut S, users: &[Arc<Entry>]) -> Result<Request> {
    let mut head = [0u8; 18];
    s.read_exact(&mut head).await?;
    if head[0] != 0 {
        return Err(Error::protocol(format!("vless: version {}", head[0])));
    }
    // Compare with every user without stopping early.
    let mut found = None;
    for (i, u) in users.iter().enumerate() {
        if ct_eq(&head[1..17], &u.uuid) {
            found = Some(i);
        }
    }
    let user = found.ok_or_else(|| Error::protocol("vless: unknown user"))?;
    let mut addons = vec![0u8; usize::from(head[17])];
    s.read_exact(&mut addons).await?;
    let vision = match addon_flow(&addons)?.as_deref() {
        None | Some("") => false,
        Some(FLOW_VISION) | Some("xtls-rprx-vision-udp443") => true,
        Some(other) => return Err(Error::Unsupported(format!("vless flow {other}"))),
    };
    let command = s.read_u8().await?;
    if command != CMD_TCP && command != CMD_UDP {
        // Mux.Cool (3) carries no address; its frames follow right away.
        return Ok(Request {
            user,
            vision,
            command,
            target: TargetAddr::new(Address::Ip(Ipv4Addr::UNSPECIFIED.into()), 0),
        });
    }
    let port = s.read_u16().await?;
    let addr = match s.read_u8().await? {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Address::Ip(Ipv4Addr::from(b).into())
        }
        2 => {
            let len = usize::from(s.read_u8().await?);
            let mut b = vec![0u8; len];
            s.read_exact(&mut b).await?;
            let name = std::str::from_utf8(&b)
                .map_err(|_| Error::protocol("vless: domain is not UTF-8"))?;
            Address::Domain(
                normalize_domain(name).map_err(|_| Error::protocol("vless: invalid domain"))?,
            )
        }
        3 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            Address::Ip(Ipv6Addr::from(b).into())
        }
        t => return Err(Error::protocol(format!("vless: address type {t}"))),
    };
    Ok(Request {
        user,
        vision,
        command,
        target: TargetAddr::new(addr, port),
    })
}

/// The `flow` field (1) of the protobuf request addons.
fn addon_flow(mut b: &[u8]) -> Result<Option<String>> {
    let bad = || Error::protocol("vless: malformed addons");
    let mut flow = None;
    while !b.is_empty() {
        let key = varint(&mut b).ok_or_else(bad)?;
        match key & 7 {
            0 => {
                varint(&mut b).ok_or_else(bad)?;
            }
            1 | 5 => {
                let n = if key & 7 == 1 { 8 } else { 4 };
                b = b.get(n..).ok_or_else(bad)?;
            }
            2 => {
                let n = usize::try_from(varint(&mut b).ok_or_else(bad)?).map_err(|_| bad())?;
                if n > b.len() {
                    return Err(bad());
                }
                let (value, rest) = b.split_at(n);
                if key >> 3 == 1 {
                    flow = Some(String::from_utf8(value.to_vec()).map_err(|_| bad())?);
                }
                b = rest;
            }
            _ => return Err(bad()),
        }
    }
    Ok(flow)
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Sends the VLESS response header in front of the first downlink bytes.
struct ResponseFirst<S> {
    inner: S,
    header_queued: bool,
    out: PendingOut,
}

impl<S> ResponseFirst<S> {
    fn new(inner: S) -> Self {
        ResponseFirst {
            inner,
            header_queued: false,
            out: PendingOut::default(),
        }
    }

    fn queue_header(&mut self) {
        if !self.header_queued {
            self.header_queued = true;
            self.out.extend(&[0, 0]);
        }
    }
}

impl<S: RawSwitch> RawSwitch for ResponseFirst<S> {
    fn switch_to_raw_read(&mut self) -> io::Result<Vec<u8>> {
        self.inner.switch_to_raw_read()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ResponseFirst<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ResponseFirst<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.header_queued {
            this.queue_header();
            this.out.extend(data);
            if let Poll::Ready(Err(e)) = this.out.poll_drain(&mut this.inner, cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(data.len()));
        }
        ready!(this.out.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.out.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.queue_header();
        ready!(this.out.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::vless::encode_request_with_flow;

    fn users() -> Vec<Arc<Entry>> {
        let r = UserRegistry::new();
        let spec = |key: &str, id: &str, flow: &str| UserSpec { key: key.into(), id: id.into(), flow: flow.into(), max_ips: None, trojan: None, ss: None, vmess: None };
        r.replace(&[
            spec("a", "01010101-0101-0101-0101-010101010101", ""),
            spec("b", "02020202-0202-0202-0202-020202020202", FLOW_VISION),
        ])
        .unwrap();
        r.snapshot().to_vec()
    }

    #[tokio::test]
    async fn reads_what_the_client_writes() {
        let target: TargetAddr = "Example.COM:443".parse().unwrap();
        let wire = encode_request_with_flow(&[2; 16], CMD_TCP, &target, Some(FLOW_VISION)).unwrap();
        let req = read_request(&mut &wire[..], &users()).await.unwrap();
        assert_eq!(
            req,
            Request {
                user: 1,
                vision: true,
                command: CMD_TCP,
                target: "example.com:443".parse().unwrap()
            }
        );
        let ip: TargetAddr = "[2001:db8::1]:53".parse().unwrap();
        let wire = encode_request_with_flow(&[1; 16], CMD_UDP, &ip, None).unwrap();
        let req = read_request(&mut &wire[..], &users()).await.unwrap();
        assert_eq!(
            (req.user, req.vision, req.command, req.target),
            (0, false, CMD_UDP, ip)
        );
    }

    #[tokio::test]
    async fn refuses_unknown_users_and_bad_headers() {
        let target: TargetAddr = "1.2.3.4:80".parse().unwrap();
        let wire = encode_request_with_flow(&[9; 16], CMD_TCP, &target, None).unwrap();
        assert!(read_request(&mut &wire[..], &users()).await.is_err());
        let mut wire = encode_request_with_flow(&[1; 16], CMD_TCP, &target, None).unwrap();
        wire[0] = 1;
        assert!(read_request(&mut &wire[..], &users()).await.is_err());
        // Truncated: ends inside the address.
        let wire = encode_request_with_flow(&[1; 16], CMD_TCP, &target, None).unwrap();
        assert!(
            read_request(&mut &wire[..wire.len() - 2], &users())
                .await
                .is_err()
        );
    }

    #[test]
    fn addons_parsing() {
        assert_eq!(addon_flow(&[]).unwrap(), None);
        let mut a = vec![0x0a, FLOW_VISION.len() as u8];
        a.extend_from_slice(FLOW_VISION.as_bytes());
        a.extend_from_slice(&[0x12, 2, 7, 7]); // seed (field 2), skipped
        assert_eq!(addon_flow(&a).unwrap().as_deref(), Some(FLOW_VISION));
        assert!(addon_flow(&[0x0a, 5, b'x']).is_err());
        assert!(addon_flow(&[0x0b]).is_err());
    }
}
