//! UDP through a chain (SPEC §11.19, E2): Shadowsocks and hysteria2 as server B
//! over the UDP flow of server A (Shadowsocks, hysteria2, or a stand-in), with
//! no socket of this device ever meeting B. The servers are loopback ones written
//! for tests (`common`, `hy2_server`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/hy2_server.rs"]
mod hy2_server;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hy2_server::{hy2_server, Hy2Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use unbihex_engine::config::{Hysteria2Config, Secret};
use unbihex_engine::dns::Resolver;
use unbihex_engine::net::SocketFactory;
use unbihex_engine::outbound::hysteria2::Hysteria2Outbound;
use unbihex_engine::outbound::shadowsocks::Method;
use unbihex_engine::outbound::{
    build_outbound, build_outbound_with, BoxStream, Outbound, OutboundContext, PacketStream,
    ServerEndpoint,
};
use unbihex_engine::session::{Network, Session};
use unbihex_engine::{Config, Error, Result};

const AUTH: &str = "synthetic-user:synthetic-password";
const TIMEOUT: Duration = Duration::from_secs(20);

fn hy2_cfg(tag: &str, x: &Hy2Server, detour: Option<&str>) -> Hysteria2Config {
    Hysteria2Config {
        tag: tag.into(),
        detour: detour.map(Into::into),
        server: "127.0.0.1".into(),
        port: x.addr.port(),
        password: Secret(AUTH.into()),
        sni: Some("hy2.test".into()),
        pinned_sha256: Vec::new(),
        salamander_password: None,
    }
}

/// A hysteria2 server reached directly: the A of a chain.
fn hy2_a(x: &Hy2Server) -> Arc<dyn Outbound> {
    let server = ServerEndpoint {
        host: "127.0.0.1".into(),
        port: x.addr.port(),
        addrs: vec![x.addr],
        via: None,
    };
    Arc::new(
        Hysteria2Outbound::with_extra_roots(
            &hy2_cfg("a", x, None),
            server,
            Arc::default(),
            vec![x.cert.clone()],
        )
        .unwrap(),
    )
}

/// A shadowsocks server reached directly, built from a config: the A of a chain.
async fn ss_a(addr: SocketAddr) -> Arc<dyn Outbound> {
    ss_outbound("a", addr, None, Arc::default(), &Default::default()).await
}

async fn ss_outbound(
    tag: &str,
    addr: SocketAddr,
    detour: Option<&str>,
    sockets: Arc<SocketFactory>,
    built: &std::collections::HashMap<String, Arc<dyn Outbound>>,
) -> Arc<dyn Outbound> {
    let cfg = Config::from_json(
        &serde_json::json!({"outbounds":[{
            "type":"shadowsocks","tag":tag,"server":"127.0.0.1","port":addr.port(),
            "method":"chacha20-ietf-poly1305","password":"pw","detour":detour
        }, {
            // What the detour names; the test hands in the built one.
            "type":"shadowsocks","tag":if tag == "a" { "unused" } else { "a" },
            "server":"127.0.0.1","port":1,
            "method":"chacha20-ietf-poly1305","password":"pw"
        }]})
        .to_string(),
    )
    .unwrap();
    let resolver = Arc::new(Resolver::System);
    let ctx = OutboundContext {
        sockets,
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    build_outbound_with(&cfg.outbounds[0], &ctx, built)
        .await
        .unwrap()
}

/// Sockets that count how many were made.
fn counting() -> (Arc<SocketFactory>, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let f = SocketFactory::new(
        None,
        Some(Arc::new(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            true
        })),
    );
    (Arc::new(f), n)
}

fn sess(target: SocketAddr, network: Network) -> Session {
    Session {
        network,
        source: None,
        target: target.into(),
        inbound_tag: "t".into(),
        sniffed: None,
    }
}

async fn udp_echo_through(b: &Arc<dyn Outbound>, echo: SocketAddr, sizes: &[usize]) {
    let flow = b.connect_udp(&sess(echo, Network::Udp)).await.unwrap();
    for (n, &size) in sizes.iter().enumerate() {
        let payload = vec![n as u8 + 1; size];
        flow.send(&payload).await.unwrap();
        let mut back = vec![0; 65_535];
        let len = tokio::time::timeout(TIMEOUT, flow.recv(&mut back))
            .await
            .unwrap_or_else(|_| panic!("UDP timeout at {size} bytes"))
            .unwrap();
        assert_eq!(&back[..len], &payload[..], "size {size}");
    }
}

async fn tcp_echo_through(b: &Arc<dyn Outbound>, echo: SocketAddr) {
    let mut s: BoxStream = tokio::time::timeout(TIMEOUT, b.connect_tcp(&sess(echo, Network::Tcp)))
        .await
        .unwrap()
        .unwrap();
    let data: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
    s.write_all(&data).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0u8; data.len()];
    tokio::time::timeout(TIMEOUT, s.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert!(back == data);
}

fn hy2_b(x: &Hy2Server, a: Arc<dyn Outbound>, sockets: Arc<SocketFactory>) -> Arc<dyn Outbound> {
    let server = ServerEndpoint::chained("127.0.0.1", x.addr.port(), a).unwrap();
    Arc::new(
        Hysteria2Outbound::with_extra_roots(
            &hy2_cfg("b", x, Some("a")),
            server,
            sockets,
            vec![x.cert.clone()],
        )
        .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_b_through_shadowsocks_a() {
    common::init_tracing();
    let a_srv = common::ss_server(Method::Chacha20Poly1305, "pw").await;
    let b_srv = common::ss_server(Method::Chacha20Poly1305, "pw").await;
    let echo = common::udp_echo().await;
    let tcp = common::tcp_echo().await;
    let a = ss_a(a_srv).await;
    let (sockets, direct_to_b) = counting();
    let built = [("a".to_string(), a)].into_iter().collect();
    let b = ss_outbound("b", b_srv, Some("a"), sockets, &built).await;
    udp_echo_through(&b, echo, &[1, 32, 512, 1300]).await;
    tcp_echo_through(&b, tcp).await;
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0, "a socket of B's own");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shadowsocks_b_through_hysteria2_a() {
    common::init_tracing();
    let a_srv = hy2_server().await;
    let b_srv = common::ss_server(Method::Chacha20Poly1305, "pw").await;
    let echo = common::udp_echo().await;
    let (sockets, direct_to_b) = counting();
    let built = [("a".to_string(), hy2_a(&a_srv))].into_iter().collect();
    let b = ss_outbound("b", b_srv, Some("a"), sockets, &built).await;
    udp_echo_through(&b, echo, &[1, 32, 512, 1300]).await;
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hysteria2_b_through_shadowsocks_a() {
    common::init_tracing();
    let b_srv = hy2_server().await;
    let a_srv = common::ss_server(Method::Chacha20Poly1305, "pw").await;
    let echo = common::udp_echo().await;
    let tcp = common::tcp_echo().await;
    let (sockets, direct_to_b) = counting();
    let b = hy2_b(&b_srv, ss_a(a_srv).await, sockets);
    // The B of a chain: TCP and UDP datagrams (fragmented ones too) in one QUIC.
    tokio::time::timeout(Duration::from_secs(60), async {
        tcp_echo_through(&b, tcp).await;
        udp_echo_through(&b, echo, &[1, 32, 1200, 4096]).await;
    })
    .await
    .unwrap();
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hysteria2_b_through_hysteria2_a() {
    common::init_tracing();
    let (a_srv, b_srv) = (hy2_server().await, hy2_server().await);
    let echo = common::udp_echo().await;
    let tcp = common::tcp_echo().await;
    let (sockets, direct_to_b) = counting();
    let b = hy2_b(&b_srv, hy2_a(&a_srv), sockets);
    tokio::time::timeout(Duration::from_secs(60), async {
        tcp_echo_through(&b, tcp).await;
        udp_echo_through(&b, echo, &[1, 32, 1200, 3000]).await;
    })
    .await
    .unwrap();
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
}

/// A hop that is a UDP socket to whatever it is asked for, which can be killed.
struct MockA {
    udp: bool,
    max_payload: Option<usize>,
    killed: Arc<AtomicBool>,
    kill: Arc<Notify>,
    opened: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

struct MockFlow {
    sock: UdpSocket,
    peer: SocketAddr,
    killed: Arc<AtomicBool>,
    kill: Arc<Notify>,
    max_payload: Option<usize>,
    dropped: Arc<AtomicUsize>,
}

impl Drop for MockFlow {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl PacketStream for MockFlow {
    async fn send(&self, p: &[u8]) -> Result<()> {
        if self.killed.load(Ordering::SeqCst) {
            return Err(Error::protocol("mock A: dead"));
        }
        self.sock.send_to(p, self.peer).await?;
        Ok(())
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let notified = self.kill.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.killed.load(Ordering::SeqCst) {
            return Err(Error::protocol("mock A: dead"));
        }
        tokio::select! {
            r = self.sock.recv_from(buf) => Ok(r?.0),
            _ = notified => Err(Error::protocol("mock A: dead")),
        }
    }
    fn max_payload(&self) -> Option<usize> {
        self.max_payload
    }
}

#[async_trait::async_trait]
impl Outbound for MockA {
    fn tag(&self) -> &str {
        "a"
    }
    async fn connect_tcp(&self, _: &Session) -> Result<BoxStream> {
        Err(Error::protocol("mock A: no tcp"))
    }
    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>> {
        if self.killed.load(Ordering::SeqCst) {
            return Err(Error::protocol("mock A: dead"));
        }
        let to: SocketAddr = sess.target.to_string().parse().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(MockFlow {
            sock,
            peer: to,
            killed: self.killed.clone(),
            kill: self.kill.clone(),
            max_payload: self.max_payload,
            dropped: self.dropped.clone(),
        }))
    }
    fn udp_capable(&self) -> bool {
        self.udp
    }
}

fn mock_a(udp: bool, max_payload: Option<usize>) -> Arc<MockA> {
    Arc::new(MockA {
        udp,
        max_payload,
        killed: Arc::default(),
        kill: Arc::default(),
        opened: Arc::default(),
        dropped: Arc::default(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_death_of_a_closes_quic_and_the_next_flow_dials_again() {
    common::init_tracing();
    let b_srv = hy2_server().await;
    let tcp = common::tcp_echo().await;
    let a = mock_a(true, None);
    let (sockets, direct_to_b) = counting();
    let b = hy2_b(&b_srv, a.clone(), sockets);
    tcp_echo_through(&b, tcp).await;
    assert_eq!(a.opened.load(Ordering::SeqCst), 1);

    // A dies: the QUIC connection and both pumps go, the flow is dropped.
    a.killed.store(true, Ordering::SeqCst);
    a.kill.notify_waiters();
    tokio::time::timeout(TIMEOUT, async {
        while a.dropped.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the flow of A was not released");
    // While A is dead, a new flow is an error of the hop, never a direct dial.
    let e = b
        .connect_tcp(&sess(tcp, Network::Tcp))
        .await
        .err()
        .expect("a dead A must fail");
    assert!(e.to_string().contains("mock A"), "{e}");

    // A is back (after the failed dial's backoff): B dials again through it.
    a.killed.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    tcp_echo_through(&b, tcp).await;
    assert_eq!(a.opened.load(Ordering::SeqCst), 2);
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
    drop(b);
    tokio::time::timeout(TIMEOUT, async {
        while a.dropped.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a flow of A outlived B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hop_that_cannot_carry_quic_is_an_error_of_the_hop() {
    common::init_tracing();
    let b_srv = hy2_server().await;
    let tcp = common::tcp_echo().await;
    let (sockets, direct_to_b) = counting();
    let b = hy2_b(&b_srv, mock_a(true, Some(1100)), sockets);
    let e = b
        .connect_tcp(&sess(tcp, Network::Tcp))
        .await
        .err()
        .expect("no QUIC over 1100 bytes")
        .to_string();
    assert!(e.contains("max 1100 < 1200"), "{e}");
    assert!(e.contains('a'), "{e}");
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hop_without_udp_is_an_error_and_never_a_socket() {
    common::init_tracing();
    let tcp = common::tcp_echo().await;
    let udp = common::udp_echo().await;
    // hysteria2 as B: refused while building.
    let (sockets, direct_to_b) = counting();
    let cfg = Config::from_json(
        &serde_json::json!({"outbounds":[{
            "type":"hysteria2","tag":"b","server":"127.0.0.1","port":4433,
            "password":"pw","detour":"a"
        }, {
            "type":"shadowsocks","tag":"a","server":"127.0.0.1","port":1,
            "method":"chacha20-ietf-poly1305","password":"pw"
        }]})
        .to_string(),
    )
    .unwrap();
    let resolver = Arc::new(Resolver::System);
    let ctx = OutboundContext {
        sockets: sockets.clone(),
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    let built = [("a".to_string(), mock_a(false, None) as Arc<dyn Outbound>)]
        .into_iter()
        .collect();
    let e = build_outbound_with(&cfg.outbounds[0], &ctx, &built)
        .await
        .err()
        .expect("QUIC over a hop without UDP")
        .to_string();
    assert!(e.contains("detour target a cannot carry UDP"), "{e}");
    // Shadowsocks as B: UDP is an error of the flow, nothing else.
    let built = [("a".to_string(), mock_a(false, None) as Arc<dyn Outbound>)]
        .into_iter()
        .collect();
    let b_srv = common::ss_server(Method::Chacha20Poly1305, "pw").await;
    let b = ss_outbound("b", b_srv, Some("a"), sockets, &built).await;
    let e = b
        .connect_udp(&sess(udp, Network::Udp))
        .await
        .err()
        .expect("no UDP through a hop without it")
        .to_string();
    assert!(e.contains("cannot carry UDP"), "{e}");
    let _ = tcp;
    assert_eq!(direct_to_b.load(Ordering::SeqCst), 0);
    // And a direct (not chained) build still works as before.
    let direct = Config::from_json(
        &serde_json::json!({"outbounds":[{"type":"socks","tag":"s","server":"127.0.0.1","port":1}]})
            .to_string(),
    )
    .unwrap();
    let ctx = OutboundContext {
        sockets: Arc::default(),
        resolver: Arc::new(Resolver::System),
        server_resolver: Arc::new(Resolver::System),
        fakeip: None,
    };
    assert!(!build_outbound(&direct.outbounds[0], &ctx)
        .await
        .unwrap()
        .udp_capable());
}
