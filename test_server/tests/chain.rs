//! Server chains (`detour`, SPEC §11.19) over real VLESS servers on loopback: the client
//! reaches server B through server A, B through a group, B through C through A, and a
//! failed hop is never answered by a direct connection to the next one.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
// The loopback hysteria2 server of the engine tests.
#[path = "../../unbihex-engine/tests/common/hy2_server.rs"]
mod hy2_server;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use unbihex_engine::address::TargetAddr;
use unbihex_engine::dns::Resolver;
use unbihex_engine::outbound::{build_outbounds, Outbound, OutboundContext};
use unbihex_engine::session::{Network, Session};
use unbihex_engine::{Config, Error, Instance, PlatformHooks};

const UA: &str = "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6";
const UB: &str = "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9";
const UC: &str = "11111111-2222-4333-8444-555555555555";

/// A VLESS server (TLS, one user) that dials whatever it is asked for.
struct Node {
    _instance: Instance,
    port: u16,
}

async fn node(user: &str, cert: &(std::path::PathBuf, std::path::PathBuf)) -> Node {
    init_tracing();
    let (cert_file, key_file) = cert.clone();
    let (instance, port) = start_on_free_port(|port| {
        let json = json!({
            "inbounds": [{
                "type": "vless", "tag": "vless-in", "listen": format!("127.0.0.1:{port}"),
                "users": [{"id": user, "email": "u@test"}],
                "tls": {"certificate_file": cert_file, "key_file": key_file}
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        });
        Config::from_json(&json.to_string()).unwrap()
    })
    .await;
    Node {
        _instance: instance,
        port,
    }
}

fn cert() -> (std::path::PathBuf, std::path::PathBuf) {
    let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
    let dir = std::env::temp_dir().join(format!("test-server-chain-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, k) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&c, ck.cert.pem()).unwrap();
    std::fs::write(&k, ck.signing_key.serialize_pem()).unwrap();
    (c, k)
}

/// A TCP relay to `to` that counts the connections it accepts: what a server sees of
/// the ones that dial it.
async fn counted(to: u16) -> (u16, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let n = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            n.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut up) = tokio::net::TcpStream::connect(("127.0.0.1", to)).await {
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                }
            });
        }
    });
    (port, seen)
}

/// The VLESS client config of a server: TLS to `vless.test`, whatever the certificate.
fn server(tag: &str, port: u16, user: &str, detour: Option<&str>) -> Value {
    json!({
        "type": "vless", "tag": tag, "server": "127.0.0.1", "port": port, "uuid": user,
        "tls": {"enabled": true, "sni": "vless.test", "allow_insecure": true},
        "detour": detour
    })
}

async fn build(outbounds: Vec<Value>, last: &str) -> Vec<Arc<dyn Outbound>> {
    let cfg =
        Config::from_json(&json!({"outbounds": outbounds, "route": {"final": last}}).to_string())
            .unwrap();
    let resolver = Arc::new(Resolver::System);
    let ctx = OutboundContext {
        sockets: Arc::default(),
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    build_outbounds(&cfg.outbounds, &ctx).await.unwrap()
}

fn pick(all: &[Arc<dyn Outbound>], tag: &str) -> Arc<dyn Outbound> {
    all.iter().find(|o| o.tag() == tag).unwrap().clone()
}

fn session(network: Network, target: std::net::SocketAddr) -> Session {
    Session {
        network,
        source: None,
        target: TargetAddr::from(target),
        inbound_tag: "t".into(),
        sniffed: None,
    }
}

/// `size` bytes through `ob` to the echo server come back intact.
async fn echo_through(ob: &Arc<dyn Outbound>, echo: std::net::SocketAddr, size: usize) {
    let s = ob.connect_tcp(&session(Network::Tcp, echo)).await.unwrap();
    let (mut r, mut w) = tokio::io::split(s);
    let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
    let sent = data.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut got = vec![0u8; size];
    tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut got))
        .await
        .expect("echo timed out")
        .unwrap();
    assert!(got == data, "echoed bytes differ");
    drop(writer.await.unwrap());
}

/// What a stream that goes nowhere does: no byte comes back.
async fn dead_end(ob: &Arc<dyn Outbound>, echo: std::net::SocketAddr) {
    let Ok(mut s) = ob.connect_tcp(&session(Network::Tcp, echo)).await else {
        return;
    };
    let _ = s.write_all(b"hello?").await;
    let _ = s.flush().await;
    let mut buf = [0u8; 6];
    let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("no answer at all");
    assert!(matches!(r, Ok(0) | Err(_)), "something answered: {r:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_hops_reach_the_echo_through_a() {
    let cert = cert();
    let (a, b) = (node(UA, &cert).await, node(UB, &cert).await);
    // A dials B (through the counter), the client never does.
    let (b_port, b_seen) = counted(b.port).await;
    let all = build(
        vec![
            server("a", a.port, UA, None),
            server("b", b_port, UB, Some("a")),
        ],
        "b",
    )
    .await;
    let echo = tcp_echo().await;
    echo_through(&pick(&all, "b"), echo, 300_000).await;
    assert_eq!(b_seen.load(Ordering::SeqCst), 1, "B was reached once, by A");
    // B's server_ips: A alone is dialed by this device.
    assert!(pick(&all, "b").server().unwrap().addrs.is_empty());
    assert_eq!(pick(&all, "a").server().unwrap().addrs.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_hops_reach_the_echo() {
    let cert = cert();
    let (a, b, c) = (
        node(UA, &cert).await,
        node(UB, &cert).await,
        node(UC, &cert).await,
    );
    let (b_port, b_seen) = counted(b.port).await;
    let (c_port, c_seen) = counted(c.port).await;
    let all = build(
        vec![
            server("c", c_port, UC, Some("b")),
            server("b", b_port, UB, Some("a")),
            server("a", a.port, UA, None),
        ],
        "c",
    )
    .await;
    let echo = tcp_echo().await;
    echo_through(&pick(&all, "c"), echo, 100_000).await;
    // B is dialed by A, C by B: the client's own sockets went to A only.
    assert_eq!(b_seen.load(Ordering::SeqCst), 1);
    assert_eq!(c_seen.load(Ordering::SeqCst), 1);
    // A fourth server is refused when the config is checked.
    let four: Vec<Value> = vec![
        server("a", 1, UA, None),
        server("b", 2, UB, Some("a")),
        server("c", 3, UC, Some("b")),
        server("d", 4, UC, Some("c")),
    ];
    let e = Config::from_json(&json!({"outbounds": four}).to_string()).unwrap_err();
    assert!(e.to_string().contains("chain longer than 3"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_of_servers_behind_one_a_survives_a_dead_member() {
    let cert = cert();
    let (a, b2) = (node(UA, &cert).await, node(UB, &cert).await);
    let dead = free_port();
    let all = build(
        vec![
            server("a", a.port, UA, None),
            server("b1", dead, UB, Some("a")),
            server("b2", b2.port, UB, Some("a")),
            json!({"type": "balancer", "tag": "g", "outbounds": ["b1", "b2"],
                   "probe_interval_secs": 3600}),
        ],
        "g",
    )
    .await;
    let echo = tcp_echo().await;
    // The first member is down: the group moves on to the second, through the same A.
    echo_through(&pick(&all, "g"), echo, 50_000).await;
    echo_through(&pick(&all, "g"), echo, 50_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_behind_a_group_uses_a_member_of_it() {
    let cert = cert();
    let (a2, b) = (node(UA, &cert).await, node(UB, &cert).await);
    // The first A is down: the group, which is B's way out, moves on to the second.
    let dead = free_port();
    let (b_port, b_seen) = counted(b.port).await;
    let all = build(
        vec![
            server("a1", dead, UA, None),
            server("a2", a2.port, UA, None),
            json!({"type": "balancer", "tag": "ga", "outbounds": ["a1", "a2"],
                   "probe_interval_secs": 3600}),
            server("b", b_port, UB, Some("ga")),
        ],
        "b",
    )
    .await;
    let echo = tcp_echo().await;
    echo_through(&pick(&all, "b"), echo, 50_000).await;
    assert_eq!(b_seen.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_down_means_no_connection_to_b_at_all() {
    let cert = cert();
    let b = node(UB, &cert).await;
    let (b_port, b_seen) = counted(b.port).await;
    // A: nothing listens there.
    let all = build(
        vec![
            server("a", free_port(), UA, None),
            server("b", b_port, UB, Some("a")),
        ],
        "b",
    )
    .await;
    let echo = tcp_echo().await;
    let e = pick(&all, "b")
        .connect_tcp(&session(Network::Tcp, echo))
        .await
        .err()
        .expect("A is down");
    assert!(
        matches!(&e, Error::Chain { hop, .. } if hop == "a"),
        "the first server is named: {e}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        b_seen.load(Ordering::SeqCst),
        0,
        "B was never dialed, by anyone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_tls_check_at_a_is_a_hop_a_error() {
    let cert = cert();
    let (a, b) = (node(UA, &cert).await, node(UB, &cert).await);
    let (b_port, b_seen) = counted(b.port).await;
    // A's certificate is self-signed and A is not told to accept it.
    let mut strict = server("a", a.port, UA, None);
    strict["tls"] = json!({"enabled": true, "sni": "vless.test"});
    let all = build(vec![strict, server("b", b_port, UB, Some("a"))], "b").await;
    let echo = tcp_echo().await;
    let e = pick(&all, "b")
        .connect_tcp(&session(Network::Tcp, echo))
        .await
        .err()
        .expect("A's certificate is refused");
    assert!(
        matches!(&e, Error::Chain { hop, source } if hop == "a" && matches!(**source, Error::Tls(_))),
        "{e}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b_seen.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b_down_is_an_error_of_b_not_of_a() {
    let cert = cert();
    let a = node(UA, &cert).await;
    // A is up and tries B's port, where nothing listens: it closes the stream, and B's own
    // handshake is what fails.
    let all = build(
        vec![
            server("a", a.port, UA, None),
            server("b", free_port(), UB, Some("a")),
        ],
        "b",
    )
    .await;
    let echo = tcp_echo().await;
    let e = pick(&all, "b")
        .connect_tcp(&session(Network::Tcp, echo))
        .await
        .err()
        .expect("B is down");
    assert!(
        !matches!(e, Error::Chain { .. }),
        "A was fine, but the error names a hop: {e}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_credentials_of_a_and_of_b_end_differently() {
    let cert = cert();
    let (a, b) = (node(UA, &cert).await, node(UB, &cert).await);
    let echo = tcp_echo().await;

    // A refuses the client: A dials nothing, so B is never reached.
    let (b_port, b_seen) = counted(b.port).await;
    let all = build(
        vec![
            server("a", a.port, UC, None),
            server("b", b_port, UB, Some("a")),
        ],
        "b",
    )
    .await;
    dead_end(&pick(&all, "b"), echo).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        b_seen.load(Ordering::SeqCst),
        0,
        "A refused, nobody dialed B"
    );

    // B refuses the client: A did its part and B was reached.
    let (b_port, b_seen) = counted(b.port).await;
    let all = build(
        vec![
            server("a", a.port, UA, None),
            server("b", b_port, UC, Some("a")),
        ],
        "b",
    )
    .await;
    dead_end(&pick(&all, "b"), echo).await;
    assert_eq!(
        b_seen.load(Ordering::SeqCst),
        1,
        "A relayed to B, and B refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_goes_through_the_chain() {
    let cert = cert();
    let (a, b) = (node(UA, &cert).await, node(UB, &cert).await);
    let all = build(
        vec![
            server("a", a.port, UA, None),
            server("b", b.port, UB, Some("a")),
        ],
        "b",
    )
    .await;
    let udp = udp_echo().await;
    let ps = pick(&all, "b")
        .connect_udp(&session(Network::Udp, udp))
        .await
        .unwrap();
    for msg in [&b"first"[..], b"second datagram"] {
        ps.send(msg).await.unwrap();
        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(5), ps.recv(&mut buf))
            .await
            .expect("no reply")
            .unwrap();
        assert_eq!(&buf[..n], msg);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hot_reload_moves_b_to_another_a() {
    let cert = cert();
    let (a1, a2, b) = (
        node(UA, &cert).await,
        node(UA, &cert).await,
        node(UB, &cert).await,
    );
    let (a1_port, a1_seen) = counted(a1.port).await;
    let (a2_port, a2_seen) = counted(a2.port).await;
    let config = |detour: &str| {
        let json = json!({
            "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1:0"}],
            "outbounds": [
                server("a1", a1_port, UA, None),
                server("a2", a2_port, UA, None),
                server("b", b.port, UB, Some(detour)),
            ],
            "route": {"final": "b"}
        });
        Config::from_json(&json.to_string())
    };
    let inst = Instance::start(config("a1").unwrap(), PlatformHooks::default())
        .await
        .unwrap();
    // Only the first hops are kept off the TUN (B has no address of its own to route).
    assert_eq!(
        inst.server_ips(),
        ["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    let echo = tcp_echo().await;
    echo_through(&inst.outbound("b").unwrap(), echo, 10_000).await;
    assert_eq!(
        (
            a1_seen.load(Ordering::SeqCst),
            a2_seen.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    inst.reload(config("a2").unwrap()).await.unwrap();
    echo_through(&inst.outbound("b").unwrap(), echo, 10_000).await;
    assert_eq!(
        (
            a1_seen.load(Ordering::SeqCst),
            a2_seen.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    // A chain that is broken never gets as far as a reload: the config is refused.
    let e = config("nowhere").unwrap_err();
    assert!(e.to_string().contains("detour"), "{e}");
    echo_through(&inst.outbound("b").unwrap(), echo, 10_000).await;
    assert_eq!(
        (
            a1_seen.load(Ordering::SeqCst),
            a2_seen.load(Ordering::SeqCst)
        ),
        (1, 2)
    );
    inst.shutdown().await;
}

/// A shadowsocks server for UDP only: one upstream socket per client and target,
/// so a flow keeps its source port, which QUIC needs.
async fn ss_udp_server(
    method: unbihex_engine::outbound::shadowsocks::Method,
    password: &str,
) -> std::net::SocketAddr {
    use unbihex_engine::address::{parse_socks_addr, write_socks_addr};
    use unbihex_engine::outbound::shadowsocks::{evp_bytes_to_key, open_udp, seal_udp};
    let key = Arc::new(evp_bytes_to_key(password.as_bytes(), method.key_len()));
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut flows = std::collections::HashMap::new();
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Ok(range) = open_udp(method, &key, &mut buf[..n]) else {
                continue;
            };
            let plain = buf[range].to_vec();
            let Ok((target, used)) = parse_socks_addr(&plain) else {
                continue;
            };
            let to: std::net::SocketAddr = target.to_string().parse().unwrap();
            let up = match flows.get(&(peer, to)) {
                Some(u) => Arc::clone(u),
                None => {
                    let u = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    u.connect(to).await.unwrap();
                    flows.insert((peer, to), u.clone());
                    let (u2, sock, key) = (u.clone(), sock.clone(), key.clone());
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65_535];
                        while let Ok(m) = u2.recv(&mut rbuf).await {
                            let mut reply = Vec::new();
                            write_socks_addr(&target, &mut reply).unwrap();
                            reply.extend_from_slice(&rbuf[..m]);
                            let _ = sock.send_to(&seal_udp(method, &key, &reply), peer).await;
                        }
                    });
                    u
                }
            };
            let _ = up.send(&plain[used..]).await;
        }
    });
    addr
}

/// B behind a VLESS server A, over its UDP flow (xudp over the TLS stream): the
/// datagrams of a shadowsocks server and the QUIC packets of a hysteria2 one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_and_hysteria2_b_behind_a_vless_a() {
    use unbihex_engine::config::{Hysteria2Config, Secret};
    use unbihex_engine::net::SocketFactory;
    use unbihex_engine::outbound::hysteria2::Hysteria2Outbound;
    use unbihex_engine::outbound::shadowsocks::Method;
    use unbihex_engine::outbound::{build_outbound_with, ServerEndpoint};

    let cert = cert();
    let a = node(UA, &cert).await;
    let all = build(vec![server("a", a.port, UA, None)], "a").await;
    let a_out = pick(&all, "a");
    let built: std::collections::HashMap<String, Arc<dyn Outbound>> =
        [("a".to_string(), a_out.clone())].into_iter().collect();
    let udp = udp_echo().await;
    let tcp = tcp_echo().await;
    // B's own sockets: none may be made.
    let made = Arc::new(AtomicUsize::new(0));
    let m = made.clone();
    let sockets = Arc::new(SocketFactory::new(
        None,
        Some(Arc::new(move |_| {
            m.fetch_add(1, Ordering::SeqCst);
            true
        })),
    ));
    let echo_udp = |b: Arc<dyn Outbound>, sizes: Vec<usize>| async move {
        let ps = b.connect_udp(&session(Network::Udp, udp)).await.unwrap();
        for size in sizes {
            let msg = vec![size as u8; size];
            ps.send(&msg).await.unwrap();
            let mut buf = vec![0u8; 65_535];
            let n = tokio::time::timeout(Duration::from_secs(20), ps.recv(&mut buf))
                .await
                .expect("no reply")
                .unwrap();
            assert_eq!(&buf[..n], &msg[..], "size {size}");
        }
    };

    // Shadowsocks B.
    let ss = ss_udp_server(Method::Chacha20Poly1305, "pw").await;
    let cfg = Config::from_json(
        &json!({"outbounds": [
            {"type":"shadowsocks","tag":"b","server":"127.0.0.1","port":ss.port(),
             "method":"chacha20-ietf-poly1305","password":"pw","detour":"a"},
            server("a", a.port, UA, None)
        ]})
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
    let b = build_outbound_with(&cfg.outbounds[0], &ctx, &built)
        .await
        .unwrap();
    echo_udp(b.clone(), vec![1, 64, 1300]).await;

    // Hysteria2 B: QUIC inside the flow, TCP streams and datagrams in it.
    let hy = hy2_server::hy2_server().await;
    let server_ep = ServerEndpoint::chained("127.0.0.1", hy.addr.port(), a_out).unwrap();
    let b: Arc<dyn Outbound> = Arc::new(
        Hysteria2Outbound::with_extra_roots(
            &Hysteria2Config {
                tag: "h".into(),
                detour: Some("a".into()),
                server: "127.0.0.1".into(),
                port: hy.addr.port(),
                password: Secret("pw".into()),
                sni: Some("hy2.test".into()),
                pinned_sha256: Vec::new(),
                salamander_password: None,
            },
            server_ep,
            sockets,
            vec![hy.cert.clone()],
        )
        .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(60), async {
        echo_through(&b, tcp, 50_000).await;
        echo_udp(b.clone(), vec![1, 64, 1200, 3000]).await;
    })
    .await
    .unwrap();
    assert_eq!(made.load(Ordering::SeqCst), 0, "B made a socket of its own");
}
