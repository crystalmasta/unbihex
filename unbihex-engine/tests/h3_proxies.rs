//! NaiveProxy and TrustTunnel over HTTP/3 (`quic: true`, SPEC §11.11, §11.17)
//! against a small loopback HTTP/3 CONNECT proxy: Basic credentials, a plain
//! CONNECT (no `:scheme`/`:path`, RFC 9114 §4.4), TCP relayed to the authority,
//! and TrustTunnel's `_udp2` frames relayed to UDP.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use unbihex_engine::address::TargetAddr;
use unbihex_engine::config::{NaiveConfig, Secret, TrustTunnelConfig};
use unbihex_engine::net::SocketFactory;
use unbihex_engine::outbound::naive::NaiveOutbound;
use unbihex_engine::outbound::trusttunnel::TrustTunnelOutbound;
use unbihex_engine::outbound::{Outbound, ServerEndpoint};
use unbihex_engine::session::{Network, Session};

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
/// `_udp2` peers: the client's made-up source address and port of each.
type UdpFlows = std::sync::Mutex<std::collections::HashMap<SocketAddr, ([u8; 16], u16)>>;

const TIMEOUT: Duration = Duration::from_secs(10);

struct H3Proxy {
    addr: SocketAddr,
    /// The server certificate, base64 DER (the outbounds' `certificates`).
    cert: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for H3Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A QUIC endpoint on 127.0.0.1 with a self-signed certificate for `h3.test`,
/// ALPN `h3`; every connection goes to [`serve_conn`].
async fn h3_proxy(user: &str, pass: &str) -> H3Proxy {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ck = rcgen::generate_simple_self_signed(vec!["h3.test".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    );
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    serve_conn(conn, auth).await;
                }
            });
        }
    });
    H3Proxy {
        addr,
        cert: base64::engine::general_purpose::STANDARD.encode(cert),
        task,
    }
}

/// Serves HTTP/3 on one QUIC connection: every request in its own task, handled
/// by [`handle_request`]. Ends when the connection ends.
async fn serve_conn(conn: quinn::Connection, auth: String) {
    let mut h3c = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await.unwrap();
    while let Ok(Some(resolver)) = h3c.accept().await {
        let auth = auth.clone();
        tokio::spawn(async move {
            if let Ok((req, stream)) = resolver.resolve_request().await {
                handle_request(req, stream, &auth).await;
            }
        });
    }
}

/// One request. Answers `400` unless it is a plain CONNECT (method CONNECT, no
/// scheme, empty path); `407` unless `proxy-authorization` equals `auth`. Then
/// `200`, and the stream is relayed: authority `_udp2` → [`relay_udp`], any
/// other authority (`host:port`) → [`relay_tcp`].
async fn handle_request(req: http::Request<()>, mut stream: ServerStream, auth: &str) {
    if req.method() != http::Method::CONNECT || req.uri().scheme().is_some() || req.uri().path_and_query().is_some() {
        stream.send_response(http::Response::builder().status(400).body(()).unwrap()).await.unwrap();
        return;
    }

    if req.headers().get(http::header::PROXY_AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(auth) {
        stream.send_response(http::Response::builder().status(407).body(()).unwrap()).await.unwrap();
        return;
    }

    let authority = req.uri().authority().unwrap().as_str().to_string();
    stream.send_response(http::Response::builder().status(200).body(()).unwrap()).await.unwrap();

    if authority == "_udp2" {
        relay_udp(stream).await;
    } else {
        relay_tcp(stream, &authority).await;
    }
}

/// Relays the stream to a TCP connection to `target` (`host:port`) both ways
/// until either side ends; the stream's end shuts the TCP write side down.
async fn relay_tcp(stream: ServerStream, target: &str) {
    let Ok(tcp) = TcpStream::connect(target).await else { return };
    let (mut r, mut w) = tcp.into_split();
    let (mut send, mut recv) = stream.split();
    let up = async {
        while let Ok(Some(mut c)) = recv.recv_data().await {
            if w.write_all(&c.copy_to_bytes(c.remaining())).await.is_err() {
                break;
            }
        }
        let _ = w.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = r.read(&mut buf).await {
            if send.send_data(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                break;
            }
        }
        let _ = send.finish().await;
    };
    tokio::join!(up, down);
}

/// TrustTunnel's `_udp2`: reads frames `len u32 | src[16] | sport u16 | dst[16]
/// | dport u16 | app_len u8 | app | payload` (big endian, IPv4 as ::ffff:a.b.c.d
/// or zero-padded; `len` counts everything after itself) from the stream, sends
/// each payload to dst:dport from one UDP socket, and writes every reply back as
/// `len | src=dst[16] | sport=dport | dst=src[16] | dport=sport | payload`.
async fn relay_udp(stream: ServerStream) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (mut send, mut recv) = stream.split();
    let flows: Arc<UdpFlows> = Arc::default();
    let up = async {
        let mut buf = Vec::new();
        while let Ok(Some(mut c)) = recv.recv_data().await {
            buf.extend_from_slice(&c.copy_to_bytes(c.remaining()));
            while buf.len() >= 4 {
                let len = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
                if buf.len() < 4 + len {
                    break;
                }
                let f = &buf[4..4 + len];
                let src: [u8; 16] = f[..16].try_into().unwrap();
                let sport = u16::from_be_bytes([f[16], f[17]]);
                let peer = SocketAddr::new(decode_ip(&f[18..34]), u16::from_be_bytes([f[34], f[35]]));
                let payload = &f[37 + f[36] as usize..];
                flows.lock().unwrap().insert(peer, (src, sport));
                let _ = sock.send_to(payload, peer).await;
                buf.drain(..4 + len);
            }
        }
    };
    let down = async {
        let mut b = vec![0u8; 65_535];
        while let Ok((n, peer)) = sock.recv_from(&mut b).await {
            let Some((src, sport)) = flows.lock().unwrap().get(&peer).copied() else { continue };
            let mut body = encode_ip(peer.ip()).to_vec();
            body.extend_from_slice(&peer.port().to_be_bytes());
            body.extend_from_slice(&src);
            body.extend_from_slice(&sport.to_be_bytes());
            body.extend_from_slice(&b[..n]);
            let mut frame = (body.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(&body);
            if send.send_data(Bytes::from(frame)).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(up, down);
}

fn decode_ip(b: &[u8]) -> std::net::IpAddr {
    let octets: [u8; 16] = b.try_into().unwrap();
    if octets[..12].iter().all(|&x| x == 0) {
        std::net::IpAddr::from([octets[12], octets[13], octets[14], octets[15]])
    } else {
        std::net::IpAddr::from(octets)
    }
}

fn encode_ip(ip: std::net::IpAddr) -> [u8; 16] {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..].copy_from_slice(&v4.octets());
            out
        }
        std::net::IpAddr::V6(v6) => v6.octets(),
    }
}

fn server(addr: SocketAddr) -> ServerEndpoint {
    ServerEndpoint {
        host: addr.ip().to_string(),
        port: addr.port(),
        addrs: vec![addr],
        via: None,
    }
}

fn sockets() -> Arc<SocketFactory> {
    Arc::new(SocketFactory::new(None, None))
}

fn session(net: Network, target: SocketAddr) -> Session {
    Session {
        network: net,
        source: None,
        target: TargetAddr::from(target),
        inbound_tag: "in".into(),
        sniffed: None,
    }
}

fn naive(proxy: &H3Proxy, pass: &str) -> NaiveOutbound {
    let cfg = NaiveConfig {
        tag: "naive".into(),
        detour: None,
        server: "127.0.0.1".into(),
        port: proxy.addr.port(),
        username: Secret("user".into()),
        password: Secret(pass.into()),
        sni: Some("h3.test".into()),
        certificates: vec![proxy.cert.clone()],
        padding: true,
        fingerprint: None,
        quic: true,
    };
    NaiveOutbound::new(&cfg, server(proxy.addr), sockets()).unwrap()
}

fn trusttunnel(proxy: &H3Proxy) -> TrustTunnelOutbound {
    let cfg = TrustTunnelConfig {
        tag: "tt".into(),
        detour: None,
        addresses: vec![proxy.addr.to_string()],
        hostname: "h3.test".into(),
        sni: None,
        username: Secret("user".into()),
        password: Secret("pass".into()),
        certificates: vec![proxy.cert.clone()],
        has_ipv6: false,
        fragment: None,
        fingerprint: None,
        quic: true,
    };
    TrustTunnelOutbound::new(&cfg, server(proxy.addr), sockets()).unwrap()
}

async fn roundtrip(out: &dyn Outbound, echo: SocketAddr, msg: &[u8]) {
    let mut s = tokio::time::timeout(TIMEOUT, out.connect_tcp(&session(Network::Tcp, echo)))
        .await
        .unwrap()
        .unwrap();
    s.write_all(msg).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0u8; msg.len()];
    tokio::time::timeout(TIMEOUT, s.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(back, msg);
}

#[tokio::test]
async fn naive_over_http3_relays_tcp_on_one_connection() {
    let proxy = h3_proxy("user", "pass").await;
    let echo = common::tcp_echo().await;
    let out = Arc::new(naive(&proxy, "pass"));
    roundtrip(out.as_ref(), echo, b"hello over h3").await;
    // Many flows at once share the connection; a large one crosses many DATA frames.
    let big: Arc<Vec<u8>> = Arc::new((0..300_000u32).map(|i| (i % 251) as u8).collect());
    let mut flows = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let (out, big) = (out.clone(), big.clone());
        flows.spawn(async move { roundtrip(out.as_ref(), echo, &big).await });
    }
    while let Some(done) = flows.join_next().await {
        done.unwrap();
    }
}

#[tokio::test]
async fn naive_over_http3_wrong_password_is_407() {
    let proxy = h3_proxy("user", "pass").await;
    let echo = common::tcp_echo().await;
    let out = naive(&proxy, "wrong");
    let err = tokio::time::timeout(TIMEOUT, out.connect_tcp(&session(Network::Tcp, echo)))
        .await
        .unwrap()
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("407"), "{err}");
}

#[tokio::test]
async fn trusttunnel_over_http3_relays_tcp_and_udp() {
    let proxy = h3_proxy("user", "pass").await;
    let out = trusttunnel(&proxy);
    roundtrip(&out, common::tcp_echo().await, b"tt over h3").await;
    let udp = common::udp_echo().await;
    let flow = tokio::time::timeout(TIMEOUT, out.connect_udp(&session(Network::Udp, udp)))
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 2048];
    for msg in [&b"one"[..], &[7u8; 1400][..]] {
        flow.send(msg).await.unwrap();
        let n = tokio::time::timeout(TIMEOUT, flow.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], msg);
    }
}
