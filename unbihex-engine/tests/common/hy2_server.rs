//! A small Hysteria 2 server for loopback tests (SPEC §11.7 wire format): the HTTP/3
//! authentication request is answered by hand (status 233, `hysteria-udp: true`),
//! TCP requests (`0x401`) are relayed to the address they ask for, and UDP
//! datagrams (session, packet, fragment, address) are relayed with fragmentation
//! in both directions. It has no password check and no obfuscation: it exists
//! to give the client a real QUIC peer.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub struct Hy2Server {
    pub addr: SocketAddr,
    pub cert: rustls::pki_types::CertificateDer<'static>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Hy2Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn hy2_server() -> Hy2Server {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ck = rcgen::generate_simple_self_signed(vec!["hy2.test".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    serve(conn).await;
                }
            });
        }
    });
    Hy2Server { addr, cert, task }
}

fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16_383 => out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes()),
        _ => out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes()),
    }
}

async fn read_varint(r: &mut quinn::RecvStream) -> Option<u64> {
    let first = r.read_u8().await.ok()?;
    let mut v = u64::from(first & 0x3f);
    for _ in 1..(1usize << (first >> 6)) {
        v = (v << 8) | u64::from(r.read_u8().await.ok()?);
    }
    Some(v)
}

async fn serve(conn: quinn::Connection) {
    // The HTTP/3 control stream: stream type 0, an empty SETTINGS frame.
    let Ok(mut control) = conn.open_uni().await else {
        return;
    };
    let _ = control.write_all(&[0x00, 0x04, 0x00]).await;
    let udp = Arc::new(Udp::default());
    {
        let conn = conn.clone();
        let udp = udp.clone();
        tokio::spawn(async move {
            while let Ok(d) = conn.read_datagram().await {
                udp.datagram(&conn, d).await;
            }
        });
    }
    // The peer's uni streams (control, QPACK) are read and dropped.
    {
        let conn = conn.clone();
        tokio::spawn(async move {
            let mut keep = Vec::new();
            while let Ok(s) = conn.accept_uni().await {
                keep.push(s);
            }
        });
    }
    while let Ok((send, recv)) = conn.accept_bi().await {
        tokio::spawn(stream(send, recv));
    }
    drop(control);
}

async fn stream(mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
    let Some(kind) = read_varint(&mut recv).await else {
        return;
    };
    match kind {
        // HTTP/3 HEADERS: the authentication request. Answer `233`, UDP on.
        0x01 => {
            let Some(len) = read_varint(&mut recv).await else {
                return;
            };
            let mut skip = vec![0u8; len as usize];
            if recv.read_exact(&mut skip).await.is_err() {
                return;
            }
            // QPACK: required insert count 0, base 0; `:status` (static name 24)
            // with the value "233"; literal `hysteria-udp: true`.
            let mut block = vec![0x00, 0x00, 0x5f, 0x09, 0x03];
            block.extend_from_slice(b"233");
            block.extend_from_slice(&[0x27, 0x05]);
            block.extend_from_slice(b"hysteria-udp");
            block.push(0x04);
            block.extend_from_slice(b"true");
            let mut frame = vec![0x01];
            put_varint(&mut frame, block.len() as u64);
            frame.extend_from_slice(&block);
            let _ = send.write_all(&frame).await;
            let _ = send.finish();
            // Held until the connection ends, or h3 would see a lost stream.
            let _ = send.stopped().await;
        }
        // A proxied TCP stream.
        0x401 => {
            let Some(n) = read_varint(&mut recv).await else {
                return;
            };
            let mut addr = vec![0u8; n as usize];
            if recv.read_exact(&mut addr).await.is_err() {
                return;
            }
            let Some(pad) = read_varint(&mut recv).await else {
                return;
            };
            let mut skip = vec![0u8; pad as usize];
            if recv.read_exact(&mut skip).await.is_err() {
                return;
            }
            let Ok(target) = String::from_utf8(addr) else {
                return;
            };
            let Ok(up) = TcpStream::connect(target).await else {
                let _ = send.write_all(&[0x01, 0x00, 0x00]).await;
                return;
            };
            // OK, an empty message, no padding.
            if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
                return;
            }
            let (mut ur, mut uw) = up.into_split();
            let up_task = tokio::spawn(async move {
                let _ = tokio::io::copy(&mut recv, &mut uw).await;
                let _ = uw.shutdown().await;
            });
            let _ = tokio::io::copy(&mut ur, &mut send).await;
            let _ = send.finish();
            up_task.abort();
        }
        _ => {}
    }
}

/// The fragments of one packet, by index.
type Fragments = Vec<Option<Vec<u8>>>;

/// UDP sessions of one connection: an upstream socket each, and the fragments
/// of packets that are not whole yet.
#[derive(Default)]
struct Udp {
    sessions: tokio::sync::Mutex<HashMap<u32, Arc<UdpSocket>>>,
    parts: tokio::sync::Mutex<HashMap<(u32, u16), Fragments>>,
}

struct Msg {
    session: u32,
    packet: u16,
    frag: u8,
    count: u8,
    addr: String,
    data: Vec<u8>,
}

fn parse(d: &[u8]) -> Option<Msg> {
    let session = u32::from_be_bytes(d.get(..4)?.try_into().ok()?);
    let packet = u16::from_be_bytes(d.get(4..6)?.try_into().ok()?);
    let (frag, count) = (*d.get(6)?, *d.get(7)?);
    let mut rest = &d[8..];
    let first = *rest.first()?;
    let w = 1usize << (first >> 6);
    let mut n = u64::from(first & 0x3f);
    for b in rest.get(1..w)? {
        n = (n << 8) | u64::from(*b);
    }
    rest = &rest[w..];
    let addr = String::from_utf8(rest.get(..n as usize)?.to_vec()).ok()?;
    Some(Msg {
        session,
        packet,
        frag,
        count,
        addr,
        data: rest[n as usize..].to_vec(),
    })
}

fn header(session: u32, packet: u16, frag: u8, count: u8, addr: &str) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&session.to_be_bytes());
    h.extend_from_slice(&packet.to_be_bytes());
    h.extend_from_slice(&[frag, count]);
    put_varint(&mut h, addr.len() as u64);
    h.extend_from_slice(addr.as_bytes());
    h
}

impl Udp {
    async fn datagram(&self, conn: &quinn::Connection, d: bytes::Bytes) {
        let Some(m) = parse(&d) else { return };
        let whole = if m.count <= 1 {
            m.data
        } else {
            let mut parts = self.parts.lock().await;
            let slot = parts
                .entry((m.session, m.packet))
                .or_insert_with(|| vec![None; usize::from(m.count)]);
            if let Some(s) = slot.get_mut(usize::from(m.frag)) {
                *s = Some(m.data);
            }
            if slot.iter().any(Option::is_none) {
                return;
            }
            let all = parts.remove(&(m.session, m.packet)).unwrap();
            all.into_iter().flatten().flatten().collect()
        };
        let Ok(to) = m.addr.parse::<SocketAddr>() else {
            return;
        };
        let sock = {
            let mut sessions = self.sessions.lock().await;
            match sessions.get(&m.session) {
                Some(s) => s.clone(),
                None => {
                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    sessions.insert(m.session, s.clone());
                    let (conn, s2, id) = (conn.clone(), s.clone(), m.session);
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65_535];
                        let mut packet = 0u16;
                        while let Ok((n, from)) = s2.recv_from(&mut buf).await {
                            packet = packet.wrapping_add(1);
                            let addr = from.to_string();
                            let h = header(id, packet, 0, 1, &addr);
                            let room = conn.max_datagram_size().unwrap_or(1200);
                            let chunk = room.saturating_sub(h.len()).max(1);
                            let count = buf[..n].chunks(chunk).count() as u8;
                            for (i, c) in buf[..n].chunks(chunk).enumerate() {
                                let mut f = header(id, packet, i as u8, count, &addr);
                                f.extend_from_slice(c);
                                if conn.send_datagram_wait(f.into()).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                    s
                }
            }
        };
        let _ = sock.send_to(&whole, to).await;
    }
}
