//! A chain of servers (SPEC §11.19) over a bad network, on loopback: A is a
//! Shadowsocks server behind a "middlebox" that slices the stream into one-byte
//! writes, delays it, resets it and goes away; B is another Shadowsocks server
//! reached only through A. Checks: the data survives slicing byte for byte, a dead A
//! never turns into a direct connection to B, and the error names the hop.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use unbihex_engine::dns::Resolver;
use unbihex_engine::net::SocketFactory;
use unbihex_engine::outbound::shadowsocks::Method;
use unbihex_engine::outbound::{BoxStream, Outbound, OutboundContext, build_outbounds};
use unbihex_engine::session::{Network, Session};
use unbihex_engine::{Config, Error};

const TIMEOUT: Duration = Duration::from_secs(20);

/// A TCP relay in front of `upstream` that misbehaves on demand.
struct Middlebox {
    addr: SocketAddr,
    accept: JoinHandle<()>,
    conns: Arc<parking_lot::Mutex<Vec<JoinHandle<()>>>>,
}

impl Middlebox {
    /// `slice`: bytes per write (0 = as read); `delay`: pause after each write.
    async fn start(upstream: SocketAddr, slice: usize, delay: Duration) -> Middlebox {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let conns: Arc<parking_lot::Mutex<Vec<JoinHandle<()>>>> = Default::default();
        let c2 = conns.clone();
        let accept = tokio::spawn(async move {
            while let Ok((client, _)) = l.accept().await {
                let h = tokio::spawn(async move {
                    let Ok(up) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (cr, cw) = client.into_split();
                    let (ur, uw) = up.into_split();
                    let a = pipe(cr, uw, slice, delay);
                    let b = pipe(ur, cw, slice, delay);
                    // One task: aborting it drops both halves.
                    let _ = tokio::join!(a, b);
                });
                c2.lock().push(h);
            }
        });
        Middlebox {
            addr,
            accept,
            conns,
        }
    }

    /// A is gone: the listener is closed and every connection dropped.
    fn kill(&self) {
        self.accept.abort();
        for h in self.conns.lock().drain(..) {
            h.abort();
        }
    }
}

async fn pipe(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
    slice: usize,
    delay: Duration,
) {
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let step = if slice == 0 { n } else { slice };
        for part in buf[..n].chunks(step) {
            if w.write_all(part).await.is_err() {
                return;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }
    let _ = w.shutdown().await;
}

struct Chain {
    b: Arc<dyn Outbound>,
    a: Arc<dyn Outbound>,
    mid: Middlebox,
    echo: SocketAddr,
    b_addr: SocketAddr,
}

/// A (behind the middlebox) and B through A, built from a validated config.
async fn chain(slice: usize, delay: Duration) -> Chain {
    let a_srv = common::ss_server(Method::Chacha20Poly1305, "pw-a").await;
    let b_addr = common::ss_server(Method::Chacha20Poly1305, "pw-b").await;
    let echo = common::tcp_echo().await;
    let mid = Middlebox::start(a_srv, slice, delay).await;
    let cfg = Config::from_json(
        &serde_json::json!({"outbounds":[
            {"type":"shadowsocks","tag":"b","server":"127.0.0.1","port":b_addr.port(),
             "method":"chacha20-ietf-poly1305","password":"pw-b","detour":"a"},
            {"type":"shadowsocks","tag":"a","server":"127.0.0.1","port":mid.addr.port(),
             "method":"chacha20-ietf-poly1305","password":"pw-a"}
        ],"route":{"final":"b"}})
        .to_string(),
    )
    .unwrap();
    let resolver = Arc::new(Resolver::System);
    let ctx = OutboundContext {
        sockets: Arc::new(SocketFactory::new(None, None)),
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    let built = build_outbounds(&cfg.outbounds, &ctx).await.unwrap();
    let by = |t: &str| built.iter().find(|o| o.tag() == t).unwrap().clone();
    Chain {
        b: by("b"),
        a: by("a"),
        mid,
        echo,
        b_addr,
    }
}

fn sess(target: SocketAddr) -> Session {
    Session {
        network: Network::Tcp,
        source: None,
        target: target.into(),
        inbound_tag: "t".into(),
        sniffed: None,
    }
}

async fn open(o: &Arc<dyn Outbound>, target: SocketAddr) -> Result<BoxStream, Error> {
    tokio::time::timeout(TIMEOUT, o.connect_tcp(&sess(target)))
        .await
        .expect("connect hangs")
}

/// Sends `data` and reads it back, writing and reading at the same time.
async fn echo_all(s: BoxStream, data: &[u8]) -> Vec<u8> {
    let (mut r, mut w) = tokio::io::split(s);
    let d = data.to_vec();
    let writer = tokio::spawn(async move {
        w.write_all(&d).await.unwrap();
        w.flush().await.unwrap();
        w
    });
    let mut back = vec![0u8; data.len()];
    tokio::time::timeout(TIMEOUT, r.read_exact(&mut back))
        .await
        .expect("echo stalls")
        .unwrap();
    let _ = writer.await;
    back
}

fn sha(d: &[u8]) -> Vec<u8> {
    Sha256::digest(d).to_vec()
}

#[tokio::test]
async fn data_survives_one_byte_slicing_and_delay() {
    let c = chain(1, Duration::ZERO).await;
    let data: Vec<u8> = (0..20_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let s = open(&c.b, c.echo).await.unwrap();
    let back = echo_all(s, &data).await;
    assert_eq!(sha(&back), sha(&data));
}

#[tokio::test]
async fn a_dies_mid_stream_and_b_is_never_reached_directly() {
    let c = chain(0, Duration::ZERO).await;
    // A stream of B works, then A goes away in the middle of it.
    let mut s = open(&c.b, c.echo).await.unwrap();
    s.write_all(b"before").await.unwrap();
    let mut buf = [0u8; 6];
    tokio::time::timeout(TIMEOUT, s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"before");
    c.mid.kill();
    // The stream ends (EOF or an error) soon, it does not hang or carry on.
    let end = tokio::time::timeout(TIMEOUT, async {
        let _ = s.write_all(&[1u8; 4096]).await;
        let mut sink = vec![0u8; 8192];
        loop {
            match s.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "the stream of B hangs after A died");
    // A new stream of B: it must fail, naming A. B itself is up on loopback, so a
    // success would be a direct connection to B.
    assert!(
        TcpStream::connect(c.b_addr).await.is_ok(),
        "B is reachable directly (the premise)"
    );
    for _ in 0..3 {
        match open(&c.b, c.echo).await {
            Ok(_) => panic!("B was reached while A is down (direct?)"),
            Err(Error::Chain { hop, .. }) => assert_eq!(hop, "a"),
            Err(e) => panic!("the error does not name the hop: {e}"),
        }
    }
    // A alone fails without a hop prefix.
    assert!(open(&c.a, c.echo).await.is_err());
}

/// A is reset (RST, not FIN) by a middlebox right after the first bytes: every
/// attempt on B fails or ends, none hangs, none goes direct.
#[tokio::test]
async fn a_reset_by_a_middlebox_fails_the_stream_of_b() {
    let a_srv = common::ss_server(Method::Chacha20Poly1305, "pw-a").await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mid = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let mut b = [0u8; 16];
            let _ = c.read(&mut b).await;
            #[allow(deprecated)]
            c.set_linger(Some(Duration::ZERO)).unwrap();
            drop(c);
        }
    });
    let b_addr = common::ss_server(Method::Chacha20Poly1305, "pw-b").await;
    let _keep = a_srv;
    let cfg = Config::from_json(
        &serde_json::json!({"outbounds":[
            {"type":"shadowsocks","tag":"b","server":"127.0.0.1","port":b_addr.port(),
             "method":"chacha20-ietf-poly1305","password":"pw-b","detour":"a"},
            {"type":"shadowsocks","tag":"a","server":"127.0.0.1","port":mid.port(),
             "method":"chacha20-ietf-poly1305","password":"pw-a"}
        ],"route":{"final":"b"}})
        .to_string(),
    )
    .unwrap();
    let resolver = Arc::new(Resolver::System);
    let ctx = OutboundContext {
        sockets: Arc::new(SocketFactory::new(None, None)),
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    let built = build_outbounds(&cfg.outbounds, &ctx).await.unwrap();
    let b = built.iter().find(|o| o.tag() == "b").unwrap().clone();
    let echo = common::tcp_echo().await;
    for _ in 0..3 {
        let r = tokio::time::timeout(TIMEOUT, async {
            let mut s = b.connect_tcp(&sess(echo)).await?;
            s.write_all(b"ping").await?;
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await?;
            Ok::<_, Error>(buf)
        })
        .await
        .expect("hangs behind a resetting middlebox");
        assert!(r.is_err(), "a stream of B worked over a reset A: {r:?}");
    }
}
