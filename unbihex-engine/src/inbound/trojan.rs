//! Trojan on the server (the `server` feature): the same listener, TLS or REALITY, user table,
//! traffic counting and kicking as VLESS (`vless.rs`); only the request differs.
//!
//! ```text
//! Request:  hex(SHA-224(password)) (56) | CRLF | cmd | atyp | addr | port | CRLF | payload…
//! UDP:      every packet, both ways: atyp | addr | port | len(be16) | CRLF | payload
//! ```
//!
//! A UDP connection may reach many destinations; each is a flow of its own through the
//! dispatcher (as XUDP in `mux.rs`), and replies name the destination they came from.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use super::ct_eq;
use super::users::Entry;
use crate::address::{TargetAddr, read_socks_addr};
use crate::dispatcher::Dispatcher;
use crate::error::{Error, Result};
use crate::outbound::PacketStream;
use crate::outbound::trojan::{CMD_UDP, decode_udp, encode_udp};
use crate::session::{Network, Session};

pub const CMD_CONNECT: u8 = 0x01;
/// Destinations one UDP connection may reach at once (as a mux session).
const MAX_UDP_FLOWS: usize = 256;
const UDP_QUEUE: usize = 64;

/// A parsed Trojan request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Request {
    /// Index into the user table.
    pub user: usize,
    pub command: u8,
    pub target: TargetAddr,
}

/// Reads the request header exactly. The password hash is compared with every user's
/// without stopping early, so timing says nothing about which user matched.
pub(crate) async fn read_request<S: AsyncRead + Unpin>(s: &mut S, users: &[Arc<Entry>]) -> Result<Request> {
    let mut hash = [0u8; 56];
    s.read_exact(&mut hash).await?;
    let mut found = None;
    for (i, u) in users.iter().enumerate() {
        if let Some(h) = &u.trojan
            && ct_eq(&hash, h)
        {
            found = Some(i);
        }
    }
    let user = found.ok_or_else(|| Error::protocol("trojan: unknown user"))?;
    crlf(s).await?;
    let command = s.read_u8().await?;
    if command != CMD_CONNECT && command != CMD_UDP {
        return Err(Error::Unsupported(format!("trojan command {command}")));
    }
    let target = read_socks_addr(s).await?;
    crlf(s).await?;
    Ok(Request { user, command, target })
}

async fn crlf<S: AsyncRead + Unpin>(s: &mut S) -> Result<()> {
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await?;
    if &b != b"\r\n" {
        return Err(Error::protocol("trojan: missing CRLF"));
    }
    Ok(())
}

/// Who a UDP connection belongs to.
pub(crate) struct UdpContext {
    pub dispatcher: Arc<Dispatcher>,
    pub source: SocketAddr,
    pub inbound_tag: String,
}

/// Serves the UDP packets of one Trojan connection until the client closes it.
pub(crate) async fn serve_udp<S>(stream: S, ctx: UdpContext)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut r, mut w) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(UDP_QUEUE);
    let done = CancellationToken::new();
    let _stop = done.clone().drop_guard();
    let writer_done = done.clone();
    tokio::spawn(async move {
        loop {
            let packet = tokio::select! {
                _ = writer_done.cancelled() => return,
                p = rx.recv() => match p { Some(p) => p, None => return },
            };
            if w.write_all(&packet).await.is_err() || w.flush().await.is_err() {
                writer_done.cancel();
                return;
            }
        }
    });
    let mut flows: HashMap<TargetAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = BytesMut::with_capacity(16 * 1024);
    loop {
        while let Some((dest, data)) = match decode_udp(&mut buf) {
            Ok(p) => p,
            Err(e) => return tracing::debug!("trojan udp {}: {e}", ctx.source),
        } {
            let data = data.to_vec();
            let data = match flows.get(&dest) {
                None => data,
                Some(f) => match f.try_send(data) {
                    // A full queue drops the datagram, as UDP does.
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(data)) => data,
                },
            };
            flows.retain(|_, f| !f.is_closed());
            if flows.len() >= MAX_UDP_FLOWS {
                tracing::debug!("trojan udp {}: {MAX_UDP_FLOWS} flows, dropping {dest}", ctx.source);
                continue;
            }
            flows.insert(dest.clone(), open_flow(dest, data, &ctx, &tx, &done));
        }
        buf.reserve(16 * 1024);
        let n = tokio::select! {
            _ = done.cancelled() => return,
            r = r.read_buf(&mut buf) => match r { Ok(n) => n, Err(_) => return },
        };
        if n == 0 {
            return;
        }
    }
}

fn open_flow(dest: TargetAddr, first: Vec<u8>, ctx: &UdpContext, tx: &mpsc::Sender<Vec<u8>>, done: &CancellationToken) -> mpsc::Sender<Vec<u8>> {
    let (queue, rx) = mpsc::channel(UDP_QUEUE);
    queue.try_send(first).ok();
    let sess = Session { network: Network::Udp, source: Some(ctx.source), target: dest.clone(), inbound_tag: ctx.inbound_tag.clone(), sniffed: None };
    let flow = Flow { dest, rx: Mutex::new(rx), tx: tx.clone() };
    let (d, stop) = (ctx.dispatcher.clone(), done.clone());
    tokio::spawn(async move {
        tokio::select! {
            _ = stop.cancelled() => {}
            _ = d.dispatch_udp(sess, Box::new(flow)) => {}
        }
    });
    queue
}

/// One destination of a Trojan UDP connection, as the dispatcher sees it.
struct Flow {
    dest: TargetAddr,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
}

#[async_trait::async_trait]
impl PacketStream for Flow {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let mut out = Vec::with_capacity(payload.len() + 32);
        encode_udp(&self.dest, payload, &mut out)?;
        self.tx.send(out).await.map_err(|_| Error::protocol("trojan: connection closed"))
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let p = self.rx.lock().await.recv().await.ok_or_else(|| Error::protocol("trojan: connection closed"))?;
        let b = buf.get_mut(..p.len()).ok_or_else(|| Error::protocol("UDP packet larger than buffer"))?;
        b.copy_from_slice(&p);
        Ok(p.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::inbound::users::UserSpec;
    use crate::outbound::trojan::{encode_request, password_hash};

    fn users() -> Vec<Arc<Entry>> {
        ["one", "two"]
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let spec = UserSpec {
                    key: format!("u{i}"),
                    id: format!("00000000-0000-0000-0000-00000000000{i}"),
                    flow: String::new(),
                    max_ips: None,
                    trojan: Some((*p).to_owned()),
                };
                Arc::new(Entry::new(spec).unwrap())
            })
            .collect()
    }

    #[tokio::test]
    async fn requests_name_their_user_and_target() {
        let target = TargetAddr::new(Address::Domain("example.com".into()), 443);
        let mut wire = encode_request(&password_hash("two"), CMD_CONNECT, &target).unwrap();
        wire.extend_from_slice(b"payload");
        let mut r = &wire[..];
        let req = read_request(&mut r, &users()).await.unwrap();
        assert_eq!(req, Request { user: 1, command: CMD_CONNECT, target });
        assert_eq!(r, b"payload", "the payload stays unread");

        let bad = encode_request(&password_hash("three"), CMD_CONNECT, &TargetAddr::new(Address::Domain("example.com".into()), 443)).unwrap();
        assert!(read_request(&mut &bad[..], &users()).await.is_err());
        let mut no_crlf = encode_request(&password_hash("one"), CMD_CONNECT, &TargetAddr::new(Address::Domain("a.b".into()), 1)).unwrap();
        no_crlf[56] = b'x';
        assert!(read_request(&mut &no_crlf[..], &users()).await.is_err());
        let mux = encode_request(&password_hash("one"), 0x7f, &TargetAddr::new(Address::Domain("a.b".into()), 1)).unwrap();
        assert!(read_request(&mut &mux[..], &users()).await.is_err());
    }
}
