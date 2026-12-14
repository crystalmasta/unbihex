//! A QUIC "UDP socket" that is a datagram channel of the hop in front (SPEC
//! §11.19): every packet goes to the one server the channel was opened for, and
//! no socket of this device ever meets that server.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::atomic::AtomicU64;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::error::{Error, Result};
use crate::outbound::PacketStream;

/// What QUIC needs a datagram path to carry whole (RFC 9000 §14).
pub(crate) const QUIC_MIN_PAYLOAD: usize = 1200;
/// Datagrams queued towards the hop (quinn to the hop).
const TX_QUEUE: usize = 32;
/// Datagrams queued from the hop (the hop to quinn).
const RX_QUEUE: usize = 64;
/// The biggest datagram a hop may hand over.
const RECV_BUF: usize = 65_535;

/// The peer address quinn is given for a server that is a name: never sent to.
const NAME_PEER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 1);

/// The address quinn sees for the chained server `host:port`: the IP literal if
/// it is one, else a reserved one. It is never a destination: `try_send`
/// ignores it, and it is what incoming datagrams are said to come from.
pub(crate) fn virtual_peer(host: &str, port: u16) -> SocketAddr {
    let ip = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(NAME_PEER));
    SocketAddr::new(ip, port)
}

/// State the sockets and both pump tasks share.
#[derive(Debug)]
struct Shared {
    /// The channel is gone: the hop failed, or closed it.
    dead: AtomicBool,
    /// Flips to `true` with `dead`, to end the pumps.
    dead_tx: watch::Sender<bool>,
    /// The task waiting for room in the send queue.
    waker: Mutex<Option<Waker>>,
}

impl Shared {
    fn kill(&self) {
        self.dead.store(true, Ordering::Release);
        self.dead_tx.send_replace(true);
        self.wake();
    }

    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn wake(&self) {
        if let Some(w) = self.waker.lock().take() {
            w.wake();
        }
    }
}

/// [`AsyncUdpSocket`] over a [`PacketStream`]. Dropping it ends the pumps and
/// drops the stream, which closes the flow on the hop.
#[derive(Debug)]
pub(crate) struct ChainUdpSocket {
    tx: mpsc::Sender<Bytes>,
    rx: Mutex<mpsc::Receiver<Bytes>>,
    virt: SocketAddr,
    shared: Arc<Shared>,
    pumps: [JoinHandle<()>; 2],
    /// Datagrams cut to fit the receive buffer (QUIC rejects them).
    truncated: AtomicU64,
}

impl ChainUdpSocket {
    /// Starts the pumps over `stream`. `overhead` is what the caller adds to each
    /// QUIC packet (Salamander's salt): the hop must carry packets of
    /// `1200 + overhead` bytes, or QUIC cannot start. Needs a Tokio runtime.
    pub(crate) fn new(
        stream: Box<dyn PacketStream>,
        virt: SocketAddr,
        overhead: usize,
    ) -> Result<Arc<Self>> {
        let need = QUIC_MIN_PAYLOAD + overhead;
        if let Some(max) = stream.max_payload().filter(|m| *m < need) {
            return Err(Error::protocol(format!(
                "chain: hop cannot carry QUIC packets (max {max} < {need})"
            )));
        }
        let stream: Arc<dyn PacketStream> = Arc::from(stream);
        let (tx, tx_rx) = mpsc::channel(TX_QUEUE);
        let (rx_tx, rx) = mpsc::channel(RX_QUEUE);
        let shared = Arc::new(Shared {
            dead: AtomicBool::new(false),
            dead_tx: watch::channel(false).0,
            waker: Mutex::new(None),
        });
        let pumps = [
            tokio::spawn(pump_tx(stream.clone(), tx_rx, shared.clone())),
            tokio::spawn(pump_rx(stream, rx_tx, shared.clone())),
        ];
        Ok(Arc::new(Self {
            tx,
            rx: Mutex::new(rx),
            virt,
            shared,
            pumps,
            truncated: AtomicU64::new(0),
        }))
    }

    /// Turns `true` once the hop fails or closes the flow. quinn only learns of it
    /// at its idle timeout, so a cached connection must be checked against this.
    pub(crate) fn dead_watch(&self) -> watch::Receiver<bool> {
        self.shared.dead_tx.subscribe()
    }

    /// How many datagrams were cut to fit the receive buffer.
    #[cfg(test)]
    fn truncated(&self) -> u64 {
        self.truncated.load(Ordering::Relaxed)
    }
}

impl Drop for ChainUdpSocket {
    fn drop(&mut self) {
        for p in &self.pumps {
            p.abort();
        }
    }
}

/// Queue to the hop: sends what quinn queued, one datagram at a time.
async fn pump_tx(
    stream: Arc<dyn PacketStream>,
    mut queue: mpsc::Receiver<Bytes>,
    shared: Arc<Shared>,
) {
    let mut dead = shared.dead_tx.subscribe();
    loop {
        let datagram = tokio::select! {
            biased;
            _ = dead.wait_for(|d| *d) => break,
            d = queue.recv() => d,
        };
        let Some(datagram) = datagram else { break };
        // A slot is free again.
        shared.wake();
        let sent = tokio::select! {
            biased;
            _ = dead.wait_for(|d| *d) => break,
            r = stream.send(&datagram) => r,
        };
        if let Err(e) = sent {
            tracing::debug!("chain: the hop failed to send a datagram: {e}");
            shared.kill();
            break;
        }
    }
}

/// Empty datagrams in a row after which the hop is taken as dead.
const MAX_EMPTY: u32 = 64;

/// Queue from the hop: one buffer for the pump's life, one copy per datagram.
async fn pump_rx(stream: Arc<dyn PacketStream>, queue: mpsc::Sender<Bytes>, shared: Arc<Shared>) {
    let mut dead = shared.dead_tx.subscribe();
    let mut buf = vec![0u8; RECV_BUF];
    // Empty datagrams in a row: QUIC never sends one, so a hop that keeps
    // returning them is broken.
    let mut empty = 0u32;
    loop {
        let got = tokio::select! {
            biased;
            _ = dead.wait_for(|d| *d) => break,
            r = stream.recv(&mut buf) => r,
        };
        let n = match got {
            Ok(0) => {
                empty += 1;
                if empty > MAX_EMPTY {
                    tracing::debug!("chain: the hop keeps returning empty datagrams");
                    shared.kill();
                    break;
                }
                // Give the runtime a turn (and `abort` a point to stop at).
                tokio::task::yield_now().await;
                continue;
            }
            Ok(n) => {
                empty = 0;
                n
            }
            Err(e) => {
                tracing::debug!("chain: the hop failed to receive a datagram: {e}");
                shared.kill();
                break;
            }
        };
        // A full queue stops reading: a stream-carried hop pushes back, a
        // datagram-carried one drops (QUIC tolerates loss).
        let queued = tokio::select! {
            biased;
            _ = dead.wait_for(|d| *d) => break,
            r = queue.send(Bytes::copy_from_slice(&buf[..n])) => r,
        };
        if queued.is_err() {
            break;
        }
    }
    // The sender goes with this task: a reader waiting in `poll_recv` wakes up.
}

impl AsyncUdpSocket for ChainUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ChainPoller {
            tx: self.tx.clone(),
            shared: self.shared.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.shared.is_dead() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if transmit
            .segment_size
            .is_some_and(|size| size < transmit.contents.len())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chain: unexpected GSO batch",
            ));
        }
        // The destination is not looked at: the channel goes to one server. The
        // room is taken before the copy, so a full queue costs no allocation.
        match self.tx.try_reserve() {
            Ok(permit) => {
                permit.send(Bytes::copy_from_slice(transmit.contents));
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(())) => Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let datagram = match self.rx.lock().poll_recv(cx) {
            Poll::Ready(Some(d)) => d,
            // The pump is gone, and what it had queued is read.
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        };
        let len = datagram.len().min(buf.len());
        if len < datagram.len() {
            self.truncated.fetch_add(1, Ordering::Relaxed);
            tracing::debug!("chain: datagram of {} bytes cut to {len}", datagram.len());
        }
        buf[..len].copy_from_slice(&datagram[..len]);
        *slot = RecvMeta {
            addr: self.virt,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        // Only its family matters: quinn takes it for the family of the peer.
        let ip = match self.virt {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        Ok(SocketAddr::new(ip, 0))
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Wakes quinn when the queue to the hop has room again.
#[derive(Debug)]
struct ChainPoller {
    tx: mpsc::Sender<Bytes>,
    shared: Arc<Shared>,
}

impl UdpPoller for ChainPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Checked again after the waker is stored: room may appear in between.
        for _ in 0..2 {
            if this.shared.is_dead() || this.tx.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if this.tx.capacity() > 0 {
                return Poll::Ready(Ok(()));
            }
            *this.shared.waker.lock() = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::sync::Notify;

    /// A loopback hop: what is sent shows up on `out`, what is pushed on `inject`
    /// is received. `gate` holds `send` until it is opened; dropping the stream
    /// is counted.
    struct Mock {
        out: mpsc::UnboundedSender<Vec<u8>>,
        incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<Result<Vec<u8>>>>,
        gate: Option<Arc<Notify>>,
        limit: Option<usize>,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl PacketStream for Mock {
        async fn send(&self, payload: &[u8]) -> Result<()> {
            if let Some(g) = &self.gate {
                g.notified().await;
            }
            self.out
                .send(payload.to_vec())
                .map_err(|_| Error::protocol("mock: closed"))
        }
        async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
            match self.incoming.lock().await.recv().await {
                Some(Ok(d)) => {
                    buf[..d.len()].copy_from_slice(&d);
                    Ok(d.len())
                }
                Some(Err(e)) => Err(e),
                None => std::future::pending().await,
            }
        }
        fn max_payload(&self) -> Option<usize> {
            self.limit
        }
    }

    struct Hop {
        out: mpsc::UnboundedReceiver<Vec<u8>>,
        inject: mpsc::UnboundedSender<Result<Vec<u8>>>,
        dropped: Arc<AtomicUsize>,
    }

    fn mock(gate: Option<Arc<Notify>>, limit: Option<usize>) -> (Box<dyn PacketStream>, Hop) {
        let (out_tx, out) = mpsc::unbounded_channel();
        let (inject, inc) = mpsc::unbounded_channel();
        let dropped = Arc::new(AtomicUsize::new(0));
        let m = Mock {
            out: out_tx,
            incoming: tokio::sync::Mutex::new(inc),
            gate,
            limit,
            dropped: dropped.clone(),
        };
        (
            Box::new(m),
            Hop {
                out,
                inject,
                dropped,
            },
        )
    }

    fn virt() -> SocketAddr {
        "240.0.0.1:443".parse().unwrap()
    }

    fn tx<'a>(contents: &'a [u8], dest: &str) -> Transmit<'a> {
        Transmit {
            destination: dest.parse().unwrap(),
            ecn: None,
            contents,
            segment_size: None,
            src_ip: None,
        }
    }

    async fn recv(sock: &ChainUdpSocket, cap: usize) -> io::Result<(Vec<u8>, RecvMeta)> {
        let mut data = vec![0u8; cap];
        let mut meta = [RecvMeta::default()];
        let n = poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut data)];
            sock.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await?;
        assert_eq!(n, 1);
        data.truncate(meta[0].len);
        Ok((data, meta[0]))
    }

    async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("timed out")
    }

    #[tokio::test]
    async fn packets_go_out_to_the_hop_and_come_in_from_it() {
        let (stream, mut hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        // The destination is not looked at: the hop has one peer.
        sock.try_send(&tx(b"to-b", "9.9.9.9:9")).unwrap();
        sock.try_send(&tx(b"again", "[2001:db8::1]:1")).unwrap();
        assert_eq!(within(hop.out.recv()).await.unwrap(), b"to-b");
        assert_eq!(within(hop.out.recv()).await.unwrap(), b"again");

        hop.inject.send(Ok(b"from-b".to_vec())).unwrap();
        let (data, meta) = within(recv(&sock, 2048)).await.unwrap();
        assert_eq!(data, b"from-b");
        assert_eq!(meta.addr, virt());
        assert_eq!((meta.len, meta.stride), (6, 6));
        assert!(meta.ecn.is_none() && meta.dst_ip.is_none());
        assert_eq!(sock.max_transmit_segments(), 1);
        assert_eq!(sock.max_receive_segments(), 1);
        assert!(!sock.may_fragment());
        assert_eq!(sock.local_addr().unwrap(), "0.0.0.0:0".parse().unwrap());
    }

    #[tokio::test]
    async fn a_full_queue_says_would_block_and_the_poller_wakes_when_there_is_room() {
        let gate = Arc::new(Notify::new());
        let (stream, mut hop) = mock(Some(gate.clone()), None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let mut poller = sock.clone().create_io_poller();
        let mut sent = 0;
        let err = loop {
            match sock.try_send(&tx(b"x", "1.1.1.1:1")) {
                Ok(()) => sent += 1,
                Err(e) => break e,
            }
            // Let the pump take the first one: it stops at the closed gate.
            tokio::task::yield_now().await;
            assert!(sent <= TX_QUEUE + 2, "the queue does not fill");
        };
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(sent >= TX_QUEUE, "{sent}");
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                poll_fn(|cx| poller.as_mut().poll_writable(cx))
            )
            .await
            .is_err(),
            "writable with a full queue"
        );
        // The hop takes a datagram: the poller (a task parked on it) wakes.
        let waiting =
            tokio::spawn(async move { poll_fn(|cx| poller.as_mut().poll_writable(cx)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.notify_one();
        within(waiting).await.unwrap().unwrap();
        assert_eq!(within(hop.out.recv()).await.unwrap(), b"x");
        sock.try_send(&tx(b"y", "1.1.1.1:1")).unwrap();
    }

    #[tokio::test]
    async fn the_death_of_the_hop_is_a_broken_pipe_everywhere() {
        let (stream, hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let mut poller = sock.clone().create_io_poller();
        hop.inject
            .send(Err(Error::protocol("hop is gone")))
            .unwrap();
        let e = within(recv(&sock, 2048)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let e = sock.try_send(&tx(b"x", "1.1.1.1:1")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let e = within(poll_fn(|cx| poller.as_mut().poll_writable(cx)))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        // Both pumps ended, and the stream with them.
        within(async {
            while hop.dropped.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_failed_send_kills_the_channel_and_wakes_a_reader() {
        let (stream, hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let reader = {
            let sock = sock.clone();
            tokio::spawn(async move { recv(&sock, 2048).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        // `send` fails once the mock's receiving side is gone.
        let Hop {
            out,
            inject,
            dropped,
        } = hop;
        let _keep = (inject, dropped);
        drop(out);
        sock.try_send(&tx(b"x", "1.1.1.1:1")).unwrap();
        let e = within(reader).await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_datagram_bigger_than_the_buffer_is_cut_and_counted() {
        let (stream, hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        hop.inject.send(Ok(vec![7; 500])).unwrap();
        let (data, meta) = within(recv(&sock, 100)).await.unwrap();
        assert_eq!((data.len(), meta.len), (100, 100));
        assert_eq!(sock.truncated(), 1);
    }

    #[tokio::test]
    async fn dropping_the_socket_ends_the_pumps_and_drops_the_stream() {
        let (stream, hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let pumps: Vec<_> = sock.pumps.iter().map(|p| p.abort_handle()).collect();
        drop(sock);
        within(async {
            while hop.dropped.load(Ordering::SeqCst) == 0 || pumps.iter().any(|p| !p.is_finished())
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_hop_that_cannot_carry_quic_is_refused() {
        let (stream, _hop) = mock(None, Some(1100));
        let e = ChainUdpSocket::new(stream, virt(), 0)
            .unwrap_err()
            .to_string();
        assert!(e.contains("max 1100 < 1200"), "{e}");
        // Salamander's salt makes the packet eight bytes bigger.
        let (stream, _hop) = mock(None, Some(1200));
        assert!(ChainUdpSocket::new(stream, virt(), 8).is_err());
        let (stream, _hop) = mock(None, Some(1208));
        assert!(ChainUdpSocket::new(stream, virt(), 8).is_ok());
        let (stream, _hop) = mock(None, None);
        assert!(ChainUdpSocket::new(stream, virt(), 8).is_ok());
    }

    #[test]
    fn the_peer_quinn_sees_is_the_ip_or_a_reserved_address() {
        assert_eq!(
            virtual_peer("203.0.113.5", 443),
            "203.0.113.5:443".parse().unwrap()
        );
        assert_eq!(
            virtual_peer("[2001:db8::1]", 8443),
            "[2001:db8::1]:8443".parse().unwrap()
        );
        assert_eq!(
            virtual_peer("2001:db8::1", 1),
            "[2001:db8::1]:1".parse().unwrap()
        );
        assert_eq!(virtual_peer("hy.example", 443), virt());
    }

    /// Real quinn over the channel: a QUIC handshake and a stream echo, with a
    /// hop that is a UDP socket to an in-process server. No MTU probing: packets
    /// stay within 1200 bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_runs_over_the_channel() {
        struct Udp(tokio::net::UdpSocket, Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl PacketStream for Udp {
            async fn send(&self, p: &[u8]) -> Result<()> {
                if p.len() > 1200 {
                    self.1.fetch_add(1, Ordering::SeqCst);
                }
                self.0.send(p).await?;
                Ok(())
            }
            async fn recv(&self, b: &mut [u8]) -> Result<usize> {
                Ok(self.0.recv(b).await?)
            }
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(vec!["chain.test".into()]).unwrap();
        let cert = ck.cert.der().clone();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let server_cfg = quinn::ServerConfig::with_single_cert(vec![cert.clone()], key).unwrap();
        let server = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    let conn = incoming.await.unwrap();
                    while let Ok((mut s, mut r)) = conn.accept_bi().await {
                        let data = r.read_to_end(1 << 20).await.unwrap();
                        s.write_all(&data).await.unwrap();
                        s.finish().unwrap();
                    }
                });
            }
        });

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.connect(server_addr).await.unwrap();
        let oversize = Arc::new(AtomicUsize::new(0));
        let sock = ChainUdpSocket::new(Box::new(Udp(udp, oversize.clone())), virt(), 0).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport
            .initial_mtu(1200)
            .min_mtu(1200)
            .mtu_discovery_config(None)
            .enable_segmentation_offload(false);
        let mut client_cfg = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        client_cfg.transport_config(Arc::new(transport));
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        endpoint.set_default_client_config(client_cfg);
        let conn = within(endpoint.connect(virt(), "chain.test").unwrap())
            .await
            .unwrap();
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(&payload).await.unwrap();
        s.finish().unwrap();
        let back = within(r.read_to_end(1 << 20)).await.unwrap();
        assert!(back == payload, "QUIC echo differs");
        assert_eq!(
            oversize.load(Ordering::SeqCst),
            0,
            "a packet over 1200 bytes"
        );
    }

    // ---- hostile hop (QA) ----

    /// A hop with scripted behaviour; `recv_calls` counts what the pump asked for.
    struct Hostile {
        recv_calls: Arc<AtomicUsize>,
        sent: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
        mode: Mode,
    }
    enum Mode {
        /// `recv` is always ready with `Ok(0)` (a closed hop that reports EOF as 0).
        ZeroForever,
        /// `recv` is always ready with a datagram of this size.
        Flood(usize),
        /// `recv` claims more bytes than the buffer holds.
        Liar,
        /// `recv` is always ready with an error.
        ErrFlood,
        /// `send` takes this long.
        SlowSend(Duration),
    }
    impl Drop for Hostile {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[async_trait::async_trait]
    impl PacketStream for Hostile {
        async fn send(&self, _p: &[u8]) -> Result<()> {
            if let Mode::SlowSend(d) = self.mode {
                tokio::time::sleep(d).await;
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
            self.recv_calls.fetch_add(1, Ordering::SeqCst);
            match self.mode {
                Mode::ZeroForever => Ok(0),
                Mode::Flood(n) => {
                    let n = n.min(buf.len());
                    buf[..n].fill(0xAB);
                    Ok(n)
                }
                Mode::Liar => Ok(buf.len() + 1000),
                Mode::ErrFlood => Err(Error::protocol("flood")),
                Mode::SlowSend(_) => std::future::pending().await,
            }
        }
    }
    type Probe = (Box<dyn PacketStream>, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>);
    fn hostile(mode: Mode) -> Probe {
        let c = Arc::new(AtomicUsize::new(0));
        let s = Arc::new(AtomicUsize::new(0));
        let d = Arc::new(AtomicUsize::new(0));
        let h = Hostile { recv_calls: c.clone(), sent: s.clone(), dropped: d.clone(), mode };
        (Box::new(h), c, s, d)
    }

    /// The pumps and the stream are gone shortly after the socket is dropped.
    async fn gone_after_drop(sock: Arc<ChainUdpSocket>, dropped: &AtomicUsize) {
        let pumps: Vec<_> = sock.pumps.iter().map(|p| p.abort_handle()).collect();
        drop(sock);
        within(async {
            while dropped.load(Ordering::SeqCst) == 0 || pumps.iter().any(|p| !p.is_finished()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// A hop whose `recv` is ready with `Ok(0)` forever (EOF reported as 0): the
    /// `Ok(0) => continue` of `pump_rx` never yields, so the pump spins on a
    /// worker and `abort()` on drop cannot stop it (a task is only cancelled at
    /// an await that returns Pending). The runtime is shut down in the
    /// background: the spinning task cannot be joined.
    #[test]
    fn zero_length_recv_forever_does_not_spin_and_ends_on_drop() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (calls, ended) = rt.block_on(async {
            let (stream, calls, _s, dropped) = hostile(Mode::ZeroForever);
            let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let n = calls.load(Ordering::SeqCst);
            let pumps: Vec<_> = sock.pumps.iter().map(|p| p.abort_handle()).collect();
            drop(sock);
            tokio::time::sleep(Duration::from_secs(2)).await;
            let ended = dropped.load(Ordering::SeqCst) > 0 && pumps.iter().all(|p| p.is_finished());
            (n, ended)
        });
        rt.shutdown_background();
        assert!(calls < 50_000, "pump_rx called recv {calls} times in 300 ms: busy loop");
        assert!(ended, "the pumps are still running 2 s after drop");
    }

    /// A flood from the hop with nobody reading: only the queue and one datagram
    /// in flight are taken.
    #[tokio::test]
    async fn rx_queue_is_bounded_when_nobody_reads() {
        let (stream, calls, _s, dropped) = hostile(Mode::Flood(1200));
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let n = calls.load(Ordering::SeqCst);
        assert!(n <= RX_QUEUE + 2, "{n} datagrams taken from the hop, queue is {RX_QUEUE}");
        let (d, _) = within(recv(&sock, 2048)).await.unwrap();
        assert_eq!(d.len(), 1200);
        gone_after_drop(sock, &dropped).await;
    }

    /// Datagram sizes from the hop against read buffer sizes: no panic, length
    /// never above the buffer; a zero-byte datagram is skipped.
    #[tokio::test]
    async fn datagram_sizes_against_buffer_sizes() {
        for size in [1usize, 2, 1200, 1201, 65_535] {
            for cap in [1usize, 1200, 65_535] {
                let (stream, hop) = mock(None, None);
                let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
                hop.inject.send(Ok(vec![9; size])).unwrap();
                let (d, meta) = within(recv(&sock, cap)).await.unwrap();
                assert_eq!(d.len(), size.min(cap), "size {size} cap {cap}");
                assert_eq!(meta.len, d.len());
                assert_eq!(sock.truncated(), u64::from(size > cap));
            }
        }
        let (stream, hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        hop.inject.send(Ok(Vec::new())).unwrap();
        hop.inject.send(Ok(vec![1])).unwrap();
        assert_eq!(within(recv(&sock, 16)).await.unwrap().0, [1]);
    }

    /// Empty buffer lists and zero-byte or 65535-byte transmits must not panic.
    #[tokio::test]
    async fn empty_and_huge_buffers_do_not_panic() {
        let (stream, mut hop) = mock(None, None);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        sock.try_send(&tx(b"", "1.1.1.1:1")).unwrap();
        assert!(within(hop.out.recv()).await.unwrap().is_empty());
        let mut meta = [RecvMeta::default()];
        let r = poll_fn(|cx| Poll::Ready(sock.poll_recv(cx, &mut [], &mut meta))).await;
        assert!(matches!(r, Poll::Ready(Ok(0))));
        let mut data = [0u8; 4];
        let r = poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut data)];
            Poll::Ready(sock.poll_recv(cx, &mut bufs, &mut []))
        })
        .await;
        assert!(matches!(r, Poll::Ready(Ok(0))));
        let big = vec![0u8; 65_535];
        let mut t = tx(&big, "1.1.1.1:1");
        t.segment_size = Some(1200);
        assert_eq!(sock.try_send(&t).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        t.segment_size = None;
        sock.try_send(&t).unwrap();
        assert_eq!(within(hop.out.recv()).await.unwrap().len(), 65_535);
    }

    /// A stream of errors kills the channel once; everything reports BrokenPipe.
    #[tokio::test]
    async fn error_flood_kills_once_and_cleans_up() {
        let (stream, calls, _s, dropped) = hostile(Mode::ErrFlood);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let e = within(recv(&sock, 64)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "recv is asked again after an error");
        let e = sock.try_send(&tx(b"x", "1.1.1.1:1")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        gone_after_drop(sock, &dropped).await;
    }

    /// A slow hop: `try_send` is bounded by the queue and never blocks.
    #[tokio::test]
    async fn slow_hop_bounds_the_tx_queue() {
        let (stream, _c, sent, dropped) = hostile(Mode::SlowSend(Duration::from_millis(200)));
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let mut accepted = 0usize;
        let t0 = std::time::Instant::now();
        for _ in 0..10_000 {
            match sock.try_send(&tx(&[0u8; 1200], "1.1.1.1:1")) {
                Ok(()) => accepted += 1,
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
            }
        }
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(accepted <= TX_QUEUE + 1, "{accepted} queued, bound is {TX_QUEUE}");
        assert!(sent.load(Ordering::SeqCst) <= 1);
        gone_after_drop(sock, &dropped).await;
    }

    /// A hop that claims more bytes than the buffer holds (a contract violation):
    /// the reader gets a broken pipe and does not hang.
    #[tokio::test]
    async fn a_lying_hop_does_not_hang_the_reader() {
        let (stream, _c, _s, _d) = hostile(Mode::Liar);
        let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
        let e = within(recv(&sock, 64)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Races between drop, pumps and senders: no panic, the stream is always released.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drop_races_do_not_leak() {
        for i in 0..300u32 {
            let (stream, hop) = mock(None, None);
            let sock = ChainUdpSocket::new(stream, virt(), 0).unwrap();
            let dropped = hop.dropped.clone();
            let s2 = sock.clone();
            let h = tokio::spawn(async move {
                for _ in 0..50 {
                    let _ = s2.try_send(&tx(b"x", "1.1.1.1:1"));
                    tokio::task::yield_now().await;
                }
            });
            if i % 3 == 0 {
                let _ = hop.inject.send(Ok(vec![1; 10]));
            }
            if i % 3 == 1 {
                let _ = hop.inject.send(Err(Error::protocol("dead")));
            }
            tokio::task::yield_now().await;
            drop(sock);
            within(h).await.unwrap();
            within(async {
                while dropped.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
        }
    }
}
