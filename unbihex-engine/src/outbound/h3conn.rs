//! HTTP/3 CONNECT tunnels over one QUIC connection, shared by TrustTunnel
//! (SPEC §11.11) and NaiveProxy (§11.17) with `quic: true`. The protocols are the
//! same as over HTTP/2: one CONNECT request per flow, a `200` makes its stream a
//! byte stream ([`H3Io`]); only the transport changes (QUIC, ALPN `h3`).
//!
//! The QUIC socket is protected and pinned like every engine socket; a chained
//! server (`detour`, §11.19) is reached over a UDP flow of the hop in front, never
//! by address. A connection that fails while opening a stream is replaced once.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use super::ServerEndpoint;
use super::hysteria2::chain_socket;
use crate::error::{Error, Result};
use crate::net::SocketFactory;

/// QUIC handshake and HTTP/3 setup, per address.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest DATA frame one write turns into.
const MAX_WRITE: usize = 64 * 1024;

type SendHalf = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type RecvHalf = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type StreamResult = std::result::Result<(), h3::error::StreamError>;
type Pending = Pin<Box<dyn Future<Output = (Box<SendHalf>, StreamResult)> + Send>>;

fn h3_err(e: impl std::fmt::Display) -> Error {
    Error::protocol(format!("http/3: {e}"))
}

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionReset, format!("http/3: {e}"))
}

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One QUIC connection with its HTTP/3 session.
struct Conn {
    quic: quinn::Connection,
    send: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _endpoint: quinn::Endpoint,
    _driver: Task,
}

impl Conn {
    fn alive(&self) -> bool {
        self.quic.close_reason().is_none()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.quic.close(0u32.into(), b"");
    }
}

/// Why a CONNECT did not open.
enum Attempt {
    /// The server answered or reset this stream: a new connection would not help.
    Stream(Error),
    /// The connection itself failed: worth one fresh connection.
    Connection(Error),
}

/// HTTP/3 CONNECT client of one outbound.
pub(crate) struct H3Client {
    proto: &'static str,
    server: ServerEndpoint,
    sockets: Arc<SocketFactory>,
    server_name: String,
    client_config: quinn::ClientConfig,
    conn: Mutex<Option<Arc<Conn>>>,
}

impl H3Client {
    /// `tls` must offer ALPN `h3` ([`super::tls::TlsClient::quic_with_trust`]);
    /// `server_name` is the SNI. Opens nothing yet.
    pub(crate) fn new(
        proto: &'static str,
        server: ServerEndpoint,
        sockets: Arc<SocketFactory>,
        server_name: String,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self> {
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone()).map_err(h3_err)?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().map_err(h3_err)?));
        // The server opens no request streams; it opens its control and QPACK streams.
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams(16u32.into());
        // Chromium's (and sing-box's naive) defaults: 6 MB per stream, 15 MB in all.
        transport.stream_receive_window((6u32 * 1024 * 1024).into());
        transport.receive_window((15u32 * 1024 * 1024).into());
        if server.via.is_some() {
            // The hop in front has no path MTU to probe (SPEC §11.19).
            transport
                .initial_mtu(chain_socket::QUIC_MIN_PAYLOAD as u16)
                .min_mtu(chain_socket::QUIC_MIN_PAYLOAD as u16)
                .mtu_discovery_config(None)
                .enable_segmentation_offload(false);
        }
        client_config.transport_config(Arc::new(transport));
        Ok(H3Client {
            proto,
            server,
            sockets,
            server_name,
            client_config,
            conn: Mutex::new(None),
        })
    }

    /// Opens the QUIC connection: to `addr`, or over the hop in front (`None`).
    async fn dial_one(&self, addr: Option<SocketAddr>) -> Result<Conn> {
        use quinn::Runtime;
        let runtime = Arc::new(quinn::TokioRuntime);
        let (socket, addr): (Arc<dyn quinn::AsyncUdpSocket>, _) = match addr {
            Some(addr) => {
                // Protected and pinned before quinn gets it: its own socket would loop through the TUN.
                let socket = self.sockets.udp_bind(addr.is_ipv6()).await?.into_std()?;
                (runtime.wrap_udp_socket(socket).map_err(h3_err)?, addr)
            }
            None => {
                let virt = chain_socket::virtual_peer(&self.server.host, self.server.port);
                let stream = self.server.udp(&self.sockets, virt.is_ipv6()).await?;
                let hop = self.server.via.as_ref().map(|v| v.outbound().tag().to_string());
                let socket = chain_socket::ChainUdpSocket::new(stream, virt, 0)
                    .map_err(|e| e.in_hop(hop.as_deref().unwrap_or_default()))?;
                (socket, virt)
            }
        };
        let mut endpoint =
            quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, socket, runtime)
                .map_err(h3_err)?;
        endpoint.set_default_client_config(self.client_config.clone());
        let quic = endpoint
            .connect(addr, &self.server_name)
            .map_err(h3_err)?
            .await
            .map_err(h3_err)?;
        let (mut driver, send) = h3::client::builder()
            .max_field_section_size(16 * 1024)
            .build(h3_quinn::Connection::new(quic.clone()))
            .await
            .map_err(h3_err)?;
        let driver = Task(tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        }));
        Ok(Conn { quic, send, _endpoint: endpoint, _driver: driver })
    }

    /// Tries the server's addresses in order (a chained server: once, over its hop).
    async fn dial(&self) -> Result<Conn> {
        let targets: Vec<Option<SocketAddr>> = if self.server.via.is_some() {
            vec![None]
        } else {
            self.server.addrs.iter().copied().map(Some).collect()
        };
        let mut last = Error::protocol(format!("{}: no server addresses", self.proto));
        for addr in targets {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, self.dial_one(addr)).await {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(e)) => last = e,
                Err(_) => last = Error::Timeout,
            }
        }
        Err(last)
    }

    /// The shared connection, opened again once it is closed.
    async fn conn(&self) -> Result<Arc<Conn>> {
        let mut slot = self.conn.lock().await;
        if let Some(c) = slot.as_ref().filter(|c| c.alive()) {
            return Ok(c.clone());
        }
        *slot = None;
        let c = Arc::new(self.dial().await?);
        *slot = Some(c.clone());
        Ok(c)
    }

    /// One `CONNECT authority` with `headers`; the answer (any status) and its
    /// stream. Waits `timeout` for the answer: the server dials the target first.
    pub(crate) async fn connect(
        &self,
        authority: &str,
        headers: &http::HeaderMap,
        timeout: Duration,
    ) -> Result<(http::Response<()>, H3Io)> {
        let mut retried = false;
        loop {
            let conn = self.conn().await?;
            match self.attempt(&conn, authority, headers, timeout).await {
                Ok(answer) => return Ok(answer),
                Err(Attempt::Connection(e)) if !retried => {
                    tracing::debug!("{}: {e}; a new HTTP/3 connection", self.proto);
                    conn.quic.close(0u32.into(), b"");
                    retried = true;
                }
                Err(Attempt::Connection(e) | Attempt::Stream(e)) => return Err(e),
            }
        }
    }

    async fn attempt(
        &self,
        conn: &Conn,
        authority: &str,
        headers: &http::HeaderMap,
        timeout: Duration,
    ) -> std::result::Result<(http::Response<()>, H3Io), Attempt> {
        let classify = |e: Error| if conn.alive() { Attempt::Stream(e) } else { Attempt::Connection(e) };
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(authority)
            .body(())
            .map_err(|_| Attempt::Stream(Error::protocol(format!("{}: invalid CONNECT target", self.proto))))?;
        *req.headers_mut() = headers.clone();
        let mut send = conn.send.clone();
        let mut stream = send.send_request(req).await.map_err(|e| classify(h3_err(e)))?;
        let resp = match tokio::time::timeout(timeout, stream.recv_response()).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => return Err(classify(h3_err(e))),
            Err(_) => return Err(Attempt::Connection(Error::Timeout)),
        };
        let (send, recv) = stream.split();
        Ok((resp, H3Io::new(send, recv)))
    }
}

/// The write side of an [`H3Io`]: idle, a DATA frame or the end on its way, or done.
enum Write {
    Idle(Option<Box<SendHalf>>),
    Sending(Pending),
    Finishing(Pending),
    Closed,
}

/// A CONNECT stream as a byte stream. A write is taken at once and sent while
/// the next one, a flush or the shutdown waits for it; an error surfaces there.
pub(crate) struct H3Io {
    recv: RecvHalf,
    buf: Bytes,
    eof: bool,
    write: Write,
}

impl H3Io {
    fn new(send: SendHalf, recv: RecvHalf) -> Self {
        H3Io { recv, buf: Bytes::new(), eof: false, write: Write::Idle(Some(Box::new(send))) }
    }

    /// Waits for the DATA frame on its way, if any.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Write::Sending(pending) = &mut self.write {
            let (send, result) = ready!(pending.as_mut().poll(cx));
            if let Err(e) = result {
                self.write = Write::Closed;
                return Poll::Ready(Err(io_err(e)));
            }
            self.write = Write::Idle(Some(send));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H3Io {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.buf.is_empty() {
                let n = this.buf.len().min(out.remaining());
                out.put_slice(&this.buf[..n]);
                this.buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.recv.poll_recv_data(cx)) {
                Ok(Some(mut data)) => this.buf = data.copy_to_bytes(data.remaining()),
                Ok(None) => this.eof = true,
                Err(e) => return Poll::Ready(Err(io_err(e))),
            }
        }
    }
}

impl AsyncWrite for H3Io {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_sent(cx))?;
        let Write::Idle(slot) = &mut this.write else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let Some(mut send) = slot.take() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = buf.len().min(MAX_WRITE);
        let data = Bytes::copy_from_slice(&buf[..n]);
        this.write = Write::Sending(Box::pin(async move {
            let result = send.send_data(data).await;
            (send, result)
        }));
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_sent(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_sent(cx))?;
        loop {
            match &mut this.write {
                Write::Idle(slot) => {
                    let Some(mut send) = slot.take() else {
                        this.write = Write::Closed;
                        return Poll::Ready(Ok(()));
                    };
                    this.write = Write::Finishing(Box::pin(async move {
                        let result = send.finish().await;
                        (send, result)
                    }));
                }
                Write::Finishing(pending) => {
                    let (_, result) = ready!(pending.as_mut().poll(cx));
                    this.write = Write::Closed;
                    return Poll::Ready(result.map_err(io_err));
                }
                Write::Sending(_) | Write::Closed => return Poll::Ready(Ok(())),
            }
        }
    }
}
