//! VLESS client (SPEC §11.1), wire format from the public VLESS description.
//!
//! Request:  ver(0) | uuid(16) | addons_len(0) | cmd | port(be16) | atyp | addr | payload…
//! Response: ver(0) | addons_len(N) | addons(N) | payload…
//! UDP (cmd 2): every packet is `len(be16) | payload` in both directions.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use tokio::time::Sleep;

use super::reality::RealityClient;
use super::tls::TlsClient;
use super::tls_stream::TlsRecordStream;
use super::vision::VisionStream;
use super::ws::WsConfig;
use super::xhttp::XhttpClient;
use super::{BoxStream, Outbound, PacketStream, ServerEndpoint};
use crate::address::{Address, TargetAddr};
use crate::config::{FLOW_VISION, VlessConfig};
use crate::error::{Error, Result};
use crate::net::{PendingOut, SocketFactory};
use crate::session::Session;

/// VLESS command: TCP stream.
pub const CMD_TCP: u8 = 0x01;
/// VLESS command: UDP packets.
pub const CMD_UDP: u8 = 0x02;
/// VLESS command: Mux.Cool (carries XUDP for Vision users).
pub const CMD_MUX: u8 = 0x03;
/// VLESS address type: IPv4.
pub const ATYP_IPV4: u8 = 0x01;
/// VLESS address type: domain name.
pub const ATYP_DOMAIN: u8 = 0x02;
/// VLESS address type: IPv6.
pub const ATYP_IPV6: u8 = 0x03;

/// How long the request header waits for the first client payload to ride along.
const EARLY_DATA_WAIT: Duration = Duration::from_millis(5);
/// How long the server has to answer with its response header once the request
/// header is out. The connect timeout does not cover this lazy part, so a silent
/// server would otherwise hold the connection until the idle timeout.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Encodes a VLESS request header.
pub fn encode_request(uuid: &[u8; 16], cmd: u8, target: &TargetAddr) -> Result<Vec<u8>> {
    encode_request_with_flow(uuid, cmd, target, None)
}

/// Encodes a VLESS request header; `flow` goes into the addons
/// (protobuf `Addons { string flow = 1; }`).
pub fn encode_request_with_flow(
    uuid: &[u8; 16],
    cmd: u8,
    target: &TargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>> {
    let mut h = Vec::with_capacity(48 + 256);
    h.push(0); // version
    h.extend_from_slice(uuid);
    match flow.filter(|f| !f.is_empty()) {
        Some(f) => {
            let len = u8::try_from(f.len()).map_err(|_| Error::protocol("flow name too long"))?;
            h.push(len + 2);
            h.push(0x0a); // field 1, length-delimited
            h.push(len);
            h.extend_from_slice(f.as_bytes());
        }
        None => h.push(0),
    }
    h.push(cmd);
    // Xray writes no address for Mux.Cool (`EncodeRequestHeader` skips it for
    // Mux and Rvs): each frame carries its own destination.
    if cmd == CMD_MUX {
        return Ok(h);
    }
    h.extend_from_slice(&target.port.to_be_bytes());
    match &target.addr {
        Address::Ip(IpAddr::V4(ip)) => {
            h.push(ATYP_IPV4);
            h.extend_from_slice(&ip.octets());
        }
        Address::Ip(IpAddr::V6(ip)) => {
            h.push(ATYP_IPV6);
            h.extend_from_slice(&ip.octets());
        }
        Address::Domain(d) => {
            let len = u8::try_from(d.len())
                .map_err(|_| Error::protocol("domain longer than 255 bytes"))?;
            h.push(ATYP_DOMAIN);
            h.push(len);
            h.extend_from_slice(d.as_bytes());
        }
    }
    Ok(h)
}

enum Resp {
    /// Reading `version | addons_len`.
    Head {
        buf: [u8; 2],
        got: usize,
    },
    Addons {
        left: usize,
    },
    Done,
}

/// A VLESS stream: sends the request header lazily and strips the response header.
pub struct VlessStream<S> {
    inner: S,
    header: Option<Vec<u8>>,
    deadline: Pin<Box<Sleep>>,
    /// A read waiting for the header to go out; woken when a write sends it.
    reader: Option<Waker>,
    out: PendingOut,
    resp: Resp,
}

impl<S> VlessStream<S> {
    /// The wrapped stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Wraps `inner`; `header` is sent before (or with) the first payload.
    pub fn new(inner: S, header: Vec<u8>) -> Self {
        VlessStream {
            inner,
            header: Some(header),
            deadline: Box::pin(tokio::time::sleep(EARLY_DATA_WAIT)),
            reader: None,
            out: PendingOut::default(),
            resp: Resp::Head {
                buf: [0; 2],
                got: 0,
            },
        }
    }

    /// Sends `header` the same lazy way but expects no response header (Trojan).
    pub fn request_only(inner: S, header: Vec<u8>) -> Self {
        let mut s = Self::new(inner, header);
        s.resp = Resp::Done;
        s
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessStream<S> {
    /// Queues the header (if still held) and writes everything pending.
    fn poll_push(&mut self, cx: &mut Context<'_>, force_header: bool) -> Poll<io::Result<()>> {
        if force_header && let Some(h) = self.header.take() {
            self.out.extend(&h);
            self.header_sent();
        }
        if !self.out.is_empty() {
            ready!(self.out.poll_drain(&mut self.inner, cx))?;
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    // Found by Pavel Shakhmin (github.com/pshakhmin), PR #25.
    /// The header is on its way: a read waiting for it must not sit out the rest of
    /// `EARLY_DATA_WAIT` (nothing else would wake it before the timer).
    fn header_sent(&mut self) {
        if matches!(self.resp, Resp::Head { .. }) {
            // Reuse the early-data timer as the response deadline.
            self.deadline
                .as_mut()
                .reset(tokio::time::Instant::now() + RESPONSE_TIMEOUT);
        }
        if let Some(w) = self.reader.take() {
            w.wake();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.header.is_some() {
            // The server answers only after the header; wait briefly for payload to
            // coalesce (a header alone in its own record stands out). A write that
            // sends the header wakes this read at once; only a connection that never
            // writes (download-only, server speaks first) waits the whole timer.
            this.reader = Some(cx.waker().clone());
            ready!(this.deadline.as_mut().poll(cx));
            ready!(this.poll_push(cx, true))?;
        } else {
            ready!(this.poll_push(cx, false))?;
        }
        loop {
            match &mut this.resp {
                Resp::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                Resp::Head { buf: head, got } => {
                    if this.header.is_none() && this.deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "vless: no response header within {}s",
                                RESPONSE_TIMEOUT.as_secs()
                            ),
                        )));
                    }
                    let mut rb = ReadBuf::new(&mut head[*got..]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "vless: no response header",
                        )));
                    }
                    *got += n;
                    if *got == 2 {
                        if head[0] != 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "vless: bad response version",
                            )));
                        }
                        let left = head[1] as usize;
                        this.resp = if left == 0 {
                            Resp::Done
                        } else {
                            Resp::Addons { left }
                        };
                    }
                }
                Resp::Addons { left } => {
                    let mut scratch = [0u8; 255];
                    let want = (*left).min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..want]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    *left -= n;
                    if *left == 0 {
                        this.resp = Resp::Done;
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.out.is_empty() {
            ready!(this.out.poll_drain(&mut this.inner, cx))?;
        }
        if let Some(h) = this.header.take() {
            this.out.extend(&h);
            this.out.extend(data);
            this.header_sent();
            if let Poll::Ready(Err(e)) = this.out.poll_drain(&mut this.inner, cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(data.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_push(cx, true))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_push(cx, true))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// VLESS outbound.
/// Everything needed to dial this outbound's transport. Kept apart from the
/// outbound so a shared Mux.Cool connection can dial it from its own task
/// without borrowing the outbound.
#[derive(Clone)]
struct Dialer {
    uuid: [u8; 16],
    server: ServerEndpoint,
    tls: Option<TlsClient>,
    reality: Option<RealityClient>,
    vision: bool,
    fragment: Option<super::fragment::FragmentConfig>,
    xhttp: Option<Arc<XhttpClient>>,
    ws: Option<WsConfig>,
    /// `Host` of the WebSocket request when the config names none.
    ws_host: String,
    grpc: Option<Arc<super::grpc::GrpcClient>>,
    sockets: Arc<SocketFactory>,
}

/// VLESS outbound: TCP and UDP through one server.
pub struct VlessOutbound {
    tag: String,
    dialer: Dialer,
    /// One Mux.Cool connection for UDP: destinations ride inside it instead of
    /// dialing a TCP+TLS tunnel each. Created on the first UDP flow.
    mux: OnceLock<super::mux::MuxClient>,
    /// Whether UDP may use Mux.Cool; off for servers that do not implement it.
    mux_enabled: bool,
    /// Keeps global IDs of two outbounds that reach one server apart.
    xudp_salt: [u8; 8],
}

impl VlessOutbound {
    /// Creates the outbound for an already resolved server.
    pub fn new(
        cfg: &VlessConfig,
        server: ServerEndpoint,
        sockets: Arc<SocketFactory>,
    ) -> Result<Self> {
        let uuid = uuid::Uuid::parse_str(cfg.uuid.expose())
            .map_err(|_| Error::config(format!("outbound {}: invalid uuid", cfg.tag)))?;
        // Share links bypass Config::validate, so check here too.
        cfg.check_plaintext()?;
        cfg.check_flow()?;
        let reality = cfg.reality.as_ref().map(RealityClient::new).transpose()?;
        let tls = match &cfg.tls {
            Some(t) if t.enabled && cfg.ws.is_some() => {
                Some(TlsClient::new(&super::ws::http1_tls(t), &cfg.server)?)
            }
            Some(t) if t.enabled && cfg.grpc.is_some() => {
                Some(TlsClient::new(&super::grpc::h2_tls(t), &cfg.server)?)
            }
            Some(t) if t.enabled => Some(TlsClient::new(t, &cfg.server)?),
            _ if reality.is_some() => None,
            _ => {
                tracing::warn!(
                    "outbound {}: VLESS without TLS sends traffic in the clear",
                    cfg.tag
                );
                None
            }
        };
        let xhttp = match &cfg.xhttp {
            Some(x) => {
                // XHTTP needs HTTP/2 over TLS unless the ALPN says otherwise.
                let tls_cfg = cfg.tls.as_ref().filter(|t| t.enabled);
                let alpn: Vec<String> = match tls_cfg {
                    Some(t) if !t.alpn.is_empty() => t.alpn.clone(),
                    _ => vec!["h2".into(), "http/1.1".into()],
                };
                let xtls = match tls_cfg {
                    Some(t) => {
                        let mut t = t.clone();
                        t.alpn = alpn.clone();
                        Some(TlsClient::new(&t, &cfg.server)?)
                    }
                    None => None,
                };
                let sni = match (tls_cfg, &cfg.reality) {
                    (_, Some(r)) => Some(r.server_name.clone()),
                    (Some(t), None) => t.sni.clone(),
                    (None, None) => None,
                };
                Some(Arc::new(XhttpClient::new(
                    x,
                    server.clone(),
                    sockets.clone(),
                    xtls,
                    &alpn,
                    sni.as_deref(),
                    reality.clone(),
                    cfg.fragment.clone(),
                )?))
            }
            None => None,
        };
        let mut ob = Self::from_parts(&cfg.tag, *uuid.as_bytes(), server, tls, sockets);
        ob.mux_enabled = cfg.mux;
        ob.dialer.reality = reality;
        ob.dialer.vision = cfg.is_vision();
        ob.dialer.fragment = cfg.fragment.clone();
        ob.dialer.xhttp = xhttp;
        ob.dialer.ws = cfg.ws.clone();
        ob.dialer.ws_host = super::ws::default_host(cfg.tls.as_ref(), &cfg.server);
        ob.dialer.build_grpc(cfg)?;
        Ok(ob)
    }

    /// Test only: trust extra roots (a self-signed test CA) for plain TLS.
    #[cfg(any(test, feature = "test-util"))]
    pub fn with_extra_roots(
        mut self,
        cfg: &VlessConfig,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> Result<Self> {
        if let Some(t) = cfg.tls.as_ref().filter(|t| t.enabled) {
            let t = if cfg.ws.is_some() {
                super::ws::http1_tls(t)
            } else if cfg.grpc.is_some() {
                super::grpc::h2_tls(t)
            } else {
                t.clone()
            };
            self.dialer.tls = Some(TlsClient::with_extra_roots(&t, &cfg.server, roots)?);
            self.dialer.build_grpc(cfg)?;
        }
        Ok(self)
    }

    /// Enables the Vision flow (used by tests).
    pub fn with_vision(mut self, vision: bool) -> Self {
        self.dialer.vision = vision;
        self
    }

    /// Fragments the ClientHello (used by tests).
    pub fn with_fragment(mut self, fragment: Option<super::fragment::FragmentConfig>) -> Self {
        self.dialer.fragment = fragment;
        self
    }

    /// Enables or disables Mux.Cool for UDP (used by tests).
    pub fn with_mux(mut self, enabled: bool) -> Self {
        self.mux_enabled = enabled;
        self
    }

    /// Carries VLESS over XHTTP (used by tests).
    pub fn with_xhttp(mut self, xhttp: Option<Arc<XhttpClient>>) -> Self {
        self.dialer.xhttp = xhttp;
        self
    }

    /// Uses REALITY instead of TLS (used by tests).
    pub fn with_reality(mut self, reality: Option<RealityClient>) -> Self {
        self.dialer.reality = reality;
        self
    }

    /// Creates the outbound from prepared parts (used by tests).
    pub fn from_parts(
        tag: &str,
        uuid: [u8; 16],
        server: ServerEndpoint,
        tls: Option<TlsClient>,
        sockets: Arc<SocketFactory>,
    ) -> Self {
        VlessOutbound {
            tag: tag.to_string(),
            dialer: Dialer {
                uuid,
                server,
                tls,
                reality: None,
                vision: false,
                fragment: None,
                xhttp: None,
                ws: None,
                ws_host: String::new(),
                grpc: None,
                sockets,
            },
            mux: OnceLock::new(),
            mux_enabled: true,
            xudp_salt: rand::random(),
        }
    }

    async fn open(&self, cmd: u8, target: &TargetAddr) -> Result<BoxStream> {
        self.dialer.open(cmd, target).await
    }
}

impl Dialer {
    /// The gRPC client of `cfg`, over this dialer's TLS or REALITY.
    fn build_grpc(&mut self, cfg: &VlessConfig) -> Result<()> {
        self.grpc = super::grpc::GrpcClient::for_outbound(
            cfg.grpc.as_ref(),
            &self.server,
            &self.sockets,
            self.tls.as_ref(),
            cfg.tls.as_ref(),
            self.reality.as_ref(),
            self.fragment.as_ref(),
        )?;
        Ok(())
    }

    async fn open(&self, cmd: u8, target: &TargetAddr) -> Result<BoxStream> {
        if let Some(g) = &self.grpc {
            let header = encode_request(&self.uuid, cmd, target)?;
            return Ok(Box::new(VlessStream::new(g.open().await?, header)));
        }
        if let Some(x) = &self.xhttp {
            let header = encode_request(&self.uuid, cmd, target)?;
            // UDP streams are tiny and numerous; sharing the h2 connection
            // saves a REALITY/TLS handshake per destination.
            let stream = if cmd == CMD_UDP || cmd == CMD_MUX {
                x.open_shared().await?
            } else {
                x.open().await?
            };
            return Ok(Box::new(VlessStream::new(stream, header)));
        }
        let tcp = self.server.connect(&self.sockets).await?;
        if let Some(ws) = &self.ws {
            // Config checks keep Vision and REALITY off WebSocket.
            let header = encode_request(&self.uuid, cmd, target)?;
            let stream = super::ws::dial(
                tcp,
                self.tls.as_ref(),
                self.fragment.as_ref(),
                Some(ws),
                &self.ws_host,
            )
            .await?;
            return Ok(Box::new(VlessStream::new(stream, header)));
        }
        if !self.vision && self.reality.is_none() && self.fragment.is_none() {
            let header = encode_request(&self.uuid, cmd, target)?;
            let stream: BoxStream = match &self.tls {
                Some(tls) => Box::new(tls.connect_tunnel(tcp).await?),
                None => tcp,
            };
            return Ok(Box::new(VlessStream::new(stream, header)));
        }
        // REALITY and Vision need the record-exact TLS stream.
        let mut tls: TlsRecordStream<BoxStream> = match (&self.reality, &self.tls) {
            (Some(r), _) => r.connect(tcp, self.fragment.as_ref()).await?,
            (None, Some(t)) => t.connect_record(tcp, self.fragment.as_ref()).await?,
            (None, None) => return Err(Error::config("vision needs tls or reality")),
        };
        // Vision wraps TCP and the Mux stream that carries XUDP.
        let vision = self.vision && (cmd == CMD_TCP || cmd == CMD_MUX);
        // By Pavel Shakhmin (github.com/pshakhmin), PR #25.
        if !vision {
            // Nothing can switch to a raw copy, so read records in bulk.
            tls.set_bulk();
        }
        let flow = vision.then_some(FLOW_VISION);
        let header = encode_request_with_flow(&self.uuid, cmd, target, flow)?;
        let vless = VlessStream::new(tls, header);
        Ok(if vision {
            Box::new(VisionStream::new(vless, self.uuid))
        } else {
            Box::new(vless)
        })
    }
}

#[async_trait::async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn server(&self) -> Option<&ServerEndpoint> {
        Some(&self.dialer.server)
    }

    async fn connect_tcp(&self, sess: &Session) -> Result<BoxStream> {
        self.open(CMD_TCP, &sess.target).await
    }

    async fn connect_udp(&self, sess: &Session) -> Result<Box<dyn PacketStream>> {
        // XHTTP already multiplexes over a pooled h2 connection; the other
        // transports get one Mux.Cool connection per outbound, so several
        // destinations do not each pay a transport handshake and share one
        // server-side UDP socket.
        if self.mux_enabled && self.dialer.xhttp.is_none() {
            let mux = self.mux.get_or_init(|| {
                let dialer = self.dialer.clone();
                let salt = self.xudp_salt;
                super::mux::MuxClient::with_salt(
                    move || {
                        let dialer = dialer.clone();
                        async move { dialer.open(CMD_MUX, &super::xudp::mux_target()).await }
                    },
                    salt,
                )
            });
            if !mux.is_broken() {
                match mux.open_udp(sess.source, sess.target.clone()).await {
                    Ok(flow) => return Ok(Box::new(flow)),
                    // A transient dial failure falls back for this flow; a
                    // server rejection is remembered and skips mux next time.
                    Err(e) => {
                        tracing::debug!("vless: mux unavailable ({e}), using plain UDP");
                    }
                }
            }
        }
        if self.dialer.vision {
            // Like Xray: UDP of Vision users travels as XUDP inside Mux.Cool.
            let stream = self.open(CMD_MUX, &super::xudp::mux_target()).await?;
            return Ok(Box::new(super::xudp::XudpStream::new(
                stream,
                sess.target.clone(),
                sess.source,
                &self.xudp_salt,
            )));
        }
        let stream = self.open(CMD_UDP, &sess.target).await?;
        let (r, w) = tokio::io::split(stream);
        Ok(Box::new(VlessUdp {
            r: Mutex::new(r),
            w: Mutex::new(w),
        }))
    }

    fn udp_retry_legacy(&self) -> bool {
        // Vision has no plain UDP: Xray rejects a UDP request that carries the
        // Vision flow (`"xtls-rprx-vision doesn't support UDP"`), and its XUDP
        // path is Mux.Cool again, so a retry would repeat the failed attempt.
        self.mux_enabled && self.dialer.xhttp.is_none() && !self.dialer.vision
    }
}

/// UDP over a VLESS stream: `len(be16) | payload` framing.
pub struct VlessUdp<S> {
    r: Mutex<ReadHalf<S>>,
    w: Mutex<WriteHalf<S>>,
}

impl<S> VlessUdp<S> {
    /// Wraps a VLESS stream opened with the UDP command.
    pub fn new(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite,
    {
        let (r, w) = tokio::io::split(stream);
        VlessUdp {
            r: Mutex::new(r),
            w: Mutex::new(w),
        }
    }
}

#[async_trait::async_trait]
impl<S: AsyncRead + AsyncWrite + Send + 'static> PacketStream for VlessUdp<S> {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let len =
            u16::try_from(payload.len()).map_err(|_| Error::protocol("UDP payload too large"))?;
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        let mut w = self.w.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut r = self.r.lock().await;
        let len = r.read_u16().await? as usize;
        if len > buf.len() {
            let mut sink = vec![0u8; len];
            r.read_exact(&mut sink).await?;
            return Err(Error::protocol("UDP packet larger than buffer"));
        }
        r.read_exact(&mut buf[..len]).await?;
        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_with_flow() {
        let uuid = [1u8; 16];
        let h = encode_request_with_flow(&uuid, CMD_TCP, &"a.b:443".parse().unwrap(), Some(FLOW_VISION))
            .unwrap();
        assert_eq!(h[17], 18);
        assert_eq!(&h[18..20], &[0x0a, 16]);
        assert_eq!(&h[20..36], FLOW_VISION.as_bytes());
        assert_eq!(h[36], CMD_TCP);
    }

    #[test]
    fn request_encoding() {
        let uuid = [7u8; 16];
        let h = encode_request(&uuid, CMD_TCP, &"example.com:443".parse().unwrap()).unwrap();
        let mut want = vec![0];
        want.extend_from_slice(&uuid);
        want.extend_from_slice(&[0, CMD_TCP, 0x01, 0xBB, ATYP_DOMAIN, 11]);
        want.extend_from_slice(b"example.com");
        assert_eq!(h, want);

        let h = encode_request(&uuid, CMD_UDP, &"1.2.3.4:53".parse().unwrap()).unwrap();
        assert_eq!(&h[17..], &[0, CMD_UDP, 0, 53, ATYP_IPV4, 1, 2, 3, 4]);
        let h = encode_request(&uuid, CMD_TCP, &"[::1]:80".parse().unwrap()).unwrap();
        assert_eq!(h[21], ATYP_IPV6);
        assert_eq!(h.len(), 22 + 16);
    }

    #[tokio::test]
    async fn header_rides_with_first_write_and_response_is_stripped() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut s = VlessStream::new(client, b"HDR".to_vec());
        s.write_all(b"hello").await.unwrap();
        s.flush().await.unwrap();
        let mut got = [0u8; 8];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"HDRhello");
        server.write_all(&[0, 3, 9, 9, 9]).await.unwrap();
        server.write_all(b"data").await.unwrap();
        let mut back = [0u8; 4];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"data");
    }

    #[tokio::test]
    async fn header_is_sent_alone_when_client_waits_for_server() {
        let (client, mut server) = tokio::io::duplex(4096);
        let mut s = VlessStream::new(client, b"HDR".to_vec());
        let reader = tokio::spawn(async move {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.map(|_| b)
        });
        let mut got = [0u8; 3];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"HDR");
        server.write_all(&[0, 0, b'o', b'k']).await.unwrap();
        assert_eq!(&reader.await.unwrap().unwrap(), b"ok");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_server_times_out() {
        let (client, _server) = tokio::io::duplex(4096);
        let mut s = VlessStream::new(client, b"HDR".to_vec());
        s.write_all(b"hello").await.unwrap();
        let start = tokio::time::Instant::now();
        let mut b = [0u8; 1];
        let e = s.read(&mut b).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(e.to_string().contains("no response header within 15s"));
        assert!(tokio::time::Instant::now() - start <= RESPONSE_TIMEOUT);
    }

    #[tokio::test]
    async fn bad_response_version() {
        let (client, mut server) = tokio::io::duplex(64);
        let mut s = VlessStream::new(client, b"H".to_vec());
        server.write_all(&[1, 0]).await.unwrap();
        let mut b = [0u8; 1];
        assert!(s.read(&mut b).await.is_err());
    }

    // Found by Pavel Shakhmin (github.com/pshakhmin), PR #25.
    /// A read polled before the first write is woken as soon as the write sends the
    /// header, and the header still goes out in one piece with that first payload.
    #[tokio::test(start_paused = true)]
    async fn waiting_read_wakes_when_the_header_goes_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, mut server) = tokio::io::duplex(4096);
        let (mut r, mut w) = tokio::io::split(VlessStream::new(ours, b"HEADER".to_vec()));
        let start = tokio::time::Instant::now();
        let reader = tokio::spawn(async move {
            let mut got = [0u8; 5];
            r.read_exact(&mut got).await.unwrap();
            (got, tokio::time::Instant::now())
        });
        tokio::task::yield_now().await; // the read is now parked on the early-data wait
        w.write_all(b"hello").await.unwrap();
        let mut first = [0u8; 64];
        let n = server.read(&mut first).await.unwrap();
        assert_eq!(&first[..n], b"HEADERhello", "header and payload in one write");
        server.write_all(&[0, 0]).await.unwrap(); // VLESS response: version, no addons
        server.write_all(b"world").await.unwrap();
        let (got, done) = reader.await.unwrap();
        assert_eq!(&got, b"world");
        assert!(done - start < EARLY_DATA_WAIT, "the read sat out the timer: {:?}", done - start);
    }
}
