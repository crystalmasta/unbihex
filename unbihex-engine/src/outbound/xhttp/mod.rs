//! XHTTP (SplitHTTP) client transport, compatible with Xray.
//!
//! A proxied connection becomes ordinary-looking HTTP requests:
//!
//! - `stream-one`: one streaming `POST {path}` carries both directions;
//! - `stream-up`: `GET {path}{session}` downloads, one streaming
//!   `POST {path}{session}` uploads;
//! - `packet-up`: `GET {path}{session}` downloads, the upload is cut into
//!   `POST {path}{session}/{seq}` requests (passes any CDN or reverse proxy).
//!
//! Every request carries random `x_padding` in its `Referer` and browser-like
//! headers. HTTP/2 is used over TLS and REALITY (connections are reused like
//! Xray's XMUX), HTTP/1.1 without TLS or with ALPN `http/1.1` (packet-up only).
//!
//! In the streaming modes the caller writes the request body directly into an
//! HTTP/2 stream and reads the response body through a shared pipe that a
//! pump task keeps draining. Packet-up moves both directions that way.

pub mod config;
pub mod h1;
pub mod pool;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::atomic::AtomicU64;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::Bytes;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use rand::Rng;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf, ReadHalf,
    WriteHalf,
};

pub use config::{Range, XhttpConfig, XhttpMode, XmuxConfig};

use super::fingerprint::Fingerprint;
use super::fragment::FragmentConfig;
use super::reality::RealityClient;
use super::tls::TlsClient;
use super::{BoxStream, ServerEndpoint};
use crate::error::{Error, Result};
use crate::net::SocketFactory;

const PIPE: usize = 64 * 1024;

// By Pavel Shakhmin (github.com/pshakhmin), PR #41.
/// The HTTP/2 SETTINGS and connection window a browser sends after its preface.
///
/// `None` fields are not advertised, matching the reference captures that omit them. The
/// reference is the per-target table in curl-impersonate's `patches/curl.patch`
/// (`http2_settings` and `http2_window_update`): a browser sends a connection WINDOW_UPDATE
/// with `http2_window_update` as the increment, so the target window below is that value
/// plus the protocol's initial 65 535 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct H2Settings {
    header_table_size: Option<u32>,
    enable_push: Option<bool>,
    initial_window_size: u32,
    max_header_list_size: Option<u32>,
    max_concurrent_streams: Option<u32>,
    max_frame_size: Option<u32>,
    /// Target connection-level receive window (`http2_window_update + 65_535`).
    connection_window: u32,
}

impl H2Settings {
    /// Chromium 119+ from the reference: `1:65536;2:0;4:6291456;6:262144`, plus a
    /// 15 663 105 WINDOW_UPDATE. This is also the historical default here.
    const CHROME: Self = Self {
        header_table_size: Some(65_536),
        enable_push: Some(false),
        initial_window_size: 6_291_456,
        max_header_list_size: Some(262_144),
        max_concurrent_streams: None,
        max_frame_size: None,
        connection_window: 15_728_640,
    };

    /// Firefox 133+ from the reference: `1:65536;2:0;4:131072;5:16384`, plus a
    /// 12 517 377 WINDOW_UPDATE.
    const FIREFOX: Self = Self {
        header_table_size: Some(65_536),
        enable_push: Some(false),
        initial_window_size: 131_072,
        max_header_list_size: None,
        max_concurrent_streams: None,
        max_frame_size: Some(16_384),
        connection_window: 12_582_912,
    };

    /// Safari 26.x from the reference: `2:0;3:100;4:2097152;9:1`, plus a
    /// 10 420 225 WINDOW_UPDATE. Setting 9 (`NO_RFC7540_PRIORITIES`) has no h2-crate
    /// builder method, so it is the one reference byte we cannot send.
    const SAFARI: Self = Self {
        header_table_size: None,
        enable_push: Some(false),
        initial_window_size: 2_097_152,
        max_header_list_size: None,
        max_concurrent_streams: Some(100),
        max_frame_size: None,
        connection_window: 10_485_760,
    };

    /// OkHttp 4 / Android from the reference: `2:0;4:4194304;3:100`, plus a
    /// 10 485 760 WINDOW_UPDATE. utls's Android 11 preset is also OkHttp, but the
    /// reference has no Android 11 row, so this is the closest documented set.
    const ANDROID: Self = Self {
        header_table_size: None,
        enable_push: Some(false),
        initial_window_size: 4_194_304,
        max_header_list_size: None,
        max_concurrent_streams: Some(100),
        max_frame_size: None,
        connection_window: 10_551_295,
    };

    /// Edge 99 from the reference: `1:65536;3:1000;4:6291456;6:262144`, plus a
    /// 15 663 105 WINDOW_UPDATE. utls's Edge 85 preset has no reference row, so this
    /// Chromium set is the closest documented one. Edge does not send ENABLE_PUSH.
    const EDGE: Self = Self {
        header_table_size: Some(65_536),
        enable_push: None,
        initial_window_size: 6_291_456,
        max_header_list_size: Some(262_144),
        max_concurrent_streams: Some(1000),
        max_frame_size: None,
        connection_window: 15_728_640,
    };

    /// Picks the set for a profile. There is no reference row for 360 Browser or QQ
    /// Browser; both are Chromium forks, so they keep the Chromium set, as does
    /// `randomized` (whose TLS profile is built from modern Chromium lists). `random`
    /// arrives as the preset it drew. `none`/`rustls` keep the historical Chrome values.
    pub(crate) fn for_fingerprint(fingerprint: Option<Fingerprint>) -> Self {
        match fingerprint {
            Some(Fingerprint::Firefox) => Self::FIREFOX,
            Some(Fingerprint::Safari) => Self::SAFARI,
            // No documented iOS 14 row; use the Apple desktop set.
            Some(Fingerprint::Ios) => Self::SAFARI,
            Some(Fingerprint::Android) => Self::ANDROID,
            Some(Fingerprint::Edge) => Self::EDGE,
            Some(Fingerprint::Browser360) | Some(Fingerprint::Qq) => Self::CHROME,
            Some(Fingerprint::Chrome) | Some(Fingerprint::Randomized) | None => Self::CHROME,
        }
    }

    pub(crate) fn apply(self, builder: &mut h2::client::Builder) {
        if let Some(size) = self.header_table_size {
            builder.header_table_size(size);
        }
        if let Some(enabled) = self.enable_push {
            builder.enable_push(enabled);
        }
        builder.initial_window_size(self.initial_window_size);
        builder.initial_connection_window_size(self.connection_window);
        if let Some(size) = self.max_header_list_size {
            builder.max_header_list_size(size);
        }
        if let Some(max) = self.max_concurrent_streams {
            builder.max_concurrent_streams(max);
        }
        if let Some(max) = self.max_frame_size {
            builder.max_frame_size(max);
        }
    }
}

// By dubr1k (github.com/dubr1k), PR #32: CDN request shapes (padding, session
// and sequence placements, GET uploads).
struct RequestShape {
    target: String,
    headers: Vec<(String, String)>,
}

fn set_header(headers: &mut Vec<(String, String)>, key: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
    headers.push((key.to_string(), value));
}

fn remove_query(query: &mut String, key: &str) {
    // Keep every byte of unrelated/signed query parameters, including flag-only
    // fields, percent-escape case, non-UTF8 escapes and the original spacing.
    let parts: Vec<&str> = query
        .split('&')
        .filter(|part| {
            url::form_urlencoded::parse(part.as_bytes())
                .next()
                .is_none_or(|(k, _)| k != key)
        })
        .collect();
    *query = parts.join("&");
}

fn set_query(query: &mut String, key: &str, value: &str) {
    remove_query(query, key);
    let mut out = std::mem::take(query);
    if !out.is_empty() {
        out.push('&');
    }
    out.push_str(
        &url::form_urlencoded::Serializer::new(String::new())
            .append_pair(key, value)
            .finish(),
    );
    *query = out;
}

fn remove_cookie(headers: &mut Vec<(String, String)>, key: &str) {
    let value = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.split_once('=').is_none_or(|(name, _)| name.trim() != key))
        .collect::<Vec<_>>()
        .join("; ");
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    if !value.is_empty() {
        headers.push(("Cookie".into(), value));
    }
}

/// Appends one cookie pair to the single `Cookie` header.
fn add_cookie(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    let pair = format!("{name}={value}");
    let value = match headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    {
        Some((_, old)) => format!("{old}; {pair}"),
        None => pair,
    };
    set_header(headers, "Cookie", value);
}

/// Splits an upload packet the way Xray does: base64url the whole packet, then
/// cut the encoded string into random chunks. The server concatenates the
/// chunks before decoding, so chunk boundaries may fall inside a base64 group.
fn upload_chunks(cfg: &XhttpConfig, data: &[u8]) -> Vec<String> {
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data);
    let range = cfg.uplink_chunk_size();
    let mut chunks = Vec::new();
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let n = (range.pick() as usize).min(rest.len());
        chunks.push(rest[..n].to_string());
        rest = &rest[n..];
    }
    chunks
}

fn huffman_bits(c: u8) -> usize {
    // RFC 7541 appendix B, restricted to the base62 alphabet used by Xray.
    match c {
        b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
        b'3'..=b'9'
        | b'A'
        | b'b'
        | b'd'
        | b'f'
        | b'g'
        | b'h'
        | b'l'
        | b'm'
        | b'n'
        | b'p'
        | b'r'
        | b'u' => 6,
        b'X' | b'Z' => 8,
        _ => 7,
    }
}

fn padding(cfg: &XhttpConfig) -> String {
    let length = cfg.padding().pick() as usize;
    if !cfg.x_padding_obfs_mode || cfg.x_padding_method != "tokenish" {
        return "X".repeat(length);
    }
    const TABLE: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let mut out = String::new();
    let mut bits: usize = 0;
    // The server validates the Huffman-encoded size, not the string length.
    while bits.div_ceil(8) < length {
        let c = TABLE[rng.gen_range(0..TABLE.len())];
        bits += huffman_bits(c);
        out.push(char::from(c));
    }
    out
}

fn h2_err(e: h2::Error) -> Error {
    Error::protocol(format!("xhttp: {e}"))
}

/// Chrome major version as of today (a new one roughly every five weeks).
fn chrome_version() -> u64 {
    // Chrome 144 shipped on 2026-01-13.
    const BASE: u64 = 1_768_262_400;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(BASE);
    144 + now.saturating_sub(BASE) / (35 * 86_400)
}

/// The User-Agent of today's Chrome on Windows.
pub(crate) fn chrome_user_agent() -> String {
    let v = chrome_version();
    format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
    )
}

/// Browser-like headers of a `fetch()` request (what Xray sends by default).
fn browser_headers(user: &std::collections::BTreeMap<String, String>) -> Vec<(String, String)> {
    let mut h: Vec<(String, String)> = user.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let has = |h: &Vec<(String, String)>, k: &str| h.iter().any(|(n, _)| n.eq_ignore_ascii_case(k));
    let set = |h: &mut Vec<(String, String)>, k: &str, v: String| {
        if !has(h, k) {
            h.push((k.to_string(), v));
        }
    };
    if !has(&h, "User-Agent") {
        let v = chrome_version();
        set(
            &mut h,
            "Sec-CH-UA",
            format!("\"Chromium\";v=\"{v}\", \"Google Chrome\";v=\"{v}\", \"Not-A.Brand\";v=\"24\""),
        );
        set(&mut h, "Sec-CH-UA-Mobile", "?0".into());
        set(&mut h, "Sec-CH-UA-Platform", "\"Windows\"".into());
        set(&mut h, "User-Agent", chrome_user_agent());
        set(&mut h, "Accept-Language", "en-US,en;q=0.9".into());
    }
    set(&mut h, "Sec-Fetch-Mode", "cors".into());
    set(&mut h, "Sec-Fetch-Dest", "empty".into());
    set(&mut h, "Sec-Fetch-Site", "same-origin".into());
    set(&mut h, "Priority", "u=1, i".into());
    set(&mut h, "Cache-Control", "no-cache".into());
    set(&mut h, "Pragma", "no-cache".into());
    set(&mut h, "Accept", "*/*".into());
    h
}

/// HTTP version on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Http {
    H1,
    H2,
}

/// Opens the TCP + TLS/REALITY connection under the HTTP layer.
struct Dialer {
    server: ServerEndpoint,
    sockets: Arc<SocketFactory>,
    tls: Option<TlsClient>,
    reality: Option<RealityClient>,
    fragment: Option<FragmentConfig>,
}

impl Dialer {
    async fn dial(&self) -> Result<BoxStream> {
        let tcp = self.server.connect(&self.sockets).await?;
        Ok(match (&self.reality, &self.tls) {
            (Some(r), _) => {
                let mut s = r.connect(tcp, self.fragment.as_ref()).await?;
                // Nothing above HTTP/2 needs record boundaries, so let the TLS
                // stream drain the socket in bulk: reading one record at a time
                // took 34 651 syscalls of 1.9 KB for every 64 MiB.
                s.set_bulk();
                Box::new(s)
            }
            (None, Some(t)) if self.fragment.is_some() => {
                let mut s = t.connect_record(tcp, self.fragment.as_ref()).await?;
                s.set_bulk();
                Box::new(s)
            }
            (None, Some(t)) => Box::new(t.connect(tcp).await?),
            (None, None) => tcp,
        })
    }
}

/// How often a keep-alive task looks at its pool when nothing else wakes it.
const RETIRE_CHECK: Duration = Duration::from_secs(60);

/// When a connection last received anything, for the keep-alive.
#[derive(Clone)]
struct ReadClock {
    since: Instant,
    /// Milliseconds after `since`.
    last: Arc<AtomicU64>,
}

impl ReadClock {
    fn new() -> ReadClock {
        ReadClock {
            since: Instant::now(),
            last: Arc::new(AtomicU64::new(0)),
        }
    }

    fn tick(&self) {
        let ms = u64::try_from(self.since.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(ms, Ordering::Relaxed);
    }

    /// How long nothing has been received.
    fn quiet(&self) -> Duration {
        self.since
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last.load(Ordering::Relaxed)))
    }
}

/// A connection stream that stamps a `ReadClock` on every read.
struct Heard {
    io: BoxStream,
    clock: ReadClock,
}

impl AsyncRead for Heard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.clock.tick();
        }
        r
    }
}

impl AsyncWrite for Heard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// An XHTTP client for one server.
pub struct XhttpClient {
    cfg: XhttpConfig,
    mode: XhttpMode,
    http: Http,
    scheme: &'static str,
    host: String,
    path: String,
    query: String,
    dialer: Dialer,
    pool: Arc<pool::H2Pool>,
    /// UDP sessions get their own connections: they share one h2 stream per
    /// source socket instead of dialing a tunnel each, and keeping them off the
    /// TCP pool means a bulk download cannot stall UDP datagrams in the same
    /// connection window.
    udp_pool: Arc<pool::H2Pool>,
    fingerprint: Option<Fingerprint>,
}

impl std::fmt::Debug for XhttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpClient")
            .field("mode", &self.mode)
            .field("http", &self.http)
            .field("host", &self.host)
            .field("path", &self.path)
            .finish()
    }
}

impl XhttpClient {
    /// Builds a client. `alpn` is the TLS ALPN list (decides HTTP/1.1 vs HTTP/2);
    /// `sni` the TLS or REALITY server name.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: &XhttpConfig,
        server: ServerEndpoint,
        sockets: Arc<SocketFactory>,
        tls: Option<TlsClient>,
        alpn: &[String],
        sni: Option<&str>,
        reality: Option<RealityClient>,
        fragment: Option<FragmentConfig>,
    ) -> Result<XhttpClient> {
        cfg.validate()?;
        let secure = tls.is_some() || reality.is_some();
        let http = if reality.is_some() {
            Http::H2
        } else if tls.is_some() {
            match alpn {
                [one] if one == "http/1.1" => Http::H1,
                [one] if one == "h3" => {
                    return Err(Error::Unsupported("XHTTP over HTTP/3 is not supported yet".into()));
                }
                _ => Http::H2,
            }
        } else {
            Http::H1
        };
        let mode = cfg.mode.resolve(reality.is_some());
        if http == Http::H1 && mode != XhttpMode::PacketUp {
            return Err(Error::Unsupported(format!(
                "XHTTP {mode:?} over HTTP/1.1: use packet-up or TLS with HTTP/2"
            )));
        }
        let host = cfg
            .host
            .clone()
            .or_else(|| sni.map(str::to_string))
            .unwrap_or_else(|| server.host.clone());
        let fingerprint = reality
            .as_ref()
            .and_then(RealityClient::fingerprint)
            .or_else(|| tls.as_ref().and_then(TlsClient::fingerprint));
        // UDP flows get their own connections, under the same `maxConnections`.
        let (tcp_pool, udp_pool) = pool::H2Pool::pair(cfg.xmux.clone().unwrap_or_else(XmuxConfig::xray_default));
        Ok(XhttpClient {
            mode,
            http,
            scheme: if secure { "https" } else { "http" },
            host,
            path: cfg.normalized_path(),
            query: cfg.query().to_string(),
            pool: Arc::new(tcp_pool),
            udp_pool: Arc::new(udp_pool),
            cfg: cfg.clone(),
            dialer: Dialer {
                server,
                sockets,
                tls,
                reality,
                fragment,
            },
            fingerprint,
        })
    }

    /// The mode in use.
    pub fn mode(&self) -> XhttpMode {
        self.mode
    }

    /// The HTTP/2 SETTINGS chosen from the outbound's browser fingerprint.
    fn h2_settings(&self) -> H2Settings {
        H2Settings::for_fingerprint(self.fingerprint)
    }

    // By dubr1k (github.com/dubr1k), PR #32.
    /// One shared wire-format builder for both HTTP/1.1 and HTTP/2.
    fn request_shape(
        &self,
        session: Option<&str>,
        seq: Option<u64>,
        stream_body: bool,
    ) -> RequestShape {
        let mut t = self.path.clone();
        let mut h = browser_headers(&self.cfg.headers);
        let mut query = self.query.clone();
        // A downlink has no sequence number. Remove stale transport-owned
        // values even when this request will not replace them with a new one.
        for (placement, key) in [
            (self.cfg.session_placement(), self.cfg.session_key()),
            (self.cfg.sequence_placement(), self.cfg.sequence_key()),
        ] {
            match placement {
                "query" => remove_query(&mut query, key),
                "cookie" => remove_cookie(&mut h, key),
                "header" => h.retain(|(k, _)| !k.eq_ignore_ascii_case(key)),
                _ => {}
            }
        }
        let mut put = |placement: &str,
                       key: &str,
                       value: &str,
                       target: &mut String,
                       headers: &mut Vec<(String, String)>| {
            match placement {
                "path" => {
                    if !target.ends_with('/') {
                        target.push('/');
                    }
                    target.push_str(value);
                }
                "query" => {
                    set_query(&mut query, key, value);
                }
                "header" => set_header(headers, key, value.to_string()),
                "cookie" => {
                    // Leaves at most one Cookie header, without this key.
                    remove_cookie(headers, key);
                    let pair = format!("{key}={value}");
                    let value = match headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                    {
                        Some((_, old)) => format!("{old}; {pair}"),
                        None => pair,
                    };
                    set_header(headers, "Cookie", value);
                }
                _ => {}
            }
        };
        let pad = padding(&self.cfg);
        let placement = if self.cfg.x_padding_obfs_mode {
            self.cfg.padding_placement()
        } else {
            "queryInHeader"
        };
        let key = if self.cfg.x_padding_obfs_mode {
            self.cfg.padding_key()
        } else {
            "x_padding"
        };
        let header = if self.cfg.x_padding_obfs_mode {
            self.cfg.padding_header()
        } else {
            "Referer"
        };
        if placement == "queryInHeader" {
            let q = url::form_urlencoded::Serializer::new(String::new())
                .append_pair(key, &pad)
                .finish();
            set_header(
                &mut h,
                header,
                format!("{}://{}{}?{q}", self.scheme, self.host, self.path),
            );
        } else {
            put(
                placement,
                if placement == "header" { header } else { key },
                &pad,
                &mut t,
                &mut h,
            );
        }
        if let Some(s) = session {
            put(
                self.cfg.session_placement(),
                self.cfg.session_key(),
                s,
                &mut t,
                &mut h,
            );
        }
        if let Some(n) = seq {
            put(
                self.cfg.sequence_placement(),
                self.cfg.sequence_key(),
                &n.to_string(),
                &mut t,
                &mut h,
            );
        }
        if !query.is_empty() {
            t.push('?');
            t.push_str(&query);
        }
        if stream_body && !self.cfg.no_grpc_header {
            set_header(&mut h, "Content-Type", "application/grpc".into());
        }
        RequestShape {
            target: t,
            headers: h,
        }
    }

    /// Adds packet-up payload headers/cookies to a request shape.
    fn add_uplink_payload(&self, shape: &mut RequestShape, data: &[u8]) {
        let placement = self.cfg.uplink_placement();
        if !matches!(placement, "header" | "cookie") {
            return;
        }
        let key = self.cfg.uplink_data_key();
        for (i, chunk) in upload_chunks(&self.cfg, data).into_iter().enumerate() {
            if placement == "header" {
                set_header(&mut shape.headers, &format!("{key}-{i}"), chunk);
            } else {
                add_cookie(&mut shape.headers, &format!("{key}_{i}"), &chunk);
            }
        }
    }

    fn h2_request_shape(
        &self,
        method: http::Method,
        shape: RequestShape,
        len: Option<usize>,
    ) -> Result<http::Request<()>> {
        let mut b = http::Request::builder()
            .method(method)
            .uri(format!("{}://{}{}", self.scheme, self.host, shape.target));
        for (k, v) in shape.headers {
            b = b.header(k, v);
        }
        if let Some(n) = len {
            b = b.header("content-length", n);
        }
        b.body(()).map_err(|e| Error::protocol(format!("xhttp: {e}")))
    }

    /// The HTTP/2 PING period. `hKeepAlivePeriod` follows Xray: `0` is
    /// Chrome's 45 s and a negative value disables PINGs. An idle tunnel that
    /// nothing pings is reaped by NATs and CDNs, and the next session then
    /// pays a handshake.
    fn keep_alive(&self) -> Option<Duration> {
        match self.cfg.xmux.as_ref().and_then(|x| x.h_keep_alive_period) {
            Some(v) if v < 0 => None,
            Some(v) if v > 0 => Some(Duration::from_secs(u64::try_from(v).unwrap_or(45))),
            _ => Some(Duration::from_secs(45)),
        }
    }

    /// Looks after one pooled connection, the way Go's HTTP/2 transport in
    /// Xray does (`ReadIdleTimeout`): a PING goes out only after a whole
    /// period without any frame from the server, so a busy connection is
    /// never pinged. NATs and CDNs reap bindings that go quiet, and a PING
    /// also notices a connection that died without a FIN. On each wake-up the
    /// task also retires the pool's idle connections, so an unused pool
    /// shrinks without waiting for the next session. The task stops when the
    /// pool drops the connection; returns the stop flag the pool flips then.
    // By Pavel Shakhmin (github.com/pshakhmin), PR #42.
    fn spawn_keep_alive(
        &self,
        pings: Option<h2::PingPong>,
        closed: &Arc<AtomicBool>,
        heard: ReadClock,
        pool: &Arc<pool::H2Pool>,
    ) -> Option<Arc<AtomicBool>> {
        let mut pings = pings?;
        let period = self.keep_alive();
        let pool = Arc::downgrade(pool);
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            let mut wait = period.unwrap_or(RETIRE_CHECK).min(RETIRE_CHECK);
            loop {
                tokio::time::sleep(wait).await;
                if flag.load(Ordering::Relaxed) || closed.load(Ordering::Relaxed) {
                    return;
                }
                match pool.upgrade() {
                    Some(pool) => pool.retire_idle_now(),
                    None => return,
                }
                wait = RETIRE_CHECK;
                let Some(period) = period else { continue };
                let quiet = heard.quiet();
                if quiet < period {
                    wait = wait.min(period - quiet);
                    continue;
                }
                // A pong that does not come back means the tunnel is gone,
                // even if TCP has not noticed: retire the connection instead
                // of handing it to the next session. An immediate error means
                // the same.
                match tokio::time::timeout(Duration::from_secs(15), pings.ping(h2::Ping::opaque()))
                    .await
                {
                    Ok(Ok(_)) => wait = wait.min(period),
                    _ => {
                        closed.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
        });
        Some(stop)
    }

    fn h2_request(
        &self,
        method: http::Method,
        session: Option<&str>,
        seq: Option<u64>,
        stream_body: bool,
        len: Option<usize>,
    ) -> Result<http::Request<()>> {
        let shape = self.request_shape(session, seq, stream_body);
        self.h2_request_shape(method, shape, len)
    }

    /// A packet-up request whose payload travels in headers or cookies.
    fn h2_request_with_payload(
        &self,
        method: http::Method,
        session: &str,
        seq: u64,
        data: &[u8],
    ) -> Result<http::Request<()>> {
        let mut shape = self.request_shape(Some(session), Some(seq), false);
        self.add_uplink_payload(&mut shape, data);
        // Xray sends a POST with no body in these placements.
        self.h2_request_shape(method, shape, Some(0))
    }

    async fn dial_h2(
        &self,
        pool: Arc<pool::H2Pool>,
    ) -> Result<(SendRequest<Bytes>, Arc<AtomicBool>, Option<Arc<AtomicBool>>)> {
        let clock = ReadClock::new();
        let io = Heard {
            io: self.dialer.dial().await?,
            clock: clock.clone(),
        };
        let mut builder = h2::client::Builder::new();
        self.h2_settings().apply(&mut builder);
        let (send, mut conn) = builder.handshake::<_, Bytes>(io).await.map_err(h2_err)?;
        // Must be taken from the connection before it is driven to completion.
        let pings = conn.ping_pong();
        let closed = Arc::new(AtomicBool::new(false));
        let flag = closed.clone();
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!("xhttp connection ended: {e}");
            }
            flag.store(true, Ordering::Relaxed);
        });
        let ping = self.spawn_keep_alive(pings, &closed, clock, &pool);
        Ok((send, closed, ping))
    }

    /// Opens a new XHTTP session.
    pub async fn open(self: &Arc<Self>) -> Result<BoxStream> {
        let pool = self.pool.clone();
        self.open_with(false, &pool).await
    }

    /// Opens a new XHTTP session that may share a connection already carrying
    /// another session. UDP flows are short and numerous (one per destination,
    /// and new destinations appear while the application runs), so dialing a fresh
    /// TLS connection for each costs a handshake per flow; an h2 stream on a
    /// live connection costs nothing. These flows use their own pool, so a
    /// bulk TCP download cannot share their connection window.
    pub async fn open_shared(self: &Arc<Self>) -> Result<BoxStream> {
        let pool = self.udp_pool.clone();
        self.open_with(true, &pool).await
    }

    async fn open_with(
        self: &Arc<Self>,
        share: bool,
        pool: &Arc<pool::H2Pool>,
    ) -> Result<BoxStream> {
        // Stream-one, stream-up and auto let the caller use the h2 streams
        // directly; packet-up needs batching state and h1 is a different path.
        if self.http == Http::H2
            && matches!(
                self.mode,
                XhttpMode::StreamOne | XhttpMode::StreamUp | XhttpMode::Auto
            )
        {
            return self.open_bridge(share, pool).await;
        }
        let (user, inner) = tokio::io::duplex(PIPE);
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        match self.http {
            Http::H2 => self.open_h2(inner, cancelled, share, pool).await?,
            Http::H1 => self.open_h1(inner, cancelled, share).await?,
        }
        Ok(Box::new(PacketPipe {
            inner: user,
            _cancel: cancel,
        }))
    }

    /// Opens a streaming h2 session as one duplex stream, without the pipe.
    async fn open_bridge(
        self: &Arc<Self>,
        share: bool,
        pool: &Arc<pool::H2Pool>,
    ) -> Result<BoxStream> {
        let dial_pool = pool.clone();
        let lease = pool.get(share, || self.dial_h2(dial_pool)).await?;
        match self.mode {
            XhttpMode::StreamOne | XhttpMode::Auto => {
                let req = self.h2_request(self.uplink_method(), None, None, true, None)?;
                let (resp, tx) = lease
                    .request()
                    .ready()
                    .await
                    .map_err(h2_err)?
                    .send_request(req, false)
                    .map_err(h2_err)?;
                Ok(Box::new(H2Bridge::new(lease, tx, resp)))
            }
            XhttpMode::StreamUp => {
                let session = self.cfg.new_session_id();
                let get = self.h2_request(http::Method::GET, Some(&session), None, false, None)?;
                let (resp, _) = lease
                    .request()
                    .ready()
                    .await
                    .map_err(h2_err)?
                    .send_request(get, true)
                    .map_err(h2_err)?;
                let post =
                    self.h2_request(self.uplink_method(), Some(&session), None, true, None)?;
                let (post_resp, tx) = lease
                    .request()
                    .ready()
                    .await
                    .map_err(h2_err)?
                    .send_request(post, false)
                    .map_err(h2_err)?;
                // The upload response carries no data, but it still has to be
                // polled: an unread response keeps its stream state alive and
                // blocks the connection once the window is spent. A tiny
                // detached task is cheaper than polling the future from every
                // bridge read and write.
                tokio::spawn(async move {
                    match post_resp.await {
                        Ok(r) => {
                            let mut body = r.into_body();
                            while let Some(Ok(_)) = body.data().await {}
                        }
                        Err(e) => tracing::debug!("xhttp upload response: {e}"),
                    }
                });
                Ok(Box::new(H2Bridge::new(lease, tx, resp)))
            }
            // `open` only sends the streaming modes here.
            _ => Err(Error::protocol("xhttp: no streaming bridge for this mode")),
        }
    }

    /// Opens a packet-up session through the in-memory duplex pipe.
    async fn open_h2(
        self: &Arc<Self>,
        inner: DuplexStream,
        cancelled: tokio::sync::oneshot::Receiver<()>,
        share: bool,
        pool: &Arc<pool::H2Pool>,
    ) -> Result<()> {
        let dial_pool = pool.clone();
        let lease = pool.get(share, || self.dial_h2(dial_pool)).await?;
        let (r, w) = tokio::io::split(inner);
        let session = self.cfg.new_session_id();
        let get = self.h2_request(http::Method::GET, Some(&session), None, false, None)?;
        let (resp, _) = lease
            .request()
            .ready()
            .await
            .map_err(h2_err)?
            .send_request(get, true)
            .map_err(h2_err)?;
        let me = self.clone();
        tokio::spawn(async move {
            // A refused POST has to end the session even when the server holds
            // the GET open: the download waits for a response that never comes.
            let (fail_tx, fail_rx) = tokio::sync::watch::channel::<Option<String>>(None);
            // Keep a sender alive: the end of the upload is not a failure, and
            // the download must not take the closed channel for one.
            let _keep_alive = fail_tx.clone();
            let up = async {
                let res = me.upload_packets_h2(&lease, &session, r).await;
                if let Err(e) = &res {
                    let _ = fail_tx.send(Some(e.to_string()));
                }
                res
            };
            let down = async move {
                let mut fail_rx = fail_rx;
                tokio::select! {
                    d = download_h2(resp, w) => d,
                    // Dropping the response resets the GET, and the lease goes
                    // with this task; the caller's read side ends right here.
                    _ = fail_rx.changed() => Ok(()),
                }
            };
            tokio::select! {
                (u, d) = async { tokio::join!(up, down) } => log_end(u, d),
                // The caller dropped the session: dropping the response resets
                // the GET, and the lease goes with this task.
                _ = cancelled => {}
            }
        });
        Ok(())
    }

    /// Reads what the caller wrote and posts it in packets: first read blocks,
    /// then the minimum interval passes and whatever else is waiting joins in.
    async fn read_batch(
        &self,
        r: &mut ReadHalf<DuplexStream>,
        buf: &mut [u8],
        last: &mut Option<Instant>,
        interval: Range,
    ) -> Result<usize> {
        let mut len = r.read(buf).await?;
        if len == 0 {
            return Ok(0);
        }
        if let Some(t) = *last {
            let wait = Duration::from_millis(u64::from(interval.pick())).saturating_sub(t.elapsed());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        while len < buf.len() {
            match tokio::time::timeout(Duration::ZERO, r.read(&mut buf[len..])).await {
                Ok(Ok(n)) if n > 0 => len += n,
                _ => break,
            }
        }
        *last = Some(Instant::now());
        Ok(len)
    }

    async fn upload_packets_h2(
        &self,
        lease: &pool::Lease,
        session: &str,
        mut r: ReadHalf<DuplexStream>,
    ) -> Result<()> {
        let max = self.cfg.max_post().pick().max(1) as usize;
        let mut buf = vec![0u8; max.min(1 << 20)];
        let interval = self.cfg.post_interval();
        let in_metadata = matches!(self.cfg.uplink_placement(), "header" | "cookie");
        // A failed POST has to end the session even while nothing is written:
        // the server may leave the GET open forever, and the next read would
        // never return to notice a flag.
        let (fail_tx, mut fail_rx) = tokio::sync::watch::channel::<Option<String>>(None);
        let mut last = None;
        let mut seq = 0u64;
        loop {
            let n = tokio::select! {
                n = self.read_batch(&mut r, &mut buf, &mut last, interval) => n?,
                _ = fail_rx.changed() => {
                    let reason = fail_rx.borrow_and_update().clone().unwrap_or_default();
                    return Err(Error::protocol(format!("xhttp upload: {reason}")));
                }
            };
            if n == 0 {
                return Ok(());
            }
            let req = if in_metadata {
                self.h2_request_with_payload(
                    self.uplink_method(),
                    session,
                    seq,
                    &buf[..n],
                )?
            } else {
                self.h2_request(
                    self.uplink_method(),
                    Some(session),
                    Some(seq),
                    false,
                    Some(n),
                )?
            };
            seq += 1;
            let (resp, mut tx) = lease
                .request()
                .ready()
                .await
                .map_err(h2_err)?
                .send_request(req, in_metadata)
                .map_err(h2_err)?;
            if !in_metadata {
                send_data(&mut tx, Bytes::copy_from_slice(&buf[..n]), true).await?;
            }
            let fail_tx = fail_tx.clone();
            tokio::spawn(async move {
                match resp.await {
                    Ok(r) if r.status() == http::StatusCode::OK => {
                        let mut body = r.into_body();
                        while let Some(Ok(_)) = body.data().await {}
                    }
                    Ok(r) => {
                        tracing::info!("xhttp upload: status {}", r.status());
                        let _ = fail_tx.send(Some(format!("server answered {}", r.status())));
                    }
                    Err(e) => {
                        tracing::info!("xhttp upload failed: {e}");
                        let _ = fail_tx.send(Some(e.to_string()));
                    }
                }
            });
        }
    }

    async fn open_h1(
        self: &Arc<Self>,
        inner: DuplexStream,
        cancelled: tokio::sync::oneshot::Receiver<()>,
        _share: bool,
    ) -> Result<()> {
        let session = self.cfg.new_session_id();
        let io = self.dialer.dial().await?;
        let (rd, mut wr) = tokio::io::split(io);
        let mut rd = BufReader::new(rd);
        let shape = self.request_shape(Some(&session), None, false);
        h1::write_request(
            &mut wr,
            "GET",
            &shape.target,
            &self.host,
            &shape.headers,
            None,
        )
        .await?;
        let head = h1::read_head(&mut rd).await?;
        if head.status != 200 {
            return Err(Error::protocol(format!("xhttp: server answered {}", head.status)));
        }
        let (r, mut w) = tokio::io::split(inner);
        let me = self.clone();
        tokio::spawn(async move {
            // A refused POST ends the session even when the server holds the
            // response body open: the upload reports it, and the download stops.
            let (fail_tx, fail_rx) = tokio::sync::watch::channel::<Option<String>>(None);
            // Keep a sender alive so the end of the upload is not a failure.
            let _keep_alive = fail_tx.clone();
            let up = async {
                let res = me.upload_packets_h1(&session, r).await;
                if let Err(e) = &res {
                    let _ = fail_tx.send(Some(e.to_string()));
                }
                res
            };
            let down = async move {
                let mut fail_rx = fail_rx;
                let down = async {
                    let res = h1::copy_body(&mut rd, head.body, Some(&mut w)).await;
                    let _ = w.shutdown().await;
                    drop(wr);
                    res
                };
                tokio::select! {
                    d = down => d,
                    // Dropping the connection ends the caller's read side.
                    _ = fail_rx.changed() => Ok(()),
                }
            };
            tokio::select! {
                (u, d) = async { tokio::join!(up, down) } => log_end(u, d),
                // The caller dropped the session: close the download connection.
                _ = cancelled => {}
            }
        });
        Ok(())
    }

    async fn upload_packets_h1(&self, session: &str, mut r: ReadHalf<DuplexStream>) -> Result<()> {
        let max = self.cfg.max_post().pick().max(1) as usize;
        let mut buf = vec![0u8; max.min(1 << 20)];
        let interval = self.cfg.post_interval();
        let in_metadata = matches!(self.cfg.uplink_placement(), "header" | "cookie");
        let mut last = None;
        let mut seq = 0u64;
        type Conn = (BufReader<ReadHalf<BoxStream>>, WriteHalf<BoxStream>);
        let mut conn: Option<Conn> = None;
        loop {
            let n = self.read_batch(&mut r, &mut buf, &mut last, interval).await?;
            if n == 0 {
                return Ok(());
            }
            let mut shape = self.request_shape(Some(session), Some(seq), false);
            let body: &[u8] = if in_metadata {
                self.add_uplink_payload(&mut shape, &buf[..n]);
                &[]
            } else {
                &buf[..n]
            };
            seq += 1;
            let mut attempt = 0;
            loop {
                attempt += 1;
                let reused = conn.is_some();
                if conn.is_none() {
                    let (a, b) = tokio::io::split(self.dialer.dial().await?);
                    conn = Some((BufReader::new(a), b));
                }
                let Some((cr, cw)) = conn.as_mut().map(|c| (&mut c.0, &mut c.1)) else {
                    return Err(Error::protocol("xhttp: no upload connection"));
                };
                let sent = async {
                    h1::write_request(
                        cw,
                        self.cfg.uplink_method(),
                        &shape.target,
                        &self.host,
                        &shape.headers,
                        Some(body),
                    )
                    .await?;
                    let head = h1::read_head(cr).await?;
                    h1::copy_body::<_, tokio::io::Sink>(cr, head.body, None).await?;
                    Ok::<_, Error>(head)
                }
                .await;
                match sent {
                    Ok(head) => {
                        if head.close {
                            conn = None;
                        }
                        if head.status != 200 {
                            return Err(Error::protocol(format!("xhttp upload: status {}", head.status)));
                        }
                        break;
                    }
                    // A kept-alive connection may have been closed meanwhile.
                    Err(_) if reused && attempt == 1 => conn = None,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    // By dubr1k (github.com/dubr1k), PR #32.
    fn uplink_method(&self) -> http::Method {
        // Validated by XhttpConfig; unknown methods never reach the wire.
        match self.cfg.uplink_method() {
            "GET" => http::Method::GET,
            "PUT" => http::Method::PUT,
            "PATCH" => http::Method::PATCH,
            "DELETE" => http::Method::DELETE,
            _ => http::Method::POST,
        }
    }
}

/// The caller's end of a packet-up or HTTP/1.1 session. Dropping it stops the
/// session task: otherwise the download would wait for the server to send or
/// end the GET, holding the pooled lease and the upload buffer meanwhile.
struct PacketPipe {
    inner: DuplexStream,
    _cancel: tokio::sync::oneshot::Sender<()>,
}

impl AsyncRead for PacketPipe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PacketPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One XHTTP stream: writes go straight into the h2 request body, reads come
/// out of a pipe that a pump task fills from the response body.
///
/// The download side keeps the pipe on purpose. The pump drains the response
/// while the caller is busy writing to its own peer, so the h2 window stays
/// open; letting the caller read the body itself closes that window every
/// time the peer stalls, which cost 12% of one download stream at RTT 50.
/// The upload side is direct: a caller write becomes an h2 data frame with no
/// pipe and no second task to hand it over.
///
/// Dropping the bridge without `shutdown` (the relay was torn down) resets
/// the request and stops the pump: h2 does not cancel a stream on its own
/// while the pump still holds the response, so the server would wait for the
/// rest of the body and the lease would stay taken.
// By Pavel Shakhmin (github.com/pshakhmin), PR #42.
struct H2Bridge {
    tx: SendStream<Bytes>,
    down: DuplexStream,
    write_done: bool,
    /// The stream can outlive the download (stream-up uploads keep going after
    /// the server ends the GET), so it holds the connection too. The lease is
    /// shared with the pump: one session counts once.
    _lease: Arc<pool::Lease>,
    /// Dropped with the bridge, which stops the pump.
    _cancel: tokio::sync::oneshot::Sender<()>,
}

impl H2Bridge {
    /// Starts the download pump, which also holds the pooled connection lease.
    fn new(lease: pool::Lease, tx: SendStream<Bytes>, resp: h2::client::ResponseFuture) -> H2Bridge {
        let (down, inner) = tokio::io::duplex(PIPE);
        let lease = Arc::new(lease);
        let held = lease.clone();
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _lease = held;
            tokio::select! {
                r = download_h2(resp, inner) => {
                    if let Err(e) = r {
                        tracing::debug!("xhttp download ended: {e}");
                    }
                }
                // The bridge is gone: dropping the response resets the stream.
                _ = cancelled => {}
            }
        });
        H2Bridge {
            tx,
            down,
            write_done: false,
            _lease: lease,
            _cancel: cancel,
        }
    }
}

impl Drop for H2Bridge {
    fn drop(&mut self) {
        if !self.write_done {
            self.tx.send_reset(h2::Reason::CANCEL);
        }
    }
}

impl AsyncRead for H2Bridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Bridge {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.write_done {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.tx.reserve_capacity(buf.len());
        match this.tx.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::from(h2_err(e)))),
            Poll::Ready(None) => {
                this.write_done = true;
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
            // No capacity yet. h2 keeps the waker and wakes us when the window
            // opens, so returning `Pending` does not spin.
            Poll::Ready(Some(Ok(0))) => Poll::Pending,
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                match this.tx.send_data(Bytes::copy_from_slice(&buf[..n]), false) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(e) => Poll::Ready(Err(io::Error::from(h2_err(e)))),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.write_done {
            this.write_done = true;
            // An empty data frame with the end-of-stream flag ends the request.
            if let Err(e) = this.tx.send_data(Bytes::new(), true) {
                return Poll::Ready(Err(io::Error::from(h2_err(e))));
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn log_end(up: Result<()>, down: Result<()>) {
    if let Err(e) = up {
        tracing::debug!("xhttp upload ended: {e}");
    }
    if let Err(e) = down {
        tracing::debug!("xhttp download ended: {e}");
    }
}

/// Sends `data` respecting HTTP/2 flow control.
async fn send_data(tx: &mut SendStream<Bytes>, mut data: Bytes, end: bool) -> Result<()> {
    if data.is_empty() {
        if end {
            tx.send_data(data, true).map_err(h2_err)?;
        }
        return Ok(());
    }
    while !data.is_empty() {
        tx.reserve_capacity(data.len());
        let cap = match std::future::poll_fn(|cx| tx.poll_capacity(cx)).await {
            Some(Ok(c)) => c,
            Some(Err(e)) => return Err(h2_err(e)),
            None => return Err(Error::protocol("xhttp: stream closed")),
        };
        if cap == 0 {
            continue;
        }
        let chunk = data.split_to(cap.min(data.len()));
        tx.send_data(chunk, end && data.is_empty()).map_err(h2_err)?;
    }
    Ok(())
}

/// Copies a response body to the caller, then ends the caller's read side.
async fn download_h2<W: AsyncWrite + Unpin>(
    resp: h2::client::ResponseFuture,
    mut w: W,
) -> Result<()> {
    let res = async {
        let resp = resp.await.map_err(h2_err)?;
        if resp.status() != http::StatusCode::OK {
            return Err(Error::protocol(format!("xhttp: server answered {}", resp.status())));
        }
        let mut body: RecvStream = resp.into_body();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(h2_err)?;
            let _ = body.flow_control().release_capacity(chunk.len());
            w.write_all(&chunk).await?;
            w.flush().await?;
        }
        Ok(())
    }
    .await;
    let _ = w.shutdown().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(cfg: XhttpConfig) -> XhttpClient {
        let server = ServerEndpoint {
            host: "srv.example".into(),
            port: 443,
            addrs: vec![],
            via: None,
        };
        let tls_cfg: crate::config::TlsConfig = serde_json::from_str("{}").unwrap();
        let tls = TlsClient::new(&tls_cfg, "srv.example").ok();
        XhttpClient::new(&cfg, server, Arc::new(SocketFactory::default()), tls, &[], None, None, None)
            .unwrap()
    }

    #[tokio::test]
    async fn bridge_carries_a_stream() {
        // An h2 server that echoes the request body back as the response body.
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut data = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.unwrap();
                        let _ = body.flow_control().release_capacity(chunk.len());
                        data.extend_from_slice(&chunk);
                    }
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from(data), true).unwrap();
                });
            }
        });

        let pool = pool::H2Pool::new(XmuxConfig::xray_default());
        let (send, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let lease = pool
            .get(false, || async { Ok((send, Arc::new(AtomicBool::new(false)), None)) })
            .await
            .unwrap();
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.test/x")
            .body(())
            .unwrap();
        let (resp, tx) = lease
            .request()
            .ready()
            .await
            .unwrap()
            .send_request(req, false)
            .unwrap();
        let mut bridge = H2Bridge::new(lease, tx, resp);
        bridge.write_all(b"hello bridge").await.unwrap();
        bridge.shutdown().await.unwrap();
        let mut out = Vec::new();
        bridge.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello bridge");
    }

    /// A bridge dropped mid-upload (the relay was torn down) resets its
    /// request and frees the lease, even though the server never ends the
    /// response.
    #[tokio::test]
    async fn dropped_bridge_resets_the_stream_and_frees_the_lease() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (seen_tx, seen) = tokio::sync::oneshot::channel::<Option<h2::Reason>>();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                // Keep the connection driven.
                while let Some(Ok(_)) = conn.accept().await {}
            });
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let _send = respond.send_response(resp, false).unwrap();
            let mut body = req.into_body();
            let reason = loop {
                match body.data().await {
                    Some(Ok(chunk)) => {
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    Some(Err(e)) => break e.reason(),
                    None => break None,
                }
            };
            let _ = seen_tx.send(reason);
        });

        let pool = pool::H2Pool::new(XmuxConfig::xray_default());
        let (send, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let lease = pool
            .get(false, || async { Ok((send, Arc::new(AtomicBool::new(false)), None)) })
            .await
            .unwrap();
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.test/x")
            .body(())
            .unwrap();
        let (resp, tx) = lease
            .request()
            .ready()
            .await
            .unwrap()
            .send_request(req, false)
            .unwrap();
        let mut bridge = H2Bridge::new(lease, tx, resp);
        bridge.write_all(b"partial upload").await.unwrap();
        assert_eq!(pool.sessions(), 1, "one session counts once");
        drop(bridge);

        let reason = tokio::time::timeout(Duration::from_secs(5), seen)
            .await
            .expect("the server saw the stream end")
            .unwrap();
        assert_eq!(reason, Some(h2::Reason::CANCEL));
        tokio::time::timeout(Duration::from_secs(5), async {
            while pool.sessions() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the lease was released");
    }

    /// A packet-up session dropped by the caller resets its GET and frees the
    /// lease, even though the server never answers the GET.
    #[tokio::test]
    async fn dropped_packet_up_session_resets_the_get_and_frees_the_lease() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (seen_tx, seen) = tokio::sync::oneshot::channel::<Option<h2::Reason>>();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while let Some(Ok(_)) = conn.accept().await {} });
            // Never answer; report how the client ended the stream.
            let reason = std::future::poll_fn(|cx| respond.poll_reset(cx)).await.ok();
            let _ = seen_tx.send(reason);
        });

        let c = Arc::new(client(
            XhttpConfig::from_xray(&serde_json::json!({ "mode": "packet-up" })).unwrap(),
        ));
        let (send, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // Seed the pool so the session reuses this connection instead of dialing.
        let seed = c
            .pool
            .get(false, || async { Ok((send, Arc::new(AtomicBool::new(false)), None)) })
            .await
            .unwrap();
        drop(seed);
        let session = c.open().await.unwrap();
        assert_eq!(c.pool.sessions(), 1);
        drop(session);

        let reason = tokio::time::timeout(Duration::from_secs(5), seen)
            .await
            .expect("the server saw the GET end")
            .unwrap();
        assert_eq!(reason, Some(h2::Reason::CANCEL));
        tokio::time::timeout(Duration::from_secs(5), async {
            while c.pool.sessions() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the lease was released");
    }

    /// A refused POST ends the session: the server keeps the GET open, so
    /// waiting for the download would hang the caller and hold the pool slot.
    #[tokio::test]
    async fn a_refused_post_ends_the_session_and_frees_the_lease() {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (get_reset_tx, get_reset) = tokio::sync::oneshot::channel::<Option<h2::Reason>>();
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), http::Method::GET);
            // Never answer the GET: only the client can end it, and it must.
            tokio::spawn(async move {
                let reason = std::future::poll_fn(|cx| respond.poll_reset(cx)).await.ok();
                let _ = get_reset_tx.send(reason);
            });
            while let Some(Ok((req, mut respond))) = conn.accept().await {
                assert_eq!(req.method(), http::Method::POST);
                let resp = http::Response::builder().status(500).body(()).unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(Bytes::new(), true).unwrap();
            }
        });

        let c = Arc::new(client(
            XhttpConfig::from_xray(&serde_json::json!({ "mode": "packet-up" })).unwrap(),
        ));
        let (send, conn) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let seed = c
            .pool
            .get(false, || async { Ok((send, Arc::new(AtomicBool::new(false)), None)) })
            .await
            .unwrap();
        drop(seed);
        let mut session = c.open().await.unwrap();
        assert_eq!(c.pool.sessions(), 1);
        session.write_all(b"hello").await.unwrap();

        // The caller must stop waiting: EOF on the read side, not a hang.
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), session.read(&mut buf))
            .await
            .expect("the session ends after a refused POST")
            .expect("the pipe reports the end");
        assert_eq!(n, 0);

        let reason = tokio::time::timeout(Duration::from_secs(5), get_reset)
            .await
            .expect("the server saw the GET end")
            .unwrap();
        assert_eq!(reason, Some(h2::Reason::CANCEL));
        tokio::time::timeout(Duration::from_secs(5), async {
            while c.pool.sessions() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the lease was released");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_of_sessions_respects_the_connection_cap() {
        let mut xmux = XmuxConfig::xray_default();
        xmux.max_connections = Some(Range::fixed(2));
        let pool = Arc::new(pool::H2Pool::new(xmux));
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let dials = dials.clone();
            tasks.push(tokio::spawn(async move {
                pool.get(false, move || async move {
                    dials.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let (server_io, client_io) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        let mut conn = h2::server::handshake(server_io).await.unwrap();
                        while let Some(Ok(_)) = conn.accept().await {}
                    });
                    let (send, conn) = h2::client::handshake(client_io).await.unwrap();
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    Ok::<_, crate::error::Error>((
                        send,
                        Arc::new(AtomicBool::new(false)),
                        None::<Arc<AtomicBool>>,
                    ))
                })
                .await
                .unwrap()
            }));
        }
        let mut leases = Vec::new();
        for task in tasks {
            leases.push(task.await.unwrap());
        }
        assert_eq!(
            dials.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "a burst of sessions dialed more connections than the cap"
        );
        assert_eq!(pool.len(), 2);
        drop(leases);
    }

    #[test]
    fn h2_settings_by_fingerprint() {
        let cases = [
            (Fingerprint::Chrome, H2Settings::CHROME),
            (Fingerprint::Firefox, H2Settings::FIREFOX),
            (Fingerprint::Safari, H2Settings::SAFARI),
            (Fingerprint::Ios, H2Settings::SAFARI),
            (Fingerprint::Android, H2Settings::ANDROID),
            (Fingerprint::Edge, H2Settings::EDGE),
            (Fingerprint::Browser360, H2Settings::CHROME),
            (Fingerprint::Qq, H2Settings::CHROME),
            (Fingerprint::Randomized, H2Settings::CHROME),
        ];
        for (fingerprint, expected) in cases {
            assert_eq!(
                H2Settings::for_fingerprint(Some(fingerprint)),
                expected,
                "{fingerprint:?}"
            );
        }
        assert_eq!(H2Settings::FIREFOX.header_table_size, Some(65_536));
        assert_eq!(H2Settings::FIREFOX.enable_push, Some(false));
        assert_eq!(H2Settings::FIREFOX.initial_window_size, 131_072);
        assert_eq!(H2Settings::FIREFOX.max_header_list_size, None);
        assert_eq!(H2Settings::FIREFOX.max_frame_size, Some(16_384));
    }

    #[test]
    fn h2_settings_default_matches_chrome() {
        assert_eq!(H2Settings::for_fingerprint(None), H2Settings::CHROME);
        assert_eq!(H2Settings::CHROME.header_table_size, Some(65_536));
        assert_eq!(H2Settings::CHROME.enable_push, Some(false));
        assert_eq!(H2Settings::CHROME.initial_window_size, 6_291_456);
        assert_eq!(H2Settings::CHROME.max_header_list_size, Some(262_144));
        assert_eq!(H2Settings::CHROME.connection_window, 15_728_640);
    }

    #[test]
    fn client_picks_settings_for_its_fingerprint() {
        let tls_cfg: crate::config::TlsConfig =
            serde_json::from_str(r#"{"fingerprint":"firefox"}"#).unwrap();
        let tls = TlsClient::new(&tls_cfg, "srv.example").unwrap();
        let cfg = XhttpConfig::default();
        let server = ServerEndpoint {
            host: "srv.example".into(),
            port: 443,
            addrs: vec![],
            via: None,
        };
        let client = XhttpClient::new(
            &cfg,
            server,
            Arc::new(SocketFactory::default()),
            Some(tls),
            &["h2".into()],
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(client.h2_settings(), H2Settings::FIREFOX);
        assert_eq!(
            client.h2_settings(),
            H2Settings::for_fingerprint(Some(Fingerprint::Firefox))
        );
    }

    #[test]
    fn keep_alive_follows_xmux() {
        let with = |v: i32| {
            let cfg = XhttpConfig {
                xmux: Some(XmuxConfig {
                    h_keep_alive_period: Some(v),
                    ..XmuxConfig::default()
                }),
                ..XhttpConfig::default()
            };
            client(cfg).keep_alive()
        };
        assert_eq!(with(0), Some(Duration::from_secs(45)), "0 is Chrome's period");
        assert_eq!(with(-1), None, "a negative period disables PINGs");
        assert_eq!(with(20), Some(Duration::from_secs(20)));
    }

    #[test]
    fn request_shape() {
        let cfg = XhttpConfig {
            path: "api?x=1".into(),
            ..Default::default()
        };
        let c = client(cfg);
        assert_eq!(c.mode(), XhttpMode::PacketUp);
        assert_eq!(
            c.request_shape(Some("s"), Some(3), false).target,
            "/api/s/3?x=1"
        );
        assert_eq!(c.request_shape(None, None, false).target, "/api/?x=1");
        let h = c.request_shape(None, None, true).headers;
        let get = |k: &str| h.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap();
        let referer = get("Referer");
        assert!(referer.starts_with("https://srv.example/api/?x_padding=X"));
        let pad = referer.split("x_padding=").nth(1).unwrap().len();
        assert!((100..=1000).contains(&pad));
        assert_eq!(get("Content-Type"), "application/grpc");
        assert!(get("User-Agent").contains("Chrome/"));
        let req = c
            .h2_request(http::Method::POST, Some("s"), Some(0), false, Some(5))
            .unwrap();
        assert_eq!(req.uri().to_string(), "https://srv.example/api/s/0?x=1");
        assert_eq!(req.headers()["content-length"], "5");
        assert!(chrome_version() >= 144);
    }

    // By dubr1k (github.com/dubr1k), PR #32.
    #[test]
    fn cdn_request_has_sequence_and_token_in_query_not_path_or_referer() {
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "path": "/media/segment.ts?quality=hd", "mode": "packet-up",
            "xPaddingObfsMode": true, "xPaddingPlacement": "query",
            "xPaddingKey": "_token", "xPaddingMethod": "tokenish", "xPaddingBytes": "4-10",
            "sessionIDTable": "abcdefgh............", "sessionIDLength": "16-24",
            "seqPlacement": "query", "seqKey": "offset", "uplinkHTTPMethod": "GET"
        }))
        .unwrap();
        let c = client(cfg);
        for n in 0..128 {
            let sid = c.cfg.new_session_id();
            assert!((16..=24).contains(&sid.len()));
            assert!(sid.bytes().all(|b| b"abcdefgh............".contains(&b)));
            let req = c
                .h2_request(c.uplink_method(), Some(&sid), Some(n), false, Some(100))
                .unwrap();
            assert_eq!(req.method(), http::Method::GET);
            assert_eq!(req.uri().path(), format!("/media/segment.ts/{sid}"));
            let q: std::collections::BTreeMap<_, _> =
                url::form_urlencoded::parse(req.uri().query().unwrap().as_bytes())
                    .into_owned()
                    .collect();
            assert_eq!(q["offset"], n.to_string());
            assert_eq!(q["quality"], "hd");
            let token = &q["_token"];
            assert!(token.bytes().all(|b| b.is_ascii_alphanumeric()));
            let encoded = token.bytes().map(huffman_bits).sum::<usize>().div_ceil(8);
            assert!((4..=10).contains(&encoded));
            assert!(!req.headers().contains_key("referer"));
            assert_eq!(req.headers()["content-length"], "100");
            let down = c.request_shape(Some(&sid), None, false);
            assert!(!down.target.contains("offset="));
        }
    }

    #[test]
    fn metadata_and_padding_placements_share_one_builder() {
        for (session, seq, pad) in [
            ("query", "header", "cookie"),
            ("header", "cookie", "queryInHeader"),
            ("cookie", "query", "header"),
        ] {
            let cfg = XhttpConfig::from_xray(&serde_json::json!({
                "path": "/api?keep=1", "sessionIDPlacement": session, "seqPlacement": seq,
                "xPaddingObfsMode": true, "xPaddingPlacement": pad,
                "xPaddingHeader": "X-Padding", "xPaddingKey": "pad", "xPaddingBytes": 8
            }))
            .unwrap();
            let c = client(cfg);
            let shape = c.request_shape(Some("abc"), Some(0), false);
            assert!(shape.target.starts_with("/api?"));
            assert!(shape.target.contains("keep=1"));
            let h: std::collections::BTreeMap<_, _> = shape.headers.into_iter().collect();
            match session {
                "query" => assert!(shape.target.contains("x_session=abc")),
                "header" => assert_eq!(h["X-Session"], "abc"),
                "cookie" => assert!(h["Cookie"].contains("x_session=abc")),
                _ => unreachable!(),
            }
            match seq {
                "query" => assert!(shape.target.contains("x_seq=0")),
                "header" => assert_eq!(h["X-Seq"], "0"),
                "cookie" => assert!(h["Cookie"].contains("x_seq=0")),
                _ => unreachable!(),
            }
            match pad {
                "cookie" => assert!(h["Cookie"].contains("pad=XXXXXXXX")),
                "header" => assert_eq!(h["X-Padding"], "XXXXXXXX"),
                "queryInHeader" => {
                    assert_eq!(h["X-Padding"], "https://srv.example/api?pad=XXXXXXXX")
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn original_query_is_byte_preserved_and_only_transport_keys_are_replaced() {
        let raw = "flag&token=a%20b&sig=a%2fb&opaque=%FF";
        let c = client(XhttpConfig {
            path: format!("/api?{raw}"),
            ..Default::default()
        });
        assert_eq!(
            c.request_shape(Some("abc"), Some(0), false).target,
            format!("/api/abc/0?{raw}")
        );
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "path":format!("/api?{raw}&x%5fseq=old&x_seq=stale"), "seqPlacement":"query"
        }))
        .unwrap();
        let c = client(cfg);
        assert_eq!(
            c.request_shape(Some("abc"), Some(2), false).target,
            format!("/api/abc?{raw}&x_seq=2")
        );
        assert_eq!(
            c.request_shape(Some("abc"), None, false).target,
            format!("/api/abc?{raw}")
        );
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "sessionIDPlacement":"cookie", "headers":{"Cookie":"keep=1; x_session=old; x_session=stale"}
        })).unwrap();
        let c = client(cfg);
        let shape = c.request_shape(Some("new"), None, false);
        assert_eq!(
            shape
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .unwrap()
                .1,
            "keep=1; x_session=new"
        );
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "seqPlacement":"cookie", "headers":{"Cookie":"keep=1; x_seq=old"}
        }))
        .unwrap();
        let shape = client(cfg).request_shape(Some("abc"), None, false);
        assert_eq!(
            shape
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .unwrap()
                .1,
            "keep=1"
        );
    }

    /// What a real server sees on h2: `ja4` and the Akamai fingerprint, which
    /// carries the SETTINGS we send. Run with
    /// `FP_PROBE=firefox FP_HOST=tls.browserleaks.com cargo test -- --ignored external_h2_probe --nocapture`.
    #[tokio::test]
    #[ignore = "needs network"]
    async fn external_h2_probe() {
        let name = std::env::var("FP_PROBE").unwrap_or_else(|_| "chrome".into());
        let host = std::env::var("FP_HOST").unwrap_or_else(|_| "tls.browserleaks.com".into());
        let cfg: crate::config::TlsConfig = serde_json::from_value(serde_json::json!({
            "alpn": ["h2"],
            "fingerprint": name,
        }))
        .unwrap();
        let tls = TlsClient::new(&cfg, &host).unwrap();
        let tcp = tokio::net::TcpStream::connect((host.as_str(), 443)).await.unwrap();
        let io = tls.connect(tcp).await.unwrap();
        // Same settings `dial_h2` sends for this profile.
        let fp = crate::outbound::fingerprint::Fingerprint::from_name(Some(&name))
            .unwrap()
            .unwrap();
        let mut builder = h2::client::Builder::new();
        H2Settings::for_fingerprint(Some(fp)).apply(&mut builder);
        let (send, conn) = builder.handshake::<_, Bytes>(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://{host}/json"))
            .body(())
            .unwrap();
        let (resp, _) = send
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let resp = resp.await.unwrap();
        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            raw.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&raw);
        for key in ["\"ja4\"", "\"akamai_text\""] {
            if let Some(i) = text.find(key) {
                let tail = &text[i..];
                let end = tail.find(',').unwrap_or(tail.len().min(200));
                println!("{name}: {}", &tail[..end.min(200)]);
            }
        }
    }

    #[test]
    fn upload_chunks_split_encoded_data_and_round_trip() {
        use base64::Engine as _;
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "mode": "packet-up", "uplinkDataPlacement": "header",
            "uplinkChunkSize": 3000
        }))
        .unwrap();
        let data: Vec<u8> = (0..10 * 1024).map(|i| (i % 251) as u8).collect();
        let chunks = upload_chunks(&cfg, &data);
        // 10240 raw bytes encode to 13656 base64 characters: five 3000-char chunks.
        assert_eq!(chunks.len(), 5);
        assert!(chunks.iter().all(|c| !c.contains('=')));
        assert_eq!(chunks.iter().map(String::len).sum::<usize>(), 13_654);
        let encoded = chunks.concat();
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .unwrap(),
            data
        );
    }

    #[test]
    fn upload_chunks_round_trip_around_the_chunk_boundary() {
        use base64::Engine as _;
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "mode": "packet-up", "uplinkDataPlacement": "cookie",
            "uplinkDataKey": "d", "uplinkChunkSize": 64
        }))
        .unwrap();
        for n in [0usize, 1, 63, 64, 65] {
            let data: Vec<u8> = (0..n).map(|i| (i % 253) as u8).collect();
            let chunks = upload_chunks(&cfg, &data);
            assert!(chunks.iter().all(|c| !c.contains('=')), "{n}");
            assert_eq!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(chunks.concat())
                    .unwrap(),
                data,
                "{n}"
            );
        }
    }

    #[test]
    fn cookie_upload_uses_one_cookie_header_with_semicolons() {
        use base64::Engine as _;
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "mode": "packet-up", "uplinkDataPlacement": "cookie",
            "uplinkChunkSize": 3000
        }))
        .unwrap();
        let c = client(cfg);
        let data = vec![0xa5u8; 10 * 1024];
        let mut shape = c.request_shape(Some("s"), Some(0), false);
        c.add_uplink_payload(&mut shape, &data);
        let cookie = shape
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .expect("one Cookie header")
            .1
            .clone();
        assert_eq!(
            shape
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .count(),
            1
        );
        assert!(cookie.contains("x_data_0="), "{cookie}");
        assert!(cookie.contains("; x_data_1="), "{cookie}");
        let pairs: Vec<&str> = cookie.split(';').map(str::trim).collect();
        for pair in &pairs {
            // A browser cookie is limited to 4096 bytes, name included.
            assert!(pair.len() < 4096, "{pair}");
        }
        let chunks: Vec<String> = pairs
            .iter()
            .filter_map(|p| p.strip_prefix("x_data_"))
            .filter_map(|p| p.split_once('=').map(|(_, v)| v.to_string()))
            .collect();
        assert_eq!(chunks.len(), 5);
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(chunks.concat())
                .unwrap(),
            data
        );
    }

    #[test]
    fn packet_requests_carry_metadata_headers_and_an_empty_body() {
        let cfg = XhttpConfig::from_xray(&serde_json::json!({
            "mode": "packet-up", "uplinkDataPlacement": "header",
            "uplinkDataKey": "X-Data", "uplinkChunkSize": 64
        }))
        .unwrap();
        let c = client(cfg);
        let data = vec![0x5au8; 200];
        let req = c
            .h2_request_with_payload(http::Method::POST, "s", 7, &data)
            .unwrap();
        assert_eq!(req.headers()["content-length"], "0");
        let chunks: Vec<String> = (0..)
            .map_while(|i| {
                req.headers()
                    .get(format!("x-data-{i}").as_str())
                    .map(|v| v.to_str().unwrap().to_string())
            })
            .collect();
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| !c.contains('=')));

        let mut shape = c.request_shape(Some("s"), Some(7), false);
        c.add_uplink_payload(&mut shape, &data);
        let h1 = shape
            .headers
            .iter()
            .filter(|(k, _)| k.starts_with("X-Data-"))
            .count();
        assert_eq!(h1, chunks.len());
        assert_eq!(
            shape
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                .count(),
            0
        );
    }
}
