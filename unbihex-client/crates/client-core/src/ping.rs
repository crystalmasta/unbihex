//! Server delay tests.
//!
//! "Real" delay (GET or HEAD): the engine's own outbound opens a stream through the
//! server to the probe address ([`crate::model::Settings::probe_url`], by default
//! Google's `generate_204`) and the time until the HTTP status line arrives is
//! measured. Any 2xx status is an answer (204 from `generate_204`, 200 from
//! Apple's captive check); a redirect or an error is not. When the main address
//! fails and a fallback is set, the fallback decides: an answer from it means
//! the server is alive. Each attempt has the full [`TIMEOUT`]. This checks the whole chain (TCP, TLS, protocol, server's internet
//! access). TCP and ICMP only show that the server address answers.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use unbihex_engine::address::TargetAddr;
use unbihex_engine::config::{OutboundConfig, TlsConfig};
use unbihex_engine::outbound::tls::TlsClient;
use unbihex_engine::dns::{DnsClient, Resolver};
use unbihex_engine::net::{InterfaceBinding, ProtectFn, SocketFactory};
use unbihex_engine::outbound::{OutboundContext, build_outbounds};
use unbihex_engine::session::{Network, Session};

use crate::error::{ClientError, Result};
use crate::model::{PingMethod, Server};

/// Default probe address: Google's, answers `204 No Content`. Plain HTTP: the delay
/// is the round trip through the server, without a TLS handshake on top.
pub const DEFAULT_PROBE_URL: &str = "http://www.gstatic.com/generate_204";
/// The default before 0.2.15 (HTTPS), moved to [`DEFAULT_PROBE_URL`] on load.
pub const OLD_DEFAULT_PROBE_URL: &str = "https://www.gstatic.com/generate_204";
/// Longest probe address accepted.
const MAX_PROBE_URL: usize = 512;
/// Overall limit for one test.
pub const TIMEOUT: Duration = Duration::from_secs(8);
/// How long an ICMP echo waits: inside `TIMEOUT`, so a lost reply reads as a timeout.
const ICMP_WAIT: Duration = Duration::from_secs(5);

/// How test sockets leave the device.
#[derive(Clone, Default)]
pub struct PingEnv {
    /// Physical interface (set while a desktop TUN is active, so tests bypass it).
    pub binding: Option<InterfaceBinding>,
    /// Android `protect`.
    pub protect: Option<ProtectFn>,
    /// Use our own DNS client instead of the OS (needed while the TUN answers with fake IPs).
    pub own_dns: Option<unbihex_engine::config::DnsConfig>,
    /// The addresses the real delay requests.
    pub probe: ProbeSpec,
}

/// The probe addresses: the main one and the one tried when it fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeSpec {
    /// Main address.
    pub primary: String,
    /// Tried after a failure of the main one.
    pub fallback: Option<String>,
}

impl Default for ProbeSpec {
    fn default() -> Self {
        ProbeSpec { primary: DEFAULT_PROBE_URL.into(), fallback: None }
    }
}

/// A probe address taken apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeUrl {
    /// `https://`.
    pub tls: bool,
    /// Host as written (IPv6 in brackets).
    pub host: String,
    /// Port (the scheme's own when not written).
    pub port: u16,
    /// `host` or `host:port`, for the `Host` header.
    pub authority: String,
    /// Path and query.
    pub path: String,
}

/// Parses and checks a probe address: `http://` or `https://`, a host, no
/// login, not absurdly long.
pub fn parse_probe_url(s: &str) -> Result<ProbeUrl> {
    let s = s.trim();
    let bad = |why: &str| ClientError::Input(format!("адрес проверки связи «{s}»: {why}"));
    if s.len() > MAX_PROBE_URL {
        return Err(bad("слишком длинный"));
    }
    unbihex_engine::config::check_probe_url(s).map_err(|_| bad("нужен адрес вида http:// или https://"))?;
    let u = url::Url::parse(s).map_err(|_| bad("не разобран"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("логин и пароль в адресе не нужны"));
    }
    let host = u.host_str().ok_or_else(|| bad("нет имени сервера"))?.to_string();
    let tls = u.scheme() == "https";
    let port = u.port_or_known_default().unwrap_or(if tls { 443 } else { 80 });
    let authority = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let path = match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    };
    Ok(ProbeUrl { tls, host, port, authority, path })
}

/// Whether the status line of an answer is a success: any 2xx.
fn status_ok(head: &str) -> std::result::Result<(), String> {
    let code = head
        .strip_prefix("HTTP/1.")
        .and_then(|_| head.get(9..12))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| "сервер не вернул HTTP-ответ".to_string())?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("проверка вернула HTTP {code}"))
    }
}

/// The method that really runs for `server`. Through a chain only the real test
/// says anything: TCP and ICMP would measure the way to the last server directly,
/// which is wrong and a leak around the chain.
pub fn effective_method(server: &Server, method: PingMethod) -> PingMethod {
    match method {
        PingMethod::Tcp | PingMethod::Icmp if server.via.is_some() => PingMethod::ProxyGet,
        m => m,
    }
}

/// Measures the delay to `server` with `method`, in milliseconds.
pub async fn measure(server: &Server, method: PingMethod, env: &PingEnv) -> Result<u32> {
    let method = effective_method(server, method);
    let d = match method {
        PingMethod::ProxyGet => probe_delay(server, env, "GET").await,
        PingMethod::ProxyHead => probe_delay(server, env, "HEAD").await,
        // Hysteria 2 listens on UDP: a TCP connect to its port says nothing.
        PingMethod::Tcp if server.protocol == "hysteria2" => probe_delay(server, env, "GET").await,
        PingMethod::Tcp => timed(tcp_delay(server, env)).await,
        PingMethod::Icmp => timed(icmp_delay(server, env)).await,
    }?;
    Ok(d.as_millis().min(u128::from(u32::MAX)) as u32)
}

/// `fut` within [`TIMEOUT`].
async fn timed(fut: impl std::future::Future<Output = Result<Duration>>) -> Result<Duration> {
    match tokio::time::timeout(TIMEOUT, fut).await {
        Ok(r) => r,
        Err(_) => Err(ClientError::State("таймаут".into())),
    }
}

/// The delay through the main address, or through the fallback when that fails
/// (the main address's error is the one reported).
async fn probe_delay(server: &Server, env: &PingEnv, method: &str) -> Result<Duration> {
    first_answer(&env.probe, |url| async move { timed(http_delay(server, env, method, &url)).await }).await
}

/// Tries the main address, then the fallback.
async fn first_answer<F, Fut>(probe: &ProbeSpec, attempt: F) -> Result<Duration>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Duration>>,
{
    match attempt(probe.primary.clone()).await {
        Ok(d) => Ok(d),
        Err(e) => match &probe.fallback {
            Some(fb) => attempt(fb.clone()).await.map_err(|_| e),
            None => Err(e),
        },
    }
}

/// Sockets and DNS for tests: they leave the device like the engine's own traffic.
pub(crate) fn test_net(env: &PingEnv) -> (Arc<SocketFactory>, Arc<Resolver>) {
    let sockets = Arc::new(SocketFactory::new(env.binding.clone(), env.protect.clone()));
    let resolver = Arc::new(match &env.own_dns {
        Some(dns) => match DnsClient::with_upstreams(dns.upstream.clone(), &dns.bootstrap, sockets.clone()) {
            Ok(c) => Resolver::Upstream(Arc::new(c)),
            Err(e) => {
                tracing::warn!("ping: own DNS: {e}");
                Resolver::System
            }
        },
        None => Resolver::System,
    });
    (sockets, resolver)
}

/// The server address to test: IPv4 first, as many networks still lack working IPv6.
pub(crate) async fn server_ip(resolver: &Resolver, host: &str) -> Result<IpAddr> {
    let ips = resolver.resolve(host).await?;
    ips.iter()
        .find(|ip| ip.is_ipv4())
        .or(ips.first())
        .copied()
        .ok_or_else(|| ClientError::Engine(unbihex_engine::Error::Dns(format!("{host}: нет адресов"))))
}

/// GET or HEAD of `url` through the server: time until the HTTP status line arrives.
async fn http_delay(server: &Server, env: &PingEnv, method: &str, url: &str) -> Result<Duration> {
    let probe = parse_probe_url(url)?;
    // With `via` the servers in front are built first and the test rides through them.
    let cfgs = crate::plan::test_outbounds(server)?
        .into_iter()
        .map(serde_json::from_value::<OutboundConfig>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let (sockets, resolver) = test_net(env);
    let ctx = OutboundContext {
        sockets,
        resolver: resolver.clone(),
        server_resolver: resolver,
        fakeip: None,
    };
    let outbound = build_outbounds(&cfgs, &ctx)
        .await?
        .pop()
        .ok_or_else(|| ClientError::State("нет выхода для проверки".into()))?;
    request_via(outbound.as_ref(), method, &probe).await
}

/// Through the running engine's proxy (issue #68): the delay of a GET to the
/// probe address, the fallback tried when the main one fails.
pub async fn probe_via(outbound: &dyn unbihex_engine::outbound::Outbound, probe: &ProbeSpec) -> Result<Duration> {
    first_answer(probe, |url| async move {
        let probe = parse_probe_url(&url)?;
        request_via(outbound, "GET", &probe).await
    })
    .await
}

/// GET or HEAD of `probe` through `outbound`: time until the HTTP status line arrives.
async fn request_via(
    outbound: &dyn unbihex_engine::outbound::Outbound,
    method: &str,
    probe: &ProbeUrl,
) -> Result<Duration> {
    let target: TargetAddr = format!("{}:{}", probe.host, probe.port).parse()?;
    let tls = if probe.tls {
        let host = probe.host.trim_matches(['[', ']']);
        let cfg = TlsConfig {
            enabled: true,
            sni: Some(host.to_string()),
            alpn: vec!["http/1.1".into()],
            pinned_sha256: Vec::new(),
            allow_insecure: false,
            trusted_sha256: Vec::new(),
            fingerprint: Some("none".into()),
        };
        Some(TlsClient::new(&cfg, host)?)
    } else {
        None
    };
    let sess = Session {
        network: Network::Tcp,
        source: None,
        target,
        inbound_tag: "ping".into(),
        sniffed: None,
    };
    // The first test also pays for DNS of the server; measure from here.
    let start = Instant::now();
    let stream = outbound.connect_tcp(&sess).await?;
    let mut stream: unbihex_engine::outbound::BoxStream = match &tls {
        Some(t) => Box::new(t.connect(stream).await?),
        None => stream,
    };
    request_status(&mut stream, method, probe).await?;
    Ok(start.elapsed())
}

/// Sends the request and reads the status line; Ok only for a 2xx.
async fn request_status<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    probe: &ProbeUrl,
) -> Result<()> {
    let req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: unbihex\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        probe.path, probe.authority
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut buf = [0u8; 32];
    let mut n = 0;
    while n < 12 {
        let r = stream.read(&mut buf[n..]).await?;
        if r == 0 {
            break;
        }
        n += r;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    status_ok(&head).map_err(|e| unbihex_engine::Error::protocol(e).into())
}

/// A TCP connect to the server port.
async fn tcp_delay(server: &Server, env: &PingEnv) -> Result<Duration> {
    let (sockets, resolver) = test_net(env);
    let ip = server_ip(&resolver, &server.host).await?;
    let start = Instant::now();
    let stream = sockets.tcp_connect(SocketAddr::new(ip, server.port)).await?;
    let elapsed = start.elapsed();
    drop(stream);
    Ok(elapsed)
}

/// An ICMP echo to the server address.
async fn icmp_delay(server: &Server, env: &PingEnv) -> Result<Duration> {
    let (sockets, resolver) = test_net(env);
    let ip = server_ip(&resolver, &server.host).await?;
    let source = icmp::source_for(env);
    let rtt = tokio::task::spawn_blocking(move || icmp::echo(ip, &sockets, source, ICMP_WAIT))
        .await
        .map_err(|e| ClientError::State(e.to_string()))?;
    rtt.map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut => ClientError::State("таймаут".into()),
        _ => ClientError::State(format!("ICMP: {e}")),
    })
}

#[cfg(windows)]
mod icmp {
    //! IcmpSendEcho2Ex: needs no administrator rights, unlike a raw socket.

    use std::io;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use unbihex_engine::net::SocketFactory;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_REQ_TIMED_OUT, IP_SUCCESS, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    };

    use super::PingEnv;

    /// While a TUN is up, the physical interface's address: Windows sends from the
    /// interface that owns the source address, so the echo bypasses the TUN.
    pub fn source_for(env: &PingEnv) -> Option<Ipv4Addr> {
        let b = env.binding.as_ref()?;
        netdev::get_interfaces()
            .into_iter()
            .find(|i| i.index == b.index)
            .and_then(|i| i.ipv4.first().map(|n| n.addr()))
    }

    #[allow(unsafe_code)]
    pub fn echo(
        ip: IpAddr,
        _sockets: &SocketFactory,
        source: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> io::Result<Duration> {
        let IpAddr::V4(dst) = ip else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "только IPv4"));
        };
        let payload = *b"unbihex-ping-0123456789abcdefghi";
        // The reply holds the echoed data plus room for an ICMP error (8 bytes).
        let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8];
        let ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: IcmpCreateFile takes no arguments; the handle is closed below.
        let handle = unsafe { IcmpCreateFile() };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle is valid; addresses are IPv4 in network byte order as the
        // API expects (`octets` keep memory order); the request and reply buffers live
        // for the call and their sizes are passed; no event or APC routine is used, so
        // the call is synchronous.
        let n = unsafe {
            IcmpSendEcho2Ex(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                source.map_or(0, |s| u32::from_ne_bytes(s.octets())),
                u32::from_ne_bytes(dst.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                ms,
            )
        };
        let err = io::Error::last_os_error();
        // SAFETY: the handle came from IcmpCreateFile and is not used afterwards.
        unsafe { IcmpCloseHandle(handle) };
        // No reply comes back as error 11010, whose system text ("not enough resources")
        // misleads.
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "таймаут");
        if n == 0 {
            return Err(match err.raw_os_error() {
                Some(code) if code as u32 == IP_REQ_TIMED_OUT => timed_out(),
                _ => err,
            });
        }
        // SAFETY: on success the buffer starts with an ICMP_ECHO_REPLY; read it unaligned.
        let r: ICMP_ECHO_REPLY = unsafe { std::ptr::read_unaligned(reply.as_ptr().cast()) };
        if r.Status == IP_REQ_TIMED_OUT {
            return Err(timed_out());
        }
        if r.Status != IP_SUCCESS {
            return Err(io::Error::other(format!("ответ ICMP {}", r.Status)));
        }
        Ok(Duration::from_millis(u64::from(r.RoundTripTime)))
    }
}

#[cfg(unix)]
mod icmp {
    //! An unprivileged ICMP "ping socket" (SOCK_DGRAM): the kernel fills in the id.

    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use unbihex_engine::net::SocketFactory;

    use super::PingEnv;

    /// Unused: the socket factory pins the socket to the physical interface.
    pub fn source_for(_env: &PingEnv) -> Option<Ipv4Addr> {
        None
    }

    pub fn echo(
        ip: IpAddr,
        sockets: &SocketFactory,
        _source: Option<Ipv4Addr>,
        timeout: Duration,
    ) -> io::Result<Duration> {
        let v6 = ip.is_ipv6();
        // A datagram socket like any other: std reads it without unsafe buffers.
        let sock: std::net::UdpSocket = sockets.icmp_socket(v6).map_err(io::Error::other)?.into();
        let seq: u16 = rand_seq();
        // Echo request: type, code, checksum, id (set by the kernel), sequence, data.
        let mut pkt = vec![if v6 { 128 } else { 8 }, 0, 0, 0, 0, 0];
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(b"unbihex-ping-0123456789abcdefghi");
        if !v6 {
            // ICMPv6 checksums cover a pseudo-header and are filled in by the kernel.
            let sum = checksum(&pkt);
            pkt[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        let start = Instant::now();
        sock.send_to(&pkt, SocketAddr::new(ip, 0))?;
        let mut buf = [0u8; 1500];
        loop {
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "таймаут"));
            }
            sock.set_read_timeout(Some(left))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "таймаут"));
                }
                Err(e) => return Err(e),
            };
            if is_our_reply(&buf[..n], v6, seq) {
                return Ok(start.elapsed());
            }
        }
    }

    /// Whether `data` is the echo reply to `seq`. Apple platforms return the IPv4
    /// header too; Linux and Android do not.
    pub(super) fn is_our_reply(data: &[u8], v6: bool, seq: u16) -> bool {
        let icmp = match data.first() {
            Some(b) if !v6 && b >> 4 == 4 => data.get(usize::from(b & 0x0f) * 4..).unwrap_or_default(),
            _ => data,
        };
        let reply_type = if v6 { 129 } else { 0 };
        icmp.len() >= 8 && icmp[0] == reply_type && icmp[6..8] == seq.to_be_bytes()
    }

    fn rand_seq() -> u16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        (nanos & 0xffff) as u16
    }

    /// RFC 1071 Internet checksum.
    pub(super) fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}

/// Short Russian text for a ping failure.
pub fn describe_error(e: &ClientError) -> String {
    describe_text(&e.to_string())
}

/// [`describe_error`] for a server reached through `hops` ([`Server::hops`]): a
/// failure of one of them reads `первый сервер (имя) недоступен: таймаут`.
pub fn describe_chain_error(e: &ClientError, hops: &[Server]) -> String {
    let s = e.to_string();
    match crate::chain::explain_hop(&s, hops) {
        Some((head, reason)) => format!("{head}: {}", describe_text(&reason)),
        None => describe_text(&s),
    }
}

fn describe_text(s: &str) -> String {
    let l = s.to_ascii_lowercase();
    if l.contains("таймаут") || l.contains("timed out") {
        "таймаут".into()
    } else if l.contains("does not match the trusted fingerprint") {
        "сертификат сервера изменился".into()
    } else if l.contains("not valid for name") || l.contains("notvalidforname") {
        "сертификат не для этого адреса".into()
    } else if l.contains("tls") || l.contains("certificate") {
        "ошибка TLS".into()
    } else if l.contains("dns") {
        "ошибка DNS".into()
    } else if l.contains("refused") {
        "соединение отклонено".into()
    } else if l.contains("unsupported") || l.contains("не поддерживается") {
        "не поддерживается".into()
    } else {
        "ошибка".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::links::parse_server;

    #[test]
    fn certificate_errors_are_told_apart() {
        let e = |m: &str| describe_error(&ClientError::State(m.into()));
        assert_eq!(e("tls: certificate does not match the trusted fingerprint"), "сертификат сервера изменился");
        assert_eq!(e("TLS: invalid peer certificate: NotValidForName"), "сертификат не для этого адреса");
        assert_eq!(e("tls: certificate not valid for name \"x\""), "сертификат не для этого адреса");
        assert_eq!(e("tls: unknown issuer"), "ошибка TLS");
    }

    fn local(port: u16) -> Server {
        parse_server(&format!("vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:{port}?security=tls#t"))
            .expect("link")
    }

    #[tokio::test]
    async fn tcp_ping_times_the_connect() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        let ms = measure(&local(port), PingMethod::Tcp, &PingEnv::default()).await.expect("tcp ping");
        assert!(ms < 1000, "{ms}");
        drop(l);
        let err = measure(&local(port), PingMethod::Tcp, &PingEnv::default()).await;
        assert!(err.is_err(), "closed port answered");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn icmp_ping_loopback() {
        let ms = measure(&local(1), PingMethod::Icmp, &PingEnv::default()).await.expect("icmp ping");
        assert!(ms < 1000, "{ms}");
    }

    #[cfg(unix)]
    #[test]
    fn icmp_reply_parsing() {
        // RFC 1071 example: 0x0001 0xf203 0xf4f5 0xf6f7 sums to 0xddf2.
        assert_eq!(icmp::checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]), !0xddf2);
        let reply = [0, 0, 0, 0, 0x12, 0x34, 0x00, 0x07, b'x'];
        assert!(icmp::is_our_reply(&reply, false, 7));
        assert!(!icmp::is_our_reply(&reply, false, 8));
        let mut with_ip = vec![0x45; 1];
        with_ip.resize(20, 0);
        with_ip.extend_from_slice(&reply);
        assert!(icmp::is_our_reply(&with_ip, false, 7));
        assert!(icmp::is_our_reply(&[129, 0, 0, 0, 0, 0, 0, 7], true, 7));
    }

    #[test]
    fn probe_addresses_are_checked() {
        let p = parse_probe_url(DEFAULT_PROBE_URL).unwrap();
        assert_eq!((p.tls, p.host.as_str(), p.port, p.path.as_str()), (false, "www.gstatic.com", 80, "/generate_204"));
        let p = parse_probe_url(OLD_DEFAULT_PROBE_URL).unwrap();
        assert_eq!((p.tls, p.port), (true, 443));
        let p = parse_probe_url(" http://captive.apple.com/hotspot-detect.html ").unwrap();
        assert_eq!((p.tls, p.port, p.authority.as_str()), (false, 80, "captive.apple.com"));
        let p = parse_probe_url("http://[::1]:8080/x?a=1").unwrap();
        assert_eq!((p.host.as_str(), p.authority.as_str(), p.path.as_str()), ("[::1]", "[::1]:8080", "/x?a=1"));
        for bad in ["", "ftp://x/", "example.com/x", "https://", "http://u:p@example.com/", "file:///etc/passwd"] {
            assert!(parse_probe_url(bad).is_err(), "{bad}");
        }
        assert!(parse_probe_url(&format!("https://e.com/{}", "a".repeat(600))).is_err());
    }

    /// A one-shot server answering with `status_line`.
    async fn answer(status_line: &'static str) -> std::result::Result<(), String> {
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = server.read(&mut buf).await;
            let _ = server.write_all(format!("{status_line}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await;
        });
        let p = parse_probe_url("http://probe.test/generate_204").unwrap();
        request_status(&mut client, "GET", &p).await.map_err(|e| e.to_string())
    }

    #[tokio::test]
    async fn any_2xx_is_an_answer_and_nothing_else() {
        assert!(answer("HTTP/1.1 204 No Content").await.is_ok());
        assert!(answer("HTTP/1.1 200 OK").await.is_ok());
        for bad in ["HTTP/1.1 302 Found", "HTTP/1.1 404 Not Found", "HTTP/1.1 500 Oops", "SSH-2.0-x"] {
            assert!(answer(bad).await.is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_fallback_decides_when_the_main_address_fails() {
        let tried = parking_lot::Mutex::new(Vec::new());
        let attempt = |url: String| {
            tried.lock().push(url.clone());
            let ok = url == "http://b/";
            async move { if ok { Ok(Duration::from_millis(7)) } else { Err(ClientError::State("таймаут".into())) } }
        };
        let both = ProbeSpec { primary: "http://a/".into(), fallback: Some("http://b/".into()) };
        assert_eq!(first_answer(&both, &attempt).await.unwrap(), Duration::from_millis(7));
        assert_eq!(*tried.lock(), ["http://a/", "http://b/"]);
        // Without a fallback the failure stands; with both failing, the main one's error.
        let alone = ProbeSpec { primary: "http://a/".into(), fallback: None };
        assert!(first_answer(&alone, &attempt).await.is_err());
        let none = ProbeSpec { primary: "http://a/".into(), fallback: Some("http://c/".into()) };
        assert!(first_answer(&none, &attempt).await.is_err());
        // The main address answers: the fallback is not asked.
        tried.lock().clear();
        let main_ok = ProbeSpec { primary: "http://b/".into(), fallback: Some("http://a/".into()) };
        assert!(first_answer(&main_ok, &attempt).await.is_ok());
        assert_eq!(*tried.lock(), ["http://b/"]);
    }

    #[test]
    fn old_settings_keep_the_proxy_get_ping() {
        let s: crate::model::Settings = serde_json::from_str(r#"{"mode":"tun"}"#).expect("settings");
        assert_eq!(s.ping_method, PingMethod::ProxyGet);
        let s: crate::model::Settings = serde_json::from_str(r#"{"ping_method":"icmp"}"#).expect("settings");
        assert_eq!(s.ping_method, PingMethod::Icmp);
    }
}
