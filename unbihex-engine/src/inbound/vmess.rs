//! VMess on the server (the `server` feature): the AEAD request header (alterId 0) of Xray
//! and sing-box clients, over the same TLS or REALITY listener, user table, counting and
//! kicks as VLESS (`vless.rs`). The client side and the wire layout are in
//! `outbound/vmess.rs`; this is its mirror.
//!
//! The user is found by its auth ID: AES-128 with each user's key until one decrypts to a
//! time within two minutes and a matching CRC-32 (a few nanoseconds per user). Auth IDs of
//! the last three minutes are kept, so a replayed request is refused. Bodies: AES-128-GCM
//! or ChaCha20-Poly1305, chunked, with length masking and padding when the client asks for
//! them (the authenticated-length option is refused). Commands: TCP and UDP (one datagram per
//! chunk, to the header's destination).

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::BlockDecrypt;
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use md5::{Digest as _, Md5};
use parking_lot::Mutex;
use rand::RngCore;
use sha2::Sha256;
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::users::{Entry, UserRegistry};
use crate::address::{Address, TargetAddr, normalize_domain};
use crate::error::{Error, Result};
use crate::outbound::vmess::{OPT_CHUNK_MASKING, OPT_CHUNK_STREAM, OPT_GLOBAL_PADDING, Security, TAG, cmd_key, gcm, kdf12, kdf16};

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
const OPT_AUTH_LEN: u8 = 0x10;
const MAX_TIME_DIFF: i64 = 120;
const AUTH_ID_TTL: Duration = Duration::from_secs(180);
/// Largest payload of one response chunk (as Xray's).
const MAX_CHUNK: usize = 8192 - 2 - TAG - 64;

/// A user's keys, made once when the user joins the table.
#[derive(Clone)]
pub(crate) struct VmessKeys {
    pub cmd: [u8; 16],
    /// Decrypts auth IDs.
    auth: Aes128,
}

impl VmessKeys {
    pub(crate) fn new(uuid: &[u8; 16]) -> VmessKeys {
        let cmd = cmd_key(uuid);
        let key = kdf16(&cmd, &[b"AES Auth ID Encryption"]);
        VmessKeys { cmd, auth: Aes128::new(&key.into()) }
    }

    /// The auth ID's time when it is this user's, else `None`.
    fn check(&self, id: &[u8; 16]) -> Option<i64> {
        let mut b = *id;
        self.auth.decrypt_block((&mut b).into());
        let crc = crc32fast::hash(&b[..12]);
        if crc.to_be_bytes() != b[12..16] {
            return None;
        }
        Some(i64::from_be_bytes(b[..8].try_into().ok()?))
    }
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Auth IDs with when they were seen, and when old ones were last dropped.
type Seen = (HashMap<[u8; 16], Instant>, Option<Instant>);

/// Auth IDs of the last minutes.
#[derive(Default)]
pub(crate) struct AuthIdFilter {
    seen: Mutex<Seen>,
}

impl AuthIdFilter {
    fn insert(&self, id: [u8; 16]) -> bool {
        let now = Instant::now();
        let mut g = self.seen.lock();
        let (seen, pruned) = &mut *g;
        if pruned.is_none_or(|p| now.duration_since(p) > Duration::from_secs(10)) {
            seen.retain(|_, t| now.duration_since(*t) < AUTH_ID_TTL);
            *pruned = Some(now);
        }
        match seen.get(&id) {
            Some(t) if now.duration_since(*t) < AUTH_ID_TTL => false,
            _ => {
                seen.insert(id, now);
                true
            }
        }
    }
}

fn open_aad(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], sealed: &mut [u8]) -> Result<usize> {
    if sealed.len() < TAG {
        return Err(Error::protocol("vmess: sealed data too short"));
    }
    let n = sealed.len() - TAG;
    let (data, tag) = sealed.split_at_mut(n);
    gcm(key).decrypt_in_place_detached(nonce.into(), aad, data, (&*tag).into()).map_err(|_| Error::protocol("vmess: header failed authentication"))?;
    Ok(n)
}

fn seal_plain(key: &[u8; 16], nonce: &[u8; 12], data: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(data);
    // Encryption fails only for inputs over 2^36 bytes.
    if let Ok(tag) = gcm(key).encrypt_in_place_detached(nonce.into(), b"", &mut out[start..]) {
        out.extend_from_slice(&tag);
    }
}

/// A parsed request.
pub(crate) struct Request {
    pub user: Arc<Entry>,
    pub command: u8,
    pub target: TargetAddr,
    security: Security,
    options: u8,
    key: [u8; 16],
    iv: [u8; 16],
    check: u8,
}

/// Reads the request header exactly.
pub(crate) async fn read_request<S: AsyncRead + Unpin>(s: &mut S, users: &UserRegistry, ids: &AuthIdFilter) -> Result<Request> {
    let mut id = [0u8; 16];
    s.read_exact(&mut id).await?;
    let now = unix_now();
    let table = users.snapshot();
    // Every user is tried, the first match taken, without stopping early.
    let mut found = None;
    for e in table.iter() {
        if let Some(keys) = &e.vmess
            && let Some(t) = keys.check(&id)
            && (now - t).abs() <= MAX_TIME_DIFF
            && found.is_none()
        {
            found = Some(e.clone());
        }
    }
    let user = found.ok_or_else(|| Error::protocol("vmess: unknown user"))?;
    if !ids.insert(id) {
        return Err(Error::protocol("vmess: replayed request"));
    }
    let keys = user.vmess.clone().ok_or_else(|| Error::protocol("vmess: unknown user"))?;
    let mut len_sealed = [0u8; 2 + TAG];
    s.read_exact(&mut len_sealed).await?;
    let mut nonce = [0u8; 8];
    s.read_exact(&mut nonce).await?;
    let path = |salt: &'static [u8]| [salt, &id[..], &nonce[..]];
    open_aad(&kdf16(&keys.cmd, &path(b"VMess Header AEAD Key_Length")), &kdf12(&keys.cmd, &path(b"VMess Header AEAD Nonce_Length")), &id, &mut len_sealed)?;
    let len = usize::from(u16::from_be_bytes([len_sealed[0], len_sealed[1]]));
    let mut h = vec![0u8; len + TAG];
    s.read_exact(&mut h).await?;
    let n = open_aad(&kdf16(&keys.cmd, &path(b"VMess Header AEAD Key")), &kdf12(&keys.cmd, &path(b"VMess Header AEAD Nonce")), &id, &mut h)?;
    h.truncate(n);
    parse_header(&h, user)
}

fn parse_header(h: &[u8], user: Arc<Entry>) -> Result<Request> {
    let short = || Error::protocol("vmess: short header");
    if h.len() < 41 + 4 || h[0] != 1 {
        return Err(Error::protocol("vmess: bad header"));
    }
    let (body, fnv) = h.split_at(h.len() - 4);
    let sum = body.iter().fold(0x811c_9dc5u32, |a, b| (a ^ u32::from(*b)).wrapping_mul(0x0100_0193));
    if sum.to_be_bytes() != fnv {
        return Err(Error::protocol("vmess: header checksum"));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&body[1..17]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&body[17..33]);
    let (check, options, pad_sec, command) = (body[33], body[34], body[35], body[37]);
    let security = match pad_sec & 0x0f {
        3 => Security::Aes128Gcm,
        4 => Security::Chacha20Poly1305,
        other => return Err(Error::Unsupported(format!("vmess security {other} (only aes-128-gcm and chacha20-poly1305)"))),
    };
    if options & OPT_CHUNK_STREAM == 0 || options & OPT_AUTH_LEN != 0 {
        return Err(Error::Unsupported(format!("vmess options {options:#x}")));
    }
    if command != CMD_TCP && command != CMD_UDP {
        return Err(Error::Unsupported(format!("vmess command {command}")));
    }
    let port = u16::from_be_bytes([body[38], body[39]]);
    let (addr, end) = match body[40] {
        1 => {
            let b: [u8; 4] = body.get(41..45).ok_or_else(short)?.try_into().map_err(|_| short())?;
            (Address::Ip(Ipv4Addr::from(b).into()), 45)
        }
        2 => {
            let l = usize::from(*body.get(41).ok_or_else(short)?);
            let name = std::str::from_utf8(body.get(42..42 + l).ok_or_else(short)?).map_err(|_| Error::protocol("vmess: domain is not UTF-8"))?;
            (Address::Domain(normalize_domain(name).map_err(|_| Error::protocol("vmess: invalid domain"))?), 42 + l)
        }
        3 => {
            let b: [u8; 16] = body.get(41..57).ok_or_else(short)?.try_into().map_err(|_| short())?;
            (Address::Ip(Ipv6Addr::from(b).into()), 57)
        }
        t => return Err(Error::protocol(format!("vmess: address type {t}"))),
    };
    if body.len() != end + usize::from(pad_sec >> 4) {
        return Err(Error::protocol("vmess: header length"));
    }
    Ok(Request { user, command, target: TargetAddr::new(addr, port), security, options, key, iv, check })
}

enum Aead {
    Aes(Box<Aes128Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
}

/// One direction of the body, with the options the client chose.
struct Chunker {
    aead: Aead,
    iv: [u8; 16],
    count: u16,
    shake: Option<Shake128Reader>,
    padding: bool,
    head: Option<(usize, usize)>,
}

impl Chunker {
    fn new(security: Security, key: &[u8; 16], iv: &[u8; 16], options: u8) -> Chunker {
        let aead = match security {
            Security::Aes128Gcm => Aead::Aes(Box::new(gcm(key))),
            Security::Chacha20Poly1305 => {
                let first: [u8; 16] = Md5::digest(key).into();
                let second: [u8; 16] = Md5::digest(first).into();
                let mut k = [0u8; 32];
                k[..16].copy_from_slice(&first);
                k[16..].copy_from_slice(&second);
                Aead::Chacha(Box::new(ChaCha20Poly1305::new(&k.into())))
            }
        };
        let masking = options & OPT_CHUNK_MASKING != 0;
        let shake = masking.then(|| {
            let mut s = Shake128::default();
            s.update(iv);
            s.finalize_xof()
        });
        Chunker { aead, iv: *iv, count: 0, shake, padding: masking && options & OPT_GLOBAL_PADDING != 0, head: None }
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n.copy_from_slice(&self.iv[..12]);
        n[..2].copy_from_slice(&self.count.to_be_bytes());
        self.count = self.count.wrapping_add(1);
        n
    }

    fn next(&mut self) -> u16 {
        let mut b = [0u8; 2];
        if let Some(s) = &mut self.shake {
            s.read(&mut b);
        }
        u16::from_be_bytes(b)
    }

    fn padding(&mut self) -> usize {
        if self.padding { usize::from(self.next() % 64) } else { 0 }
    }

    fn seal_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let padding = self.padding();
        let size = u16::try_from(data.len() + TAG + padding).map_err(|_| io::Error::other("vmess: chunk too large"))?;
        let mask = self.next();
        out.extend_from_slice(&(size ^ mask).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(data);
        let nonce = self.nonce();
        let body = &mut out[start..];
        let tag = match &self.aead {
            Aead::Aes(c) => c.encrypt_in_place_detached((&nonce).into(), b"", body),
            Aead::Chacha(c) => c.encrypt_in_place_detached((&nonce).into(), b"", body),
        }
        .map_err(|_| io::Error::other("vmess: seal failed"))?;
        out.extend_from_slice(&tag);
        let at = out.len();
        out.resize(at + padding, 0);
        rand::thread_rng().fill_bytes(&mut out[at..]);
        Ok(())
    }

    /// `Ok(None)`: incomplete; `Some(None)`: the end; `Some(Some(data))`: a chunk.
    fn open_from(&mut self, src: &mut BytesMut) -> io::Result<Option<Option<BytesMut>>> {
        let (size, padding) = match self.head {
            Some(h) => h,
            None => {
                if src.len() < 2 {
                    return Ok(None);
                }
                let padding = self.padding();
                let size = usize::from(u16::from_be_bytes([src[0], src[1]]) ^ self.next());
                src.advance(2);
                self.head = Some((size, padding));
                (size, padding)
            }
        };
        if size == TAG + padding {
            self.head = None;
            return Ok(Some(None));
        }
        if size < TAG + padding {
            return Err(io::Error::other("vmess: invalid chunk length"));
        }
        if src.len() < size {
            return Ok(None);
        }
        let mut data = src.split_to(size);
        data.truncate(size - padding);
        let tag = data.split_off(data.len() - TAG);
        let nonce = self.nonce();
        match &self.aead {
            Aead::Aes(c) => c.decrypt_in_place_detached((&nonce).into(), b"", &mut data, tag[..].into()),
            Aead::Chacha(c) => c.decrypt_in_place_detached((&nonce).into(), b"", &mut data, tag[..].into()),
        }
        .map_err(|_| io::Error::other("vmess: chunk failed authentication"))?;
        self.head = None;
        Ok(Some(Some(data)))
    }
}

/// The sealed response header for a request.
fn response_header(key: &[u8; 16], iv: &[u8; 16], check: u8) -> Vec<u8> {
    let head = [check, 0, 0, 0];
    let mut out = Vec::with_capacity(2 + TAG + 4 + TAG);
    seal_plain(&kdf16(key, &[b"AEAD Resp Header Len Key"]), &kdf12(iv, &[b"AEAD Resp Header Len IV"]), &(head.len() as u16).to_be_bytes(), &mut out);
    seal_plain(&kdf16(key, &[b"AEAD Resp Header Key"]), &kdf12(iv, &[b"AEAD Resp Header IV"]), &head, &mut out);
    out
}

/// The body of an accepted request: the client's chunks in, the answer out (the response
/// header goes in front of the first answer).
pub(crate) struct VmessStream<S> {
    inner: S,
    dec: Chunker,
    enc: Chunker,
    raw: BytesMut,
    plain: BytesMut,
    header: Option<Vec<u8>>,
    out: Vec<u8>,
    sent: usize,
    eof: bool,
    /// The client ended its stream with an empty chunk.
    done: bool,
    /// Our end chunk is queued.
    ended: bool,
}

impl<S> VmessStream<S> {
    pub(crate) fn new(inner: S, r: &Request) -> VmessStream<S> {
        let mut rkey = [0u8; 16];
        rkey.copy_from_slice(&Sha256::digest(r.key)[..16]);
        let mut riv = [0u8; 16];
        riv.copy_from_slice(&Sha256::digest(r.iv)[..16]);
        VmessStream {
            inner,
            dec: Chunker::new(r.security, &r.key, &r.iv, r.options),
            enc: Chunker::new(r.security, &rkey, &riv, r.options),
            raw: BytesMut::new(),
            plain: BytesMut::new(),
            header: Some(response_header(&rkey, &riv, r.check)),
            out: Vec::new(),
            sent: 0,
            eof: false,
            done: false,
            ended: false,
        }
    }

    /// Opens one whole chunk from `raw`, if there is one: `Some(data)` or `Some(empty)` at
    /// the end; `None` when more bytes are needed.
    fn next_chunk(&mut self) -> io::Result<Option<BytesMut>> {
        match self.dec.open_from(&mut self.raw)? {
            None => Ok(None),
            Some(None) => {
                self.done = true;
                Ok(Some(BytesMut::new()))
            }
            Some(Some(d)) => Ok(Some(d)),
        }
    }

    fn queue(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some(h) = self.header.take() {
            self.out.extend_from_slice(&h);
        }
        self.enc.seal_into(data, &mut self.out)
    }
}

impl<S: AsyncRead + Unpin> VmessStream<S> {
    /// Reads until one chunk is whole; `Ok(None)` at the end of the client's stream.
    fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<BytesMut>>> {
        loop {
            if self.done {
                return Poll::Ready(Ok(None));
            }
            if let Some(c) = self.next_chunk()? {
                return Poll::Ready(Ok(if self.done { None } else { Some(c) }));
            }
            if self.eof {
                return Poll::Ready(if self.raw.is_empty() { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) });
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                self.eof = true;
            } else {
                self.raw.extend_from_slice(rb.filled());
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> VmessStream<S> {
    fn poll_push(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.plain.is_empty() {
            match ready!(this.poll_chunk(cx))? {
                Some(c) => this.plain = c,
                None => return Poll::Ready(Ok(())),
            }
        }
        let n = this.plain.len().min(buf.remaining());
        buf.put_slice(&this.plain[..n]);
        this.plain.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for VmessStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_push(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(MAX_CHUNK);
        this.queue(&data[..n])?;
        let _ = this.poll_push(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_push(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.ended {
            // Our stream ends with an empty chunk (after the response header if nothing went yet).
            ready!(this.poll_push(cx))?;
            if let Some(h) = this.header.take() {
                this.out.extend_from_slice(&h);
            }
            this.enc.seal_into(&[], &mut this.out)?;
            this.ended = true;
        }
        ready!(this.poll_push(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// UDP of a VMess request: one datagram per chunk, both ways, to the header's destination.
/// Reading and writing have their own halves, so a waiting reader never holds up a sender.
pub(crate) struct VmessUdp<S> {
    r: tokio::sync::Mutex<VmessStream<tokio::io::ReadHalf<S>>>,
    w: tokio::sync::Mutex<VmessStream<tokio::io::WriteHalf<S>>>,
}

impl<S: AsyncRead + AsyncWrite> VmessUdp<S> {
    pub(crate) fn new(stream: S, r: &Request) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        VmessUdp { r: tokio::sync::Mutex::new(VmessStream::new(rh, r)), w: tokio::sync::Mutex::new(VmessStream::new(wh, r)) }
    }
}

#[async_trait::async_trait]
impl<S: AsyncRead + AsyncWrite + Send + 'static> crate::outbound::PacketStream for VmessUdp<S> {
    async fn send(&self, payload: &[u8]) -> Result<()> {
        let mut s = self.w.lock().await;
        s.queue(payload)?;
        std::future::poll_fn(|cx| s.poll_push(cx)).await?;
        std::future::poll_fn(|cx| Pin::new(&mut s.inner).poll_flush(cx)).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut s = self.r.lock().await;
        let chunk = std::future::poll_fn(|cx| s.poll_chunk(cx)).await?.ok_or_else(|| Error::protocol("vmess: UDP flow closed"))?;
        let b = buf.get_mut(..chunk.len()).ok_or_else(|| Error::protocol("UDP packet larger than buffer"))?;
        b.copy_from_slice(&chunk);
        Ok(chunk.len())
    }
}
