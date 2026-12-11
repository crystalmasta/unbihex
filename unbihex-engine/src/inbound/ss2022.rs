//! Shadowsocks 2022 on the server (the `server` feature): SIP022 `2022-blake3-aes-256-gcm`
//! over TCP, with the identity headers of SIP023, so one port serves every user. Plain TCP,
//! no TLS: the protocol is its own encryption.
//!
//! ```text
//! client → server:
//!   salt (32) | aes256(identity subkey, BLAKE3(uPSK)[..16]) (16)
//!   | seal(type 0 | timestamp be64 | len be16) | seal(atyp addr port | padding_len be16 | padding | payload)
//!   | [seal(len be16) | seal(payload)]…
//! server → client:
//!   salt (32) | seal(type 1 | timestamp be64 | request salt (32) | len be16) | seal(payload)
//!   | [seal(len be16) | seal(payload)]…
//! session subkey  = BLAKE3-derive_key("shadowsocks 2022 session subkey", uPSK | salt)
//! identity subkey = BLAKE3-derive_key("shadowsocks 2022 identity subkey", iPSK | salt)
//! ```
//!
//! The server key (iPSK) belongs to the inbound; each user has its own key (uPSK, 32 bytes,
//! base64 in `UserSpec::ss`); clients use the password `iPSK:uPSK`. A request older or newer
//! than 30 seconds, or a salt seen in the last 60, is refused. A failed handshake is not
//! answered: the connection is read until the client gives up or the handshake times out.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::Aes256;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Buf, BytesMut};
use parking_lot::Mutex;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::users::{Entry, UserRegistry};
use crate::address::{TargetAddr, parse_socks_addr};
use crate::error::{Error, Result};
use crate::outbound::shadowsocks::{AeadCipher, Method, TAG_LEN};

const KEY_LEN: usize = 32;
const SALT_LEN: usize = 32;
const EIH_LEN: usize = 16;
const MAX_TIME_DIFF: i64 = 30;
const SALT_TTL: Duration = Duration::from_secs(60);
/// Largest payload of one chunk.
const MAX_CHUNK: usize = 0xFFFF;
const TYPE_CLIENT: u8 = 0;
const TYPE_SERVER: u8 = 1;

/// A 32-byte key from base64 (standard, with or without padding).
pub fn parse_key(b64: &str) -> Result<[u8; KEY_LEN]> {
    let raw = STANDARD.decode(b64.trim()).or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64.trim().trim_end_matches('=')));
    raw.ok().and_then(|v| <[u8; KEY_LEN]>::try_from(v).ok()).ok_or_else(|| Error::config("shadowsocks 2022: a key is 32 bytes in base64"))
}

fn derive(context: &str, key: &[u8; KEY_LEN], salt: &[u8]) -> [u8; KEY_LEN] {
    let mut material = Vec::with_capacity(KEY_LEN + salt.len());
    material.extend_from_slice(key);
    material.extend_from_slice(salt);
    blake3::derive_key(context, &material)
}

pub(crate) fn session_subkey(psk: &[u8; KEY_LEN], salt: &[u8]) -> [u8; KEY_LEN] {
    derive("shadowsocks 2022 session subkey", psk, salt)
}

pub(crate) fn identity_subkey(ipsk: &[u8; KEY_LEN], salt: &[u8]) -> [u8; KEY_LEN] {
    derive("shadowsocks 2022 identity subkey", ipsk, salt)
}

/// What the identity header of a user decrypts to.
pub(crate) fn user_id(upsk: &[u8; KEY_LEN]) -> [u8; EIH_LEN] {
    let mut id = [0u8; EIH_LEN];
    id.copy_from_slice(&blake3::hash(upsk).as_bytes()[..EIH_LEN]);
    id
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Salts with when they were seen, and when old ones were last dropped.
type Seen = (HashMap<[u8; SALT_LEN], Instant>, Option<Instant>);

/// Salts of the last minute: a replayed request is refused.
#[derive(Default)]
pub(crate) struct SaltFilter {
    seen: Mutex<Seen>,
}

impl SaltFilter {
    /// False when `salt` was seen within [`SALT_TTL`].
    fn insert(&self, salt: [u8; SALT_LEN]) -> bool {
        let now = Instant::now();
        let mut g = self.seen.lock();
        let (seen, pruned) = &mut *g;
        if pruned.is_none_or(|p| now.duration_since(p) > Duration::from_secs(10)) {
            seen.retain(|_, t| now.duration_since(*t) < SALT_TTL);
            *pruned = Some(now);
        }
        match seen.get(&salt) {
            Some(t) if now.duration_since(*t) < SALT_TTL => false,
            _ => {
                seen.insert(salt, now);
                true
            }
        }
    }
}

/// The server key of one inbound and its replay filter.
pub(crate) struct SsServer {
    ipsk: [u8; KEY_LEN],
    salts: SaltFilter,
}

impl SsServer {
    pub(crate) fn new(server_key: &str) -> Result<SsServer> {
        Ok(SsServer { ipsk: parse_key(server_key)?, salts: SaltFilter::default() })
    }
}

/// An accepted request.
pub(crate) struct Accepted<S> {
    pub stream: SsStream<S>,
    pub user: Arc<Entry>,
    pub target: TargetAddr,
}

/// Reads and checks the request; on any failure the connection is read until it ends, so a
/// prober learns nothing from when it closes.
pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, server: &SsServer, users: &UserRegistry) -> Result<Accepted<S>> {
    match handshake(&mut s, server, users).await {
        Ok((user, target, dec, request_salt, upsk, initial)) => {
            let stream = SsStream::new(s, dec, request_salt, &upsk, initial);
            Ok(Accepted { stream, user, target })
        }
        Err(e) => {
            let mut sink = [0u8; 1024];
            while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
            Err(e)
        }
    }
}

type Handshake = (Arc<Entry>, TargetAddr, AeadCipher, [u8; SALT_LEN], [u8; KEY_LEN], Vec<u8>);

async fn handshake<S: AsyncRead + Unpin>(s: &mut S, server: &SsServer, users: &UserRegistry) -> Result<Handshake> {
    let mut salt = [0u8; SALT_LEN];
    s.read_exact(&mut salt).await?;
    let mut eih = [0u8; EIH_LEN];
    s.read_exact(&mut eih).await?;
    let ik = identity_subkey(&server.ipsk, &salt);
    let mut block = GenericArray::clone_from_slice(&eih);
    Aes256::new(GenericArray::from_slice(&ik)).decrypt_block(&mut block);
    let mut id = [0u8; EIH_LEN];
    id.copy_from_slice(&block);
    let user = users.ss_user(&id).ok_or_else(|| Error::protocol("shadowsocks 2022: unknown user"))?;
    let upsk = user.ss.ok_or_else(|| Error::protocol("shadowsocks 2022: unknown user"))?;
    let mut dec = AeadCipher::new(Method::Aes256Gcm, &session_subkey(&upsk, &salt));

    let mut fixed = [0u8; 1 + 8 + 2 + TAG_LEN];
    s.read_exact(&mut fixed).await?;
    dec.open_in_place(&mut fixed)?;
    if fixed[0] != TYPE_CLIENT {
        return Err(Error::protocol("shadowsocks 2022: not a client request"));
    }
    let ts = i64::from_be_bytes(fixed[1..9].try_into().map_err(|_| Error::protocol("shadowsocks 2022: header"))?);
    if (unix_now() - ts).abs() > MAX_TIME_DIFF {
        return Err(Error::protocol("shadowsocks 2022: request time too far from now"));
    }
    // Only after the header authenticated: a forged salt must not fill the filter.
    if !server.salts.insert(salt) {
        return Err(Error::protocol("shadowsocks 2022: replayed request"));
    }
    let len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    let mut var = vec![0u8; len + TAG_LEN];
    s.read_exact(&mut var).await?;
    let n = dec.open_in_place(&mut var)?;
    let var = &var[..n];
    let (target, used) = parse_socks_addr(var)?;
    let rest = var.get(used..).ok_or_else(|| Error::protocol("shadowsocks 2022: short header"))?;
    if rest.len() < 2 {
        return Err(Error::protocol("shadowsocks 2022: short header"));
    }
    let padding = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    let initial = rest.get(2 + padding..).ok_or_else(|| Error::protocol("shadowsocks 2022: padding past the header"))?.to_vec();
    Ok((user, target, dec, salt, upsk, initial))
}

/// The session after the handshake: decrypts the client's chunks, encrypts the answer.
pub(crate) struct SsStream<S> {
    inner: S,
    dec: AeadCipher,
    enc: AeadCipher,
    /// Ciphertext read but not yet opened.
    raw: BytesMut,
    /// Plaintext ready for the reader.
    plain: BytesMut,
    /// The payload length announced by the last length chunk.
    want: Option<usize>,
    /// Until the first answer: our salt and the request's salt for the response header.
    first: Option<([u8; SALT_LEN], [u8; SALT_LEN])>,
    out: Vec<u8>,
    sent: usize,
    eof: bool,
}

impl<S> SsStream<S> {
    fn new(inner: S, dec: AeadCipher, request_salt: [u8; SALT_LEN], upsk: &[u8; KEY_LEN], initial: Vec<u8>) -> Self {
        let mut salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let enc = AeadCipher::new(Method::Aes256Gcm, &session_subkey(upsk, &salt));
        SsStream {
            inner,
            dec,
            enc,
            raw: BytesMut::new(),
            plain: BytesMut::from(&initial[..]),
            want: None,
            first: Some((salt, request_salt)),
            out: Vec::new(),
            sent: 0,
            eof: false,
        }
    }

    /// Opens what `raw` holds whole; false when more ciphertext is needed.
    fn open_ready(&mut self) -> io::Result<bool> {
        let need = match self.want {
            None => 2 + TAG_LEN,
            Some(n) => n + TAG_LEN,
        };
        if self.raw.len() < need {
            return Ok(false);
        }
        let mut chunk = self.raw.split_to(need);
        let n = self.dec.open_in_place(&mut chunk).map_err(io::Error::other)?;
        match self.want {
            None => {
                let len = usize::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                if len == 0 {
                    return Err(io::Error::other("shadowsocks 2022: empty chunk"));
                }
                self.want = Some(len);
            }
            Some(_) => {
                self.plain.extend_from_slice(&chunk[..n]);
                self.want = None;
            }
        }
        Ok(true)
    }

    /// Seals `data` as the next frame (the response header goes in front of the first).
    fn seal(&mut self, data: &[u8]) {
        if let Some((salt, request_salt)) = self.first.take() {
            self.out.extend_from_slice(&salt);
            let mut header = Vec::with_capacity(1 + 8 + SALT_LEN + 2);
            header.push(TYPE_SERVER);
            header.extend_from_slice(&unix_now().to_be_bytes());
            header.extend_from_slice(&request_salt);
            header.extend_from_slice(&(data.len() as u16).to_be_bytes());
            self.enc.seal_into(&header, &mut self.out);
        } else {
            self.enc.seal_into(&(data.len() as u16).to_be_bytes(), &mut self.out);
        }
        self.enc.seal_into(data, &mut self.out);
    }
}

impl<S: AsyncWrite + Unpin> SsStream<S> {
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

impl<S: AsyncRead + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.plain.is_empty() {
                let n = this.plain.len().min(buf.remaining());
                buf.put_slice(&this.plain[..n]);
                this.plain.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.open_ready()? {
                continue;
            }
            if this.eof {
                return if this.raw.is_empty() && this.want.is_none() { Poll::Ready(Ok(())) } else { Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())) };
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            if rb.filled().is_empty() {
                this.eof = true;
            } else {
                this.raw.extend_from_slice(rb.filled());
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        ready!(this.poll_push(cx))?;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = data.len().min(MAX_CHUNK);
        this.seal(&data[..n]);
        // The frame is ours now; a pending write finishes on the next call or flush.
        let _ = this.poll_push(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_push(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_push(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A client of this module, for tests: the request bytes for `target` with `payload`, and the
/// response key material (`salt`, `upsk`) to read the answer with [`open_response`].
#[cfg(test)]
pub(crate) fn client_request(ipsk: &[u8; KEY_LEN], upsk: &[u8; KEY_LEN], target: &TargetAddr, payload: &[u8], ts: i64) -> ([u8; SALT_LEN], Vec<u8>) {
    use aes::cipher::BlockEncrypt;
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut out = salt.to_vec();
    let mut block = GenericArray::clone_from_slice(&user_id(upsk));
    Aes256::new(GenericArray::from_slice(&identity_subkey(ipsk, &salt))).encrypt_block(&mut block);
    out.extend_from_slice(&block);
    let mut enc = AeadCipher::new(Method::Aes256Gcm, &session_subkey(upsk, &salt));
    let mut var = Vec::new();
    crate::address::write_socks_addr(target, &mut var).unwrap();
    var.extend_from_slice(&0u16.to_be_bytes());
    var.extend_from_slice(payload);
    let mut fixed = vec![TYPE_CLIENT];
    fixed.extend_from_slice(&ts.to_be_bytes());
    fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());
    enc.seal_into(&fixed, &mut out);
    enc.seal_into(&var, &mut out);
    (salt, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::Address;
    use crate::inbound::users::UserSpec;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const IPSK: [u8; 32] = [7u8; 32];
    const UPSK: [u8; 32] = [9u8; 32];

    fn users() -> UserRegistry {
        let r = UserRegistry::new();
        r.upsert(UserSpec {
            key: "s1".into(),
            id: "00000000-0000-0000-0000-000000000001".into(),
            flow: String::new(),
            max_ips: None,
            trojan: None,
            ss: Some(STANDARD.encode(UPSK)),
            vmess: None,
        })
        .unwrap();
        r
    }

    fn target() -> TargetAddr {
        TargetAddr::new(Address::Domain("example.com".into()), 443)
    }

    #[tokio::test]
    async fn a_request_names_its_user_and_the_answer_goes_back() {
        let server = SsServer::new(&STANDARD.encode(IPSK)).unwrap();
        let users = users();
        let (salt, request) = client_request(&IPSK, &UPSK, &target(), b"hello", unix_now());
        let (mut client, srv) = tokio::io::duplex(64 * 1024);
        client.write_all(&request).await.unwrap();
        let mut a = accept(srv, &server, &users).await.unwrap();
        assert_eq!((a.user.spec.key.as_str(), &a.target), ("s1", &target()));
        let mut got = [0u8; 5];
        a.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello", "the initial payload");
        a.stream.write_all(b"world!").await.unwrap();
        a.stream.flush().await.unwrap();

        // The client reads: salt, header with our salt, then the payload.
        let mut rsalt = [0u8; 32];
        client.read_exact(&mut rsalt).await.unwrap();
        let mut dec = AeadCipher::new(Method::Aes256Gcm, &session_subkey(&UPSK, &rsalt));
        let mut header = vec![0u8; 1 + 8 + 32 + 2 + TAG_LEN];
        client.read_exact(&mut header).await.unwrap();
        dec.open_in_place(&mut header).unwrap();
        assert_eq!(header[0], TYPE_SERVER);
        assert_eq!(&header[9..41], &salt, "the request's salt");
        let len = usize::from(u16::from_be_bytes([header[41], header[42]]));
        let mut body = vec![0u8; len + TAG_LEN];
        client.read_exact(&mut body).await.unwrap();
        let n = dec.open_in_place(&mut body).unwrap();
        assert_eq!(&body[..n], b"world!");
    }

    #[tokio::test]
    async fn stale_replayed_and_foreign_requests_are_refused() {
        let server = SsServer::new(&STANDARD.encode(IPSK)).unwrap();
        let users = users();
        let run = |bytes: Vec<u8>| {
            let (server, users) = (&server, &users);
            async move {
                let (mut client, srv) = tokio::io::duplex(64 * 1024);
                client.write_all(&bytes).await.unwrap();
                drop(client);
                accept(srv, server, users).await.map(|_| ())
            }
        };
        let (_, old) = client_request(&IPSK, &UPSK, &target(), b"x", unix_now() - 120);
        assert!(run(old).await.is_err(), "too old");
        let (_, fresh) = client_request(&IPSK, &UPSK, &target(), b"x", unix_now());
        assert!(run(fresh.clone()).await.is_ok());
        assert!(run(fresh).await.is_err(), "replayed");
        let (_, foreign) = client_request(&[1u8; 32], &UPSK, &target(), b"x", unix_now());
        assert!(run(foreign).await.is_err(), "another server key");
        let (_, unknown) = client_request(&IPSK, &[2u8; 32], &target(), b"x", unix_now());
        assert!(run(unknown).await.is_err(), "unknown user");
        assert!(parse_key("short").is_err());
    }
}
