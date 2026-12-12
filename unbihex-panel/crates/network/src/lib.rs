//! Network context: inbounds of the core (where users enter: a port with REALITY or TLS) and
//! hosts (the address, port and name clients use to reach an inbound; subscriptions are made
//! of them). Rules: tags are short and unique, REALITY settings are complete and well formed,
//! a host belongs to an existing inbound.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use panel_kernel::{HostId, InboundId, NodeId, UnixTime};

mod node;

pub use node::{Node, NodeSpec, NodeState};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum NetworkError {
    #[error("A tag is 1 to 32 characters of a-z 0-9 _ -")]
    BadTag,
    #[error("Invalid listen address")]
    BadListen,
    #[error("The port must be 1 to 65535")]
    BadPort,
    #[error("REALITY dest must be host:port")]
    BadDest,
    #[error("REALITY needs at least one server name")]
    NoServerNames,
    #[error("REALITY short ids are hex, an even number of characters up to 16")]
    BadShortId,
    #[error("REALITY needs at least one short id")]
    NoShortIds,
    #[error("REALITY keys are 32 bytes in base64")]
    BadKey,
    #[error("TLS needs a certificate file and a key file")]
    NoTlsFiles,
    #[error("A host or node needs an address")]
    NoAddress,
    #[error("A node name is 1 to 64 characters")]
    BadNodeName,
    #[error("The certificate fingerprint is SHA-256: 64 hex characters")]
    BadFingerprint,
    #[error("The traffic coefficient is 0 to 100000 per mille")]
    BadCoefficient,
    #[error("Shadowsocks takes the shadowsocks security, and only it")]
    ProtocolSecurity,
}

/// REALITY: TLS 1.3 that impersonates `dest` to everyone without the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reality {
    /// The site to impersonate, `host:port`.
    pub dest: String,
    /// SNIs clients may use (names of `dest`).
    pub server_names: Vec<String>,
    /// X25519, base64url; stays in the panel and the core.
    pub private_key: String,
    /// X25519, base64url; goes into client links.
    pub public_key: String,
    /// Hex, up to 16 characters each; `""` is the all-zero id.
    pub short_ids: Vec<String>,
}

/// TLS with a certificate on the server's disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tls {
    pub certificate_file: String,
    pub key_file: String,
}

/// Shadowsocks 2022: the protocol is its own encryption; the server key (iPSK, 32 bytes,
/// base64) goes into every client's password before the user's own key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shadowsocks {
    pub server_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Security {
    Reality(Reality),
    Tls(Tls),
    Shadowsocks(Shadowsocks),
}

/// What clients speak to an inbound after TLS or REALITY.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InboundProtocol {
    #[default]
    Vless,
    Trojan,
    /// Shadowsocks 2022 (`2022-blake3-aes-256-gcm`), with [`Security::Shadowsocks`] only.
    Shadowsocks,
    /// VMess AEAD behind TLS or REALITY.
    Vmess,
}

impl InboundProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Vmess => "vmess",
        }
    }

    pub fn parse(s: &str) -> Option<InboundProtocol> {
        [Self::Vless, Self::Trojan, Self::Shadowsocks, Self::Vmess].into_iter().find(|p| p.as_str() == s)
    }
}

/// What an inbound is: VLESS or Trojan behind TLS or REALITY.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundSpec {
    pub tag: String,
    pub protocol: InboundProtocol,
    /// IP to listen on, `0.0.0.0` by default.
    pub listen: String,
    pub port: u16,
    pub security: Security,
    /// A disabled inbound is kept but not run.
    pub enabled: bool,
}

fn valid_tag(t: &str) -> bool {
    (1..=32).contains(&t.len()) && t.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn valid_key(k: &str) -> bool {
    let k = k.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(k).or_else(|_| STANDARD_NO_PAD.decode(k)).is_ok_and(|b| b.len() == 32)
}

impl InboundSpec {
    pub fn validate(&self) -> Result<(), NetworkError> {
        if !valid_tag(&self.tag) {
            return Err(NetworkError::BadTag);
        }
        if self.listen.parse::<IpAddr>().is_err() {
            return Err(NetworkError::BadListen);
        }
        if self.port == 0 {
            return Err(NetworkError::BadPort);
        }
        match &self.security {
            Security::Reality(r) => {
                let ok_dest = r.dest.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
                if !ok_dest {
                    return Err(NetworkError::BadDest);
                }
                if r.server_names.iter().all(|n| n.trim().is_empty()) {
                    return Err(NetworkError::NoServerNames);
                }
                if r.short_ids.is_empty() {
                    return Err(NetworkError::NoShortIds);
                }
                if r.short_ids.iter().any(|id| id.len() > 16 || id.len() % 2 != 0 || !id.chars().all(|c| c.is_ascii_hexdigit())) {
                    return Err(NetworkError::BadShortId);
                }
                if !valid_key(&r.private_key) || !valid_key(&r.public_key) {
                    return Err(NetworkError::BadKey);
                }
            }
            Security::Tls(t) => {
                if t.certificate_file.trim().is_empty() || t.key_file.trim().is_empty() {
                    return Err(NetworkError::NoTlsFiles);
                }
            }
            Security::Shadowsocks(s) => {
                if !valid_key(&s.server_key) {
                    return Err(NetworkError::BadKey);
                }
            }
        }
        // Shadowsocks goes with its own security and nothing else.
        if (self.protocol == InboundProtocol::Shadowsocks) != matches!(self.security, Security::Shadowsocks(_)) {
            return Err(NetworkError::ProtocolSecurity);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkEvent {
    InboundCreated { inbound: InboundId, tag: String },
    InboundUpdated { inbound: InboundId, tag: String },
    InboundDeleted { inbound: InboundId, tag: String },
    HostCreated { host: HostId, inbound: InboundId },
    HostUpdated { host: HostId },
    HostDeleted { host: HostId },
    NodeCreated { node: NodeId, name: String },
    NodeUpdated { node: NodeId, name: String },
    NodeDeleted { node: NodeId, name: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundState {
    pub id: InboundId,
    pub spec: InboundSpec,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
}

/// An inbound of the core.
#[derive(Clone, Debug)]
pub struct Inbound {
    s: InboundState,
    events: Vec<NetworkEvent>,
}

impl Inbound {
    pub fn create(id: InboundId, spec: InboundSpec, now: UnixTime) -> Result<Inbound, NetworkError> {
        spec.validate()?;
        let tag = spec.tag.clone();
        Ok(Inbound { s: InboundState { id, spec, created_at: now, updated_at: now }, events: vec![NetworkEvent::InboundCreated { inbound: id, tag }] })
    }
    pub fn restore(s: InboundState) -> Inbound {
        Inbound { s, events: Vec::new() }
    }
    pub fn state(&self) -> &InboundState {
        &self.s
    }
    pub fn id(&self) -> InboundId {
        self.s.id
    }
    pub fn spec(&self) -> &InboundSpec {
        &self.s.spec
    }
    pub fn take_events(&mut self) -> Vec<NetworkEvent> {
        std::mem::take(&mut self.events)
    }

    /// Replaces the spec when it is valid; nothing changes otherwise.
    pub fn replace(&mut self, spec: InboundSpec, now: UnixTime) -> Result<(), NetworkError> {
        spec.validate()?;
        self.s.spec = spec;
        self.s.updated_at = now;
        self.events.push(NetworkEvent::InboundUpdated { inbound: self.s.id, tag: self.s.spec.tag.clone() });
        Ok(())
    }

    pub fn mark_deleted(&mut self) {
        self.events.push(NetworkEvent::InboundDeleted { inbound: self.s.id, tag: self.s.spec.tag.clone() });
    }
}

/// How clients reach an inbound: what goes into their links.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSpec {
    pub inbound: InboundId,
    /// Name shown in the client; may hold `{USERNAME}` and similar (stage 4).
    pub remark: String,
    /// Domain or IP the client dials.
    pub address: String,
    /// `None`: the inbound's port.
    pub port: Option<u16>,
    /// TLS server name; `None`: the first REALITY server name or the address.
    pub sni: Option<String>,
    /// TLS fingerprint the client imitates (`chrome`, `firefox`, …); `None`: the client's default.
    pub fingerprint: Option<String>,
    pub enabled: bool,
}

impl HostSpec {
    pub fn validate(&self) -> Result<(), NetworkError> {
        if self.address.trim().is_empty() {
            return Err(NetworkError::NoAddress);
        }
        if self.port == Some(0) {
            return Err(NetworkError::BadPort);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostState {
    pub id: HostId,
    pub spec: HostSpec,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
}

#[derive(Clone, Debug)]
pub struct Host {
    s: HostState,
    events: Vec<NetworkEvent>,
}

impl Host {
    pub fn create(id: HostId, spec: HostSpec, now: UnixTime) -> Result<Host, NetworkError> {
        spec.validate()?;
        let inbound = spec.inbound;
        Ok(Host { s: HostState { id, spec, created_at: now, updated_at: now }, events: vec![NetworkEvent::HostCreated { host: id, inbound }] })
    }
    pub fn restore(s: HostState) -> Host {
        Host { s, events: Vec::new() }
    }
    pub fn state(&self) -> &HostState {
        &self.s
    }
    pub fn id(&self) -> HostId {
        self.s.id
    }
    pub fn spec(&self) -> &HostSpec {
        &self.s.spec
    }
    pub fn take_events(&mut self) -> Vec<NetworkEvent> {
        std::mem::take(&mut self.events)
    }
    pub fn replace(&mut self, spec: HostSpec, now: UnixTime) -> Result<(), NetworkError> {
        spec.validate()?;
        self.s.spec = spec;
        self.s.updated_at = now;
        self.events.push(NetworkEvent::HostUpdated { host: self.s.id });
        Ok(())
    }
    pub fn mark_deleted(&mut self) {
        self.events.push(NetworkEvent::HostDeleted { host: self.s.id });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "SMBvXvMa7ntWVnDvL6YhSs9jK1SxzXAsBdW7Ds0O3Hk";

    fn reality() -> InboundSpec {
        InboundSpec {
            protocol: InboundProtocol::Vless,
            tag: "vless-reality".into(),
            listen: "0.0.0.0".into(),
            port: 443,
            security: Security::Reality(Reality {
                dest: "www.example.com:443".into(),
                server_names: vec!["www.example.com".into()],
                private_key: KEY.into(),
                public_key: KEY.into(),
                short_ids: vec!["".into(), "0123abcd".into()],
            }),
            enabled: true,
        }
    }

    fn with(f: impl FnOnce(&mut Reality)) -> InboundSpec {
        let mut s = reality();
        if let Security::Reality(r) = &mut s.security {
            f(r);
        }
        s
    }

    #[test]
    fn inbounds_validate() {
        assert_eq!(reality().validate(), Ok(()));
        assert_eq!(InboundSpec { tag: "Bad Tag".into(), ..reality() }.validate(), Err(NetworkError::BadTag));
        assert_eq!(InboundSpec { listen: "localhost".into(), ..reality() }.validate(), Err(NetworkError::BadListen));
        assert_eq!(InboundSpec { port: 0, ..reality() }.validate(), Err(NetworkError::BadPort));
        assert_eq!(with(|r| r.dest = "example.com".into()).validate(), Err(NetworkError::BadDest));
        assert_eq!(with(|r| r.server_names = vec![" ".into()]).validate(), Err(NetworkError::NoServerNames));
        assert_eq!(with(|r| r.short_ids = vec![]).validate(), Err(NetworkError::NoShortIds));
        assert_eq!(with(|r| r.short_ids = vec!["abc".into()]).validate(), Err(NetworkError::BadShortId));
        assert_eq!(with(|r| r.short_ids = vec!["zz".into()]).validate(), Err(NetworkError::BadShortId));
        assert_eq!(with(|r| r.private_key = "short".into()).validate(), Err(NetworkError::BadKey));
        let tls = InboundSpec { security: Security::Tls(Tls { certificate_file: "c.pem".into(), key_file: " ".into() }), ..reality() };
        assert_eq!(tls.validate(), Err(NetworkError::NoTlsFiles));
    }

    #[test]
    fn a_bad_change_leaves_the_inbound_alone() {
        let mut i = Inbound::create(InboundId(1), reality(), UnixTime(1)).unwrap();
        i.take_events();
        assert_eq!(i.replace(InboundSpec { port: 0, ..reality() }, UnixTime(2)), Err(NetworkError::BadPort));
        assert_eq!((i.spec().port, i.state().updated_at), (443, UnixTime(1)));
        assert!(i.take_events().is_empty());
        i.replace(InboundSpec { port: 8443, ..reality() }, UnixTime(2)).unwrap();
        assert_eq!(i.take_events(), vec![NetworkEvent::InboundUpdated { inbound: InboundId(1), tag: "vless-reality".into() }]);
    }

    #[test]
    fn hosts_need_an_address() {
        let h = HostSpec { inbound: InboundId(1), remark: "NL".into(), address: "nl.example.com".into(), port: None, sni: None, fingerprint: Some("chrome".into()), enabled: true };
        assert!(Host::create(HostId(1), h.clone(), UnixTime(1)).is_ok());
        assert_eq!(HostSpec { address: " ".into(), ..h.clone() }.validate(), Err(NetworkError::NoAddress));
        assert_eq!(HostSpec { port: Some(0), ..h }.validate(), Err(NetworkError::BadPort));
    }

    #[test]
    fn shadowsocks_goes_with_its_own_security() {
        let key = "SMBvXvMa7ntWVnDvL6YhSs9jK1SxzXAsBdW7Ds0O3Hk".to_owned();
        let ss = InboundSpec { protocol: InboundProtocol::Shadowsocks, security: Security::Shadowsocks(Shadowsocks { server_key: key.clone() }), ..reality() };
        assert_eq!(ss.validate(), Ok(()));
        assert_eq!(InboundSpec { protocol: InboundProtocol::Vless, ..ss.clone() }.validate(), Err(NetworkError::ProtocolSecurity));
        assert_eq!(InboundSpec { protocol: InboundProtocol::Shadowsocks, ..reality() }.validate(), Err(NetworkError::ProtocolSecurity));
        assert_eq!(InboundSpec { security: Security::Shadowsocks(Shadowsocks { server_key: "short".into() }), ..ss }.validate(), Err(NetworkError::BadKey));
    }
}
