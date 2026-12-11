//! What the panel and `unbihex-node` say to each other: JSON over HTTPS, both certificates
//! pinned by SHA-256 (the node knows the panel's, the panel knows the node's). Every path is
//! under `/v1`; the node keeps running on the last state when the panel is away.
//!
//! - `PUT /v1/inbounds` [`Vec<WireInbound>`]: exactly these inbounds.
//! - `PUT /v1/users` [`Vec<WireUser>`]: exactly these users.
//! - `POST /v1/users` [`WireUser`]: add or replace one.
//! - `POST /v1/users/remove` [`Keys`]: take these out, cutting their connections.
//! - `POST /v1/traffic` [`TrafficRequest`] → [`TrafficResponse`]: batches after `ack`.
//! - `GET /v1/online` → [`Vec<WireOnline>`].
//! - `GET /v1/info` → [`NodeInfo`].

pub mod tls;

use panel_network::{InboundProtocol, InboundSpec, Reality, Security, Shadowsocks, Tls};

fn vless() -> String {
    "vless".into()
}
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Bumped when a change breaks older nodes or panels.
pub const API_VERSION: u32 = 1;

/// The default port of a node's API.
pub const DEFAULT_PORT: u16 = 62050;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireSecurity {
    Reality { dest: String, server_names: Vec<String>, private_key: String, public_key: String, short_ids: Vec<String> },
    Tls { certificate_file: String, key_file: String },
    Shadowsocks { server_key: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireInbound {
    pub tag: String,
    /// `vless` (also when missing: older panels) or `trojan`.
    #[serde(default = "vless")]
    pub protocol: String,
    pub listen: String,
    pub port: u16,
    pub security: WireSecurity,
    pub enabled: bool,
}

impl From<&InboundSpec> for WireInbound {
    fn from(s: &InboundSpec) -> Self {
        let security = match &s.security {
            Security::Reality(r) => WireSecurity::Reality {
                dest: r.dest.clone(),
                server_names: r.server_names.clone(),
                private_key: r.private_key.clone(),
                public_key: r.public_key.clone(),
                short_ids: r.short_ids.clone(),
            },
            Security::Tls(t) => WireSecurity::Tls { certificate_file: t.certificate_file.clone(), key_file: t.key_file.clone() },
            Security::Shadowsocks(s) => WireSecurity::Shadowsocks { server_key: s.server_key.clone() },
        };
        WireInbound { tag: s.tag.clone(), protocol: s.protocol.as_str().to_owned(), listen: s.listen.clone(), port: s.port, security, enabled: s.enabled }
    }
}

impl WireInbound {
    /// The spec back, checked like the panel checks it.
    pub fn to_spec(&self) -> anyhow::Result<InboundSpec> {
        let security = match &self.security {
            WireSecurity::Reality { dest, server_names, private_key, public_key, short_ids } => Security::Reality(Reality {
                dest: dest.clone(),
                server_names: server_names.clone(),
                private_key: private_key.clone(),
                public_key: public_key.clone(),
                short_ids: short_ids.clone(),
            }),
            WireSecurity::Tls { certificate_file, key_file } => Security::Tls(Tls { certificate_file: certificate_file.clone(), key_file: key_file.clone() }),
            WireSecurity::Shadowsocks { server_key } => Security::Shadowsocks(Shadowsocks { server_key: server_key.clone() }),
        };
        let protocol = InboundProtocol::parse(&self.protocol).ok_or_else(|| anyhow::anyhow!("unknown protocol {}", self.protocol))?;
        let spec = InboundSpec { tag: self.tag.clone(), protocol, listen: self.listen.clone(), port: self.port, security, enabled: self.enabled };
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireUser {
    /// The panel's user id.
    pub key: String,
    pub uuid: String,
    pub flow: String,
    pub max_ips: Option<u32>,
    #[serde(default)]
    pub trojan: Option<String>,
    /// Shadowsocks 2022 user key.
    #[serde(default)]
    pub ss: Option<String>,
    /// VMess UUID.
    #[serde(default)]
    pub vmess: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keys {
    pub keys: Vec<String>,
}

/// The panel counted every batch up to `ack`: the node forgets them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRequest {
    pub ack: u64,
}

/// Traffic since the batch before: `(key, up, down)`. Sequence numbers only grow, also
/// across restarts of the node (they start from the clock in milliseconds).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireBatch {
    pub seq: u64,
    pub items: Vec<(String, u64, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficResponse {
    /// Oldest first; all of them after the `ack` of the request.
    pub batches: Vec<WireBatch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireOnline {
    pub key: String,
    pub connections: u32,
    pub ips: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeInfo {
    /// Of `unbihex-node`.
    pub version: String,
    pub api: u32,
    pub uptime_secs: u64,
    /// Whole machine, 0–100.
    pub cpu_percent: f32,
    pub mem_used: u64,
    pub mem_total: u64,
    /// Bytes through every network interface since the machine started.
    pub net_rx: u64,
    pub net_tx: u64,
    pub inbounds: Vec<String>,
    pub users: usize,
}

/// SHA-256 of a DER certificate as 64 lowercase hex characters: how both sides pin each other.
pub fn fingerprint(cert_der: &[u8]) -> String {
    Sha256::digest(cert_der).iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbounds_survive_the_wire() {
        let spec = InboundSpec {
            tag: "nl".into(),
            protocol: InboundProtocol::Trojan,
            listen: "0.0.0.0".into(),
            port: 443,
            security: Security::Tls(Tls { certificate_file: "/c.pem".into(), key_file: "/k.pem".into() }),
            enabled: true,
        };
        let w = WireInbound::from(&spec);
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains(r#""type":"tls""#));
        let back: WireInbound = serde_json::from_str(&json).unwrap();
        assert_eq!(back.to_spec().unwrap(), spec);
        let bad = WireInbound { port: 0, ..w };
        assert!(bad.to_spec().is_err());
    }

    #[test]
    fn fingerprints_are_hex_sha256() {
        assert_eq!(fingerprint(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
}
