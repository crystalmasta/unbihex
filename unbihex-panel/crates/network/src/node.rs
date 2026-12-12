//! Nodes: servers that run the core for the panel (`unbihex-node`). The panel reaches a node
//! over HTTPS with both certificates pinned; a node runs the inbounds given to it and every
//! user the panel lets in, and reports traffic, which counts times the node's coefficient.

use panel_kernel::{InboundId, NodeId, UnixTime};

use crate::{NetworkError, NetworkEvent};

/// What a node is, as an owner sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSpec {
    pub name: String,
    /// Domain or IP of the node's API.
    pub address: String,
    pub api_port: u16,
    /// SHA-256 of the node's certificate, 64 lowercase hex characters (it prints it at start).
    pub cert_sha256: String,
    /// Traffic counts times this / 1000 (1000: as it is; 1500: one and a half).
    pub usage_permille: i64,
    /// The inbounds the node runs.
    pub inbounds: Vec<InboundId>,
    /// A disabled node is left alone.
    pub enabled: bool,
}

impl NodeSpec {
    /// Trims and lowercases what may be typed loosely, then checks.
    pub fn normalized(mut self) -> Result<NodeSpec, NetworkError> {
        self.name = self.name.trim().to_owned();
        self.address = self.address.trim().to_owned();
        self.cert_sha256 = self.cert_sha256.trim().replace(':', "").to_ascii_lowercase();
        self.inbounds.sort();
        self.inbounds.dedup();
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), NetworkError> {
        if !(1..=64).contains(&self.name.chars().count()) {
            return Err(NetworkError::BadNodeName);
        }
        if self.address.is_empty() || self.address.len() > 253 || self.address.contains(|c: char| c.is_whitespace() || c == '/' || c == '@') {
            return Err(NetworkError::NoAddress);
        }
        if self.api_port == 0 {
            return Err(NetworkError::BadPort);
        }
        if self.cert_sha256.len() != 64 || !self.cert_sha256.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)) {
            return Err(NetworkError::BadFingerprint);
        }
        if !(0..=100_000).contains(&self.usage_permille) {
            return Err(NetworkError::BadCoefficient);
        }
        Ok(())
    }

    /// Traffic as it counts: `bytes × usage_permille / 1000`, rounded down.
    pub fn counted(&self, bytes: u64) -> u64 {
        let v = u128::from(bytes) * u128::from(self.usage_permille.unsigned_abs()) / 1000;
        u64::try_from(v).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeState {
    pub id: NodeId,
    pub spec: NodeSpec,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
}

#[derive(Clone, Debug)]
pub struct Node {
    s: NodeState,
    events: Vec<NetworkEvent>,
}

impl Node {
    pub fn create(id: NodeId, spec: NodeSpec, now: UnixTime) -> Result<Node, NetworkError> {
        let spec = spec.normalized()?;
        let name = spec.name.clone();
        Ok(Node { s: NodeState { id, spec, created_at: now, updated_at: now }, events: vec![NetworkEvent::NodeCreated { node: id, name }] })
    }
    pub fn restore(s: NodeState) -> Node {
        Node { s, events: Vec::new() }
    }
    pub fn state(&self) -> &NodeState {
        &self.s
    }
    pub fn id(&self) -> NodeId {
        self.s.id
    }
    pub fn spec(&self) -> &NodeSpec {
        &self.s.spec
    }
    pub fn take_events(&mut self) -> Vec<NetworkEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn replace(&mut self, spec: NodeSpec, now: UnixTime) -> Result<(), NetworkError> {
        self.s.spec = spec.normalized()?;
        self.s.updated_at = now;
        self.events.push(NetworkEvent::NodeUpdated { node: self.s.id, name: self.s.spec.name.clone() });
        Ok(())
    }

    /// An inbound is gone: the node stops running it.
    pub fn forget_inbound(&mut self, inbound: InboundId, now: UnixTime) -> bool {
        let before = self.s.spec.inbounds.len();
        self.s.spec.inbounds.retain(|i| *i != inbound);
        let changed = before != self.s.spec.inbounds.len();
        if changed {
            self.s.updated_at = now;
        }
        changed
    }

    pub fn mark_deleted(&mut self) {
        self.events.push(NetworkEvent::NodeDeleted { node: self.s.id, name: self.s.spec.name.clone() });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> NodeSpec {
        NodeSpec {
            name: " de-1 ".into(),
            address: "de1.example.com".into(),
            api_port: 62050,
            cert_sha256: "AB:".repeat(32).trim_end_matches(':').to_owned(),
            usage_permille: 1500,
            inbounds: vec![InboundId(2), InboundId(1), InboundId(2)],
            enabled: true,
        }
    }

    #[test]
    fn specs_are_normalized_and_checked() {
        let n = Node::create(NodeId(1), spec(), UnixTime(5)).unwrap();
        assert_eq!(n.spec().name, "de-1");
        assert_eq!(n.spec().cert_sha256, "ab".repeat(32));
        assert_eq!(n.spec().inbounds, vec![InboundId(1), InboundId(2)]);
        assert_eq!(Node::create(NodeId(1), NodeSpec { cert_sha256: "zz".into(), ..spec() }, UnixTime(5)).unwrap_err(), NetworkError::BadFingerprint);
        assert_eq!(Node::create(NodeId(1), NodeSpec { address: "a b".into(), ..spec() }, UnixTime(5)).unwrap_err(), NetworkError::NoAddress);
        assert_eq!(Node::create(NodeId(1), NodeSpec { usage_permille: -1, ..spec() }, UnixTime(5)).unwrap_err(), NetworkError::BadCoefficient);
        assert_eq!(Node::create(NodeId(1), NodeSpec { name: " ".into(), ..spec() }, UnixTime(5)).unwrap_err(), NetworkError::BadNodeName);
    }

    #[test]
    fn traffic_counts_with_the_coefficient() {
        let s = spec().normalized().unwrap();
        assert_eq!(s.counted(1000), 1500);
        assert_eq!(s.counted(1), 1);
        assert_eq!(NodeSpec { usage_permille: 0, ..s.clone() }.counted(10_000), 0);
        assert_eq!(NodeSpec { usage_permille: 100_000, ..s }.counted(u64::MAX), u64::MAX);
    }

    #[test]
    fn nodes_forget_deleted_inbounds() {
        let mut n = Node::create(NodeId(1), spec(), UnixTime(5)).unwrap();
        assert!(n.forget_inbound(InboundId(1), UnixTime(6)));
        assert!(!n.forget_inbound(InboundId(1), UnixTime(7)));
        assert_eq!(n.spec().inbounds, vec![InboundId(2)]);
    }
}
