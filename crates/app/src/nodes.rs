//! Nodes (owners only): servers that run the core for the panel. Which of them answer is
//! kept here in memory; a node that stopped answering is left out of the fast jobs (so it
//! never slows them down) until `check_nodes` reaches it again and gives it the whole state.

use std::collections::HashSet;
use std::sync::Arc;

use panel_kernel::{InboundId, NodeId};
use panel_network::{InboundSpec, NetworkEvent, Node, NodeSpec};
use parking_lot::Mutex;

use crate::events::DomainEvent;
use crate::ports::{Core, NodeHealth};
use crate::{Actor, App, AppError, AppResult};

/// Which nodes answer and which have the whole state.
#[derive(Default)]
pub struct Fleet {
    /// Nodes that took the whole state and every change since.
    clean: Mutex<HashSet<NodeId>>,
    /// Nodes that did not answer the last time.
    down: Mutex<HashSet<NodeId>>,
}

impl Fleet {
    pub fn is_dirty(&self, id: NodeId) -> bool {
        !self.clean.lock().contains(&id)
    }
    pub fn is_down(&self, id: NodeId) -> bool {
        self.down.lock().contains(&id)
    }
    pub(crate) fn synced(&self, id: NodeId) {
        self.clean.lock().insert(id);
    }
    pub(crate) fn failed(&self, id: NodeId) {
        self.clean.lock().remove(&id);
        self.down.lock().insert(id);
    }
    fn answered(&self, id: NodeId) {
        self.down.lock().remove(&id);
    }
    fn forget(&self, id: NodeId) {
        self.clean.lock().remove(&id);
        self.down.lock().remove(&id);
    }
}

/// The enabled inbounds a node runs.
pub fn node_inbounds(node: &Node, enabled: &[(InboundId, InboundSpec)]) -> Vec<InboundSpec> {
    enabled.iter().filter(|(id, _)| node.spec().inbounds.contains(id)).map(|(_, s)| s.clone()).collect()
}

fn net(events: Vec<NetworkEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Network)
}

fn node_not_found() -> AppError {
    AppError::not_found("Node not found")
}

/// A node with how it answered.
#[derive(Clone, Debug)]
pub struct NodeView {
    pub node: Node,
    pub health: Option<NodeHealth>,
}

impl App {
    async fn connect(&self, node: &Node) -> anyhow::Result<Arc<dyn Core>> {
        let last_seq = self.nodes.last_seq(node.id()).await?;
        self.connector.connect(node.id(), node.spec(), last_seq)
    }

    /// Enabled nodes that answered the last time, with their links.
    pub(crate) async fn live_nodes(&self) -> anyhow::Result<Vec<(Node, Arc<dyn Core>)>> {
        let mut out = Vec::new();
        for node in self.nodes.list().await? {
            if !node.spec().enabled || self.fleet.is_down(node.id()) {
                continue;
            }
            match self.connect(&node).await {
                Ok(core) => out.push((node, core)),
                Err(e) => self.node_result(&node, Err(e)).await,
            }
        }
        Ok(out)
    }

    /// A failed call marks the node down, keeps the error and raises its alarm once.
    pub(crate) async fn node_result(&self, node: &Node, r: anyhow::Result<()>) {
        let Err(e) = r else { return };
        let error = format!("{e:#}").chars().take(300).collect::<String>();
        let was_down = self.fleet.is_down(node.id());
        self.fleet.failed(node.id());
        let seen_at = self.nodes.health(node.id()).await.ok().flatten().and_then(|h| h.seen_at);
        let health = NodeHealth { connected: false, error: Some(error.clone()), checked_at: self.now(), seen_at, info: None };
        if let Err(e) = self.nodes.set_health(node.id(), &health).await {
            tracing::warn!(node = node.id().0, "node health not saved: {e:#}");
        }
        if !was_down {
            self.alerts.raise(&format!("node:{}", node.id()), &format!("Node {} does not answer: {error}", node.spec().name)).await;
        }
    }

    /// Asks every enabled node how it is; one that answers after missing something gets the
    /// whole state. Returns how many answered.
    pub async fn check_nodes(&self) -> AppResult<usize> {
        let mut answered = 0;
        for node in self.nodes.list().await? {
            if !node.spec().enabled {
                continue;
            }
            let core = match self.connect(&node).await {
                Ok(c) => c,
                Err(e) => {
                    self.node_result(&node, Err(e)).await;
                    continue;
                }
            };
            match core.info().await {
                Ok(info) => {
                    self.fleet.answered(node.id());
                    if self.fleet.is_dirty(node.id()) && !self.sync_node(&node, core.as_ref()).await {
                        continue;
                    }
                    let now = self.now();
                    let health = NodeHealth { connected: true, error: None, checked_at: now, seen_at: Some(now), info: Some(info) };
                    self.nodes.set_health(node.id(), &health).await?;
                    self.alerts.clear(&format!("node:{}", node.id()), &format!("Node {} answers again", node.spec().name)).await;
                    answered += 1;
                }
                Err(e) => self.node_result(&node, Err(e)).await,
            }
        }
        Ok(answered)
    }

    async fn check_inbounds_exist(&self, spec: &NodeSpec) -> AppResult<()> {
        for id in &spec.inbounds {
            self.inbounds.get(*id).await?.ok_or_else(|| AppError::invalid(format!("Inbound {id} does not exist")))?;
        }
        Ok(())
    }

    pub async fn list_nodes(&self, actor: &Actor) -> AppResult<Vec<NodeView>> {
        actor.owner_only("manage nodes")?;
        let mut out = Vec::new();
        for node in self.nodes.list().await? {
            let health = self.nodes.health(node.id()).await?;
            out.push(NodeView { node, health });
        }
        Ok(out)
    }

    pub async fn get_node(&self, actor: &Actor, id: NodeId) -> AppResult<NodeView> {
        actor.owner_only("manage nodes")?;
        let node = self.nodes.get(id).await?.ok_or_else(node_not_found)?;
        let health = self.nodes.health(id).await?;
        Ok(NodeView { node, health })
    }

    /// The new node gets the whole state at the next check.
    pub async fn create_node(&self, actor: &Actor, spec: NodeSpec) -> AppResult<Node> {
        actor.owner_only("manage nodes")?;
        self.check_inbounds_exist(&spec).await?;
        let now = self.now();
        let mut node = Node::create(self.nodes.next_id().await?, spec, now)?;
        let events = actor.envelopes(now, net(node.take_events()));
        self.nodes.save(&node, &events).await?;
        self.fleet.forget(node.id());
        Ok(node)
    }

    pub async fn replace_node(&self, actor: &Actor, id: NodeId, spec: NodeSpec) -> AppResult<Node> {
        actor.owner_only("manage nodes")?;
        let mut node = self.nodes.get(id).await?.ok_or_else(node_not_found)?;
        self.check_inbounds_exist(&spec).await?;
        let now = self.now();
        node.replace(spec, now)?;
        let events = actor.envelopes(now, net(node.take_events()));
        self.nodes.save(&node, &events).await?;
        self.fleet.forget(id);
        Ok(node)
    }

    /// The node is asked to stop everything (if it answers) and forgotten.
    pub async fn delete_node(&self, actor: &Actor, id: NodeId) -> AppResult<()> {
        actor.owner_only("manage nodes")?;
        let mut node = self.nodes.get(id).await?.ok_or_else(node_not_found)?;
        if node.spec().enabled
            && !self.fleet.is_down(id)
            && let Ok(core) = self.connect(&node).await
        {
            let _ = core.set_users(&[]).await;
            let _ = core.set_inbounds(&[]).await;
        }
        node.mark_deleted();
        let events = actor.envelopes(self.now(), net(node.take_events()));
        self.nodes.delete(id, &events).await?;
        self.fleet.forget(id);
        Ok(())
    }

    /// SHA-256 of the panel's client certificate, for `NODE_PANEL_CERT_SHA256` of nodes.
    pub fn panel_fingerprint(&self, actor: &Actor) -> AppResult<String> {
        actor.owner_only("manage nodes")?;
        Ok(self.connector.panel_fingerprint())
    }

    /// Nodes stop running a deleted inbound.
    pub(crate) async fn forget_inbound_on_nodes(&self, inbound: InboundId) -> AppResult<()> {
        let now = self.now();
        for mut node in self.nodes.list().await? {
            if node.forget_inbound(inbound, now) {
                self.nodes.save(&node, &[]).await?;
            }
        }
        Ok(())
    }
}
