//! Use cases of the network context: inbounds and hosts (owners only). Every change is
//! pushed to the core right away.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use panel_kernel::{HostId, InboundId};
use panel_network::{Host, HostSpec, Inbound, InboundSpec, NetworkError, NetworkEvent, Security};

use crate::events::DomainEvent;
use crate::{Actor, App, AppError, AppResult};

impl From<NetworkError> for AppError {
    fn from(e: NetworkError) -> Self {
        AppError::invalid(e.to_string())
    }
}

fn net(events: Vec<NetworkEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Network)
}

fn inbound_not_found() -> AppError {
    AppError::not_found("Inbound not found")
}

fn host_not_found() -> AppError {
    AppError::not_found("Host not found")
}

impl App {
    /// REALITY keys: an empty private key gets a fresh pair; a given private key gets its
    /// public key (a typed public key is never trusted); no short ids get one random id.
    fn fill_keys(&self, spec: &mut InboundSpec) -> AppResult<()> {
        if let Security::Shadowsocks(s) = &mut spec.security
            && s.server_key.trim().is_empty()
        {
            s.server_key = STANDARD.encode(panel_kernel::random_bytes::<32>(self.random.as_ref()));
        }
        if let Security::Reality(r) = &mut spec.security {
            if r.short_ids.is_empty() {
                let id: [u8; 4] = panel_kernel::random_bytes(self.random.as_ref());
                r.short_ids.push(id.iter().map(|b| format!("{b:02x}")).collect());
            }
            if r.private_key.trim().is_empty() {
                (r.private_key, r.public_key) = self.keys.generate();
            } else {
                r.public_key = self.keys.public_of(&r.private_key).ok_or(NetworkError::BadKey)?;
            }
        }
        Ok(())
    }

    pub async fn list_inbounds(&self, actor: &Actor) -> AppResult<Vec<Inbound>> {
        actor.owner_only("manage inbounds")?;
        Ok(self.inbounds.list().await?)
    }

    pub async fn get_inbound(&self, actor: &Actor, id: InboundId) -> AppResult<Inbound> {
        actor.owner_only("manage inbounds")?;
        self.inbounds.get(id).await?.ok_or_else(inbound_not_found)
    }

    pub async fn create_inbound(&self, actor: &Actor, mut spec: InboundSpec) -> AppResult<Inbound> {
        actor.owner_only("manage inbounds")?;
        let now = self.now();
        self.fill_keys(&mut spec)?;
        if self.inbounds.by_tag(&spec.tag).await?.is_some() {
            return Err(AppError::conflict("Inbound tag in use"));
        }
        let mut inbound = Inbound::create(self.inbounds.next_id().await?, spec, now)?;
        let events = actor.envelopes(now, net(inbound.take_events()));
        self.inbounds.save(&inbound, &events).await?;
        self.push_inbounds().await;
        Ok(inbound)
    }

    /// Replaces the whole spec (the API sends the full inbound).
    pub async fn replace_inbound(&self, actor: &Actor, id: InboundId, mut spec: InboundSpec) -> AppResult<Inbound> {
        actor.owner_only("manage inbounds")?;
        let now = self.now();
        let mut inbound = self.inbounds.get(id).await?.ok_or_else(inbound_not_found)?;
        self.fill_keys(&mut spec)?;
        if self.inbounds.by_tag(&spec.tag).await?.is_some_and(|other| other.id() != id) {
            return Err(AppError::conflict("Inbound tag in use"));
        }
        inbound.replace(spec, now)?;
        let events = actor.envelopes(now, net(inbound.take_events()));
        self.inbounds.save(&inbound, &events).await?;
        self.push_inbounds().await;
        Ok(inbound)
    }

    pub async fn delete_inbound(&self, actor: &Actor, id: InboundId) -> AppResult<()> {
        actor.owner_only("manage inbounds")?;
        let mut inbound = self.inbounds.get(id).await?.ok_or_else(inbound_not_found)?;
        inbound.mark_deleted();
        let events = actor.envelopes(self.now(), net(inbound.take_events()));
        self.inbounds.delete(id, &events).await?;
        self.forget_inbound_on_nodes(id).await?;
        self.push_inbounds().await;
        Ok(())
    }

    /// Who is connected to the core now (owners only).
    pub async fn online(&self, actor: &Actor) -> AppResult<Vec<crate::ports::CoreOnline>> {
        actor.owner_only("see who is online")?;
        Ok(self.core.online().await?)
    }

    pub async fn list_hosts(&self, actor: &Actor, inbound: Option<InboundId>) -> AppResult<Vec<Host>> {
        actor.owner_only("manage hosts")?;
        Ok(self.hosts.list(inbound).await?)
    }

    pub async fn create_host(&self, actor: &Actor, spec: HostSpec) -> AppResult<Host> {
        actor.owner_only("manage hosts")?;
        self.inbounds.get(spec.inbound).await?.ok_or_else(inbound_not_found)?;
        let now = self.now();
        let mut host = Host::create(self.hosts.next_id().await?, spec, now)?;
        let events = actor.envelopes(now, net(host.take_events()));
        self.hosts.save(&host, &events).await?;
        Ok(host)
    }

    pub async fn replace_host(&self, actor: &Actor, id: HostId, spec: HostSpec) -> AppResult<Host> {
        actor.owner_only("manage hosts")?;
        let mut host = self.hosts.get(id).await?.ok_or_else(host_not_found)?;
        self.inbounds.get(spec.inbound).await?.ok_or_else(inbound_not_found)?;
        let now = self.now();
        host.replace(spec, now)?;
        let events = actor.envelopes(now, net(host.take_events()));
        self.hosts.save(&host, &events).await?;
        Ok(host)
    }

    pub async fn delete_host(&self, actor: &Actor, id: HostId) -> AppResult<()> {
        actor.owner_only("manage hosts")?;
        let mut host = self.hosts.get(id).await?.ok_or_else(host_not_found)?;
        host.mark_deleted();
        let events = actor.envelopes(self.now(), net(host.take_events()));
        Ok(self.hosts.delete(id, &events).await?)
    }
}
