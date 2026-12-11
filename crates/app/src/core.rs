//! Keeping the core in the desired state, and taking in what it reports: traffic, who is
//! online, time running out. The database is the source of truth; the core follows it.
//!
//! - Every use case that changes a user writes events to the outbox; [`App::pump_core`]
//!   follows the outbox and puts each touched user into the core or takes it out.
//! - [`App::sync_core`] pushes the whole desired state (at start and now and then), so a lost
//!   step heals by itself; unchanged users keep their connections.
//! - A failing core raises the `core` alarm once and clears it once it follows again.
//! - Nodes (stage 7) get the same users and the inbounds given to them. A node that does not
//!   answer never holds up the others or the outbox: it is marked to get the whole state once
//!   it answers again (`check_nodes`).

use std::collections::BTreeMap;

use panel_kernel::{Bytes, InboundId, UserId};
use panel_network::{InboundSpec, Node};
use panel_subscribers::{Protocol, User, UserEvent};

use crate::catalog::plan_terms;
use crate::events::DomainEvent;
use crate::nodes::node_inbounds;
use crate::ports::{Core, CoreOnline, CoreUser};
use crate::usage::{LOCAL_NODE, day_of};
use crate::{App, AppResult, system_envelopes};

/// The outbox consumer of the core sync.
const CORE: &str = "core";

fn subs(events: Vec<UserEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Subscribers)
}

/// Puts users in (`Some`) or takes them out (`None`).
async fn apply_users(core: &dyn Core, wanted: &[(String, Option<CoreUser>)]) -> anyhow::Result<()> {
    for (key, cu) in wanted {
        match cu {
            Some(cu) => core.upsert_user(cu).await?,
            None => core.remove_user(key).await?,
        }
    }
    Ok(())
}

/// Adds one core's report to `touched` with traffic counted by `count`; returns that core's
/// counted traffic per user for the daily history.
fn merge(
    touched: &mut BTreeMap<i64, (u64, u64, bool)>,
    items: Vec<(String, u64, u64)>,
    online: &[CoreOnline],
    count: impl Fn(u64) -> u64,
) -> Vec<(UserId, u64, u64)> {
    let mut daily = Vec::new();
    for (key, up, down) in items {
        let Ok(id) = key.parse::<i64>() else { continue };
        let (up, down) = (count(up), count(down));
        let t = touched.entry(id).or_default();
        t.0 = t.0.saturating_add(up);
        t.1 = t.1.saturating_add(down);
        if up > 0 || down > 0 {
            daily.push((UserId(id), up, down));
        }
    }
    for o in online {
        if let Ok(id) = o.key.parse::<i64>() {
            touched.entry(id).or_default().2 = true;
        }
    }
    daily
}

impl App {
    /// The user as the core needs it; `None` without a VLESS credential.
    pub fn core_user(&self, u: &User) -> Option<CoreUser> {
        let s = u.state();
        let uuid = s.credentials.iter().find(|c| c.protocol == Protocol::Vless)?.secret.clone();
        Some(CoreUser {
            key: u.id().0.to_string(),
            uuid,
            flow: self.settings.vless_flow.clone(),
            max_ips: s.ip_limit.and_then(|n| u32::try_from(n).ok()),
            trojan: s.credentials.iter().find(|c| c.protocol == Protocol::Trojan).map(|c| c.secret.clone()),
            ss: s.credentials.iter().find(|c| c.protocol == Protocol::Shadowsocks).map(|c| c.secret.clone()),
            vmess: s.credentials.iter().find(|c| c.protocol == Protocol::Vmess).map(|c| c.secret.clone()),
        })
    }

    /// Enabled inbounds with their ids.
    async fn enabled_inbounds(&self) -> anyhow::Result<Vec<(InboundId, InboundSpec)>> {
        Ok(self.inbounds.list().await?.into_iter().filter(|i| i.spec().enabled).map(|i| (i.id(), i.spec().clone())).collect())
    }

    /// The inbounds of the panel's own core: every enabled one, or none when it runs no core.
    async fn local_inbounds(&self) -> anyhow::Result<Vec<InboundSpec>> {
        if !self.settings.local_core {
            return Ok(Vec::new());
        }
        Ok(self.enabled_inbounds().await?.into_iter().map(|(_, s)| s).collect())
    }

    /// The enabled inbounds into every core; a failure only raises the alarm or marks the
    /// node (the full sync tries again).
    pub(crate) async fn push_inbounds(&self) {
        let r = async { self.core.set_inbounds(&self.local_inbounds().await?).await }.await;
        let _ = self.core_result(r).await;
        if let Ok(nodes) = self.live_nodes().await {
            for (node, core) in nodes {
                let r = async { core.set_inbounds(&node_inbounds(&node, &self.enabled_inbounds().await?)).await }.await;
                self.node_result(&node, r).await;
            }
        }
    }

    async fn core_result(&self, r: anyhow::Result<()>) -> AppResult<()> {
        match r {
            Ok(()) => {
                self.alerts.clear("core", "The core follows the panel again").await;
                Ok(())
            }
            Err(e) => {
                self.alerts.raise("core", &format!("The core does not follow the panel: {e:#}")).await;
                Err(e.into())
            }
        }
    }

    /// Every user the cores let in.
    async fn core_users(&self) -> anyhow::Result<Vec<CoreUser>> {
        Ok(self.users.connectable().await?.iter().filter_map(|u| self.core_user(u)).collect())
    }

    /// The whole desired state into the panel's core and every node that answers.
    pub async fn sync_core(&self) -> AppResult<()> {
        let r = async {
            self.core.set_inbounds(&self.local_inbounds().await?).await?;
            self.core.set_users(&self.core_users().await?).await
        }
        .await;
        let local = self.core_result(r).await;
        if let Ok(nodes) = self.live_nodes().await {
            for (node, core) in nodes {
                self.sync_node(&node, core.as_ref()).await;
            }
        }
        local
    }

    /// The whole desired state into one node; true when it took it.
    pub(crate) async fn sync_node(&self, node: &Node, core: &dyn Core) -> bool {
        let r = async {
            core.set_inbounds(&node_inbounds(node, &self.enabled_inbounds().await?)).await?;
            core.set_users(&self.core_users().await?).await
        }
        .await;
        let ok = r.is_ok();
        self.node_result(node, r).await;
        if ok {
            self.fleet.synced(node.id());
        }
        ok
    }

    /// Follows the outbox: each user with new events goes into the core when it may connect
    /// and out of it otherwise. The cursor moves only after the core took every change.
    /// Returns how many users were synced.
    pub async fn pump_core(&self) -> AppResult<usize> {
        let items = self.outbox.pending(CORE, 500).await?;
        let Some(last) = items.last().map(|i| i.id) else { return Ok(0) };
        // Reminders change nothing the core sees.
        let mut users: Vec<UserId> = items.iter().filter(|i| i.kind != "user.reminded").filter_map(|i| i.user).collect();
        users.sort();
        users.dedup();
        let inbounds_changed = items.iter().any(|i| i.kind.starts_with("network.inbound") || i.kind.starts_with("network.node"));
        // What each touched user is now: `Some` goes in, `None` goes out.
        let mut wanted: Vec<(String, Option<CoreUser>)> = Vec::with_capacity(users.len());
        for id in &users {
            let cu = self.users.get(*id).await?.filter(|u| u.may_connect()).and_then(|u| self.core_user(&u));
            wanted.push((id.0.to_string(), cu));
        }
        let r = async {
            if inbounds_changed {
                self.core.set_inbounds(&self.local_inbounds().await?).await?;
            }
            apply_users(self.core.as_ref(), &wanted).await
        }
        .await;
        self.core_result(r).await?;
        for (node, core) in self.live_nodes().await? {
            if inbounds_changed || self.fleet.is_dirty(node.id()) {
                // A node that missed something gets everything (and inbound changes with it).
                self.sync_node(&node, core.as_ref()).await;
            } else {
                let r = apply_users(core.as_ref(), &wanted).await;
                self.node_result(&node, r).await;
            }
        }
        self.outbox.ack(CORE, last).await?;
        Ok(users.len())
    }

    /// Counts the traffic the core reports (and keeps it by day) and marks online users; an
    /// on_hold user starts at its first connection; usage reminders go out. Limits reached
    /// here end connections through the outbox.
    pub async fn collect_usage(&self) -> AppResult<()> {
        let now = self.now();
        let rules = self.panel_settings().await?.reminder_rules();
        // id → (up, down, online), traffic as it counts (node coefficients applied)
        let mut touched: BTreeMap<i64, (u64, u64, bool)> = BTreeMap::new();
        let r = async { Ok::<_, anyhow::Error>((self.core.take_traffic().await?, self.core.online().await?)) }.await;
        match r {
            Ok((traffic, online)) => {
                let daily = merge(&mut touched, traffic.items, &online, |b| b);
                if !daily.is_empty() {
                    self.usage.add(LOCAL_NODE, day_of(now), &daily).await?;
                }
            }
            Err(e) => {
                let _ = self.core_result(Err(e)).await;
            }
        }
        for (node, core) in self.live_nodes().await? {
            let r = async { Ok::<_, anyhow::Error>((core.take_traffic().await?, core.online().await?)) }.await;
            match r {
                Ok((traffic, online)) => {
                    // Taken is taken: the mark moves before the counting, so a crash between the
                    // two loses a batch rather than counting it twice.
                    if traffic.seq > 0 {
                        self.nodes.set_last_seq(node.id(), traffic.seq).await?;
                    }
                    let spec = node.spec().clone();
                    let daily = merge(&mut touched, traffic.items, &online, |b| spec.counted(b));
                    if !daily.is_empty() {
                        self.usage.add(node.id().0, day_of(now), &daily).await?;
                    }
                }
                Err(e) => self.node_result(&node, Err(e)).await,
            }
        }
        for (id, (up, down, is_online)) in touched {
            let Some(mut u) = self.users.get(UserId(id)).await? else { continue };
            let bytes = up.saturating_add(down);
            if bytes > 0 {
                u.record_usage(Bytes::new(i64::try_from(bytes).unwrap_or(i64::MAX))?, now);
                u.remind(&rules, now);
            }
            if is_online {
                u.mark_online(now);
                u.start_on_hold(now);
            }
            let events = system_envelopes(now, subs(u.take_events()));
            self.users.save(&u, &events).await?;
        }
        Ok(())
    }

    /// Reminds users whose time runs out soon (usage reminders come with the traffic).
    /// Returns how many users changed.
    pub async fn remind_expiring(&self) -> AppResult<usize> {
        let now = self.now();
        let rules = self.panel_settings().await?.reminder_rules();
        let Some(longest) = rules.days_left.iter().max() else { return Ok(0) };
        let mut changed = 0;
        for id in self.users.expiring(now, now.plus_days(*longest)).await? {
            let Some(mut u) = self.users.get(id).await? else { continue };
            u.remind(&rules, now);
            let events = u.take_events();
            if !events.is_empty() {
                self.users.save(&u, &system_envelopes(now, subs(events))).await?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Time running out: expiry, on_hold starting by itself, the next queued plan, scheduled
    /// traffic resets and auto-delete. Returns how many users changed.
    pub async fn enforce_time(&self) -> AppResult<usize> {
        let now = self.now();
        let mut changed = 0;
        for id in self.users.due(now).await? {
            let Some(mut u) = self.users.get(id).await? else { continue };
            let mut did = u.check_time(now);
            if let Some(next) = u.next_plan_due().map(|q| q.plan)
                && let Some(plan) = self.plans.get(next).await?
            {
                u.start_next_plan(&plan_terms(&plan), now)?;
                did = true;
            }
            did |= u.reset_on_schedule(now);
            if u.delete_due(now) {
                u.mark_deleted();
                let events = system_envelopes(now, subs(u.take_events()));
                self.users.delete(id, &events).await?;
                changed += 1;
                continue;
            }
            if did {
                let events = system_envelopes(now, subs(u.take_events()));
                self.users.save(&u, &events).await?;
                changed += 1;
            }
        }
        Ok(changed)
    }
}
