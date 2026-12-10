//! Keeping the core in the desired state, and taking in what it reports: traffic, who is
//! online, time running out. The database is the source of truth; the core follows it.
//!
//! - Every use case that changes a user writes events to the outbox; [`App::pump_core`]
//!   follows the outbox and puts each touched user into the core or takes it out.
//! - [`App::sync_core`] pushes the whole desired state (at start and now and then), so a lost
//!   step heals by itself; unchanged users keep their connections.
//! - A failing core raises the `core` alarm once and clears it once it follows again.

use std::collections::BTreeMap;

use panel_kernel::{Bytes, UserId};
use panel_network::InboundSpec;
use panel_subscribers::{Protocol, User, UserEvent};

use crate::catalog::plan_terms;
use crate::events::DomainEvent;
use crate::ports::CoreUser;
use crate::{App, AppResult, system_envelopes};

/// The outbox consumer of the core sync.
const CORE: &str = "core";

fn subs(events: Vec<UserEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Subscribers)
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
        })
    }

    async fn enabled_inbounds(&self) -> anyhow::Result<Vec<InboundSpec>> {
        Ok(self.inbounds.list().await?.into_iter().filter(|i| i.spec().enabled).map(|i| i.spec().clone()).collect())
    }

    /// The enabled inbounds into the core; a failure only raises the alarm (the full sync
    /// tries again).
    pub(crate) async fn push_inbounds(&self) {
        let r = async { self.core.set_inbounds(&self.enabled_inbounds().await?).await }.await;
        let _ = self.core_result(r).await;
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

    /// The whole desired state into the core.
    pub async fn sync_core(&self) -> AppResult<()> {
        let r = async {
            self.core.set_inbounds(&self.enabled_inbounds().await?).await?;
            let users = self.users.connectable().await?;
            let specs: Vec<CoreUser> = users.iter().filter_map(|u| self.core_user(u)).collect();
            self.core.set_users(&specs).await
        }
        .await;
        self.core_result(r).await
    }

    /// Follows the outbox: each user with new events goes into the core when it may connect
    /// and out of it otherwise. The cursor moves only after the core took every change.
    /// Returns how many users were synced.
    pub async fn pump_core(&self) -> AppResult<usize> {
        let items = self.outbox.pending(CORE, 500).await?;
        let Some(last) = items.last().map(|i| i.id) else { return Ok(0) };
        let mut users: Vec<UserId> = items.iter().filter_map(|i| i.user).collect();
        users.sort();
        users.dedup();
        let inbounds_changed = items.iter().any(|i| i.kind.starts_with("network.inbound"));
        let r = async {
            if inbounds_changed {
                self.core.set_inbounds(&self.enabled_inbounds().await?).await?;
            }
            for id in &users {
                let key = id.0.to_string();
                match self.users.get(*id).await?.filter(|u| u.may_connect()).and_then(|u| self.core_user(&u)) {
                    Some(cu) => self.core.upsert_user(&cu).await?,
                    None => self.core.remove_user(&key).await?,
                }
            }
            anyhow::Ok(())
        }
        .await;
        self.core_result(r).await?;
        self.outbox.ack(CORE, last).await?;
        Ok(users.len())
    }

    /// Counts the traffic the core reports and marks online users; an on_hold user starts at
    /// its first connection. Limits reached here end connections through the outbox.
    pub async fn collect_usage(&self) -> AppResult<()> {
        let now = self.now();
        let r = async { Ok::<_, anyhow::Error>((self.core.take_traffic().await?, self.core.online().await?)) }.await;
        let (traffic, online) = match r {
            Ok(x) => x,
            Err(e) => return self.core_result(Err(e)).await,
        };
        // id → (bytes, online)
        let mut touched: BTreeMap<i64, (u64, bool)> = BTreeMap::new();
        for (key, up, down) in traffic.items {
            if let Ok(id) = key.parse::<i64>() {
                touched.entry(id).or_default().0 += up.saturating_add(down);
            }
        }
        for o in online {
            if let Ok(id) = o.key.parse::<i64>() {
                touched.entry(id).or_default().1 = true;
            }
        }
        for (id, (bytes, is_online)) in touched {
            let Some(mut u) = self.users.get(UserId(id)).await? else { continue };
            if bytes > 0 {
                u.record_usage(Bytes::new(i64::try_from(bytes).unwrap_or(i64::MAX))?, now);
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

    /// Time running out: expiry, on_hold starting by itself, the next queued plan. Returns
    /// how many users changed.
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
            if did {
                let events = system_envelopes(now, subs(u.take_events()));
                self.users.save(&u, &events).await?;
                changed += 1;
            }
        }
        Ok(changed)
    }
}
