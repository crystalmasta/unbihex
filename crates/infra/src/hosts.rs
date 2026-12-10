//! Hosts on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::HostRepo;
use panel_kernel::{HostId, InboundId, UnixTime};
use panel_network::{Host, HostSpec, HostState};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteHosts(pub SqlitePool);

/// Every column of `hosts`, in [`Row`]'s order.
const COLUMNS: &str = "id, inbound_id, remark, address, port, sni, fingerprint, enabled, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    inbound_id: i64,
    remark: String,
    address: String,
    port: Option<i64>,
    sni: Option<String>,
    fingerprint: Option<String>,
    enabled: bool,
    created_at: i64,
    updated_at: i64,
}

/// Row → `Host::restore(HostState { id: HostId(..), spec: HostSpec { inbound: InboundId(..), .. }, .. })`;
/// `port: r.port.map(u16::try_from).transpose().context("stored port")?`.
fn restore(r: Row) -> Result<Host> {
    todo!()
}

#[async_trait]
impl HostRepo for SqliteHosts {
    async fn next_id(&self) -> Result<HostId> {
        Ok(HostId(next_id(&self.0, "hosts").await?))
    }

    /// `SELECT {COLUMNS} FROM hosts WHERE id = ?`, then `row.map(restore).transpose()`.
    async fn get(&self, id: HostId) -> Result<Option<Host>> {
        todo!()
    }

    /// `WHERE (?1 IS NULL OR inbound_id = ?1) ORDER BY id` binding `inbound.map(|i| i.0)`.
    async fn list(&self, inbound: Option<InboundId>) -> Result<Vec<Host>> {
        todo!()
    }

    /// In one transaction: `INSERT INTO hosts ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id)
    /// DO UPDATE SET` every column but `id` and `created_at` `= excluded.<column>`; binds from
    /// `host.state()` (`s.spec.inbound.0`, `s.spec.port.map(i64::from)`, times `.secs()`), then
    /// `write_events`, `commit`.
    async fn save(&self, host: &Host, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `DELETE FROM hosts WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: HostId, events: &[Envelope]) -> Result<()> {
        todo!()
    }
}
