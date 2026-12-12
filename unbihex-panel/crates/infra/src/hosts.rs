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
    let id = HostId(r.id);
    let inbound_id = InboundId(r.inbound_id);
    let remark = r.remark;
    let address = r.address;
    let port = r.port.map(u16::try_from).transpose().context("stored port")?;
    let sni = r.sni;
    let fingerprint = r.fingerprint;
    let enabled = r.enabled;
    let created_at = UnixTime(r.created_at);
    let updated_at = UnixTime(r.updated_at);
    Ok(Host::restore(HostState { id, spec: HostSpec { inbound: inbound_id, remark, address, port, sni, fingerprint, enabled }, created_at, updated_at }))
}

#[async_trait]
impl HostRepo for SqliteHosts {
    async fn next_id(&self) -> Result<HostId> {
        Ok(HostId(next_id(&self.0, "hosts").await?))
    }

    /// `SELECT {COLUMNS} FROM hosts WHERE id = ?`, then `row.map(restore).transpose()`.
    async fn get(&self, id: HostId) -> Result<Option<Host>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM hosts WHERE id = ?")).bind(id.0).fetch_optional(&self.0).await?;
        row.map(restore).transpose()
    }

    /// `WHERE (?1 IS NULL OR inbound_id = ?1) ORDER BY id` binding `inbound.map(|i| i.0)`.
    async fn list(&self, inbound: Option<InboundId>) -> Result<Vec<Host>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM hosts WHERE (?1 IS NULL OR inbound_id = ?1) ORDER BY id"))
            .bind(inbound.map(|i| i.0))
            .fetch_all(&self.0)
            .await?;
        rows.into_iter().map(restore).collect()
    }

    /// In one transaction: `INSERT INTO hosts ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id)
    /// DO UPDATE SET` every column but `id` and `created_at` `= excluded.<column>`; binds from
    /// `host.state()` (`s.spec.inbound.0`, `s.spec.port.map(i64::from)`, times `.secs()`), then
    /// `write_events`, `commit`.
    async fn save(&self, host: &Host, events: &[Envelope]) -> Result<()> {
        let s = host.state();
        let mut tx = self.0.begin().await?;
        sqlx::query(&format!(
            "INSERT INTO hosts ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             inbound_id = excluded.inbound_id, remark = excluded.remark, address = excluded.address, port = excluded.port, \
             sni = excluded.sni, fingerprint = excluded.fingerprint, enabled = excluded.enabled, updated_at = excluded.updated_at"
        ))
        .bind(s.id.0)
        .bind(s.spec.inbound.0)
        .bind(&s.spec.remark)
        .bind(&s.spec.address)
        .bind(s.spec.port.map(i64::from))
        .bind(&s.spec.sni)
        .bind(&s.spec.fingerprint)
        .bind(s.spec.enabled)
        .bind(s.created_at.secs())
        .bind(s.updated_at.secs())
        .execute(&mut *tx)
        .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `DELETE FROM hosts WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: HostId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM hosts WHERE id = ?").bind(id.0).execute(&mut *tx).await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }
}
