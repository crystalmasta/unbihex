//! Inbounds on SQLite: the security settings spread over nullable columns, lists as JSON text.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::InboundRepo;
use panel_kernel::{InboundId, UnixTime};
use panel_network::{Inbound, InboundSpec, InboundState, Reality, Security, Tls};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteInbounds(pub SqlitePool);

/// Every column of `inbounds`, in [`Row`]'s order.
const COLUMNS: &str = "id, tag, listen, port, security, reality_dest, reality_server_names, reality_private_key, reality_public_key, reality_short_ids, tls_certificate_file, tls_key_file, enabled, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    tag: String,
    listen: String,
    port: i64,
    security: String,
    reality_dest: Option<String>,
    reality_server_names: Option<String>,
    reality_private_key: Option<String>,
    reality_public_key: Option<String>,
    reality_short_ids: Option<String>,
    tls_certificate_file: Option<String>,
    tls_key_file: Option<String>,
    enabled: bool,
    created_at: i64,
    updated_at: i64,
}

/// Row → `Inbound::restore(InboundState { id: InboundId(..), spec: InboundSpec { .. }, .. })`.
/// `port` through `u16::try_from(r.port).context("stored port")?`. `security`:
/// `"reality"` → `Security::Reality(Reality { dest, server_names, private_key, public_key, short_ids })`
/// with each `Option` column `.context("stored reality ...")?` and the two lists parsed with
/// `serde_json::from_str::<Vec<String>>(&text)?`; `"tls"` → `Security::Tls(Tls { certificate_file, key_file })`
/// the same way; anything else → `bail!("stored security {other}")`.
fn restore(r: Row) -> Result<Inbound> {
    todo!()
}

/// The ten security columns of a spec, in `COLUMNS` order from `reality_dest` to `tls_key_file`
/// … plus nothing else: `(security, dest, server_names, private_key, public_key, short_ids,
/// certificate_file, key_file)`. REALITY fills its five (`server_names` and `short_ids` as
/// `serde_json::to_string(&list)?`) and leaves the TLS two `None`; TLS the other way round.
type SecurityColumns = (&'static str, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);

fn security_columns(s: &Security) -> Result<SecurityColumns> {
    todo!()
}

#[async_trait]
impl InboundRepo for SqliteInbounds {
    async fn next_id(&self) -> Result<InboundId> {
        Ok(InboundId(next_id(&self.0, "inbounds").await?))
    }

    /// `SELECT {COLUMNS} FROM inbounds WHERE id = ?`, `fetch_optional`, then
    /// `row.map(restore).transpose()`.
    async fn get(&self, id: InboundId) -> Result<Option<Inbound>> {
        todo!()
    }

    /// `... WHERE tag = ?`.
    async fn by_tag(&self, tag: &str) -> Result<Option<Inbound>> {
        todo!()
    }

    /// `... ORDER BY id`, every row through `restore` (`.collect::<Result<Vec<_>>>()`).
    async fn list(&self) -> Result<Vec<Inbound>> {
        todo!()
    }

    /// In one transaction (`let mut tx = self.0.begin().await?;`):
    /// `INSERT INTO inbounds ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET`
    /// every column but `id` and `created_at` `= excluded.<column>`; binds from `inbound.state()`:
    /// `s.id.0`, `&s.spec.tag`, `&s.spec.listen`, `i64::from(s.spec.port)`, then the eight values of
    /// `security_columns(&s.spec.security)?` in order, `s.spec.enabled`, `s.created_at.secs()`,
    /// `s.updated_at.secs()`; `.execute(&mut *tx)`; then `write_events(&mut tx, events).await?; tx.commit().await?;`.
    async fn save(&self, inbound: &Inbound, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `DELETE FROM inbounds WHERE id = ?` (hosts go by cascade) and `write_events` in one transaction.
    async fn delete(&self, id: InboundId, events: &[Envelope]) -> Result<()> {
        todo!()
    }
}
