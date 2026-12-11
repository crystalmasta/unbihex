//! Inbounds on SQLite: the security settings spread over nullable columns, lists as JSON text.

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::InboundRepo;
use panel_kernel::{InboundId, UnixTime};
use panel_network::{InboundProtocol, Inbound, InboundSpec, InboundState, Reality, Security, Shadowsocks, Tls};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteInbounds(pub SqlitePool);

/// Every column of `inbounds`, in [`Row`]'s order.
const COLUMNS: &str = "id, tag, listen, port, security, reality_dest, reality_server_names, reality_private_key, reality_public_key, reality_short_ids, tls_certificate_file, tls_key_file, enabled, created_at, updated_at, protocol, ss_server_key";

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
    protocol: String,
    ss_server_key: Option<String>,
}

/// Row → `Inbound::restore(InboundState { id: InboundId(..), spec: InboundSpec { .. }, .. })`.
/// `port` through `u16::try_from(r.port).context("stored port")?`. `security`:
/// `"reality"` → `Security::Reality(Reality { dest, server_names, private_key, public_key, short_ids })`
/// with each `Option` column `.context("stored reality ...")?` and the two lists parsed with
/// `serde_json::from_str::<Vec<String>>(&text)?`; `"tls"` → `Security::Tls(Tls { certificate_file, key_file })`
/// the same way; anything else → `bail!("stored security {other}")`.
fn restore(r: Row) -> Result<Inbound> {
    let id = InboundId(r.id);
    let tag = r.tag;
    let listen = r.listen;
    let port = u16::try_from(r.port).context("stored port")?;
    let security = match r.security.as_str() {
        "reality" => Security::Reality(Reality {
            dest: r.reality_dest.context("stored reality dest")?,
            server_names: serde_json::from_str::<Vec<String>>(&r.reality_server_names.unwrap_or_default()).context("stored reality server names")?,
            private_key: r.reality_private_key.context("stored reality private key")?,
            public_key: r.reality_public_key.context("stored reality public key")?,
            short_ids: serde_json::from_str::<Vec<String>>(&r.reality_short_ids.unwrap_or_default()).context("stored reality short ids")?,
        }),
        "tls" => Security::Tls(Tls {
            certificate_file: r.tls_certificate_file.context("stored tls certificate file")?,
            key_file: r.tls_key_file.context("stored tls key file")?,
        }),
        "shadowsocks" => Security::Shadowsocks(Shadowsocks { server_key: r.ss_server_key.context("stored shadowsocks server key")? }),
        other => bail!("stored security {}", other),
    };
    let spec = InboundSpec {
        tag,
        protocol: InboundProtocol::parse(&r.protocol).context("stored protocol")?,
        listen,
        port,
        security,
        enabled: r.enabled,
    };
    let created_at = UnixTime(r.created_at);
    let updated_at = UnixTime(r.updated_at);
    Ok(Inbound::restore(InboundState { id, spec, created_at, updated_at }))
}

/// The ten security columns of a spec, in `COLUMNS` order from `reality_dest` to `tls_key_file`
/// … plus nothing else: `(security, dest, server_names, private_key, public_key, short_ids,
/// certificate_file, key_file)`. REALITY fills its five (`server_names` and `short_ids` as
/// `serde_json::to_string(&list)?`) and leaves the TLS two `None`; TLS the other way round.
type SecurityColumns = (&'static str, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);

fn security_columns(s: &Security) -> Result<SecurityColumns> {
    match s {
        Security::Reality(r) => Ok((
            "reality",
            Some(r.dest.clone()),
            Some(serde_json::to_string(&r.server_names)?),
            Some(r.private_key.clone()),
            Some(r.public_key.clone()),
            Some(serde_json::to_string(&r.short_ids)?),
            None,
            None,
            None,
        )),
        Security::Tls(t) => Ok((
            "tls",
            None,
            None,
            None,
            None,
            None,
            Some(t.certificate_file.clone()),
            Some(t.key_file.clone()),
            None,
        )),
        Security::Shadowsocks(s) => Ok(("shadowsocks", None, None, None, None, None, None, None, Some(s.server_key.clone()))),
    }
}

#[async_trait]
impl InboundRepo for SqliteInbounds {
    async fn next_id(&self) -> Result<InboundId> {
        Ok(InboundId(next_id(&self.0, "inbounds").await?))
    }

    /// `SELECT {COLUMNS} FROM inbounds WHERE id = ?`, `fetch_optional`, then
    /// `row.map(restore).transpose()`.
    async fn get(&self, id: InboundId) -> Result<Option<Inbound>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM inbounds WHERE id = ?")).bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        row.map(restore).transpose()
    }

    /// `... WHERE tag = ?`.
    async fn by_tag(&self, tag: &str) -> Result<Option<Inbound>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM inbounds WHERE tag = ?")).bind(tag)
            .fetch_optional(&self.0)
            .await?;
        row.map(restore).transpose()
    }

    /// `... ORDER BY id`, every row through `restore` (`.collect::<Result<Vec<_>>>()`).
    async fn list(&self) -> Result<Vec<Inbound>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM inbounds ORDER BY id"))
            .fetch_all(&self.0)
            .await?;
        rows.into_iter().map(restore).collect()
    }

    /// In one transaction (`let mut tx = self.0.begin().await?;`):
    /// `INSERT INTO inbounds ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET`
    /// every column but `id` and `created_at` `= excluded.<column>`; binds from `inbound.state()`:
    /// `s.id.0`, `&s.spec.tag`, `&s.spec.listen`, `i64::from(s.spec.port)`, then the eight values of
    /// `security_columns(&s.spec.security)?` in order, `s.spec.enabled`, `s.created_at.secs()`,
    /// `s.updated_at.secs()`; `.execute(&mut *tx)`; then `write_events(&mut tx, events).await?; tx.commit().await?;`.
    async fn save(&self, inbound: &Inbound, events: &[Envelope]) -> Result<()> {
        let s = inbound.state();
        let (security, dest, names, private_key, public_key, short_ids, cert, key, ss_key) = security_columns(&s.spec.security)?;
        let mut tx = self.0.begin().await?;
        sqlx::query(&format!(
            "INSERT INTO inbounds ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             tag = excluded.tag, listen = excluded.listen, port = excluded.port, security = excluded.security, \
             reality_dest = excluded.reality_dest, reality_server_names = excluded.reality_server_names, \
             reality_private_key = excluded.reality_private_key, reality_public_key = excluded.reality_public_key, \
             reality_short_ids = excluded.reality_short_ids, tls_certificate_file = excluded.tls_certificate_file, \
             tls_key_file = excluded.tls_key_file, enabled = excluded.enabled, updated_at = excluded.updated_at, protocol = excluded.protocol, ss_server_key = excluded.ss_server_key"
        ))
        .bind(s.id.0)
        .bind(&s.spec.tag)
        .bind(&s.spec.listen)
        .bind(i64::from(s.spec.port))
        .bind(security)
        .bind(dest)
        .bind(names)
        .bind(private_key)
        .bind(public_key)
        .bind(short_ids)
        .bind(cert)
        .bind(key)
        .bind(s.spec.enabled)
        .bind(s.created_at.secs())
        .bind(s.updated_at.secs())
        .bind(s.spec.protocol.as_str())
        .bind(ss_key)
        .execute(&mut *tx)
        .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `DELETE FROM inbounds WHERE id = ?` (hosts go by cascade) and `write_events` in one transaction.
    async fn delete(&self, id: InboundId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM inbounds WHERE id = ?").bind(id.0).execute(&mut *tx).await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }
}
