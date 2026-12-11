use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::{CoreInfo, NodeHealth, NodeRepo};
use panel_kernel::{InboundId, NodeId, UnixTime};
use panel_network::{Node, NodeSpec, NodeState};
use serde_json::{Value, json};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqliteNodes(pub SqlitePool);

/// The columns of the aggregate, in [`Row`]'s order.
const COLUMNS: &str = "id, name, address, api_port, cert_sha256, usage_permille, inbounds, enabled, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    name: String,
    address: String,
    api_port: i64,
    cert_sha256: String,
    usage_permille: i64,
    /// JSON list of inbound ids.
    inbounds: String,
    enabled: bool,
    created_at: i64,
    updated_at: i64,
}

#[derive(sqlx::FromRow)]
struct HealthRow {
    health_connected: Option<bool>,
    health_error: Option<String>,
    health_checked_at: Option<i64>,
    health_seen_at: Option<i64>,
    health_info: Option<String>,
}

fn to_node(r: Row) -> Result<Node> {
    let inbounds: Vec<i64> = serde_json::from_str(&r.inbounds).context("stored node inbounds")?;
    let spec = NodeSpec {
        name: r.name,
        address: r.address,
        api_port: u16::try_from(r.api_port).context("stored node port")?,
        cert_sha256: r.cert_sha256,
        usage_permille: r.usage_permille,
        inbounds: inbounds.into_iter().map(InboundId).collect(),
        enabled: r.enabled,
    };
    Ok(Node::restore(NodeState { id: NodeId(r.id), spec, created_at: UnixTime(r.created_at), updated_at: UnixTime(r.updated_at) }))
}

/// The inbound ids as stored.
fn inbounds_json(spec: &NodeSpec) -> String {
    json!(spec.inbounds.iter().map(|i| i.0).collect::<Vec<_>>()).to_string()
}

fn info_json(i: &CoreInfo) -> String {
    json!({
        "version": i.version, "uptime_secs": i.uptime_secs, "cpu_percent": i.cpu_percent,
        "mem_used": i.mem_used, "mem_total": i.mem_total, "net_rx": i.net_rx, "net_tx": i.net_tx,
    })
    .to_string()
}

fn info_from(s: &str) -> Option<CoreInfo> {
    let v: Value = serde_json::from_str(s).ok()?;
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    Some(CoreInfo {
        version: v["version"].as_str().unwrap_or_default().to_owned(),
        uptime_secs: n("uptime_secs"),
        cpu_percent: v["cpu_percent"].as_f64().unwrap_or(0.0) as f32,
        mem_used: n("mem_used"),
        mem_total: n("mem_total"),
        net_rx: n("net_rx"),
        net_tx: n("net_tx"),
    })
}

/// `None` when the node was never checked (`health_checked_at` is NULL).
fn to_health(h: HealthRow) -> Option<NodeHealth> {
    Some(NodeHealth {
        connected: h.health_connected.unwrap_or(false),
        error: h.health_error,
        checked_at: UnixTime(h.health_checked_at?),
        seen_at: h.health_seen_at.map(UnixTime),
        info: h.health_info.as_deref().and_then(info_from),
    })
}

#[async_trait]
impl NodeRepo for SqliteNodes {
    async fn next_id(&self) -> Result<NodeId> {
        Ok(NodeId(next_id(&self.0, "nodes").await?))
    }

    /// `SELECT {COLUMNS} FROM nodes WHERE id = ?` → `to_node`.
    async fn get(&self, id: NodeId) -> Result<Option<Node>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM nodes WHERE id = ?"))
            .bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        row.map(to_node).transpose()
    }

    /// `SELECT {COLUMNS} FROM nodes ORDER BY id`, each through `to_node`.
    async fn list(&self) -> Result<Vec<Node>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM nodes ORDER BY id"))
            .fetch_all(&self.0)
            .await?;
        rows.into_iter().map(to_node).collect()
    }

    /// In one transaction: `INSERT INTO nodes ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET
    /// name = excluded.name, address = excluded.address, api_port = excluded.api_port, cert_sha256 = excluded.cert_sha256,
    /// usage_permille = excluded.usage_permille, inbounds = excluded.inbounds, enabled = excluded.enabled, updated_at = excluded.updated_at`
    /// (binds from `node.state()`: `s.id.0`, `s.spec.name`, `s.spec.address`, `i64::from(s.spec.api_port)`, `s.spec.cert_sha256`,
    /// `s.spec.usage_permille`, `inbounds_json(&s.spec)`, `s.spec.enabled`, `s.created_at.secs()`, `s.updated_at.secs()`),
    /// then `write_events(&mut tx, events)`, then commit.
    async fn save(&self, node: &Node, events: &[Envelope]) -> Result<()> {
        let s = node.state();
        let mut tx = self.0.begin().await?;
        sqlx::query(
            "INSERT INTO nodes (id, name, address, api_port, cert_sha256, usage_permille, inbounds, enabled, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
             name = excluded.name, address = excluded.address, api_port = excluded.api_port, cert_sha256 = excluded.cert_sha256,
             usage_permille = excluded.usage_permille, inbounds = excluded.inbounds, enabled = excluded.enabled, updated_at = excluded.updated_at"
        )
        .bind(s.id.0)
        .bind(&s.spec.name)
        .bind(&s.spec.address)
        .bind(i64::from(s.spec.api_port))
        .bind(&s.spec.cert_sha256)
        .bind(s.spec.usage_permille)
        .bind(inbounds_json(&s.spec))
        .bind(s.spec.enabled)
        .bind(s.created_at.secs())
        .bind(s.updated_at.secs())
        .execute(&mut *tx)
        .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// In one transaction: `DELETE FROM nodes WHERE id = ?`, `write_events`, commit.
    async fn delete(&self, id: NodeId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM nodes WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `SELECT last_seq FROM nodes WHERE id = ?` with `query_scalar::<_, i64>` and `fetch_optional`; 0 when missing;
    /// `u64::try_from(v).unwrap_or(0)`.
    async fn last_seq(&self, id: NodeId) -> Result<u64> {
        let v = sqlx::query_scalar::<_, i64>("SELECT last_seq FROM nodes WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        Ok(v.map_or(0, |v| u64::try_from(v).unwrap_or(u64::MAX)))
    }

    /// `UPDATE nodes SET last_seq = ? WHERE id = ?`, binding `i64::try_from(seq).unwrap_or(i64::MAX)`.
    async fn set_last_seq(&self, id: NodeId, seq: u64) -> Result<()> {
        sqlx::query("UPDATE nodes SET last_seq = ? WHERE id = ?")
            .bind(i64::try_from(seq).unwrap_or(i64::MAX))
            .bind(id.0)
            .execute(&self.0)
            .await?;
        Ok(())
    }

    /// `SELECT health_connected, health_error, health_checked_at, health_seen_at, health_info FROM nodes WHERE id = ?`
    /// as `HealthRow` with `fetch_optional`; `Ok(row.and_then(to_health))`.
    async fn health(&self, id: NodeId) -> Result<Option<NodeHealth>> {
        let row = sqlx::query_as::<_, HealthRow>("SELECT health_connected, health_error, health_checked_at, health_seen_at, health_info FROM nodes WHERE id = ?")
            .bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        Ok(row.and_then(to_health))
    }

    /// `UPDATE nodes SET health_connected = ?, health_error = ?, health_checked_at = ?, health_seen_at = ?, health_info = ? WHERE id = ?`
    /// binding `h.connected`, `h.error.as_deref()`, `h.checked_at.secs()`, `h.seen_at.map(|t| t.secs())`, `h.info.as_ref().map(info_json)`, `id.0`.
    async fn set_health(&self, id: NodeId, h: &NodeHealth) -> Result<()> {
        sqlx::query(
            "UPDATE nodes SET health_connected = ?, health_error = ?, health_checked_at = ?, health_seen_at = ?, health_info = ? WHERE id = ?"
        )
        .bind(h.connected)
        .bind(h.error.as_deref())
        .bind(h.checked_at.secs())
        .bind(h.seen_at.map(|t| t.secs()))
        .bind(h.info.as_ref().map(info_json))
        .bind(id.0)
        .execute(&self.0)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> NodeSpec {
        NodeSpec {
            name: "de-1".into(),
            address: "de1.example.com".into(),
            api_port: 62050,
            cert_sha256: "ab".repeat(32),
            usage_permille: 1500,
            inbounds: vec![InboundId(3)],
            enabled: true,
        }
    }

    #[tokio::test]
    async fn nodes_round_trip_with_marks_and_health() {
        let r = SqliteNodes(crate::memory().await.unwrap());
        let id = r.next_id().await.unwrap();
        let mut n = Node::create(id, spec(), UnixTime(5)).unwrap();
        r.save(&n, &[]).await.unwrap();
        n.replace(NodeSpec { usage_permille: 1000, inbounds: vec![], ..spec() }, UnixTime(6)).unwrap();
        r.save(&n, &[]).await.unwrap();
        let back = r.get(id).await.unwrap().unwrap();
        assert_eq!(back.state(), n.state());
        assert_eq!(r.list().await.unwrap().len(), 1);

        assert_eq!(r.last_seq(id).await.unwrap(), 0);
        r.set_last_seq(id, 1_765_000_000_123).await.unwrap();
        assert_eq!(r.last_seq(id).await.unwrap(), 1_765_000_000_123);

        assert_eq!(r.health(id).await.unwrap(), None);
        let info = CoreInfo { version: "0.1.0".into(), uptime_secs: 9, cpu_percent: 12.5, mem_used: 1, mem_total: 2, net_rx: 3, net_tx: 4 };
        let h = NodeHealth { connected: true, error: None, checked_at: UnixTime(7), seen_at: Some(UnixTime(7)), info: Some(info) };
        r.set_health(id, &h).await.unwrap();
        assert_eq!(r.health(id).await.unwrap(), Some(h));

        r.delete(id, &[]).await.unwrap();
        assert!(r.get(id).await.unwrap().is_none());
        assert_eq!(r.last_seq(id).await.unwrap(), 0);
    }
}
