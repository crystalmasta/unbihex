//! The database side of the metrics.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::{DbMetrics, MetricsRepo};
use sqlx::SqlitePool;

pub struct SqliteMetrics(pub SqlitePool);

/// `SELECT status, COUNT(*) FROM users GROUP BY status ORDER BY status` as `(String, i64)`.
async fn users_by_status(pool: &SqlitePool) -> Result<Vec<(String, i64)>> {
    Ok(sqlx::query_as::<_, (String, i64)>("SELECT status, COUNT(*) FROM users GROUP BY status ORDER BY status")
        .fetch_all(pool)
        .await?)
}

/// `SELECT COALESCE(SUM(used_traffic), 0), COALESCE(SUM(lifetime_traffic), 0) FROM users` as `(i64, i64)`.
async fn traffic(pool: &SqlitePool) -> Result<(i64, i64)> {
    Ok(sqlx::query_as::<_, (i64, i64)>("SELECT COALESCE(SUM(used_traffic), 0), COALESCE(SUM(lifetime_traffic), 0) FROM users")
        .fetch_one(pool)
        .await?)
}

/// `SELECT COUNT(*) FILTER (WHERE done_at IS NULL), COUNT(*) FILTER (WHERE done_at IS NOT NULL AND ok = 0) FROM deliveries` as `(i64, i64)`.
async fn deliveries(pool: &SqlitePool) -> Result<(i64, i64)> {
    Ok(sqlx::query_as::<_, (i64, i64)>("SELECT COUNT(*) FILTER (WHERE done_at IS NULL), COUNT(*) FILTER (WHERE done_at IS NOT NULL AND ok = 0) FROM deliveries")
        .fetch_one(pool)
        .await?)
}

/// `SELECT COUNT(*) FROM outbox WHERE id > COALESCE((SELECT last_id FROM outbox_cursors WHERE consumer = 'core'), 0)` as `i64` with `query_scalar`.
async fn outbox_lag(pool: &SqlitePool) -> Result<i64> {
    Ok(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM outbox WHERE id > COALESCE((SELECT last_id FROM outbox_cursors WHERE consumer = 'core'), 0)")
        .fetch_one(pool)
        .await?)
}

/// `SELECT COUNT(*) FILTER (WHERE enabled = 1), COUNT(*) FILTER (WHERE enabled = 1 AND health_connected = 1) FROM nodes` as `(i64, i64)`.
async fn nodes(pool: &SqlitePool) -> Result<(i64, i64)> {
    Ok(sqlx::query_as::<_, (i64, i64)>("SELECT COUNT(*) FILTER (WHERE enabled = 1), COUNT(*) FILTER (WHERE enabled = 1 AND health_connected = 1) FROM nodes")
        .fetch_one(pool)
        .await?)
}

#[async_trait]
impl MetricsRepo for SqliteMetrics {
    async fn snapshot(&self) -> Result<DbMetrics> {
        let (used_traffic, lifetime_traffic) = traffic(&self.0).await?;
        let (deliveries_pending, deliveries_failed) = deliveries(&self.0).await?;
        let (nodes_enabled, nodes_connected) = nodes(&self.0).await?;
        let users_by_status = users_by_status(&self.0).await?;
        let outbox_lag = outbox_lag(&self.0).await?;
        Ok(DbMetrics {
            users_by_status,
            used_traffic,
            lifetime_traffic,
            deliveries_pending,
            deliveries_failed,
            outbox_lag,
            nodes_enabled,
            nodes_connected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_empty_panel_has_zeros() {
        let m = SqliteMetrics(crate::memory().await.unwrap()).snapshot().await.unwrap();
        assert_eq!(m, DbMetrics::default());
    }
}
