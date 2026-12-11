//! Deliveries of notifications on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::notify::{Channel, Delivery, NewDelivery};
use panel_app::ports::DeliveryRepo;
use panel_kernel::UnixTime;
use sqlx::SqlitePool;

pub struct SqliteDeliveries(pub SqlitePool);

/// Every column of `deliveries`, in [`Row`]'s order.
const COLUMNS: &str = "id, outbox_id, channel, target, webhook_id, body, attempts, next_at, last_error, created_at, done_at, ok";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    outbox_id: i64,
    channel: String,
    target: String,
    webhook_id: Option<i64>,
    body: String,
    attempts: i64,
    next_at: i64,
    last_error: Option<String>,
    created_at: i64,
    done_at: Option<i64>,
    ok: bool,
}

fn to_delivery(r: Row) -> Result<Delivery> {
    Ok(Delivery {
        id: r.id,
        outbox_id: r.outbox_id,
        channel: Channel::parse(&r.channel).context("stored channel")?,
        target: r.target,
        webhook_id: r.webhook_id,
        body: r.body,
        attempts: r.attempts,
        next_at: UnixTime(r.next_at),
        last_error: r.last_error,
        created_at: UnixTime(r.created_at),
        done_at: r.done_at.map(UnixTime),
        ok: r.ok,
    })
}

#[async_trait]
impl DeliveryRepo for SqliteDeliveries {
    /// In one transaction (`let mut tx = self.0.begin().await?;`): for each item
    /// `INSERT INTO deliveries (outbox_id, channel, target, webhook_id, body, next_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
    /// binding `outbox_id`, `channel.as_str()`, `target`, `webhook_id`, `body`, `now.secs()`, `now.secs()`;
    /// then, when `ack` is `Some((consumer, up_to))`,
    /// `INSERT INTO outbox_cursors (consumer, last_id) VALUES (?, ?) ON CONFLICT(consumer) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)`;
    /// then `tx.commit().await?`.
    async fn enqueue(&self, items: &[NewDelivery], now: UnixTime, ack: Option<(&str, i64)>) -> Result<()> {
        let mut tx = self.0.begin().await?;
        for item in items {
            sqlx::query("INSERT INTO deliveries (outbox_id, channel, target, webhook_id, body, next_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(item.outbox_id)
                .bind(item.channel.as_str())
                .bind(&item.target)
                .bind(item.webhook_id)
                .bind(&item.body)
                .bind(now.secs())
                .bind(now.secs())
                .execute(&mut *tx)
                .await?;
        }
        if let Some((consumer, up_to)) = ack {
            sqlx::query("INSERT INTO outbox_cursors (consumer, last_id) VALUES (?, ?) ON CONFLICT(consumer) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)")
                .bind(consumer)
                .bind(up_to)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// `SELECT {COLUMNS} FROM deliveries WHERE done_at IS NULL AND next_at <= ? ORDER BY next_at, id LIMIT ?`.
    async fn due(&self, now: UnixTime, limit: i64) -> Result<Vec<Delivery>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM deliveries WHERE done_at IS NULL AND next_at <= ? ORDER BY next_at, id LIMIT ?"))
            .bind(now.secs())
            .bind(limit)
            .fetch_all(&self.0)
            .await?;
        rows.into_iter().map(to_delivery).collect()
    }

    /// `UPDATE deliveries SET attempts = attempts + 1, done_at = ?, ok = 1, last_error = NULL WHERE id = ?`.
    async fn sent(&self, id: i64, now: UnixTime) -> Result<()> {
        sqlx::query("UPDATE deliveries SET attempts = attempts + 1, done_at = ?, ok = 1, last_error = NULL WHERE id = ?")
            .bind(now.secs())
            .bind(id)
            .execute(&self.0)
            .await?;
        Ok(())
    }

    /// `Some(t)`: `UPDATE deliveries SET attempts = attempts + 1, last_error = ?, next_at = ? WHERE id = ?`;
    /// `None`: `UPDATE deliveries SET attempts = attempts + 1, last_error = ?, done_at = ?, ok = 0 WHERE id = ?`.
    async fn failed(&self, id: i64, error: &str, next_at: Option<UnixTime>, now: UnixTime) -> Result<()> {
        if let Some(next_at) = next_at {
            sqlx::query("UPDATE deliveries SET attempts = attempts + 1, last_error = ?, next_at = ? WHERE id = ?")
                .bind(error)
                .bind(next_at.secs())
                .bind(id)
                .execute(&self.0)
                .await?;
        } else {
            sqlx::query("UPDATE deliveries SET attempts = attempts + 1, last_error = ?, done_at = ?, ok = 0 WHERE id = ?")
                .bind(error)
                .bind(now.secs())
                .bind(id)
                .execute(&self.0)
                .await?;
        }
        Ok(())
    }

    /// `SELECT {COLUMNS} FROM deliveries ORDER BY id DESC LIMIT ? OFFSET ?` and `SELECT COUNT(*) FROM deliveries`.
    async fn list(&self, offset: i64, limit: i64) -> Result<(Vec<Delivery>, i64)> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM deliveries ORDER BY id DESC LIMIT ? OFFSET ?"))
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.0)
            .await?;
        let count = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM deliveries")
            .fetch_one(&self.0)
            .await?;
        Ok((rows.into_iter().map(to_delivery).collect::<Result<_>>()?, count))
    }

    /// `DELETE FROM deliveries WHERE done_at IS NOT NULL AND done_at < ?`; `rows_affected()`.
    async fn purge(&self, before: UnixTime) -> Result<u64> {
        let rows_affected = sqlx::query("DELETE FROM deliveries WHERE done_at IS NOT NULL AND done_at < ?")
            .bind(before.secs())
            .execute(&self.0)
            .await?
            .rows_affected();
        Ok(rows_affected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tg(outbox_id: i64, text: &str) -> NewDelivery {
        NewDelivery { outbox_id, channel: Channel::Telegram, target: "42".into(), webhook_id: None, body: text.into() }
    }

    #[tokio::test]
    async fn deliveries_wait_retry_and_finish() {
        let pool = crate::memory().await.unwrap();
        let r = SqliteDeliveries(pool.clone());
        r.enqueue(&[tg(7, "a"), tg(7, "b")], UnixTime(100), Some(("notify", 7))).await.unwrap();
        let cursor: i64 = sqlx::query_scalar("SELECT last_id FROM outbox_cursors WHERE consumer = 'notify'").fetch_one(&pool).await.unwrap();
        assert_eq!(cursor, 7);
        assert!(r.due(UnixTime(99), 10).await.unwrap().is_empty());
        let due = r.due(UnixTime(100), 10).await.unwrap();
        assert_eq!(due.iter().map(|d| d.body.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
        let (a, b) = (due[0].id, due[1].id);

        r.sent(a, UnixTime(101)).await.unwrap();
        r.failed(b, "boom", Some(UnixTime(160)), UnixTime(101)).await.unwrap();
        assert_eq!(r.due(UnixTime(159), 10).await.unwrap().len(), 0);
        let again = r.due(UnixTime(160), 10).await.unwrap();
        assert_eq!((again[0].attempts, again[0].last_error.as_deref()), (1, Some("boom")));
        r.failed(b, "gone", None, UnixTime(170)).await.unwrap();
        assert!(r.due(UnixTime(10_000), 10).await.unwrap().is_empty());

        let (all, total) = r.list(0, 10).await.unwrap();
        assert_eq!(total, 2);
        assert_eq!((all[0].id, all[0].ok, all[0].done_at, all[0].attempts), (b, false, Some(UnixTime(170)), 2));
        assert_eq!((all[1].id, all[1].ok, all[1].done_at), (a, true, Some(UnixTime(101))));
        assert_eq!(r.purge(UnixTime(170)).await.unwrap(), 1);
        assert_eq!(r.list(0, 10).await.unwrap().1, 1);
    }
}
