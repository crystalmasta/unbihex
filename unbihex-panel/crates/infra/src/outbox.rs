//! The outbox as consumers read it, each with its own cursor.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::{Outbox, OutboxItem};
use panel_kernel::{UnixTime, UserId};
use sqlx::SqlitePool;

pub struct SqliteOutbox(pub SqlitePool);

#[async_trait]
impl Outbox for SqliteOutbox {
    async fn pending(&self, consumer: &str, limit: i64) -> Result<Vec<OutboxItem>> {
        let rows: Vec<(i64, i64, String, Option<i64>, String)> = sqlx::query_as(
            "SELECT id, at, kind, user_id, payload FROM outbox WHERE id > COALESCE((SELECT last_id FROM outbox_cursors WHERE consumer = ?), 0) \
             ORDER BY id LIMIT ?",
        )
        .bind(consumer)
        .bind(limit)
        .fetch_all(&self.0)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, at, kind, user, payload)| OutboxItem {
                id,
                at: UnixTime(at),
                kind,
                user: user.map(UserId),
                payload: serde_json::from_str(&payload).unwrap_or(serde_json::Value::Null),
            })
            .collect())
    }

    async fn ack(&self, consumer: &str, up_to: i64) -> Result<()> {
        sqlx::query(
            "INSERT INTO outbox_cursors (consumer, last_id) VALUES (?, ?) \
             ON CONFLICT(consumer) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)",
        )
        .bind(consumer)
        .bind(up_to)
        .execute(&self.0)
        .await?;
        Ok(())
    }
}
