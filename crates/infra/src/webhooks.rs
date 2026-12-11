//! Webhooks on SQLite.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::notify::Webhook;
use panel_app::ports::WebhookRepo;
use panel_kernel::UnixTime;
use sqlx::SqlitePool;

use crate::next_id;

pub struct SqliteWebhooks(pub SqlitePool);

/// Every column of `webhooks`, in [`Row`]'s order.
const COLUMNS: &str = "id, url, secret, events, enabled, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    url: String,
    secret: String,
    /// JSON list of strings.
    events: String,
    enabled: bool,
    created_at: i64,
    updated_at: i64,
}

fn to_webhook(r: Row) -> Result<Webhook> {
    Ok(Webhook {
        id: r.id,
        url: r.url,
        secret: r.secret,
        events: serde_json::from_str(&r.events)?,
        enabled: r.enabled,
        created_at: UnixTime(r.created_at),
        updated_at: UnixTime(r.updated_at),
    })
}

#[async_trait]
impl WebhookRepo for SqliteWebhooks {
    async fn next_id(&self) -> Result<i64> {
        next_id(&self.0, "webhooks").await
    }

    /// `SELECT {COLUMNS} FROM webhooks WHERE id = ?`, through `to_webhook`.
    async fn get(&self, id: i64) -> Result<Option<Webhook>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM webhooks WHERE id = ?")).bind(id).fetch_optional(&self.0).await?;
        row.map(to_webhook).transpose()
    }

    /// `SELECT {COLUMNS} FROM webhooks ORDER BY id`, each through `to_webhook`.
    async fn list(&self) -> Result<Vec<Webhook>> {
        let rows = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM webhooks ORDER BY id"))
            .fetch_all(&self.0)
            .await?;
        rows.into_iter().map(to_webhook).collect()
    }

    /// `INSERT INTO webhooks ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET
    /// url = excluded.url, secret = excluded.secret, events = excluded.events, enabled = excluded.enabled,
    /// updated_at = excluded.updated_at`; `events` bound as `serde_json::to_string(&w.events)?`.
    async fn save(&self, w: &Webhook) -> Result<()> {
        sqlx::query(&format!(
            "INSERT INTO webhooks ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET
             url = excluded.url, secret = excluded.secret, events = excluded.events, enabled = excluded.enabled,
             updated_at = excluded.updated_at"
        ))
        .bind(w.id)
        .bind(&w.url)
        .bind(&w.secret)
        .bind(serde_json::to_string(&w.events)?)
        .bind(w.enabled)
        .bind(w.created_at.secs())
        .bind(w.updated_at.secs())
        .execute(&self.0)
        .await?;
        Ok(())
    }

    /// `DELETE FROM webhooks WHERE id = ?`; true when a row was deleted (`rows_affected() > 0`).
    async fn delete(&self, id: i64) -> Result<bool> {
        let rows_affected = sqlx::query("DELETE FROM webhooks WHERE id = ?")
            .bind(id)
            .execute(&self.0)
            .await?
            .rows_affected();
        Ok(rows_affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(id: i64) -> Webhook {
        Webhook { id, url: format!("https://h{id}.example"), secret: "s".into(), events: vec!["user.".into()], enabled: true, created_at: UnixTime(5), updated_at: UnixTime(5) }
    }

    #[tokio::test]
    async fn webhooks_round_trip() {
        let r = SqliteWebhooks(crate::memory().await.unwrap());
        assert_eq!(r.next_id().await.unwrap(), 1);
        r.save(&hook(1)).await.unwrap();
        r.save(&hook(2)).await.unwrap();
        let changed = Webhook { enabled: false, events: vec![], updated_at: UnixTime(9), ..hook(1) };
        r.save(&changed).await.unwrap();
        assert_eq!(r.get(1).await.unwrap(), Some(changed));
        assert_eq!(r.list().await.unwrap().iter().map(|w| w.id).collect::<Vec<_>>(), vec![1, 2]);
        assert!(r.delete(2).await.unwrap());
        assert!(!r.delete(2).await.unwrap());
        assert_eq!(r.get(2).await.unwrap(), None);
    }
}
