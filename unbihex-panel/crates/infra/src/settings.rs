//! Panel settings as JSON values in the `settings` table.

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::SettingsRepo;
use serde_json::Value;
use sqlx::SqlitePool;

pub struct SqliteSettings(pub SqlitePool);

#[async_trait]
impl SettingsRepo for SqliteSettings {
    async fn get(&self, key: &str) -> Result<Option<Value>> {
        let v: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?").bind(key).fetch_optional(&self.0).await?;
        Ok(v.map(|v| serde_json::from_str(&v)).transpose()?)
    }

    async fn set(&self, key: &str, value: &Value) -> Result<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(key)
            .bind(value.to_string())
            .execute(&self.0)
            .await?;
        Ok(())
    }
}
