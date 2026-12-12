//! What stays of Marzban after an import (`settings` key `marzban_jwt_secret`, table
//! `marzban_users`).

use anyhow::Result;
use async_trait::async_trait;
use panel_app::ports::LegacyRepo;
use panel_kernel::{UnixTime, UserId};
use sqlx::SqlitePool;

pub struct SqliteLegacy(pub SqlitePool);

#[async_trait]
impl LegacyRepo for SqliteLegacy {
    async fn marzban_secret(&self) -> Result<Option<String>> {
        let v: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = 'marzban_jwt_secret'").fetch_optional(&self.0).await?;
        Ok(v.and_then(|v| serde_json::from_str(&v).ok()))
    }

    async fn set_marzban_secret(&self, secret: &str) -> Result<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES ('marzban_jwt_secret', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
            .bind(serde_json::to_string(secret)?)
            .execute(&self.0)
            .await?;
        Ok(())
    }

    async fn marzban_user(&self, user: UserId) -> Result<Option<Option<UnixTime>>> {
        let row: Option<Option<i64>> = sqlx::query_scalar("SELECT sub_revoked_at FROM marzban_users WHERE user_id = ?").bind(user.0).fetch_optional(&self.0).await?;
        Ok(row.map(|r| r.map(UnixTime)))
    }

    async fn set_marzban_user(&self, user: UserId, revoked_at: Option<UnixTime>) -> Result<()> {
        sqlx::query("INSERT INTO marzban_users (user_id, sub_revoked_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET sub_revoked_at = excluded.sub_revoked_at")
            .bind(user.0)
            .bind(revoked_at.map(|t| t.secs()))
            .execute(&self.0)
            .await?;
        Ok(())
    }

    async fn forget_marzban_user(&self, user: UserId) -> Result<()> {
        sqlx::query("DELETE FROM marzban_users WHERE user_id = ?").bind(user.0).execute(&self.0).await?;
        Ok(())
    }
}
