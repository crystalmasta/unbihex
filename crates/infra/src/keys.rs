//! REALITY keys (X25519, base64url) and owner alarms to Telegram.

use anyhow::{Context, Result};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use panel_app::ports::{AlertSink, RealityKeys};
use sqlx::SqlitePool;

pub struct X25519Keys;

fn clamp(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

impl RealityKeys for X25519Keys {
    fn generate(&self) -> (String, String) {
        let private = clamp(rand::random());
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
        (URL_SAFE_NO_PAD.encode(private), URL_SAFE_NO_PAD.encode(public.as_bytes()))
    }

    fn public_of(&self, private: &str) -> Option<String> {
        let k = private.trim().trim_end_matches('=');
        let raw: [u8; 32] = URL_SAFE_NO_PAD.decode(k).or_else(|_| STANDARD_NO_PAD.decode(k)).ok()?.try_into().ok()?;
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(raw));
        Some(URL_SAFE_NO_PAD.encode(public.as_bytes()))
    }
}

/// Messages from the panel's bot to every active owner with a `telegram_id`.
pub struct TelegramAlerts {
    token: String,
    pool: SqlitePool,
    http: reqwest::Client,
}

impl TelegramAlerts {
    pub fn new(token: String, pool: SqlitePool) -> Result<Self> {
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build()?;
        Ok(TelegramAlerts { token, pool, http })
    }
}

#[async_trait]
impl AlertSink for TelegramAlerts {
    async fn send(&self, text: &str) -> Result<()> {
        let chats: Vec<i64> = sqlx::query_scalar("SELECT telegram_id FROM admins WHERE role = 'owner' AND disabled = 0 AND telegram_id IS NOT NULL")
            .fetch_all(&self.pool)
            .await?;
        let url = format!("https://api.telegram.org/bot{}/sendMessage", self.token);
        for chat in chats {
            let resp = self.http.post(&url).json(&serde_json::json!({ "chat_id": chat, "text": text })).send().await.context("telegram")?;
            if !resp.status().is_success() {
                // The token is in the URL: report only the status.
                anyhow::bail!("telegram answered {}", resp.status());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_pair_up() {
        let (private, public) = X25519Keys.generate();
        assert_eq!(X25519Keys.public_of(&private), Some(public.clone()));
        assert_eq!(URL_SAFE_NO_PAD.decode(&public).unwrap().len(), 32);
        assert_ne!(X25519Keys.generate().0, private);
        assert_eq!(X25519Keys.public_of("short"), None);
    }
}
