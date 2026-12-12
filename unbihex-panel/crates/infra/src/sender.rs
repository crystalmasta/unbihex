//! Notifications leave the panel here: JSON over HTTP(S) and the panel's Telegram bot.
//! Errors never carry URLs (Discord webhook URLs and the bot's URL hold secrets).

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use panel_app::ports::Sender;

pub struct HttpSender {
    http: reqwest::Client,
    bot_token: Option<String>,
}

impl HttpSender {
    pub fn new(bot_token: Option<String>) -> Result<Self> {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build()?;
        Ok(HttpSender { http, bot_token })
    }
}

fn no_url(e: reqwest::Error) -> anyhow::Error {
    anyhow!("request failed: {}", e.without_url())
}

#[async_trait]
impl Sender for HttpSender {
    async fn post_json(&self, url: &str, body: &str, headers: &[(String, String)]) -> Result<()> {
        let mut req = self.http.post(url).header("content-type", "application/json").header("user-agent", "unbihex-panel");
        for (k, v) in headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let resp = req.body(body.to_owned()).send().await.map_err(no_url)?;
        if !resp.status().is_success() {
            bail!("the receiver answered {}", resp.status());
        }
        Ok(())
    }

    async fn telegram(&self, chat_id: i64, text: &str) -> Result<()> {
        let Some(token) = &self.bot_token else { bail!("no Telegram bot token is set") };
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        let body = serde_json::json!({ "chat_id": chat_id, "text": text, "disable_web_page_preview": true });
        let resp = self.http.post(&url).json(&body).send().await.map_err(no_url)?;
        if !resp.status().is_success() {
            bail!("Telegram answered {}", resp.status());
        }
        Ok(())
    }
}
