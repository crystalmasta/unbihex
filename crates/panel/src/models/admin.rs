//! Admins (Marzban `app/models/admin.py`, table `admins`).

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};

/// A row of `admins`.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct DbAdmin {
    pub id: i64,
    pub username: String,
    pub hashed_password: String,
    pub created_at: Option<NaiveDateTime>,
    pub is_sudo: bool,
    pub password_reset_at: Option<NaiveDateTime>,
    pub telegram_id: Option<i64>,
    pub discord_webhook: Option<String>,
    pub users_usage: i64,
}

/// `Admin`: what the API returns.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Admin {
    pub username: String,
    pub is_sudo: bool,
    pub telegram_id: Option<i64>,
    pub discord_webhook: Option<String>,
    pub users_usage: Option<i64>,
}

impl From<&DbAdmin> for Admin {
    fn from(a: &DbAdmin) -> Self {
        Admin {
            username: a.username.clone(),
            is_sudo: a.is_sudo,
            telegram_id: a.telegram_id,
            discord_webhook: a.discord_webhook.clone(),
            users_usage: Some(a.users_usage),
        }
    }
}

/// `AdminCreate`: body of `POST /api/admin`.
#[derive(Clone, Debug, Deserialize)]
pub struct AdminCreate {
    pub username: String,
    pub password: String,
    pub is_sudo: bool,
    #[serde(default)]
    pub telegram_id: Option<i64>,
    #[serde(default)]
    pub discord_webhook: Option<String>,
}

/// `AdminModify`: body of `PUT /api/admin/{username}`.
#[derive(Clone, Debug, Deserialize)]
pub struct AdminModify {
    #[serde(default)]
    pub password: Option<String>,
    pub is_sudo: bool,
    #[serde(default)]
    pub telegram_id: Option<i64>,
    #[serde(default)]
    pub discord_webhook: Option<String>,
}

/// `Token`: answer of `POST /api/admin/token`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Token {
    pub access_token: String,
    pub token_type: String,
}

/// Marzban refuses a Discord webhook that is not on discord.com.
pub fn check_discord_webhook(url: &Option<String>) -> Result<(), &'static str> {
    match url {
        Some(u) if !u.is_empty() && !u.starts_with("https://discord.com") => {
            Err("Discord webhook must start with 'https://discord.com'")
        }
        _ => Ok(()),
    }
}
