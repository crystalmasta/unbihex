//! Panel settings an owner changes in the admin UI (stored as JSON under `panel`): how
//! subscriptions look to clients and what the portal offers.

use panel_subscribers::ReminderRules;
use serde::{Deserialize, Serialize};

use crate::notices::Lang;
use crate::{Actor, App, AppError, AppResult};

const KEY: &str = "panel";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelSettings {
    /// Public base of subscription links, e.g. `https://sub.example.com` (links are
    /// `{base}/sub/{token}`); empty: links are given as paths only.
    pub subscription_url: String,
    /// `profile-title` of subscriptions.
    pub profile_title: String,
    /// `profile-update-interval`, hours.
    pub update_interval_hours: u32,
    pub support_url: Option<String>,
    /// `profile-web-page-url`: usually the portal.
    pub web_page_url: Option<String>,
    /// Shown in the portal.
    pub announcements: Vec<String>,
    /// Users log into the portal with their subscription link.
    pub portal_link_login: bool,
    /// Users log into the portal with Telegram (needs the bot token and the users' `telegram_id`).
    pub portal_telegram_login: bool,
    /// Users log into the portal with their name and a password they or an admin set.
    pub portal_password_login: bool,
    /// The bot's name without `@`, for the Telegram Login Widget of the portal.
    pub telegram_bot_username: Option<String>,
    /// Remind users at these percents of their traffic used (1–99).
    pub remind_usage_percent: Vec<i64>,
    /// Remind users this many days before they expire (1–365).
    pub remind_days_left: Vec<i64>,
    /// Event kinds admins hear about (Telegram: owners and the admin of the user; Discord).
    pub notify_admin_events: Vec<String>,
    /// Users with a `telegram_id` hear about their subscription from the bot.
    pub notify_users: bool,
    /// Discord webhook for admin notices: `https://discord.com/api/webhooks/…`.
    pub discord_webhook_url: Option<String>,
    pub notify_language: Lang,
}

impl Default for PanelSettings {
    fn default() -> Self {
        PanelSettings {
            subscription_url: String::new(),
            profile_title: "Unbihex".into(),
            update_interval_hours: 12,
            support_url: None,
            web_page_url: None,
            announcements: Vec::new(),
            portal_link_login: true,
            portal_telegram_login: false,
            portal_password_login: false,
            telegram_bot_username: None,
            remind_usage_percent: vec![80, 95],
            remind_days_left: vec![3, 1],
            notify_admin_events: ["user.created", "user.deleted", "user.status_changed", "user.reminded", "iam.refresh_reused"]
                .map(String::from)
                .to_vec(),
            notify_users: true,
            discord_webhook_url: None,
            notify_language: Lang::Ru,
        }
    }
}

impl PanelSettings {
    fn validate(&self) -> AppResult<()> {
        let url_ok = |u: &str| u.starts_with("https://") || u.starts_with("http://");
        if !self.subscription_url.is_empty() && !url_ok(&self.subscription_url) {
            return Err(AppError::invalid("subscription_url must start with https://"));
        }
        for u in [&self.support_url, &self.web_page_url].into_iter().flatten() {
            if !url_ok(u) && !u.starts_with("tg://") {
                return Err(AppError::invalid("Links must start with https://, http:// or tg://"));
            }
        }
        if !(1..=168).contains(&self.update_interval_hours) {
            return Err(AppError::invalid("update_interval_hours must be 1 to 168"));
        }
        if self.profile_title.chars().count() > 100 || self.announcements.iter().any(|a| a.chars().count() > 2000) {
            return Err(AppError::invalid("Text too long"));
        }
        let bad = |v: &[i64], range: std::ops::RangeInclusive<i64>| v.len() > 5 || v.iter().any(|x| !range.contains(x));
        if bad(&self.remind_usage_percent, 1..=99) || bad(&self.remind_days_left, 1..=365) {
            return Err(AppError::invalid("Reminders: at most 5 each, percents 1 to 99, days 1 to 365"));
        }
        if let Some(b) = &self.telegram_bot_username
            && !((5..=32).contains(&b.len()) && b.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        {
            return Err(AppError::invalid("telegram_bot_username: 5 to 32 letters, digits or _"));
        }
        let kind_ok = |k: &String| (1..=64).contains(&k.len()) && k.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c == '.');
        if self.notify_admin_events.len() > 40 || !self.notify_admin_events.iter().all(kind_ok) {
            return Err(AppError::invalid("notify_admin_events: at most 40 event kinds like user.created"));
        }
        if let Some(u) = &self.discord_webhook_url
            && !(u.starts_with("https://discord.com/api/webhooks/") || u.starts_with("https://discordapp.com/api/webhooks/"))
        {
            return Err(AppError::invalid("discord_webhook_url must be a Discord webhook URL"));
        }
        Ok(())
    }

    pub fn reminder_rules(&self) -> ReminderRules {
        ReminderRules { usage_percent: self.remind_usage_percent.clone(), days_left: self.remind_days_left.clone() }
    }
}

impl App {
    /// The settings; defaults for what was never set.
    pub async fn panel_settings(&self) -> AppResult<PanelSettings> {
        Ok(match self.prefs.get(KEY).await? {
            Some(v) => serde_json::from_value(v).unwrap_or_default(),
            None => PanelSettings::default(),
        })
    }

    pub async fn get_panel_settings(&self, actor: &Actor) -> AppResult<PanelSettings> {
        actor.owner_only("change panel settings")?;
        self.panel_settings().await
    }

    pub async fn set_panel_settings(&self, actor: &Actor, mut s: PanelSettings) -> AppResult<PanelSettings> {
        actor.owner_only("change panel settings")?;
        s.subscription_url = s.subscription_url.trim().trim_end_matches('/').to_owned();
        s.validate()?;
        self.prefs.set(KEY, &serde_json::to_value(&s).map_err(anyhow::Error::from)?).await?;
        tracing::info!(admin = actor.admin.username().as_str(), "panel settings changed");
        Ok(s)
    }
}
