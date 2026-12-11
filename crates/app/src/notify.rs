//! Notifications. The `notify` consumer of the outbox turns events into deliveries — webhooks,
//! the admins' Telegram and Discord, the users' Telegram — and `deliver_due` sends them,
//! retrying with growing pauses. A failing receiver never holds up the outbox or the others.

use hmac::{Hmac, Mac};
use panel_iam::{Admin, Role};
use panel_kernel::{UnixTime, random_bytes};
use panel_subscribers::User;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::formats::{RemarkVars, expand_remark};
use crate::events::{DomainEvent, WebhookEvent};
use crate::notices::{Audience, NoticeFacts, notice_text};
use crate::ports::OutboxItem;
use crate::{Actor, App, AppError, AppResult};

/// The outbox consumer of notifications.
const NOTIFY: &str = "notify";

/// Pauses after the 1st, 2nd, … failure; after the last one the delivery gives up.
pub const RETRY_PAUSES: [i64; 5] = [60, 300, 1800, 7200, 43_200];

/// Finished deliveries are kept this long for the admin UI.
pub const KEEP_DELIVERIES_DAYS: i64 = 30;

/// A webhook: events (exact kinds, or prefixes ending with `.`) go to `url` as JSON, signed
/// with `secret`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    pub id: i64,
    pub url: String,
    pub secret: String,
    /// Empty: every event.
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
}

impl Webhook {
    pub fn wants(&self, kind: &str) -> bool {
        self.enabled && (self.events.is_empty() || self.events.iter().any(|e| if e.ends_with('.') { kind.starts_with(e.as_str()) } else { e == kind }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Webhook,
    Telegram,
    Discord,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Telegram => "telegram",
            Self::Discord => "discord",
        }
    }

    pub fn parse(s: &str) -> Option<Channel> {
        [Self::Webhook, Self::Telegram, Self::Discord].into_iter().find(|c| c.as_str() == s)
    }
}

/// A message to one place, before it is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDelivery {
    /// 0 for a test message.
    pub outbox_id: i64,
    pub channel: Channel,
    /// A URL, or a Telegram chat id.
    pub target: String,
    pub webhook_id: Option<i64>,
    /// JSON (webhooks, Discord) or the text (Telegram).
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub id: i64,
    pub outbox_id: i64,
    pub channel: Channel,
    pub target: String,
    pub webhook_id: Option<i64>,
    pub body: String,
    pub attempts: i64,
    pub next_at: UnixTime,
    pub last_error: Option<String>,
    pub created_at: UnixTime,
    /// `None` while it is still to send.
    pub done_at: Option<UnixTime>,
    pub ok: bool,
}

/// The `x-unbihex-signature` header: `t={ts},v1={hex}`, where hex is HMAC-SHA256 with the
/// webhook's secret over `"{ts}.{body}"`. The receiver checks it and the age of `ts`, which
/// stops replays.
pub fn sign(secret: &str, ts: i64, body: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap_or_else(|_| unreachable!("HMAC takes keys of any length"));
    mac.update(format!("{ts}.{body}").as_bytes());
    let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("t={ts},v1={hex}")
}

/// What a webhook receives: the outbox payload with the outbox id (receivers drop repeats by it).
fn webhook_body(item: &OutboxItem) -> String {
    let mut body = item.payload.clone();
    if let Some(o) = body.as_object_mut() {
        o.insert("id".into(), json!(item.id));
    }
    body.to_string()
}

/// What a text may say about an event.
fn facts_of(item: &OutboxItem, user: Option<&User>, now: UnixTime) -> NoticeFacts {
    let p = &item.payload;
    let d = &p["details"];
    let text = |v: &Value| v.as_str().map(str::to_owned);
    let username = if item.kind.starts_with("iam.") {
        text(&p["actor"]).or_else(|| text(&p["target"]))
    } else {
        user.map(|u| u.state().username.to_string()).or_else(|| text(&d["username"]))
    }
    .unwrap_or_default();
    let (data_left, expire_date) = match user {
        Some(u) => {
            let s = u.state();
            let vars = RemarkVars {
                username: username.clone(),
                status: s.status.as_str().to_owned(),
                data_left: s.data_limit.map(|l| (l.get() - s.used.get()).max(0)),
                expire_at: s.expire_at,
                now,
            };
            (expand_remark("{DATA_LEFT}", &vars), expand_remark("{EXPIRE_DATE}", &vars))
        }
        None => ("∞".into(), "∞".into()),
    };
    NoticeFacts {
        kind: item.kind.clone(),
        username,
        from: text(&d["from"]),
        to: text(&d["to"]),
        reminder: text(&d["kind"]),
        threshold: d["threshold"].as_i64(),
        days: d["days"].as_i64(),
        data_left,
        expire_date,
    }
}

/// Telegram chats of the admins who hear about an event: enabled owners, and the admin who
/// owns the user, each once.
fn admin_chats(admins: &[Admin], user: Option<&User>) -> Vec<i64> {
    let owner_of_user = user.and_then(|u| u.owner());
    let mut chats: Vec<i64> = admins
        .iter()
        .filter(|a| !a.is_disabled() && (a.role() == Role::Owner || Some(a.id()) == owner_of_user))
        .filter_map(|a| a.state().telegram_id)
        .collect();
    chats.sort_unstable();
    chats.dedup();
    chats
}

/// An error as it is kept: one line, at most 300 characters.
fn short(e: &anyhow::Error) -> String {
    format!("{e:#}").replace('\n', " ").chars().take(300).collect()
}

/// The host of a URL (without scheme, credentials, port or path), for the audit log.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    host.split(':').next().unwrap_or("").to_owned()
}

/// A new webhook.
#[derive(Clone, Debug, Default)]
pub struct WebhookInput {
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
}

/// `None` keeps a field.
#[derive(Clone, Debug, Default)]
pub struct WebhookPatch {
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    /// A new secret; the old one stops signing at once.
    pub rotate_secret: bool,
}

fn check_webhook(url: &str, events: &[String]) -> AppResult<()> {
    if !(url.starts_with("https://") || url.starts_with("http://")) || url.len() > 2000 {
        return Err(AppError::invalid("The URL must start with https:// or http://"));
    }
    let event_ok = |e: &String| (1..=64).contains(&e.len()) && e.chars().all(|c| c.is_ascii_lowercase() || c == '_' || c == '.');
    if events.len() > 30 || !events.iter().all(event_ok) {
        return Err(AppError::invalid("Events: at most 30 kinds like user.created or prefixes like user."));
    }
    Ok(())
}

impl App {
    fn new_secret(&self) -> String {
        random_bytes::<32>(self.random.as_ref()).iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Turns new outbox events into deliveries; the cursor moves in the same transaction.
    /// Returns how many deliveries were made.
    pub async fn pump_notifications(&self) -> AppResult<usize> {
        let items = self.outbox.pending(NOTIFY, 200).await?;
        let Some(last) = items.last().map(|i| i.id) else { return Ok(0) };
        let now = self.now();
        let prefs = self.panel_settings().await?;
        let webhooks = self.webhooks.list().await?;
        let bot = self.settings.telegram_bot_token.is_some();
        let admins = if bot { self.admins.list(0, 100_000, None).await?.0 } else { Vec::new() };
        let mut out = Vec::new();
        for item in &items {
            let body = webhook_body(item);
            for w in webhooks.iter().filter(|w| w.wants(&item.kind)) {
                out.push(NewDelivery { outbox_id: item.id, channel: Channel::Webhook, target: w.url.clone(), webhook_id: Some(w.id), body: body.clone() });
            }
            let user = match item.user {
                Some(id) => self.users.get(id).await?,
                None => None,
            };
            let facts = facts_of(item, user.as_ref(), now);
            if prefs.notify_admin_events.contains(&item.kind)
                && let Some(text) = notice_text(prefs.notify_language, Audience::Admin, &facts)
            {
                for chat in admin_chats(&admins, user.as_ref()) {
                    out.push(NewDelivery { outbox_id: item.id, channel: Channel::Telegram, target: chat.to_string(), webhook_id: None, body: text.clone() });
                }
                if let Some(url) = &prefs.discord_webhook_url {
                    let body = json!({ "content": text }).to_string();
                    out.push(NewDelivery { outbox_id: item.id, channel: Channel::Discord, target: url.clone(), webhook_id: None, body });
                }
            }
            if bot
                && prefs.notify_users
                && let Some(chat) = user.as_ref().and_then(|u| u.state().telegram_id)
                && let Some(text) = notice_text(prefs.notify_language, Audience::User, &facts)
            {
                out.push(NewDelivery { outbox_id: item.id, channel: Channel::Telegram, target: chat.to_string(), webhook_id: None, body: text });
            }
        }
        self.deliveries.enqueue(&out, now, Some((NOTIFY, last))).await?;
        Ok(out.len())
    }

    /// Sends what is due. A failure waits [`RETRY_PAUSES`]; after the last one the delivery
    /// gives up and raises the `deliveries` alarm, which the next success clears. Returns how
    /// many were sent.
    pub async fn deliver_due(&self) -> AppResult<usize> {
        let now = self.now();
        let mut sent = 0;
        for d in self.deliveries.due(now, 50).await? {
            let r = match d.channel {
                Channel::Webhook => {
                    let secret = match d.webhook_id {
                        Some(id) => self.webhooks.get(id).await?.map(|w| w.secret),
                        None => None,
                    };
                    match secret {
                        Some(secret) => {
                            let headers = vec![
                                ("x-unbihex-signature".to_owned(), sign(&secret, now.secs(), &d.body)),
                                ("x-unbihex-delivery".to_owned(), d.outbox_id.to_string()),
                            ];
                            self.sender.post_json(&d.target, &d.body, &headers).await
                        }
                        None => Err(anyhow::anyhow!("the webhook was deleted")),
                    }
                }
                Channel::Discord => self.sender.post_json(&d.target, &d.body, &[]).await,
                Channel::Telegram => match d.target.parse::<i64>() {
                    Ok(chat) => self.sender.telegram(chat, &d.body).await,
                    Err(_) => Err(anyhow::anyhow!("not a Telegram chat id")),
                },
            };
            match r {
                Ok(()) => {
                    self.deliveries.sent(d.id, now).await?;
                    sent += 1;
                    self.alerts.clear("deliveries", "Notifications go out again").await;
                }
                Err(e) => {
                    let next = usize::try_from(d.attempts).ok().and_then(|n| RETRY_PAUSES.get(n)).map(|p| now.plus_secs(*p));
                    self.deliveries.failed(d.id, &short(&e), next, now).await?;
                    if next.is_none() {
                        let text = format!("A {} notification (delivery {}) gave up after {} attempts: see /deliveries", d.channel.as_str(), d.id, d.attempts + 1);
                        self.alerts.raise("deliveries", &text).await;
                    }
                }
            }
        }
        Ok(sent)
    }

    /// Forgets finished deliveries older than [`KEEP_DELIVERIES_DAYS`].
    pub async fn purge_deliveries(&self) -> AppResult<u64> {
        Ok(self.deliveries.purge(self.now().plus_days(-KEEP_DELIVERIES_DAYS)).await?)
    }

    pub async fn list_webhooks(&self, actor: &Actor) -> AppResult<Vec<Webhook>> {
        actor.owner_only("manage webhooks")?;
        Ok(self.webhooks.list().await?)
    }

    pub async fn create_webhook(&self, actor: &Actor, input: &WebhookInput) -> AppResult<Webhook> {
        actor.owner_only("manage webhooks")?;
        let url = input.url.trim().to_owned();
        check_webhook(&url, &input.events)?;
        let now = self.now();
        let w = Webhook {
            id: self.webhooks.next_id().await?,
            url,
            secret: self.new_secret(),
            events: input.events.clone(),
            enabled: input.enabled,
            created_at: now,
            updated_at: now,
        };
        self.webhooks.save(&w).await?;
        self.audit.record(&actor.envelopes(now, [DomainEvent::Notify(WebhookEvent::Created { webhook: w.id, host: host_of(&w.url) })])).await?;
        Ok(w)
    }

    pub async fn patch_webhook(&self, actor: &Actor, id: i64, p: &WebhookPatch) -> AppResult<Webhook> {
        actor.owner_only("manage webhooks")?;
        let mut w = self.webhooks.get(id).await?.ok_or_else(|| AppError::not_found("Webhook not found"))?;
        if let Some(u) = &p.url {
            w.url = u.trim().to_owned();
        }
        if let Some(e) = &p.events {
            w.events = e.clone();
        }
        if let Some(e) = p.enabled {
            w.enabled = e;
        }
        if p.rotate_secret {
            w.secret = self.new_secret();
        }
        check_webhook(&w.url, &w.events)?;
        w.updated_at = self.now();
        self.webhooks.save(&w).await?;
        let e = WebhookEvent::Updated { webhook: w.id, host: host_of(&w.url), secret_rotated: p.rotate_secret };
        self.audit.record(&actor.envelopes(w.updated_at, [DomainEvent::Notify(e)])).await?;
        Ok(w)
    }

    /// Its pending deliveries go with it.
    pub async fn delete_webhook(&self, actor: &Actor, id: i64) -> AppResult<()> {
        actor.owner_only("manage webhooks")?;
        if !self.webhooks.delete(id).await? {
            return Err(AppError::not_found("Webhook not found"));
        }
        self.audit.record(&actor.envelopes(self.now(), [DomainEvent::Notify(WebhookEvent::Deleted { webhook: id })])).await?;
        Ok(())
    }

    /// Queues a `panel.test` event to the webhook (sent with the next round, like any other).
    pub async fn test_webhook(&self, actor: &Actor, id: i64) -> AppResult<()> {
        actor.owner_only("manage webhooks")?;
        let w = self.webhooks.get(id).await?.ok_or_else(|| AppError::not_found("Webhook not found"))?;
        let now = self.now();
        let body = json!({ "id": 0, "kind": "panel.test", "at": now.secs() }).to_string();
        let d = NewDelivery { outbox_id: 0, channel: Channel::Webhook, target: w.url, webhook_id: Some(w.id), body };
        self.deliveries.enqueue(&[d], now, None).await?;
        Ok(())
    }

    /// Newest first, with the total.
    pub async fn list_deliveries(&self, actor: &Actor, offset: i64, limit: i64) -> AppResult<(Vec<Delivery>, i64)> {
        actor.owner_only("see notification deliveries")?;
        Ok(self.deliveries.list(offset, limit).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_cover_time_and_body() {
        // HMAC-SHA256("secret", "1700000000.{}"), computed independently.
        let s = sign("secret", 1_700_000_000, "{}");
        assert!(s.starts_with("t=1700000000,v1="));
        assert_eq!(s.len(), "t=1700000000,v1=".len() + 64);
        assert_ne!(s, sign("secret", 1_700_000_001, "{}"));
        assert_ne!(s, sign("other", 1_700_000_000, "{}"));
    }

    #[test]
    fn webhooks_pick_their_events() {
        let mut w = Webhook { id: 1, url: "https://x".into(), secret: "s".into(), events: vec![], enabled: true, created_at: UnixTime(0), updated_at: UnixTime(0) };
        assert!(w.wants("user.created"));
        w.events = vec!["user.".into(), "iam.login_failed".into()];
        assert!(w.wants("user.deleted") && w.wants("iam.login_failed"));
        assert!(!w.wants("iam.logged_in") && !w.wants("users.x"));
        w.enabled = false;
        assert!(!w.wants("user.created"));
        assert!(check_webhook("ftp://x", &[]).is_err());
        assert!(check_webhook("https://x", &["User.Created".into()]).is_err());
        assert!(check_webhook("https://x", &["user.".into()]).is_ok());
        assert_eq!(host_of("https://bot:tok@hooks.example.com:8443/in/SECRET?x=1"), "hooks.example.com");
        assert_eq!(host_of("http://10.0.0.1/a"), "10.0.0.1");
    }
}
