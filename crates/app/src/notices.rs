//! Texts of notifications to admins (Telegram, Discord) and to users (Telegram).

use serde::{Deserialize, Serialize};

/// The language of notification texts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Ru,
    En,
}

/// Who reads the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Admin,
    User,
}

/// What a text may say, taken from the outbox payload and the user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoticeFacts {
    /// The event kind: `user.created`, `user.status_changed`, …
    pub kind: String,
    /// The user's name; for `iam.*` events the admin's (or the name typed at login).
    pub username: String,
    /// `user.status_changed`: the old and new status (`active`, `limited`, `expired`, `disabled`, `on_hold`).
    pub from: Option<String>,
    pub to: Option<String>,
    /// `user.reminded`: `usage` (threshold is a percent) or `expiry` (threshold is days).
    pub reminder: Option<String>,
    pub threshold: Option<i64>,
    /// `user.extended`: days added.
    pub days: Option<i64>,
    /// Traffic left, ready to show (`12.5 GB`, `∞`).
    pub data_left: String,
    /// The expiry date, ready to show (`2027-01-15`, `∞`).
    pub expire_date: String,
}

/// The text for `audience` in `lang`, or `None` when that audience is not told about it.
pub fn notice_text(lang: Lang, audience: Audience, f: &NoticeFacts) -> Option<String> {
    todo!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(kind: &str) -> NoticeFacts {
        NoticeFacts { kind: kind.into(), username: "alice".into(), data_left: "1.5 GB".into(), expire_date: "2027-01-15".into(), ..Default::default() }
    }

    fn status(from: &str, to: &str) -> NoticeFacts {
        NoticeFacts { from: Some(from.into()), to: Some(to.into()), ..facts("user.status_changed") }
    }

    fn reminder(kind: &str, t: i64) -> NoticeFacts {
        NoticeFacts { reminder: Some(kind.into()), threshold: Some(t), ..facts("user.reminded") }
    }

    #[test]
    fn admins_hear_about_users_and_security() {
        let a = |f: &NoticeFacts| notice_text(Lang::Ru, Audience::Admin, f);
        assert_eq!(a(&facts("user.created")).as_deref(), Some("👤 Новый пользователь alice"));
        assert_eq!(a(&facts("user.deleted")).as_deref(), Some("🗑 Удалён пользователь alice"));
        assert_eq!(a(&status("active", "limited")).as_deref(), Some("⛔ alice: трафик закончился"));
        assert_eq!(a(&status("active", "expired")).as_deref(), Some("⌛ alice: срок истёк"));
        assert_eq!(a(&status("on_hold", "active")).as_deref(), Some("▶️ alice: первое подключение, срок пошёл"));
        assert_eq!(a(&status("limited", "active")).as_deref(), Some("✅ alice снова активен"));
        assert_eq!(a(&status("active", "on_hold")), None);
        assert_eq!(a(&reminder("usage", 80)).as_deref(), Some("⚠️ alice: израсходовано 80% трафика"));
        assert_eq!(a(&reminder("expiry", 3)).as_deref(), Some("⏰ alice: до конца 3 дн."));
        assert_eq!(a(&NoticeFacts { days: Some(30), ..facts("user.extended") }).as_deref(), Some("➕ alice: продлён на 30 дн."));
        assert_eq!(a(&facts("iam.login_failed")).as_deref(), Some("🔐 Неудачный вход в панель: alice"));
        assert_eq!(a(&facts("iam.refresh_reused")).as_deref(), Some("🚨 Повторно использован токен сессии alice: сессия закрыта"));
        assert_eq!(a(&facts("user.updated")), None);
        assert_eq!(notice_text(Lang::En, Audience::Admin, &status("active", "limited")).as_deref(), Some("⛔ alice: out of traffic"));
    }

    #[test]
    fn users_hear_about_their_subscription() {
        let u = |f: &NoticeFacts| notice_text(Lang::Ru, Audience::User, f);
        assert_eq!(u(&reminder("usage", 95)).as_deref(), Some("⚠️ Израсходовано 95% трафика. Осталось 1.5 GB."));
        assert_eq!(u(&reminder("expiry", 1)).as_deref(), Some("⏰ Подписка закончится через 1 дн. (2027-01-15)."));
        assert_eq!(u(&status("active", "expired")).as_deref(), Some("⌛ Срок подписки истёк."));
        assert_eq!(u(&status("expired", "active")).as_deref(), Some("✅ Подписка снова активна."));
        assert_eq!(u(&facts("user.credentials_revoked")).as_deref(), Some("🔑 Ключи обновлены: обновите подписку в приложении."));
        assert_eq!(u(&facts("user.created")), None);
        assert_eq!(u(&facts("iam.login_failed")), None);
        assert_eq!(notice_text(Lang::En, Audience::User, &reminder("usage", 95)).as_deref(), Some("⚠️ 95% of your traffic is used. 1.5 GB left."));
    }
}
