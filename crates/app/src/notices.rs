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
    let n = &f.username;
    let to = f.to.as_deref().unwrap_or("");
    let from = f.from.as_deref().unwrap_or("");
    let t = f.threshold.unwrap_or(0);
    let days = f.days.unwrap_or(0);
    let left = &f.data_left;
    let date = &f.expire_date;
    let ru = lang == Lang::Ru;
    let text = match (audience, f.kind.as_str()) {
        (Audience::Admin, "user.created") => if ru { format!("👤 Новый пользователь {n}") } else { format!("👤 New user {n}") },
        (Audience::Admin, "user.deleted") => if ru { format!("🗑 Удалён пользователь {n}") } else { format!("🗑 User {n} deleted") },
        (Audience::Admin, "user.status_changed") => match to {
            "limited" => if ru { format!("⛔ {n}: трафик закончился") } else { format!("⛔ {n}: out of traffic") },
            "expired" => if ru { format!("⌛ {n}: срок истёк") } else { format!("⌛ {n}: expired") },
            "disabled" => if ru { format!("🚫 {n} отключён") } else { format!("🚫 {n} disabled") },
            "active" if from == "on_hold" => if ru { format!("▶️ {n}: первое подключение, срок пошёл") } else { format!("▶️ {n}: first connection, the time runs") },
            "active" => if ru { format!("✅ {n} снова активен") } else { format!("✅ {n} is active again") },
            _ => return None,
        },
        (Audience::Admin, "user.reminded") => match f.reminder.as_deref() {
            Some("usage") => if ru { format!("⚠️ {n}: израсходовано {t}% трафика") } else { format!("⚠️ {n}: {t}% of the traffic used") },
            Some("expiry") => if ru { format!("⏰ {n}: до конца {t} дн.") } else { format!("⏰ {n}: {t} days left") },
            _ => return None,
        },
        (Audience::Admin, "user.extended") => if ru { format!("➕ {n}: продлён на {days} дн.") } else { format!("➕ {n}: extended by {days} days") },
        (Audience::Admin, "user.traffic_reset") => if ru { format!("🔄 {n}: трафик сброшен") } else { format!("🔄 {n}: traffic reset") },
        (Audience::Admin, "user.next_plan_started") => if ru { format!("📦 {n}: начался следующий тариф") } else { format!("📦 {n}: the next plan started") },
        (Audience::Admin, "iam.login_failed") => if ru { format!("🔐 Неудачный вход в панель: {n}") } else { format!("🔐 Failed panel login: {n}") },
        (Audience::Admin, "iam.refresh_reused") => if ru { format!("🚨 Повторно использован токен сессии {n}: сессия закрыта") } else { format!("🚨 A session token of {n} was reused: the session is closed") },
        (Audience::User, "user.reminded") => match f.reminder.as_deref() {
            Some("usage") => if ru { format!("⚠️ Израсходовано {t}% трафика. Осталось {left}.") } else { format!("⚠️ {t}% of your traffic is used. {left} left.") },
            Some("expiry") => if ru { format!("⏰ Подписка закончится через {t} дн. ({date}).") } else { format!("⏰ Your subscription ends in {t} days ({date}).") },
            _ => return None,
        },
        (Audience::User, "user.status_changed") => match to {
            "limited" => if ru { "⛔ Трафик закончился.".to_string() } else { "⛔ You are out of traffic.".to_string() },
            "expired" => if ru { "⌛ Срок подписки истёк.".to_string() } else { "⌛ Your subscription expired.".to_string() },
            "active" if from == "on_hold" => if ru { "▶️ Подписка активирована.".to_string() } else { "▶️ Your subscription is activated.".to_string() },
            "active" => if ru { "✅ Подписка снова активна.".to_string() } else { "✅ Your subscription is active again.".to_string() },
            _ => return None,
        },
        (Audience::User, "user.extended") => if ru { format!("➕ Подписка продлена на {days} дн.") } else { format!("➕ Your subscription is extended by {days} days.") },
        (Audience::User, "user.traffic_reset") => if ru { "🔄 Трафик обновлён.".to_string() } else { "🔄 Your traffic is renewed.".to_string() },
        (Audience::User, "user.next_plan_started") => if ru { "📦 Подключён новый тариф.".to_string() } else { "📦 Your new plan started.".to_string() },
        (Audience::User, "user.plan_applied") => if ru { "📦 Подключён новый тариф.".to_string() } else { "📦 Your new plan started.".to_string() },
        (Audience::User, "user.credentials_revoked") => if ru { "🔑 Ключи обновлены: обновите подписку в приложении.".to_string() } else { "🔑 Your keys changed: update the subscription in the app.".to_string() },
        _ => return None,
    };
    Some(text)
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
