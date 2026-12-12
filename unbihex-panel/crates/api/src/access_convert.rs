//! Conversions of subscriptions, devices and the portal (stage 4).

use std::collections::{BTreeMap, HashMap};

use panel_app::portal::PortalLogin;
use panel_app::prefs::PanelSettings;
use panel_app::subscription::SubInfo;
use panel_subscribers::{Device, User};
use serde_json::Value;

use crate::dto::*;

/// `SubInfoView` field by field; times `.map(|t| t.secs())`.
pub fn sub_info_view(i: SubInfo) -> SubInfoView {
    SubInfoView {
        username: i.username,
        status: "active",
        used_traffic: i.used_traffic,
        data_limit: i.data_limit,
        expire_at: i.expire_at.map(|t| t.secs()),
        online_at: i.online_at.map(|t| t.secs()),
    }
}

/// `PortalLoginView { token, expires_in, token_type: "bearer" }`.
pub fn portal_login_view(l: PortalLogin) -> PortalLoginView {
    PortalLoginView {
        token: l.token,
        expires_in: l.expires_in,
        token_type: "bearer",
    }
}

/// From `u.state()`: `s.username.to_string()`, `s.status.as_str()`, `s.used.get()`,
/// `s.data_limit.map(|b| b.get())`, `s.expire_at` / `s.online_at` `.map(|t| t.secs())`,
/// `s.plan.map(|p| p.0)`, `s.device_limit`, `s.created_at.secs()`.
pub fn portal_me_view(u: &User) -> PortalMeView {
    let s = u.state();
    PortalMeView {
        username: s.username.to_string(),
        status: s.status.as_str(),
        used_traffic: s.used.get(),
        data_limit: s.data_limit.map(|b| b.get()),
        expire_at: s.expire_at.map(|t| t.secs()),
        online_at: s.online_at.map(|t| t.secs()),
        plan_id: s.plan.map(|p| p.0),
        device_limit: s.device_limit,
        created_at: s.created_at.secs(),
    }
}

/// `DeviceView` from `d.id`, the `d.info` fields (cloned; not the hwid), `first_seen` / `last_seen` `.secs()`.
pub fn device_view(d: &Device) -> DeviceView {
    DeviceView {
        id: d.id,
        os: d.info.os.clone(),
        os_version: d.info.os_version.clone(),
        model: d.info.model.clone(),
        app_version: d.info.app_version.clone(),
        user_agent: d.info.user_agent.clone(),
        ip: d.info.ip.clone(),
        first_seen: d.first_seen.secs(),
        last_seen: d.last_seen.secs(),
    }
}

/// `PortalInfoView { title: s.profile_title, support_url, announcements, link_login: s.portal_link_login,
/// telegram_login: s.portal_telegram_login }` (cloned from `s`).
pub fn portal_info_view(s: &PanelSettings) -> PortalInfoView {
    PortalInfoView {
        title: s.profile_title.clone(),
        support_url: s.support_url.clone(),
        announcements: s.announcements.clone(),
        link_login: s.portal_link_login,
        telegram_login: s.portal_telegram_login,
        password_login: s.portal_password_login,
        telegram_bot: s.telegram_bot_username.clone(),
    }
}

/// Telegram widget fields as text: a JSON string as it is, a number or bool by `to_string()`,
/// anything else left out.
pub fn telegram_fields(m: HashMap<String, Value>) -> BTreeMap<String, String> {
    m.into_iter()
        .filter_map(|(k, v)| match v {
            Value::String(s) => Some((k, s)),
            Value::Number(n) => Some((k, n.to_string())),
            Value::Bool(b) => Some((k, b.to_string())),
            _ => None,
        })
        .collect()
}
