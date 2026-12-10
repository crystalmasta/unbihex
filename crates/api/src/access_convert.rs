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
    todo!()
}

/// `PortalLoginView { token, expires_in, token_type: "bearer" }`.
pub fn portal_login_view(l: PortalLogin) -> PortalLoginView {
    todo!()
}

/// From `u.state()`: `s.username.to_string()`, `s.status.as_str()`, `s.used.get()`,
/// `s.data_limit.map(|b| b.get())`, `s.expire_at` / `s.online_at` `.map(|t| t.secs())`,
/// `s.plan.map(|p| p.0)`, `s.device_limit`, `s.created_at.secs()`.
pub fn portal_me_view(u: &User) -> PortalMeView {
    todo!()
}

/// `DeviceView` from `d.id`, the `d.info` fields (cloned; not the hwid), `first_seen` / `last_seen` `.secs()`.
pub fn device_view(d: &Device) -> DeviceView {
    todo!()
}

/// `PortalInfoView { title: s.profile_title, support_url, announcements, link_login: s.portal_link_login,
/// telegram_login: s.portal_telegram_login }` (cloned from `s`).
pub fn portal_info_view(s: &PanelSettings) -> PortalInfoView {
    todo!()
}

/// Telegram widget fields as text: a JSON string as it is, a number or bool by `to_string()`,
/// anything else left out.
pub fn telegram_fields(m: HashMap<String, Value>) -> BTreeMap<String, String> {
    todo!()
}
