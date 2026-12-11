//! Subscriptions: what `/sub/{token}` answers, the links and devices admins see, and the
//! share entries every format is made of (one per enabled host of an enabled inbound).

use std::collections::HashMap;

use panel_kernel::{UnixTime, UserId};
use panel_network::{InboundProtocol, Security};
use panel_subscribers::{AccessError, Device, DeviceInfo, Protocol, Subscription, User, admit_device};

use crate::formats::{self, EntrySecurity, Format, RemarkVars, ShareEntry};
use crate::prefs::PanelSettings;
use crate::{Actor, App, AppError, AppResult};

impl From<AccessError> for AppError {
    fn from(e: AccessError) -> Self {
        match e {
            AccessError::DeviceLimit => AppError::forbidden(e.to_string()),
            AccessError::BadHwid => AppError::invalid(e.to_string()),
        }
    }
}

/// What a client sent with its request.
#[derive(Clone, Debug, Default)]
pub struct SubRequest {
    /// `?format=`.
    pub format: Option<String>,
    pub user_agent: Option<String>,
    /// From `x-hwid` and friends; `None` when the client sent no `x-hwid`.
    pub device: Option<DeviceInfo>,
}

/// The answer to a client.
#[derive(Clone, Debug)]
pub struct SubResponse {
    pub body: String,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
}

/// `/sub/{token}/info`: the user's state without any configuration.
#[derive(Clone, Debug)]
pub struct SubInfo {
    pub username: String,
    pub status: &'static str,
    pub used_traffic: i64,
    pub data_limit: Option<i64>,
    pub expire_at: Option<UnixTime>,
    pub online_at: Option<UnixTime>,
}

fn not_found() -> AppError {
    AppError::not_found("Subscription not found")
}

impl App {
    /// `{subscription_url}/sub/{token}`, or the path alone without a base.
    pub fn subscription_link(&self, settings: &PanelSettings, token: &str) -> String {
        format!("{}/sub/{token}", settings.subscription_url)
    }

    /// A new link for the user (on creation and on reissue).
    pub(crate) async fn issue_subscription(&self, user: UserId) -> AppResult<Subscription> {
        let s = Subscription::issue(self.access.next_subscription_id().await?, user, self.random.as_ref(), self.now());
        self.access.save_subscription(&s).await?;
        Ok(s)
    }

    /// Revokes every active link of the user and gives a new one; returns it.
    pub(crate) async fn reissue(&self, user: UserId) -> AppResult<String> {
        let now = self.now();
        for mut s in self.access.subscriptions(user).await?.into_iter().filter(Subscription::is_active) {
            s.revoke(now);
            self.access.save_subscription(&s).await?;
        }
        let s = self.issue_subscription(user).await?;
        self.end_marzban_links(user).await?;
        Ok(self.subscription_link(&self.panel_settings().await?, &s.token))
    }

    /// Active links of a user, newest first.
    pub(crate) async fn active_links(&self, user: UserId) -> AppResult<Vec<String>> {
        let settings = self.panel_settings().await?;
        let subs = self.access.subscriptions(user).await?;
        Ok(subs.iter().filter(|s| s.is_active()).map(|s| self.subscription_link(&settings, &s.token)).collect())
    }

    pub async fn user_subscriptions(&self, actor: &Actor, id: UserId) -> AppResult<Vec<String>> {
        self.get_user(actor, id).await?;
        self.active_links(id).await
    }

    /// A user's share links (what the `links` format lists), for admins who see the user.
    pub async fn user_share_links(&self, actor: &Actor, id: UserId) -> AppResult<Vec<String>> {
        let user = self.get_user(actor, id).await?;
        Ok(self.share_entries(&user, self.now()).await?.iter().map(formats::share_link).collect())
    }

    /// A user by name, for admins who see the user.
    pub async fn find_user(&self, actor: &Actor, username: &str) -> AppResult<User> {
        let user = self.users.by_username(username).await?.ok_or_else(|| AppError::not_found("User not found"))?;
        self.get_user(actor, user.id()).await
    }

    pub async fn reissue_subscription(&self, actor: &Actor, id: UserId) -> AppResult<String> {
        self.get_user(actor, id).await?;
        let link = self.reissue(id).await?;
        tracing::info!(user = id.0, admin = actor.admin.username().as_str(), "subscription reissued");
        Ok(link)
    }

    pub async fn user_devices(&self, actor: &Actor, id: UserId) -> AppResult<Vec<Device>> {
        self.get_user(actor, id).await?;
        Ok(self.access.devices(id).await?)
    }

    pub async fn delete_user_device(&self, actor: &Actor, id: UserId, device: i64) -> AppResult<()> {
        self.get_user(actor, id).await?;
        if !self.access.delete_device(id, device).await? {
            return Err(AppError::not_found("Device not found"));
        }
        Ok(())
    }

    /// The active link `token` and its user; 404 for anything else (unknown, revoked).
    pub(crate) async fn active_subscription(&self, token: &str) -> AppResult<(Subscription, User)> {
        let Some(sub) = self.access.subscription_by_token(token).await?.filter(Subscription::is_active) else {
            return self.marzban_subscription(token).await?.ok_or_else(not_found);
        };
        let user = self.users.get(sub.user).await?.ok_or_else(not_found)?;
        Ok((sub, user))
    }

    /// One entry per enabled host of an enabled inbound, in host order.
    pub async fn share_entries(&self, user: &User, now: UnixTime) -> AppResult<Vec<ShareEntry>> {
        let s = user.state();
        let uuid = s.credentials.iter().find(|c| c.protocol == Protocol::Vless).map(|c| c.secret.clone()).unwrap_or_default();
        let inbounds: HashMap<_, _> = self.inbounds.list().await?.into_iter().filter(|i| i.spec().enabled).map(|i| (i.id(), i)).collect();
        let vars = RemarkVars {
            username: s.username.to_string(),
            status: s.status.as_str().to_owned(),
            data_left: s.data_limit.map(|l| (l.get() - s.used.get()).max(0)),
            expire_at: s.expire_at,
            now,
        };
        let mut out = Vec::new();
        for host in self.hosts.list(None).await? {
            let h = host.spec();
            let Some(inbound) = inbounds.get(&h.inbound).filter(|_| h.enabled) else { continue };
            let i = inbound.spec();
            let security = match &i.security {
                Security::Reality(r) => EntrySecurity::Reality {
                    sni: h.sni.clone().or_else(|| r.server_names.first().cloned()).unwrap_or_default(),
                    fingerprint: h.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
                    public_key: r.public_key.clone(),
                    short_id: r.short_ids.first().cloned().unwrap_or_default(),
                },
                Security::Tls(_) => EntrySecurity::Tls {
                    sni: h.sni.clone().unwrap_or_else(|| h.address.clone()),
                    fingerprint: h.fingerprint.clone().unwrap_or_default(),
                },
                Security::Shadowsocks(_) => EntrySecurity::None,
            };
            let secret = |p: Protocol| s.credentials.iter().find(|c| c.protocol == p).map(|c| c.secret.clone());
            let (trojan, ss, vmess) = match (&i.protocol, &i.security) {
                (InboundProtocol::Vless, _) => (None, None, None),
                (InboundProtocol::Trojan, _) => match secret(Protocol::Trojan) {
                    Some(p) => (Some(p), None, None),
                    None => continue,
                },
                (InboundProtocol::Vmess, _) => match secret(Protocol::Vmess) {
                    Some(id) => (None, None, Some(id)),
                    None => continue,
                },
                (InboundProtocol::Shadowsocks, Security::Shadowsocks(server)) => match secret(Protocol::Shadowsocks) {
                    Some(k) => (None, Some(format!("{}:{k}", server.server_key)), None),
                    None => continue,
                },
                (InboundProtocol::Shadowsocks, _) => continue,
            };
            out.push(ShareEntry {
                remark: formats::expand_remark(&h.remark, &vars),
                address: h.address.clone(),
                port: h.port.unwrap_or(i.port),
                uuid: uuid.clone(),
                flow: self.settings.vless_flow.clone(),
                trojan,
                ss,
                vmess,
                security,
            });
        }
        Ok(out)
    }

    /// The answer to `/sub/{token}`: a known device is updated, a new one counts against the
    /// device limit (403 over it); the body in the format the client wants, with the headers
    /// clients show (traffic, expiry, title, update interval, support).
    pub async fn serve_subscription(&self, token: &str, req: SubRequest) -> AppResult<SubResponse> {
        let now = self.now();
        let (mut sub, user) = self.active_subscription(token).await?;
        if let Some(info) = req.device {
            let mut devices = self.access.devices(user.id()).await?;
            let i = admit_device(&mut devices, user.id(), info, user.state().device_limit, now)?;
            self.access.save_device(&devices[i]).await?;
        }
        sub.used(req.user_agent.as_deref(), now);
        self.access.save_subscription(&sub).await?;

        let settings = self.panel_settings().await?;
        let entries = self.share_entries(&user, now).await?;
        let (body, content_type) = match formats::pick_format(req.format.as_deref(), req.user_agent.as_deref().unwrap_or("")) {
            Format::Links => (formats::links_body(&entries), "text/plain; charset=utf-8"),
            Format::SingBox => (formats::singbox_body(&entries), "application/json; charset=utf-8"),
            Format::Clash => (formats::clash_body(&entries), "text/yaml; charset=utf-8"),
            Format::Xray => (formats::xray_body(&entries), "application/json; charset=utf-8"),
        };
        let s = user.state();
        let mut headers = vec![
            ("subscription-userinfo", formats::userinfo_header(s.used.get(), s.data_limit.map(|b| b.get()), s.expire_at)),
            ("profile-title", formats::title_header(&settings.profile_title)),
            ("profile-update-interval", settings.update_interval_hours.to_string()),
        ];
        if let Some(u) = &settings.support_url {
            headers.push(("support-url", u.clone()));
        }
        if let Some(u) = &settings.web_page_url {
            headers.push(("profile-web-page-url", u.clone()));
        }
        Ok(SubResponse { body, content_type, headers })
    }

    /// `/sub/{token}/info`: no device check, no configuration.
    pub async fn subscription_info(&self, token: &str) -> AppResult<SubInfo> {
        let (_, user) = self.active_subscription(token).await?;
        let s = user.state();
        Ok(SubInfo {
            username: s.username.to_string(),
            status: s.status.as_str(),
            used_traffic: s.used.get(),
            data_limit: s.data_limit.map(|b| b.get()),
            expire_at: s.expire_at,
            online_at: s.online_at,
        })
    }
}
