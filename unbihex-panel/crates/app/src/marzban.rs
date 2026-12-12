//! Moving from Marzban: its database comes in as a [`MarzbanDump`] (read by `panel-infra`)
//! and becomes our admins, plans and users. VPN keys stay the same, so clients keep working,
//! and Marzban subscription links keep working too until a link of the user is reissued.

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use panel_catalog::{Plan, PlanSpec};
use panel_iam::{Admin, AdminQuota, NewAdmin, PasswordHash, Role};
use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime, UserId, Username};
use panel_subscribers::{Credential, Protocol, Subscription, User, UserState, UserStatus, generate_credentials};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::events::DomainEvent;
use crate::{App, AppError, AppResult, system_envelopes};

/// A Marzban admin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MzAdmin {
    pub id: i64,
    pub username: String,
    /// bcrypt, as our admins have it.
    pub hashed_password: String,
    pub is_sudo: bool,
    pub telegram_id: Option<i64>,
}

/// A Marzban user with its proxies and next plan.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MzUser {
    pub id: i64,
    pub username: String,
    /// `active`, `disabled`, `limited`, `expired`, `on_hold`.
    pub status: String,
    pub used_traffic: i64,
    /// Traffic counted before earlier resets (`user_usage_logs`).
    pub reset_traffic: i64,
    /// 0 or `None`: unlimited.
    pub data_limit: Option<i64>,
    /// `no_reset`, `day`, `week`, `month`, `year`.
    pub reset_strategy: String,
    /// Unix seconds; 0 or `None`: never.
    pub expire: Option<i64>,
    pub admin_id: Option<i64>,
    pub note: Option<String>,
    pub online_at: Option<UnixTime>,
    pub on_hold_expire_duration: Option<i64>,
    pub on_hold_timeout: Option<UnixTime>,
    pub auto_delete_in_days: Option<i64>,
    pub created_at: Option<UnixTime>,
    pub last_status_change: Option<UnixTime>,
    pub sub_revoked_at: Option<UnixTime>,
    /// `(type, settings)`: `VLESS` `{"id", "flow"}`, `VMess` `{"id"}`, `Trojan` `{"password"}`,
    /// `Shadowsocks` `{"password", "method"}`.
    pub proxies: Vec<(String, Value)>,
    pub next_plan: Option<MzNextPlan>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MzNextPlan {
    pub data_limit: i64,
    /// Seconds of validity.
    pub expire: Option<i64>,
    pub add_remaining_traffic: bool,
}

/// A Marzban user template: it becomes a plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MzTemplate {
    pub name: String,
    pub data_limit: Option<i64>,
    /// Seconds.
    pub expire_duration: Option<i64>,
}

/// What the importer reads from a Marzban database.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MarzbanDump {
    pub admins: Vec<MzAdmin>,
    pub users: Vec<MzUser>,
    pub templates: Vec<MzTemplate>,
    /// `jwt.secret_key`: signs Marzban subscription links.
    pub jwt_secret: Option<String>,
}

/// What an import did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub admins: usize,
    pub plans: usize,
    pub users: usize,
    /// `(name, why)` of everything left out.
    pub skipped: Vec<(String, String)>,
    /// What the owner should know (keys that could not come over).
    pub notes: Vec<String>,
}

/// Unlimited when absent or not positive.
fn positive(v: Option<i64>) -> Option<i64> {
    v.filter(|x| *x > 0)
}

fn status_of(s: &str) -> UserStatus {
    UserStatus::parse(s).unwrap_or(UserStatus::Active)
}

/// Marzban's keys where ours can take them: VLESS and VMess uuids, the Trojan password. Our
/// Shadowsocks is 2022 (a 32-byte key), which Marzban's passwords are not: it stays fresh.
fn credentials_of(proxies: &[(String, Value)], fresh: Vec<Credential>) -> Vec<Credential> {
    let from = |kind: &str, field: &str| {
        proxies.iter().find(|(t, _)| t.eq_ignore_ascii_case(kind)).and_then(|(_, v)| v[field].as_str()).filter(|s| !s.is_empty()).map(str::to_owned)
    };
    fresh
        .into_iter()
        .map(|mut c| {
            let old = match c.protocol {
                Protocol::Vless => from("vless", "id"),
                Protocol::Vmess => from("vmess", "id"),
                Protocol::Trojan => from("trojan", "password"),
                Protocol::Shadowsocks => None,
            };
            if let Some(secret) = old {
                c.secret = secret;
            }
            c
        })
        .collect()
}

/// The user name and creation time a Marzban subscription token carries, when it is signed
/// with `secret`. Two forms: a JWT (HS256, `access: subscription`) and the short one:
/// base64url(`"{username},{unix time}"`) followed by the first 10 characters of
/// base64url(SHA-256(that base64 + secret)).
pub fn marzban_token(token: &str, secret: &str) -> Option<(String, i64)> {
    if token.len() < 15 {
        return None;
    }
    if token.starts_with("eyJ") {
        let mut parts = token.split('.');
        let (header, payload, sig) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let head: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
        if head["alg"] != "HS256" {
            return None;
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(format!("{header}.{payload}").as_bytes());
        mac.verify_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        if claims["access"] != "subscription" {
            return None;
        }
        return Some((claims["sub"].as_str()?.to_owned(), claims["iat"].as_i64()?));
    }
    let (data, sig) = token.split_at(token.len() - 10);
    let digest = Sha256::digest(format!("{data}{secret}").as_bytes());
    let expected = URL_SAFE.encode(digest);
    let expected = expected.get(..10)?;
    // Constant time: the signature is the only secret part.
    let same = expected.bytes().zip(sig.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0 && sig.len() == 10;
    if !same {
        return None;
    }
    let padded = format!("{data}{}", "=".repeat((4 - data.len() % 4) % 4));
    let decoded = String::from_utf8(URL_SAFE.decode(padded).ok()?).ok()?;
    let (name, at) = decoded.rsplit_once(',')?;
    Some((name.to_owned(), at.parse().ok()?))
}

impl App {
    /// A Marzban link of an imported user: signed with the imported secret, made after the
    /// user's last revocation in Marzban, and the user has not had its links reissued here.
    pub(crate) async fn marzban_subscription(&self, token: &str) -> AppResult<Option<(Subscription, User)>> {
        let Some(secret) = self.legacy.marzban_secret().await? else { return Ok(None) };
        let Some((name, made_at)) = marzban_token(token, &secret) else { return Ok(None) };
        let Some(user) = self.users.by_username(&name).await? else { return Ok(None) };
        let Some(revoked_at) = self.legacy.marzban_user(user.id()).await? else { return Ok(None) };
        if revoked_at.is_some_and(|r| made_at < r.secs()) {
            return Ok(None);
        }
        let sub = self.access.subscriptions(user.id()).await?.into_iter().find(Subscription::is_active);
        let sub = match sub {
            Some(s) => s,
            None => self.issue_subscription(user.id()).await?,
        };
        Ok(Some((sub, user)))
    }

    /// Brings a Marzban database in. Names already taken here are left out (and listed);
    /// users of unknown admins go to `fallback_owner` (default: the first owner, which may be a
    /// Marzban sudo admin just brought in). Templates become plans, next plans become plans in
    /// the user's queue (one plan per distinct limit and duration).
    pub async fn import_marzban(&self, dump: &MarzbanDump, fallback_owner: Option<AdminId>) -> AppResult<ImportReport> {
        let now = self.now();
        let mut report = ImportReport::default();
        if let Some(secret) = &dump.jwt_secret {
            self.legacy.set_marzban_secret(secret).await?;
        }

        // Admins: Marzban id → ours.
        let mut admin_ids = std::collections::HashMap::new();
        for a in &dump.admins {
            let Ok(username) = Username::new(&a.username) else {
                report.skipped.push((a.username.clone(), "admin: the name is not valid here".into()));
                continue;
            };
            if let Some(existing) = self.admins.by_username(username.as_str()).await? {
                admin_ids.insert(a.id, existing.id());
                report.skipped.push((a.username.clone(), "admin: the name is taken; its users go to that admin".into()));
                continue;
            }
            if !a.hashed_password.starts_with("$2") {
                report.skipped.push((a.username.clone(), "admin: the password is not bcrypt".into()));
                continue;
            }
            let n = NewAdmin {
                id: self.admins.next_id().await?,
                username,
                password_hash: PasswordHash(a.hashed_password.clone()),
                role: if a.is_sudo { Role::Owner } else { Role::Admin },
                quota: AdminQuota::default(),
                telegram_id: a.telegram_id,
            };
            let mut admin = Admin::create(n, now, false)?;
            let events = system_envelopes(now, admin.take_events().into_iter().map(DomainEvent::Iam));
            self.admins.save(&admin, &events).await?;
            admin_ids.insert(a.id, admin.id());
            report.admins += 1;
        }

        let fallback_owner = match fallback_owner {
            Some(a) => a,
            None => self
                .admins
                .list(0, 100_000, None)
                .await?
                .0
                .into_iter()
                .find(Admin::is_active_owner)
                .map(|a| a.id())
                .ok_or_else(|| AppError::invalid("No owner: set OWNER_USERNAME and OWNER_PASSWORD, or import a Marzban sudo admin"))?,
        };

        // Plans: templates by name, next plans by (limit, days).
        for t in &dump.templates {
            if self.plans.by_name(&t.name).await?.is_some() {
                report.skipped.push((t.name.clone(), "plan: the name is taken".into()));
                continue;
            }
            self.import_plan(&t.name, positive(t.data_limit), positive(t.expire_duration).map(|s| (s / UnixTime::DAY).max(1)), now).await?;
            report.plans += 1;
        }
        let mut next_plans: std::collections::HashMap<(Option<i64>, Option<i64>), PlanId> = std::collections::HashMap::new();

        for u in &dump.users {
            let Ok(username) = Username::new(&u.username) else {
                report.skipped.push((u.username.clone(), "user: the name is not valid here".into()));
                continue;
            };
            if self.users.by_username(username.as_str()).await?.is_some() {
                report.skipped.push((u.username.clone(), "user: the name is taken".into()));
                continue;
            }
            let status = status_of(&u.status);
            let created_at = u.created_at.unwrap_or(now);
            let state = UserState {
                id: self.users.next_id().await?,
                username,
                owner: Some(u.admin_id.and_then(|id| admin_ids.get(&id).copied()).unwrap_or(fallback_owner)),
                status,
                plan: None,
                data_limit: positive(u.data_limit).map(Bytes::new).transpose()?,
                reset: ResetStrategy::parse(&u.reset_strategy).unwrap_or(ResetStrategy::NoReset),
                expire_at: positive(u.expire).map(UnixTime),
                on_hold_duration: if status == UserStatus::OnHold { positive(u.on_hold_expire_duration) } else { None },
                on_hold_until: if status == UserStatus::OnHold { u.on_hold_timeout } else { None },
                device_limit: None,
                ip_limit: None,
                note: u.note.clone().filter(|n| !n.is_empty()),
                telegram_id: None,
                auto_delete_days: u.auto_delete_in_days.filter(|d| *d >= 0),
                status_at: u.last_status_change.unwrap_or(created_at),
                reminded: Vec::new(),
                used: Bytes::new(u.used_traffic.max(0))?,
                lifetime: Bytes::new(u.used_traffic.max(0).saturating_add(u.reset_traffic.max(0)))?,
                traffic_reset_at: created_at,
                online_at: u.online_at,
                created_at,
                updated_at: now,
                credentials: credentials_of(&u.proxies, generate_credentials(self.random.as_ref(), now)),
                queue: Vec::new(),
            };
            let mut user = match User::import(state, now) {
                Ok(user) => user,
                Err(e) => {
                    report.skipped.push((u.username.clone(), format!("user: {e}")));
                    continue;
                }
            };
            if let Some(np) = &u.next_plan {
                let limit = positive(Some(np.data_limit));
                let days = positive(np.expire).map(|s| (s / UnixTime::DAY).max(1));
                let plan = match next_plans.get(&(limit, days)) {
                    Some(p) => *p,
                    None => {
                        let name = format!("Marzban next {} / {}", limit.map_or("∞".into(), |b| format!("{} GB", b >> 30)), days.map_or("∞".into(), |d| format!("{d} d")));
                        let id = match self.plans.by_name(&name).await? {
                            Some(p) => p.id(),
                            None => {
                                report.plans += 1;
                                self.import_plan(&name, limit, days, now).await?
                            }
                        };
                        next_plans.insert((limit, days), id);
                        id
                    }
                };
                user.queue_plan(self.users.next_queue_id().await?, plan, np.add_remaining_traffic, now);
            }
            let events = system_envelopes(now, user.take_events().into_iter().map(DomainEvent::Subscribers));
            self.users.save(&user, &events).await?;
            self.issue_subscription(user.id()).await?;
            self.legacy.set_marzban_user(user.id(), u.sub_revoked_at).await?;
            report.users += 1;
        }
        let with_ss = dump.users.iter().filter(|u| u.proxies.iter().any(|(t, _)| t.eq_ignore_ascii_case("shadowsocks"))).count();
        if with_ss > 0 {
            report.notes.push(format!(
                "{with_ss} users had Shadowsocks keys of Marzban (not Shadowsocks 2022): they got new keys; their Shadowsocks clients need the new subscription"
            ));
        }
        tracing::info!(admins = report.admins, plans = report.plans, users = report.users, skipped = report.skipped.len(), "Marzban import done");
        Ok(report)
    }

    async fn import_plan(&self, name: &str, limit: Option<i64>, days: Option<i64>, now: UnixTime) -> AppResult<PlanId> {
        let spec = PlanSpec {
            name: name.to_owned(),
            data_limit: limit.map(Bytes::new).transpose()?,
            duration_days: days,
            reset: ResetStrategy::NoReset,
            device_limit: None,
            ip_limit: None,
            note: Some("Imported from Marzban".into()),
        };
        let mut plan = Plan::create(self.plans.next_id().await?, spec, now).map_err(|e| AppError::invalid(e.to_string()))?;
        let events = system_envelopes(now, plan.take_events().into_iter().map(DomainEvent::Catalog));
        self.plans.save(&plan, &events).await?;
        Ok(plan.id())
    }

    /// A reissued link ends the user's Marzban links too.
    pub(crate) async fn end_marzban_links(&self, user: UserId) -> AppResult<()> {
        Ok(self.legacy.forget_marzban_user(user).await?)
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;

    use super::*;

    /// Made like Marzban 0.8.4 does (`create_subscription_token`).
    fn short_token(name: &str, at: i64, secret: &str) -> String {
        let data = STANDARD.encode(format!("{name},{at}")).replace('+', "-").replace('/', "_");
        let data = data.trim_end_matches('=');
        let sig = URL_SAFE.encode(Sha256::digest(format!("{data}{secret}").as_bytes()));
        format!("{data}{}", &sig[..10])
    }

    fn jwt(claims: &str, secret: &str) -> String {
        let head = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let body = URL_SAFE_NO_PAD.encode(claims);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{head}.{body}").as_bytes());
        format!("{head}.{body}.{}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn marzban_tokens_are_checked() {
        let t = short_token("alice", 1_700_000_000, "s3cret");
        assert_eq!(marzban_token(&t, "s3cret"), Some(("alice".into(), 1_700_000_000)));
        assert_eq!(marzban_token(&t, "other"), None);
        let mut forged = t.clone();
        forged.replace_range(0..1, if t.starts_with('Y') { "Z" } else { "Y" });
        assert_eq!(marzban_token(&forged, "s3cret"), None);
        assert_eq!(marzban_token("short", "s3cret"), None);

        let j = jwt(r#"{"sub":"bob","access":"subscription","iat":1700000001}"#, "s3cret");
        assert_eq!(marzban_token(&j, "s3cret"), Some(("bob".into(), 1_700_000_001)));
        assert_eq!(marzban_token(&j, "other"), None);
        assert_eq!(marzban_token(&jwt(r#"{"sub":"bob","access":"sudo","iat":1}"#, "s3cret"), "s3cret"), None, "admin tokens are not links");
    }

    #[test]
    fn keys_carry_over_where_they_fit() {
        let fresh = vec![
            Credential { protocol: Protocol::Vless, secret: "new-vless".into(), created_at: UnixTime(1) },
            Credential { protocol: Protocol::Vmess, secret: "new-vmess".into(), created_at: UnixTime(1) },
            Credential { protocol: Protocol::Trojan, secret: "new-trojan".into(), created_at: UnixTime(1) },
            Credential { protocol: Protocol::Shadowsocks, secret: "new-ss".into(), created_at: UnixTime(1) },
        ];
        let proxies = vec![
            ("VLESS".to_owned(), serde_json::json!({ "id": "11111111-2222-3333-4444-555555555555", "flow": "" })),
            ("Shadowsocks".to_owned(), serde_json::json!({ "password": "old", "method": "chacha20-ietf-poly1305" })),
        ];
        let c = credentials_of(&proxies, fresh);
        let secrets: Vec<&str> = c.iter().map(|c| c.secret.as_str()).collect();
        assert_eq!(secrets, vec!["11111111-2222-3333-4444-555555555555", "new-vmess", "new-trojan", "new-ss"]);
    }
}
