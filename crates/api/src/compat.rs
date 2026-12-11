//! The Marzban API (0.8) for old bots and scripts, over the same use cases and rights as API
//! v1: `/api/admin/token`, `/api/admin`, `/api/users`, `/api/user…`, `/api/system`. Only on
//! the admin listener and only with `MARZBAN_COMPAT_API=true`. Tokens are our access tokens;
//! an admin with TOTP cannot log in here (Marzban has no place for the code).

use axum::extract::{Form, Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::DateTime;
use panel_app::iam::LoginInput;
use panel_app::ports::UserQuery;
use panel_app::subscribers::{NewUserInput, UserPatchInput};
use panel_kernel::{ResetStrategy, UnixTime};
use panel_subscribers::{Protocol, User, UserStatus};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{ApiError, ApiResult, Auth, ClientIp, Shared};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/admin/token", post(token))
        .route("/admin", get(admin))
        .route("/users", get(users))
        .route("/user", post(create))
        .route("/user/{username}", get(get_one).put(modify).delete(remove))
        .route("/user/{username}/reset", post(reset))
        .route("/user/{username}/revoke_sub", post(revoke_sub))
        .route("/system", get(system))
}

/// Marzban's datetimes: naive UTC ISO 8601.
pub fn iso(t: UnixTime) -> String {
    DateTime::from_timestamp(t.secs(), 0).map(|d| d.format("%Y-%m-%dT%H:%M:%S").to_string()).unwrap_or_default()
}

/// What a Marzban `UserResponse` says, from our user.
pub struct MzView<'a> {
    pub user: &'a User,
    pub owner: Option<String>,
    pub links: Vec<String>,
    pub subscription_url: String,
}

/// A user as Marzban 0.8 shows it. Fields: `username`; `status` (our status name);
/// `used_traffic`, `lifetime_used_traffic` (bytes); `data_limit` (bytes or null);
/// `data_limit_reset_strategy` (our strategy name); `expire` (unix seconds or null); `note`;
/// `online_at`, `created_at`, `on_hold_timeout` (`iso(..)` or null); `on_hold_expire_duration`
/// (seconds or null); `auto_delete_in_days`; `proxies`: `{"vless": {"id": uuid, "flow": ""},
/// "vmess": {"id": uuid}, "trojan": {"password": p}, "shadowsocks": {"password": key, "method":
/// "2022-blake3-aes-256-gcm"}}` from the credentials; `inbounds`: `{}`; `excluded_inbounds`: `{}`;
/// `links`; `subscription_url`; `sub_updated_at`: null; `sub_last_user_agent`: null;
/// `admin`: `{"username": owner}` or null.
pub fn mz_user(v: &MzView<'_>) -> Value {
    let s = v.user.state();
    let secret = |p: Protocol| s.credentials.iter().find(|c| c.protocol == p).map(|c| c.secret.clone()).unwrap_or_default();
    json!({
        "username": s.username.as_str(),
        "status": s.status.as_str(),
        "used_traffic": s.used.get(),
        "lifetime_used_traffic": s.lifetime.get(),
        "data_limit": s.data_limit.map(|b| b.get()),
        "data_limit_reset_strategy": s.reset.as_str(),
        "expire": s.expire_at.map(|t| t.secs()),
        "note": s.note,
        "online_at": s.online_at.map(iso),
        "created_at": iso(s.created_at),
        "on_hold_timeout": s.on_hold_until.map(iso),
        "on_hold_expire_duration": s.on_hold_duration,
        "auto_delete_in_days": s.auto_delete_days,
        "proxies": {
            "vless": { "id": secret(Protocol::Vless), "flow": "" },
            "vmess": { "id": secret(Protocol::Vmess) },
            "trojan": { "password": secret(Protocol::Trojan) },
            "shadowsocks": { "password": secret(Protocol::Shadowsocks), "method": "2022-blake3-aes-256-gcm" },
        },
        "inbounds": {},
        "excluded_inbounds": {},
        "links": v.links,
        "subscription_url": v.subscription_url,
        "sub_updated_at": null,
        "sub_last_user_agent": null,
        "admin": v.owner.as_ref().map(|o| json!({ "username": o })),
    })
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn token(State(app): State<Shared>, ClientIp(ip): ClientIp, Form(f): Form<LoginForm>) -> ApiResult<Json<Value>> {
    let input = LoginInput { username: f.username, password: f.password, totp: None, ip, user_agent: Some("marzban-compat".into()) };
    let (tokens, _) = app.login(&input).await?;
    Ok(Json(json!({ "access_token": tokens.access_token, "token_type": "bearer" })))
}

async fn admin(Auth(actor): Auth) -> Json<Value> {
    let a = actor.admin.state();
    Json(json!({ "username": a.username.as_str(), "is_sudo": actor.is_owner(), "telegram_id": a.telegram_id, "discord_webhook": null, "users_usage": 0 }))
}

async fn view(app: &Shared, actor: &panel_app::Actor, user: &User) -> ApiResult<Value> {
    let links = app.user_share_links(actor, user.id()).await?;
    let subscription_url = app.user_subscriptions(actor, user.id()).await?.into_iter().next().unwrap_or_default();
    let owner = match user.owner() {
        Some(id) if id == actor.admin.id() => Some(actor.admin.username().to_string()),
        Some(id) => app.admins.get(id).await.ok().flatten().map(|a| a.username().to_string()),
        None => None,
    };
    Ok(mz_user(&MzView { user, owner, links, subscription_url }))
}

#[derive(Deserialize)]
struct UsersQuery {
    offset: Option<i64>,
    limit: Option<i64>,
    username: Option<String>,
    search: Option<String>,
    status: Option<String>,
}

async fn users(State(app): State<Shared>, Auth(actor): Auth, Query(q): Query<UsersQuery>) -> ApiResult<Json<Value>> {
    let query = UserQuery { status: q.status.as_deref().and_then(UserStatus::parse), search: q.search.or(q.username), ..Default::default() };
    let (offset, limit) = crate::dto::paging(q.offset, q.limit);
    let (list, total) = app.list_users(&actor, query, offset, limit).await?;
    let mut out = Vec::with_capacity(list.len());
    for u in &list {
        out.push(view(&app, &actor, u).await?);
    }
    Ok(Json(json!({ "users": out, "total": total })))
}

async fn get_one(State(app): State<Shared>, Auth(actor): Auth, Path(username): Path<String>) -> ApiResult<Json<Value>> {
    let user = app.find_user(&actor, &username).await?;
    Ok(Json(view(&app, &actor, &user).await?))
}

/// Marzban's limits: 0 means none.
fn limit(v: Option<i64>) -> Option<i64> {
    v.filter(|x| *x > 0)
}

fn reset_of(s: Option<&str>) -> Option<ResetStrategy> {
    s.and_then(ResetStrategy::parse)
}

fn on_hold_until(s: Option<&str>) -> Option<i64> {
    let s = s?;
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|t| t.and_utc().timestamp())
}

#[derive(Deserialize)]
struct CreateBody {
    username: String,
    data_limit: Option<i64>,
    expire: Option<i64>,
    data_limit_reset_strategy: Option<String>,
    note: Option<String>,
    status: Option<String>,
    on_hold_expire_duration: Option<i64>,
    on_hold_timeout: Option<String>,
    auto_delete_in_days: Option<i64>,
}

async fn create(State(app): State<Shared>, Auth(actor): Auth, Json(b): Json<CreateBody>) -> ApiResult<Json<Value>> {
    let on_hold = b.status.as_deref() == Some("on_hold");
    let input = NewUserInput {
        username: b.username,
        data_limit: limit(b.data_limit),
        reset: reset_of(b.data_limit_reset_strategy.as_deref()).unwrap_or(ResetStrategy::NoReset),
        expire_at: if on_hold { None } else { limit(b.expire) },
        on_hold_duration: if on_hold { limit(b.on_hold_expire_duration) } else { None },
        on_hold_until: if on_hold { on_hold_until(b.on_hold_timeout.as_deref()) } else { None },
        note: b.note,
        auto_delete_days: b.auto_delete_in_days,
        ..Default::default()
    };
    if on_hold && input.on_hold_duration.is_none() {
        return Err(ApiError::from(panel_app::AppError::invalid("on_hold needs on_hold_expire_duration")));
    }
    let user = app.create_user(&actor, &input).await?;
    Ok(Json(view(&app, &actor, &user).await?))
}

#[derive(Deserialize)]
struct ModifyBody {
    data_limit: Option<i64>,
    expire: Option<i64>,
    data_limit_reset_strategy: Option<String>,
    note: Option<String>,
    status: Option<String>,
    auto_delete_in_days: Option<i64>,
}

async fn modify(State(app): State<Shared>, Auth(actor): Auth, Path(username): Path<String>, Json(b): Json<ModifyBody>) -> ApiResult<Json<Value>> {
    let user = app.find_user(&actor, &username).await?;
    let patch = UserPatchInput {
        data_limit: b.data_limit.map(|v| limit(Some(v))),
        expire_at: b.expire.map(|v| limit(Some(v))),
        reset: reset_of(b.data_limit_reset_strategy.as_deref()),
        note: b.note.map(Some),
        auto_delete_days: b.auto_delete_in_days.map(Some),
        disabled: match b.status.as_deref() {
            Some("disabled") => Some(true),
            Some("active") => Some(false),
            _ => None,
        },
        ..Default::default()
    };
    let user = app.patch_user(&actor, user.id(), &patch).await?;
    Ok(Json(view(&app, &actor, &user).await?))
}

async fn remove(State(app): State<Shared>, Auth(actor): Auth, Path(username): Path<String>) -> ApiResult<Json<Value>> {
    let user = app.find_user(&actor, &username).await?;
    app.delete_user(&actor, user.id()).await?;
    Ok(Json(json!({})))
}

async fn reset(State(app): State<Shared>, Auth(actor): Auth, Path(username): Path<String>) -> ApiResult<Json<Value>> {
    let user = app.find_user(&actor, &username).await?;
    let user = app.reset_traffic(&actor, user.id()).await?;
    Ok(Json(view(&app, &actor, &user).await?))
}

async fn revoke_sub(State(app): State<Shared>, Auth(actor): Auth, Path(username): Path<String>) -> ApiResult<Json<Value>> {
    let user = app.find_user(&actor, &username).await?;
    app.reissue_subscription(&actor, user.id()).await?;
    let user = app.revoke_credentials(&actor, user.id()).await?;
    Ok(Json(view(&app, &actor, &user).await?))
}

async fn system(State(app): State<Shared>, Auth(actor): Auth) -> ApiResult<Json<Value>> {
    let (_, total) = app.list_users(&actor, UserQuery::default(), 0, 1).await?;
    let active = UserQuery { status: Some(UserStatus::Active), ..Default::default() };
    let (_, active) = app.list_users(&actor, active, 0, 1).await?;
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "total_user": total,
        "users_active": active,
        "incoming_bandwidth": 0,
        "outgoing_bandwidth": 0,
    })))
}
