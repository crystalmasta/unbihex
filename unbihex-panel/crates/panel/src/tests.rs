//! API scenarios over both routers, on an in-memory database.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use panel_api::Shared;

/// A node connector with a fresh panel certificate.
fn connector() -> std::sync::Arc<panel_core_remote::HttpConnector> {
    std::sync::Arc::new(panel_core_remote::HttpConnector::new(panel_node_proto::tls::Identity::generate("test-panel").unwrap()))
}

/// The owner every test starts with.
const OWNER: (&str, &str) = ("root", "rootpass1");

/// Admin and public routers over one fresh database with the owner made.
async fn app() -> (Router, Router, Shared) {
    let pool = panel_infra::memory().await.unwrap();
    let core = std::sync::Arc::new(panel_core_local::LocalCore::start().await.unwrap());
    let app = crate::build(&pool, "test-secret".into(), panel_app::Settings::default(), core, Vec::new()).await.unwrap();
    app.bootstrap_owner(OWNER.0, OWNER.1).await.unwrap();
    (panel_api::admin_router(app.clone()), panel_api::public_router(app.clone(), 1000, false), app)
}

/// One request; the JSON body of the answer (`Value::Null` when empty).
async fn call(app: &Router, method: &str, uri: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) })
}

/// Logs in; the whole answer (tokens and admin).
async fn login(app: &Router, user: &str, pass: &str) -> Value {
    let (s, v) = call(app, "POST", "/api/v1/auth/login", None, Some(json!({ "username": user, "password": pass }))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// The access token of a login.
async fn token(app: &Router, user: &str, pass: &str) -> String {
    login(app, user, pass).await["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn login_gives_tokens_and_me() {
    let (admin, _, _) = app().await;
    let v = login(&admin, "root", "rootpass1").await;
    assert_eq!(v["token_type"], "bearer");
    assert_eq!(v["expires_in"], 900);
    assert_eq!(v["admin"]["role"], "owner");
    assert_eq!(v["admin"]["username"], "root");

    let access = v["access_token"].as_str().unwrap_or_default();
    let (status, body) = call(&admin, "GET", "/api/v1/me", Some(access), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["username"], "root");

    let (status, body) = call(&admin, "GET", "/api/v1/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn five_wrong_passwords_lock_the_login() {
    let (admin, _, _) = app().await;
    for _ in 0..5 {
        let (status, body) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({
            "username": "root",
            "password": "nope"
        }))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_credentials");
    }

    let (status, body) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({
        "username": "root",
        "password": "rootpass1"
    }))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "too_many_attempts");
}

#[tokio::test]
async fn owner_creates_an_admin_who_cannot_manage_admins() {
    let (admin, _, _state) = app().await;
    let access = token(&admin, "root", "rootpass1").await;

    let (status, body) = call(&admin, "POST", "/api/v1/admins", Some(access.as_str()), Some(json!({
        "username": "reseller",
        "password": "resellerpass",
        "role": "admin",
        "max_users": 10
    }))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["max_users"], 10);
    assert_eq!(body["role"], "admin");

    let r = token(&admin, "reseller", "resellerpass").await;
    let (status, _body) = call(&admin, "GET", "/api/v1/admins", Some(r.as_str()), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = call(&admin, "GET", "/api/v1/admins", Some(access.as_str()), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 2);
}

#[tokio::test]
async fn the_last_owner_stays() {
    let (admin, _, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;

    // PATCH /api/v1/admins/1 with {"disabled": true}
    let (status, _) = call(&admin, "PATCH", "/api/v1/admins/1", Some(&t), Some(json!({"disabled": true}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // PATCH /api/v1/admins/1 with {"role":"admin"}
    let (status, _) = call(&admin, "PATCH", "/api/v1/admins/1", Some(&t), Some(json!({"role":"admin"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // DELETE /api/v1/admins/1
    let (status, _) = call(&admin, "DELETE", "/api/v1/admins/1", Some(&t), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_new_password_ends_other_sessions() {
    let (admin, _, _state) = app().await;
    let a = token(&admin, OWNER.0, OWNER.1).await;
    let b = token(&admin, OWNER.0, OWNER.1).await;

    // POST /api/v1/me/password with current and new passwords
    let (status, _) = call(&admin, "POST", "/api/v1/me/password", Some(&a), Some(json!({
        "current": OWNER.1,
        "new": "newpass123"
    }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // GET /api/v1/me with old token b
    let (status, _) = call(&admin, "GET", "/api/v1/me", Some(&b), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // GET /api/v1/me with new token a
    let (status, _) = call(&admin, "GET", "/api/v1/me", Some(&a), None).await;
    assert_eq!(status, StatusCode::OK);

    // Login with new password
    let _ = login(&admin, OWNER.0, "newpass123").await;
}

#[tokio::test]
async fn refresh_rotates_and_reuse_ends_the_session() {
    let (admin, _, _state) = app().await;
    let v = login(&admin, OWNER.0, OWNER.1).await;
    let r1 = v["refresh_token"].as_str().unwrap();

    // POST /api/v1/auth/refresh with r1
    let (status, body) = call(&admin, "POST", "/api/v1/auth/refresh", None, Some(json!({
        "refresh_token": r1
    }))).await;
    assert_eq!(status, StatusCode::OK);
    let r2 = body["refresh_token"].as_str().unwrap();
    assert_ne!(r1, r2);

    // Refresh with r1 again
    let (status, body) = call(&admin, "POST", "/api/v1/auth/refresh", None, Some(json!({
        "refresh_token": r1
    }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_refresh");

    // Refresh with r2
    let (status, _) = call(&admin, "POST", "/api/v1/auth/refresh", None, Some(json!({
        "refresh_token": r2
    }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn totp_is_required_once_enabled() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let (status, body) = call(&admin, "POST", "/api/v1/auth/totp/setup", Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    let secret = body["secret"].as_str().unwrap().to_owned();
    let code = panel_iam::totp::code_at(&secret, panel_kernel::UnixTime(crate::now())).unwrap();
    let (status, _) = call(&admin, "POST", "/api/v1/auth/totp/enable", Some(&t), Some(json!({ "code": code }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "root", "password": "rootpass1" }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "totp_required");

    let code = panel_iam::totp::code_at(&secret, panel_kernel::UnixTime(crate::now())).unwrap();
    let body = json!({ "username": "root", "password": "rootpass1", "totp": code });
    let (status, _) = call(&admin, "POST", "/api/v1/auth/login", None, Some(body)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_audit_log_records_admin_changes() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let body = json!({ "username": "bob", "password": "bobpassword", "role": "admin" });
    let (status, _) = call(&admin, "POST", "/api/v1/admins", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = call(&admin, "GET", "/api/v1/audit?action=admin.*", Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 2, "bootstrap and create");
    assert_eq!(body["items"][0]["action"], "admin.create");
}

#[tokio::test]
async fn the_public_listener_hides_the_api() {
    let (_admin, public, _state) = app().await;
    assert_eq!(call(&public, "GET", "/api/v1/me", None, None).await, (StatusCode::NOT_FOUND, Value::Null));
    let body = json!({ "username": "root", "password": "rootpass1" });
    let (status, _) = call(&public, "POST", "/api/v1/auth/login", None, Some(body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// Stage 2: users and plans.

#[tokio::test]
async fn owner_creates_a_user_with_credentials() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, "root", "rootpass1").await;

    let body = json!({
        "username": "alice",
        "data_limit": 1000,
        "expire_at": 4102444800i64
    });
    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["status"], "active");
    assert_eq!(body["data_limit"], 1000);
    assert_eq!(body["credentials"].as_array().unwrap().len(), 4);

    let (status, _body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, body) = call(&admin, "GET", "/api/v1/users", Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["username"], "alice");
}

#[tokio::test]
async fn on_hold_and_disabled_users() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, "root", "rootpass1").await;

    let body = json!({
        "username": "hold1",
        "on_hold_duration": 86400
    });
    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["status"], "on_hold");

    let body = json!({
        "username": "off1",
        "disabled": true
    });
    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["status"], "disabled");
    let off1 = body["id"].as_i64().unwrap();

    let body = json!({
        "disabled": false
    });
    let (status, body) = call(&admin, "PATCH", &format!("/api/v1/users/{off1}"), Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "active");

    let (status, body) = call(&admin, "GET", "/api/v1/users?status=on_hold", Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 1);
}

#[tokio::test]
async fn plans_apply_and_queue() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, "root", "rootpass1").await;

    let p = call(&admin, "POST", "/api/v1/plans", Some(&t), Some(json!({
        "name": "month",
        "data_limit": 5000,
        "duration_days": 30
    }))).await.1["id"].as_i64().unwrap();
    let id = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({
        "username": "bob",
        "plan_id": p
    }))).await.1["id"].as_i64().unwrap();
    assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{}", id), Some(&t), None).await.1["data_limit"], 5000);
    assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{}", id), Some(&t), None).await.1["plan_id"], p);
    assert!(call(&admin, "GET", &format!("/api/v1/users/{}", id), Some(&t), None).await.1["expire_at"].as_i64().unwrap() > crate::now());

    let qid = call(&admin, "POST", &format!("/api/v1/users/{}/plans", id), Some(&t), Some(json!({
        "plan_id": p,
        "carry_over": true
    }))).await.1["id"].as_i64().unwrap();
    assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{}/plans", id), Some(&t), None).await.1.as_array().unwrap().len(), 1);
    call(&admin, "DELETE", &format!("/api/v1/users/{}/plans/{}", id, qid), Some(&t), None).await;
    assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{}/plans", id), Some(&t), None).await.1.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn bulk_create_names_users_in_order() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;

    let create_body = json!({
        "prefix":"tg",
        "start":5,
        "count":3,
        "data_limit":10
    });
    let create_response = call(&admin, "POST", "/api/v1/users/bulk-create", Some(&t), Some(create_body)).await;
    assert_eq!(create_response.0, StatusCode::CREATED);
    let create_body: Value = create_response.1;
    assert_eq!(create_body[0]["username"], "tg5");
    assert_eq!(create_body[1]["username"], "tg6");
    assert_eq!(create_body[2]["username"], "tg7");
    assert_eq!(create_body[2]["data_limit"], 10);

    let create_body = json!({
        "prefix":"tg",
        "start":5,
        "count":0,
        "data_limit":10
    });
    let create_response = call(&admin, "POST", "/api/v1/users/bulk-create", Some(&t), Some(create_body)).await;
    assert_eq!(create_response.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn revoke_replaces_credentials() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "carol" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = body["id"].as_i64().unwrap();
    let old = body["credentials"].clone();
    let (status, body) = call(&admin, "POST", &format!("/api/v1/users/{id}/revoke"), Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(body["credentials"], old);
    assert_eq!(body["credentials"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn resellers_see_only_their_users_and_quotas() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let body = json!({ "username": "res", "password": "respassword", "role": "admin", "max_users": 1, "max_traffic": 1000 });
    let (status, body) = call(&admin, "POST", "/api/v1/admins", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let res_id = body["id"].as_i64().unwrap();
    let r = token(&admin, "res", "respassword").await;

    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&r), Some(json!({ "username": "res1", "data_limit": 600 }))).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["owner_id"], res_id);
    let r1 = body["id"].as_i64().unwrap();
    let (status, _) = call(&admin, "POST", "/api/v1/users", Some(&r), Some(json!({ "username": "res2", "data_limit": 100 }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "user quota");

    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "owned1" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let o1 = body["id"].as_i64().unwrap();

    let (_, body) = call(&admin, "GET", "/api/v1/users", Some(&r), None).await;
    assert_eq!(body["total"], 1);
    let (status, _) = call(&admin, "GET", &format!("/api/v1/users/{o1}"), Some(&r), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(&admin, "PATCH", &format!("/api/v1/users/{r1}"), Some(&r), Some(json!({ "data_limit": 2000 }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "traffic quota");
    let (status, _) = call(&admin, "PATCH", &format!("/api/v1/users/{r1}"), Some(&r), Some(json!({ "data_limit": null }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "unlimited is outside the quota");
}

#[tokio::test]
async fn plan_allow_lists_limit_resellers() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let mut ids = Vec::new();
    for name in ["a", "b"] {
        let (status, body) = call(&admin, "POST", "/api/v1/plans", Some(&t), Some(json!({ "name": name }))).await;
        assert_eq!(status, StatusCode::CREATED);
        ids.push(body["id"].as_i64().unwrap());
    }
    let (a, b) = (ids[0], ids[1]);
    let body = json!({ "username": "res", "password": "respassword", "role": "admin" });
    let (status, body) = call(&admin, "POST", "/api/v1/admins", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let res_id = body["id"].as_i64().unwrap();
    let (status, _) = call(&admin, "PUT", &format!("/api/v1/admins/{res_id}/plans"), Some(&t), Some(json!({ "plan_ids": [a] }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let r = token(&admin, "res", "respassword").await;
    let (_, body) = call(&admin, "GET", "/api/v1/plans", Some(&r), None).await;
    assert_eq!(body.as_array().unwrap().len(), 1);
    let (status, _) = call(&admin, "POST", "/api/v1/users", Some(&r), Some(json!({ "username": "planb1", "plan_id": b }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(&admin, "POST", "/api/v1/users", Some(&r), Some(json!({ "username": "plana1", "plan_id": a }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(&admin, "POST", "/api/v1/plans", Some(&r), Some(json!({ "name": "c" }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn bulk_disable_and_extend() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let mut ids = Vec::new();
    for name in ["user1", "user2"] {
        let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": name, "expire_at": 4102444800i64 }))).await;
        assert_eq!(status, StatusCode::CREATED);
        ids.push(body["id"].as_i64().unwrap());
    }
    let (u1, u2) = (ids[0], ids[1]);
    let (status, body) = call(&admin, "POST", "/api/v1/users/bulk", Some(&t), Some(json!({ "ids": [u1, u2, 999], "action": "disable" }))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["done"], json!([u1, u2]));
    assert_eq!(body["failed"][0]["id"], 999);
    assert_eq!(body["failed"][0]["error"], "not_found");
    let (_, body) = call(&admin, "GET", &format!("/api/v1/users/{u1}"), Some(&t), None).await;
    assert_eq!(body["status"], "disabled");

    let (_, body) = call(&admin, "POST", "/api/v1/users/bulk", Some(&t), Some(json!({ "ids": [u1], "action": "add_days", "days": 1 }))).await;
    assert_eq!(body["done"], json!([u1]));
    let (_, body) = call(&admin, "GET", &format!("/api/v1/users/{u1}"), Some(&t), None).await;
    assert_eq!(body["expire_at"], 4102444800i64 + 86400);
}

#[tokio::test]
async fn reset_traffic_and_delete() {
    let (admin, _public, _state) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let (status, body) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "dave" }))).await;
    assert_eq!(status, StatusCode::CREATED);
    let id = body["id"].as_i64().unwrap();
    let (status, body) = call(&admin, "POST", &format!("/api/v1/users/{id}/reset"), Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["used_traffic"], 0);
    let (status, _) = call(&admin, "DELETE", &format!("/api/v1/users/{id}"), Some(&t), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&admin, "GET", &format!("/api/v1/users/{id}"), Some(&t), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = call(&admin, "GET", "/api/v1/audit?action=user.*", Some(&t), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 3, "create, reset, delete");
    assert_eq!(body["items"][0]["action"], "user.delete");
}

// Stage 3: the core follows the panel.

mod core_e2e {
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use unbihex_engine::config::TlsConfig;
    use unbihex_engine::outbound::tls::TlsClient;
    use unbihex_engine::outbound::vless::VlessOutbound;
    use unbihex_engine::outbound::{Outbound, ServerEndpoint};
    use tower::ServiceExt;
    use unbihex_engine::session::{Network, Session};

    use super::*;

    /// A free port outside the ephemeral range, so no other test's listener (they all bind
    /// port 0) takes it over after the inbound on it stops.
    fn free_port() -> u16 {
        loop {
            let port = 20_000 + (rand_suffix() % 20_000) as u16;
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    /// Echoes every TCP connection back.
    async fn tcp_echo() -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// A VLESS client with Vision (the panel's default flow) trusting the inbound's certificate.
    fn client(port: u16, cert: rustls_pki_types::CertificateDer<'static>, uuid: &str) -> VlessOutbound {
        let tls_cfg = TlsConfig {
            enabled: true,
            sni: Some("vless.test".into()),
            alpn: vec![],
            pinned_sha256: vec![],
            allow_insecure: false,
            trusted_sha256: Vec::new(),
            fingerprint: None,
        };
        let tls = TlsClient::with_extra_roots(&tls_cfg, "vless.test", vec![cert]).unwrap();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let endpoint = ServerEndpoint { host: "vless.test".into(), port, addrs: vec![addr], via: None };
        VlessOutbound::from_parts("proxy", *uuid::Uuid::parse_str(uuid).unwrap().as_bytes(), endpoint, Some(tls), Default::default()).with_vision(true)
    }

    fn session(target: std::net::SocketAddr) -> Session {
        Session { network: Network::Tcp, source: None, target: target.into(), inbound_tag: "t".into(), sniffed: None }
    }

    async fn get_user(admin: &Router, t: &str, id: i64) -> Value {
        call(admin, "GET", &format!("/api/v1/users/{id}"), Some(t), None).await.1
    }

    /// The user after traffic collection, once `used_traffic` reaches `bytes` (for up to 5 s):
    /// the relay counts the bytes it wrote back only after the client may already have read them.
    async fn user_after_usage(app: &Shared, admin: &Router, t: &str, id: i64, bytes: u64) -> Value {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            app.collect_usage().await.unwrap();
            let u = get_user(admin, t, id).await;
            if u["used_traffic"] == bytes || tokio::time::Instant::now() > deadline {
                return u;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_core_follows_the_panel() {
        let (admin, _public, app) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;

        // A TLS inbound on a free port, with a self-signed certificate.
        let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("panel-e2e-{}", rand_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        let port = free_port();
        let body = json!({ "tag": "main", "listen": "127.0.0.1", "port": port,
            "security": { "type": "tls", "certificate_file": cert, "key_file": key } });
        let (status, view) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{view}");

        // A user; the outbox brings it into the core.
        let (status, user) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "alice", "data_limit": 1_000_000 }))).await;
        assert_eq!(status, StatusCode::CREATED);
        let id = user["id"].as_i64().unwrap();
        let uuid = user["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == "vless").unwrap()["secret"].as_str().unwrap().to_owned();
        assert_eq!(app.pump_core().await.unwrap(), 1);

        // Through the core to an echo server.
        let echo = tcp_echo().await;
        let ob = client(port, ck.cert.der().clone(), &uuid);
        let mut s = ob.connect_tcp(&session(echo)).await.unwrap();
        s.write_all(&[7u8; 1000]).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; 1000];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, vec![7u8; 1000]);

        // Its traffic reaches the user; it is online while the connection is open.
        let u = user_after_usage(&app, &admin, &t, id, 2000).await;
        assert_eq!(u["used_traffic"], 2000, "1000 up and 1000 down");
        assert!(u["online_at"].as_i64().is_some());
        let (_, online) = call(&admin, "GET", "/api/v1/system/online", Some(&t), None).await;
        assert_eq!(online[0]["user_id"], id);

        // Disabled in the panel: the open connection ends, new ones are refused.
        let (status, _) = call(&admin, "PATCH", &format!("/api/v1/users/{id}"), Some(&t), Some(json!({ "disabled": true }))).await;
        assert_eq!(status, StatusCode::OK);
        app.pump_core().await.unwrap();
        let mut buf = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("still open");
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
        let again = ob.connect_tcp(&session(echo)).await;
        if let Ok(mut s2) = again {
            let _ = s2.write_all(b"x").await;
            let r = tokio::time::timeout(Duration::from_secs(5), s2.read(&mut buf)).await.expect("no answer");
            assert!(matches!(r, Ok(0) | Err(_)), "a disabled user got through");
        }

        // The traffic limit: used up, the user is limited and leaves the core.
        let (status, _) = call(&admin, "PATCH", &format!("/api/v1/users/{id}"), Some(&t), Some(json!({ "disabled": false, "data_limit": 2000 }))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(get_user(&admin, &t, id).await["status"], "limited");
        app.pump_core().await.unwrap();

        // Deleting the inbound stops its listener.
        let (status, _) = call(&admin, "DELETE", &format!("/api/v1/inbounds/{}", view["id"]), Some(&t), None).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // The listener's task ends a moment after the core is told.
        let mut closed = false;
        for _ in 0..30 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(closed, "nobody listens any more");
    }

    fn rand_suffix() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    /// Stage 11: a Trojan inbound takes the user's Trojan password from the panel, carries
    /// traffic to the user, and subscriptions give a trojan:// link for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trojan_users_go_through_the_core() {
        use unbihex_engine::address::TargetAddr;
        use unbihex_engine::outbound::trojan::{CMD_TCP, encode_request, password_hash};

        let (admin, public, app) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("panel-trojan-{}", rand_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        let port = free_port();
        let body = json!({ "tag": "tro", "protocol": "trojan", "listen": "127.0.0.1", "port": port,
            "security": { "type": "tls", "certificate_file": cert, "key_file": key } });
        let (status, inbound) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        assert_eq!((status, inbound["protocol"].as_str()), (StatusCode::CREATED, Some("trojan")), "{inbound}");
        call(&admin, "POST", "/api/v1/hosts", Some(&t), Some(json!({ "inbound_id": inbound["id"], "remark": "TR", "address": "tr.example.com" }))).await;

        let (_, user) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "trudy" }))).await;
        let id = user["id"].as_i64().unwrap();
        let password = user["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == "trojan").unwrap()["secret"].as_str().unwrap().to_owned();
        app.pump_core().await.unwrap();

        let tls_cfg = TlsConfig { enabled: true, sni: Some("vless.test".into()), alpn: vec![], pinned_sha256: vec![], allow_insecure: false, trusted_sha256: Vec::new(), fingerprint: None };
        let tls = TlsClient::with_extra_roots(&tls_cfg, "vless.test", vec![ck.cert.der().clone()]).unwrap();
        let echo = tcp_echo().await;
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut s = tls.connect(tcp).await.unwrap();
        s.write_all(&encode_request(&password_hash(&password), CMD_TCP, &TargetAddr::from(echo)).unwrap()).await.unwrap();
        s.write_all(&[3u8; 700]).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; 700];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, vec![3u8; 700]);
        assert_eq!(user_after_usage(&app, &admin, &t, id, 1400).await["used_traffic"], 1400);

        let (_, links) = call(&admin, "GET", &format!("/api/v1/users/{id}/subscriptions"), Some(&t), None).await;
        let link = links["links"][0].as_str().unwrap().to_owned();
        let token = link.rsplit('/').next().unwrap();
        let (s_qr, qr) = call(&admin, "GET", &format!("/api/v1/users/{id}/subscriptions/qr"), Some(&t), None).await;
        assert_eq!((s_qr, qr["link"].as_str()), (StatusCode::OK, Some(link.as_str())));
        assert!(qr["svg"].as_str().unwrap().starts_with("<?xml") || qr["svg"].as_str().unwrap().contains("<svg"));
        let req = Request::builder().uri(format!("/sub/{token}?format=links")).body(Body::empty()).unwrap();
        let resp = public.clone().oneshot(req).await.unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let decoded = String::from_utf8(base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &body).unwrap()).unwrap();
        assert!(decoded.starts_with(&format!("trojan://{password}@tr.example.com:{port}?type=tcp&security=tls")), "{decoded}");
    }

    /// Shadowsocks 2022: the panel makes the server key, the core serves the users' keys,
    /// subscriptions give `ss://` with `iPSK:uPSK`; with `SINGBOX_BIN` set, sing-box carries
    /// traffic through it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shadowsocks_users_go_through_the_core() {
        use base64::Engine;
        let (admin, public, app) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let port = free_port();
        let body = json!({ "tag": "ss", "protocol": "shadowsocks", "listen": "127.0.0.1", "port": port, "security": { "type": "shadowsocks" } });
        let (status, inbound) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{inbound}");
        let server_key = inbound["security"]["server_key"].as_str().unwrap().to_owned();
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&server_key).unwrap().len(), 32);
        let bad = json!({ "tag": "bad", "protocol": "shadowsocks", "listen": "127.0.0.1", "port": port + 1,
            "security": { "type": "tls", "certificate_file": "c", "key_file": "k" } });
        assert_eq!(call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
        call(&admin, "POST", "/api/v1/hosts", Some(&t), Some(json!({ "inbound_id": inbound["id"], "remark": "SS", "address": "127.0.0.1" }))).await;
        let (_, user) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "sasha" }))).await;
        let id = user["id"].as_i64().unwrap();
        let user_key = user["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == "shadowsocks").unwrap()["secret"].as_str().unwrap().to_owned();
        app.pump_core().await.unwrap();
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok(), "the core listens");

        let (_, links) = call(&admin, "GET", &format!("/api/v1/users/{id}/subscriptions"), Some(&t), None).await;
        let token = links["links"][0].as_str().unwrap().rsplit('/').next().unwrap().to_owned();
        let req = Request::builder().uri(format!("/sub/{token}?format=singbox")).body(Body::empty()).unwrap();
        let body = public.clone().oneshot(req).await.unwrap().into_body().collect().await.unwrap().to_bytes();
        let sb: Value = serde_json::from_slice(&body).unwrap();
        let ob = sb["outbounds"].as_array().unwrap().iter().find(|o| o["type"] == "shadowsocks").unwrap().clone();
        assert_eq!(ob["password"].as_str(), Some(format!("{server_key}:{user_key}").as_str()));

        let Some(bin) = std::env::var("SINGBOX_BIN").ok().filter(|p| !p.is_empty()) else { return };
        let socks = free_port();
        let dir = std::env::temp_dir().join(format!("panel-ss-sb-{}", rand_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut out = ob;
        out["server_port"] = json!(port);
        let config = json!({ "log": {"level": "warn"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": socks}], "outbounds": [out] });
        std::fs::write(dir.join("c.json"), serde_json::to_vec(&config).unwrap()).unwrap();
        let mut child = std::process::Command::new(bin).arg("run").arg("-c").arg(dir.join("c.json")).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let echo = tcp_echo().await;
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", socks)).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut r2 = [0u8; 2];
        s.read_exact(&mut r2).await.unwrap();
        let std::net::SocketAddr::V4(v4) = echo else { panic!() };
        let mut req = vec![5, 1, 0, 1];
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        s.write_all(&[8u8; 600]).await.unwrap();
        let mut back = vec![0u8; 600];
        let got = tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await;
        let _ = child.kill();
        let _ = child.wait();
        got.unwrap().unwrap();
        assert_eq!(back, vec![8u8; 600]);
        assert_eq!(user_after_usage(&app, &admin, &t, id, 1200).await["used_traffic"], 1200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// VMess: the user's VMess id from the panel goes into the core; a VMess client gets
    /// through, and the subscription has a vmess:// link.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vmess_users_go_through_the_core() {
        use std::sync::Arc;
        use unbihex_engine::config::VmessConfig;
        use unbihex_engine::net::SocketFactory;
        use unbihex_engine::outbound::vmess::VmessOutbound;

        let (admin, _public, app) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("panel-vmess-{}", rand_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        let port = free_port();
        let body = json!({ "tag": "vm", "protocol": "vmess", "listen": "127.0.0.1", "port": port,
            "security": { "type": "tls", "certificate_file": cert, "key_file": key } });
        let (status, inbound) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{inbound}");
        call(&admin, "POST", "/api/v1/hosts", Some(&t), Some(json!({ "inbound_id": inbound["id"], "remark": "VM", "address": "vm.example.com" }))).await;
        let (_, user) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "vera" }))).await;
        let id = user["id"].as_i64().unwrap();
        let vmess_id = user["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == "vmess").unwrap()["secret"].as_str().unwrap().to_owned();
        app.pump_core().await.unwrap();

        let cfg: VmessConfig = serde_json::from_value(json!({ "tag": "vm", "server": "vless.test", "port": port, "uuid": vmess_id,
            "security": "aes-128-gcm", "tls": { "enabled": true, "sni": "vless.test" } })).unwrap();
        let ep = ServerEndpoint { host: "vless.test".into(), port, addrs: vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))], via: None };
        let ob = VmessOutbound::new(&cfg, ep, Arc::new(SocketFactory::default())).unwrap().with_extra_roots(&cfg, vec![ck.cert.der().clone()]).unwrap();
        let echo = tcp_echo().await;
        let mut s = ob.connect_tcp(&session(echo)).await.unwrap();
        s.write_all(&[6u8; 500]).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; 500];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(back, vec![6u8; 500]);
        assert_eq!(user_after_usage(&app, &admin, &t, id, 1000).await["used_traffic"], 1000);
        let (_, links) = call(&admin, "GET", &format!("/api/v1/users/{id}/subscriptions"), Some(&t), None).await;
        assert!(links["links"][0].is_string());
        let shared = app.user_share_links(&panel_app::Actor { admin: app.cli_admins().await.unwrap().remove(0), session: String::new(), ip: None }, panel_kernel::UserId(id)).await.unwrap();
        assert!(shared[0].starts_with("vmess://"), "{shared:?}");
    }

    /// Stage 7: a node over pinned HTTPS runs the inbounds and users the panel gives it; its
    /// traffic counts with the node's coefficient; a node with another certificate is refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_runs_what_the_panel_gives_it() {
        use panel_node_proto::tls::Identity;

        let panel_id = Identity::generate("test-panel").unwrap();
        let node_id = Identity::generate("unbihex-node").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_port = listener.local_addr().unwrap().port();
        let node_state = std::sync::Arc::new(unbihex_node::api::NodeState::new(panel_core_local::LocalCore::start().await.unwrap()));
        let (nid, pfp, ns) = (node_id.clone(), panel_id.fingerprint(), node_state.clone());
        let server = tokio::spawn(async move { unbihex_node::server::serve(listener, &nid, &pfp, unbihex_node::api::router(ns)).await });

        let pool = panel_infra::memory().await.unwrap();
        let settings = panel_app::Settings { local_core: false, ..Default::default() };
        let local = std::sync::Arc::new(panel_core_local::LocalCore::start().await.unwrap());
        let connector = std::sync::Arc::new(panel_core_remote::HttpConnector::new(panel_id.clone()));
        let sender = std::sync::Arc::new(panel_infra::HttpSender::new(None).unwrap());
        let clock = std::sync::Arc::new(panel_infra::SystemClock);
        let app = crate::build_with(&pool, "test-secret".into(), settings, crate::Outside { core: local, alerts: Vec::new(), clock, sender, connector });
        app.bootstrap_owner(OWNER.0, OWNER.1).await.unwrap();
        let admin = panel_api::admin_router(app.clone());
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, cert) = call(&admin, "GET", "/api/v1/nodes/panel-cert", Some(&t), None).await;
        assert_eq!(cert["sha256"].as_str(), Some(panel_id.fingerprint().as_str()));

        let ck = rcgen::generate_simple_self_signed(vec!["vless.test".into()]).unwrap();
        let dir = std::env::temp_dir().join(format!("panel-node-e2e-{}", rand_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (certf, keyf) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&certf, ck.cert.pem()).unwrap();
        std::fs::write(&keyf, ck.signing_key.serialize_pem()).unwrap();
        let port = free_port();
        let body = json!({ "tag": "edge", "listen": "127.0.0.1", "port": port,
            "security": { "type": "tls", "certificate_file": certf, "key_file": keyf } });
        let (status, inbound) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{inbound}");

        let node = json!({ "name": "n1", "address": "127.0.0.1", "api_port": api_port, "cert_sha256": node_id.fingerprint(),
            "usage_permille": 2000, "inbound_ids": [inbound["id"]] });
        let (status, n1) = call(&admin, "POST", "/api/v1/nodes", Some(&t), Some(node.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{n1}");
        let mut forged = node.clone();
        forged["name"] = json!("forged");
        forged["cert_sha256"] = json!("00".repeat(32));
        assert_eq!(call(&admin, "POST", "/api/v1/nodes", Some(&t), Some(forged)).await.0, StatusCode::CREATED);

        assert_eq!(app.check_nodes().await.unwrap(), 1, "only the node with the pinned certificate");
        let (_, nodes) = call(&admin, "GET", "/api/v1/nodes", Some(&t), None).await;
        assert_eq!((nodes[0]["connected"].as_bool(), nodes[1]["connected"].as_bool()), (Some(true), Some(false)));
        assert_eq!(nodes[0]["info"]["version"].as_str(), Some(env!("CARGO_PKG_VERSION")));
        assert!(nodes[1]["error"].as_str().is_some());
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok(), "the node runs the inbound");

        let (_, user) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "nora" }))).await;
        let id = user["id"].as_i64().unwrap();
        let uuid = user["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == "vless").unwrap()["secret"].as_str().unwrap().to_owned();
        app.pump_core().await.unwrap();

        let echo = tcp_echo().await;
        let ob = client(port, ck.cert.der().clone(), &uuid);
        let mut s = ob.connect_tcp(&session(echo)).await.unwrap();
        s.write_all(&[9u8; 1000]).await.unwrap();
        s.flush().await.unwrap();
        let mut back = vec![0u8; 1000];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await.unwrap().unwrap();

        assert_eq!(user_after_usage(&app, &admin, &t, id, 4000).await["used_traffic"], 4000, "2000 bytes times 2");
        app.collect_usage().await.unwrap();
        assert_eq!(get_user(&admin, &t, id).await["used_traffic"], 4000, "a batch counts once");

        // Disabled: the node cuts the connection.
        call(&admin, "PATCH", &format!("/api/v1/users/{id}"), Some(&t), Some(json!({ "disabled": true }))).await;
        app.pump_core().await.unwrap();
        let mut buf = [0u8; 1];
        let r = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await.expect("still open");
        assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");

        // The node goes away: the panel goes on and marks it.
        server.abort();
        let _ = server.await;
        node_state.core.shutdown().await;
        call(&admin, "PATCH", &format!("/api/v1/users/{id}"), Some(&t), Some(json!({ "disabled": false }))).await;
        app.pump_core().await.unwrap();
        assert_eq!(app.check_nodes().await.unwrap(), 0);
        let (_, nodes) = call(&admin, "GET", "/api/v1/nodes", Some(&t), None).await;
        assert_eq!(nodes[0]["connected"].as_bool(), Some(false));
    }
}

#[tokio::test]
async fn reality_inbounds_get_keys_and_never_show_the_private_one() {
    let (admin, _public, _app) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let body = json!({ "tag": "reality", "listen": "127.0.0.1", "port": port,
        "security": { "type": "reality", "dest": "www.example.com:443", "server_names": ["www.example.com"] } });
    let (status, v) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["security"]["type"], "reality");
    assert_eq!(v["security"]["public_key"].as_str().unwrap().len(), 43, "32 bytes in base64url");
    assert_eq!(v["security"]["short_ids"].as_array().unwrap()[0].as_str().unwrap().len(), 8);
    assert!(v.to_string().find("private").is_none(), "the private key stays in the panel");
    let (status, _) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "tag in use");
    let bad = json!({ "tag": "x", "port": 443, "security": { "type": "reality", "dest": "no-port", "server_names": ["a"] } });
    let (status, b) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(bad)).await;
    assert_eq!((status, b["message"].as_str()), (StatusCode::BAD_REQUEST, Some("REALITY dest must be host:port")));

    let r = token(&admin, OWNER.0, OWNER.1).await;
    let (status, list) = call(&admin, "GET", "/api/v1/inbounds", Some(&r), None).await;
    assert_eq!((status, list.as_array().unwrap().len()), (StatusCode::OK, 1));
}

#[tokio::test]
async fn hosts_belong_to_inbounds_and_go_with_them() {
    let (admin, _public, _app) = app().await;
    let t = token(&admin, OWNER.0, OWNER.1).await;
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let body = json!({ "tag": "main", "listen": "127.0.0.1", "port": port,
        "security": { "type": "reality", "dest": "www.example.com:443", "server_names": ["www.example.com"] } });
    let (_, inbound) = call(&admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
    let iid = inbound["id"].as_i64().unwrap();

    let host = json!({ "inbound_id": iid, "remark": "NL {USERNAME}", "address": "nl.example.com", "fingerprint": "chrome" });
    let (status, h) = call(&admin, "POST", "/api/v1/hosts", Some(&t), Some(host)).await;
    assert_eq!(status, StatusCode::CREATED, "{h}");
    assert_eq!((h["port"].clone(), h["enabled"].clone()), (Value::Null, json!(true)));
    let hid = h["id"].as_i64().unwrap();
    let (status, _) = call(&admin, "POST", "/api/v1/hosts", Some(&t), Some(json!({ "inbound_id": 999, "remark": "x", "address": "a" }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "no such inbound");

    let changed = json!({ "inbound_id": iid, "remark": "NL", "address": "1.2.3.4", "port": 8443 });
    let (status, h) = call(&admin, "PUT", &format!("/api/v1/hosts/{hid}"), Some(&t), Some(changed)).await;
    assert_eq!((status, h["port"].clone(), h["address"].clone()), (StatusCode::OK, json!(8443), json!("1.2.3.4")));
    let (_, list) = call(&admin, "GET", &format!("/api/v1/hosts?inbound_id={iid}"), Some(&t), None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    let (status, _) = call(&admin, "DELETE", &format!("/api/v1/inbounds/{iid}"), Some(&t), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = call(&admin, "GET", "/api/v1/hosts", Some(&t), None).await;
    assert!(list.as_array().unwrap().is_empty(), "hosts go with their inbound");
    let (_, audit) = call(&admin, "GET", "/api/v1/audit?action=inbound.*", Some(&t), None).await;
    assert_eq!(audit["total"], 2, "create and delete");
}

// Stage 4: subscriptions and the portal.

mod access {
    use axum::http::HeaderMap;
    use base64::Engine;

    use super::*;

    /// A GET with headers, from 10.0.0.1; status, headers and the body as text.
    async fn get_raw(app: &Router, uri: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, String) {
        let mut req = Request::builder().method("GET").uri(uri);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let mut req = req.body(Body::empty()).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([10, 0, 0, 1], 5000))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let (status, h) = (resp.status(), resp.headers().clone());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, h, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The owner's token and a user `alice` (device limit 1) behind a REALITY inbound with one host.
    async fn setup(admin: &Router) -> (String, i64) {
        let t = token(admin, OWNER.0, OWNER.1).await;
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let body = json!({ "tag": "main", "listen": "127.0.0.1", "port": port,
            "security": { "type": "reality", "dest": "www.example.com:443", "server_names": ["www.example.com"] } });
        let (_, inbound) = call(admin, "POST", "/api/v1/inbounds", Some(&t), Some(body)).await;
        let host = json!({ "inbound_id": inbound["id"], "remark": "NL {USERNAME}", "address": "nl.example.com", "port": 443 });
        assert_eq!(call(admin, "POST", "/api/v1/hosts", Some(&t), Some(host)).await.0, StatusCode::CREATED);
        let (status, user) = call(admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "alice", "device_limit": 1, "data_limit": 5000 }))).await;
        assert_eq!(status, StatusCode::CREATED);
        (t, user["id"].as_i64().unwrap())
    }

    async fn link_of(admin: &Router, t: &str, id: i64) -> String {
        let (status, v) = call(admin, "GET", &format!("/api/v1/users/{id}/subscriptions"), Some(t), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["links"][0].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn subscriptions_carry_links_headers_and_count_devices() {
        let (admin, public, _app) = app().await;
        let (t, id) = setup(&admin).await;
        let link = link_of(&admin, &t, id).await;
        assert!(link.starts_with("/sub/") && link.len() == 5 + 32, "{link}");

        let dev1 = [("user-agent", "v2rayNG/1.9"), ("x-hwid", "dev-1"), ("x-device-os", "Android"), ("x-device-model", "Pixel")];
        let (status, h, body) = get_raw(&public, &link, &dev1).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(h["subscription-userinfo"], "upload=0; download=0; total=5000; expire=0");
        assert_eq!(h["profile-title"], "base64:VW5iaWhleA==", "Unbihex");
        assert_eq!(h["profile-update-interval"], "12");
        assert_eq!(h["cache-control"], "no-store");
        let links = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(body.trim()).unwrap()).unwrap();
        assert!(links.starts_with("vless://") && links.contains("@nl.example.com:443?") && links.contains("security=reality") && links.ends_with("#NL%20alice"), "{links}");

        let (status, h, body) = get_raw(&public, &format!("{link}?format=clash"), &dev1).await;
        assert_eq!((status, h["content-type"].to_str().unwrap()), (StatusCode::OK, "text/yaml; charset=utf-8"));
        assert!(body.starts_with("proxies:\n"));
        let (_, h, body) = get_raw(&public, &link, &[("user-agent", "sing-box 1.11"), ("x-hwid", "dev-1")]).await;
        assert!(h["content-type"].to_str().unwrap().starts_with("application/json"));
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["outbounds"][1]["server"], "nl.example.com");

        // One device allowed: a second one is refused, the first keeps working.
        let (status, _, _) = get_raw(&public, &link, &[("x-hwid", "dev-2")]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(get_raw(&public, &link, &dev1).await.0, StatusCode::OK);
        let (_, devices) = call(&admin, "GET", &format!("/api/v1/users/{id}/devices"), Some(&t), None).await;
        assert_eq!((devices[0]["os"].clone(), devices[0]["model"].clone()), (json!("Android"), json!("Pixel")));
        assert!(devices[0].get("hwid").is_none(), "the hwid is not shown");

        let (status, _, info) = get_raw(&public, &format!("{link}/info"), &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(serde_json::from_str::<Value>(&info).unwrap()["username"], "alice");
        assert_eq!(get_raw(&public, "/sub/not-a-real-token", &[]).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_portal_logs_in_with_the_link_and_reissues_it() {
        let (admin, public, _app) = app().await;
        let (t, id) = setup(&admin).await;
        let link = link_of(&admin, &t, id).await;

        let (status, v) = call(&public, "POST", "/portal/api/login", None, Some(json!({ "link": "https://x/sub/wrong" }))).await;
        assert_eq!((status, v["error"].clone()), (StatusCode::UNAUTHORIZED, json!("invalid_link")));
        let (status, v) = call(&public, "POST", "/portal/api/login", None, Some(json!({ "link": format!("https://sub.example.com{link}") }))).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let p = v["token"].as_str().unwrap().to_owned();

        let (_, me) = call(&public, "GET", "/portal/api/me", Some(&p), None).await;
        assert_eq!((me["username"].clone(), me["data_limit"].clone()), (json!("alice"), json!(5000)));
        assert!(me.get("credentials").is_none() && me.get("note").is_none(), "only what the user needs");
        assert_eq!(call(&admin, "GET", "/api/v1/me", Some(&p), None).await.0, StatusCode::UNAUTHORIZED, "a portal token is no admin token");
        assert_eq!(call(&public, "GET", "/portal/api/me", Some(&t), None).await.0, StatusCode::UNAUTHORIZED, "an admin token is no portal token");

        let (_, links) = call(&public, "GET", "/portal/api/subscription", Some(&p), None).await;
        assert_eq!(links["links"][0], json!(link));
        let (status, new) = call(&public, "POST", "/portal/api/subscription/reissue", Some(&p), None).await;
        assert_eq!(status, StatusCode::OK);
        let new = new["link"].as_str().unwrap().to_owned();
        assert_ne!(new, link);
        assert_eq!(get_raw(&public, &link, &[]).await.0, StatusCode::NOT_FOUND, "the old link stopped working");
        assert_eq!(get_raw(&public, &new, &[]).await.0, StatusCode::OK);

        get_raw(&public, &new, &[("x-hwid", "phone")]).await;
        let (_, devices) = call(&public, "GET", "/portal/api/devices", Some(&p), None).await;
        let did = devices[0]["id"].as_i64().unwrap();
        assert_eq!(call(&public, "DELETE", &format!("/portal/api/devices/{did}"), Some(&p), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(get_raw(&public, &new, &[("x-hwid", "laptop")]).await.0, StatusCode::OK, "the place is free again");

        let (_, info) = call(&public, "GET", "/portal/api/info", None, None).await;
        assert_eq!((info["link_login"].clone(), info["telegram_login"].clone()), (json!(true), json!(false)));
        assert_eq!(call(&public, "POST", "/portal/api/logout", Some(&p), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(call(&public, "GET", "/portal/api/me", Some(&p), None).await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_portal_takes_a_password_when_allowed() {
        let (admin, public, _) = app().await;
        let (t, id) = setup(&admin).await;
        let login = |name: &'static str, pass: &'static str| {
            let public = public.clone();
            async move { call(&public, "POST", "/portal/api/login/password", None, Some(json!({ "username": name, "password": pass }))).await }
        };
        assert_eq!(login("alice", "portalpass1").await.0, StatusCode::FORBIDDEN, "off by default");
        let (_, mut s) = call(&admin, "GET", "/api/v1/settings", Some(&t), None).await;
        s["portal_password_login"] = json!(true);
        assert_eq!(call(&admin, "PUT", "/api/v1/settings", Some(&t), Some(s)).await.0, StatusCode::OK);
        assert_eq!(login("alice", "portalpass1").await.0, StatusCode::UNAUTHORIZED, "no password yet");
        assert_eq!(call(&admin, "POST", &format!("/api/v1/users/{id}/portal-password"), Some(&t), Some(json!({ "password": "short" }))).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(call(&admin, "POST", &format!("/api/v1/users/{id}/portal-password"), Some(&t), Some(json!({ "password": "portalpass1" }))).await.0, StatusCode::NO_CONTENT);
        assert_eq!(login("alice", "wrongpass1").await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(login("nobody", "portalpass1").await.0, StatusCode::UNAUTHORIZED);
        let (s, tok) = login("alice", "portalpass1").await;
        assert_eq!(s, StatusCode::OK);
        let pt = tok["token"].as_str().unwrap().to_owned();
        assert_eq!(call(&public, "GET", "/portal/api/me", Some(&pt), None).await.1["username"], "alice");
        // The user removes it.
        assert_eq!(call(&public, "POST", "/portal/api/password", Some(&pt), Some(json!({ "password": null }))).await.0, StatusCode::NO_CONTENT);
        assert_eq!(login("alice", "portalpass1").await.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn owners_set_how_subscriptions_look() {
        let (admin, public, _app) = app().await;
        let (t, id) = setup(&admin).await;
        let (_, s) = call(&admin, "GET", "/api/v1/settings", Some(&t), None).await;
        assert_eq!(s["profile_title"], "Unbihex");
        let mut s2 = s.clone();
        s2["subscription_url"] = json!("https://sub.example.com/");
        s2["profile_title"] = json!("Мой VPN");
        s2["support_url"] = json!("https://t.me/support");
        let (status, saved) = call(&admin, "PUT", "/api/v1/settings", Some(&t), Some(s2)).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["subscription_url"], "https://sub.example.com", "the trailing slash goes");
        let link = link_of(&admin, &t, id).await;
        assert!(link.starts_with("https://sub.example.com/sub/"));
        let path = link.trim_start_matches("https://sub.example.com");
        let (_, h, _) = get_raw(&public, path, &[]).await;
        assert_eq!(h["support-url"], "https://t.me/support");
        assert_eq!(h["profile-title"], format!("base64:{}", base64::engine::general_purpose::STANDARD.encode("Мой VPN")));

        let mut bad = s;
        bad["subscription_url"] = json!("ftp://x");
        assert_eq!(call(&admin, "PUT", "/api/v1/settings", Some(&t), Some(bad)).await.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_public_listener_limits_requests_per_address() {
        let (_admin, _public, app) = app().await;
        let public = panel_api::public_router(app, 3, false);
        for _ in 0..3 {
            assert_eq!(get_raw(&public, "/portal/api/info", &[]).await.0, StatusCode::OK);
        }
        let (status, h, _) = get_raw(&public, "/portal/api/info", &[]).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(h.contains_key("retry-after"));
    }
}

/// Stage 5: traffic by day, scheduled resets, reminders and auto-delete, on a clock the test
/// moves and a core whose traffic the test scripts.
mod jobs {
    use std::sync::{Arc, Mutex};

    use anyhow::Result;
    use async_trait::async_trait;
    use panel_app::ports::{Core, CoreOnline, CoreTraffic, CoreUser};
    use panel_kernel::testing::FixedClock;
    use panel_network::InboundSpec;

    use super::*;

    const T: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;
    const GB: u64 = 1 << 30;

    /// A core that hands out the traffic the test puts in.
    #[derive(Default)]
    struct ScriptedCore {
        traffic: Mutex<Vec<(String, u64, u64)>>,
    }

    #[async_trait]
    impl Core for ScriptedCore {
        async fn set_inbounds(&self, _: &[InboundSpec]) -> Result<()> {
            Ok(())
        }
        async fn set_users(&self, _: &[CoreUser]) -> Result<()> {
            Ok(())
        }
        async fn upsert_user(&self, _: &CoreUser) -> Result<()> {
            Ok(())
        }
        async fn remove_user(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn take_traffic(&self) -> Result<CoreTraffic> {
            Ok(CoreTraffic { seq: 0, items: std::mem::take(&mut *self.traffic.lock().unwrap()) })
        }
        async fn online(&self) -> Result<Vec<CoreOnline>> {
            Ok(Vec::new())
        }
    }

    async fn reminded(app: &Shared) -> Vec<i64> {
        let items = app.outbox.pending("test-reminders", 1000).await.unwrap();
        if let Some(last) = items.last() {
            app.outbox.ack("test-reminders", last.id).await.unwrap();
        }
        items.iter().filter(|i| i.kind == "user.reminded").filter_map(|i| i.user.map(|u| u.0)).collect()
    }

    #[tokio::test]
    async fn traffic_resets_reminds_and_auto_deletes() {
        let pool = panel_infra::memory().await.unwrap();
        let core = Arc::new(ScriptedCore::default());
        let clock = Arc::new(FixedClock::at(T));
        let sender = Arc::new(panel_infra::HttpSender::new(None).unwrap());
        let app = crate::build_with(&pool, "test-secret".into(), panel_app::Settings::default(), crate::Outside { core: core.clone(), alerts: Vec::new(), clock: clock.clone(), sender, connector: connector() });
        app.bootstrap_owner(OWNER.0, OWNER.1).await.unwrap();
        let admin = panel_api::admin_router(app.clone());
        let t = token(&admin, OWNER.0, OWNER.1).await;

        let (s, u) = call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({
            "username": "daily", "data_limit": 10 * GB, "reset_strategy": "day",
            "expire_at": T + 2 * DAY, "auto_delete_days": 1
        })))
        .await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let id = u["id"].as_i64().unwrap();
        assert_eq!((u["auto_delete_days"].as_i64(), u["next_reset_at"].as_i64(), u["delete_at"].as_i64()), (Some(1), Some(T + DAY), None));
        reminded(&app).await;

        // 8 GB of 10: the 80% reminder (and, two days before the end, the 3-days one), once.
        core.traffic.lock().unwrap().push((id.to_string(), 6 * GB, 2 * GB));
        app.collect_usage().await.unwrap();
        assert_eq!(reminded(&app).await, vec![id, id]);
        core.traffic.lock().unwrap().push((id.to_string(), 1, 0));
        app.collect_usage().await.unwrap();
        assert!(reminded(&app).await.is_empty(), "80% only once");

        let (_, days) = call(&admin, "GET", &format!("/api/v1/users/{id}/usage?days=1"), Some(&t), None).await;
        assert_eq!(days, json!([{ "date": "2027-01-15", "up": 6 * GB + 1, "down": 2 * GB }]));
        let (_, total) = call(&admin, "GET", "/api/v1/usage?days=7", Some(&t), None).await;
        assert_eq!(total.as_array().unwrap().len(), 1);
        let (s, _) = call(&admin, "GET", "/api/v1/usage?days=0", Some(&t), None).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // A day later: the scheduled reset; one day left: the expiry reminder.
        clock.advance(DAY);
        assert_eq!(app.enforce_time().await.unwrap(), 1);
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, u) = call(&admin, "GET", &format!("/api/v1/users/{id}"), Some(&t), None).await;
        assert_eq!((u["used_traffic"].as_i64(), u["traffic_reset_at"].as_i64(), u["next_reset_at"].as_i64()), (Some(0), Some(T + DAY), Some(T + 2 * DAY)));
        reminded(&app).await;
        assert_eq!(app.remind_expiring().await.unwrap(), 1);
        assert_eq!(reminded(&app).await, vec![id]);
        assert_eq!(app.remind_expiring().await.unwrap(), 0, "once");

        // Expired, then deleted a day later; its traffic stays in the panel totals.
        clock.advance(DAY);
        app.enforce_time().await.unwrap();
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, u) = call(&admin, "GET", &format!("/api/v1/users/{id}"), Some(&t), None).await;
        assert_eq!((u["status"].as_str(), u["status_at"].as_i64(), u["delete_at"].as_i64()), (Some("expired"), Some(T + 2 * DAY), Some(T + 3 * DAY)));
        clock.advance(DAY - 1);
        app.enforce_time().await.unwrap();
        let t = token(&admin, OWNER.0, OWNER.1).await;
        assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{id}"), Some(&t), None).await.0, StatusCode::OK);
        clock.advance(1);
        app.enforce_time().await.unwrap();
        let t = token(&admin, OWNER.0, OWNER.1).await;
        assert_eq!(call(&admin, "GET", &format!("/api/v1/users/{id}"), Some(&t), None).await.0, StatusCode::NOT_FOUND);
        let (_, total) = call(&admin, "GET", "/api/v1/usage?days=7", Some(&t), None).await;
        assert_eq!(total[0]["up"].as_u64(), Some(6 * GB + 1));
    }

    #[tokio::test]
    async fn reminder_settings_are_checked() {
        let (admin, _, _) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, mut s) = call(&admin, "GET", "/api/v1/settings", Some(&t), None).await;
        assert_eq!((s["remind_usage_percent"].clone(), s["remind_days_left"].clone()), (json!([80, 95]), json!([3, 1])));
        s["remind_usage_percent"] = json!([100]);
        assert_eq!(call(&admin, "PUT", "/api/v1/settings", Some(&t), Some(s.clone())).await.0, StatusCode::BAD_REQUEST);
        s["remind_usage_percent"] = json!([50]);
        let (st, v) = call(&admin, "PUT", "/api/v1/settings", Some(&t), Some(s)).await;
        assert_eq!((st, v["remind_usage_percent"].clone()), (StatusCode::OK, json!([50])));
    }
}

/// Stage 6: outbox events become webhooks (signed) and Telegram messages to owners, the
/// user's admin and the user; failures wait and give up.
mod notify {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use anyhow::{Result, bail};
    use async_trait::async_trait;
    use panel_app::notify::sign;
    use panel_app::ports::Sender;
    use panel_kernel::testing::FixedClock;

    use super::*;

    const T: i64 = 1_800_000_000;

    /// `(channel, target, body, headers)` of a message that went out.
    type Sent = (String, String, String, Vec<(String, String)>);

    #[derive(Default)]
    struct Catcher {
        sent: Mutex<Vec<Sent>>,
        down: AtomicBool,
    }

    impl Catcher {
        fn take(&self) -> Vec<Sent> {
            std::mem::take(&mut *self.sent.lock().unwrap())
        }
    }

    #[async_trait]
    impl Sender for Catcher {
        async fn post_json(&self, url: &str, body: &str, headers: &[(String, String)]) -> Result<()> {
            if self.down.load(Ordering::SeqCst) {
                bail!("the receiver answered 503");
            }
            self.sent.lock().unwrap().push(("post".into(), url.into(), body.into(), headers.to_vec()));
            Ok(())
        }
        async fn telegram(&self, chat_id: i64, text: &str) -> Result<()> {
            if self.down.load(Ordering::SeqCst) {
                bail!("Telegram answered 502");
            }
            self.sent.lock().unwrap().push(("tg".into(), chat_id.to_string(), text.into(), Vec::new()));
            Ok(())
        }
    }

    #[tokio::test]
    async fn events_reach_webhooks_admins_and_users() {
        let pool = panel_infra::memory().await.unwrap();
        let core = Arc::new(panel_core_local::LocalCore::start().await.unwrap());
        let clock = Arc::new(FixedClock::at(T));
        let catcher = Arc::new(Catcher::default());
        let settings = panel_app::Settings { telegram_bot_token: Some("123:abc".into()), ..Default::default() };
        let app = crate::build_with(&pool, "test-secret".into(), settings, crate::Outside { core, alerts: Vec::new(), clock: clock.clone(), sender: catcher.clone(), connector: connector() });
        app.bootstrap_owner(OWNER.0, OWNER.1).await.unwrap();
        let admin = panel_api::admin_router(app.clone());
        let t = token(&admin, OWNER.0, OWNER.1).await;
        assert_eq!(call(&admin, "PATCH", "/api/v1/admins/1", Some(&t), Some(json!({ "telegram_id": 1001 }))).await.0, StatusCode::OK);
        let (s, _) = call(&admin, "POST", "/api/v1/admins", Some(&t), Some(json!({
            "username": "seller", "password": "sellerpass1", "role": "admin", "telegram_id": 2002
        })))
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let r = token(&admin, "seller", "sellerpass1").await;
        assert_eq!(call(&admin, "GET", "/api/v1/webhooks", Some(&r), None).await.0, StatusCode::FORBIDDEN);
        let (s, hook) = call(&admin, "POST", "/api/v1/webhooks", Some(&t), Some(json!({ "url": "https://hook.example/in", "events": ["user."] }))).await;
        assert_eq!(s, StatusCode::CREATED, "{hook}");
        let secret = hook["secret"].as_str().unwrap().to_owned();
        assert_eq!(secret.len(), 64);
        let (_, audit) = call(&admin, "GET", "/api/v1/audit?action=webhook.*", Some(&t), None).await;
        assert_eq!((audit["total"].as_i64(), audit["items"][0]["details"]["host"].as_str()), (Some(1), Some("hook.example")));
        app.pump_notifications().await.unwrap();
        app.deliver_due().await.unwrap();
        catcher.take(); // the admin changes so far

        let (s, u) = call(&admin, "POST", "/api/v1/users", Some(&r), Some(json!({ "username": "bob", "telegram_id": 3003 }))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        let id = u["id"].as_i64().unwrap();
        assert_eq!(app.pump_notifications().await.unwrap(), 3, "webhook, owner, seller; users hear nothing of their creation");
        assert_eq!(app.deliver_due().await.unwrap(), 3);
        let mut sent = catcher.take();
        sent.sort();
        let (post, tg1, tg2) = (&sent[0], &sent[1], &sent[2]);
        assert_eq!((post.0.as_str(), post.1.as_str()), ("post", "https://hook.example/in"));
        let body: Value = serde_json::from_str(&post.2).unwrap();
        assert_eq!((body["kind"].as_str(), body["user_id"].as_i64(), body["details"]["username"].as_str()), (Some("user.created"), Some(id), Some("bob")));
        assert_eq!(post.3[0], ("x-unbihex-signature".to_owned(), sign(&secret, T, &post.2)));
        assert_eq!(post.3[1].0, "x-unbihex-delivery");
        assert_eq!((tg1.1.as_str(), tg1.2.as_str()), ("1001", "👤 Новый пользователь bob"));
        assert_eq!(tg2.1.as_str(), "2002");

        // The user hears about the reset; the receivers are down: retries, then giving up.
        catcher.down.store(true, Ordering::SeqCst);
        assert_eq!(call(&admin, "POST", &format!("/api/v1/users/{id}/reset"), Some(&r), None).await.0, StatusCode::OK);
        assert_eq!(app.pump_notifications().await.unwrap(), 2, "webhook and the user");
        assert_eq!(app.deliver_due().await.unwrap(), 0);
        assert_eq!(app.deliver_due().await.unwrap(), 0, "nothing due before the pause ends");
        for pause in panel_app::notify::RETRY_PAUSES {
            clock.advance(pause);
            app.deliver_due().await.unwrap();
        }
        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, page) = call(&admin, "GET", "/api/v1/deliveries?limit=2", Some(&t), None).await;
        let last = &page["items"][0];
        assert_eq!((last["ok"].as_bool(), last["attempts"].as_i64(), last["last_error"].as_str()), (Some(false), Some(6), Some("Telegram answered 502")));
        assert!(last["done_at"].is_i64());

        // Back up: the next one goes, the user hears in Russian by default.
        catcher.down.store(false, Ordering::SeqCst);
        let r = token(&admin, "seller", "sellerpass1").await;
        call(&admin, "POST", &format!("/api/v1/users/{id}/reset"), Some(&r), None).await;
        app.pump_notifications().await.unwrap();
        app.deliver_due().await.unwrap();
        let sent = catcher.take();
        assert!(sent.contains(&("tg".into(), "3003".into(), "🔄 Трафик обновлён.".into(), Vec::new())), "{sent:?}");

        // A deleted webhook takes its deliveries with it.
        let hid = hook["id"].as_i64().unwrap();
        assert_eq!(call(&admin, "POST", &format!("/api/v1/webhooks/{hid}/test"), Some(&t), None).await.0, StatusCode::ACCEPTED);
        assert_eq!(call(&admin, "DELETE", &format!("/api/v1/webhooks/{hid}"), Some(&t), None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(app.deliver_due().await.unwrap(), 0);
    }
}

/// Stage 8: a Marzban database comes in; keys, traffic and next plans carry over; Marzban
/// links keep working until reissued; the Marzban API answers old bots.
mod marzban {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE;
    use sha2::{Digest, Sha256};
    use sqlx::sqlite::SqlitePoolOptions;

    use super::*;

    const UUID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    /// A subscription token as Marzban 0.8.4 makes it.
    fn mz_token(name: &str, at: i64, secret: &str) -> String {
        let data = URL_SAFE.encode(format!("{name},{at}"));
        let data = data.trim_end_matches('=');
        let sig = URL_SAFE.encode(Sha256::digest(format!("{data}{secret}").as_bytes()));
        format!("{data}{}", &sig[..10])
    }

    async fn form(app: &Router, uri: &str, body: &str) -> (StatusCode, Value) {
        let req = Request::builder().method("POST").uri(uri).header("content-type", "application/x-www-form-urlencoded").body(Body::from(body.to_owned())).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn marzban_db(hash: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("marzban-{}.sqlite3", rand_id()));
        let pool = SqlitePoolOptions::new().connect(&format!("sqlite://{}?mode=rwc", path.display())).await.unwrap();
        for stmt in include_str!("../../../docs/marzban-0.8.4-schema.sql").split(';').filter(|s| s.contains("CREATE")) {
            sqlx::query(stmt).execute(&pool).await.unwrap();
        }
        let admins = [(1, "mzroot", 1, Some(777)), (2, "seller", 0, None), (3, "root", 1, None)];
        for (id, name, sudo, tg) in admins {
            sqlx::query("INSERT INTO admins (id, username, hashed_password, is_sudo, telegram_id, created_at) VALUES (?, ?, ?, ?, ?, '2024-01-01 00:00:00')")
                .bind(id).bind(name).bind(hash).bind(sudo).bind(tg).execute(&pool).await.unwrap();
        }
        let users = [
            (1, "alice", "active", 100, Some(1000), Some(4_000_000_000i64), Some(2), None),
            (2, "bob", "on_hold", 0, None, None, Some(1), Some(30 * 86_400)),
            (3, "carl", "limited", 2000, Some(1000), None, None, None),
            (4, "x", "active", 0, None, None, None, None),
        ];
        for (id, name, status, used, limit, expire, admin, hold) in users {
            sqlx::query("INSERT INTO users (id, username, status, used_traffic, data_limit, data_limit_reset_strategy, expire, admin_id, on_hold_expire_duration, created_at) VALUES (?, ?, ?, ?, ?, 'no_reset', ?, ?, ?, '2024-01-01 00:00:00')")
                .bind(id).bind(name).bind(status).bind(used).bind(limit).bind(expire).bind(admin).bind(hold).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO user_usage_logs (user_id, used_traffic_at_reset, reset_at) VALUES (1, 500, '2024-02-01 00:00:00')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO proxies (user_id, type, settings) VALUES (1, 'VLESS', ?), (1, 'Trojan', '{\"password\": \"trpass\"}')")
            .bind(format!("{{\"id\": \"{UUID}\", \"flow\": \"xtls-rprx-vision\"}}")).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO next_plans (user_id, data_limit, expire, add_remaining_traffic, fire_on_either) VALUES (3, 5368709120, 2592000, 0, 1)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO user_templates (name, data_limit, expire_duration) VALUES ('Basic', 10737418240, 2592000)").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO jwt (secret_key) VALUES ('mzsecret')").execute(&pool).await.unwrap();
        pool.close().await;
        path
    }

    fn rand_id() -> u128 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    }

    #[tokio::test]
    async fn a_marzban_database_moves_in() {
        let (admin, public, app) = app().await;
        let hash = app.hasher.hash(&panel_iam::PlainPassword::new("mzpass123").unwrap()).await.unwrap();
        let path = marzban_db(&hash.0).await;
        let dump = panel_infra::read_marzban(path.to_str().unwrap()).await.unwrap();
        let report = app.import_marzban(&dump, None).await.unwrap();
        assert_eq!((report.admins, report.plans, report.users), (2, 2, 3), "{report:?}");
        assert!(report.skipped.iter().any(|(n, _)| n == "root"));
        assert!(report.skipped.iter().any(|(n, _)| n == "x"));
        assert!(report.notes.is_empty(), "nobody had Shadowsocks: {:?}", report.notes);

        let t = token(&admin, OWNER.0, OWNER.1).await;
        let (_, page) = call(&admin, "GET", "/api/v1/users?search=alice", Some(&t), None).await;
        let alice = &page["items"][0];
        let secret = |p: &str| alice["credentials"].as_array().unwrap().iter().find(|c| c["protocol"] == p).unwrap()["secret"].as_str().unwrap().to_owned();
        assert_eq!((secret("vless"), secret("trojan")), (UUID.to_owned(), "trpass".to_owned()), "keys stay");
        assert_eq!((alice["used_traffic"].as_i64(), alice["lifetime_traffic"].as_i64(), alice["status"].as_str()), (Some(100), Some(600), Some("active")));
        let (_, seller_page) = call(&admin, "GET", "/api/v1/admins", Some(&t), None).await;
        let seller_id = seller_page["items"].as_array().unwrap().iter().find(|a| a["username"] == "seller").unwrap()["id"].clone();
        assert_eq!(alice["owner_id"], seller_id);
        let (_, page) = call(&admin, "GET", "/api/v1/users?search=bob", Some(&t), None).await;
        assert_eq!((page["items"][0]["status"].as_str(), page["items"][0]["on_hold_duration"].as_i64()), (Some("on_hold"), Some(30 * 86_400)));

        // carl ran out: the next plan from Marzban starts.
        app.enforce_time().await.unwrap();
        let (_, page) = call(&admin, "GET", "/api/v1/users?search=carl", Some(&t), None).await;
        assert_eq!((page["items"][0]["status"].as_str(), page["items"][0]["data_limit"].as_i64()), (Some("active"), Some(5_368_709_120)));

        // The imported Marzban sudo admin logs in with its old password.
        token(&admin, "mzroot", "mzpass123").await;

        // Marzban links work until a link is reissued here.
        let link = mz_token("alice", 1_700_000_000, "mzsecret");
        assert_eq!(call(&public, "GET", &format!("/sub/{link}"), None, None).await.0, StatusCode::OK);
        assert_eq!(call(&public, "GET", &format!("/sub/{}", mz_token("alice", 1_700_000_000, "guess")), None, None).await.0, StatusCode::NOT_FOUND);
        let id = alice["id"].as_i64().unwrap();
        assert_eq!(call(&admin, "POST", &format!("/api/v1/users/{id}/subscriptions/reissue"), Some(&t), None).await.0, StatusCode::OK);
        assert_eq!(call(&public, "GET", &format!("/sub/{link}"), None, None).await.0, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn old_bots_talk_the_marzban_api() {
        let (_, _, app) = app().await;
        let admin = panel_api::admin_router_with(app.clone(), true);
        assert_eq!(form(&admin, "/api/admin/token", "username=root&password=wrong").await.0, StatusCode::UNAUTHORIZED);
        let (s, tok) = form(&admin, "/api/admin/token", "username=root&password=rootpass1").await;
        assert_eq!((s, tok["token_type"].as_str()), (StatusCode::OK, Some("bearer")));
        let t = tok["access_token"].as_str().unwrap().to_owned();
        assert_eq!(call(&admin, "GET", "/api/admin", Some(&t), None).await.1["is_sudo"], true);

        let (s, u) = call(&admin, "POST", "/api/user", Some(&t), Some(json!({ "username": "zed", "data_limit": 0, "expire": 0, "proxies": { "vless": {} } }))).await;
        assert_eq!(s, StatusCode::OK, "{u}");
        assert_eq!((u["data_limit"].clone(), u["expire"].clone(), u["status"].as_str()), (Value::Null, Value::Null, Some("active")));
        assert_eq!(u["proxies"]["vless"]["id"].as_str().map(str::len), Some(36));
        let (_, u) = call(&admin, "PUT", "/api/user/zed", Some(&t), Some(json!({ "status": "disabled", "data_limit": 1073741824 }))).await;
        assert_eq!((u["status"].as_str(), u["data_limit"].as_i64()), (Some("disabled"), Some(1_073_741_824)));
        let (_, list) = call(&admin, "GET", "/api/users?limit=10", Some(&t), None).await;
        assert_eq!(list["total"], 1);
        assert_eq!(call(&admin, "GET", "/api/system", Some(&t), None).await.1["total_user"], 1);
        assert_eq!(call(&admin, "DELETE", "/api/user/zed", Some(&t), None).await.0, StatusCode::OK);
        assert_eq!(call(&admin, "GET", "/api/user/zed", Some(&t), None).await.0, StatusCode::NOT_FOUND);
        // Without the switch the Marzban API is not there.
        let plain = panel_api::admin_router(app.clone());
        assert_eq!(call(&plain, "GET", "/api/admin", Some(&t), None).await.0, StatusCode::NOT_FOUND);
    }
}

/// Stage 9: the web interfaces come from their own listeners with a strict CSP.
#[tokio::test]
async fn the_web_interfaces_are_served_with_a_strict_policy() {
    let (admin, public, _) = app().await;
    let get = |app: Router, uri: &'static str| async move {
        let resp = app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.status();
        let csp = resp.headers().get("content-security-policy").map(|v| v.to_str().unwrap().to_owned());
        let ct = resp.headers().get("content-type").map(|v| v.to_str().unwrap().to_owned());
        (status, csp, ct)
    };
    let (s, csp, ct) = get(admin.clone(), "/").await;
    assert_eq!((s, ct.as_deref()), (StatusCode::OK, Some("text/html; charset=utf-8")));
    assert!(csp.unwrap().contains("script-src 'self';"));
    assert_eq!(get(admin.clone(), "/ui/js/pages/users.js").await.0, StatusCode::OK);
    assert_eq!(get(admin.clone(), "/ui/js/../../secret").await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(admin.clone(), "/portal/").await.0, StatusCode::NOT_FOUND, "no portal on the admin listener");

    let (s, csp, _) = get(public.clone(), "/portal/").await;
    assert_eq!(s, StatusCode::OK);
    assert!(csp.unwrap().contains("https://oauth.telegram.org"));
    assert_eq!(get(public.clone(), "/portal/assets/portal.js").await.0, StatusCode::OK);
    assert_eq!(get(public.clone(), "/").await.0, StatusCode::NOT_FOUND, "no admin UI on the public listener");
    assert_eq!(get(public, "/ui/js/main.js").await.0, StatusCode::NOT_FOUND);
}

/// Stage 10: Prometheus metrics behind an optional token, and the command line's admin rescue.
mod ops {
    use super::*;

    #[tokio::test]
    async fn metrics_count_users_and_requests() {
        let (admin, _, app) = app().await;
        let t = token(&admin, OWNER.0, OWNER.1).await;
        call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "mia" }))).await;
        call(&admin, "POST", "/api/v1/users", Some(&t), Some(json!({ "username": "max", "disabled": true }))).await;
        let resp = admin.clone().oneshot(Request::builder().uri("/metrics").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(text.contains("unbihex_users{status=\"active\"} 1\n"), "{text}");
        assert!(text.contains("unbihex_users{status=\"disabled\"} 1\n"));
        assert!(text.contains("# TYPE unbihex_http_requests_total counter"));
        let _ = app;
    }

    #[tokio::test]
    async fn metrics_ask_for_the_token_when_set() {
        let pool = panel_infra::memory().await.unwrap();
        let core = std::sync::Arc::new(panel_core_local::LocalCore::start().await.unwrap());
        let settings = panel_app::Settings { metrics_token: Some("m3trics".into()), ..Default::default() };
        let app = crate::build(&pool, "test-secret".into(), settings, core, Vec::new()).await.unwrap();
        let admin = panel_api::admin_router(app);
        let get = |auth: Option<&'static str>| {
            let admin = admin.clone();
            async move {
                let mut req = Request::builder().uri("/metrics");
                if let Some(a) = auth {
                    req = req.header("authorization", a);
                }
                admin.oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status()
            }
        };
        assert_eq!(get(None).await, StatusCode::UNAUTHORIZED);
        assert_eq!(get(Some("Bearer wrong")).await, StatusCode::UNAUTHORIZED);
        assert_eq!(get(Some("Bearer m3trics")).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn the_command_line_rescues_admins() {
        let (admin, _, app) = app().await;
        app.cli_create_admin("helper", "helperpass1", false).await.unwrap();
        assert!(app.cli_create_admin("helper", "helperpass1", false).await.is_err());
        token(&admin, "helper", "helperpass1").await;
        app.cli_set_password("helper", "newpass123").await.unwrap();
        let (s, _) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "helper", "password": "helperpass1" }))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        token(&admin, "helper", "newpass123").await;
        assert!(!app.cli_reset_totp("helper").await.unwrap(), "was off");
        assert!(app.cli_set_disabled(OWNER.0, true).await.is_err(), "the last owner stays");
        app.cli_set_disabled("helper", true).await.unwrap();
        let (s, _) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "helper", "password": "newpass123" }))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_eq!(app.cli_admins().await.unwrap().len(), 2);
    }
}
