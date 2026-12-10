//! API scenarios over both routers, on an in-memory database.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::AppState;

/// The owner every test starts with.
const OWNER: (&str, &str) = ("root", "rootpass1");

/// Admin and public routers over one fresh database with the owner made.
async fn app() -> (Router, Router, AppState) {
    let db = crate::db::test_pool().await;
    crate::service::admins::bootstrap_owner(&db, OWNER.0, OWNER.1, crate::now()).await.unwrap();
    let state = AppState {
        db,
        cfg: Arc::new(crate::config::Config::test()),
        jwt_secret: Arc::new("test-secret".into()),
        limiter: Arc::new(crate::auth::ratelimit::LoginLimiter::new(5, 900)),
    };
    (super::admin_router(state.clone()), super::public_router(state.clone()), state)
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
    let code = crate::auth::totp::code_at(&secret, crate::now()).unwrap();
    let (status, _) = call(&admin, "POST", "/api/v1/auth/totp/enable", Some(&t), Some(json!({ "code": code }))).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, body) = call(&admin, "POST", "/api/v1/auth/login", None, Some(json!({ "username": "root", "password": "rootpass1" }))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "totp_required");

    let code = crate::auth::totp::code_at(&secret, crate::now()).unwrap();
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
