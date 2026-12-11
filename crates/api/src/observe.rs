//! What makes failures quick to find: every request gets an id (`x-request-id`, and `ref` in
//! the body of a 500) and a span that every log line inside it carries; panics in handlers
//! become a 500 with that id instead of a dropped connection.

use std::any::Any;
use std::time::Instant;

use axum::Router;
use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tower_http::catch_panic::CatchPanicLayer;
use tracing::Instrument;

use crate::ApiError;

tokio::task_local! {
    static REQUEST_ID: String;
}

/// Answers with a 5xx status since start (for the error-spike alarm).
static SERVER_ERRORS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Every answer since start.
static REQUESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many requests both listeners answered since start.
pub fn requests() -> u64 {
    REQUESTS.load(std::sync::atomic::Ordering::Relaxed)
}

/// How many 5xx answers both listeners gave since start.
pub fn server_errors() -> u64 {
    SERVER_ERRORS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The id of the request being handled, outside a request `None`.
pub fn request_id() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok()
}

/// Wraps a router: the request scope outside, the panic catcher inside it (so a panic's 500
/// still knows the request id).
pub fn layer(router: Router) -> Router {
    router.layer(CatchPanicLayer::custom(panic_response)).layer(axum::middleware::from_fn(request_scope))
}

async fn request_scope(req: Request, next: Next) -> Response {
    let id = format!("r-{:016x}", rand::random::<u64>());
    let span = tracing::info_span!("request", id = %id, method = %req.method(), path = %loggable_path(req.uri().path()));
    let started = Instant::now();
    let mut resp = REQUEST_ID.scope(id.clone(), next.run(req)).instrument(span.clone()).await;
    let status = resp.status();
    let ms = started.elapsed().as_millis() as u64;
    REQUESTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    span.in_scope(|| {
        if status.is_server_error() {
            SERVER_ERRORS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::warn!(status = status.as_u16(), ms, "request failed");
        } else {
            tracing::debug!(status = status.as_u16(), ms, "request done");
        }
    });
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Paths without secrets: subscription and portal tokens are cut off.
fn loggable_path(path: &str) -> &str {
    for prefix in ["/sub/", "/portal/login/"] {
        if path.starts_with(prefix) {
            return prefix;
        }
    }
    path
}

fn panic_response(payload: Box<dyn Any + Send + 'static>) -> Response {
    let msg = payload
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic".into());
    tracing::error!(panic = %msg, "handler panicked");
    ApiError::internal().into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_stay_out_of_logs() {
        assert_eq!(loggable_path("/sub/AbCdEf123"), "/sub/");
        assert_eq!(loggable_path("/portal/login/xyz"), "/portal/login/");
        assert_eq!(loggable_path("/api/v1/users/5"), "/api/v1/users/5");
    }
}

#[cfg(test)]
mod router_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use http_body_util::BodyExt;
    use serde_json::Value;
    use tower::ServiceExt;

    use super::*;

    async fn get_json(app: Router, uri: &str) -> (StatusCode, String, Value) {
        let resp = app.oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        let id = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, id, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    fn app() -> Router {
        layer(
            Router::new()
                .route("/boom", get(|| async { if true { panic!("boom") } }))
                .route("/fail", get(|| async { Err::<(), _>(ApiError::from(anyhow::anyhow!("disk full"))) }))
                .route("/ok", get(|| async { "ok" })),
        )
    }

    #[tokio::test]
    async fn a_panic_is_a_500_with_the_request_id() {
        let (status, id, body) = get_json(app(), "/boom").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(id.starts_with("r-") && id.len() == 18, "{id}");
        assert_eq!(body["error"], "internal");
        assert_eq!(body["ref"], id.as_str());
    }

    #[tokio::test]
    async fn internal_errors_carry_the_request_id() {
        let (status, id, body) = get_json(app(), "/fail").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["ref"], id.as_str());
        assert_eq!(body["message"], "Internal error", "the cause stays in the log");
    }

    #[tokio::test]
    async fn every_answer_has_a_fresh_id() {
        let (_, a, _) = get_json(app(), "/ok").await;
        let (_, b, _) = get_json(app(), "/ok").await;
        assert_ne!(a, b);
    }
}
