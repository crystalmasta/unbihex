//! `/metrics` on the admin listener, for Prometheus. With `METRICS_TOKEN` set it asks for
//! `Authorization: Bearer <token>`.

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use panel_app::metrics::{Metric, exposition};

use crate::{ApiResult, Shared, observe};

/// Equal in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn metrics(State(app): State<Shared>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(want) = &app.settings.metrics_token {
        let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
        if !same(given.as_bytes(), want.as_bytes()) {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        }
    }
    let mut all = app.metrics().await?;
    all.push(Metric::one("unbihex_http_requests_total", "Requests both listeners answered.", "counter", observe::requests() as f64));
    all.push(Metric::one("unbihex_http_server_errors_total", "5xx answers of both listeners.", "counter", observe::server_errors() as f64));
    let mut r = exposition(&all).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    Ok(r)
}

pub fn routes() -> Router<Shared> {
    Router::new().route("/metrics", get(metrics))
}
