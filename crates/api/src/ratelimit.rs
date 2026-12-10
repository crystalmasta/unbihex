//! Requests per client address on the public listener: a fixed one-minute window, so a
//! scanner or a guessing script gets 429 instead of the database's time.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;

/// The address a request came from; put into the request extensions by [`client_ip`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerIp(pub Option<IpAddr>);

/// The client's address: the socket's, or (only when the panel sits behind a reverse proxy
/// it trusts) the first `X-Forwarded-For` address, else `X-Real-IP`.
pub fn client_ip(req: &Request, trust_proxy: bool) -> Option<IpAddr> {
    if trust_proxy {
        let forwarded = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.split(',').next()).and_then(|v| v.trim().parse().ok());
        let real = || req.headers().get("x-real-ip").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok());
        if let Some(ip) = forwarded.or_else(real) {
            return Some(ip);
        }
    }
    req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip())
}

/// At most `per_minute` requests per address and minute.
pub struct RateLimit {
    per_minute: u32,
    trust_proxy: bool,
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimit {
    pub fn new(per_minute: u32, trust_proxy: bool) -> Arc<Self> {
        Arc::new(RateLimit { per_minute, trust_proxy, windows: Mutex::new(HashMap::new()) })
    }

    /// `Err(seconds to wait)` when `ip` is over its limit.
    pub fn hit(&self, ip: IpAddr, now: Instant) -> Result<(), u64> {
        let mut w = self.windows.lock();
        if w.len() > 100_000 {
            // A flood of addresses: forget the old windows rather than grow without end.
            w.retain(|_, (start, _)| now.duration_since(*start).as_secs() < 60);
        }
        let (start, count) = w.entry(ip).or_insert((now, 0));
        let age = now.duration_since(*start).as_secs();
        if age >= 60 {
            (*start, *count) = (now, 0);
        }
        *count += 1;
        if *count > self.per_minute { Err(60 - now.duration_since(*start).as_secs().min(59)) } else { Ok(()) }
    }
}

/// Middleware: records the client address as [`PeerIp`] and enforces the limit.
pub async fn limit(limits: Arc<RateLimit>, mut req: Request, next: Next) -> Response {
    let ip = client_ip(&req, limits.trust_proxy);
    if let Some(ip) = ip
        && let Err(wait) = limits.hit(ip, Instant::now())
    {
        let mut r = (StatusCode::TOO_MANY_REQUESTS, axum::Json(serde_json::json!({ "error": "too_many_requests", "message": "Too many requests, try later" }))).into_response();
        if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    req.extensions_mut().insert(PeerIp(ip));
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_fixed_window_per_address() {
        let l = RateLimit::new(3, false);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let t = Instant::now();
        for _ in 0..3 {
            assert!(l.hit(a, t).is_ok());
        }
        assert_eq!(l.hit(a, t + Duration::from_secs(10)), Err(50));
        assert!(l.hit(b, t).is_ok(), "other addresses are apart");
        assert!(l.hit(a, t + Duration::from_secs(60)).is_ok(), "a new minute");
    }

    #[test]
    fn proxy_headers_count_only_when_trusted() {
        let req = |h: &str| {
            let mut r = Request::builder().header("x-forwarded-for", h).body(axum::body::Body::empty()).unwrap();
            r.extensions_mut().insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 9))));
            r
        };
        assert_eq!(client_ip(&req("203.0.113.7, 10.0.0.1"), true), Some("203.0.113.7".parse().unwrap()));
        assert_eq!(client_ip(&req("203.0.113.7"), false), Some("127.0.0.1".parse().unwrap()), "a client cannot pick its address");
        assert_eq!(client_ip(&req("garbage"), true), Some("127.0.0.1".parse().unwrap()));
    }
}
