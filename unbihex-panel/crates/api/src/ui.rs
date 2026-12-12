//! The two web interfaces, built into the binary: the admin UI at `/` of the admin listener and
//! the client portal at `/portal/` of the public one. Plain ES modules, no build step. Every
//! page is served with a strict Content-Security-Policy: scripts and styles only from here (the
//! portal also allows Telegram's login widget).

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::Shared;

const ADMIN_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";
const PORTAL_CSP: &str = "default-src 'self'; script-src 'self' https://telegram.org; style-src 'self'; img-src 'self' data: https://telegram.org https://t.me; connect-src 'self'; frame-src https://oauth.telegram.org; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'";

const STYLE: &str = include_str!("../../../web/common/style.css");
const ADMIN_INDEX: &str = include_str!("../../../web/admin/index.html");
const PORTAL_INDEX: &str = include_str!("../../../web/portal/index.html");
const PORTAL_JS: &str = include_str!("../../../web/portal/portal.js");

/// `web/admin/js/…` by path.
const ADMIN_JS: &[(&str, &str)] = &[
    ("api.js", include_str!("../../../web/admin/js/api.js")),
    ("ui.js", include_str!("../../../web/admin/js/ui.js")),
    ("main.js", include_str!("../../../web/admin/js/main.js")),
    ("pages/dashboard.js", include_str!("../../../web/admin/js/pages/dashboard.js")),
    ("pages/users.js", include_str!("../../../web/admin/js/pages/users.js")),
    ("pages/plans.js", include_str!("../../../web/admin/js/pages/plans.js")),
    ("pages/inbounds.js", include_str!("../../../web/admin/js/pages/inbounds.js")),
    ("pages/nodes.js", include_str!("../../../web/admin/js/pages/nodes.js")),
    ("pages/admins.js", include_str!("../../../web/admin/js/pages/admins.js")),
    ("pages/notify.js", include_str!("../../../web/admin/js/pages/notify.js")),
    ("pages/settings.js", include_str!("../../../web/admin/js/pages/settings.js")),
    ("pages/audit.js", include_str!("../../../web/admin/js/pages/audit.js")),
    ("pages/account.js", include_str!("../../../web/admin/js/pages/account.js")),
];

fn file(body: &'static str, content_type: &'static str, csp: &'static str) -> Response {
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(csp));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

const HTML: &str = "text/html; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

async fn admin_js(Path(path): Path<String>) -> Response {
    match ADMIN_JS.iter().find(|(p, _)| *p == path) {
        Some((_, body)) => file(body, JS, ADMIN_CSP),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The admin UI (admin listener).
pub fn admin_routes() -> Router<Shared> {
    Router::new()
        .route("/", get(|| async { file(ADMIN_INDEX, HTML, ADMIN_CSP) }))
        .route("/ui/style.css", get(|| async { file(STYLE, CSS, ADMIN_CSP) }))
        .route("/ui/js/{*path}", get(admin_js))
}

/// The client portal (public listener).
pub fn portal_routes() -> Router<Shared> {
    Router::new()
        .route("/portal", get(|| async { file(PORTAL_INDEX, HTML, PORTAL_CSP) }))
        .route("/portal/", get(|| async { file(PORTAL_INDEX, HTML, PORTAL_CSP) }))
        .route("/portal/assets/style.css", get(|| async { file(STYLE, CSS, PORTAL_CSP) }))
        .route("/portal/assets/portal.js", get(|| async { file(PORTAL_JS, JS, PORTAL_CSP) }))
}
