//! Extractors of the admin a request is made by.

use std::net::SocketAddr;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;

use crate::AppState;
use crate::auth::token::decode_access_token;
use crate::error::ApiError;
use crate::models::admin::{DbAdmin, Role};

/// A logged-in, enabled admin with a live session.
pub struct CurrentAdmin {
    pub admin: DbAdmin,
    /// Session id of the access token.
    pub sid: String,
}

/// An owner ([`CurrentAdmin`] with role `owner`), else 403.
pub struct Owner(pub CurrentAdmin);

/// The peer address of the request; the admin listener does not trust proxy headers.
pub struct ClientIp(pub Option<String>);

fn bearer(parts: &Parts) -> Option<&str> {
    parts.headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

impl FromRequestParts<AppState> for CurrentAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let now = crate::now();
        let denied = || ApiError::unauthorized("unauthorized", "Not logged in or the session ended");
        let claims = bearer(parts).and_then(|t| decode_access_token(&state.jwt_secret, t, now)).ok_or_else(denied)?;
        let session = crate::db::sessions::get(&state.db, &claims.sid).await?.ok_or_else(denied)?;
        if session.admin_id != claims.sub || session.revoked_at.is_some() || session.expires_at <= now {
            return Err(denied());
        }
        let admin = crate::db::admins::get(&state.db, claims.sub).await?.ok_or_else(denied)?;
        if admin.disabled {
            return Err(denied());
        }
        Ok(CurrentAdmin { admin, sid: claims.sid })
    }
}

impl FromRequestParts<AppState> for Owner {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let current = CurrentAdmin::from_request_parts(parts, state).await?;
        if current.admin.role != Role::Owner {
            return Err(ApiError::forbidden("Only owners can do this"));
        }
        Ok(Owner(current))
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string())))
    }
}
