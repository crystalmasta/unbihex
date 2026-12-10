//! `/api/admin*` (Marzban `app/routers/admin.py`).

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde::Deserialize;

use crate::AppState;
use crate::auth::{self, CurrentAdmin, SudoAdmin};
use crate::db::admins;
use crate::error::{ApiError, ApiResult};
use crate::models::admin::{Admin, AdminCreate, AdminModify, DbAdmin, Token, check_discord_webhook};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/admin/token", post(admin_token))
        .route("/api/admin", post(create_admin).get(get_current_admin))
        .route("/api/admin/{username}", axum::routing::put(modify_admin).delete(remove_admin))
        .route("/api/admins", get(get_admins))
        .route("/api/admin/usage/reset/{username}", post(reset_admin_usage))
        .route("/api/admin/usage/{username}", get(get_admin_usage))
}

/// OAuth2 password form of `POST /api/admin/token`.
#[derive(Deserialize)]
pub struct LoginForm {
    pub username: String,
    pub password: String,
}

/// Query of `GET /api/admins`.
#[derive(Deserialize)]
pub struct AdminsQuery {
    pub offset: Option<i64>,
    pub limit: Option<i64>,
    pub username: Option<String>,
}

fn now() -> chrono::NaiveDateTime {
    chrono::Utc::now().naive_utc()
}

/// The admin named in the path, or 404 "Admin not found" (Marzban `get_admin_by_username`).
async fn admin_by_username(state: &AppState, username: &str) -> ApiResult<DbAdmin> {
    admins::get_admin(&state.db, username).await?.ok_or_else(|| ApiError::not_found("Admin not found"))
}

/// `POST /api/admin/token`: a sudoer from `state.cfg.sudoers` whose password matches gets a
/// sudo token without a database row; otherwise the database admin's bcrypt hash must match
/// (`auth::verify_password`). Wrong credentials: 401 "Incorrect username or password".
/// The token is `auth::create_admin_token(secret, username, is_sudo, cfg.jwt_expire_minutes,
/// now unix seconds)`; the answer is `Token { access_token, token_type: "bearer" }`.
async fn admin_token(State(state): State<AppState>, Form(form): Form<LoginForm>) -> ApiResult<Json<Token>> {
    todo!()
}

/// `POST /api/admin` (sudo): 400 with the message of `check_discord_webhook` when it fails;
/// hashes the password with `auth::hash_password`; a taken username is 409 "Admin already
/// exists" (sqlx database error with a unique violation); answers the new `Admin`.
async fn create_admin(State(state): State<AppState>, SudoAdmin(_): SudoAdmin, Json(new): Json<AdminCreate>) -> ApiResult<Json<Admin>> {
    todo!()
}

/// `PUT /api/admin/{username}` (sudo): 404 when missing; editing another sudo admin than
/// oneself is 403 "You're not allowed to edit another sudoer's account. Use marzban-cli
/// instead."; 400 on a bad discord webhook; the new password (if any) is hashed and passed
/// to `admins::update_admin`. Answers the updated `Admin`.
async fn modify_admin(State(state): State<AppState>, SudoAdmin(current): SudoAdmin, Path(username): Path<String>, Json(modified): Json<AdminModify>) -> ApiResult<Json<Admin>> {
    todo!()
}

/// `DELETE /api/admin/{username}` (sudo): 404 when missing; a sudo admin is 403 "You're not
/// allowed to delete sudo accounts. Use marzban-cli instead."; answers
/// `{"detail": "Admin removed successfully"}`.
async fn remove_admin(State(state): State<AppState>, SudoAdmin(_): SudoAdmin, Path(username): Path<String>) -> ApiResult<Json<serde_json::Value>> {
    todo!()
}

/// `GET /api/admin`: the current admin.
async fn get_current_admin(CurrentAdmin(admin): CurrentAdmin) -> Json<Admin> {
    todo!()
}

/// `GET /api/admins` (sudo): `admins::get_admins` with the query, as `Admin`s.
async fn get_admins(State(state): State<AppState>, SudoAdmin(_): SudoAdmin, Query(q): Query<AdminsQuery>) -> ApiResult<Json<Vec<Admin>>> {
    todo!()
}

/// `POST /api/admin/usage/reset/{username}` (sudo): 404 when missing; answers the `Admin`
/// after `admins::reset_admin_usage`.
async fn reset_admin_usage(State(state): State<AppState>, SudoAdmin(_): SudoAdmin, Path(username): Path<String>) -> ApiResult<Json<Admin>> {
    todo!()
}

/// `GET /api/admin/usage/{username}` (sudo): 404 when missing; answers the bare number
/// `users_usage`.
async fn get_admin_usage(State(state): State<AppState>, SudoAdmin(_): SudoAdmin, Path(username): Path<String>) -> ApiResult<Json<i64>> {
    todo!()
}
