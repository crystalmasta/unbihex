//! Admins: owners (everything) and admins (resellers with quotas).

use serde::{Deserialize, Serialize};

/// `owner` manages admins and settings; `admin` manages its own users within its quotas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
pub enum Role {
    Owner,
    Admin,
}

/// A row of `admins`.
#[derive(Clone, Debug, PartialEq, sqlx::FromRow)]
pub struct DbAdmin {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub disabled: bool,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub max_users: Option<i64>,
    pub max_traffic: Option<i64>,
    pub telegram_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub password_changed_at: i64,
}

/// An admin as the API shows it (no hash, no TOTP secret).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AdminView {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub totp_enabled: bool,
    pub max_users: Option<i64>,
    pub max_traffic: Option<i64>,
    pub telegram_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl From<&DbAdmin> for AdminView {
    fn from(a: &DbAdmin) -> Self {
        AdminView {
            id: a.id,
            username: a.username.clone(),
            role: a.role,
            disabled: a.disabled,
            totp_enabled: a.totp_enabled,
            max_users: a.max_users,
            max_traffic: a.max_traffic,
            telegram_id: a.telegram_id,
            created_at: a.created_at,
            updated_at: a.updated_at,
        }
    }
}

/// Body of `POST /api/v1/admins`.
#[derive(Clone, Debug, Deserialize)]
pub struct AdminCreate {
    pub username: String,
    pub password: String,
    pub role: Role,
    #[serde(default)]
    pub max_users: Option<i64>,
    #[serde(default)]
    pub max_traffic: Option<i64>,
    #[serde(default)]
    pub telegram_id: Option<i64>,
}

/// Body of `PATCH /api/v1/admins/{id}`: absent fields stay; `null` in a quota or
/// `telegram_id` clears it.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct AdminPatch {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub role: Option<Role>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default, deserialize_with = "double_option")]
    pub max_users: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub max_traffic: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub telegram_id: Option<Option<i64>>,
}

/// `Some(None)` for an explicit `null`, `None` for an absent field.
fn double_option<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}
