//! Plans (tariffs): limits and duration that are copied into a user when applied.

use serde::{Deserialize, Serialize};

use super::double_option;

/// When `used_traffic` returns to zero by itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
pub enum ResetStrategy {
    #[default]
    NoReset,
    Day,
    Week,
    Month,
    Year,
}

/// A row of `plans`; the API shows it as it is.
#[derive(Clone, Debug, PartialEq, Serialize, sqlx::FromRow)]
pub struct Plan {
    pub id: i64,
    pub name: String,
    pub data_limit: Option<i64>,
    pub duration_days: Option<i64>,
    pub reset_strategy: ResetStrategy,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Body of `POST /plans`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PlanCreate {
    pub name: String,
    #[serde(default)]
    pub data_limit: Option<i64>,
    #[serde(default)]
    pub duration_days: Option<i64>,
    #[serde(default)]
    pub reset_strategy: ResetStrategy,
    #[serde(default)]
    pub device_limit: Option<i64>,
    #[serde(default)]
    pub ip_limit: Option<i64>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Body of `PATCH /plans/{id}`: absent fields stay, `null` clears.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PlanPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    pub data_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub duration_days: Option<Option<i64>>,
    #[serde(default)]
    pub reset_strategy: Option<ResetStrategy>,
    #[serde(default, deserialize_with = "double_option")]
    pub device_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub ip_limit: Option<Option<i64>>,
    #[serde(default, deserialize_with = "double_option")]
    pub note: Option<Option<String>>,
}
