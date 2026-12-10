//! API and database types.

pub mod admin;
pub mod audit;
pub mod plan;
pub mod session;
pub mod user;

use serde::{Deserialize, Serialize};

/// One page of a list with the total number of matches.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
}

/// For `Option<Option<T>>` patch fields: `Some(None)` for an explicit `null`, `None` (with
/// `#[serde(default)]`) for an absent field.
pub fn double_option<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}
