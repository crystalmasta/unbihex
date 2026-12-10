//! API and database types.

pub mod admin;
pub mod audit;
pub mod session;

use serde::Serialize;

/// One page of a list with the total number of matches.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
}
