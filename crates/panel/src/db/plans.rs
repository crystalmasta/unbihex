//! Plan queries and the plans each reseller may use.

use sqlx::SqlitePool;

use crate::models::plan::Plan;

/// Every column of `plans`, in [`Plan`]'s order.
pub const COLUMNS: &str = "id, name, data_limit, duration_days, reset_strategy, device_limit, ip_limit, note, created_at, updated_at";

/// The plan with this id.
pub async fn get(db: &SqlitePool, id: i64) -> sqlx::Result<Option<Plan>> {
    todo!()
}

/// The plan with this name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_name(db: &SqlitePool, name: &str) -> sqlx::Result<Option<Plan>> {
    todo!()
}

/// Every plan ordered by id; with `only` = `Some(ids)`, just those ids (an empty slice: none).
pub async fn list(db: &SqlitePool, only: Option<&[i64]>) -> sqlx::Result<Vec<Plan>> {
    todo!()
}

/// Inserts `p` (its `id` is ignored) with `created_at = updated_at = now`, `RETURNING` the
/// stored row. A taken name is sqlx's unique violation error.
pub async fn insert(db: &SqlitePool, p: &Plan, now: i64) -> sqlx::Result<Plan> {
    todo!()
}

/// Writes every column but `id` and `created_at` of row `p.id`, `updated_at = now`,
/// `RETURNING` the stored row.
pub async fn update(db: &SqlitePool, p: &Plan, now: i64) -> sqlx::Result<Plan> {
    todo!()
}

/// Deletes the plan; true when a row was deleted.
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<bool> {
    todo!()
}

/// Ids of the plans admin `admin_id` may use (`admin_plans`), ascending; empty: every plan.
pub async fn allowed_for(db: &SqlitePool, admin_id: i64) -> sqlx::Result<Vec<i64>> {
    todo!()
}

/// Replaces the admin's rows in `admin_plans` with `plan_ids` (delete, then insert each).
pub async fn set_allowed(db: &SqlitePool, admin_id: i64, plan_ids: &[i64]) -> sqlx::Result<()> {
    todo!()
}
