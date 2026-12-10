//! Queues of plans that follow a user's current plan.

use sqlx::SqlitePool;

use crate::models::user::QueuedPlan;

/// Every column of `user_plans`, in [`QueuedPlan`]'s order.
pub const COLUMNS: &str = "id, user_id, plan_id, position, carry_over, created_at";

/// The user's queue, lowest `position` first.
pub async fn list(db: &SqlitePool, user_id: i64) -> sqlx::Result<Vec<QueuedPlan>> {
    todo!()
}

/// Appends a plan: `position` = the user's highest position + 1 (1 for an empty queue,
/// `COALESCE(MAX(position), 0) + 1`), `RETURNING` the new row.
pub async fn push(db: &SqlitePool, user_id: i64, plan_id: i64, carry_over: bool, now: i64) -> sqlx::Result<QueuedPlan> {
    todo!()
}

/// Removes entry `id` of the user; true when a row was deleted.
pub async fn remove(db: &SqlitePool, user_id: i64, id: i64) -> sqlx::Result<bool> {
    todo!()
}

/// Removes and returns the user's first entry (lowest position), `None` for an empty queue.
pub async fn pop_first(db: &SqlitePool, user_id: i64) -> sqlx::Result<Option<QueuedPlan>> {
    todo!()
}
