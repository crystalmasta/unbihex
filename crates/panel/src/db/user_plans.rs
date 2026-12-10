//! Queues of plans that follow a user's current plan.

use sqlx::SqlitePool;

use crate::models::user::QueuedPlan;

/// Every column of `user_plans`, in [`QueuedPlan`]'s order.
pub const COLUMNS: &str = "id, user_id, plan_id, position, carry_over, created_at";

/// The user's queue, lowest `position` first.
pub async fn list(db: &SqlitePool, user_id: i64) -> sqlx::Result<Vec<QueuedPlan>> {
    sqlx::query_as::<_, QueuedPlan>(&format!("SELECT {COLUMNS} FROM user_plans WHERE user_id = ? ORDER BY position")).bind(user_id).fetch_all(db).await
}

/// Appends a plan: `position` = the user's highest position + 1 (1 for an empty queue,
/// `COALESCE(MAX(position), 0) + 1`), `RETURNING` the new row.
pub async fn push(db: &SqlitePool, user_id: i64, plan_id: i64, carry_over: bool, now: i64) -> sqlx::Result<QueuedPlan> {
    sqlx::query_as::<_, QueuedPlan>(&format!(
        "INSERT INTO user_plans (user_id, plan_id, position, carry_over, created_at) VALUES (?1, ?2, (SELECT COALESCE(MAX(position), 0) + 1 FROM user_plans WHERE user_id = ?1), ?3, ?4) RETURNING {COLUMNS}"
    ))
    .bind(user_id)
    .bind(plan_id)
    .bind(carry_over)
    .bind(now)
    .fetch_one(db)
    .await
}

/// Removes entry `id` of the user; true when a row was deleted.
pub async fn remove(db: &SqlitePool, user_id: i64, id: i64) -> sqlx::Result<bool> {
    let result = sqlx::query("DELETE FROM user_plans WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .execute(db)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Removes and returns the user's first entry (lowest position), `None` for an empty queue.
#[allow(dead_code)] // used by the jobs (stage 5)
pub async fn pop_first(db: &SqlitePool, user_id: i64) -> sqlx::Result<Option<QueuedPlan>> {
    let q = sqlx::query_as::<_, QueuedPlan>(&format!("SELECT {COLUMNS} FROM user_plans WHERE user_id = ? ORDER BY position LIMIT 1"))
        .bind(user_id)
        .fetch_optional(db)
        .await?;
    if let Some(q) = q {
        sqlx::query("DELETE FROM user_plans WHERE id = ? AND user_id = ?")
            .bind(q.id)
            .bind(user_id)
            .execute(db)
            .await?;
        Ok(Some(q))
    } else {
        Ok(None)
    }
}
