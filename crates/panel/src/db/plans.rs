//! Plan queries and the plans each reseller may use.

use sqlx::SqlitePool;

use crate::models::plan::Plan;

/// Every column of `plans`, in [`Plan`]'s order.
pub const COLUMNS: &str = "id, name, data_limit, duration_days, reset_strategy, device_limit, ip_limit, note, created_at, updated_at";

/// The plan with this id.
pub async fn get(db: &SqlitePool, id: i64) -> sqlx::Result<Option<Plan>> {
    sqlx::query_as::<_, Plan>(&format!("SELECT {COLUMNS} FROM plans WHERE id = ?")).bind(id).fetch_optional(db).await
}

/// The plan with this name (case-insensitive: the column is `COLLATE NOCASE`).
pub async fn get_by_name(db: &SqlitePool, name: &str) -> sqlx::Result<Option<Plan>> {
    sqlx::query_as::<_, Plan>(&format!("SELECT {COLUMNS} FROM plans WHERE name COLLATE NOCASE = ?")).bind(name).fetch_optional(db).await
}

/// Every plan ordered by id; with `only` = `Some(ids)`, just those ids (an empty slice: none).
pub async fn list(db: &SqlitePool, only: Option<&[i64]>) -> sqlx::Result<Vec<Plan>> {
    match only {
        Some([]) => Ok(vec![]),
        Some(ids) => {
            let placeholders: String = vec!["?"; ids.len()].join(", ");
            let sql = format!("SELECT {COLUMNS} FROM plans WHERE id IN ({placeholders}) ORDER BY id");
            let mut q = sqlx::query_as::<_, Plan>(&sql);
            for id in ids {
                q = q.bind(*id);
            }
            q.fetch_all(db).await
        }
        None => sqlx::query_as::<_, Plan>(&format!("SELECT {COLUMNS} FROM plans ORDER BY id"))
            .fetch_all(db)
            .await,
    }
}

/// Inserts `p` (its `id` is ignored) with `created_at = updated_at = now`, `RETURNING` the
/// stored row. A taken name is sqlx's unique violation error.
pub async fn insert(db: &SqlitePool, p: &Plan, now: i64) -> sqlx::Result<Plan> {
    sqlx::query_as::<_, Plan>(&format!(
        "INSERT INTO plans (name, data_limit, duration_days, reset_strategy, device_limit, ip_limit, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {COLUMNS}"
    ))
    .bind(&p.name)
    .bind(p.data_limit)
    .bind(p.duration_days)
    .bind(p.reset_strategy)
    .bind(p.device_limit)
    .bind(p.ip_limit)
    .bind(&p.note)
    .bind(now)
    .bind(now)
    .fetch_one(db)
    .await
}

/// Writes every column but `id` and `created_at` of row `p.id`, `updated_at = now`,
/// `RETURNING` the stored row.
pub async fn update(db: &SqlitePool, p: &Plan, now: i64) -> sqlx::Result<Plan> {
    sqlx::query_as::<_, Plan>(&format!(
        "UPDATE plans SET name = ?, data_limit = ?, duration_days = ?, reset_strategy = ?, device_limit = ?, ip_limit = ?, note = ?, updated_at = ? WHERE id = ? RETURNING {COLUMNS}"
    ))
    .bind(&p.name)
    .bind(p.data_limit)
    .bind(p.duration_days)
    .bind(p.reset_strategy)
    .bind(p.device_limit)
    .bind(p.ip_limit)
    .bind(&p.note)
    .bind(now)
    .bind(p.id)
    .fetch_one(db)
    .await
}

/// Deletes the plan; true when a row was deleted.
pub async fn delete(db: &SqlitePool, id: i64) -> sqlx::Result<bool> {
    sqlx::query("DELETE FROM plans WHERE id = ?")
        .bind(id)
        .execute(db)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// Ids of the plans admin `admin_id` may use (`admin_plans`), ascending; empty: every plan.
pub async fn allowed_for(db: &SqlitePool, admin_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar::<_, i64>("SELECT plan_id FROM admin_plans WHERE admin_id = ? ORDER BY plan_id")
        .bind(admin_id)
        .fetch_all(db)
        .await
}

/// Replaces the admin's rows in `admin_plans` with `plan_ids` (delete, then insert each).
pub async fn set_allowed(db: &SqlitePool, admin_id: i64, plan_ids: &[i64]) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM admin_plans WHERE admin_id = ?")
        .bind(admin_id)
        .execute(db)
        .await?;
    for &plan_id in plan_ids {
        sqlx::query("INSERT INTO admin_plans (admin_id, plan_id) VALUES (?, ?)")
            .bind(admin_id)
            .bind(plan_id)
            .execute(db)
            .await?;
    }
    Ok(())
}
