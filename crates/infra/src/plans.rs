//! Plans and reseller allow lists on SQLite.

use anyhow::{Context, Result};
use async_trait::async_trait;
use panel_app::events::Envelope;
use panel_app::ports::PlanRepo;
use panel_catalog::{AllowedPlans, Plan, PlanSpec, PlanState};
use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime};
use sqlx::SqlitePool;

use crate::{next_id, write_events};

pub struct SqlitePlans(pub SqlitePool);

/// Every column of `plans`, in [`Row`]'s order.
const COLUMNS: &str = "id, name, data_limit, duration_days, reset_strategy, device_limit, ip_limit, note, created_at, updated_at";

#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    name: String,
    data_limit: Option<i64>,
    duration_days: Option<i64>,
    reset_strategy: String,
    device_limit: Option<i64>,
    ip_limit: Option<i64>,
    note: Option<String>,
    created_at: i64,
    updated_at: i64,
}

/// Row → `Plan::restore(PlanState { id, spec: PlanSpec { .. }, created_at, updated_at })`;
/// `ResetStrategy::parse(&r.reset_strategy).context("stored reset strategy")?`, `data_limit`
/// through `Bytes::new` (`.transpose()?`).
fn restore(r: Row) -> Result<Plan> {
    let spec = PlanSpec {
        name: r.name,
        data_limit: r.data_limit.map(Bytes::new).transpose()?,
        duration_days: r.duration_days,
        reset: ResetStrategy::parse(&r.reset_strategy).context("stored reset strategy")?,
        device_limit: r.device_limit,
        ip_limit: r.ip_limit,
        note: r.note,
    };
    Ok(Plan::restore(PlanState {
        id: PlanId(r.id),
        spec,
        created_at: UnixTime(r.created_at),
        updated_at: UnixTime(r.updated_at),
    }))
}

#[async_trait]
impl PlanRepo for SqlitePlans {
    async fn next_id(&self) -> Result<PlanId> {
        Ok(PlanId(next_id(&self.0, "plans").await?))
    }

    async fn get(&self, id: PlanId) -> Result<Option<Plan>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM plans WHERE id = ?"))
            .bind(id.0)
            .fetch_optional(&self.0)
            .await?;
        row.map(restore).transpose()
    }

    /// `WHERE name = ? COLLATE NOCASE`.
    async fn by_name(&self, name: &str) -> Result<Option<Plan>> {
        let row = sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM plans WHERE name = ? COLLATE NOCASE"))
            .bind(name)
            .fetch_optional(&self.0)
            .await?;
        row.map(restore).transpose()
    }

    /// `ORDER BY id`; with `Some(ids)`: an empty slice gives an empty list, otherwise
    /// `WHERE id IN (?, ?, ...)` with one `?` per id, each bound in a loop (`q = q.bind(id.0)`).
    async fn list(&self, only: Option<&[PlanId]>) -> Result<Vec<Plan>> {
        let rows = match only {
            Some([]) => return Ok(Vec::new()),
            Some(ids) => {
                let marks = vec!["?"; ids.len()].join(", ");
                let sql = format!("SELECT {COLUMNS} FROM plans WHERE id IN ({marks}) ORDER BY id");
                let mut q = sqlx::query_as::<_, Row>(&sql);
                for id in ids {
                    q = q.bind(id.0);
                }
                q.fetch_all(&self.0).await?
            }
            None => sqlx::query_as::<_, Row>(&format!("SELECT {COLUMNS} FROM plans ORDER BY id")).fetch_all(&self.0).await?,
        };
        rows.into_iter().map(restore).collect()
    }

    /// In one transaction: `INSERT INTO plans ({COLUMNS}) VALUES (10 x ?) ON CONFLICT(id) DO UPDATE
    /// SET` every column but `id` and `created_at` `= excluded.<column>`; binds from
    /// `plan.state()` (`s.spec.reset.as_str()`, `s.spec.data_limit.map(|b| b.get())`, times `.secs()`);
    /// then `write_events`, `commit`.
    async fn save(&self, plan: &Plan, events: &[Envelope]) -> Result<()> {
        let s = plan.state();
        let mut tx = self.0.begin().await?;
        sqlx::query(&format!(
            "INSERT INTO plans ({COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET \
             name = excluded.name, data_limit = excluded.data_limit, duration_days = excluded.duration_days, \
             reset_strategy = excluded.reset_strategy, device_limit = excluded.device_limit, ip_limit = excluded.ip_limit, \
             note = excluded.note, updated_at = excluded.updated_at"
        ))
        .bind(s.id.0)
        .bind(&s.spec.name)
        .bind(s.spec.data_limit.map(|b| b.get()))
        .bind(s.spec.duration_days)
        .bind(s.spec.reset.as_str())
        .bind(s.spec.device_limit)
        .bind(s.spec.ip_limit)
        .bind(&s.spec.note)
        .bind(s.created_at.secs())
        .bind(s.updated_at.secs())
        .execute(&mut *tx)
        .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `DELETE FROM plans WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: PlanId, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM plans WHERE id = ?")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `SELECT plan_id FROM admin_plans WHERE admin_id = ? ORDER BY plan_id` as `AllowedPlans`.
    async fn allowed(&self, admin: AdminId) -> Result<AllowedPlans> {
        let rows = sqlx::query_as::<_, (i64,)>("SELECT plan_id FROM admin_plans WHERE admin_id = ? ORDER BY plan_id")
            .bind(admin.0)
            .fetch_all(&self.0)
            .await?;
        Ok(AllowedPlans(rows.into_iter().map(|(id,)| PlanId(id)).collect()))
    }

    /// In one transaction: `DELETE FROM admin_plans WHERE admin_id = ?`, one
    /// `INSERT INTO admin_plans (admin_id, plan_id) VALUES (?, ?)` per plan, `write_events`, `commit`.
    async fn set_allowed(&self, admin: AdminId, plans: &AllowedPlans, events: &[Envelope]) -> Result<()> {
        let mut tx = self.0.begin().await?;
        sqlx::query("DELETE FROM admin_plans WHERE admin_id = ?")
            .bind(admin.0)
            .execute(&mut *tx)
            .await?;
        for plan in &plans.0 {
            sqlx::query("INSERT INTO admin_plans (admin_id, plan_id) VALUES (?, ?)")
                .bind(admin.0)
                .bind(plan.0)
                .execute(&mut *tx)
                .await?;
        }
        write_events(&mut tx, events).await?;
        tx.commit().await?;
        Ok(())
    }
}
