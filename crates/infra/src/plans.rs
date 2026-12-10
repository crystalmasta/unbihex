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
    todo!()
}

#[async_trait]
impl PlanRepo for SqlitePlans {
    async fn next_id(&self) -> Result<PlanId> {
        Ok(PlanId(next_id(&self.0, "plans").await?))
    }

    async fn get(&self, id: PlanId) -> Result<Option<Plan>> {
        todo!()
    }

    /// `WHERE name = ? COLLATE NOCASE`.
    async fn by_name(&self, name: &str) -> Result<Option<Plan>> {
        todo!()
    }

    /// `ORDER BY id`; with `Some(ids)`: an empty slice gives an empty list, otherwise
    /// `WHERE id IN (?, ?, ...)` with one `?` per id, each bound in a loop (`q = q.bind(id.0)`).
    async fn list(&self, only: Option<&[PlanId]>) -> Result<Vec<Plan>> {
        todo!()
    }

    /// In one transaction: `INSERT INTO plans ({COLUMNS}) VALUES (10 x ?) ON CONFLICT(id) DO UPDATE
    /// SET` every column but `id` and `created_at` `= excluded.<column>`; binds from
    /// `plan.state()` (`s.spec.reset.as_str()`, `s.spec.data_limit.map(|b| b.get())`, times `.secs()`);
    /// then `write_events`, `commit`.
    async fn save(&self, plan: &Plan, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `DELETE FROM plans WHERE id = ?` and `write_events` in one transaction.
    async fn delete(&self, id: PlanId, events: &[Envelope]) -> Result<()> {
        todo!()
    }

    /// `SELECT plan_id FROM admin_plans WHERE admin_id = ? ORDER BY plan_id` as `AllowedPlans`.
    async fn allowed(&self, admin: AdminId) -> Result<AllowedPlans> {
        todo!()
    }

    /// In one transaction: `DELETE FROM admin_plans WHERE admin_id = ?`, one
    /// `INSERT INTO admin_plans (admin_id, plan_id) VALUES (?, ?)` per plan, `write_events`, `commit`.
    async fn set_allowed(&self, admin: AdminId, plans: &AllowedPlans, events: &[Envelope]) -> Result<()> {
        todo!()
    }
}
