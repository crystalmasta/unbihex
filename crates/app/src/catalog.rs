//! Use cases of the catalog: plans and the plans each reseller may use.

use panel_catalog::{AllowedPlans, CatalogEvent, Plan, PlanChanges, PlanSpec};
use panel_kernel::{AdminId, PlanId, ResetStrategy};
use panel_subscribers::PlanTerms;

use crate::error::bytes;
use crate::events::DomainEvent;
use crate::{Actor, App, AppError, AppResult};

#[derive(Clone, Debug, Default)]
pub struct NewPlanInput {
    pub name: String,
    pub data_limit: Option<i64>,
    pub duration_days: Option<i64>,
    pub reset: ResetStrategy,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
}

/// `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct PlanPatchInput {
    pub name: Option<String>,
    pub data_limit: Option<Option<i64>>,
    pub duration_days: Option<Option<i64>>,
    pub reset: Option<ResetStrategy>,
    pub device_limit: Option<Option<i64>>,
    pub ip_limit: Option<Option<i64>>,
    pub note: Option<Option<String>>,
}

/// What a plan gives a user (the anti-corruption step between catalog and subscribers).
pub(crate) fn plan_terms(p: &Plan) -> PlanTerms {
    let s = p.spec();
    PlanTerms { plan: p.id(), data_limit: s.data_limit, duration_days: s.duration_days, reset: s.reset, device_limit: s.device_limit, ip_limit: s.ip_limit }
}

fn catalog(events: Vec<CatalogEvent>) -> impl Iterator<Item = DomainEvent> {
    events.into_iter().map(DomainEvent::Catalog)
}

fn plan_not_found() -> AppError {
    AppError::not_found("Plan not found")
}

impl App {
    /// Owners see every plan; a reseller its allow list (every plan when the list is empty).
    pub async fn list_plans(&self, actor: &Actor) -> AppResult<Vec<Plan>> {
        if actor.is_owner() {
            return Ok(self.plans.list(None).await?);
        }
        let allowed = self.plans.allowed(actor.admin.id()).await?;
        let only = if allowed.0.is_empty() { None } else { Some(allowed.0.as_slice()) };
        Ok(self.plans.list(only).await?)
    }

    /// A plan the actor may use: 404 when missing, 403 outside a reseller's allow list.
    pub async fn usable_plan(&self, actor: &Actor, id: PlanId) -> AppResult<Plan> {
        let plan = self.plans.get(id).await?.ok_or_else(plan_not_found)?;
        if !actor.is_owner() && !self.plans.allowed(actor.admin.id()).await?.permits(id) {
            return Err(AppError::forbidden("This plan is not allowed"));
        }
        Ok(plan)
    }

    pub async fn create_plan(&self, actor: &Actor, input: &NewPlanInput) -> AppResult<Plan> {
        actor.owner_only("manage plans")?;
        let now = self.now();
        let spec = PlanSpec {
            name: input.name.clone(),
            data_limit: bytes(input.data_limit)?,
            duration_days: input.duration_days,
            reset: input.reset,
            device_limit: input.device_limit,
            ip_limit: input.ip_limit,
            note: input.note.clone(),
        };
        let mut plan = Plan::create(self.plans.next_id().await?, spec, now)?;
        if self.plans.by_name(&plan.spec().name).await?.is_some() {
            return Err(AppError::conflict("Plan already exists"));
        }
        let events = actor.envelopes(now, catalog(plan.take_events()));
        self.plans.save(&plan, &events).await?;
        Ok(plan)
    }

    /// Users keep the terms they got from the plan before.
    pub async fn patch_plan(&self, actor: &Actor, id: PlanId, input: &PlanPatchInput) -> AppResult<Plan> {
        actor.owner_only("manage plans")?;
        let now = self.now();
        let mut plan = self.plans.get(id).await?.ok_or_else(plan_not_found)?;
        let data_limit = match input.data_limit {
            Some(v) => Some(bytes(v)?),
            None => None,
        };
        let changes = PlanChanges {
            name: input.name.clone(),
            data_limit,
            duration_days: input.duration_days,
            reset: input.reset,
            device_limit: input.device_limit,
            ip_limit: input.ip_limit,
            note: input.note.clone(),
        };
        plan.change(&changes, now)?;
        if input.name.is_some() && self.plans.by_name(&plan.spec().name).await?.is_some_and(|other| other.id() != id) {
            return Err(AppError::conflict("Plan already exists"));
        }
        let events = actor.envelopes(now, catalog(plan.take_events()));
        self.plans.save(&plan, &events).await?;
        Ok(plan)
    }

    pub async fn delete_plan(&self, actor: &Actor, id: PlanId) -> AppResult<()> {
        actor.owner_only("manage plans")?;
        let now = self.now();
        let mut plan = self.plans.get(id).await?.ok_or_else(plan_not_found)?;
        plan.mark_deleted();
        let events = actor.envelopes(now, catalog(plan.take_events()));
        self.plans.delete(id, &events).await?;
        Ok(())
    }

    pub async fn allowed_plans(&self, actor: &Actor, admin: AdminId) -> AppResult<AllowedPlans> {
        actor.owner_only("manage plans")?;
        self.admins.get(admin).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        Ok(self.plans.allowed(admin).await?)
    }

    /// Every id must be a plan (400 "Unknown plan {id}").
    pub async fn set_allowed_plans(&self, actor: &Actor, admin: AdminId, plans: Vec<PlanId>) -> AppResult<()> {
        actor.owner_only("manage plans")?;
        self.admins.get(admin).await?.ok_or_else(|| AppError::not_found("Admin not found"))?;
        for id in &plans {
            if self.plans.get(*id).await?.is_none() {
                return Err(AppError::invalid(format!("Unknown plan {id}")));
            }
        }
        let event = CatalogEvent::AllowedPlansSet { admin, plans: plans.clone() };
        let events = actor.envelopes(self.now(), catalog(vec![event]));
        self.plans.set_allowed(admin, &AllowedPlans(plans), &events).await?;
        Ok(())
    }
}
