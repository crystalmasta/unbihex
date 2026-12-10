//! Catalog context: plans (tariffs) and which plans a reseller may use. A plan's terms are
//! copied into a user when applied, so changing a plan never changes users that have it.

use panel_kernel::{AdminId, Bytes, PlanId, ResetStrategy, UnixTime};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum PlanError {
    #[error("Invalid plan name")]
    InvalidName,
    #[error("Duration must be at least one day")]
    ShortDuration,
    #[error("Limits cannot be negative")]
    NegativeLimit,
}

/// What a plan gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanSpec {
    pub name: String,
    pub data_limit: Option<Bytes>,
    pub duration_days: Option<i64>,
    pub reset: ResetStrategy,
    pub device_limit: Option<i64>,
    pub ip_limit: Option<i64>,
    pub note: Option<String>,
}

impl PlanSpec {
    /// Name of 1 to 64 characters after trimming (trimmed in place), duration at least a
    /// day, limits not negative.
    fn validate(&mut self) -> Result<(), PlanError> {
        self.name = self.name.trim().to_owned();
        if !(1..=64).contains(&self.name.chars().count()) {
            return Err(PlanError::InvalidName);
        }
        if self.duration_days.is_some_and(|d| d < 1) {
            return Err(PlanError::ShortDuration);
        }
        if [self.device_limit, self.ip_limit].iter().flatten().any(|v| *v < 0) {
            return Err(PlanError::NegativeLimit);
        }
        Ok(())
    }
}

/// A change: `None` keeps a field, `Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct PlanChanges {
    pub name: Option<String>,
    pub data_limit: Option<Option<Bytes>>,
    pub duration_days: Option<Option<i64>>,
    pub reset: Option<ResetStrategy>,
    pub device_limit: Option<Option<i64>>,
    pub ip_limit: Option<Option<i64>>,
    pub note: Option<Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogEvent {
    PlanCreated { plan: PlanId, name: String },
    PlanUpdated { plan: PlanId, fields: Vec<&'static str> },
    PlanDeleted { plan: PlanId },
    AllowedPlansSet { admin: AdminId, plans: Vec<PlanId> },
}

/// The whole state of a plan as repositories store it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanState {
    pub id: PlanId,
    pub spec: PlanSpec,
    pub created_at: UnixTime,
    pub updated_at: UnixTime,
}

/// A plan.
#[derive(Clone, Debug)]
pub struct Plan {
    s: PlanState,
    events: Vec<CatalogEvent>,
}

impl Plan {
    pub fn create(id: PlanId, mut spec: PlanSpec, now: UnixTime) -> Result<Plan, PlanError> {
        spec.validate()?;
        let name = spec.name.clone();
        Ok(Plan { s: PlanState { id, spec, created_at: now, updated_at: now }, events: vec![CatalogEvent::PlanCreated { plan: id, name }] })
    }

    pub fn restore(s: PlanState) -> Plan {
        Plan { s, events: Vec::new() }
    }

    pub fn state(&self) -> &PlanState {
        &self.s
    }
    pub fn id(&self) -> PlanId {
        self.s.id
    }
    pub fn spec(&self) -> &PlanSpec {
        &self.s.spec
    }

    pub fn take_events(&mut self) -> Vec<CatalogEvent> {
        std::mem::take(&mut self.events)
    }

    /// Applies the present fields and validates the result; nothing changes on an error.
    pub fn change(&mut self, c: &PlanChanges, now: UnixTime) -> Result<Vec<&'static str>, PlanError> {
        let mut spec = self.s.spec.clone();
        let mut fields = Vec::new();
        if let Some(v) = &c.name {
            spec.name = v.clone();
            fields.push("name");
        }
        if let Some(v) = c.data_limit {
            spec.data_limit = v;
            fields.push("data_limit");
        }
        if let Some(v) = c.duration_days {
            spec.duration_days = v;
            fields.push("duration_days");
        }
        if let Some(v) = c.reset {
            spec.reset = v;
            fields.push("reset_strategy");
        }
        if let Some(v) = c.device_limit {
            spec.device_limit = v;
            fields.push("device_limit");
        }
        if let Some(v) = c.ip_limit {
            spec.ip_limit = v;
            fields.push("ip_limit");
        }
        if let Some(v) = &c.note {
            spec.note = v.clone();
            fields.push("note");
        }
        spec.validate()?;
        self.s.spec = spec;
        self.s.updated_at = now;
        self.events.push(CatalogEvent::PlanUpdated { plan: self.s.id, fields: fields.clone() });
        Ok(fields)
    }

    pub fn mark_deleted(&mut self) {
        self.events.push(CatalogEvent::PlanDeleted { plan: self.s.id });
    }
}

/// The plans a reseller may use; empty means every plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedPlans(pub Vec<PlanId>);

impl AllowedPlans {
    pub fn permits(&self, plan: PlanId) -> bool {
        self.0.is_empty() || self.0.contains(&plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> PlanSpec {
        PlanSpec { name: "  month ".into(), duration_days: Some(30), ..Default::default() }
    }

    #[test]
    fn plans_validate_and_trim() {
        let mut p = Plan::create(PlanId(1), spec(), UnixTime(5)).unwrap();
        assert_eq!(p.spec().name, "month");
        assert_eq!(p.take_events(), vec![CatalogEvent::PlanCreated { plan: PlanId(1), name: "month".into() }]);
        let bad = |s: PlanSpec| Plan::create(PlanId(1), s, UnixTime(5)).unwrap_err();
        assert_eq!(bad(PlanSpec { name: "  ".into(), ..spec() }), PlanError::InvalidName);
        assert_eq!(bad(PlanSpec { name: "x".repeat(65), ..spec() }), PlanError::InvalidName);
        assert_eq!(bad(PlanSpec { duration_days: Some(0), ..spec() }), PlanError::ShortDuration);
        assert_eq!(bad(PlanSpec { ip_limit: Some(-1), ..spec() }), PlanError::NegativeLimit);
    }

    #[test]
    fn a_failed_change_leaves_the_plan_alone() {
        let mut p = Plan::create(PlanId(1), spec(), UnixTime(5)).unwrap();
        p.take_events();
        let c = PlanChanges { name: Some("week".into()), duration_days: Some(Some(0)), ..Default::default() };
        assert_eq!(p.change(&c, UnixTime(6)), Err(PlanError::ShortDuration));
        assert_eq!((p.spec().name.as_str(), p.state().updated_at), ("month", UnixTime(5)));
        assert!(p.take_events().is_empty());
        let ok = PlanChanges { name: Some(" week".into()), duration_days: Some(None), ..Default::default() };
        assert_eq!(p.change(&ok, UnixTime(6)).unwrap(), vec!["name", "duration_days"]);
        assert_eq!((p.spec().name.as_str(), p.spec().duration_days), ("week", None));
    }

    #[test]
    fn empty_allow_lists_allow_everything() {
        assert!(AllowedPlans::default().permits(PlanId(3)));
        assert!(AllowedPlans(vec![PlanId(1)]).permits(PlanId(1)));
        assert!(!AllowedPlans(vec![PlanId(1)]).permits(PlanId(3)));
    }
}
