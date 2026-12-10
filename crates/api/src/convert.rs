//! Conversions between the JSON of API v1 (`dto`) and the app: aggregates into views, bodies
//! into use-case inputs.

use panel_app::catalog::{NewPlanInput, PlanPatchInput};
use panel_app::iam::{AdminPatchInput, NewAdminInput, SessionInfo, Tokens};
use panel_app::ports::{AuditEntry, UserQuery};
use panel_app::subscribers::{BulkAction, BulkFailure, BulkResult, NewUserInput, UserPatchInput};
use panel_catalog::Plan;
use panel_iam::Admin;
use panel_kernel::{AdminId, PlanId};
use panel_subscribers::{QueuedPlan, User};

use crate::dto::*;

/// `TokensView` with `token_type: "bearer"`.
pub fn tokens_view(t: Tokens) -> TokensView {
    todo!()
}

/// Every field from `a.state()`: `s.id.0`, `s.username.to_string()`, `s.role.as_str()`,
/// `s.quota.max_users`, `s.quota.max_traffic.map(|b| b.get())`, times `.secs()`.
pub fn admin_view(a: &Admin) -> AdminView {
    todo!()
}

/// From `info.state` (times `.secs()`) and `info.current`.
pub fn session_view(info: &SessionInfo) -> SessionView {
    todo!()
}

/// From `p.state()`: `s.id.0`, `s.spec.name.clone()`, `s.spec.data_limit.map(|b| b.get())`,
/// `s.spec.reset.as_str()`, the other spec fields as they are, times `.secs()`.
pub fn plan_view(p: &Plan) -> PlanView {
    todo!()
}

/// Every field from `u.state()` in [`UserView`]'s order: ids `.0`, `status.as_str()`,
/// `reset.as_str()`, `Bytes` `.get()`, times `.secs()` (`Option`s with `.map`); credentials
/// as `CredentialView { protocol: c.protocol.as_str(), secret: c.secret.clone(), created_at }`.
pub fn user_view(u: &User) -> UserView {
    todo!()
}

/// Queue entries with `position` = index + 1.
pub fn queue_view(queue: &[QueuedPlan]) -> Vec<QueuedPlanView> {
    todo!()
}

pub fn bulk_view(r: BulkResult) -> BulkResultView {
    todo!()
}

/// `admin_id.map(|a| a.0)`, `at.secs()`, the rest as it is.
pub fn audit_view(e: &AuditEntry) -> AuditView {
    todo!()
}

/// Field by field; `role.into()`.
pub fn admin_input(b: AdminCreateBody) -> NewAdminInput {
    todo!()
}

/// Field by field; `role.map(Into::into)`.
pub fn admin_patch(b: AdminPatchBody) -> AdminPatchInput {
    todo!()
}

/// `reset: b.reset_strategy.into()`, the rest field by field.
pub fn plan_input(b: PlanCreateBody) -> NewPlanInput {
    todo!()
}

/// `reset: b.reset_strategy.map(Into::into)`, the rest field by field.
pub fn plan_patch(b: PlanPatchBody) -> PlanPatchInput {
    todo!()
}

/// `owner: b.owner_id.map(AdminId)`, `plan: b.plan_id.map(PlanId)`, `reset: b.reset_strategy.into()`,
/// the rest field by field.
pub fn user_input(b: UserCreateBody) -> NewUserInput {
    todo!()
}

/// `owner: b.owner_id.map(AdminId)`, `reset: b.reset_strategy.map(Into::into)`, the rest field by field.
pub fn user_patch(b: UserPatchBody) -> UserPatchInput {
    todo!()
}

/// `UserQuery { owner, status, plan, search, sort }` from the query (`sort` default `Id`).
pub fn user_query(q: &UsersQuery) -> UserQuery {
    todo!()
}

/// `AddDays { days }` → `BulkAction::AddDays(days)`, `AddTraffic { bytes }` → `AddTraffic(bytes)`,
/// `SetPlan { plan_id, carry_over }` → `SetPlan { plan: PlanId(plan_id), carry_over }`, the rest by name.
pub fn bulk_action(b: BulkActionBody) -> BulkAction {
    todo!()
}
