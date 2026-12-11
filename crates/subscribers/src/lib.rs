//! Subscribers context: VPN users. The [`User`] aggregate keeps every rule of a user's life
//! (status from limits, on_hold, traffic resets, plans and their queue, extensions) and
//! records what happened as [`UserEvent`]s. Who may manage a user and how much a reseller may
//! hand out are policies here too ([`Viewer`], [`ResellerQuota`]).

mod access;
mod policy;
mod user;

pub use access::{AccessError, Device, DeviceInfo, PortalSession, Subscription, admit_device};
pub use policy::{QuotaError, QuotaUsage, ResellerQuota, Viewer};
pub use user::{
    Credential, NewUser, PlanTerms, Protocol, QueuedPlan, Reminder, ReminderKind, ReminderRules, User, UserChanges, UserError,
    UserEvent, UserState, UserStatus,
    generate_credentials, next_reset_at,
};
