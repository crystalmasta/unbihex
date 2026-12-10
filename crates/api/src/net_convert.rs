//! Conversions of the network API (stage 3): bodies into domain specs, aggregates into views.

use panel_app::ports::CoreOnline;
use panel_kernel::InboundId;
use panel_network::{Host, HostSpec, Inbound, InboundSpec, Reality, Security, Tls};

use crate::dto::*;

/// `InboundSpec` field by field; `SecurityBody::Reality { .. }` → `Security::Reality(Reality { dest,
/// server_names, private_key, public_key: String::new(), short_ids })` (the app fills the public key),
/// `SecurityBody::Tls { .. }` → `Security::Tls(Tls { certificate_file, key_file })`.
pub fn inbound_spec(b: InboundBody) -> InboundSpec {
    todo!()
}

/// From `i.state()`: `s.id.0`, the spec's fields, `Security::Reality(r)` → `SecurityView::Reality { dest,
/// server_names, public_key, short_ids }` (clones; never the private key), `Security::Tls(t)` →
/// `SecurityView::Tls { .. }`, times `.secs()`.
pub fn inbound_view(i: &Inbound) -> InboundView {
    todo!()
}

/// `HostSpec { inbound: InboundId(b.inbound_id), .. }` field by field.
pub fn host_spec(b: HostBody) -> HostSpec {
    todo!()
}

/// From `h.state()`: `s.id.0`, `s.spec.inbound.0`, the other spec fields cloned, times `.secs()`.
pub fn host_view(h: &Host) -> HostView {
    todo!()
}

/// `user_id` is `o.key` parsed as `i64` (`unwrap_or(0)`), the rest as it is.
pub fn online_view(o: &CoreOnline) -> OnlineView {
    todo!()
}
