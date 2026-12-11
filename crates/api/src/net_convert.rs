//! Conversions of the network API (stage 3): bodies into domain specs, aggregates into views.

use panel_app::ports::CoreOnline;
use panel_kernel::InboundId;
use panel_network::{Host, HostSpec, Inbound, InboundSpec, Reality, Security, Tls};

use crate::dto::*;

/// `InboundSpec` field by field; `SecurityBody::Reality { .. }` → `Security::Reality(Reality { dest,
/// server_names, private_key, public_key: String::new(), short_ids })` (the app fills the public key),
/// `SecurityBody::Tls { .. }` → `Security::Tls(Tls { certificate_file, key_file })`.
pub fn inbound_spec(b: InboundBody) -> InboundSpec {
    match b.security {
        SecurityBody::Reality { dest, server_names, private_key, short_ids } => InboundSpec {
            tag: b.tag,
            protocol: b.protocol.into(),
            listen: b.listen,
            port: b.port,
            security: Security::Reality(Reality {
                dest,
                server_names,
                private_key,
                public_key: String::new(),
                short_ids,
            }),
            enabled: b.enabled,
        },
        SecurityBody::Tls { certificate_file, key_file } => InboundSpec {
            tag: b.tag,
            protocol: b.protocol.into(),
            listen: b.listen,
            port: b.port,
            security: Security::Tls(Tls {
                certificate_file,
                key_file,
            }),
            enabled: b.enabled,
        },
    }
}

/// From `i.state()`: `s.id.0`, the spec's fields, `Security::Reality(r)` → `SecurityView::Reality { dest,
/// server_names, public_key, short_ids }` (clones; never the private key), `Security::Tls(t)` →
/// `SecurityView::Tls { .. }`, times `.secs()`.
pub fn inbound_view(i: &Inbound) -> InboundView {
    let s = i.state();
    let created_at = s.created_at.secs();
    let updated_at = s.updated_at.secs();
    match &s.spec.security {
        Security::Reality(r) => InboundView {
            id: s.id.0,
            tag: s.spec.tag.clone(),
            protocol: s.spec.protocol.as_str(),
            listen: s.spec.listen.clone(),
            port: s.spec.port,
            security: SecurityView::Reality {
                dest: r.dest.clone(),
                server_names: r.server_names.clone(),
                public_key: r.public_key.clone(),
                short_ids: r.short_ids.clone(),
            },
            enabled: s.spec.enabled,
            created_at,
            updated_at,
        },
        Security::Tls(t) => InboundView {
            id: s.id.0,
            tag: s.spec.tag.clone(),
            protocol: s.spec.protocol.as_str(),
            listen: s.spec.listen.clone(),
            port: s.spec.port,
            security: SecurityView::Tls {
                certificate_file: t.certificate_file.clone(),
                key_file: t.key_file.clone(),
            },
            enabled: s.spec.enabled,
            created_at,
            updated_at,
        },
    }
}

/// `HostSpec { inbound: InboundId(b.inbound_id), .. }` field by field.
pub fn host_spec(b: HostBody) -> HostSpec {
    HostSpec {
        inbound: InboundId(b.inbound_id),
        remark: b.remark,
        address: b.address,
        port: b.port,
        sni: b.sni,
        fingerprint: b.fingerprint,
        enabled: b.enabled,
    }
}

/// From `h.state()`: `s.id.0`, `s.spec.inbound.0`, the other spec fields cloned, times `.secs()`.
pub fn host_view(h: &Host) -> HostView {
    let s = h.state();
    let created_at = s.created_at.secs();
    let updated_at = s.updated_at.secs();
    HostView {
        id: s.id.0,
        inbound_id: s.spec.inbound.0,
        remark: s.spec.remark.clone(),
        address: s.spec.address.clone(),
        port: s.spec.port,
        sni: s.spec.sni.clone(),
        fingerprint: s.spec.fingerprint.clone(),
        enabled: s.spec.enabled,
        created_at,
        updated_at,
    }
}

/// `user_id` is `o.key` parsed as `i64` (`unwrap_or(0)`), the rest as it is.
pub fn online_view(o: &CoreOnline) -> OnlineView {
    OnlineView {
        user_id: o.key.parse().unwrap_or(0),
        connections: o.connections,
        ips: o.ips.clone(),
    }
}
