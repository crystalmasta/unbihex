//! `unbihex-node`: the Unbihex core behind an HTTPS API that only the panel may use (see
//! `panel-node-proto`). It keeps running on the last state it got while the panel is away and
//! keeps the traffic until the panel takes it.

pub mod api;
pub mod server;
