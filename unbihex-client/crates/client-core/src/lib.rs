//! Unbihex client core: subscriptions, servers, routing presets and control of
//! the Unbihex engine (`Desktop\unbihex-engine`). Shared by the desktop app,
//! the Android app (same process) and, through the engine config JSON, the iOS
//! Packet Tunnel extension.

pub mod adblock;
pub mod advanced;
pub mod chain;
pub mod client;
pub mod controller;
pub mod devlog;
pub mod error;
pub mod fakeip_store;
pub mod health;
pub mod geo;
pub mod jsonsub;
pub mod links;
pub mod model;
pub mod ping;
pub mod plan;
pub mod reach;
pub mod redact;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod platform;
pub mod subscription;
pub mod trust;
pub mod notify;
pub mod update;
pub mod whitelist;

pub use client::{AddReport, Client, PingResult, TrustReport};
pub use controller::{ConnectionInfo, Controller, Status};
pub use error::{ClientError, Result};
pub use model::{AdblockStatus, AppData, AutoSelect, AutoTemplate, GeoFile, GeoSource, GeoStatus, PingMethod, ProxyMode, RoutingMode, Server, Settings, Subscription};

/// Version of the engine this client is built with.
pub const ENGINE_VERSION: &str = unbihex_engine::VERSION;
