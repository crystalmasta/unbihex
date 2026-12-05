//! 64-bit atomics on every target: the standard ones where the CPU has them,
//! `portable-atomic`'s lock-based ones elsewhere (32-bit MIPS routers, #64).

#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::{AtomicI64, AtomicU64};

#[cfg(not(target_has_atomic = "64"))]
pub use portable_atomic::{AtomicI64, AtomicU64};
