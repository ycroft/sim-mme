//! `mme-transport` — Strict cross-platform (Windows / Linux) transport HAL.
//!
//! Planned responsibilities (see `docs/requirements/02-system-architecture.md`):
//! - Unified `SctpListener` / `SctpAssociation` async traits (PPID = 18 for S1AP).
//! - Pure-Rust userspace SCTP state machine (RFC 4960 / RFC 9260) over Raw Socket, Npcap L2, or In-Memory carriers.
//! - Optional Linux native `lksctp` backend.
//! - High-throughput S1-U UDP socket pool and optional TUN / Wintun bridge.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-transport: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-transport");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
