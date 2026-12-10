//! `mme-fault` — Programmable fault-injection and negative testing engine.
//!
//! Planned responsibilities (see `docs/requirements/03-3gpp-protocol-and-fsm.md` and `05-control-api-and-observability.md`):
//! - Multi-criteria rule matching by IMSI, eNB ID, procedure code, NAS message type, direction, and hit count.
//! - Actions: Drop, Delay, Reject with custom S1AP/EMM/ESM Cause, IE override, raw byte corruption, SCTP Abort.
//! - Thread-safe live rule updates and hit counters exposed via `mme-api`.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-fault: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-fault");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
