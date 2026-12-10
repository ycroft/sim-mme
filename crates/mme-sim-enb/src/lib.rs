//! `mme-sim-enb` — Lightweight virtual eNodeB & UE simulator for closed-loop CI and load testing.
//!
//! Planned responsibilities (see `docs/requirements/07-automated-testing-engineering.md`):
//! - Simulated eNodeB & USIM state machines supporting both In-Memory carrier and real SCTP/UDP loopback.
//! - Automated regression flows for Attach, AKA/SMC, TAU, EN-DC Option 3x split bearer switch, Handover, and Detach.
//! - High-concurrency attach rate and S1-U throughput self-benchmarking.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-sim-enb: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-sim-enb");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
