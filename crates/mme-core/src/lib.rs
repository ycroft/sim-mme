//! `mme-core` — MME control-plane orchestration, eNB/UE/E-RAB FSMs, EN-DC Option 3x, and local HSS.
//!
//! Planned responsibilities (see `docs/requirements/02-system-architecture.md` and `03-3gpp-protocol-and-fsm.md`):
//! - Per-eNB and Per-UE Tokio actor hierarchy eliminating cross-UE lock contention.
//! - Complete LTE & 5G-NSA EN-DC Option 3x signaling workflows (`S1Setup`, `Attach`, `AKA`, `SMC`, `TAU`, `Handover`, `E-RAB Modification Indication`, `Detach`).
//! - Dynamic UE IPv4/IPv6 pool allocation and live local HSS management.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-core: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-core");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
