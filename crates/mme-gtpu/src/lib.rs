//! `mme-gtpu` — 3GPP TS 29.281 GTPv1-U user plane, lock-free TEID table, and traffic generator.
//!
//! Planned responsibilities (see `docs/requirements/04-data-plane-and-traffic-engine.md`):
//! - Zero-allocation GTPv1-U header encode/decode, Echo Request/Response, End Marker, Error Indication.
//! - Lock-free `ArcSwap` TEID routing table for atomic EN-DC MeNB <-> SgNB tunnel switching.
//! - Dedicated OS-thread dual-mode S1-U engine (1~5 Gbps built-in traffic generator + TUN/Wintun bridge).

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-gtpu: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-gtpu");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
