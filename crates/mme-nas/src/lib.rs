//! `mme-nas` — Pure-Rust 3GPP TS 24.301 / TS 24.008 EPS Mobility & Session Management NAS codec.
//!
//! Planned responsibilities (see `docs/requirements/03-3gpp-protocol-and-fsm.md`):
//! - Panic-free EMM & ESM message and IE bit-level encoder/decoder (Attach, Auth, SMC, TAU, Service Request, Detach, PDN/Bearer).
//! - NAS security header wrapping/unwrapping (`mme-crypto` integrity & ciphering integration).
//! - UE Network Capability `DCNR` / EN-DC bit handling.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-nas: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-nas");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
