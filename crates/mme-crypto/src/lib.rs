//! `mme-crypto` — Pure-Rust 3GPP EPS security algorithms and key derivation.
//!
//! Planned responsibilities (see `docs/requirements/03-3gpp-protocol-and-fsm.md`):
//! - EPS AKA: Milenage (3GPP TS 35.205~208) and Test USIM XOR (TS 34.108).
//! - KDF (TS 33.401 / TS 33.220): `K_ASME`, `K_NASenc`, `K_NASint`, `K_eNB`, `NH`/`NCC`.
//! - Ciphering & Integrity: EEA0/EIA0, EEA1/EIA1 (SNOW 3G), EEA2/EIA2 (AES-128), EEA3/EIA3 (ZUC-128).

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-crypto: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-crypto");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
