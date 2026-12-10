//! `mme-s1ap` — Pure-Rust 3GPP TS 36.413 S1AP ASN.1 APER codec and `RawOrTypedIe` container.
//!
//! Planned responsibilities (see `docs/requirements/03-3gpp-protocol-and-fsm.md`):
//! - Panic-free ASN.1 APER bit-level encoder/decoder for S1AP InitiatingMessage, SuccessfulOutcome, UnsuccessfulOutcome.
//! - Release 15/16 EN-DC Option 3x messages (`E-RAB Modification Indication/Confirm`, `Extended-UE-AMBR`, `RestrictDCNR`).
//! - Fault-injection raw IE override container for negative eNB protocol testing.

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for M0 workspace scaffolding checks.
pub fn health_status() -> &'static str {
    "mme-s1ap: scaffold ready (M0)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-s1ap");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }
}
