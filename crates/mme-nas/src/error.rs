//! Typed, panic-free errors for 3GPP TS 24.301 / TS 24.008 NAS encoding, decoding, and security.

use thiserror::Error;

/// Errors produced during NAS PDU encoding, decoding, or security envelope verification.
#[derive(Debug, Error)]
pub enum NasError {
    /// Input buffer ended before the required field or IE could be read.
    #[error("truncated NAS buffer while reading {context}: expected {expected} bytes, got {actual}")]
    Truncated {
        expected: usize,
        actual: usize,
        context: &'static str,
    },

    /// Protocol Discriminator nibble is neither EMM (`0x7`) nor ESM (`0x2`).
    #[error("invalid NAS protocol discriminator: {0:#04x}")]
    InvalidProtocolDiscriminator(u8),

    /// Security Header Type nibble is not a recognized TS 24.301 §9.3.1 value.
    #[error("invalid NAS security header type: {0:#04x}")]
    InvalidSecurityHeaderType(u8),

    /// Unrecognized EMM message type octet.
    #[error("unknown EMM message type: {0:#04x}")]
    UnknownEmmMessageType(u8),

    /// Unrecognized ESM message type octet.
    #[error("unknown ESM message type: {0:#04x}")]
    UnknownEsmMessageType(u8),

    /// An IE contained an out-of-range or semantically invalid value.
    #[error("invalid NAS IE '{ie}': {reason}")]
    InvalidIeValue { ie: &'static str, reason: String },

    /// An IE value length fell outside its 3GPP-mandated bounds.
    #[error("invalid length for NAS IE '{ie}': got {len}, expected {min}..={max}")]
    InvalidLength {
        ie: &'static str,
        len: usize,
        min: usize,
        max: usize,
    },

    /// 32-bit NAS integrity MAC-I check failed.
    #[error("NAS MAC-I verification failed: expected {:02x?}, got {:02x?}", expected, actual)]
    MacVerificationFailed { expected: [u8; 4], actual: [u8; 4] },

    /// 16-bit Service Request Short MAC check failed.
    #[error("NAS Short MAC verification failed: expected {:02x?}, got {:02x?}", expected, actual)]
    ShortMacVerificationFailed { expected: [u8; 2], actual: [u8; 2] },

    /// Security header or security state usage violated 3GPP NAS security rules.
    #[error("NAS security context error: {reason}")]
    SecurityContextMismatch { reason: String },

    /// Field length exceeded the maximum representable width (e.g., `u8` LV or `u16` LV-E).
    #[error("NAS encoding length overflow for '{field}': length {len} exceeds maximum {max}")]
    EncodingOverflow {
        field: &'static str,
        len: usize,
        max: usize,
    },

    /// Error propagated from `mme-common` identifier validation (IMSI, PLMN, GUTI, etc.).
    #[error("common identifier error: {0}")]
    Common(#[from] mme_common::CommonError),
}
