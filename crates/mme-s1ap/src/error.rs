//! Typed error definitions for S1AP ASN.1 APER encoding/decoding and validation.

use thiserror::Error;

/// Error type returned by all `mme-s1ap` APER codec, IE, and PDU operations.
///
/// Library production paths never panic on truncated, oversized, or malformed wire payloads;
/// every failure surfaces as a structured `S1apError`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum S1apError {
    /// Input buffer ended before the required number of bits or octets could be read.
    #[error("unexpected end of APER input at bit offset {bit_offset} (needed {needed_bits} bits, remaining {remaining_bits} bits)")]
    UnexpectedEof {
        bit_offset: usize,
        needed_bits: usize,
        remaining_bits: usize,
    },

    /// Integer or field value fell outside its ASN.1 constraint bounds.
    #[error("value {value} out of constrained range [{min}..={max}] for {context}")]
    ValueOutOfRange {
        context: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },

    /// Length value fell outside allowed ASN.1 size constraints or APER unfragmented limits.
    #[error("length {length} out of valid range [{min}..={max}] for {context}")]
    LengthOutOfRange {
        context: &'static str,
        length: usize,
        min: usize,
        max: usize,
    },

    /// Invalid bit count requested in low-level bit reader/writer (must be `<= 64`).
    #[error("invalid bit count {count} (maximum 64)")]
    InvalidBitCount { count: usize },

    /// Invalid constraint bounds passed to APER codec (`lb > ub`).
    #[error("invalid APER constraint bounds: lb ({lb}) > ub ({ub})")]
    InvalidConstraint { lb: u64, ub: u64 },

    /// APER length determinant uses fragmented form (`>= 16384`), not supported for S1AP control PDUs.
    #[error("unsupported APER fragmented length determinant header {header:#04x}")]
    UnsupportedFragmentation { header: u8 },

    /// Encountered an unknown or invalid ASN.1 CHOICE tag / ENUMERATED index.
    #[error("invalid {context} discriminant {value}")]
    InvalidDiscriminant { context: &'static str, value: u64 },

    /// Negative or oversized unconstrained integer encountered where non-negative `u64` was expected.
    #[error("invalid unconstrained integer encoding for {context}: {reason}")]
    InvalidUnconstrainedInt {
        context: &'static str,
        reason: &'static str,
    },

    /// Invalid PrintableString or UTF-8 characters.
    #[error("invalid string encoding for {context}: {reason}")]
    InvalidString {
        context: &'static str,
        reason: &'static str,
    },

    /// Invalid 3GPP PLMN TBCD encoding inside an S1AP IE.
    #[error("invalid PLMN identity bytes: {reason}")]
    InvalidPlmn { reason: String },

    /// A required IE was missing when accessing or validating a typed S1AP message.
    #[error("missing mandatory S1AP IE id={ie_id} ({ie_name})")]
    MissingMandatoryIe { ie_id: u16, ie_name: &'static str },

    /// An IE existed in the PDU but did not hold the expected typed variant (e.g., it was `Raw` or mismatched).
    #[error("unexpected IE value type for IE id={ie_id} ({expected})")]
    UnexpectedIeType { ie_id: u16, expected: &'static str },

    /// Invalid inner ProtocolIE-SingleContainer IE ID inside a list IE.
    #[error("unexpected container item IE id={actual}, expected {expected}")]
    UnexpectedContainerItemId { expected: u16, actual: u16 },

    /// Invalid S1AP PDU framing or procedure/choice mismatch.
    #[error("invalid S1AP PDU: {reason}")]
    InvalidPdu { reason: String },
}
