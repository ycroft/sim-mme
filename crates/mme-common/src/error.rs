//! Typed error definitions for `mme-common`.

use thiserror::Error;

/// Unified error type for `mme-common` parsing, validation, and I/O operations.
#[derive(Debug, Error)]
pub enum CommonError {
    /// Invalid PLMN MCC/MNC string or digit array.
    #[error("invalid PLMN: {reason}")]
    InvalidPlmn { reason: String },

    /// Invalid 3-byte 3GPP TBCD PLMN encoding.
    #[error("invalid PLMN TBCD bytes {bytes:02x?}: {reason}")]
    InvalidPlmnTbcd { bytes: [u8; 3], reason: String },

    /// Invalid IMSI string.
    #[error("invalid IMSI '{value}': {reason}")]
    InvalidImsi { value: String, reason: String },

    /// Invalid 3GPP BCD-encoded IMSI payload.
    #[error("invalid IMSI BCD bytes: {reason}")]
    InvalidImsiBcd { reason: String },

    /// Invalid 28-bit E-UTRAN Cell Identity.
    #[error("invalid E-UTRAN cell ID {cell_id:#x}: must fit in 28 bits (<= 0x0fff_ffff)")]
    InvalidCellId { cell_id: u32 },

    /// Invalid 24-bit eNB-UE-S1AP-ID.
    #[error("invalid eNB-UE-S1AP-ID {value}: must fit in 24 bits (<= 16777215)")]
    InvalidEnbUeS1apId { value: u32 },

    /// Invalid EPS Bearer Identity (must be in 5..=15 per 3GPP TS 24.007).
    #[error("invalid EBI {value}: must be in range 5..=15")]
    InvalidEbi { value: u8 },

    /// Invalid QCI value (0 is reserved in EPS QoS).
    #[error("invalid QCI {value}: must be in range 1..=255")]
    InvalidQci { value: u8 },

    /// Invalid security or authentication algorithm name or code.
    #[error("invalid {kind} algorithm '{value}'")]
    InvalidAlgorithm { kind: &'static str, value: String },

    /// Invalid 11-byte GUTI Mobile Identity encoding.
    #[error("invalid GUTI bytes: {reason}")]
    InvalidGutiBytes { reason: String },

    /// Invalid hexadecimal string in configuration or subscriber CSV.
    #[error("invalid hex value for '{field}': {reason}")]
    InvalidHex { field: String, reason: String },

    /// Invalid IPv4 CIDR notation.
    #[error("invalid IPv4 CIDR '{value}': {reason}")]
    InvalidIpv4Cidr { value: String, reason: String },

    /// Failed to read configuration file from disk.
    #[error("failed to read config file '{path}': {source}")]
    ConfigIo {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse TOML configuration file.
    #[error("failed to parse config file '{path}': {source}")]
    ConfigParse {
        path: String,
        #[source]
        source: toml::de::Error,
    },

    /// Semantic configuration validation error.
    #[error("config validation failed for '{field}': {reason}")]
    ConfigValidation { field: String, reason: String },

    /// Failed to read or write subscriber CSV file.
    #[error("failed to access subscriber file '{path}': {source}")]
    SubscriberIo {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Malformed subscriber CSV record.
    #[error("subscriber CSV error at line {line}: {reason}")]
    SubscriberCsv { line: usize, reason: String },

    /// Duplicate IMSI found while populating subscriber store.
    #[error("duplicate subscriber IMSI '{imsi}'")]
    DuplicateSubscriber { imsi: String },

    /// Subscriber IMSI not found in store.
    #[error("subscriber IMSI '{imsi}' not found")]
    SubscriberNotFound { imsi: String },
}
