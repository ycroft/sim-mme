//! Typed errors for `mme-gtpu` codec, tunnel table, and user-plane engine.

use std::net::IpAddr;

use thiserror::Error;

/// Error type returned by GTPv1-U codec, tunnel table, and traffic engine operations.
#[derive(Debug, Error)]
pub enum GtpuError {
    /// Input buffer is shorter than required for a header or field.
    #[error("GTP-U packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    /// Unsupported GTP version (only version 1 is supported per TS 29.281).
    #[error("unsupported GTP version {version}: expected 1")]
    UnsupportedVersion { version: u8 },

    /// Invalid Protocol Type bit (must be 1 for GTPv1-U, 0 is GTP').
    #[error("invalid GTP protocol type bit {protocol_type}: expected 1 (GTP)")]
    InvalidProtocolType { protocol_type: u8 },

    /// Declared GTP-U header length does not fit inside available packet bytes.
    #[error("GTP-U length mismatch: header declares {declared} payload bytes, only {available} available")]
    LengthMismatch { declared: usize, available: usize },

    /// Malformed GTP-U extension header chain.
    #[error("invalid GTP-U extension header (type {ext_type:#04x}): {reason}")]
    InvalidExtensionHeader { ext_type: u8, reason: String },

    /// Malformed GTP-U Information Element.
    #[error("invalid GTP-U IE (type {ie_type:#04x}): {reason}")]
    InvalidIe { ie_type: u8, reason: String },

    /// Mandatory Information Element missing from signaling message.
    #[error("missing mandatory GTP-U IE {name} ({ie_type:#04x})")]
    MissingMandatoryIe { ie_type: u8, name: &'static str },

    /// Message type did not match expected signaling type.
    #[error("unexpected GTP-U message type {actual:#04x}, expected {expected:#04x}")]
    UnexpectedMessageType { expected: u8, actual: u8 },

    /// Invalid inner IPv4 / UDP / ICMP / MMET packet.
    #[error("invalid inner packet: {reason}")]
    InvalidInnerPacket { reason: String },

    /// Payload exceeds protocol or buffer maximum length.
    #[error("payload too large: {length} bytes exceeds maximum {max} bytes")]
    PayloadTooLarge { length: usize, max: usize },

    /// Invalid Tunnel Endpoint Identifier (e.g., 0 for a data tunnel).
    #[error("invalid TEID {teid:#010x}: {reason}")]
    InvalidTeid { teid: u32, reason: String },

    /// A tunnel with the given local UL TEID already exists.
    #[error("tunnel already exists for local UL TEID {ul_teid:#010x}")]
    TunnelAlreadyExists { ul_teid: u32 },

    /// No tunnel found for the given local UL TEID.
    #[error("tunnel not found for local UL TEID {ul_teid:#010x}")]
    TunnelNotFound { ul_teid: u32 },

    /// A tunnel already exists for this `(IMSI, EBI)` bearer pair.
    #[error("tunnel already exists for IMSI {imsi} EBI {ebi}")]
    DuplicateImsiEbi { imsi: String, ebi: u8 },

    /// A tunnel already exists for this UE IP address.
    #[error("tunnel already exists for UE IP {ue_ip}")]
    DuplicateUeIp { ue_ip: IpAddr },

    /// Traffic flow with this ID is already active.
    #[error("traffic flow {flow_id} is already running")]
    FlowAlreadyExists { flow_id: u32 },

    /// Traffic flow with this ID was not found.
    #[error("traffic flow {flow_id} not found")]
    FlowNotFound { flow_id: u32 },

    /// Invalid traffic flow configuration.
    #[error("invalid traffic flow configuration: {reason}")]
    InvalidFlowConfig { reason: String },

    /// User-plane engine has already been shut down.
    #[error("GTP-U user-plane engine is shut down")]
    EngineShutdown,

    /// Underlying socket / OS I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
