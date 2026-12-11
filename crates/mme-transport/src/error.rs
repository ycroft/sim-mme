//! Typed, panic-free transport layer errors.

use bytes::Bytes;
use thiserror::Error;

/// Unified error type for `mme-transport` (SCTP, UDP, and carrier backends).
#[derive(Debug, Error)]
pub enum TransportError {
    /// Underlying OS I/O error.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Malformed or invalid wire packet.
    #[error("invalid SCTP packet: {0}")]
    InvalidPacket(String),

    /// SCTP packet truncated before required header/payload length.
    #[error("packet too short: expected at least {expected} bytes, got {actual}")]
    PacketTooShort { expected: usize, actual: usize },

    /// CRC32c checksum mismatch on received SCTP packet.
    #[error("SCTP CRC32c checksum mismatch: expected 0x{expected:08x}, got 0x{actual:08x}")]
    InvalidChecksum { expected: u32, actual: u32 },

    /// Invalid or malformed SCTP chunk.
    #[error("invalid SCTP chunk (type={chunk_type}): {reason}")]
    InvalidChunk { chunk_type: u8, reason: String },

    /// Verification Tag did not match association state.
    #[error("unexpected verification tag: expected 0x{expected:08x}, got 0x{actual:08x}")]
    UnexpectedVtag { expected: u32, actual: u32 },

    /// Invalid or expired HMAC-SHA256 State Cookie.
    #[error("invalid SCTP state cookie: {0}")]
    InvalidStateCookie(String),

    /// Outbound stream ID exceeds negotiated stream count.
    #[error("invalid stream id {stream_id}: negotiated outbound streams = {max_streams}")]
    InvalidStreamId { stream_id: u16, max_streams: u16 },

    /// SCTP 4-way handshake failed.
    #[error("SCTP handshake failed: {0}")]
    HandshakeFailed(String),

    /// SCTP association was gracefully closed.
    #[error("SCTP association closed")]
    AssociationClosed,

    /// SCTP association was immediately terminated by an ABORT chunk.
    #[error("SCTP association aborted")]
    AssociationAborted {
        /// Optional upper-layer cause payload carried in the ABORT chunk.
        cause: Option<Bytes>,
    },

    /// Operation timed out (handshake, shutdown, heartbeat, or T3-rtx).
    #[error("transport operation timed out: {0}")]
    Timeout(String),

    /// Internal async channel closed unexpectedly.
    #[error("internal transport channel closed")]
    ChannelClosed,

    /// Requested backend is unavailable or unsupported on the current platform/build.
    #[error("unsupported transport backend '{backend}': {reason}")]
    UnsupportedBackend { backend: String, reason: String },

    /// Invalid transport configuration.
    #[error("invalid transport configuration: {0}")]
    InvalidConfig(String),
}
