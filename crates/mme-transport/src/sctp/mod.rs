//! Cross-platform SCTP abstraction layer (RFC 4960 / RFC 9260) for S1-MME control plane.

pub mod carrier;
pub mod l2;
#[cfg(target_os = "linux")]
pub mod lksctp;
pub mod npcap;
pub mod packet;
pub mod userspace;

use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::Bytes;

use crate::error::TransportError;

/// Standard 3GPP S1-MME SCTP port (TS 36.412).
pub const S1AP_PORT: u16 = 36412;

/// 3GPP S1AP Payload Protocol Identifier (PPID = 18, `0x00000012` big-endian).
pub const S1AP_PPID: u32 = 18;

/// IANA IP protocol number for SCTP (`IPPROTO_SCTP = 132`).
pub const SCTP_IP_PROTOCOL: i32 = 132;

/// RFC 6951 default UDP encapsulation port for SCTP-over-UDP.
pub const SCTP_UDP_ENCAP_PORT: u16 = 9899;

/// Platform-independent S1-MME SCTP user message metadata and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SctpMessage {
    /// SCTP stream identifier (0 for non-UE signaling, 1..N-1 for UE-associated signaling).
    pub stream_id: u16,
    /// Payload Protocol Identifier (18 for S1AP).
    pub ppid: u32,
    /// Whether unordered delivery (`U=1`) is requested/indicated.
    pub unordered: bool,
    /// Upper-layer PDU payload bytes.
    pub payload: Bytes,
}

impl SctpMessage {
    /// Constructs a new SCTP message with explicit metadata.
    pub fn new(stream_id: u16, ppid: u32, unordered: bool, payload: impl Into<Bytes>) -> Self {
        Self {
            stream_id,
            ppid,
            unordered,
            payload: payload.into(),
        }
    }

    /// Constructs an ordered S1AP (`PPID = 18`) SCTP message on the given stream.
    pub fn s1ap(stream_id: u16, payload: impl Into<Bytes>) -> Self {
        Self {
            stream_id,
            ppid: S1AP_PPID,
            unordered: false,
            payload: payload.into(),
        }
    }
}

/// Unified asynchronous SCTP association abstraction implemented by all backends.
#[async_trait]
pub trait SctpAssociation: Send + Sync {
    /// Remote peer socket address.
    fn peer_addr(&self) -> SocketAddr;

    /// Local bound socket address.
    fn local_addr(&self) -> SocketAddr;

    /// Negotiated number of outbound streams.
    fn outbound_streams(&self) -> u16;

    /// Negotiated number of inbound streams.
    fn inbound_streams(&self) -> u16;

    /// Sends an SCTP message on the association.
    async fn send(&self, msg: SctpMessage) -> Result<(), TransportError>;

    /// Receives the next reassembled SCTP message from the association.
    async fn recv(&self) -> Result<SctpMessage, TransportError>;

    /// Initiates a graceful RFC 4960 3-way `SHUTDOWN` handshake.
    async fn shutdown(&self) -> Result<(), TransportError>;

    /// Immediately terminates the association by transmitting an `ABORT` chunk.
    async fn abort(&self, cause: Option<Bytes>) -> Result<(), TransportError>;
}

/// Unified asynchronous SCTP listener accepting incoming peer associations.
#[async_trait]
pub trait SctpListener: Send + Sync {
    /// Local bound socket address.
    fn local_addr(&self) -> SocketAddr;

    /// Accepts the next established SCTP association.
    async fn accept(&self) -> Result<Box<dyn SctpAssociation>, TransportError>;
}
