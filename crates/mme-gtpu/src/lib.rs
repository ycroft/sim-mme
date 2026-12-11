//! `mme-gtpu` — 3GPP TS 29.281 GTPv1-U user plane, lock-free TEID table, and traffic generator.
//!
//! Responsibilities (see `docs/requirements/04-data-plane-and-traffic-engine.md`):
//! - Zero-allocation GTPv1-U header encode/decode, Echo Request/Response, End Marker, Error Indication.
//! - Inner IPv4 + UDP + ICMP builders/parsers with RFC 791/792/768 checksums and `"MMET"` probe header.
//! - Lock-free `ArcSwap` TEID routing table for atomic EN-DC MeNB <-> SgNB tunnel switching.
//! - Async GTPv1-U user-plane service with built-in CBR/Burst/MaxRate traffic generator and telemetry.

pub mod engine;
pub mod error;
pub mod pacer;
pub mod packet;
pub mod tunnel;

pub use engine::{
    ErrorIndicationEvent, FlowStatsSnapshot, GtpuPcapMirrorFn, GtpuUserPlane, RateMode,
    TrafficFlowConfig, TrafficProtocol, UplinkPacket, HIGH_RATE_THRESHOLD_BPS,
    MAX_FLOW_PAYLOAD_SIZE, MAX_TX_WORKERS,
};
pub use error::GtpuError;
pub use pacer::{PacerAction, RatePacer, TimerResolutionGuard};
pub use packet::{
    build_ipv4_icmp_echo_reply, build_ipv4_icmp_echo_request, build_ipv4_udp_packet,
    checksum_update_u16, encode_g_pdu_into, finalize_checksum, icmp_checksum,
    internet_checksum_sum, ipv4_header_checksum, parse_ipv4_header, parse_ipv4_icmp_echo,
    parse_ipv4_udp_packet, sum_u64_be_words, udp_ipv4_checksum, udp_ipv4_checksum_incremental,
    udp_ipv4_mmet_base_sum, verify_internet_checksum, write_g_pdu_header,
    write_ipv4_icmp_echo_into, write_ipv4_udp_packet_into, EchoResponseData, ErrorIndicationData,
    GtpuExtensionHeader, GtpuHeader, GtpuMessageType, GtpuPacket, MmetProbeHeader, ParsedIcmpEcho,
    ParsedIpv4Header, ParsedUdpPacket, UdpMmetPacketTemplate, EXT_NO_MORE, EXT_PDCP_PDU_NUMBER,
    EXT_PDU_SESSION_CONTAINER, EXT_UDP_PORT, GTPU_MANDATORY_HEADER_LEN, GTPU_OPTIONAL_HEADER_LEN,
    GTPU_PORT, GTPU_VERSION, ICMP_ECHO_HEADER_LEN, ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST,
    IE_PEER_ADDRESS, IE_PRIVATE_EXTENSION, IE_RECOVERY, IE_TEID_DATA_I, INLINE_PACKET_BUF_CAP,
    IPV4_HEADER_LEN, IP_PROTO_ICMP, IP_PROTO_UDP, MMET_HEADER_LEN, MMET_MAGIC, UDP_HEADER_LEN,
};
pub use tunnel::{
    qci_to_default_dscp, TunnelCounters, TunnelCountersSnapshot, TunnelEntry, TunnelTable,
    UserPlaneMode,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for `mme-gtpu`.
pub fn health_status() -> &'static str {
    "mme-gtpu: TS 29.281 codec, lock-free TEID table, and traffic engine ready"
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
