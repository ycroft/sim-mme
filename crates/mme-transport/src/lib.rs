//! `mme-transport` — Strict cross-platform (Windows / Linux) transport HAL & Pure-Rust Userspace SCTP stack.
//!
//! Responsibilities (see `docs/requirements/02-system-architecture.md`):
//! - Unified [`SctpListener`] and [`SctpAssociation`] async traits (`PPID = 18` for S1AP).
//! - Panic-free RFC 4960 / RFC 9260 SCTP wire packet & chunk codec with hardware-accelerated CRC32c.
//! - Pluggable [`IpPacketCarrier`] backends: [`MemoryCarrier`], [`UdpEncapCarrier`], [`RawSocketCarrier`],
//!   and Windows L2 Npcap virtual-IP / Linux `lksctp` adapter hooks.
//! - Pure-Rust userspace SCTP server ([`UserspaceSctpListener`]) and client ([`UserspaceSctpClient`]).
//! - High-throughput cross-platform S1-U GTP-U UDP socket helper ([`bind_gtpu_udp_socket`]).

pub mod error;
pub mod sctp;
pub mod tun;
pub mod udp;

pub use error::TransportError;
pub use sctp::carrier::{
    list_npcap_adapters, npcap_version, strip_ipv4_header, windows_icmp_firewall_hint,
    IpPacketCarrier, MemoryCarrier, MemoryHub, NpcapAdapterInfo, NpcapCarrier, NpcapCarrierConfig,
    PacketAction, PacketFilter, RawSocketCarrier, TransportBackend, UdpEncapCarrier,
};
pub use sctp::l2::{
    build_ipv4_sctp_frame, build_npcap_bpf_filter, ipv4_header_checksum, parse_ipv4_sctp_frame,
    verify_ipv4_checksum, ArpEngine, ArpPacket, EthernetHeader, L2FrameProcessor, L2RxAction,
    MacAddr, VlanTag, DEFAULT_VIRTUAL_MAC,
};
pub use sctp::packet::{
    compute_crc32c, ErrorCause, GapAckBlock, SctpChunk, SctpPacket, TlvParam,
};
pub use sctp::userspace::{
    UserspaceSctpAssociation, UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener,
};
pub use sctp::{
    SctpAssociation, SctpListener, SctpMessage, S1AP_PORT, S1AP_PPID, SCTP_IP_PROTOCOL,
    SCTP_UDP_ENCAP_PORT,
};
#[cfg(target_os = "windows")]
pub use tun::{WintunDevice, WINTUN_RING_CAPACITY};
pub use tun::{
    tun_interface_ipv4, MemoryTunDevice, PlatformTunBackend, TunConfig, TunDevice, DEFAULT_TUN_MTU,
    MIN_TUN_MTU,
};
pub use udp::{bind_gtpu_udp_socket, DEFAULT_GTPU_SOCKET_BUF_SIZE, GTPU_PORT};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for diagnostics.
pub fn health_status() -> &'static str {
    "mme-transport: userspace SCTP + cross-platform HAL ready (M1)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-transport");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
        assert_eq!(S1AP_PPID, 18);
        assert_eq!(S1AP_PORT, 36412);
        assert_eq!(GTPU_PORT, 2152);
    }
}
