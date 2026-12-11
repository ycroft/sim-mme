//! Pluggable IP packet carriers (`IpPacketCarrier`) for pure-Rust userspace SCTP.
//!
//! Provides cross-platform packet delivery backends:
//! - [`MemoryCarrier`] / [`MemoryHub`]: Zero-privilege in-memory carrier with optional
//!   packet drop/delay fault injection hooks for CI and virtual eNB loopback.
//! - [`UdpEncapCarrier`]: RFC 6951-style SCTP-over-UDP carrier over real OS UDP sockets
//!   (works without Administrator/root privileges on both Windows and Linux).
//! - [`RawSocketCarrier`]: Direct `IPPROTO_SCTP (132)` IPv4 raw socket via `socket2`
//!   (strips 20+ byte IPv4 headers on RX for direct real-eNodeB S1-MME interoperability).
//! - [`NpcapCarrierConfig`] / [`NpcapCarrier`] & [`TransportBackend`]: Configuration and
//!   adapter hooks for Windows L2 Npcap virtual-IP carrier (avoids OS ICMP Protocol Unreachable)
//!   and optional Linux `lksctp` backend.

use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use mme_common::{S1MmeConfig, SctpBackend};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, trace};

use crate::error::TransportError;
use crate::sctp::SCTP_IP_PROTOCOL;

pub use crate::sctp::npcap::{
    list_npcap_adapters, npcap_version, NpcapAdapterInfo, NpcapCarrier, NpcapCarrierConfig,
};

/// Maximum IPv4/UDP datagram buffer size for carrier RX.
const MAX_PACKET_BUF_SIZE: usize = 65_535;

/// Default bounded channel capacity for in-memory carrier endpoints.
const MEMORY_CHANNEL_CAPACITY: usize = 1024;

/// Pluggable packet transport carrying encoded SCTP packets between endpoints.
#[async_trait]
pub trait IpPacketCarrier: Send + Sync {
    /// Transmits a complete encoded SCTP packet to `peer`.
    async fn send_to(&self, peer: SocketAddr, sctp_packet: Bytes) -> Result<(), TransportError>;

    /// Receives the next encoded SCTP packet along with its source peer address.
    async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError>;

    /// Returns the local address bound by this carrier.
    fn local_addr(&self) -> SocketAddr;
}

// ============================================================================
// 1. In-Memory Carrier (with Packet Drop / Delay Fault Injection)
// ============================================================================

/// Disposition returned by a [`PacketFilter`] hook on [`MemoryHub`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    /// Deliver the packet immediately.
    Deliver,
    /// Silently drop the packet (simulates network packet loss).
    Drop,
    /// Delay packet delivery by the specified duration.
    Delay(Duration),
}

/// Callback invoked on every packet traversing a [`MemoryHub`].
///
/// Arguments: `(src_addr, dst_addr, sctp_packet_bytes)`.
pub type PacketFilter = Arc<dyn Fn(SocketAddr, SocketAddr, &Bytes) -> PacketAction + Send + Sync>;

/// In-memory packet switching hub routing SCTP packets between [`MemoryCarrier`] endpoints.
pub struct MemoryHub {
    endpoints: DashMap<SocketAddr, mpsc::Sender<(SocketAddr, Bytes)>>,
    filter: RwLock<Option<PacketFilter>>,
}

impl std::fmt::Debug for MemoryHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryHub")
            .field("endpoint_count", &self.endpoints.len())
            .finish()
    }
}

impl Default for MemoryHub {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryHub {
    /// Creates a new in-memory packet hub with no fault filter.
    pub fn new() -> Self {
        Self {
            endpoints: DashMap::new(),
            filter: RwLock::new(None),
        }
    }

    /// Creates a new in-memory packet hub with an initial [`PacketFilter`].
    pub fn with_filter(filter: PacketFilter) -> Self {
        Self {
            endpoints: DashMap::new(),
            filter: RwLock::new(Some(filter)),
        }
    }

    /// Installs, replaces, or clears the hub's packet fault filter at runtime.
    pub fn set_filter(&self, filter: Option<PacketFilter>) {
        if let Ok(mut guard) = self.filter.write() {
            *guard = filter;
        }
    }

    /// Binds a new [`MemoryCarrier`] endpoint at `local_addr` attached to this hub.
    pub fn bind(self: &Arc<Self>, local_addr: SocketAddr) -> Arc<MemoryCarrier> {
        let (tx, rx) = mpsc::channel(MEMORY_CHANNEL_CAPACITY);
        self.endpoints.insert(local_addr, tx);
        Arc::new(MemoryCarrier {
            local_addr,
            hub: Arc::clone(self),
            rx: Mutex::new(rx),
        })
    }

    /// Detaches an endpoint from the hub.
    pub fn unbind(&self, local_addr: &SocketAddr) {
        self.endpoints.remove(local_addr);
    }

    fn evaluate_filter(&self, src: SocketAddr, dst: SocketAddr, pkt: &Bytes) -> PacketAction {
        let guard = match self.filter.read() {
            Ok(g) => g,
            Err(_) => return PacketAction::Deliver,
        };
        match guard.as_ref() {
            Some(f) => f(src, dst, pkt),
            None => PacketAction::Deliver,
        }
    }
}

/// Zero-privilege bidirectional in-memory [`IpPacketCarrier`].
#[derive(Debug)]
pub struct MemoryCarrier {
    local_addr: SocketAddr,
    hub: Arc<MemoryHub>,
    rx: Mutex<mpsc::Receiver<(SocketAddr, Bytes)>>,
}

impl MemoryCarrier {
    /// Creates a directly connected pair of in-memory carriers `(a, b)`.
    pub fn pair(addr_a: SocketAddr, addr_b: SocketAddr) -> (Arc<Self>, Arc<Self>) {
        let hub = Arc::new(MemoryHub::new());
        let a = hub.bind(addr_a);
        let b = hub.bind(addr_b);
        (a, b)
    }

    /// Creates a directly connected pair of in-memory carriers with a shared fault filter.
    pub fn pair_with_filter(
        addr_a: SocketAddr,
        addr_b: SocketAddr,
        filter: PacketFilter,
    ) -> (Arc<Self>, Arc<Self>) {
        let hub = Arc::new(MemoryHub::with_filter(filter));
        let a = hub.bind(addr_a);
        let b = hub.bind(addr_b);
        (a, b)
    }

    /// Returns a handle to the underlying [`MemoryHub`] (e.g., to update filters dynamically).
    pub fn hub(&self) -> &Arc<MemoryHub> {
        &self.hub
    }
}

#[async_trait]
impl IpPacketCarrier for MemoryCarrier {
    async fn send_to(&self, peer: SocketAddr, sctp_packet: Bytes) -> Result<(), TransportError> {
        let action = self
            .hub
            .evaluate_filter(self.local_addr, peer, &sctp_packet);

        match action {
            PacketAction::Drop => {
                trace!(src = %self.local_addr, dst = %peer, len = sctp_packet.len(), "memory carrier dropped packet via filter");
                return Ok(());
            }
            PacketAction::Delay(delay) => {
                let maybe_tx = self.hub.endpoints.get(&peer).map(|entry| entry.clone());
                let src = self.local_addr;
                if let Some(tx) = maybe_tx {
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = tx.send((src, sctp_packet)).await;
                    });
                }
                return Ok(());
            }
            PacketAction::Deliver => {}
        }

        let maybe_tx = self.hub.endpoints.get(&peer).map(|entry| entry.clone());
        if let Some(tx) = maybe_tx {
            let _ = tx.send((self.local_addr, sctp_packet)).await;
        } else {
            debug!(src = %self.local_addr, dst = %peer, "memory carrier target not bound; dropping packet");
        }
        Ok(())
    }

    async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(TransportError::ChannelClosed)
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ============================================================================
// 2. RFC 6951-Style SCTP-over-UDP Carrier
// ============================================================================

/// Real OS UDP-encapsulated SCTP carrier (RFC 6951 style).
///
/// Works on both Windows and Linux without Administrator/root privileges, enabling real
/// kernel socket loopback and NAT-friendly SCTP tunneling.
#[derive(Debug)]
pub struct UdpEncapCarrier {
    socket: UdpSocket,
    local_addr: SocketAddr,
}

impl UdpEncapCarrier {
    /// Binds a new `tokio::net::UdpSocket` at `addr` for SCTP-over-UDP transport.
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind(addr).await?;
        Self::from_socket(socket)
    }

    /// Wraps an already-bound `tokio::net::UdpSocket`.
    pub fn from_socket(socket: UdpSocket) -> Result<Self, TransportError> {
        #[cfg(windows)]
        disable_windows_udp_connreset(&socket);

        let local_addr = socket.local_addr()?;
        Ok(Self { socket, local_addr })
    }
}

/// Returns `true` for per-peer/transient datagram socket errors that MUST NOT terminate a
/// long-running UDP/raw-socket receive loop (notably Windows `WSAECONNRESET = 10054` triggered
/// when a remote peer closes its UDP port and triggers ICMP Port Unreachable, or `WSAEMSGSIZE = 10040`).
fn is_transient_datagram_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
    ) || matches!(err.raw_os_error(), Some(10054 | 10040))
}

/// Disables `SIO_UDP_CONNRESET` on a Windows UDP socket so ICMP Port Unreachable responses
/// from disconnected peers do not poison subsequent `recv_from` calls with `WSAECONNRESET`.
#[cfg(windows)]
fn disable_windows_udp_connreset(socket: &UdpSocket) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{SIO_UDP_CONNRESET, SOCKET};

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: SOCKET,
            dw_io_control_code: u32,
            lpv_in_buffer: *const c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
            lp_completion_routine: *const c_void,
        ) -> i32;
    }

    let raw = socket.as_raw_socket() as SOCKET;
    let enable: u32 = 0; // FALSE
    let mut bytes_returned: u32 = 0;
    // SAFETY: `raw` is a live Winsock UDP socket handle owned by `socket`; `enable` and
    // `bytes_returned` are valid stack-allocated `u32` buffers matching `SIO_UDP_CONNRESET`.
    let rc = unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&enable as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc != 0 {
        tracing::debug!(
            rc,
            "WSAIoctl(SIO_UDP_CONNRESET=FALSE) returned non-zero; relying on recv_from error filter"
        );
    }
}

#[async_trait]
impl IpPacketCarrier for UdpEncapCarrier {
    async fn send_to(&self, peer: SocketAddr, sctp_packet: Bytes) -> Result<(), TransportError> {
        let _ = self.socket.send_to(&sctp_packet, peer).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
        let mut buf = vec![0u8; MAX_PACKET_BUF_SIZE];
        loop {
            match self.socket.recv_from(&mut buf).await {
                Ok((n, peer)) => {
                    buf.truncate(n);
                    return Ok((peer, Bytes::from(buf)));
                }
                Err(err) if is_transient_datagram_error(&err) => {
                    tracing::debug!(
                        local = %self.local_addr,
                        error = %err,
                        "ignoring transient UDP recv_from error on UdpEncapCarrier"
                    );
                    continue;
                }
                Err(err) => return Err(TransportError::Io(err)),
            }
        }
    }

    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

// ============================================================================
// 3. Real IPPROTO_SCTP (132) Raw IPv4 Socket Carrier
// ============================================================================

/// Strips the variable-length IPv4 header (20..60 bytes) from a raw socket receive buffer
/// and returns `(source_ipv4, sctp_payload_slice)`.
///
/// Validates IPv4 version (`4`), IHL (`>= 20`), total length, and IP protocol (`132` = SCTP)
/// without panicking on any malformed input.
pub fn strip_ipv4_header(raw: &[u8]) -> Result<(Ipv4Addr, &[u8]), TransportError> {
    if raw.len() < 20 {
        return Err(TransportError::PacketTooShort {
            expected: 20,
            actual: raw.len(),
        });
    }

    let ver_ihl = raw[0];
    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(TransportError::InvalidPacket(format!(
            "expected IPv4 header (version=4), got version={version}"
        )));
    }

    let ihl = ((ver_ihl & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > raw.len() {
        return Err(TransportError::InvalidPacket(format!(
            "invalid IPv4 IHL={ihl} for buffer length {}",
            raw.len()
        )));
    }

    let protocol = raw[9];
    if i32::from(protocol) != SCTP_IP_PROTOCOL {
        return Err(TransportError::InvalidPacket(format!(
            "unexpected IP protocol {protocol}, expected IPPROTO_SCTP ({SCTP_IP_PROTOCOL})"
        )));
    }

    let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let payload_end = if total_len >= ihl && total_len <= raw.len() {
        total_len
    } else {
        raw.len()
    };

    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let payload = raw.get(ihl..payload_end).ok_or_else(|| {
        TransportError::InvalidPacket("IPv4 payload slice out of bounds".to_string())
    })?;

    Ok((src_ip, payload))
}

/// Returns the exact elevated PowerShell `New-NetFirewallRule` command needed on Windows
/// when using [`RawSocketCarrier`] with a host-bound IPv4 address.
///
/// Windows lacks a native kernel SCTP stack (`IPPROTO_SCTP = 132`) and automatically transmits
/// `ICMPv4 Type=3 Code=2 (Protocol Unreachable)` in response to inbound eNodeB SCTP `INIT`
/// packets unless blocked by this outbound firewall rule (or avoided altogether via
/// [`NpcapCarrier`] with a dedicated virtual IP).
pub fn windows_icmp_firewall_hint(local_ip: Ipv4Addr) -> String {
    format!(
        "New-NetFirewallRule -DisplayName \"MME-Sim Block ICMPv4 Protocol Unreachable (SCTP)\" \
         -Direction Outbound -Protocol ICMPv4 -IcmpType \"3:2\" -LocalAddress {local_ip} -Action Block"
    )
}

/// Maps raw-socket `PermissionDenied` / `WSAEACCES` errors into actionable platform guidance.
fn enrich_raw_socket_error(err: std::io::Error, bind_addr: SocketAddrV4) -> TransportError {
    let is_perm_denied = err.kind() == std::io::ErrorKind::PermissionDenied
        || err.raw_os_error() == Some(10013); // WSAEACCES on Windows
    if is_perm_denied {
        let hint = windows_icmp_firewall_hint(*bind_addr.ip());
        let guidance = if cfg!(windows) {
            format!(
                "IPPROTO_SCTP (132) raw socket on {bind_addr} denied ({err}). \
                 Run as Administrator AND block outbound Windows ICMPv4 Protocol Unreachable with:\n  {hint}\n\
                 Alternatively, use NpcapCarrier (recommended L2 virtual-IP carrier) or UdpEncapCarrier (unprivileged)."
            )
        } else {
            format!(
                "IPPROTO_SCTP (132) raw socket on {bind_addr} denied ({err}). \
                 Grant CAP_NET_RAW / root privileges (or use UdpEncapCarrier / Linux lksctp)."
            )
        };
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            guidance,
        ))
    } else {
        TransportError::Io(err)
    }
}

/// Real `IPPROTO_SCTP (132)` IPv4 raw socket carrier via `socket2`.
///
/// Ready for direct S1-MME interoperability with real eNodeBs on Linux (`CAP_NET_RAW`/root)
/// and Windows (Administrator + outbound ICMP Protocol Unreachable firewall rule).
#[derive(Debug)]
pub struct RawSocketCarrier {
    socket: Arc<Socket>,
    local_addr: SocketAddrV4,
}

impl RawSocketCarrier {
    /// Creates and binds an `IPPROTO_SCTP (132)` IPv4 raw socket.
    ///
    /// Note: The OS raw socket binds to the IPv4 address (port 0 in `sockaddr_in`), while
    /// `bind_addr.port()` is used as the logical SCTP port filter for inbound packets.
    pub fn bind(bind_addr: SocketAddrV4) -> Result<Self, TransportError> {
        let socket = Socket::new(
            Domain::IPV4,
            Type::RAW,
            Some(Protocol::from(SCTP_IP_PROTOCOL)),
        )
        .map_err(|err| enrich_raw_socket_error(err, bind_addr))?;
        socket
            .set_reuse_address(true)
            .map_err(|err| enrich_raw_socket_error(err, bind_addr))?;

        let os_bind = SocketAddrV4::new(*bind_addr.ip(), 0);
        socket
            .bind(&SockAddr::from(os_bind))
            .map_err(|err| enrich_raw_socket_error(err, bind_addr))?;

        Ok(Self {
            socket: Arc::new(socket),
            local_addr: bind_addr,
        })
    }
}

#[async_trait]
impl IpPacketCarrier for RawSocketCarrier {
    async fn send_to(&self, peer: SocketAddr, sctp_packet: Bytes) -> Result<(), TransportError> {
        let peer_v4 = match peer {
            SocketAddr::V4(v4) => SocketAddrV4::new(*v4.ip(), 0),
            SocketAddr::V6(_) => {
                return Err(TransportError::InvalidConfig(
                    "RawSocketCarrier currently supports IPv4 peers only".to_string(),
                ));
            }
        };

        let socket = Arc::clone(&self.socket);
        tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
            let dest = SockAddr::from(peer_v4);
            let _ = socket.send_to(&sctp_packet, &dest)?;
            Ok(())
        })
        .await
        .map_err(|err| TransportError::Io(std::io::Error::other(err.to_string())))??;

        Ok(())
    }

    async fn recv_from(&self) -> Result<(SocketAddr, Bytes), TransportError> {
        let local_port = self.local_addr.port();

        loop {
            let socket = Arc::clone(&self.socket);
            let recv_res = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                let mut buf = vec![MaybeUninit::<u8>::uninit(); MAX_PACKET_BUF_SIZE];
                let (n, _addr) = socket.recv_from(&mut buf)?;
                // SAFETY: `socket2::Socket::recv_from` initializes the first `n` bytes of `buf`.
                let mut out = Vec::with_capacity(n);
                for slot in buf.iter().take(n) {
                    out.push(unsafe { slot.assume_init() });
                }
                Ok(out)
            })
            .await
            .map_err(|err| TransportError::Io(std::io::Error::other(err.to_string())))?;

            let raw_bytes = match recv_res {
                Ok(bytes) => bytes,
                Err(err) if is_transient_datagram_error(&err) => {
                    tracing::debug!(
                        local = %self.local_addr,
                        error = %err,
                        "ignoring transient raw-socket recv_from error"
                    );
                    continue;
                }
                Err(err) => return Err(TransportError::Io(err)),
            };

            let (src_ip, sctp_slice) = match strip_ipv4_header(&raw_bytes) {
                Ok(parsed) => parsed,
                Err(err) => {
                    trace!(error = %err, "ignoring non-SCTP or malformed IPv4 raw packet");
                    continue;
                }
            };

            if sctp_slice.len() < 4 {
                continue;
            }
            let src_port = u16::from_be_bytes([sctp_slice[0], sctp_slice[1]]);
            let dst_port = u16::from_be_bytes([sctp_slice[2], sctp_slice[3]]);

            if local_port != 0 && dst_port != local_port {
                continue;
            }

            let peer = SocketAddr::V4(SocketAddrV4::new(src_ip, src_port));
            return Ok((peer, Bytes::copy_from_slice(sctp_slice)));
        }
    }

    fn local_addr(&self) -> SocketAddr {
        SocketAddr::V4(self.local_addr)
    }
}

// ============================================================================
// 4. TransportBackend Selector (Adapts `mme-common::S1MmeConfig`)
// ============================================================================

/// Resolved cross-platform SCTP transport backend selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportBackend {
    /// Zero-privilege in-memory carrier for unit tests and virtual eNB loopback.
    Memory { bind_addr: SocketAddr },
    /// RFC 6951-style SCTP-over-UDP carrier over real OS sockets.
    UdpEncap { bind_addr: SocketAddr },
    /// Pure-Rust userspace SCTP over `IPPROTO_SCTP (132)` IPv4 raw socket.
    UserspaceRaw { bind_addr: SocketAddr },
    /// Pure-Rust userspace SCTP over Windows L2 Npcap virtual-IP carrier.
    UserspaceNpcap(NpcapCarrierConfig),
    /// Native Linux kernel `lksctp` backend (`#[cfg(target_os = "linux")]`).
    Lksctp { bind_addr: SocketAddr },
}

impl TransportBackend {
    /// Adapts `mme-common`'s [`S1MmeConfig`] into a concrete [`TransportBackend`] descriptor.
    pub fn from_s1_mme_config(cfg: &S1MmeConfig) -> Result<Self, TransportError> {
        let bind_addr = SocketAddr::new(cfg.bind_addr, cfg.port);
        match cfg.sctp_backend {
            SctpBackend::Memory => Ok(Self::Memory { bind_addr }),
            SctpBackend::UserspaceRaw => Ok(Self::UserspaceRaw { bind_addr }),
            SctpBackend::UserspaceNpcap => {
                let interface_name = cfg.npcap_interface.clone().ok_or_else(|| {
                    TransportError::InvalidConfig(
                        "s1_mme.npcap_interface is required for userspace_npcap backend"
                            .to_string(),
                    )
                })?;
                let virtual_ip = cfg.virtual_ip.unwrap_or(cfg.bind_addr);
                let mut npcap_cfg = NpcapCarrierConfig::new(interface_name, virtual_ip, cfg.port);
                npcap_cfg.vlan_id = cfg.vlan_id;
                npcap_cfg.validate()?;
                Ok(Self::UserspaceNpcap(npcap_cfg))
            }
            SctpBackend::Lksctp => Ok(Self::Lksctp { bind_addr }),
        }
    }

    /// Returns whether the selected backend is natively supported on the current OS build.
    pub fn is_supported_on_current_os(&self) -> bool {
        match self {
            Self::Memory { .. } | Self::UdpEncap { .. } | Self::UserspaceRaw { .. } => true,
            Self::UserspaceNpcap(_) => cfg!(target_os = "windows"),
            Self::Lksctp { .. } => cfg!(all(target_os = "linux", feature = "lksctp")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ipv4_header_valid_standard_and_options() {
        // Standard 20-byte IPv4 header + 16-byte SCTP payload.
        let mut raw = vec![0u8; 36];
        raw[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
        raw[2..4].copy_from_slice(&36u16.to_be_bytes());
        raw[9] = SCTP_IP_PROTOCOL as u8;
        raw[12..16].copy_from_slice(&[192, 168, 10, 5]);
        raw[20..36].copy_from_slice(&[0xAA; 16]);

        let (src_ip, payload) = strip_ipv4_header(&raw).expect("valid IPv4 header");
        assert_eq!(src_ip, Ipv4Addr::new(192, 168, 10, 5));
        assert_eq!(payload, &[0xAA; 16]);

        // 24-byte IPv4 header with 4 bytes of options (IHL = 6) + 12-byte SCTP payload.
        let mut raw_opt = vec![0u8; 36];
        raw_opt[0] = 0x46; // IPv4, IHL = 6 (24 bytes)
        raw_opt[2..4].copy_from_slice(&36u16.to_be_bytes());
        raw_opt[9] = SCTP_IP_PROTOCOL as u8;
        raw_opt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        raw_opt[24..36].copy_from_slice(&[0xBB; 12]);

        let (src_ip, payload) = strip_ipv4_header(&raw_opt).expect("valid IPv4 with options");
        assert_eq!(src_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(payload, &[0xBB; 12]);
    }

    #[test]
    fn strip_ipv4_header_rejects_malformed() {
        assert!(strip_ipv4_header(&[0u8; 10]).is_err());

        let mut wrong_ver = vec![0u8; 24];
        wrong_ver[0] = 0x65; // IPv6 version
        wrong_ver[9] = SCTP_IP_PROTOCOL as u8;
        assert!(strip_ipv4_header(&wrong_ver).is_err());

        let mut wrong_proto = vec![0u8; 24];
        wrong_proto[0] = 0x45;
        wrong_proto[9] = 17; // UDP instead of SCTP
        assert!(strip_ipv4_header(&wrong_proto).is_err());

        let mut huge_ihl = vec![0u8; 24];
        huge_ihl[0] = 0x4F; // IHL = 60 > 24
        huge_ihl[9] = SCTP_IP_PROTOCOL as u8;
        assert!(strip_ipv4_header(&huge_ihl).is_err());
    }

    #[test]
    fn npcap_config_validation() {
        let mut valid = NpcapCarrierConfig::new(
            "\\Device\\NPF_{1234}",
            std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10)),
            36412,
        );
        valid.subnet_mask = Some(Ipv4Addr::new(255, 255, 255, 0));
        valid.vlan_id = Some(100);
        assert!(valid.validate().is_ok());

        let bad_vlan = NpcapCarrierConfig {
            vlan_id: Some(4095),
            ..valid.clone()
        };
        assert!(bad_vlan.validate().is_err());

        let empty_if = NpcapCarrierConfig {
            interface_name: String::new(),
            ..valid
        };
        assert!(empty_if.validate().is_err());
    }

    #[tokio::test]
    async fn memory_carrier_pair_and_drop_filter() {
        let a_addr: SocketAddr = "10.0.0.1:40000".parse().expect("addr a");
        let b_addr: SocketAddr = "10.0.0.2:36412".parse().expect("addr b");
        let (a, b) = MemoryCarrier::pair(a_addr, b_addr);

        a.send_to(b_addr, Bytes::from_static(b"ping"))
            .await
            .expect("send a->b");
        let (from, data) = b.recv_from().await.expect("recv b");
        assert_eq!(from, a_addr);
        assert_eq!(data, Bytes::from_static(b"ping"));

        // Install drop filter and verify packet is dropped.
        a.hub().set_filter(Some(Arc::new(|_, _, _| PacketAction::Drop)));
        a.send_to(b_addr, Bytes::from_static(b"dropped"))
            .await
            .expect("send dropped");
        let res = tokio::time::timeout(Duration::from_millis(30), b.recv_from()).await;
        assert!(res.is_err(), "dropped packet must not be delivered");
    }

    #[tokio::test]
    async fn udp_encap_carrier_loopback() {
        let a = UdpEncapCarrier::bind("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind a");
        let b = UdpEncapCarrier::bind("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind b");

        a.send_to(b.local_addr(), Bytes::from_static(b"sctp-over-udp"))
            .await
            .expect("send");
        let (from, data) = b.recv_from().await.expect("recv");
        assert_eq!(from, a.local_addr());
        assert_eq!(data, Bytes::from_static(b"sctp-over-udp"));
    }
}
