//! Pure-Rust Layer-2 Ethernet II, IEEE 802.1Q VLAN, ARP, and IPv4 SCTP (`proto = 132`) framing.
//!
//! Compiles on **all platforms** (Windows, Linux, macOS) so the entire L2 virtual-IP stack
//! (Ethernet + 802.1Q VLAN + ARP responder/cache + IPv4 SCTP builder/parser) can be tested
//! deterministically without hardware NICs or Administrator privileges.

use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use bytes::Bytes;

use crate::error::TransportError;
use crate::sctp::SCTP_IP_PROTOCOL;

/// Standard Ethernet II header length without 802.1Q VLAN tag (6 dst + 6 src + 2 ethertype).
pub const ETH_HEADER_LEN: usize = 14;

/// IEEE 802.1Q VLAN tag length (2 TPID `0x8100` + 2 TCI).
pub const VLAN_TAG_LEN: usize = 4;

/// Minimum Ethernet frame payload + header length on the wire excluding 4-byte FCS.
pub const MIN_ETHERNET_FRAME_LEN: usize = 60;

/// Minimum standard IPv4 header length (IHL = 5, 20 bytes).
pub const IPV4_HEADER_LEN: usize = 20;

/// Fixed Ethernet/IPv4 ARP message length (28 bytes).
pub const ARP_PACKET_LEN: usize = 28;

/// EtherType for IPv4 (`0x0800`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// EtherType for ARP (`0x0806`).
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// EtherType / TPID for IEEE 802.1Q VLAN tagging (`0x8100`).
pub const ETHERTYPE_VLAN: u16 = 0x8100;

/// ARP hardware type for Ethernet (1).
pub const ARP_HTYPE_ETHERNET: u16 = 1;

/// ARP protocol type for IPv4 (`0x0800`).
pub const ARP_PTYPE_IPV4: u16 = 0x0800;

/// ARP operation: Request (1).
pub const ARP_OP_REQUEST: u16 = 1;

/// ARP operation: Reply (2).
pub const ARP_OP_REPLY: u16 = 2;

/// Default locally-administered virtual MAC address (`02:4d:4d:45:00:01`, ASCII "MME\0\x01").
pub const DEFAULT_VIRTUAL_MAC: [u8; 6] = [0x02, 0x4D, 0x4D, 0x45, 0x00, 0x01];

/// Default IPv4 TTL for outbound SCTP packets.
pub const DEFAULT_IPV4_TTL: u8 = 64;

/// IPv4 Don't Fragment (DF) flag bit in the 16-bit flags/fragment-offset field.
const IPV4_FLAG_DF: u16 = 0x4000;

/// 48-bit IEEE 802 Ethernet MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Ethernet broadcast address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xFF; 6]);

    /// All-zero MAC address (`00:00:00:00:00:00`).
    pub const ZERO: Self = Self([0x00; 6]);

    /// Default locally-administered virtual MAC (`02:4d:4d:45:00:01`).
    pub const DEFAULT_VIRTUAL: Self = Self(DEFAULT_VIRTUAL_MAC);

    /// Parses a MAC address from colon-separated (`aa:bb:cc:dd:ee:ff`) or
    /// hyphen-separated (`aa-bb-cc-dd-ee-ff`) hexadecimal notation.
    pub fn parse(input: &str) -> Result<Self, TransportError> {
        let trimmed = input.trim();
        let sep = if trimmed.contains(':') {
            ':'
        } else if trimmed.contains('-') {
            '-'
        } else {
            return Err(TransportError::InvalidConfig(format!(
                "invalid MAC address '{trimmed}': expected 6 octets separated by ':' or '-'"
            )));
        };

        let parts: Vec<&str> = trimmed.split(sep).collect();
        if parts.len() != 6 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid MAC address '{trimmed}': expected 6 octets, found {}",
                parts.len()
            )));
        }

        let mut octets = [0u8; 6];
        for (idx, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err(TransportError::InvalidConfig(format!(
                    "invalid MAC address '{trimmed}': octet '{part}' must be 2 hex digits"
                )));
            }
            octets[idx] = u8::from_str_radix(part, 16).map_err(|_| {
                TransportError::InvalidConfig(format!(
                    "invalid MAC address '{trimmed}': octet '{part}' is not valid hex"
                ))
            })?;
        }

        Ok(Self(octets))
    }

    /// Returns the raw 6-byte array representation.
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// Returns a slice view of the 6 MAC octets.
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Returns `true` if this is the all-zero MAC address.
    pub const fn is_zero(&self) -> bool {
        self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0
    }

    /// Returns `true` if this is the broadcast MAC (`ff:ff:ff:ff:ff:ff`).
    pub const fn is_broadcast(&self) -> bool {
        self.0[0] == 0xFF
            && self.0[1] == 0xFF
            && self.0[2] == 0xFF
            && self.0[3] == 0xFF
            && self.0[4] == 0xFF
            && self.0[5] == 0xFF
    }

    /// Returns `true` if the multicast (I/G) bit is set (`octet[0] & 0x01 != 0`).
    pub const fn is_multicast(&self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    /// Returns `true` if this is a usable non-zero unicast MAC address.
    pub const fn is_unicast(&self) -> bool {
        !self.is_zero() && !self.is_multicast()
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = TransportError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl From<[u8; 6]> for MacAddr {
    fn from(value: [u8; 6]) -> Self {
        Self(value)
    }
}

impl From<MacAddr> for [u8; 6] {
    fn from(value: MacAddr) -> Self {
        value.0
    }
}

/// IEEE 802.1Q VLAN tag (`TPID = 0x8100`, 3-bit PCP, 1-bit DEI, 12-bit VID `1..=4094`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VlanTag {
    /// 12-bit VLAN Identifier (`1..=4094`).
    pub vid: u16,
    /// 3-bit Priority Code Point (`0..=7`).
    pub pcp: u8,
    /// 1-bit Drop Eligible Indicator.
    pub dei: bool,
}

impl VlanTag {
    /// Constructs a validated IEEE 802.1Q VLAN tag with `pcp = 0` and `dei = false`.
    pub fn new(vid: u16) -> Result<Self, TransportError> {
        Self::with_pcp(vid, 0)
    }

    /// Constructs a validated IEEE 802.1Q VLAN tag with explicit PCP (`0..=7`).
    pub fn with_pcp(vid: u16, pcp: u8) -> Result<Self, TransportError> {
        if vid == 0 || vid > 4094 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid IEEE 802.1Q VLAN ID {vid}: expected 1..=4094"
            )));
        }
        if pcp > 7 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid IEEE 802.1Q PCP {pcp}: expected 0..=7"
            )));
        }
        Ok(Self {
            vid,
            pcp,
            dei: false,
        })
    }

    /// Encodes the 16-bit Tag Control Information (TCI) field.
    pub const fn to_tci(self) -> u16 {
        (((self.pcp as u16) & 0x07) << 13) | ((self.dei as u16) << 12) | (self.vid & 0x0FFF)
    }

    /// Decodes a 16-bit TCI value (note: `vid` may be 0 for 802.1p priority-tagged frames).
    pub const fn from_tci(tci: u16) -> Self {
        Self {
            vid: tci & 0x0FFF,
            pcp: ((tci >> 13) & 0x07) as u8,
            dei: ((tci >> 12) & 0x01) != 0,
        }
    }
}

/// Decoded Ethernet II frame header with optional IEEE 802.1Q VLAN tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub vlan: Option<VlanTag>,
    pub ethertype: u16,
}

impl EthernetHeader {
    /// Returns the encoded header length in bytes (`14` untagged, `18` with 802.1Q VLAN tag).
    pub const fn wire_len(&self) -> usize {
        if self.vlan.is_some() {
            ETH_HEADER_LEN + VLAN_TAG_LEN
        } else {
            ETH_HEADER_LEN
        }
    }

    /// Appends the Ethernet II (+ optional 802.1Q VLAN) header to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.dst_mac.as_bytes());
        out.extend_from_slice(self.src_mac.as_bytes());
        if let Some(vlan) = self.vlan {
            out.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            out.extend_from_slice(&vlan.to_tci().to_be_bytes());
        }
        out.extend_from_slice(&self.ethertype.to_be_bytes());
    }

    /// Parses an Ethernet II (+ optional single 802.1Q VLAN tag) header, returning
    /// `(header, payload_slice)` without panicking on truncated frames.
    pub fn parse(frame: &[u8]) -> Result<(Self, &[u8]), TransportError> {
        if frame.len() < ETH_HEADER_LEN {
            return Err(TransportError::PacketTooShort {
                expected: ETH_HEADER_LEN,
                actual: frame.len(),
            });
        }

        let dst_mac = MacAddr([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        let src_mac = MacAddr([
            frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
        ]);
        let first_type = u16::from_be_bytes([frame[12], frame[13]]);

        if first_type == ETHERTYPE_VLAN {
            let tagged_len = ETH_HEADER_LEN + VLAN_TAG_LEN;
            if frame.len() < tagged_len {
                return Err(TransportError::PacketTooShort {
                    expected: tagged_len,
                    actual: frame.len(),
                });
            }
            let tci = u16::from_be_bytes([frame[14], frame[15]]);
            let ethertype = u16::from_be_bytes([frame[16], frame[17]]);
            let vlan = VlanTag::from_tci(tci);
            Ok((
                Self {
                    dst_mac,
                    src_mac,
                    vlan: Some(vlan),
                    ethertype,
                },
                &frame[tagged_len..],
            ))
        } else {
            Ok((
                Self {
                    dst_mac,
                    src_mac,
                    vlan: None,
                    ethertype: first_type,
                },
                &frame[ETH_HEADER_LEN..],
            ))
        }
    }
}

/// Ethernet/IPv4 Address Resolution Protocol (RFC 826) message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    /// Operation code (`1` = Request, `2` = Reply).
    pub opcode: u16,
    /// Sender hardware (MAC) address.
    pub sender_mac: MacAddr,
    /// Sender protocol (IPv4) address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware (MAC) address.
    pub target_mac: MacAddr,
    /// Target protocol (IPv4) address.
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    /// Encodes the 28-byte Ethernet/IPv4 ARP payload.
    pub fn encode(&self) -> [u8; ARP_PACKET_LEN] {
        let mut buf = [0u8; ARP_PACKET_LEN];
        buf[0..2].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
        buf[2..4].copy_from_slice(&ARP_PTYPE_IPV4.to_be_bytes());
        buf[4] = 6; // HLEN = Ethernet MAC
        buf[5] = 4; // PLEN = IPv4
        buf[6..8].copy_from_slice(&self.opcode.to_be_bytes());
        buf[8..14].copy_from_slice(self.sender_mac.as_bytes());
        buf[14..18].copy_from_slice(&self.sender_ip.octets());
        buf[18..24].copy_from_slice(self.target_mac.as_bytes());
        buf[24..28].copy_from_slice(&self.target_ip.octets());
        buf
    }

    /// Parses a 28-byte Ethernet/IPv4 ARP payload.
    pub fn parse(buf: &[u8]) -> Result<Self, TransportError> {
        if buf.len() < ARP_PACKET_LEN {
            return Err(TransportError::PacketTooShort {
                expected: ARP_PACKET_LEN,
                actual: buf.len(),
            });
        }
        let htype = u16::from_be_bytes([buf[0], buf[1]]);
        let ptype = u16::from_be_bytes([buf[2], buf[3]]);
        let hlen = buf[4];
        let plen = buf[5];
        if htype != ARP_HTYPE_ETHERNET || ptype != ARP_PTYPE_IPV4 || hlen != 6 || plen != 4 {
            return Err(TransportError::InvalidPacket(format!(
                "unsupported ARP format (htype={htype}, ptype=0x{ptype:04x}, hlen={hlen}, plen={plen})"
            )));
        }
        let opcode = u16::from_be_bytes([buf[6], buf[7]]);
        if opcode != ARP_OP_REQUEST && opcode != ARP_OP_REPLY {
            return Err(TransportError::InvalidPacket(format!(
                "unsupported ARP opcode {opcode}"
            )));
        }

        let sender_mac = MacAddr([buf[8], buf[9], buf[10], buf[11], buf[12], buf[13]]);
        let sender_ip = Ipv4Addr::new(buf[14], buf[15], buf[16], buf[17]);
        let target_mac = MacAddr([buf[18], buf[19], buf[20], buf[21], buf[22], buf[23]]);
        let target_ip = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);

        Ok(Self {
            opcode,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        })
    }
}

/// Pure-Rust ARP responder and neighbor cache for a virtual IP endpoint.
///
/// Automatically answers incoming ARP Requests asking for `local_ip` with `local_mac`,
/// and learns `(peer_ip -> peer_mac)` entries from incoming ARP Requests, ARP Replies,
/// and IPv4 frames.
#[derive(Debug, Clone)]
pub struct ArpEngine {
    local_ip: Ipv4Addr,
    local_mac: MacAddr,
    vlan: Option<VlanTag>,
    cache: HashMap<Ipv4Addr, MacAddr>,
}

impl ArpEngine {
    /// Creates a new [`ArpEngine`] bound to a virtual IP, MAC, and optional 802.1Q VLAN tag.
    pub fn new(local_ip: Ipv4Addr, local_mac: MacAddr, vlan: Option<VlanTag>) -> Self {
        Self {
            local_ip,
            local_mac,
            vlan,
            cache: HashMap::new(),
        }
    }

    /// Returns the local virtual IPv4 address.
    pub const fn local_ip(&self) -> Ipv4Addr {
        self.local_ip
    }

    /// Returns the local virtual MAC address.
    pub const fn local_mac(&self) -> MacAddr {
        self.local_mac
    }

    /// Returns the configured 802.1Q VLAN tag, if any.
    pub const fn vlan(&self) -> Option<VlanTag> {
        self.vlan
    }

    /// Looks up the cached MAC address for `ip`.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<MacAddr> {
        self.cache.get(&ip).copied()
    }

    /// Records a `(ip -> mac)` mapping if `ip` is non-unspecified and `mac` is a valid unicast MAC.
    pub fn learn(&mut self, ip: Ipv4Addr, mac: MacAddr) -> bool {
        if ip.is_unspecified() || ip.is_broadcast() || !mac.is_unicast() {
            return false;
        }
        self.cache.insert(ip, mac);
        true
    }

    /// Returns the number of cached neighbor entries.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Builds a complete Ethernet II (+ optional 802.1Q VLAN) ARP Request frame asking
    /// "who-has `target_ip`? tell `local_ip`".
    pub fn build_request(&self, target_ip: Ipv4Addr) -> Vec<u8> {
        let arp = ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: self.local_mac,
            sender_ip: self.local_ip,
            target_mac: MacAddr::ZERO,
            target_ip,
        };
        self.wrap_arp_frame(MacAddr::BROADCAST, &arp)
    }

    /// Builds a complete Ethernet II (+ optional 802.1Q VLAN) ARP Reply frame informing
    /// `target_ip` (`target_mac`) that `local_ip` is at `local_mac`.
    pub fn build_reply(&self, target_ip: Ipv4Addr, target_mac: MacAddr) -> Vec<u8> {
        let arp = ArpPacket {
            opcode: ARP_OP_REPLY,
            sender_mac: self.local_mac,
            sender_ip: self.local_ip,
            target_mac,
            target_ip,
        };
        self.wrap_arp_frame(target_mac, &arp)
    }

    /// Builds a Gratuitous ARP announcement frame advertising `local_ip` -> `local_mac`.
    pub fn build_gratuitous_arp(&self) -> Vec<u8> {
        let arp = ArpPacket {
            opcode: ARP_OP_REQUEST,
            sender_mac: self.local_mac,
            sender_ip: self.local_ip,
            target_mac: MacAddr::ZERO,
            target_ip: self.local_ip,
        };
        self.wrap_arp_frame(MacAddr::BROADCAST, &arp)
    }

    /// Processes a decoded [`ArpPacket`]: learns the sender's `(IP -> MAC)` mapping, and
    /// returns `Some(reply_frame)` if it is an ARP Request targeting our `local_ip`.
    pub fn process_arp(&mut self, arp: &ArpPacket) -> Option<Vec<u8>> {
        self.learn(arp.sender_ip, arp.sender_mac);

        if arp.opcode == ARP_OP_REQUEST && arp.target_ip == self.local_ip {
            Some(self.build_reply(arp.sender_ip, arp.sender_mac))
        } else {
            None
        }
    }

    /// Parses and processes a raw Ethernet II (+ optional VLAN) ARP frame.
    pub fn process_arp_frame(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, TransportError> {
        let (eth, payload) = EthernetHeader::parse(frame)?;
        if !vlan_matches(self.vlan, eth.vlan) || eth.ethertype != ETHERTYPE_ARP {
            return Ok(None);
        }
        let arp = ArpPacket::parse(payload)?;
        Ok(self.process_arp(&arp))
    }

    fn wrap_arp_frame(&self, dst_mac: MacAddr, arp: &ArpPacket) -> Vec<u8> {
        let eth = EthernetHeader {
            dst_mac,
            src_mac: self.local_mac,
            vlan: self.vlan,
            ethertype: ETHERTYPE_ARP,
        };
        let mut frame = Vec::with_capacity(MIN_ETHERNET_FRAME_LEN + VLAN_TAG_LEN);
        eth.encode(&mut frame);
        frame.extend_from_slice(&arp.encode());
        pad_ethernet_frame(&mut frame);
        frame
    }
}

/// Computes the RFC 791 16-bit one's complement IPv4 header checksum.
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = header.chunks_exact(2);
    for chunk in &mut chunks {
        let word = u16::from_be_bytes([chunk[0], chunk[1]]);
        sum = sum.wrapping_add(u32::from(word));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(rem) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Verifies an IPv4 header's RFC 791 checksum (returns `true` if valid).
pub fn verify_ipv4_checksum(header: &[u8]) -> bool {
    if header.len() < IPV4_HEADER_LEN || !header.len().is_multiple_of(4) {
        return false;
    }
    ipv4_header_checksum(header) == 0
}

/// Builds a complete Ethernet II (+ optional 802.1Q VLAN) + 20-byte IPv4 (`proto = 132`,
/// TTL = 64, DF = 1, valid RFC 791 checksum) + SCTP payload frame.
pub fn build_ipv4_sctp_frame(
    src_mac: MacAddr,
    dst_mac: MacAddr,
    vlan: Option<VlanTag>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ip_id: u16,
    sctp_payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let total_ip_len = IPV4_HEADER_LEN
        .checked_add(sctp_payload.len())
        .ok_or_else(|| TransportError::InvalidPacket("IPv4 SCTP packet size overflow".to_string()))?;
    if total_ip_len > usize::from(u16::MAX) {
        return Err(TransportError::InvalidPacket(format!(
            "IPv4 SCTP packet length {total_ip_len} exceeds 65535 bytes"
        )));
    }

    let eth = EthernetHeader {
        dst_mac,
        src_mac,
        vlan,
        ethertype: ETHERTYPE_IPV4,
    };

    let mut frame = Vec::with_capacity((eth.wire_len() + total_ip_len).max(MIN_ETHERNET_FRAME_LEN));
    eth.encode(&mut frame);

    let mut ip_hdr = [0u8; IPV4_HEADER_LEN];
    ip_hdr[0] = 0x45; // Version=4, IHL=5 (20 bytes)
    ip_hdr[1] = 0x00; // DSCP/ECN
    ip_hdr[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    ip_hdr[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip_hdr[6..8].copy_from_slice(&IPV4_FLAG_DF.to_be_bytes());
    ip_hdr[8] = DEFAULT_IPV4_TTL;
    ip_hdr[9] = SCTP_IP_PROTOCOL as u8;
    ip_hdr[10..12].copy_from_slice(&[0, 0]); // Checksum placeholder
    ip_hdr[12..16].copy_from_slice(&src_ip.octets());
    ip_hdr[16..20].copy_from_slice(&dst_ip.octets());

    let csum = ipv4_header_checksum(&ip_hdr);
    ip_hdr[10..12].copy_from_slice(&csum.to_be_bytes());

    frame.extend_from_slice(&ip_hdr);
    frame.extend_from_slice(sctp_payload);
    pad_ethernet_frame(&mut frame);

    Ok(frame)
}

/// Parses an Ethernet II (+ optional VLAN) IPv4 SCTP (`proto = 132`) frame addressed to
/// `expected_dst_ip`, validating the IPv4 header length and RFC 791 checksum.
///
/// Returns `Ok(Some((src_ip, src_mac, sctp_payload)))` if matched, `Ok(None)` if the frame
/// belongs to another VLAN/EtherType/protocol/destination IP, or `Err` if malformed/corrupt.
pub fn parse_ipv4_sctp_frame(
    frame: &[u8],
    expected_dst_ip: Ipv4Addr,
    expected_vlan: Option<VlanTag>,
) -> Result<Option<(Ipv4Addr, MacAddr, Bytes)>, TransportError> {
    let (eth, payload) = EthernetHeader::parse(frame)?;
    if !vlan_matches(expected_vlan, eth.vlan) || eth.ethertype != ETHERTYPE_IPV4 {
        return Ok(None);
    }

    let (src_ip, dst_ip, sctp_slice) = parse_ipv4_sctp_payload(payload)?;
    if dst_ip != expected_dst_ip {
        return Ok(None);
    }

    Ok(Some((
        src_ip,
        eth.src_mac,
        Bytes::copy_from_slice(sctp_slice),
    )))
}

/// Action produced by [`L2FrameProcessor::process_frame`] upon receiving an Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2RxAction {
    /// Incoming ARP Request for our virtual IP: caller should transmit the returned ARP Reply frame.
    ArpReply(Vec<u8>),
    /// Incoming ARP frame updated the neighbor cache; no reply required.
    ArpLearned { ip: Ipv4Addr, mac: MacAddr },
    /// Incoming IPv4 SCTP (`proto = 132`) packet addressed to our virtual IP.
    SctpPacket {
        src_ip: Ipv4Addr,
        src_mac: MacAddr,
        sctp_payload: Bytes,
    },
    /// Frame was not relevant to this virtual IP endpoint (wrong VLAN, IP, or protocol).
    Ignored,
}

/// Stateful pure-Rust L2 + 802.1Q VLAN + ARP + IPv4 SCTP endpoint processor.
///
/// Used directly by Windows [`NpcapCarrier`](crate::NpcapCarrier) and by cross-platform
/// simulated L2 loopback tests.
#[derive(Debug, Clone)]
pub struct L2FrameProcessor {
    arp: ArpEngine,
    subnet_mask: Option<Ipv4Addr>,
    gateway_ip: Option<Ipv4Addr>,
    peer_mac_override: Option<MacAddr>,
    next_ip_id: u16,
}

impl L2FrameProcessor {
    /// Creates a new [`L2FrameProcessor`] for a virtual IP endpoint.
    pub fn new(
        virtual_ip: Ipv4Addr,
        virtual_mac: MacAddr,
        vlan: Option<VlanTag>,
        subnet_mask: Option<Ipv4Addr>,
        gateway_ip: Option<Ipv4Addr>,
        peer_mac_override: Option<MacAddr>,
    ) -> Self {
        Self {
            arp: ArpEngine::new(virtual_ip, virtual_mac, vlan),
            subnet_mask,
            gateway_ip,
            peer_mac_override,
            next_ip_id: 1,
        }
    }

    /// Returns a shared reference to the underlying [`ArpEngine`].
    pub fn arp(&self) -> &ArpEngine {
        &self.arp
    }

    /// Returns a mutable reference to the underlying [`ArpEngine`].
    pub fn arp_mut(&mut self) -> &mut ArpEngine {
        &mut self.arp
    }

    /// Resolves the next-hop IPv4 address for `dst_ip` using optional subnet mask & gateway.
    pub fn next_hop_ip(&self, dst_ip: Ipv4Addr) -> Ipv4Addr {
        if let (Some(mask), Some(gw)) = (self.subnet_mask, self.gateway_ip) {
            let mask_u32 = u32::from(mask);
            let same_subnet =
                (u32::from(dst_ip) & mask_u32) == (u32::from(self.arp.local_ip()) & mask_u32);
            if same_subnet {
                dst_ip
            } else {
                gw
            }
        } else {
            dst_ip
        }
    }

    /// Resolves the destination MAC address for `dst_ip`.
    ///
    /// Returns `Ok(mac)` if a static override or cached ARP entry is present, or `Err(hop_ip)`
    /// indicating the next-hop IPv4 address that must be resolved via ARP.
    pub fn resolve_dst_mac(&self, dst_ip: Ipv4Addr) -> Result<MacAddr, Ipv4Addr> {
        if let Some(override_mac) = self.peer_mac_override {
            return Ok(override_mac);
        }
        let hop_ip = self.next_hop_ip(dst_ip);
        self.arp.lookup(hop_ip).ok_or(hop_ip)
    }

    /// Builds an outbound Ethernet II (+ optional VLAN) + IPv4 SCTP frame with an
    /// auto-incrementing IPv4 Identification field.
    pub fn build_sctp_frame(
        &mut self,
        dst_ip: Ipv4Addr,
        dst_mac: MacAddr,
        sctp_payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let ip_id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        build_ipv4_sctp_frame(
            self.arp.local_mac(),
            dst_mac,
            self.arp.vlan(),
            self.arp.local_ip(),
            dst_ip,
            ip_id,
            sctp_payload,
        )
    }

    /// Processes a received Ethernet II (+ optional VLAN) frame:
    /// - Dispatches ARP frames to [`ArpEngine`] (answering requests for `virtual_ip` and learning MACs).
    /// - Parses IPv4 SCTP (`proto = 132`) frames addressed to `virtual_ip`, validates IPv4 header
    ///   checksum & length, learns `(next_hop(src_ip) -> src_mac)`, and extracts the SCTP payload.
    pub fn process_frame(&mut self, frame: &[u8]) -> Result<L2RxAction, TransportError> {
        let (eth, payload) = EthernetHeader::parse(frame)?;
        if !vlan_matches(self.arp.vlan(), eth.vlan) {
            return Ok(L2RxAction::Ignored);
        }

        // Ignore frames we originated ourselves (e.g. TX loopback on promiscuous Npcap handles).
        if eth.src_mac == self.arp.local_mac() {
            return Ok(L2RxAction::Ignored);
        }

        match eth.ethertype {
            ETHERTYPE_ARP => {
                let arp = ArpPacket::parse(payload)?;
                if let Some(reply) = self.arp.process_arp(&arp) {
                    Ok(L2RxAction::ArpReply(reply))
                } else {
                    Ok(L2RxAction::ArpLearned {
                        ip: arp.sender_ip,
                        mac: arp.sender_mac,
                    })
                }
            }
            ETHERTYPE_IPV4 => {
                let (src_ip, dst_ip, sctp_slice) = match parse_ipv4_sctp_payload(payload) {
                    Ok(parsed) => parsed,
                    Err(TransportError::InvalidPacket(reason))
                        if reason.starts_with("non-SCTP IPv4 protocol") =>
                    {
                        return Ok(L2RxAction::Ignored);
                    }
                    Err(err) => return Err(err),
                };

                if dst_ip != self.arp.local_ip() {
                    return Ok(L2RxAction::Ignored);
                }

                // Learn peer (or gateway next-hop) MAC directly from incoming IPv4 frames.
                let hop_ip = self.next_hop_ip(src_ip);
                self.arp.learn(hop_ip, eth.src_mac);
                if hop_ip != src_ip {
                    self.arp.learn(src_ip, eth.src_mac);
                }

                Ok(L2RxAction::SctpPacket {
                    src_ip,
                    src_mac: eth.src_mac,
                    sctp_payload: Bytes::copy_from_slice(sctp_slice),
                })
            }
            _ => Ok(L2RxAction::Ignored),
        }
    }
}

/// Validates and strips an IPv4 header carrying `IPPROTO_SCTP (132)`, returning
/// `(src_ip, dst_ip, sctp_payload)`.
fn parse_ipv4_sctp_payload(ip_buf: &[u8]) -> Result<(Ipv4Addr, Ipv4Addr, &[u8]), TransportError> {
    if ip_buf.len() < IPV4_HEADER_LEN {
        return Err(TransportError::PacketTooShort {
            expected: IPV4_HEADER_LEN,
            actual: ip_buf.len(),
        });
    }

    let ver_ihl = ip_buf[0];
    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(TransportError::InvalidPacket(format!(
            "expected IPv4 version=4, got version={version}"
        )));
    }

    let ihl = ((ver_ihl & 0x0F) as usize) * 4;
    if ihl < IPV4_HEADER_LEN || ihl > ip_buf.len() {
        return Err(TransportError::InvalidPacket(format!(
            "invalid IPv4 IHL={ihl} for buffer length {}",
            ip_buf.len()
        )));
    }

    let total_len = u16::from_be_bytes([ip_buf[2], ip_buf[3]]) as usize;
    if total_len < ihl || total_len > ip_buf.len() {
        return Err(TransportError::InvalidPacket(format!(
            "invalid IPv4 total_length={total_len} (ihl={ihl}, buf_len={})",
            ip_buf.len()
        )));
    }

    let protocol = ip_buf[9];
    if i32::from(protocol) != SCTP_IP_PROTOCOL {
        return Err(TransportError::InvalidPacket(format!(
            "non-SCTP IPv4 protocol {protocol}"
        )));
    }

    if !verify_ipv4_checksum(&ip_buf[..ihl]) {
        return Err(TransportError::InvalidPacket(
            "IPv4 header checksum verification failed".to_string(),
        ));
    }

    let flags_frag = u16::from_be_bytes([ip_buf[6], ip_buf[7]]);
    let mf = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1FFF;
    if mf || frag_offset != 0 {
        return Err(TransportError::InvalidPacket(
            "fragmented IPv4 SCTP packets are not supported".to_string(),
        ));
    }

    let src_ip = Ipv4Addr::new(ip_buf[12], ip_buf[13], ip_buf[14], ip_buf[15]);
    let dst_ip = Ipv4Addr::new(ip_buf[16], ip_buf[17], ip_buf[18], ip_buf[19]);
    let payload = ip_buf.get(ihl..total_len).ok_or_else(|| {
        TransportError::InvalidPacket("IPv4 SCTP payload bounds error".to_string())
    })?;

    Ok((src_ip, dst_ip, payload))
}

/// Checks whether a received frame's optional 802.1Q VLAN tag matches the configured expectation.
fn vlan_matches(expected: Option<VlanTag>, actual: Option<VlanTag>) -> bool {
    match (expected, actual) {
        (Some(exp), Some(act)) => exp.vid == act.vid,
        (Some(_), None) => false,
        (None, None) => true,
        // 802.1p priority-tagged frames (VID == 0) belong to the untagged native VLAN.
        (None, Some(act)) => act.vid == 0,
    }
}

/// Pads an Ethernet frame to the standard 60-byte minimum wire size (excluding 4-byte FCS).
fn pad_ethernet_frame(frame: &mut Vec<u8>) {
    if frame.len() < MIN_ETHERNET_FRAME_LEN {
        frame.resize(MIN_ETHERNET_FRAME_LEN, 0);
    }
}

/// Builds the Npcap / libpcap BPF filter expression for a virtual IP and optional VLAN ID.
pub fn build_npcap_bpf_filter(virtual_ip: Ipv4Addr, vlan_id: Option<u16>) -> String {
    match vlan_id {
        Some(vid) => format!("vlan {vid} and (arp or (ip proto 132 and dst host {virtual_ip}))"),
        None => format!("arp or (ip proto 132 and dst host {virtual_ip})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addr_parse_display_and_predicates() {
        let mac = MacAddr::parse("02:4D:4D:45:00:01").expect("parse colon MAC");
        assert_eq!(mac, MacAddr::DEFAULT_VIRTUAL);
        assert_eq!(mac.to_string(), "02:4d:4d:45:00:01");
        assert!(mac.is_unicast());
        assert!(!mac.is_broadcast());
        assert!(!mac.is_zero());

        let hyphen = MacAddr::parse("aa-bb-cc-dd-ee-ff").expect("parse hyphen MAC");
        assert_eq!(hyphen, MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));

        assert!(MacAddr::BROADCAST.is_broadcast());
        assert!(MacAddr::BROADCAST.is_multicast());
        assert!(!MacAddr::BROADCAST.is_unicast());
        assert!(MacAddr::ZERO.is_zero());
        assert!(!MacAddr::ZERO.is_unicast());

        assert!(MacAddr::parse("02:4d:4d:45:00").is_err());
        assert!(MacAddr::parse("zz:00:00:00:00:00").is_err());
        assert!(MacAddr::parse("invalid").is_err());
    }

    #[test]
    fn vlan_tag_encoding_and_validation() {
        let tag = VlanTag::with_pcp(100, 5).expect("valid vlan");
        let tci = tag.to_tci();
        let decoded = VlanTag::from_tci(tci);
        assert_eq!(decoded, tag);
        assert_eq!(decoded.vid, 100);
        assert_eq!(decoded.pcp, 5);

        assert!(VlanTag::new(0).is_err());
        assert!(VlanTag::new(4095).is_err());
        assert!(VlanTag::with_pcp(10, 8).is_err());
    }

    #[test]
    fn ipv4_checksum_rfc791_example() {
        // Classic RFC 1071 / Wikipedia IPv4 header checksum test vector:
        // 4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xC0, 0xA8,
            0x00, 0x01, 0xC0, 0xA8, 0x00, 0xC7,
        ];
        let csum = ipv4_header_checksum(&hdr);
        assert_eq!(csum, 0xB861);
        hdr[10..12].copy_from_slice(&csum.to_be_bytes());
        assert!(verify_ipv4_checksum(&hdr));

        // Corrupt 1 bit and verify rejection
        hdr[19] ^= 0x01;
        assert!(!verify_ipv4_checksum(&hdr));
    }

    #[test]
    fn bpf_filter_expressions() {
        assert_eq!(
            build_npcap_bpf_filter(Ipv4Addr::new(192, 168, 50, 10), None),
            "arp or (ip proto 132 and dst host 192.168.50.10)"
        );
        assert_eq!(
            build_npcap_bpf_filter(Ipv4Addr::new(192, 168, 50, 10), Some(100)),
            "vlan 100 and (arp or (ip proto 132 and dst host 192.168.50.10))"
        );
    }
}
