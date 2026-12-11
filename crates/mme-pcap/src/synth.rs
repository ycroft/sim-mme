//! Synthetic Ethernet / IPv4 / SCTP / UDP frame builders for Wireshark-native PCAPNG.
//!
//! Every synthesized packet carries valid RFC 791 IPv4 header checksums, valid RFC 4960
//! little-endian CRC32c SCTP checksums with PPID=18 (S1AP), and valid RFC 768 UDP checksums
//! so Wireshark dissects all layers out-of-the-box with zero checksum warnings.

use std::net::Ipv4Addr;

/// Ethernet II header length (6B dst MAC + 6B src MAC + 2B EtherType).
pub const ETH_HEADER_LEN: usize = 14;
/// Standard IPv4 header length without options (`IHL = 5`).
pub const IPV4_HEADER_LEN: usize = 20;
/// SCTP common header length (src port + dst port + verification tag + CRC32c).
pub const SCTP_COMMON_HEADER_LEN: usize = 12;
/// SCTP DATA chunk fixed header length (excluding user data and chunk padding).
pub const SCTP_DATA_CHUNK_HEADER_LEN: usize = 16;
/// UDP header length.
pub const UDP_HEADER_LEN: usize = 8;

/// EtherType for IPv4 (`0x0800`).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv4 protocol number for UDP (`17`).
pub const IP_PROTO_UDP: u8 = 17;
/// IPv4 protocol number for SCTP (`132`).
pub const IP_PROTO_SCTP: u8 = 132;

/// SCTP DATA chunk type (`0x00`).
pub const SCTP_CHUNK_DATA: u8 = 0x00;
/// SCTP DATA chunk flags: ordered, single-fragment (`U=0, B=1, E=1` => `0x03`).
pub const SCTP_DATA_FLAGS_BE: u8 = 0x03;
/// IANA SCTP Payload Protocol Identifier (PPID) for 3GPP S1AP (`18`).
pub const SCTP_PPID_S1AP: u32 = 18;

/// Standard S1-MME SCTP port (`36412`).
pub const SCTP_DEFAULT_S1AP_PORT: u16 = 36412;
/// Standard S1-U GTPv1-U UDP port (`2152`).
pub const UDP_DEFAULT_GTPU_PORT: u16 = 2152;

/// Maximum S1AP payload that fits into a single unfragmented IPv4+SCTP DATA packet.
/// `65535 - 20 (IPv4) - 12 (SCTP common) = 65503`, aligned down to 4B = `65500`, minus 16B DATA header = `65484`.
const MAX_S1AP_SYNTH_PAYLOAD: usize = 65_484;

/// Maximum GTP-U payload that fits into a single unfragmented IPv4+UDP packet.
/// `65535 - 20 (IPv4) - 8 (UDP) = 65507`.
const MAX_GTPU_SYNTH_PAYLOAD: usize = 65_507;

/// Computes the RFC 1071 one's-complement Internet checksum over `data`.
///
/// When evaluated over a valid IPv4 header (including its checksum field),
/// this function returns `0`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 791 IPv4 header checksum.
#[inline]
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    internet_checksum(header)
}

/// Computes the RFC 768 UDP over IPv4 checksum (including the 12-byte IPv4 pseudo-header).
///
/// When evaluated over a complete valid UDP segment (including its checksum field),
/// this function returns `0`.
pub fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;

    let src = src_ip.octets();
    let dst = dst_ip.octets();
    let udp_len = u16::try_from(udp_segment.len()).unwrap_or(u16::MAX);

    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum += u32::from(u16::from(IP_PROTO_UDP));
    sum += u32::from(udp_len);

    let mut chunks = udp_segment.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 4960 / RFC 3309 SCTP CRC32c checksum over an SCTP packet.
///
/// The caller must ensure the checksum field (bytes `8..12`) is zeroed when computing
/// the checksum to store, or zeroed on a temporary copy when verifying a received packet.
#[inline]
pub fn sctp_crc32c(sctp_packet: &[u8]) -> u32 {
    crc32c::crc32c(sctp_packet)
}

/// Verifies the embedded little-endian CRC32c checksum inside a complete SCTP packet.
pub fn verify_sctp_crc32c(sctp_packet: &[u8]) -> bool {
    if sctp_packet.len() < SCTP_COMMON_HEADER_LEN {
        return false;
    }
    let stored = u32::from_le_bytes([
        sctp_packet[8],
        sctp_packet[9],
        sctp_packet[10],
        sctp_packet[11],
    ]);
    let mut crc = crc32c::crc32c(&sctp_packet[..8]);
    crc = crc32c::crc32c_append(crc, &[0u8; 4]);
    crc = crc32c::crc32c_append(crc, &sctp_packet[12..]);
    crc == stored
}

/// Derives a deterministic locally-administered unicast MAC address from an IPv4 address.
#[inline]
fn mac_from_ipv4(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x02, 0x00, o[0], o[1], o[2], o[3]]
}

/// Derives a deterministic non-zero SCTP verification tag from the endpoint 4-tuple.
#[inline]
fn verification_tag(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for b in src_ip
        .octets()
        .into_iter()
        .chain(src_port.to_be_bytes())
        .chain(dst_ip.octets())
        .chain(dst_port.to_be_bytes())
    {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

fn write_eth_ipv4_header(
    out: &mut Vec<u8>,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    ip_id: u16,
    l4_len: usize,
) {
    // 14-byte Ethernet II header
    out.extend_from_slice(&mac_from_ipv4(dst_ip));
    out.extend_from_slice(&mac_from_ipv4(src_ip));
    out.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    // 20-byte IPv4 header
    let ip_start = out.len();
    let total_len = u16::try_from(IPV4_HEADER_LEN + l4_len).unwrap_or(u16::MAX);
    out.push(0x45); // Version=4, IHL=5 (20 bytes)
    out.push(0x00); // DSCP=0, ECN=0
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&ip_id.to_be_bytes());
    out.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    out.push(64); // TTL
    out.push(protocol);
    out.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    out.extend_from_slice(&src_ip.octets());
    out.extend_from_slice(&dst_ip.octets());

    let cksum = ipv4_header_checksum(&out[ip_start..ip_start + IPV4_HEADER_LEN]);
    out[ip_start + 10..ip_start + 12].copy_from_slice(&cksum.to_be_bytes());
}

/// Synthesizes a Wireshark-ready `Ethernet + IPv4 + SCTP (DATA, PPID=18) + S1AP` frame.
///
/// Includes:
/// - 14B Ethernet II header (`0x0800`)
/// - 20B IPv4 header (`proto = 132`, valid RFC 791 checksum)
/// - 12B SCTP common header (deterministic non-zero vtag, valid little-endian CRC32c)
/// - 16B SCTP DATA chunk header (`B=1, E=1`, `PPID = 18` big-endian) + payload + 4-byte padding
pub fn synth_eth_ipv4_sctp_s1ap(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    stream_id: u16,
    tsn: u32,
    s1ap_payload: &[u8],
) -> Vec<u8> {
    let payload = if s1ap_payload.len() > MAX_S1AP_SYNTH_PAYLOAD {
        &s1ap_payload[..MAX_S1AP_SYNTH_PAYLOAD]
    } else {
        s1ap_payload
    };

    let chunk_len = SCTP_DATA_CHUNK_HEADER_LEN + payload.len();
    let chunk_pad = (4 - (chunk_len % 4)) % 4;
    let sctp_len = SCTP_COMMON_HEADER_LEN + chunk_len + chunk_pad;

    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + IPV4_HEADER_LEN + sctp_len);
    write_eth_ipv4_header(
        &mut frame,
        src_ip,
        dst_ip,
        IP_PROTO_SCTP,
        (tsn & 0xFFFF) as u16,
        sctp_len,
    );

    let sctp_start = frame.len();
    let vtag = verification_tag(src_ip, src_port, dst_ip, dst_port);

    // SCTP Common Header (12 bytes)
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&vtag.to_be_bytes());
    frame.extend_from_slice(&[0u8; 4]); // CRC32c placeholder

    // SCTP DATA Chunk (16 bytes + payload + padding)
    frame.push(SCTP_CHUNK_DATA);
    frame.push(SCTP_DATA_FLAGS_BE);
    let chunk_len_u16 = u16::try_from(chunk_len).unwrap_or(u16::MAX);
    frame.extend_from_slice(&chunk_len_u16.to_be_bytes());
    frame.extend_from_slice(&tsn.to_be_bytes());
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&((tsn & 0xFFFF) as u16).to_be_bytes()); // Stream Sequence Number
    frame.extend_from_slice(&SCTP_PPID_S1AP.to_be_bytes());
    frame.extend_from_slice(payload);
    frame.resize(frame.len() + chunk_pad, 0);

    // Compute and write RFC 4960 little-endian CRC32c over the full SCTP packet
    let crc = sctp_crc32c(&frame[sctp_start..]);
    frame[sctp_start + 8..sctp_start + 12].copy_from_slice(&crc.to_le_bytes());

    frame
}

/// Synthesizes a Wireshark-ready `Ethernet + IPv4 + UDP + GTP-U` frame.
///
/// Includes:
/// - 14B Ethernet II header (`0x0800`)
/// - 20B IPv4 header (`proto = 17`, valid RFC 791 checksum)
/// - 8B UDP header (valid RFC 768 checksum; `0x0000` mapped to `0xFFFF`)
/// - GTP-U payload
pub fn synth_eth_ipv4_udp_gtpu(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    gtpu_payload: &[u8],
) -> Vec<u8> {
    let payload = if gtpu_payload.len() > MAX_GTPU_SYNTH_PAYLOAD {
        &gtpu_payload[..MAX_GTPU_SYNTH_PAYLOAD]
    } else {
        gtpu_payload
    };

    let udp_len = UDP_HEADER_LEN + payload.len();
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + IPV4_HEADER_LEN + udp_len);
    write_eth_ipv4_header(&mut frame, src_ip, dst_ip, IP_PROTO_UDP, 0, udp_len);

    let udp_start = frame.len();
    let udp_len_u16 = u16::try_from(udp_len).unwrap_or(u16::MAX);
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len_u16.to_be_bytes());
    frame.extend_from_slice(&[0u8; 2]); // Checksum placeholder
    frame.extend_from_slice(payload);

    let raw_cksum = udp_ipv4_checksum(src_ip, dst_ip, &frame[udp_start..]);
    let final_cksum = if raw_cksum == 0 { 0xFFFF } else { raw_cksum };
    frame[udp_start + 6..udp_start + 8].copy_from_slice(&final_cksum.to_be_bytes());

    frame
}
