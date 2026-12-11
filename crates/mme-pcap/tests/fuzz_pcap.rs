//! Comprehensive `proptest` fuzzing and checksum / PCAPNG symmetry property tests for `mme-pcap`.

use std::net::Ipv4Addr;

use bytes::BytesMut;
use mme_pcap::{
    internet_checksum, ipv4_header_checksum, synth_eth_ipv4_sctp_s1ap, synth_eth_ipv4_udp_gtpu,
    udp_ipv4_checksum, verify_sctp_crc32c, write_default_headers, write_epb, BLOCK_TYPE_EPB,
    DEFAULT_SNAPLEN, ETHERTYPE_IPV4, ETH_HEADER_LEN, IPV4_HEADER_LEN, IP_PROTO_SCTP,
    IP_PROTO_UDP, OPT_COMMENT, OPT_ENDOFOPT, SCTP_COMMON_HEADER_LEN, SCTP_DATA_CHUNK_HEADER_LEN,
    SCTP_PPID_S1AP, UDP_HEADER_LEN,
};
use proptest::prelude::*;

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<[u8; 4]>().prop_map(Ipv4Addr::from)
}

fn read_u16_le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn read_u32_le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

/// Verifies that an entire PCAPNG byte stream consists of valid 32-bit-aligned blocks
/// whose leading and trailing `Block Total Length` fields match identically.
fn assert_pcapng_block_symmetry(stream: &[u8]) -> Result<usize, TestCaseError> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < stream.len() {
        prop_assert!(pos + 12 <= stream.len(), "truncated block header at {}", pos);
        let total_len = usize::try_from(read_u32_le(stream, pos + 4))
            .expect("u32 fits in usize");
        prop_assert_eq!(total_len % 4, 0, "block length {} not 32-bit aligned", total_len);
        prop_assert!(total_len >= 12, "block length {} < 12", total_len);
        prop_assert!(
            pos + total_len <= stream.len(),
            "block extends past EOF (pos={}, len={}, stream={})",
            pos,
            total_len,
            stream.len()
        );
        let trailing_len = usize::try_from(read_u32_le(stream, pos + total_len - 4))
            .expect("u32 fits in usize");
        prop_assert_eq!(
            total_len,
            trailing_len,
            "leading and trailing PCAPNG Block Total Length must match"
        );
        pos += total_len;
        count += 1;
    }
    prop_assert_eq!(pos, stream.len());
    Ok(count)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(384))]

    // =========================================================================
    // 1. Synthetic Eth + IPv4 + SCTP (S1AP) invariants
    // =========================================================================

    #[test]
    fn prop_synth_eth_ipv4_sctp_s1ap_checksums_and_framing(
        src_ip in arb_ipv4(),
        src_port in any::<u16>(),
        dst_ip in arb_ipv4(),
        dst_port in any::<u16>(),
        stream_id in any::<u16>(),
        tsn in any::<u32>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1500),
    ) {
        let frame = synth_eth_ipv4_sctp_s1ap(
            src_ip, src_port, dst_ip, dst_port, stream_id, tsn, &payload,
        );

        // Ethernet II
        prop_assert!(frame.len() >= ETH_HEADER_LEN + IPV4_HEADER_LEN + SCTP_COMMON_HEADER_LEN + SCTP_DATA_CHUNK_HEADER_LEN);
        prop_assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_IPV4);
        prop_assert_eq!(frame[0] & 0x01, 0, "dst MAC must be unicast");
        prop_assert_eq!(frame[6] & 0x01, 0, "src MAC must be unicast");

        // IPv4 header + RFC 791 checksum == 0
        let ip = &frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
        prop_assert_eq!(ip[0], 0x45);
        prop_assert_eq!(ip[9], IP_PROTO_SCTP);
        prop_assert_eq!(ipv4_header_checksum(ip), 0, "IPv4 checksum verification must equal 0");
        let ip_total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        prop_assert_eq!(ETH_HEADER_LEN + ip_total_len, frame.len());

        // SCTP packet + RFC 4960 CRC32c == true
        let sctp = &frame[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
        prop_assert_eq!(sctp.len() % 4, 0, "SCTP packet must be 4-byte aligned");
        prop_assert!(verify_sctp_crc32c(sctp), "SCTP CRC32c must validate");

        // DATA chunk framing & payload integrity
        let chunk = &sctp[SCTP_COMMON_HEADER_LEN..];
        let chunk_len = usize::from(u16::from_be_bytes([chunk[2], chunk[3]]));
        prop_assert_eq!(chunk_len, SCTP_DATA_CHUNK_HEADER_LEN + payload.len());
        prop_assert_eq!(
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            tsn
        );
        prop_assert_eq!(u16::from_be_bytes([chunk[8], chunk[9]]), stream_id);
        prop_assert_eq!(
            u32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
            SCTP_PPID_S1AP
        );
        prop_assert_eq!(&chunk[SCTP_DATA_CHUNK_HEADER_LEN..chunk_len], payload.as_slice());
        for &pad_byte in &chunk[chunk_len..] {
            prop_assert_eq!(pad_byte, 0, "SCTP trailing chunk padding must be zero");
        }
    }

    // =========================================================================
    // 2. Synthetic Eth + IPv4 + UDP (GTP-U) invariants
    // =========================================================================

    #[test]
    fn prop_synth_eth_ipv4_udp_gtpu_checksums_and_framing(
        src_ip in arb_ipv4(),
        src_port in any::<u16>(),
        dst_ip in arb_ipv4(),
        dst_port in any::<u16>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1500),
    ) {
        let frame = synth_eth_ipv4_udp_gtpu(src_ip, src_port, dst_ip, dst_port, &payload);

        prop_assert_eq!(
            frame.len(),
            ETH_HEADER_LEN + IPV4_HEADER_LEN + UDP_HEADER_LEN + payload.len()
        );
        prop_assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_IPV4);

        // IPv4 header + RFC 791 checksum == 0
        let ip = &frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
        prop_assert_eq!(ip[0], 0x45);
        prop_assert_eq!(ip[9], IP_PROTO_UDP);
        prop_assert_eq!(ipv4_header_checksum(ip), 0, "IPv4 checksum verification must equal 0");

        // UDP header + RFC 768 checksum == 0 (stored checksum never 0x0000)
        let udp = &frame[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
        prop_assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), src_port);
        prop_assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), dst_port);
        prop_assert_eq!(
            usize::from(u16::from_be_bytes([udp[4], udp[5]])),
            UDP_HEADER_LEN + payload.len()
        );
        let stored_cksum = u16::from_be_bytes([udp[6], udp[7]]);
        prop_assert_ne!(stored_cksum, 0, "RFC 768 UDP checksum must not be 0x0000");
        prop_assert_eq!(
            udp_ipv4_checksum(src_ip, dst_ip, udp),
            0,
            "UDP checksum verification must equal 0"
        );
        prop_assert_eq!(&udp[UDP_HEADER_LEN..], payload.as_slice());
    }

    // =========================================================================
    // 3. PCAPNG write_epb 32-bit block length symmetry & UTF-8 comment invariants
    // =========================================================================

    #[test]
    fn prop_write_epb_block_symmetry_padding_and_utf8_comment(
        interface_id in 0u32..=16,
        timestamp_ns in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1500),
        snaplen in prop_oneof![Just(0u32), Just(DEFAULT_SNAPLEN), 1u32..=2048],
        comment in prop::option::of(any::<String>()),
    ) {
        let mut buf = BytesMut::new();
        write_default_headers(&mut buf);
        let epb_offset = buf.len();
        write_epb(
            &mut buf,
            interface_id,
            timestamp_ns,
            &payload,
            snaplen,
            comment.as_deref(),
        );

        // Entire stream (1 SHB + 3 IDBs + 1 EPB = 5 blocks) must be 32-bit symmetric.
        let block_count = assert_pcapng_block_symmetry(&buf)?;
        prop_assert_eq!(block_count, 5);

        // Deeply inspect the generated EPB block.
        let epb = &buf[epb_offset..];
        prop_assert_eq!(read_u32_le(epb, 0), BLOCK_TYPE_EPB);
        let total_len = usize::try_from(read_u32_le(epb, 4)).expect("u32");
        prop_assert_eq!(total_len, epb.len());
        prop_assert_eq!(total_len % 4, 0);
        prop_assert_eq!(
            usize::try_from(read_u32_le(epb, total_len - 4)).expect("u32"),
            total_len
        );

        let body = &epb[8..total_len - 4];
        prop_assert_eq!(read_u32_le(body, 0), interface_id);
        let ts_hi = u64::from(read_u32_le(body, 4));
        let ts_lo = u64::from(read_u32_le(body, 8));
        prop_assert_eq!((ts_hi << 32) | ts_lo, timestamp_ns);

        let expected_cap = if snaplen == 0 {
            payload.len()
        } else {
            payload.len().min(snaplen as usize)
        };
        let cap_len = read_u32_le(body, 12) as usize;
        let orig_len = read_u32_le(body, 16) as usize;
        prop_assert_eq!(cap_len, expected_cap);
        prop_assert_eq!(orig_len, payload.len());
        prop_assert_eq!(&body[20..20 + cap_len], &payload[..expected_cap]);

        let pkt_pad = (4 - (cap_len % 4)) % 4;
        for &b in &body[20 + cap_len..20 + cap_len + pkt_pad] {
            prop_assert_eq!(b, 0, "EPB packet padding must be zero");
        }

        let opts = &body[20 + cap_len + pkt_pad..];
        match comment {
            None => prop_assert!(opts.is_empty()),
            Some(ref text) => {
                prop_assert!(opts.len() >= 8);
                prop_assert_eq!(read_u16_le(opts, 0), OPT_COMMENT);
                let opt_len = usize::from(read_u16_le(opts, 2));
                prop_assert!(4 + opt_len <= opts.len());
                let opt_bytes = &opts[4..4 + opt_len];
                let decoded_comment =
                    std::str::from_utf8(opt_bytes).expect("EPB opt_comment must be valid UTF-8");
                // Any comment <= 65535 bytes must round-trip verbatim.
                if text.len() <= usize::from(u16::MAX) {
                    prop_assert_eq!(decoded_comment, text.as_str());
                }
                let opt_pad = (4 - (opt_len % 4)) % 4;
                for &b in &opts[4 + opt_len..4 + opt_len + opt_pad] {
                    prop_assert_eq!(b, 0, "EPB option padding must be zero");
                }
                let eoo_off = 4 + opt_len + opt_pad;
                prop_assert_eq!(eoo_off + 4, opts.len());
                prop_assert_eq!(read_u16_le(opts, eoo_off), OPT_ENDOFOPT);
                prop_assert_eq!(read_u16_le(opts, eoo_off + 2), 0);
            }
        }
    }

    // =========================================================================
    // 4. Panic-free fuzzing of checksum verifiers on arbitrary bytes
    // =========================================================================

    #[test]
    fn fuzz_pcap_checksum_helpers_never_panic(
        src_ip in arb_ipv4(),
        dst_ip in arb_ipv4(),
        bytes in prop::collection::vec(any::<u8>(), 0..=2048),
    ) {
        let _ = internet_checksum(&bytes);
        let _ = ipv4_header_checksum(&bytes);
        let _ = udp_ipv4_checksum(src_ip, dst_ip, &bytes);
        let _ = verify_sctp_crc32c(&bytes);
    }
}
