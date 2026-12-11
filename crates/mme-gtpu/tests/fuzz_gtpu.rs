//! Comprehensive `proptest` fuzzing and round-trip property tests for `mme-gtpu`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::OnceLock;

use bytes::Bytes;
use mme_common::Teid;
use mme_gtpu::{
    build_ipv4_icmp_echo_reply, build_ipv4_icmp_echo_request, build_ipv4_udp_packet,
    parse_ipv4_header, parse_ipv4_icmp_echo, parse_ipv4_udp_packet, udp_ipv4_checksum,
    verify_internet_checksum, GtpuExtensionHeader, GtpuHeader, GtpuMessageType, GtpuPacket,
    MmetProbeHeader, EXT_PDU_SESSION_CONTAINER, EXT_UDP_PORT, GTPU_VERSION,
    ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST, IPV4_HEADER_LEN, IP_PROTO_UDP,
};
use proptest::prelude::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenFile {
    vectors: Vec<GoldenVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenVector {
    hex: String,
}

fn golden_gtpu_packets() -> &'static [Vec<u8>] {
    static CACHE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../../kb/vectors/gtpu/gtpu_golden.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed: GoldenFile = serde_json::from_str(&raw).expect("valid gtpu_golden.json");
        parsed
            .vectors
            .into_iter()
            .map(|v| hex::decode(v.hex).expect("valid golden GTP-U hex"))
            .collect()
    })
}

fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<[u8; 4]>().prop_map(Ipv4Addr::from)
}

fn arb_ip_addr() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        arb_ipv4().prop_map(IpAddr::V4),
        any::<[u8; 16]>().prop_map(|octets| IpAddr::V6(Ipv6Addr::from(octets))),
    ]
}

/// Builds the 12-byte IPv4 pseudo-header + UDP segment buffer for RFC 1071/768 verification.
fn udp_pseudo_and_segment(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_seg: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(12 + udp_seg.len());
    buf.extend_from_slice(&src_ip.octets());
    buf.extend_from_slice(&dst_ip.octets());
    buf.push(0);
    buf.push(IP_PROTO_UDP);
    buf.extend_from_slice(&(udp_seg.len() as u16).to_be_bytes());
    buf.extend_from_slice(udp_seg);
    buf
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(384))]

    // =========================================================================
    // 1. Panic-free fuzzing of all GTP-U, IPv4, UDP, ICMP, and MMET parsers
    // =========================================================================

    #[test]
    fn fuzz_gtpu_and_inner_parsers_arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok(pkt) = GtpuPacket::decode(&bytes) {
            let _ = pkt.encode();
            let _ = pkt.parse_echo_response();
            let _ = pkt.parse_error_indication();
        }
        let _ = parse_ipv4_header(&bytes);
        let _ = parse_ipv4_udp_packet(&bytes);
        let _ = parse_ipv4_icmp_echo(&bytes);
        let _ = MmetProbeHeader::decode(&bytes);
    }

    #[test]
    fn fuzz_gtpu_targeted_echo_response_and_error_indication_parsers(
        msg_type_choice in 0u8..3,
        seq_num in any::<Option<u16>>(),
        teid in any::<u32>(),
        payload in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let msg_type = match msg_type_choice {
            0 => GtpuMessageType::EchoResponse,
            1 => GtpuMessageType::ErrorIndication,
            _ => GtpuMessageType::GPdu,
        };
        let pkt = GtpuPacket {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: false,
                sequence_flag: seq_num.is_some(),
                n_pdu_flag: false,
                msg_type,
                length: payload.len() as u16,
                teid: Teid(teid),
                sequence_number: seq_num,
                n_pdu_number: None,
                extension_headers: Vec::new(),
            },
            payload: Bytes::from(payload),
        };
        let wire = pkt.encode();
        if let Ok(decoded) = GtpuPacket::decode(&wire) {
            let _ = decoded.parse_echo_response();
            let _ = decoded.parse_error_indication();
        }
    }

    #[test]
    fn fuzz_gtpu_golden_mutations_never_panic(
        vec_idx in 0usize..5,
        flips in prop::collection::vec((0usize..256, 0u8..8), 0..=8),
        trunc in prop::option::of(0usize..128),
    ) {
        let mut buf = golden_gtpu_packets()[vec_idx].clone();
        if !buf.is_empty() {
            for (idx, bit) in flips {
                let pos = idx % buf.len();
                buf[pos] ^= 1u8 << (bit & 7);
            }
        }
        if let Some(cut) = trunc {
            let k = cut % (buf.len() + 1);
            buf.truncate(k);
        }
        if let Ok(pkt) = GtpuPacket::decode(&buf) {
            let _ = pkt.encode();
            let _ = pkt.parse_echo_response();
            let _ = pkt.parse_error_indication();
        }
    }

    // =========================================================================
    // 2. Round-trip property tests for GTP-U packets & MMET probe header
    // =========================================================================

    #[test]
    fn prop_gtpu_gpdu_roundtrip(
        teid in any::<u32>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1500),
    ) {
        let pkt = GtpuPacket::g_pdu(Teid(teid), payload.clone());
        let wire = pkt.encode();
        let decoded = GtpuPacket::decode(&wire).expect("valid G-PDU must decode");
        prop_assert_eq!(decoded.header.msg_type, GtpuMessageType::GPdu);
        prop_assert_eq!(decoded.header.teid, Teid(teid));
        prop_assert_eq!(decoded.payload.as_ref(), payload.as_slice());
        prop_assert_eq!(decoded.encode(), wire);
    }

    #[test]
    fn prop_gtpu_gpdu_with_optional_headers_and_extensions_roundtrip(
        teid in any::<u32>(),
        seq in prop::option::of(any::<u16>()),
        npdu in prop::option::of(any::<u8>()),
        with_ext in any::<bool>(),
        ext_body in any::<[u8; 2]>(),
        payload in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let extension_headers = if with_ext {
            vec![
                GtpuExtensionHeader::new(EXT_UDP_PORT, Bytes::copy_from_slice(&ext_body)),
                GtpuExtensionHeader::new(
                    EXT_PDU_SESSION_CONTAINER,
                    Bytes::copy_from_slice(&[0x00, 0x09]),
                ),
            ]
        } else {
            Vec::new()
        };
        let pkt = GtpuPacket {
            header: GtpuHeader {
                version: GTPU_VERSION,
                protocol_type: true,
                extension_flag: !extension_headers.is_empty(),
                sequence_flag: seq.is_some(),
                n_pdu_flag: npdu.is_some(),
                msg_type: GtpuMessageType::GPdu,
                length: 0, // recomputed on encode
                teid: Teid(teid),
                sequence_number: seq,
                n_pdu_number: npdu,
                extension_headers: extension_headers.clone(),
            },
            payload: Bytes::from(payload.clone()),
        };
        let wire = pkt.encode();
        let decoded = GtpuPacket::decode(&wire).expect("valid G-PDU with optional hdrs must decode");
        prop_assert_eq!(decoded.header.teid, Teid(teid));
        prop_assert_eq!(decoded.header.sequence_number, seq);
        prop_assert_eq!(decoded.header.n_pdu_number, npdu);
        prop_assert_eq!(decoded.header.extension_headers, extension_headers);
        prop_assert_eq!(decoded.payload.as_ref(), payload.as_slice());
    }

    #[test]
    fn prop_gtpu_echo_end_marker_error_ind_roundtrip(
        seq_num in any::<u16>(),
        recovery in any::<u8>(),
        teid in any::<u32>(),
        peer_addr in arb_ip_addr(),
    ) {
        // Echo Request
        let echo_req = GtpuPacket::echo_request(seq_num);
        let req_wire = echo_req.encode();
        let dec_req = GtpuPacket::decode(&req_wire).expect("EchoRequest decode");
        prop_assert_eq!(dec_req, echo_req);

        // Echo Response
        let echo_resp = GtpuPacket::echo_response(seq_num, recovery);
        let resp_wire = echo_resp.encode();
        let dec_resp = GtpuPacket::decode(&resp_wire).expect("EchoResponse decode");
        prop_assert_eq!(&dec_resp, &echo_resp);
        let parsed_echo = dec_resp.parse_echo_response().expect("parse_echo_response");
        prop_assert_eq!(parsed_echo.sequence_number, seq_num);
        prop_assert_eq!(parsed_echo.recovery, recovery);

        // End Marker
        let end_marker = GtpuPacket::end_marker(Teid(teid));
        let em_wire = end_marker.encode();
        let dec_em = GtpuPacket::decode(&em_wire).expect("EndMarker decode");
        prop_assert_eq!(dec_em, end_marker);

        // Error Indication (IPv4 or IPv6 peer address)
        let err_ind = GtpuPacket::error_indication(Teid(teid), peer_addr);
        let ei_wire = err_ind.encode();
        let dec_ei = GtpuPacket::decode(&ei_wire).expect("ErrorIndication decode");
        prop_assert_eq!(&dec_ei, &err_ind);
        let parsed_err = dec_ei
            .parse_error_indication()
            .expect("parse_error_indication");
        prop_assert_eq!(parsed_err.teid_i, Teid(teid));
        prop_assert_eq!(parsed_err.peer_addr, peer_addr);
    }

    #[test]
    fn prop_mmet_probe_header_roundtrip(
        flow_id in any::<u32>(),
        seq_no in any::<u64>(),
        tx_timestamp_ns in any::<u64>(),
    ) {
        let probe = MmetProbeHeader::new(flow_id, seq_no, tx_timestamp_ns);
        let wire = probe.encode();
        let decoded = MmetProbeHeader::decode(&wire).expect("valid MMET probe must decode");
        prop_assert_eq!(decoded, probe);
    }

    // =========================================================================
    // 3. IPv4 / UDP / ICMP builders + parsers + RFC checksum self-consistency
    // =========================================================================

    #[test]
    fn prop_ipv4_udp_checksum_and_roundtrip(
        src_ip in arb_ipv4(),
        dst_ip in arb_ipv4(),
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1400),
    ) {
        let pkt = build_ipv4_udp_packet(src_ip, dst_ip, src_port, dst_port, &payload)
            .expect("build IPv4+UDP");

        // IPv4 header checksum verification
        prop_assert!(
            verify_internet_checksum(&pkt[..IPV4_HEADER_LEN]),
            "IPv4 header must pass verify_internet_checksum"
        );

        // UDP pseudo-header + segment checksum verification
        let udp_seg = &pkt[IPV4_HEADER_LEN..];
        let pseudo_and_udp = udp_pseudo_and_segment(src_ip, dst_ip, udp_seg);
        prop_assert!(
            verify_internet_checksum(&pseudo_and_udp),
            "IPv4 pseudo-header + UDP segment must pass verify_internet_checksum"
        );

        let parsed = parse_ipv4_udp_packet(&pkt).expect("parse IPv4+UDP");
        prop_assert_eq!(parsed.ipv4.src_ip, src_ip);
        prop_assert_eq!(parsed.ipv4.dst_ip, dst_ip);
        prop_assert_eq!(parsed.src_port, src_port);
        prop_assert_eq!(parsed.dst_port, dst_port);
        prop_assert_eq!(parsed.payload, payload.as_slice());
        prop_assert_ne!(parsed.checksum, 0, "RFC 768 UDP checksum must not be 0x0000");
        prop_assert_eq!(
            udp_ipv4_checksum(src_ip, dst_ip, udp_seg),
            parsed.checksum,
            "recomputed UDP checksum must match stored checksum"
        );
    }

    #[test]
    fn prop_ipv4_icmp_echo_checksum_and_roundtrip(
        is_request in any::<bool>(),
        src_ip in arb_ipv4(),
        dst_ip in arb_ipv4(),
        identifier in any::<u16>(),
        sequence in any::<u16>(),
        payload in prop::collection::vec(any::<u8>(), 0..=1400),
    ) {
        let pkt = if is_request {
            build_ipv4_icmp_echo_request(src_ip, dst_ip, identifier, sequence, &payload)
        } else {
            build_ipv4_icmp_echo_reply(src_ip, dst_ip, identifier, sequence, &payload)
        }
        .expect("build IPv4+ICMP");

        // IPv4 header checksum verification
        prop_assert!(
            verify_internet_checksum(&pkt[..IPV4_HEADER_LEN]),
            "IPv4 header must pass verify_internet_checksum"
        );

        // ICMP segment checksum verification
        prop_assert!(
            verify_internet_checksum(&pkt[IPV4_HEADER_LEN..]),
            "ICMP segment must pass verify_internet_checksum"
        );

        let parsed = parse_ipv4_icmp_echo(&pkt).expect("parse IPv4+ICMP");
        prop_assert_eq!(parsed.ipv4.src_ip, src_ip);
        prop_assert_eq!(parsed.ipv4.dst_ip, dst_ip);
        prop_assert_eq!(
            parsed.icmp_type,
            if is_request {
                ICMP_TYPE_ECHO_REQUEST
            } else {
                ICMP_TYPE_ECHO_REPLY
            }
        );
        prop_assert_eq!(parsed.code, 0);
        prop_assert_eq!(parsed.identifier, identifier);
        prop_assert_eq!(parsed.sequence, sequence);
        prop_assert_eq!(parsed.payload, payload.as_slice());
    }
}
