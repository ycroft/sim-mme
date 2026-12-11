//! Comprehensive `proptest` fuzzing and RFC 4960/1982 property tests for `mme-transport`.

use bytes::Bytes;
use mme_transport::sctp::packet::{
    ssn_le, ssn_lt, tsn_ge, tsn_gt, tsn_le, tsn_lt, PARAM_STATE_COOKIE,
};
use mme_transport::{
    compute_crc32c, strip_ipv4_header, ErrorCause, GapAckBlock, SctpChunk, SctpPacket, TlvParam,
};
use proptest::prelude::*;

/// Stamps a valid RFC 4960 little-endian CRC32c checksum into bytes `8..12` so fuzzing
/// penetrates past the checksum gate directly into every chunk parser.
fn stamp_valid_crc32c(buf: &mut [u8]) {
    if buf.len() >= 12 {
        buf[8..12].copy_from_slice(&[0u8; 4]);
        let crc = compute_crc32c(buf);
        buf[8..12].copy_from_slice(&crc.to_le_bytes());
    }
}

fn arb_tlv_param(exclude_state_cookie: bool) -> impl Strategy<Value = TlvParam> {
    (
        any::<u16>().prop_filter("non-state-cookie param type", move |&ty| {
            !exclude_state_cookie || ty != PARAM_STATE_COOKIE
        }),
        prop::collection::vec(any::<u8>(), 0..=48),
    )
        .prop_map(|(param_type, value)| TlvParam {
            param_type,
            value: Bytes::from(value),
        })
}

fn arb_error_cause() -> impl Strategy<Value = ErrorCause> {
    (any::<u16>(), prop::collection::vec(any::<u8>(), 0..=48)).prop_map(|(code, info)| {
        ErrorCause {
            code,
            info: Bytes::from(info),
        }
    })
}

fn arb_gap_ack_block() -> impl Strategy<Value = GapAckBlock> {
    (1u16..=4096, 0u16..=256).prop_map(|(start, delta)| GapAckBlock {
        start,
        end: start.saturating_add(delta),
    })
}

fn arb_sctp_chunk() -> impl Strategy<Value = SctpChunk> {
    prop_oneof![
        // DATA
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<u32>(),
            any::<u16>(),
            any::<u16>(),
            any::<u32>(),
            prop::collection::vec(any::<u8>(), 0..=256),
        )
            .prop_map(
                |(immediate, unordered, beginning, ending, tsn, stream_id, ssn, ppid, user_data)| {
                    SctpChunk::Data {
                        immediate,
                        unordered,
                        beginning,
                        ending,
                        tsn,
                        stream_id,
                        ssn,
                        ppid,
                        user_data: Bytes::from(user_data),
                    }
                },
            ),
        // INIT
        (
            1u32..=u32::MAX,
            1500u32..=u32::MAX,
            1u16..=u16::MAX,
            1u16..=u16::MAX,
            any::<u32>(),
            prop::collection::vec(arb_tlv_param(false), 0..=4),
        )
            .prop_map(
                |(
                    initiate_tag,
                    a_rwnd,
                    num_outbound_streams,
                    num_inbound_streams,
                    initial_tsn,
                    params,
                )| {
                    SctpChunk::Init {
                        initiate_tag,
                        a_rwnd,
                        num_outbound_streams,
                        num_inbound_streams,
                        initial_tsn,
                        params,
                    }
                },
            ),
        // INIT-ACK
        (
            1u32..=u32::MAX,
            1500u32..=u32::MAX,
            1u16..=u16::MAX,
            1u16..=u16::MAX,
            any::<u32>(),
            prop::collection::vec(any::<u8>(), 1..=64),
            prop::collection::vec(arb_tlv_param(true), 0..=4),
        )
            .prop_map(
                |(
                    initiate_tag,
                    a_rwnd,
                    num_outbound_streams,
                    num_inbound_streams,
                    initial_tsn,
                    state_cookie,
                    params,
                )| {
                    SctpChunk::InitAck {
                        initiate_tag,
                        a_rwnd,
                        num_outbound_streams,
                        num_inbound_streams,
                        initial_tsn,
                        state_cookie: Bytes::from(state_cookie),
                        params,
                    }
                },
            ),
        // SACK
        (
            any::<u32>(),
            any::<u32>(),
            prop::collection::vec(arb_gap_ack_block(), 0..=8),
            prop::collection::vec(any::<u32>(), 0..=8),
        )
            .prop_map(|(cum_tsn_ack, a_rwnd, gap_ack_blocks, dup_tsns)| {
                SctpChunk::Sack {
                    cum_tsn_ack,
                    a_rwnd,
                    gap_ack_blocks,
                    dup_tsns,
                }
            }),
        // HEARTBEAT
        prop::collection::vec(any::<u8>(), 0..=64)
            .prop_map(|info| SctpChunk::Heartbeat { info: Bytes::from(info) }),
        // HEARTBEAT-ACK
        prop::collection::vec(any::<u8>(), 0..=64)
            .prop_map(|info| SctpChunk::HeartbeatAck { info: Bytes::from(info) }),
        // ABORT
        (any::<bool>(), prop::collection::vec(arb_error_cause(), 0..=4))
            .prop_map(|(t_bit, causes)| SctpChunk::Abort { t_bit, causes }),
        // ERROR
        prop::collection::vec(arb_error_cause(), 0..=4)
            .prop_map(|causes| SctpChunk::Error { causes }),
        // SHUTDOWN / SHUTDOWN-ACK / COOKIE-ECHO / COOKIE-ACK / SHUTDOWN-COMPLETE
        any::<u32>().prop_map(|cum_tsn_ack| SctpChunk::Shutdown { cum_tsn_ack }),
        Just(SctpChunk::ShutdownAck),
        prop::collection::vec(any::<u8>(), 0..=64)
            .prop_map(|cookie| SctpChunk::CookieEcho { cookie: Bytes::from(cookie) }),
        Just(SctpChunk::CookieAck),
        any::<bool>().prop_map(|t_bit| SctpChunk::ShutdownComplete { t_bit }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    // =========================================================================
    // 1. Panic-free fuzzing of SctpPacket::decode (raw + CRC32c-bypassed) and strip_ipv4_header
    // =========================================================================

    #[test]
    fn fuzz_sctp_decode_arbitrary_bytes_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok(pkt) = SctpPacket::decode(&bytes) {
            let _ = pkt.encode();
        }
    }

    #[test]
    fn fuzz_sctp_decode_with_valid_crc32c_penetrates_chunk_parsers(
        mut bytes in prop::collection::vec(any::<u8>(), 12..=2048)
    ) {
        stamp_valid_crc32c(&mut bytes);
        if let Ok(pkt) = SctpPacket::decode(&bytes) {
            let _ = pkt.encode();
        }
    }

    #[test]
    fn fuzz_sctp_targeted_single_chunk_with_valid_crc32c(
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        vtag in any::<u32>(),
        chunk_type in prop_oneof![0u8..=15, any::<u8>()],
        flags in any::<u8>(),
        body in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let chunk_len = (4 + body.len()) as u16;
        let pad = (4 - ((4 + body.len()) % 4)) % 4;
        let mut raw = Vec::with_capacity(12 + 4 + body.len() + pad);
        raw.extend_from_slice(&src_port.to_be_bytes());
        raw.extend_from_slice(&dst_port.to_be_bytes());
        raw.extend_from_slice(&vtag.to_be_bytes());
        raw.extend_from_slice(&[0u8; 4]); // CRC32c placeholder
        raw.push(chunk_type);
        raw.push(flags);
        raw.extend_from_slice(&chunk_len.to_be_bytes());
        raw.extend_from_slice(&body);
        raw.resize(raw.len() + pad, 0);

        stamp_valid_crc32c(&mut raw);
        if let Ok(pkt) = SctpPacket::decode(&raw) {
            let _ = pkt.encode();
        }
    }

    #[test]
    fn fuzz_strip_ipv4_header_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok((_src_ip, payload)) = strip_ipv4_header(&bytes) {
            prop_assert!(payload.len() <= bytes.len());
        }
    }

    // =========================================================================
    // 2. Round-trip property tests for all SCTP chunk types (single & bundled)
    // =========================================================================

    #[test]
    fn prop_sctp_packet_single_chunk_roundtrip(
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        vtag in any::<u32>(),
        chunk in arb_sctp_chunk(),
    ) {
        let pkt = SctpPacket::new(src_port, dst_port, vtag, vec![chunk]);
        let wire = pkt.encode().expect("SCTP encode must succeed");
        prop_assert_eq!(wire.len() % 4, 0, "encoded SCTP packet must be 4-byte aligned");
        let decoded = SctpPacket::decode(&wire).expect("encoded SCTP packet must decode");
        prop_assert_eq!(decoded, pkt);
    }

    #[test]
    fn prop_sctp_packet_bundled_chunks_roundtrip(
        src_port in any::<u16>(),
        dst_port in any::<u16>(),
        vtag in any::<u32>(),
        chunks in prop::collection::vec(arb_sctp_chunk(), 1..=4),
    ) {
        let pkt = SctpPacket::new(src_port, dst_port, vtag, chunks);
        let wire = pkt.encode().expect("bundled SCTP encode must succeed");
        prop_assert_eq!(wire.len() % 4, 0);
        let decoded = SctpPacket::decode(&wire).expect("bundled SCTP decode must succeed");
        prop_assert_eq!(decoded, pkt);
    }

    // =========================================================================
    // 3. RFC 1982 TSN & SSN serial number comparison algebra
    // =========================================================================

    #[test]
    fn prop_rfc1982_tsn_comparison_antisymmetry_and_consistency(
        a in any::<u32>(),
        b in any::<u32>(),
        delta in 1u32..0x8000_0000,
    ) {
        // Irreflexivity and reflexivity
        prop_assert!(!tsn_lt(a, a));
        prop_assert!(!tsn_gt(a, a));
        prop_assert!(tsn_le(a, a));
        prop_assert!(tsn_ge(a, a));

        // Strict antisymmetry: never both a < b and b < a
        prop_assert!(!(tsn_lt(a, b) && tsn_lt(b, a)));

        // Non-antipodal distinct pairs are totally ordered
        if a != b && b.wrapping_sub(a) != 0x8000_0000 {
            prop_assert!(tsn_lt(a, b) ^ tsn_lt(b, a));
        }

        // Exact duality between lt/gt and le/ge
        prop_assert_eq!(tsn_gt(a, b), tsn_lt(b, a));
        prop_assert_eq!(tsn_le(a, b), a == b || tsn_lt(a, b));
        prop_assert_eq!(tsn_ge(a, b), a == b || tsn_gt(a, b));

        // Wrap-around monotonicity for any step in 1..(2^31)
        let next = a.wrapping_add(delta);
        prop_assert!(tsn_lt(a, next));
        prop_assert!(tsn_gt(next, a));
        prop_assert!(!tsn_lt(next, a));
    }

    #[test]
    fn prop_rfc1982_ssn_comparison_antisymmetry(
        a in any::<u16>(),
        b in any::<u16>(),
        delta in 1u16..0x8000,
    ) {
        prop_assert!(!ssn_lt(a, a));
        prop_assert!(ssn_le(a, a));
        prop_assert!(!(ssn_lt(a, b) && ssn_lt(b, a)));
        if a != b && b.wrapping_sub(a) != 0x8000 {
            prop_assert!(ssn_lt(a, b) ^ ssn_lt(b, a));
        }
        prop_assert_eq!(ssn_le(a, b), a == b || ssn_lt(a, b));

        let next = a.wrapping_add(delta);
        prop_assert!(ssn_lt(a, next));
        prop_assert!(!ssn_lt(next, a));
    }
}
