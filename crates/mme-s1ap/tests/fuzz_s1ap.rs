//! Comprehensive `proptest` fuzzing and APER / IE round-trip property tests for `mme-s1ap`.

use std::path::PathBuf;
use std::sync::OnceLock;

use mme_s1ap::aper::MAX_UNFRAGMENTED_LEN;
use mme_s1ap::ies::{MAX_BIT_RATE, MAX_EXTENDED_BIT_RATE, MIN_EXTENDED_BIT_RATE};
use mme_s1ap::{
    AperReader, AperWriter, Cause, CauseMisc, CauseNas, CauseProtocol, CauseRadioNetwork,
    CauseTransport, EnbId, GlobalEnbId, PlmnId, ProtocolIeId, S1apIe, S1apPdu,
    UeAggregateMaximumBitrate,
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

fn golden_pdus() -> &'static [Vec<u8>] {
    static CACHE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.push("../../kb/vectors/s1ap/s1ap_golden.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed: GoldenFile = serde_json::from_str(&raw).expect("valid s1ap_golden.json");
        assert_eq!(parsed.vectors.len(), 7, "expected 7 golden S1AP vectors");
        parsed
            .vectors
            .into_iter()
            .map(|v| hex::decode(v.hex).expect("valid golden hex"))
            .collect()
    })
}

fn arb_plmn() -> impl Strategy<Value = PlmnId> {
    (
        prop::array::uniform3(0u8..=9),
        any::<bool>(),
        prop::array::uniform3(0u8..=9),
    )
        .prop_map(|(mcc, three, mnc)| {
            let slice = if three { &mnc[..3] } else { &mnc[..2] };
            PlmnId::from_digits(mcc, slice).expect("valid PLMN digits")
        })
}

fn arb_enb_id() -> impl Strategy<Value = EnbId> {
    prop_oneof![
        (0u32..=0x000F_FFFF).prop_map(EnbId::Macro),
        (0u32..=0x0FFF_FFFF).prop_map(EnbId::Home),
        (0u32..=0x0003_FFFF).prop_map(EnbId::ShortMacro),
        (0u32..=0x001F_FFFF).prop_map(EnbId::LongMacro),
    ]
}

fn arb_global_enb_id() -> impl Strategy<Value = GlobalEnbId> {
    (arb_plmn(), arb_enb_id()).prop_map(|(plmn, enb_id)| GlobalEnbId { plmn, enb_id })
}

fn arb_cause() -> impl Strategy<Value = Cause> {
    prop_oneof![
        (0u32..=80).prop_map(|idx| Cause::RadioNetwork(CauseRadioNetwork::from_index(idx))),
        (0u32..=16).prop_map(|idx| Cause::Transport(CauseTransport::from_index(idx))),
        (0u32..=16).prop_map(|idx| Cause::Nas(CauseNas::from_index(idx))),
        (0u32..=16).prop_map(|idx| Cause::Protocol(CauseProtocol::from_index(idx))),
        (0u32..=16).prop_map(|idx| Cause::Misc(CauseMisc::from_index(idx))),
    ]
}

fn arb_ue_ambr() -> impl Strategy<Value = UeAggregateMaximumBitrate> {
    (
        0u64..=MAX_BIT_RATE,
        0u64..=MAX_BIT_RATE,
        prop::option::of(MIN_EXTENDED_BIT_RATE..=MAX_EXTENDED_BIT_RATE),
        prop::option::of(MIN_EXTENDED_BIT_RATE..=MAX_EXTENDED_BIT_RATE),
    )
        .prop_map(|(dl, ul, extended_dl, extended_ul)| {
            UeAggregateMaximumBitrate::with_extended(dl, ul, extended_dl, extended_ul)
        })
}

#[derive(Debug, Clone)]
enum Mutation {
    FlipBits(Vec<(usize, u8)>),
    Truncate(usize),
    OverwriteSlice { offset: usize, patch: Vec<u8> },
    Append(Vec<u8>),
}

fn arb_mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        prop::collection::vec((0usize..256, 0u8..8), 1..=12).prop_map(Mutation::FlipBits),
        (0usize..128).prop_map(Mutation::Truncate),
        (0usize..128, prop::collection::vec(any::<u8>(), 1..=16))
            .prop_map(|(offset, patch)| Mutation::OverwriteSlice { offset, patch }),
        prop::collection::vec(any::<u8>(), 1..=64).prop_map(Mutation::Append),
    ]
}

fn apply_mutation(base: &[u8], mutation: &Mutation) -> Vec<u8> {
    let mut buf = base.to_vec();
    match mutation {
        Mutation::FlipBits(flips) => {
            if !buf.is_empty() {
                for &(idx, bit) in flips {
                    let pos = idx % buf.len();
                    buf[pos] ^= 1u8 << (bit & 7);
                }
            }
        }
        Mutation::Truncate(len) => {
            let cut = (*len) % (buf.len() + 1);
            buf.truncate(cut);
        }
        Mutation::OverwriteSlice { offset, patch } => {
            if !buf.is_empty() {
                let start = *offset % buf.len();
                for (i, &b) in patch.iter().enumerate() {
                    if start + i >= buf.len() {
                        break;
                    }
                    buf[start + i] = b;
                }
            }
        }
        Mutation::Append(suffix) => {
            buf.extend_from_slice(suffix);
        }
    }
    buf
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(384))]

    // =========================================================================
    // 1. Panic-free fuzzing of S1apPdu::decode (and encode on Ok)
    // =========================================================================

    #[test]
    fn fuzz_s1ap_pdu_decode_arbitrary_bytes_never_panics(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok(pdu) = S1apPdu::decode(&bytes) {
            let _ = pdu.encode();
        }
    }

    #[test]
    fn fuzz_s1ap_golden_mutations_never_panic(
        vec_idx in 0usize..7,
        m1 in arb_mutation(),
        m2 in prop::option::of(arb_mutation()),
    ) {
        let base = &golden_pdus()[vec_idx];
        let mut mutated = apply_mutation(base, &m1);
        if let Some(ref second) = m2 {
            mutated = apply_mutation(&mutated, second);
        }
        if let Ok(pdu) = S1apPdu::decode(&mutated) {
            let _ = pdu.encode();
        }
    }

    #[test]
    fn fuzz_s1ap_ie_decode_by_id_never_panics(
        ie_id in prop_oneof![
            Just(ProtocolIeId::MmeUeS1apId.as_u16()),
            Just(ProtocolIeId::Cause.as_u16()),
            Just(ProtocolIeId::EnbUeS1apId.as_u16()),
            Just(ProtocolIeId::NasPdu.as_u16()),
            Just(ProtocolIeId::GlobalEnbId.as_u16()),
            Just(ProtocolIeId::SupportedTas.as_u16()),
            Just(ProtocolIeId::UeAggregateMaximumBitrate.as_u16()),
            Just(ProtocolIeId::Tai.as_u16()),
            Just(ProtocolIeId::EutranCgi.as_u16()),
            Just(ProtocolIeId::ServedGummeis.as_u16()),
            Just(ProtocolIeId::ERabToBeSetupListCtxtSuReq.as_u16()),
            Just(ProtocolIeId::ERabToBeModifiedListBearerModInd.as_u16()),
            Just(ProtocolIeId::HandoverRestrictionList.as_u16()),
            any::<u16>(),
        ],
        bytes in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        if let Ok(Some(ie)) = S1apIe::decode_by_id(ie_id, &bytes) {
            let _ = ie.encode();
        }
    }

    // =========================================================================
    // 2. AperWriter / AperReader round-trip property tests
    // =========================================================================

    #[test]
    fn prop_aper_constrained_int_roundtrip_all_range_regimes(
        prefix_bits in 0usize..8,
        prefix_val in any::<u8>(),
        regime in 0u8..5,
        seed_lb in any::<u64>(),
        seed_span in any::<u64>(),
        seed_offset in any::<u64>(),
    ) {
        let (lb, ub) = match regime {
            // range == 1 (0 bits)
            0 => (seed_lb, seed_lb),
            // range 2..=255 (unaligned bits)
            1 => {
                let lb = seed_lb % 1_000_000;
                let span = 1 + (seed_span % 254);
                (lb, lb + span)
            }
            // range == 256 (aligned 1 byte)
            2 => {
                let lb = seed_lb % 1_000_000;
                (lb, lb + 255)
            }
            // range 257..=65536 (aligned 2 bytes)
            3 => {
                let lb = seed_lb % 1_000_000;
                let span = 256 + (seed_span % (65_535 - 256 + 1));
                (lb, lb + span)
            }
            // range > 65536 (indefinite-length constrained int up to u64::MAX)
            _ => {
                let lb = seed_lb & 0x0FFF_FFFF;
                let max_span = u64::MAX - lb;
                let span = 65_536 + (seed_span % (max_span - 65_536).max(1));
                (lb, lb.saturating_add(span))
            }
        };
        let span = ub - lb;
        let val = if span == 0 {
            lb
        } else {
            lb + (seed_offset % span.saturating_add(1).max(1))
        };
        let val = val.clamp(lb, ub);

        let mut w = AperWriter::new();
        let masked_prefix = u64::from(prefix_val) & ((1u64 << prefix_bits) - 1);
        w.write_bits(masked_prefix, prefix_bits).unwrap();
        w.write_constrained_int(val, lb, ub).unwrap();
        let bytes = w.into_bytes();

        let mut r = AperReader::new(&bytes);
        prop_assert_eq!(r.read_bits(prefix_bits).unwrap(), masked_prefix);
        let decoded = r.read_constrained_int(lb, ub).unwrap();
        prop_assert_eq!(decoded, val);
    }

    #[test]
    fn prop_aper_semi_constrained_int_roundtrip(
        prefix_bits in 0usize..8,
        lb in 0u64..=0x7FFF_FFFF_FFFF_FFFF,
        delta in any::<u64>(),
    ) {
        let max_delta = u64::MAX - lb;
        let val = lb + (delta % max_delta.max(1));

        let mut w = AperWriter::new();
        w.write_bits(0, prefix_bits).unwrap();
        w.write_semi_constrained_int(val, lb).unwrap();
        let bytes = w.into_bytes();

        let mut r = AperReader::new(&bytes);
        prop_assert_eq!(r.read_bits(prefix_bits).unwrap(), 0);
        let decoded = r.read_semi_constrained_int(lb).unwrap();
        prop_assert_eq!(decoded, val);
    }

    #[test]
    fn prop_aper_length_determinant_roundtrip(
        prefix_bits in 0usize..8,
        len in 0usize..=MAX_UNFRAGMENTED_LEN,
    ) {
        let mut w = AperWriter::new();
        w.write_bits(0, prefix_bits).unwrap();
        w.write_length_determinant(len).unwrap();
        let bytes = w.into_bytes();

        let mut r = AperReader::new(&bytes);
        prop_assert_eq!(r.read_bits(prefix_bits).unwrap(), 0);
        let decoded = r.read_length_determinant().unwrap();
        prop_assert_eq!(decoded, len);
    }

    #[test]
    fn prop_aper_bit_string_roundtrip(
        prefix_bits in 0usize..8,
        mode in 0u8..4,
        bit_len in 0usize..=160,
        raw in prop::collection::vec(any::<u8>(), 20..=24),
        extensible in any::<bool>(),
    ) {
        // Canonicalize unused trailing bits in backing slice to 0.
        let needed_bytes = bit_len.div_ceil(8);
        let mut backing = raw[..needed_bytes].to_vec();
        let rem = bit_len % 8;
        if rem != 0 {
            if let Some(last) = backing.last_mut() {
                *last &= !((1u8 << (8 - rem)) - 1);
            }
        }

        let (lb, ub) = match mode {
            // Fixed size == bit_len
            0 => (Some(bit_len), Some(bit_len)),
            // Constrained range containing bit_len
            1 => (Some(0), Some(160)),
            // Extensible constrained range where bit_len may be outside root (16..=64)
            2 => (Some(16), Some(64)),
            // Unconstrained
            _ => (None, None),
        };
        let ext = if mode == 2 { true } else { extensible };

        let mut w = AperWriter::new();
        w.write_bits(0, prefix_bits).unwrap();
        w.write_bit_string(&backing, bit_len, lb, ub, ext).unwrap();
        let wire = w.into_bytes();

        let mut r = AperReader::new(&wire);
        prop_assert_eq!(r.read_bits(prefix_bits).unwrap(), 0);
        let (dec_bytes, dec_len) = r.read_bit_string(lb, ub, ext).unwrap();
        prop_assert_eq!(dec_len, bit_len);
        prop_assert_eq!(dec_bytes, backing);
    }

    // =========================================================================
    // 3. Domain IE round-trip tests (GlobalEnbId, Cause, UeAggregateMaximumBitrate)
    // =========================================================================

    #[test]
    fn prop_global_enb_id_roundtrip(geid in arb_global_enb_id()) {
        let ie = S1apIe::GlobalEnbId(geid);
        let encoded = ie.encode().expect("GlobalEnbId encode");
        let decoded = S1apIe::decode_by_id(ProtocolIeId::GlobalEnbId.as_u16(), &encoded)
            .expect("GlobalEnbId decode")
            .expect("known IE id");
        prop_assert_eq!(decoded, ie);
    }

    #[test]
    fn prop_cause_roundtrip(cause in arb_cause()) {
        let ie = S1apIe::Cause(cause);
        let encoded = ie.encode().expect("Cause encode");
        let decoded = S1apIe::decode_by_id(ProtocolIeId::Cause.as_u16(), &encoded)
            .expect("Cause decode")
            .expect("known IE id");
        prop_assert_eq!(decoded, ie);
    }

    #[test]
    fn prop_ue_ambr_roundtrip(ambr in arb_ue_ambr()) {
        let ie = S1apIe::UeAggregateMaximumBitrate(ambr);
        let encoded = ie.encode().expect("UeAggregateMaximumBitrate encode");
        let decoded =
            S1apIe::decode_by_id(ProtocolIeId::UeAggregateMaximumBitrate.as_u16(), &encoded)
                .expect("UeAggregateMaximumBitrate decode")
                .expect("known IE id");
        prop_assert_eq!(decoded, ie);
    }
}
