//! Comprehensive `proptest` fuzzing and round-trip property tests for `mme-common`.

use mme_common::{decode_fixed_hex, Ebi, Ecgi, Guti, Imsi, PlmnId, Tai};
use proptest::prelude::*;

/// Strategy generating a valid 2-digit or 3-digit `PlmnId`.
fn arb_plmn() -> impl Strategy<Value = PlmnId> {
    (
        prop::array::uniform3(0u8..=9),
        prop::bool::ANY,
        prop::array::uniform3(0u8..=9),
    )
        .prop_map(|(mcc, is_three, mnc)| {
            let slice = if is_three { &mnc[..3] } else { &mnc[..2] };
            PlmnId::from_digits(mcc, slice).expect("valid decimal digits")
        })
}

/// Strategy generating a valid 6..=15-digit `Imsi`.
fn arb_imsi() -> impl Strategy<Value = Imsi> {
    prop::collection::vec(0u8..=9, Imsi::MIN_LEN..=Imsi::MAX_LEN).prop_map(|digits| {
        let s: String = digits.into_iter().map(|d| (b'0' + d) as char).collect();
        Imsi::new(s).expect("valid 6..=15 digit IMSI")
    })
}

/// Strategy generating a valid `Tai`.
fn arb_tai() -> impl Strategy<Value = Tai> {
    (arb_plmn(), any::<u16>()).prop_map(|(plmn, tac)| Tai::new(plmn, tac))
}

/// Strategy generating a valid `Guti`.
fn arb_guti() -> impl Strategy<Value = Guti> {
    (arb_plmn(), any::<u16>(), any::<u8>(), any::<u32>()).prop_map(
        |(plmn, mmegi, mmec, m_tmsi)| Guti {
            plmn,
            mmegi,
            mmec,
            m_tmsi,
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    // =========================================================================
    // 1. Panic-free fuzzing on arbitrary bytes (0..=64B) and strings
    // =========================================================================

    #[test]
    fn fuzz_plmn_from_tbcd_bytes_never_panics(bytes in any::<[u8; 3]>()) {
        if let Ok(plmn) = PlmnId::from_tbcd_bytes(bytes) {
            prop_assert_eq!(plmn.to_tbcd_bytes(), bytes);
        }
    }

    #[test]
    fn fuzz_imsi_from_bcd_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
        if let Ok(imsi) = Imsi::from_bcd_bytes(&bytes) {
            prop_assert!(imsi.len() >= Imsi::MIN_LEN && imsi.len() <= Imsi::MAX_LEN);
            prop_assert_eq!(imsi.to_bcd_bytes(), bytes);
        }
    }

    #[test]
    fn fuzz_imsi_from_tbcd_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
        if let Ok(imsi) = Imsi::from_tbcd_bytes(&bytes) {
            prop_assert!(imsi.len() >= Imsi::MIN_LEN && imsi.len() <= Imsi::MAX_LEN);
            prop_assert_eq!(imsi.to_tbcd_bytes(), bytes);
        }
    }

    #[test]
    fn fuzz_tai_from_bytes_never_panics(bytes in any::<[u8; 5]>()) {
        if let Ok(tai) = Tai::from_bytes(bytes) {
            prop_assert_eq!(tai.to_bytes(), bytes);
        }
    }

    #[test]
    fn fuzz_guti_from_bytes_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
        if let Ok(guti) = Guti::from_eps_mobile_identity_bytes(&bytes) {
            let reencoded = guti.to_eps_mobile_identity_bytes();
            // Byte 0 upper nibble is spare on decode and canonicalized to 0xF on encode.
            prop_assert_eq!(reencoded[0] & 0x07, bytes[0] & 0x07);
            prop_assert_eq!(&reencoded[1..], &bytes[1..]);
        }
    }

    #[test]
    fn fuzz_decode_fixed_hex_never_panics_on_arbitrary_bytes(
        raw in prop::collection::vec(any::<u8>(), 0..=64)
    ) {
        let s = String::from_utf8_lossy(&raw);
        let _ = decode_fixed_hex::<2>(&s, "amf");
        let _ = decode_fixed_hex::<16>(&s, "k");
        let _ = decode_fixed_hex::<32>(&s, "key32");
    }

    #[test]
    fn fuzz_decode_fixed_hex_never_panics_on_arbitrary_strings(s in any::<String>()) {
        let _ = decode_fixed_hex::<2>(&s, "amf");
        let _ = decode_fixed_hex::<16>(&s, "k");
    }

    #[test]
    fn fuzz_all_common_decoders_on_arbitrary_0_to_64_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..=64)
    ) {
        if bytes.len() >= 3 {
            let _ = PlmnId::from_tbcd_bytes([bytes[0], bytes[1], bytes[2]]);
        }
        if bytes.len() >= 5 {
            let _ = Tai::from_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]]);
        }
        let _ = Imsi::from_bcd_bytes(&bytes);
        let _ = Imsi::from_tbcd_bytes(&bytes);
        let _ = Guti::from_eps_mobile_identity_bytes(&bytes);
        let as_str = String::from_utf8_lossy(&bytes);
        let _ = decode_fixed_hex::<16>(&as_str, "fuzz");
    }

    // =========================================================================
    // 2. Round-trip property tests for valid domain types
    // =========================================================================

    #[test]
    fn prop_plmn_roundtrip_2_and_3_digit(plmn in arb_plmn()) {
        let tbcd = plmn.to_tbcd_bytes();
        let decoded = PlmnId::from_tbcd_bytes(tbcd).expect("valid TBCD must decode");
        prop_assert_eq!(decoded, plmn);
        prop_assert_eq!(decoded.mnc_len(), plmn.mnc_len());
        prop_assert_eq!(decoded.mcc_digits(), plmn.mcc_digits());
        prop_assert_eq!(decoded.mnc_digits(), plmn.mnc_digits());

        let reparsed: PlmnId = plmn.to_string().parse().expect("Display must parse back");
        prop_assert_eq!(reparsed, plmn);

        let parsed = PlmnId::parse(&plmn.mcc_str(), &plmn.mnc_str()).expect("mcc/mnc parse");
        prop_assert_eq!(parsed, plmn);
    }

    #[test]
    fn prop_imsi_roundtrip_bcd_and_tbcd(imsi in arb_imsi()) {
        let bcd = imsi.to_bcd_bytes();
        let from_bcd = Imsi::from_bcd_bytes(&bcd).expect("valid BCD must decode");
        prop_assert_eq!(&from_bcd, &imsi);

        let tbcd = imsi.to_tbcd_bytes();
        let from_tbcd = Imsi::from_tbcd_bytes(&tbcd).expect("valid TBCD must decode");
        prop_assert_eq!(&from_tbcd, &imsi);

        let reparsed: Imsi = imsi.to_string().parse().expect("Display must parse back");
        prop_assert_eq!(&reparsed, &imsi);
    }

    #[test]
    fn prop_tai_roundtrip(tai in arb_tai()) {
        let wire = tai.to_bytes();
        let decoded = Tai::from_bytes(wire).expect("valid TAI bytes must decode");
        prop_assert_eq!(decoded, tai);
    }

    #[test]
    fn prop_ecgi_28bit_validation_and_decomposition(
        plmn in arb_plmn(),
        cell_id in any::<u32>(),
    ) {
        if cell_id <= Ecgi::MAX_CELL_ID {
            let ecgi = Ecgi::new(plmn, cell_id).expect("28-bit cell_id must succeed");
            prop_assert_eq!(ecgi.plmn(), plmn);
            prop_assert_eq!(ecgi.cell_id(), cell_id);
            prop_assert_eq!(
                (ecgi.macro_enb_id() << 8) | u32::from(ecgi.cell_index()),
                cell_id
            );
        } else {
            prop_assert!(Ecgi::new(plmn, cell_id).is_err());
        }
    }

    #[test]
    fn prop_guti_roundtrip(guti in arb_guti()) {
        let wire = guti.to_eps_mobile_identity_bytes();
        prop_assert_eq!(wire[0], 0xF6);
        let decoded = Guti::from_eps_mobile_identity_bytes(&wire).expect("valid GUTI bytes");
        prop_assert_eq!(decoded, guti);
        let stmsi = decoded.s_tmsi();
        prop_assert_eq!(stmsi.mmec, guti.mmec);
        prop_assert_eq!(stmsi.m_tmsi, guti.m_tmsi);
    }

    #[test]
    fn prop_ebi_range_5_to_15(raw in any::<u8>()) {
        if (Ebi::MIN..=Ebi::MAX).contains(&raw) {
            let ebi = Ebi::new(raw).expect("EBI 5..=15 must succeed");
            prop_assert_eq!(ebi.value(), raw);
            prop_assert_eq!(Ebi::try_from(raw).expect("TryFrom matches"), ebi);
        } else {
            prop_assert!(Ebi::new(raw).is_err());
            prop_assert!(Ebi::try_from(raw).is_err());
        }
    }

    #[test]
    fn prop_decode_fixed_hex_roundtrip(
        bytes in any::<[u8; 16]>(),
        with_prefix in any::<bool>(),
        uppercase in any::<bool>(),
    ) {
        let encoded = if uppercase {
            hex::encode_upper(bytes)
        } else {
            hex::encode(bytes)
        };
        let input = if with_prefix {
            format!("0x{encoded}")
        } else {
            encoded
        };
        let decoded = decode_fixed_hex::<16>(&input, "k").expect("valid hex must decode");
        prop_assert_eq!(decoded, bytes);
    }
}
