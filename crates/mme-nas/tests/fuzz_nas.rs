//! Comprehensive `proptest` fuzzing and NAS security Encrypt-then-MAC property tests for `mme-nas`.

use std::path::Path;
use std::sync::OnceLock;

use mme_common::{CipheringAlgorithm, IntegrityAlgorithm};
use mme_nas::{
    decode_apn, ApnAmbr, AttachComplete, EmmMessage, EpsMobileIdentity, EpsQualityOfService,
    EsmMessage, NasPdu, NasSecurityState, PdnAddress, PlainNasMessage, ProtectedNasEnvelope,
    ProtocolConfigurationOptions, SecurityHeaderType, TaiList, UeNetworkCapability,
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

fn golden_nas_pdus() -> &'static [Vec<u8>] {
    static CACHE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kb/vectors/nas/nas_golden.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let parsed: GoldenFile = serde_json::from_str(&raw).expect("valid nas_golden.json");
        assert_eq!(parsed.vectors.len(), 6, "expected 6 golden NAS vectors");
        parsed
            .vectors
            .into_iter()
            .map(|v| hex::decode(v.hex).expect("valid golden NAS hex"))
            .collect()
    })
}

fn arb_cipher() -> impl Strategy<Value = CipheringAlgorithm> {
    prop_oneof![
        Just(CipheringAlgorithm::Eea0),
        Just(CipheringAlgorithm::Eea1),
        Just(CipheringAlgorithm::Eea2),
        Just(CipheringAlgorithm::Eea3),
    ]
}

fn arb_integrity() -> impl Strategy<Value = IntegrityAlgorithm> {
    prop_oneof![
        Just(IntegrityAlgorithm::Eia0),
        Just(IntegrityAlgorithm::Eia1),
        Just(IntegrityAlgorithm::Eia2),
        Just(IntegrityAlgorithm::Eia3),
    ]
}

fn arb_protected_sec_hdr() -> impl Strategy<Value = SecurityHeaderType> {
    prop_oneof![
        Just(SecurityHeaderType::IntegrityProtected),
        Just(SecurityHeaderType::IntegrityProtectedAndCiphered),
        Just(SecurityHeaderType::IntegrityProtectedNewSecCtx),
        Just(SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx),
    ]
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
        prop::collection::vec((0usize..128, 0u8..8), 1..=12).prop_map(Mutation::FlipBits),
        (0usize..64).prop_map(Mutation::Truncate),
        (0usize..64, prop::collection::vec(any::<u8>(), 1..=16))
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
    // 1. Panic-free fuzzing of all NAS PDU, EMM, ESM, IE, and security decoders
    // =========================================================================

    #[test]
    fn fuzz_nas_pdu_emm_esm_arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..=2048)
    ) {
        if let Ok(pdu) = NasPdu::decode(&bytes) {
            let _ = pdu.encode();
        }
        if let Ok(emm) = EmmMessage::decode(&bytes) {
            let _ = emm.encode();
        }
        if let Ok(esm) = EsmMessage::decode(&bytes) {
            let _ = esm.encode();
        }
    }

    #[test]
    fn fuzz_nas_ies_arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..=512)
    ) {
        // UeNetworkCapability (constructed from raw bytes via ::new)
        if let Ok(cap) = UeNetworkCapability::new(bytes.clone()) {
            let _ = cap.eea_supported(2);
            let _ = cap.eia_supported(2);
            let _ = cap.epco();
            let _ = cap.dcnr();
            let _ = cap.n1_mode();
            let _ = cap.to_ue_security_capability();
        }

        // ProtocolConfigurationOptions::from_bytes
        if let Ok(pco) = ProtocolConfigurationOptions::from_bytes(&bytes) {
            let _ = pco.dns_ipv4_servers();
            let _ = pco.dns_ipv6_servers();
            let _ = pco.ipv4_mtu();
            let _ = pco.to_bytes();
        }

        // TaiList::from_bytes
        if let Ok(tai_list) = TaiList::from_bytes(&bytes) {
            let _ = tai_list.expand();
            let _ = tai_list.to_bytes();
        }

        // Additional NAS IE decoders
        if let Ok(id) = EpsMobileIdentity::from_bytes(&bytes) {
            let _ = id.to_bytes();
        }
        if let Ok(pdn) = PdnAddress::from_bytes(&bytes) {
            let _ = pdn.to_bytes();
        }
        if let Ok(qos) = EpsQualityOfService::from_bytes(&bytes) {
            let _ = qos.to_bytes();
        }
        if let Ok(ambr) = ApnAmbr::from_bytes(&bytes) {
            let _ = ambr.to_bytes();
        }
        let _ = decode_apn(&bytes);
    }

    #[test]
    fn fuzz_nas_security_unprotect_ul_never_panics(
        wire in prop::collection::vec(any::<u8>(), 0..=2048),
        knas_enc in any::<[u8; 16]>(),
        knas_int in any::<[u8; 16]>(),
        cipher in arb_cipher(),
        integrity in arb_integrity(),
        ul_count in any::<u32>(),
        ksi in 0u8..=7,
    ) {
        let mut sec = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, ksi);
        sec.ul_count = ul_count;
        let _ = sec.unprotect_ul(&wire);
    }

    #[test]
    fn fuzz_nas_golden_mutations_never_panic(
        vec_idx in 0usize..6,
        m1 in arb_mutation(),
        m2 in prop::option::of(arb_mutation()),
        knas_enc in any::<[u8; 16]>(),
        knas_int in any::<[u8; 16]>(),
        cipher in arb_cipher(),
        integrity in arb_integrity(),
        start_count in any::<u32>(),
    ) {
        let base = &golden_nas_pdus()[vec_idx];
        let mut mutated = apply_mutation(base, &m1);
        if let Some(ref second) = m2 {
            mutated = apply_mutation(&mutated, second);
        }

        if let Ok(pdu) = NasPdu::decode(&mutated) {
            let _ = pdu.encode();
        }
        let _ = EmmMessage::decode(&mutated);
        let _ = EsmMessage::decode(&mutated);

        let mut sec = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, 0);
        sec.ul_count = start_count;
        sec.dl_count = start_count;
        let _ = sec.unprotect_ul(&mutated);
        let _ = sec.unprotect_dl(&mutated);
    }

    // =========================================================================
    // 2. NasSecurityState Encrypt-then-MAC round-trip across all 16 suites
    // =========================================================================

    #[test]
    fn prop_nas_security_encrypt_then_mac_roundtrip_all_suites(
        payload in prop::collection::vec(any::<u8>(), 0..=512),
        knas_enc in any::<[u8; 16]>(),
        knas_int in any::<[u8; 16]>(),
        cipher in arb_cipher(),
        integrity in arb_integrity(),
        sec_hdr in arb_protected_sec_hdr(),
        ul_count in any::<u32>(),
        dl_count in any::<u32>(),
        ksi in 0u8..=6,
    ) {
        // Wrap the arbitrary 0..=512B payload inside a valid PlainNasMessage (AttachComplete
        // carries an arbitrary LV-E ESM container) so unprotect_ul/unprotect_dl exercise
        // full Encrypt-then-MAC verification, decryption, and inner NAS decoding.
        let plain_msg = PlainNasMessage::Emm(EmmMessage::AttachComplete(AttachComplete {
            esm_message_container: payload.clone(),
        }));
        let plain_bytes = plain_msg.encode().expect("AttachComplete encode");

        // --- Uplink (UE -> MME) ---
        let mut ue = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, ksi);
        let mut mme = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, ksi);
        ue.ul_count = ul_count;
        mme.ul_count = ul_count;

        let ul_wire = ue
            .protect_ul(sec_hdr, &plain_bytes)
            .expect("protect_ul must succeed");
        prop_assert_eq!(ue.ul_count, ul_count.wrapping_add(1));

        let env = ProtectedNasEnvelope::decode(&ul_wire).expect("valid protected envelope");
        prop_assert_eq!(env.security_header, sec_hdr);
        prop_assert_eq!(env.seq_num, (ul_count & 0xFF) as u8);
        prop_assert_eq!(env.payload.len(), plain_bytes.len());

        let ul_unp = mme
            .unprotect_ul(&ul_wire)
            .expect("unprotect_ul must verify MAC and decrypt");
        prop_assert!(ul_unp.mac_verified);
        prop_assert_eq!(ul_unp.security_header, sec_hdr);
        prop_assert_eq!(ul_unp.count, ul_count);
        prop_assert_eq!(ul_unp.pdu, plain_msg.clone());
        prop_assert_eq!(mme.ul_count, ul_count.wrapping_add(1));

        // --- Downlink (MME -> UE) ---
        mme.dl_count = dl_count;
        ue.dl_count = dl_count;

        let dl_wire = mme
            .protect_dl(sec_hdr, &plain_bytes)
            .expect("protect_dl must succeed");
        prop_assert_eq!(mme.dl_count, dl_count.wrapping_add(1));

        let dl_unp = ue
            .unprotect_dl(&dl_wire)
            .expect("unprotect_dl must verify MAC and decrypt");
        prop_assert!(dl_unp.mac_verified);
        prop_assert_eq!(dl_unp.security_header, sec_hdr);
        prop_assert_eq!(dl_unp.count, dl_count);
        prop_assert_eq!(dl_unp.pdu, plain_msg);
        prop_assert_eq!(ue.dl_count, dl_count.wrapping_add(1));

        // Also ensure protect_ul / unprotect_ul never panic on raw unstructured 0..=512B payloads
        let mut raw_tx = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, ksi);
        let mut raw_rx = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, ksi);
        raw_tx.ul_count = ul_count;
        raw_rx.ul_count = ul_count;
        let raw_wire = raw_tx
            .protect_ul(sec_hdr, &payload)
            .expect("protect_ul raw bytes");
        prop_assert_eq!(raw_wire.len(), 6 + payload.len());
        let _ = raw_rx.unprotect_ul(&raw_wire);
    }
}
