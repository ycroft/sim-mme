//! Comprehensive verification tests for `mme-nas`:
//! 1. All 6 golden NAS vectors from `kb/vectors/nas/nas_golden.json` (decode, semantic checks,
//!    bit-for-bit re-encode, and live `mme-crypto` 128-EIA2 MAC-I & Short MAC verification).
//! 2. Full 16-suite matrix (`EEA0..3` × `EIA0..3`) Encrypt-then-MAC round-trip.
//! 3. Tampered MAC / payload rejection and `ul_count` preservation on failure.
//! 4. 8-bit NAS SN wraparound (`254 -> 255 -> 0 -> 1`) and 5-bit Service Request Short SN wraparound.
//! 5. Round-trip tests for AttachAccept (with nested ActivateDefaultEpsBearerContextRequest, PCO DNS+MTU,
//!    `RestrictDCNR=0/1`), DedicatedBearerContextRequest, TAU, AuthFailure(AUTS), Detach, Identity, ESM Info, etc.
//! 6. Truncated & malformed input panic-freedom fuzzing across all prefixes and edge cases.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use mme_common::{CipheringAlgorithm, Guti, Imsi, IntegrityAlgorithm, PlmnId, Tai};
use mme_nas::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenFile {
    vectors: Vec<GoldenVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenVector {
    name: String,
    hex: String,
    length_bytes: usize,
    integrity_verification: Option<IntegrityInfo>,
}

#[derive(Debug, Deserialize)]
struct IntegrityInfo {
    k_nas_int: String,
    dl_nas_count: Option<String>,
    ul_nas_count: Option<String>,
    mac_i: Option<String>,
    short_mac_16bit_lsb: Option<String>,
}

fn load_golden_vectors() -> GoldenFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kb/vectors/nas/nas_golden.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid nas_golden.json")
}

#[test]
fn all_six_golden_vectors_decode_roundtrip_and_verify_crypto() {
    let golden = load_golden_vectors();
    assert_eq!(golden.vectors.len(), 6, "expected exactly 6 golden NAS vectors");

    for vec in &golden.vectors {
        let wire = hex::decode(&vec.hex).expect("valid hex");
        assert_eq!(wire.len(), vec.length_bytes, "length mismatch for {}", vec.name);

        let decoded = NasPdu::decode(&wire)
            .unwrap_or_else(|e| panic!("failed to decode golden vector {}: {e}", vec.name));

        // 1. Top-level bit-for-bit round-trip check
        let reencoded = decoded
            .encode()
            .unwrap_or_else(|e| panic!("failed to encode golden vector {}: {e}", vec.name));
        assert_eq!(
            reencoded.as_ref(),
            wire.as_slice(),
            "BIT-FOR-BIT round-trip mismatch on {}",
            vec.name
        );

        // 2. Semantic + live cryptographic checks per vector
        match vec.name.as_str() {
            "AttachRequest_Plain_IMSI_DCNR" => {
                let NasPdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachRequest(req))) = decoded
                else {
                    panic!("expected Plain AttachRequest");
                };
                assert_eq!(req.attach_type, EpsAttachType::EpsAttach);
                assert_eq!(req.ksi, 7);
                assert_eq!(
                    req.mobile_identity,
                    EpsMobileIdentity::Imsi(Imsi::new("001010123456789").unwrap())
                );
                assert!(req.ue_network_capability.eea_supported(0));
                assert!(req.ue_network_capability.eea_supported(1));
                assert!(req.ue_network_capability.eea_supported(2));
                assert!(req.ue_network_capability.eea_supported(3));
                assert!(!req.ue_network_capability.eea_supported(4));
                assert!(req.ue_network_capability.eia_supported(0));
                assert!(req.ue_network_capability.eia_supported(2));
                assert!(req.ue_network_capability.epco());
                assert!(req.ue_network_capability.dcnr());

                let add_sec = req
                    .ue_additional_security_capability
                    .expect("IEI 0x6f present");
                assert_eq!(add_sec.raw, [0xf0, 0x00, 0xf0, 0x00]);
                assert!(add_sec.ea_5g_supported(0));
                assert!(add_sec.ea_5g_supported(2));
                assert!(!add_sec.ea_5g_supported(4));
                assert!(add_sec.ia_5g_supported(1));
                assert!(add_sec.ia_5g_supported(3));
                assert!(!add_sec.ia_5g_supported(5));

                let esm = req.decode_esm().expect("nested PDN Connectivity Request");
                let EsmMessage::PdnConnectivityRequest(pdn) = &esm else {
                    panic!("expected nested PdnConnectivityRequest");
                };
                assert_eq!(pdn.ebi, 0);
                assert_eq!(pdn.pti, 1);
                assert_eq!(pdn.request_type, PdnRequestType::InitialRequest);
                assert_eq!(pdn.pdn_type, PdnType::Ipv4);
                assert_eq!(pdn.esm_info_transfer_flag, Some(true));
                // Re-encode nested ESM container bit-for-bit
                assert_eq!(esm.encode().unwrap().as_ref(), req.esm_message_container.as_slice());
            }
            "AuthenticationRequest" => {
                let NasPdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationRequest {
                    ksi,
                    rand,
                    autn,
                })) = decoded
                else {
                    panic!("expected AuthenticationRequest");
                };
                assert_eq!(ksi, 0);
                assert_eq!(hex::encode(rand), "23553cbe9637a89d218ae64dae47bf35");
                assert_eq!(hex::encode(autn), "55f328b43577b9b94a9ffac354dfafb3");
            }
            "AuthenticationResponse" => {
                let NasPdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationResponse {
                    res,
                })) = decoded
                else {
                    panic!("expected AuthenticationResponse");
                };
                assert_eq!(hex::encode(&res), "a54211d5e3ba50bf");
            }
            "SecurityModeCommand_IntegrityProtected_EIA2" => {
                let NasPdu::Protected(env) = decoded else {
                    panic!("expected ProtectedNasEnvelope");
                };
                assert_eq!(
                    env.security_header,
                    SecurityHeaderType::IntegrityProtectedNewSecCtx
                );
                assert_eq!(env.seq_num, 0);

                // Decode inner plain SecurityModeCommand and re-encode bit-for-bit
                let inner = env.decode_plain_inner().expect("inner plain SMC");
                let PlainNasMessage::Emm(EmmMessage::SecurityModeCommand(ref smc)) = inner else {
                    panic!("expected SecurityModeCommand");
                };
                assert_eq!(
                    smc.selected_algorithms,
                    NasSecurityAlgorithms {
                        ciphering: CipheringAlgorithm::Eea2,
                        integrity: IntegrityAlgorithm::Eia2,
                    }
                );
                assert_eq!(smc.ksi, 0);
                assert_eq!(smc.replayed_ue_security_capabilities.raw, vec![0xf0, 0xf0]);
                assert_eq!(
                    smc.replayed_ue_additional_security_capability,
                    Some(UeAdditionalSecurityCapability::new([0xf0, 0x00, 0xf0, 0x00]))
                );
                let inner_reencoded = inner.encode().unwrap();
                assert_eq!(inner_reencoded.as_ref(), env.payload.as_slice());

                // Live 128-EIA2 MAC-I computation & bit-for-bit DL protection verification!
                let info = vec
                    .integrity_verification
                    .as_ref()
                    .expect("integrity metadata");
                let knas_int: [u8; 16] = hex::decode(&info.k_nas_int)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let dl_count = u32::from_str_radix(info.dl_nas_count.as_deref().unwrap(), 16).unwrap();
                assert_eq!(hex::encode(env.mac), info.mac_i.as_deref().unwrap());

                let mut mme_sec = NasSecurityState::new(
                    [0u8; 16],
                    knas_int,
                    CipheringAlgorithm::Eea2,
                    IntegrityAlgorithm::Eia2,
                    0,
                );
                mme_sec.dl_count = dl_count;
                let protected_wire = mme_sec
                    .protect_dl(
                        SecurityHeaderType::IntegrityProtectedNewSecCtx,
                        &inner_reencoded,
                    )
                    .expect("protect_dl SMC");
                assert_eq!(
                    protected_wire.as_ref(),
                    wire.as_slice(),
                    "Live 128-EIA2 protected SMC must match golden wire bytes bit-for-bit!"
                );
                assert_eq!(mme_sec.dl_count, dl_count + 1);

                // Also verify UE-side unprotect_dl accepts the golden vector!
                let mut ue_sec = NasSecurityState::new(
                    [0u8; 16],
                    knas_int,
                    CipheringAlgorithm::Eea2,
                    IntegrityAlgorithm::Eia2,
                    0,
                );
                ue_sec.dl_count = dl_count;
                let unp = ue_sec.unprotect_dl(&wire).expect("unprotect_dl SMC");
                assert!(unp.mac_verified);
                assert_eq!(unp.count, dl_count);
                assert_eq!(unp.pdu, inner);
            }
            "DetachRequest_MO_SwitchOff" => {
                let NasPdu::Plain(PlainNasMessage::Emm(EmmMessage::DetachRequestMo(det))) = decoded
                else {
                    panic!("expected DetachRequestMo");
                };
                assert_eq!(det.ksi, 0);
                assert!(det.detach_type.switch_off);
                assert_eq!(det.detach_type.type_of_detach, DetachType::MO_EPS_DETACH);
                assert_eq!(
                    det.mobile_identity,
                    EpsMobileIdentity::Imsi(Imsi::new("001010123456789").unwrap())
                );
            }
            "ServiceRequest_EIA2_ShortMAC" => {
                let NasPdu::ServiceRequest(sr) = decoded else {
                    panic!("expected ServiceRequest");
                };
                assert_eq!(sr.ksi, 0);
                assert_eq!(sr.seq_num_short, 3);
                assert_eq!(sr.short_mac, [0xf5, 0x1c]);

                // Live 128-EIA2 Short MAC verification via NasSecurityState::unprotect_ul!
                let info = vec
                    .integrity_verification
                    .as_ref()
                    .expect("integrity metadata");
                let knas_int: [u8; 16] = hex::decode(&info.k_nas_int)
                    .unwrap()
                    .try_into()
                    .unwrap();
                let ul_count = u32::from_str_radix(info.ul_nas_count.as_deref().unwrap(), 16).unwrap();
                assert_eq!(
                    hex::encode(sr.short_mac),
                    info.short_mac_16bit_lsb.as_deref().unwrap()
                );

                // MME receives ServiceRequest starting from ul_count = 0 (estimated count = 3)
                let mut mme_sec = NasSecurityState::new(
                    [0u8; 16],
                    knas_int,
                    CipheringAlgorithm::Eea2,
                    IntegrityAlgorithm::Eia2,
                    0,
                );
                let unp = mme_sec
                    .unprotect_ul(&wire)
                    .expect("live 128-EIA2 Short MAC verification must pass");
                assert_eq!(unp.security_header, SecurityHeaderType::ServiceRequest);
                assert_eq!(unp.count, ul_count);
                assert!(unp.mac_verified);
                assert_eq!(mme_sec.ul_count, ul_count + 1);
                assert_eq!(
                    unp.pdu,
                    PlainNasMessage::Emm(EmmMessage::ServiceRequest {
                        ksi: 0,
                        seq_num_short: 3,
                        short_mac: [0xf5, 0x1c],
                    })
                );

                // UE side building ServiceRequest at ul_count = 3 must reproduce golden bytes bit-for-bit!
                let mut ue_sec = NasSecurityState::new(
                    [0u8; 16],
                    knas_int,
                    CipheringAlgorithm::Eea2,
                    IntegrityAlgorithm::Eia2,
                    0,
                );
                ue_sec.ul_count = ul_count;
                let built = ue_sec.build_service_request().unwrap();
                assert_eq!(built.encode().unwrap().as_ref(), wire.as_slice());
            }
            other => panic!("unexpected golden vector {other}"),
        }
    }
}

#[test]
fn encrypt_then_mac_all_16_ciphering_and_integrity_suites() {
    let ciphers = [
        CipheringAlgorithm::Eea0,
        CipheringAlgorithm::Eea1,
        CipheringAlgorithm::Eea2,
        CipheringAlgorithm::Eea3,
    ];
    let integrities = [
        IntegrityAlgorithm::Eia0,
        IntegrityAlgorithm::Eia1,
        IntegrityAlgorithm::Eia2,
        IntegrityAlgorithm::Eia3,
    ];

    let knas_enc = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01,
    ];
    let knas_int = [
        0x3d, 0x6d, 0xa7, 0xd0, 0x7a, 0x29, 0xc8, 0xa3, 0x65, 0x27, 0xb3, 0x6e, 0xed, 0xa8, 0x23,
        0x64,
    ];

    let plain_ul = PlainNasMessage::Emm(EmmMessage::SecurityModeComplete(SecurityModeComplete {
        imeisv: Some(EpsMobileIdentity::Imeisv("3517560515239901".to_string())),
        replayed_nas_message_container: None,
    }));
    let plain_ul_bytes = plain_ul.encode().unwrap();

    let plain_dl = PlainNasMessage::Emm(EmmMessage::IdentityRequest(IdentityRequest {
        identity_type: IdentityType::Imsi,
    }));
    let plain_dl_bytes = plain_dl.encode().unwrap();

    for &cipher in &ciphers {
        for &integrity in &integrities {
            let mut mme = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, 2);
            let mut ue = NasSecurityState::new(knas_enc, knas_int, cipher, integrity, 2);

            // UL Encrypt-then-MAC (SecHdr = 4 then SecHdr = 2)
            for hdr in [
                SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                SecurityHeaderType::IntegrityProtected,
            ] {
                let wire = ue.protect_ul(hdr, &plain_ul_bytes).unwrap();
                let env = ProtectedNasEnvelope::decode(&wire).unwrap();
                if hdr.is_ciphered() && cipher != CipheringAlgorithm::Eea0 {
                    assert_ne!(
                        env.payload,
                        plain_ul_bytes.as_ref(),
                        "payload must be encrypted for {cipher}"
                    );
                }
                let unp = mme.unprotect_ul(&wire).unwrap();
                assert!(unp.mac_verified);
                assert_eq!(unp.security_header, hdr);
                assert_eq!(unp.pdu, plain_ul);
            }

            // DL Encrypt-then-MAC (SecHdr = 3 then SecHdr = 2)
            for hdr in [
                SecurityHeaderType::IntegrityProtectedNewSecCtx,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
            ] {
                let wire = mme.protect_dl(hdr, &plain_dl_bytes).unwrap();
                let unp = ue.unprotect_dl(&wire).unwrap();
                assert!(unp.mac_verified);
                assert_eq!(unp.security_header, hdr);
                assert_eq!(unp.pdu, plain_dl);
            }

            // Service Request Short MAC across all 4 EIA algorithms
            let sr = ue.build_service_request().unwrap();
            let sr_wire = sr.encode().unwrap();
            let unp_sr = mme.unprotect_ul(&sr_wire).unwrap();
            assert_eq!(unp_sr.security_header, SecurityHeaderType::ServiceRequest);
            assert!(unp_sr.mac_verified);
            assert_eq!(mme.ul_count, ue.ul_count);
        }
    }
}

#[test]
fn tampered_mac_and_payload_rejected_without_advancing_ul_count() {
    let knas_enc = [0x42u8; 16];
    let knas_int = [0x24u8; 16];

    for integrity in [
        IntegrityAlgorithm::Eia1,
        IntegrityAlgorithm::Eia2,
        IntegrityAlgorithm::Eia3,
    ] {
        let mut ue = NasSecurityState::new(
            knas_enc,
            knas_int,
            CipheringAlgorithm::Eea2,
            integrity,
            1,
        );
        let mut mme = NasSecurityState::new(
            knas_enc,
            knas_int,
            CipheringAlgorithm::Eea2,
            integrity,
            1,
        );

        let plain = PlainNasMessage::Emm(EmmMessage::DetachAccept)
            .encode()
            .unwrap();
        let valid_wire = ue
            .protect_ul(SecurityHeaderType::IntegrityProtectedAndCiphered, &plain)
            .unwrap();

        // Tamper MAC byte
        let mut bad_mac = valid_wire.to_vec();
        bad_mac[2] ^= 0x01;
        let err = mme.unprotect_ul(&bad_mac).unwrap_err();
        assert!(matches!(err, NasError::MacVerificationFailed { .. }));
        assert_eq!(mme.ul_count, 0, "ul_count must NOT advance on MAC failure");

        // Tamper ciphered payload byte (proves Encrypt-then-MAC catches ciphertext tampering before decrypt)
        let mut bad_ct = valid_wire.to_vec();
        let last = bad_ct.len() - 1;
        bad_ct[last] ^= 0x80;
        let err2 = mme.unprotect_ul(&bad_ct).unwrap_err();
        assert!(matches!(err2, NasError::MacVerificationFailed { .. }));
        assert_eq!(mme.ul_count, 0);

        // Now valid message still succeeds cleanly!
        let ok = mme.unprotect_ul(&valid_wire).unwrap();
        assert_eq!(ok.count, 0);
        assert_eq!(mme.ul_count, 1);

        // Tamper Service Request Short MAC
        let sr_wire = ue.build_service_request().unwrap().encode().unwrap();
        let mut bad_sr = sr_wire.to_vec();
        bad_sr[3] ^= 0xFF;
        let err3 = mme.unprotect_ul(&bad_sr).unwrap_err();
        assert!(matches!(err3, NasError::ShortMacVerificationFailed { .. }));
        assert_eq!(mme.ul_count, 1);
    }
}

#[test]
fn nas_sn_wraparound_254_255_0_1_and_short_sn_wraparound() {
    let knas_enc = [0xABu8; 16];
    let knas_int = [0xCDu8; 16];
    let mut ue = NasSecurityState::new(
        knas_enc,
        knas_int,
        CipheringAlgorithm::Eea3,
        IntegrityAlgorithm::Eia3,
        3,
    );
    let mut mme = NasSecurityState::new(
        knas_enc,
        knas_int,
        CipheringAlgorithm::Eea3,
        IntegrityAlgorithm::Eia3,
        3,
    );

    ue.ul_count = 254;
    mme.ul_count = 254;

    let msg = PlainNasMessage::Emm(EmmMessage::TrackingAreaUpdateComplete);
    let plain = msg.encode().unwrap();

    // Sequential wraparound: 254 -> 255 -> 256 (SN=0) -> 257 (SN=1)
    for expected_count in [254u32, 255, 256, 257] {
        let wire = ue
            .protect_ul(SecurityHeaderType::IntegrityProtectedAndCiphered, &plain)
            .unwrap();
        let env = ProtectedNasEnvelope::decode(&wire).unwrap();
        assert_eq!(env.seq_num, (expected_count & 0xFF) as u8);
        let unp = mme.unprotect_ul(&wire).unwrap();
        assert_eq!(unp.count, expected_count);
        assert_eq!(unp.pdu, msg);
    }
    assert_eq!(mme.ul_count, 258);

    // Dropped packets across 8-bit wraparound: MME expects 510 (SN=254), UE transmits 513 (SN=1)
    mme.ul_count = 510;
    ue.ul_count = 513;
    let wire = ue
        .protect_ul(SecurityHeaderType::IntegrityProtectedAndCiphered, &plain)
        .unwrap();
    let unp = mme.unprotect_ul(&wire).unwrap();
    assert_eq!(unp.count, 513);
    assert_eq!(mme.ul_count, 514);

    // 5-bit Service Request Short SN wraparound: 30 -> 31 -> 32 (short_sn=0) -> 33 (short_sn=1)
    mme.ul_count = 30;
    ue.ul_count = 30;
    for expected_count in [30u32, 31, 32, 33] {
        let sr = ue.build_service_request().unwrap();
        assert_eq!(sr.seq_num_short, (expected_count & 0x1F) as u8);
        let wire = sr.encode().unwrap();
        let unp = mme.unprotect_ul(&wire).unwrap();
        assert_eq!(unp.count, expected_count);
        assert!(unp.mac_verified);
    }
    assert_eq!(mme.ul_count, 34);
}

#[test]
fn attach_accept_with_default_bearer_pco_dns_mtu_and_restrict_dcnr() {
    let plmn = PlmnId::parse("001", "01").unwrap();
    let guti = Guti {
        plmn,
        mmegi: 0x8000,
        mmec: 0x01,
        m_tmsi: 0xC000_0042,
    };

    let mut pco = ProtocolConfigurationOptions::new();
    pco.add_dns_ipv4(Ipv4Addr::new(8, 8, 8, 8))
        .add_dns_ipv4(Ipv4Addr::new(1, 1, 1, 1))
        .add_ipv4_mtu(1400)
        .add_dns_ipv6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

    let act_def = EsmMessage::ActivateDefaultEpsBearerContextRequest(
        ActivateDefaultEpsBearerContextRequest {
            ebi: 5,
            pti: 1,
            eps_qos: EpsQualityOfService::non_gbr(9),
            apn: "internet.mnc001.mcc001.gprs".to_string(),
            pdn_address: PdnAddress::Ipv4(Ipv4Addr::new(10, 45, 0, 2)),
            transaction_identifier: None,
            negotiated_qos: None,
            negotiated_llc_sapi: None,
            radio_priority: None,
            packet_flow_id: None,
            apn_ambr: Some(ApnAmbr {
                dl: 0xfe,
                ul: 0xfe,
                dl_ext: Some(0xfa),
                ul_ext: Some(0xfa),
                dl_ext2: None,
                ul_ext2: None,
            }),
            esm_cause: None,
            pco: Some(pco.clone()),
            epco: None,
        },
    );
    let esm_bytes = act_def.encode().unwrap().to_vec();

    // Test both RestrictDCNR = false (EN-DC allowed) and RestrictDCNR = true (EN-DC restricted)
    for restrict_dcnr in [false, true] {
        let attach_accept = EmmMessage::AttachAccept(AttachAccept {
            attach_result: EpsAttachResult::EpsOnly,
            t3412: GprsTimer::from_decihours(9),
            tai_list: TaiList::single(Tai::new(plmn, 1)),
            esm_message_container: esm_bytes.clone(),
            guti: Some(EpsMobileIdentity::Guti(guti)),
            location_area_id: None,
            ms_identity: None,
            emm_cause: None,
            t3402: Some(GprsTimer::from_minutes(12)),
            t3423: None,
            equivalent_plmns: Some(vec![PlmnId::parse("310", "410").unwrap()]),
            emergency_number_list: None,
            eps_network_feature_support: Some(EpsNetworkFeatureSupport::rel15(restrict_dcnr)),
            additional_update_result: None,
            t3412_extended: None,
        });

        let wire = attach_accept.encode().unwrap();
        let decoded = NasPdu::decode(&wire).unwrap();
        let NasPdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachAccept(acc))) = decoded else {
            panic!("expected AttachAccept");
        };
        assert_eq!(acc.attach_result, EpsAttachResult::EpsOnly);
        assert_eq!(acc.guti, Some(EpsMobileIdentity::Guti(guti)));
        let nfs = acc.eps_network_feature_support.unwrap();
        assert_eq!(nfs.restrict_dcnr, restrict_dcnr);
        assert!(nfs.has_octet2);
        assert_eq!(
            nfs.to_bytes(),
            vec![0x00, if restrict_dcnr { 0x20 } else { 0x00 }]
        );

        let decoded_esm = acc.decode_esm().unwrap();
        assert_eq!(decoded_esm, act_def);
        if let EsmMessage::ActivateDefaultEpsBearerContextRequest(ref b) = decoded_esm {
            let p = b.pco.as_ref().unwrap();
            assert_eq!(
                p.dns_ipv4_servers(),
                vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(1, 1, 1, 1)]
            );
            assert_eq!(p.ipv4_mtu(), Some(1400));
            assert_eq!(
                p.dns_ipv6_servers(),
                vec![Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)]
            );
        }
        assert_eq!(EmmMessage::AttachAccept(acc).encode().unwrap(), wire);
    }
}

#[test]
fn dedicated_bearer_tau_auth_failure_and_remaining_messages_roundtrip() {
    let plmn = PlmnId::parse("001", "01").unwrap();
    let guti = Guti {
        plmn,
        mmegi: 0x0001,
        mmec: 0x02,
        m_tmsi: 0x1234_5678,
    };

    // Dedicated Bearer Context Request (QCI 1 GBR + TFT)
    let ded_req = EsmMessage::ActivateDedicatedEpsBearerContextRequest(
        ActivateDedicatedEpsBearerContextRequest {
            ebi: 6,
            pti: 0,
            linked_ebi: 5,
            eps_qos: EpsQualityOfService {
                qci: 1,
                bitrates: Some(EpsQosBitrates {
                    max_ul: 0x40,
                    max_dl: 0x40,
                    guaranteed_ul: 0x20,
                    guaranteed_dl: 0x20,
                }),
                bitrates_ext: None,
                bitrates_ext2: None,
            },
            tft: TrafficFlowTemplate::new(vec![0x21, 0x01, 0x01, 0x03, 0x30, 0x00, 0x11]).unwrap(),
            transaction_identifier: None,
            negotiated_qos: None,
            negotiated_llc_sapi: None,
            radio_priority: None,
            packet_flow_id: None,
            pco: None,
            epco: None,
        },
    );
    let ded_wire = ded_req.encode().unwrap();
    let NasPdu::Plain(PlainNasMessage::Esm(ded_dec)) = NasPdu::decode(&ded_wire).unwrap() else {
        panic!("expected standalone ESM message with EBI=6");
    };
    assert_eq!(ded_dec, ded_req);
    assert_eq!(ded_dec.encode().unwrap(), ded_wire);

    // TAU Request & TAU Accept with Type 01 consecutive TAI list
    let mut cap = UeNetworkCapability::from_algorithms(0xf0, 0xf0);
    cap.set_epco(true);
    cap.set_dcnr(true);
    let tau_req = EmmMessage::TrackingAreaUpdateRequest(TrackingAreaUpdateRequest {
        eps_update_type: EpsUpdateType {
            active_flag: true,
            update_type: EpsUpdateTypeValue::TaUpdating,
        },
        ksi: 2,
        old_guti: EpsMobileIdentity::Guti(guti),
        non_current_native_ksi: None,
        gprs_ciphering_key_seq_num: None,
        old_p_tmsi_signature: None,
        additional_guti: None,
        nonce_ue: None,
        ue_network_capability: Some(cap),
        last_visited_registered_tai: Some(Tai::new(plmn, 7)),
        drx_parameter: Some([0x06, 0x00]),
        ue_radio_capability_info_update_needed: Some(true),
        eps_bearer_context_status: Some(0x0020),
        ms_network_capability: None,
        old_lai: None,
        tmsi_status: None,
        additional_update_type: None,
        voice_domain_preference: None,
        old_guti_type: Some(0),
        device_properties: None,
        ms_network_feature_support: None,
        ue_additional_security_capability: Some(UeAdditionalSecurityCapability::new([
            0xf0, 0x00, 0xf0, 0x00,
        ])),
    });
    let tau_req_wire = tau_req.encode().unwrap();
    assert_eq!(EmmMessage::decode(&tau_req_wire).unwrap(), tau_req);

    let tau_acc = EmmMessage::TrackingAreaUpdateAccept(TrackingAreaUpdateAccept {
        eps_update_result: EpsUpdateResult::TaUpdated,
        t3412: Some(GprsTimer::from_decihours(9)),
        guti: Some(EpsMobileIdentity::Guti(guti)),
        tai_list: Some(TaiList::consecutive(plmn, 1, 4)),
        eps_bearer_context_status: Some(0x0020),
        location_area_id: None,
        ms_identity: None,
        emm_cause: None,
        t3402: None,
        t3423: None,
        equivalent_plmns: None,
        emergency_number_list: None,
        eps_network_feature_support: Some(EpsNetworkFeatureSupport::rel15(false)),
        additional_update_result: None,
        t3412_extended: None,
    });
    let tau_acc_wire = tau_acc.encode().unwrap();
    let tau_acc_dec = EmmMessage::decode(&tau_acc_wire).unwrap();
    assert_eq!(tau_acc_dec, tau_acc);
    if let EmmMessage::TrackingAreaUpdateAccept(ref a) = tau_acc_dec {
        let expanded = a.tai_list.as_ref().unwrap().expand();
        assert_eq!(expanded.len(), 4);
        assert_eq!(expanded[0].tac, 1);
        assert_eq!(expanded[3].tac, 4);
    }

    // Authentication Failure with AUTS (Synch failure #21)
    let auth_fail = EmmMessage::AuthenticationFailure {
        cause: EmmCause::SYNCH_FAILURE,
        auts: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
    };
    let af_wire = auth_fail.encode().unwrap();
    assert_eq!(EmmMessage::decode(&af_wire).unwrap(), auth_fail);

    // Remaining EMM & ESM messages
    let emm_samples = vec![
        EmmMessage::AttachComplete(AttachComplete {
            esm_message_container: EsmMessage::ActivateDefaultEpsBearerContextAccept(
                ActivateDefaultEpsBearerContextAccept {
                    ebi: 5,
                    pti: 0,
                    pco: None,
                    epco: None,
                },
            )
            .encode()
            .unwrap()
            .to_vec(),
        }),
        EmmMessage::AttachReject(AttachReject {
            emm_cause: EmmCause::PLMN_NOT_ALLOWED,
            esm_message_container: None,
            t3346: Some(GprsTimer::from_minutes(5)),
            t3402: None,
        }),
        EmmMessage::DetachRequestMt(DetachRequestMt {
            detach_type: DetachType {
                switch_off: false,
                type_of_detach: DetachType::MT_REATTACH_REQUIRED,
            },
            emm_cause: Some(EmmCause::IMPLICITLY_DETACHED),
        }),
        EmmMessage::DetachRequestMt(DetachRequestMt {
            detach_type: DetachType {
                switch_off: false,
                type_of_detach: DetachType::MT_REATTACH_NOT_REQUIRED,
            },
            emm_cause: None,
        }),
        EmmMessage::DetachAccept,
        EmmMessage::TrackingAreaUpdateComplete,
        EmmMessage::TrackingAreaUpdateReject(TrackingAreaUpdateReject {
            emm_cause: EmmCause::TRACKING_AREA_NOT_ALLOWED,
            t3346: None,
        }),
        EmmMessage::ServiceReject(ServiceReject {
            emm_cause: EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED,
            t3442: None,
            t3346: None,
        }),
        EmmMessage::AuthenticationReject,
        EmmMessage::SecurityModeReject(SecurityModeReject {
            emm_cause: EmmCause::UE_SECURITY_CAPABILITIES_MISMATCH,
        }),
        EmmMessage::IdentityRequest(IdentityRequest {
            identity_type: IdentityType::Imei,
        }),
        EmmMessage::IdentityResponse(IdentityResponse {
            mobile_identity: EpsMobileIdentity::Imei("351756051523999".to_string()),
        }),
        EmmMessage::EmmStatus(EmmStatus {
            emm_cause: EmmCause::PROTOCOL_ERROR_UNSPECIFIED,
        }),
    ];
    for m in emm_samples {
        let w = m.encode().unwrap();
        assert_eq!(EmmMessage::decode(&w).unwrap(), m);
    }

    let esm_samples = vec![
        EsmMessage::PdnConnectivityReject(PdnConnectivityReject {
            ebi: 0,
            pti: 1,
            esm_cause: EsmCause::MISSING_OR_UNKNOWN_APN,
            pco: None,
            back_off_timer: None,
            epco: None,
        }),
        EsmMessage::ActivateDefaultEpsBearerContextReject(ActivateDefaultEpsBearerContextReject {
            ebi: 5,
            pti: 1,
            esm_cause: EsmCause::EPS_QOS_NOT_ACCEPTED,
            pco: None,
            epco: None,
        }),
        EsmMessage::ActivateDedicatedEpsBearerContextAccept(
            ActivateDedicatedEpsBearerContextAccept {
                ebi: 6,
                pti: 0,
                pco: None,
                epco: None,
            },
        ),
        EsmMessage::ActivateDedicatedEpsBearerContextReject(
            ActivateDedicatedEpsBearerContextReject {
                ebi: 6,
                pti: 0,
                esm_cause: EsmCause::INSUFFICIENT_RESOURCES,
                pco: None,
                epco: None,
            },
        ),
        EsmMessage::EsmInformationRequest(EsmInformationRequest { ebi: 0, pti: 1 }),
        EsmMessage::EsmInformationResponse(EsmInformationResponse {
            ebi: 0,
            pti: 1,
            apn: Some("internet".to_string()),
            pco: Some(ProtocolConfigurationOptions::new()),
            epco: None,
        }),
        EsmMessage::DeactivateEpsBearerContextRequest(DeactivateEpsBearerContextRequest {
            ebi: 6,
            pti: 0,
            esm_cause: EsmCause::REGULAR_DEACTIVATION,
            pco: None,
            back_off_timer: None,
            epco: None,
        }),
        EsmMessage::DeactivateEpsBearerContextAccept(DeactivateEpsBearerContextAccept {
            ebi: 6,
            pti: 0,
            pco: None,
            epco: None,
        }),
    ];
    for m in esm_samples {
        let w = m.encode().unwrap();
        assert_eq!(EsmMessage::decode(&w).unwrap(), m);
    }
}

#[test]
fn truncated_and_malformed_inputs_never_panic() {
    let golden = load_golden_vectors();

    // Every strict prefix of every golden vector must return Err (or clean decode for optional-IE truncation) without panicking!
    for vec in &golden.vectors {
        let wire = hex::decode(&vec.hex).unwrap();
        for prefix_len in 0..wire.len() {
            let _ = NasPdu::decode(&wire[..prefix_len]);
        }
    }

    // Targeted malformed / adversarial inputs
    let malformed_cases: &[&[u8]] = &[
        &[],
        &[0x00],                     // invalid PD 0
        &[0x07],                     // truncated EMM
        &[0x02],                     // truncated ESM
        &[0x57, 0x00, 0x00, 0x00],   // invalid SecHdr 5
        &[0x07, 0xff],               // unknown EMM msg type
        &[0x02, 0x01, 0xff],         // unknown ESM msg type
        &[0xc7, 0x03],               // truncated Service Request
        &[0x27, 0x01, 0x02, 0x03],   // truncated protected envelope (< 6 bytes)
        &[0x07, 0x41, 0x71, 0xff, 0x01], // Attach Request LV length exceeds slice
        &[0x07, 0x41, 0x71, 0x00],   // empty EPS mobile identity
        &[0x07, 0x52, 0x00, 0x01],   // truncated Auth Req RAND
        &[0x07, 0x53, 0x02, 0xaa, 0xbb], // RES too short (len 2 < 4)
        &[0x07, 0x5c, 0x15, 0x30, 0x0e, 0x01], // truncated AUTS
        &[0x52, 0x01, 0xc1, 0x01, 0x09, 0x03, 0x02, b'a', b'b', 0x05, 0x01, 10, 0], // truncated PDN addr
        &[0x02, 0x01, 0xd0, 0x11, 0x7b, 0xff, 0xff], // huge TLV-E length in ePCO
        &[0x07, 0x42, 0x01, 0x54, 0x06, 0x60, 0x00, 0xf1, 0x10, 0x00, 0x01], // reserved TAI list type 0b11
    ];

    let mut sec = NasSecurityState::new(
        [0x11; 16],
        [0x22; 16],
        CipheringAlgorithm::Eea2,
        IntegrityAlgorithm::Eia2,
        0,
    );
    for &case in malformed_cases {
        assert!(
            NasPdu::decode(case).is_err(),
            "malformed input {:02x?} should return Err",
            case
        );
        let _ = sec.unprotect_ul(case);
    }

    // Verify unknown optional IEs (commercial UE interoperability) are safely skipped without panic
    let mut attach_with_unknown_ies = hex::decode(&golden.vectors[0].hex).unwrap();
    // Append unknown TV-half (0xA1), unknown TLV (0x60, len=2, 0xde, 0xad), unknown TLV-E (0x7e, len=2, 0xbe, 0xef)
    attach_with_unknown_ies.extend_from_slice(&[0xa1, 0x60, 0x02, 0xde, 0xad, 0x7e, 0x00, 0x02, 0xbe, 0xef]);
    assert!(NasPdu::decode(&attach_with_unknown_ies).is_ok());
}
