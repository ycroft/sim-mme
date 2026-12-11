//! `mme-sim-enb` — Virtual eNodeB, 5G SgNB GTP-U peer, and USIM UE simulator for closed-loop CI
//! and stress testing of `mme-simulator`.
//!
//! Modules:
//! - [`error`]: Panic-free typed error hierarchy ([`SimEnbError`]).
//! - [`ue`]: Virtual USIM (Milenage TS 35.206 & Test USIM XOR TS 34.108, `AUTS` resync) and
//!   3GPP TS 24.301 NAS security state machine ([`SimUeConfig`], [`SimUe`], [`AuthOutcome`]).
//! - [`gtpu_peer`]: Real localhost UDP GTPv1-U MeNB/SgNB user-plane peer with End Marker
//!   counting, GTP-U Echo responder, and inner IPv4+UDP (`"MMET"`) / IPv4+ICMP echo loopback
//!   ([`SimGtpuPeer`], [`GtpuPeerStats`]).
//! - [`enb`]: Async S1AP/S1-U virtual eNodeB client driving `SctpAssociation` + `SimGtpuPeer`
//!   across S1 Setup, Attach (with transparent `AUTS` retry), EN-DC Option 3x, UE Context
//!   Release, Service Request, X2 Handover Path Switch, and MO Detach ([`SimEnbConfig`],
//!   [`AttachSummary`], [`SimEnbClient`]).

pub mod enb;
pub mod error;
pub mod gtpu_peer;
pub mod ue;

pub use enb::{AttachSummary, SimEnbClient, SimEnbConfig};
pub use error::SimEnbError;
pub use gtpu_peer::{GtpuPeerStats, SimGtpuPeer};
pub use ue::{
    AuthOutcome, SimBearer, SimUe, SimUeConfig, ALL_EEA_MASK, ALL_EIA_MASK, DEFAULT_IMEISV,
    DEFAULT_NR_SEC_CAP,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for diagnostics.
pub fn health_status() -> &'static str {
    "mme-sim-enb: virtual eNB/SgNB/USIM simulator ready (M1)"
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    use mme_common::{
        AuthAlgorithm, CipheringAlgorithm, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm,
        PlmnId, Qci, SubscriberRecord, Teid,
    };
    use mme_crypto::{
        compute_opc, derive_kasme, derive_kenb, derive_knas_enc, derive_knas_int, derive_nh,
        milenage_f1_f5, milenage_f1_star, milenage_f5_star, sqn_from_bytes, sqn_to_bytes,
        xor_auth,
    };
    use mme_gtpu::{
        build_ipv4_icmp_echo_request, build_ipv4_udp_packet, parse_ipv4_icmp_echo,
        parse_ipv4_udp_packet, GtpuMessageType, GtpuPacket, MmetProbeHeader, ICMP_TYPE_ECHO_REPLY,
    };
    use mme_nas::{
        ActivateDefaultEpsBearerContextRequest, ApnAmbr, AttachAccept, EmmCause, EmmMessage,
        EpsAttachResult, EpsMobileIdentity, EpsNetworkFeatureSupport, EpsQualityOfService,
        EsmMessage, GprsTimer, IdentityType, NasPdu as NasWirePdu, NasSecurityAlgorithms,
        NasSecurityState, PdnAddress, PlainNasMessage, ProtocolConfigurationOptions,
        SecurityHeaderType, SecurityModeCommand, TaiList, UeSecurityCapability,
    };
    use mme_s1ap::{
        Cause, CauseMisc, CauseNas, CauseRadioNetwork, DownlinkNasTransport,
        ERabLevelQosParameters, ERabModificationConfirm, ERabModificationIndication,
        ERabModifyItemBearerModConf, ERabToBeSetupItemCtxtSuReq, ERabToBeSwitchedUlItem, GtpTeid,
        InitialContextSetupRequest, InitialContextSetupResponse, InitialUeMessage,
        NasPdu as S1apNasPdu, PathSwitchRequest, PathSwitchRequestAcknowledge, PduChoice,
        ProcedureCode, S1SetupFailure, S1SetupRequest, S1SetupResponse, S1apPdu, SecurityContext,
        SecurityKey, ServedGummeiItem, TransportLayerAddress, UeContextReleaseCommand,
        UeContextReleaseComplete, UeContextReleaseRequest, UeS1apIdPair, UeS1apIds,
        UplinkNasTransport,
    };
    use mme_transport::{
        MemoryHub, SctpAssociation, SctpListener, SctpMessage, UserspaceSctpClient,
        UserspaceSctpConfig, UserspaceSctpListener,
    };
    use tokio::net::UdpSocket;

    use super::*;

    const TEST_K: [u8; 16] = [
        0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6,
        0xbc,
    ];
    const TEST_OP: [u8; 16] = [
        0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3,
        0x18,
    ];
    const TEST_AMF: [u8; 2] = [0x80, 0x00];
    const TEST_RAND: [u8; 16] = [
        0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf,
        0x35,
    ];

    fn make_milenage_ue(sqn: u64) -> SimUe {
        let opc = compute_opc(&TEST_K, &TEST_OP);
        let cfg = SimUeConfig {
            imsi: Imsi::new("001010000000001").expect("valid imsi"),
            auth_algo: AuthAlgorithm::Milenage,
            k: TEST_K,
            opc: Some(opc),
            amf: TEST_AMF,
            sqn,
            dcnr_capable: true,
            supported_eea: ALL_EEA_MASK,
            supported_eia: ALL_EIA_MASK,
            apn: "internet".to_string(),
            nr_security_cap: Some(DEFAULT_NR_SEC_CAP),
            imeisv: Some(DEFAULT_IMEISV.to_string()),
        };
        SimUe::new(cfg, EnbUeS1apId::new(42).expect("enb ue id"), Teid(0x1000_0001))
    }

    fn make_xor_ue(sqn: u64) -> SimUe {
        let cfg = SimUeConfig {
            imsi: Imsi::new("001010000000002").expect("valid imsi"),
            auth_algo: AuthAlgorithm::Xor,
            k: TEST_K,
            opc: None,
            amf: TEST_AMF,
            sqn,
            dcnr_capable: false,
            supported_eea: ALL_EEA_MASK,
            supported_eia: ALL_EIA_MASK,
            apn: "ims".to_string(),
            nr_security_cap: None,
            imeisv: None,
        };
        SimUe::new(cfg, EnbUeS1apId::new(43).expect("enb ue id"), Teid(0x1000_0002))
    }

    fn build_milenage_autn_and_av(
        k: &[u8; 16],
        opc: &[u8; 16],
        rand: &[u8; 16],
        sqn: u64,
        amf: &[u8; 2],
        sn_id: &[u8; 3],
    ) -> ([u8; 16], [u8; 8], [u8; 32]) {
        let sqn_bytes = sqn_to_bytes(sqn).expect("sqn");
        let mil = milenage_f1_f5(k, opc, rand, &sqn_bytes, amf);
        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn_bytes[i] ^ mil.ak[i];
        }
        let mut autn = [0u8; 16];
        autn[0..6].copy_from_slice(&sqn_xor_ak);
        autn[6..8].copy_from_slice(amf);
        autn[8..16].copy_from_slice(&mil.mac_a);
        let kasme = derive_kasme(&mil.ck, &mil.ik, sn_id, &sqn_xor_ak);
        (autn, mil.res, kasme)
    }

    fn build_xor_autn_and_av(
        k: &[u8; 16],
        rand: &[u8; 16],
        sqn: u64,
        amf: &[u8; 2],
        sn_id: &[u8; 3],
    ) -> ([u8; 16], [u8; 16], [u8; 32]) {
        let sqn_bytes = sqn_to_bytes(sqn).expect("sqn");
        let out = xor_auth(k, rand, &sqn_bytes, amf);
        let mut sqn_xor_ak = [0u8; 6];
        for i in 0..6 {
            sqn_xor_ak[i] = sqn_bytes[i] ^ out.ak[i];
        }
        let mut autn = [0u8; 16];
        autn[0..6].copy_from_slice(&sqn_xor_ak);
        autn[6..8].copy_from_slice(amf);
        autn[8..16].copy_from_slice(&out.mac_a);
        let kasme = derive_kasme(&out.ck, &out.ik, sn_id, &sqn_xor_ak);
        (autn, out.res, kasme)
    }

    #[test]
    fn health_marker_is_non_empty() {
        assert_eq!(CRATE_NAME, "mme-sim-enb");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
    }

    #[test]
    fn ue_config_from_subscriber_derives_opc_from_op() {
        let sub = SubscriberRecord {
            imsi: Imsi::new("001010000000099").expect("imsi"),
            auth_algo: AuthAlgorithm::Milenage,
            k: TEST_K,
            opc: None,
            op: Some(TEST_OP),
            amf: TEST_AMF,
            sqn: 64,
            apn: "internet".to_string(),
            default_qci: Qci::DEFAULT_INTERNET,
            ue_ambr_dl: 1_000_000_000,
            ue_ambr_ul: 500_000_000,
            allow_endc: true,
        };
        let cfg = SimUeConfig::from_subscriber(&sub);
        assert_eq!(cfg.opc, Some(compute_opc(&TEST_K, &TEST_OP)));
        assert!(cfg.dcnr_capable);
        assert_eq!(cfg.nr_security_cap, Some(DEFAULT_NR_SEC_CAP));
    }

    #[test]
    fn ue_milenage_auth_success_mac_failure_and_auts_resync() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let opc = compute_opc(&TEST_K, &TEST_OP);

        // Missing OPc error check
        let mut no_opc_ue = make_milenage_ue(0);
        no_opc_ue.config.opc = None;
        let (autn0, _, _) =
            build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, 32, &TEST_AMF, &sn_id);
        assert!(matches!(
            no_opc_ue.handle_auth_request(TEST_RAND, autn0, sn_id),
            Err(SimEnbError::MissingOpc)
        ));

        // MAC-A corruption check
        let mut ue = make_milenage_ue(0x1000);
        let mut bad_autn = autn0;
        bad_autn[15] ^= 0xFF;
        assert!(matches!(
            ue.handle_auth_request(TEST_RAND, bad_autn, sn_id),
            Err(SimEnbError::AuthMacFailure)
        ));

        // Out-of-sync SQN (sqn_nw = 32 < sqn_ms = 0x1000) triggers AUTS Resync
        let outcome = ue
            .handle_auth_request(TEST_RAND, autn0, sn_id)
            .expect("resync outcome");
        assert!(outcome.is_resync());
        let auts = match outcome {
            AuthOutcome::Resync(EmmMessage::AuthenticationFailure {
                cause,
                auts: Some(auts),
            }) => {
                assert_eq!(cause, EmmCause::SYNCH_FAILURE);
                auts
            }
            other => panic!("expected Resync AuthenticationFailure with AUTS, got {other:?}"),
        };

        // Verify AUTS using network-side Milenage f5* / f1*
        let ak_star = milenage_f5_star(&TEST_K, &opc, &TEST_RAND);
        let mut recovered_sqn_bytes = [0u8; 6];
        for i in 0..6 {
            recovered_sqn_bytes[i] = auts[i] ^ ak_star[i];
        }
        assert_eq!(sqn_from_bytes(&recovered_sqn_bytes), 0x1000);
        let expected_mac_s =
            milenage_f1_star(&TEST_K, &opc, &TEST_RAND, &recovered_sqn_bytes, &[0x00, 0x00]);
        assert_eq!(&auts[6..14], &expected_mac_s);

        // Network generates fresh vector with SQN = 0x1000 + 32
        let (autn2, xres2, expected_kasme) =
            build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, 0x1020, &TEST_AMF, &sn_id);
        let ok_outcome = ue
            .handle_auth_request(TEST_RAND, autn2, sn_id)
            .expect("auth success after resync");
        assert!(ok_outcome.is_success());
        match ok_outcome {
            AuthOutcome::Success(EmmMessage::AuthenticationResponse { res }) => {
                assert_eq!(res.as_slice(), &xres2);
            }
            other => panic!("expected AuthenticationResponse, got {other:?}"),
        }
        assert_eq!(ue.sqn, 0x1020);
        assert_eq!(ue.kasme, Some(expected_kasme));
    }

    #[test]
    fn ue_xor_auth_success_mac_failure_and_resync() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let mut ue = make_xor_ue(0x0500);

        // Stale SQN triggers XOR AUTS resync
        let (stale_autn, _, _) =
            build_xor_autn_and_av(&TEST_K, &TEST_RAND, 32, &TEST_AMF, &sn_id);
        let resync = ue
            .handle_auth_request(TEST_RAND, stale_autn, sn_id)
            .expect("xor resync");
        assert!(resync.is_resync());
        if let AuthOutcome::Resync(EmmMessage::AuthenticationFailure {
            cause,
            auts: Some(auts),
        }) = resync
        {
            assert_eq!(cause, EmmCause::SYNCH_FAILURE);
            let sqn_ms_bytes = sqn_to_bytes(0x0500).expect("sqn");
            let expected = xor_auth(&TEST_K, &TEST_RAND, &sqn_ms_bytes, &[0x00, 0x00]);
            for i in 0..6 {
                assert_eq!(auts[i] ^ expected.ak[i], sqn_ms_bytes[i]);
            }
            assert_eq!(&auts[6..14], &expected.mac_a);
        } else {
            panic!("expected XOR AUTS resync");
        }

        // MAC-A corruption check
        let mut bad = stale_autn;
        bad[8] ^= 0x01;
        assert!(matches!(
            ue.handle_auth_request(TEST_RAND, bad, sn_id),
            Err(SimEnbError::AuthMacFailure)
        ));

        // Fresh SQN succeeds
        let (fresh_autn, xres, expected_kasme) =
            build_xor_autn_and_av(&TEST_K, &TEST_RAND, 0x0520, &TEST_AMF, &sn_id);
        let ok = ue
            .handle_auth_request(TEST_RAND, fresh_autn, sn_id)
            .expect("xor auth success");
        match ok {
            AuthOutcome::Success(EmmMessage::AuthenticationResponse { res }) => {
                assert_eq!(res.as_slice(), &xres);
            }
            other => panic!("expected XOR AuthenticationResponse, got {other:?}"),
        }
        assert_eq!(ue.kasme, Some(expected_kasme));
        assert_eq!(ue.sqn, 0x0520);
    }

    #[test]
    fn ue_full_eea0_to_3_x_eia0_to_3_security_attach_and_service_request() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let opc = compute_opc(&TEST_K, &TEST_OP);

        let eea_list = [
            CipheringAlgorithm::Eea0,
            CipheringAlgorithm::Eea1,
            CipheringAlgorithm::Eea2,
            CipheringAlgorithm::Eea3,
        ];
        let eia_list = [
            IntegrityAlgorithm::Eia0,
            IntegrityAlgorithm::Eia1,
            IntegrityAlgorithm::Eia2,
            IntegrityAlgorithm::Eia3,
        ];

        for ciphering in eea_list {
            for integrity in eia_list {
                let mut ue = make_milenage_ue(0);
                let attach_req_bytes = ue.build_attach_request().expect("attach req");
                assert!(matches!(
                    NasWirePdu::decode(&attach_req_bytes).expect("decode attach req"),
                    NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachRequest(_)))
                ));

                // 1. AKA
                let (autn, xres, kasme) = build_milenage_autn_and_av(
                    &TEST_K, &opc, &TEST_RAND, 32, &TEST_AMF, &sn_id,
                );
                let outcome = ue
                    .handle_auth_request(TEST_RAND, autn, sn_id)
                    .expect("aka");
                match outcome {
                    AuthOutcome::Success(EmmMessage::AuthenticationResponse { res }) => {
                        assert_eq!(res.as_slice(), &xres);
                    }
                    other => panic!("expected auth success, got {other:?}"),
                }

                // 2. MME builds SecHdr=3 SecurityModeCommand
                let mut mme_sec = NasSecurityState::new(
                    derive_knas_enc(&kasme, ciphering),
                    derive_knas_int(&kasme, integrity),
                    ciphering,
                    integrity,
                    0,
                );
                let smc_plain = EmmMessage::SecurityModeCommand(SecurityModeCommand {
                    selected_algorithms: NasSecurityAlgorithms {
                        ciphering,
                        integrity,
                    },
                    ksi: 0,
                    replayed_ue_security_capabilities: UeSecurityCapability {
                        raw: vec![ALL_EEA_MASK, ALL_EIA_MASK],
                    },
                    imeisv_request: Some(1),
                    replayed_nonce_ue: None,
                    nonce_mme: None,
                    replayed_ue_additional_security_capability: None,
                })
                .encode()
                .expect("smc plain");
                let smc_wire = mme_sec
                    .protect_dl(SecurityHeaderType::IntegrityProtectedNewSecCtx, &smc_plain)
                    .expect("protect smc");

                let smc_comp_wire = ue
                    .handle_security_mode_command(&smc_wire)
                    .expect("ue handle smc");
                assert_eq!(ue.kenb, Some(derive_kenb(&kasme, 0)));

                let unprot_smc_comp = mme_sec
                    .unprotect_ul(&smc_comp_wire)
                    .expect("mme unprotect smc complete");
                assert_eq!(
                    unprot_smc_comp.security_header,
                    SecurityHeaderType::IntegrityProtectedAndCipheredNewSecCtx
                );
                assert!(unprot_smc_comp.mac_verified);
                match unprot_smc_comp.pdu {
                    PlainNasMessage::Emm(EmmMessage::SecurityModeComplete(comp)) => {
                        assert_eq!(
                            comp.imeisv,
                            Some(EpsMobileIdentity::Imeisv(DEFAULT_IMEISV.to_string()))
                        );
                    }
                    other => panic!("expected SecurityModeComplete, got {other:?}"),
                }

                // 3. MME builds encrypted AttachAccept (SecHdr=2)
                let guti = Guti {
                    plmn,
                    mmegi: 0x8000,
                    mmec: 1,
                    m_tmsi: 0xCAFE_0001,
                };
                let mut pco = ProtocolConfigurationOptions::new();
                pco.add_dns_ipv4(Ipv4Addr::new(8, 8, 8, 8));
                pco.add_dns_ipv4(Ipv4Addr::new(1, 1, 1, 1));
                pco.add_ipv4_mtu(1400);

                let esm_req = EsmMessage::ActivateDefaultEpsBearerContextRequest(
                    ActivateDefaultEpsBearerContextRequest {
                        ebi: 5,
                        pti: 1,
                        eps_qos: EpsQualityOfService::non_gbr(9),
                        apn: "internet".to_string(),
                        pdn_address: PdnAddress::Ipv4(Ipv4Addr::new(10, 45, 0, 2)),
                        transaction_identifier: None,
                        negotiated_qos: None,
                        negotiated_llc_sapi: None,
                        radio_priority: None,
                        packet_flow_id: None,
                        apn_ambr: Some(ApnAmbr {
                            dl: 0xFE,
                            ul: 0xFE,
                            dl_ext: None,
                            ul_ext: None,
                            dl_ext2: None,
                            ul_ext2: None,
                        }),
                        esm_cause: None,
                        pco: Some(pco),
                        epco: None,
                    },
                )
                .encode()
                .expect("esm req");
                let aa_plain = EmmMessage::AttachAccept(AttachAccept {
                    attach_result: EpsAttachResult::EpsOnly,
                    t3412: GprsTimer::from_minutes(12),
                    tai_list: TaiList::from_tacs(plmn, vec![1]),
                    esm_message_container: esm_req.to_vec(),
                    guti: Some(EpsMobileIdentity::Guti(guti)),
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
                })
                .encode()
                .expect("aa plain");
                let aa_wire = mme_sec
                    .protect_dl(
                        SecurityHeaderType::IntegrityProtectedAndCiphered,
                        &aa_plain,
                    )
                    .expect("protect aa");

                let ac_wire = ue.handle_attach_accept(&aa_wire).expect("handle aa");
                assert_eq!(ue.guti, Some(guti));
                assert_eq!(ue.ue_ip, Some(Ipv4Addr::new(10, 45, 0, 2)));
                assert_eq!(ue.dns_primary, Some(Ipv4Addr::new(8, 8, 8, 8)));
                assert_eq!(ue.dns_secondary, Some(Ipv4Addr::new(1, 1, 1, 1)));
                assert_eq!(ue.mtu, Some(1400));
                assert_eq!(ue.restrict_dcnr, Some(false));

                let unprot_ac = mme_sec
                    .unprotect_ul(&ac_wire)
                    .expect("mme unprotect attach complete");
                assert!(unprot_ac.mac_verified);
                assert!(matches!(
                    unprot_ac.pdu,
                    PlainNasMessage::Emm(EmmMessage::AttachComplete(_))
                ));

                // 4. Service Request Short MAC (SecHdr=12)
                let expected_sr_count = ue.nas_sec.as_ref().expect("sec").ul_count;
                let sr_wire = ue.build_service_request().expect("build sr");
                assert_eq!(sr_wire.len(), 4);
                assert_eq!(ue.kenb, Some(derive_kenb(&kasme, expected_sr_count)));

                let unprot_sr = mme_sec
                    .unprotect_ul(&sr_wire)
                    .expect("mme verify service request short mac");
                assert_eq!(unprot_sr.security_header, SecurityHeaderType::ServiceRequest);
                assert!(unprot_sr.mac_verified);
                assert_eq!(unprot_sr.count, expected_sr_count);

                // 5. Protected DetachRequestMo
                let detach_wire = ue.build_detach_request(false).expect("detach req");
                let unprot_det = mme_sec
                    .unprotect_ul(&detach_wire)
                    .expect("mme unprotect detach");
                assert!(unprot_det.mac_verified);
                assert!(matches!(
                    unprot_det.pdu,
                    PlainNasMessage::Emm(EmmMessage::DetachRequestMo(_))
                ));

                // 6. IdentityResponse & EsmInformationResponse helpers
                let id_wire = ue
                    .build_identity_response(IdentityType::Imsi)
                    .expect("id resp");
                assert!(matches!(
                    NasWirePdu::decode(&id_wire).expect("decode id"),
                    NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::IdentityResponse(_)))
                ));
                let esm_info_wire = ue
                    .build_esm_information_response(0, 1)
                    .expect("esm info resp");
                let unprot_esm = mme_sec
                    .unprotect_ul(&esm_info_wire)
                    .expect("mme unprotect esm info");
                assert!(matches!(
                    unprot_esm.pdu,
                    PlainNasMessage::Esm(EsmMessage::EsmInformationResponse(_))
                ));
            }
        }
    }

    #[tokio::test]
    async fn gtpu_peer_live_udp_echo_mmet_icmp_and_end_marker_counting() {
        let peer = SimGtpuPeer::bind_loopback(true)
            .await
            .expect("bind SimGtpuPeer");
        let peer_b = SimGtpuPeer::bind_loopback(false)
            .await
            .expect("bind second SimGtpuPeer");

        // 1. GTP-U Echo Request / Response between two live UDP peers
        let echo_resp = peer_b
            .send_echo_request(peer.local_addr())
            .await
            .expect("echo response");
        assert_eq!(echo_resp.recovery, 0);
        assert_eq!(peer.stats().echo_requests_received, 1);
        assert_eq!(peer_b.stats().echo_responses_received, 1);

        // 2. Register uplink echo route and send MMET UDP probe + ICMP Echo Request from mock MME socket
        let mme_sock = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mock mme udp");
        let mme_addr = mme_sock.local_addr().expect("mme addr");
        let dl_teid = Teid(0xAABB_0001);
        let ul_teid = Teid(0xCCDD_0002);
        peer.register_uplink_route(dl_teid, mme_addr, ul_teid);

        let probe = MmetProbeHeader::new(7, 123, 999_999);
        let mut udp_payload = vec![0u8; 64];
        udp_payload[..mme_gtpu::MMET_HEADER_LEN].copy_from_slice(&probe.encode());
        let inner_udp = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 45, 0, 1),
            Ipv4Addr::new(10, 45, 0, 2),
            5000,
            6000,
            &udp_payload,
        )
        .expect("build inner udp");
        let dl_gpdu_udp = GtpuPacket::g_pdu(dl_teid, inner_udp).encode();
        mme_sock
            .send_to(&dl_gpdu_udp, peer.local_addr())
            .await
            .expect("send udp gpdu");

        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), mme_sock.recv_from(&mut rx_buf))
            .await
            .expect("echoed udp timeout")
            .expect("recv echoed udp");
        let echoed_udp = GtpuPacket::decode(&rx_buf[..n]).expect("decode echoed udp gpdu");
        assert_eq!(echoed_udp.header.msg_type, GtpuMessageType::GPdu);
        assert_eq!(echoed_udp.header.teid, ul_teid);
        let parsed_udp = parse_ipv4_udp_packet(&echoed_udp.payload).expect("parse inner udp");
        assert_eq!(parsed_udp.ipv4.src_ip, Ipv4Addr::new(10, 45, 0, 2));
        assert_eq!(parsed_udp.ipv4.dst_ip, Ipv4Addr::new(10, 45, 0, 1));
        assert_eq!(parsed_udp.src_port, 6000);
        assert_eq!(parsed_udp.dst_port, 5000);
        assert_eq!(
            MmetProbeHeader::decode(parsed_udp.payload).expect("mmet"),
            probe
        );

        // 3. Inner IPv4 + ICMP Echo Request -> ICMP Echo Reply loopback
        let inner_icmp = build_ipv4_icmp_echo_request(
            Ipv4Addr::new(10, 45, 0, 1),
            Ipv4Addr::new(10, 45, 0, 2),
            0x1234,
            5,
            b"hello-gtpu",
        )
        .expect("build inner icmp");
        let dl_gpdu_icmp = GtpuPacket::g_pdu(dl_teid, inner_icmp).encode();
        mme_sock
            .send_to(&dl_gpdu_icmp, peer.local_addr())
            .await
            .expect("send icmp gpdu");

        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), mme_sock.recv_from(&mut rx_buf))
            .await
            .expect("echoed icmp timeout")
            .expect("recv echoed icmp");
        let echoed_icmp = GtpuPacket::decode(&rx_buf[..n2]).expect("decode echoed icmp gpdu");
        assert_eq!(echoed_icmp.header.teid, ul_teid);
        let parsed_icmp = parse_ipv4_icmp_echo(&echoed_icmp.payload).expect("parse inner icmp");
        assert_eq!(parsed_icmp.icmp_type, ICMP_TYPE_ECHO_REPLY);
        assert_eq!(parsed_icmp.identifier, 0x1234);
        assert_eq!(parsed_icmp.sequence, 5);
        assert_eq!(parsed_icmp.payload, b"hello-gtpu");

        // 4. Send 3 GTP-U End Markers and verify counters + last_end_marker_teid
        for _ in 0..3 {
            let em = GtpuPacket::end_marker(dl_teid).encode();
            mme_sock
                .send_to(&em, peer.local_addr())
                .await
                .expect("send end marker");
        }

        // Wait briefly for RX loop to process the 3 End Markers
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let st = peer.stats();
            if st.end_markers_received == 3 {
                assert_eq!(st.last_end_marker_teid, dl_teid.value());
                assert_eq!(st.g_pdus_received, 2);
                assert_eq!(st.echoed_packets_sent, 2);
                assert!(st.bytes_received > 0);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for 3 End Markers, stats={st:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        peer.shutdown().await;
        peer_b.shutdown().await;
    }

    #[tokio::test]
    async fn sim_enb_client_full_signaling_lifecycle_with_resync_endc_ho_sr_and_detach() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let opc = compute_opc(&TEST_K, &TEST_OP);
        let mme_ul_teid = Teid(0x7000_0001);
        let assigned_guti = Guti {
            plmn,
            mmegi: 0x8000,
            mmec: 1,
            m_tmsi: 0xBEEF_0001,
        };
        let assigned_ip = Ipv4Addr::new(10, 45, 0, 10);

        // Bind a mock MME UDP socket so we can also verify live S1-U echo after Attach & EN-DC!
        let mme_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mme udp");
        let mme_udp_port = mme_udp.local_addr().expect("mme udp addr").port();

        // Set up in-memory Userspace SCTP listener + client
        let hub = Arc::new(MemoryHub::new());
        let mme_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36412));
        let enb_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40010));
        let sctp_cfg = UserspaceSctpConfig::default();

        let listener = UserspaceSctpListener::bind(hub.bind(mme_sctp_addr), sctp_cfg.clone())
            .expect("bind sctp listener");

        // Spawn a spec-accurate mock MME server task driving every procedure
        let server_task = tokio::spawn(async move {
            let assoc = listener.accept().await.expect("accept enb");

            async fn rx(assoc: &dyn SctpAssociation) -> (u16, S1apPdu) {
                let m = assoc.recv().await.expect("server recv");
                (m.stream_id, S1apPdu::decode(&m.payload).expect("decode"))
            }
            async fn tx(assoc: &dyn SctpAssociation, stream: u16, pdu: &S1apPdu) {
                assoc
                    .send(SctpMessage::s1ap(stream, pdu.encode().expect("encode")))
                    .await
                    .expect("server send");
            }

            // 1. S1 Setup
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _s1_req = S1SetupRequest::from_pdu(&pdu).expect("S1SetupRequest");
            tx(
                assoc.as_ref(),
                0,
                &S1SetupResponse {
                    mme_name: Some("MockMME".to_string()),
                    served_gummeis: vec![ServedGummeiItem {
                        served_plmns: vec![plmn],
                        served_group_ids: vec![0x8000],
                        served_mmecs: vec![1],
                    }],
                    relative_mme_capacity: 255,
                }
                .to_pdu(),
            )
            .await;

            // 2. Attach: InitialUEMessage -> stale AuthReq -> AUTS Resync -> fresh AuthReq -> AuthResp -> SMC -> ICSR -> ICSResp + AttachComplete
            let (st, pdu) = rx(assoc.as_ref()).await;
            let init_ue = InitialUeMessage::from_pdu(&pdu).expect("InitialUeMessage");
            let mme_ue_id = 777u32;

            // Deliberately send stale SQN = 32 (UE starts at 0x2000) to force AUTS resync
            let (stale_autn, _, _) =
                build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, 32, &TEST_AMF, &sn_id);
            let auth1 = EmmMessage::AuthenticationRequest {
                ksi: 0,
                rand: TEST_RAND,
                autn: stale_autn,
            }
            .encode()
            .expect("auth1");
            tx(
                assoc.as_ref(),
                st,
                &DownlinkNasTransport {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: init_ue.enb_ue_s1ap_id,
                    nas_pdu: S1apNasPdu::new(auth1),
                    handover_restriction_list: None,
                }
                .to_pdu(),
            )
            .await;

            // Expect AuthenticationFailure(AUTS)
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_fail = UplinkNasTransport::from_pdu(&pdu).expect("UL AuthFail");
            let auts = match NasWirePdu::decode(ul_fail.nas_pdu.as_bytes()).expect("nas") {
                NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationFailure {
                    cause,
                    auts: Some(auts),
                })) => {
                    assert_eq!(cause, EmmCause::SYNCH_FAILURE);
                    auts
                }
                other => panic!("expected AuthFailure(AUTS), got {other:?}"),
            };
            let ak_star = milenage_f5_star(&TEST_K, &opc, &TEST_RAND);
            let mut sqn_ms_bytes = [0u8; 6];
            for i in 0..6 {
                sqn_ms_bytes[i] = auts[i] ^ ak_star[i];
            }
            let next_sqn = sqn_from_bytes(&sqn_ms_bytes) + 32;

            // Send fresh AuthenticationRequest
            let (fresh_autn, xres, kasme) =
                build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, next_sqn, &TEST_AMF, &sn_id);
            let auth2 = EmmMessage::AuthenticationRequest {
                ksi: 0,
                rand: TEST_RAND,
                autn: fresh_autn,
            }
            .encode()
            .expect("auth2");
            tx(
                assoc.as_ref(),
                st,
                &DownlinkNasTransport {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: init_ue.enb_ue_s1ap_id,
                    nas_pdu: S1apNasPdu::new(auth2),
                    handover_restriction_list: None,
                }
                .to_pdu(),
            )
            .await;

            // Expect AuthenticationResponse
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_resp = UplinkNasTransport::from_pdu(&pdu).expect("UL AuthResp");
            match NasWirePdu::decode(ul_resp.nas_pdu.as_bytes()).expect("nas") {
                NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AuthenticationResponse {
                    res,
                })) => assert_eq!(res.as_slice(), &xres),
                other => panic!("expected AuthResp, got {other:?}"),
            }

            // Send SecurityModeCommand (EEA2 + EIA2)
            let mut mme_sec = NasSecurityState::new(
                derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
                derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
                CipheringAlgorithm::Eea2,
                IntegrityAlgorithm::Eia2,
                0,
            );
            let smc_plain = EmmMessage::SecurityModeCommand(SecurityModeCommand {
                selected_algorithms: NasSecurityAlgorithms {
                    ciphering: CipheringAlgorithm::Eea2,
                    integrity: IntegrityAlgorithm::Eia2,
                },
                ksi: 0,
                replayed_ue_security_capabilities: UeSecurityCapability {
                    raw: vec![ALL_EEA_MASK, ALL_EIA_MASK],
                },
                imeisv_request: None,
                replayed_nonce_ue: None,
                nonce_mme: None,
                replayed_ue_additional_security_capability: None,
            })
            .encode()
            .expect("smc");
            let smc_wire = mme_sec
                .protect_dl(SecurityHeaderType::IntegrityProtectedNewSecCtx, &smc_plain)
                .expect("protect smc");
            tx(
                assoc.as_ref(),
                st,
                &DownlinkNasTransport {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: init_ue.enb_ue_s1ap_id,
                    nas_pdu: S1apNasPdu::new(smc_wire),
                    handover_restriction_list: None,
                }
                .to_pdu(),
            )
            .await;

            // Expect SecurityModeComplete
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_smc = UplinkNasTransport::from_pdu(&pdu).expect("UL SMC Comp");
            let unprot_smc = mme_sec.unprotect_ul(ul_smc.nas_pdu.as_bytes()).expect("unprot smc");
            let kenb = derive_kenb(&kasme, unprot_smc.count);

            // Send InitialContextSetupRequest with encrypted AttachAccept
            let mut pco = ProtocolConfigurationOptions::new();
            pco.add_dns_ipv4(Ipv4Addr::new(8, 8, 8, 8));
            pco.add_ipv4_mtu(1400);
            let esm_req = EsmMessage::ActivateDefaultEpsBearerContextRequest(
                ActivateDefaultEpsBearerContextRequest {
                    ebi: 5,
                    pti: 1,
                    eps_qos: EpsQualityOfService::non_gbr(9),
                    apn: "internet".to_string(),
                    pdn_address: PdnAddress::Ipv4(assigned_ip),
                    transaction_identifier: None,
                    negotiated_qos: None,
                    negotiated_llc_sapi: None,
                    radio_priority: None,
                    packet_flow_id: None,
                    apn_ambr: None,
                    esm_cause: None,
                    pco: Some(pco),
                    epco: None,
                },
            )
            .encode()
            .expect("esm");
            let aa_plain = EmmMessage::AttachAccept(AttachAccept {
                attach_result: EpsAttachResult::EpsOnly,
                t3412: GprsTimer::from_minutes(12),
                tai_list: TaiList::from_tacs(plmn, vec![1]),
                esm_message_container: esm_req.to_vec(),
                guti: Some(EpsMobileIdentity::Guti(assigned_guti)),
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
            })
            .encode()
            .expect("aa");
            let aa_wire = mme_sec
                .protect_dl(SecurityHeaderType::IntegrityProtectedAndCiphered, &aa_plain)
                .expect("protect aa");

            let icsr = InitialContextSetupRequest {
                mme_ue_s1ap_id: mme_ue_id,
                enb_ue_s1ap_id: init_ue.enb_ue_s1ap_id,
                ue_ambr: mme_s1ap::UeAggregateMaximumBitrate {
                    dl: 1_000_000_000,
                    ul: 500_000_000,
                    extended_dl: None,
                    extended_ul: None,
                },
                e_rabs_to_be_setup: vec![ERabToBeSetupItemCtxtSuReq {
                    e_rab_id: 5,
                    qos: ERabLevelQosParameters {
                        qci: 9,
                        arp_priority: 1,
                        pre_emption_capability: false,
                        pre_emption_vulnerability: true,
                        gbr_qos: None,
                    },
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                    gtp_teid: GtpTeid(mme_ul_teid.value()),
                    nas_pdu: Some(aa_wire),
                }],
                ue_security_capabilities: mme_s1ap::UeSecurityCapabilities {
                    encryption_algorithms: 0xE000,
                    integrity_algorithms: 0xE000,
                },
                security_key: SecurityKey(kenb),
                handover_restriction_list: None,
                ue_radio_capability: None,
                subscriber_profile_id_for_rfp: None,
                nr_ue_security_capabilities: Some(mme_s1ap::NrUeSecurityCapabilities {
                    nr_encryption_algorithms: 0xE000,
                    nr_integrity_algorithms: 0xE000,
                }),
            };
            tx(assoc.as_ref(), st, &icsr.to_pdu()).await;

            // Expect InitialContextSetupResponse + UplinkNASTransport(AttachComplete)
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _ics_resp =
                InitialContextSetupResponse::from_pdu(&pdu).expect("InitialContextSetupResponse");
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_ac = UplinkNasTransport::from_pdu(&pdu).expect("UL AttachComplete");
            let unprot_ac = mme_sec.unprotect_ul(ul_ac.nas_pdu.as_bytes()).expect("unprot ac");
            assert!(matches!(
                unprot_ac.pdu,
                PlainNasMessage::Emm(EmmMessage::AttachComplete(_))
            ));

            // 3. EN-DC Option 3x E-RABModificationIndication -> Confirm
            let (st, pdu) = rx(assoc.as_ref()).await;
            let mod_ind =
                ERabModificationIndication::from_pdu(&pdu).expect("ERabModificationIndication");
            tx(
                assoc.as_ref(),
                st,
                &ERabModificationConfirm {
                    mme_ue_s1ap_id: mod_ind.mme_ue_s1ap_id,
                    enb_ue_s1ap_id: mod_ind.enb_ue_s1ap_id,
                    e_rabs_modified: Some(vec![ERabModifyItemBearerModConf { e_rab_id: 5 }]),
                    e_rabs_failed_to_modify: None,
                    e_rabs_to_be_released: None,
                }
                .to_pdu(),
            )
            .await;

            // 4. UE Context Release
            let (st, pdu) = rx(assoc.as_ref()).await;
            let rel_req = UeContextReleaseRequest::from_pdu(&pdu).expect("UeContextReleaseRequest");
            tx(
                assoc.as_ref(),
                st,
                &UeContextReleaseCommand {
                    ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: rel_req.mme_ue_s1ap_id,
                        enb_ue_s1ap_id: rel_req.enb_ue_s1ap_id,
                    }),
                    cause: rel_req.cause,
                }
                .to_pdu(),
            )
            .await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _rel_comp =
                UeContextReleaseComplete::from_pdu(&pdu).expect("UeContextReleaseComplete");

            // 5. Service Request -> InitialContextSetupRequest -> InitialContextSetupResponse
            let (st, pdu) = rx(assoc.as_ref()).await;
            let sr_init = InitialUeMessage::from_pdu(&pdu).expect("SR InitialUeMessage");
            let unprot_sr = mme_sec
                .unprotect_ul(sr_init.nas_pdu.as_bytes())
                .expect("verify SR Short MAC");
            let sr_kenb = derive_kenb(&kasme, unprot_sr.count);
            tx(
                assoc.as_ref(),
                st,
                &InitialContextSetupRequest {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: sr_init.enb_ue_s1ap_id,
                    ue_ambr: icsr.ue_ambr,
                    e_rabs_to_be_setup: vec![ERabToBeSetupItemCtxtSuReq {
                        e_rab_id: 5,
                        qos: icsr.e_rabs_to_be_setup[0].qos,
                        transport_layer_address: TransportLayerAddress::from_ipv4(
                            Ipv4Addr::LOCALHOST,
                        ),
                        gtp_teid: GtpTeid(mme_ul_teid.value()),
                        nas_pdu: None,
                    }],
                    ue_security_capabilities: icsr.ue_security_capabilities,
                    security_key: SecurityKey(sr_kenb),
                    handover_restriction_list: None,
                    ue_radio_capability: None,
                    subscriber_profile_id_for_rfp: None,
                    nr_ue_security_capabilities: None,
                }
                .to_pdu(),
            )
            .await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _sr_resp =
                InitialContextSetupResponse::from_pdu(&pdu).expect("SR InitialContextSetupResponse");

            // 6. X2 Handover PathSwitchRequest -> PathSwitchRequestAcknowledge
            let (st, pdu) = rx(assoc.as_ref()).await;
            let ps_req = PathSwitchRequest::from_pdu(&pdu).expect("PathSwitchRequest");
            let nh = derive_nh(&kasme, &sr_kenb);
            tx(
                assoc.as_ref(),
                st,
                &PathSwitchRequestAcknowledge {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: ps_req.enb_ue_s1ap_id,
                    ue_ambr: None,
                    e_rabs_to_be_switched_ul: Some(vec![ERabToBeSwitchedUlItem {
                        e_rab_id: 5,
                        transport_layer_address: TransportLayerAddress::from_ipv4(
                            Ipv4Addr::LOCALHOST,
                        ),
                        gtp_teid: GtpTeid(mme_ul_teid.value()),
                    }]),
                    e_rabs_to_be_released: None,
                    security_context: SecurityContext {
                        next_hop_chaining_count: 1,
                        next_hop_parameter: nh,
                    },
                    criticality_diagnostics: None,
                }
                .to_pdu(),
            )
            .await;

            // 7. MO Detach (switch_off = false) -> DetachAccept + UEContextReleaseCommand -> Complete
            let (st, pdu) = rx(assoc.as_ref()).await;
            let ul_det = UplinkNasTransport::from_pdu(&pdu).expect("UL Detach");
            let unprot_det = mme_sec
                .unprotect_ul(ul_det.nas_pdu.as_bytes())
                .expect("unprot detach");
            assert!(matches!(
                unprot_det.pdu,
                PlainNasMessage::Emm(EmmMessage::DetachRequestMo(_))
            ));
            let da_plain = EmmMessage::DetachAccept.encode().expect("da");
            let da_wire = mme_sec
                .protect_dl(SecurityHeaderType::IntegrityProtectedAndCiphered, &da_plain)
                .expect("protect da");
            tx(
                assoc.as_ref(),
                st,
                &DownlinkNasTransport {
                    mme_ue_s1ap_id: mme_ue_id,
                    enb_ue_s1ap_id: ul_det.enb_ue_s1ap_id,
                    nas_pdu: S1apNasPdu::new(da_wire),
                    handover_restriction_list: None,
                }
                .to_pdu(),
            )
            .await;
            tx(
                assoc.as_ref(),
                st,
                &UeContextReleaseCommand {
                    ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: mme_ue_id,
                        enb_ue_s1ap_id: ul_det.enb_ue_s1ap_id,
                    }),
                    cause: Cause::Nas(CauseNas::Detach),
                }
                .to_pdu(),
            )
            .await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _det_rel_comp =
                UeContextReleaseComplete::from_pdu(&pdu).expect("Detach ReleaseComplete");

            // Keep server SCTP association alive until client initiates RFC 4960 SHUTDOWN.
            let _ = assoc.recv().await;
        });

        // Client side using SimEnbClient
        let client_assoc =
            UserspaceSctpClient::connect(hub.bind(enb_sctp_addr), mme_sctp_addr, sctp_cfg)
                .await
                .expect("connect enb");
        let menb_peer = SimGtpuPeer::bind_loopback(true)
            .await
            .expect("bind menb gtpu");
        let sgnb_peer = SimGtpuPeer::bind_loopback(true)
            .await
            .expect("bind sgnb gtpu");
        let target_peer = SimGtpuPeer::bind_loopback(true)
            .await
            .expect("bind target gtpu");

        let enb_cfg = SimEnbConfig::macro_default(plmn, 0x00101, 1)
            .with_mme_gtpu_port(mme_udp_port)
            .with_timeout(Duration::from_secs(3));

        let mut client = SimEnbClient::new(enb_cfg, Box::new(client_assoc), menb_peer);

        // 1. S1 Setup
        let s1_resp = client.s1_setup().await.expect("s1_setup");
        assert_eq!(s1_resp.mme_name.as_deref(), Some("MockMME"));

        // 2. Attach with transparent AUTS SQN resync
        let mut ue = make_milenage_ue(0x2000);
        let summary = client.attach_ue(&mut ue).await.expect("attach_ue");
        assert_eq!(summary.auth_resync_count, 1);
        assert_eq!(summary.ue_ip, Some(assigned_ip));
        assert_eq!(summary.guti, Some(assigned_guti));
        assert_eq!(summary.dns_primary, Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(summary.mtu, Some(1400));
        assert_eq!(summary.ciphering, CipheringAlgorithm::Eea2);
        assert_eq!(summary.integrity, IntegrityAlgorithm::Eia2);
        assert!(summary.has_nr_security_capabilities);
        assert!(!summary.nr_restricted_in_hrl);
        assert_eq!(summary.restrict_dcnr, Some(false));

        // 3. EN-DC Option 3x switch to SgNB + verify live SgNB echo route immediately works
        let sgnb_teid = Teid(0x5555_0001);
        let mod_conf = client
            .trigger_endc_option3x(&mut ue, &sgnb_peer, sgnb_teid)
            .await
            .expect("trigger_endc_option3x");
        assert!(ue.is_endc_active);
        assert_eq!(ue.sgnb_dl_teid, Some(sgnb_teid));
        assert_eq!(mod_conf.e_rabs_modified.expect("modified").len(), 1);

        let icmp_req = build_ipv4_icmp_echo_request(
            Ipv4Addr::new(10, 45, 0, 1),
            assigned_ip,
            0x0042,
            1,
            b"endc-ping",
        )
        .expect("build icmp");
        mme_udp
            .send_to(
                &GtpuPacket::g_pdu(sgnb_teid, icmp_req).encode(),
                sgnb_peer.local_addr(),
            )
            .await
            .expect("send sgnb ping");
        let mut buf = [0u8; 2048];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), mme_udp.recv_from(&mut buf))
            .await
            .expect("sgnb echo timeout")
            .expect("recv sgnb echo");
        let echoed = GtpuPacket::decode(&buf[..len]).expect("decode sgnb echo");
        assert_eq!(echoed.header.teid, mme_ul_teid);

        // 4. UE Context Release -> Idle
        client
            .release_ue_context(
                &mut ue,
                Cause::RadioNetwork(CauseRadioNetwork::UserInactivity),
            )
            .await
            .expect("release_ue_context");
        assert!(!ue.is_endc_active);

        // 5. Service Request -> Connected
        client
            .service_request(&mut ue)
            .await
            .expect("service_request");

        // 6. X2 Handover PathSwitch
        let target_teid = Teid(0x8888_0001);
        let ps_ack = client
            .path_switch_x2_handover(&mut ue, &target_peer, target_teid)
            .await
            .expect("path_switch_x2_handover");
        assert_eq!(ps_ack.security_context.next_hop_chaining_count, 1);
        assert_eq!(ue.local_dl_teid, target_teid);

        // 7. MO Detach (switch_off = false)
        client.detach_ue(&mut ue, false).await.expect("detach_ue");
        assert!(ue.mme_ue_s1ap_id.is_none());
        assert!(ue.ue_ip.is_none());

        client.shutdown().await.expect("client shutdown");
        server_task.await.expect("server task clean");
        sgnb_peer.shutdown().await;
        target_peer.shutdown().await;
    }

    #[tokio::test]
    async fn sim_enb_client_handles_s1_setup_failure_and_timeout() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36413));
        let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40011));
        let cfg = UserspaceSctpConfig::default();

        let listener = UserspaceSctpListener::bind(hub.bind(mme_addr), cfg.clone())
            .expect("bind");
        let server = tokio::spawn(async move {
            let assoc = listener.accept().await.expect("accept");
            let msg = assoc.recv().await.expect("recv");
            let pdu = S1apPdu::decode(&msg.payload).expect("decode");
            assert_eq!(pdu.choice(), PduChoice::InitiatingMessage);
            assert_eq!(pdu.procedure(), Some(ProcedureCode::S1Setup));
            let fail = S1SetupFailure {
                cause: Cause::Misc(CauseMisc::UnknownPlmn),
                time_to_wait: None,
                criticality_diagnostics: None,
            };
            assoc
                .send(SctpMessage::s1ap(0, fail.to_pdu().encode().expect("enc")))
                .await
                .expect("send");
            // Keep association alive until client completes timeout check and initiates SHUTDOWN
            let _ = assoc.recv().await;
        });

        let assoc = UserspaceSctpClient::connect(hub.bind(enb_addr), mme_addr, cfg)
            .await
            .expect("connect");
        let peer = SimGtpuPeer::bind_loopback(false).await.expect("peer");
        let mut client = SimEnbClient::new(
            SimEnbConfig::macro_default(plmn, 0x00102, 1),
            Box::new(assoc),
            peer,
        );

        let err = client.s1_setup().await.expect_err("expected S1SetupRejected");
        assert!(matches!(
            err,
            SimEnbError::S1SetupRejected {
                cause: Cause::Misc(CauseMisc::UnknownPlmn)
            }
        ));

        let timeout_err = client
            .recv_next_pdu(Duration::from_millis(40))
            .await
            .expect_err("expected timeout");
        assert!(matches!(timeout_err, SimEnbError::Timeout { .. }));

        client.shutdown().await.expect("shutdown");
        server.await.expect("server ok");
    }

    #[test]
    fn transport_ip_roundtrip_check() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2152);
        assert_eq!(addr.port(), mme_gtpu::GTPU_PORT);
    }

    #[test]
    fn ue_dedicated_bearer_nas_activate_and_deactivate() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let opc = compute_opc(&TEST_K, &TEST_OP);
        let mut ue = make_milenage_ue(0);

        let (autn, _, kasme) =
            build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, 32, &TEST_AMF, &sn_id);
        assert!(ue
            .handle_auth_request(TEST_RAND, autn, sn_id)
            .expect("aka")
            .is_success());

        let mut mme_sec = NasSecurityState::new(
            derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
            derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
            CipheringAlgorithm::Eea2,
            IntegrityAlgorithm::Eia2,
            0,
        );
        let smc_plain = EmmMessage::SecurityModeCommand(SecurityModeCommand {
            selected_algorithms: NasSecurityAlgorithms {
                ciphering: CipheringAlgorithm::Eea2,
                integrity: IntegrityAlgorithm::Eia2,
            },
            ksi: 0,
            replayed_ue_security_capabilities: UeSecurityCapability {
                raw: vec![ALL_EEA_MASK, ALL_EIA_MASK],
            },
            imeisv_request: None,
            replayed_nonce_ue: None,
            nonce_mme: None,
            replayed_ue_additional_security_capability: None,
        })
        .encode()
        .expect("smc");
        let smc_wire = mme_sec
            .protect_dl(SecurityHeaderType::IntegrityProtectedNewSecCtx, &smc_plain)
            .expect("protect smc");
        let smc_comp = ue.handle_security_mode_command(&smc_wire).expect("ue smc");
        mme_sec.unprotect_ul(&smc_comp).expect("mme smc comp");

        // 1. Activate Dedicated EPS Bearer Context (EBI=6, QCI=1)
        let act_req_plain = EsmMessage::ActivateDedicatedEpsBearerContextRequest(
            mme_nas::ActivateDedicatedEpsBearerContextRequest {
                ebi: 6,
                pti: 0,
                linked_ebi: 5,
                eps_qos: EpsQualityOfService::non_gbr(1),
                tft: mme_nas::TrafficFlowTemplate::new(vec![0x20]).expect("tft"),
                transaction_identifier: None,
                negotiated_qos: None,
                negotiated_llc_sapi: None,
                radio_priority: None,
                packet_flow_id: None,
                pco: None,
                epco: None,
            },
        )
        .encode()
        .expect("encode act ded req");
        let act_req_wire = mme_sec
            .protect_dl(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &act_req_plain,
            )
            .expect("protect act ded req");

        let (ebi, accept_wire) = ue
            .handle_activate_dedicated_bearer(&act_req_wire)
            .expect("handle activate dedicated bearer");
        assert_eq!(ebi.value(), 6);
        assert!(ue.dedicated_bearers.contains_key(&ebi));
        assert_eq!(ue.dedicated_bearers.get(&ebi).and_then(|b| b.qci), Some(1));

        let unprot_accept = mme_sec
            .unprotect_ul(&accept_wire)
            .expect("mme unprotect ded accept");
        assert!(unprot_accept.mac_verified);
        match unprot_accept.pdu {
            PlainNasMessage::Esm(EsmMessage::ActivateDedicatedEpsBearerContextAccept(acc)) => {
                assert_eq!(acc.ebi, 6);
                assert_eq!(acc.pti, 0);
            }
            other => panic!("expected ActivateDedicatedEpsBearerContextAccept, got {other:?}"),
        }

        // 2. Deactivate EPS Bearer Context (EBI=6)
        let deact_req_plain = EsmMessage::DeactivateEpsBearerContextRequest(
            mme_nas::DeactivateEpsBearerContextRequest {
                ebi: 6,
                pti: 0,
                esm_cause: mme_nas::EsmCause::REGULAR_DEACTIVATION,
                pco: None,
                back_off_timer: None,
                epco: None,
            },
        )
        .encode()
        .expect("encode deact req");
        let deact_req_wire = mme_sec
            .protect_dl(
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &deact_req_plain,
            )
            .expect("protect deact req");

        let (deact_ebi, deact_accept_wire) = ue
            .handle_deactivate_bearer(&deact_req_wire)
            .expect("handle deactivate bearer");
        assert_eq!(deact_ebi.value(), 6);
        assert!(!ue.dedicated_bearers.contains_key(&deact_ebi));

        let unprot_deact = mme_sec
            .unprotect_ul(&deact_accept_wire)
            .expect("mme unprotect deact accept");
        assert!(unprot_deact.mac_verified);
        match unprot_deact.pdu {
            PlainNasMessage::Esm(EsmMessage::DeactivateEpsBearerContextAccept(acc)) => {
                assert_eq!(acc.ebi, 6);
                assert_eq!(acc.pti, 0);
            }
            other => panic!("expected DeactivateEpsBearerContextAccept, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sim_enb_client_phase2_dedicated_bearers_config_overload_and_secondary_rat() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let sn_id = plmn.to_tbcd_bytes();
        let opc = compute_opc(&TEST_K, &TEST_OP);
        let ded_mme_ul_teid = Teid(0x7100_0006);
        let ded_enb_dl_teid = Teid(0x1100_0006);
        let mme_ue_id = mme_common::MmeUeS1apId(888);

        let mme_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mme udp");
        let mme_udp_port = mme_udp.local_addr().expect("mme udp addr").port();

        let hub = Arc::new(MemoryHub::new());
        let mme_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36420));
        let enb_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40020));
        let sctp_cfg = UserspaceSctpConfig::default();

        let listener = UserspaceSctpListener::bind(hub.bind(mme_sctp_addr), sctp_cfg.clone())
            .expect("bind sctp listener");

        // Pre-establish UE + MME NAS security context for focused Phase 2 loopback testing
        let mut ue = make_milenage_ue(0);
        ue.mme_ue_s1ap_id = Some(mme_ue_id);
        let (autn, _, kasme) =
            build_milenage_autn_and_av(&TEST_K, &opc, &TEST_RAND, 32, &TEST_AMF, &sn_id);
        ue.handle_auth_request(TEST_RAND, autn, sn_id).expect("aka");
        let mut mme_sec = NasSecurityState::new(
            derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
            derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
            CipheringAlgorithm::Eea2,
            IntegrityAlgorithm::Eia2,
            0,
        );
        let smc_plain = EmmMessage::SecurityModeCommand(SecurityModeCommand {
            selected_algorithms: NasSecurityAlgorithms {
                ciphering: CipheringAlgorithm::Eea2,
                integrity: IntegrityAlgorithm::Eia2,
            },
            ksi: 0,
            replayed_ue_security_capabilities: UeSecurityCapability {
                raw: vec![ALL_EEA_MASK, ALL_EIA_MASK],
            },
            imeisv_request: None,
            replayed_nonce_ue: None,
            nonce_mme: None,
            replayed_ue_additional_security_capability: None,
        })
        .encode()
        .expect("smc");
        let smc_wire = mme_sec
            .protect_dl(SecurityHeaderType::IntegrityProtectedNewSecCtx, &smc_plain)
            .expect("protect smc");
        let smc_comp = ue.handle_security_mode_command(&smc_wire).expect("ue smc");
        mme_sec.unprotect_ul(&smc_comp).expect("mme smc comp");

        let ue_enb_id = ue.enb_ue_s1ap_id.value();

        let server_task = tokio::spawn(async move {
            let assoc = listener.accept().await.expect("accept enb");

            async fn rx(assoc: &dyn SctpAssociation) -> (u16, S1apPdu) {
                let m = assoc.recv().await.expect("server recv");
                (m.stream_id, S1apPdu::decode(&m.payload).expect("decode"))
            }
            async fn tx(assoc: &dyn SctpAssociation, stream: u16, pdu: &S1apPdu) {
                assoc
                    .send(SctpMessage::s1ap(stream, pdu.encode().expect("encode")))
                    .await
                    .expect("server send");
            }

            // 1. E-RABSetupRequest -> expect E-RABSetupResponse + UplinkNASTransport(ActivateDedicatedAccept)
            let act_nas_plain = EsmMessage::ActivateDedicatedEpsBearerContextRequest(
                mme_nas::ActivateDedicatedEpsBearerContextRequest {
                    ebi: 6,
                    pti: 0,
                    linked_ebi: 5,
                    eps_qos: EpsQualityOfService::non_gbr(1),
                    tft: mme_nas::TrafficFlowTemplate::new(vec![0x20]).expect("tft"),
                    transaction_identifier: None,
                    negotiated_qos: None,
                    negotiated_llc_sapi: None,
                    radio_priority: None,
                    packet_flow_id: None,
                    pco: None,
                    epco: None,
                },
            )
            .encode()
            .expect("act ded");
            let act_nas_wire = mme_sec
                .protect_dl(
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    &act_nas_plain,
                )
                .expect("protect act ded");

            let setup_req = mme_s1ap::ERabSetupRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: ue_enb_id,
                ue_ambr: None,
                e_rabs_to_be_setup: vec![mme_s1ap::ERabToBeSetupItemBearerSuReq {
                    e_rab_id: 6,
                    qos: ERabLevelQosParameters {
                        qci: 1,
                        arp_priority: 2,
                        pre_emption_capability: false,
                        pre_emption_vulnerability: false,
                        gbr_qos: None,
                    },
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                    gtp_teid: GtpTeid(ded_mme_ul_teid.value()),
                    nas_pdu: S1apNasPdu::new(act_nas_wire),
                }],
            };
            tx(assoc.as_ref(), 1, &setup_req.to_pdu()).await;

            let (_, pdu) = rx(assoc.as_ref()).await;
            let setup_resp =
                mme_s1ap::ERabSetupResponse::from_pdu(&pdu).expect("ERabSetupResponse");
            assert_eq!(setup_resp.e_rabs_setup.as_ref().expect("setup list").len(), 1);
            assert_eq!(
                setup_resp.e_rabs_setup.as_ref().expect("setup list")[0].gtp_teid,
                GtpTeid(ded_enb_dl_teid.value())
            );

            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_acc = UplinkNasTransport::from_pdu(&pdu).expect("UL ActivateDedicatedAccept");
            let unprot = mme_sec
                .unprotect_ul(ul_acc.nas_pdu.as_bytes())
                .expect("unprot ded accept");
            assert!(matches!(
                unprot.pdu,
                PlainNasMessage::Esm(EsmMessage::ActivateDedicatedEpsBearerContextAccept(_))
            ));

            // 2. E-RABModifyRequest -> expect E-RABModifyResponse
            let mod_req = mme_s1ap::ERabModifyRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: ue_enb_id,
                ue_ambr: None,
                e_rabs_to_be_modified: vec![mme_s1ap::ERabToBeModifiedItemBearerModReq {
                    e_rab_id: 6,
                    qos: ERabLevelQosParameters {
                        qci: 2,
                        arp_priority: 3,
                        pre_emption_capability: false,
                        pre_emption_vulnerability: true,
                        gbr_qos: None,
                    },
                    nas_pdu: S1apNasPdu::new(bytes::Bytes::from_static(&[0x01, 0x02])),
                }],
            };
            tx(assoc.as_ref(), 1, &mod_req.to_pdu()).await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let mod_resp =
                mme_s1ap::ERabModifyResponse::from_pdu(&pdu).expect("ERabModifyResponse");
            assert_eq!(
                mod_resp.e_rabs_modified.as_ref().expect("modified")[0].e_rab_id,
                6
            );

            // 3. E-RABReleaseCommand (with DeactivateEpsBearerContextRequest NAS) -> ReleaseResponse + UL Accept
            let deact_plain = EsmMessage::DeactivateEpsBearerContextRequest(
                mme_nas::DeactivateEpsBearerContextRequest {
                    ebi: 6,
                    pti: 0,
                    esm_cause: mme_nas::EsmCause::REGULAR_DEACTIVATION,
                    pco: None,
                    back_off_timer: None,
                    epco: None,
                },
            )
            .encode()
            .expect("deact");
            let deact_wire = mme_sec
                .protect_dl(
                    SecurityHeaderType::IntegrityProtectedAndCiphered,
                    &deact_plain,
                )
                .expect("protect deact");

            let rel_cmd = mme_s1ap::ERabReleaseCommand {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: ue_enb_id,
                ue_ambr: None,
                e_rabs_to_be_released: vec![mme_s1ap::ERabItem {
                    e_rab_id: 6,
                    cause: Cause::Nas(CauseNas::NormalRelease),
                }],
                nas_pdu: Some(S1apNasPdu::new(deact_wire)),
            };
            tx(assoc.as_ref(), 1, &rel_cmd.to_pdu()).await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let rel_resp =
                mme_s1ap::ERabReleaseResponse::from_pdu(&pdu).expect("ERabReleaseResponse");
            assert_eq!(
                rel_resp.e_rabs_released.as_ref().expect("released")[0].e_rab_id,
                6
            );
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ul_deact = UplinkNasTransport::from_pdu(&pdu).expect("UL DeactAccept");
            let unprot_deact = mme_sec
                .unprotect_ul(ul_deact.nas_pdu.as_bytes())
                .expect("unprot deact");
            assert!(matches!(
                unprot_deact.pdu,
                PlainNasMessage::Esm(EsmMessage::DeactivateEpsBearerContextAccept(_))
            ));

            // 4. E-RABReleaseIndication from eNB
            let (_, pdu) = rx(assoc.as_ref()).await;
            let rel_ind =
                mme_s1ap::ERabReleaseIndication::from_pdu(&pdu).expect("ERabReleaseIndication");
            assert_eq!(rel_ind.e_rabs_released[0].e_rab_id, 6);

            // 5. UEContextModificationRequest -> UEContextModificationResponse
            let ucm_req = mme_s1ap::UeContextModificationRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: ue_enb_id,
                security_key: None,
                subscriber_profile_id_for_rfp: Some(7),
                ue_ambr: None,
                ue_security_capabilities: None,
                nr_ue_security_capabilities: None,
            };
            tx(assoc.as_ref(), 1, &ucm_req.to_pdu()).await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ucm_resp = mme_s1ap::UeContextModificationResponse::from_pdu(&pdu)
                .expect("UeContextModificationResponse");
            assert_eq!(ucm_resp.mme_ue_s1ap_id, mme_ue_id.value());

            // 6. ENBConfigurationUpdate -> ENBConfigurationUpdateAcknowledge
            let (_, pdu) = rx(assoc.as_ref()).await;
            let enb_upd = mme_s1ap::EnbConfigurationUpdate::from_pdu(&pdu)
                .expect("EnbConfigurationUpdate");
            assert_eq!(enb_upd.enb_name.as_deref(), Some("Renamed-MeNB-99"));
            tx(
                assoc.as_ref(),
                0,
                &mme_s1ap::EnbConfigurationUpdateAcknowledge::default().to_pdu(),
            )
            .await;

            // 7. MMEConfigurationUpdate -> MMEConfigurationUpdateAcknowledge
            let mme_upd = mme_s1ap::MmeConfigurationUpdate {
                mme_name: Some("Updated-MME".to_string()),
                served_gummeis: None,
                relative_mme_capacity: Some(200),
            };
            tx(assoc.as_ref(), 0, &mme_upd.to_pdu()).await;
            let (_, pdu) = rx(assoc.as_ref()).await;
            let _mme_ack = mme_s1ap::MmeConfigurationUpdateAcknowledge::from_pdu(&pdu)
                .expect("MmeConfigurationUpdateAcknowledge");

            // 8. NASNonDeliveryIndication
            let (_, pdu) = rx(assoc.as_ref()).await;
            let ndi = mme_s1ap::NasNonDeliveryIndication::from_pdu(&pdu)
                .expect("NasNonDeliveryIndication");
            assert_eq!(ndi.nas_pdu.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);

            // 9. OverloadStart / OverloadStop
            tx(
                assoc.as_ref(),
                0,
                &mme_s1ap::OverloadStart {
                    overload_response: mme_s1ap::OverloadResponse::OverloadAction(
                        mme_s1ap::OverloadAction::RejectRrcCrNonEmergencyMoDt,
                    ),
                }
                .to_pdu(),
            )
            .await;
            tx(assoc.as_ref(), 0, &mme_s1ap::OverloadStop.to_pdu()).await;

            // 10. SecondaryRATDataUsageReport
            let (_, pdu) = rx(assoc.as_ref()).await;
            let usage = mme_s1ap::SecondaryRatDataUsageReport::from_pdu(&pdu)
                .expect("SecondaryRatDataUsageReport");
            assert_eq!(usage.secondary_rat_data_usage_report_list.len(), 1);
            assert_eq!(usage.secondary_rat_data_usage_report_list[0].e_rab_id, 5);
            assert_eq!(
                usage.secondary_rat_data_usage_report_list[0].e_rab_usage_report_list[0]
                    .usage_count_ul,
                123_456
            );
            assert_eq!(
                usage.secondary_rat_data_usage_report_list[0].e_rab_usage_report_list[0]
                    .usage_count_dl,
                654_321
            );

            let _ = assoc.recv().await;
        });

        let client_assoc =
            UserspaceSctpClient::connect(hub.bind(enb_sctp_addr), mme_sctp_addr, sctp_cfg)
                .await
                .expect("connect enb");
        let menb_peer = SimGtpuPeer::bind_loopback(true).await.expect("bind menb");
        let mut client = SimEnbClient::new(
            SimEnbConfig::macro_default(plmn, 0x00105, 1)
                .with_mme_gtpu_port(mme_udp_port)
                .with_timeout(Duration::from_secs(3)),
            Box::new(client_assoc),
            menb_peer,
        );

        // 1. E-RABSetupRequest + verify live GTP-U echo on dedicated bearer TEID!
        let pdu = client
            .recv_next_pdu(Duration::from_secs(2))
            .await
            .expect("recv ERabSetupRequest");
        let setup_req = mme_s1ap::ERabSetupRequest::from_pdu(&pdu).expect("decode setup req");
        let setup_resp = client
            .handle_erab_setup_request(&setup_req, &mut ue, ded_enb_dl_teid)
            .await
            .expect("handle_erab_setup_request");
        assert_eq!(setup_resp.e_rabs_setup.as_ref().expect("setup").len(), 1);
        let ded_ebi = mme_common::Ebi::new(6).expect("ebi 6");
        assert_eq!(
            ue.dedicated_bearers
                .get(&ded_ebi)
                .and_then(|b| b.local_dl_teid),
            Some(ded_enb_dl_teid)
        );

        // Verify dedicated bearer GTP-U echo route works over real UDP!
        let inner_icmp = build_ipv4_icmp_echo_request(
            Ipv4Addr::new(10, 45, 0, 1),
            Ipv4Addr::new(10, 45, 0, 11),
            0x0066,
            1,
            b"ded-bearer-ping",
        )
        .expect("icmp");
        mme_udp
            .send_to(
                &GtpuPacket::g_pdu(ded_enb_dl_teid, inner_icmp).encode(),
                client.menb_gtpu().local_addr(),
            )
            .await
            .expect("send ded gpdu");
        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), mme_udp.recv_from(&mut rx_buf))
            .await
            .expect("ded echo timeout")
            .expect("recv ded echo");
        let echoed = GtpuPacket::decode(&rx_buf[..n]).expect("decode echoed");
        assert_eq!(echoed.header.teid, ded_mme_ul_teid);

        // 2. E-RABModifyRequest
        let pdu = client
            .recv_next_pdu(Duration::from_secs(2))
            .await
            .expect("recv ERabModifyRequest");
        let mod_req = mme_s1ap::ERabModifyRequest::from_pdu(&pdu).expect("decode mod req");
        client
            .handle_erab_modify_request(&mod_req)
            .await
            .expect("handle_erab_modify_request");

        // 3. E-RABReleaseCommand
        let pdu = client
            .recv_next_pdu(Duration::from_secs(2))
            .await
            .expect("recv ERabReleaseCommand");
        let rel_cmd = mme_s1ap::ERabReleaseCommand::from_pdu(&pdu).expect("decode rel cmd");
        client
            .handle_erab_release_command(&rel_cmd, &mut ue)
            .await
            .expect("handle_erab_release_command");
        assert!(!ue.dedicated_bearers.contains_key(&ded_ebi));

        // 4. E-RABReleaseIndication
        client
            .send_erab_release_indication(
                &ue,
                ded_ebi,
                Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
            )
            .await
            .expect("send_erab_release_indication");

        // 5. UEContextModificationRequest
        let pdu = client
            .recv_next_pdu(Duration::from_secs(2))
            .await
            .expect("recv UEContextModificationRequest");
        let ucm_req =
            mme_s1ap::UeContextModificationRequest::from_pdu(&pdu).expect("decode ucm req");
        client
            .handle_ue_context_modification_request(&ucm_req)
            .await
            .expect("handle_ue_context_modification_request");

        // 6. ENBConfigurationUpdate
        client
            .send_enb_configuration_update(Some("Renamed-MeNB-99".to_string()))
            .await
            .expect("send_enb_configuration_update");
        assert_eq!(client.config().enb_name.as_deref(), Some("Renamed-MeNB-99"));

        // 7. MMEConfigurationUpdate
        let pdu = client
            .recv_next_pdu(Duration::from_secs(2))
            .await
            .expect("recv MMEConfigurationUpdate");
        let mme_upd =
            mme_s1ap::MmeConfigurationUpdate::from_pdu(&pdu).expect("decode mme cfg upd");
        client
            .handle_mme_configuration_update(&mme_upd)
            .await
            .expect("handle_mme_configuration_update");
        assert_eq!(client.mme_name(), Some("Updated-MME"));
        assert_eq!(client.relative_mme_capacity(), Some(200));

        // 8. NASNonDeliveryIndication
        client
            .send_nas_non_delivery_indication(
                &ue,
                bytes::Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
                Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
            )
            .await
            .expect("send_nas_non_delivery_indication");

        // 9. OverloadStart & OverloadStop
        assert!(!client.is_overloaded());
        client
            .wait_overload_start()
            .await
            .expect("wait_overload_start");
        assert!(client.is_overloaded());
        assert_eq!(
            client.overload_action(),
            Some(mme_s1ap::OverloadAction::RejectRrcCrNonEmergencyMoDt)
        );
        client
            .wait_overload_stop()
            .await
            .expect("wait_overload_stop");
        assert!(!client.is_overloaded());

        // 10. SecondaryRATDataUsageReport
        client
            .send_secondary_rat_data_usage_report(&ue, mme_common::Ebi::DEFAULT, 123_456, 654_321)
            .await
            .expect("send_secondary_rat_data_usage_report");

        client.shutdown().await.expect("shutdown");
        server_task.await.expect("server task ok");
    }

    #[tokio::test]
    async fn sim_enb_client_dual_enb_s1_handover_and_cancel_flow() {
        let plmn = PlmnId::parse("001", "01").expect("plmn");
        let mme_ue_id = mme_common::MmeUeS1apId(999);
        let target_enb_ue_id = EnbUeS1apId::new(202).expect("target enb ue id");
        let mme_ul_teid = Teid(0x7200_0005);
        let target_dl_teid = Teid(0x2200_0005);

        let mme_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mme udp");
        let mme_udp_port = mme_udp.local_addr().expect("mme udp addr").port();

        let hub = Arc::new(MemoryHub::new());
        let mme_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 36421));
        let src_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40021));
        let tgt_sctp_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40022));
        let sctp_cfg = UserspaceSctpConfig::default();

        let listener = UserspaceSctpListener::bind(hub.bind(mme_sctp_addr), sctp_cfg.clone())
            .expect("bind sctp listener");

        let mut ue = make_milenage_ue(0);
        ue.mme_ue_s1ap_id = Some(mme_ue_id);

        let target_cfg = SimEnbConfig::macro_default(plmn, 0x00202, 2)
            .with_enb_name("Target-eNB-02")
            .with_mme_gtpu_port(mme_udp_port)
            .with_timeout(Duration::from_secs(3));
        let target_global_id = target_cfg.global_enb_id();
        let target_tai = target_cfg.tai();

        let server_task = tokio::spawn(async move {
            let src_assoc = listener.accept().await.expect("accept src enb");
            let tgt_assoc = listener.accept().await.expect("accept tgt enb");

            async fn rx(assoc: &dyn SctpAssociation) -> (u16, S1apPdu) {
                let m = assoc.recv().await.expect("server recv");
                (m.stream_id, S1apPdu::decode(&m.payload).expect("decode"))
            }
            async fn tx(assoc: &dyn SctpAssociation, stream: u16, pdu: &S1apPdu) {
                assoc
                    .send(SctpMessage::s1ap(stream, pdu.encode().expect("encode")))
                    .await
                    .expect("server send");
            }

            // Phase A: Full S1 Handover Source -> MME -> Target -> MME -> Source
            let (st_src, pdu) = rx(src_assoc.as_ref()).await;
            let ho_reqd = mme_s1ap::HandoverRequired::from_pdu(&pdu).expect("HandoverRequired");
            assert_eq!(ho_reqd.mme_ue_s1ap_id, mme_ue_id.value());
            assert!(!ho_reqd.source_to_target_transparent_container.is_empty());

            // Forward HandoverRequest to Target eNB
            let ho_req = mme_s1ap::HandoverRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                handover_type: ho_reqd.handover_type,
                cause: ho_reqd.cause,
                ue_ambr: mme_s1ap::UeAggregateMaximumBitrate {
                    dl: 1_000_000_000,
                    ul: 500_000_000,
                    extended_dl: None,
                    extended_ul: None,
                },
                e_rabs_to_be_setup: vec![mme_s1ap::ERabToBeSetupItemHoReq {
                    e_rab_id: 5,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::LOCALHOST),
                    gtp_teid: GtpTeid(mme_ul_teid.value()),
                    qos: ERabLevelQosParameters {
                        qci: 9,
                        arp_priority: 1,
                        pre_emption_capability: false,
                        pre_emption_vulnerability: true,
                        gbr_qos: None,
                    },
                }],
                source_to_target_transparent_container: ho_reqd
                    .source_to_target_transparent_container,
                ue_security_capabilities: mme_s1ap::UeSecurityCapabilities {
                    encryption_algorithms: 0xE000,
                    integrity_algorithms: 0xE000,
                },
                handover_restriction_list: None,
                security_context: SecurityContext {
                    next_hop_chaining_count: 1,
                    next_hop_parameter: [0xAB; 32],
                },
            };
            tx(tgt_assoc.as_ref(), 1, &ho_req.to_pdu()).await;

            // Receive HandoverRequestAcknowledge from Target eNB
            let (st_tgt, pdu) = rx(tgt_assoc.as_ref()).await;
            let ho_ack = mme_s1ap::HandoverRequestAcknowledge::from_pdu(&pdu)
                .expect("HandoverRequestAcknowledge");
            assert_eq!(ho_ack.enb_ue_s1ap_id, target_enb_ue_id.value());
            assert_eq!(ho_ack.e_rabs_admitted[0].gtp_teid, GtpTeid(target_dl_teid.value()));

            // Send HandoverCommand to Source eNB
            let ho_cmd = mme_s1ap::HandoverCommand {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: ho_reqd.enb_ue_s1ap_id,
                handover_type: mme_s1ap::HandoverType::IntraLte,
                e_rabs_subject_to_data_forwarding: None,
                e_rabs_to_release: None,
                target_to_source_transparent_container: ho_ack
                    .target_to_source_transparent_container,
                criticality_diagnostics: None,
            };
            tx(src_assoc.as_ref(), st_src, &ho_cmd.to_pdu()).await;

            // Source sends ENBStatusTransfer -> MME forwards MMEStatusTransfer to Target
            let (_, pdu) = rx(src_assoc.as_ref()).await;
            let enb_st = mme_s1ap::EnbStatusTransfer::from_pdu(&pdu).expect("EnbStatusTransfer");
            assert_eq!(
                enb_st.status_transfer_container.bearers_subject_to_status_transfer[0]
                    .ul_count_value
                    .pdcp_sn,
                101
            );
            assert_eq!(
                enb_st.status_transfer_container.bearers_subject_to_status_transfer[0]
                    .dl_count_value
                    .pdcp_sn,
                202
            );
            let mme_st = mme_s1ap::MmeStatusTransfer {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: target_enb_ue_id.value(),
                status_transfer_container: enb_st.status_transfer_container,
            };
            tx(tgt_assoc.as_ref(), st_tgt, &mme_st.to_pdu()).await;

            // Target sends HandoverNotify
            let (_, pdu) = rx(tgt_assoc.as_ref()).await;
            let notify = mme_s1ap::HandoverNotify::from_pdu(&pdu).expect("HandoverNotify");
            assert_eq!(notify.enb_ue_s1ap_id, target_enb_ue_id.value());
            assert_eq!(notify.tai, target_tai);

            // Phase B: HandoverCancel -> HandoverCancelAcknowledge on Source eNB
            let (st_cancel, pdu) = rx(src_assoc.as_ref()).await;
            let cancel = mme_s1ap::HandoverCancel::from_pdu(&pdu).expect("HandoverCancel");
            tx(
                src_assoc.as_ref(),
                st_cancel,
                &mme_s1ap::HandoverCancelAcknowledge {
                    mme_ue_s1ap_id: cancel.mme_ue_s1ap_id,
                    enb_ue_s1ap_id: cancel.enb_ue_s1ap_id,
                    criticality_diagnostics: None,
                }
                .to_pdu(),
            )
            .await;

            let _ = src_assoc.recv().await;
            let _ = tgt_assoc.recv().await;
        });

        let src_assoc =
            UserspaceSctpClient::connect(hub.bind(src_sctp_addr), mme_sctp_addr, sctp_cfg.clone())
                .await
                .expect("connect src");
        let tgt_assoc =
            UserspaceSctpClient::connect(hub.bind(tgt_sctp_addr), mme_sctp_addr, sctp_cfg)
                .await
                .expect("connect tgt");

        let src_peer = SimGtpuPeer::bind_loopback(true).await.expect("src peer");
        let tgt_peer = SimGtpuPeer::bind_loopback(true).await.expect("tgt peer");

        let mut src_enb = SimEnbClient::new(
            SimEnbConfig::macro_default(plmn, 0x00101, 1)
                .with_enb_name("Source-eNB-01")
                .with_mme_gtpu_port(mme_udp_port)
                .with_timeout(Duration::from_secs(3)),
            Box::new(src_assoc),
            src_peer,
        );
        let mut tgt_enb = SimEnbClient::new(target_cfg, Box::new(tgt_assoc), tgt_peer);

        // 1. Source sends HandoverRequired
        src_enb
            .send_handover_required(&ue, target_global_id, target_tai)
            .await
            .expect("send_handover_required");

        // 2. Target receives HandoverRequest & accepts it
        let ho_req = tgt_enb
            .wait_handover_request()
            .await
            .expect("wait_handover_request");
        let ho_ack = tgt_enb
            .accept_handover_request(&ho_req, target_enb_ue_id, target_dl_teid)
            .await
            .expect("accept_handover_request");
        assert_eq!(ho_ack.e_rabs_admitted.len(), 1);

        // Verify live GTP-U uplink echo route was registered on target eNB!
        let ping = build_ipv4_icmp_echo_request(
            Ipv4Addr::new(10, 45, 0, 1),
            Ipv4Addr::new(10, 45, 0, 22),
            0x0099,
            1,
            b"ho-target-ping",
        )
        .expect("icmp");
        mme_udp
            .send_to(
                &GtpuPacket::g_pdu(target_dl_teid, ping).encode(),
                tgt_enb.menb_gtpu().local_addr(),
            )
            .await
            .expect("send target gpdu");
        let mut rx_buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), mme_udp.recv_from(&mut rx_buf))
            .await
            .expect("target echo timeout")
            .expect("recv target echo");
        assert_eq!(GtpuPacket::decode(&rx_buf[..n]).expect("gpdu").header.teid, mme_ul_teid);

        // 3. Source receives HandoverCommand & sends ENBStatusTransfer
        let ho_cmd = src_enb
            .wait_handover_command()
            .await
            .expect("wait_handover_command");
        assert!(!ho_cmd.target_to_source_transparent_container.is_empty());

        src_enb
            .send_enb_status_transfer(&ue, 101, 202)
            .await
            .expect("send_enb_status_transfer");

        // 4. Target receives MMEStatusTransfer & sends HandoverNotify
        let mme_st = tgt_enb
            .wait_mme_status_transfer()
            .await
            .expect("wait_mme_status_transfer");
        assert_eq!(
            mme_st.status_transfer_container.bearers_subject_to_status_transfer[0]
                .dl_count_value
                .pdcp_sn,
            202
        );
        tgt_enb
            .send_handover_notify(mme_ue_id, target_enb_ue_id)
            .await
            .expect("send_handover_notify");

        // 5. Source HandoverCancel -> HandoverCancelAcknowledge
        let cancel_ack = src_enb
            .send_handover_cancel(&ue, Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled))
            .await
            .expect("send_handover_cancel");
        assert_eq!(cancel_ack.mme_ue_s1ap_id, mme_ue_id.value());

        src_enb.shutdown().await.expect("src shutdown");
        tgt_enb.shutdown().await.expect("tgt shutdown");
        server_task.await.expect("server ok");
    }
}
