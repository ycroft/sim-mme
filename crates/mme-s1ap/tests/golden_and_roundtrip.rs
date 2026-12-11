//! Golden 3GPP TS 36.413 APER bit-for-bit verification, full procedure round-trips,
//! unknown IE / fault-injection hook tests, and panic-free fuzzing of malformed inputs.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use bytes::Bytes;
use mme_s1ap::{
    Cause, CauseMisc, CauseNas, CauseProtocol, CauseRadioNetwork, CauseTransport, CnDomain,
    Criticality, CriticalityDiagnostics, CriticalityDiagnosticsIeItem, DownlinkNasTransport,
    ERabItem, ERabLevelQosParameters, ERabModificationConfirm, ERabModificationIndication,
    ERabModifyItemBearerModConf, ERabSetupItemCtxtSuRes, ERabToBeModifiedItemBearerModInd,
    ERabToBeSetupItemCtxtSuReq, ERabToBeSwitchedDlItem, ERabToBeSwitchedUlItem, EnbId,
    ErrorIndication, EutranCgi, ForbiddenInterRats, ForbiddenLaItem, ForbiddenTaItem, GbrQosInfo,
    GlobalEnbId, GtpTeid, Gummei, HandoverRestrictionList, IeValue, InitialContextSetupFailure,
    InitialContextSetupRequest, InitialContextSetupResponse, InitialUeMessage, NasPdu,
    NrUeSecurityCapabilities, Paging, PagingDrx, PathSwitchRequest, PathSwitchRequestAcknowledge,
    PduChoice, PlmnId, ProcedureCode, ProtocolIeField, ProtocolIeId, Reset, ResetAcknowledge,
    ResetType, RrcEstablishmentCause, S1SetupFailure, S1SetupRequest, S1SetupResponse, S1apIe,
    S1apPdu, STmsi, SecurityContext, SecurityKey, ServedGummeiItem, SupportedTaItem, Tai,
    TimeToWait, TransportLayerAddress, TriggeringMessage, TypeOfError, UeAggregateMaximumBitrate,
    UeAssociatedLogicalS1ConnectionItem, UeCapabilityInfoIndication, UeContextReleaseCommand,
    UeContextReleaseComplete, UeContextReleaseRequest, UeIdentityIndexValue, UePagingId,
    UeS1apIdPair, UeS1apIds, UeSecurityCapabilities, UplinkNasTransport,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldenFile {
    vectors: Vec<GoldenVector>,
}

#[derive(Debug, Deserialize)]
struct GoldenVector {
    name: String,
    procedure_code: u8,
    hex: String,
    length_bytes: usize,
}

fn load_golden_vectors() -> Vec<GoldenVector> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("../../kb/vectors/s1ap/s1ap_golden.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read golden file {}: {e}", path.display()));
    let parsed: GoldenFile = serde_json::from_str(&raw).expect("valid s1ap_golden.json");
    assert_eq!(parsed.vectors.len(), 7, "expected 7 golden vectors");
    parsed.vectors
}

#[test]
fn golden_vectors_decode_and_roundtrip_bit_for_bit() {
    let vectors = load_golden_vectors();
    let plmn_001_01 = PlmnId::parse("001", "01").unwrap();

    for vec in &vectors {
        let expected_bytes = hex::decode(&vec.hex)
            .unwrap_or_else(|e| panic!("invalid hex in {}: {e}", vec.name));
        assert_eq!(
            expected_bytes.len(),
            vec.length_bytes,
            "length mismatch for {}",
            vec.name
        );

        // 1. Decode into S1apPdu and verify bit-for-bit re-encoding
        let pdu = S1apPdu::decode(&expected_bytes)
            .unwrap_or_else(|e| panic!("failed to decode golden vector {}: {e}", vec.name));
        assert_eq!(pdu.procedure_code(), vec.procedure_code);

        // Ensure every IE in all 7 golden vectors decoded as Typed (no fallback to Raw)
        for ie in pdu.ies() {
            assert!(
                ie.value.as_typed().is_some(),
                "IE id={} in golden vector {} unexpectedly decoded as Raw",
                ie.id,
                vec.name
            );
        }

        let reencoded = pdu
            .encode()
            .unwrap_or_else(|e| panic!("failed to re-encode golden vector {}: {e}", vec.name));
        assert_eq!(
            hex::encode(&reencoded),
            vec.hex,
            "BIT-FOR-BIT mismatch on S1apPdu round-trip for {}",
            vec.name
        );

        // 2. Verify strongly-typed message parser + builder round-trip bit-for-bit
        let rebuilt = match vec.name.as_str() {
            "S1SetupRequest" => {
                let msg = S1SetupRequest::from_pdu(&pdu).unwrap();
                assert_eq!(
                    msg.global_enb_id,
                    GlobalEnbId {
                        plmn: plmn_001_01,
                        enb_id: EnbId::Macro(0x00102),
                    }
                );
                assert_eq!(msg.enb_name.as_deref(), Some("eNB-0102"));
                assert_eq!(
                    msg.supported_tas,
                    vec![SupportedTaItem {
                        tac: 1,
                        broadcast_plmns: vec![plmn_001_01],
                    }]
                );
                assert_eq!(msg.default_paging_drx, PagingDrx::V128);
                msg.to_pdu()
            }
            "S1SetupResponse" => {
                let msg = S1SetupResponse::from_pdu(&pdu).unwrap();
                assert_eq!(msg.mme_name.as_deref(), Some("MME-SIM1"));
                assert_eq!(
                    msg.served_gummeis,
                    vec![ServedGummeiItem {
                        served_plmns: vec![plmn_001_01],
                        served_group_ids: vec![1],
                        served_mmecs: vec![1],
                    }]
                );
                assert_eq!(msg.relative_mme_capacity, 255);
                msg.to_pdu()
            }
            "DownlinkNASTransport_AuthRequest" => {
                let msg = DownlinkNasTransport::from_pdu(&pdu).unwrap();
                assert_eq!(msg.mme_ue_s1ap_id, 1);
                assert_eq!(msg.enb_ue_s1ap_id, 2);
                assert_eq!(msg.nas_pdu.as_bytes().len(), 36);
                assert_eq!(msg.nas_pdu.as_bytes()[0], 0x07);
                assert_eq!(msg.nas_pdu.as_bytes()[1], 0x52);
                msg.to_pdu()
            }
            "UplinkNASTransport_AuthResponse" => {
                let msg = UplinkNasTransport::from_pdu(&pdu).unwrap();
                assert_eq!(msg.mme_ue_s1ap_id, 1);
                assert_eq!(msg.enb_ue_s1ap_id, 2);
                assert_eq!(msg.nas_pdu.as_bytes().len(), 11);
                assert_eq!(
                    msg.eutran_cgi,
                    EutranCgi {
                        plmn: plmn_001_01,
                        cell_id: 0x0010201,
                    }
                );
                assert_eq!(msg.tai, Tai::new(plmn_001_01, 1));
                msg.to_pdu()
            }
            "UEContextReleaseCommand_NasDetach" => {
                let msg = UeContextReleaseCommand::from_pdu(&pdu).unwrap();
                assert_eq!(
                    msg.ue_s1ap_ids,
                    UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: 1,
                        enb_ue_s1ap_id: 2,
                    })
                );
                assert_eq!(msg.cause, Cause::Nas(CauseNas::Detach));
                msg.to_pdu()
            }
            "Paging_STMSI_PS" => {
                let msg = Paging::from_pdu(&pdu).unwrap();
                assert_eq!(msg.ue_identity_index_value, UeIdentityIndexValue(277));
                assert_eq!(
                    msg.ue_paging_id,
                    UePagingId::STmsi(STmsi {
                        mmec: 1,
                        m_tmsi: 0xc000_0001,
                    })
                );
                assert_eq!(msg.paging_drx, None);
                assert_eq!(msg.cn_domain, CnDomain::Ps);
                assert_eq!(msg.tai_list, vec![Tai::new(plmn_001_01, 1)]);
                msg.to_pdu()
            }
            "E-RABModificationIndication_ENDC_Option3x" => {
                let msg = ERabModificationIndication::from_pdu(&pdu).unwrap();
                assert_eq!(msg.mme_ue_s1ap_id, 1);
                assert_eq!(msg.enb_ue_s1ap_id, 2);
                assert_eq!(
                    msg.e_rabs_to_be_modified,
                    vec![ERabToBeModifiedItemBearerModInd {
                        e_rab_id: 5,
                        transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                            10, 10, 0, 50
                        )),
                        dl_gtp_teid: GtpTeid(0x5678_9abc),
                    }]
                );
                msg.to_pdu()
            }
            other => panic!("unexpected golden vector name: {other}"),
        };

        let rebuilt_bytes = rebuilt.encode().unwrap();
        assert_eq!(
            hex::encode(&rebuilt_bytes),
            vec.hex,
            "BIT-FOR-BIT mismatch on typed builder round-trip for {}",
            vec.name
        );
    }
}

#[test]
fn initial_context_setup_full_endc_roundtrip() {
    let plmn = PlmnId::parse("001", "01").unwrap();
    let eq_plmn = PlmnId::parse("310", "410").unwrap();
    let req = InitialContextSetupRequest {
        mme_ue_s1ap_id: 0x0102_0304,
        enb_ue_s1ap_id: 0x00AB_CDEF,
        ue_ambr: UeAggregateMaximumBitrate::with_extended(
            10_000_000_000,
            2_000_000_000,
            Some(25_000_000_000),
            Some(12_000_000_000),
        ),
        e_rabs_to_be_setup: vec![
            ERabToBeSetupItemCtxtSuReq {
                e_rab_id: 5,
                qos: ERabLevelQosParameters {
                    qci: 9,
                    arp_priority: 15,
                    pre_emption_capability: false,
                    pre_emption_vulnerability: true,
                    gbr_qos: None,
                },
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    192, 168, 10, 1,
                )),
                gtp_teid: GtpTeid(0x1122_3344),
                nas_pdu: Some(Bytes::from_static(&[0x27, 0x01, 0x02, 0x03, 0x04, 0x05])),
            },
            ERabToBeSetupItemCtxtSuReq {
                e_rab_id: 6,
                qos: ERabLevelQosParameters {
                    qci: 1,
                    arp_priority: 2,
                    pre_emption_capability: true,
                    pre_emption_vulnerability: false,
                    gbr_qos: Some(GbrQosInfo {
                        max_bitrate_dl: 256_000,
                        max_bitrate_ul: 256_000,
                        guaranteed_bitrate_dl: 64_000,
                        guaranteed_bitrate_ul: 64_000,
                    }),
                },
                transport_layer_address: TransportLayerAddress::from_ipv6(Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
                )),
                gtp_teid: GtpTeid(0xDEAD_BEEF),
                nas_pdu: None,
            },
        ],
        ue_security_capabilities: UeSecurityCapabilities {
            encryption_algorithms: 0xE000,
            integrity_algorithms: 0xE000,
        },
        security_key: SecurityKey([0xA5; 32]),
        handover_restriction_list: Some(HandoverRestrictionList {
            serving_plmn: plmn,
            equivalent_plmns: Some(vec![eq_plmn]),
            forbidden_tas: Some(vec![ForbiddenTaItem {
                plmn,
                forbidden_tacs: vec![10, 20],
            }]),
            forbidden_las: Some(vec![ForbiddenLaItem {
                plmn: eq_plmn,
                forbidden_lacs: vec![100],
            }]),
            forbidden_inter_rats: Some(ForbiddenInterRats::GeranAndUtran),
            nr_restriction_in_eps_as_secondary_rat: true,
        }),
        ue_radio_capability: Some(Bytes::from_static(&[0xAA, 0xBB, 0xCC])),
        subscriber_profile_id_for_rfp: Some(42),
        nr_ue_security_capabilities: Some(NrUeSecurityCapabilities {
            nr_encryption_algorithms: 0xE000,
            nr_integrity_algorithms: 0xE000,
        }),
    };

    let bytes = req.to_pdu().encode().unwrap();
    let decoded_pdu = S1apPdu::decode(&bytes).unwrap();
    let decoded = InitialContextSetupRequest::from_pdu(&decoded_pdu).unwrap();
    assert_eq!(decoded, req);
    assert_eq!(decoded.to_pdu().encode().unwrap(), bytes);

    // Response
    let resp = InitialContextSetupResponse {
        mme_ue_s1ap_id: 0x0102_0304,
        enb_ue_s1ap_id: 0x00AB_CDEF,
        e_rabs_setup: vec![ERabSetupItemCtxtSuRes {
            e_rab_id: 5,
            transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(10, 0, 0, 2)),
            gtp_teid: GtpTeid(0x8877_6655),
        }],
        e_rabs_failed_to_setup: Some(vec![ERabItem {
            e_rab_id: 6,
            cause: Cause::RadioNetwork(CauseRadioNetwork::NotSupportedQciValue),
        }]),
    };
    let resp_bytes = resp.to_pdu().encode().unwrap();
    let resp_decoded =
        InitialContextSetupResponse::from_pdu(&S1apPdu::decode(&resp_bytes).unwrap()).unwrap();
    assert_eq!(resp_decoded, resp);

    // Failure
    let fail = InitialContextSetupFailure {
        mme_ue_s1ap_id: 10,
        enb_ue_s1ap_id: 20,
        cause: Cause::RadioNetwork(CauseRadioNetwork::RadioResourcesNotAvailable),
        criticality_diagnostics: Some(CriticalityDiagnostics {
            procedure_code: Some(ProcedureCode::InitialContextSetup.as_u8()),
            triggering_message: Some(TriggeringMessage::InitiatingMessage),
            procedure_criticality: Some(Criticality::Reject),
            ies_criticality_diagnostics: Some(vec![CriticalityDiagnosticsIeItem {
                ie_criticality: Criticality::Reject,
                ie_id: ProtocolIeId::SecurityKey.as_u16(),
                type_of_error: TypeOfError::Missing,
            }]),
        }),
    };
    let fail_bytes = fail.to_pdu().encode().unwrap();
    let fail_decoded =
        InitialContextSetupFailure::from_pdu(&S1apPdu::decode(&fail_bytes).unwrap()).unwrap();
    assert_eq!(fail_decoded, fail);
}

#[test]
fn initial_ue_path_switch_endc_confirm_and_mgmt_roundtrips() {
    let plmn = PlmnId::parse("460", "00").unwrap();

    // InitialUEMessage
    let init_ue = InitialUeMessage {
        enb_ue_s1ap_id: 42,
        nas_pdu: NasPdu::new(Bytes::from_static(&[0x07, 0x41, 0x71, 0x08, 0x09])),
        tai: Tai::new(plmn, 0x1234),
        eutran_cgi: EutranCgi {
            plmn,
            cell_id: 0x0123_4567,
        },
        rrc_establishment_cause: RrcEstablishmentCause::MoVoiceCall,
        s_tmsi: Some(STmsi {
            mmec: 0x05,
            m_tmsi: 0x1234_5678,
        }),
        gummei: Some(Gummei {
            plmn,
            mme_group_id: 0x8001,
            mme_code: 0x05,
        }),
    };
    let bytes = init_ue.to_pdu().encode().unwrap();
    assert_eq!(
        InitialUeMessage::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        init_ue
    );

    // PathSwitchRequest & PathSwitchRequestAcknowledge
    let ps_req = PathSwitchRequest {
        enb_ue_s1ap_id: 99,
        e_rabs_to_be_switched_dl: vec![ERabToBeSwitchedDlItem {
            e_rab_id: 5,
            transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(10, 1, 2, 3)),
            gtp_teid: GtpTeid(0x0102_0304),
        }],
        source_mme_ue_s1ap_id: 500,
        eutran_cgi: EutranCgi {
            plmn,
            cell_id: 0x0002_0001,
        },
        tai: Tai::new(plmn, 7),
        ue_security_capabilities: UeSecurityCapabilities {
            encryption_algorithms: 0xC000,
            integrity_algorithms: 0xC000,
        },
    };
    let bytes = ps_req.to_pdu().encode().unwrap();
    assert_eq!(
        PathSwitchRequest::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        ps_req
    );

    let ps_ack = PathSwitchRequestAcknowledge {
        mme_ue_s1ap_id: 500,
        enb_ue_s1ap_id: 99,
        ue_ambr: Some(UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000)),
        e_rabs_to_be_switched_ul: Some(vec![ERabToBeSwitchedUlItem {
            e_rab_id: 5,
            transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(10, 1, 2, 1)),
            gtp_teid: GtpTeid(0xABCD_0001),
        }]),
        e_rabs_to_be_released: None,
        security_context: SecurityContext {
            next_hop_chaining_count: 3,
            next_hop_parameter: [0x5A; 32],
        },
        criticality_diagnostics: None,
    };
    let bytes = ps_ack.to_pdu().encode().unwrap();
    assert_eq!(
        PathSwitchRequestAcknowledge::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        ps_ack
    );

    // E-RABModificationConfirm (EN-DC Option 3x)
    let mod_conf = ERabModificationConfirm {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        e_rabs_modified: Some(vec![ERabModifyItemBearerModConf { e_rab_id: 5 }]),
        e_rabs_failed_to_modify: Some(vec![ERabItem {
            e_rab_id: 7,
            cause: Cause::Transport(CauseTransport::TransportResourceUnavailable),
        }]),
        e_rabs_to_be_released: None,
    };
    let bytes = mod_conf.to_pdu().encode().unwrap();
    assert_eq!(
        ERabModificationConfirm::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        mod_conf
    );

    // S1SetupFailure
    let s1_fail = S1SetupFailure {
        cause: Cause::Misc(CauseMisc::UnknownPlmn),
        time_to_wait: Some(TimeToWait::V10s),
        criticality_diagnostics: None,
    };
    let bytes = s1_fail.to_pdu().encode().unwrap();
    assert_eq!(
        S1SetupFailure::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        s1_fail
    );

    // Reset (both S1Interface and PartOfS1Interface) & ResetAcknowledge
    for reset_type in [
        ResetType::S1Interface,
        ResetType::PartOfS1Interface(vec![
            UeAssociatedLogicalS1ConnectionItem {
                mme_ue_s1ap_id: Some(1),
                enb_ue_s1ap_id: Some(2),
            },
            UeAssociatedLogicalS1ConnectionItem {
                mme_ue_s1ap_id: Some(3),
                enb_ue_s1ap_id: None,
            },
        ]),
    ] {
        let rst = Reset {
            cause: Cause::Misc(CauseMisc::OmIntervention),
            reset_type,
        };
        let bytes = rst.to_pdu().encode().unwrap();
        assert_eq!(
            Reset::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
            rst
        );
    }

    let rst_ack = ResetAcknowledge {
        ue_associated_logical_s1_connection_list: Some(vec![UeAssociatedLogicalS1ConnectionItem {
            mme_ue_s1ap_id: Some(1),
            enb_ue_s1ap_id: Some(2),
        }]),
        criticality_diagnostics: None,
    };
    let bytes = rst_ack.to_pdu().encode().unwrap();
    assert_eq!(
        ResetAcknowledge::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        rst_ack
    );

    // ErrorIndication, UECapabilityInfoIndication, UEContextReleaseRequest/Complete
    let err_ind = ErrorIndication {
        mme_ue_s1ap_id: Some(10),
        enb_ue_s1ap_id: None,
        cause: Some(Cause::Protocol(CauseProtocol::SemanticError)),
        criticality_diagnostics: None,
    };
    let bytes = err_ind.to_pdu().encode().unwrap();
    assert_eq!(
        ErrorIndication::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        err_ind
    );

    let cap_ind = UeCapabilityInfoIndication {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        ue_radio_capability: Bytes::from_static(&[0x11, 0x22, 0x33, 0x44]),
    };
    let bytes = cap_ind.to_pdu().encode().unwrap();
    assert_eq!(
        UeCapabilityInfoIndication::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        cap_ind
    );

    let rel_req = UeContextReleaseRequest {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        cause: Cause::RadioNetwork(CauseRadioNetwork::UserInactivity),
    };
    let bytes = rel_req.to_pdu().encode().unwrap();
    assert_eq!(
        UeContextReleaseRequest::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        rel_req
    );

    let rel_cmp = UeContextReleaseComplete {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        criticality_diagnostics: None,
    };
    let bytes = rel_cmp.to_pdu().encode().unwrap();
    assert_eq!(
        UeContextReleaseComplete::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap(),
        rel_cmp
    );
}

#[test]
fn enb_id_extensions_and_imsi_paging_roundtrip() {
    let plmn = PlmnId::parse("001", "01").unwrap();
    for enb_id in [
        EnbId::Macro(0x0F_ABCD),
        EnbId::Home(0x0ABC_DEF1),
        EnbId::ShortMacro(0x3_1234),
        EnbId::LongMacro(0x1F_4321),
    ] {
        let req = S1SetupRequest {
            global_enb_id: GlobalEnbId { plmn, enb_id },
            enb_name: None,
            supported_tas: vec![SupportedTaItem {
                tac: 100,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V64,
        };
        let bytes = req.to_pdu().encode().unwrap();
        let decoded = S1SetupRequest::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap();
        assert_eq!(decoded, req);
    }

    // Paging with IMSI (OCTET STRING SIZE 3..8) + optional PagingDRX
    let paging = Paging {
        ue_identity_index_value: UeIdentityIndexValue::from_imsi_number(101_0000_0001),
        ue_paging_id: UePagingId::Imsi(Bytes::from_static(&[
            0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xF1,
        ])),
        paging_drx: Some(PagingDrx::V256),
        cn_domain: CnDomain::Cs,
        tai_list: vec![Tai::new(plmn, 1), Tai::new(plmn, 2)],
    };
    let bytes = paging.to_pdu().encode().unwrap();
    let decoded = Paging::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap();
    assert_eq!(decoded, paging);
}

#[test]
fn unknown_ie_raw_roundtrip_and_fault_injection_hooks() {
    let plmn = PlmnId::parse("001", "01").unwrap();
    let mut pdu = S1SetupResponse {
        mme_name: Some("MME-FAULT".to_string()),
        served_gummeis: vec![ServedGummeiItem {
            served_plmns: vec![plmn],
            served_group_ids: vec![1],
            served_mmecs: vec![1],
        }],
        relative_mme_capacity: 200,
    }
    .to_pdu();

    // Fault Hook: inject an unknown vendor IE (id=9999) with Notify criticality
    let vendor_payload = Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]);
    pdu.push_ie(ProtocolIeField::raw(
        9999,
        Criticality::Notify,
        vendor_payload.clone(),
    ));

    // Fault Hook: mutate criticality of RelativeMMECapacity via ies_mut()
    if let Some(ie) = pdu.find_ie_mut(ProtocolIeId::RelativeMmeCapacity.as_u16()) {
        ie.criticality = Criticality::Reject;
    }

    let wire = pdu.encode().unwrap();
    let decoded = S1apPdu::decode(&wire).unwrap();

    // Unknown IE must round-trip losslessly as IeValue::Raw
    let unknown_ie = decoded.find_ie_by_id(9999).expect("unknown IE preserved");
    assert_eq!(unknown_ie.criticality, Criticality::Notify);
    assert_eq!(unknown_ie.value, IeValue::Raw(vendor_payload));

    // Mutated criticality preserved
    let cap_ie = decoded
        .find_ie(ProtocolIeId::RelativeMmeCapacity)
        .expect("RelativeMMECapacity present");
    assert_eq!(cap_ie.criticality, Criticality::Reject);
    assert_eq!(cap_ie.value, IeValue::Typed(S1apIe::RelativeMmeCapacity(200)));

    // Bit-for-bit re-encode matches wire
    assert_eq!(decoded.encode().unwrap(), wire);

    // Fault Hook: remove mandatory IE (ServedGUMMEIs) and confirm typed parser reports MissingMandatoryIe
    let mut tampered = decoded.clone();
    assert!(tampered
        .remove_ie(ProtocolIeId::ServedGummeis.as_u16())
        .is_some());
    assert_eq!(tampered.choice(), PduChoice::SuccessfulOutcome);
    let err = S1SetupResponse::from_pdu(&tampered).unwrap_err();
    assert!(
        matches!(err, mme_s1ap::S1apError::MissingMandatoryIe { ie_id: 105, .. }),
        "expected MissingMandatoryIe(105), got {err:?}"
    );
}

#[test]
fn malformed_and_truncated_inputs_never_panic() {
    // Empty and short slices
    assert!(S1apPdu::decode(&[]).is_err());
    assert!(S1apPdu::decode(&[0x00]).is_err());
    assert!(S1apPdu::decode(&[0x00, 0x11, 0x00]).is_err());

    // Every strict prefix of every golden vector must return Err without panicking
    for vec in load_golden_vectors() {
        let full = hex::decode(&vec.hex).unwrap();
        for cut in 0..full.len() {
            let res = S1apPdu::decode(&full[..cut]);
            assert!(
                res.is_err(),
                "truncated golden {} at {} bytes unexpectedly succeeded",
                vec.name,
                cut
            );
        }
    }

    // Invalid CHOICE discriminant (3 -> out of range 0..=2)
    assert!(S1apPdu::decode(&[0b0110_0000, 0x11, 0x00, 0x03, 0x00, 0x00, 0x00]).is_err());

    // CHOICE extension bit set
    assert!(S1apPdu::decode(&[0x80, 0x00, 0x00, 0x00]).is_err());

    // Fragmented length determinant header (0xC1)
    assert!(S1apPdu::decode(&[0x00, 0x11, 0x00, 0xC1, 0x00, 0x00]).is_err());

    // Corrupted huge IE count (0xFFFF) inside tiny body
    assert!(S1apPdu::decode(&[0x00, 0x11, 0x00, 0x03, 0x00, 0xFF, 0xFF]).is_err());

    // Corrupted inner IE length exceeding outer body
    assert!(S1apPdu::decode(&[0x00, 0x11, 0x00, 0x07, 0x00, 0x00, 0x01, 0x00, 0x3b, 0x00, 0x50]).is_err());
}

#[test]
fn long_length_determinant_cause_extensions_and_single_mme_id_release() {
    // 200-byte UERadioCapability forces 2-byte APER length determinants (10xxxxxx xxxxxxxx)
    // on the OCTET STRING, the ProtocolIE-Field Open Type, and the outer S1AP-PDU Open Type.
    let big_cap = Bytes::from(vec![0x5Au8; 200]);
    let cap_ind = UeCapabilityInfoIndication {
        mme_ue_s1ap_id: 0x0100_0001,
        enb_ue_s1ap_id: 0x0012_3456,
        ue_radio_capability: big_cap.clone(),
    };
    let wire = cap_ind.to_pdu().encode().unwrap();
    assert!(wire.len() > 210);
    // Outer open type length byte 3 must use 2-byte determinant (MSB 10)
    assert_eq!(wire[3] & 0xC0, 0x80);
    let decoded = UeCapabilityInfoIndication::from_pdu(&S1apPdu::decode(&wire).unwrap()).unwrap();
    assert_eq!(decoded, cap_ind);

    // UEContextReleaseCommand with single MME-UE-S1AP-ID branch + Cause extensions
    for cause in [
        Cause::RadioNetwork(CauseRadioNetwork::UpIntegrityProtectionNotPossible),
        Cause::Nas(CauseNas::CsgSubscriptionExpiry),
        Cause::Misc(CauseMisc::Unknown(12)),
    ] {
        let cmd = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::MmeUeS1apId(0xDEAD_BEEF),
            cause,
        };
        let bytes = cmd.to_pdu().encode().unwrap();
        let dec = UeContextReleaseCommand::from_pdu(&S1apPdu::decode(&bytes).unwrap()).unwrap();
        assert_eq!(dec, cmd);
    }
}
