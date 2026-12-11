//! Phase 2 comprehensive round-trip, edge-case, negative, and third-party Wireshark `tshark 5.0.0`
//! cross-verification test suite covering ALL 31 new M2/M3 3GPP TS 36.413 (Rel-15/16) S1AP PDUs:
//!
//! 1. Dedicated Bearer Management (Procs 5, 6, 7, 8 — 7 PDUs):
//!    - `ERabSetupRequest`, `ERabSetupResponse`
//!    - `ERabModifyRequest`, `ERabModifyResponse`
//!    - `ERabReleaseCommand`, `ERabReleaseResponse`
//!    - `ERabReleaseIndication`
//! 2. S1 Handover Full Suite (Procs 0, 1, 2, 4, 24, 25 — 11 PDUs):
//!    - `HandoverRequired`, `HandoverCommand`, `HandoverPreparationFailure`
//!    - `HandoverRequest`, `HandoverRequestAcknowledge`, `HandoverFailure`
//!    - `HandoverNotify`, `HandoverCancel`, `HandoverCancelAcknowledge`
//!    - `EnbStatusTransfer`, `MmeStatusTransfer`
//! 3. Context Modification, Config Update, NAS Non-Delivery, Overload & EN-DC Usage Report
//!    (Procs 16, 21, 29, 30, 34, 35, 62 — 13 PDUs):
//!    - `UeContextModificationRequest`, `UeContextModificationResponse`, `UeContextModificationFailure`
//!    - `EnbConfigurationUpdate`, `EnbConfigurationUpdateAcknowledge`, `EnbConfigurationUpdateFailure`
//!    - `MmeConfigurationUpdate`, `MmeConfigurationUpdateAcknowledge`, `MmeConfigurationUpdateFailure`
//!    - `NasNonDeliveryIndication`
//!    - `OverloadStart`, `OverloadStop`
//!    - `SecondaryRatDataUsageReport`

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::Command;

use bytes::Bytes;
use mme_s1ap::{
    BearersSubjectToStatusTransferItem, Cause, CauseMisc, CauseNas, CauseProtocol,
    CauseRadioNetwork, CauseTransport, CellSize, Cgi, CountValue, Criticality,
    CriticalityDiagnostics, CriticalityDiagnosticsIeItem, ERabAdmittedItem,
    ERabDataForwardingItem, ERabFailedToSetupItemHoReqAck, ERabItem, ERabLevelQosParameters,
    ERabModifyItemBearerModRes, ERabModifyRequest, ERabModifyResponse,
    ERabReleaseCommand, ERabReleaseIndication, ERabReleaseItemBearerRelComp, ERabReleaseResponse,
    ERabSetupItemBearerSuRes, ERabSetupRequest, ERabSetupResponse,
    ERabToBeModifiedItemBearerModReq, ERabToBeSetupItemBearerSuReq, ERabToBeSetupItemHoReq,
    ERabUsageReportItem, EnbConfigurationUpdate, EnbConfigurationUpdateAcknowledge,
    EnbConfigurationUpdateFailure, EnbId, EnbStatusTransfer, EnbStatusTransferTransparentContainer,
    EutranCgi, GbrQosInfo, GlobalEnbId, GtpTeid, HandoverCancel, HandoverCancelAcknowledge,
    HandoverCommand, HandoverFailure, HandoverFlag, HandoverNotify, HandoverPreparationFailure,
    HandoverRequest, HandoverRequestAcknowledge, HandoverRequired, HandoverRestrictionList,
    HandoverType, LastVisitedEutranCellInfo, MmeConfigurationUpdate,
    MmeConfigurationUpdateAcknowledge, MmeConfigurationUpdateFailure, MmeStatusTransfer, NasPdu,
    NasNonDeliveryIndication, NrUeSecurityCapabilities, OverloadAction, OverloadResponse,
    OverloadStart, OverloadStop, PagingDrx, PduChoice, PlmnId, ProcedureCode, ProtocolIeId,
    S1apError, S1apPdu, SecondaryRatDataUsageReport, SecondaryRatDataUsageReportItem,
    SecondaryRatType, SecurityContext, SecurityKey, ServedGummeiItem,
    SourceEnbToTargetEnbTransparentContainer, SupportedTaItem, Tai, TargetEnbId,
    TargetEnbToSourceEnbTransparentContainer, TargetId, TargetRncId, TimeToWait,
    TransportLayerAddress, TriggeringMessage, TypeOfError, UeAggregateMaximumBitrate,
    UeContextModificationFailure, UeContextModificationRequest, UeContextModificationResponse,
    UeSecurityCapabilities,
};
use serde_json::json;

/// Valid integrity-protected NAS PDU carrying ESM Activate Dedicated EPS Bearer Context Request
/// (SecHdr=1 Integrity-Protected, PD=7 EMM, MAC-I, SN=1, inner ESM: EBI=6, PTI=0, MsgType=0xC5,
/// LinkedEBI=5, EPS QoS QCI=1, empty TFT).
fn sample_esm_activate_dedicated() -> NasPdu {
    NasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x01, 0x62, 0x00, 0xC5, 0x05, 0x01, 0x01, 0x01, 0x20,
    ]))
}

/// Valid integrity-protected NAS PDU carrying ESM Modify EPS Bearer Context Request
/// (EBI=6, PTI=0, MsgType=0xC9).
fn sample_esm_modify_bearer() -> NasPdu {
    NasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x02, 0x62, 0x00, 0xC9,
    ]))
}

/// Valid integrity-protected NAS PDU carrying ESM Deactivate EPS Bearer Context Request
/// (EBI=6, PTI=0, MsgType=0xCD, Cause=Regular deactivation 0x24).
fn sample_esm_deactivate_bearer() -> NasPdu {
    NasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x03, 0x62, 0x00, 0xCD, 0x24,
    ]))
}

/// Valid plain EMM Authentication Request (from `kb/vectors/nas/nas_golden.json`).
fn sample_emm_auth_request() -> NasPdu {
    NasPdu::new(Bytes::from(
        hex::decode("07520023553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb3")
            .unwrap(),
    ))
}

fn sample_qos_volte() -> ERabLevelQosParameters {
    ERabLevelQosParameters {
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
    }
}

fn sample_qos_default() -> ERabLevelQosParameters {
    ERabLevelQosParameters {
        qci: 9,
        arp_priority: 15,
        pre_emption_capability: false,
        pre_emption_vulnerability: true,
        gbr_qos: None,
    }
}

fn sample_crit_diag(proc: ProcedureCode) -> CriticalityDiagnostics {
    CriticalityDiagnostics {
        procedure_code: Some(proc.as_u8()),
        triggering_message: Some(TriggeringMessage::InitiatingMessage),
        procedure_criticality: Some(Criticality::Reject),
        ies_criticality_diagnostics: Some(vec![CriticalityDiagnosticsIeItem {
            ie_criticality: Criticality::Reject,
            ie_id: ProtocolIeId::Cause.as_u16(),
            type_of_error: TypeOfError::NotUnderstood,
        }]),
    }
}

/// Encodes a spec-valid `SourceeNB-ToTargeteNB-TransparentContainer` (TS 36.413 §9.2.1.58).
fn sample_source_to_target_container(plmn: PlmnId) -> Bytes {
    SourceEnbToTargetEnbTransparentContainer {
        // Minimal spec-valid LTE RRC HandoverPreparationInformation UPER (criticalExtensions: criticalExtensionsFuture {})
        rrc_container: Bytes::from_static(&[0x80]),
        target_cell_id: EutranCgi {
            plmn,
            cell_id: 0x0002_0201,
        },
        subscriber_profile_id_for_rfp: Some(12),
        ue_history_information: vec![LastVisitedEutranCellInfo {
            global_cell_id: EutranCgi {
                plmn,
                cell_id: 0x0001_0201,
            },
            cell_size: CellSize::Medium,
            time_ue_stayed_in_cell: 120,
        }],
    }
    .encode()
    .unwrap()
}

/// Encodes a spec-valid `TargeteNB-ToSourceeNB-TransparentContainer` (TS 36.413 §9.2.1.59).
fn sample_target_to_source_container() -> Bytes {
    TargetEnbToSourceEnbTransparentContainer {
        // Minimal spec-valid LTE RRC HandoverCommand UPER (criticalExtensions: criticalExtensionsFuture {})
        rrc_container: Bytes::from_static(&[0x80]),
    }
    .encode()
    .unwrap()
}

fn assert_all_ies_typed(pdu: &S1apPdu, name: &str) {
    for ie in pdu.ies() {
        assert!(
            ie.value.as_typed().is_some(),
            "IE id={} in {} unexpectedly decoded as Raw",
            ie.id,
            name
        );
    }
}

fn roundtrip_check<T, FTo, FFrom>(name: &str, msg: &T, to_pdu: FTo, from_pdu: FFrom) -> (S1apPdu, Bytes)
where
    T: PartialEq + std::fmt::Debug,
    FTo: Fn(&T) -> S1apPdu,
    FFrom: Fn(&S1apPdu) -> Result<T, S1apError>,
{
    let pdu = to_pdu(msg);
    let wire = pdu
        .encode()
        .unwrap_or_else(|e| panic!("encode failed for {name}: {e}"));
    let decoded_pdu = S1apPdu::decode(&wire)
        .unwrap_or_else(|e| panic!("S1apPdu::decode failed for {name}: {e}"));
    assert_all_ies_typed(&decoded_pdu, name);
    let decoded = from_pdu(&decoded_pdu)
        .unwrap_or_else(|e| panic!("from_pdu failed for {name}: {e}"));
    assert_eq!(&decoded, msg, "round-trip struct mismatch for {name}");
    let reencoded = to_pdu(&decoded).encode().unwrap();
    assert_eq!(reencoded, wire, "bit-for-bit re-encode mismatch for {name}");
    (pdu, wire)
}

/// Builds all 31 Phase-2 S1AP PDUs, asserts full bit-for-bit round-trip on every single one,
/// and returns `(name, procedure_code, pdu_choice, hex)` tuples for Wireshark cross-verification.
fn build_and_roundtrip_all_31_pdus() -> Vec<(String, u8, u8, String)> {
    let plmn = PlmnId::parse("001", "01").unwrap();
    let eq_plmn = PlmnId::parse("310", "410").unwrap();
    let mut vectors = Vec::new();

    macro_rules! record {
        ($name:expr, $val:expr, $ty:ty) => {{
            let (pdu, wire) = roundtrip_check($name, &$val, <$ty>::to_pdu, <$ty>::from_pdu);
            vectors.push((
                $name.to_string(),
                pdu.procedure_code(),
                pdu.choice().as_u8(),
                hex::encode(&wire),
            ));
        }};
    }

    // ------------------------------------------------------------------------
    // Group 1: Dedicated Bearer Management (Procedures 5, 6, 7, 8 — 7 PDUs)
    // ------------------------------------------------------------------------
    record!(
        "ERabSetupRequest",
        ERabSetupRequest {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            ue_ambr: Some(UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000)),
            e_rabs_to_be_setup: vec![
                ERabToBeSetupItemBearerSuReq {
                    e_rab_id: 6,
                    qos: sample_qos_volte(),
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 20, 0, 1
                    )),
                    gtp_teid: GtpTeid(0x1122_3344),
                    nas_pdu: sample_esm_activate_dedicated(),
                },
                ERabToBeSetupItemBearerSuReq {
                    e_rab_id: 7,
                    qos: sample_qos_default(),
                    transport_layer_address: TransportLayerAddress::from_ipv6(Ipv6Addr::new(
                        0x2001, 0xdb8, 0, 0, 0, 0, 0, 7
                    )),
                    gtp_teid: GtpTeid(0x5566_7788),
                    nas_pdu: sample_esm_activate_dedicated(),
                },
            ],
        },
        ERabSetupRequest
    );

    record!(
        "ERabSetupResponse",
        ERabSetupResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_setup: Some(vec![ERabSetupItemBearerSuRes {
                e_rab_id: 6,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 20, 0, 2
                )),
                gtp_teid: GtpTeid(0xAABB_CCDD),
            }]),
            e_rabs_failed_to_setup: Some(vec![ERabItem {
                e_rab_id: 7,
                cause: Cause::RadioNetwork(CauseRadioNetwork::RadioResourcesNotAvailable),
            }]),
            criticality_diagnostics: None,
        },
        ERabSetupResponse
    );

    record!(
        "ERabModifyRequest",
        ERabModifyRequest {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            ue_ambr: Some(UeAggregateMaximumBitrate::with_extended(
                10_000_000_000,
                5_000_000_000,
                Some(20_000_000_000),
                None,
            )),
            e_rabs_to_be_modified: vec![ERabToBeModifiedItemBearerModReq {
                e_rab_id: 6,
                qos: sample_qos_volte(),
                nas_pdu: sample_esm_modify_bearer(),
            }],
        },
        ERabModifyRequest
    );

    record!(
        "ERabModifyResponse",
        ERabModifyResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_modified: Some(vec![ERabModifyItemBearerModRes { e_rab_id: 6 }]),
            e_rabs_failed_to_modify: Some(vec![ERabItem {
                e_rab_id: 8,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            criticality_diagnostics: None,
        },
        ERabModifyResponse
    );

    record!(
        "ERabReleaseCommand",
        ERabReleaseCommand {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            ue_ambr: Some(UeAggregateMaximumBitrate::new(500_000_000, 250_000_000)),
            e_rabs_to_be_released: vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::Nas(CauseNas::NormalRelease),
            }],
            nas_pdu: Some(sample_esm_deactivate_bearer()),
        },
        ERabReleaseCommand
    );

    record!(
        "ERabReleaseResponse",
        ERabReleaseResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_released: Some(vec![ERabReleaseItemBearerRelComp { e_rab_id: 6 }]),
            e_rabs_failed_to_release: Some(vec![ERabItem {
                e_rab_id: 9,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            criticality_diagnostics: None,
        },
        ERabReleaseResponse
    );

    record!(
        "ERabReleaseIndication",
        ERabReleaseIndication {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_released: vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::ReleaseDueToEutranGeneratedReason),
            }],
        },
        ERabReleaseIndication
    );

    // ------------------------------------------------------------------------
    // Group 2: S1 Handover Full Suite (Procedures 0, 1, 2, 4, 24, 25 — 11 PDUs)
    // ------------------------------------------------------------------------
    let src_to_tgt = sample_source_to_target_container(plmn);
    let tgt_to_src = sample_target_to_source_container();

    record!(
        "HandoverRequired",
        HandoverRequired {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            handover_type: HandoverType::IntraLte,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            target_id: TargetId::TargetEnbId(TargetEnbId {
                global_enb_id: GlobalEnbId {
                    plmn,
                    enb_id: EnbId::Macro(0x00202),
                },
                selected_tai: Tai::new(plmn, 2),
            }),
            source_to_target_transparent_container: src_to_tgt.clone(),
        },
        HandoverRequired
    );

    record!(
        "HandoverCommand",
        HandoverCommand {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            handover_type: HandoverType::IntraLte,
            e_rabs_subject_to_data_forwarding: Some(vec![ERabDataForwardingItem {
                e_rab_id: 5,
                dl_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2
                ))),
                dl_gtp_teid: Some(GtpTeid(0xDEAD_0001)),
                ul_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2
                ))),
                ul_gtp_teid: Some(GtpTeid(0xDEAD_0002)),
            }]),
            e_rabs_to_release: Some(vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell),
            }]),
            target_to_source_transparent_container: tgt_to_src.clone(),
            criticality_diagnostics: None,
        },
        HandoverCommand
    );

    record!(
        "HandoverPreparationFailure",
        HandoverPreparationFailure {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HoTargetNotAllowed),
            criticality_diagnostics: Some(sample_crit_diag(ProcedureCode::HandoverPreparation)),
        },
        HandoverPreparationFailure
    );

    record!(
        "HandoverRequest",
        HandoverRequest {
            mme_ue_s1ap_id: 1001,
            handover_type: HandoverType::IntraLte,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            ue_ambr: UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000),
            e_rabs_to_be_setup: vec![
                ERabToBeSetupItemHoReq {
                    e_rab_id: 5,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 10, 0, 1
                    )),
                    gtp_teid: GtpTeid(0x0102_0304),
                    qos: sample_qos_default(),
                },
                ERabToBeSetupItemHoReq {
                    e_rab_id: 6,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 10, 0, 1
                    )),
                    gtp_teid: GtpTeid(0x0506_0708),
                    qos: sample_qos_volte(),
                },
            ],
            source_to_target_transparent_container: src_to_tgt,
            ue_security_capabilities: UeSecurityCapabilities {
                encryption_algorithms: 0xE000,
                integrity_algorithms: 0xE000,
            },
            handover_restriction_list: Some(HandoverRestrictionList {
                serving_plmn: plmn,
                equivalent_plmns: Some(vec![eq_plmn]),
                forbidden_tas: None,
                forbidden_las: None,
                forbidden_inter_rats: None,
                nr_restriction_in_eps_as_secondary_rat: false,
            }),
            security_context: SecurityContext {
                next_hop_chaining_count: 2,
                next_hop_parameter: [0x3C; 32],
            },
        },
        HandoverRequest
    );

    record!(
        "HandoverRequestAcknowledge",
        HandoverRequestAcknowledge {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            e_rabs_admitted: vec![ERabAdmittedItem {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2
                )),
                gtp_teid: GtpTeid(0xCAFE_0005),
                dl_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2
                ))),
                dl_gtp_teid: Some(GtpTeid(0xDEAD_0001)),
                ul_transport_layer_address: None,
                ul_gtp_teid: None,
            }],
            e_rabs_failed_to_setup: Some(vec![ERabFailedToSetupItemHoReqAck {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell),
            }]),
            target_to_source_transparent_container: tgt_to_src,
            criticality_diagnostics: None,
        },
        HandoverRequestAcknowledge
    );

    record!(
        "HandoverFailure",
        HandoverFailure {
            mme_ue_s1ap_id: 1001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell),
            criticality_diagnostics: None,
        },
        HandoverFailure
    );

    record!(
        "HandoverNotify",
        HandoverNotify {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            eutran_cgi: EutranCgi {
                plmn,
                cell_id: 0x0002_0201,
            },
            tai: Tai::new(plmn, 2),
        },
        HandoverNotify
    );

    record!(
        "HandoverCancel",
        HandoverCancel {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled),
        },
        HandoverCancel
    );

    record!(
        "HandoverCancelAcknowledge",
        HandoverCancelAcknowledge {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            criticality_diagnostics: None,
        },
        HandoverCancelAcknowledge
    );

    let status_container = EnbStatusTransferTransparentContainer {
        bearers_subject_to_status_transfer: vec![
            BearersSubjectToStatusTransferItem {
                e_rab_id: 5,
                ul_count_value: CountValue {
                    pdcp_sn: 1024,
                    hfn: 42,
                },
                dl_count_value: CountValue {
                    pdcp_sn: 2048,
                    hfn: 99,
                },
                receive_status_of_ul_pdcp_sdus: None,
            },
            BearersSubjectToStatusTransferItem {
                e_rab_id: 6,
                ul_count_value: CountValue {
                    pdcp_sn: 4095,
                    hfn: 1_048_575,
                },
                dl_count_value: CountValue { pdcp_sn: 0, hfn: 0 },
                receive_status_of_ul_pdcp_sdus: Some(Bytes::from(vec![0xAAu8; 512])),
            },
        ],
    };

    record!(
        "EnbStatusTransfer",
        EnbStatusTransfer {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            status_transfer_container: status_container.clone(),
        },
        EnbStatusTransfer
    );

    record!(
        "MmeStatusTransfer",
        MmeStatusTransfer {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            status_transfer_container: status_container,
        },
        MmeStatusTransfer
    );

    // ------------------------------------------------------------------------
    // Group 3: Context Mod, Config Update, NAS Non-Delivery, Overload & EN-DC Usage (13 PDUs)
    // ------------------------------------------------------------------------
    record!(
        "UeContextModificationRequest",
        UeContextModificationRequest {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            security_key: Some(SecurityKey([0x77; 32])),
            subscriber_profile_id_for_rfp: Some(7),
            ue_ambr: Some(UeAggregateMaximumBitrate::with_extended(
                10_000_000_000,
                5_000_000_000,
                Some(30_000_000_000),
                Some(15_000_000_000),
            )),
            ue_security_capabilities: Some(UeSecurityCapabilities {
                encryption_algorithms: 0xE000,
                integrity_algorithms: 0xE000,
            }),
            nr_ue_security_capabilities: Some(NrUeSecurityCapabilities {
                nr_encryption_algorithms: 0xE000,
                nr_integrity_algorithms: 0xE000,
            }),
        },
        UeContextModificationRequest
    );

    record!(
        "UeContextModificationResponse",
        UeContextModificationResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            criticality_diagnostics: None,
        },
        UeContextModificationResponse
    );

    record!(
        "UeContextModificationFailure",
        UeContextModificationFailure {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::InteractionWithOtherProcedure),
            criticality_diagnostics: Some(sample_crit_diag(ProcedureCode::UeContextModification)),
        },
        UeContextModificationFailure
    );

    record!(
        "EnbConfigurationUpdate",
        EnbConfigurationUpdate {
            enb_name: Some("eNB-UPDATED-01".to_string()),
            supported_tas: Some(vec![
                SupportedTaItem {
                    tac: 1,
                    broadcast_plmns: vec![plmn],
                },
                SupportedTaItem {
                    tac: 2,
                    broadcast_plmns: vec![plmn, eq_plmn],
                },
            ]),
            default_paging_drx: Some(PagingDrx::V64),
        },
        EnbConfigurationUpdate
    );

    record!(
        "EnbConfigurationUpdateAcknowledge",
        EnbConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        },
        EnbConfigurationUpdateAcknowledge
    );

    record!(
        "EnbConfigurationUpdateFailure",
        EnbConfigurationUpdateFailure {
            cause: Cause::Misc(CauseMisc::ControlProcessingOverload),
            time_to_wait: Some(TimeToWait::V20s),
            criticality_diagnostics: None,
        },
        EnbConfigurationUpdateFailure
    );

    record!(
        "MmeConfigurationUpdate",
        MmeConfigurationUpdate {
            mme_name: Some("MME-SIM-UPDATED".to_string()),
            served_gummeis: Some(vec![ServedGummeiItem {
                served_plmns: vec![plmn],
                served_group_ids: vec![1, 2],
                served_mmecs: vec![1, 2],
            }]),
            relative_mme_capacity: Some(128),
        },
        MmeConfigurationUpdate
    );

    record!(
        "MmeConfigurationUpdateAcknowledge",
        MmeConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        },
        MmeConfigurationUpdateAcknowledge
    );

    record!(
        "MmeConfigurationUpdateFailure",
        MmeConfigurationUpdateFailure {
            cause: Cause::Misc(CauseMisc::OmIntervention),
            time_to_wait: Some(TimeToWait::V5s),
            criticality_diagnostics: None,
        },
        MmeConfigurationUpdateFailure
    );

    record!(
        "NasNonDeliveryIndication",
        NasNonDeliveryIndication {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            nas_pdu: sample_emm_auth_request(),
            cause: Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
        },
        NasNonDeliveryIndication
    );

    record!(
        "OverloadStart",
        OverloadStart {
            overload_response: OverloadResponse::OverloadAction(
                OverloadAction::RejectRrcCrNonEmergencyMoDt,
            ),
        },
        OverloadStart
    );

    record!("OverloadStop", OverloadStop, OverloadStop);

    record!(
        "SecondaryRatDataUsageReport",
        SecondaryRatDataUsageReport {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            secondary_rat_data_usage_report_list: vec![SecondaryRatDataUsageReportItem {
                e_rab_id: 5,
                secondary_rat_type: SecondaryRatType::Nr,
                e_rab_usage_report_list: vec![
                    ERabUsageReportItem {
                        start_timestamp: [0x67, 0x10, 0x00, 0x00],
                        end_timestamp: [0x67, 0x10, 0x00, 0x3C],
                        usage_count_ul: 1_234_567_890,
                        usage_count_dl: 98_765_432_100,
                    },
                    ERabUsageReportItem {
                        start_timestamp: [0x67, 0x10, 0x00, 0x3C],
                        end_timestamp: [0x67, 0x10, 0x00, 0x78],
                        usage_count_ul: u64::MAX,
                        usage_count_dl: 0,
                    },
                ],
            }],
            handover_flag: Some(HandoverFlag::HandoverPreparation),
        },
        SecondaryRatDataUsageReport
    );

    assert_eq!(vectors.len(), 31, "expected all 31 Phase 2 S1AP PDUs");
    vectors
}

#[test]
fn all_31_phase2_s1ap_pdus_roundtrip_bit_for_bit() {
    let vectors = build_and_roundtrip_all_31_pdus();
    assert_eq!(vectors.len(), 31);
}

#[test]
fn phase2_ie_variants_extensions_and_edge_cases() {
    let plmn = PlmnId::parse("262", "01").unwrap();

    // TargetID: TargetRncId & Cgi branches + HandoverType extension branches
    for (ho_type, target_id) in [
        (
            HandoverType::LteToUtran,
            TargetId::TargetRncId(TargetRncId {
                plmn,
                lac: 0x1234,
                rac: Some(0x55),
                rnc_id: 4095,
                extended_rnc_id: Some(50_000),
            }),
        ),
        (
            HandoverType::LteToGeran,
            TargetId::Cgi(Cgi {
                plmn,
                lac: 0xABCD,
                ci: 0x0102,
                rac: None,
            }),
        ),
        (
            HandoverType::EpsTo5gs,
            TargetId::TargetEnbId(TargetEnbId {
                global_enb_id: GlobalEnbId {
                    plmn,
                    enb_id: EnbId::Home(0x0ABC_DEF0),
                },
                selected_tai: Tai::new(plmn, 99),
            }),
        ),
    ] {
        let req = HandoverRequired {
            mme_ue_s1ap_id: 77,
            enb_ue_s1ap_id: 88,
            handover_type: ho_type,
            cause: Cause::RadioNetwork(CauseRadioNetwork::TimeCriticalHandover),
            target_id,
            source_to_target_transparent_container: Bytes::from_static(&[0x00, 0x01, 0x02]),
        };
        let _ = roundtrip_check(
            "HandoverRequired_variant",
            &req,
            HandoverRequired::to_pdu,
            HandoverRequired::from_pdu,
        );
    }

    // OverloadAction root + Rel-10/13/14 extension indices
    for action in [
        OverloadAction::RejectRrcCrNonEmergencyMoDt,
        OverloadAction::RejectRrcCrSignalling,
        OverloadAction::PermitEmergencySessionsAndMobileTerminatedServicesOnly,
        OverloadAction::PermitHighPrioritySessionsAndMobileTerminatedServicesOnly,
        OverloadAction::RejectDelayTolerantAccess,
        OverloadAction::PermitHighPrioritySessionsAndExceptionReportingAndMobileTerminatedServicesOnly,
        OverloadAction::NotAcceptMoDataOrDelayTolerantAccessFromCpCiot,
    ] {
        let ov = OverloadStart {
            overload_response: OverloadResponse::OverloadAction(action),
        };
        let _ = roundtrip_check("OverloadStart_ext", &ov, OverloadStart::to_pdu, OverloadStart::from_pdu);
    }

    // SecondaryRatDataUsageReport with Unlicensed extension & omitted HandoverFlag
    let report = SecondaryRatDataUsageReport {
        mme_ue_s1ap_id: 5,
        enb_ue_s1ap_id: 6,
        secondary_rat_data_usage_report_list: vec![SecondaryRatDataUsageReportItem {
            e_rab_id: 5,
            secondary_rat_type: SecondaryRatType::Unlicensed,
            e_rab_usage_report_list: vec![ERabUsageReportItem {
                start_timestamp: [0, 0, 0, 1],
                end_timestamp: [0, 0, 0, 2],
                usage_count_ul: 42,
                usage_count_dl: 84,
            }],
        }],
        handover_flag: None,
    };
    let _ = roundtrip_check(
        "SecondaryRatDataUsageReport_unlicensed",
        &report,
        SecondaryRatDataUsageReport::to_pdu,
        SecondaryRatDataUsageReport::from_pdu,
    );

    // Minimal optional-omitted config updates & acknowledgements
    let _ = roundtrip_check(
        "EnbConfigurationUpdate_empty",
        &EnbConfigurationUpdate::default(),
        EnbConfigurationUpdate::to_pdu,
        EnbConfigurationUpdate::from_pdu,
    );
    let _ = roundtrip_check(
        "MmeConfigurationUpdate_empty",
        &MmeConfigurationUpdate::default(),
        MmeConfigurationUpdate::to_pdu,
        MmeConfigurationUpdate::from_pdu,
    );
    let _ = roundtrip_check(
        "UeContextModificationRequest_minimal",
        &UeContextModificationRequest {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 2,
            security_key: None,
            subscriber_profile_id_for_rfp: None,
            ue_ambr: None,
            ue_security_capabilities: None,
            nr_ue_security_capabilities: None,
        },
        UeContextModificationRequest::to_pdu,
        UeContextModificationRequest::from_pdu,
    );
}

#[test]
fn phase2_negative_and_truncation_safety() {
    // 1. Every strict prefix of every one of the 31 encoded PDUs must error without panicking
    for (name, _, _, hex_str) in build_and_roundtrip_all_31_pdus() {
        let bytes = hex::decode(&hex_str).unwrap();
        for cut in 0..bytes.len() {
            assert!(
                S1apPdu::decode(&bytes[..cut]).is_err(),
                "truncated {name} at {cut}/{} bytes unexpectedly succeeded",
                bytes.len()
            );
        }
    }

    // 2. Invalid PDCP receive status bitmap length (!= 512 bytes) returns LengthOutOfRange
    let bad_status = EnbStatusTransfer {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        status_transfer_container: EnbStatusTransferTransparentContainer {
            bearers_subject_to_status_transfer: vec![BearersSubjectToStatusTransferItem {
                e_rab_id: 5,
                ul_count_value: CountValue { pdcp_sn: 1, hfn: 2 },
                dl_count_value: CountValue { pdcp_sn: 3, hfn: 4 },
                receive_status_of_ul_pdcp_sdus: Some(Bytes::from_static(&[0xFF; 10])),
            }],
        },
    };
    let err = bad_status.to_pdu().encode().unwrap_err();
    assert!(matches!(err, S1apError::LengthOutOfRange { .. }), "got {err:?}");

    // 3. Procedure / choice mismatch rejected by from_pdu
    let stop_pdu = OverloadStop.to_pdu();
    assert_eq!(stop_pdu.choice(), PduChoice::InitiatingMessage);
    assert!(matches!(
        OverloadStart::from_pdu(&stop_pdu),
        Err(S1apError::InvalidPdu { .. })
    ));

    // 4. Removing mandatory IE triggers MissingMandatoryIe
    let mut ho_cancel_pdu = HandoverCancel {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        cause: Cause::Transport(CauseTransport::Unspecified),
    }
    .to_pdu();
    assert!(ho_cancel_pdu.remove_ie(ProtocolIeId::Cause.as_u16()).is_some());
    assert!(matches!(
        HandoverCancel::from_pdu(&ho_cancel_pdu),
        Err(S1apError::MissingMandatoryIe { ie_id: 2, .. })
    ));

    // 5. EnbStatusTransfer vs MmeStatusTransfer procedure discrimination
    let enb_st = EnbStatusTransfer {
        mme_ue_s1ap_id: 1,
        enb_ue_s1ap_id: 2,
        status_transfer_container: EnbStatusTransferTransparentContainer {
            bearers_subject_to_status_transfer: vec![BearersSubjectToStatusTransferItem {
                e_rab_id: 5,
                ul_count_value: CountValue { pdcp_sn: 1, hfn: 0 },
                dl_count_value: CountValue { pdcp_sn: 2, hfn: 0 },
                receive_status_of_ul_pdcp_sdus: None,
            }],
        },
    }
    .to_pdu();
    assert!(matches!(
        MmeStatusTransfer::from_pdu(&enb_st),
        Err(S1apError::InvalidPdu { .. })
    ));
    assert!(matches!(
        NasNonDeliveryIndication::from_pdu(&enb_st),
        Err(S1apError::InvalidPdu { .. })
    ));
    let _ = CauseProtocol::SemanticError;
}

/// Cross-verifies ALL 31 new Phase 2 S1AP PDUs against real local Wireshark `tshark`
/// via `scripts/tshark_cross_verify.py --skip-golden --vectors-json <temp.json>`.
#[test]
fn tshark_cross_verify_all_31_phase2_s1ap_pdus() {
    let vectors = build_and_roundtrip_all_31_pdus();
    let s1ap_entries: Vec<_> = vectors
        .iter()
        .map(|(name, proc_code, pdu_choice, hex_str)| {
            json!({
                "name": name,
                "procedure_code": proc_code,
                "pdu_choice": pdu_choice,
                "hex": hex_str,
            })
        })
        .collect();

    let manifest = json!({
        "s1ap": s1ap_entries,
    });

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root");
    let script_path = repo_root.join("scripts/tshark_cross_verify.py");

    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let manifest_path = std::env::temp_dir().join(format!(
        "phase2_s1ap_31_vectors_{}.json",
        std::process::id()
    ));
    let _cleanup = TempFileGuard(manifest_path.clone());
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");

    let output = Command::new("python")
        .arg(&script_path)
        .arg("--skip-golden")
        .arg("--vectors-json")
        .arg(&manifest_path)
        .output()
        .expect("failed to execute python scripts/tshark_cross_verify.py");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "tshark cross-verification FAILED (status={}):\n--- STDOUT ---\n{stdout}\n--- STDERR ---\n{stderr}",
        output.status
    );
    assert!(
        stdout.contains("31/31 PASS") && stdout.contains("0 failed"),
        "unexpected tshark verifier output:\n{stdout}"
    );
}
