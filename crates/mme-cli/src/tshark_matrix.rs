//! Comprehensive live Rust-generated PDU vector matrix & E2E PCAPNG generator
//! for third-party Wireshark `tshark` cross-verification (`scripts/tshark_cross_verify.py`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mme_common::{
    AuthAlgorithm, CipheringAlgorithm, Ebi, Guti, Imsi, IntegrityAlgorithm, MmeConfig, PlmnId, Qci,
    STmsi, SubscriberRecord, Tai, Teid,
};
use mme_core::{EmmState, MmeEngine};
use mme_crypto::{compute_opc, derive_kasme, derive_knas_enc, derive_knas_int, milenage_f1_f5, sqn_to_bytes};
use mme_gtpu::{
    build_ipv4_icmp_echo_request, build_ipv4_udp_packet, GtpuExtensionHeader, GtpuHeader,
    GtpuMessageType, GtpuPacket, GtpuPcapMirrorFn, GtpuUserPlane, MmetProbeHeader, RateMode,
    TrafficFlowConfig, TrafficProtocol, EXT_PDCP_PDU_NUMBER, GTPU_PORT, GTPU_VERSION,
    MMET_HEADER_LEN,
};
use mme_nas::{
    ActivateDedicatedEpsBearerContextAccept, ActivateDedicatedEpsBearerContextRequest,
    ActivateDefaultEpsBearerContextAccept, ActivateDefaultEpsBearerContextRequest, ApnAmbr,
    AttachAccept, AttachComplete, AttachReject, AttachRequest, DeactivateEpsBearerContextAccept,
    DeactivateEpsBearerContextRequest, DetachRequestMo, DetachRequestMt, DetachType, EmmCause,
    EmmMessage, EmmStatus, EpsAttachResult, EpsAttachType, EpsMobileIdentity,
    EpsNetworkFeatureSupport, EpsQualityOfService, EpsUpdateResult, EpsUpdateType,
    EpsUpdateTypeValue, EsmCause, EsmInformationRequest, EsmInformationResponse, EsmMessage,
    GprsTimer, IdentityRequest, IdentityResponse, IdentityType, NasSecurityAlgorithms,
    NasSecurityState, PdnAddress, PdnConnectivityRequest, PdnRequestType, PdnType,
    ProtocolConfigurationOptions, SecurityHeaderType, SecurityModeCommand, SecurityModeComplete,
    SecurityModeReject, ServiceReject, TaiList, TrackingAreaUpdateAccept,
    TrackingAreaUpdateReject, TrackingAreaUpdateRequest, TrafficFlowTemplate,
    UeAdditionalSecurityCapability, UeNetworkCapability, UeSecurityCapability,
};
use mme_pcap::{PcapGtpuMode, PcapSessionManager, PcapStats};
use mme_s1ap::{
    BearersSubjectToStatusTransferItem, Cause, CauseMisc, CauseNas, CauseProtocol,
    CauseRadioNetwork, CauseTransport, CellSize, CnDomain, CountValue, Criticality,
    CriticalityDiagnostics, CriticalityDiagnosticsIeItem, DownlinkNasTransport, ERabAdmittedItem,
    ERabDataForwardingItem, ERabFailedToSetupItemHoReqAck, ERabItem, ERabLevelQosParameters,
    ERabModificationConfirm, ERabModificationIndication, ERabModifyItemBearerModConf,
    ERabModifyItemBearerModRes, ERabModifyRequest, ERabModifyResponse, ERabReleaseCommand,
    ERabReleaseIndication, ERabReleaseItemBearerRelComp, ERabReleaseResponse,
    ERabSetupItemBearerSuRes, ERabSetupItemCtxtSuRes, ERabSetupRequest, ERabSetupResponse,
    ERabToBeModifiedItemBearerModInd, ERabToBeModifiedItemBearerModReq,
    ERabToBeSetupItemBearerSuReq, ERabToBeSetupItemCtxtSuReq, ERabToBeSetupItemHoReq,
    ERabToBeSwitchedDlItem, ERabToBeSwitchedUlItem, ERabUsageReportItem, EnbConfigurationUpdate,
    EnbConfigurationUpdateAcknowledge, EnbConfigurationUpdateFailure, EnbId, EnbStatusTransfer,
    EnbStatusTransferTransparentContainer, ErrorIndication, EutranCgi, ForbiddenInterRats,
    ForbiddenTaItem, GbrQosInfo, GlobalEnbId, GtpTeid, Gummei, HandoverCancel,
    HandoverCancelAcknowledge, HandoverCommand, HandoverFailure, HandoverFlag, HandoverNotify,
    HandoverPreparationFailure, HandoverRequest, HandoverRequestAcknowledge, HandoverRequired,
    HandoverRestrictionList, HandoverType, InitialContextSetupFailure, InitialContextSetupRequest,
    InitialContextSetupResponse, InitialUeMessage, LastVisitedEutranCellInfo,
    MmeConfigurationUpdate, MmeConfigurationUpdateAcknowledge, MmeConfigurationUpdateFailure,
    MmeStatusTransfer, NasNonDeliveryIndication, NasPdu as S1apNasPdu, NrUeSecurityCapabilities,
    OverloadAction, OverloadResponse, OverloadStart, OverloadStop, Paging, PagingDrx,
    PathSwitchRequest, PathSwitchRequestAcknowledge, PduChoice, ProcedureCode, ProtocolIeId, Reset,
    ResetAcknowledge, ResetType, RrcEstablishmentCause, S1SetupFailure, S1SetupRequest,
    S1SetupResponse, S1apPdu, SecondaryRatDataUsageReport, SecondaryRatDataUsageReportItem,
    SecondaryRatType, SecurityContext, SecurityKey, ServedGummeiItem,
    SourceEnbToTargetEnbTransparentContainer, SupportedTaItem, TargetEnbId,
    TargetEnbToSourceEnbTransparentContainer, TargetId, TimeToWait, TransportLayerAddress,
    TriggeringMessage, TypeOfError, UeAggregateMaximumBitrate,
    UeAssociatedLogicalS1ConnectionItem, UeCapabilityInfoIndication, UeContextModificationFailure,
    UeContextModificationRequest, UeContextModificationResponse, UeContextReleaseCommand,
    UeContextReleaseComplete, UeContextReleaseRequest, UeIdentityIndexValue, UePagingId,
    UeS1apIdPair, UeS1apIds, UeSecurityCapabilities, UplinkNasTransport,
};
use mme_sim_enb::{SimEnbClient, SimEnbConfig, SimGtpuPeer, SimUe, SimUeConfig};
use mme_transport::{
    ErrorCause, GapAckBlock, SctpChunk, SctpListener, SctpPacket, TlvParam, UdpEncapCarrier,
    UserspaceSctpClient, UserspaceSctpConfig, UserspaceSctpListener, S1AP_PORT, S1AP_PPID,
};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::watch;

const TEST_K: [u8; 16] = [
    0x46, 0x5b, 0x5c, 0xe8, 0xb1, 0x99, 0xb4, 0x9f, 0xaa, 0x5f, 0x0a, 0x2e, 0xe2, 0x38, 0xa6, 0xbc,
];
const TEST_OP: [u8; 16] = [
    0xcd, 0xc2, 0x02, 0xd5, 0x12, 0x3e, 0x20, 0xf6, 0x2b, 0x6d, 0x67, 0x6a, 0xc7, 0x2c, 0xb3, 0x18,
];
const TEST_AMF: [u8; 2] = [0x80, 0x00];
const TEST_RAND: [u8; 16] = [
    0x23, 0x55, 0x3c, 0xbe, 0x96, 0x37, 0xa8, 0x9d, 0x21, 0x8a, 0xe6, 0x4d, 0xae, 0x47, 0xbf, 0x35,
];

/// Typed error returned by `dump-tshark-matrix` vector generation and E2E PCAPNG capture.
#[derive(Debug, Error)]
pub enum MatrixError {
    #[error("common error: {0}")]
    Common(#[from] mme_common::CommonError),
    #[error("S1AP codec error: {0}")]
    S1ap(#[from] mme_s1ap::S1apError),
    #[error("NAS codec error: {0}")]
    Nas(#[from] mme_nas::NasError),
    #[error("GTP-U error: {0}")]
    Gtpu(#[from] mme_gtpu::GtpuError),
    #[error("transport error: {0}")]
    Transport(#[from] mme_transport::TransportError),
    #[error("core engine error: {0}")]
    Core(Box<mme_core::CoreError>),
    #[error("sim-enb error: {0}")]
    SimEnb(Box<mme_sim_enb::SimEnbError>),
    #[error("PCAP error: {0}")]
    Pcap(#[from] mme_pcap::PcapError),
    #[error("crypto error: {0}")]
    Crypto(#[from] mme_crypto::CryptoError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<mme_core::CoreError> for MatrixError {
    fn from(err: mme_core::CoreError) -> Self {
        Self::Core(Box::new(err))
    }
}

impl From<mme_sim_enb::SimEnbError> for MatrixError {
    fn from(err: mme_sim_enb::SimEnbError) -> Self {
        Self::SimEnb(Box::new(err))
    }
}

/// Top-level JSON manifest consumed by `scripts/tshark_cross_verify.py --vectors-json`.
#[derive(Debug, Serialize)]
pub struct TsharkMatrixManifest {
    pub generated_by: String,
    pub version: String,
    pub counts: MatrixCounts,
    pub s1ap: Vec<S1apVectorEntry>,
    pub nas: Vec<NasVectorEntry>,
    pub gtpu: Vec<GtpuVectorEntry>,
    pub sctp: Vec<SctpVectorEntry>,
}

#[derive(Debug, Serialize)]
pub struct MatrixCounts {
    pub s1ap: usize,
    pub nas: usize,
    pub gtpu: usize,
    pub sctp: usize,
    pub total: usize,
}

#[derive(Debug, Serialize)]
pub struct S1apVectorEntry {
    pub name: String,
    pub procedure_code: u8,
    pub pdu_type: String,
    pub pdu_choice: u8,
    pub hex: String,
    pub length_bytes: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct NasVectorEntry {
    pub name: String,
    pub security_header_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_type: Option<String>,
    pub hex: String,
    pub length_bytes: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct GtpuVectorEntry {
    pub name: String,
    pub message_type: u8,
    pub teid: String,
    pub hex: String,
    pub length_bytes: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct SctpVectorEntry {
    pub name: String,
    pub hex: String,
    pub length_bytes: usize,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub expect_fields: BTreeMap<String, String>,
}

/// Summary returned after generating a live E2E `.pcapng` capture.
#[derive(Debug, Serialize)]
pub struct E2ePcapSummary {
    pub path: PathBuf,
    pub bytes_written: u64,
    pub s1ap_packets: u64,
    pub plain_nas_packets: u64,
    pub gtpu_packets: u64,
    pub dropped_packets: u64,
}

impl From<PcapStats> for E2ePcapSummary {
    fn from(s: PcapStats) -> Self {
        Self {
            path: s.path,
            bytes_written: s.bytes_written,
            s1ap_packets: s.s1ap_packets,
            plain_nas_packets: s.plain_nas_packets,
            gtpu_packets: s.gtpu_packets,
            dropped_packets: s.dropped_packets,
        }
    }
}

fn s1ap_entry(
    name: &str,
    pdu: &S1apPdu,
    expect_fields: BTreeMap<String, String>,
) -> Result<S1apVectorEntry, MatrixError> {
    let encoded = pdu.encode()?;
    // Verify Rust decode round-trip too!
    let _ = S1apPdu::decode(&encoded)?;
    let choice = pdu.choice();
    let pdu_type = match choice {
        PduChoice::InitiatingMessage => "InitiatingMessage (0)",
        PduChoice::SuccessfulOutcome => "SuccessfulOutcome (1)",
        PduChoice::UnsuccessfulOutcome => "UnsuccessfulOutcome (2)",
    };
    Ok(S1apVectorEntry {
        name: name.to_string(),
        procedure_code: pdu.procedure_code(),
        pdu_type: pdu_type.to_string(),
        pdu_choice: choice.as_u8(),
        hex: hex::encode(&encoded),
        length_bytes: encoded.len(),
        expect_fields,
    })
}

fn nas_entry(
    name: &str,
    sec_hdr: u8,
    message_type: Option<&str>,
    encoded: &[u8],
    expect_fields: BTreeMap<String, String>,
) -> Result<NasVectorEntry, MatrixError> {
    // Verify Rust decode round-trip!
    let _ = mme_nas::NasPdu::decode(encoded)?;
    Ok(NasVectorEntry {
        name: name.to_string(),
        security_header_type: sec_hdr,
        message_type: message_type.map(ToString::to_string),
        hex: hex::encode(encoded),
        length_bytes: encoded.len(),
        expect_fields,
    })
}

fn gtpu_entry(
    name: &str,
    pkt: &GtpuPacket,
    expect_fields: BTreeMap<String, String>,
) -> Result<GtpuVectorEntry, MatrixError> {
    let encoded = pkt.encode();
    let _ = GtpuPacket::decode(&encoded)?;
    Ok(GtpuVectorEntry {
        name: name.to_string(),
        message_type: pkt.header.msg_type.as_u8(),
        teid: format!("{:08x}", pkt.header.teid.value()),
        hex: hex::encode(&encoded),
        length_bytes: encoded.len(),
        expect_fields,
    })
}

fn sctp_entry(
    name: &str,
    pkt: &SctpPacket,
    expect_fields: BTreeMap<String, String>,
) -> Result<SctpVectorEntry, MatrixError> {
    let encoded = pkt.encode()?;
    let _ = SctpPacket::decode(&encoded)?;
    Ok(SctpVectorEntry {
        name: name.to_string(),
        hex: hex::encode(&encoded),
        length_bytes: encoded.len(),
        expect_fields,
    })
}

fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

/// Builds a shared `AttachRequest` (IMSI + DCNR=1 + 5G NR additional security capability).
fn build_sample_attach_request(imsi: &Imsi) -> Result<Bytes, MatrixError> {
    let pdn_req = EsmMessage::PdnConnectivityRequest(PdnConnectivityRequest {
        ebi: 0,
        pti: 1,
        request_type: PdnRequestType::InitialRequest,
        pdn_type: PdnType::Ipv4,
        esm_info_transfer_flag: Some(true),
        apn: Some("internet".to_string()),
        pco: None,
        device_properties: None,
        epco: None,
    })
    .encode()?;

    let mut ue_net_cap = UeNetworkCapability::from_algorithms(0xF0, 0xF0);
    ue_net_cap.set_epco(true);
    ue_net_cap.set_dcnr(true);

    Ok(EmmMessage::AttachRequest(AttachRequest {
        attach_type: EpsAttachType::EpsAttach,
        ksi: 7,
        mobile_identity: EpsMobileIdentity::Imsi(imsi.clone()),
        ue_network_capability: ue_net_cap,
        esm_message_container: pdn_req.to_vec(),
        old_p_tmsi_signature: None,
        additional_guti: None,
        last_visited_registered_tai: None,
        drx_parameter: None,
        ms_network_capability: None,
        old_lai: None,
        tmsi_status: None,
        ms_classmark_2: None,
        ms_classmark_3: None,
        supported_codecs: None,
        additional_update_type: None,
        voice_domain_preference: None,
        device_properties: None,
        old_guti_type: None,
        ms_network_feature_support: None,
        ue_additional_security_capability: Some(UeAdditionalSecurityCapability::new([
            0xF0, 0x00, 0xF0, 0x00,
        ])),
    })
    .encode()?)
}

/// Builds a shared `AttachAccept` with configurable `restrict_dcnr`.
fn build_sample_attach_accept(plmn: PlmnId, guti: Guti, restrict_dcnr: bool) -> Result<Bytes, MatrixError> {
    let mut pco = ProtocolConfigurationOptions::new();
    pco.add_dns_ipv4(Ipv4Addr::new(8, 8, 8, 8));
    pco.add_dns_ipv4(Ipv4Addr::new(1, 1, 1, 1));
    pco.add_ipv4_mtu(1400);

    let esm_act = EsmMessage::ActivateDefaultEpsBearerContextRequest(
        ActivateDefaultEpsBearerContextRequest {
            ebi: Ebi::DEFAULT.value(),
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
    .encode()?;

    Ok(EmmMessage::AttachAccept(AttachAccept {
        attach_result: EpsAttachResult::EpsOnly,
        t3412: GprsTimer::from_minutes(12),
        tai_list: TaiList::from_tacs(plmn, vec![1, 7]),
        esm_message_container: esm_act.to_vec(),
        guti: Some(EpsMobileIdentity::Guti(guti)),
        location_area_id: None,
        ms_identity: None,
        emm_cause: None,
        t3402: None,
        t3423: None,
        equivalent_plmns: None,
        emergency_number_list: None,
        eps_network_feature_support: Some(EpsNetworkFeatureSupport::rel15(restrict_dcnr)),
        additional_update_result: None,
        t3412_extended: None,
    })
    .encode()?)
}

/// Builds the complete Rust-encoded PDU verification manifest for `tshark_cross_verify.py`.
pub fn build_tshark_matrix() -> Result<TsharkMatrixManifest, MatrixError> {
    let plmn = PlmnId::parse("001", "01")?;
    let imsi = Imsi::new("001010000000001")?;
    let tai = Tai::new(plmn, 1);
    let ecgi = EutranCgi {
        plmn,
        cell_id: 0x0010201,
    };
    let guti = Guti {
        plmn,
        mmegi: 0x8000,
        mmec: 1,
        m_tmsi: 0xC000_0001,
    };
    let stmsi = STmsi {
        mmec: 1,
        m_tmsi: 0xC000_0001,
    };
    let gummei = Gummei {
        plmn,
        mme_group_id: 0x8000,
        mme_code: 1,
    };

    // Real EPS AKA vector for AuthenticationRequest / AuthenticationResponse / NAS security
    let opc = compute_opc(&TEST_K, &TEST_OP);
    let sqn_bytes = sqn_to_bytes(32)?;
    let mil = milenage_f1_f5(&TEST_K, &opc, &TEST_RAND, &sqn_bytes, &TEST_AMF);
    let mut sqn_xor_ak = [0u8; 6];
    for i in 0..6 {
        sqn_xor_ak[i] = sqn_bytes[i] ^ mil.ak[i];
    }
    let mut autn = [0u8; 16];
    autn[0..6].copy_from_slice(&sqn_xor_ak);
    autn[6..8].copy_from_slice(&TEST_AMF);
    autn[8..16].copy_from_slice(&mil.mac_a);
    let kasme = derive_kasme(&mil.ck, &mil.ik, &plmn.to_tbcd_bytes(), &sqn_xor_ak);

    let attach_req_bytes = build_sample_attach_request(&imsi)?;
    let attach_accept_allow_endc = build_sample_attach_accept(plmn, guti, false)?;
    let attach_accept_restrict_dcnr = build_sample_attach_accept(plmn, guti, true)?;

    let auth_req_bytes = EmmMessage::AuthenticationRequest {
        ksi: 0,
        rand: TEST_RAND,
        autn,
    }
    .encode()?;
    let auth_resp_bytes = EmmMessage::AuthenticationResponse {
        res: mil.res.to_vec(),
    }
    .encode()?;

    // =========================================================================
    // 1. S1AP Matrix — All 52 distinct S1AP PDU types (59 vectors total)
    // =========================================================================
    let mut s1ap = Vec::new();

    // 1. S1SetupRequest (Macro eNB ID)
    let s1_setup_macro = S1SetupRequest {
        global_enb_id: GlobalEnbId {
            plmn,
            enb_id: EnbId::Macro(0x00102),
        },
        enb_name: Some("MeNB-Macro-01".to_string()),
        supported_tas: vec![SupportedTaItem {
            tac: 1,
            broadcast_plmns: vec![plmn],
        }],
        default_paging_drx: PagingDrx::V128,
    }
    .to_pdu();
    s1ap.push(s1ap_entry("S1SetupRequest_Macro", &s1_setup_macro, fields(&[]))?);

    // 2. S1SetupRequest (Home eNB ID, 28-bit)
    s1ap.push(s1ap_entry(
        "S1SetupRequest_Home",
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Home(0x0123_4567),
            },
            enb_name: Some("HeNB-Home-01".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 2,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V64,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 3. S1SetupRequest (ShortMacro eNB ID, 18-bit extension)
    s1ap.push(s1ap_entry(
        "S1SetupRequest_ShortMacro",
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::ShortMacro(0x2_ABCD),
            },
            enb_name: Some("eNB-ShortMacro".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 7,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V32,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 4. S1SetupRequest (LongMacro eNB ID, 21-bit extension)
    s1ap.push(s1ap_entry(
        "S1SetupRequest_LongMacro",
        &S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::LongMacro(0x15_4321),
            },
            enb_name: Some("eNB-LongMacro".to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 7,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V256,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 5. S1SetupResponse
    s1ap.push(s1ap_entry(
        "S1SetupResponse",
        &S1SetupResponse {
            mme_name: Some("mme-sim-01".to_string()),
            served_gummeis: vec![ServedGummeiItem {
                served_plmns: vec![plmn],
                served_group_ids: vec![0x8000],
                served_mmecs: vec![1],
            }],
            relative_mme_capacity: 255,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 6. S1SetupFailure
    s1ap.push(s1ap_entry(
        "S1SetupFailure",
        &S1SetupFailure {
            cause: Cause::Misc(CauseMisc::UnknownPlmn),
            time_to_wait: Some(TimeToWait::V10s),
            criticality_diagnostics: Some(CriticalityDiagnostics {
                procedure_code: Some(ProcedureCode::S1Setup.as_u8()),
                triggering_message: Some(TriggeringMessage::InitiatingMessage),
                procedure_criticality: Some(Criticality::Reject),
                ies_criticality_diagnostics: Some(vec![CriticalityDiagnosticsIeItem {
                    ie_criticality: Criticality::Reject,
                    ie_id: 59,
                    type_of_error: TypeOfError::NotUnderstood,
                }]),
            }),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 7. InitialUeMessage
    s1ap.push(s1ap_entry(
        "InitialUeMessage_AttachRequest",
        &InitialUeMessage {
            enb_ue_s1ap_id: 101,
            nas_pdu: S1apNasPdu::new(attach_req_bytes.clone()),
            tai,
            eutran_cgi: ecgi,
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
            s_tmsi: Some(stmsi),
            gummei: Some(gummei),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 8. DownlinkNasTransport (with AuthenticationRequest + HandoverRestrictionList)
    s1ap.push(s1ap_entry(
        "DownlinkNasTransport_AuthRequest",
        &DownlinkNasTransport {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            nas_pdu: S1apNasPdu::new(auth_req_bytes.clone()),
            handover_restriction_list: Some(HandoverRestrictionList {
                serving_plmn: plmn,
                equivalent_plmns: Some(vec![plmn]),
                forbidden_tas: Some(vec![ForbiddenTaItem {
                    plmn,
                    forbidden_tacs: vec![99],
                }]),
                forbidden_las: None,
                forbidden_inter_rats: Some(ForbiddenInterRats::Geran),
                nr_restriction_in_eps_as_secondary_rat: true,
            }),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 9. UplinkNasTransport (with AuthenticationResponse)
    s1ap.push(s1ap_entry(
        "UplinkNasTransport_AuthResponse",
        &UplinkNasTransport {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            nas_pdu: S1apNasPdu::new(auth_resp_bytes.clone()),
            eutran_cgi: ecgi,
            tai,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 10. InitialContextSetupRequest (LTE baseline)
    s1ap.push(s1ap_entry(
        "InitialContextSetupRequest_LTE",
        &InitialContextSetupRequest {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            ue_ambr: UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000),
            e_rabs_to_be_setup: vec![ERabToBeSetupItemCtxtSuReq {
                e_rab_id: 5,
                qos: ERabLevelQosParameters {
                    qci: 9,
                    arp_priority: 15,
                    pre_emption_capability: false,
                    pre_emption_vulnerability: true,
                    gbr_qos: None,
                },
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 1,
                )),
                gtp_teid: GtpTeid(0x1000_0001),
                nas_pdu: Some(attach_accept_allow_endc.clone()),
            }],
            ue_security_capabilities: UeSecurityCapabilities {
                encryption_algorithms: 0xE000,
                integrity_algorithms: 0xE000,
            },
            security_key: SecurityKey([0x42; 32]),
            handover_restriction_list: None,
            ue_radio_capability: None,
            subscriber_profile_id_for_rfp: None,
            nr_ue_security_capabilities: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 11. InitialContextSetupRequest (EN-DC Rel-15 full: Extended-UE-AMBR + NRUESecurityCapabilities + HandoverRestrictionList + GBR QoS)
    s1ap.push(s1ap_entry(
        "InitialContextSetupRequest_ENDC_ExtendedAMBR_NRSec_HRL",
        &InitialContextSetupRequest {
            mme_ue_s1ap_id: 2,
            enb_ue_s1ap_id: 102,
            ue_ambr: UeAggregateMaximumBitrate::with_extended(
                10_000_000_000,
                10_000_000_000,
                Some(12_000_000_000),
                Some(11_000_000_000),
            ),
            e_rabs_to_be_setup: vec![ERabToBeSetupItemCtxtSuReq {
                e_rab_id: 5,
                qos: ERabLevelQosParameters {
                    qci: 1,
                    arp_priority: 2,
                    pre_emption_capability: false,
                    pre_emption_vulnerability: false,
                    gbr_qos: Some(GbrQosInfo {
                        max_bitrate_dl: 128_000,
                        max_bitrate_ul: 128_000,
                        guaranteed_bitrate_dl: 64_000,
                        guaranteed_bitrate_ul: 64_000,
                    }),
                },
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 1,
                )),
                gtp_teid: GtpTeid(0x1000_0002),
                nas_pdu: Some(attach_accept_restrict_dcnr.clone()),
            }],
            ue_security_capabilities: UeSecurityCapabilities {
                encryption_algorithms: 0xE000,
                integrity_algorithms: 0xE000,
            },
            security_key: SecurityKey([0x7A; 32]),
            handover_restriction_list: Some(HandoverRestrictionList {
                serving_plmn: plmn,
                equivalent_plmns: None,
                forbidden_tas: None,
                forbidden_las: None,
                forbidden_inter_rats: None,
                nr_restriction_in_eps_as_secondary_rat: true,
            }),
            ue_radio_capability: None,
            subscriber_profile_id_for_rfp: Some(5),
            nr_ue_security_capabilities: Some(NrUeSecurityCapabilities {
                nr_encryption_algorithms: 0xE000,
                nr_integrity_algorithms: 0xE000,
            }),
        }
        .to_pdu(),
        fields(&[("s1ap.ExtendedBitRate", "12000000000")]),
    )?);

    // 12. InitialContextSetupResponse
    s1ap.push(s1ap_entry(
        "InitialContextSetupResponse",
        &InitialContextSetupResponse {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            e_rabs_setup: vec![ERabSetupItemCtxtSuRes {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 2,
                )),
                gtp_teid: GtpTeid(0x2000_0001),
            }],
            e_rabs_failed_to_setup: Some(vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::RadioResourcesNotAvailable),
            }]),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 13. InitialContextSetupFailure
    s1ap.push(s1ap_entry(
        "InitialContextSetupFailure",
        &InitialContextSetupFailure {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            cause: Cause::RadioNetwork(CauseRadioNetwork::FailureInRadioInterfaceProcedure),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 14. UeContextReleaseRequest
    s1ap.push(s1ap_entry(
        "UeContextReleaseRequest",
        &UeContextReleaseRequest {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            cause: Cause::RadioNetwork(CauseRadioNetwork::UserInactivity),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 15. UeContextReleaseCommand (pair)
    s1ap.push(s1ap_entry(
        "UeContextReleaseCommand_IdPair",
        &UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: 1,
                enb_ue_s1ap_id: 101,
            }),
            cause: Cause::Nas(CauseNas::Detach),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 16. UeContextReleaseCommand (MmeUeS1apId only)
    s1ap.push(s1ap_entry(
        "UeContextReleaseCommand_MmeIdOnly",
        &UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::MmeUeS1apId(1),
            cause: Cause::Nas(CauseNas::NormalRelease),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 17. UeContextReleaseComplete
    s1ap.push(s1ap_entry(
        "UeContextReleaseComplete",
        &UeContextReleaseComplete {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 18. Paging (S-TMSI + PagingDRX)
    s1ap.push(s1ap_entry(
        "Paging_STMSI",
        &Paging {
            ue_identity_index_value: UeIdentityIndexValue::from_imsi_number(101_000_000_001),
            ue_paging_id: UePagingId::STmsi(stmsi),
            paging_drx: Some(PagingDrx::V128),
            cn_domain: CnDomain::Ps,
            tai_list: vec![tai, Tai::new(plmn, 7)],
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 19. Paging (IMSI)
    s1ap.push(s1ap_entry(
        "Paging_IMSI",
        &Paging {
            ue_identity_index_value: UeIdentityIndexValue(42),
            ue_paging_id: UePagingId::Imsi(Bytes::from_static(&[
                0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xf1,
            ])),
            paging_drx: None,
            cn_domain: CnDomain::Cs,
            tai_list: vec![tai],
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 20. Reset (S1Interface)
    s1ap.push(s1ap_entry(
        "Reset_S1Interface",
        &Reset {
            cause: Cause::Misc(CauseMisc::HardwareFailure),
            reset_type: ResetType::S1Interface,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 21. Reset (PartOfS1Interface)
    s1ap.push(s1ap_entry(
        "Reset_PartOfS1Interface",
        &Reset {
            cause: Cause::Transport(CauseTransport::TransportResourceUnavailable),
            reset_type: ResetType::PartOfS1Interface(vec![UeAssociatedLogicalS1ConnectionItem {
                mme_ue_s1ap_id: Some(1),
                enb_ue_s1ap_id: Some(101),
            }]),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 22. ResetAcknowledge
    s1ap.push(s1ap_entry(
        "ResetAcknowledge",
        &ResetAcknowledge {
            ue_associated_logical_s1_connection_list: Some(vec![
                UeAssociatedLogicalS1ConnectionItem {
                    mme_ue_s1ap_id: Some(1),
                    enb_ue_s1ap_id: Some(101),
                },
            ]),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 23. ErrorIndication
    s1ap.push(s1ap_entry(
        "ErrorIndication",
        &ErrorIndication {
            mme_ue_s1ap_id: Some(1),
            enb_ue_s1ap_id: Some(101),
            cause: Some(Cause::Protocol(CauseProtocol::SemanticError)),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 24. UeCapabilityInfoIndication (200-byte UERadioCapability OCTET STRING)
    // Note: UERadioCapability is carried as an opaque OCTET STRING (RRC container);
    // zero-filled 200-byte payload exercises APER multi-byte length determinant (>= 128 bytes: 0x80 0xC8).
    s1ap.push(s1ap_entry(
        "UeCapabilityInfoIndication_200B",
        &UeCapabilityInfoIndication {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            ue_radio_capability: Bytes::from(vec![0x00u8; 200]),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 25. PathSwitchRequest
    s1ap.push(s1ap_entry(
        "PathSwitchRequest",
        &PathSwitchRequest {
            enb_ue_s1ap_id: 202,
            e_rabs_to_be_switched_dl: vec![ERabToBeSwitchedDlItem {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 3,
                )),
                gtp_teid: GtpTeid(0x3000_0001),
            }],
            source_mme_ue_s1ap_id: 1,
            eutran_cgi: ecgi,
            tai,
            ue_security_capabilities: UeSecurityCapabilities {
                encryption_algorithms: 0xE000,
                integrity_algorithms: 0xE000,
            },
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 26. PathSwitchRequestAcknowledge
    s1ap.push(s1ap_entry(
        "PathSwitchRequestAcknowledge",
        &PathSwitchRequestAcknowledge {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 202,
            ue_ambr: Some(UeAggregateMaximumBitrate::new(2_000_000_000, 1_000_000_000)),
            e_rabs_to_be_switched_ul: Some(vec![ERabToBeSwitchedUlItem {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 1,
                )),
                gtp_teid: GtpTeid(0x1000_0001),
            }]),
            e_rabs_to_be_released: Some(vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            security_context: SecurityContext {
                next_hop_chaining_count: 1,
                next_hop_parameter: [0x5A; 32],
            },
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 27. E-RABModificationIndication (EN-DC Option 3x)
    s1ap.push(s1ap_entry(
        "ERabModificationIndication_ENDC_Option3x",
        &ERabModificationIndication {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            e_rabs_to_be_modified: vec![ERabToBeModifiedItemBearerModInd {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 50,
                )),
                dl_gtp_teid: GtpTeid(0x5678_9ABC),
            }],
            e_rabs_not_to_be_modified: Some(vec![ERabToBeModifiedItemBearerModInd {
                e_rab_id: 6,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 10, 0, 2,
                )),
                dl_gtp_teid: GtpTeid(0x2000_0002),
            }]),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 28. E-RABModificationConfirm (EN-DC Option 3x)
    s1ap.push(s1ap_entry(
        "ERabModificationConfirm_ENDC_Option3x",
        &ERabModificationConfirm {
            mme_ue_s1ap_id: 1,
            enb_ue_s1ap_id: 101,
            e_rabs_modified: Some(vec![ERabModifyItemBearerModConf { e_rab_id: 5 }]),
            e_rabs_failed_to_modify: Some(vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            e_rabs_to_be_released: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // -------------------------------------------------------------------------
    // Phase 2 S1AP PDUs (31 distinct PDU types -> 59 total S1AP vectors)
    // -------------------------------------------------------------------------
    let eq_plmn = PlmnId::parse("310", "410")?;
    let qos_volte = ERabLevelQosParameters {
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
    };
    let qos_default = ERabLevelQosParameters {
        qci: 9,
        arp_priority: 15,
        pre_emption_capability: false,
        pre_emption_vulnerability: true,
        gbr_qos: None,
    };
    let crit_diag_for = |proc_code: ProcedureCode| CriticalityDiagnostics {
        procedure_code: Some(proc_code.as_u8()),
        triggering_message: Some(TriggeringMessage::InitiatingMessage),
        procedure_criticality: Some(Criticality::Reject),
        ies_criticality_diagnostics: Some(vec![CriticalityDiagnosticsIeItem {
            ie_criticality: Criticality::Reject,
            ie_id: ProtocolIeId::Cause.as_u16(),
            type_of_error: TypeOfError::NotUnderstood,
        }]),
    };

    // Valid integrity-protected ESM NAS containers for Dedicated Bearer procedures
    let esm_act_ded_nas = S1apNasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x01, 0x62, 0x00, 0xC5, 0x05, 0x01, 0x01, 0x01, 0x20,
    ]));
    let esm_mod_bearer_nas = S1apNasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x02, 0x62, 0x00, 0xC9,
    ]));
    let esm_deact_bearer_nas = S1apNasPdu::new(Bytes::from_static(&[
        0x17, 0x11, 0x22, 0x33, 0x44, 0x03, 0x62, 0x00, 0xCD, 0x24,
    ]));

    // Group 1: Dedicated Bearer Management (Procs 5, 6, 7, 8 — 7 PDUs)

    // 29. E-RABSetupRequest
    s1ap.push(s1ap_entry(
        "ERabSetupRequest",
        &ERabSetupRequest {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            ue_ambr: Some(UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000)),
            e_rabs_to_be_setup: vec![
                ERabToBeSetupItemBearerSuReq {
                    e_rab_id: 6,
                    qos: qos_volte,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 20, 0, 1,
                    )),
                    gtp_teid: GtpTeid(0x1122_3344),
                    nas_pdu: esm_act_ded_nas.clone(),
                },
                ERabToBeSetupItemBearerSuReq {
                    e_rab_id: 7,
                    qos: qos_default,
                    transport_layer_address: TransportLayerAddress::from_ipv6(Ipv6Addr::new(
                        0x2001, 0x0db8, 0, 0, 0, 0, 0, 7,
                    )),
                    gtp_teid: GtpTeid(0x5566_7788),
                    nas_pdu: esm_act_ded_nas,
                },
            ],
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 30. E-RABSetupResponse
    s1ap.push(s1ap_entry(
        "ERabSetupResponse",
        &ERabSetupResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_setup: Some(vec![ERabSetupItemBearerSuRes {
                e_rab_id: 6,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 20, 0, 2,
                )),
                gtp_teid: GtpTeid(0xAABB_CCDD),
            }]),
            e_rabs_failed_to_setup: Some(vec![ERabItem {
                e_rab_id: 7,
                cause: Cause::RadioNetwork(CauseRadioNetwork::RadioResourcesNotAvailable),
            }]),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 31. E-RABModifyRequest
    s1ap.push(s1ap_entry(
        "ERabModifyRequest",
        &ERabModifyRequest {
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
                qos: qos_volte,
                nas_pdu: esm_mod_bearer_nas,
            }],
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 32. E-RABModifyResponse
    s1ap.push(s1ap_entry(
        "ERabModifyResponse",
        &ERabModifyResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_modified: Some(vec![ERabModifyItemBearerModRes { e_rab_id: 6 }]),
            e_rabs_failed_to_modify: Some(vec![ERabItem {
                e_rab_id: 8,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 33. E-RABReleaseCommand
    s1ap.push(s1ap_entry(
        "ERabReleaseCommand",
        &ERabReleaseCommand {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            ue_ambr: Some(UeAggregateMaximumBitrate::new(500_000_000, 250_000_000)),
            e_rabs_to_be_released: vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::Nas(CauseNas::NormalRelease),
            }],
            nas_pdu: Some(esm_deact_bearer_nas),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 34. E-RABReleaseResponse
    s1ap.push(s1ap_entry(
        "ERabReleaseResponse",
        &ERabReleaseResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_released: Some(vec![ERabReleaseItemBearerRelComp { e_rab_id: 6 }]),
            e_rabs_failed_to_release: Some(vec![ERabItem {
                e_rab_id: 9,
                cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
            }]),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 35. E-RABReleaseIndication
    s1ap.push(s1ap_entry(
        "ERabReleaseIndication",
        &ERabReleaseIndication {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            e_rabs_released: vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(CauseRadioNetwork::ReleaseDueToEutranGeneratedReason),
            }],
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // Group 2: S1 Handover Full Suite (Procs 0, 1, 2, 4, 24, 25 — 11 PDUs)
    let src_to_tgt = SourceEnbToTargetEnbTransparentContainer {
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
    .encode()?;
    let tgt_to_src = TargetEnbToSourceEnbTransparentContainer {
        rrc_container: Bytes::from_static(&[0x80]),
    }
    .encode()?;

    // 36. HandoverRequired
    s1ap.push(s1ap_entry(
        "HandoverRequired",
        &HandoverRequired {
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
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 37. HandoverCommand
    s1ap.push(s1ap_entry(
        "HandoverCommand",
        &HandoverCommand {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            handover_type: HandoverType::IntraLte,
            e_rabs_subject_to_data_forwarding: Some(vec![ERabDataForwardingItem {
                e_rab_id: 5,
                dl_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2,
                ))),
                dl_gtp_teid: Some(GtpTeid(0xDEAD_0001)),
                ul_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2,
                ))),
                ul_gtp_teid: Some(GtpTeid(0xDEAD_0002)),
            }]),
            e_rabs_to_release: Some(vec![ERabItem {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(
                    CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell,
                ),
            }]),
            target_to_source_transparent_container: tgt_to_src.clone(),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 38. HandoverPreparationFailure
    s1ap.push(s1ap_entry(
        "HandoverPreparationFailure",
        &HandoverPreparationFailure {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HoTargetNotAllowed),
            criticality_diagnostics: Some(crit_diag_for(ProcedureCode::HandoverPreparation)),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 39. HandoverRequest
    s1ap.push(s1ap_entry(
        "HandoverRequest",
        &HandoverRequest {
            mme_ue_s1ap_id: 1001,
            handover_type: HandoverType::IntraLte,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            ue_ambr: UeAggregateMaximumBitrate::new(1_000_000_000, 500_000_000),
            e_rabs_to_be_setup: vec![
                ERabToBeSetupItemHoReq {
                    e_rab_id: 5,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 10, 0, 1,
                    )),
                    gtp_teid: GtpTeid(0x0102_0304),
                    qos: qos_default,
                },
                ERabToBeSetupItemHoReq {
                    e_rab_id: 6,
                    transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                        10, 10, 0, 1,
                    )),
                    gtp_teid: GtpTeid(0x0506_0708),
                    qos: qos_volte,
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
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 40. HandoverRequestAcknowledge
    s1ap.push(s1ap_entry(
        "HandoverRequestAcknowledge",
        &HandoverRequestAcknowledge {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            e_rabs_admitted: vec![ERabAdmittedItem {
                e_rab_id: 5,
                transport_layer_address: TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2,
                )),
                gtp_teid: GtpTeid(0xCAFE_0005),
                dl_transport_layer_address: Some(TransportLayerAddress::from_ipv4(Ipv4Addr::new(
                    10, 30, 0, 2,
                ))),
                dl_gtp_teid: Some(GtpTeid(0xDEAD_0001)),
                ul_transport_layer_address: None,
                ul_gtp_teid: None,
            }],
            e_rabs_failed_to_setup: Some(vec![ERabFailedToSetupItemHoReqAck {
                e_rab_id: 6,
                cause: Cause::RadioNetwork(
                    CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell,
                ),
            }]),
            target_to_source_transparent_container: tgt_to_src,
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 41. HandoverFailure
    s1ap.push(s1ap_entry(
        "HandoverFailure",
        &HandoverFailure {
            mme_ue_s1ap_id: 1001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::NoRadioResourcesAvailableInTargetCell),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 42. HandoverNotify
    s1ap.push(s1ap_entry(
        "HandoverNotify",
        &HandoverNotify {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            eutran_cgi: EutranCgi {
                plmn,
                cell_id: 0x0002_0201,
            },
            tai: Tai::new(plmn, 2),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 43. HandoverCancel
    s1ap.push(s1ap_entry(
        "HandoverCancel",
        &HandoverCancel {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 44. HandoverCancelAcknowledge
    s1ap.push(s1ap_entry(
        "HandoverCancelAcknowledge",
        &HandoverCancelAcknowledge {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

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

    // 45. eNBStatusTransfer
    s1ap.push(s1ap_entry(
        "EnbStatusTransfer",
        &EnbStatusTransfer {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            status_transfer_container: status_container.clone(),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 46. MMEStatusTransfer
    s1ap.push(s1ap_entry(
        "MmeStatusTransfer",
        &MmeStatusTransfer {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 3001,
            status_transfer_container: status_container,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // Group 3: Context Mod, Config Update, NAS Non-Delivery, Overload & EN-DC Usage (13 PDUs)

    // 47. UEContextModificationRequest
    s1ap.push(s1ap_entry(
        "UeContextModificationRequest",
        &UeContextModificationRequest {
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
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 48. UEContextModificationResponse
    s1ap.push(s1ap_entry(
        "UeContextModificationResponse",
        &UeContextModificationResponse {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 49. UEContextModificationFailure
    s1ap.push(s1ap_entry(
        "UeContextModificationFailure",
        &UeContextModificationFailure {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            cause: Cause::RadioNetwork(CauseRadioNetwork::InteractionWithOtherProcedure),
            criticality_diagnostics: Some(crit_diag_for(ProcedureCode::UeContextModification)),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 50. eNBConfigurationUpdate
    s1ap.push(s1ap_entry(
        "EnbConfigurationUpdate",
        &EnbConfigurationUpdate {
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
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 51. eNBConfigurationUpdateAcknowledge
    s1ap.push(s1ap_entry(
        "EnbConfigurationUpdateAcknowledge",
        &EnbConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 52. eNBConfigurationUpdateFailure
    s1ap.push(s1ap_entry(
        "EnbConfigurationUpdateFailure",
        &EnbConfigurationUpdateFailure {
            cause: Cause::Misc(CauseMisc::ControlProcessingOverload),
            time_to_wait: Some(TimeToWait::V20s),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 53. MMEConfigurationUpdate
    s1ap.push(s1ap_entry(
        "MmeConfigurationUpdate",
        &MmeConfigurationUpdate {
            mme_name: Some("MME-SIM-UPDATED".to_string()),
            served_gummeis: Some(vec![ServedGummeiItem {
                served_plmns: vec![plmn],
                served_group_ids: vec![1, 2],
                served_mmecs: vec![1, 2],
            }]),
            relative_mme_capacity: Some(128),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 54. MMEConfigurationUpdateAcknowledge
    s1ap.push(s1ap_entry(
        "MmeConfigurationUpdateAcknowledge",
        &MmeConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 55. MMEConfigurationUpdateFailure
    s1ap.push(s1ap_entry(
        "MmeConfigurationUpdateFailure",
        &MmeConfigurationUpdateFailure {
            cause: Cause::Misc(CauseMisc::OmIntervention),
            time_to_wait: Some(TimeToWait::V5s),
            criticality_diagnostics: None,
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 56. NASNonDeliveryIndication
    s1ap.push(s1ap_entry(
        "NasNonDeliveryIndication",
        &NasNonDeliveryIndication {
            mme_ue_s1ap_id: 1001,
            enb_ue_s1ap_id: 2001,
            nas_pdu: S1apNasPdu::new(auth_req_bytes.clone()),
            cause: Cause::RadioNetwork(CauseRadioNetwork::RadioConnectionWithUeLost),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 57. OverloadStart
    s1ap.push(s1ap_entry(
        "OverloadStart",
        &OverloadStart {
            overload_response: OverloadResponse::OverloadAction(
                OverloadAction::RejectRrcCrNonEmergencyMoDt,
            ),
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // 58. OverloadStop
    s1ap.push(s1ap_entry("OverloadStop", &OverloadStop.to_pdu(), fields(&[]))?);

    // 59. SecondaryRATDataUsageReport
    s1ap.push(s1ap_entry(
        "SecondaryRatDataUsageReport",
        &SecondaryRatDataUsageReport {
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
        }
        .to_pdu(),
        fields(&[]),
    )?);

    // =========================================================================
    // 2. NAS Matrix — EMM & ESM + Protected SMC + Short-MAC ServiceRequest
    // =========================================================================
    let mut nas = Vec::new();

    nas.push(nas_entry(
        "AttachRequest_IMSI_DCNR",
        0,
        Some("0x41 (Attach Request)"),
        &attach_req_bytes,
        fields(&[]),
    )?);
    nas.push(nas_entry(
        "AttachAccept_RestrictDCNR_False",
        0,
        Some("0x42 (Attach Accept)"),
        &attach_accept_allow_endc,
        fields(&[]),
    )?);
    nas.push(nas_entry(
        "AttachAccept_RestrictDCNR_True",
        0,
        Some("0x42 (Attach Accept)"),
        &attach_accept_restrict_dcnr,
        fields(&[]),
    )?);

    let act_def_acc = EsmMessage::ActivateDefaultEpsBearerContextAccept(
        ActivateDefaultEpsBearerContextAccept {
            ebi: 5,
            pti: 0,
            pco: None,
            epco: None,
        },
    )
    .encode()?;
    let attach_comp_bytes = EmmMessage::AttachComplete(AttachComplete {
        esm_message_container: act_def_acc.to_vec(),
    })
    .encode()?;
    nas.push(nas_entry(
        "AttachComplete",
        0,
        Some("0x43 (Attach Complete)"),
        &attach_comp_bytes,
        fields(&[]),
    )?);

    let attach_rej_bytes = EmmMessage::AttachReject(AttachReject {
        emm_cause: EmmCause::EPS_SERVICES_NOT_ALLOWED,
        esm_message_container: None,
        t3346: None,
        t3402: Some(GprsTimer::from_minutes(12)),
    })
    .encode()?;
    nas.push(nas_entry(
        "AttachReject",
        0,
        Some("0x44 (Attach Reject)"),
        &attach_rej_bytes,
        fields(&[]),
    )?);

    nas.push(nas_entry(
        "AuthenticationRequest",
        0,
        Some("0x52 (Authentication Request)"),
        &auth_req_bytes,
        fields(&[]),
    )?);
    nas.push(nas_entry(
        "AuthenticationResponse",
        0,
        Some("0x53 (Authentication Response)"),
        &auth_resp_bytes,
        fields(&[]),
    )?);

    let auth_fail_bytes = EmmMessage::AuthenticationFailure {
        cause: EmmCause::SYNCH_FAILURE,
        auts: Some([0x11; 14]),
    }
    .encode()?;
    nas.push(nas_entry(
        "AuthenticationFailure_SynchFailure_AUTS",
        0,
        Some("0x5c (Authentication Failure)"),
        &auth_fail_bytes,
        fields(&[]),
    )?);

    let smc_plain = EmmMessage::SecurityModeCommand(SecurityModeCommand {
        selected_algorithms: NasSecurityAlgorithms {
            ciphering: CipheringAlgorithm::Eea2,
            integrity: IntegrityAlgorithm::Eia2,
        },
        ksi: 0,
        replayed_ue_security_capabilities: UeSecurityCapability {
            raw: vec![0xF0, 0xF0],
        },
        imeisv_request: Some(1),
        replayed_nonce_ue: None,
        nonce_mme: None,
        replayed_ue_additional_security_capability: Some(UeAdditionalSecurityCapability::new([
            0xF0, 0x00, 0xF0, 0x00,
        ])),
    })
    .encode()?;
    nas.push(nas_entry(
        "SecurityModeCommand_Plain",
        0,
        Some("0x5d (Security Mode Command)"),
        &smc_plain,
        fields(&[]),
    )?);

    let mut nas_sec = NasSecurityState::new(
        derive_knas_enc(&kasme, CipheringAlgorithm::Eea2),
        derive_knas_int(&kasme, IntegrityAlgorithm::Eia2),
        CipheringAlgorithm::Eea2,
        IntegrityAlgorithm::Eia2,
        0,
    );
    let smc_protected = nas_sec.protect_dl(
        SecurityHeaderType::IntegrityProtectedNewSecCtx,
        &smc_plain,
    )?;
    nas.push(nas_entry(
        "SecurityModeCommand_IntegrityProtected_EIA2",
        3,
        Some("0x5d (Security Mode Command)"),
        &smc_protected,
        fields(&[]),
    )?);

    let smc_complete_bytes = EmmMessage::SecurityModeComplete(SecurityModeComplete {
        imeisv: Some(EpsMobileIdentity::Imeisv("3517560515239901".to_string())),
        replayed_nas_message_container: None,
    })
    .encode()?;
    nas.push(nas_entry(
        "SecurityModeComplete_Plain",
        0,
        Some("0x5e (Security Mode Complete)"),
        &smc_complete_bytes,
        fields(&[]),
    )?);

    let smc_reject_bytes = EmmMessage::SecurityModeReject(SecurityModeReject {
        emm_cause: EmmCause::UE_SECURITY_CAPABILITIES_MISMATCH,
    })
    .encode()?;
    nas.push(nas_entry(
        "SecurityModeReject",
        0,
        Some("0x5f (Security Mode Reject)"),
        &smc_reject_bytes,
        fields(&[]),
    )?);

    let sr_bytes = nas_sec.build_service_request()?.encode()?;
    nas.push(nas_entry(
        "ServiceRequest_ShortMAC_SecHdr12",
        12,
        None,
        &sr_bytes,
        fields(&[]),
    )?);

    let sr_reject_bytes = EmmMessage::ServiceReject(ServiceReject {
        emm_cause: EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED,
        t3442: None,
        t3346: None,
    })
    .encode()?;
    nas.push(nas_entry(
        "ServiceReject",
        0,
        Some("0x4e (Service Reject)"),
        &sr_reject_bytes,
        fields(&[]),
    )?);

    let tau_req_bytes = EmmMessage::TrackingAreaUpdateRequest(TrackingAreaUpdateRequest {
        eps_update_type: EpsUpdateType {
            active_flag: true,
            update_type: EpsUpdateTypeValue::TaUpdating,
        },
        ksi: 0,
        old_guti: EpsMobileIdentity::Guti(guti),
        non_current_native_ksi: None,
        gprs_ciphering_key_seq_num: None,
        old_p_tmsi_signature: None,
        additional_guti: None,
        nonce_ue: None,
        ue_network_capability: None,
        last_visited_registered_tai: Some(tai),
        drx_parameter: None,
        ue_radio_capability_info_update_needed: None,
        eps_bearer_context_status: Some(0x0020),
        ms_network_capability: None,
        old_lai: None,
        tmsi_status: None,
        additional_update_type: None,
        voice_domain_preference: None,
        old_guti_type: None,
        device_properties: None,
        ms_network_feature_support: None,
        ue_additional_security_capability: None,
    })
    .encode()?;
    nas.push(nas_entry(
        "TrackingAreaUpdateRequest",
        0,
        Some("0x48 (Tracking Area Update Request)"),
        &tau_req_bytes,
        fields(&[]),
    )?);

    let tau_acc_bytes = EmmMessage::TrackingAreaUpdateAccept(TrackingAreaUpdateAccept {
        eps_update_result: EpsUpdateResult::TaUpdated,
        t3412: Some(GprsTimer::from_minutes(12)),
        guti: Some(EpsMobileIdentity::Guti(guti)),
        tai_list: Some(TaiList::from_tacs(plmn, vec![1, 7])),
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
    })
    .encode()?;
    nas.push(nas_entry(
        "TrackingAreaUpdateAccept",
        0,
        Some("0x49 (Tracking Area Update Accept)"),
        &tau_acc_bytes,
        fields(&[]),
    )?);

    let tau_rej_bytes = EmmMessage::TrackingAreaUpdateReject(TrackingAreaUpdateReject {
        emm_cause: EmmCause::TRACKING_AREA_NOT_ALLOWED,
        t3346: None,
    })
    .encode()?;
    nas.push(nas_entry(
        "TrackingAreaUpdateReject",
        0,
        Some("0x4b (Tracking Area Update Reject)"),
        &tau_rej_bytes,
        fields(&[]),
    )?);

    let detach_mo_bytes = EmmMessage::DetachRequestMo(DetachRequestMo {
        detach_type: DetachType {
            switch_off: false,
            type_of_detach: DetachType::MO_EPS_DETACH,
        },
        ksi: 0,
        mobile_identity: EpsMobileIdentity::Guti(guti),
    })
    .encode()?;
    nas.push(nas_entry(
        "DetachRequestMO",
        0,
        Some("0x45 (Detach Request)"),
        &detach_mo_bytes,
        fields(&[]),
    )?);

    let detach_mt_bytes = EmmMessage::DetachRequestMt(DetachRequestMt {
        detach_type: DetachType {
            switch_off: false,
            type_of_detach: DetachType::MT_REATTACH_NOT_REQUIRED,
        },
        emm_cause: Some(EmmCause::IMPLICITLY_DETACHED),
    })
    .encode()?;
    nas.push(nas_entry(
        "DetachRequestMT",
        0,
        Some("0x45 (Detach Request)"),
        &detach_mt_bytes,
        fields(&[]),
    )?);

    let detach_acc_bytes = EmmMessage::DetachAccept.encode()?;
    nas.push(nas_entry(
        "DetachAccept",
        0,
        Some("0x46 (Detach Accept)"),
        &detach_acc_bytes,
        fields(&[]),
    )?);

    let id_req_bytes = EmmMessage::IdentityRequest(IdentityRequest {
        identity_type: IdentityType::Imsi,
    })
    .encode()?;
    nas.push(nas_entry(
        "IdentityRequest_IMSI",
        0,
        Some("0x55 (Identity Request)"),
        &id_req_bytes,
        fields(&[]),
    )?);

    let id_resp_bytes = EmmMessage::IdentityResponse(IdentityResponse {
        mobile_identity: EpsMobileIdentity::Imsi(imsi),
    })
    .encode()?;
    nas.push(nas_entry(
        "IdentityResponse_IMSI",
        0,
        Some("0x56 (Identity Response)"),
        &id_resp_bytes,
        fields(&[]),
    )?);

    let emm_status_bytes = EmmMessage::EmmStatus(EmmStatus {
        emm_cause: EmmCause::PROTOCOL_ERROR_UNSPECIFIED,
    })
    .encode()?;
    nas.push(nas_entry(
        "EmmStatus",
        0,
        Some("0x60 (EMM Status)"),
        &emm_status_bytes,
        fields(&[]),
    )?);

    // Standalone ESM messages (per 3GPP TS 24.301 §4.4.4.3, standalone ESM messages on S1AP are
    // wrapped in a security-protected NAS header; SecHdr=1 IntegrityProtected keeps the inner ESM
    // plaintext so Wireshark dissects both the 128-EIA2 security envelope and every ESM IE).
    // Minimal valid TFT: Create New TFT (opcode=1, E=0, num_filters=1), PF id=1 dir=bi(3), eval=1, len=2, proto=17 (UDP)
    let tft = TrafficFlowTemplate::new(vec![0x21, 0x31, 0x01, 0x02, 0x30, 0x11])?;
    let ded_req_plain = EsmMessage::ActivateDedicatedEpsBearerContextRequest(
        ActivateDedicatedEpsBearerContextRequest {
            ebi: 6,
            pti: 0,
            linked_ebi: 5,
            eps_qos: EpsQualityOfService::non_gbr(5),
            tft,
            transaction_identifier: None,
            negotiated_qos: None,
            negotiated_llc_sapi: None,
            radio_priority: None,
            packet_flow_id: None,
            pco: None,
            epco: None,
        },
    )
    .encode()?;
    let ded_req_bytes =
        nas_sec.protect_dl(SecurityHeaderType::IntegrityProtected, &ded_req_plain)?;
    nas.push(nas_entry(
        "ActivateDedicatedEpsBearerContextRequest_IntegrityProtected",
        1,
        Some("0xc5 (Activate Dedicated EPS Bearer Context Request)"),
        &ded_req_bytes,
        fields(&[]),
    )?);

    let ded_acc_plain = EsmMessage::ActivateDedicatedEpsBearerContextAccept(
        ActivateDedicatedEpsBearerContextAccept {
            ebi: 6,
            pti: 0,
            pco: None,
            epco: None,
        },
    )
    .encode()?;
    let ded_acc_bytes =
        nas_sec.protect_ul(SecurityHeaderType::IntegrityProtected, &ded_acc_plain)?;
    nas.push(nas_entry(
        "ActivateDedicatedEpsBearerContextAccept_IntegrityProtected",
        1,
        Some("0xc6 (Activate Dedicated EPS Bearer Context Accept)"),
        &ded_acc_bytes,
        fields(&[]),
    )?);

    let deact_req_plain = EsmMessage::DeactivateEpsBearerContextRequest(
        DeactivateEpsBearerContextRequest {
            ebi: 6,
            pti: 0,
            esm_cause: EsmCause::REGULAR_DEACTIVATION,
            pco: None,
            back_off_timer: None,
            epco: None,
        },
    )
    .encode()?;
    let deact_req_bytes =
        nas_sec.protect_dl(SecurityHeaderType::IntegrityProtected, &deact_req_plain)?;
    nas.push(nas_entry(
        "DeactivateEpsBearerContextRequest_IntegrityProtected",
        1,
        Some("0xcd (Deactivate EPS Bearer Context Request)"),
        &deact_req_bytes,
        fields(&[]),
    )?);

    let deact_acc_plain = EsmMessage::DeactivateEpsBearerContextAccept(
        DeactivateEpsBearerContextAccept {
            ebi: 6,
            pti: 0,
            pco: None,
            epco: None,
        },
    )
    .encode()?;
    let deact_acc_bytes =
        nas_sec.protect_ul(SecurityHeaderType::IntegrityProtected, &deact_acc_plain)?;
    nas.push(nas_entry(
        "DeactivateEpsBearerContextAccept_IntegrityProtected",
        1,
        Some("0xce (Deactivate EPS Bearer Context Accept)"),
        &deact_acc_bytes,
        fields(&[]),
    )?);

    let esm_info_req_plain = EsmMessage::EsmInformationRequest(EsmInformationRequest {
        ebi: 0,
        pti: 1,
    })
    .encode()?;
    let esm_info_req_bytes =
        nas_sec.protect_dl(SecurityHeaderType::IntegrityProtected, &esm_info_req_plain)?;
    nas.push(nas_entry(
        "EsmInformationRequest_IntegrityProtected",
        1,
        Some("0xd9 (ESM Information Request)"),
        &esm_info_req_bytes,
        fields(&[]),
    )?);

    let esm_info_resp_plain = EsmMessage::EsmInformationResponse(EsmInformationResponse {
        ebi: 0,
        pti: 1,
        apn: Some("internet".to_string()),
        pco: None,
        epco: None,
    })
    .encode()?;
    let esm_info_resp_bytes =
        nas_sec.protect_ul(SecurityHeaderType::IntegrityProtected, &esm_info_resp_plain)?;
    nas.push(nas_entry(
        "EsmInformationResponse_IntegrityProtected",
        1,
        Some("0xda (ESM Information Response)"),
        &esm_info_resp_bytes,
        fields(&[]),
    )?);

    // =========================================================================
    // 3. GTP-U Matrix — All GTPv1-U message types + Extension Header
    // =========================================================================
    let mut gtpu = vec![
        gtpu_entry("EchoRequest", &GtpuPacket::echo_request(1), fields(&[]))?,
        gtpu_entry(
            "EchoResponse",
            &GtpuPacket::echo_response(1, 0),
            fields(&[]),
        )?,
        gtpu_entry(
            "EndMarker",
            &GtpuPacket::end_marker(Teid(0x1234_5678)),
            fields(&[]),
        )?,
        gtpu_entry(
            "ErrorIndication_IPv4",
            &GtpuPacket::error_indication(
                Teid(0xDEAD_BEEF),
                IpAddr::V4(Ipv4Addr::new(10, 10, 0, 50)),
            ),
            fields(&[]),
        )?,
        gtpu_entry(
            "ErrorIndication_IPv6",
            &GtpuPacket::error_indication(
                Teid(0xCAFE_BABE),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0050)),
            ),
            fields(&[]),
        )?,
    ];

    let inner_icmp = build_ipv4_icmp_echo_request(
        Ipv4Addr::new(10, 45, 0, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        0x1234,
        1,
        b"mme-simulator-icmp-probe",
    )?;
    gtpu.push(gtpu_entry(
        "GPdu_InnerICMP_EchoRequest",
        &GtpuPacket::g_pdu(Teid(0x1000_0001), inner_icmp.clone()),
        fields(&[]),
    )?);

    let probe = MmetProbeHeader::new(42, 7, 1_733_846_400_000_000_000);
    let mut udp_payload = vec![0x55u8; 48];
    udp_payload[..MMET_HEADER_LEN].copy_from_slice(&probe.encode());
    let inner_udp = build_ipv4_udp_packet(
        Ipv4Addr::new(10, 200, 0, 1),
        Ipv4Addr::new(10, 45, 0, 2),
        5000,
        6000,
        &udp_payload,
    )?;
    gtpu.push(gtpu_entry(
        "GPdu_InnerUDP_MMET",
        &GtpuPacket::g_pdu(Teid(0x5500_0001), inner_udp),
        fields(&[]),
    )?);

    // G-PDU with Extension Header (PDCP PDU Number, 0xC0, 4-byte aligned: len=1, content=2B, next=0)
    let ext_hdr = GtpuExtensionHeader::new(EXT_PDCP_PDU_NUMBER, Bytes::from_static(&[0x00, 0x2A]));
    let ext_gpdu_len = (4 + ext_hdr.encoded_len() + inner_icmp.len()) as u16;
    let gpdu_ext = GtpuPacket {
        header: GtpuHeader {
            version: GTPU_VERSION,
            protocol_type: true,
            extension_flag: true,
            sequence_flag: true,
            n_pdu_flag: false,
            msg_type: GtpuMessageType::GPdu,
            length: ext_gpdu_len,
            teid: Teid(0x5500_0002),
            sequence_number: Some(9),
            n_pdu_number: None,
            extension_headers: vec![ext_hdr],
        },
        payload: inner_icmp,
    };
    gtpu.push(gtpu_entry(
        "GPdu_WithExtHdr_PdcpPduNumber",
        &gpdu_ext,
        fields(&[]),
    )?);

    // =========================================================================
    // 4. SCTP Matrix — All 13 RFC 4960 chunk types (CRC32c verified)
    // =========================================================================
    let mut sctp = Vec::new();
    let s1_setup_wire = s1_setup_macro.encode()?;

    sctp.push(sctp_entry(
        "SCTP_INIT",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0,
            vec![SctpChunk::Init {
                initiate_tag: 0x1122_3344,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 1000,
                params: vec![TlvParam {
                    param_type: 0x0005, // IPv4 Address
                    value: Bytes::from_static(&[10, 0, 0, 2]),
                }],
            }],
        ),
        fields(&[("sctp.chunk_type", "1")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_INIT_ACK",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x1122_3344,
            vec![SctpChunk::InitAck {
                initiate_tag: 0x5566_7788,
                a_rwnd: 262_144,
                num_outbound_streams: 16,
                num_inbound_streams: 16,
                initial_tsn: 2000,
                state_cookie: Bytes::from_static(&[0xAB; 32]),
                params: vec![],
            }],
        ),
        fields(&[("sctp.chunk_type", "2")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_COOKIE_ECHO",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::CookieEcho {
                cookie: Bytes::from_static(&[0xAB; 32]),
            }],
        ),
        fields(&[("sctp.chunk_type", "10")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_COOKIE_ACK",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x1122_3344,
            vec![SctpChunk::CookieAck],
        ),
        fields(&[("sctp.chunk_type", "11")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_DATA_S1AP_PPID18",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::Data {
                immediate: false,
                unordered: false,
                beginning: true,
                ending: true,
                tsn: 1000,
                stream_id: 0,
                ssn: 0,
                ppid: S1AP_PPID,
                user_data: s1_setup_wire,
            }],
        ),
        fields(&[("sctp.chunk_type", "0"), ("s1ap.procedureCode", "17")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_SACK_WithGapAndDup",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x1122_3344,
            vec![SctpChunk::Sack {
                cum_tsn_ack: 1000,
                a_rwnd: 262_144,
                gap_ack_blocks: vec![GapAckBlock { start: 2, end: 4 }],
                dup_tsns: vec![1000],
            }],
        ),
        fields(&[("sctp.chunk_type", "3")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_HEARTBEAT",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::Heartbeat {
                info: Bytes::from_static(b"mme-sim-hb-probe"),
            }],
        ),
        fields(&[("sctp.chunk_type", "4")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_HEARTBEAT_ACK",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x1122_3344,
            vec![SctpChunk::HeartbeatAck {
                info: Bytes::from_static(b"mme-sim-hb-probe"),
            }],
        ),
        fields(&[("sctp.chunk_type", "5")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_SHUTDOWN",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::Shutdown { cum_tsn_ack: 2005 }],
        ),
        fields(&[("sctp.chunk_type", "7")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_SHUTDOWN_ACK",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x1122_3344,
            vec![SctpChunk::ShutdownAck],
        ),
        fields(&[("sctp.chunk_type", "8")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_SHUTDOWN_COMPLETE",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::ShutdownComplete { t_bit: false }],
        ),
        fields(&[("sctp.chunk_type", "14")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_ABORT",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::Abort {
                t_bit: false,
                causes: vec![ErrorCause {
                    code: 12, // User-Initiated Abort
                    info: Bytes::from_static(b"operator-disconnect"),
                }],
            }],
        ),
        fields(&[("sctp.chunk_type", "6")]),
    )?);

    sctp.push(sctp_entry(
        "SCTP_ERROR",
        &SctpPacket::new(
            S1AP_PORT,
            S1AP_PORT,
            0x5566_7788,
            vec![SctpChunk::Error {
                causes: vec![ErrorCause {
                    code: 1, // Invalid Stream Identifier: 2B stream_id + 2B reserved
                    info: Bytes::from_static(&[0x00, 0x1F, 0x00, 0x00]),
                }],
            }],
        ),
        fields(&[("sctp.chunk_type", "9")]),
    )?);

    let counts = MatrixCounts {
        s1ap: s1ap.len(),
        nas: nas.len(),
        gtpu: gtpu.len(),
        sctp: sctp.len(),
        total: s1ap.len() + nas.len() + gtpu.len() + sctp.len(),
    };

    Ok(TsharkMatrixManifest {
        generated_by: "mme-sim dump-tshark-matrix".to_string(),
        version: mme_common::VERSION.to_string(),
        counts,
        s1ap,
        nas,
        gtpu,
        sctp,
    })
}

/// Attaches a lock-free GTP-U PCAP mirror bridging `GtpuUserPlane` packets into `PcapSessionManager`
/// Interface 2 (`s1-u`).
pub fn attach_gtpu_pcap_mirror(gtpu: &GtpuUserPlane, pcap: Arc<PcapSessionManager>) {
    let mirror: GtpuPcapMirrorFn = Arc::new(move |src, dst, raw, is_control| {
        if let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src, dst) {
            pcap.record_gtpu(
                *src_v4.ip(),
                src_v4.port(),
                *dst_v4.ip(),
                dst_v4.port(),
                raw,
                is_control,
            );
        }
    });
    gtpu.set_pcap_mirror(Some(mirror));
}

/// Runs a fast in-process `MmeEngine <-> SimEnbClient` E2E call (Attach + live CBR MMET traffic +
/// 5G NSA EN-DC Option 3x hot switch + GTP-U End Markers + MO Detach) and writes the resulting
/// 3-interface `.pcapng` (`s1-mme` + `nas-plain` + `s1-u`) to `pcap_out`.
pub async fn generate_e2e_pcapng(pcap_out: &Path) -> Result<E2ePcapSummary, MatrixError> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "mme_tshark_matrix_pcap_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir)?;

    let escaped_dir = tmp_dir.display().to_string().replace('\\', "\\\\");
    let toml = format!(
        r#"
[mme]
name = "mme-sim-tshark-e2e"
plmn = {{ mcc = "001", mnc = "01" }}
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1, 7]

[s1_mme]
bind_addr = "127.0.0.1"
port = 36412
sctp_backend = "memory"

[s1_u]
bind_addr = "127.0.0.1"
port = 2152
ue_ipv4_cidr = "10.45.0.0/24"
dns_primary = "8.8.8.8"
dns_secondary = "1.1.1.1"
mtu = 1400
enable_tun = false

[security]
ciphering_order = ["EEA2", "EEA1", "EEA3", "EEA0"]
integrity_order = ["EIA2", "EIA1", "EIA3", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = false

[pcap]
enabled = true
output_dir = "{escaped_dir}"
gtpu_mode = "full"

[subscribers]
file = "config/subscribers.csv"
"#
    );
    let cfg = MmeConfig::from_toml_str(&toml)?;

    let sub = SubscriberRecord {
        imsi: Imsi::new("001010000000001")?,
        auth_algo: AuthAlgorithm::Milenage,
        k: TEST_K,
        opc: Some(compute_opc(&TEST_K, &TEST_OP)),
        op: None,
        amf: TEST_AMF,
        sqn: 32,
        apn: "internet".to_string(),
        default_qci: Qci::DEFAULT_INTERNET,
        ue_ambr_dl: 12_000_000_000,
        ue_ambr_ul: 1_000_000_000,
        allow_endc: true,
    };
    let imsi = sub.imsi.clone();

    let gtpu = Arc::new(
        GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?,
    );
    let mme_gtpu_port = gtpu.local_addr()?.port();
    let engine = MmeEngine::new(cfg, vec![sub.clone()], Arc::clone(&gtpu))?;
    attach_gtpu_pcap_mirror(&gtpu, Arc::clone(engine.pcap()));

    let pcap_session =
        engine
            .pcap()
            .start_session_with_options("tshark_e2e_capture", PcapGtpuMode::All, 1)?;

    // Bind real localhost UDP-encapsulated Userspace SCTP listener
    let mme_carrier =
        UdpEncapCarrier::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?;
    let listener = UserspaceSctpListener::bind(Arc::new(mme_carrier), UserspaceSctpConfig::default())?;
    let mme_sctp_addr = listener.local_addr();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_engine = Arc::clone(&engine);
    let serve_task = tokio::spawn(async move {
        let _ = serve_engine
            .serve_listener(Box::new(listener), shutdown_rx)
            .await;
    });

    // Bind distinct loopback IPv4 addresses on port 2152 for MeNB and SgNB so Wireshark auto-dissects GTP-U
    let menb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), GTPU_PORT)),
        true,
    )
    .await?;
    let sgnb_peer = SimGtpuPeer::bind(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), GTPU_PORT)),
        true,
    )
    .await?;

    let enb_carrier =
        UdpEncapCarrier::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))).await?;
    let assoc = UserspaceSctpClient::connect(
        Arc::new(enb_carrier),
        mme_sctp_addr,
        UserspaceSctpConfig::default(),
    )
    .await?;

    let plmn = PlmnId::parse("001", "01")?;
    let enb_cfg = SimEnbConfig::macro_default(plmn, 0x00102, 1)
        .with_enb_name("TShark-MeNB-01")
        .with_mme_gtpu_port(mme_gtpu_port);
    let mut sim_enb = SimEnbClient::new(enb_cfg, Box::new(assoc), menb_peer);

    // 1. S1 Setup
    sim_enb.s1_setup().await?;

    // 2. Attach UE (Milenage + DCNR + EEA2/EIA2 + Extended UE-AMBR)
    let mut ue_cfg = SimUeConfig::from_subscriber(&sub);
    ue_cfg.sqn = 0;
    ue_cfg.dcnr_capable = true;
    let enb_ue_id = sim_enb.allocate_enb_ue_s1ap_id()?;
    let mut ue = SimUe::new(ue_cfg, enb_ue_id, Teid(0x1100_0001));
    let attach = sim_enb.attach_ue(&mut ue).await?;

    // Wait briefly until engine reaches RegisteredConnected
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline {
        if engine
            .get_ue(&imsi)
            .is_some_and(|u| u.emm_state == EmmState::RegisteredConnected)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 3. Start live CBR "MMET" traffic flow
    let flow_id = 1u32;
    engine.gtpu().start_flow(TrafficFlowConfig {
        flow_id,
        target_ul_teid: attach.mme_ul_teid,
        protocol: TrafficProtocol::Udp,
        payload_size: 96,
        rate_mode: RateMode::Cbr { bps: 500_000 },
        duration_ms: None,
        src_ip: Ipv4Addr::new(10, 200, 0, 1),
        src_port: 5000,
        dst_port: 6000,
        echo_loopback: true,
    })?;
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 4. Hot 5G NSA EN-DC Option 3x switch to SgNB (emits GTP-U End Markers to MeNB + switches G-PDUs to SgNB)
    sim_enb
        .trigger_endc_option3x(&mut ue, &sgnb_peer, Teid(0x5500_0001))
        .await?;
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 5. Stop traffic flow & MO Detach
    let _ = engine.gtpu().stop_flow(flow_id);
    sim_enb.detach_ue(&mut ue, false).await?;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 6. Stop PCAP session and move file to requested destination
    let mut stats = engine.pcap().stop_session(&pcap_session.id).await?;

    sgnb_peer.shutdown().await;
    let _ = sim_enb.shutdown().await;
    let _ = shutdown_tx.send(true);
    let _ = serve_task.await;
    gtpu.shutdown().await;

    if let Some(parent) = pcap_out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::copy(&stats.path, pcap_out)?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    stats.path = pcap_out.to_path_buf();

    Ok(E2ePcapSummary::from(stats))
}
