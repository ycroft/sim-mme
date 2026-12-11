//! Virtual eNodeB S1AP + S1-U signaling & user-plane client (`SimEnbConfig`, `AttachSummary`, `SimEnbClient`).
//!
//! Drives a [`SctpAssociation`] (either in-memory or real UDP-encapsulated/kernel SCTP)
//! together with a MeNB [`SimGtpuPeer`] (and optional SgNB [`SimGtpuPeer`]) to execute full
//! 3GPP TS 36.413 / TS 24.301 procedures end-to-end:
//! - S1 Setup (`S1SetupRequest` / `S1SetupResponse` / `S1SetupFailure`)
//! - Initial Attach with EPS AKA (including transparent `AUTS` SQN resynchronization retry),
//!   NAS Security Mode (`EEA0..3` × `EIA0..3`), `InitialContextSetup`, MeNB GTP-U route setup,
//!   and encrypted `AttachComplete`
//! - 5G NSA EN-DC Option 3x split bearer switch (`E-RABModificationIndication` / `Confirm`)
//! - UE Context Release (`UEContextReleaseRequest` / `Command` / `Complete`)
//! - Service Request with Short MAC verification & bearer re-establishment
//! - MO Detach (`switch_off = false` and `switch_off = true`)
//! - X2 Handover (`PathSwitchRequest` / `PathSwitchRequestAcknowledge` + GTP-U peer switch)

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mme_common::{
    CipheringAlgorithm, Ebi, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm, MmeUeS1apId, PlmnId, Tai,
    Teid,
};
use mme_gtpu::GTPU_PORT;
use mme_nas::{EmmMessage, EsmMessage, NasPdu as NasWirePdu, PlainNasMessage, SecurityHeaderType};
use mme_s1ap::{
    BearersSubjectToStatusTransferItem, Cause, CauseRadioNetwork, CellSize, CountValue,
    DownlinkNasTransport, ERabAdmittedItem, ERabItem, ERabModificationConfirm,
    ERabModificationIndication, ERabModifyItemBearerModRes, ERabModifyRequest, ERabModifyResponse,
    ERabReleaseCommand, ERabReleaseIndication, ERabReleaseItemBearerRelComp, ERabReleaseResponse,
    ERabSetupItemBearerSuRes, ERabSetupItemCtxtSuRes, ERabSetupRequest, ERabSetupResponse,
    ERabToBeModifiedItemBearerModInd, ERabToBeSwitchedDlItem, ERabUsageReportItem,
    EnbConfigurationUpdate, EnbConfigurationUpdateAcknowledge, EnbConfigurationUpdateFailure,
    EnbId, EnbStatusTransfer, EnbStatusTransferTransparentContainer, EutranCgi, GlobalEnbId,
    GtpTeid, HandoverCancel, HandoverCancelAcknowledge, HandoverCommand, HandoverNotify,
    HandoverPreparationFailure, HandoverRequest, HandoverRequestAcknowledge, HandoverRequired,
    HandoverType, InitialContextSetupRequest, InitialContextSetupResponse, InitialUeMessage,
    LastVisitedEutranCellInfo, MmeConfigurationUpdate, MmeConfigurationUpdateAcknowledge,
    MmeStatusTransfer, NasNonDeliveryIndication, NasPdu as S1apNasPdu, OverloadAction,
    OverloadResponse, OverloadStart, OverloadStop, PagingDrx, PathSwitchRequest,
    PathSwitchRequestAcknowledge, PduChoice, ProcedureCode, RrcEstablishmentCause, S1SetupFailure,
    S1SetupRequest, S1SetupResponse, S1apPdu, SecondaryRatDataUsageReport,
    SecondaryRatDataUsageReportItem, SecondaryRatType, SourceEnbToTargetEnbTransparentContainer,
    SupportedTaItem, TargetEnbId, TargetEnbToSourceEnbTransparentContainer, TargetId,
    TransportLayerAddress, UeContextModificationRequest, UeContextModificationResponse,
    UeContextReleaseCommand, UeContextReleaseComplete, UeContextReleaseRequest, UeS1apIds,
    UplinkNasTransport,
};
use mme_transport::{SctpAssociation, SctpMessage};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::error::SimEnbError;
use crate::gtpu_peer::SimGtpuPeer;
use crate::ue::{SimBearer, SimUe};

/// Default per-message S1AP signaling timeout.
const DEFAULT_S1AP_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum signaling exchanges accepted during a single `attach_ue` call before aborting.
const MAX_ATTACH_STEPS: usize = 16;

/// Maximum `AUTS` SQN resynchronization retries tolerated during a single `attach_ue` call.
const MAX_AUTH_RESYNC_RETRIES: u8 = 3;

/// Static configuration for a virtual eNodeB ([`SimEnbClient`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimEnbConfig {
    /// Serving PLMN advertised in `Global-ENB-ID`, `SupportedTAs`, `TAI`, and `EUTRAN-CGI`.
    pub plmn: PlmnId,
    /// eNodeB identifier (e.g., `EnbId::Macro(0x00101)`).
    pub enb_id: EnbId,
    /// Optional human-readable eNB name sent in `S1SetupRequest`.
    pub enb_name: Option<String>,
    /// Primary Tracking Area Code used for UE-associated signaling (`TAI`).
    pub tac: u16,
    /// Additional TACs advertised in `S1SetupRequest`'s `SupportedTAs` (`tac` is always included).
    pub supported_tacs: Vec<u16>,
    /// 28-bit E-UTRAN Cell Identity advertised in `EUTRAN-CGI`.
    pub cell_id: u32,
    /// Default paging DRX cycle sent in `S1SetupRequest`.
    pub default_paging_drx: PagingDrx,
    /// Default timeout applied when awaiting S1AP responses from the MME.
    pub timeout: Duration,
    /// UDP port of the MME/SGW S1-U GTPv1-U endpoint (`2152` by default; override when testing
    /// against a local MME bound to an ephemeral loopback port).
    pub mme_gtpu_port: u16,
}

impl SimEnbConfig {
    /// Creates a new `SimEnbConfig` with explicit parameters and standard defaults.
    pub fn new(plmn: PlmnId, enb_id: EnbId, tac: u16, cell_id: u32) -> Self {
        Self {
            plmn,
            enb_id,
            enb_name: Some("SimMeNB-01".to_string()),
            tac,
            supported_tacs: vec![tac],
            cell_id: cell_id & 0x0FFF_FFFF,
            default_paging_drx: PagingDrx::V128,
            timeout: DEFAULT_S1AP_TIMEOUT,
            mme_gtpu_port: GTPU_PORT,
        }
    }

    /// Convenience constructor for a Macro eNodeB (`cell_id = (macro_enb_id << 8) | 0x01`).
    pub fn macro_default(plmn: PlmnId, macro_enb_id: u32, tac: u16) -> Self {
        let masked_enb = macro_enb_id & 0x000F_FFFF;
        let cell_id = (masked_enb << 8) | 0x01;
        Self::new(plmn, EnbId::Macro(masked_enb), tac, cell_id)
    }

    /// Sets the eNodeB display name sent in `S1SetupRequest`.
    pub fn with_enb_name(mut self, name: impl Into<String>) -> Self {
        self.enb_name = Some(name.into());
        self
    }

    /// Overrides the default S1AP response timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the target MME S1-U GTPv1-U UDP port used when registering uplink echo routes.
    pub fn with_mme_gtpu_port(mut self, port: u16) -> Self {
        self.mme_gtpu_port = port;
        self
    }

    /// Sets the list of supported TACs advertised in `S1SetupRequest`.
    pub fn with_supported_tacs(mut self, tacs: Vec<u16>) -> Self {
        self.supported_tacs = tacs;
        self
    }

    /// Returns the `Global-ENB-ID` IE for this virtual eNodeB.
    pub const fn global_enb_id(&self) -> GlobalEnbId {
        GlobalEnbId {
            plmn: self.plmn,
            enb_id: self.enb_id,
        }
    }

    /// Returns the primary `TAI` (`PLMN + TAC`) for UE signaling.
    pub const fn tai(&self) -> Tai {
        Tai {
            plmn: self.plmn,
            tac: self.tac,
        }
    }

    /// Returns the `EUTRAN-CGI` (`PLMN + 28-bit CellIdentity`) for UE signaling.
    pub const fn eutran_cgi(&self) -> EutranCgi {
        EutranCgi {
            plmn: self.plmn,
            cell_id: self.cell_id & 0x0FFF_FFFF,
        }
    }
}

/// Summary of a completed Initial Attach procedure returned by [`SimEnbClient::attach_ue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachSummary {
    /// Attached subscriber IMSI.
    pub imsi: Imsi,
    /// MME-allocated `MME-UE-S1AP-ID`.
    pub mme_ue_s1ap_id: MmeUeS1apId,
    /// eNB-allocated `eNB-UE-S1AP-ID`.
    pub enb_ue_s1ap_id: EnbUeS1apId,
    /// GUTI assigned in `AttachAccept`.
    pub guti: Option<Guti>,
    /// UE IPv4 address assigned in `ActivateDefaultEpsBearerContextRequest`.
    pub ue_ip: Option<Ipv4Addr>,
    /// Primary IPv4 DNS server received in PCO/ePCO.
    pub dns_primary: Option<Ipv4Addr>,
    /// Secondary IPv4 DNS server received in PCO/ePCO.
    pub dns_secondary: Option<Ipv4Addr>,
    /// IPv4 Link MTU received in PCO/ePCO.
    pub mtu: Option<u16>,
    /// Negotiated NAS ciphering algorithm (`EEA0..EEA3`).
    pub ciphering: CipheringAlgorithm,
    /// Negotiated NAS integrity algorithm (`EIA0..EIA3`).
    pub integrity: IntegrityAlgorithm,
    /// `RestrictDCNR` flag from `AttachAccept`'s `EPS Network Feature Support` IE.
    pub restrict_dcnr: Option<bool>,
    /// `true` if `InitialContextSetupRequest` included `NRUESecurityCapabilities`.
    pub has_nr_security_capabilities: bool,
    /// `true` if `InitialContextSetupRequest`'s `HandoverRestrictionList` restricted NR as secondary RAT.
    pub nr_restricted_in_hrl: bool,
    /// Default EPS Bearer Identity (`Ebi(5)`).
    pub default_ebi: Ebi,
    /// MME/SGW S1-U uplink socket address received in `InitialContextSetupRequest`.
    pub mme_ul_addr: SocketAddr,
    /// MME/SGW S1-U uplink TEID received in `InitialContextSetupRequest`.
    pub mme_ul_teid: Teid,
    /// Local MeNB downlink socket address sent in `InitialContextSetupResponse`.
    pub menb_dl_addr: SocketAddr,
    /// Local MeNB downlink TEID sent in `InitialContextSetupResponse`.
    pub menb_dl_teid: Teid,
    /// Number of `AUTS` SQN resynchronization retries performed during EPS AKA.
    pub auth_resync_count: u8,
    /// 256-bit `K_eNB` received in `InitialContextSetupRequest` (verified against UE derivation).
    pub kenb: [u8; 32],
}

/// Virtual 4G MeNB (and optional 5G SgNB) S1AP/S1-U simulator client.
pub struct SimEnbClient {
    config: SimEnbConfig,
    assoc: Box<dyn SctpAssociation>,
    menb_gtpu: SimGtpuPeer,
    sgnb_gtpu: Option<SimGtpuPeer>,
    next_enb_ue_id: u32,
    mme_name: Option<String>,
    relative_mme_capacity: Option<u8>,
    overload_action: Option<OverloadAction>,
}

impl std::fmt::Debug for SimEnbClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimEnbClient")
            .field("config", &self.config)
            .field("local_sctp", &self.assoc.local_addr())
            .field("peer_sctp", &self.assoc.peer_addr())
            .field("menb_gtpu", &self.menb_gtpu)
            .field("sgnb_gtpu", &self.sgnb_gtpu)
            .field("mme_name", &self.mme_name)
            .field("relative_mme_capacity", &self.relative_mme_capacity)
            .field("overload_action", &self.overload_action)
            .finish()
    }
}

impl SimEnbClient {
    /// Creates a new `SimEnbClient` driving the given SCTP association and MeNB GTP-U peer.
    pub fn new(
        config: SimEnbConfig,
        assoc: Box<dyn SctpAssociation>,
        menb_gtpu: SimGtpuPeer,
    ) -> Self {
        Self {
            config,
            assoc,
            menb_gtpu,
            sgnb_gtpu: None,
            next_enb_ue_id: 1,
            mme_name: None,
            relative_mme_capacity: None,
            overload_action: None,
        }
    }

    /// Attaches an optional 5G SgNB [`SimGtpuPeer`] to this virtual eNodeB client.
    pub fn with_sgnb_gtpu(mut self, sgnb_gtpu: SimGtpuPeer) -> Self {
        self.sgnb_gtpu = Some(sgnb_gtpu);
        self
    }

    /// Returns the eNB configuration.
    pub fn config(&self) -> &SimEnbConfig {
        &self.config
    }

    /// Returns a mutable reference to the eNB configuration.
    pub fn config_mut(&mut self) -> &mut SimEnbConfig {
        &mut self.config
    }

    /// Returns a reference to the underlying SCTP association.
    pub fn assoc(&self) -> &dyn SctpAssociation {
        self.assoc.as_ref()
    }

    /// Returns a reference to the MeNB S1-U GTPv1-U peer socket.
    pub fn menb_gtpu(&self) -> &SimGtpuPeer {
        &self.menb_gtpu
    }

    /// Returns a reference to the optional attached SgNB S1-U GTPv1-U peer socket.
    pub fn sgnb_gtpu(&self) -> Option<&SimGtpuPeer> {
        self.sgnb_gtpu.as_ref()
    }

    /// Sets or replaces the attached SgNB GTP-U peer socket.
    pub fn set_sgnb_gtpu(&mut self, sgnb_gtpu: Option<SimGtpuPeer>) {
        self.sgnb_gtpu = sgnb_gtpu;
    }

    /// Returns the most recently reported MME name from `S1SetupResponse` or `MMEConfigurationUpdate`.
    pub fn mme_name(&self) -> Option<&str> {
        self.mme_name.as_deref()
    }

    /// Returns the most recently reported relative MME capacity.
    pub fn relative_mme_capacity(&self) -> Option<u8> {
        self.relative_mme_capacity
    }

    /// Returns `true` if the MME has signaled overload (`OverloadStart` without `OverloadStop`).
    pub fn is_overloaded(&self) -> bool {
        self.overload_action.is_some()
    }

    /// Returns the active [`OverloadAction`] if the MME is currently overloaded.
    pub fn overload_action(&self) -> Option<OverloadAction> {
        self.overload_action
    }

    /// Allocates the next unique 24-bit `eNB-UE-S1AP-ID`.
    pub fn allocate_enb_ue_s1ap_id(&mut self) -> Result<EnbUeS1apId, SimEnbError> {
        let id = self.next_enb_ue_id;
        self.next_enb_ue_id = if id >= EnbUeS1apId::MAX { 1 } else { id + 1 };
        Ok(EnbUeS1apId::new(id)?)
    }

    /// Encodes and transmits an arbitrary [`S1apPdu`] over SCTP on `stream_id`.
    pub async fn send_pdu(&self, stream_id: u16, pdu: &S1apPdu) -> Result<(), SimEnbError> {
        let wire = pdu.encode()?;
        let outbound = self.assoc.outbound_streams();
        let clamped_stream = if outbound == 0 {
            0
        } else {
            stream_id % outbound
        };
        self.assoc
            .send(SctpMessage::s1ap(clamped_stream, wire))
            .await?;
        Ok(())
    }

    /// Receives and decodes the next [`S1apPdu`] from the SCTP association within `timeout`.
    pub async fn recv_next_pdu(&mut self, timeout: Duration) -> Result<S1apPdu, SimEnbError> {
        let msg = tokio::time::timeout(timeout, self.assoc.recv())
            .await
            .map_err(|_| SimEnbError::Timeout {
                operation: "S1AP PDU over SCTP".to_string(),
                elapsed_ms: timeout.as_millis() as u64,
            })??;
        Ok(S1apPdu::decode(&msg.payload)?)
    }

    /// Executes S1 Setup (`S1SetupRequest` -> `S1SetupResponse`) on SCTP stream 0.
    pub async fn s1_setup(&mut self) -> Result<S1SetupResponse, SimEnbError> {
        let req = S1SetupRequest {
            global_enb_id: self.config.global_enb_id(),
            enb_name: self.config.enb_name.clone(),
            supported_tas: self.build_supported_tas(),
            default_paging_drx: self.config.default_paging_drx,
        };

        self.send_pdu(0, &req.to_pdu()).await?;
        let pdu = self.recv_next_pdu(self.config.timeout).await?;

        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::S1Setup)) => {
                let resp = S1SetupResponse::from_pdu(&pdu)?;
                self.mme_name = resp.mme_name.clone();
                self.relative_mme_capacity = Some(resp.relative_mme_capacity);
                info!(
                    enb_name = ?self.config.enb_name,
                    mme_name = ?resp.mme_name,
                    "SimEnbClient S1 Setup succeeded"
                );
                Ok(resp)
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::S1Setup)) => {
                let fail = S1SetupFailure::from_pdu(&pdu)?;
                Err(SimEnbError::S1SetupRejected { cause: fail.cause })
            }
            _ => Err(SimEnbError::UnexpectedPdu {
                expected: "S1SetupResponse".to_string(),
                actual: describe_pdu(&pdu),
            }),
        }
    }

    /// Executes the full multi-RTT LTE/5G-NSA Initial Attach flow for `ue`:
    /// 1. `InitialUEMessage(AttachRequest + PDN Connectivity Request)`
    /// 2. EPS AKA `AuthenticationRequest` / `AuthenticationResponse` (transparently retrying
    ///    with `AuthenticationFailure(AUTS)` when USIM SQN resync is needed; also handles
    ///    optional `IdentityRequest` and `EsmInformationRequest`)
    /// 3. `SecurityModeCommand` (`SecHdr = 3`) verification & `SecurityModeComplete` (`SecHdr = 4`)
    /// 4. `InitialContextSetupRequest(AttachAccept)` verification, MeNB GTP-U uplink route
    ///    registration, `InitialContextSetupResponse(MeNB DL IP + TEID)`
    /// 5. Encrypted `UplinkNASTransport(AttachComplete)`
    pub async fn attach_ue(&mut self, ue: &mut SimUe) -> Result<AttachSummary, SimEnbError> {
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let attach_nas = ue.build_attach_request()?;

        let init_ue = InitialUeMessage {
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            nas_pdu: S1apNasPdu::new(attach_nas),
            tai: self.config.tai(),
            eutran_cgi: self.config.eutran_cgi(),
            rrc_establishment_cause: RrcEstablishmentCause::MoSignalling,
            s_tmsi: ue.guti.map(|g| g.s_tmsi()),
            gummei: None,
        };
        self.send_pdu(stream_id, &init_ue.to_pdu()).await?;

        let mut auth_resync_count: u8 = 0;

        for _step in 0..MAX_ATTACH_STEPS {
            let pdu = self.recv_next_pdu(self.config.timeout).await?;

            match (pdu.choice(), pdu.procedure()) {
                (PduChoice::InitiatingMessage, Some(ProcedureCode::DownlinkNasTransport)) => {
                    let dl = DownlinkNasTransport::from_pdu(&pdu)?;
                    verify_enb_ue_id(ue, dl.enb_ue_s1ap_id, "DownlinkNASTransport")?;
                    let mme_ue_id = MmeUeS1apId(dl.mme_ue_s1ap_id);
                    ue.mme_ue_s1ap_id = Some(mme_ue_id);

                    let wire_nas = dl.nas_pdu.as_bytes();
                    let decoded_nas = NasWirePdu::decode(wire_nas)?;

                    match decoded_nas {
                        NasWirePdu::Plain(PlainNasMessage::Emm(
                            EmmMessage::AuthenticationRequest { ksi, rand, autn },
                        )) => {
                            ue.ksi = ksi & 0x07;
                            let outcome = ue.handle_auth_request(
                                rand,
                                autn,
                                self.config.plmn.to_tbcd_bytes(),
                            )?;
                            if outcome.is_resync() {
                                auth_resync_count = auth_resync_count.saturating_add(1);
                                if auth_resync_count > MAX_AUTH_RESYNC_RETRIES {
                                    return Err(SimEnbError::ProcedureFailed(format!(
                                        "exceeded max AUTS resync retries ({MAX_AUTH_RESYNC_RETRIES}) for IMSI {}",
                                        ue.imsi()
                                    )));
                                }
                                debug!(
                                    imsi = %ue.imsi(),
                                    attempt = auth_resync_count,
                                    "SimEnbClient sending AUTS SQN resynchronization"
                                );
                            }
                            let reply_nas = outcome.encode()?;
                            self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, reply_nas)
                                .await?;
                        }
                        NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::IdentityRequest(
                            id_req,
                        ))) => {
                            let reply_nas = ue.build_identity_response(id_req.identity_type)?;
                            self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, reply_nas)
                                .await?;
                        }
                        NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachReject(rej))) => {
                            return Err(SimEnbError::AttachRejected {
                                cause: rej.emm_cause,
                            });
                        }
                        NasWirePdu::Plain(PlainNasMessage::Emm(
                            EmmMessage::AuthenticationReject,
                        )) => {
                            return Err(SimEnbError::ProcedureFailed(format!(
                                "MME sent AuthenticationReject for IMSI {}",
                                ue.imsi()
                            )));
                        }
                        NasWirePdu::Protected(env)
                            if env.security_header
                                == SecurityHeaderType::IntegrityProtectedNewSecCtx =>
                        {
                            let smc_complete = ue.handle_security_mode_command(wire_nas)?;
                            self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, smc_complete)
                                .await?;
                        }
                        NasWirePdu::Protected(_) => {
                            let sec = ue
                                .nas_sec
                                .as_mut()
                                .ok_or(SimEnbError::SecurityContextNotReady)?;
                            let unprot = sec.unprotect_dl(wire_nas)?;
                            match unprot.pdu {
                                PlainNasMessage::Esm(EsmMessage::EsmInformationRequest(req)) => {
                                    let resp =
                                        ue.build_esm_information_response(req.ebi, req.pti)?;
                                    self.send_ul_nas(
                                        stream_id,
                                        mme_ue_id,
                                        ue.enb_ue_s1ap_id,
                                        resp,
                                    )
                                    .await?;
                                }
                                PlainNasMessage::Emm(EmmMessage::AttachReject(rej)) => {
                                    return Err(SimEnbError::AttachRejected {
                                        cause: rej.emm_cause,
                                    });
                                }
                                PlainNasMessage::Emm(EmmMessage::AuthenticationReject) => {
                                    return Err(SimEnbError::ProcedureFailed(format!(
                                        "MME sent protected AuthenticationReject for IMSI {}",
                                        ue.imsi()
                                    )));
                                }
                                other => {
                                    return Err(SimEnbError::UnexpectedNas {
                                        expected: "EsmInformationRequest or AttachReject"
                                            .to_string(),
                                        actual: format!("{other:?}"),
                                    });
                                }
                            }
                        }
                        other => {
                            return Err(SimEnbError::UnexpectedNas {
                                expected: "AuthenticationRequest or SecurityModeCommand"
                                    .to_string(),
                                actual: format!("{other:?}"),
                            });
                        }
                    }
                }
                (PduChoice::InitiatingMessage, Some(ProcedureCode::InitialContextSetup)) => {
                    let icsr = InitialContextSetupRequest::from_pdu(&pdu)?;
                    verify_enb_ue_id(ue, icsr.enb_ue_s1ap_id, "InitialContextSetupRequest")?;

                    let mme_ue_id = MmeUeS1apId(icsr.mme_ue_s1ap_id);
                    ue.mme_ue_s1ap_id = Some(mme_ue_id);

                    if let Some(expected_kenb) = ue.kenb {
                        if icsr.security_key.0 != expected_kenb {
                            return Err(SimEnbError::ProcedureFailed(format!(
                                "InitialContextSetupRequest K_eNB mismatch for IMSI {}",
                                ue.imsi()
                            )));
                        }
                    } else {
                        ue.kenb = Some(icsr.security_key.0);
                    }

                    let first_erab = icsr.e_rabs_to_be_setup.first().ok_or_else(|| {
                        SimEnbError::ProcedureFailed(
                            "InitialContextSetupRequest contained empty E-RABToBeSetupList"
                                .to_string(),
                        )
                    })?;

                    let mme_ul_ip = ip_from_transport_addr(&first_erab.transport_layer_address)
                        .ok_or_else(|| {
                            SimEnbError::ProcedureFailed(
                                "invalid MME S1-U TransportLayerAddress in InitialContextSetupRequest"
                                    .to_string(),
                            )
                        })?;
                    let mme_ul_addr = SocketAddr::new(mme_ul_ip, self.config.mme_gtpu_port);
                    let mme_ul_teid = Teid(first_erab.gtp_teid.value());

                    ue.mme_ul_addr = Some(mme_ul_addr);
                    ue.mme_ul_teid = Some(mme_ul_teid);

                    // Register MeNB uplink echo route before transmitting InitialContextSetupResponse
                    // so immediate DL G-PDUs from the MME are echoed without race conditions.
                    self.menb_gtpu.register_uplink_route(
                        ue.local_dl_teid,
                        mme_ul_addr,
                        mme_ul_teid,
                    );

                    let attach_accept_wire = first_erab.nas_pdu.as_ref().ok_or_else(|| {
                        SimEnbError::UnexpectedNas {
                            expected: "AttachAccept NAS-PDU in InitialContextSetupRequest"
                                .to_string(),
                            actual: "None".to_string(),
                        }
                    })?;
                    let attach_complete_wire = ue.handle_attach_accept(attach_accept_wire)?;

                    let menb_dl_addr = self.menb_gtpu.local_addr();
                    let ics_resp = InitialContextSetupResponse {
                        mme_ue_s1ap_id: mme_ue_id.value(),
                        enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
                        e_rabs_setup: vec![ERabSetupItemCtxtSuRes {
                            e_rab_id: first_erab.e_rab_id,
                            transport_layer_address: transport_addr_from_ip(menb_dl_addr.ip()),
                            gtp_teid: GtpTeid(ue.local_dl_teid.value()),
                        }],
                        e_rabs_failed_to_setup: None,
                    };
                    self.send_pdu(stream_id, &ics_resp.to_pdu()).await?;

                    self.send_ul_nas(
                        stream_id,
                        mme_ue_id,
                        ue.enb_ue_s1ap_id,
                        attach_complete_wire,
                    )
                    .await?;

                    let (ciphering, integrity) = match &ue.nas_sec {
                        Some(sec) => (sec.ciphering, sec.integrity),
                        None => return Err(SimEnbError::SecurityContextNotReady),
                    };

                    let nr_restricted_in_hrl = icsr
                        .handover_restriction_list
                        .as_ref()
                        .is_some_and(|hrl| hrl.nr_restriction_in_eps_as_secondary_rat);

                    let summary = AttachSummary {
                        imsi: ue.imsi().clone(),
                        mme_ue_s1ap_id: mme_ue_id,
                        enb_ue_s1ap_id: ue.enb_ue_s1ap_id,
                        guti: ue.guti,
                        ue_ip: ue.ue_ip,
                        dns_primary: ue.dns_primary,
                        dns_secondary: ue.dns_secondary,
                        mtu: ue.mtu,
                        ciphering,
                        integrity,
                        restrict_dcnr: ue.restrict_dcnr,
                        has_nr_security_capabilities: icsr.nr_ue_security_capabilities.is_some(),
                        nr_restricted_in_hrl,
                        default_ebi: ue.default_ebi,
                        mme_ul_addr,
                        mme_ul_teid,
                        menb_dl_addr,
                        menb_dl_teid: ue.local_dl_teid,
                        auth_resync_count,
                        kenb: icsr.security_key.0,
                    };

                    info!(
                        imsi = %summary.imsi,
                        ue_ip = ?summary.ue_ip,
                        ciphering = %summary.ciphering,
                        integrity = %summary.integrity,
                        resyncs = summary.auth_resync_count,
                        "SimEnbClient Initial Attach completed"
                    );
                    return Ok(summary);
                }
                (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextRelease)) => {
                    let cmd = UeContextReleaseCommand::from_pdu(&pdu)?;
                    return Err(SimEnbError::ProcedureFailed(format!(
                        "MME aborted Attach with UEContextReleaseCommand (cause={:?})",
                        cmd.cause
                    )));
                }
                _ => {
                    return Err(SimEnbError::UnexpectedPdu {
                        expected: "DownlinkNASTransport or InitialContextSetupRequest".to_string(),
                        actual: describe_pdu(&pdu),
                    });
                }
            }
        }

        Err(SimEnbError::ProcedureFailed(format!(
            "Initial Attach for IMSI {} did not complete within {MAX_ATTACH_STEPS} signaling steps",
            ue.imsi()
        )))
    }

    /// Triggers 5G NSA EN-DC Option 3x split bearer switch from MeNB to `sgnb_peer`:
    /// - Registers the uplink echo route `(sgnb_dl_teid -> mme_ul_addr, mme_ul_teid)` on `sgnb_peer`.
    /// - Sends `E-RABModificationIndication` carrying `sgnb_peer.local_addr().ip()` & `sgnb_dl_teid`.
    /// - Awaits and validates `E-RABModificationConfirm`.
    pub async fn trigger_endc_option3x(
        &mut self,
        ue: &mut SimUe,
        sgnb_peer: &SimGtpuPeer,
        sgnb_dl_teid: Teid,
    ) -> Result<ERabModificationConfirm, SimEnbError> {
        let (mme_ue_id, mme_ul_addr, mme_ul_teid) = require_active_tunnel(ue)?;

        // Register route prior to signaling so packets redirected to SgNB echo immediately.
        sgnb_peer.register_uplink_route(sgnb_dl_teid, mme_ul_addr, mme_ul_teid);

        let sgnb_addr = sgnb_peer.local_addr();
        let result = self
            .send_and_confirm_erab_modification(ue, mme_ue_id, sgnb_addr, sgnb_dl_teid)
            .await;

        if result.is_err() {
            sgnb_peer.remove_uplink_route(sgnb_dl_teid);
        }
        result
    }

    /// Convenience variant of [`Self::trigger_endc_option3x`] using the SgNB peer attached via
    /// [`Self::with_sgnb_gtpu`] / [`Self::set_sgnb_gtpu`].
    pub async fn trigger_endc_option3x_attached(
        &mut self,
        ue: &mut SimUe,
        sgnb_dl_teid: Teid,
    ) -> Result<ERabModificationConfirm, SimEnbError> {
        let (mme_ue_id, mme_ul_addr, mme_ul_teid) = require_active_tunnel(ue)?;
        let sgnb_addr = match self.sgnb_gtpu.as_ref() {
            Some(peer) => {
                peer.register_uplink_route(sgnb_dl_teid, mme_ul_addr, mme_ul_teid);
                peer.local_addr()
            }
            None => {
                return Err(SimEnbError::InvalidState(
                    "no SgNB SimGtpuPeer attached to SimEnbClient".to_string(),
                ));
            }
        };

        let result = self
            .send_and_confirm_erab_modification(ue, mme_ue_id, sgnb_addr, sgnb_dl_teid)
            .await;

        if result.is_err() {
            if let Some(peer) = self.sgnb_gtpu.as_ref() {
                peer.remove_uplink_route(sgnb_dl_teid);
            }
        }
        result
    }

    async fn send_and_confirm_erab_modification(
        &mut self,
        ue: &mut SimUe,
        mme_ue_id: MmeUeS1apId,
        sgnb_addr: SocketAddr,
        sgnb_dl_teid: Teid,
    ) -> Result<ERabModificationConfirm, SimEnbError> {
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let ebi = ue.default_ebi.value();

        let ind = ERabModificationIndication {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            e_rabs_to_be_modified: vec![ERabToBeModifiedItemBearerModInd {
                e_rab_id: ebi,
                transport_layer_address: transport_addr_from_ip(sgnb_addr.ip()),
                dl_gtp_teid: GtpTeid(sgnb_dl_teid.value()),
            }],
            e_rabs_not_to_be_modified: None,
        };
        self.send_pdu(stream_id, &ind.to_pdu()).await?;

        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::SuccessfulOutcome
            || pdu.procedure() != Some(ProcedureCode::ERabModificationIndication)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "E-RABModificationConfirm".to_string(),
                actual: describe_pdu(&pdu),
            });
        }

        let confirm = ERabModificationConfirm::from_pdu(&pdu)?;
        if confirm.mme_ue_s1ap_id != mme_ue_id.value()
            || confirm.enb_ue_s1ap_id != ue.enb_ue_s1ap_id.value()
        {
            return Err(SimEnbError::ProcedureFailed(format!(
                "E-RABModificationConfirm UE S1AP ID mismatch: expected ({}, {}), got ({}, {})",
                mme_ue_id.value(),
                ue.enb_ue_s1ap_id.value(),
                confirm.mme_ue_s1ap_id,
                confirm.enb_ue_s1ap_id
            )));
        }

        let modified_ok = confirm
            .e_rabs_modified
            .as_ref()
            .is_some_and(|list| list.iter().any(|item| item.e_rab_id == ebi));
        let has_failures = confirm
            .e_rabs_failed_to_modify
            .as_ref()
            .is_some_and(|list| !list.is_empty());

        if !modified_ok || has_failures {
            return Err(SimEnbError::ProcedureFailed(format!(
                "E-RABModificationConfirm did not confirm E-RAB {ebi}: modified={:?}, failed={:?}",
                confirm.e_rabs_modified, confirm.e_rabs_failed_to_modify
            )));
        }

        ue.is_endc_active = true;
        ue.sgnb_dl_addr = Some(sgnb_addr);
        ue.sgnb_dl_teid = Some(sgnb_dl_teid);

        info!(
            imsi = %ue.imsi(),
            ebi,
            %sgnb_addr,
            %sgnb_dl_teid,
            "SimEnbClient EN-DC Option 3x bearer switch confirmed"
        );
        Ok(confirm)
    }

    /// Executes an eNB-initiated S1 UE Context Release (`Request` -> `Command` -> `Complete`),
    /// transitioning the UE to `EMM-Registered-Idle` on the MME.
    pub async fn release_ue_context(
        &mut self,
        ue: &mut SimUe,
        cause: Cause,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let req = UeContextReleaseRequest {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            cause,
        };
        self.send_pdu(stream_id, &req.to_pdu()).await?;

        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::InitiatingMessage
            || pdu.procedure() != Some(ProcedureCode::UeContextRelease)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "UEContextReleaseCommand".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        let cmd = UeContextReleaseCommand::from_pdu(&pdu)?;
        verify_release_command_ids(ue, mme_ue_id, cmd.ue_s1ap_ids)?;

        let comp = UeContextReleaseComplete {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            criticality_diagnostics: None,
        };
        self.send_pdu(stream_id, &comp.to_pdu()).await?;

        ue.is_endc_active = false;
        debug!(imsi = %ue.imsi(), ?cause, "SimEnbClient UE Context Release completed");
        Ok(())
    }

    /// Executes NAS `Service Request` (`SecHdr = 12` Short MAC) from `EMM-Registered-Idle`
    /// and completes the resulting `InitialContextSetupRequest` / `Response` radio bearer re-setup.
    pub async fn service_request(&mut self, ue: &mut SimUe) -> Result<(), SimEnbError> {
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let sr_nas = ue.build_service_request()?;

        let init_ue = InitialUeMessage {
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            nas_pdu: S1apNasPdu::new(sr_nas),
            tai: self.config.tai(),
            eutran_cgi: self.config.eutran_cgi(),
            rrc_establishment_cause: RrcEstablishmentCause::MoData,
            s_tmsi: ue.guti.map(|g| g.s_tmsi()),
            gummei: None,
        };
        self.send_pdu(stream_id, &init_ue.to_pdu()).await?;

        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::InitiatingMessage, Some(ProcedureCode::InitialContextSetup)) => {
                let icsr = InitialContextSetupRequest::from_pdu(&pdu)?;
                verify_enb_ue_id(ue, icsr.enb_ue_s1ap_id, "InitialContextSetupRequest")?;

                let mme_ue_id = MmeUeS1apId(icsr.mme_ue_s1ap_id);
                ue.mme_ue_s1ap_id = Some(mme_ue_id);

                if let Some(expected_kenb) = ue.kenb {
                    if icsr.security_key.0 != expected_kenb {
                        return Err(SimEnbError::ProcedureFailed(format!(
                            "ServiceRequest InitialContextSetupRequest K_eNB mismatch for IMSI {}",
                            ue.imsi()
                        )));
                    }
                } else {
                    ue.kenb = Some(icsr.security_key.0);
                }

                if icsr.e_rabs_to_be_setup.is_empty() {
                    return Err(SimEnbError::ProcedureFailed(
                        "ServiceRequest InitialContextSetupRequest contained no E-RABs".to_string(),
                    ));
                }

                let menb_dl_addr = self.menb_gtpu.local_addr();
                let mut e_rabs_setup = Vec::with_capacity(icsr.e_rabs_to_be_setup.len());

                for (idx, erab) in icsr.e_rabs_to_be_setup.iter().enumerate() {
                    if let Some(mme_ip) = ip_from_transport_addr(&erab.transport_layer_address) {
                        let mme_ul_addr = SocketAddr::new(mme_ip, self.config.mme_gtpu_port);
                        let mme_ul_teid = Teid(erab.gtp_teid.value());
                        if idx == 0 || erab.e_rab_id == ue.default_ebi.value() {
                            ue.mme_ul_addr = Some(mme_ul_addr);
                            ue.mme_ul_teid = Some(mme_ul_teid);
                            self.menb_gtpu.register_uplink_route(
                                ue.local_dl_teid,
                                mme_ul_addr,
                                mme_ul_teid,
                            );
                        }
                    }

                    e_rabs_setup.push(ERabSetupItemCtxtSuRes {
                        e_rab_id: erab.e_rab_id,
                        transport_layer_address: transport_addr_from_ip(menb_dl_addr.ip()),
                        gtp_teid: GtpTeid(ue.local_dl_teid.value()),
                    });
                }

                let resp = InitialContextSetupResponse {
                    mme_ue_s1ap_id: mme_ue_id.value(),
                    enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
                    e_rabs_setup,
                    e_rabs_failed_to_setup: None,
                };
                self.send_pdu(stream_id, &resp.to_pdu()).await?;

                ue.is_endc_active = false;
                debug!(imsi = %ue.imsi(), "SimEnbClient Service Request completed");
                Ok(())
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::DownlinkNasTransport)) => {
                let dl = DownlinkNasTransport::from_pdu(&pdu)?;
                match NasWirePdu::decode(dl.nas_pdu.as_bytes())? {
                    NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::ServiceReject(rej))) => {
                        Err(SimEnbError::ServiceRejected {
                            cause: rej.emm_cause,
                        })
                    }
                    other => Err(SimEnbError::UnexpectedNas {
                        expected: "ServiceReject".to_string(),
                        actual: format!("{other:?}"),
                    }),
                }
            }
            _ => Err(SimEnbError::UnexpectedPdu {
                expected: "InitialContextSetupRequest or DownlinkNASTransport(ServiceReject)"
                    .to_string(),
                actual: describe_pdu(&pdu),
            }),
        }
    }

    /// Executes UE-originating MO Detach (`DetachRequestMo`):
    /// - When `switch_off == false`: awaits protected `DownlinkNASTransport(DetachAccept)`,
    ///   then `UEContextReleaseCommand`, and replies with `UEContextReleaseComplete`.
    /// - When `switch_off == true`: skips `DetachAccept`, awaits `UEContextReleaseCommand`,
    ///   and replies with `UEContextReleaseComplete`.
    pub async fn detach_ue(
        &mut self,
        ue: &mut SimUe,
        switch_off: bool,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let detach_nas = ue.build_detach_request(switch_off)?;

        self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, detach_nas)
            .await?;

        if !switch_off {
            let pdu = self.recv_next_pdu(self.config.timeout).await?;
            if pdu.choice() != PduChoice::InitiatingMessage
                || pdu.procedure() != Some(ProcedureCode::DownlinkNasTransport)
            {
                return Err(SimEnbError::UnexpectedPdu {
                    expected: "DownlinkNASTransport(DetachAccept)".to_string(),
                    actual: describe_pdu(&pdu),
                });
            }
            let dl = DownlinkNasTransport::from_pdu(&pdu)?;
            verify_enb_ue_id(ue, dl.enb_ue_s1ap_id, "DownlinkNASTransport(DetachAccept)")?;

            let sec = ue
                .nas_sec
                .as_mut()
                .ok_or(SimEnbError::SecurityContextNotReady)?;
            let unprot = sec.unprotect_dl(dl.nas_pdu.as_bytes())?;
            if unprot.pdu != PlainNasMessage::Emm(EmmMessage::DetachAccept) {
                return Err(SimEnbError::UnexpectedNas {
                    expected: "EmmMessage::DetachAccept".to_string(),
                    actual: format!("{:?}", unprot.pdu),
                });
            }
        }

        let rel_pdu = self.recv_next_pdu(self.config.timeout).await?;
        if rel_pdu.choice() != PduChoice::InitiatingMessage
            || rel_pdu.procedure() != Some(ProcedureCode::UeContextRelease)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "UEContextReleaseCommand".to_string(),
                actual: describe_pdu(&rel_pdu),
            });
        }
        let cmd = UeContextReleaseCommand::from_pdu(&rel_pdu)?;
        verify_release_command_ids(ue, mme_ue_id, cmd.ue_s1ap_ids)?;

        let comp = UeContextReleaseComplete {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            criticality_diagnostics: None,
        };
        self.send_pdu(stream_id, &comp.to_pdu()).await?;

        self.menb_gtpu.remove_uplink_route(ue.local_dl_teid);
        for bearer in ue.dedicated_bearers.values() {
            if let Some(dl_teid) = bearer.local_dl_teid {
                self.menb_gtpu.remove_uplink_route(dl_teid);
            }
        }
        ue.dedicated_bearers.clear();
        if let (Some(sgnb), Some(sgnb_teid)) = (self.sgnb_gtpu.as_ref(), ue.sgnb_dl_teid) {
            sgnb.remove_uplink_route(sgnb_teid);
        }
        ue.mme_ue_s1ap_id = None;
        ue.ue_ip = None;
        ue.mme_ul_addr = None;
        ue.mme_ul_teid = None;
        ue.is_endc_active = false;
        ue.sgnb_dl_addr = None;
        ue.sgnb_dl_teid = None;

        debug!(imsi = %ue.imsi(), switch_off, "SimEnbClient MO Detach completed");
        Ok(())
    }

    /// Executes an X2 Handover Path Switch (`PathSwitchRequest` -> `PathSwitchRequestAcknowledge`):
    /// - Registers the uplink echo route on `new_peer` for `new_dl_teid`.
    /// - Transmits `PathSwitchRequest` with `new_peer.local_addr().ip()` and `new_dl_teid`.
    /// - Awaits `PathSwitchRequestAcknowledge`, updates UE security key (`NH`) and active DL TEID.
    pub async fn path_switch_x2_handover(
        &mut self,
        ue: &mut SimUe,
        new_peer: &SimGtpuPeer,
        new_dl_teid: Teid,
    ) -> Result<PathSwitchRequestAcknowledge, SimEnbError> {
        let (source_mme_ue_id, mme_ul_addr, mme_ul_teid) = require_active_tunnel(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let ebi = ue.default_ebi.value();

        new_peer.register_uplink_route(new_dl_teid, mme_ul_addr, mme_ul_teid);

        let req = PathSwitchRequest {
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            e_rabs_to_be_switched_dl: vec![ERabToBeSwitchedDlItem {
                e_rab_id: ebi,
                transport_layer_address: transport_addr_from_ip(new_peer.local_addr().ip()),
                gtp_teid: GtpTeid(new_dl_teid.value()),
            }],
            source_mme_ue_s1ap_id: source_mme_ue_id.value(),
            eutran_cgi: self.config.eutran_cgi(),
            tai: self.config.tai(),
            ue_security_capabilities: ue.ue_security_capabilities(),
        };

        if let Err(err) = self.send_pdu(stream_id, &req.to_pdu()).await {
            new_peer.remove_uplink_route(new_dl_teid);
            return Err(err);
        }

        let pdu = match self.recv_next_pdu(self.config.timeout).await {
            Ok(p) => p,
            Err(err) => {
                new_peer.remove_uplink_route(new_dl_teid);
                return Err(err);
            }
        };

        if pdu.choice() != PduChoice::SuccessfulOutcome
            || pdu.procedure() != Some(ProcedureCode::PathSwitchRequest)
        {
            new_peer.remove_uplink_route(new_dl_teid);
            return Err(SimEnbError::UnexpectedPdu {
                expected: "PathSwitchRequestAcknowledge".to_string(),
                actual: describe_pdu(&pdu),
            });
        }

        let ack = match PathSwitchRequestAcknowledge::from_pdu(&pdu) {
            Ok(a) => a,
            Err(err) => {
                new_peer.remove_uplink_route(new_dl_teid);
                return Err(SimEnbError::S1ap(err));
            }
        };

        // Update UL tunnel info if the MME returned switched UL items.
        if let Some(ul_items) = &ack.e_rabs_to_be_switched_ul {
            if let Some(item) = ul_items.iter().find(|i| i.e_rab_id == ebi) {
                if let Some(ul_ip) = ip_from_transport_addr(&item.transport_layer_address) {
                    let updated_ul_addr = SocketAddr::new(ul_ip, self.config.mme_gtpu_port);
                    let updated_ul_teid = Teid(item.gtp_teid.value());
                    ue.mme_ul_addr = Some(updated_ul_addr);
                    ue.mme_ul_teid = Some(updated_ul_teid);
                    new_peer.register_uplink_route(new_dl_teid, updated_ul_addr, updated_ul_teid);
                }
            }
        }

        ue.mme_ue_s1ap_id = Some(MmeUeS1apId(ack.mme_ue_s1ap_id));
        ue.local_dl_teid = new_dl_teid;
        ue.kenb = Some(ack.security_context.next_hop_parameter);
        ue.is_endc_active = false;
        ue.sgnb_dl_addr = None;
        ue.sgnb_dl_teid = None;

        info!(
            imsi = %ue.imsi(),
            ncc = ack.security_context.next_hop_chaining_count,
            %new_dl_teid,
            "SimEnbClient X2 Handover PathSwitch completed"
        );
        Ok(ack)
    }

    // ========================================================================
    // Phase 2 — Dedicated Bearer Management (Procedures 5, 6, 7, 8)
    // ========================================================================

    /// Handles a network-initiated `E-RABSetupRequest` (`ProcedureCode = 5`):
    /// - Registers uplink echo routes on MeNB [`SimGtpuPeer`] for each dedicated bearer.
    /// - Unprotects each item's DL `ActivateDedicatedEpsBearerContextRequest` NAS-PDU on `ue`,
    ///   recording the dedicated EBI and tunnel info.
    /// - Sends `E-RABSetupResponse` followed by encrypted `ActivateDedicatedEpsBearerContextAccept`
    ///   via `UplinkNASTransport`.
    pub async fn handle_erab_setup_request(
        &mut self,
        req: &ERabSetupRequest,
        ue: &mut SimUe,
        dedicated_dl_teid: Teid,
    ) -> Result<ERabSetupResponse, SimEnbError> {
        verify_enb_ue_id(ue, req.enb_ue_s1ap_id, "E-RABSetupRequest")?;
        let mme_ue_id = verify_or_set_mme_ue_id(ue, req.mme_ue_s1ap_id, "E-RABSetupRequest")?;

        if req.e_rabs_to_be_setup.is_empty() {
            return Err(SimEnbError::ProcedureFailed(
                "E-RABSetupRequest contained empty E-RABToBeSetupListBearerSUReq".to_string(),
            ));
        }

        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);
        let menb_dl_addr = self.menb_gtpu.local_addr();
        let mut setup_items = Vec::with_capacity(req.e_rabs_to_be_setup.len());
        let mut ul_nas_accepts = Vec::with_capacity(req.e_rabs_to_be_setup.len());
        let mut registered_teids = Vec::with_capacity(req.e_rabs_to_be_setup.len());

        for (idx, item) in req.e_rabs_to_be_setup.iter().enumerate() {
            let item_dl_teid = Teid(dedicated_dl_teid.value().wrapping_add(idx as u32));
            let Some(mme_ul_ip) = ip_from_transport_addr(&item.transport_layer_address) else {
                for teid in &registered_teids {
                    self.menb_gtpu.remove_uplink_route(*teid);
                }
                return Err(SimEnbError::ProcedureFailed(
                    "invalid MME S1-U TransportLayerAddress in E-RABSetupRequest".to_string(),
                ));
            };
            let mme_ul_addr = SocketAddr::new(mme_ul_ip, self.config.mme_gtpu_port);
            let mme_ul_teid = Teid(item.gtp_teid.value());

            self.menb_gtpu
                .register_uplink_route(item_dl_teid, mme_ul_addr, mme_ul_teid);
            registered_teids.push(item_dl_teid);

            let (nas_ebi, accept_nas) =
                match ue.handle_activate_dedicated_bearer(item.nas_pdu.as_bytes()) {
                    Ok(res) => res,
                    Err(err) => {
                        for teid in &registered_teids {
                            self.menb_gtpu.remove_uplink_route(*teid);
                        }
                        return Err(err);
                    }
                };

            let bearer = ue.dedicated_bearers.entry(nas_ebi).or_insert(SimBearer {
                ebi: nas_ebi,
                linked_ebi: ue.default_ebi,
                qci: Some(item.qos.qci),
                local_dl_teid: Some(item_dl_teid),
                mme_ul_addr: Some(mme_ul_addr),
                mme_ul_teid: Some(mme_ul_teid),
            });
            bearer.local_dl_teid = Some(item_dl_teid);
            bearer.mme_ul_addr = Some(mme_ul_addr);
            bearer.mme_ul_teid = Some(mme_ul_teid);

            setup_items.push(ERabSetupItemBearerSuRes {
                e_rab_id: item.e_rab_id,
                transport_layer_address: transport_addr_from_ip(menb_dl_addr.ip()),
                gtp_teid: GtpTeid(item_dl_teid.value()),
            });
            ul_nas_accepts.push(accept_nas);
        }

        let resp = ERabSetupResponse {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            e_rabs_setup: Some(setup_items),
            e_rabs_failed_to_setup: None,
            criticality_diagnostics: None,
        };

        if let Err(err) = self.send_pdu(stream_id, &resp.to_pdu()).await {
            for teid in &registered_teids {
                self.menb_gtpu.remove_uplink_route(*teid);
            }
            return Err(err);
        }

        for accept_nas in ul_nas_accepts {
            self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, accept_nas)
                .await?;
        }

        info!(
            imsi = %ue.imsi(),
            count = registered_teids.len(),
            "SimEnbClient E-RABSetupResponse + ActivateDedicatedEpsBearerContextAccept sent"
        );
        Ok(resp)
    }

    /// Handles an `E-RABModifyRequest` (`ProcedureCode = 6`) and sends `E-RABModifyResponse`.
    pub async fn handle_erab_modify_request(
        &mut self,
        req: &ERabModifyRequest,
    ) -> Result<ERabModifyResponse, SimEnbError> {
        let enb_ue_id = EnbUeS1apId::new(req.enb_ue_s1ap_id)?;
        let stream_id = self.ue_stream_id(enb_ue_id);

        let modified: Vec<ERabModifyItemBearerModRes> = req
            .e_rabs_to_be_modified
            .iter()
            .map(|item| ERabModifyItemBearerModRes {
                e_rab_id: item.e_rab_id,
            })
            .collect();

        let resp = ERabModifyResponse {
            mme_ue_s1ap_id: req.mme_ue_s1ap_id,
            enb_ue_s1ap_id: req.enb_ue_s1ap_id,
            e_rabs_modified: if modified.is_empty() {
                None
            } else {
                Some(modified)
            },
            e_rabs_failed_to_modify: None,
            criticality_diagnostics: None,
        };
        self.send_pdu(stream_id, &resp.to_pdu()).await?;
        debug!(
            mme_ue_s1ap_id = req.mme_ue_s1ap_id,
            enb_ue_s1ap_id = req.enb_ue_s1ap_id,
            "SimEnbClient E-RABModifyResponse sent"
        );
        Ok(resp)
    }

    /// Handles an `E-RABReleaseCommand` (`ProcedureCode = 7`):
    /// - Removes released dedicated bearer routes from MeNB [`SimGtpuPeer`] and `ue`.
    /// - If `cmd.nas_pdu` is present, unprotects `DeactivateEpsBearerContextRequest` on `ue`
    ///   and sends encrypted `DeactivateEpsBearerContextAccept` via `UplinkNASTransport`.
    /// - Sends `E-RABReleaseResponse`.
    pub async fn handle_erab_release_command(
        &mut self,
        cmd: &ERabReleaseCommand,
        ue: &mut SimUe,
    ) -> Result<ERabReleaseResponse, SimEnbError> {
        verify_enb_ue_id(ue, cmd.enb_ue_s1ap_id, "E-RABReleaseCommand")?;
        let mme_ue_id = verify_or_set_mme_ue_id(ue, cmd.mme_ue_s1ap_id, "E-RABReleaseCommand")?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        // Snapshot TEIDs to remove before `handle_deactivate_bearer` mutates `dedicated_bearers`.
        let mut teids_to_remove = Vec::with_capacity(cmd.e_rabs_to_be_released.len());
        let mut ebis_to_remove = Vec::with_capacity(cmd.e_rabs_to_be_released.len());
        for item in &cmd.e_rabs_to_be_released {
            if let Ok(ebi) = Ebi::new(item.e_rab_id) {
                ebis_to_remove.push(ebi);
                if let Some(bearer) = ue.dedicated_bearers.get(&ebi) {
                    if let Some(dl_teid) = bearer.local_dl_teid {
                        teids_to_remove.push(dl_teid);
                    }
                } else if ebi == ue.default_ebi {
                    teids_to_remove.push(ue.local_dl_teid);
                }
            }
        }

        let deact_accept_nas = if let Some(nas_pdu) = &cmd.nas_pdu {
            let (_ebi, accept_bytes) = ue.handle_deactivate_bearer(nas_pdu.as_bytes())?;
            Some(accept_bytes)
        } else {
            None
        };

        let released: Vec<ERabReleaseItemBearerRelComp> = cmd
            .e_rabs_to_be_released
            .iter()
            .map(|item| ERabReleaseItemBearerRelComp {
                e_rab_id: item.e_rab_id,
            })
            .collect();

        let resp = ERabReleaseResponse {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            e_rabs_released: if released.is_empty() {
                None
            } else {
                Some(released)
            },
            e_rabs_failed_to_release: None,
            criticality_diagnostics: None,
        };
        self.send_pdu(stream_id, &resp.to_pdu()).await?;

        if let Some(accept_bytes) = deact_accept_nas {
            self.send_ul_nas(stream_id, mme_ue_id, ue.enb_ue_s1ap_id, accept_bytes)
                .await?;
        }

        for ebi in ebis_to_remove {
            ue.dedicated_bearers.remove(&ebi);
        }
        for teid in teids_to_remove {
            self.menb_gtpu.remove_uplink_route(teid);
        }

        info!(
            imsi = %ue.imsi(),
            released = cmd.e_rabs_to_be_released.len(),
            "SimEnbClient E-RABReleaseResponse completed"
        );
        Ok(resp)
    }

    /// Sends an eNB-initiated `E-RABReleaseIndication` (`ProcedureCode = 8`) for `ebi`.
    pub async fn send_erab_release_indication(
        &mut self,
        ue: &SimUe,
        ebi: Ebi,
        cause: Cause,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let ind = ERabReleaseIndication {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            e_rabs_released: vec![ERabItem {
                e_rab_id: ebi.value(),
                cause,
            }],
        };
        self.send_pdu(stream_id, &ind.to_pdu()).await?;
        debug!(imsi = %ue.imsi(), %ebi, ?cause, "SimEnbClient E-RABReleaseIndication sent");
        Ok(())
    }

    // ========================================================================
    // Phase 2 — Dual-eNB S1 Handover (Procedures 0, 1, 2, 4, 24, 25)
    // ========================================================================

    /// Source eNB helper: sends `HandoverRequired` (`ProcedureCode = 0`) with a valid APER-encoded
    /// `SourceeNB-ToTargeteNB-TransparentContainer` targeting `(target_global_enb_id, target_tai)`.
    pub async fn send_handover_required(
        &mut self,
        ue: &SimUe,
        target_global_enb_id: GlobalEnbId,
        target_tai: Tai,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let transparent_container = SourceEnbToTargetEnbTransparentContainer {
            rrc_container: Bytes::from_static(&[0x00, 0x01, 0x02, 0x03]),
            target_cell_id: EutranCgi {
                plmn: target_global_enb_id.plmn,
                cell_id: derive_target_cell_id(target_global_enb_id.enb_id),
            },
            subscriber_profile_id_for_rfp: None,
            ue_history_information: vec![LastVisitedEutranCellInfo {
                global_cell_id: self.config.eutran_cgi(),
                cell_size: CellSize::Medium,
                time_ue_stayed_in_cell: 30,
            }],
        }
        .encode()?;

        let req = HandoverRequired {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            handover_type: HandoverType::IntraLte,
            cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverDesirableForRadioReason),
            target_id: TargetId::TargetEnbId(TargetEnbId {
                global_enb_id: target_global_enb_id,
                selected_tai: target_tai,
            }),
            source_to_target_transparent_container: transparent_container,
        };
        self.send_pdu(stream_id, &req.to_pdu()).await?;
        info!(
            imsi = %ue.imsi(),
            ?target_global_enb_id,
            "SimEnbClient HandoverRequired sent"
        );
        Ok(())
    }

    /// Source eNB helper: awaits `HandoverCommand` (`SuccessfulOutcome`, `ProcedureCode = 0`).
    pub async fn wait_handover_command(&mut self) -> Result<HandoverCommand, SimEnbError> {
        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::HandoverPreparation)) => {
                Ok(HandoverCommand::from_pdu(&pdu)?)
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::HandoverPreparation)) => {
                let fail = HandoverPreparationFailure::from_pdu(&pdu)?;
                Err(SimEnbError::ProcedureFailed(format!(
                    "HandoverPreparationFailure: cause={:?}",
                    fail.cause
                )))
            }
            _ => Err(SimEnbError::UnexpectedPdu {
                expected: "HandoverCommand".to_string(),
                actual: describe_pdu(&pdu),
            }),
        }
    }

    /// Source eNB helper: sends `ENBStatusTransfer` (`ProcedureCode = 24`) carrying UL/DL PDCP SN
    /// counts for the UE's active bearers.
    pub async fn send_enb_status_transfer(
        &mut self,
        ue: &SimUe,
        ul_pdcp_sn: u16,
        dl_pdcp_sn: u16,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let mut bearers = Vec::with_capacity(1 + ue.dedicated_bearers.len());
        bearers.push(BearersSubjectToStatusTransferItem {
            e_rab_id: ue.default_ebi.value(),
            ul_count_value: CountValue {
                pdcp_sn: ul_pdcp_sn,
                hfn: 0,
            },
            dl_count_value: CountValue {
                pdcp_sn: dl_pdcp_sn,
                hfn: 0,
            },
            receive_status_of_ul_pdcp_sdus: None,
        });
        for &ebi in ue.dedicated_bearers.keys() {
            if ebi != ue.default_ebi {
                bearers.push(BearersSubjectToStatusTransferItem {
                    e_rab_id: ebi.value(),
                    ul_count_value: CountValue {
                        pdcp_sn: ul_pdcp_sn,
                        hfn: 0,
                    },
                    dl_count_value: CountValue {
                        pdcp_sn: dl_pdcp_sn,
                        hfn: 0,
                    },
                    receive_status_of_ul_pdcp_sdus: None,
                });
            }
        }

        let msg = EnbStatusTransfer {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            status_transfer_container: EnbStatusTransferTransparentContainer {
                bearers_subject_to_status_transfer: bearers,
            },
        };
        self.send_pdu(stream_id, &msg.to_pdu()).await?;
        debug!(
            imsi = %ue.imsi(),
            ul_pdcp_sn,
            dl_pdcp_sn,
            "SimEnbClient ENBStatusTransfer sent"
        );
        Ok(())
    }

    /// Source eNB helper: sends `HandoverCancel` (`ProcedureCode = 4`) and awaits
    /// `HandoverCancelAcknowledge`.
    pub async fn send_handover_cancel(
        &mut self,
        ue: &SimUe,
        cause: Cause,
    ) -> Result<HandoverCancelAcknowledge, SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let cancel = HandoverCancel {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            cause,
        };
        self.send_pdu(stream_id, &cancel.to_pdu()).await?;

        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::SuccessfulOutcome
            || pdu.procedure() != Some(ProcedureCode::HandoverCancel)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "HandoverCancelAcknowledge".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        let ack = HandoverCancelAcknowledge::from_pdu(&pdu)?;
        debug!(imsi = %ue.imsi(), ?cause, "SimEnbClient HandoverCancel acknowledged");
        Ok(ack)
    }

    /// Target eNB helper: awaits `HandoverRequest` (`InitiatingMessage`, `ProcedureCode = 1`).
    pub async fn wait_handover_request(&mut self) -> Result<HandoverRequest, SimEnbError> {
        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::InitiatingMessage
            || pdu.procedure() != Some(ProcedureCode::HandoverResourceAllocation)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "HandoverRequest".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        Ok(HandoverRequest::from_pdu(&pdu)?)
    }

    /// Target eNB helper: accepts a `HandoverRequest` (`ProcedureCode = 1`):
    /// - Registers uplink echo routes on this target eNB's [`SimGtpuPeer`] for all E-RABs.
    /// - Builds a valid APER-encoded `TargeteNB-ToSourceeNB-TransparentContainer`.
    /// - Sends `HandoverRequestAcknowledge`.
    pub async fn accept_handover_request(
        &mut self,
        req: &HandoverRequest,
        target_enb_ue_id: EnbUeS1apId,
        new_dl_teid: Teid,
    ) -> Result<HandoverRequestAcknowledge, SimEnbError> {
        if req.e_rabs_to_be_setup.is_empty() {
            return Err(SimEnbError::ProcedureFailed(
                "HandoverRequest contained empty E-RABToBeSetupListHOReq".to_string(),
            ));
        }

        let stream_id = self.ue_stream_id(target_enb_ue_id);
        let target_dl_addr = self.menb_gtpu.local_addr();
        let mut admitted = Vec::with_capacity(req.e_rabs_to_be_setup.len());
        let mut registered_teids = Vec::with_capacity(req.e_rabs_to_be_setup.len());

        for (idx, erab) in req.e_rabs_to_be_setup.iter().enumerate() {
            let item_dl_teid = Teid(new_dl_teid.value().wrapping_add(idx as u32));
            let Some(mme_ul_ip) = ip_from_transport_addr(&erab.transport_layer_address) else {
                for teid in &registered_teids {
                    self.menb_gtpu.remove_uplink_route(*teid);
                }
                return Err(SimEnbError::ProcedureFailed(
                    "invalid MME S1-U TransportLayerAddress in HandoverRequest".to_string(),
                ));
            };
            let mme_ul_addr = SocketAddr::new(mme_ul_ip, self.config.mme_gtpu_port);
            let mme_ul_teid = Teid(erab.gtp_teid.value());

            self.menb_gtpu
                .register_uplink_route(item_dl_teid, mme_ul_addr, mme_ul_teid);
            registered_teids.push(item_dl_teid);

            admitted.push(ERabAdmittedItem {
                e_rab_id: erab.e_rab_id,
                transport_layer_address: transport_addr_from_ip(target_dl_addr.ip()),
                gtp_teid: GtpTeid(item_dl_teid.value()),
                dl_transport_layer_address: None,
                dl_gtp_teid: None,
                ul_transport_layer_address: None,
                ul_gtp_teid: None,
            });
        }

        let target_container = match (TargetEnbToSourceEnbTransparentContainer {
            rrc_container: Bytes::from_static(&[0x10, 0x20, 0x30, 0x40]),
        })
        .encode()
        {
            Ok(bytes) => bytes,
            Err(err) => {
                for teid in &registered_teids {
                    self.menb_gtpu.remove_uplink_route(*teid);
                }
                return Err(SimEnbError::S1ap(err));
            }
        };

        let ack = HandoverRequestAcknowledge {
            mme_ue_s1ap_id: req.mme_ue_s1ap_id,
            enb_ue_s1ap_id: target_enb_ue_id.value(),
            e_rabs_admitted: admitted,
            e_rabs_failed_to_setup: None,
            target_to_source_transparent_container: target_container,
            criticality_diagnostics: None,
        };

        if let Err(err) = self.send_pdu(stream_id, &ack.to_pdu()).await {
            for teid in &registered_teids {
                self.menb_gtpu.remove_uplink_route(*teid);
            }
            return Err(err);
        }

        info!(
            mme_ue_s1ap_id = req.mme_ue_s1ap_id,
            %target_enb_ue_id,
            %new_dl_teid,
            "SimEnbClient HandoverRequestAcknowledge sent"
        );
        Ok(ack)
    }

    /// Target eNB helper: awaits `MMEStatusTransfer` (`InitiatingMessage`, `ProcedureCode = 25`).
    pub async fn wait_mme_status_transfer(&mut self) -> Result<MmeStatusTransfer, SimEnbError> {
        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::InitiatingMessage
            || pdu.procedure() != Some(ProcedureCode::MmeStatusTransfer)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "MMEStatusTransfer".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        Ok(MmeStatusTransfer::from_pdu(&pdu)?)
    }

    /// Target eNB helper: sends `HandoverNotify` (`ProcedureCode = 2`) once the UE completes
    /// RRC reconfiguration on the target cell.
    pub async fn send_handover_notify(
        &mut self,
        mme_ue_id: MmeUeS1apId,
        target_enb_ue_id: EnbUeS1apId,
    ) -> Result<(), SimEnbError> {
        let stream_id = self.ue_stream_id(target_enb_ue_id);
        let notify = HandoverNotify {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: target_enb_ue_id.value(),
            eutran_cgi: self.config.eutran_cgi(),
            tai: self.config.tai(),
        };
        self.send_pdu(stream_id, &notify.to_pdu()).await?;
        info!(%mme_ue_id, %target_enb_ue_id, "SimEnbClient HandoverNotify sent");
        Ok(())
    }

    // ========================================================================
    // Phase 2 — UE Context Modification, Config Update, NAS Non-Delivery,
    //           Overload & Secondary RAT Data Usage Report
    // ========================================================================

    /// Handles a `UEContextModificationRequest` (`ProcedureCode = 21`) and sends
    /// `UEContextModificationResponse`.
    pub async fn handle_ue_context_modification_request(
        &mut self,
        req: &UeContextModificationRequest,
    ) -> Result<UeContextModificationResponse, SimEnbError> {
        let enb_ue_id = EnbUeS1apId::new(req.enb_ue_s1ap_id)?;
        let stream_id = self.ue_stream_id(enb_ue_id);

        let resp = UeContextModificationResponse {
            mme_ue_s1ap_id: req.mme_ue_s1ap_id,
            enb_ue_s1ap_id: req.enb_ue_s1ap_id,
            criticality_diagnostics: None,
        };
        self.send_pdu(stream_id, &resp.to_pdu()).await?;
        debug!(
            mme_ue_s1ap_id = req.mme_ue_s1ap_id,
            enb_ue_s1ap_id = req.enb_ue_s1ap_id,
            "SimEnbClient UEContextModificationResponse sent"
        );
        Ok(resp)
    }

    /// Sends `ENBConfigurationUpdate` (`ProcedureCode = 29`) on SCTP stream 0 and awaits
    /// `ENBConfigurationUpdateAcknowledge`.
    pub async fn send_enb_configuration_update(
        &mut self,
        new_name: Option<String>,
    ) -> Result<EnbConfigurationUpdateAcknowledge, SimEnbError> {
        let update = EnbConfigurationUpdate {
            enb_name: new_name.clone(),
            supported_tas: Some(self.build_supported_tas()),
            default_paging_drx: Some(self.config.default_paging_drx),
        };
        self.send_pdu(0, &update.to_pdu()).await?;

        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::EnbConfigurationUpdate)) => {
                let ack = EnbConfigurationUpdateAcknowledge::from_pdu(&pdu)?;
                if let Some(name) = new_name {
                    self.config.enb_name = Some(name);
                }
                info!(
                    enb_name = ?self.config.enb_name,
                    "SimEnbClient ENBConfigurationUpdate acknowledged"
                );
                Ok(ack)
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::EnbConfigurationUpdate)) => {
                let fail = EnbConfigurationUpdateFailure::from_pdu(&pdu)?;
                Err(SimEnbError::ProcedureFailed(format!(
                    "ENBConfigurationUpdateFailure: cause={:?}",
                    fail.cause
                )))
            }
            _ => Err(SimEnbError::UnexpectedPdu {
                expected: "ENBConfigurationUpdateAcknowledge".to_string(),
                actual: describe_pdu(&pdu),
            }),
        }
    }

    /// Handles an MME-initiated `MMEConfigurationUpdate` (`ProcedureCode = 30`) on SCTP stream 0,
    /// updates cached MME identity/capacity, and sends `MMEConfigurationUpdateAcknowledge`.
    pub async fn handle_mme_configuration_update(
        &mut self,
        req: &MmeConfigurationUpdate,
    ) -> Result<MmeConfigurationUpdateAcknowledge, SimEnbError> {
        if let Some(name) = &req.mme_name {
            self.mme_name = Some(name.clone());
        }
        if let Some(cap) = req.relative_mme_capacity {
            self.relative_mme_capacity = Some(cap);
        }

        let ack = MmeConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        };
        self.send_pdu(0, &ack.to_pdu()).await?;
        info!(
            mme_name = ?self.mme_name,
            relative_mme_capacity = ?self.relative_mme_capacity,
            "SimEnbClient MMEConfigurationUpdateAcknowledge sent"
        );
        Ok(ack)
    }

    /// Sends `NASNonDeliveryIndication` (`ProcedureCode = 16`) reporting an undeliverable DL NAS PDU.
    pub async fn send_nas_non_delivery_indication(
        &mut self,
        ue: &SimUe,
        undelivered_nas: Bytes,
        cause: Cause,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let ind = NasNonDeliveryIndication {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            nas_pdu: S1apNasPdu::new(undelivered_nas),
            cause,
        };
        self.send_pdu(stream_id, &ind.to_pdu()).await?;
        debug!(imsi = %ue.imsi(), ?cause, "SimEnbClient NASNonDeliveryIndication sent");
        Ok(())
    }

    /// Records an MME-initiated `OverloadStart` (`ProcedureCode = 34`) action on this eNB.
    pub fn handle_overload_start(&mut self, msg: &OverloadStart) {
        let OverloadResponse::OverloadAction(action) = msg.overload_response;
        self.overload_action = Some(action);
        info!(?action, "SimEnbClient entered MME overload state");
    }

    /// Clears the MME overload state upon receiving `OverloadStop` (`ProcedureCode = 35`).
    pub fn handle_overload_stop(&mut self, _msg: &OverloadStop) {
        self.overload_action = None;
        info!("SimEnbClient exited MME overload state");
    }

    /// Awaits an `OverloadStart` PDU from the MME and updates local overload state.
    pub async fn wait_overload_start(&mut self) -> Result<OverloadStart, SimEnbError> {
        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::InitiatingMessage
            || pdu.procedure() != Some(ProcedureCode::OverloadStart)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "OverloadStart".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        let msg = OverloadStart::from_pdu(&pdu)?;
        self.handle_overload_start(&msg);
        Ok(msg)
    }

    /// Awaits an `OverloadStop` PDU from the MME and clears local overload state.
    pub async fn wait_overload_stop(&mut self) -> Result<OverloadStop, SimEnbError> {
        let pdu = self.recv_next_pdu(self.config.timeout).await?;
        if pdu.choice() != PduChoice::InitiatingMessage
            || pdu.procedure() != Some(ProcedureCode::OverloadStop)
        {
            return Err(SimEnbError::UnexpectedPdu {
                expected: "OverloadStop".to_string(),
                actual: describe_pdu(&pdu),
            });
        }
        let msg = OverloadStop::from_pdu(&pdu)?;
        self.handle_overload_stop(&msg);
        Ok(msg)
    }

    /// Sends Rel-15 EN-DC `SecondaryRATDataUsageReport` (`ProcedureCode = 62`) reporting NR UL/DL
    /// octet counts for `ebi`.
    pub async fn send_secondary_rat_data_usage_report(
        &mut self,
        ue: &SimUe,
        ebi: Ebi,
        usage_ul: u64,
        usage_dl: u64,
    ) -> Result<(), SimEnbError> {
        let mme_ue_id = require_mme_ue_id(ue)?;
        let stream_id = self.ue_stream_id(ue.enb_ue_s1ap_id);

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let start_secs = now_secs.saturating_sub(60);

        let report = SecondaryRatDataUsageReport {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: ue.enb_ue_s1ap_id.value(),
            secondary_rat_data_usage_report_list: vec![SecondaryRatDataUsageReportItem {
                e_rab_id: ebi.value(),
                secondary_rat_type: SecondaryRatType::Nr,
                e_rab_usage_report_list: vec![ERabUsageReportItem {
                    start_timestamp: start_secs.to_be_bytes(),
                    end_timestamp: now_secs.to_be_bytes(),
                    usage_count_ul: usage_ul,
                    usage_count_dl: usage_dl,
                }],
            }],
            handover_flag: None,
        };
        self.send_pdu(stream_id, &report.to_pdu()).await?;
        debug!(
            imsi = %ue.imsi(),
            %ebi,
            usage_ul,
            usage_dl,
            "SimEnbClient SecondaryRATDataUsageReport sent"
        );
        Ok(())
    }

    /// Gracefully shuts down the SCTP association and background GTP-U peer tasks.
    pub async fn shutdown(&mut self) -> Result<(), SimEnbError> {
        self.menb_gtpu.shutdown().await;
        if let Some(sgnb) = &self.sgnb_gtpu {
            sgnb.shutdown().await;
        }
        self.assoc.shutdown().await?;
        Ok(())
    }

    async fn send_ul_nas(
        &self,
        stream_id: u16,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        nas_bytes: bytes::Bytes,
    ) -> Result<(), SimEnbError> {
        let ul = UplinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            nas_pdu: S1apNasPdu::new(nas_bytes),
            eutran_cgi: self.config.eutran_cgi(),
            tai: self.config.tai(),
        };
        self.send_pdu(stream_id, &ul.to_pdu()).await
    }

    fn build_supported_tas(&self) -> Vec<SupportedTaItem> {
        let mut tacs = Vec::with_capacity(self.config.supported_tacs.len().saturating_add(1));
        tacs.push(self.config.tac);
        for &t in &self.config.supported_tacs {
            if !tacs.contains(&t) {
                tacs.push(t);
            }
        }
        tacs.into_iter()
            .map(|tac| SupportedTaItem {
                tac,
                broadcast_plmns: vec![self.config.plmn],
            })
            .collect()
    }

    fn ue_stream_id(&self, enb_ue_s1ap_id: EnbUeS1apId) -> u16 {
        let outbound = self.assoc.outbound_streams();
        if outbound <= 1 {
            0
        } else {
            1 + ((enb_ue_s1ap_id.value() as u16) % (outbound - 1))
        }
    }
}

fn require_mme_ue_id(ue: &SimUe) -> Result<MmeUeS1apId, SimEnbError> {
    ue.mme_ue_s1ap_id.ok_or_else(|| {
        SimEnbError::InvalidState(format!(
            "UE IMSI={} has no assigned MME-UE-S1AP-ID",
            ue.imsi()
        ))
    })
}

fn verify_or_set_mme_ue_id(
    ue: &mut SimUe,
    actual: u32,
    context: &str,
) -> Result<MmeUeS1apId, SimEnbError> {
    let actual_id = MmeUeS1apId(actual);
    if let Some(expected) = ue.mme_ue_s1ap_id {
        if expected != actual_id {
            return Err(SimEnbError::InvalidState(format!(
                "{context} MME-UE-S1AP-ID mismatch: expected {}, got {actual}",
                expected.value()
            )));
        }
    } else {
        ue.mme_ue_s1ap_id = Some(actual_id);
    }
    Ok(actual_id)
}

fn derive_target_cell_id(enb_id: EnbId) -> u32 {
    match enb_id {
        EnbId::Macro(id) => ((id & 0x000F_FFFF) << 8) | 0x01,
        EnbId::Home(id) => id & 0x0FFF_FFFF,
        EnbId::ShortMacro(id) => ((id & 0x0003_FFFF) << 10) | 0x01,
        EnbId::LongMacro(id) => ((id & 0x001F_FFFF) << 7) | 0x01,
    }
}

fn require_active_tunnel(ue: &SimUe) -> Result<(MmeUeS1apId, SocketAddr, Teid), SimEnbError> {
    let mme_ue_id = require_mme_ue_id(ue)?;
    let mme_ul_addr = ue.mme_ul_addr.ok_or_else(|| {
        SimEnbError::InvalidState(format!(
            "UE IMSI={} has no active MME S1-U uplink address",
            ue.imsi()
        ))
    })?;
    let mme_ul_teid = ue.mme_ul_teid.ok_or_else(|| {
        SimEnbError::InvalidState(format!(
            "UE IMSI={} has no active MME S1-U uplink TEID",
            ue.imsi()
        ))
    })?;
    Ok((mme_ue_id, mme_ul_addr, mme_ul_teid))
}

fn verify_enb_ue_id(ue: &SimUe, actual: u32, context: &str) -> Result<(), SimEnbError> {
    if actual != ue.enb_ue_s1ap_id.value() {
        return Err(SimEnbError::InvalidState(format!(
            "{context} eNB-UE-S1AP-ID mismatch: expected {}, got {actual}",
            ue.enb_ue_s1ap_id.value()
        )));
    }
    Ok(())
}

fn verify_release_command_ids(
    ue: &SimUe,
    expected_mme_id: MmeUeS1apId,
    ids: UeS1apIds,
) -> Result<(), SimEnbError> {
    match ids {
        UeS1apIds::UeS1apIdPair(pair) => {
            if pair.mme_ue_s1ap_id != expected_mme_id.value()
                || pair.enb_ue_s1ap_id != ue.enb_ue_s1ap_id.value()
            {
                return Err(SimEnbError::InvalidState(format!(
                    "UEContextReleaseCommand UE-S1AP-ID-pair mismatch: expected ({}, {}), got ({}, {})",
                    expected_mme_id.value(),
                    ue.enb_ue_s1ap_id.value(),
                    pair.mme_ue_s1ap_id,
                    pair.enb_ue_s1ap_id
                )));
            }
        }
        UeS1apIds::MmeUeS1apId(mme_id) => {
            if mme_id != expected_mme_id.value() {
                return Err(SimEnbError::InvalidState(format!(
                    "UEContextReleaseCommand MME-UE-S1AP-ID mismatch: expected {}, got {mme_id}",
                    expected_mme_id.value()
                )));
            }
        }
    }
    Ok(())
}

fn transport_addr_from_ip(ip: IpAddr) -> TransportLayerAddress {
    match ip {
        IpAddr::V4(v4) => TransportLayerAddress::from_ipv4(v4),
        IpAddr::V6(v6) => TransportLayerAddress::from_ipv6(v6),
    }
}

fn ip_from_transport_addr(tla: &TransportLayerAddress) -> Option<IpAddr> {
    tla.as_ipv4()
        .map(IpAddr::V4)
        .or_else(|| tla.as_ipv6().map(IpAddr::V6))
}

fn describe_pdu(pdu: &S1apPdu) -> String {
    match pdu.procedure() {
        Some(proc_code) => format!("{:?}({proc_code:?})", pdu.choice()),
        None => format!("{:?}(procedure={})", pdu.choice(), pdu.procedure_code()),
    }
}
