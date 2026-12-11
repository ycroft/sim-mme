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
use std::time::Duration;

use mme_common::{
    CipheringAlgorithm, Ebi, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm, MmeUeS1apId, PlmnId, Tai,
    Teid,
};
use mme_gtpu::GTPU_PORT;
use mme_nas::{EmmMessage, EsmMessage, NasPdu as NasWirePdu, PlainNasMessage, SecurityHeaderType};
use mme_s1ap::{
    Cause, DownlinkNasTransport, ERabModificationConfirm, ERabModificationIndication,
    ERabSetupItemCtxtSuRes, ERabToBeModifiedItemBearerModInd, ERabToBeSwitchedDlItem, EnbId,
    EutranCgi, GlobalEnbId, GtpTeid, InitialContextSetupRequest, InitialContextSetupResponse,
    InitialUeMessage, NasPdu as S1apNasPdu, PagingDrx, PathSwitchRequest,
    PathSwitchRequestAcknowledge, PduChoice, ProcedureCode, RrcEstablishmentCause, S1SetupFailure,
    S1SetupRequest, S1SetupResponse, S1apPdu, SupportedTaItem, TransportLayerAddress,
    UeContextReleaseCommand, UeContextReleaseComplete, UeContextReleaseRequest, UeS1apIds,
    UplinkNasTransport,
};
use mme_transport::{SctpAssociation, SctpMessage};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::error::SimEnbError;
use crate::gtpu_peer::SimGtpuPeer;
use crate::ue::SimUe;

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
}

impl std::fmt::Debug for SimEnbClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimEnbClient")
            .field("config", &self.config)
            .field("local_sctp", &self.assoc.local_addr())
            .field("peer_sctp", &self.assoc.peer_addr())
            .field("menb_gtpu", &self.menb_gtpu)
            .field("sgnb_gtpu", &self.sgnb_gtpu)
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
        let mut tacs = Vec::with_capacity(self.config.supported_tacs.len().saturating_add(1));
        tacs.push(self.config.tac);
        for &t in &self.config.supported_tacs {
            if !tacs.contains(&t) {
                tacs.push(t);
            }
        }

        let supported_tas = tacs
            .into_iter()
            .map(|tac| SupportedTaItem {
                tac,
                broadcast_plmns: vec![self.config.plmn],
            })
            .collect();

        let req = S1SetupRequest {
            global_enb_id: self.config.global_enb_id(),
            enb_name: self.config.enb_name.clone(),
            supported_tas,
            default_paging_drx: self.config.default_paging_drx,
        };

        self.send_pdu(0, &req.to_pdu()).await?;
        let pdu = self.recv_next_pdu(self.config.timeout).await?;

        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::S1Setup)) => {
                let resp = S1SetupResponse::from_pdu(&pdu)?;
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
