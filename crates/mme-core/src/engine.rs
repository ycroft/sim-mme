//! Core MME Control-Plane Engine (`MmeEngine`):
//! - Per-eNB async SCTP connection actor loop (`serve_listener`).
//! - Complete LTE & 5G-NSA EN-DC Option 3x S1AP/NAS/GTP-U state machines.
//! - Native 4-layer `FaultEngine` interception (UL/DL raw & typed + crypto MAC corruption + SCTP ABORT).
//! - Native `PcapSessionManager` mirroring (S1AP on IF 0 + decrypted plain NAS on IF 1).
//! - Real-time `SignalingEvent` broadcast bus for WebSocket & automated testing.
//! - Active MME-initiated control actions (Paging, UE Context Release, MT Detach, eNB Reset).

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use dashmap::DashMap;
use mme_common::{
    CipheringAlgorithm, Ebi, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm, MmeConfig, MmeUeS1apId,
    PlmnId, Qci, STmsi, SecurityConfig, SubscriberRecord, Tai, Teid,
};
use mme_crypto::{derive_kenb, derive_knas_enc, derive_knas_int, derive_nh};
use mme_fault::{FaultContext, FaultEngine, FaultOutcome, HookPoint};
use mme_gtpu::{GtpuUserPlane, TunnelEntry, UserPlaneMode, GTPU_PORT};
use mme_nas::{
    emm_msg_type, esm_msg_type, ActivateDedicatedEpsBearerContextRequest,
    ActivateDefaultEpsBearerContextRequest, ApnAmbr, AttachAccept, AttachReject, AttachRequest,
    DeactivateEpsBearerContextRequest, DetachRequestMo, DetachRequestMt, DetachType, EmmCause,
    EmmMessage, EpsAttachResult, EpsAttachType, EpsMobileIdentity, EpsNetworkFeatureSupport,
    EpsQosBitrates, EpsQualityOfService, EpsUpdateResult, EpsUpdateTypeValue, EsmCause, EsmMessage,
    GprsTimer, IdentityRequest, IdentityType, NasPdu as NasWirePdu, NasSecurityAlgorithms,
    NasSecurityState, PdnAddress, PlainNasMessage, ProtocolConfigurationOptions,
    SecurityHeaderType, SecurityModeCommand, ServiceReject, TaiList, TrackingAreaUpdateAccept,
    TrackingAreaUpdateRequest, TrafficFlowTemplate, UeNetworkCapability, UeSecurityCapability,
};
use mme_pcap::{PcapGtpuMode, PcapSessionManager};
use mme_s1ap::{
    ies::{MAX_BIT_RATE, MAX_EXTENDED_BIT_RATE},
    Cause, CauseMisc, CauseNas, CauseProtocol, CauseRadioNetwork, CnDomain, DownlinkNasTransport,
    ERabDataForwardingItem, ERabItem, ERabLevelQosParameters, ERabModificationConfirm,
    ERabModificationIndication, ERabModifyItemBearerModConf, ERabModifyRequest, ERabModifyResponse,
    ERabReleaseCommand, ERabReleaseIndication, ERabReleaseResponse, ERabSetupRequest,
    ERabSetupResponse, ERabToBeModifiedItemBearerModReq, ERabToBeSetupItemBearerSuReq,
    ERabToBeSetupItemCtxtSuReq, ERabToBeSetupItemHoReq, ERabToBeSwitchedUlItem,
    EnbConfigurationUpdate, EnbConfigurationUpdateAcknowledge, EnbId, EnbStatusTransfer,
    ErrorIndication, EutranCgi, GbrQosInfo, GtpTeid, HandoverCancel, HandoverCancelAcknowledge,
    HandoverCommand, HandoverFailure, HandoverNotify, HandoverPreparationFailure, HandoverRequest,
    HandoverRequestAcknowledge, HandoverRequired, HandoverRestrictionList,
    InitialContextSetupFailure, InitialContextSetupRequest, InitialContextSetupResponse,
    InitialUeMessage, MmeConfigurationUpdate, MmeConfigurationUpdateAcknowledge,
    MmeConfigurationUpdateFailure, MmeStatusTransfer, NasNonDeliveryIndication,
    NasPdu as S1apNasPdu, NrUeSecurityCapabilities, OverloadAction, OverloadResponse,
    OverloadStart, OverloadStop, Paging, PagingDrx, PathSwitchRequest,
    PathSwitchRequestAcknowledge, PduChoice, ProcedureCode, ProtocolIeId, Reset, ResetAcknowledge,
    ResetType, S1SetupRequest, S1SetupResponse, S1apIe, S1apPdu, SecondaryRatDataUsageReport,
    SecurityContext, SecurityKey, ServedGummeiItem, TargetId, TransportLayerAddress,
    UeAggregateMaximumBitrate, UeCapabilityInfoIndication, UeContextModificationFailure,
    UeContextModificationRequest, UeContextModificationResponse, UeContextReleaseCommand,
    UeContextReleaseComplete, UeContextReleaseRequest, UeIdentityIndexValue, UePagingId,
    UeS1apIdPair, UeS1apIds, UeSecurityCapabilities, UplinkNasTransport,
};
use mme_transport::{SctpAssociation, SctpListener, SctpMessage};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, info, trace, warn};

use crate::context::{
    BearerContext, EmmState, EnbHandle, EnbState, EnbSummary, OutboundSctpCmd, PendingAuth,
    PendingHandover, UeContext, UeSummary,
};
use crate::error::CoreError;
use crate::events::{current_timestamp_ns, SignalingEvent};
use crate::hss::LocalHss;
use crate::ip_pool::IpPool;

const EVENT_BUS_CAPACITY: usize = 4096;
/// Maximum number of recent [`SignalingEvent`] entries retained in memory for REST history queries.
pub const RECENT_EVENTS_CAPACITY: usize = 512;
const OUTBOUND_CMD_CAPACITY: usize = 512;
const END_MARKER_BURST_COUNT: usize = 2;
const MAX_RESYNC_ATTEMPTS: u8 = 3;

/// Internal flow control returned after processing an SCTP message or outbound command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopAction {
    Continue,
    Break,
}

/// Metadata stashed when a UE attaches with an unknown GUTI and MME issues `IdentityRequest(IMSI)`.
#[derive(Debug, Clone)]
struct PendingIdentityAttach {
    enb_id: String,
    enb_ue_s1ap_id: EnbUeS1apId,
    stream_id: u16,
    tai: Tai,
    ecgi: EutranCgi,
    attach_req: AttachRequest,
}

/// Core MME Control-Plane Engine coordinating S1AP, NAS, Local HSS, UE IP Pool,
/// S1-U GTP-U tunnels, Fault Injection, PCAPNG capture, and signaling events.
pub struct MmeEngine {
    config: RwLock<MmeConfig>,
    hss: Arc<LocalHss>,
    ip_pool: Arc<IpPool>,
    gtpu: Arc<GtpuUserPlane>,
    faults: Arc<FaultEngine>,
    pcap: Arc<PcapSessionManager>,
    events_tx: broadcast::Sender<SignalingEvent>,
    recent_events: Mutex<VecDeque<SignalingEvent>>,
    event_seq: AtomicU64,
    next_assoc_id: AtomicU64,
    next_mme_ue_id: AtomicU32,
    next_m_tmsi: AtomicU32,
    enbs: DashMap<String, EnbHandle>,
    ues: DashMap<MmeUeS1apId, UeContext>,
    ue_by_imsi: DashMap<Imsi, MmeUeS1apId>,
    ue_by_stmsi: DashMap<STmsi, MmeUeS1apId>,
    ue_by_enb_pair: DashMap<(String, EnbUeS1apId), MmeUeS1apId>,
    pending_identities: DashMap<MmeUeS1apId, PendingIdentityAttach>,
}

impl std::fmt::Debug for MmeEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmeEngine")
            .field("enb_count", &self.enbs.len())
            .field("ue_count", &self.ues.len())
            .field("subscriber_count", &self.hss.len())
            .finish()
    }
}

impl MmeEngine {
    /// Creates a new `Arc`-wrapped [`MmeEngine`] from validated configuration, initial local HSS
    /// subscribers, and a bound [`GtpuUserPlane`].
    pub fn new(
        config: MmeConfig,
        subscribers: Vec<SubscriberRecord>,
        gtpu: Arc<GtpuUserPlane>,
    ) -> Result<Arc<Self>, CoreError> {
        config.validate()?;
        let cidr = config.ue_ipv4_cidr()?;
        let ip_pool = Arc::new(IpPool::new(cidr));
        let hss = Arc::new(LocalHss::from_records(subscribers)?);
        let faults = Arc::new(FaultEngine::new());
        let pcap = Arc::new(PcapSessionManager::new(
            &config.pcap.output_dir,
            PcapGtpuMode::from(config.pcap.gtpu_mode),
            100,
        ));
        let pcap_for_gtpu = Arc::clone(&pcap);
        gtpu.set_pcap_mirror(Some(Arc::new(move |src, dst, payload, is_control| {
            if let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) {
                pcap_for_gtpu.record_gtpu(
                    src_ip,
                    src.port(),
                    dst_ip,
                    dst.port(),
                    payload,
                    is_control,
                );
            }
        })));
        let (events_tx, _) = broadcast::channel(EVENT_BUS_CAPACITY);

        Ok(Arc::new(Self {
            config: RwLock::new(config),
            hss,
            ip_pool,
            gtpu,
            faults,
            pcap,
            events_tx,
            recent_events: Mutex::new(VecDeque::with_capacity(RECENT_EVENTS_CAPACITY)),
            event_seq: AtomicU64::new(1),
            next_assoc_id: AtomicU64::new(1),
            next_mme_ue_id: AtomicU32::new(1),
            next_m_tmsi: AtomicU32::new(0xC000_0001),
            enbs: DashMap::new(),
            ues: DashMap::new(),
            ue_by_imsi: DashMap::new(),
            ue_by_stmsi: DashMap::new(),
            ue_by_enb_pair: DashMap::new(),
            pending_identities: DashMap::new(),
        }))
    }

    /// Returns a cloned snapshot of the current [`MmeConfig`] (reflecting live security updates).
    pub fn config(&self) -> MmeConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns a reference to the thread-safe [`LocalHss`].
    pub fn hss(&self) -> &Arc<LocalHss> {
        &self.hss
    }

    /// Returns a reference to the S1-U [`GtpuUserPlane`].
    pub fn gtpu(&self) -> &Arc<GtpuUserPlane> {
        &self.gtpu
    }

    /// Returns a reference to the UE IPv4 [`IpPool`].
    pub fn ip_pool(&self) -> &Arc<IpPool> {
        &self.ip_pool
    }

    /// Returns a reference to the 4-layer programmable [`FaultEngine`].
    pub fn faults(&self) -> &Arc<FaultEngine> {
        &self.faults
    }

    /// Returns a reference to the native PCAPNG [`PcapSessionManager`].
    pub fn pcap(&self) -> &Arc<PcapSessionManager> {
        &self.pcap
    }

    /// Subscribes to the real-time [`SignalingEvent`] broadcast channel.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SignalingEvent> {
        self.events_tx.subscribe()
    }

    /// Returns buffered recent [`SignalingEvent`] entries with `seq > since_seq.unwrap_or(0)`
    /// in ascending `seq` order, capped to the most recent `limit.min(RECENT_EVENTS_CAPACITY)`.
    pub fn recent_events(&self, since_seq: Option<u64>, limit: usize) -> Vec<SignalingEvent> {
        let cap = limit.min(RECENT_EVENTS_CAPACITY);
        if cap == 0 {
            return Vec::new();
        }
        let min_seq = since_seq.unwrap_or(0);
        let buf = self.recent_events.lock().unwrap_or_else(|e| e.into_inner());
        let matching_count = buf.iter().filter(|ev| ev.seq > min_seq).count();
        let skip = matching_count.saturating_sub(cap);
        buf.iter()
            .filter(|ev| ev.seq > min_seq)
            .skip(skip)
            .cloned()
            .collect()
    }

    /// Lists summaries of all registered eNB associations sorted by `enb_id`.
    pub fn list_enbs(&self) -> Vec<EnbSummary> {
        let mut list: Vec<EnbSummary> = self
            .enbs
            .iter()
            .map(|entry| {
                let handle = entry.value();
                let ue_count = self
                    .ues
                    .iter()
                    .filter(|u| u.value().enb_id == handle.enb_id)
                    .count();
                handle.summary(ue_count)
            })
            .collect();
        list.sort_by(|a, b| a.enb_id.cmp(&b.enb_id));
        list
    }

    /// Lists summaries of all tracked UE contexts sorted by `mme_ue_s1ap_id`.
    pub fn list_ues(&self) -> Vec<UeSummary> {
        let mut list: Vec<UeSummary> = self.ues.iter().map(|e| e.value().summary()).collect();
        list.sort_by_key(|u| u.mme_ue_s1ap_id);
        list
    }

    /// Looks up a single UE summary by [`Imsi`].
    pub fn get_ue(&self, imsi: &Imsi) -> Option<UeSummary> {
        let mme_id = *self.ue_by_imsi.get(imsi)?;
        self.ues.get(&mme_id).map(|u| u.value().summary())
    }

    /// Updates the live NAS ciphering and integrity algorithm selection priority lists.
    pub fn update_security_order(
        &self,
        ciphering: Vec<CipheringAlgorithm>,
        integrity: Vec<IntegrityAlgorithm>,
    ) -> Result<(), CoreError> {
        if ciphering.is_empty() {
            return Err(CoreError::InvalidConfiguration {
                reason: "ciphering_order cannot be empty".to_string(),
            });
        }
        if integrity.is_empty() {
            return Err(CoreError::InvalidConfiguration {
                reason: "integrity_order cannot be empty".to_string(),
            });
        }
        let mut seen_eea = HashSet::new();
        for &alg in &ciphering {
            if !seen_eea.insert(alg) {
                return Err(CoreError::InvalidConfiguration {
                    reason: format!("duplicate ciphering algorithm {alg}"),
                });
            }
        }
        let mut seen_eia = HashSet::new();
        for &alg in &integrity {
            if !seen_eia.insert(alg) {
                return Err(CoreError::InvalidConfiguration {
                    reason: format!("duplicate integrity algorithm {alg}"),
                });
            }
        }

        let mut cfg = self.config.write().unwrap_or_else(|e| e.into_inner());
        cfg.security = SecurityConfig {
            ciphering_order: ciphering,
            integrity_order: integrity,
        };
        Ok(())
    }

    /// Accepts incoming SCTP eNB associations on `listener` and spawns a dedicated async handler
    /// task per eNB until `shutdown` signals `true`.
    pub async fn serve_listener(
        self: Arc<Self>,
        listener: Box<dyn SctpListener>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), CoreError> {
        let local = listener.local_addr();
        info!(local_addr = %local, "MmeEngine listening for S1-MME SCTP associations");

        loop {
            if *shutdown.borrow() {
                break;
            }

            let assoc = tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => {
                    match res {
                        Ok(assoc) => assoc,
                        Err(err) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            warn!(error = %err, "SCTP listener accept error");
                            return Err(CoreError::Transport(err));
                        }
                    }
                }
            };

            let engine = Arc::clone(&self);
            let conn_shutdown = shutdown.clone();
            tokio::spawn(async move {
                engine.run_enb_association(assoc, conn_shutdown).await;
            });
        }

        info!(local_addr = %local, "MmeEngine listener stopped cleanly");
        Ok(())
    }

    // ========================================================================
    // Active MME-Initiated Control-Plane Actions
    // ========================================================================

    /// Sends an S1AP `Paging` message to locate an idle (or registered) UE by [`Imsi`].
    pub async fn trigger_paging(&self, imsi: &Imsi) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let (enb_id, s_tmsi, last_tai) = self
            .ues
            .get(&mme_id)
            .map(|u| (u.enb_id.clone(), u.guti.s_tmsi(), u.last_tai))
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let cfg = self.config();
        let tai_list = if let Some(tai) = last_tai {
            vec![tai]
        } else {
            cfg.mme
                .supported_tacs
                .iter()
                .map(|&tac| Tai::new(cfg.mme.plmn, tac))
                .collect()
        };

        let imsi_num: u64 = imsi.as_str().parse().unwrap_or(0);
        let paging = Paging {
            ue_identity_index_value: UeIdentityIndexValue::from_imsi_number(imsi_num),
            ue_paging_id: UePagingId::STmsi(s_tmsi),
            paging_drx: Some(PagingDrx::V64),
            cn_domain: CnDomain::Ps,
            tai_list,
        };

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        tx.send(OutboundSctpCmd::SendPdu {
            stream_id: 0,
            pdu: paging.to_pdu(),
            imsi: Some(imsi.to_string()),
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("MME-initiated Paging for IMSI={imsi}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Sends an S1AP `UEContextReleaseCommand` to the UE's serving eNB.
    pub async fn trigger_ue_context_release(
        &self,
        imsi: &Imsi,
        cause: Cause,
    ) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let (enb_id, enb_ue_id, stream_id) = self
            .ues
            .get(&mme_id)
            .map(|u| (u.enb_id.clone(), u.enb_ue_s1ap_id, u.stream_id))
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let cmd_pdu = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: mme_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
            }),
            cause,
        }
        .to_pdu();

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        tx.send(OutboundSctpCmd::SendPdu {
            stream_id,
            pdu: cmd_pdu,
            imsi: Some(imsi.to_string()),
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("MME-initiated UEContextReleaseCommand for IMSI={imsi}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Initiates a Mobile-Terminated (network-originated) EPS Detach toward `imsi`.
    pub async fn trigger_mt_detach(
        &self,
        imsi: &Imsi,
        cause: Option<EmmCause>,
    ) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let detach_msg = EmmMessage::DetachRequestMt(DetachRequestMt {
            detach_type: DetachType {
                switch_off: false,
                type_of_detach: DetachType::MT_REATTACH_NOT_REQUIRED,
            },
            emm_cause: cause,
        });
        let plain_bytes = detach_msg.encode()?;

        let (enb_id, enb_ue_id, stream_id, wire_nas, pcap_comment) = {
            let mut ue = self
                .ues
                .get_mut(&mme_id)
                .ok_or_else(|| CoreError::UeNotFound {
                    identifier: imsi.to_string(),
                })?;

            let (wire, comment) = self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_bytes,
                ProcedureCode::DownlinkNasTransport.as_u8(),
                emm_msg_type::DETACH_REQUEST,
                "DetachRequestMt",
            )?;
            (
                ue.enb_id.clone(),
                ue.enb_ue_s1ap_id,
                ue.stream_id,
                wire,
                comment,
            )
        };

        let pdu = DownlinkNasTransport {
            mme_ue_s1ap_id: mme_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            nas_pdu: S1apNasPdu::new(wire_nas),
            handover_restriction_list: None,
        }
        .to_pdu();

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        tx.send(OutboundSctpCmd::SendPdu {
            stream_id,
            pdu,
            imsi: Some(imsi.to_string()),
            nas_msg_type: Some(emm_msg_type::DETACH_REQUEST),
            nas_msg_name: Some("DetachRequestMt".to_string()),
            plain_nas_for_pcap: Some((plain_bytes.to_vec(), pcap_comment)),
            summary: Some(format!("MME-initiated MT DetachRequest for IMSI={imsi}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Initiates a full S1-Interface `Reset` toward `enb_id` and cleans up its UE contexts/tunnels.
    pub async fn trigger_enb_reset(&self, enb_id: &str) -> Result<(), CoreError> {
        let tx = self.resolve_operational_enb_tx(enb_id)?;
        self.cleanup_ues_for_enb(enb_id);

        let reset_pdu = Reset {
            cause: Cause::Misc(CauseMisc::OmIntervention),
            reset_type: ResetType::S1Interface,
        }
        .to_pdu();

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id: 0,
            pdu: reset_pdu,
            imsi: None,
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("MME-initiated S1 Reset for eNB={enb_id}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed {
            target: enb_id.to_string(),
        })?;

        Ok(())
    }

    /// Initiates Dedicated EPS Bearer setup (`E-RABSetupRequest`, ProcedureCode 5) for `imsi`.
    ///
    /// Allocates the next free `Ebi` (`6..=15`) and local S1-U UL TEID, registers a GTP-U
    /// tunnel entry, builds an encrypted `ActivateDedicatedEpsBearerContextRequest`, and
    /// transmits `E-RABSetupRequest` toward the UE's serving eNB.
    pub async fn trigger_dedicated_bearer_setup(
        &self,
        imsi: &Imsi,
        qci: Qci,
        gbr_dl: Option<u64>,
        gbr_ul: Option<u64>,
        mbr_dl: Option<u64>,
        mbr_ul: Option<u64>,
    ) -> Result<Ebi, CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let cfg = self.config();

        // Prepare bearer, GTP-U tunnel, and protected ESM NAS under DashMap lock, then release guard.
        let (enb_id, enb_ue_id, stream_id, ebi, ul_teid, plain_nas, wire_nas, pcap_comment) = {
            let mut ue = self
                .ues
                .get_mut(&mme_id)
                .ok_or_else(|| CoreError::UeNotFound {
                    identifier: imsi.to_string(),
                })?;

            if ue.emm_state != EmmState::RegisteredConnected {
                return Err(CoreError::InvalidState {
                    context: "trigger_dedicated_bearer_setup".to_string(),
                    reason: format!("UE {imsi} is in {:?}, expected RegisteredConnected", ue.emm_state),
                });
            }

            let ue_ip = ue.ue_ip.ok_or_else(|| CoreError::InvalidState {
                context: "trigger_dedicated_bearer_setup".to_string(),
                reason: format!("UE {imsi} has no allocated UE IP address"),
            })?;

            let mut free_ebi = None;
            for candidate in 6..=15u8 {
                if !ue.bearers.iter().any(|b| b.ebi.value() == candidate) {
                    free_ebi = Ebi::new(candidate).ok();
                    break;
                }
            }
            let ebi = free_ebi.ok_or_else(|| CoreError::InvalidState {
                context: "trigger_dedicated_bearer_setup".to_string(),
                reason: format!("UE {imsi} has no free EPS bearer identities (6..=15 exhausted)"),
            })?;

            let default_dl_addr = ue
                .bearers
                .iter()
                .find(|b| b.ebi == Ebi::DEFAULT)
                .and_then(|b| b.dl_addr)
                .or_else(|| {
                    self.enbs
                        .get(&ue.enb_id)
                        .map(|h| SocketAddr::new(h.peer_addr.ip(), GTPU_PORT))
                })
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), GTPU_PORT));

            let ul_teid = self.gtpu.tunnels().allocate_teid();
            let tunnel_entry = TunnelEntry::new(
                ul_teid,
                default_dl_addr,
                Teid::ZERO,
                IpAddr::V4(ue_ip),
                imsi.clone(),
                ebi,
                qci,
                UserPlaneMode::BuiltinGenerator,
            );
            self.gtpu.tunnels().create_tunnel(tunnel_entry)?;

            // Minimal valid TFT: Create New TFT (opcode=1, num_filters=1), PF id=1 dir=bi(3), eval=1, len=2, proto=UDP(17)
            let tft = match TrafficFlowTemplate::new(vec![0x21, 0x31, 0x01, 0x02, 0x30, 0x11]) {
                Ok(t) => t,
                Err(err) => {
                    self.remove_tunnel_and_flows(ul_teid);
                    return Err(CoreError::Nas(err));
                }
            };
            let eps_qos = build_nas_eps_qos(qci, gbr_dl, gbr_ul, mbr_dl, mbr_ul);
            let act_ded = EsmMessage::ActivateDedicatedEpsBearerContextRequest(
                ActivateDedicatedEpsBearerContextRequest {
                    ebi: ebi.value(),
                    pti: 0,
                    linked_ebi: Ebi::DEFAULT.value(),
                    eps_qos,
                    tft,
                    transaction_identifier: None,
                    negotiated_qos: None,
                    negotiated_llc_sapi: None,
                    radio_priority: None,
                    packet_flow_id: None,
                    pco: None,
                    epco: None,
                },
            );
            let plain_nas = match act_ded.encode() {
                Ok(b) => b,
                Err(err) => {
                    self.remove_tunnel_and_flows(ul_teid);
                    return Err(CoreError::Nas(err));
                }
            };

            let (wire_nas, pcap_comment) = match self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_nas,
                ProcedureCode::ERabSetup.as_u8(),
                esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST,
                "ActivateDedicatedEpsBearerContextRequest",
            ) {
                Ok(v) => v,
                Err(err) => {
                    self.remove_tunnel_and_flows(ul_teid);
                    return Err(err);
                }
            };

            ue.bearers.push(BearerContext {
                ebi,
                qci,
                ul_teid,
                dl_addr: None,
                dl_teid: None,
                is_endc_sgnb: false,
                gbr_dl,
                gbr_ul,
                mbr_dl,
                mbr_ul,
            });

            (
                ue.enb_id.clone(),
                ue.enb_ue_s1ap_id,
                ue.stream_id,
                ebi,
                ul_teid,
                plain_nas,
                wire_nas,
                pcap_comment,
            )
        };

        let tx = match self.resolve_operational_enb_tx(&enb_id) {
            Ok(tx) => tx,
            Err(err) => {
                self.remove_single_bearer(mme_id, ebi.value());
                return Err(err);
            }
        };

        let gtpu_ip = self.resolve_gtpu_advertise_ip_for_enb(&enb_id, &cfg);
        let qos = build_erab_qos_from_params(qci, gbr_dl, gbr_ul, mbr_dl, mbr_ul);
        let req = ERabSetupRequest {
            mme_ue_s1ap_id: mme_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            ue_ambr: None,
            e_rabs_to_be_setup: vec![ERabToBeSetupItemBearerSuReq {
                e_rab_id: ebi.value(),
                qos,
                transport_layer_address: transport_addr_from_ip(gtpu_ip),
                gtp_teid: GtpTeid(ul_teid.value()),
                nas_pdu: S1apNasPdu::new(wire_nas),
            }],
        };

        if tx
            .send(OutboundSctpCmd::SendPdu {
                stream_id,
                pdu: req.to_pdu(),
                imsi: Some(imsi.to_string()),
                nas_msg_type: Some(esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST),
                nas_msg_name: Some("ActivateDedicatedEpsBearerContextRequest".to_string()),
                plain_nas_for_pcap: Some((plain_nas.to_vec(), pcap_comment)),
                summary: Some(format!(
                    "E-RABSetupRequest (EBI={}, QCI={}, ul_teid={ul_teid}) IMSI={imsi}",
                    ebi.value(),
                    qci.value()
                )),
            })
            .await
            .is_err()
        {
            self.remove_single_bearer(mme_id, ebi.value());
            return Err(CoreError::ChannelClosed { target: enb_id });
        }

        Ok(ebi)
    }

    /// Initiates EPS Bearer QoS modification (`E-RABModifyRequest`, ProcedureCode 6) for `imsi`/`ebi`.
    pub async fn trigger_bearer_modify(
        &self,
        imsi: &Imsi,
        ebi: Ebi,
        qci: Qci,
        gbr_dl: Option<u64>,
        gbr_ul: Option<u64>,
    ) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let (enb_id, enb_ue_id, stream_id, qos, plain_nas, wire_nas, pcap_comment) = {
            let mut ue = self
                .ues
                .get_mut(&mme_id)
                .ok_or_else(|| CoreError::UeNotFound {
                    identifier: imsi.to_string(),
                })?;

            let (mbr_dl, mbr_ul) = {
                let bearer = ue
                    .bearers
                    .iter_mut()
                    .find(|b| b.ebi == ebi)
                    .ok_or_else(|| CoreError::InvalidState {
                        context: "trigger_bearer_modify".to_string(),
                        reason: format!("bearer EBI {} not found on UE {imsi}", ebi.value()),
                    })?;
                bearer.qci = qci;
                bearer.gbr_dl = gbr_dl;
                bearer.gbr_ul = gbr_ul;
                if let Some(dl) = gbr_dl {
                    bearer.mbr_dl = Some(bearer.mbr_dl.map_or(dl, |m| m.max(dl)));
                }
                if let Some(ul) = gbr_ul {
                    bearer.mbr_ul = Some(bearer.mbr_ul.map_or(ul, |m| m.max(ul)));
                }
                (bearer.mbr_dl, bearer.mbr_ul)
            };

            let nas_qos = build_nas_eps_qos(qci, gbr_dl, gbr_ul, mbr_dl, mbr_ul);
            let nas_qos_bytes = nas_qos.to_bytes();
            // TS 24.301 §8.3.18 Modify EPS Bearer Context Request (0xc9) + New EPS QoS TLV (IEI 0x5b)
            let mut plain_nas = Vec::with_capacity(5 + nas_qos_bytes.len());
            plain_nas.push((ebi.value() << 4) | 0x02);
            plain_nas.push(0x00); // PTI = 0 (network-initiated)
            plain_nas.push(0xc9); // MODIFY EPS BEARER CONTEXT REQUEST
            plain_nas.push(0x5b); // IEI = New EPS QoS
            plain_nas.push(nas_qos_bytes.len() as u8);
            plain_nas.extend_from_slice(&nas_qos_bytes);

            let (wire_nas, pcap_comment) = self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_nas,
                ProcedureCode::ERabModify.as_u8(),
                0xc9,
                "ModifyEpsBearerContextRequest",
            )?;

            let qos = build_erab_qos_from_params(qci, gbr_dl, gbr_ul, mbr_dl, mbr_ul);
            (
                ue.enb_id.clone(),
                ue.enb_ue_s1ap_id,
                ue.stream_id,
                qos,
                plain_nas,
                wire_nas,
                pcap_comment,
            )
        };

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        let req = ERabModifyRequest {
            mme_ue_s1ap_id: mme_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            ue_ambr: None,
            e_rabs_to_be_modified: vec![ERabToBeModifiedItemBearerModReq {
                e_rab_id: ebi.value(),
                qos,
                nas_pdu: S1apNasPdu::new(wire_nas),
            }],
        };

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id,
            pdu: req.to_pdu(),
            imsi: Some(imsi.to_string()),
            nas_msg_type: Some(0xc9),
            nas_msg_name: Some("ModifyEpsBearerContextRequest".to_string()),
            plain_nas_for_pcap: Some((plain_nas, pcap_comment)),
            summary: Some(format!(
                "E-RABModifyRequest (EBI={}, QCI={}) IMSI={imsi}",
                ebi.value(),
                qci.value()
            )),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Initiates EPS Bearer release (`E-RABReleaseCommand`, ProcedureCode 7) with a protected
    /// `DeactivateEpsBearerContextRequest` NAS PDU.
    pub async fn trigger_bearer_release(
        &self,
        imsi: &Imsi,
        ebi: Ebi,
        cause: Cause,
    ) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let (enb_id, enb_ue_id, stream_id, plain_nas, wire_nas, pcap_comment) = {
            let mut ue = self
                .ues
                .get_mut(&mme_id)
                .ok_or_else(|| CoreError::UeNotFound {
                    identifier: imsi.to_string(),
                })?;

            if !ue.bearers.iter().any(|b| b.ebi == ebi) {
                return Err(CoreError::InvalidState {
                    context: "trigger_bearer_release".to_string(),
                    reason: format!("bearer EBI {} not found on UE {imsi}", ebi.value()),
                });
            }

            let deact = EsmMessage::DeactivateEpsBearerContextRequest(
                DeactivateEpsBearerContextRequest {
                    ebi: ebi.value(),
                    pti: 0,
                    esm_cause: EsmCause::REGULAR_DEACTIVATION,
                    pco: None,
                    back_off_timer: None,
                    epco: None,
                },
            );
            let plain_nas = deact.encode()?;
            let (wire_nas, pcap_comment) = self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_nas,
                ProcedureCode::ERabRelease.as_u8(),
                esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST,
                "DeactivateEpsBearerContextRequest",
            )?;

            (
                ue.enb_id.clone(),
                ue.enb_ue_s1ap_id,
                ue.stream_id,
                plain_nas,
                wire_nas,
                pcap_comment,
            )
        };

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        let cmd = ERabReleaseCommand {
            mme_ue_s1ap_id: mme_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            ue_ambr: None,
            e_rabs_to_be_released: vec![ERabItem {
                e_rab_id: ebi.value(),
                cause,
            }],
            nas_pdu: Some(S1apNasPdu::new(wire_nas)),
        };

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id,
            pdu: cmd.to_pdu(),
            imsi: Some(imsi.to_string()),
            nas_msg_type: Some(esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST),
            nas_msg_name: Some("DeactivateEpsBearerContextRequest".to_string()),
            plain_nas_for_pcap: Some((plain_nas.to_vec(), pcap_comment)),
            summary: Some(format!(
                "E-RABReleaseCommand (EBI={}, cause={:?}) IMSI={imsi}",
                ebi.value(),
                cause
            )),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Initiates `UEContextModificationRequest` (ProcedureCode 21) to update UE-AMBR and/or `K_eNB`.
    pub async fn trigger_ue_context_modification(
        &self,
        imsi: &Imsi,
        ue_ambr: Option<UeAggregateMaximumBitrate>,
        security_key: Option<[u8; 32]>,
    ) -> Result<(), CoreError> {
        let mme_id = self
            .ue_by_imsi
            .get(imsi)
            .map(|r| *r.value())
            .ok_or_else(|| CoreError::UeNotFound {
                identifier: imsi.to_string(),
            })?;

        let (enb_id, enb_ue_id, stream_id) = {
            let mut ue = self
                .ues
                .get_mut(&mme_id)
                .ok_or_else(|| CoreError::UeNotFound {
                    identifier: imsi.to_string(),
                })?;
            if let Some(key) = security_key {
                ue.kenb = Some(key);
            }
            (ue.enb_id.clone(), ue.enb_ue_s1ap_id, ue.stream_id)
        };

        let tx = self.resolve_operational_enb_tx(&enb_id)?;
        let req = UeContextModificationRequest {
            mme_ue_s1ap_id: mme_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            security_key: security_key.map(SecurityKey),
            subscriber_profile_id_for_rfp: None,
            ue_ambr,
            ue_security_capabilities: None,
            nr_ue_security_capabilities: None,
        };

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id,
            pdu: req.to_pdu(),
            imsi: Some(imsi.to_string()),
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("UEContextModificationRequest for IMSI={imsi}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed { target: enb_id })?;

        Ok(())
    }

    /// Initiates `MMEConfigurationUpdate` (ProcedureCode 30) toward `enb_id` with current MME settings.
    pub async fn trigger_mme_configuration_update(&self, enb_id: &str) -> Result<(), CoreError> {
        let tx = self.resolve_operational_enb_tx(enb_id)?;
        let cfg = self.config();
        let update = MmeConfigurationUpdate {
            mme_name: Some(cfg.mme.name.clone()),
            served_gummeis: Some(vec![ServedGummeiItem {
                served_plmns: vec![cfg.mme.plmn],
                served_group_ids: vec![cfg.mme.mmegi],
                served_mmecs: vec![cfg.mme.mmec],
            }]),
            relative_mme_capacity: Some(cfg.mme.relative_capacity),
        };

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id: 0,
            pdu: update.to_pdu(),
            imsi: None,
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("MMEConfigurationUpdate to eNB={enb_id}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed {
            target: enb_id.to_string(),
        })?;

        Ok(())
    }

    /// Initiates `OverloadStart` (ProcedureCode 34) toward `enb_id`.
    pub async fn trigger_overload_start(
        &self,
        enb_id: &str,
        action: OverloadAction,
    ) -> Result<(), CoreError> {
        let tx = self.resolve_operational_enb_tx(enb_id)?;
        let pdu = OverloadStart {
            overload_response: OverloadResponse::OverloadAction(action),
        }
        .to_pdu();

        tx.send(OutboundSctpCmd::SendPdu {
            stream_id: 0,
            pdu,
            imsi: None,
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("OverloadStart ({action:?}) to eNB={enb_id}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed {
            target: enb_id.to_string(),
        })?;

        Ok(())
    }

    /// Initiates `OverloadStop` (ProcedureCode 35) toward `enb_id`.
    pub async fn trigger_overload_stop(&self, enb_id: &str) -> Result<(), CoreError> {
        let tx = self.resolve_operational_enb_tx(enb_id)?;
        tx.send(OutboundSctpCmd::SendPdu {
            stream_id: 0,
            pdu: OverloadStop.to_pdu(),
            imsi: None,
            nas_msg_type: None,
            nas_msg_name: None,
            plain_nas_for_pcap: None,
            summary: Some(format!("OverloadStop to eNB={enb_id}")),
        })
        .await
        .map_err(|_| CoreError::ChannelClosed {
            target: enb_id.to_string(),
        })?;

        Ok(())
    }

    /// Cleanly closes (`abort = false` -> SCTP `SHUTDOWN`) or forcefully aborts
    /// (`abort = true` -> SCTP `ABORT`) the SCTP association for `enb_id`.
    pub async fn disconnect_enb(&self, enb_id: &str, abort: bool) -> Result<(), CoreError> {
        let tx = {
            let handle = self.enbs.get(enb_id).ok_or_else(|| CoreError::EnbNotFound {
                enb_id: enb_id.to_string(),
            })?;
            if handle.state == EnbState::Disconnected {
                return Err(CoreError::EnbDisconnected {
                    enb_id: enb_id.to_string(),
                });
            }
            handle.outbound_tx.clone()
        };

        let cmd = if abort {
            OutboundSctpCmd::Abort(None)
        } else {
            OutboundSctpCmd::Shutdown
        };
        tx.send(cmd).await.map_err(|_| CoreError::ChannelClosed {
            target: enb_id.to_string(),
        })?;

        Ok(())
    }

    // ========================================================================
    // Per-eNB Association Task Loop
    // ========================================================================

    async fn run_enb_association(
        self: Arc<Self>,
        assoc: Box<dyn SctpAssociation>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let peer_addr = assoc.peer_addr();
        let local_addr = assoc.local_addr();
        let outbound_streams = assoc.outbound_streams().max(1);
        let my_assoc_id = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<OutboundSctpCmd>(OUTBOUND_CMD_CAPACITY);

        let mut current_enb_id = format!("peer-{peer_addr}");
        if let Some(old) = self.enbs.insert(
            current_enb_id.clone(),
            EnbHandle {
                assoc_id: my_assoc_id,
                enb_id: current_enb_id.clone(),
                global_enb_id: None,
                enb_name: None,
                peer_addr,
                local_addr,
                state: EnbState::Connected,
                supported_tacs: Vec::new(),
                supported_plmns: Vec::new(),
                outbound_streams,
                outbound_tx: outbound_tx.clone(),
            },
        ) {
            if old.assoc_id != my_assoc_id {
                let _ = old.outbound_tx.try_send(OutboundSctpCmd::Abort(None));
            }
        }

        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "enb".to_string(),
            direction: "INTERNAL".to_string(),
            layer: "SCTP".to_string(),
            enb_id: Some(current_enb_id.clone()),
            imsi: None,
            mme_ue_s1ap_id: None,
            enb_ue_s1ap_id: None,
            s1ap_procedure: None,
            nas_msg: None,
            summary: format!("SCTP association connected from {peer_addr}"),
            fault_applied: None,
            raw_hex: None,
        });

        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        let _ = assoc.shutdown().await;
                        break;
                    }
                }
                maybe_cmd = outbound_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    match cmd {
                        OutboundSctpCmd::Shutdown => {
                            let _ = assoc.shutdown().await;
                            break;
                        }
                        OutboundSctpCmd::Abort(cause) => {
                            let _ = assoc.abort(cause).await;
                            break;
                        }
                        OutboundSctpCmd::SendPdu {
                            stream_id,
                            pdu,
                            imsi,
                            nas_msg_type,
                            nas_msg_name,
                            plain_nas_for_pcap,
                            summary,
                        } => {
                            let action = self
                                .send_dl_s1ap(
                                    assoc.as_ref(),
                                    &current_enb_id,
                                    stream_id,
                                    pdu,
                                    imsi,
                                    nas_msg_type,
                                    nas_msg_name,
                                    plain_nas_for_pcap,
                                    summary,
                                )
                                .await;
                            if action == LoopAction::Break {
                                break;
                            }
                        }
                    }
                }
                recv_res = assoc.recv() => {
                    match recv_res {
                        Ok(sctp_msg) => {
                            let action = self
                                .handle_ul_sctp_message(
                                    assoc.as_ref(),
                                    my_assoc_id,
                                    &mut current_enb_id,
                                    &outbound_tx,
                                    sctp_msg,
                                )
                                .await;
                            if action == LoopAction::Break {
                                break;
                            }
                        }
                        Err(err) => {
                            debug!(
                                enb_id = %current_enb_id,
                                assoc_id = my_assoc_id,
                                peer = %peer_addr,
                                error = %err,
                                "SCTP association receive ended"
                            );
                            break;
                        }
                    }
                }
            }
        }

        let owns_enb = {
            if let Some(mut handle) = self.enbs.get_mut(&current_enb_id) {
                if handle.assoc_id == my_assoc_id {
                    handle.state = EnbState::Disconnected;
                    true
                } else {
                    debug!(
                        enb_id = %current_enb_id,
                        my_assoc_id,
                        owner_assoc_id = handle.assoc_id,
                        "newer association owns enb_id -> skipping disconnect cleanup"
                    );
                    false
                }
            } else {
                false
            }
        };

        if owns_enb {
            self.cleanup_ues_for_enb(&current_enb_id);
            self.emit_event(SignalingEvent {
                seq: 0,
                timestamp_ns: 0,
                topic: "enb".to_string(),
                direction: "INTERNAL".to_string(),
                layer: "SCTP".to_string(),
                enb_id: Some(current_enb_id),
                imsi: None,
                mme_ue_s1ap_id: None,
                enb_ue_s1ap_id: None,
                s1ap_procedure: None,
                nas_msg: None,
                summary: format!("SCTP association disconnected from {peer_addr}"),
                fault_applied: None,
                raw_hex: None,
            });
        }
    }

    // ========================================================================
    // Uplink S1AP Pipeline (PCAP + Hook 1 UlRawS1ap + Decode + Hook 2 UlTypedS1ap)
    // ========================================================================

    async fn handle_ul_sctp_message(
        &self,
        assoc: &dyn SctpAssociation,
        my_assoc_id: u64,
        current_enb_id: &mut String,
        outbound_tx: &mpsc::Sender<OutboundSctpCmd>,
        sctp_msg: SctpMessage,
    ) -> LoopAction {
        let peer_addr = assoc.peer_addr();
        let local_addr = assoc.local_addr();
        let stream_id = sctp_msg.stream_id;

        // Record inbound raw S1AP frame to PCAPNG IF 0
        self.pcap.record_s1ap(
            to_ipv4_for_pcap(peer_addr.ip()),
            peer_addr.port(),
            to_ipv4_for_pcap(local_addr.ip()),
            local_addr.port(),
            stream_id,
            &sctp_msg.payload,
            Some(format!("UL S1AP eNB={current_enb_id}")),
        );

        // Transport-layer fault check (e.g. ForceSctpAbort)
        let raw_ctx = FaultContext::new().with_enb_id(current_enb_id.as_str());
        if let Ok(tr_res) = self.faults.evaluate_raw_bytes(
            HookPoint::Transport,
            &raw_ctx,
            sctp_msg.payload.clone(),
        ) {
            tr_res.sleep_if_delayed().await;
            match tr_res.outcome {
                FaultOutcome::AbortSctp {
                    cause,
                    applied_rules,
                } => {
                    let _ = assoc.abort(cause).await;
                    self.emit_fault_event(
                        "UL",
                        "SCTP",
                        current_enb_id,
                        None,
                        None,
                        None,
                        "Transport fault aborted SCTP association",
                        applied_rules,
                    );
                    return LoopAction::Break;
                }
                FaultOutcome::Drop { applied_rules } => {
                    self.emit_fault_event(
                        "UL",
                        "SCTP",
                        current_enb_id,
                        None,
                        None,
                        None,
                        "Transport fault dropped UL frame",
                        applied_rules,
                    );
                    return LoopAction::Continue;
                }
                FaultOutcome::Pass(_) => {}
            }
        }

        // Hook 1: UlRawS1ap
        let raw_bytes = match self
            .faults
            .evaluate_raw_bytes(HookPoint::UlRawS1ap, &raw_ctx, sctp_msg.payload)
        {
            Ok(res) => {
                res.sleep_if_delayed().await;
                match res.outcome {
                    FaultOutcome::Pass(b) => b,
                    FaultOutcome::Drop { applied_rules } => {
                        self.emit_fault_event(
                            "UL",
                            "S1AP",
                            current_enb_id,
                            None,
                            None,
                            None,
                            "UlRawS1ap fault dropped message",
                            applied_rules,
                        );
                        return LoopAction::Continue;
                    }
                    FaultOutcome::AbortSctp {
                        cause,
                        applied_rules,
                    } => {
                        let _ = assoc.abort(cause).await;
                        self.emit_fault_event(
                            "UL",
                            "SCTP",
                            current_enb_id,
                            None,
                            None,
                            None,
                            "UlRawS1ap fault aborted SCTP association",
                            applied_rules,
                        );
                        return LoopAction::Break;
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "UlRawS1ap fault evaluation error");
                return LoopAction::Continue;
            }
        };

        // Decode S1AP PDU (panic-free)
        let decoded_pdu = match S1apPdu::decode(&raw_bytes) {
            Ok(pdu) => pdu,
            Err(err) => {
                warn!(enb_id = %current_enb_id, error = %err, "failed to decode UL S1AP PDU");
                let err_ind = ErrorIndication {
                    mme_ue_s1ap_id: None,
                    enb_ue_s1ap_id: None,
                    cause: Some(Cause::Protocol(CauseProtocol::TransferSyntaxError)),
                    criticality_diagnostics: None,
                }
                .to_pdu();
                return self
                    .send_dl_s1ap(
                        assoc,
                        current_enb_id,
                        0,
                        err_ind,
                        None,
                        None,
                        None,
                        None,
                        Some(format!("ErrorIndication: S1AP decode failure ({err})")),
                    )
                    .await;
            }
        };

        // Enrich FaultContext with UE / IMSI / NAS msg type if available
        let (ue_mme_id, ue_enb_id, imsi_hint) = self.extract_pdu_ue_hints(current_enb_id, &decoded_pdu);
        let nas_type_hint = peek_nas_msg_type_from_s1ap(&decoded_pdu);

        let mut typed_ctx = FaultContext::from_s1ap_pdu(&decoded_pdu).with_enb_id(current_enb_id.as_str());
        if let Some(imsi) = &imsi_hint {
            typed_ctx = typed_ctx.with_imsi(imsi.as_str());
        }
        if let Some(nt) = nas_type_hint {
            typed_ctx = typed_ctx.with_nas_msg_type(nt);
        }

        // Hook 2: UlTypedS1ap
        let (pdu, ul_faults) = match self.faults.evaluate_typed_s1ap(
            HookPoint::UlTypedS1ap,
            &typed_ctx,
            decoded_pdu,
        ) {
            Ok(res) => {
                res.sleep_if_delayed().await;
                let applied = res.applied_rules;
                match res.outcome {
                    FaultOutcome::Pass(p) => (p, applied),
                    FaultOutcome::Drop { applied_rules } => {
                        self.emit_fault_event(
                            "UL",
                            "S1AP",
                            current_enb_id,
                            imsi_hint,
                            ue_mme_id,
                            ue_enb_id,
                            "UlTypedS1ap fault dropped PDU",
                            applied_rules,
                        );
                        return LoopAction::Continue;
                    }
                    FaultOutcome::AbortSctp {
                        cause,
                        applied_rules,
                    } => {
                        let _ = assoc.abort(cause).await;
                        self.emit_fault_event(
                            "UL",
                            "SCTP",
                            current_enb_id,
                            imsi_hint,
                            ue_mme_id,
                            ue_enb_id,
                            "UlTypedS1ap fault aborted SCTP association",
                            applied_rules,
                        );
                        return LoopAction::Break;
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "UlTypedS1ap fault evaluation error");
                return LoopAction::Continue;
            }
        };

        let proc_name = s1ap_pdu_name(&pdu);
        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "s1ap".to_string(),
            direction: "UL".to_string(),
            layer: "S1AP".to_string(),
            enb_id: Some(current_enb_id.clone()),
            imsi: imsi_hint,
            mme_ue_s1ap_id: ue_mme_id,
            enb_ue_s1ap_id: ue_enb_id,
            s1ap_procedure: Some(proc_name.to_string()),
            nas_msg: nas_type_hint.map(nas_msg_type_name).map(str::to_string),
            summary: format!("RX {proc_name} on stream {stream_id}"),
            fault_applied: (!ul_faults.is_empty()).then_some(ul_faults),
            raw_hex: Some(hex::encode(&raw_bytes)),
        });

        self.dispatch_s1ap_pdu(
            assoc,
            my_assoc_id,
            current_enb_id,
            outbound_tx,
            stream_id,
            pdu,
        )
        .await
    }

    // ========================================================================
    // Downlink S1AP Pipeline (Hook 3 DlTypedS1ap + Encode + Hook 4 DlRawS1ap + PCAP)
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    async fn send_dl_s1ap(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
        imsi: Option<String>,
        nas_msg_type: Option<u8>,
        nas_msg_name: Option<String>,
        plain_nas_for_pcap: Option<(Vec<u8>, String)>,
        summary: Option<String>,
    ) -> LoopAction {
        let mut ctx = FaultContext::from_s1ap_pdu(&pdu).with_enb_id(enb_id);
        if let Some(imsi_str) = &imsi {
            ctx = ctx.with_imsi(imsi_str.as_str());
        }
        if let Some(nt) = nas_msg_type {
            ctx = ctx.with_nas_msg_type(nt);
        }

        let (mme_ue_id, enb_ue_id) = extract_s1ap_ue_ids(&pdu);
        let mut all_applied_faults: Vec<String> = Vec::new();

        // Hook 3: DlTypedS1ap
        let mutated_pdu = match self
            .faults
            .evaluate_typed_s1ap(HookPoint::DlTypedS1ap, &ctx, pdu)
        {
            Ok(res) => {
                res.sleep_if_delayed().await;
                all_applied_faults.extend(res.applied_rules);
                match res.outcome {
                    FaultOutcome::Pass(p) => p,
                    FaultOutcome::Drop { applied_rules } => {
                        self.emit_fault_event(
                            "DL",
                            "S1AP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "DlTypedS1ap fault dropped PDU",
                            applied_rules,
                        );
                        return LoopAction::Continue;
                    }
                    FaultOutcome::AbortSctp {
                        cause,
                        applied_rules,
                    } => {
                        let _ = assoc.abort(cause).await;
                        self.emit_fault_event(
                            "DL",
                            "SCTP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "DlTypedS1ap fault aborted SCTP association",
                            applied_rules,
                        );
                        return LoopAction::Break;
                    }
                }
            }
            Err(err) => {
                warn!(enb_id, error = %err, "DlTypedS1ap fault evaluation error");
                return LoopAction::Continue;
            }
        };

        let proc_name = s1ap_pdu_name(&mutated_pdu);
        let encoded = match mutated_pdu.encode() {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(enb_id, proc_name, error = %err, "failed to encode DL S1AP PDU");
                return LoopAction::Continue;
            }
        };

        // Hook 4: DlRawS1ap
        let raw_after_h4 = match self
            .faults
            .evaluate_raw_bytes(HookPoint::DlRawS1ap, &ctx, encoded)
        {
            Ok(res) => {
                res.sleep_if_delayed().await;
                all_applied_faults.extend(res.applied_rules);
                match res.outcome {
                    FaultOutcome::Pass(b) => b,
                    FaultOutcome::Drop { applied_rules } => {
                        self.emit_fault_event(
                            "DL",
                            "S1AP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "DlRawS1ap fault dropped PDU",
                            applied_rules,
                        );
                        return LoopAction::Continue;
                    }
                    FaultOutcome::AbortSctp {
                        cause,
                        applied_rules,
                    } => {
                        let _ = assoc.abort(cause).await;
                        self.emit_fault_event(
                            "DL",
                            "SCTP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "DlRawS1ap fault aborted SCTP association",
                            applied_rules,
                        );
                        return LoopAction::Break;
                    }
                }
            }
            Err(err) => {
                warn!(enb_id, error = %err, "DlRawS1ap fault evaluation error");
                return LoopAction::Continue;
            }
        };

        // Transport hook on DL
        let final_wire = match self
            .faults
            .evaluate_raw_bytes(HookPoint::Transport, &ctx, raw_after_h4)
        {
            Ok(res) => {
                res.sleep_if_delayed().await;
                all_applied_faults.extend(res.applied_rules);
                match res.outcome {
                    FaultOutcome::Pass(b) => b,
                    FaultOutcome::Drop { applied_rules } => {
                        self.emit_fault_event(
                            "DL",
                            "SCTP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "Transport fault dropped DL frame",
                            applied_rules,
                        );
                        return LoopAction::Continue;
                    }
                    FaultOutcome::AbortSctp {
                        cause,
                        applied_rules,
                    } => {
                        let _ = assoc.abort(cause).await;
                        self.emit_fault_event(
                            "DL",
                            "SCTP",
                            enb_id,
                            imsi,
                            mme_ue_id,
                            enb_ue_id,
                            "Transport fault aborted SCTP association",
                            applied_rules,
                        );
                        return LoopAction::Break;
                    }
                }
            }
            Err(err) => {
                warn!(enb_id, error = %err, "Transport fault evaluation error");
                return LoopAction::Continue;
            }
        };

        let clamped_stream = stream_id % assoc.outbound_streams().max(1);
        if let Err(err) = assoc
            .send(SctpMessage::s1ap(clamped_stream, final_wire.clone()))
            .await
        {
            warn!(enb_id, proc_name, error = %err, "failed to transmit DL S1AP over SCTP");
            return LoopAction::Break;
        }

        // Mirror DL S1AP + optional companion plaintext NAS to PCAPNG
        let local_addr = assoc.local_addr();
        let peer_addr = assoc.peer_addr();
        let pcap_comment = summary
            .clone()
            .unwrap_or_else(|| format!("DL {proc_name} eNB={enb_id}"));
        self.pcap.record_s1ap(
            to_ipv4_for_pcap(local_addr.ip()),
            local_addr.port(),
            to_ipv4_for_pcap(peer_addr.ip()),
            peer_addr.port(),
            clamped_stream,
            &final_wire,
            Some(pcap_comment.clone()),
        );
        if let Some((plain_nas, nas_comment)) = plain_nas_for_pcap {
            self.pcap.record_plain_nas(&plain_nas, nas_comment);
        }

        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "s1ap".to_string(),
            direction: "DL".to_string(),
            layer: "S1AP".to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi,
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: enb_ue_id,
            s1ap_procedure: Some(proc_name.to_string()),
            nas_msg: nas_msg_name,
            summary: pcap_comment,
            fault_applied: (!all_applied_faults.is_empty()).then_some(all_applied_faults),
            raw_hex: Some(hex::encode(&final_wire)),
        });

        LoopAction::Continue
    }

    // ========================================================================
    // S1AP Elementary Procedure Dispatcher
    // ========================================================================

    async fn dispatch_s1ap_pdu(
        &self,
        assoc: &dyn SctpAssociation,
        my_assoc_id: u64,
        current_enb_id: &mut String,
        outbound_tx: &mpsc::Sender<OutboundSctpCmd>,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        match (pdu.choice(), pdu.procedure()) {
            (PduChoice::InitiatingMessage, Some(ProcedureCode::S1Setup)) => {
                self.handle_s1_setup_request(assoc, my_assoc_id, current_enb_id, outbound_tx, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::InitialUeMessage)) => {
                self.handle_initial_ue_message(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::UplinkNasTransport)) => {
                self.handle_uplink_nas_transport(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::InitialContextSetup)) => {
                self.handle_initial_context_setup_response(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::InitialContextSetup)) => {
                self.handle_initial_context_setup_failure(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabModificationIndication)) => {
                self.handle_erab_modification_indication(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextReleaseRequest)) => {
                self.handle_ue_context_release_request(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::UeContextRelease)) => {
                self.handle_ue_context_release_complete(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::UeCapabilityInfoIndication)) => {
                self.handle_ue_capability_info_indication(pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::PathSwitchRequest)) => {
                self.handle_path_switch_request(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::Reset)) => {
                self.handle_reset_request(assoc, current_enb_id, pdu).await
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::Reset)) => {
                debug!(enb_id = %current_enb_id, "received S1AP ResetAcknowledge");
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ErrorIndication)) => {
                if let Ok(ind) = ErrorIndication::from_pdu(&pdu) {
                    warn!(enb_id = %current_enb_id, ?ind, "received S1AP ErrorIndication from eNB");
                }
                LoopAction::Continue
            }
            // Dedicated Bearer Management (Procs 5, 6, 7, 8)
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabSetup)) => {
                self.handle_erab_setup_response(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabModify)) => {
                self.handle_erab_modify_response(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabRelease)) => {
                self.handle_erab_release_response(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabReleaseIndication)) => {
                self.handle_erab_release_indication(current_enb_id, pdu);
                LoopAction::Continue
            }
            // Dual-eNB S1 Handover Suite (Procs 0, 1, 2, 4, 24, 25)
            (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverPreparation)) => {
                self.handle_handover_required(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::HandoverResourceAllocation)) => {
                self.handle_handover_request_acknowledge(current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::HandoverResourceAllocation)) => {
                self.handle_handover_failure(current_enb_id, pdu).await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::EnbStatusTransfer)) => {
                self.handle_enb_status_transfer(current_enb_id, pdu).await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverNotification)) => {
                self.handle_handover_notify(current_enb_id, stream_id, pdu)
                    .await
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverCancel)) => {
                self.handle_handover_cancel(assoc, current_enb_id, stream_id, pdu)
                    .await
            }
            // Context Mod, Config Update, NAS Non-Delivery, Secondary RAT Usage (Procs 16, 21, 29, 30, 62)
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::UeContextModification)) => {
                self.handle_ue_context_modification_response(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::UeContextModification)) => {
                self.handle_ue_context_modification_failure(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::EnbConfigurationUpdate)) => {
                self.handle_enb_configuration_update(assoc, current_enb_id, pdu)
                    .await
            }
            (PduChoice::SuccessfulOutcome, Some(ProcedureCode::MmeConfigurationUpdate)) => {
                self.handle_mme_configuration_update_acknowledge(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::MmeConfigurationUpdate)) => {
                self.handle_mme_configuration_update_failure(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::NasNonDeliveryIndication)) => {
                self.handle_nas_non_delivery_indication(current_enb_id, pdu);
                LoopAction::Continue
            }
            (PduChoice::InitiatingMessage, Some(ProcedureCode::SecondaryRatDataUsageReport)) => {
                self.handle_secondary_rat_data_usage_report(current_enb_id, pdu);
                LoopAction::Continue
            }
            _ => {
                debug!(
                    enb_id = %current_enb_id,
                    choice = ?pdu.choice(),
                    proc_code = pdu.procedure_code(),
                    "unhandled S1AP procedure"
                );
                LoopAction::Continue
            }
        }
    }

    // ========================================================================
    // Procedure 1: S1 Setup
    // ========================================================================

    async fn handle_s1_setup_request(
        &self,
        assoc: &dyn SctpAssociation,
        my_assoc_id: u64,
        current_enb_id: &mut String,
        outbound_tx: &mpsc::Sender<OutboundSctpCmd>,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match S1SetupRequest::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id = %current_enb_id, error = %err, "malformed S1SetupRequest");
                return LoopAction::Continue;
            }
        };

        let formatted_id = format_enb_id(req.global_enb_id.enb_id);
        let supported_tacs: Vec<u16> = req.supported_tas.iter().map(|ta| ta.tac).collect();
        let mut supported_plmns: Vec<PlmnId> = Vec::new();
        for ta in &req.supported_tas {
            for &plmn in &ta.broadcast_plmns {
                if !supported_plmns.contains(&plmn) {
                    supported_plmns.push(plmn);
                }
            }
        }

        if *current_enb_id != formatted_id {
            self.enbs
                .remove_if(current_enb_id.as_str(), |_, h| h.assoc_id == my_assoc_id);
            *current_enb_id = formatted_id.clone();
        }

        let new_handle = EnbHandle {
            assoc_id: my_assoc_id,
            enb_id: formatted_id.clone(),
            global_enb_id: Some(req.global_enb_id),
            enb_name: req.enb_name.clone(),
            peer_addr: assoc.peer_addr(),
            local_addr: assoc.local_addr(),
            state: EnbState::Operational,
            supported_tacs,
            supported_plmns,
            outbound_streams: assoc.outbound_streams().max(1),
            outbound_tx: outbound_tx.clone(),
        };

        // Atomically install the fresh handle first so any superseded association exiting
        // concurrently observes `handle.assoc_id != old.assoc_id` and never clobbers us.
        if let Some(old) = self.enbs.insert(formatted_id.clone(), new_handle) {
            if old.assoc_id != my_assoc_id {
                info!(
                    enb_id = %formatted_id,
                    old_assoc_id = old.assoc_id,
                    new_assoc_id = my_assoc_id,
                    old_peer = %old.peer_addr,
                    new_peer = %assoc.peer_addr(),
                    "S1SetupRequest supersedes existing eNB association -> aborting old & cleaning stale UEs"
                );
                let _ = old.outbound_tx.try_send(OutboundSctpCmd::Abort(None));
                self.cleanup_ues_for_enb(&formatted_id);
            }
        }

        let cfg = self.config();
        let resp = S1SetupResponse {
            mme_name: Some(cfg.mme.name.clone()),
            served_gummeis: vec![ServedGummeiItem {
                served_plmns: vec![cfg.mme.plmn],
                served_group_ids: vec![cfg.mme.mmegi],
                served_mmecs: vec![cfg.mme.mmec],
            }],
            relative_mme_capacity: cfg.mme.relative_capacity,
        };

        info!(
            enb_id = %formatted_id,
            enb_name = ?req.enb_name,
            "S1Setup complete -> eNB Operational"
        );

        self.send_dl_s1ap(
            assoc,
            &formatted_id,
            0,
            resp.to_pdu(),
            None,
            None,
            None,
            None,
            Some(format!("S1SetupResponse to eNB={formatted_id}")),
        )
        .await
    }

    // ========================================================================
    // Procedure 2: InitialUEMessage (Attach, Service Request, TAU, MO Detach)
    // ========================================================================

    async fn handle_initial_ue_message(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let msg = match InitialUeMessage::from_pdu(&pdu) {
            Ok(m) => m,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed InitialUEMessage");
                return LoopAction::Continue;
            }
        };

        let enb_ue_id = match EnbUeS1apId::new(msg.enb_ue_s1ap_id) {
            Ok(id) => id,
            Err(err) => {
                warn!(enb_id, error = %err, "invalid eNB-UE-S1AP-ID in InitialUEMessage");
                return LoopAction::Continue;
            }
        };

        let nas_wire = match NasWirePdu::decode(msg.nas_pdu.as_bytes()) {
            Ok(n) => n,
            Err(err) => {
                warn!(enb_id, error = %err, "failed to decode NAS-PDU in InitialUEMessage");
                return LoopAction::Continue;
            }
        };

        match nas_wire {
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachRequest(attach_req))) => {
                self.handle_attach_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    msg.tai,
                    msg.eutran_cgi,
                    attach_req,
                    msg.nas_pdu.as_bytes(),
                )
                .await
            }
            NasWirePdu::ServiceRequest(_) => {
                self.handle_service_request(assoc, enb_id, enb_ue_id, stream_id, &msg)
                    .await
            }
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::TrackingAreaUpdateRequest(
                tau_req,
            ))) => {
                self.handle_tau_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    &msg,
                    tau_req,
                    msg.nas_pdu.as_bytes(),
                )
                .await
            }
            NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::DetachRequestMo(detach_req))) => {
                self.handle_initial_detach_mo(assoc, enb_id, enb_ue_id, stream_id, &msg, detach_req)
                    .await
            }
            NasWirePdu::Protected(_) => {
                // Protected InitialUEMessage (e.g., encrypted TAU, AttachRequest with old GUTI, or Detach)
                self.handle_protected_initial_ue_message(assoc, enb_id, enb_ue_id, stream_id, &msg)
                    .await
            }
            other => {
                debug!(enb_id, ?other, "unhandled NAS message inside InitialUEMessage");
                LoopAction::Continue
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_attach_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        tai: Tai,
        ecgi: EutranCgi,
        attach_req: AttachRequest,
        raw_plain_nas: &[u8],
    ) -> LoopAction {
        // Resolve IMSI either directly from AttachRequest or via known GUTI lookup
        let resolved_imsi = match &attach_req.mobile_identity {
            EpsMobileIdentity::Imsi(imsi) => Some(imsi.clone()),
            EpsMobileIdentity::Guti(guti) => self
                .ue_by_stmsi
                .get(&guti.s_tmsi())
                .and_then(|mme_id| self.ues.get(mme_id.value()).map(|u| u.imsi.clone())),
            _ => None,
        };

        let Some(imsi) = resolved_imsi else {
            // Unknown GUTI: initiate Identity Request (IMSI)
            let temp_mme_id = self.allocate_mme_ue_id();
            self.pending_identities.insert(
                temp_mme_id,
                PendingIdentityAttach {
                    enb_id: enb_id.to_string(),
                    enb_ue_s1ap_id: enb_ue_id,
                    stream_id,
                    tai,
                    ecgi,
                    attach_req,
                },
            );
            let id_req = EmmMessage::IdentityRequest(IdentityRequest {
                identity_type: IdentityType::Imsi,
            });
            let Ok(nas_bytes) = id_req.encode() else {
                return LoopAction::Continue;
            };
            let dl = DownlinkNasTransport {
                mme_ue_s1ap_id: temp_mme_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                handover_restriction_list: None,
            };
            return self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    dl.to_pdu(),
                    None,
                    Some(emm_msg_type::IDENTITY_REQUEST),
                    Some("IdentityRequest".to_string()),
                    Some((nas_bytes.to_vec(), "DL / PLAIN / IdentityRequest(IMSI)".to_string())),
                    Some("DownlinkNASTransport(IdentityRequest)".to_string()),
                )
                .await;
        };

        self.pcap.record_plain_nas(
            raw_plain_nas,
            format!("IMSI={imsi} / UL / PLAIN / AttachRequest"),
        );

        self.start_attach_authentication(
            assoc,
            enb_id,
            enb_ue_id,
            stream_id,
            tai,
            ecgi,
            imsi,
            attach_req,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_attach_authentication(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        tai: Tai,
        ecgi: EutranCgi,
        imsi: Imsi,
        attach_req: AttachRequest,
        existing_mme_id: Option<MmeUeS1apId>,
    ) -> LoopAction {
        let cfg = self.config();
        let mme_ue_id = existing_mme_id.unwrap_or_else(|| self.allocate_mme_ue_id());

        // Verify subscriber exists in Local HSS
        if self.hss.get(&imsi).is_none() {
            warn!(enb_id, %imsi, "unknown subscriber in LocalHss -> AttachReject(#2)");
            let rej = EmmMessage::AttachReject(AttachReject {
                emm_cause: EmmCause::IMSI_UNKNOWN_IN_HSS,
                esm_message_container: None,
                t3346: None,
                t3402: None,
            });
            if let Ok(nas_bytes) = rej.encode() {
                let dl = DownlinkNasTransport {
                    mme_ue_s1ap_id: mme_ue_id.value(),
                    enb_ue_s1ap_id: enb_ue_id.value(),
                    nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                    handover_restriction_list: None,
                };
                let act = self
                    .send_dl_s1ap(
                        assoc,
                        enb_id,
                        stream_id,
                        dl.to_pdu(),
                        Some(imsi.to_string()),
                        Some(emm_msg_type::ATTACH_REJECT),
                        Some("AttachReject".to_string()),
                        Some((nas_bytes.to_vec(), format!("IMSI={imsi} / DL / PLAIN / AttachReject"))),
                        Some(format!("AttachReject(IMSI_UNKNOWN_IN_HSS) for IMSI={imsi}")),
                    )
                    .await;
                if act == LoopAction::Break {
                    return LoopAction::Break;
                }
            }
            let rel = UeContextReleaseCommand {
                ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                    mme_ue_s1ap_id: mme_ue_id.value(),
                    enb_ue_s1ap_id: enb_ue_id.value(),
                }),
                cause: Cause::Nas(CauseNas::NormalRelease),
            };
            return self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    rel.to_pdu(),
                    Some(imsi.to_string()),
                    None,
                    None,
                    None,
                    Some(format!("UEContextReleaseCommand after AttachReject IMSI={imsi}")),
                )
                .await;
        }

        // Clean up any stale UE context for this IMSI (re-attach)
        if let Some((_, old_mme_id)) = self.ue_by_imsi.remove(&imsi) {
            self.release_ue_resources(old_mme_id);
        }

        // Extract inner ESM PDN Connectivity Request PTI & APN
        let (pdn_pti, requested_apn) = match attach_req.decode_esm() {
            Ok(EsmMessage::PdnConnectivityRequest(pdn_req)) => (pdn_req.pti, pdn_req.apn),
            _ => (1, None),
        };

        let sn_id = cfg.mme.plmn.to_tbcd_bytes();
        let mut av = match self.hss.generate_auth_vector(&imsi, sn_id, None) {
            Ok(av) => av,
            Err(err) => {
                warn!(enb_id, %imsi, error = %err, "failed to generate EPS AuthVector");
                return LoopAction::Continue;
            }
        };

        // Check crypto fault flags (`auth_bad_mac` flips last byte of AUTN MAC-A)
        let auth_fault_ctx = FaultContext::new()
            .with_enb_id(enb_id)
            .with_imsi(imsi.as_str())
            .with_s1ap_procedure_code(ProcedureCode::DownlinkNasTransport.as_u8())
            .with_s1ap_pdu_choice("initiating")
            .with_nas_msg_type(emm_msg_type::AUTHENTICATION_REQUEST);
        let crypto_flags = self.faults.check_crypto_flags(&auth_fault_ctx);
        if crypto_flags.auth_bad_mac {
            av.autn[15] ^= 0xFF;
            debug!(enb_id, %imsi, rules = ?crypto_flags.applied_rules, "corrupted AUTN MAC-A via AuthBadMac fault");
        }

        let guti = self.allocate_guti(&cfg);
        let dcnr_capable = attach_req.ue_network_capability.dcnr();
        let ue_ctx = UeContext {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: enb_ue_id,
            enb_id: enb_id.to_string(),
            stream_id,
            imsi: imsi.clone(),
            guti,
            emm_state: EmmState::AuthPending,
            ue_ip: None,
            kasme: None,
            kenb: None,
            nh: None,
            ncc: 0,
            nas_sec: None,
            dcnr_capable,
            nr_sec_caps: attach_req.ue_additional_security_capability,
            ue_sec_caps: Some(attach_req.ue_network_capability),
            ue_radio_capability: None,
            last_tai: Some(tai),
            last_ecgi: Some(ecgi),
            bearers: Vec::new(),
            pending_auth: Some(PendingAuth {
                rand: av.rand,
                xres: av.xres,
                kasme: av.kasme,
                pdn_pti,
                apn: requested_apn,
                ksi: 0,
                attach_type: attach_req.attach_type,
                resync_attempts: 0,
            }),
            pending_handover: None,
            secondary_rat_usage_ul: 0,
            secondary_rat_usage_dl: 0,
            detach_pending_release: false,
        };

        self.ue_by_imsi.insert(imsi.clone(), mme_ue_id);
        self.ue_by_stmsi.insert(guti.s_tmsi(), mme_ue_id);
        self.ue_by_enb_pair
            .insert((enb_id.to_string(), enb_ue_id), mme_ue_id);
        self.ues.insert(mme_ue_id, ue_ctx);

        let auth_req = EmmMessage::AuthenticationRequest {
            ksi: 0,
            rand: av.rand,
            autn: av.autn,
        };
        let Ok(nas_bytes) = auth_req.encode() else {
            return LoopAction::Continue;
        };

        let dl = DownlinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
            handover_restriction_list: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            dl.to_pdu(),
            Some(imsi.to_string()),
            Some(emm_msg_type::AUTHENTICATION_REQUEST),
            Some("AuthenticationRequest".to_string()),
            Some((
                nas_bytes.to_vec(),
                format!("IMSI={imsi} / DL / PLAIN / AuthenticationRequest"),
            )),
            Some(format!("DownlinkNASTransport(AuthenticationRequest) IMSI={imsi}")),
        )
        .await
    }

    async fn handle_service_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        msg: &InitialUeMessage,
    ) -> LoopAction {
        let mme_ue_id = msg
            .s_tmsi
            .and_then(|stmsi| self.ue_by_stmsi.get(&stmsi).map(|r| *r.value()))
            .or_else(|| {
                self.ue_by_enb_pair
                    .get(&(enb_id.to_string(), enb_ue_id))
                    .map(|r| *r.value())
            });

        let Some(mme_ue_id) = mme_ue_id else {
            return self
                .reject_service_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED,
                    None,
                )
                .await;
        };

        // Verify Short MAC and derive fresh K_eNB synchronously under DashMap guard, then drop guard
        struct ServiceRequestSetup {
            imsi: Imsi,
            kenb: [u8; 32],
            bearers: Vec<BearerContext>,
            ue_sec_caps: Option<UeNetworkCapability>,
            nr_sec_caps: Option<mme_nas::UeAdditionalSecurityCapability>,
            dcnr_capable: bool,
            ue_radio_cap: Option<Bytes>,
        }

        let setup_result: Result<ServiceRequestSetup, (Option<Imsi>, EmmCause)> = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            let imsi = ue.imsi.clone();
            let Some(kasme) = ue.kasme else {
                drop(ue);
                return self
                    .reject_service_request(
                        assoc,
                        enb_id,
                        enb_ue_id,
                        stream_id,
                        EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED,
                        Some(imsi),
                    )
                    .await;
            };

            let unprot_res = match ue.nas_sec.as_mut() {
                Some(sec) => sec.unprotect_ul(msg.nas_pdu.as_bytes()),
                None => Err(mme_nas::NasError::SecurityContextMismatch {
                    reason: "no active NAS security context".to_string(),
                }),
            };

            match unprot_res {
                Ok(unprot) => {
                    let kenb = derive_kenb(&kasme, unprot.count);
                    let old_enb_key = (ue.enb_id.clone(), ue.enb_ue_s1ap_id);
                    if old_enb_key != (enb_id.to_string(), enb_ue_id) {
                        self.ue_by_enb_pair.remove(&old_enb_key);
                    }
                    ue.enb_id = enb_id.to_string();
                    ue.enb_ue_s1ap_id = enb_ue_id;
                    ue.stream_id = stream_id;
                    ue.last_tai = Some(msg.tai);
                    ue.last_ecgi = Some(msg.eutran_cgi);
                    ue.kenb = Some(kenb);
                    ue.nh = None;
                    ue.ncc = 0;
                    ue.emm_state = EmmState::RegisteredConnected;
                    self.ue_by_enb_pair
                        .insert((enb_id.to_string(), enb_ue_id), mme_ue_id);

                    self.pcap.record_plain_nas(
                        msg.nas_pdu.as_bytes(),
                        format!(
                            "IMSI={imsi} / UL / ServiceRequest / NAS_COUNT={}",
                            unprot.count
                        ),
                    );

                    self.emit_event(SignalingEvent {
                        seq: 0,
                        timestamp_ns: 0,
                        topic: "nas".to_string(),
                        direction: "UL".to_string(),
                        layer: "NAS".to_string(),
                        enb_id: Some(enb_id.to_string()),
                        imsi: Some(imsi.as_str().to_string()),
                        mme_ue_s1ap_id: Some(mme_ue_id.0),
                        enb_ue_s1ap_id: Some(enb_ue_id.value()),
                        s1ap_procedure: Some("InitialUEMessage".to_string()),
                        nas_msg: Some("ServiceRequest".to_string()),
                        summary: format!(
                            "UL ServiceRequest verified (NAS_COUNT={})",
                            unprot.count
                        ),
                        fault_applied: None,
                        raw_hex: Some(hex::encode(msg.nas_pdu.as_bytes())),
                    });

                    Ok(ServiceRequestSetup {
                        imsi,
                        kenb,
                        bearers: ue.bearers.clone(),
                        ue_sec_caps: ue.ue_sec_caps.clone(),
                        nr_sec_caps: ue.nr_sec_caps,
                        dcnr_capable: ue.dcnr_capable,
                        ue_radio_cap: ue.ue_radio_capability.clone(),
                    })
                }
                Err(err) => {
                    warn!(enb_id, %imsi, error = %err, "Service Request Short MAC verification failed");
                    Err((Some(imsi), EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED))
                }
            }
        };

        let ServiceRequestSetup {
            imsi,
            kenb,
            bearers,
            ue_sec_caps,
            nr_sec_caps,
            dcnr_capable,
            ue_radio_cap,
        } = match setup_result {
            Ok(v) => v,
            Err((imsi_opt, cause)) => {
                return self
                    .reject_service_request(assoc, enb_id, enb_ue_id, stream_id, cause, imsi_opt)
                    .await;
            }
        };

        let cfg = self.config();
        let sub = self.hss.get(&imsi);
        let allow_endc = sub.as_ref().is_none_or(|s| s.allow_endc);
        let ue_ambr = build_ue_ambr(
            sub.as_ref().map_or(1_000_000_000, |s| s.ue_ambr_dl),
            sub.as_ref().map_or(500_000_000, |s| s.ue_ambr_ul),
        );
        let gtpu_ip = self.resolve_gtpu_advertise_ip(assoc, &cfg);

        let e_rabs_to_be_setup: Vec<ERabToBeSetupItemCtxtSuReq> = bearers
            .iter()
            .map(|b| ERabToBeSetupItemCtxtSuReq {
                e_rab_id: b.ebi.value(),
                qos: build_erab_qos(b),
                transport_layer_address: transport_addr_from_ip(gtpu_ip),
                gtp_teid: GtpTeid(b.ul_teid.value()),
                nas_pdu: None,
            })
            .collect();

        if e_rabs_to_be_setup.is_empty() {
            return self
                .reject_service_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    EmmCause::NO_EPS_BEARER_CONTEXT_ACTIVATED,
                    Some(imsi),
                )
                .await;
        }

        let icsr = InitialContextSetupRequest {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            ue_ambr,
            e_rabs_to_be_setup,
            ue_security_capabilities: s1ap_sec_caps_from_nas(ue_sec_caps.as_ref()),
            security_key: SecurityKey(kenb),
            handover_restriction_list: (!allow_endc).then(|| {
                let mut hrl = HandoverRestrictionList::new(cfg.mme.plmn);
                hrl.nr_restriction_in_eps_as_secondary_rat = true;
                hrl
            }),
            ue_radio_capability: ue_radio_cap,
            subscriber_profile_id_for_rfp: None,
            nr_ue_security_capabilities: (allow_endc && dcnr_capable)
                .then(|| nr_sec_caps.map(s1ap_nr_sec_caps_from_nas))
                .flatten(),
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            icsr.to_pdu(),
            Some(imsi.to_string()),
            None,
            None,
            None,
            Some(format!("InitialContextSetupRequest (ServiceRequest) IMSI={imsi}")),
        )
        .await
    }

    async fn reject_service_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        cause: EmmCause,
        imsi: Option<Imsi>,
    ) -> LoopAction {
        let temp_mme_id = self.allocate_mme_ue_id();
        let rej = EmmMessage::ServiceReject(ServiceReject {
            emm_cause: cause,
            t3442: None,
            t3346: None,
        });
        let imsi_str = imsi.as_ref().map(ToString::to_string);
        if let Ok(nas_bytes) = rej.encode() {
            let dl = DownlinkNasTransport {
                mme_ue_s1ap_id: temp_mme_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                handover_restriction_list: None,
            };
            let act = self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    dl.to_pdu(),
                    imsi_str.clone(),
                    Some(emm_msg_type::SERVICE_REJECT),
                    Some("ServiceReject".to_string()),
                    Some((nas_bytes.to_vec(), format!("DL / PLAIN / ServiceReject({cause})"))),
                    Some(format!("ServiceReject({cause})")),
                )
                .await;
            if act == LoopAction::Break {
                return LoopAction::Break;
            }
        }
        let rel = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: temp_mme_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
            }),
            cause: Cause::Nas(CauseNas::NormalRelease),
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            rel.to_pdu(),
            imsi_str,
            None,
            None,
            None,
            Some("UEContextReleaseCommand after ServiceReject".to_string()),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tau_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        msg: &InitialUeMessage,
        tau_req: TrackingAreaUpdateRequest,
        raw_plain_nas: &[u8],
    ) -> LoopAction {
        let lookup_stmsi = msg.s_tmsi.or(match &tau_req.old_guti {
            EpsMobileIdentity::Guti(g) => Some(g.s_tmsi()),
            _ => None,
        });
        let mme_ue_id = lookup_stmsi
            .and_then(|s| self.ue_by_stmsi.get(&s).map(|r| *r.value()))
            .or_else(|| match &tau_req.old_guti {
                EpsMobileIdentity::Imsi(imsi) => self.ue_by_imsi.get(imsi).map(|r| *r.value()),
                _ => None,
            })
            .or_else(|| {
                self.ue_by_enb_pair
                    .get(&(enb_id.to_string(), enb_ue_id))
                    .map(|r| *r.value())
            });

        let Some(mme_ue_id) = mme_ue_id else {
            let temp_mme_id = self.allocate_mme_ue_id();
            let rej = EmmMessage::TrackingAreaUpdateReject(mme_nas::TrackingAreaUpdateReject {
                emm_cause: EmmCause::UE_IDENTITY_CANNOT_BE_DERIVED,
                t3346: None,
            });
            if let Ok(nas_bytes) = rej.encode() {
                let dl = DownlinkNasTransport {
                    mme_ue_s1ap_id: temp_mme_id.value(),
                    enb_ue_s1ap_id: enb_ue_id.value(),
                    nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                    handover_restriction_list: None,
                };
                return self
                    .send_dl_s1ap(
                        assoc,
                        enb_id,
                        stream_id,
                        dl.to_pdu(),
                        None,
                        Some(emm_msg_type::TRACKING_AREA_UPDATE_REJECT),
                        Some("TrackingAreaUpdateReject".to_string()),
                        Some((nas_bytes.to_vec(), "DL / PLAIN / TrackingAreaUpdateReject".to_string())),
                        Some("TrackingAreaUpdateReject(UE_IDENTITY_CANNOT_BE_DERIVED)".to_string()),
                    )
                    .await;
            }
            return LoopAction::Continue;
        };

        let cfg = self.config();
        let (imsi, plain_accept_bytes, protected_accept, pcap_comment, active_setup) = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            let imsi = ue.imsi.clone();
            self.pcap.record_plain_nas(
                raw_plain_nas,
                format!("IMSI={imsi} / UL / TrackingAreaUpdateRequest"),
            );

            let old_key = (ue.enb_id.clone(), ue.enb_ue_s1ap_id);
            if old_key != (enb_id.to_string(), enb_ue_id) {
                self.ue_by_enb_pair.remove(&old_key);
            }
            ue.enb_id = enb_id.to_string();
            ue.enb_ue_s1ap_id = enb_ue_id;
            ue.stream_id = stream_id;
            ue.last_tai = Some(msg.tai);
            ue.last_ecgi = Some(msg.eutran_cgi);
            if let Some(cap) = tau_req.ue_network_capability {
                ue.dcnr_capable = cap.dcnr();
                ue.ue_sec_caps = Some(cap);
            }
            if let Some(nr_cap) = tau_req.ue_additional_security_capability {
                ue.nr_sec_caps = Some(nr_cap);
            }
            self.ue_by_enb_pair
                .insert((enb_id.to_string(), enb_ue_id), mme_ue_id);

            let allow_endc = self.hss.get(&imsi).is_none_or(|s| s.allow_endc);
            let mut bearer_mask = 0u16;
            for b in &ue.bearers {
                bearer_mask |= 1u16 << b.ebi.value();
            }

            let eps_update_result = match tau_req.eps_update_type.update_type {
                EpsUpdateTypeValue::CombinedTaLaUpdating
                | EpsUpdateTypeValue::CombinedTaLaUpdatingWithImsiAttach => {
                    EpsUpdateResult::CombinedTaLaUpdated
                }
                _ => EpsUpdateResult::TaUpdated,
            };

            let tau_accept = EmmMessage::TrackingAreaUpdateAccept(TrackingAreaUpdateAccept {
                eps_update_result,
                t3412: Some(GprsTimer::from_minutes(12)),
                guti: Some(EpsMobileIdentity::Guti(ue.guti)),
                tai_list: Some(TaiList::from_tacs(
                    cfg.mme.plmn,
                    cfg.mme.supported_tacs.clone(),
                )),
                eps_bearer_context_status: Some(bearer_mask),
                location_area_id: None,
                ms_identity: None,
                emm_cause: None,
                t3402: None,
                t3423: None,
                equivalent_plmns: None,
                emergency_number_list: None,
                eps_network_feature_support: Some(EpsNetworkFeatureSupport::rel15(!allow_endc)),
                additional_update_result: None,
                t3412_extended: None,
            });
            let Ok(plain_bytes) = tau_accept.encode() else {
                return LoopAction::Continue;
            };

            let proc_code = if tau_req.eps_update_type.active_flag && !ue.bearers.is_empty() {
                ProcedureCode::InitialContextSetup.as_u8()
            } else {
                ProcedureCode::DownlinkNasTransport.as_u8()
            };

            let Ok((wire, comment)) = self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_bytes,
                proc_code,
                emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT,
                "TrackingAreaUpdateAccept",
            ) else {
                return LoopAction::Continue;
            };

            let active = if tau_req.eps_update_type.active_flag && !ue.bearers.is_empty() {
                let ul_cnt = ue.nas_sec.as_ref().map_or(0, |s| s.ul_count.saturating_sub(1));
                let kenb = ue.kasme.map(|k| derive_kenb(&k, ul_cnt));
                if let Some(k) = kenb {
                    ue.kenb = Some(k);
                    ue.nh = None;
                    ue.ncc = 0;
                    ue.emm_state = EmmState::RegisteredConnected;
                }
                kenb.map(|k| {
                    (
                        k,
                        ue.bearers.clone(),
                        ue.ue_sec_caps.clone(),
                        ue.nr_sec_caps,
                        ue.dcnr_capable,
                        ue.ue_radio_capability.clone(),
                        allow_endc,
                    )
                })
            } else {
                None
            };

            (imsi, plain_bytes, wire, comment, active)
        };

        if let Some((kenb, bearers, ue_sec_caps, nr_sec_caps, dcnr_capable, ue_radio_cap, allow_endc)) =
            active_setup
        {
            let sub = self.hss.get(&imsi);
            let ue_ambr = build_ue_ambr(
                sub.as_ref().map_or(1_000_000_000, |s| s.ue_ambr_dl),
                sub.as_ref().map_or(500_000_000, |s| s.ue_ambr_ul),
            );
            let gtpu_ip = self.resolve_gtpu_advertise_ip(assoc, &cfg);
            let e_rabs_to_be_setup: Vec<ERabToBeSetupItemCtxtSuReq> = bearers
                .iter()
                .enumerate()
                .map(|(idx, b)| ERabToBeSetupItemCtxtSuReq {
                    e_rab_id: b.ebi.value(),
                    qos: build_erab_qos(b),
                    transport_layer_address: transport_addr_from_ip(gtpu_ip),
                    gtp_teid: GtpTeid(b.ul_teid.value()),
                    nas_pdu: (idx == 0).then(|| protected_accept.clone()),
                })
                .collect();

            let icsr = InitialContextSetupRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                ue_ambr,
                e_rabs_to_be_setup,
                ue_security_capabilities: s1ap_sec_caps_from_nas(ue_sec_caps.as_ref()),
                security_key: SecurityKey(kenb),
                handover_restriction_list: (!allow_endc).then(|| {
                    let mut hrl = HandoverRestrictionList::new(cfg.mme.plmn);
                    hrl.nr_restriction_in_eps_as_secondary_rat = true;
                    hrl
                }),
                ue_radio_capability: ue_radio_cap,
                subscriber_profile_id_for_rfp: None,
                nr_ue_security_capabilities: (allow_endc && dcnr_capable)
                    .then(|| nr_sec_caps.map(s1ap_nr_sec_caps_from_nas))
                    .flatten(),
            };

            return self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    icsr.to_pdu(),
                    Some(imsi.to_string()),
                    Some(emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT),
                    Some("TrackingAreaUpdateAccept".to_string()),
                    Some((plain_accept_bytes.to_vec(), pcap_comment)),
                    Some(format!("InitialContextSetupRequest(TAU Accept) IMSI={imsi}")),
                )
                .await;
        }

        let dl = DownlinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            nas_pdu: S1apNasPdu::new(protected_accept),
            handover_restriction_list: None,
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            dl.to_pdu(),
            Some(imsi.to_string()),
            Some(emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT),
            Some("TrackingAreaUpdateAccept".to_string()),
            Some((plain_accept_bytes.to_vec(), pcap_comment)),
            Some(format!("DownlinkNASTransport(TrackingAreaUpdateAccept) IMSI={imsi}")),
        )
        .await
    }

    async fn handle_protected_initial_ue_message(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        msg: &InitialUeMessage,
    ) -> LoopAction {
        let Some(stmsi) = msg.s_tmsi else {
            debug!(enb_id, "protected InitialUEMessage without S-TMSI");
            return LoopAction::Continue;
        };
        let Some(mme_ue_id) = self.ue_by_stmsi.get(&stmsi).map(|r| *r.value()) else {
            debug!(enb_id, %stmsi, "protected InitialUEMessage for unknown S-TMSI");
            return LoopAction::Continue;
        };

        let unprot = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            match ue.nas_sec.as_mut() {
                Some(sec) => match sec.unprotect_ul(msg.nas_pdu.as_bytes()) {
                    Ok(u) => u,
                    Err(err) => {
                        warn!(enb_id, imsi = %ue.imsi, error = %err, "failed to unprotect InitialUEMessage NAS");
                        return LoopAction::Continue;
                    }
                },
                None => return LoopAction::Continue,
            }
        };

        let plain_bytes = unprot.pdu.encode().unwrap_or_default();
        match unprot.pdu {
            PlainNasMessage::Emm(EmmMessage::TrackingAreaUpdateRequest(tau_req)) => {
                self.handle_tau_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    msg,
                    tau_req,
                    &plain_bytes,
                )
                .await
            }
            PlainNasMessage::Emm(EmmMessage::AttachRequest(attach_req)) => {
                self.handle_attach_request(
                    assoc,
                    enb_id,
                    enb_ue_id,
                    stream_id,
                    msg.tai,
                    msg.eutran_cgi,
                    attach_req,
                    &plain_bytes,
                )
                .await
            }
            PlainNasMessage::Emm(EmmMessage::DetachRequestMo(detach_req)) => {
                self.handle_detach_mo(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, detach_req)
                    .await
            }
            other => {
                debug!(enb_id, ?other, "unhandled protected InitialUEMessage inner NAS");
                LoopAction::Continue
            }
        }
    }

    async fn handle_initial_detach_mo(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        msg: &InitialUeMessage,
        detach_req: DetachRequestMo,
    ) -> LoopAction {
        let mme_ue_id = msg
            .s_tmsi
            .and_then(|s| self.ue_by_stmsi.get(&s).map(|r| *r.value()))
            .or_else(|| match &detach_req.mobile_identity {
                EpsMobileIdentity::Imsi(imsi) => self.ue_by_imsi.get(imsi).map(|r| *r.value()),
                EpsMobileIdentity::Guti(g) => self.ue_by_stmsi.get(&g.s_tmsi()).map(|r| *r.value()),
                _ => None,
            });
        let Some(mme_ue_id) = mme_ue_id else {
            return LoopAction::Continue;
        };
        self.handle_detach_mo(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, detach_req)
            .await
    }

    // ========================================================================
    // Procedure 3: UplinkNASTransport (AKA, SMC, AttachComplete, Detach, Identity)
    // ========================================================================

    async fn handle_uplink_nas_transport(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let msg = match UplinkNasTransport::from_pdu(&pdu) {
            Ok(m) => m,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed UplinkNASTransport");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(msg.mme_ue_s1ap_id);
        let enb_ue_id = match EnbUeS1apId::new(msg.enb_ue_s1ap_id) {
            Ok(id) => id,
            Err(_) => return LoopAction::Continue,
        };

        // Check if this is an IdentityResponse for a pending GUTI attach
        if let Some((_, pending_id)) = self.pending_identities.remove(&mme_ue_id) {
            if let Ok(NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::IdentityResponse(
                id_resp,
            )))) = NasWirePdu::decode(msg.nas_pdu.as_bytes())
            {
                if let EpsMobileIdentity::Imsi(imsi) = id_resp.mobile_identity {
                    self.pcap.record_plain_nas(
                        msg.nas_pdu.as_bytes(),
                        format!("IMSI={imsi} / UL / PLAIN / IdentityResponse"),
                    );
                    return self
                        .start_attach_authentication(
                            assoc,
                            &pending_id.enb_id,
                            pending_id.enb_ue_s1ap_id,
                            pending_id.stream_id,
                            pending_id.tai,
                            pending_id.ecgi,
                            imsi,
                            pending_id.attach_req,
                            Some(mme_ue_id),
                        )
                        .await;
                }
            }
            return LoopAction::Continue;
        }

        // Decode / unprotect UL NAS under DashMap lock, then drop lock before async calls
        let decoded_ul: Result<(Imsi, PlainNasMessage, u32, bool), ()> = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                warn!(enb_id, mme_ue_id = %mme_ue_id, "UplinkNASTransport for unknown UE");
                return LoopAction::Continue;
            };
            ue.last_tai = Some(msg.tai);
            ue.last_ecgi = Some(msg.eutran_cgi);
            ue.enb_ue_s1ap_id = enb_ue_id;
            ue.stream_id = stream_id;
            let imsi = ue.imsi.clone();

            match NasWirePdu::decode(msg.nas_pdu.as_bytes()) {
                Ok(NasWirePdu::Plain(plain)) => {
                    self.pcap.record_plain_nas(
                        msg.nas_pdu.as_bytes(),
                        format!("IMSI={imsi} / UL / PLAIN / {}", plain_nas_name(&plain)),
                    );
                    Ok((imsi, plain, 0, false))
                }
                Ok(NasWirePdu::Protected(_)) => match ue.nas_sec.as_mut() {
                    Some(sec) => match sec.unprotect_ul(msg.nas_pdu.as_bytes()) {
                        Ok(unprot) => {
                            if let Ok(plain_bytes) = unprot.pdu.encode() {
                                self.pcap.record_plain_nas(
                                    &plain_bytes,
                                    format!(
                                        "IMSI={imsi} / UL / {}+{} / NAS_COUNT={} / {}",
                                        sec.ciphering,
                                        sec.integrity,
                                        unprot.count,
                                        plain_nas_name(&unprot.pdu)
                                    ),
                                );
                            }
                            Ok((imsi, unprot.pdu, unprot.count, unprot.mac_verified))
                        }
                        Err(err) => {
                            warn!(enb_id, %imsi, error = %err, "UL NAS MAC/decryption verification failed");
                            Err(())
                        }
                    },
                    None => {
                        warn!(enb_id, %imsi, "received protected UL NAS without security context");
                        Err(())
                    }
                },
                Ok(NasWirePdu::ServiceRequest(_)) => {
                    warn!(enb_id, %imsi, "unexpected ServiceRequest inside UplinkNASTransport");
                    Err(())
                }
                Err(err) => {
                    warn!(enb_id, %imsi, error = %err, "failed to decode UL NAS PDU");
                    Err(())
                }
            }
        };

        let Ok((imsi, plain_nas, ul_count, mac_verified)) = decoded_ul else {
            return LoopAction::Continue;
        };

        let plain_name = plain_nas_name(&plain_nas);
        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "nas".to_string(),
            direction: "UL".to_string(),
            layer: "NAS".to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi: Some(imsi.as_str().to_string()),
            mme_ue_s1ap_id: Some(mme_ue_id.0),
            enb_ue_s1ap_id: Some(enb_ue_id.value()),
            s1ap_procedure: Some("UplinkNASTransport".to_string()),
            nas_msg: Some(plain_name.to_string()),
            summary: format!("UL NAS {plain_name} (count={ul_count}, mac_ok={mac_verified})"),
            fault_applied: None,
            raw_hex: plain_nas.encode().ok().map(hex::encode),
        });

        match plain_nas {
            PlainNasMessage::Emm(EmmMessage::AuthenticationFailure { cause, auts }) => {
                self.handle_auth_failure(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, imsi, cause, auts)
                    .await
            }
            PlainNasMessage::Emm(EmmMessage::AuthenticationResponse { res }) => {
                self.handle_auth_response(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, imsi, res)
                    .await
            }
            PlainNasMessage::Emm(EmmMessage::SecurityModeComplete(_)) => {
                self.handle_security_mode_complete(
                    assoc,
                    enb_id,
                    mme_ue_id,
                    enb_ue_id,
                    stream_id,
                    imsi,
                    ul_count,
                    mac_verified,
                )
                .await
            }
            PlainNasMessage::Emm(EmmMessage::SecurityModeReject(rej)) => {
                warn!(enb_id, %imsi, cause = %rej.emm_cause, "UE rejected SecurityModeCommand");
                self.release_ue_bearers_and_ip(mme_ue_id);
                if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                    ue.emm_state = EmmState::Deregistered;
                    ue.detach_pending_release = true;
                }
                let rel = UeContextReleaseCommand {
                    ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: mme_ue_id.value(),
                        enb_ue_s1ap_id: enb_ue_id.value(),
                    }),
                    cause: Cause::Nas(CauseNas::AuthenticationFailure),
                };
                self.send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    rel.to_pdu(),
                    Some(imsi.to_string()),
                    None,
                    None,
                    None,
                    Some(format!("UEContextReleaseCommand after SecurityModeReject IMSI={imsi}")),
                )
                .await
            }
            PlainNasMessage::Emm(EmmMessage::AttachComplete(_)) => {
                if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                    ue.emm_state = EmmState::RegisteredConnected;
                }
                info!(enb_id, %imsi, mme_ue_id = %mme_ue_id, "AttachComplete -> EMM-Registered-Connected");
                self.emit_event(SignalingEvent {
                    seq: 0,
                    timestamp_ns: 0,
                    topic: "ue".to_string(),
                    direction: "INTERNAL".to_string(),
                    layer: "NAS".to_string(),
                    enb_id: Some(enb_id.to_string()),
                    imsi: Some(imsi.to_string()),
                    mme_ue_s1ap_id: Some(mme_ue_id.value()),
                    enb_ue_s1ap_id: Some(enb_ue_id.value()),
                    s1ap_procedure: None,
                    nas_msg: Some("AttachComplete".to_string()),
                    summary: format!("UE IMSI={imsi} transitioned to RegisteredConnected"),
                    fault_applied: None,
                    raw_hex: None,
                });
                LoopAction::Continue
            }
            PlainNasMessage::Emm(EmmMessage::TrackingAreaUpdateComplete) => {
                debug!(enb_id, %imsi, "received TrackingAreaUpdateComplete");
                LoopAction::Continue
            }
            PlainNasMessage::Emm(EmmMessage::DetachRequestMo(detach_req)) => {
                self.handle_detach_mo(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, detach_req)
                    .await
            }
            PlainNasMessage::Emm(EmmMessage::DetachAccept) => {
                self.release_ue_bearers_and_ip(mme_ue_id);
                if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                    ue.emm_state = EmmState::Deregistered;
                    ue.detach_pending_release = true;
                }
                let rel = UeContextReleaseCommand {
                    ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: mme_ue_id.value(),
                        enb_ue_s1ap_id: enb_ue_id.value(),
                    }),
                    cause: Cause::Nas(CauseNas::Detach),
                };
                self.send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    rel.to_pdu(),
                    Some(imsi.to_string()),
                    None,
                    None,
                    None,
                    Some(format!("UEContextReleaseCommand after MT DetachAccept IMSI={imsi}")),
                )
                .await
            }
            PlainNasMessage::Esm(EsmMessage::EsmInformationResponse(esm_resp)) => {
                if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                    if let (Some(pending), Some(apn)) = (ue.pending_auth.as_mut(), esm_resp.apn) {
                        pending.apn = Some(apn);
                    }
                }
                LoopAction::Continue
            }
            PlainNasMessage::Esm(EsmMessage::ActivateDedicatedEpsBearerContextAccept(acc)) => {
                info!(enb_id, %imsi, ebi = acc.ebi, "received ActivateDedicatedEpsBearerContextAccept");
                LoopAction::Continue
            }
            PlainNasMessage::Esm(EsmMessage::ActivateDedicatedEpsBearerContextReject(rej)) => {
                warn!(enb_id, %imsi, ebi = rej.ebi, cause = %rej.esm_cause, "UE rejected dedicated bearer activation");
                self.remove_single_bearer(mme_ue_id, rej.ebi);
                LoopAction::Continue
            }
            PlainNasMessage::Esm(EsmMessage::DeactivateEpsBearerContextAccept(acc)) => {
                info!(enb_id, %imsi, ebi = acc.ebi, "received DeactivateEpsBearerContextAccept");
                LoopAction::Continue
            }
            other => {
                trace!(enb_id, %imsi, ?other, "ignoring unhandled UL NAS message");
                LoopAction::Continue
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_auth_failure(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        imsi: Imsi,
        cause: EmmCause,
        auts: Option<[u8; 14]>,
    ) -> LoopAction {
        let pending_rand_and_attempts = self.ues.get(&mme_ue_id).and_then(|u| {
            u.pending_auth
                .as_ref()
                .map(|p| (p.rand, p.resync_attempts, p.ksi))
        });

        if let (Some(auts_bytes), Some((rand, attempts, ksi))) = (auts, pending_rand_and_attempts) {
            if attempts < MAX_RESYNC_ATTEMPTS {
                match self.hss.resync_sqn(&imsi, &rand, &auts_bytes) {
                    Ok(recovered_sqn) => {
                        info!(enb_id, %imsi, recovered_sqn, "AUTS SQN resync succeeded; re-sending AuthenticationRequest");
                        let cfg = self.config();
                        let sn_id = cfg.mme.plmn.to_tbcd_bytes();
                        if let Ok(mut new_av) = self.hss.generate_auth_vector(&imsi, sn_id, None) {
                            let auth_fault_ctx = FaultContext::new()
                                .with_enb_id(enb_id)
                                .with_imsi(imsi.as_str())
                                .with_s1ap_procedure_code(ProcedureCode::DownlinkNasTransport.as_u8())
                                .with_s1ap_pdu_choice("initiating")
                                .with_nas_msg_type(emm_msg_type::AUTHENTICATION_REQUEST);
                            if self.faults.check_crypto_flags(&auth_fault_ctx).auth_bad_mac {
                                new_av.autn[15] ^= 0xFF;
                            }

                            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                                if let Some(pending) = ue.pending_auth.as_mut() {
                                    pending.rand = new_av.rand;
                                    pending.xres = new_av.xres;
                                    pending.kasme = new_av.kasme;
                                    pending.resync_attempts = attempts.saturating_add(1);
                                }
                            }

                            let auth_req = EmmMessage::AuthenticationRequest {
                                ksi,
                                rand: new_av.rand,
                                autn: new_av.autn,
                            };
                            if let Ok(nas_bytes) = auth_req.encode() {
                                let dl = DownlinkNasTransport {
                                    mme_ue_s1ap_id: mme_ue_id.value(),
                                    enb_ue_s1ap_id: enb_ue_id.value(),
                                    nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                                    handover_restriction_list: None,
                                };
                                return self
                                    .send_dl_s1ap(
                                        assoc,
                                        enb_id,
                                        stream_id,
                                        dl.to_pdu(),
                                        Some(imsi.to_string()),
                                        Some(emm_msg_type::AUTHENTICATION_REQUEST),
                                        Some("AuthenticationRequest".to_string()),
                                        Some((
                                            nas_bytes.to_vec(),
                                            format!(
                                                "IMSI={imsi} / DL / PLAIN / AuthenticationRequest (post-resync)"
                                            ),
                                        )),
                                        Some(format!(
                                            "Re-sent AuthenticationRequest after AUTS resync (SQN_MS={recovered_sqn}) IMSI={imsi}"
                                        )),
                                    )
                                    .await;
                            }
                        }
                    }
                    Err(err) => {
                        warn!(enb_id, %imsi, error = %err, "AUTS resync MAC-S verification failed");
                    }
                }
            } else {
                warn!(enb_id, %imsi, "exceeded max AUTS resync attempts");
            }
        } else {
            warn!(enb_id, %imsi, %cause, "UE sent AuthenticationFailure without valid resync AUTS");
        }

        self.send_auth_reject_and_release(assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, imsi)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_auth_response(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        imsi: Imsi,
        res: Vec<u8>,
    ) -> LoopAction {
        let cfg = self.config();
        let smc_prep: Result<(Vec<u8>, Bytes, String, CipheringAlgorithm, IntegrityAlgorithm), ()> = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            let Some(pending) = ue.pending_auth.clone() else {
                warn!(enb_id, %imsi, "AuthenticationResponse without pending auth state");
                return LoopAction::Continue;
            };

            if !ct_slice_eq(&res, &pending.xres) {
                warn!(enb_id, %imsi, "AuthenticationResponse RES != XRES");
                Err(())
            } else {
                let (ciphering, integrity) =
                    negotiate_algorithms(&cfg.security, ue.ue_sec_caps.as_ref());
                let knas_enc = derive_knas_enc(&pending.kasme, ciphering);
                let knas_int = derive_knas_int(&pending.kasme, integrity);
                let nas_sec = NasSecurityState::new(
                    knas_enc,
                    knas_int,
                    ciphering,
                    integrity,
                    pending.ksi,
                );

                ue.kasme = Some(pending.kasme);
                ue.nas_sec = Some(nas_sec);
                ue.emm_state = EmmState::SecurityModePending;

                let replayed_caps = ue
                    .ue_sec_caps
                    .as_ref()
                    .map(UeNetworkCapability::to_ue_security_capability)
                    .unwrap_or_else(|| UeSecurityCapability {
                        raw: vec![0xE0, 0xE0],
                    });

                let smc = EmmMessage::SecurityModeCommand(SecurityModeCommand {
                    selected_algorithms: NasSecurityAlgorithms {
                        ciphering,
                        integrity,
                    },
                    ksi: pending.ksi,
                    replayed_ue_security_capabilities: replayed_caps,
                    imeisv_request: None,
                    replayed_nonce_ue: None,
                    nonce_mme: None,
                    replayed_ue_additional_security_capability: ue.nr_sec_caps,
                });

                let Ok(plain_smc) = smc.encode() else {
                    return LoopAction::Continue;
                };

                match self.protect_dl_nas_for_ue(
                    &mut ue,
                    SecurityHeaderType::IntegrityProtectedNewSecCtx,
                    &plain_smc,
                    ProcedureCode::DownlinkNasTransport.as_u8(),
                    emm_msg_type::SECURITY_MODE_COMMAND,
                    "SecurityModeCommand",
                ) {
                    Ok((protected, comment)) => {
                        Ok((plain_smc.to_vec(), protected, comment, ciphering, integrity))
                    }
                    Err(err) => {
                        warn!(enb_id, %imsi, error = %err, "failed to protect SecurityModeCommand");
                        return LoopAction::Continue;
                    }
                }
            }
        };

        let (plain_smc, protected_smc, pcap_comment, ciphering, integrity) = match smc_prep {
            Ok(v) => v,
            Err(()) => {
                return self
                    .send_auth_reject_and_release(
                        assoc, enb_id, mme_ue_id, enb_ue_id, stream_id, imsi,
                    )
                    .await;
            }
        };

        let dl = DownlinkNasTransport {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: enb_ue_id.value(),
            nas_pdu: S1apNasPdu::new(protected_smc),
            handover_restriction_list: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            dl.to_pdu(),
            Some(imsi.to_string()),
            Some(emm_msg_type::SECURITY_MODE_COMMAND),
            Some("SecurityModeCommand".to_string()),
            Some((plain_smc, pcap_comment)),
            Some(format!(
                "DownlinkNASTransport(SecurityModeCommand {ciphering}/{integrity}) IMSI={imsi}"
            )),
        )
        .await
    }

    async fn send_auth_reject_and_release(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        imsi: Imsi,
    ) -> LoopAction {
        if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            ue.emm_state = EmmState::Deregistered;
            ue.detach_pending_release = true;
        }
        if let Ok(nas_bytes) = EmmMessage::AuthenticationReject.encode() {
            let dl = DownlinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                nas_pdu: S1apNasPdu::new(nas_bytes.clone()),
                handover_restriction_list: None,
            };
            let act = self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    dl.to_pdu(),
                    Some(imsi.to_string()),
                    Some(emm_msg_type::AUTHENTICATION_REJECT),
                    Some("AuthenticationReject".to_string()),
                    Some((
                        nas_bytes.to_vec(),
                        format!("IMSI={imsi} / DL / PLAIN / AuthenticationReject"),
                    )),
                    Some(format!("AuthenticationReject IMSI={imsi}")),
                )
                .await;
            if act == LoopAction::Break {
                return LoopAction::Break;
            }
        }
        let rel = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
            }),
            cause: Cause::Nas(CauseNas::AuthenticationFailure),
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            rel.to_pdu(),
            Some(imsi.to_string()),
            None,
            None,
            None,
            Some(format!("UEContextReleaseCommand after AuthReject IMSI={imsi}")),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_security_mode_complete(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        imsi: Imsi,
        ul_nas_count: u32,
        mac_verified: bool,
    ) -> LoopAction {
        if !mac_verified {
            warn!(enb_id, %imsi, "received unprotected SecurityModeComplete; ignoring");
            return LoopAction::Continue;
        }

        let Some(sub) = self.hss.get(&imsi) else {
            warn!(enb_id, %imsi, "subscriber disappeared before SecurityModeComplete");
            return LoopAction::Continue;
        };

        let cfg = self.config();
        let gtpu_ip = self.resolve_gtpu_advertise_ip(assoc, &cfg);

        // Allocate UE IP and UL TEID, create initial GTP-U tunnel, and build InitialContextSetupRequest
        let icsr_data = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            let Some(kasme) = ue.kasme else {
                return LoopAction::Continue;
            };
            let kenb = derive_kenb(&kasme, ul_nas_count);
            ue.kenb = Some(kenb);
            ue.nh = None;
            ue.ncc = 0;

            let ue_ip = match ue.ue_ip {
                Some(existing) => existing,
                None => match self.ip_pool.allocate() {
                    Ok(ip) => {
                        ue.ue_ip = Some(ip);
                        ip
                    }
                    Err(err) => {
                        warn!(enb_id, %imsi, error = %err, "UE IP pool exhausted");
                        return LoopAction::Continue;
                    }
                },
            };

            let ul_teid = self.gtpu.tunnels().allocate_teid();
            let initial_dl_addr = SocketAddr::new(assoc.peer_addr().ip(), GTPU_PORT);
            let tunnel_entry = TunnelEntry::new(
                ul_teid,
                initial_dl_addr,
                Teid::ZERO,
                IpAddr::V4(ue_ip),
                imsi.clone(),
                Ebi::DEFAULT,
                sub.default_qci,
                UserPlaneMode::BuiltinGenerator,
            );
            if let Err(err) = self.gtpu.tunnels().create_tunnel(tunnel_entry) {
                warn!(enb_id, %imsi, error = %err, "failed to create default E-RAB GTP-U tunnel");
                return LoopAction::Continue;
            }

            ue.bearers.clear();
            ue.bearers.push(BearerContext {
                ebi: Ebi::DEFAULT,
                qci: sub.default_qci,
                ul_teid,
                dl_addr: None,
                dl_teid: None,
                is_endc_sgnb: false,
                gbr_dl: None,
                gbr_ul: None,
                mbr_dl: None,
                mbr_ul: None,
            });

            let pending = ue.pending_auth.take();
            let pdn_pti = pending.as_ref().map_or(1, |p| p.pdn_pti);
            let apn = pending
                .as_ref()
                .and_then(|p| p.apn.clone())
                .unwrap_or_else(|| sub.apn.clone());
            let attach_result = match pending.as_ref().map(|p| p.attach_type) {
                Some(EpsAttachType::CombinedEpsImsiAttach) => EpsAttachResult::Combined,
                _ => EpsAttachResult::EpsOnly,
            };

            let mut pco = ProtocolConfigurationOptions::new();
            pco.add_dns_ipv4(cfg.s1_u.dns_primary);
            if let Some(dns2) = cfg.s1_u.dns_secondary {
                pco.add_dns_ipv4(dns2);
            }
            pco.add_ipv4_mtu(cfg.s1_u.mtu);

            let act_def = EsmMessage::ActivateDefaultEpsBearerContextRequest(
                ActivateDefaultEpsBearerContextRequest {
                    ebi: Ebi::DEFAULT.value(),
                    pti: pdn_pti,
                    eps_qos: EpsQualityOfService::non_gbr(sub.default_qci.value()),
                    apn,
                    pdn_address: PdnAddress::Ipv4(ue_ip),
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
            );
            let Ok(esm_bytes) = act_def.encode() else {
                return LoopAction::Continue;
            };

            let attach_accept = EmmMessage::AttachAccept(AttachAccept {
                attach_result,
                t3412: GprsTimer::from_minutes(12),
                tai_list: TaiList::from_tacs(cfg.mme.plmn, cfg.mme.supported_tacs.clone()),
                esm_message_container: esm_bytes.to_vec(),
                guti: Some(EpsMobileIdentity::Guti(ue.guti)),
                location_area_id: None,
                ms_identity: None,
                emm_cause: None,
                t3402: None,
                t3423: None,
                equivalent_plmns: None,
                emergency_number_list: None,
                eps_network_feature_support: Some(EpsNetworkFeatureSupport::rel15(
                    !sub.allow_endc,
                )),
                additional_update_result: None,
                t3412_extended: None,
            });
            let Ok(plain_accept) = attach_accept.encode() else {
                return LoopAction::Continue;
            };

            let Ok((protected_accept, pcap_comment)) = self.protect_dl_nas_for_ue(
                &mut ue,
                SecurityHeaderType::IntegrityProtectedAndCiphered,
                &plain_accept,
                ProcedureCode::InitialContextSetup.as_u8(),
                emm_msg_type::ATTACH_ACCEPT,
                "AttachAccept",
            ) else {
                return LoopAction::Continue;
            };

            ue.emm_state = EmmState::RegisteredInit;

            let icsr = InitialContextSetupRequest {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                ue_ambr: build_ue_ambr(sub.ue_ambr_dl, sub.ue_ambr_ul),
                e_rabs_to_be_setup: vec![ERabToBeSetupItemCtxtSuReq {
                    e_rab_id: Ebi::DEFAULT.value(),
                    qos: ERabLevelQosParameters {
                        qci: sub.default_qci.value(),
                        arp_priority: 1,
                        pre_emption_capability: false,
                        pre_emption_vulnerability: true,
                        gbr_qos: None,
                    },
                    transport_layer_address: transport_addr_from_ip(gtpu_ip),
                    gtp_teid: GtpTeid(ul_teid.value()),
                    nas_pdu: Some(protected_accept),
                }],
                ue_security_capabilities: s1ap_sec_caps_from_nas(ue.ue_sec_caps.as_ref()),
                security_key: SecurityKey(kenb),
                handover_restriction_list: (!sub.allow_endc).then(|| {
                    let mut hrl = HandoverRestrictionList::new(cfg.mme.plmn);
                    hrl.nr_restriction_in_eps_as_secondary_rat = true;
                    hrl
                }),
                ue_radio_capability: ue.ue_radio_capability.clone(),
                subscriber_profile_id_for_rfp: None,
                nr_ue_security_capabilities: (sub.allow_endc && ue.dcnr_capable)
                    .then(|| ue.nr_sec_caps.map(s1ap_nr_sec_caps_from_nas))
                    .flatten(),
            };

            (icsr, plain_accept.to_vec(), pcap_comment, ue_ip, ul_teid)
        };

        let (icsr, plain_accept, pcap_comment, ue_ip, ul_teid) = icsr_data;
        info!(
            enb_id,
            %imsi,
            %ue_ip,
            %ul_teid,
            allow_endc = sub.allow_endc,
            "sending InitialContextSetupRequest(AttachAccept)"
        );

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            icsr.to_pdu(),
            Some(imsi.to_string()),
            Some(emm_msg_type::ATTACH_ACCEPT),
            Some("AttachAccept".to_string()),
            Some((plain_accept, pcap_comment)),
            Some(format!(
                "InitialContextSetupRequest(AttachAccept, ue_ip={ue_ip}, ul_teid={ul_teid}) IMSI={imsi}"
            )),
        )
        .await
    }

    // ========================================================================
    // Procedure 4: InitialContextSetupResponse / Failure
    // ========================================================================

    fn handle_initial_context_setup_response(&self, enb_id: &str, pdu: S1apPdu) {
        let resp = match InitialContextSetupResponse::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed InitialContextSetupResponse");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(resp.mme_ue_s1ap_id);
        let Some(mut ue_guard) = self.ues.get_mut(&mme_ue_id) else {
            warn!(enb_id, %mme_ue_id, "InitialContextSetupResponse for unknown UE");
            return;
        };
        let ue = &mut *ue_guard;

        for setup_item in &resp.e_rabs_setup {
            let Some(dl_ip) = ip_from_transport_addr(&setup_item.transport_layer_address) else {
                warn!(enb_id, e_rab_id = setup_item.e_rab_id, "invalid eNB DL TransportLayerAddress");
                continue;
            };
            let dl_addr = SocketAddr::new(dl_ip, GTPU_PORT);
            let dl_teid = Teid(setup_item.gtp_teid.value());

            if let Some(bearer) = ue
                .bearers
                .iter_mut()
                .find(|b| b.ebi.value() == setup_item.e_rab_id)
            {
                if let Err(err) =
                    self.gtpu
                        .tunnels()
                        .modify_dl_endpoint(bearer.ul_teid, dl_addr, dl_teid)
                {
                    warn!(
                        enb_id,
                        imsi = %ue.imsi,
                        ul_teid = %bearer.ul_teid,
                        error = %err,
                        "failed to bind MeNB DL endpoint on GTP-U tunnel"
                    );
                } else {
                    bearer.dl_addr = Some(dl_addr);
                    bearer.dl_teid = Some(dl_teid);
                    bearer.is_endc_sgnb = false;
                    info!(
                        enb_id,
                        imsi = %ue.imsi,
                        e_rab_id = setup_item.e_rab_id,
                        ul_teid = %bearer.ul_teid,
                        %dl_addr,
                        %dl_teid,
                        "bound MeNB S1-U DL GTP-U endpoint"
                    );
                }
            }
        }
    }

    async fn handle_initial_context_setup_failure(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let Ok(fail) = InitialContextSetupFailure::from_pdu(&pdu) else {
            return LoopAction::Continue;
        };
        let mme_ue_id = MmeUeS1apId(fail.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
        warn!(enb_id, %mme_ue_id, cause = ?fail.cause, "InitialContextSetupFailure received");

        let rel = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: fail.mme_ue_s1ap_id,
                enb_ue_s1ap_id: fail.enb_ue_s1ap_id,
            }),
            cause: fail.cause,
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            rel.to_pdu(),
            imsi,
            None,
            None,
            None,
            Some("UEContextReleaseCommand after InitialContextSetupFailure".to_string()),
        )
        .await
    }

    // ========================================================================
    // Procedure 5: 5G NSA EN-DC Option 3x (E-RABModificationIndication)
    // ========================================================================

    async fn handle_erab_modification_indication(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let ind = match ERabModificationIndication::from_pdu(&pdu) {
            Ok(i) => i,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed E-RABModificationIndication");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(ind.mme_ue_s1ap_id);

        // Snapshot (imsi, [(e_rab_id, ul_teid, sgnb_addr, sgnb_dl_teid)]) without holding DashMap across .await
        let (imsi_opt, switch_plan, mut failed_list) = {
            let Some(ue) = self.ues.get(&mme_ue_id) else {
                warn!(enb_id, %mme_ue_id, "E-RABModificationIndication for unknown UE");
                let failed: Vec<ERabItem> = ind
                    .e_rabs_to_be_modified
                    .iter()
                    .map(|item| ERabItem {
                        e_rab_id: item.e_rab_id,
                        cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownMmeUeS1apId),
                    })
                    .collect();
                let conf = ERabModificationConfirm {
                    mme_ue_s1ap_id: ind.mme_ue_s1ap_id,
                    enb_ue_s1ap_id: ind.enb_ue_s1ap_id,
                    e_rabs_modified: None,
                    e_rabs_failed_to_modify: Some(failed),
                    e_rabs_to_be_released: None,
                };
                return self
                    .send_dl_s1ap(
                        assoc,
                        enb_id,
                        stream_id,
                        conf.to_pdu(),
                        None,
                        None,
                        None,
                        None,
                        Some("ERabModificationConfirm (unknown UE)".to_string()),
                    )
                    .await;
            };

            let mut plan = Vec::new();
            let mut failed = Vec::new();
            for item in &ind.e_rabs_to_be_modified {
                let Some(sgnb_ip) = ip_from_transport_addr(&item.transport_layer_address) else {
                    failed.push(ERabItem {
                        e_rab_id: item.e_rab_id,
                        cause: Cause::Transport(mme_s1ap::CauseTransport::Unspecified),
                    });
                    continue;
                };
                if let Some(bearer) = ue.bearers.iter().find(|b| b.ebi.value() == item.e_rab_id) {
                    plan.push((
                        item.e_rab_id,
                        bearer.ul_teid,
                        SocketAddr::new(sgnb_ip, GTPU_PORT),
                        Teid(item.dl_gtp_teid.value()),
                    ));
                } else {
                    failed.push(ERabItem {
                        e_rab_id: item.e_rab_id,
                        cause: Cause::RadioNetwork(CauseRadioNetwork::UnknownERabId),
                    });
                }
            }
            (Some(ue.imsi.clone()), plan, failed)
        };

        let mut modified_list = Vec::new();
        let mut succeeded_updates = Vec::new();

        for (e_rab_id, ul_teid, sgnb_addr, sgnb_dl_teid) in switch_plan {
            match self
                .gtpu
                .switch_dl_endpoint_with_end_marker(
                    ul_teid,
                    sgnb_addr,
                    sgnb_dl_teid,
                    END_MARKER_BURST_COUNT,
                )
                .await
            {
                Ok(_) => {
                    info!(
                        enb_id,
                        imsi = ?imsi_opt,
                        e_rab_id,
                        %ul_teid,
                        %sgnb_addr,
                        %sgnb_dl_teid,
                        "EN-DC Option 3x: switched S1-U DL tunnel to SgNB and sent End Markers to MeNB"
                    );
                    modified_list.push(ERabModifyItemBearerModConf { e_rab_id });
                    succeeded_updates.push((e_rab_id, sgnb_addr, sgnb_dl_teid));
                }
                Err(err) => {
                    warn!(enb_id, e_rab_id, %ul_teid, error = %err, "EN-DC tunnel switch failed");
                    failed_list.push(ERabItem {
                        e_rab_id,
                        cause: Cause::Transport(mme_s1ap::CauseTransport::TransportResourceUnavailable),
                    });
                }
            }
        }

        // Update bearer context state
        if !succeeded_updates.is_empty() {
            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                for (e_rab_id, sgnb_addr, sgnb_dl_teid) in succeeded_updates {
                    if let Some(bearer) = ue.bearers.iter_mut().find(|b| b.ebi.value() == e_rab_id)
                    {
                        bearer.dl_addr = Some(sgnb_addr);
                        bearer.dl_teid = Some(sgnb_dl_teid);
                        bearer.is_endc_sgnb = true;
                    }
                }
            }
        }

        let conf = ERabModificationConfirm {
            mme_ue_s1ap_id: ind.mme_ue_s1ap_id,
            enb_ue_s1ap_id: ind.enb_ue_s1ap_id,
            e_rabs_modified: (!modified_list.is_empty()).then_some(modified_list),
            e_rabs_failed_to_modify: (!failed_list.is_empty()).then_some(failed_list),
            e_rabs_to_be_released: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            conf.to_pdu(),
            imsi_opt.as_ref().map(ToString::to_string),
            None,
            None,
            None,
            Some(format!(
                "ERabModificationConfirm (EN-DC Option 3x SgNB switch) IMSI={}",
                imsi_opt
                    .as_ref()
                    .map_or("unknown", |i| i.as_str())
            )),
        )
        .await
    }

    // ========================================================================
    // Procedure 6: UE Context Release (Request / Command / Complete)
    // ========================================================================

    async fn handle_ue_context_release_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match UeContextReleaseRequest::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed UEContextReleaseRequest");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(req.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());

        let cmd = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: req.mme_ue_s1ap_id,
                enb_ue_s1ap_id: req.enb_ue_s1ap_id,
            }),
            cause: req.cause,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            cmd.to_pdu(),
            imsi,
            None,
            None,
            None,
            Some(format!(
                "UEContextReleaseCommand (cause={:?}) mme_ue_id={}",
                req.cause, req.mme_ue_s1ap_id
            )),
        )
        .await
    }

    fn handle_ue_context_release_complete(&self, enb_id: &str, pdu: S1apPdu) {
        let comp = match UeContextReleaseComplete::from_pdu(&pdu) {
            Ok(c) => c,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed UEContextReleaseComplete");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(comp.mme_ue_s1ap_id);
        if let Ok(enb_ue_id) = EnbUeS1apId::new(comp.enb_ue_s1ap_id) {
            self.ue_by_enb_pair
                .remove_if(&(enb_id.to_string(), enb_ue_id), |_, v| *v == mme_ue_id);
        }

        if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            // Ignore release-complete from a stale source/target eNB (e.g., post-S1-HO or post-HandoverCancel).
            if ue.enb_id != enb_id || ue.enb_ue_s1ap_id.value() != comp.enb_ue_s1ap_id {
                debug!(
                    enb_id,
                    imsi = %ue.imsi,
                    active_enb = %ue.enb_id,
                    "ignoring UEContextReleaseComplete from non-serving eNB"
                );
                return;
            }
            if ue.emm_state != EmmState::Deregistered && !ue.detach_pending_release {
                ue.emm_state = EmmState::RegisteredIdle;
                info!(enb_id, imsi = %ue.imsi, "UEContextReleaseComplete -> EMM-Registered-Idle");
            } else {
                ue.emm_state = EmmState::Deregistered;
                info!(enb_id, imsi = %ue.imsi, "UEContextReleaseComplete -> EMM-Deregistered");
            }
        }
    }

    fn handle_ue_capability_info_indication(&self, pdu: S1apPdu) {
        if let Ok(ind) = UeCapabilityInfoIndication::from_pdu(&pdu) {
            let mme_ue_id = MmeUeS1apId(ind.mme_ue_s1ap_id);
            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                ue.ue_radio_capability = Some(ind.ue_radio_capability);
                debug!(imsi = %ue.imsi, "cached UE Radio Capability");
            }
        }
    }

    // ========================================================================
    // Procedure 7: MO Detach
    // ========================================================================

    async fn handle_detach_mo(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        mme_ue_id: MmeUeS1apId,
        enb_ue_id: EnbUeS1apId,
        stream_id: u16,
        detach_req: DetachRequestMo,
    ) -> LoopAction {
        self.release_ue_bearers_and_ip(mme_ue_id);

        let (imsi_opt, detach_accept_opt) = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                return LoopAction::Continue;
            };
            ue.emm_state = EmmState::Deregistered;
            ue.detach_pending_release = true;
            let imsi = ue.imsi.clone();

            let accept = if !detach_req.detach_type.switch_off {
                if let Ok(plain_bytes) = EmmMessage::DetachAccept.encode() {
                    self.protect_dl_nas_for_ue(
                        &mut ue,
                        SecurityHeaderType::IntegrityProtectedAndCiphered,
                        &plain_bytes,
                        ProcedureCode::DownlinkNasTransport.as_u8(),
                        emm_msg_type::DETACH_ACCEPT,
                        "DetachAccept",
                    )
                    .ok()
                    .map(|(wire, comment)| (plain_bytes.to_vec(), wire, comment))
                } else {
                    None
                }
            } else {
                None
            };
            (Some(imsi), accept)
        };

        let imsi_str = imsi_opt.as_ref().map(ToString::to_string);
        if let Some((plain_bytes, wire_nas, pcap_comment)) = detach_accept_opt {
            let dl = DownlinkNasTransport {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
                nas_pdu: S1apNasPdu::new(wire_nas),
                handover_restriction_list: None,
            };
            let act = self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    dl.to_pdu(),
                    imsi_str.clone(),
                    Some(emm_msg_type::DETACH_ACCEPT),
                    Some("DetachAccept".to_string()),
                    Some((plain_bytes, pcap_comment)),
                    Some(format!(
                        "DownlinkNASTransport(DetachAccept) IMSI={}",
                        imsi_str.as_deref().unwrap_or("unknown")
                    )),
                )
                .await;
            if act == LoopAction::Break {
                return LoopAction::Break;
            }
        }

        let rel = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: enb_ue_id.value(),
            }),
            cause: Cause::Nas(CauseNas::Detach),
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            rel.to_pdu(),
            imsi_str,
            None,
            None,
            None,
            Some("UEContextReleaseCommand after DetachRequestMo".to_string()),
        )
        .await
    }

    // ========================================================================
    // Procedure 8: X2 Handover (PathSwitchRequest -> PathSwitchRequestAcknowledge)
    // ========================================================================

    async fn handle_path_switch_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match PathSwitchRequest::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed PathSwitchRequest");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(req.source_mme_ue_s1ap_id);
        let Ok(new_enb_ue_id) = EnbUeS1apId::new(req.enb_ue_s1ap_id) else {
            return LoopAction::Continue;
        };

        // Compute next NH (NCC + 1) and plan tunnel switches without holding DashMap across .await
        let plan_opt = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                warn!(enb_id, %mme_ue_id, "PathSwitchRequest for unknown UE");
                return LoopAction::Continue;
            };
            let (Some(kasme), Some(kenb)) = (ue.kasme, ue.kenb) else {
                warn!(enb_id, imsi = %ue.imsi, "PathSwitchRequest for UE without AS keys");
                return LoopAction::Continue;
            };

            let sync_input = ue.nh.unwrap_or(kenb);
            let new_nh = derive_nh(&kasme, &sync_input);
            let new_ncc = (ue.ncc.wrapping_add(1)) & 0x07;
            ue.nh = Some(new_nh);
            ue.ncc = new_ncc;

            let old_key = (ue.enb_id.clone(), ue.enb_ue_s1ap_id);
            if old_key != (enb_id.to_string(), new_enb_ue_id) {
                self.ue_by_enb_pair.remove(&old_key);
            }
            ue.enb_id = enb_id.to_string();
            ue.enb_ue_s1ap_id = new_enb_ue_id;
            ue.stream_id = stream_id;
            ue.last_tai = Some(req.tai);
            ue.last_ecgi = Some(req.eutran_cgi);
            ue.emm_state = EmmState::RegisteredConnected;
            self.ue_by_enb_pair
                .insert((enb_id.to_string(), new_enb_ue_id), mme_ue_id);

            let mut switches = Vec::new();
            for item in &req.e_rabs_to_be_switched_dl {
                if let (Some(target_ip), Some(bearer)) = (
                    ip_from_transport_addr(&item.transport_layer_address),
                    ue.bearers.iter().find(|b| b.ebi.value() == item.e_rab_id),
                ) {
                    switches.push((
                        item.e_rab_id,
                        bearer.ul_teid,
                        SocketAddr::new(target_ip, GTPU_PORT),
                        Teid(item.gtp_teid.value()),
                    ));
                }
            }

            Some((ue.imsi.clone(), new_ncc, new_nh, switches))
        };

        let Some((imsi, new_ncc, new_nh, switches)) = plan_opt else {
            return LoopAction::Continue;
        };

        let cfg = self.config();
        let gtpu_ip = self.resolve_gtpu_advertise_ip(assoc, &cfg);
        let mut switched_ul_items = Vec::new();
        let mut updates = Vec::new();

        for (e_rab_id, ul_teid, target_addr, target_dl_teid) in switches {
            if self
                .gtpu
                .switch_dl_endpoint_with_end_marker(
                    ul_teid,
                    target_addr,
                    target_dl_teid,
                    END_MARKER_BURST_COUNT,
                )
                .await
                .is_ok()
            {
                updates.push((e_rab_id, target_addr, target_dl_teid));
                switched_ul_items.push(ERabToBeSwitchedUlItem {
                    e_rab_id,
                    transport_layer_address: transport_addr_from_ip(gtpu_ip),
                    gtp_teid: GtpTeid(ul_teid.value()),
                });
            }
        }

        if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            for (e_rab_id, target_addr, target_dl_teid) in updates {
                if let Some(b) = ue.bearers.iter_mut().find(|b| b.ebi.value() == e_rab_id) {
                    b.dl_addr = Some(target_addr);
                    b.dl_teid = Some(target_dl_teid);
                    b.is_endc_sgnb = false;
                }
            }
        }

        let sub = self.hss.get(&imsi);
        let ue_ambr = sub.map(|s| build_ue_ambr(s.ue_ambr_dl, s.ue_ambr_ul));

        let ack = PathSwitchRequestAcknowledge {
            mme_ue_s1ap_id: mme_ue_id.value(),
            enb_ue_s1ap_id: req.enb_ue_s1ap_id,
            ue_ambr,
            e_rabs_to_be_switched_ul: (!switched_ul_items.is_empty()).then_some(switched_ul_items),
            e_rabs_to_be_released: None,
            security_context: SecurityContext {
                next_hop_chaining_count: new_ncc,
                next_hop_parameter: new_nh,
            },
            criticality_diagnostics: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            ack.to_pdu(),
            Some(imsi.to_string()),
            None,
            None,
            None,
            Some(format!(
                "PathSwitchRequestAcknowledge (NCC={new_ncc}) IMSI={imsi}"
            )),
        )
        .await
    }

    // ========================================================================
    // Procedure 9: S1 Reset
    // ========================================================================

    async fn handle_reset_request(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match Reset::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed S1AP Reset");
                return LoopAction::Continue;
            }
        };

        let ack_list = match req.reset_type {
            ResetType::S1Interface => {
                self.cleanup_ues_for_enb(enb_id);
                None
            }
            ResetType::PartOfS1Interface(items) => {
                for item in &items {
                    if let Some(mme_id) = item.mme_ue_s1ap_id {
                        self.release_ue_resources(MmeUeS1apId(mme_id));
                    } else if let Some(enb_ue_raw) = item.enb_ue_s1ap_id {
                        if let Ok(enb_ue_id) = EnbUeS1apId::new(enb_ue_raw) {
                            if let Some((_, mme_id)) =
                                self.ue_by_enb_pair.remove(&(enb_id.to_string(), enb_ue_id))
                            {
                                self.release_ue_resources(mme_id);
                            }
                        }
                    }
                }
                Some(items)
            }
        };

        let ack = ResetAcknowledge {
            ue_associated_logical_s1_connection_list: ack_list,
            criticality_diagnostics: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            0,
            ack.to_pdu(),
            None,
            None,
            None,
            None,
            Some(format!("ResetAcknowledge to eNB={enb_id}")),
        )
        .await
    }

    // ========================================================================
    // Procedure 10: Dedicated Bearer Management (Procs 5, 6, 7, 8)
    // ========================================================================

    fn handle_erab_setup_response(&self, enb_id: &str, pdu: S1apPdu) {
        let resp = match ERabSetupResponse::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed E-RABSetupResponse");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(resp.mme_ue_s1ap_id);
        let Some(mut ue_guard) = self.ues.get_mut(&mme_ue_id) else {
            warn!(enb_id, %mme_ue_id, "E-RABSetupResponse for unknown UE");
            return;
        };
        let ue = &mut *ue_guard;

        if let Some(setup_list) = &resp.e_rabs_setup {
            for item in setup_list {
                let Some(dl_ip) = ip_from_transport_addr(&item.transport_layer_address) else {
                    warn!(enb_id, e_rab_id = item.e_rab_id, "invalid DL TransportLayerAddress in E-RABSetupResponse");
                    continue;
                };
                let dl_addr = SocketAddr::new(dl_ip, GTPU_PORT);
                let dl_teid = Teid(item.gtp_teid.value());

                if let Some(bearer) = ue
                    .bearers
                    .iter_mut()
                    .find(|b| b.ebi.value() == item.e_rab_id)
                {
                    if let Err(err) =
                        self.gtpu
                            .tunnels()
                            .modify_dl_endpoint(bearer.ul_teid, dl_addr, dl_teid)
                    {
                        warn!(
                            enb_id,
                            imsi = %ue.imsi,
                            e_rab_id = item.e_rab_id,
                            ul_teid = %bearer.ul_teid,
                            error = %err,
                            "failed to bind MeNB DL endpoint for dedicated E-RAB"
                        );
                    } else {
                        bearer.dl_addr = Some(dl_addr);
                        bearer.dl_teid = Some(dl_teid);
                        bearer.is_endc_sgnb = false;
                        info!(
                            enb_id,
                            imsi = %ue.imsi,
                            e_rab_id = item.e_rab_id,
                            ul_teid = %bearer.ul_teid,
                            %dl_addr,
                            %dl_teid,
                            "bound MeNB S1-U DL endpoint for dedicated E-RAB"
                        );
                    }
                }
            }
        }

        if let Some(failed_list) = &resp.e_rabs_failed_to_setup {
            for item in failed_list {
                if let Some(pos) = ue
                    .bearers
                    .iter()
                    .position(|b| b.ebi.value() == item.e_rab_id)
                {
                    let removed = ue.bearers.remove(pos);
                    self.remove_tunnel_and_flows(removed.ul_teid);
                    warn!(
                        enb_id,
                        imsi = %ue.imsi,
                        e_rab_id = item.e_rab_id,
                        cause = ?item.cause,
                        "E-RABSetupResponse reported failed bearer -> removed context & tunnel"
                    );
                }
            }
        }
    }

    fn handle_erab_modify_response(&self, enb_id: &str, pdu: S1apPdu) {
        let resp = match ERabModifyResponse::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed E-RABModifyResponse");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(resp.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
        let mod_cnt = resp.e_rabs_modified.as_ref().map_or(0, Vec::len);
        let fail_cnt = resp.e_rabs_failed_to_modify.as_ref().map_or(0, Vec::len);

        info!(
            enb_id,
            %mme_ue_id,
            imsi = ?imsi,
            modified = mod_cnt,
            failed = fail_cnt,
            "processed E-RABModifyResponse"
        );
    }

    fn handle_erab_release_response(&self, enb_id: &str, pdu: S1apPdu) {
        let resp = match ERabReleaseResponse::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed E-RABReleaseResponse");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(resp.mme_ue_s1ap_id);
        let Some(mut ue_guard) = self.ues.get_mut(&mme_ue_id) else {
            warn!(enb_id, %mme_ue_id, "E-RABReleaseResponse for unknown UE");
            return;
        };
        let ue = &mut *ue_guard;

        if let Some(released) = &resp.e_rabs_released {
            for item in released {
                if let Some(pos) = ue
                    .bearers
                    .iter()
                    .position(|b| b.ebi.value() == item.e_rab_id)
                {
                    let removed = ue.bearers.remove(pos);
                    self.remove_tunnel_and_flows(removed.ul_teid);
                    info!(
                        enb_id,
                        imsi = %ue.imsi,
                        e_rab_id = item.e_rab_id,
                        ul_teid = %removed.ul_teid,
                        "E-RABReleaseResponse removed bearer & GTP-U tunnel"
                    );
                }
            }
        }
    }

    fn handle_erab_release_indication(&self, enb_id: &str, pdu: S1apPdu) {
        let ind = match ERabReleaseIndication::from_pdu(&pdu) {
            Ok(i) => i,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed E-RABReleaseIndication");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(ind.mme_ue_s1ap_id);
        let Some(mut ue_guard) = self.ues.get_mut(&mme_ue_id) else {
            warn!(enb_id, %mme_ue_id, "E-RABReleaseIndication for unknown UE");
            return;
        };
        let ue = &mut *ue_guard;

        for item in &ind.e_rabs_released {
            if let Some(pos) = ue
                .bearers
                .iter()
                .position(|b| b.ebi.value() == item.e_rab_id)
            {
                let removed = ue.bearers.remove(pos);
                self.remove_tunnel_and_flows(removed.ul_teid);
                info!(
                    enb_id,
                    imsi = %ue.imsi,
                    e_rab_id = item.e_rab_id,
                    ul_teid = %removed.ul_teid,
                    cause = ?item.cause,
                    "E-RABReleaseIndication removed eNB-released bearer & GTP-U tunnel"
                );
            }
        }
    }

    // ========================================================================
    // Procedure 11: Full Dual-eNB S1 Handover Suite (Procs 0, 1, 2, 4, 24, 25)
    // ========================================================================

    async fn handle_handover_required(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match HandoverRequired::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed HandoverRequired");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(req.mme_ue_s1ap_id);
        let send_prep_failure = |cause: Cause, imsi: Option<String>| {
            let fail = HandoverPreparationFailure {
                mme_ue_s1ap_id: req.mme_ue_s1ap_id,
                enb_ue_s1ap_id: req.enb_ue_s1ap_id,
                cause,
                criticality_diagnostics: None,
            };
            (fail.to_pdu(), imsi)
        };

        // 1. Resolve target eNB from TargetId::TargetEnbId
        let target_enb = match req.target_id {
            TargetId::TargetEnbId(target) => self.enbs.iter().find_map(|entry| {
                let h = entry.value();
                if h.state == EnbState::Operational
                    && h.global_enb_id == Some(target.global_enb_id)
                {
                    Some((
                        h.enb_id.clone(),
                        h.outbound_tx.clone(),
                        h.outbound_streams.max(1),
                    ))
                } else {
                    None
                }
            }),
            _ => None,
        };

        let Some((target_enb_id, target_tx, target_outbound_streams)) = target_enb else {
            let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
            warn!(enb_id, %mme_ue_id, target = ?req.target_id, "HandoverRequired target eNB not found -> HandoverPreparationFailure(UnknownTargetId)");
            let (fail_pdu, imsi_opt) =
                send_prep_failure(Cause::RadioNetwork(CauseRadioNetwork::UnknownTargetId), imsi);
            return self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    fail_pdu,
                    imsi_opt,
                    None,
                    None,
                    None,
                    Some("HandoverPreparationFailure (UnknownTargetId)".to_string()),
                )
                .await;
        };

        let target_stream_id = if target_outbound_streams > 1 { 1 } else { 0 };
        let source_enb_ue_id = match EnbUeS1apId::new(req.enb_ue_s1ap_id) {
            Ok(id) => id,
            Err(_) => {
                let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
                let (fail_pdu, imsi_opt) = send_prep_failure(
                    Cause::RadioNetwork(CauseRadioNetwork::UnknownEnbUeS1apId),
                    imsi,
                );
                return self
                    .send_dl_s1ap(
                        assoc,
                        enb_id,
                        stream_id,
                        fail_pdu,
                        imsi_opt,
                        None,
                        None,
                        None,
                        Some("HandoverPreparationFailure (UnknownEnbUeS1apId)".to_string()),
                    )
                    .await;
            }
        };

        // 2. Derive next NH (NCC + 1), store PendingHandover, and snapshot UE data
        struct HoReqPlan {
            imsi: Imsi,
            bearers: Vec<BearerContext>,
            ue_sec_caps: Option<UeNetworkCapability>,
            next_nh: [u8; 32],
            next_ncc: u8,
        }

        let plan_res: Result<HoReqPlan, (Cause, Option<String>)> =
            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                let imsi = ue.imsi.clone();
                if ue.bearers.is_empty() {
                    Err((
                        Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
                        Some(imsi.to_string()),
                    ))
                } else if let (Some(kasme), Some(kenb)) = (ue.kasme, ue.kenb) {
                    let sync_input = ue.nh.unwrap_or(kenb);
                    let next_nh = derive_nh(&kasme, &sync_input);
                    let next_ncc = (ue.ncc.wrapping_add(1)) & 0x07;

                    ue.pending_handover = Some(PendingHandover {
                        source_enb_id: enb_id.to_string(),
                        source_enb_ue_s1ap_id: source_enb_ue_id,
                        source_stream_id: stream_id,
                        target_enb_id: target_enb_id.clone(),
                        target_enb_ue_s1ap_id: None,
                        target_stream_id,
                        admitted_bearers: Vec::new(),
                        handover_type: req.handover_type,
                        next_nh,
                        next_ncc,
                    });

                    Ok(HoReqPlan {
                        imsi,
                        bearers: ue.bearers.clone(),
                        ue_sec_caps: ue.ue_sec_caps.clone(),
                        next_nh,
                        next_ncc,
                    })
                } else {
                    Err((
                        Cause::RadioNetwork(CauseRadioNetwork::Unspecified),
                        Some(imsi.to_string()),
                    ))
                }
            } else {
                Err((
                    Cause::RadioNetwork(CauseRadioNetwork::UnknownMmeUeS1apId),
                    None,
                ))
            };

        let plan = match plan_res {
            Ok(p) => p,
            Err((cause, imsi_opt)) => {
                let (fail_pdu, imsi) = send_prep_failure(cause, imsi_opt);
                return self
                    .send_dl_s1ap(
                        assoc,
                        enb_id,
                        stream_id,
                        fail_pdu,
                        imsi,
                        None,
                        None,
                        None,
                        Some(format!("HandoverPreparationFailure ({cause:?})")),
                    )
                    .await;
            }
        };

        // 3. Build and send HandoverRequest (Proc 1 Init) to Target eNB
        let cfg = self.config();
        let sub = self.hss.get(&plan.imsi);
        let allow_endc = sub.as_ref().is_none_or(|s| s.allow_endc);
        let ue_ambr = build_ue_ambr(
            sub.as_ref().map_or(1_000_000_000, |s| s.ue_ambr_dl),
            sub.as_ref().map_or(500_000_000, |s| s.ue_ambr_ul),
        );
        let gtpu_ip = self.resolve_gtpu_advertise_ip_for_enb(&target_enb_id, &cfg);

        let e_rabs_to_be_setup: Vec<ERabToBeSetupItemHoReq> = plan
            .bearers
            .iter()
            .map(|b| ERabToBeSetupItemHoReq {
                e_rab_id: b.ebi.value(),
                transport_layer_address: transport_addr_from_ip(gtpu_ip),
                gtp_teid: GtpTeid(b.ul_teid.value()),
                qos: build_erab_qos(b),
            })
            .collect();

        let ho_req = HandoverRequest {
            mme_ue_s1ap_id: mme_ue_id.value(),
            handover_type: req.handover_type,
            cause: req.cause,
            ue_ambr,
            e_rabs_to_be_setup,
            source_to_target_transparent_container: req.source_to_target_transparent_container,
            ue_security_capabilities: s1ap_sec_caps_from_nas(plan.ue_sec_caps.as_ref()),
            handover_restriction_list: (!allow_endc).then(|| {
                let mut hrl = HandoverRestrictionList::new(cfg.mme.plmn);
                hrl.nr_restriction_in_eps_as_secondary_rat = true;
                hrl
            }),
            security_context: SecurityContext {
                next_hop_chaining_count: plan.next_ncc,
                next_hop_parameter: plan.next_nh,
            },
        };

        info!(
            source_enb = enb_id,
            target_enb = %target_enb_id,
            imsi = %plan.imsi,
            next_ncc = plan.next_ncc,
            "S1 Handover: forwarding HandoverRequest to target eNB"
        );

        if target_tx
            .send(OutboundSctpCmd::SendPdu {
                stream_id: target_stream_id,
                pdu: ho_req.to_pdu(),
                imsi: Some(plan.imsi.to_string()),
                nas_msg_type: None,
                nas_msg_name: None,
                plain_nas_for_pcap: None,
                summary: Some(format!(
                    "HandoverRequest (source={enb_id} -> target={target_enb_id}, NCC={}) IMSI={}",
                    plan.next_ncc, plan.imsi
                )),
            })
            .await
            .is_err()
        {
            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                ue.pending_handover = None;
            }
            let (fail_pdu, imsi_opt) = send_prep_failure(
                Cause::RadioNetwork(CauseRadioNetwork::HoFailureInTargetEpcEnbOrTargetSystem),
                Some(plan.imsi.to_string()),
            );
            return self
                .send_dl_s1ap(
                    assoc,
                    enb_id,
                    stream_id,
                    fail_pdu,
                    imsi_opt,
                    None,
                    None,
                    None,
                    Some("HandoverPreparationFailure (target channel closed)".to_string()),
                )
                .await;
        }

        LoopAction::Continue
    }

    async fn handle_handover_request_acknowledge(
        &self,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let ack = match HandoverRequestAcknowledge::from_pdu(&pdu) {
            Ok(a) => a,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed HandoverRequestAcknowledge");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(ack.mme_ue_s1ap_id);
        let Ok(target_enb_ue_id) = EnbUeS1apId::new(ack.enb_ue_s1ap_id) else {
            warn!(enb_id, %mme_ue_id, "invalid target eNB-UE-S1AP-ID in HandoverRequestAcknowledge");
            return LoopAction::Continue;
        };

        let ho_cmd_plan = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                warn!(enb_id, %mme_ue_id, "HandoverRequestAcknowledge for unknown UE");
                return LoopAction::Continue;
            };
            let imsi = ue.imsi.clone();
            let Some(ho) = ue.pending_handover.as_mut() else {
                warn!(enb_id, %imsi, "HandoverRequestAcknowledge without pending handover");
                return LoopAction::Continue;
            };

            ho.target_enb_ue_s1ap_id = Some(target_enb_ue_id);
            ho.target_stream_id = stream_id;
            ho.admitted_bearers.clear();

            let mut fwd_items = Vec::new();
            for item in &ack.e_rabs_admitted {
                if let (Ok(ebi), Some(ip)) = (
                    Ebi::new(item.e_rab_id),
                    ip_from_transport_addr(&item.transport_layer_address),
                ) {
                    ho.admitted_bearers.push((
                        ebi,
                        SocketAddr::new(ip, GTPU_PORT),
                        Teid(item.gtp_teid.value()),
                    ));
                }
                if item.dl_transport_layer_address.is_some()
                    || item.ul_transport_layer_address.is_some()
                {
                    fwd_items.push(ERabDataForwardingItem {
                        e_rab_id: item.e_rab_id,
                        dl_transport_layer_address: item.dl_transport_layer_address.clone(),
                        dl_gtp_teid: item.dl_gtp_teid,
                        ul_transport_layer_address: item.ul_transport_layer_address.clone(),
                        ul_gtp_teid: item.ul_gtp_teid,
                    });
                }
            }

            (
                imsi,
                ho.source_enb_id.clone(),
                ho.source_enb_ue_s1ap_id,
                ho.source_stream_id,
                ho.handover_type,
                (!fwd_items.is_empty()).then_some(fwd_items),
            )
        };

        let (imsi, source_enb_id, source_enb_ue_id, source_stream_id, handover_type, fwd_list) =
            ho_cmd_plan;

        let ho_cmd = HandoverCommand {
            mme_ue_s1ap_id: ack.mme_ue_s1ap_id,
            enb_ue_s1ap_id: source_enb_ue_id.value(),
            handover_type,
            e_rabs_subject_to_data_forwarding: fwd_list,
            e_rabs_to_release: ack.e_rabs_failed_to_setup,
            target_to_source_transparent_container: ack.target_to_source_transparent_container,
            criticality_diagnostics: None,
        };

        if let Ok(source_tx) = self.resolve_operational_enb_tx(&source_enb_id) {
            info!(
                source_enb = %source_enb_id,
                target_enb = enb_id,
                %imsi,
                "S1 Handover: sending HandoverCommand to source eNB"
            );
            let _ = source_tx
                .send(OutboundSctpCmd::SendPdu {
                    stream_id: source_stream_id,
                    pdu: ho_cmd.to_pdu(),
                    imsi: Some(imsi.to_string()),
                    nas_msg_type: None,
                    nas_msg_name: None,
                    plain_nas_for_pcap: None,
                    summary: Some(format!(
                        "HandoverCommand (target={enb_id} -> source={source_enb_id}) IMSI={imsi}"
                    )),
                })
                .await;
        } else {
            warn!(source_enb = %source_enb_id, %imsi, "source eNB no longer operational for HandoverCommand");
        }

        LoopAction::Continue
    }

    async fn handle_handover_failure(&self, enb_id: &str, pdu: S1apPdu) -> LoopAction {
        let fail = match HandoverFailure::from_pdu(&pdu) {
            Ok(f) => f,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed HandoverFailure");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(fail.mme_ue_s1ap_id);
        let Some((imsi, source_enb_id, source_enb_ue_id, source_stream_id)) =
            self.ues.get_mut(&mme_ue_id).and_then(|mut ue| {
                let ho = ue.pending_handover.take()?;
                Some((
                    ue.imsi.clone(),
                    ho.source_enb_id,
                    ho.source_enb_ue_s1ap_id,
                    ho.source_stream_id,
                ))
            })
        else {
            warn!(enb_id, %mme_ue_id, "HandoverFailure without pending handover");
            return LoopAction::Continue;
        };

        let prep_fail = HandoverPreparationFailure {
            mme_ue_s1ap_id: fail.mme_ue_s1ap_id,
            enb_ue_s1ap_id: source_enb_ue_id.value(),
            cause: fail.cause,
            criticality_diagnostics: None,
        };

        if let Ok(source_tx) = self.resolve_operational_enb_tx(&source_enb_id) {
            warn!(
                source_enb = %source_enb_id,
                target_enb = enb_id,
                %imsi,
                cause = ?fail.cause,
                "S1 Handover: target HandoverFailure -> forwarding HandoverPreparationFailure to source eNB"
            );
            let _ = source_tx
                .send(OutboundSctpCmd::SendPdu {
                    stream_id: source_stream_id,
                    pdu: prep_fail.to_pdu(),
                    imsi: Some(imsi.to_string()),
                    nas_msg_type: None,
                    nas_msg_name: None,
                    plain_nas_for_pcap: None,
                    summary: Some(format!(
                        "HandoverPreparationFailure (cause={:?}) IMSI={imsi}",
                        fail.cause
                    )),
                })
                .await;
        }

        LoopAction::Continue
    }

    async fn handle_enb_status_transfer(&self, enb_id: &str, pdu: S1apPdu) -> LoopAction {
        let st = match EnbStatusTransfer::from_pdu(&pdu) {
            Ok(s) => s,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed ENBStatusTransfer");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(st.mme_ue_s1ap_id);
        let Some((imsi, target_enb_id, target_enb_ue_id, target_stream_id)) =
            self.ues.get(&mme_ue_id).and_then(|ue| {
                let ho = ue.pending_handover.as_ref()?;
                let target_ue_id = ho.target_enb_ue_s1ap_id?;
                Some((
                    ue.imsi.clone(),
                    ho.target_enb_id.clone(),
                    target_ue_id,
                    ho.target_stream_id,
                ))
            })
        else {
            warn!(enb_id, %mme_ue_id, "ENBStatusTransfer without prepared target eNB");
            return LoopAction::Continue;
        };

        let mme_st = MmeStatusTransfer {
            mme_ue_s1ap_id: st.mme_ue_s1ap_id,
            enb_ue_s1ap_id: target_enb_ue_id.value(),
            status_transfer_container: st.status_transfer_container,
        };

        if let Ok(target_tx) = self.resolve_operational_enb_tx(&target_enb_id) {
            info!(
                source_enb = enb_id,
                target_enb = %target_enb_id,
                %imsi,
                "S1 Handover: relaying ENBStatusTransfer -> MMEStatusTransfer to target eNB"
            );
            let _ = target_tx
                .send(OutboundSctpCmd::SendPdu {
                    stream_id: target_stream_id,
                    pdu: mme_st.to_pdu(),
                    imsi: Some(imsi.to_string()),
                    nas_msg_type: None,
                    nas_msg_name: None,
                    plain_nas_for_pcap: None,
                    summary: Some(format!(
                        "MMEStatusTransfer (source={enb_id} -> target={target_enb_id}) IMSI={imsi}"
                    )),
                })
                .await;
        }

        LoopAction::Continue
    }

    async fn handle_handover_notify(
        &self,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let notify = match HandoverNotify::from_pdu(&pdu) {
            Ok(n) => n,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed HandoverNotify");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(notify.mme_ue_s1ap_id);
        let Ok(target_enb_ue_id) = EnbUeS1apId::new(notify.enb_ue_s1ap_id) else {
            warn!(enb_id, %mme_ue_id, "invalid target eNB-UE-S1AP-ID in HandoverNotify");
            return LoopAction::Continue;
        };

        // Atomically switch UE control-plane context to Target eNB and snapshot GTP-U switch plan
        let notify_plan = {
            let Some(mut ue) = self.ues.get_mut(&mme_ue_id) else {
                warn!(enb_id, %mme_ue_id, "HandoverNotify for unknown UE");
                return LoopAction::Continue;
            };
            let Some(ho) = ue.pending_handover.take() else {
                warn!(enb_id, imsi = %ue.imsi, "HandoverNotify without pending handover");
                return LoopAction::Continue;
            };

            self.ue_by_enb_pair.remove_if(
                &(ho.source_enb_id.clone(), ho.source_enb_ue_s1ap_id),
                |_, v| *v == mme_ue_id,
            );

            ue.enb_id = enb_id.to_string();
            ue.enb_ue_s1ap_id = target_enb_ue_id;
            ue.stream_id = stream_id;
            ue.last_tai = Some(notify.tai);
            ue.last_ecgi = Some(notify.eutran_cgi);
            ue.nh = Some(ho.next_nh);
            ue.ncc = ho.next_ncc;
            ue.emm_state = EmmState::RegisteredConnected;
            self.ue_by_enb_pair
                .insert((enb_id.to_string(), target_enb_ue_id), mme_ue_id);

            let mut switches = Vec::new();
            for (ebi, target_dl_addr, target_dl_teid) in &ho.admitted_bearers {
                if let Some(bearer) = ue.bearers.iter().find(|b| b.ebi == *ebi) {
                    switches.push((*ebi, bearer.ul_teid, *target_dl_addr, *target_dl_teid));
                }
            }

            (
                ue.imsi.clone(),
                ho.source_enb_id,
                ho.source_enb_ue_s1ap_id,
                ho.source_stream_id,
                ho.next_ncc,
                switches,
            )
        };

        let (imsi, source_enb_id, source_enb_ue_id, source_stream_id, next_ncc, switches) =
            notify_plan;

        // Switch GTP-U DL endpoints to Target eNB & emit End Marker(s) to Source eNB
        let mut switched_bearers = Vec::new();
        for (ebi, ul_teid, target_dl_addr, target_dl_teid) in switches {
            match self
                .gtpu
                .switch_dl_endpoint_with_end_marker(
                    ul_teid,
                    target_dl_addr,
                    target_dl_teid,
                    END_MARKER_BURST_COUNT,
                )
                .await
            {
                Ok(_) => {
                    switched_bearers.push((ebi, target_dl_addr, target_dl_teid));
                    info!(
                        target_enb = enb_id,
                        %imsi,
                        ebi = ebi.value(),
                        %ul_teid,
                        %target_dl_addr,
                        %target_dl_teid,
                        "S1 Handover: switched GTP-U DL endpoint to target eNB and sent End Marker to source eNB"
                    );
                }
                Err(err) => {
                    warn!(target_enb = enb_id, %imsi, ebi = ebi.value(), error = %err, "S1 Handover GTP-U switch failed");
                }
            }
        }

        if !switched_bearers.is_empty() {
            if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
                for (ebi, target_dl_addr, target_dl_teid) in switched_bearers {
                    if let Some(bearer) = ue.bearers.iter_mut().find(|b| b.ebi == ebi) {
                        bearer.dl_addr = Some(target_dl_addr);
                        bearer.dl_teid = Some(target_dl_teid);
                        bearer.is_endc_sgnb = false;
                    }
                }
            }
        }

        // Send UEContextReleaseCommand(SuccessfulHandover) to Source eNB
        let rel_cmd = UeContextReleaseCommand {
            ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                mme_ue_s1ap_id: mme_ue_id.value(),
                enb_ue_s1ap_id: source_enb_ue_id.value(),
            }),
            cause: Cause::RadioNetwork(CauseRadioNetwork::SuccessfulHandover),
        };

        if let Ok(source_tx) = self.resolve_operational_enb_tx(&source_enb_id) {
            info!(
                source_enb = %source_enb_id,
                target_enb = enb_id,
                %imsi,
                ncc = next_ncc,
                "S1 Handover complete -> releasing source eNB context"
            );
            let _ = source_tx
                .send(OutboundSctpCmd::SendPdu {
                    stream_id: source_stream_id,
                    pdu: rel_cmd.to_pdu(),
                    imsi: Some(imsi.to_string()),
                    nas_msg_type: None,
                    nas_msg_name: None,
                    plain_nas_for_pcap: None,
                    summary: Some(format!(
                        "UEContextReleaseCommand (SuccessfulHandover to {enb_id}) IMSI={imsi}"
                    )),
                })
                .await;
        }

        LoopAction::Continue
    }

    async fn handle_handover_cancel(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        stream_id: u16,
        pdu: S1apPdu,
    ) -> LoopAction {
        let cancel = match HandoverCancel::from_pdu(&pdu) {
            Ok(c) => c,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed HandoverCancel");
                return LoopAction::Continue;
            }
        };

        let mme_ue_id = MmeUeS1apId(cancel.mme_ue_s1ap_id);
        let (imsi_opt, target_release) = match self.ues.get_mut(&mme_ue_id) {
            Some(mut ue) => {
                let imsi = ue.imsi.clone();
                let target_rel = ue.pending_handover.take().and_then(|ho| {
                    ho.target_enb_ue_s1ap_id
                        .map(|target_ue_id| (ho.target_enb_id, target_ue_id, ho.target_stream_id))
                });
                (Some(imsi.to_string()), target_rel)
            }
            None => (None, None),
        };

        // If target eNB already allocated an eNB-UE-S1AP-ID, release it with HandoverCancelled
        if let Some((target_enb_id, target_ue_id, target_stream_id)) = target_release {
            if let Ok(target_tx) = self.resolve_operational_enb_tx(&target_enb_id) {
                let rel_cmd = UeContextReleaseCommand {
                    ue_s1ap_ids: UeS1apIds::UeS1apIdPair(UeS1apIdPair {
                        mme_ue_s1ap_id: cancel.mme_ue_s1ap_id,
                        enb_ue_s1ap_id: target_ue_id.value(),
                    }),
                    cause: Cause::RadioNetwork(CauseRadioNetwork::HandoverCancelled),
                };
                info!(
                    source_enb = enb_id,
                    target_enb = %target_enb_id,
                    imsi = ?imsi_opt,
                    "S1 HandoverCancel -> releasing prepared target eNB resources"
                );
                let _ = target_tx
                    .send(OutboundSctpCmd::SendPdu {
                        stream_id: target_stream_id,
                        pdu: rel_cmd.to_pdu(),
                        imsi: imsi_opt.clone(),
                        nas_msg_type: None,
                        nas_msg_name: None,
                        plain_nas_for_pcap: None,
                        summary: Some(format!(
                            "UEContextReleaseCommand (HandoverCancelled) on target={target_enb_id}"
                        )),
                    })
                    .await;
            }
        }

        let ack = HandoverCancelAcknowledge {
            mme_ue_s1ap_id: cancel.mme_ue_s1ap_id,
            enb_ue_s1ap_id: cancel.enb_ue_s1ap_id,
            criticality_diagnostics: None,
        };

        self.send_dl_s1ap(
            assoc,
            enb_id,
            stream_id,
            ack.to_pdu(),
            imsi_opt,
            None,
            None,
            None,
            Some(format!(
                "HandoverCancelAcknowledge (cause={:?}) mme_ue_id={}",
                cancel.cause, cancel.mme_ue_s1ap_id
            )),
        )
        .await
    }

    // ========================================================================
    // Procedure 12: Context Mod, Config Update, NAS Non-Delivery & Secondary RAT
    // (Procs 16, 21, 29, 30, 62)
    // ========================================================================

    fn handle_ue_context_modification_response(&self, enb_id: &str, pdu: S1apPdu) {
        let resp = match UeContextModificationResponse::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed UEContextModificationResponse");
                return;
            }
        };
        let mme_ue_id = MmeUeS1apId(resp.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
        info!(enb_id, %mme_ue_id, imsi = ?imsi, "received UEContextModificationResponse");
    }

    fn handle_ue_context_modification_failure(&self, enb_id: &str, pdu: S1apPdu) {
        let fail = match UeContextModificationFailure::from_pdu(&pdu) {
            Ok(f) => f,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed UEContextModificationFailure");
                return;
            }
        };
        let mme_ue_id = MmeUeS1apId(fail.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
        warn!(
            enb_id,
            %mme_ue_id,
            imsi = ?imsi,
            cause = ?fail.cause,
            "received UEContextModificationFailure"
        );
    }

    async fn handle_enb_configuration_update(
        &self,
        assoc: &dyn SctpAssociation,
        enb_id: &str,
        pdu: S1apPdu,
    ) -> LoopAction {
        let req = match EnbConfigurationUpdate::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed ENBConfigurationUpdate");
                return LoopAction::Continue;
            }
        };

        if let Some(mut handle) = self.enbs.get_mut(enb_id) {
            if let Some(name) = req.enb_name.clone() {
                handle.enb_name = Some(name);
            }
            if let Some(tas) = &req.supported_tas {
                handle.supported_tacs = tas.iter().map(|ta| ta.tac).collect();
                let mut plmns = Vec::new();
                for ta in tas {
                    for &plmn in &ta.broadcast_plmns {
                        if !plmns.contains(&plmn) {
                            plmns.push(plmn);
                        }
                    }
                }
                handle.supported_plmns = plmns;
            }
        }

        info!(
            enb_id,
            enb_name = ?req.enb_name,
            tas = ?req.supported_tas.as_ref().map(Vec::len),
            "applied ENBConfigurationUpdate"
        );
        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "enb".to_string(),
            direction: "INTERNAL".to_string(),
            layer: "S1AP".to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi: None,
            mme_ue_s1ap_id: None,
            enb_ue_s1ap_id: None,
            s1ap_procedure: Some("ENBConfigurationUpdate".to_string()),
            nas_msg: None,
            summary: format!("Updated configuration for eNB={enb_id}"),
            fault_applied: None,
            raw_hex: None,
        });

        let ack = EnbConfigurationUpdateAcknowledge {
            criticality_diagnostics: None,
        };
        self.send_dl_s1ap(
            assoc,
            enb_id,
            0,
            ack.to_pdu(),
            None,
            None,
            None,
            None,
            Some(format!("ENBConfigurationUpdateAcknowledge to eNB={enb_id}")),
        )
        .await
    }

    fn handle_mme_configuration_update_acknowledge(&self, enb_id: &str, pdu: S1apPdu) {
        match MmeConfigurationUpdateAcknowledge::from_pdu(&pdu) {
            Ok(_) => info!(enb_id, "received MMEConfigurationUpdateAcknowledge"),
            Err(err) => warn!(enb_id, error = %err, "malformed MMEConfigurationUpdateAcknowledge"),
        }
    }

    fn handle_mme_configuration_update_failure(&self, enb_id: &str, pdu: S1apPdu) {
        match MmeConfigurationUpdateFailure::from_pdu(&pdu) {
            Ok(fail) => warn!(
                enb_id,
                cause = ?fail.cause,
                time_to_wait = ?fail.time_to_wait,
                "received MMEConfigurationUpdateFailure"
            ),
            Err(err) => warn!(enb_id, error = %err, "malformed MMEConfigurationUpdateFailure"),
        }
    }

    fn handle_nas_non_delivery_indication(&self, enb_id: &str, pdu: S1apPdu) {
        let ind = match NasNonDeliveryIndication::from_pdu(&pdu) {
            Ok(i) => i,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed NASNonDeliveryIndication");
                return;
            }
        };

        let mme_ue_id = MmeUeS1apId(ind.mme_ue_s1ap_id);
        let imsi = self.ues.get(&mme_ue_id).map(|u| u.imsi.to_string());
        warn!(
            enb_id,
            %mme_ue_id,
            enb_ue_id = ind.enb_ue_s1ap_id,
            imsi = ?imsi,
            cause = ?ind.cause,
            nas_len = ind.nas_pdu.as_bytes().len(),
            "received NASNonDeliveryIndication from eNB"
        );

        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "nas".to_string(),
            direction: "UL".to_string(),
            layer: "S1AP".to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi,
            mme_ue_s1ap_id: Some(ind.mme_ue_s1ap_id),
            enb_ue_s1ap_id: Some(ind.enb_ue_s1ap_id),
            s1ap_procedure: Some("NASNonDeliveryIndication".to_string()),
            nas_msg: None,
            summary: format!(
                "NASNonDeliveryIndication (cause={:?}, nas_len={}B)",
                ind.cause,
                ind.nas_pdu.as_bytes().len()
            ),
            fault_applied: None,
            raw_hex: Some(hex::encode(ind.nas_pdu.as_bytes())),
        });
    }

    fn handle_secondary_rat_data_usage_report(&self, enb_id: &str, pdu: S1apPdu) {
        let report = match SecondaryRatDataUsageReport::from_pdu(&pdu) {
            Ok(r) => r,
            Err(err) => {
                warn!(enb_id, error = %err, "malformed SecondaryRATDataUsageReport");
                return;
            }
        };

        let mut ul_delta = 0u64;
        let mut dl_delta = 0u64;
        for bearer_report in &report.secondary_rat_data_usage_report_list {
            for usage in &bearer_report.e_rab_usage_report_list {
                ul_delta = ul_delta.saturating_add(usage.usage_count_ul);
                dl_delta = dl_delta.saturating_add(usage.usage_count_dl);
            }
        }

        let mme_ue_id = MmeUeS1apId(report.mme_ue_s1ap_id);
        let (imsi, total_ul, total_dl) = if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            ue.secondary_rat_usage_ul = ue.secondary_rat_usage_ul.saturating_add(ul_delta);
            ue.secondary_rat_usage_dl = ue.secondary_rat_usage_dl.saturating_add(dl_delta);
            (
                Some(ue.imsi.to_string()),
                ue.secondary_rat_usage_ul,
                ue.secondary_rat_usage_dl,
            )
        } else {
            (None, ul_delta, dl_delta)
        };

        info!(
            enb_id,
            %mme_ue_id,
            imsi = ?imsi,
            ul_delta,
            dl_delta,
            total_ul,
            total_dl,
            "accumulated SecondaryRATDataUsageReport"
        );

        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "endc".to_string(),
            direction: "UL".to_string(),
            layer: "S1AP".to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi,
            mme_ue_s1ap_id: Some(report.mme_ue_s1ap_id),
            enb_ue_s1ap_id: Some(report.enb_ue_s1ap_id),
            s1ap_procedure: Some("SecondaryRATDataUsageReport".to_string()),
            nas_msg: None,
            summary: format!(
                "SecondaryRATDataUsageReport (+UL={ul_delta}B/+DL={dl_delta}B, total UL={total_ul}B/DL={total_dl}B)"
            ),
            fault_applied: None,
            raw_hex: None,
        });
    }

    // ========================================================================
    // Internal Helpers
    // ========================================================================

    fn allocate_mme_ue_id(&self) -> MmeUeS1apId {
        loop {
            let current = self.next_mme_ue_id.load(Ordering::Relaxed);
            let allocated = if current == 0 { 1 } else { current };
            let next = allocated.wrapping_add(1);
            let next_nz = if next == 0 { 1 } else { next };
            if self
                .next_mme_ue_id
                .compare_exchange_weak(current, next_nz, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return MmeUeS1apId(allocated);
            }
        }
    }

    fn allocate_guti(&self, cfg: &MmeConfig) -> Guti {
        let m_tmsi = self.next_m_tmsi.fetch_add(1, Ordering::Relaxed);
        Guti {
            plmn: cfg.mme.plmn,
            mmegi: cfg.mme.mmegi,
            mmec: cfg.mme.mmec,
            m_tmsi,
        }
    }

    fn resolve_gtpu_advertise_ip(&self, assoc: &dyn SctpAssociation, cfg: &MmeConfig) -> IpAddr {
        if let Ok(local) = self.gtpu.local_addr() {
            if !local.ip().is_unspecified() {
                return local.ip();
            }
        }
        if !cfg.s1_u.bind_addr.is_unspecified() {
            return cfg.s1_u.bind_addr;
        }
        assoc.local_addr().ip()
    }

    fn resolve_gtpu_advertise_ip_for_enb(&self, enb_id: &str, cfg: &MmeConfig) -> IpAddr {
        if let Ok(local) = self.gtpu.local_addr() {
            if !local.ip().is_unspecified() {
                return local.ip();
            }
        }
        if !cfg.s1_u.bind_addr.is_unspecified() {
            return cfg.s1_u.bind_addr;
        }
        self.enbs
            .get(enb_id)
            .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |h| h.local_addr.ip())
    }

    fn remove_tunnel_and_flows(&self, ul_teid: Teid) {
        self.gtpu.stop_flows_for_teid(ul_teid);
        let _ = self.gtpu.tunnels().remove_tunnel(ul_teid);
    }

    fn remove_single_bearer(&self, mme_ue_id: MmeUeS1apId, e_rab_id: u8) {
        if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            if let Some(pos) = ue.bearers.iter().position(|b| b.ebi.value() == e_rab_id) {
                let removed = ue.bearers.remove(pos);
                self.remove_tunnel_and_flows(removed.ul_teid);
            }
        }
    }

    fn resolve_operational_enb_tx(
        &self,
        preferred_enb_id: &str,
    ) -> Result<mpsc::Sender<OutboundSctpCmd>, CoreError> {
        if let Some(handle) = self.enbs.get(preferred_enb_id) {
            if handle.state == EnbState::Operational {
                return Ok(handle.outbound_tx.clone());
            }
            return Err(CoreError::EnbDisconnected {
                enb_id: preferred_enb_id.to_string(),
            });
        }
        Err(CoreError::EnbNotFound {
            enb_id: preferred_enb_id.to_string(),
        })
    }

    fn protect_dl_nas_for_ue(
        &self,
        ue: &mut UeContext,
        sec_hdr: SecurityHeaderType,
        plain_nas: &[u8],
        s1ap_proc_code: u8,
        nas_msg_type: u8,
        nas_msg_name: &str,
    ) -> Result<(Bytes, String), CoreError> {
        let fault_ctx = FaultContext::new()
            .with_enb_id(ue.enb_id.as_str())
            .with_imsi(ue.imsi.as_str())
            .with_s1ap_procedure_code(s1ap_proc_code)
            .with_s1ap_pdu_choice("initiating")
            .with_nas_msg_type(nas_msg_type);
        let crypto_flags = self.faults.check_crypto_flags(&fault_ctx);

        match ue.nas_sec.as_mut() {
            Some(sec) => {
                let dl_count_used = sec.dl_count;
                let mut protected = sec.protect_dl(sec_hdr, plain_nas)?;
                if crypto_flags.nas_bad_mac && protected.len() >= 5 {
                    let mut corrupted = protected.to_vec();
                    // Protected NAS layout: [0]=SecHdr|PD, [1..5]=MAC-I, [5]=SN, [6..]=payload
                    corrupted[4] ^= 0xFF;
                    protected = Bytes::from(corrupted);
                    debug!(
                        imsi = %ue.imsi,
                        nas_msg_name,
                        rules = ?crypto_flags.applied_rules,
                        "corrupted DL NAS MAC-I via NasBadMac fault"
                    );
                }
                let comment = format!(
                    "IMSI={} / DL / {}+{} / NAS_COUNT={} / {}",
                    ue.imsi, sec.ciphering, sec.integrity, dl_count_used, nas_msg_name
                );
                Ok((protected, comment))
            }
            None => {
                let comment = format!("IMSI={} / DL / PLAIN / {}", ue.imsi, nas_msg_name);
                Ok((Bytes::copy_from_slice(plain_nas), comment))
            }
        }
    }

    fn release_ue_bearers_and_ip(&self, mme_ue_id: MmeUeS1apId) {
        if let Some(mut ue) = self.ues.get_mut(&mme_ue_id) {
            for bearer in ue.bearers.drain(..) {
                self.remove_tunnel_and_flows(bearer.ul_teid);
            }
            if let Some(ip) = ue.ue_ip.take() {
                self.ip_pool.release(ip);
            }
        }
    }

    fn release_ue_resources(&self, mme_ue_id: MmeUeS1apId) {
        self.pending_identities.remove(&mme_ue_id);
        if let Some((_, ue)) = self.ues.remove(&mme_ue_id) {
            for bearer in ue.bearers {
                self.remove_tunnel_and_flows(bearer.ul_teid);
            }
            if let Some(ip) = ue.ue_ip {
                self.ip_pool.release(ip);
            }
            self.ue_by_imsi.remove_if(&ue.imsi, |_, v| *v == mme_ue_id);
            self.ue_by_stmsi
                .remove_if(&ue.guti.s_tmsi(), |_, v| *v == mme_ue_id);
            self.ue_by_enb_pair
                .remove_if(&(ue.enb_id, ue.enb_ue_s1ap_id), |_, v| *v == mme_ue_id);
        }
    }

    fn cleanup_ues_for_enb(&self, enb_id: &str) {
        let affected: Vec<MmeUeS1apId> = self
            .ues
            .iter()
            .filter(|e| e.value().enb_id == enb_id)
            .map(|e| *e.key())
            .collect();
        for mme_id in affected {
            self.release_ue_resources(mme_id);
        }
        self.pending_identities.retain(|_, v| v.enb_id != enb_id);
    }

    fn extract_pdu_ue_hints(
        &self,
        enb_id: &str,
        pdu: &S1apPdu,
    ) -> (Option<u32>, Option<u32>, Option<String>) {
        let (mme_id, enb_ue_id) = extract_s1ap_ue_ids(pdu);

        let imsi = mme_id
            .and_then(|id| self.ues.get(&MmeUeS1apId(id)).map(|u| u.imsi.to_string()))
            .or_else(|| {
                enb_ue_id.and_then(|id| {
                    EnbUeS1apId::new(id).ok().and_then(|eid| {
                        self.ue_by_enb_pair
                            .get(&(enb_id.to_string(), eid))
                            .and_then(|mid| {
                                self.ues.get(mid.value()).map(|u| u.imsi.to_string())
                            })
                    })
                })
            })
            .or_else(|| {
                // Best-effort peek IMSI inside InitialUEMessage AttachRequest
                pdu.find_ie(ProtocolIeId::NasPdu)
                    .and_then(|f| f.value.as_typed())
                    .and_then(|ie| match ie {
                        S1apIe::NasPdu(nas) => NasWirePdu::decode(nas.as_bytes()).ok(),
                        _ => None,
                    })
                    .and_then(|nas| match nas {
                        NasWirePdu::Plain(PlainNasMessage::Emm(EmmMessage::AttachRequest(req))) => {
                            match req.mobile_identity {
                                EpsMobileIdentity::Imsi(imsi) => Some(imsi.to_string()),
                                EpsMobileIdentity::Guti(g) => self
                                    .ue_by_stmsi
                                    .get(&g.s_tmsi())
                                    .and_then(|m| self.ues.get(m.value()).map(|u| u.imsi.to_string())),
                                _ => None,
                            }
                        }
                        _ => None,
                    })
            })
            .or_else(|| {
                pdu.find_ie(ProtocolIeId::STmsi)
                    .and_then(|f| f.value.as_typed())
                    .and_then(|ie| match ie {
                        S1apIe::STmsi(stmsi) => self
                            .ue_by_stmsi
                            .get(stmsi)
                            .and_then(|m| self.ues.get(m.value()).map(|u| u.imsi.to_string())),
                        _ => None,
                    })
            });

        (mme_id, enb_ue_id, imsi)
    }

    fn emit_event(&self, mut event: SignalingEvent) {
        {
            let mut buf = self.recent_events.lock().unwrap_or_else(|e| e.into_inner());
            event.seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
            event.timestamp_ns = current_timestamp_ns();
            while buf.len() >= RECENT_EVENTS_CAPACITY {
                buf.pop_front();
            }
            buf.push_back(event.clone());
        }
        let _ = self.events_tx.send(event);
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_fault_event(
        &self,
        direction: &str,
        layer: &str,
        enb_id: &str,
        imsi: Option<String>,
        mme_ue_s1ap_id: Option<u32>,
        enb_ue_s1ap_id: Option<u32>,
        summary: &str,
        applied_rules: Vec<String>,
    ) {
        self.emit_event(SignalingEvent {
            seq: 0,
            timestamp_ns: 0,
            topic: "fault".to_string(),
            direction: direction.to_string(),
            layer: layer.to_string(),
            enb_id: Some(enb_id.to_string()),
            imsi,
            mme_ue_s1ap_id,
            enb_ue_s1ap_id,
            s1ap_procedure: None,
            nas_msg: None,
            summary: summary.to_string(),
            fault_applied: (!applied_rules.is_empty()).then_some(applied_rules),
            raw_hex: None,
        });
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

/// Formats an S1AP `EnbId` into a canonical hex identifier string (e.g. `"0x00102"`).
pub fn format_enb_id(enb_id: EnbId) -> String {
    match enb_id {
        EnbId::Macro(v) | EnbId::ShortMacro(v) => format!("0x{v:05x}"),
        EnbId::LongMacro(v) => format!("0x{v:06x}"),
        EnbId::Home(v) => format!("0x{v:07x}"),
    }
}

fn negotiate_algorithms(
    cfg: &SecurityConfig,
    ue_caps: Option<&UeNetworkCapability>,
) -> (CipheringAlgorithm, IntegrityAlgorithm) {
    let ciphering = cfg
        .ciphering_order
        .iter()
        .copied()
        .find(|&alg| {
            ue_caps.is_none_or(|c| alg == CipheringAlgorithm::Eea0 || c.eea_supported(alg.as_u8()))
        })
        .unwrap_or(CipheringAlgorithm::Eea0);

    let integrity = cfg
        .integrity_order
        .iter()
        .copied()
        .find(|&alg| {
            ue_caps.is_none_or(|c| alg == IntegrityAlgorithm::Eia0 || c.eia_supported(alg.as_u8()))
        })
        .unwrap_or(IntegrityAlgorithm::Eia0);

    (ciphering, integrity)
}

fn s1ap_sec_caps_from_nas(ue_caps: Option<&UeNetworkCapability>) -> UeSecurityCapabilities {
    let Some(caps) = ue_caps else {
        return UeSecurityCapabilities {
            encryption_algorithms: 0xE000, // EEA1 + EEA2 + EEA3
            integrity_algorithms: 0xE000,  // EIA1 + EIA2 + EIA3
        };
    };
    let mut enc = 0u16;
    let mut int = 0u16;
    // TS 36.413 §9.2.1.40: bit 0 (0x8000) = EEA1/EIA1, bit 1 (0x4000) = EEA2/EIA2, bit 2 (0x2000) = EEA3/EIA3
    for bit_idx in 1..=7u8 {
        if caps.eea_supported(bit_idx) {
            enc |= 0x8000u16 >> (bit_idx - 1);
        }
        if caps.eia_supported(bit_idx) {
            int |= 0x8000u16 >> (bit_idx - 1);
        }
    }
    UeSecurityCapabilities {
        encryption_algorithms: enc,
        integrity_algorithms: int,
    }
}

fn s1ap_nr_sec_caps_from_nas(
    nr: mme_nas::UeAdditionalSecurityCapability,
) -> NrUeSecurityCapabilities {
    // TS 36.413 §9.2.1.125: bit 0 (0x8000) = 5G-EA1/5G-IA1, bit 1 = 5G-EA2/5G-IA2, bit 2 = 5G-EA3/5G-IA3
    NrUeSecurityCapabilities {
        nr_encryption_algorithms: nr.nr_encryption_algorithms() << 1,
        nr_integrity_algorithms: nr.nr_integrity_algorithms() << 1,
    }
}

fn build_ue_ambr(dl: u64, ul: u64) -> UeAggregateMaximumBitrate {
    let (base_dl, ext_dl) = if dl > MAX_BIT_RATE {
        (MAX_BIT_RATE, Some(dl.min(MAX_EXTENDED_BIT_RATE)))
    } else {
        (dl, None)
    };
    let (base_ul, ext_ul) = if ul > MAX_BIT_RATE {
        (MAX_BIT_RATE, Some(ul.min(MAX_EXTENDED_BIT_RATE)))
    } else {
        (ul, None)
    };
    UeAggregateMaximumBitrate::with_extended(base_dl, base_ul, ext_dl, ext_ul)
}

fn transport_addr_from_ip(ip: IpAddr) -> TransportLayerAddress {
    match ip {
        IpAddr::V4(v4) => TransportLayerAddress::from_ipv4(v4),
        IpAddr::V6(v6) => TransportLayerAddress::from_ipv6(v6),
    }
}

fn ip_from_transport_addr(addr: &TransportLayerAddress) -> Option<IpAddr> {
    if let Some(v4) = addr.as_ipv4() {
        Some(IpAddr::V4(v4))
    } else {
        addr.as_ipv6().map(IpAddr::V6)
    }
}

fn to_ipv4_for_pcap(ip: IpAddr) -> Ipv4Addr {
    match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
    }
}

fn ct_slice_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_s1ap_ue_ids(pdu: &S1apPdu) -> (Option<u32>, Option<u32>) {
    let mut mme_id = pdu
        .find_ie(ProtocolIeId::MmeUeS1apId)
        .and_then(|f| f.value.as_typed())
        .and_then(|ie| match ie {
            S1apIe::MmeUeS1apId(v) => Some(*v),
            _ => None,
        });
    let mut enb_id = pdu
        .find_ie(ProtocolIeId::EnbUeS1apId)
        .and_then(|f| f.value.as_typed())
        .and_then(|ie| match ie {
            S1apIe::EnbUeS1apId(v) => Some(*v),
            _ => None,
        });

    if mme_id.is_none() {
        if let Some(S1apIe::UeS1apIds(ids)) = pdu
            .find_ie(ProtocolIeId::UeS1apIds)
            .and_then(|f| f.value.as_typed())
        {
            match *ids {
                UeS1apIds::UeS1apIdPair(pair) => {
                    mme_id = Some(pair.mme_ue_s1ap_id);
                    enb_id = Some(pair.enb_ue_s1ap_id);
                }
                UeS1apIds::MmeUeS1apId(id) => {
                    mme_id = Some(id);
                }
            }
        }
    }

    (mme_id, enb_id)
}

fn peek_nas_msg_type_from_s1ap(pdu: &S1apPdu) -> Option<u8> {
    let nas_bytes = pdu
        .find_ie(ProtocolIeId::NasPdu)
        .and_then(|f| f.value.as_typed())
        .and_then(|ie| match ie {
            S1apIe::NasPdu(n) => Some(n.as_bytes()),
            _ => None,
        })?;
    if nas_bytes.len() < 2 {
        return None;
    }
    let sec_hdr = (nas_bytes[0] >> 4) & 0x0F;
    let pd = nas_bytes[0] & 0x0F;
    if pd == 0x07 && sec_hdr == 0 {
        Some(nas_bytes[1])
    } else if pd == 0x07 && (sec_hdr == 1 || sec_hdr == 3) && nas_bytes.len() >= 8 {
        Some(nas_bytes[7])
    } else {
        None
    }
}

fn build_erab_qos(bearer: &BearerContext) -> ERabLevelQosParameters {
    build_erab_qos_from_params(
        bearer.qci,
        bearer.gbr_dl,
        bearer.gbr_ul,
        bearer.mbr_dl,
        bearer.mbr_ul,
    )
}

fn build_erab_qos_from_params(
    qci: Qci,
    gbr_dl: Option<u64>,
    gbr_ul: Option<u64>,
    mbr_dl: Option<u64>,
    mbr_ul: Option<u64>,
) -> ERabLevelQosParameters {
    let gbr_qos = if gbr_dl.is_some() || gbr_ul.is_some() || mbr_dl.is_some() || mbr_ul.is_some() {
        let g_dl = gbr_dl.unwrap_or(0).min(MAX_BIT_RATE);
        let g_ul = gbr_ul.unwrap_or(0).min(MAX_BIT_RATE);
        let m_dl = mbr_dl.unwrap_or(g_dl).max(g_dl).min(MAX_BIT_RATE);
        let m_ul = mbr_ul.unwrap_or(g_ul).max(g_ul).min(MAX_BIT_RATE);
        Some(GbrQosInfo {
            max_bitrate_dl: m_dl,
            max_bitrate_ul: m_ul,
            guaranteed_bitrate_dl: g_dl,
            guaranteed_bitrate_ul: g_ul,
        })
    } else {
        None
    };
    ERabLevelQosParameters {
        qci: qci.value(),
        arp_priority: 1,
        pre_emption_capability: false,
        pre_emption_vulnerability: true,
        gbr_qos,
    }
}

/// Encodes a bitrate in bps into a TS 24.008 §10.5.6.5 `(base_octet, ext_octet)` pair.
fn encode_nas_qos_bitrate(bps: u64) -> (u8, u8) {
    if bps == 0 {
        return (0xFF, 0x00);
    }
    let kbps = (bps / 1000).max(1);
    if kbps <= 63 {
        (kbps as u8, 0x00)
    } else if kbps <= 568 {
        let v = 0x40u64.saturating_add((kbps - 64) / 8);
        (v.min(0x7F) as u8, 0x00)
    } else if kbps <= 8640 {
        let v = 0x80u64.saturating_add((kbps - 576) / 64);
        (v.min(0xFE) as u8, 0x00)
    } else if kbps <= 16_000 {
        let ext = 0x01u64.saturating_add(kbps.saturating_sub(8700) / 100);
        (0xFE, ext.min(0x4A) as u8)
    } else if kbps <= 128_000 {
        let ext = 0x4Bu64.saturating_add((kbps - 16_000) / 1000);
        (0xFE, ext.min(0xBA) as u8)
    } else {
        let ext = 0xBBu64.saturating_add((kbps - 128_000) / 2000);
        (0xFE, ext.min(0xFA) as u8)
    }
}

fn build_nas_eps_qos(
    qci: Qci,
    gbr_dl: Option<u64>,
    gbr_ul: Option<u64>,
    mbr_dl: Option<u64>,
    mbr_ul: Option<u64>,
) -> EpsQualityOfService {
    if gbr_dl.is_none() && gbr_ul.is_none() && mbr_dl.is_none() && mbr_ul.is_none() {
        return EpsQualityOfService::non_gbr(qci.value());
    }
    let g_dl = gbr_dl.unwrap_or(0);
    let g_ul = gbr_ul.unwrap_or(0);
    let m_dl = mbr_dl.unwrap_or(g_dl).max(g_dl);
    let m_ul = mbr_ul.unwrap_or(g_ul).max(g_ul);

    let (m_ul_b, m_ul_e) = encode_nas_qos_bitrate(m_ul);
    let (m_dl_b, m_dl_e) = encode_nas_qos_bitrate(m_dl);
    let (g_ul_b, g_ul_e) = encode_nas_qos_bitrate(g_ul);
    let (g_dl_b, g_dl_e) = encode_nas_qos_bitrate(g_dl);

    let needs_ext = m_ul_e != 0 || m_dl_e != 0 || g_ul_e != 0 || g_dl_e != 0;
    EpsQualityOfService {
        qci: qci.value(),
        bitrates: Some(EpsQosBitrates {
            max_ul: m_ul_b,
            max_dl: m_dl_b,
            guaranteed_ul: g_ul_b,
            guaranteed_dl: g_dl_b,
        }),
        bitrates_ext: needs_ext.then_some(EpsQosBitrates {
            max_ul: m_ul_e,
            max_dl: m_dl_e,
            guaranteed_ul: g_ul_e,
            guaranteed_dl: g_dl_e,
        }),
        bitrates_ext2: None,
    }
}

fn s1ap_pdu_name(pdu: &S1apPdu) -> &'static str {
    match (pdu.choice(), pdu.procedure()) {
        (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverPreparation)) => {
            "HandoverRequired"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::HandoverPreparation)) => {
            "HandoverCommand"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::HandoverPreparation)) => {
            "HandoverPreparationFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverResourceAllocation)) => {
            "HandoverRequest"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::HandoverResourceAllocation)) => {
            "HandoverRequestAcknowledge"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::HandoverResourceAllocation)) => {
            "HandoverFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverNotification)) => {
            "HandoverNotify"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::PathSwitchRequest)) => {
            "PathSwitchRequest"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::PathSwitchRequest)) => {
            "PathSwitchRequestAcknowledge"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::HandoverCancel)) => "HandoverCancel",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::HandoverCancel)) => {
            "HandoverCancelAcknowledge"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabSetup)) => "E-RABSetupRequest",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabSetup)) => "E-RABSetupResponse",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabModify)) => "E-RABModifyRequest",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabModify)) => "E-RABModifyResponse",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabRelease)) => "E-RABReleaseCommand",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabRelease)) => "E-RABReleaseResponse",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabReleaseIndication)) => {
            "E-RABReleaseIndication"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::InitialContextSetup)) => {
            "InitialContextSetupRequest"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::InitialContextSetup)) => {
            "InitialContextSetupResponse"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::InitialContextSetup)) => {
            "InitialContextSetupFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::Paging)) => "Paging",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::DownlinkNasTransport)) => {
            "DownlinkNASTransport"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::InitialUeMessage)) => "InitialUEMessage",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::UplinkNasTransport)) => {
            "UplinkNASTransport"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::Reset)) => "Reset",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::Reset)) => "ResetAcknowledge",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ErrorIndication)) => "ErrorIndication",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::NasNonDeliveryIndication)) => {
            "NASNonDeliveryIndication"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::S1Setup)) => "S1SetupRequest",
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::S1Setup)) => "S1SetupResponse",
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::S1Setup)) => "S1SetupFailure",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextReleaseRequest)) => {
            "UEContextReleaseRequest"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextModification)) => {
            "UEContextModificationRequest"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::UeContextModification)) => {
            "UEContextModificationResponse"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::UeContextModification)) => {
            "UEContextModificationFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::UeCapabilityInfoIndication)) => {
            "UECapabilityInfoIndication"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::UeContextRelease)) => {
            "UEContextReleaseCommand"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::UeContextRelease)) => {
            "UEContextReleaseComplete"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::EnbStatusTransfer)) => {
            "ENBStatusTransfer"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::MmeStatusTransfer)) => {
            "MMEStatusTransfer"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::EnbConfigurationUpdate)) => {
            "ENBConfigurationUpdate"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::EnbConfigurationUpdate)) => {
            "ENBConfigurationUpdateAcknowledge"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::EnbConfigurationUpdate)) => {
            "ENBConfigurationUpdateFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::MmeConfigurationUpdate)) => {
            "MMEConfigurationUpdate"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::MmeConfigurationUpdate)) => {
            "MMEConfigurationUpdateAcknowledge"
        }
        (PduChoice::UnsuccessfulOutcome, Some(ProcedureCode::MmeConfigurationUpdate)) => {
            "MMEConfigurationUpdateFailure"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::OverloadStart)) => "OverloadStart",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::OverloadStop)) => "OverloadStop",
        (PduChoice::InitiatingMessage, Some(ProcedureCode::ERabModificationIndication)) => {
            "E-RABModificationIndication"
        }
        (PduChoice::SuccessfulOutcome, Some(ProcedureCode::ERabModificationIndication)) => {
            "E-RABModificationConfirm"
        }
        (PduChoice::InitiatingMessage, Some(ProcedureCode::SecondaryRatDataUsageReport)) => {
            "SecondaryRATDataUsageReport"
        }
        _ => "S1AP-PDU",
    }
}

fn plain_nas_name(msg: &PlainNasMessage) -> &'static str {
    match msg {
        PlainNasMessage::Emm(emm) => match emm {
            EmmMessage::AttachRequest(_) => "AttachRequest",
            EmmMessage::AttachAccept(_) => "AttachAccept",
            EmmMessage::AttachComplete(_) => "AttachComplete",
            EmmMessage::AttachReject(_) => "AttachReject",
            EmmMessage::DetachRequestMo(_) => "DetachRequestMo",
            EmmMessage::DetachRequestMt(_) => "DetachRequestMt",
            EmmMessage::DetachAccept => "DetachAccept",
            EmmMessage::TrackingAreaUpdateRequest(_) => "TrackingAreaUpdateRequest",
            EmmMessage::TrackingAreaUpdateAccept(_) => "TrackingAreaUpdateAccept",
            EmmMessage::TrackingAreaUpdateComplete => "TrackingAreaUpdateComplete",
            EmmMessage::TrackingAreaUpdateReject(_) => "TrackingAreaUpdateReject",
            EmmMessage::ServiceRequest { .. } => "ServiceRequest",
            EmmMessage::ServiceReject(_) => "ServiceReject",
            EmmMessage::AuthenticationRequest { .. } => "AuthenticationRequest",
            EmmMessage::AuthenticationResponse { .. } => "AuthenticationResponse",
            EmmMessage::AuthenticationReject => "AuthenticationReject",
            EmmMessage::AuthenticationFailure { .. } => "AuthenticationFailure",
            EmmMessage::SecurityModeCommand(_) => "SecurityModeCommand",
            EmmMessage::SecurityModeComplete(_) => "SecurityModeComplete",
            EmmMessage::SecurityModeReject(_) => "SecurityModeReject",
            EmmMessage::IdentityRequest(_) => "IdentityRequest",
            EmmMessage::IdentityResponse(_) => "IdentityResponse",
            EmmMessage::EmmStatus(_) => "EmmStatus",
        },
        PlainNasMessage::Esm(esm) => match esm {
            EsmMessage::PdnConnectivityRequest(_) => "PdnConnectivityRequest",
            EsmMessage::PdnConnectivityReject(_) => "PdnConnectivityReject",
            EsmMessage::ActivateDefaultEpsBearerContextRequest(_) => {
                "ActivateDefaultEpsBearerContextRequest"
            }
            EsmMessage::ActivateDefaultEpsBearerContextAccept(_) => {
                "ActivateDefaultEpsBearerContextAccept"
            }
            EsmMessage::ActivateDefaultEpsBearerContextReject(_) => {
                "ActivateDefaultEpsBearerContextReject"
            }
            EsmMessage::ActivateDedicatedEpsBearerContextRequest(_) => {
                "ActivateDedicatedEpsBearerContextRequest"
            }
            EsmMessage::ActivateDedicatedEpsBearerContextAccept(_) => {
                "ActivateDedicatedEpsBearerContextAccept"
            }
            EsmMessage::ActivateDedicatedEpsBearerContextReject(_) => {
                "ActivateDedicatedEpsBearerContextReject"
            }
            EsmMessage::EsmInformationRequest(_) => "EsmInformationRequest",
            EsmMessage::EsmInformationResponse(_) => "EsmInformationResponse",
            EsmMessage::DeactivateEpsBearerContextRequest(_) => {
                "DeactivateEpsBearerContextRequest"
            }
            EsmMessage::DeactivateEpsBearerContextAccept(_) => "DeactivateEpsBearerContextAccept",
        },
    }
}

fn nas_msg_type_name(msg_type: u8) -> &'static str {
    match msg_type {
        emm_msg_type::ATTACH_REQUEST => "AttachRequest",
        emm_msg_type::ATTACH_ACCEPT => "AttachAccept",
        emm_msg_type::ATTACH_COMPLETE => "AttachComplete",
        emm_msg_type::ATTACH_REJECT => "AttachReject",
        emm_msg_type::DETACH_REQUEST => "DetachRequest",
        emm_msg_type::DETACH_ACCEPT => "DetachAccept",
        emm_msg_type::TRACKING_AREA_UPDATE_REQUEST => "TrackingAreaUpdateRequest",
        emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT => "TrackingAreaUpdateAccept",
        emm_msg_type::TRACKING_AREA_UPDATE_COMPLETE => "TrackingAreaUpdateComplete",
        emm_msg_type::TRACKING_AREA_UPDATE_REJECT => "TrackingAreaUpdateReject",
        emm_msg_type::SERVICE_REJECT => "ServiceReject",
        emm_msg_type::AUTHENTICATION_REQUEST => "AuthenticationRequest",
        emm_msg_type::AUTHENTICATION_RESPONSE => "AuthenticationResponse",
        emm_msg_type::AUTHENTICATION_REJECT => "AuthenticationReject",
        emm_msg_type::IDENTITY_REQUEST => "IdentityRequest",
        emm_msg_type::IDENTITY_RESPONSE => "IdentityResponse",
        emm_msg_type::AUTHENTICATION_FAILURE => "AuthenticationFailure",
        emm_msg_type::SECURITY_MODE_COMMAND => "SecurityModeCommand",
        emm_msg_type::SECURITY_MODE_COMPLETE => "SecurityModeComplete",
        emm_msg_type::SECURITY_MODE_REJECT => "SecurityModeReject",
        emm_msg_type::EMM_STATUS => "EmmStatus",
        esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST => {
            "ActivateDefaultEpsBearerContextRequest"
        }
        esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST => {
            "ActivateDedicatedEpsBearerContextRequest"
        }
        esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_ACCEPT => {
            "ActivateDedicatedEpsBearerContextAccept"
        }
        esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST => {
            "DeactivateEpsBearerContextRequest"
        }
        esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT => "DeactivateEpsBearerContextAccept",
        0xc9 => "ModifyEpsBearerContextRequest",
        _ => "NAS",
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::sync::Arc;
    use std::time::Duration;

    use mme_common::{Ebi, Imsi, MmeConfig, Qci, Teid};
    use mme_gtpu::{
        build_ipv4_icmp_echo_request, GtpuPacket, GtpuUserPlane, TunnelEntry, UserPlaneMode,
    };
    use tokio::net::UdpSocket;

    use super::MmeEngine;

    fn make_engine_config(pcap_dir: &std::path::Path, gtpu_mode: &str) -> MmeConfig {
        let toml = format!(
            r#"
[mme]
name = "mme-gtpu-pcap-test"
plmn = {{ mcc = "001", mnc = "01" }}
mmegi = 32768
mmec = 1
relative_capacity = 255
supported_tacs = [1]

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
ciphering_order = ["EEA2", "EEA0"]
integrity_order = ["EIA2", "EIA0"]

[api]
bind_addr = "127.0.0.1:8080"
enable_web_ui = false

[pcap]
enabled = true
output_dir = "{}"
gtpu_mode = "{}"

[subscribers]
file = "config/subscribers.csv"
"#,
            pcap_dir.display().to_string().replace('\\', "\\\\"),
            gtpu_mode
        );
        MmeConfig::from_toml_str(&toml).expect("valid config")
    }

    #[tokio::test]
    async fn gtpu_pcap_mirror_records_control_and_gpdu_packets() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-engine-gtpu-pcap-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        // 1. ControlOnly (config gtpu_mode = "headers_only"): records Echo Req/Resp (2 control pkts), drops G-PDU
        {
            let gtpu = Arc::new(
                GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .expect("bind gtpu"),
            );
            let gtpu_addr = gtpu.local_addr().expect("gtpu local_addr");
            let engine = MmeEngine::new(
                make_engine_config(&tmp_dir, "headers_only"),
                vec![],
                Arc::clone(&gtpu),
            )
            .expect("new engine");

            let session = engine
                .pcap()
                .start_session("s1u_control_only")
                .expect("start pcap");

            let peer = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind peer");
            let peer_addr = peer.local_addr().expect("peer addr");

            // Install tunnel so G-PDU ICMP Echo is processed & replied to
            let ul_teid = Teid(0x0000_0101);
            gtpu.tunnels()
                .create_tunnel(TunnelEntry::new(
                    ul_teid,
                    peer_addr,
                    Teid(0x0000_0202),
                    IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2)),
                    Imsi::new("001010000000001").expect("imsi"),
                    Ebi::DEFAULT,
                    Qci::DEFAULT_INTERNET,
                    UserPlaneMode::BuiltinGenerator,
                ))
                .expect("create tunnel");

            // Send GTP-U Echo Request (control) and receive Echo Response (control)
            let echo_req = GtpuPacket::echo_request(1).encode();
            peer.send_to(&echo_req, gtpu_addr).await.expect("send echo");
            let mut buf = [0u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("echo resp timeout")
                .expect("echo resp recv");

            // Send GTP-U G-PDU (user-plane data) -> should be filtered out in ControlOnly
            let icmp_req = build_ipv4_icmp_echo_request(
                Ipv4Addr::new(10, 45, 0, 2),
                Ipv4Addr::new(8, 8, 8, 8),
                1,
                1,
                b"ping",
            )
            .expect("build icmp");
            let gpdu = GtpuPacket::g_pdu(ul_teid, icmp_req).encode();
            peer.send_to(&gpdu, gtpu_addr).await.expect("send gpdu");
            let _ = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("icmp reply timeout")
                .expect("icmp reply recv");

            let stats = engine
                .pcap()
                .stop_session(&session.id)
                .await
                .expect("stop pcap");
            assert_eq!(
                stats.gtpu_packets, 2,
                "ControlOnly mode must record Echo Request + Echo Response (2) and filter G-PDUs"
            );
            gtpu.shutdown().await;
        }

        // 2. Full (config gtpu_mode = "full" -> PcapGtpuMode::All): records Echo Req/Resp + G-PDU Req/Resp (4 pkts)
        {
            let gtpu = Arc::new(
                GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                    .await
                    .expect("bind gtpu"),
            );
            let gtpu_addr = gtpu.local_addr().expect("gtpu local_addr");
            let engine = MmeEngine::new(
                make_engine_config(&tmp_dir, "full"),
                vec![],
                Arc::clone(&gtpu),
            )
            .expect("new engine");

            let session = engine.pcap().start_session("s1u_full").expect("start pcap");

            let peer = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind peer");
            let peer_addr = peer.local_addr().expect("peer addr");

            let ul_teid = Teid(0x0000_0303);
            gtpu.tunnels()
                .create_tunnel(TunnelEntry::new(
                    ul_teid,
                    peer_addr,
                    Teid(0x0000_0404),
                    IpAddr::V4(Ipv4Addr::new(10, 45, 0, 3)),
                    Imsi::new("001010000000002").expect("imsi"),
                    Ebi::DEFAULT,
                    Qci::DEFAULT_INTERNET,
                    UserPlaneMode::BuiltinGenerator,
                ))
                .expect("create tunnel");

            let echo_req = GtpuPacket::echo_request(2).encode();
            peer.send_to(&echo_req, gtpu_addr).await.expect("send echo");
            let mut buf = [0u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("echo resp timeout")
                .expect("echo resp recv");

            let icmp_req = build_ipv4_icmp_echo_request(
                Ipv4Addr::new(10, 45, 0, 3),
                Ipv4Addr::new(8, 8, 8, 8),
                2,
                1,
                b"ping-full",
            )
            .expect("build icmp");
            let gpdu = GtpuPacket::g_pdu(ul_teid, icmp_req).encode();
            peer.send_to(&gpdu, gtpu_addr).await.expect("send gpdu");
            let _ = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .expect("icmp reply timeout")
                .expect("icmp reply recv");

            let stats = engine
                .pcap()
                .stop_session(&session.id)
                .await
                .expect("stop pcap");
            assert_eq!(
                stats.gtpu_packets, 4,
                "Full mode must record Echo Req + Echo Resp + UL G-PDU + DL G-PDU (4)"
            );
            gtpu.shutdown().await;
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    fn seed_attached_ue_with_flow(
        engine: &MmeEngine,
        enb_id: &str,
        imsi_str: &str,
        enb_ue_s1ap_id: u32,
        peer_udp_addr: SocketAddr,
        flow_id: u32,
        bps: u64,
    ) -> (mme_common::MmeUeS1apId, Teid, Ipv4Addr) {
        use crate::context::{BearerContext, EmmState, UeContext};
        use mme_common::{EnbUeS1apId, Guti, MmeUeS1apId, PlmnId};
        use mme_gtpu::{RateMode, TrafficFlowConfig, TrafficProtocol};
        use std::sync::atomic::Ordering;

        let mme_ue_id = MmeUeS1apId(engine.next_mme_ue_id.fetch_add(1, Ordering::Relaxed));
        let enb_ue_id = EnbUeS1apId::new(enb_ue_s1ap_id).expect("valid enb_ue_s1ap_id");
        let imsi = Imsi::new(imsi_str).expect("valid imsi");
        let m_tmsi = engine.next_m_tmsi.fetch_add(1, Ordering::Relaxed);
        let guti = Guti {
            plmn: PlmnId::parse("001", "01").expect("plmn"),
            mmegi: 32768,
            mmec: 1,
            m_tmsi,
        };
        let ue_ip = engine.ip_pool().allocate().expect("allocate UE IP");
        let ul_teid = engine.gtpu().tunnels().allocate_teid();
        let dl_teid = Teid(0x5000_0000 | flow_id);

        engine
            .gtpu()
            .tunnels()
            .create_tunnel(TunnelEntry::new(
                ul_teid,
                peer_udp_addr,
                dl_teid,
                IpAddr::V4(ue_ip),
                imsi.clone(),
                Ebi::DEFAULT,
                Qci::DEFAULT_INTERNET,
                UserPlaneMode::BuiltinGenerator,
            ))
            .expect("create GTP-U tunnel");

        engine
            .gtpu()
            .start_flow(TrafficFlowConfig {
                flow_id,
                target_ul_teid: ul_teid,
                protocol: TrafficProtocol::Udp,
                payload_size: 128,
                rate_mode: RateMode::Cbr { bps },
                duration_ms: None,
                src_ip: Ipv4Addr::new(10, 200, 0, 1),
                src_port: 5201,
                dst_port: 5202,
                echo_loopback: false,
            })
            .expect("start traffic flow");

        let ue_ctx = UeContext {
            mme_ue_s1ap_id: mme_ue_id,
            enb_ue_s1ap_id: enb_ue_id,
            enb_id: enb_id.to_string(),
            stream_id: 1,
            imsi: imsi.clone(),
            guti,
            emm_state: EmmState::RegisteredConnected,
            ue_ip: Some(ue_ip),
            kasme: None,
            kenb: None,
            nh: None,
            ncc: 0,
            nas_sec: None,
            dcnr_capable: false,
            nr_sec_caps: None,
            ue_sec_caps: None,
            ue_radio_capability: None,
            last_tai: None,
            last_ecgi: None,
            bearers: vec![BearerContext {
                ebi: Ebi::DEFAULT,
                qci: Qci::DEFAULT_INTERNET,
                ul_teid,
                dl_addr: Some(peer_udp_addr),
                dl_teid: Some(dl_teid),
                is_endc_sgnb: false,
                gbr_dl: None,
                gbr_ul: None,
                mbr_dl: None,
                mbr_ul: None,
            }],
            pending_auth: None,
            pending_handover: None,
            secondary_rat_usage_ul: 0,
            secondary_rat_usage_dl: 0,
            detach_pending_release: false,
        };

        engine.ue_by_imsi.insert(imsi, mme_ue_id);
        engine.ue_by_stmsi.insert(guti.s_tmsi(), mme_ue_id);
        engine
            .ue_by_enb_pair
            .insert((enb_id.to_string(), enb_ue_id), mme_ue_id);
        engine.ues.insert(mme_ue_id, ue_ctx);

        (mme_ue_id, ul_teid, ue_ip)
    }

    fn build_s1_setup_pdu(macro_enb_id: u32, name: &str) -> mme_s1ap::S1apPdu {
        use mme_common::PlmnId;
        use mme_s1ap::{EnbId, GlobalEnbId, PagingDrx, S1SetupRequest, SupportedTaItem};

        let plmn = PlmnId::parse("001", "01").expect("plmn");
        S1SetupRequest {
            global_enb_id: GlobalEnbId {
                plmn,
                enb_id: EnbId::Macro(macro_enb_id),
            },
            enb_name: Some(name.to_string()),
            supported_tas: vec![SupportedTaItem {
                tac: 1,
                broadcast_plmns: vec![plmn],
            }],
            default_paging_drx: PagingDrx::V64,
        }
        .to_pdu()
    }

    #[tokio::test]
    async fn disconnect_enb_cleans_up_ues_ips_tunnels_and_traffic_flows() {
        use crate::context::EnbState;
        use mme_s1ap::{PduChoice, ProcedureCode, S1apPdu};
        use mme_transport::{
            MemoryHub, SctpAssociation, SctpMessage, UserspaceSctpClient, UserspaceSctpConfig,
            UserspaceSctpListener,
        };
        use tokio::sync::watch;

        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-engine-bug01-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );
        let engine = MmeEngine::new(
            make_engine_config(&tmp_dir, "off"),
            vec![],
            Arc::clone(&gtpu),
        )
        .expect("new engine");

        let peer_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind peer udp");
        let peer_udp_addr = peer_udp.local_addr().expect("peer udp addr");

        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 36412));
        let enb_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 40001));
        let listener =
            UserspaceSctpListener::bind(hub.bind(mme_addr), UserspaceSctpConfig::default())
                .expect("bind SCTP listener");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine_serve = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = engine_serve
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        let client = UserspaceSctpClient::connect(
            hub.bind(enb_addr),
            mme_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect eNB SCTP");

        // Complete S1Setup
        let setup_wire = build_s1_setup_pdu(0x0019b, "eNB-BUG01")
            .encode()
            .expect("encode S1SetupRequest");
        client
            .send(SctpMessage::s1ap(0, setup_wire))
            .await
            .expect("send S1SetupRequest");
        let resp_msg = tokio::time::timeout(Duration::from_secs(2), client.recv())
            .await
            .expect("S1SetupResponse timeout")
            .expect("S1SetupResponse recv");
        let resp_pdu = S1apPdu::decode(&resp_msg.payload).expect("decode S1SetupResponse");
        assert_eq!(resp_pdu.choice(), PduChoice::SuccessfulOutcome);
        assert_eq!(resp_pdu.procedure(), Some(ProcedureCode::S1Setup));

        let enb_id = engine.list_enbs()[0].enb_id.clone();
        assert_eq!(engine.list_enbs()[0].state, EnbState::Operational);

        // Seed two attached UEs with allocated IPs, GTP-U tunnels, and live traffic flows
        // (both low-rate async and high-rate dedicated OS thread flows)
        let _ = seed_attached_ue_with_flow(
            &engine,
            &enb_id,
            "001010000001001",
            10,
            peer_udp_addr,
            1001,
            400_000,
        );
        let _ = seed_attached_ue_with_flow(
            &engine,
            &enb_id,
            "001010000001002",
            11,
            peer_udp_addr,
            1002,
            60_000_000,
        );

        assert_eq!(engine.list_enbs()[0].ue_count, 2);
        assert_eq!(engine.list_ues().len(), 2);
        assert_eq!(engine.ip_pool().allocated_count(), 2);
        assert_eq!(engine.gtpu().tunnels().len(), 2);
        assert_eq!(engine.gtpu().list_flows().len(), 2);

        // Disconnect eNB -> MUST clean up ALL UEs, IPs, tunnels, and active traffic flows!
        engine
            .disconnect_enb(&enb_id, true)
            .await
            .expect("disconnect_enb");

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while engine.list_enbs()[0].state != EnbState::Disconnected
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let enbs = engine.list_enbs();
        assert_eq!(enbs.len(), 1);
        assert_eq!(enbs[0].state, EnbState::Disconnected);
        assert_eq!(enbs[0].ue_count, 0, "enb.ue_count must be 0 after disconnect");
        assert!(engine.list_ues().is_empty(), "all UEs must be cleaned up");
        assert_eq!(
            engine.ip_pool().allocated_count(),
            0,
            "all UE IPs must be released back to IpPool"
        );
        assert!(
            engine.gtpu().tunnels().is_empty(),
            "all GTP-U tunnels must be removed"
        );
        assert!(
            engine.gtpu().list_flows().is_empty(),
            "all traffic flows must be stopped & removed"
        );

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn rapid_reconnect_supersedes_old_assoc_without_clobbering_new_enb_or_ues() {
        use crate::context::EnbState;
        use mme_s1ap::{PduChoice, ProcedureCode, S1apPdu};
        use mme_transport::{
            MemoryHub, SctpAssociation, SctpMessage, UserspaceSctpClient, UserspaceSctpConfig,
            UserspaceSctpListener,
        };
        use tokio::sync::watch;

        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-engine-bug02-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );
        let engine = MmeEngine::new(
            make_engine_config(&tmp_dir, "off"),
            vec![],
            Arc::clone(&gtpu),
        )
        .expect("new engine");

        let peer_udp = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind peer udp");
        let peer_udp_addr = peer_udp.local_addr().expect("peer udp addr");

        let hub = Arc::new(MemoryHub::new());
        let mme_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 1), 36412));
        let enb_addr_1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 2), 40010));
        let enb_addr_2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 1, 2), 40011));
        let listener =
            UserspaceSctpListener::bind(hub.bind(mme_addr), UserspaceSctpConfig::default())
                .expect("bind SCTP listener");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine_serve = Arc::clone(&engine);
        let serve_task = tokio::spawn(async move {
            let _ = engine_serve
                .serve_listener(Box::new(listener), shutdown_rx)
                .await;
        });

        // 1. Association #1 connects & completes S1Setup for Macro eNB 0x0019b
        let client1 = UserspaceSctpClient::connect(
            hub.bind(enb_addr_1),
            mme_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect eNB assoc #1");
        let setup_wire = build_s1_setup_pdu(0x0019b, "eNB-RECONNECT")
            .encode()
            .expect("encode S1SetupRequest");
        client1
            .send(SctpMessage::s1ap(0, setup_wire.clone()))
            .await
            .expect("send S1Setup #1");
        let resp1 = tokio::time::timeout(Duration::from_secs(2), client1.recv())
            .await
            .expect("S1SetupResponse #1 timeout")
            .expect("S1SetupResponse #1 recv");
        assert_eq!(
            S1apPdu::decode(&resp1.payload)
                .expect("decode resp1")
                .procedure(),
            Some(ProcedureCode::S1Setup)
        );

        let enb_id = engine.list_enbs()[0].enb_id.clone();

        // Seed stale UE #1 on Association #1 (with IP, tunnel, flow)
        let _ = seed_attached_ue_with_flow(
            &engine,
            &enb_id,
            "001010000002001",
            20,
            peer_udp_addr,
            2001,
            400_000,
        );
        assert_eq!(engine.list_enbs()[0].ue_count, 1);
        assert_eq!(engine.ip_pool().allocated_count(), 1);
        assert_eq!(engine.gtpu().tunnels().len(), 1);
        assert_eq!(engine.gtpu().list_flows().len(), 1);

        // 2. Rapid reconnect: Association #2 connects & sends S1Setup for the SAME enb_id
        //    while Association #1 is still open!
        let client2 = UserspaceSctpClient::connect(
            hub.bind(enb_addr_2),
            mme_addr,
            UserspaceSctpConfig::default(),
        )
        .await
        .expect("connect eNB assoc #2");
        client2
            .send(SctpMessage::s1ap(0, setup_wire))
            .await
            .expect("send S1Setup #2");
        let resp2 = tokio::time::timeout(Duration::from_secs(2), client2.recv())
            .await
            .expect("S1SetupResponse #2 timeout")
            .expect("S1SetupResponse #2 recv");
        let resp2_pdu = S1apPdu::decode(&resp2.payload).expect("decode resp2");
        assert_eq!(resp2_pdu.choice(), PduChoice::SuccessfulOutcome);
        assert_eq!(resp2_pdu.procedure(), Some(ProcedureCode::S1Setup));

        // Stale UE #1 from Association #1 must already be wiped!
        assert!(
            engine.list_ues().is_empty(),
            "stale UE #1 must be cleaned up on S1Setup supersession"
        );
        assert_eq!(engine.ip_pool().allocated_count(), 0);
        assert!(engine.gtpu().tunnels().is_empty());
        assert!(engine.gtpu().list_flows().is_empty());

        // Immediately seed live UE #2 on the new Association #2
        let (_, _, ue2_ip) = seed_attached_ue_with_flow(
            &engine,
            &enb_id,
            "001010000002002",
            21,
            peer_udp_addr,
            2002,
            400_000,
        );

        // Wait for old Association #1 to observe ABORT and finish exiting its server task!
        let old_res = tokio::time::timeout(Duration::from_secs(2), client1.recv())
            .await
            .expect("old assoc #1 abort timeout");
        assert!(
            old_res.is_err(),
            "superseded association #1 must be aborted by MME"
        );
        // Allow old run_enb_association exit path to fully execute
        tokio::time::sleep(Duration::from_millis(50)).await;

        // 3. Verify old association exit NEVER clobbered new live eNB #2 or its UE #2!
        let enbs = engine.list_enbs();
        assert_eq!(enbs.len(), 1);
        assert_eq!(
            enbs[0].state,
            EnbState::Operational,
            "new eNB must remain Operational after old association exits"
        );
        assert_eq!(enbs[0].peer_addr, enb_addr_2);
        assert_eq!(enbs[0].ue_count, 1);

        let ues = engine.list_ues();
        assert_eq!(ues.len(), 1);
        assert_eq!(ues[0].imsi.as_str(), "001010000002002");
        assert_eq!(ues[0].ue_ip, Some(ue2_ip));
        assert_eq!(engine.ip_pool().allocated_count(), 1);
        assert_eq!(engine.gtpu().tunnels().len(), 1);
        assert_eq!(engine.gtpu().list_flows().len(), 1);

        // 4. Clean disconnect of live Association #2 cleans up UE #2 completely
        engine
            .disconnect_enb(&enb_id, false)
            .await
            .expect("graceful disconnect assoc #2");
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while engine.list_enbs()[0].state != EnbState::Disconnected
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(engine.list_enbs()[0].state, EnbState::Disconnected);
        assert_eq!(engine.list_enbs()[0].ue_count, 0);
        assert!(engine.list_ues().is_empty());
        assert_eq!(engine.ip_pool().allocated_count(), 0);
        assert!(engine.gtpu().tunnels().is_empty());
        assert!(engine.gtpu().list_flows().is_empty());

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn recent_events_ring_buffer_eviction_and_querying() {
        use super::{RECENT_EVENTS_CAPACITY, SignalingEvent};

        let tmp_dir = std::env::temp_dir().join(format!(
            "mme-engine-ringbuf-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let gtpu = Arc::new(
            GtpuUserPlane::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .await
                .expect("bind gtpu"),
        );
        let engine = MmeEngine::new(
            make_engine_config(&tmp_dir, "off"),
            vec![],
            Arc::clone(&gtpu),
        )
        .expect("new engine");

        assert!(engine.recent_events(None, 100).is_empty());

        let total = RECENT_EVENTS_CAPACITY + 25;
        for idx in 0..total {
            engine.emit_event(SignalingEvent {
                seq: 0,
                timestamp_ns: 0,
                topic: "s1ap".to_string(),
                direction: "UL".to_string(),
                layer: "S1AP".to_string(),
                enb_id: Some("0x00101".to_string()),
                imsi: None,
                mme_ue_s1ap_id: None,
                enb_ue_s1ap_id: None,
                s1ap_procedure: Some("S1SetupRequest".to_string()),
                nas_msg: None,
                summary: format!("event-{idx}"),
                fault_applied: None,
                raw_hex: None,
            });
        }

        // limit == 0 returns empty
        assert!(engine.recent_events(None, 0).is_empty());

        // Capped to RECENT_EVENTS_CAPACITY with oldest 25 evicted, strictly ascending seq
        let all = engine.recent_events(None, 1000);
        assert_eq!(all.len(), RECENT_EVENTS_CAPACITY);
        assert_eq!(all[0].seq, 26);
        assert_eq!(all[RECENT_EVENTS_CAPACITY - 1].seq, total as u64);
        assert!(all.windows(2).all(|w| w[0].seq < w[1].seq));

        // limit smaller than buffer returns the most recent entries in ascending order
        let tail = engine.recent_events(None, 5);
        let tail_seqs: Vec<u64> = tail.iter().map(|e| e.seq).collect();
        let expected_tail: Vec<u64> = ((total as u64 - 4)..=(total as u64)).collect();
        assert_eq!(tail_seqs, expected_tail);

        // since_seq returns only strictly newer events
        let newer = engine.recent_events(Some(total as u64 - 3), 100);
        let newer_seqs: Vec<u64> = newer.iter().map(|e| e.seq).collect();
        assert_eq!(
            newer_seqs,
            vec![total as u64 - 2, total as u64 - 1, total as u64]
        );
        assert!(engine.recent_events(Some(total as u64), 100).is_empty());

        gtpu.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
