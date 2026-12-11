//! eNB association, UE EMM, and E-RAB bearer runtime context models and serializable summaries.

use std::net::{Ipv4Addr, SocketAddr};

use bytes::Bytes;
use mme_common::{
    CipheringAlgorithm, Ebi, EnbUeS1apId, Guti, Imsi, IntegrityAlgorithm, MmeUeS1apId, PlmnId, Qci,
    Tai, Teid,
};
use mme_nas::{
    EpsAttachType, NasSecurityState, UeAdditionalSecurityCapability, UeNetworkCapability,
};
use mme_s1ap::{EutranCgi, GlobalEnbId, HandoverType, S1apPdu};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Lifecycle state of an eNB S1-MME association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnbState {
    /// SCTP association established, awaiting `S1SetupRequest`.
    Connected,
    /// `S1SetupResponse` transmitted; ready for UE signaling.
    Operational,
    /// SCTP association closed or aborted.
    Disconnected,
}

/// Outbound command queued by [`crate::MmeEngine`] into a per-eNB SCTP writer loop.
#[derive(Debug, Clone)]
pub enum OutboundSctpCmd {
    /// Send a downlink `S1apPdu` through the DL fault pipeline and PCAP recorder.
    SendPdu {
        stream_id: u16,
        pdu: S1apPdu,
        imsi: Option<String>,
        nas_msg_type: Option<u8>,
        nas_msg_name: Option<String>,
        plain_nas_for_pcap: Option<(Vec<u8>, String)>,
        summary: Option<String>,
    },
    /// Gracefully terminate the SCTP association via `SHUTDOWN`.
    Shutdown,
    /// Immediately terminate the SCTP association with an `ABORT` chunk.
    Abort(Option<Bytes>),
}

/// Serializable status snapshot of a connected or historical eNB association.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnbSummary {
    pub enb_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_enb_id: Option<GlobalEnbId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enb_name: Option<String>,
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub state: EnbState,
    pub supported_tacs: Vec<u16>,
    pub supported_plmns: Vec<PlmnId>,
    pub ue_count: usize,
}

/// Live handle to an eNB association stored in [`crate::MmeEngine`].
#[derive(Debug, Clone)]
pub struct EnbHandle {
    pub assoc_id: u64,
    pub enb_id: String,
    pub global_enb_id: Option<GlobalEnbId>,
    pub enb_name: Option<String>,
    pub peer_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub state: EnbState,
    pub supported_tacs: Vec<u16>,
    pub supported_plmns: Vec<PlmnId>,
    pub outbound_streams: u16,
    pub outbound_tx: mpsc::Sender<OutboundSctpCmd>,
}

impl EnbHandle {
    /// Builds a serializable [`EnbSummary`] with the current count of attached UEs.
    pub fn summary(&self, ue_count: usize) -> EnbSummary {
        EnbSummary {
            enb_id: self.enb_id.clone(),
            global_enb_id: self.global_enb_id,
            enb_name: self.enb_name.clone(),
            peer_addr: self.peer_addr,
            local_addr: self.local_addr,
            state: self.state,
            supported_tacs: self.supported_tacs.clone(),
            supported_plmns: self.supported_plmns.clone(),
            ue_count,
        }
    }
}

/// 3GPP TS 24.301 EPS Mobility Management (EMM) FSM state for a UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmmState {
    /// No active EMM registration.
    Deregistered,
    /// `AuthenticationRequest` transmitted; awaiting `AuthenticationResponse` or `AuthenticationFailure`.
    AuthPending,
    /// `SecurityModeCommand` transmitted; awaiting `SecurityModeComplete`.
    SecurityModePending,
    /// `InitialContextSetupRequest(AttachAccept)` transmitted; awaiting `InitialContextSetupResponse` + `AttachComplete`.
    RegisteredInit,
    /// UE is registered and has an active S1 signaling connection (ECM-CONNECTED).
    RegisteredConnected,
    /// UE is registered with S1 connection released (ECM-IDLE, reachable via Paging).
    RegisteredIdle,
}

/// Runtime state of an EPS Bearer / E-RAB and its associated S1-U GTP-U tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BearerContext {
    /// EPS Bearer Identity (`5..=15`).
    pub ebi: Ebi,
    /// QoS Class Identifier (`1..=255`).
    pub qci: Qci,
    /// Local MME/SGW S1-U uplink TEID registered in `mme-gtpu`.
    pub ul_teid: Teid,
    /// Current downlink GTP-U endpoint (`MeNB` or `SgNB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dl_addr: Option<SocketAddr>,
    /// Current downlink peer TEID (`MeNB` or `SgNB`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dl_teid: Option<Teid>,
    /// `true` once EN-DC Option 3x (`E-RABModificationIndication`) has switched DL traffic to SgNB.
    pub is_endc_sgnb: bool,
    /// Optional Guaranteed Bit Rate (DL, bps) for GBR bearers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gbr_dl: Option<u64>,
    /// Optional Guaranteed Bit Rate (UL, bps) for GBR bearers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gbr_ul: Option<u64>,
    /// Optional Maximum Bit Rate (DL, bps) for GBR bearers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbr_dl: Option<u64>,
    /// Optional Maximum Bit Rate (UL, bps) for GBR bearers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbr_ul: Option<u64>,
}

/// Pending Dual-eNB S1 Handover preparation/execution state held on a [`UeContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHandover {
    pub source_enb_id: String,
    pub source_enb_ue_s1ap_id: EnbUeS1apId,
    pub source_stream_id: u16,
    pub target_enb_id: String,
    pub target_enb_ue_s1ap_id: Option<EnbUeS1apId>,
    pub target_stream_id: u16,
    pub admitted_bearers: Vec<(Ebi, SocketAddr, Teid)>,
    pub handover_type: HandoverType,
    pub next_nh: [u8; 32],
    pub next_ncc: u8,
}

/// Pending EPS AKA authentication and attach procedure parameters held until `SecurityModeComplete`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuth {
    pub rand: [u8; 16],
    pub xres: Vec<u8>,
    pub kasme: [u8; 32],
    pub pdn_pti: u8,
    pub apn: Option<String>,
    pub ksi: u8,
    pub attach_type: EpsAttachType,
    pub resync_attempts: u8,
}

/// Complete live UE control-plane context maintained inside [`crate::MmeEngine`].
#[derive(Debug, Clone)]
pub struct UeContext {
    pub mme_ue_s1ap_id: MmeUeS1apId,
    pub enb_ue_s1ap_id: EnbUeS1apId,
    pub enb_id: String,
    pub stream_id: u16,
    pub imsi: Imsi,
    pub guti: Guti,
    pub emm_state: EmmState,
    pub ue_ip: Option<Ipv4Addr>,
    pub kasme: Option<[u8; 32]>,
    pub kenb: Option<[u8; 32]>,
    pub nh: Option<[u8; 32]>,
    pub ncc: u8,
    pub nas_sec: Option<NasSecurityState>,
    pub dcnr_capable: bool,
    pub nr_sec_caps: Option<UeAdditionalSecurityCapability>,
    pub ue_sec_caps: Option<UeNetworkCapability>,
    pub ue_radio_capability: Option<Bytes>,
    pub last_tai: Option<Tai>,
    pub last_ecgi: Option<EutranCgi>,
    pub bearers: Vec<BearerContext>,
    pub pending_auth: Option<PendingAuth>,
    pub pending_handover: Option<PendingHandover>,
    pub secondary_rat_usage_ul: u64,
    pub secondary_rat_usage_dl: u64,
    pub detach_pending_release: bool,
}

impl UeContext {
    /// Builds a serializable [`UeSummary`] snapshot suitable for REST/WS inspection.
    pub fn summary(&self) -> UeSummary {
        UeSummary {
            mme_ue_s1ap_id: self.mme_ue_s1ap_id,
            enb_ue_s1ap_id: self.enb_ue_s1ap_id,
            enb_id: self.enb_id.clone(),
            imsi: self.imsi.clone(),
            guti: self.guti,
            emm_state: self.emm_state,
            ue_ip: self.ue_ip,
            ciphering_algo: self.nas_sec.as_ref().map(|s| s.ciphering),
            integrity_algo: self.nas_sec.as_ref().map(|s| s.integrity),
            ul_nas_count: self.nas_sec.as_ref().map(|s| s.ul_count),
            dl_nas_count: self.nas_sec.as_ref().map(|s| s.dl_count),
            dcnr_capable: self.dcnr_capable,
            ncc: self.ncc,
            bearers: self.bearers.clone(),
            secondary_rat_usage_ul: self.secondary_rat_usage_ul,
            secondary_rat_usage_dl: self.secondary_rat_usage_dl,
        }
    }
}

/// Serializable point-in-time snapshot of a UE context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UeSummary {
    pub mme_ue_s1ap_id: MmeUeS1apId,
    pub enb_ue_s1ap_id: EnbUeS1apId,
    pub enb_id: String,
    pub imsi: Imsi,
    pub guti: Guti,
    pub emm_state: EmmState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ue_ip: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphering_algo: Option<CipheringAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_algo: Option<IntegrityAlgorithm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ul_nas_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dl_nas_count: Option<u32>,
    pub dcnr_capable: bool,
    pub ncc: u8,
    pub bearers: Vec<BearerContext>,
    #[serde(default)]
    pub secondary_rat_usage_ul: u64,
    #[serde(default)]
    pub secondary_rat_usage_dl: u64,
}
