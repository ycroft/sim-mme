//! 3GPP TS 24.301 §8.2 EPS Mobility Management (EMM) messages and bit-level codec.

use bytes::{BufMut, Bytes, BytesMut};
use mme_common::{PlmnId, Tai};
use serde::{Deserialize, Serialize};

use crate::error::NasError;
use crate::esm::EsmMessage;
use crate::ies::{
    DetachType, EmmCause, EpsAttachResult, EpsAttachType, EpsMobileIdentity,
    EpsNetworkFeatureSupport, EpsUpdateResult, EpsUpdateType, GprsTimer, IdentityType,
    NasSecurityAlgorithms, ProtocolDiscriminator, SecurityHeaderType, TaiList,
    UeAdditionalSecurityCapability, UeNetworkCapability, UeSecurityCapability,
};
use crate::reader::{put_lv, put_lve, put_tlv, put_tlve, NasReader};

/// EMM message type identifiers per TS 24.301 Table 9.8.1.
pub mod emm_msg_type {
    pub const ATTACH_REQUEST: u8 = 0x41;
    pub const ATTACH_ACCEPT: u8 = 0x42;
    pub const ATTACH_COMPLETE: u8 = 0x43;
    pub const ATTACH_REJECT: u8 = 0x44;
    pub const DETACH_REQUEST: u8 = 0x45;
    pub const DETACH_ACCEPT: u8 = 0x46;
    pub const TRACKING_AREA_UPDATE_REQUEST: u8 = 0x48;
    pub const TRACKING_AREA_UPDATE_ACCEPT: u8 = 0x49;
    pub const TRACKING_AREA_UPDATE_COMPLETE: u8 = 0x4a;
    pub const TRACKING_AREA_UPDATE_REJECT: u8 = 0x4b;
    pub const SERVICE_REJECT: u8 = 0x4e;
    pub const AUTHENTICATION_REQUEST: u8 = 0x52;
    pub const AUTHENTICATION_RESPONSE: u8 = 0x53;
    pub const AUTHENTICATION_REJECT: u8 = 0x54;
    pub const IDENTITY_REQUEST: u8 = 0x55;
    pub const IDENTITY_RESPONSE: u8 = 0x56;
    pub const AUTHENTICATION_FAILURE: u8 = 0x5c;
    pub const SECURITY_MODE_COMMAND: u8 = 0x5d;
    pub const SECURITY_MODE_COMPLETE: u8 = 0x5e;
    pub const SECURITY_MODE_REJECT: u8 = 0x5f;
    pub const EMM_STATUS: u8 = 0x60;
}

/// Attach Request (`0x41`, UE -> MME, TS 24.301 §8.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachRequest {
    pub attach_type: EpsAttachType,
    /// 4-bit NAS Key Set Identifier (`bit 3 = TSC`, `bits 0..2 = eKSI`; `7` = no key available).
    pub ksi: u8,
    pub mobile_identity: EpsMobileIdentity,
    pub ue_network_capability: UeNetworkCapability,
    /// Raw encoded inner ESM message (typically `PDN Connectivity Request`).
    pub esm_message_container: Vec<u8>,
    pub old_p_tmsi_signature: Option<[u8; 3]>,
    pub additional_guti: Option<EpsMobileIdentity>,
    pub last_visited_registered_tai: Option<Tai>,
    pub drx_parameter: Option<[u8; 2]>,
    pub ms_network_capability: Option<Vec<u8>>,
    pub old_lai: Option<[u8; 5]>,
    pub tmsi_status: Option<u8>,
    pub ms_classmark_2: Option<Vec<u8>>,
    pub ms_classmark_3: Option<Vec<u8>>,
    pub supported_codecs: Option<Vec<u8>>,
    pub additional_update_type: Option<u8>,
    pub voice_domain_preference: Option<Vec<u8>>,
    pub device_properties: Option<u8>,
    pub old_guti_type: Option<u8>,
    pub ms_network_feature_support: Option<u8>,
    pub ue_additional_security_capability: Option<UeAdditionalSecurityCapability>,
}

impl AttachRequest {
    /// Decodes the nested `ESM Message Container` as an [`EsmMessage`].
    pub fn decode_esm(&self) -> Result<EsmMessage, NasError> {
        EsmMessage::decode(&self.esm_message_container)
    }
}

/// Attach Accept (`0x42`, MME -> UE, TS 24.301 §8.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachAccept {
    pub attach_result: EpsAttachResult,
    pub t3412: GprsTimer,
    pub tai_list: TaiList,
    /// Raw encoded inner ESM message (typically `Activate Default EPS Bearer Context Request`).
    pub esm_message_container: Vec<u8>,
    pub guti: Option<EpsMobileIdentity>,
    pub location_area_id: Option<[u8; 5]>,
    pub ms_identity: Option<Vec<u8>>,
    pub emm_cause: Option<EmmCause>,
    pub t3402: Option<GprsTimer>,
    pub t3423: Option<GprsTimer>,
    pub equivalent_plmns: Option<Vec<PlmnId>>,
    pub emergency_number_list: Option<Vec<u8>>,
    pub eps_network_feature_support: Option<EpsNetworkFeatureSupport>,
    pub additional_update_result: Option<u8>,
    pub t3412_extended: Option<GprsTimer>,
}

impl AttachAccept {
    /// Decodes the nested `ESM Message Container` as an [`EsmMessage`].
    pub fn decode_esm(&self) -> Result<EsmMessage, NasError> {
        EsmMessage::decode(&self.esm_message_container)
    }
}

/// Attach Complete (`0x43`, UE -> MME, TS 24.301 §8.2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachComplete {
    /// Raw encoded inner ESM message (typically `Activate Default EPS Bearer Context Accept`).
    pub esm_message_container: Vec<u8>,
}

impl AttachComplete {
    /// Decodes the nested `ESM Message Container` as an [`EsmMessage`].
    pub fn decode_esm(&self) -> Result<EsmMessage, NasError> {
        EsmMessage::decode(&self.esm_message_container)
    }
}

/// Attach Reject (`0x44`, MME -> UE, TS 24.301 §8.2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachReject {
    pub emm_cause: EmmCause,
    pub esm_message_container: Option<Vec<u8>>,
    pub t3346: Option<GprsTimer>,
    pub t3402: Option<GprsTimer>,
}

/// UE-originating Detach Request (`0x45`, UE -> MME, TS 24.301 §8.2.11.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachRequestMo {
    pub detach_type: DetachType,
    pub ksi: u8,
    pub mobile_identity: EpsMobileIdentity,
}

/// Network-originating Detach Request (`0x45`, MME -> UE, TS 24.301 §8.2.11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetachRequestMt {
    pub detach_type: DetachType,
    pub emm_cause: Option<EmmCause>,
}

/// Tracking Area Update Request (`0x48`, UE -> MME, TS 24.301 §8.2.29).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackingAreaUpdateRequest {
    pub eps_update_type: EpsUpdateType,
    pub ksi: u8,
    pub old_guti: EpsMobileIdentity,
    pub non_current_native_ksi: Option<u8>,
    pub gprs_ciphering_key_seq_num: Option<u8>,
    pub old_p_tmsi_signature: Option<[u8; 3]>,
    pub additional_guti: Option<EpsMobileIdentity>,
    pub nonce_ue: Option<[u8; 4]>,
    pub ue_network_capability: Option<UeNetworkCapability>,
    pub last_visited_registered_tai: Option<Tai>,
    pub drx_parameter: Option<[u8; 2]>,
    pub ue_radio_capability_info_update_needed: Option<bool>,
    pub eps_bearer_context_status: Option<u16>,
    pub ms_network_capability: Option<Vec<u8>>,
    pub old_lai: Option<[u8; 5]>,
    pub tmsi_status: Option<u8>,
    pub additional_update_type: Option<u8>,
    pub voice_domain_preference: Option<Vec<u8>>,
    pub old_guti_type: Option<u8>,
    pub device_properties: Option<u8>,
    pub ms_network_feature_support: Option<u8>,
    pub ue_additional_security_capability: Option<UeAdditionalSecurityCapability>,
}

/// Tracking Area Update Accept (`0x49`, MME -> UE, TS 24.301 §8.2.26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackingAreaUpdateAccept {
    pub eps_update_result: EpsUpdateResult,
    pub t3412: Option<GprsTimer>,
    pub guti: Option<EpsMobileIdentity>,
    pub tai_list: Option<TaiList>,
    pub eps_bearer_context_status: Option<u16>,
    pub location_area_id: Option<[u8; 5]>,
    pub ms_identity: Option<Vec<u8>>,
    pub emm_cause: Option<EmmCause>,
    pub t3402: Option<GprsTimer>,
    pub t3423: Option<GprsTimer>,
    pub equivalent_plmns: Option<Vec<PlmnId>>,
    pub emergency_number_list: Option<Vec<u8>>,
    pub eps_network_feature_support: Option<EpsNetworkFeatureSupport>,
    pub additional_update_result: Option<u8>,
    pub t3412_extended: Option<GprsTimer>,
}

/// Tracking Area Update Reject (`0x4b`, MME -> UE, TS 24.301 §8.2.28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackingAreaUpdateReject {
    pub emm_cause: EmmCause,
    pub t3346: Option<GprsTimer>,
}

/// Service Reject (`0x4e`, MME -> UE, TS 24.301 §8.2.24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReject {
    pub emm_cause: EmmCause,
    pub t3442: Option<GprsTimer>,
    pub t3346: Option<GprsTimer>,
}

/// Security Mode Command (`0x5d`, MME -> UE, TS 24.301 §8.2.20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityModeCommand {
    pub selected_algorithms: NasSecurityAlgorithms,
    pub ksi: u8,
    pub replayed_ue_security_capabilities: UeSecurityCapability,
    pub imeisv_request: Option<u8>,
    pub replayed_nonce_ue: Option<[u8; 4]>,
    pub nonce_mme: Option<[u8; 4]>,
    pub replayed_ue_additional_security_capability: Option<UeAdditionalSecurityCapability>,
}

/// Security Mode Complete (`0x5e`, UE -> MME, TS 24.301 §8.2.21).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityModeComplete {
    pub imeisv: Option<EpsMobileIdentity>,
    pub replayed_nas_message_container: Option<Vec<u8>>,
}

/// Security Mode Reject (`0x5f`, UE -> MME, TS 24.301 §8.2.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityModeReject {
    pub emm_cause: EmmCause,
}

/// Identity Request (`0x55`, MME -> UE, TS 24.301 §8.2.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRequest {
    pub identity_type: IdentityType,
}

/// Identity Response (`0x56`, UE -> MME, TS 24.301 §8.2.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResponse {
    pub mobile_identity: EpsMobileIdentity,
}

/// EMM Status (`0x60`, bidirectional, TS 24.301 §8.2.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmmStatus {
    pub emm_cause: EmmCause,
}

/// Strongly-typed 3GPP TS 24.301 EPS Mobility Management (EMM) message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmmMessage {
    AttachRequest(AttachRequest),
    AttachAccept(AttachAccept),
    AttachComplete(AttachComplete),
    AttachReject(AttachReject),
    DetachRequestMo(DetachRequestMo),
    DetachRequestMt(DetachRequestMt),
    DetachAccept,
    TrackingAreaUpdateRequest(TrackingAreaUpdateRequest),
    TrackingAreaUpdateAccept(TrackingAreaUpdateAccept),
    TrackingAreaUpdateComplete,
    TrackingAreaUpdateReject(TrackingAreaUpdateReject),
    /// Short-header Service Request (`SecHdr = 0xc`, 4 octets total, TS 24.301 §8.2.25).
    ServiceRequest {
        /// 3-bit KSI (`0..=7`).
        ksi: u8,
        /// 5-bit Short Sequence Number (`0..=31`).
        seq_num_short: u8,
        /// 16-bit Short MAC (2 LSB octets of 32-bit MAC-I).
        short_mac: [u8; 2],
    },
    ServiceReject(ServiceReject),
    /// Authentication Request (`0x52`, TS 24.301 §8.2.7).
    AuthenticationRequest {
        /// 4-bit NAS KSI (`TSC | eKSI`).
        ksi: u8,
        /// 128-bit RAND challenge.
        rand: [u8; 16],
        /// 128-bit AUTN token.
        autn: [u8; 16],
    },
    /// Authentication Response (`0x53`, TS 24.301 §8.2.8).
    AuthenticationResponse {
        /// Authentication response parameter RES (`4..=16` octets).
        res: Vec<u8>,
    },
    AuthenticationReject,
    /// Authentication Failure (`0x5c`, TS 24.301 §8.2.5).
    AuthenticationFailure {
        cause: EmmCause,
        /// Optional 14-octet AUTS parameter (TLV IEI `0x30`, present on `Synch failure` #21).
        auts: Option<[u8; 14]>,
    },
    SecurityModeCommand(SecurityModeCommand),
    SecurityModeComplete(SecurityModeComplete),
    SecurityModeReject(SecurityModeReject),
    IdentityRequest(IdentityRequest),
    IdentityResponse(IdentityResponse),
    EmmStatus(EmmStatus),
}

impl EmmMessage {
    /// Encodes this EMM message into wire bytes (plain `0x07` header, or `0xc7` for `ServiceRequest`).
    pub fn encode(&self) -> Result<Bytes, NasError> {
        if let Self::ServiceRequest {
            ksi,
            seq_num_short,
            short_mac,
        } = *self
        {
            if ksi > 0x07 {
                return Err(NasError::InvalidIeValue {
                    ie: "ServiceRequest KSI",
                    reason: format!("KSI {ksi} exceeds 3-bit range 0..=7"),
                });
            }
            if seq_num_short > 0x1F {
                return Err(NasError::InvalidIeValue {
                    ie: "ServiceRequest Short SN",
                    reason: format!("seq_num_short {seq_num_short} exceeds 5-bit range 0..=31"),
                });
            }
            let b0 =
                (SecurityHeaderType::ServiceRequest.as_u8() << 4) | ProtocolDiscriminator::Emm.as_u8();
            let b1 = (ksi << 5) | (seq_num_short & 0x1F);
            return Ok(Bytes::copy_from_slice(&[b0, b1, short_mac[0], short_mac[1]]));
        }

        let mut buf = BytesMut::with_capacity(64);
        buf.put_u8(
            (SecurityHeaderType::Plain.as_u8() << 4) | ProtocolDiscriminator::Emm.as_u8(),
        );

        match self {
            Self::AttachRequest(m) => {
                validate_ksi4(m.ksi)?;
                buf.put_u8(emm_msg_type::ATTACH_REQUEST);
                buf.put_u8(((m.ksi & 0x0F) << 4) | m.attach_type.as_u8());
                put_lv(&mut buf, "EPS mobile identity", &m.mobile_identity.to_bytes()?)?;
                validate_ue_net_cap(&m.ue_network_capability)?;
                put_lv(&mut buf, "UE network capability", &m.ue_network_capability.raw)?;
                put_lve(&mut buf, "ESM message container", &m.esm_message_container)?;
                if let Some(sig) = m.old_p_tmsi_signature {
                    buf.put_u8(0x19);
                    buf.put_slice(&sig);
                }
                if let Some(guti) = &m.additional_guti {
                    put_tlv(&mut buf, 0x50, "Additional GUTI", &guti.to_bytes()?)?;
                }
                if let Some(tai) = m.last_visited_registered_tai {
                    buf.put_u8(0x52);
                    buf.put_slice(&tai.to_bytes());
                }
                if let Some(drx) = m.drx_parameter {
                    buf.put_u8(0x5c);
                    buf.put_slice(&drx);
                }
                if let Some(ms_cap) = &m.ms_network_capability {
                    put_tlv(&mut buf, 0x31, "MS network capability", ms_cap)?;
                }
                if let Some(lai) = m.old_lai {
                    buf.put_u8(0x13);
                    buf.put_slice(&lai);
                }
                if let Some(ts) = m.tmsi_status {
                    buf.put_u8(0x90 | (ts & 0x01));
                }
                if let Some(cm2) = &m.ms_classmark_2 {
                    put_tlv(&mut buf, 0x11, "MS classmark 2", cm2)?;
                }
                if let Some(cm3) = &m.ms_classmark_3 {
                    put_tlv(&mut buf, 0x20, "MS classmark 3", cm3)?;
                }
                if let Some(codecs) = &m.supported_codecs {
                    put_tlv(&mut buf, 0x40, "Supported codecs", codecs)?;
                }
                if let Some(aut) = m.additional_update_type {
                    buf.put_u8(0xF0 | (aut & 0x0F));
                }
                if let Some(vdp) = &m.voice_domain_preference {
                    put_tlv(&mut buf, 0x5d, "Voice domain preference", vdp)?;
                }
                if let Some(dp) = m.device_properties {
                    buf.put_u8(0xD0 | (dp & 0x0F));
                }
                if let Some(ogt) = m.old_guti_type {
                    buf.put_u8(0xE0 | (ogt & 0x0F));
                }
                if let Some(mnfs) = m.ms_network_feature_support {
                    buf.put_u8(0xC0 | (mnfs & 0x0F));
                }
                if let Some(add_sec) = m.ue_additional_security_capability {
                    put_tlv(
                        &mut buf,
                        UeAdditionalSecurityCapability::IEI,
                        "UE additional security capability",
                        &add_sec.raw,
                    )?;
                }
            }
            Self::AttachAccept(m) => {
                buf.put_u8(emm_msg_type::ATTACH_ACCEPT);
                buf.put_u8(m.attach_result.as_u8());
                buf.put_u8(m.t3412.raw());
                put_lv(&mut buf, "TAI list", &m.tai_list.to_bytes()?)?;
                put_lve(&mut buf, "ESM message container", &m.esm_message_container)?;
                if let Some(guti) = &m.guti {
                    put_tlv(&mut buf, 0x50, "GUTI", &guti.to_bytes()?)?;
                }
                if let Some(lai) = m.location_area_id {
                    buf.put_u8(0x13);
                    buf.put_slice(&lai);
                }
                if let Some(ms_id) = &m.ms_identity {
                    put_tlv(&mut buf, 0x23, "MS identity", ms_id)?;
                }
                if let Some(cause) = m.emm_cause {
                    buf.put_u8(0x53);
                    buf.put_u8(cause.code());
                }
                if let Some(t3402) = m.t3402 {
                    buf.put_u8(0x17);
                    buf.put_u8(t3402.raw());
                }
                if let Some(t3423) = m.t3423 {
                    buf.put_u8(0x59);
                    buf.put_u8(t3423.raw());
                }
                if let Some(plmns) = &m.equivalent_plmns {
                    let encoded = encode_plmn_list(plmns);
                    put_tlv(&mut buf, 0x4a, "Equivalent PLMNs", &encoded)?;
                }
                if let Some(eml) = &m.emergency_number_list {
                    put_tlv(&mut buf, 0x34, "Emergency number list", eml)?;
                }
                if let Some(nfs) = m.eps_network_feature_support {
                    put_tlv(
                        &mut buf,
                        EpsNetworkFeatureSupport::IEI,
                        "EPS network feature support",
                        &nfs.to_bytes(),
                    )?;
                }
                if let Some(aur) = m.additional_update_result {
                    buf.put_u8(0xF0 | (aur & 0x0F));
                }
                if let Some(t3412_ext) = m.t3412_extended {
                    put_tlv(&mut buf, 0x5e, "T3412 extended value", &[t3412_ext.raw()])?;
                }
            }
            Self::AttachComplete(m) => {
                buf.put_u8(emm_msg_type::ATTACH_COMPLETE);
                put_lve(&mut buf, "ESM message container", &m.esm_message_container)?;
            }
            Self::AttachReject(m) => {
                buf.put_u8(emm_msg_type::ATTACH_REJECT);
                buf.put_u8(m.emm_cause.code());
                if let Some(esm) = &m.esm_message_container {
                    put_tlve(&mut buf, 0x78, "ESM message container", esm)?;
                }
                if let Some(t3346) = m.t3346 {
                    put_tlv(&mut buf, 0x5f, "T3346 value", &[t3346.raw()])?;
                }
                if let Some(t3402) = m.t3402 {
                    put_tlv(&mut buf, 0x16, "T3402 value", &[t3402.raw()])?;
                }
            }
            Self::DetachRequestMo(m) => {
                validate_ksi4(m.ksi)?;
                buf.put_u8(emm_msg_type::DETACH_REQUEST);
                buf.put_u8(((m.ksi & 0x0F) << 4) | m.detach_type.to_nibble());
                put_lv(&mut buf, "EPS mobile identity", &m.mobile_identity.to_bytes()?)?;
            }
            Self::DetachRequestMt(m) => {
                buf.put_u8(emm_msg_type::DETACH_REQUEST);
                buf.put_u8(m.detach_type.to_nibble() & 0x07);
                if let Some(cause) = m.emm_cause {
                    buf.put_u8(0x53);
                    buf.put_u8(cause.code());
                }
            }
            Self::DetachAccept => {
                buf.put_u8(emm_msg_type::DETACH_ACCEPT);
            }
            Self::TrackingAreaUpdateRequest(m) => {
                validate_ksi4(m.ksi)?;
                buf.put_u8(emm_msg_type::TRACKING_AREA_UPDATE_REQUEST);
                buf.put_u8(((m.ksi & 0x0F) << 4) | m.eps_update_type.to_nibble());
                put_lv(&mut buf, "Old GUTI", &m.old_guti.to_bytes()?)?;
                if let Some(nk) = m.non_current_native_ksi {
                    buf.put_u8(0xB0 | (nk & 0x0F));
                }
                if let Some(cksn) = m.gprs_ciphering_key_seq_num {
                    buf.put_u8(0x80 | (cksn & 0x07));
                }
                if let Some(sig) = m.old_p_tmsi_signature {
                    buf.put_u8(0x19);
                    buf.put_slice(&sig);
                }
                if let Some(guti) = &m.additional_guti {
                    put_tlv(&mut buf, 0x50, "Additional GUTI", &guti.to_bytes()?)?;
                }
                if let Some(nonce) = m.nonce_ue {
                    buf.put_u8(0x55);
                    buf.put_slice(&nonce);
                }
                if let Some(cap) = &m.ue_network_capability {
                    validate_ue_net_cap(cap)?;
                    put_tlv(&mut buf, 0x58, "UE network capability", &cap.raw)?;
                }
                if let Some(tai) = m.last_visited_registered_tai {
                    buf.put_u8(0x52);
                    buf.put_slice(&tai.to_bytes());
                }
                if let Some(drx) = m.drx_parameter {
                    buf.put_u8(0x5c);
                    buf.put_slice(&drx);
                }
                if let Some(urc) = m.ue_radio_capability_info_update_needed {
                    buf.put_u8(0xA0 | u8::from(urc));
                }
                if let Some(status) = m.eps_bearer_context_status {
                    put_tlv(
                        &mut buf,
                        0x57,
                        "EPS bearer context status",
                        &status.to_le_bytes(),
                    )?;
                }
                if let Some(ms_cap) = &m.ms_network_capability {
                    put_tlv(&mut buf, 0x31, "MS network capability", ms_cap)?;
                }
                if let Some(lai) = m.old_lai {
                    buf.put_u8(0x13);
                    buf.put_slice(&lai);
                }
                if let Some(ts) = m.tmsi_status {
                    buf.put_u8(0x90 | (ts & 0x01));
                }
                if let Some(aut) = m.additional_update_type {
                    buf.put_u8(0xF0 | (aut & 0x0F));
                }
                if let Some(vdp) = &m.voice_domain_preference {
                    put_tlv(&mut buf, 0x5d, "Voice domain preference", vdp)?;
                }
                if let Some(ogt) = m.old_guti_type {
                    buf.put_u8(0xE0 | (ogt & 0x0F));
                }
                if let Some(dp) = m.device_properties {
                    buf.put_u8(0xD0 | (dp & 0x0F));
                }
                if let Some(mnfs) = m.ms_network_feature_support {
                    buf.put_u8(0xC0 | (mnfs & 0x0F));
                }
                if let Some(add_sec) = m.ue_additional_security_capability {
                    put_tlv(
                        &mut buf,
                        UeAdditionalSecurityCapability::IEI,
                        "UE additional security capability",
                        &add_sec.raw,
                    )?;
                }
            }
            Self::TrackingAreaUpdateAccept(m) => {
                buf.put_u8(emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT);
                buf.put_u8(m.eps_update_result.as_u8());
                if let Some(t3412) = m.t3412 {
                    buf.put_u8(0x5a);
                    buf.put_u8(t3412.raw());
                }
                if let Some(guti) = &m.guti {
                    put_tlv(&mut buf, 0x50, "GUTI", &guti.to_bytes()?)?;
                }
                if let Some(tai_list) = &m.tai_list {
                    put_tlv(&mut buf, 0x54, "TAI list", &tai_list.to_bytes()?)?;
                }
                if let Some(status) = m.eps_bearer_context_status {
                    put_tlv(
                        &mut buf,
                        0x57,
                        "EPS bearer context status",
                        &status.to_le_bytes(),
                    )?;
                }
                if let Some(lai) = m.location_area_id {
                    buf.put_u8(0x13);
                    buf.put_slice(&lai);
                }
                if let Some(ms_id) = &m.ms_identity {
                    put_tlv(&mut buf, 0x23, "MS identity", ms_id)?;
                }
                if let Some(cause) = m.emm_cause {
                    buf.put_u8(0x53);
                    buf.put_u8(cause.code());
                }
                if let Some(t3402) = m.t3402 {
                    buf.put_u8(0x17);
                    buf.put_u8(t3402.raw());
                }
                if let Some(t3423) = m.t3423 {
                    buf.put_u8(0x59);
                    buf.put_u8(t3423.raw());
                }
                if let Some(plmns) = &m.equivalent_plmns {
                    let encoded = encode_plmn_list(plmns);
                    put_tlv(&mut buf, 0x4a, "Equivalent PLMNs", &encoded)?;
                }
                if let Some(eml) = &m.emergency_number_list {
                    put_tlv(&mut buf, 0x34, "Emergency number list", eml)?;
                }
                if let Some(nfs) = m.eps_network_feature_support {
                    put_tlv(
                        &mut buf,
                        EpsNetworkFeatureSupport::IEI,
                        "EPS network feature support",
                        &nfs.to_bytes(),
                    )?;
                }
                if let Some(aur) = m.additional_update_result {
                    buf.put_u8(0xF0 | (aur & 0x0F));
                }
                if let Some(t3412_ext) = m.t3412_extended {
                    put_tlv(&mut buf, 0x5e, "T3412 extended value", &[t3412_ext.raw()])?;
                }
            }
            Self::TrackingAreaUpdateComplete => {
                buf.put_u8(emm_msg_type::TRACKING_AREA_UPDATE_COMPLETE);
            }
            Self::TrackingAreaUpdateReject(m) => {
                buf.put_u8(emm_msg_type::TRACKING_AREA_UPDATE_REJECT);
                buf.put_u8(m.emm_cause.code());
                if let Some(t3346) = m.t3346 {
                    put_tlv(&mut buf, 0x5f, "T3346 value", &[t3346.raw()])?;
                }
            }
            Self::ServiceRequest { .. } => unreachable!(),
            Self::ServiceReject(m) => {
                buf.put_u8(emm_msg_type::SERVICE_REJECT);
                buf.put_u8(m.emm_cause.code());
                if let Some(t3442) = m.t3442 {
                    buf.put_u8(0x5b);
                    buf.put_u8(t3442.raw());
                }
                if let Some(t3346) = m.t3346 {
                    put_tlv(&mut buf, 0x5f, "T3346 value", &[t3346.raw()])?;
                }
            }
            Self::AuthenticationRequest { ksi, rand, autn } => {
                validate_ksi4(*ksi)?;
                buf.put_u8(emm_msg_type::AUTHENTICATION_REQUEST);
                buf.put_u8(*ksi & 0x0F);
                buf.put_slice(rand);
                put_lv(&mut buf, "AUTN", autn)?;
            }
            Self::AuthenticationResponse { res } => {
                if res.len() < 4 || res.len() > 16 {
                    return Err(NasError::InvalidLength {
                        ie: "Authentication response parameter RES",
                        len: res.len(),
                        min: 4,
                        max: 16,
                    });
                }
                buf.put_u8(emm_msg_type::AUTHENTICATION_RESPONSE);
                put_lv(&mut buf, "RES", res)?;
            }
            Self::AuthenticationReject => {
                buf.put_u8(emm_msg_type::AUTHENTICATION_REJECT);
            }
            Self::AuthenticationFailure { cause, auts } => {
                buf.put_u8(emm_msg_type::AUTHENTICATION_FAILURE);
                buf.put_u8(cause.code());
                if let Some(auts_bytes) = auts {
                    put_tlv(&mut buf, 0x30, "AUTS", auts_bytes)?;
                }
            }
            Self::SecurityModeCommand(m) => {
                validate_ksi4(m.ksi)?;
                if m.replayed_ue_security_capabilities.raw.len() < UeSecurityCapability::MIN_LEN
                    || m.replayed_ue_security_capabilities.raw.len() > UeSecurityCapability::MAX_LEN
                {
                    return Err(NasError::InvalidLength {
                        ie: "Replayed UE security capabilities",
                        len: m.replayed_ue_security_capabilities.raw.len(),
                        min: UeSecurityCapability::MIN_LEN,
                        max: UeSecurityCapability::MAX_LEN,
                    });
                }
                buf.put_u8(emm_msg_type::SECURITY_MODE_COMMAND);
                buf.put_u8(m.selected_algorithms.to_u8());
                buf.put_u8(m.ksi & 0x0F);
                put_lv(
                    &mut buf,
                    "Replayed UE security capabilities",
                    &m.replayed_ue_security_capabilities.raw,
                )?;
                if let Some(imeisv_req) = m.imeisv_request {
                    buf.put_u8(0xC0 | (imeisv_req & 0x07));
                }
                if let Some(nonce_ue) = m.replayed_nonce_ue {
                    buf.put_u8(0x55);
                    buf.put_slice(&nonce_ue);
                }
                if let Some(nonce_mme) = m.nonce_mme {
                    buf.put_u8(0x56);
                    buf.put_slice(&nonce_mme);
                }
                if let Some(add_sec) = m.replayed_ue_additional_security_capability {
                    put_tlv(
                        &mut buf,
                        UeAdditionalSecurityCapability::IEI,
                        "Replayed UE additional security capability",
                        &add_sec.raw,
                    )?;
                }
            }
            Self::SecurityModeComplete(m) => {
                buf.put_u8(emm_msg_type::SECURITY_MODE_COMPLETE);
                if let Some(imeisv) = &m.imeisv {
                    put_tlv(&mut buf, 0x23, "IMEISV", &imeisv.to_bytes()?)?;
                }
                if let Some(container) = &m.replayed_nas_message_container {
                    put_tlve(&mut buf, 0x79, "Replayed NAS message container", container)?;
                }
            }
            Self::SecurityModeReject(m) => {
                buf.put_u8(emm_msg_type::SECURITY_MODE_REJECT);
                buf.put_u8(m.emm_cause.code());
            }
            Self::IdentityRequest(m) => {
                buf.put_u8(emm_msg_type::IDENTITY_REQUEST);
                buf.put_u8(m.identity_type.as_u8());
            }
            Self::IdentityResponse(m) => {
                buf.put_u8(emm_msg_type::IDENTITY_RESPONSE);
                put_lv(&mut buf, "Mobile identity", &m.mobile_identity.to_bytes()?)?;
            }
            Self::EmmStatus(m) => {
                buf.put_u8(emm_msg_type::EMM_STATUS);
                buf.put_u8(m.emm_cause.code());
            }
        }
        Ok(buf.freeze())
    }

    /// Decodes a plain EMM message (`SecHdr = 0`) or short-header `ServiceRequest` (`SecHdr = 0xc`).
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let mut r = NasReader::new(wire);
        let b0 = r.read_u8("EMM header octet 1")?;
        let pd = ProtocolDiscriminator::from_u8(b0 & 0x0F)?;
        if pd != ProtocolDiscriminator::Emm {
            return Err(NasError::InvalidProtocolDiscriminator(b0 & 0x0F));
        }
        let sec_hdr = SecurityHeaderType::from_u8((b0 >> 4) & 0x0F)?;
        if sec_hdr == SecurityHeaderType::ServiceRequest {
            let ksi_sn = r.read_u8("Service Request KSI and SN")?;
            let short_mac = r.read_array::<2>("Service Request Short MAC")?;
            return Ok(Self::ServiceRequest {
                ksi: (ksi_sn >> 5) & 0x07,
                seq_num_short: ksi_sn & 0x1F,
                short_mac,
            });
        }
        if sec_hdr != SecurityHeaderType::Plain {
            return Err(NasError::SecurityContextMismatch {
                reason: format!(
                    "expected plain EMM or ServiceRequest header, got {sec_hdr:?}"
                ),
            });
        }

        let msg_type = r.read_u8("EMM message type")?;
        match msg_type {
            emm_msg_type::ATTACH_REQUEST => decode_attach_request(&mut r),
            emm_msg_type::ATTACH_ACCEPT => decode_attach_accept(&mut r),
            emm_msg_type::ATTACH_COMPLETE => {
                let esm_message_container = r.read_lve("Attach Complete ESM container")?.to_vec();
                Ok(Self::AttachComplete(AttachComplete {
                    esm_message_container,
                }))
            }
            emm_msg_type::ATTACH_REJECT => decode_attach_reject(&mut r),
            emm_msg_type::DETACH_REQUEST => decode_detach_request(&mut r),
            emm_msg_type::DETACH_ACCEPT => Ok(Self::DetachAccept),
            emm_msg_type::TRACKING_AREA_UPDATE_REQUEST => decode_tau_request(&mut r),
            emm_msg_type::TRACKING_AREA_UPDATE_ACCEPT => decode_tau_accept(&mut r),
            emm_msg_type::TRACKING_AREA_UPDATE_COMPLETE => Ok(Self::TrackingAreaUpdateComplete),
            emm_msg_type::TRACKING_AREA_UPDATE_REJECT => {
                let emm_cause = EmmCause(r.read_u8("TAU Reject EMM cause")?);
                let mut t3346 = None;
                while !r.is_empty() {
                    let iei = r.read_u8("TAU Reject IEI")?;
                    match iei {
                        0x5f => t3346 = Some(read_tlv_timer(&mut r, "T3346")?),
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::TrackingAreaUpdateReject(TrackingAreaUpdateReject {
                    emm_cause,
                    t3346,
                }))
            }
            emm_msg_type::SERVICE_REJECT => {
                let emm_cause = EmmCause(r.read_u8("Service Reject EMM cause")?);
                let mut t3442 = None;
                let mut t3346 = None;
                while !r.is_empty() {
                    let iei = r.read_u8("Service Reject IEI")?;
                    match iei {
                        0x5b => t3442 = Some(GprsTimer(r.read_u8("T3442")?)),
                        0x5f => t3346 = Some(read_tlv_timer(&mut r, "T3346")?),
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::ServiceReject(ServiceReject {
                    emm_cause,
                    t3442,
                    t3346,
                }))
            }
            emm_msg_type::AUTHENTICATION_REQUEST => {
                let ksi = r.read_u8("Auth Req NAS KSI")? & 0x0F;
                let rand = r.read_array::<16>("Auth Req RAND")?;
                let autn_slice = r.read_lv("Auth Req AUTN")?;
                if autn_slice.len() != 16 {
                    return Err(NasError::InvalidLength {
                        ie: "AUTN",
                        len: autn_slice.len(),
                        min: 16,
                        max: 16,
                    });
                }
                let mut autn = [0u8; 16];
                autn.copy_from_slice(autn_slice);
                Ok(Self::AuthenticationRequest { ksi, rand, autn })
            }
            emm_msg_type::AUTHENTICATION_RESPONSE => {
                let res = r.read_lv("Auth Resp RES")?.to_vec();
                if res.len() < 4 || res.len() > 16 {
                    return Err(NasError::InvalidLength {
                        ie: "Authentication response parameter RES",
                        len: res.len(),
                        min: 4,
                        max: 16,
                    });
                }
                Ok(Self::AuthenticationResponse { res })
            }
            emm_msg_type::AUTHENTICATION_REJECT => Ok(Self::AuthenticationReject),
            emm_msg_type::AUTHENTICATION_FAILURE => {
                let cause = EmmCause(r.read_u8("Auth Failure EMM cause")?);
                let mut auts = None;
                while !r.is_empty() {
                    let iei = r.read_u8("Auth Failure IEI")?;
                    match iei {
                        0x30 => {
                            let val = r.read_lv("AUTS")?;
                            if val.len() != 14 {
                                return Err(NasError::InvalidLength {
                                    ie: "AUTS",
                                    len: val.len(),
                                    min: 14,
                                    max: 14,
                                });
                            }
                            let mut arr = [0u8; 14];
                            arr.copy_from_slice(val);
                            auts = Some(arr);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::AuthenticationFailure { cause, auts })
            }
            emm_msg_type::SECURITY_MODE_COMMAND => decode_security_mode_command(&mut r),
            emm_msg_type::SECURITY_MODE_COMPLETE => decode_security_mode_complete(&mut r),
            emm_msg_type::SECURITY_MODE_REJECT => {
                let emm_cause = EmmCause(r.read_u8("Security Mode Reject EMM cause")?);
                Ok(Self::SecurityModeReject(SecurityModeReject { emm_cause }))
            }
            emm_msg_type::IDENTITY_REQUEST => {
                let identity_type = IdentityType::from_u8(r.read_u8("Identity Type")? & 0x0F)?;
                Ok(Self::IdentityRequest(IdentityRequest { identity_type }))
            }
            emm_msg_type::IDENTITY_RESPONSE => {
                let mobile_identity =
                    EpsMobileIdentity::from_bytes(r.read_lv("Identity Response Mobile ID")?)?;
                Ok(Self::IdentityResponse(IdentityResponse { mobile_identity }))
            }
            emm_msg_type::EMM_STATUS => {
                let emm_cause = EmmCause(r.read_u8("EMM Status cause")?);
                Ok(Self::EmmStatus(EmmStatus { emm_cause }))
            }
            other => Err(NasError::UnknownEmmMessageType(other)),
        }
    }
}

fn validate_ksi4(ksi: u8) -> Result<(), NasError> {
    if ksi > 0x0F {
        return Err(NasError::InvalidIeValue {
            ie: "NAS KSI",
            reason: format!("KSI {ksi} exceeds 4-bit range 0..=15"),
        });
    }
    Ok(())
}

fn validate_ue_net_cap(cap: &UeNetworkCapability) -> Result<(), NasError> {
    if cap.raw.len() < UeNetworkCapability::MIN_LEN || cap.raw.len() > UeNetworkCapability::MAX_LEN
    {
        return Err(NasError::InvalidLength {
            ie: "UE network capability",
            len: cap.raw.len(),
            min: UeNetworkCapability::MIN_LEN,
            max: UeNetworkCapability::MAX_LEN,
        });
    }
    Ok(())
}

fn read_tlv_timer(r: &mut NasReader<'_>, ie: &'static str) -> Result<GprsTimer, NasError> {
    let val = r.read_lv(ie)?;
    if val.len() != 1 {
        return Err(NasError::InvalidLength {
            ie,
            len: val.len(),
            min: 1,
            max: 1,
        });
    }
    Ok(GprsTimer(val[0]))
}

fn read_ue_add_sec_cap(r: &mut NasReader<'_>) -> Result<UeAdditionalSecurityCapability, NasError> {
    let val = r.read_lv("UE additional security capability")?;
    if val.len() != 4 {
        return Err(NasError::InvalidLength {
            ie: "UE additional security capability",
            len: val.len(),
            min: 4,
            max: 4,
        });
    }
    Ok(UeAdditionalSecurityCapability::new([
        val[0], val[1], val[2], val[3],
    ]))
}

fn encode_plmn_list(plmns: &[PlmnId]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plmns.len() * 3);
    for p in plmns {
        out.extend_from_slice(&p.to_tbcd_bytes());
    }
    out
}

fn decode_plmn_list(bytes: &[u8]) -> Result<Vec<PlmnId>, NasError> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(3) {
        return Err(NasError::InvalidIeValue {
            ie: "Equivalent PLMNs",
            reason: format!("length {} must be a positive multiple of 3", bytes.len()),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 3);
    for chunk in bytes.chunks_exact(3) {
        out.push(PlmnId::from_tbcd_bytes([chunk[0], chunk[1], chunk[2]])?);
    }
    Ok(out)
}

fn decode_attach_request(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let b2 = r.read_u8("Attach Request KSI/Attach Type")?;
    let attach_type = EpsAttachType::from_u8(b2 & 0x0F)?;
    let ksi = (b2 >> 4) & 0x0F;
    let mobile_identity =
        EpsMobileIdentity::from_bytes(r.read_lv("Attach Request EPS mobile identity")?)?;
    let ue_network_capability =
        UeNetworkCapability::new(r.read_lv("Attach Request UE network capability")?.to_vec())?;
    let esm_message_container = r
        .read_lve("Attach Request ESM message container")?
        .to_vec();

    let mut old_p_tmsi_signature = None;
    let mut additional_guti = None;
    let mut last_visited_registered_tai = None;
    let mut drx_parameter = None;
    let mut ms_network_capability = None;
    let mut old_lai = None;
    let mut tmsi_status = None;
    let mut ms_classmark_2 = None;
    let mut ms_classmark_3 = None;
    let mut supported_codecs = None;
    let mut additional_update_type = None;
    let mut voice_domain_preference = None;
    let mut device_properties = None;
    let mut old_guti_type = None;
    let mut ms_network_feature_support = None;
    let mut ue_additional_security_capability = None;

    while !r.is_empty() {
        let iei = r.read_u8("Attach Request optional IEI")?;
        match iei {
            0x19 => old_p_tmsi_signature = Some(r.read_array::<3>("Old P-TMSI signature")?),
            0x50 => {
                additional_guti = Some(EpsMobileIdentity::from_bytes(
                    r.read_lv("Additional GUTI")?,
                )?);
            }
            0x52 => {
                last_visited_registered_tai =
                    Some(Tai::from_bytes(r.read_array::<5>("Last visited TAI")?)?);
            }
            0x5c => drx_parameter = Some(r.read_array::<2>("DRX parameter")?),
            0x31 => ms_network_capability = Some(r.read_lv("MS network capability")?.to_vec()),
            0x13 => old_lai = Some(r.read_array::<5>("Old LAI")?),
            x if (x & 0xF0) == 0x90 => tmsi_status = Some(x & 0x01),
            0x11 => ms_classmark_2 = Some(r.read_lv("MS classmark 2")?.to_vec()),
            0x20 => ms_classmark_3 = Some(r.read_lv("MS classmark 3")?.to_vec()),
            0x40 => supported_codecs = Some(r.read_lv("Supported codecs")?.to_vec()),
            x if (x & 0xF0) == 0xF0 => additional_update_type = Some(x & 0x0F),
            0x5d => voice_domain_preference = Some(r.read_lv("Voice domain preference")?.to_vec()),
            x if (x & 0xF0) == 0xD0 => device_properties = Some(x & 0x0F),
            x if (x & 0xF0) == 0xE0 => old_guti_type = Some(x & 0x0F),
            x if (x & 0xF0) == 0xC0 => ms_network_feature_support = Some(x & 0x0F),
            UeAdditionalSecurityCapability::IEI => {
                ue_additional_security_capability = Some(read_ue_add_sec_cap(r)?);
            }
            other => r.skip_unknown_ie(other)?,
        }
    }

    Ok(EmmMessage::AttachRequest(AttachRequest {
        attach_type,
        ksi,
        mobile_identity,
        ue_network_capability,
        esm_message_container,
        old_p_tmsi_signature,
        additional_guti,
        last_visited_registered_tai,
        drx_parameter,
        ms_network_capability,
        old_lai,
        tmsi_status,
        ms_classmark_2,
        ms_classmark_3,
        supported_codecs,
        additional_update_type,
        voice_domain_preference,
        device_properties,
        old_guti_type,
        ms_network_feature_support,
        ue_additional_security_capability,
    }))
}

fn decode_attach_accept(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let attach_result = EpsAttachResult::from_u8(r.read_u8("Attach Accept result")? & 0x0F)?;
    let t3412 = GprsTimer(r.read_u8("Attach Accept T3412")?);
    let tai_list = TaiList::from_bytes(r.read_lv("Attach Accept TAI list")?)?;
    let esm_message_container = r.read_lve("Attach Accept ESM container")?.to_vec();

    let mut guti = None;
    let mut location_area_id = None;
    let mut ms_identity = None;
    let mut emm_cause = None;
    let mut t3402 = None;
    let mut t3423 = None;
    let mut equivalent_plmns = None;
    let mut emergency_number_list = None;
    let mut eps_network_feature_support = None;
    let mut additional_update_result = None;
    let mut t3412_extended = None;

    while !r.is_empty() {
        let iei = r.read_u8("Attach Accept optional IEI")?;
        match iei {
            0x50 => guti = Some(EpsMobileIdentity::from_bytes(r.read_lv("GUTI")?)?),
            0x13 => location_area_id = Some(r.read_array::<5>("LAI")?),
            0x23 => ms_identity = Some(r.read_lv("MS identity")?.to_vec()),
            0x53 => emm_cause = Some(EmmCause(r.read_u8("EMM cause")?)),
            0x17 => t3402 = Some(GprsTimer(r.read_u8("T3402")?)),
            0x59 => t3423 = Some(GprsTimer(r.read_u8("T3423")?)),
            0x4a => equivalent_plmns = Some(decode_plmn_list(r.read_lv("Equivalent PLMNs")?)?),
            0x34 => emergency_number_list = Some(r.read_lv("Emergency number list")?.to_vec()),
            EpsNetworkFeatureSupport::IEI => {
                eps_network_feature_support = Some(EpsNetworkFeatureSupport::from_bytes(
                    r.read_lv("EPS network feature support")?,
                )?);
            }
            x if (x & 0xF0) == 0xF0 => additional_update_result = Some(x & 0x0F),
            0x5e => t3412_extended = Some(read_tlv_timer(r, "T3412 extended")?),
            other => r.skip_unknown_ie(other)?,
        }
    }

    Ok(EmmMessage::AttachAccept(AttachAccept {
        attach_result,
        t3412,
        tai_list,
        esm_message_container,
        guti,
        location_area_id,
        ms_identity,
        emm_cause,
        t3402,
        t3423,
        equivalent_plmns,
        emergency_number_list,
        eps_network_feature_support,
        additional_update_result,
        t3412_extended,
    }))
}

fn decode_attach_reject(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let emm_cause = EmmCause(r.read_u8("Attach Reject EMM cause")?);
    let mut esm_message_container = None;
    let mut t3346 = None;
    let mut t3402 = None;
    while !r.is_empty() {
        let iei = r.read_u8("Attach Reject optional IEI")?;
        match iei {
            0x78 => esm_message_container = Some(r.read_lve("ESM message container")?.to_vec()),
            0x5f => t3346 = Some(read_tlv_timer(r, "T3346")?),
            0x16 => t3402 = Some(read_tlv_timer(r, "T3402")?),
            other => r.skip_unknown_ie(other)?,
        }
    }
    Ok(EmmMessage::AttachReject(AttachReject {
        emm_cause,
        esm_message_container,
        t3346,
        t3402,
    }))
}

fn decode_detach_request(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let b2 = r.read_u8("Detach Request KSI/Detach Type")?;
    let detach_type = DetachType::from_nibble(b2 & 0x0F)?;
    let ksi = (b2 >> 4) & 0x0F;

    // Distinguish MT (TS 24.301 §8.2.11.2: optional EMM cause TV 0x53, or 0 trailing bytes)
    // from MO (TS 24.301 §8.2.11.1: mandatory EPS mobile identity LV of length 4..=11).
    let rem = r.remaining_slice();
    if rem.is_empty() || rem[0] == 0x53 {
        let mut emm_cause = None;
        while !r.is_empty() {
            let iei = r.read_u8("Detach Request MT IEI")?;
            match iei {
                0x53 => emm_cause = Some(EmmCause(r.read_u8("EMM cause")?)),
                other => r.skip_unknown_ie(other)?,
            }
        }
        Ok(EmmMessage::DetachRequestMt(DetachRequestMt {
            detach_type: DetachType {
                switch_off: false,
                type_of_detach: detach_type.type_of_detach,
            },
            emm_cause,
        }))
    } else {
        let mobile_identity =
            EpsMobileIdentity::from_bytes(r.read_lv("Detach Request MO EPS mobile identity")?)?;
        Ok(EmmMessage::DetachRequestMo(DetachRequestMo {
            detach_type,
            ksi,
            mobile_identity,
        }))
    }
}

fn decode_tau_request(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let b2 = r.read_u8("TAU Request KSI/Update Type")?;
    let eps_update_type = EpsUpdateType::from_nibble(b2 & 0x0F)?;
    let ksi = (b2 >> 4) & 0x0F;
    let old_guti = EpsMobileIdentity::from_bytes(r.read_lv("TAU Request Old GUTI")?)?;

    let mut non_current_native_ksi = None;
    let mut gprs_ciphering_key_seq_num = None;
    let mut old_p_tmsi_signature = None;
    let mut additional_guti = None;
    let mut nonce_ue = None;
    let mut ue_network_capability = None;
    let mut last_visited_registered_tai = None;
    let mut drx_parameter = None;
    let mut ue_radio_capability_info_update_needed = None;
    let mut eps_bearer_context_status = None;
    let mut ms_network_capability = None;
    let mut old_lai = None;
    let mut tmsi_status = None;
    let mut additional_update_type = None;
    let mut voice_domain_preference = None;
    let mut old_guti_type = None;
    let mut device_properties = None;
    let mut ms_network_feature_support = None;
    let mut ue_additional_security_capability = None;

    while !r.is_empty() {
        let iei = r.read_u8("TAU Request optional IEI")?;
        match iei {
            x if (x & 0xF0) == 0xB0 => non_current_native_ksi = Some(x & 0x0F),
            x if (x & 0xF0) == 0x80 => gprs_ciphering_key_seq_num = Some(x & 0x07),
            0x19 => old_p_tmsi_signature = Some(r.read_array::<3>("Old P-TMSI signature")?),
            0x50 => {
                additional_guti = Some(EpsMobileIdentity::from_bytes(
                    r.read_lv("Additional GUTI")?,
                )?);
            }
            0x55 => nonce_ue = Some(r.read_array::<4>("NonceUE")?),
            0x58 => {
                ue_network_capability =
                    Some(UeNetworkCapability::new(r.read_lv("UE network capability")?.to_vec())?);
            }
            0x52 => {
                last_visited_registered_tai =
                    Some(Tai::from_bytes(r.read_array::<5>("Last visited TAI")?)?);
            }
            0x5c => drx_parameter = Some(r.read_array::<2>("DRX parameter")?),
            x if (x & 0xF0) == 0xA0 => {
                ue_radio_capability_info_update_needed = Some((x & 0x01) != 0);
            }
            0x57 => {
                let val = r.read_lv("EPS bearer context status")?;
                if val.len() != 2 {
                    return Err(NasError::InvalidLength {
                        ie: "EPS bearer context status",
                        len: val.len(),
                        min: 2,
                        max: 2,
                    });
                }
                eps_bearer_context_status = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            0x31 => ms_network_capability = Some(r.read_lv("MS network capability")?.to_vec()),
            0x13 => old_lai = Some(r.read_array::<5>("Old LAI")?),
            x if (x & 0xF0) == 0x90 => tmsi_status = Some(x & 0x01),
            x if (x & 0xF0) == 0xF0 => additional_update_type = Some(x & 0x0F),
            0x5d => voice_domain_preference = Some(r.read_lv("Voice domain preference")?.to_vec()),
            x if (x & 0xF0) == 0xE0 => old_guti_type = Some(x & 0x0F),
            x if (x & 0xF0) == 0xD0 => device_properties = Some(x & 0x0F),
            x if (x & 0xF0) == 0xC0 => ms_network_feature_support = Some(x & 0x0F),
            UeAdditionalSecurityCapability::IEI => {
                ue_additional_security_capability = Some(read_ue_add_sec_cap(r)?);
            }
            other => r.skip_unknown_ie(other)?,
        }
    }

    Ok(EmmMessage::TrackingAreaUpdateRequest(
        TrackingAreaUpdateRequest {
            eps_update_type,
            ksi,
            old_guti,
            non_current_native_ksi,
            gprs_ciphering_key_seq_num,
            old_p_tmsi_signature,
            additional_guti,
            nonce_ue,
            ue_network_capability,
            last_visited_registered_tai,
            drx_parameter,
            ue_radio_capability_info_update_needed,
            eps_bearer_context_status,
            ms_network_capability,
            old_lai,
            tmsi_status,
            additional_update_type,
            voice_domain_preference,
            old_guti_type,
            device_properties,
            ms_network_feature_support,
            ue_additional_security_capability,
        },
    ))
}

fn decode_tau_accept(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let eps_update_result = EpsUpdateResult::from_u8(r.read_u8("TAU Accept result")? & 0x0F)?;

    let mut t3412 = None;
    let mut guti = None;
    let mut tai_list = None;
    let mut eps_bearer_context_status = None;
    let mut location_area_id = None;
    let mut ms_identity = None;
    let mut emm_cause = None;
    let mut t3402 = None;
    let mut t3423 = None;
    let mut equivalent_plmns = None;
    let mut emergency_number_list = None;
    let mut eps_network_feature_support = None;
    let mut additional_update_result = None;
    let mut t3412_extended = None;

    while !r.is_empty() {
        let iei = r.read_u8("TAU Accept optional IEI")?;
        match iei {
            0x5a => t3412 = Some(GprsTimer(r.read_u8("T3412")?)),
            0x50 => guti = Some(EpsMobileIdentity::from_bytes(r.read_lv("GUTI")?)?),
            0x54 => tai_list = Some(TaiList::from_bytes(r.read_lv("TAI list")?)?),
            0x57 => {
                let val = r.read_lv("EPS bearer context status")?;
                if val.len() != 2 {
                    return Err(NasError::InvalidLength {
                        ie: "EPS bearer context status",
                        len: val.len(),
                        min: 2,
                        max: 2,
                    });
                }
                eps_bearer_context_status = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            0x13 => location_area_id = Some(r.read_array::<5>("LAI")?),
            0x23 => ms_identity = Some(r.read_lv("MS identity")?.to_vec()),
            0x53 => emm_cause = Some(EmmCause(r.read_u8("EMM cause")?)),
            0x17 => t3402 = Some(GprsTimer(r.read_u8("T3402")?)),
            0x59 => t3423 = Some(GprsTimer(r.read_u8("T3423")?)),
            0x4a => equivalent_plmns = Some(decode_plmn_list(r.read_lv("Equivalent PLMNs")?)?),
            0x34 => emergency_number_list = Some(r.read_lv("Emergency number list")?.to_vec()),
            EpsNetworkFeatureSupport::IEI => {
                eps_network_feature_support = Some(EpsNetworkFeatureSupport::from_bytes(
                    r.read_lv("EPS network feature support")?,
                )?);
            }
            x if (x & 0xF0) == 0xF0 => additional_update_result = Some(x & 0x0F),
            0x5e => t3412_extended = Some(read_tlv_timer(r, "T3412 extended")?),
            other => r.skip_unknown_ie(other)?,
        }
    }

    Ok(EmmMessage::TrackingAreaUpdateAccept(
        TrackingAreaUpdateAccept {
            eps_update_result,
            t3412,
            guti,
            tai_list,
            eps_bearer_context_status,
            location_area_id,
            ms_identity,
            emm_cause,
            t3402,
            t3423,
            equivalent_plmns,
            emergency_number_list,
            eps_network_feature_support,
            additional_update_result,
            t3412_extended,
        },
    ))
}

fn decode_security_mode_command(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let selected_algorithms =
        NasSecurityAlgorithms::from_u8(r.read_u8("Selected NAS security algorithms")?)?;
    let ksi = r.read_u8("Security Mode Command NAS KSI")? & 0x0F;
    let replayed_ue_security_capabilities = UeSecurityCapability::new(
        r.read_lv("Replayed UE security capabilities")?.to_vec(),
    )?;

    let mut imeisv_request = None;
    let mut replayed_nonce_ue = None;
    let mut nonce_mme = None;
    let mut replayed_ue_additional_security_capability = None;

    while !r.is_empty() {
        let iei = r.read_u8("Security Mode Command optional IEI")?;
        match iei {
            x if (x & 0xF0) == 0xC0 => imeisv_request = Some(x & 0x07),
            0x55 => replayed_nonce_ue = Some(r.read_array::<4>("Replayed nonceUE")?),
            0x56 => nonce_mme = Some(r.read_array::<4>("NonceMME")?),
            UeAdditionalSecurityCapability::IEI => {
                replayed_ue_additional_security_capability = Some(read_ue_add_sec_cap(r)?);
            }
            other => r.skip_unknown_ie(other)?,
        }
    }

    Ok(EmmMessage::SecurityModeCommand(SecurityModeCommand {
        selected_algorithms,
        ksi,
        replayed_ue_security_capabilities,
        imeisv_request,
        replayed_nonce_ue,
        nonce_mme,
        replayed_ue_additional_security_capability,
    }))
}

fn decode_security_mode_complete(r: &mut NasReader<'_>) -> Result<EmmMessage, NasError> {
    let mut imeisv = None;
    let mut replayed_nas_message_container = None;
    while !r.is_empty() {
        let iei = r.read_u8("Security Mode Complete optional IEI")?;
        match iei {
            0x23 => imeisv = Some(EpsMobileIdentity::from_bytes(r.read_lv("IMEISV")?)?),
            0x79 => {
                replayed_nas_message_container =
                    Some(r.read_lve("Replayed NAS message container")?.to_vec());
            }
            other => r.skip_unknown_ie(other)?,
        }
    }
    Ok(EmmMessage::SecurityModeComplete(SecurityModeComplete {
        imeisv,
        replayed_nas_message_container,
    }))
}
