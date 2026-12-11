//! 3GPP TS 24.301 §8.3 EPS Session Management (ESM) messages and bit-level codec.

use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::error::NasError;
use crate::ies::{
    decode_apn, encode_apn, ApnAmbr, EpsQualityOfService, EsmCause, GprsTimer, PdnAddress,
    PdnRequestType, PdnType, ProtocolConfigurationOptions, ProtocolDiscriminator,
    TrafficFlowTemplate,
};
use crate::reader::{put_lv, put_tlv, put_tlve, NasReader};

/// ESM message type identifiers per TS 24.301 Table 9.8.2.
pub mod esm_msg_type {
    pub const ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST: u8 = 0xc1;
    pub const ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT: u8 = 0xc2;
    pub const ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT: u8 = 0xc3;
    pub const ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST: u8 = 0xc5;
    pub const ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_ACCEPT: u8 = 0xc6;
    pub const ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REJECT: u8 = 0xc7;
    pub const DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST: u8 = 0xcd;
    pub const DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT: u8 = 0xce;
    pub const PDN_CONNECTIVITY_REQUEST: u8 = 0xd0;
    pub const PDN_CONNECTIVITY_REJECT: u8 = 0xd1;
    pub const ESM_INFORMATION_REQUEST: u8 = 0xd9;
    pub const ESM_INFORMATION_RESPONSE: u8 = 0xda;
}

/// PDN Connectivity Request (`0xd0`, UE -> MME, TS 24.301 §8.3.20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdnConnectivityRequest {
    /// 4-bit EPS Bearer Identity (normally `0` = unassigned).
    pub ebi: u8,
    /// Procedure Transaction Identity (`1..=254`).
    pub pti: u8,
    /// Request type (bits 1..4 of octet 4).
    pub request_type: PdnRequestType,
    /// PDN type (bits 5..8 of octet 4).
    pub pdn_type: PdnType,
    /// Optional ESM Information Transfer Flag (TV-half, IEI `0xD_`).
    pub esm_info_transfer_flag: Option<bool>,
    /// Optional Access Point Name (TLV, IEI `0x28`).
    pub apn: Option<String>,
    /// Optional Protocol Configuration Options (TLV, IEI `0x27`).
    pub pco: Option<ProtocolConfigurationOptions>,
    /// Optional Device Properties (TV-half, IEI `0xC_`).
    pub device_properties: Option<u8>,
    /// Optional Extended Protocol Configuration Options (TLV-E, IEI `0x7b`).
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// PDN Connectivity Reject (`0xd1`, MME -> UE, TS 24.301 §8.3.19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdnConnectivityReject {
    pub ebi: u8,
    pub pti: u8,
    pub esm_cause: EsmCause,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub back_off_timer: Option<GprsTimer>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Default EPS Bearer Context Request (`0xc1`, MME -> UE, TS 24.301 §8.3.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDefaultEpsBearerContextRequest {
    /// Assigned EPS Bearer Identity (`5..=15`).
    pub ebi: u8,
    /// Procedure Transaction Identity matching UE's `PDN Connectivity Request`.
    pub pti: u8,
    /// Mandatory EPS QoS (LV).
    pub eps_qos: EpsQualityOfService,
    /// Mandatory Access Point Name (LV, DNS-label encoded).
    pub apn: String,
    /// Mandatory PDN Address (LV).
    pub pdn_address: PdnAddress,
    /// Optional Transaction Identifier (TLV, IEI `0x5d`).
    pub transaction_identifier: Option<Vec<u8>>,
    /// Optional Negotiated QoS (TLV, IEI `0x30`).
    pub negotiated_qos: Option<Vec<u8>>,
    /// Optional Negotiated LLC SAPI (TV, IEI `0x32`).
    pub negotiated_llc_sapi: Option<u8>,
    /// Optional Radio Priority (TV-half, IEI `0x8_`).
    pub radio_priority: Option<u8>,
    /// Optional Packet Flow Identifier (TLV, IEI `0x34`).
    pub packet_flow_id: Option<u8>,
    /// Optional APN-AMBR (TLV, IEI `0x5e`).
    pub apn_ambr: Option<ApnAmbr>,
    /// Optional ESM Cause (TV, IEI `0x58`).
    pub esm_cause: Option<EsmCause>,
    /// Optional Protocol Configuration Options (TLV, IEI `0x27`).
    pub pco: Option<ProtocolConfigurationOptions>,
    /// Optional Extended Protocol Configuration Options (TLV-E, IEI `0x7b`).
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Default EPS Bearer Context Accept (`0xc2`, UE -> MME, TS 24.301 §8.3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDefaultEpsBearerContextAccept {
    pub ebi: u8,
    pub pti: u8,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Default EPS Bearer Context Reject (`0xc3`, UE -> MME, TS 24.301 §8.3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDefaultEpsBearerContextReject {
    pub ebi: u8,
    pub pti: u8,
    pub esm_cause: EsmCause,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Dedicated EPS Bearer Context Request (`0xc5`, MME -> UE, TS 24.301 §8.3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDedicatedEpsBearerContextRequest {
    /// New dedicated EPS Bearer Identity (`5..=15`).
    pub ebi: u8,
    /// Procedure Transaction Identity (`0` if network-initiated without UE request).
    pub pti: u8,
    /// Linked Default EPS Bearer Identity (`5..=15`, bits 1..4 of octet 4).
    pub linked_ebi: u8,
    /// Mandatory EPS QoS (LV).
    pub eps_qos: EpsQualityOfService,
    /// Mandatory Traffic Flow Template (LV).
    pub tft: TrafficFlowTemplate,
    pub transaction_identifier: Option<Vec<u8>>,
    pub negotiated_qos: Option<Vec<u8>>,
    pub negotiated_llc_sapi: Option<u8>,
    pub radio_priority: Option<u8>,
    pub packet_flow_id: Option<u8>,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Dedicated EPS Bearer Context Accept (`0xc6`, UE -> MME, TS 24.301 §8.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDedicatedEpsBearerContextAccept {
    pub ebi: u8,
    pub pti: u8,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Activate Dedicated EPS Bearer Context Reject (`0xc7`, UE -> MME, TS 24.301 §8.3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivateDedicatedEpsBearerContextReject {
    pub ebi: u8,
    pub pti: u8,
    pub esm_cause: EsmCause,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// ESM Information Request (`0xd9`, MME -> UE, TS 24.301 §8.3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsmInformationRequest {
    pub ebi: u8,
    pub pti: u8,
}

/// ESM Information Response (`0xda`, UE -> MME, TS 24.301 §8.3.14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EsmInformationResponse {
    pub ebi: u8,
    pub pti: u8,
    pub apn: Option<String>,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Deactivate EPS Bearer Context Request (`0xcd`, MME -> UE, TS 24.301 §8.3.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeactivateEpsBearerContextRequest {
    pub ebi: u8,
    pub pti: u8,
    pub esm_cause: EsmCause,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub back_off_timer: Option<GprsTimer>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Deactivate EPS Bearer Context Accept (`0xce`, UE -> MME, TS 24.301 §8.3.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeactivateEpsBearerContextAccept {
    pub ebi: u8,
    pub pti: u8,
    pub pco: Option<ProtocolConfigurationOptions>,
    pub epco: Option<ProtocolConfigurationOptions>,
}

/// Strongly-typed 3GPP TS 24.301 EPS Session Management (ESM) message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EsmMessage {
    PdnConnectivityRequest(PdnConnectivityRequest),
    PdnConnectivityReject(PdnConnectivityReject),
    ActivateDefaultEpsBearerContextRequest(ActivateDefaultEpsBearerContextRequest),
    ActivateDefaultEpsBearerContextAccept(ActivateDefaultEpsBearerContextAccept),
    ActivateDefaultEpsBearerContextReject(ActivateDefaultEpsBearerContextReject),
    ActivateDedicatedEpsBearerContextRequest(ActivateDedicatedEpsBearerContextRequest),
    ActivateDedicatedEpsBearerContextAccept(ActivateDedicatedEpsBearerContextAccept),
    ActivateDedicatedEpsBearerContextReject(ActivateDedicatedEpsBearerContextReject),
    EsmInformationRequest(EsmInformationRequest),
    EsmInformationResponse(EsmInformationResponse),
    DeactivateEpsBearerContextRequest(DeactivateEpsBearerContextRequest),
    DeactivateEpsBearerContextAccept(DeactivateEpsBearerContextAccept),
}

impl EsmMessage {
    /// Returns the 4-bit EPS Bearer Identity from this message header.
    pub const fn ebi(&self) -> u8 {
        match self {
            Self::PdnConnectivityRequest(m) => m.ebi,
            Self::PdnConnectivityReject(m) => m.ebi,
            Self::ActivateDefaultEpsBearerContextRequest(m) => m.ebi,
            Self::ActivateDefaultEpsBearerContextAccept(m) => m.ebi,
            Self::ActivateDefaultEpsBearerContextReject(m) => m.ebi,
            Self::ActivateDedicatedEpsBearerContextRequest(m) => m.ebi,
            Self::ActivateDedicatedEpsBearerContextAccept(m) => m.ebi,
            Self::ActivateDedicatedEpsBearerContextReject(m) => m.ebi,
            Self::EsmInformationRequest(m) => m.ebi,
            Self::EsmInformationResponse(m) => m.ebi,
            Self::DeactivateEpsBearerContextRequest(m) => m.ebi,
            Self::DeactivateEpsBearerContextAccept(m) => m.ebi,
        }
    }

    /// Returns the Procedure Transaction Identity (PTI) from this message header.
    pub const fn pti(&self) -> u8 {
        match self {
            Self::PdnConnectivityRequest(m) => m.pti,
            Self::PdnConnectivityReject(m) => m.pti,
            Self::ActivateDefaultEpsBearerContextRequest(m) => m.pti,
            Self::ActivateDefaultEpsBearerContextAccept(m) => m.pti,
            Self::ActivateDefaultEpsBearerContextReject(m) => m.pti,
            Self::ActivateDedicatedEpsBearerContextRequest(m) => m.pti,
            Self::ActivateDedicatedEpsBearerContextAccept(m) => m.pti,
            Self::ActivateDedicatedEpsBearerContextReject(m) => m.pti,
            Self::EsmInformationRequest(m) => m.pti,
            Self::EsmInformationResponse(m) => m.pti,
            Self::DeactivateEpsBearerContextRequest(m) => m.pti,
            Self::DeactivateEpsBearerContextAccept(m) => m.pti,
        }
    }

    /// Returns the 8-bit ESM Message Type identifier.
    pub const fn message_type(&self) -> u8 {
        match self {
            Self::PdnConnectivityRequest(_) => esm_msg_type::PDN_CONNECTIVITY_REQUEST,
            Self::PdnConnectivityReject(_) => esm_msg_type::PDN_CONNECTIVITY_REJECT,
            Self::ActivateDefaultEpsBearerContextRequest(_) => {
                esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST
            }
            Self::ActivateDefaultEpsBearerContextAccept(_) => {
                esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT
            }
            Self::ActivateDefaultEpsBearerContextReject(_) => {
                esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT
            }
            Self::ActivateDedicatedEpsBearerContextRequest(_) => {
                esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST
            }
            Self::ActivateDedicatedEpsBearerContextAccept(_) => {
                esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_ACCEPT
            }
            Self::ActivateDedicatedEpsBearerContextReject(_) => {
                esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REJECT
            }
            Self::EsmInformationRequest(_) => esm_msg_type::ESM_INFORMATION_REQUEST,
            Self::EsmInformationResponse(_) => esm_msg_type::ESM_INFORMATION_RESPONSE,
            Self::DeactivateEpsBearerContextRequest(_) => {
                esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST
            }
            Self::DeactivateEpsBearerContextAccept(_) => {
                esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT
            }
        }
    }

    /// Encodes this ESM message into wire bytes.
    pub fn encode(&self) -> Result<Bytes, NasError> {
        let ebi = self.ebi();
        if ebi > 0x0F {
            return Err(NasError::InvalidIeValue {
                ie: "EPS bearer identity",
                reason: format!("EBI {ebi} exceeds 4-bit range 0..=15"),
            });
        }
        let mut buf = BytesMut::with_capacity(64);
        buf.put_u8((ebi << 4) | ProtocolDiscriminator::Esm.as_u8());
        buf.put_u8(self.pti());
        buf.put_u8(self.message_type());

        match self {
            Self::PdnConnectivityRequest(m) => {
                buf.put_u8((m.pdn_type.as_u8() << 4) | m.request_type.as_u8());
                if let Some(flag) = m.esm_info_transfer_flag {
                    buf.put_u8(0xD0 | u8::from(flag));
                }
                if let Some(apn) = &m.apn {
                    let encoded = encode_apn(apn)?;
                    put_tlv(&mut buf, 0x28, "APN", &encoded)?;
                }
                if let Some(pco) = &m.pco {
                    let encoded = pco.to_bytes()?;
                    put_tlv(&mut buf, 0x27, "PCO", &encoded)?;
                }
                if let Some(dp) = m.device_properties {
                    buf.put_u8(0xC0 | (dp & 0x0F));
                }
                if let Some(epco) = &m.epco {
                    let encoded = epco.to_bytes()?;
                    put_tlve(&mut buf, 0x7b, "ePCO", &encoded)?;
                }
            }
            Self::PdnConnectivityReject(m) => {
                buf.put_u8(m.esm_cause.code());
                encode_opt_pco(&mut buf, &m.pco)?;
                if let Some(timer) = m.back_off_timer {
                    put_tlv(&mut buf, 0x37, "Back-off timer", &[timer.raw()])?;
                }
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDefaultEpsBearerContextRequest(m) => {
                put_lv(&mut buf, "EPS QoS", &m.eps_qos.to_bytes())?;
                let apn_bytes = encode_apn(&m.apn)?;
                put_lv(&mut buf, "APN", &apn_bytes)?;
                put_lv(&mut buf, "PDN address", &m.pdn_address.to_bytes())?;
                if let Some(ti) = &m.transaction_identifier {
                    put_tlv(&mut buf, 0x5d, "Transaction identifier", ti)?;
                }
                if let Some(qos) = &m.negotiated_qos {
                    put_tlv(&mut buf, 0x30, "Negotiated QoS", qos)?;
                }
                if let Some(sapi) = m.negotiated_llc_sapi {
                    buf.put_u8(0x32);
                    buf.put_u8(sapi);
                }
                if let Some(rp) = m.radio_priority {
                    buf.put_u8(0x80 | (rp & 0x07));
                }
                if let Some(pfi) = m.packet_flow_id {
                    put_tlv(&mut buf, 0x34, "Packet flow identifier", &[pfi])?;
                }
                if let Some(ambr) = &m.apn_ambr {
                    put_tlv(&mut buf, 0x5e, "APN-AMBR", &ambr.to_bytes())?;
                }
                if let Some(cause) = m.esm_cause {
                    buf.put_u8(0x58);
                    buf.put_u8(cause.code());
                }
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDefaultEpsBearerContextAccept(m) => {
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDefaultEpsBearerContextReject(m) => {
                buf.put_u8(m.esm_cause.code());
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDedicatedEpsBearerContextRequest(m) => {
                if m.linked_ebi > 0x0F {
                    return Err(NasError::InvalidIeValue {
                        ie: "Linked EPS bearer identity",
                        reason: format!("linked_ebi {} exceeds 4-bit range", m.linked_ebi),
                    });
                }
                buf.put_u8(m.linked_ebi & 0x0F);
                put_lv(&mut buf, "EPS QoS", &m.eps_qos.to_bytes())?;
                put_lv(&mut buf, "TFT", &m.tft.raw)?;
                if let Some(ti) = &m.transaction_identifier {
                    put_tlv(&mut buf, 0x5d, "Transaction identifier", ti)?;
                }
                if let Some(qos) = &m.negotiated_qos {
                    put_tlv(&mut buf, 0x30, "Negotiated QoS", qos)?;
                }
                if let Some(sapi) = m.negotiated_llc_sapi {
                    buf.put_u8(0x32);
                    buf.put_u8(sapi);
                }
                if let Some(rp) = m.radio_priority {
                    buf.put_u8(0x80 | (rp & 0x07));
                }
                if let Some(pfi) = m.packet_flow_id {
                    put_tlv(&mut buf, 0x34, "Packet flow identifier", &[pfi])?;
                }
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDedicatedEpsBearerContextAccept(m) => {
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::ActivateDedicatedEpsBearerContextReject(m) => {
                buf.put_u8(m.esm_cause.code());
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::EsmInformationRequest(_) => {}
            Self::EsmInformationResponse(m) => {
                if let Some(apn) = &m.apn {
                    let encoded = encode_apn(apn)?;
                    put_tlv(&mut buf, 0x28, "APN", &encoded)?;
                }
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::DeactivateEpsBearerContextRequest(m) => {
                buf.put_u8(m.esm_cause.code());
                encode_opt_pco(&mut buf, &m.pco)?;
                if let Some(timer) = m.back_off_timer {
                    put_tlv(&mut buf, 0x37, "Back-off timer", &[timer.raw()])?;
                }
                encode_opt_epco(&mut buf, &m.epco)?;
            }
            Self::DeactivateEpsBearerContextAccept(m) => {
                encode_opt_pco(&mut buf, &m.pco)?;
                encode_opt_epco(&mut buf, &m.epco)?;
            }
        }
        Ok(buf.freeze())
    }

    /// Decodes a plain ESM message from wire bytes.
    pub fn decode(wire: &[u8]) -> Result<Self, NasError> {
        let mut r = NasReader::new(wire);
        let b0 = r.read_u8("ESM header octet 1")?;
        let pd = ProtocolDiscriminator::from_u8(b0 & 0x0F)?;
        if pd != ProtocolDiscriminator::Esm {
            return Err(NasError::InvalidProtocolDiscriminator(b0 & 0x0F));
        }
        let ebi = (b0 >> 4) & 0x0F;
        let pti = r.read_u8("ESM PTI")?;
        let msg_type = r.read_u8("ESM message type")?;

        match msg_type {
            esm_msg_type::PDN_CONNECTIVITY_REQUEST => {
                let req_pdn = r.read_u8("PDN Connectivity Request type/PDN type")?;
                let request_type = PdnRequestType::from_u8(req_pdn & 0x0F)?;
                let pdn_type = PdnType::from_u8((req_pdn >> 4) & 0x0F)?;
                let mut esm_info_transfer_flag = None;
                let mut apn = None;
                let mut pco = None;
                let mut device_properties = None;
                let mut epco = None;

                while !r.is_empty() {
                    let iei = r.read_u8("PDN Connectivity Request IEI")?;
                    match iei {
                        x if (x & 0xF0) == 0xD0 => {
                            esm_info_transfer_flag = Some((x & 0x01) != 0);
                        }
                        0x28 => {
                            let val = r.read_lv("APN")?;
                            apn = Some(decode_apn(val)?);
                        }
                        0x27 => {
                            let val = r.read_lv("PCO")?;
                            pco = Some(ProtocolConfigurationOptions::from_bytes(val)?);
                        }
                        x if (x & 0xF0) == 0xC0 => {
                            device_properties = Some(x & 0x0F);
                        }
                        0x7b => {
                            let val = r.read_lve("ePCO")?;
                            epco = Some(ProtocolConfigurationOptions::from_bytes(val)?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::PdnConnectivityRequest(PdnConnectivityRequest {
                    ebi,
                    pti,
                    request_type,
                    pdn_type,
                    esm_info_transfer_flag,
                    apn,
                    pco,
                    device_properties,
                    epco,
                }))
            }
            esm_msg_type::PDN_CONNECTIVITY_REJECT => {
                let esm_cause = EsmCause(r.read_u8("PDN Connectivity Reject cause")?);
                let mut pco = None;
                let mut back_off_timer = None;
                let mut epco = None;
                while !r.is_empty() {
                    let iei = r.read_u8("PDN Connectivity Reject IEI")?;
                    match iei {
                        0x27 => {
                            pco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lv("PCO")?,
                            )?);
                        }
                        0x37 => {
                            let val = r.read_lv("Back-off timer")?;
                            if val.len() != 1 {
                                return Err(NasError::InvalidLength {
                                    ie: "Back-off timer",
                                    len: val.len(),
                                    min: 1,
                                    max: 1,
                                });
                            }
                            back_off_timer = Some(GprsTimer(val[0]));
                        }
                        0x7b => {
                            epco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lve("ePCO")?,
                            )?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::PdnConnectivityReject(PdnConnectivityReject {
                    ebi,
                    pti,
                    esm_cause,
                    pco,
                    back_off_timer,
                    epco,
                }))
            }
            esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST => {
                let eps_qos = EpsQualityOfService::from_bytes(r.read_lv("EPS QoS")?)?;
                let apn = decode_apn(r.read_lv("APN")?)?;
                let pdn_address = PdnAddress::from_bytes(r.read_lv("PDN address")?)?;
                let mut transaction_identifier = None;
                let mut negotiated_qos = None;
                let mut negotiated_llc_sapi = None;
                let mut radio_priority = None;
                let mut packet_flow_id = None;
                let mut apn_ambr = None;
                let mut esm_cause = None;
                let mut pco = None;
                let mut epco = None;

                while !r.is_empty() {
                    let iei = r.read_u8("Activate Default Bearer Req IEI")?;
                    match iei {
                        0x5d => {
                            transaction_identifier = Some(r.read_lv("Transaction ID")?.to_vec());
                        }
                        0x30 => {
                            negotiated_qos = Some(r.read_lv("Negotiated QoS")?.to_vec());
                        }
                        0x32 => {
                            negotiated_llc_sapi = Some(r.read_u8("Negotiated LLC SAPI")?);
                        }
                        x if (x & 0xF0) == 0x80 => {
                            radio_priority = Some(x & 0x07);
                        }
                        0x34 => {
                            let val = r.read_lv("Packet flow ID")?;
                            if val.len() != 1 {
                                return Err(NasError::InvalidLength {
                                    ie: "Packet flow identifier",
                                    len: val.len(),
                                    min: 1,
                                    max: 1,
                                });
                            }
                            packet_flow_id = Some(val[0]);
                        }
                        0x5e => {
                            apn_ambr = Some(ApnAmbr::from_bytes(r.read_lv("APN-AMBR")?)?);
                        }
                        0x58 => {
                            esm_cause = Some(EsmCause(r.read_u8("ESM cause")?));
                        }
                        0x27 => {
                            pco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lv("PCO")?,
                            )?);
                        }
                        0x7b => {
                            epco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lve("ePCO")?,
                            )?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::ActivateDefaultEpsBearerContextRequest(
                    ActivateDefaultEpsBearerContextRequest {
                        ebi,
                        pti,
                        eps_qos,
                        apn,
                        pdn_address,
                        transaction_identifier,
                        negotiated_qos,
                        negotiated_llc_sapi,
                        radio_priority,
                        packet_flow_id,
                        apn_ambr,
                        esm_cause,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT => {
                let (pco, epco) = decode_pco_epco_tail(&mut r)?;
                Ok(Self::ActivateDefaultEpsBearerContextAccept(
                    ActivateDefaultEpsBearerContextAccept {
                        ebi,
                        pti,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT => {
                let esm_cause = EsmCause(r.read_u8("Activate Default Bearer Reject cause")?);
                let (pco, epco) = decode_pco_epco_tail(&mut r)?;
                Ok(Self::ActivateDefaultEpsBearerContextReject(
                    ActivateDefaultEpsBearerContextReject {
                        ebi,
                        pti,
                        esm_cause,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REQUEST => {
                let linked_ebi = r.read_u8("Linked EPS bearer identity")? & 0x0F;
                let eps_qos = EpsQualityOfService::from_bytes(r.read_lv("EPS QoS")?)?;
                let tft = TrafficFlowTemplate::new(r.read_lv("TFT")?.to_vec())?;
                let mut transaction_identifier = None;
                let mut negotiated_qos = None;
                let mut negotiated_llc_sapi = None;
                let mut radio_priority = None;
                let mut packet_flow_id = None;
                let mut pco = None;
                let mut epco = None;

                while !r.is_empty() {
                    let iei = r.read_u8("Activate Dedicated Bearer Req IEI")?;
                    match iei {
                        0x5d => {
                            transaction_identifier = Some(r.read_lv("Transaction ID")?.to_vec());
                        }
                        0x30 => {
                            negotiated_qos = Some(r.read_lv("Negotiated QoS")?.to_vec());
                        }
                        0x32 => {
                            negotiated_llc_sapi = Some(r.read_u8("Negotiated LLC SAPI")?);
                        }
                        x if (x & 0xF0) == 0x80 => {
                            radio_priority = Some(x & 0x07);
                        }
                        0x34 => {
                            let val = r.read_lv("Packet flow ID")?;
                            if val.len() != 1 {
                                return Err(NasError::InvalidLength {
                                    ie: "Packet flow identifier",
                                    len: val.len(),
                                    min: 1,
                                    max: 1,
                                });
                            }
                            packet_flow_id = Some(val[0]);
                        }
                        0x27 => {
                            pco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lv("PCO")?,
                            )?);
                        }
                        0x7b => {
                            epco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lve("ePCO")?,
                            )?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::ActivateDedicatedEpsBearerContextRequest(
                    ActivateDedicatedEpsBearerContextRequest {
                        ebi,
                        pti,
                        linked_ebi,
                        eps_qos,
                        tft,
                        transaction_identifier,
                        negotiated_qos,
                        negotiated_llc_sapi,
                        radio_priority,
                        packet_flow_id,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_ACCEPT => {
                let (pco, epco) = decode_pco_epco_tail(&mut r)?;
                Ok(Self::ActivateDedicatedEpsBearerContextAccept(
                    ActivateDedicatedEpsBearerContextAccept {
                        ebi,
                        pti,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ACTIVATE_DEDICATED_EPS_BEARER_CONTEXT_REJECT => {
                let esm_cause = EsmCause(r.read_u8("Activate Dedicated Bearer Reject cause")?);
                let (pco, epco) = decode_pco_epco_tail(&mut r)?;
                Ok(Self::ActivateDedicatedEpsBearerContextReject(
                    ActivateDedicatedEpsBearerContextReject {
                        ebi,
                        pti,
                        esm_cause,
                        pco,
                        epco,
                    },
                ))
            }
            esm_msg_type::ESM_INFORMATION_REQUEST => {
                Ok(Self::EsmInformationRequest(EsmInformationRequest {
                    ebi,
                    pti,
                }))
            }
            esm_msg_type::ESM_INFORMATION_RESPONSE => {
                let mut apn = None;
                let mut pco = None;
                let mut epco = None;
                while !r.is_empty() {
                    let iei = r.read_u8("ESM Information Response IEI")?;
                    match iei {
                        0x28 => apn = Some(decode_apn(r.read_lv("APN")?)?),
                        0x27 => {
                            pco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lv("PCO")?,
                            )?);
                        }
                        0x7b => {
                            epco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lve("ePCO")?,
                            )?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::EsmInformationResponse(EsmInformationResponse {
                    ebi,
                    pti,
                    apn,
                    pco,
                    epco,
                }))
            }
            esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST => {
                let esm_cause = EsmCause(r.read_u8("Deactivate Bearer Req cause")?);
                let mut pco = None;
                let mut back_off_timer = None;
                let mut epco = None;
                while !r.is_empty() {
                    let iei = r.read_u8("Deactivate Bearer Req IEI")?;
                    match iei {
                        0x27 => {
                            pco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lv("PCO")?,
                            )?);
                        }
                        0x37 => {
                            let val = r.read_lv("Back-off timer")?;
                            if val.len() != 1 {
                                return Err(NasError::InvalidLength {
                                    ie: "Back-off timer",
                                    len: val.len(),
                                    min: 1,
                                    max: 1,
                                });
                            }
                            back_off_timer = Some(GprsTimer(val[0]));
                        }
                        0x7b => {
                            epco = Some(ProtocolConfigurationOptions::from_bytes(
                                r.read_lve("ePCO")?,
                            )?);
                        }
                        other => r.skip_unknown_ie(other)?,
                    }
                }
                Ok(Self::DeactivateEpsBearerContextRequest(
                    DeactivateEpsBearerContextRequest {
                        ebi,
                        pti,
                        esm_cause,
                        pco,
                        back_off_timer,
                        epco,
                    },
                ))
            }
            esm_msg_type::DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT => {
                let (pco, epco) = decode_pco_epco_tail(&mut r)?;
                Ok(Self::DeactivateEpsBearerContextAccept(
                    DeactivateEpsBearerContextAccept {
                        ebi,
                        pti,
                        pco,
                        epco,
                    },
                ))
            }
            other => Err(NasError::UnknownEsmMessageType(other)),
        }
    }
}

fn encode_opt_pco(
    buf: &mut BytesMut,
    pco: &Option<ProtocolConfigurationOptions>,
) -> Result<(), NasError> {
    if let Some(p) = pco {
        let encoded = p.to_bytes()?;
        put_tlv(buf, 0x27, "PCO", &encoded)?;
    }
    Ok(())
}

fn encode_opt_epco(
    buf: &mut BytesMut,
    epco: &Option<ProtocolConfigurationOptions>,
) -> Result<(), NasError> {
    if let Some(p) = epco {
        let encoded = p.to_bytes()?;
        put_tlve(buf, 0x7b, "ePCO", &encoded)?;
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
fn decode_pco_epco_tail(
    r: &mut NasReader<'_>,
) -> Result<
    (
        Option<ProtocolConfigurationOptions>,
        Option<ProtocolConfigurationOptions>,
    ),
    NasError,
> {
    let mut pco = None;
    let mut epco = None;
    while !r.is_empty() {
        let iei = r.read_u8("ESM optional IEI")?;
        match iei {
            0x27 => {
                pco = Some(ProtocolConfigurationOptions::from_bytes(
                    r.read_lv("PCO")?,
                )?);
            }
            0x7b => {
                epco = Some(ProtocolConfigurationOptions::from_bytes(
                    r.read_lve("ePCO")?,
                )?);
            }
            other => r.skip_unknown_ie(other)?,
        }
    }
    Ok((pco, epco))
}
