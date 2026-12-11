//! Top-level `S1apPdu` framing, fault-injection IE accessors, and ergonomic typed builders/parsers
//! for all core 3GPP TS 36.413 (Rel-15/16) LTE & 5G NSA EN-DC Option 3x procedures.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::aper::{AperReader, AperWriter};
use crate::constants::{Criticality, PduChoice, ProcedureCode, ProtocolIeId};
use crate::error::S1apError;
use crate::ies::{
    Cause, CnDomain, CriticalityDiagnostics, ERabItem, ERabModifyItemBearerModConf,
    ERabSetupItemCtxtSuRes, ERabToBeModifiedItemBearerModInd, ERabToBeSetupItemCtxtSuReq,
    ERabToBeSwitchedDlItem, ERabToBeSwitchedUlItem, EutranCgi, GlobalEnbId, Gummei,
    HandoverRestrictionList, NasPdu, NrUeSecurityCapabilities, PagingDrx, ProtocolIeField,
    ResetType, RrcEstablishmentCause, STmsi, S1apIe, SecurityContext, SecurityKey,
    ServedGummeiItem, SupportedTaItem, Tai, TimeToWait, UeAggregateMaximumBitrate,
    UeAssociatedLogicalS1ConnectionItem, UeIdentityIndexValue, UePagingId, UeS1apIds,
    UeSecurityCapabilities,
};

/// Body of an `InitiatingMessage`, `SuccessfulOutcome`, or `UnsuccessfulOutcome`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S1apMessage {
    pub procedure_code: u8,
    pub criticality: Criticality,
    pub ies: Vec<ProtocolIeField>,
}

impl S1apMessage {
    /// Creates a new `S1apMessage` using a strongly-typed `ProcedureCode`.
    pub fn new(
        procedure: ProcedureCode,
        criticality: Criticality,
        ies: Vec<ProtocolIeField>,
    ) -> Self {
        Self {
            procedure_code: procedure.as_u8(),
            criticality,
            ies,
        }
    }

    /// Returns the typed `ProcedureCode` if recognized.
    pub fn procedure(&self) -> Option<ProcedureCode> {
        ProcedureCode::from_u8(self.procedure_code)
    }

    /// Finds the first IE matching a known `ProtocolIeId`.
    pub fn find_ie(&self, id: ProtocolIeId) -> Option<&ProtocolIeField> {
        self.find_ie_by_id(id.as_u16())
    }

    /// Finds the first IE matching a raw numeric `ProtocolIE-ID`.
    pub fn find_ie_by_id(&self, id: u16) -> Option<&ProtocolIeField> {
        self.ies.iter().find(|ie| ie.id == id)
    }

    /// Finds a mutable reference to the first IE matching a raw numeric `ProtocolIE-ID`.
    pub fn find_ie_mut(&mut self, id: u16) -> Option<&mut ProtocolIeField> {
        self.ies.iter_mut().find(|ie| ie.id == id)
    }

    /// Replaces the first IE with the same `id`; returns `true` if an IE was replaced.
    pub fn replace_ie(&mut self, replacement: ProtocolIeField) -> bool {
        if let Some(slot) = self.find_ie_mut(replacement.id) {
            *slot = replacement;
            true
        } else {
            false
        }
    }

    /// Replaces the first IE with the same `id`, or appends it if absent.
    pub fn upsert_ie(&mut self, field: ProtocolIeField) {
        if let Some(slot) = self.find_ie_mut(field.id) {
            *slot = field;
        } else {
            self.ies.push(field);
        }
    }

    /// Removes and returns the first IE with the given numeric `id`.
    pub fn remove_ie(&mut self, id: u16) -> Option<ProtocolIeField> {
        let pos = self.ies.iter().position(|ie| ie.id == id)?;
        Some(self.ies.remove(pos))
    }

    /// Appends an IE to the end of `protocolIEs`.
    pub fn push_ie(&mut self, field: ProtocolIeField) {
        self.ies.push(field);
    }
}

/// Top-level 3GPP TS 36.413 `S1AP-PDU` CHOICE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum S1apPdu {
    InitiatingMessage(S1apMessage),
    SuccessfulOutcome(S1apMessage),
    UnsuccessfulOutcome(S1apMessage),
}

impl S1apPdu {
    /// Returns the `PduChoice` variant tag.
    pub const fn choice(&self) -> PduChoice {
        match self {
            Self::InitiatingMessage(_) => PduChoice::InitiatingMessage,
            Self::SuccessfulOutcome(_) => PduChoice::SuccessfulOutcome,
            Self::UnsuccessfulOutcome(_) => PduChoice::UnsuccessfulOutcome,
        }
    }

    /// Returns a reference to the inner `S1apMessage`.
    pub const fn message(&self) -> &S1apMessage {
        match self {
            Self::InitiatingMessage(m)
            | Self::SuccessfulOutcome(m)
            | Self::UnsuccessfulOutcome(m) => m,
        }
    }

    /// Returns a mutable reference to the inner `S1apMessage`.
    pub fn message_mut(&mut self) -> &mut S1apMessage {
        match self {
            Self::InitiatingMessage(m)
            | Self::SuccessfulOutcome(m)
            | Self::UnsuccessfulOutcome(m) => m,
        }
    }

    /// Returns the numeric procedure code (`0..=255`).
    pub const fn procedure_code(&self) -> u8 {
        self.message().procedure_code
    }

    /// Returns the strongly-typed `ProcedureCode` if known.
    pub fn procedure(&self) -> Option<ProcedureCode> {
        self.message().procedure()
    }

    /// Returns the procedure-level criticality.
    pub const fn criticality(&self) -> Criticality {
        self.message().criticality
    }

    /// Returns the immutable slice of `ProtocolIeField` entries.
    pub fn ies(&self) -> &[ProtocolIeField] {
        &self.message().ies
    }

    /// Returns a mutable reference to the `Vec<ProtocolIeField>` (supporting `mme-fault` tampering).
    pub fn ies_mut(&mut self) -> &mut Vec<ProtocolIeField> {
        &mut self.message_mut().ies
    }

    /// Finds the first IE matching a known `ProtocolIeId`.
    pub fn find_ie(&self, id: ProtocolIeId) -> Option<&ProtocolIeField> {
        self.message().find_ie(id)
    }

    /// Finds the first IE matching a raw numeric `ProtocolIE-ID`.
    pub fn find_ie_by_id(&self, id: u16) -> Option<&ProtocolIeField> {
        self.message().find_ie_by_id(id)
    }

    /// Finds a mutable reference to the first IE matching a raw numeric `ProtocolIE-ID`.
    pub fn find_ie_mut(&mut self, id: u16) -> Option<&mut ProtocolIeField> {
        self.message_mut().find_ie_mut(id)
    }

    /// Replaces the first IE with the same `id`; returns `true` if replaced.
    pub fn replace_ie(&mut self, field: ProtocolIeField) -> bool {
        self.message_mut().replace_ie(field)
    }

    /// Replaces the first IE with the same `id`, or appends it if absent.
    pub fn upsert_ie(&mut self, field: ProtocolIeField) {
        self.message_mut().upsert_ie(field);
    }

    /// Removes and returns the first IE with the given numeric `id`.
    pub fn remove_ie(&mut self, id: u16) -> Option<ProtocolIeField> {
        self.message_mut().remove_ie(id)
    }

    /// Appends an IE (typed or raw) to the PDU's `protocolIEs` list.
    pub fn push_ie(&mut self, field: ProtocolIeField) {
        self.message_mut().push_ie(field);
    }

    /// Encodes this `S1apPdu` into ITU-T X.691 APER wire bytes.
    pub fn encode(&self) -> Result<Bytes, S1apError> {
        let mut w = AperWriter::with_capacity(64);
        let msg = self.message();

        // Outer S1AP-PDU extensible CHOICE (3 root alternatives -> ext=0 + 2-bit choice index)
        w.write_bit(false);
        w.write_constrained_int(u64::from(self.choice().as_u8()), 0, 2)?;

        // ProcedureCode ::= INTEGER (0..255) -> aligned 1 octet
        w.write_constrained_int(u64::from(msg.procedure_code), 0, 255)?;

        // Criticality ::= ENUMERATED { reject(0), ignore(1), notify(2) } -> 2 bits
        w.write_enumerated(u32::from(msg.criticality.as_u8()), Criticality::COUNT, false)?;

        // Message body OpenType
        w.write_open_type_with(|inner| {
            // Message SEQUENCE: ext=0 (1 bit), followed by protocolIEs SEQUENCE (SIZE(0..65535)) OF
            inner.write_bit(false);
            inner.write_constrained_int(msg.ies.len() as u64, 0, 65_535)?;
            for ie in &msg.ies {
                ie.encode(inner)?;
            }
            Ok(())
        })?;

        Ok(w.into_bytes())
    }

    /// Decodes ITU-T X.691 APER wire bytes into an `S1apPdu`.
    ///
    /// Unknown IE IDs are preserved losslessly as `IeValue::Raw(Bytes)`.
    /// Never panics on truncated, empty, or malformed inputs.
    pub fn decode(bytes: &[u8]) -> Result<Self, S1apError> {
        let mut r = AperReader::new(bytes);

        let choice_ext = r.read_bit()?;
        if choice_ext {
            let ext_idx = r.read_normally_small_non_neg_int()?;
            return Err(S1apError::InvalidDiscriminant {
                context: "S1AP-PDU CHOICE extension",
                value: ext_idx,
            });
        }
        let choice = PduChoice::from_u8(r.read_constrained_int(0, 2)? as u8)?;
        let procedure_code = r.read_constrained_int(0, 255)? as u8;
        let criticality = Criticality::from_u8(r.read_enumerated(Criticality::COUNT, false)? as u8)?;

        let body_bytes = r.read_open_type()?;
        let mut inner = AperReader::new(&body_bytes);

        let msg_ext = inner.read_bit()?;
        let ie_count = inner.read_constrained_int(0, 65_535)? as usize;

        // Sanity bound to avoid allocating huge Vecs on corrupted counts before reading bytes.
        // Every ProtocolIE-Field occupies at least 4 bytes (2B id + 1B crit + 1B len).
        let max_possible_ies = inner.remaining_bits() / 32;
        if ie_count > max_possible_ies {
            return Err(S1apError::UnexpectedEof {
                bit_offset: inner.bit_pos(),
                needed_bits: ie_count.saturating_mul(32),
                remaining_bits: inner.remaining_bits(),
            });
        }

        let mut ies = Vec::with_capacity(ie_count);
        for _ in 0..ie_count {
            ies.push(ProtocolIeField::decode(&mut inner)?);
        }
        if msg_ext {
            inner.skip_extension_additions()?;
        }

        let msg = S1apMessage {
            procedure_code,
            criticality,
            ies,
        };
        Ok(match choice {
            PduChoice::InitiatingMessage => Self::InitiatingMessage(msg),
            PduChoice::SuccessfulOutcome => Self::SuccessfulOutcome(msg),
            PduChoice::UnsuccessfulOutcome => Self::UnsuccessfulOutcome(msg),
        })
    }
}

// ============================================================================
// Internal extraction helpers for typed message parsers
// ============================================================================

fn expect_pdu(
    pdu: &S1apPdu,
    expected_choice: PduChoice,
    expected_proc: ProcedureCode,
) -> Result<&S1apMessage, S1apError> {
    if pdu.choice() != expected_choice || pdu.procedure_code() != expected_proc.as_u8() {
        return Err(S1apError::InvalidPdu {
            reason: format!(
                "expected {:?} procedure {:?} ({}), got {:?} procedure {}",
                expected_choice,
                expected_proc,
                expected_proc.as_u8(),
                pdu.choice(),
                pdu.procedure_code()
            ),
        });
    }
    Ok(pdu.message())
}

fn require_typed<'a>(
    msg: &'a S1apMessage,
    id: ProtocolIeId,
    name: &'static str,
) -> Result<&'a S1apIe, S1apError> {
    let field = msg
        .find_ie(id)
        .ok_or(S1apError::MissingMandatoryIe {
            ie_id: id.as_u16(),
            ie_name: name,
        })?;
    field.value.as_typed().ok_or(S1apError::UnexpectedIeType {
        ie_id: id.as_u16(),
        expected: name,
    })
}

fn optional_typed<'a>(
    msg: &'a S1apMessage,
    id: ProtocolIeId,
    name: &'static str,
) -> Result<Option<&'a S1apIe>, S1apError> {
    match msg.find_ie(id) {
        None => Ok(None),
        Some(field) => field
            .value
            .as_typed()
            .map(Some)
            .ok_or(S1apError::UnexpectedIeType {
                ie_id: id.as_u16(),
                expected: name,
            }),
    }
}

macro_rules! extract_req {
    ($msg:expr, $id:expr, $variant:path, $name:literal) => {
        match require_typed($msg, $id, $name)? {
            $variant(v) => Ok(v),
            _ => Err(S1apError::UnexpectedIeType {
                ie_id: $id.as_u16(),
                expected: $name,
            }),
        }
    };
}

macro_rules! extract_opt {
    ($msg:expr, $id:expr, $variant:path, $name:literal) => {
        match optional_typed($msg, $id, $name)? {
            None => Ok(None),
            Some($variant(v)) => Ok(Some(v)),
            Some(_) => Err(S1apError::UnexpectedIeType {
                ie_id: $id.as_u16(),
                expected: $name,
            }),
        }
    };
}

// ============================================================================
// Typed S1AP Elementary Procedure Builders & Accessors
// ============================================================================

/// `S1SetupRequest` (InitiatingMessage, ProcedureCode = 17, TS 36.413 §9.1.8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1SetupRequest {
    pub global_enb_id: GlobalEnbId,
    pub enb_name: Option<String>,
    pub supported_tas: Vec<SupportedTaItem>,
    pub default_paging_drx: PagingDrx,
}

impl S1SetupRequest {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![ProtocolIeField::new(
            ProtocolIeId::GlobalEnbId,
            Criticality::Reject,
            S1apIe::GlobalEnbId(self.global_enb_id),
        )];
        if let Some(name) = &self.enb_name {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::EnbName,
                Criticality::Ignore,
                S1apIe::EnbName(name.clone()),
            ));
        }
        ies.push(ProtocolIeField::new(
            ProtocolIeId::SupportedTas,
            Criticality::Reject,
            S1apIe::SupportedTas(self.supported_tas.clone()),
        ));
        ies.push(ProtocolIeField::new(
            ProtocolIeId::DefaultPagingDrx,
            Criticality::Ignore,
            S1apIe::PagingDrx(self.default_paging_drx),
        ));
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::S1Setup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::InitiatingMessage, ProcedureCode::S1Setup)?;
        Ok(Self {
            global_enb_id: *extract_req!(
                msg,
                ProtocolIeId::GlobalEnbId,
                S1apIe::GlobalEnbId,
                "Global-ENB-ID"
            )?,
            enb_name: extract_opt!(msg, ProtocolIeId::EnbName, S1apIe::EnbName, "eNBname")?
                .cloned(),
            supported_tas: extract_req!(
                msg,
                ProtocolIeId::SupportedTas,
                S1apIe::SupportedTas,
                "SupportedTAs"
            )?
            .clone(),
            default_paging_drx: *extract_req!(
                msg,
                ProtocolIeId::DefaultPagingDrx,
                S1apIe::PagingDrx,
                "DefaultPagingDRX"
            )?,
        })
    }
}

/// `S1SetupResponse` (SuccessfulOutcome, ProcedureCode = 17, TS 36.413 §9.1.8.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1SetupResponse {
    pub mme_name: Option<String>,
    pub served_gummeis: Vec<ServedGummeiItem>,
    pub relative_mme_capacity: u8,
}

impl S1SetupResponse {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = Vec::with_capacity(3);
        if let Some(name) = &self.mme_name {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::MmeName,
                Criticality::Ignore,
                S1apIe::MmeName(name.clone()),
            ));
        }
        ies.push(ProtocolIeField::new(
            ProtocolIeId::ServedGummeis,
            Criticality::Reject,
            S1apIe::ServedGummeis(self.served_gummeis.clone()),
        ));
        ies.push(ProtocolIeField::new(
            ProtocolIeId::RelativeMmeCapacity,
            Criticality::Ignore,
            S1apIe::RelativeMmeCapacity(self.relative_mme_capacity),
        ));
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::S1Setup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::SuccessfulOutcome, ProcedureCode::S1Setup)?;
        Ok(Self {
            mme_name: extract_opt!(msg, ProtocolIeId::MmeName, S1apIe::MmeName, "MMEname")?
                .cloned(),
            served_gummeis: extract_req!(
                msg,
                ProtocolIeId::ServedGummeis,
                S1apIe::ServedGummeis,
                "ServedGUMMEIs"
            )?
            .clone(),
            relative_mme_capacity: *extract_req!(
                msg,
                ProtocolIeId::RelativeMmeCapacity,
                S1apIe::RelativeMmeCapacity,
                "RelativeMMECapacity"
            )?,
        })
    }
}

/// `S1SetupFailure` (UnsuccessfulOutcome, ProcedureCode = 17, TS 36.413 §9.1.8.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1SetupFailure {
    pub cause: Cause,
    pub time_to_wait: Option<TimeToWait>,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl S1SetupFailure {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![ProtocolIeField::new(
            ProtocolIeId::Cause,
            Criticality::Ignore,
            S1apIe::Cause(self.cause),
        )];
        if let Some(ttw) = self.time_to_wait {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::TimeToWait,
                Criticality::Ignore,
                S1apIe::TimeToWait(ttw),
            ));
        }
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::UnsuccessfulOutcome(S1apMessage::new(
            ProcedureCode::S1Setup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::UnsuccessfulOutcome, ProcedureCode::S1Setup)?;
        Ok(Self {
            cause: *extract_req!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?,
            time_to_wait: extract_opt!(
                msg,
                ProtocolIeId::TimeToWait,
                S1apIe::TimeToWait,
                "TimeToWait"
            )?
            .copied(),
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `InitialUEMessage` (InitiatingMessage, ProcedureCode = 12, TS 36.413 §9.1.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialUeMessage {
    pub enb_ue_s1ap_id: u32,
    pub nas_pdu: NasPdu,
    pub tai: Tai,
    pub eutran_cgi: EutranCgi,
    pub rrc_establishment_cause: RrcEstablishmentCause,
    pub s_tmsi: Option<STmsi>,
    pub gummei: Option<Gummei>,
}

impl InitialUeMessage {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::NasPdu,
                Criticality::Reject,
                S1apIe::NasPdu(self.nas_pdu.clone()),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Tai,
                Criticality::Reject,
                S1apIe::Tai(self.tai),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EutranCgi,
                Criticality::Ignore,
                S1apIe::EutranCgi(self.eutran_cgi),
            ),
            ProtocolIeField::new(
                ProtocolIeId::RrcEstablishmentCause,
                Criticality::Ignore,
                S1apIe::RrcEstablishmentCause(self.rrc_establishment_cause),
            ),
        ];
        if let Some(stmsi) = self.s_tmsi {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::STmsi,
                Criticality::Reject,
                S1apIe::STmsi(stmsi),
            ));
        }
        if let Some(gummei) = self.gummei {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::GummeiId,
                Criticality::Ignore,
                S1apIe::Gummei(gummei),
            ));
        }
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::InitialUeMessage,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::InitialUeMessage,
        )?;
        Ok(Self {
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            nas_pdu: extract_req!(msg, ProtocolIeId::NasPdu, S1apIe::NasPdu, "NAS-PDU")?.clone(),
            tai: *extract_req!(msg, ProtocolIeId::Tai, S1apIe::Tai, "TAI")?,
            eutran_cgi: *extract_req!(
                msg,
                ProtocolIeId::EutranCgi,
                S1apIe::EutranCgi,
                "EUTRAN-CGI"
            )?,
            rrc_establishment_cause: *extract_req!(
                msg,
                ProtocolIeId::RrcEstablishmentCause,
                S1apIe::RrcEstablishmentCause,
                "RRC-Establishment-Cause"
            )?,
            s_tmsi: extract_opt!(msg, ProtocolIeId::STmsi, S1apIe::STmsi, "S-TMSI")?.copied(),
            gummei: extract_opt!(msg, ProtocolIeId::GummeiId, S1apIe::Gummei, "GUMMEI-ID")?
                .copied(),
        })
    }
}

/// `DownlinkNASTransport` (InitiatingMessage, ProcedureCode = 11, TS 36.413 §9.1.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownlinkNasTransport {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub nas_pdu: NasPdu,
    pub handover_restriction_list: Option<HandoverRestrictionList>,
}

impl DownlinkNasTransport {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::NasPdu,
                Criticality::Reject,
                S1apIe::NasPdu(self.nas_pdu.clone()),
            ),
        ];
        if let Some(hrl) = &self.handover_restriction_list {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::HandoverRestrictionList,
                Criticality::Ignore,
                S1apIe::HandoverRestrictionList(hrl.clone()),
            ));
        }
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::DownlinkNasTransport,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::DownlinkNasTransport,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            nas_pdu: extract_req!(msg, ProtocolIeId::NasPdu, S1apIe::NasPdu, "NAS-PDU")?.clone(),
            handover_restriction_list: extract_opt!(
                msg,
                ProtocolIeId::HandoverRestrictionList,
                S1apIe::HandoverRestrictionList,
                "HandoverRestrictionList"
            )?
            .cloned(),
        })
    }
}

/// `UplinkNASTransport` (InitiatingMessage, ProcedureCode = 13, TS 36.413 §9.1.7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkNasTransport {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub nas_pdu: NasPdu,
    pub eutran_cgi: EutranCgi,
    pub tai: Tai,
}

impl UplinkNasTransport {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::NasPdu,
                Criticality::Reject,
                S1apIe::NasPdu(self.nas_pdu.clone()),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EutranCgi,
                Criticality::Ignore,
                S1apIe::EutranCgi(self.eutran_cgi),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Tai,
                Criticality::Ignore,
                S1apIe::Tai(self.tai),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::UplinkNasTransport,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::UplinkNasTransport,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            nas_pdu: extract_req!(msg, ProtocolIeId::NasPdu, S1apIe::NasPdu, "NAS-PDU")?.clone(),
            eutran_cgi: *extract_req!(
                msg,
                ProtocolIeId::EutranCgi,
                S1apIe::EutranCgi,
                "EUTRAN-CGI"
            )?,
            tai: *extract_req!(msg, ProtocolIeId::Tai, S1apIe::Tai, "TAI")?,
        })
    }
}

/// `InitialContextSetupRequest` (InitiatingMessage, ProcedureCode = 9, TS 36.413 §9.1.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialContextSetupRequest {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub ue_ambr: UeAggregateMaximumBitrate,
    pub e_rabs_to_be_setup: Vec<ERabToBeSetupItemCtxtSuReq>,
    pub ue_security_capabilities: UeSecurityCapabilities,
    pub security_key: SecurityKey,
    pub handover_restriction_list: Option<HandoverRestrictionList>,
    pub ue_radio_capability: Option<Bytes>,
    pub subscriber_profile_id_for_rfp: Option<u16>,
    pub nr_ue_security_capabilities: Option<NrUeSecurityCapabilities>,
}

impl InitialContextSetupRequest {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::UeAggregateMaximumBitrate,
                Criticality::Reject,
                S1apIe::UeAggregateMaximumBitrate(self.ue_ambr),
            ),
            ProtocolIeField::new(
                ProtocolIeId::ERabToBeSetupListCtxtSuReq,
                Criticality::Reject,
                S1apIe::ERabToBeSetupListCtxtSuReq(self.e_rabs_to_be_setup.clone()),
            ),
            ProtocolIeField::new(
                ProtocolIeId::UeSecurityCapabilities,
                Criticality::Reject,
                S1apIe::UeSecurityCapabilities(self.ue_security_capabilities),
            ),
            ProtocolIeField::new(
                ProtocolIeId::SecurityKey,
                Criticality::Reject,
                S1apIe::SecurityKey(self.security_key),
            ),
        ];
        if let Some(hrl) = &self.handover_restriction_list {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::HandoverRestrictionList,
                Criticality::Ignore,
                S1apIe::HandoverRestrictionList(hrl.clone()),
            ));
        }
        if let Some(cap) = &self.ue_radio_capability {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::UeRadioCapability,
                Criticality::Ignore,
                S1apIe::UeRadioCapability(cap.clone()),
            ));
        }
        if let Some(spid) = self.subscriber_profile_id_for_rfp {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::SubscriberProfileIdForRfp,
                Criticality::Ignore,
                S1apIe::SubscriberProfileIdForRfp(spid),
            ));
        }
        if let Some(nr_cap) = self.nr_ue_security_capabilities {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::NrUeSecurityCapabilities,
                Criticality::Ignore,
                S1apIe::NrUeSecurityCapabilities(nr_cap),
            ));
        }
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::InitialContextSetup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::InitialContextSetup,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            ue_ambr: *extract_req!(
                msg,
                ProtocolIeId::UeAggregateMaximumBitrate,
                S1apIe::UeAggregateMaximumBitrate,
                "UEAggregateMaximumBitrate"
            )?,
            e_rabs_to_be_setup: extract_req!(
                msg,
                ProtocolIeId::ERabToBeSetupListCtxtSuReq,
                S1apIe::ERabToBeSetupListCtxtSuReq,
                "E-RABToBeSetupListCtxtSUReq"
            )?
            .clone(),
            ue_security_capabilities: *extract_req!(
                msg,
                ProtocolIeId::UeSecurityCapabilities,
                S1apIe::UeSecurityCapabilities,
                "UESecurityCapabilities"
            )?,
            security_key: *extract_req!(
                msg,
                ProtocolIeId::SecurityKey,
                S1apIe::SecurityKey,
                "SecurityKey"
            )?,
            handover_restriction_list: extract_opt!(
                msg,
                ProtocolIeId::HandoverRestrictionList,
                S1apIe::HandoverRestrictionList,
                "HandoverRestrictionList"
            )?
            .cloned(),
            ue_radio_capability: extract_opt!(
                msg,
                ProtocolIeId::UeRadioCapability,
                S1apIe::UeRadioCapability,
                "UERadioCapability"
            )?
            .cloned(),
            subscriber_profile_id_for_rfp: extract_opt!(
                msg,
                ProtocolIeId::SubscriberProfileIdForRfp,
                S1apIe::SubscriberProfileIdForRfp,
                "SubscriberProfileIDforRFP"
            )?
            .copied(),
            nr_ue_security_capabilities: extract_opt!(
                msg,
                ProtocolIeId::NrUeSecurityCapabilities,
                S1apIe::NrUeSecurityCapabilities,
                "NRUESecurityCapabilities"
            )?
            .copied(),
        })
    }
}

/// `InitialContextSetupResponse` (SuccessfulOutcome, ProcedureCode = 9, TS 36.413 §9.1.4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialContextSetupResponse {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub e_rabs_setup: Vec<ERabSetupItemCtxtSuRes>,
    pub e_rabs_failed_to_setup: Option<Vec<ERabItem>>,
}

impl InitialContextSetupResponse {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::ERabSetupListCtxtSuRes,
                Criticality::Ignore,
                S1apIe::ERabSetupListCtxtSuRes(self.e_rabs_setup.clone()),
            ),
        ];
        if let Some(failed) = &self.e_rabs_failed_to_setup {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabFailedToSetupListCtxtSuRes,
                Criticality::Ignore,
                S1apIe::ERabList(failed.clone()),
            ));
        }
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::InitialContextSetup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::SuccessfulOutcome,
            ProcedureCode::InitialContextSetup,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            e_rabs_setup: extract_req!(
                msg,
                ProtocolIeId::ERabSetupListCtxtSuRes,
                S1apIe::ERabSetupListCtxtSuRes,
                "E-RABSetupListCtxtSURes"
            )?
            .clone(),
            e_rabs_failed_to_setup: extract_opt!(
                msg,
                ProtocolIeId::ERabFailedToSetupListCtxtSuRes,
                S1apIe::ERabList,
                "E-RABFailedToSetupListCtxtSURes"
            )?
            .cloned(),
        })
    }
}

/// `InitialContextSetupFailure` (UnsuccessfulOutcome, ProcedureCode = 9, TS 36.413 §9.1.4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialContextSetupFailure {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub cause: Cause,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl InitialContextSetupFailure {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Cause,
                Criticality::Ignore,
                S1apIe::Cause(self.cause),
            ),
        ];
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::UnsuccessfulOutcome(S1apMessage::new(
            ProcedureCode::InitialContextSetup,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::UnsuccessfulOutcome,
            ProcedureCode::InitialContextSetup,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            cause: *extract_req!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?,
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `UEContextReleaseRequest` (InitiatingMessage, ProcedureCode = 18, TS 36.413 §9.1.4.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeContextReleaseRequest {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub cause: Cause,
}

impl UeContextReleaseRequest {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Cause,
                Criticality::Ignore,
                S1apIe::Cause(self.cause),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::UeContextReleaseRequest,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::UeContextReleaseRequest,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            cause: *extract_req!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?,
        })
    }
}

/// `UEContextReleaseCommand` (InitiatingMessage, ProcedureCode = 23, TS 36.413 §9.1.4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeContextReleaseCommand {
    pub ue_s1ap_ids: UeS1apIds,
    pub cause: Cause,
}

impl UeContextReleaseCommand {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::UeS1apIds,
                Criticality::Reject,
                S1apIe::UeS1apIds(self.ue_s1ap_ids),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Cause,
                Criticality::Ignore,
                S1apIe::Cause(self.cause),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::UeContextRelease,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::UeContextRelease,
        )?;
        Ok(Self {
            ue_s1ap_ids: *extract_req!(
                msg,
                ProtocolIeId::UeS1apIds,
                S1apIe::UeS1apIds,
                "UE-S1AP-IDs"
            )?,
            cause: *extract_req!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?,
        })
    }
}

/// `UEContextReleaseComplete` (SuccessfulOutcome, ProcedureCode = 23, TS 36.413 §9.1.4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeContextReleaseComplete {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl UeContextReleaseComplete {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
        ];
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::UeContextRelease,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::SuccessfulOutcome,
            ProcedureCode::UeContextRelease,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `Paging` (InitiatingMessage, ProcedureCode = 10, TS 36.413 §9.1.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paging {
    pub ue_identity_index_value: UeIdentityIndexValue,
    pub ue_paging_id: UePagingId,
    pub paging_drx: Option<PagingDrx>,
    pub cn_domain: CnDomain,
    pub tai_list: Vec<Tai>,
}

impl Paging {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::UeIdentityIndexValue,
                Criticality::Ignore,
                S1apIe::UeIdentityIndexValue(self.ue_identity_index_value),
            ),
            ProtocolIeField::new(
                ProtocolIeId::UePagingId,
                Criticality::Ignore,
                S1apIe::UePagingId(self.ue_paging_id.clone()),
            ),
        ];
        if let Some(drx) = self.paging_drx {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::PagingDrx,
                Criticality::Ignore,
                S1apIe::PagingDrx(drx),
            ));
        }
        ies.push(ProtocolIeField::new(
            ProtocolIeId::CnDomain,
            Criticality::Ignore,
            S1apIe::CnDomain(self.cn_domain),
        ));
        ies.push(ProtocolIeField::new(
            ProtocolIeId::TaiList,
            Criticality::Ignore,
            S1apIe::TaiList(self.tai_list.clone()),
        ));
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::Paging,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::InitiatingMessage, ProcedureCode::Paging)?;
        Ok(Self {
            ue_identity_index_value: *extract_req!(
                msg,
                ProtocolIeId::UeIdentityIndexValue,
                S1apIe::UeIdentityIndexValue,
                "UEIdentityIndexValue"
            )?,
            ue_paging_id: extract_req!(
                msg,
                ProtocolIeId::UePagingId,
                S1apIe::UePagingId,
                "UEPagingID"
            )?
            .clone(),
            paging_drx: extract_opt!(
                msg,
                ProtocolIeId::PagingDrx,
                S1apIe::PagingDrx,
                "PagingDRX"
            )?
            .copied(),
            cn_domain: *extract_req!(msg, ProtocolIeId::CnDomain, S1apIe::CnDomain, "CNDomain")?,
            tai_list: extract_req!(msg, ProtocolIeId::TaiList, S1apIe::TaiList, "TAIList")?
                .clone(),
        })
    }
}

/// `Reset` (InitiatingMessage, ProcedureCode = 14, TS 36.413 §9.1.8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reset {
    pub cause: Cause,
    pub reset_type: ResetType,
}

impl Reset {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::Cause,
                Criticality::Ignore,
                S1apIe::Cause(self.cause),
            ),
            ProtocolIeField::new(
                ProtocolIeId::ResetType,
                Criticality::Reject,
                S1apIe::ResetType(self.reset_type.clone()),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::Reset,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::InitiatingMessage, ProcedureCode::Reset)?;
        Ok(Self {
            cause: *extract_req!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?,
            reset_type: extract_req!(
                msg,
                ProtocolIeId::ResetType,
                S1apIe::ResetType,
                "ResetType"
            )?
            .clone(),
        })
    }
}

/// `ResetAcknowledge` (SuccessfulOutcome, ProcedureCode = 14, TS 36.413 §9.1.8.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResetAcknowledge {
    pub ue_associated_logical_s1_connection_list: Option<Vec<UeAssociatedLogicalS1ConnectionItem>>,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl ResetAcknowledge {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = Vec::new();
        if let Some(list) = &self.ue_associated_logical_s1_connection_list {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::UeAssociatedLogicalS1ConnectionListResAck,
                Criticality::Ignore,
                S1apIe::UeAssociatedLogicalS1ConnectionListResAck(list.clone()),
            ));
        }
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::Reset,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(pdu, PduChoice::SuccessfulOutcome, ProcedureCode::Reset)?;
        Ok(Self {
            ue_associated_logical_s1_connection_list: extract_opt!(
                msg,
                ProtocolIeId::UeAssociatedLogicalS1ConnectionListResAck,
                S1apIe::UeAssociatedLogicalS1ConnectionListResAck,
                "UE-associatedLogicalS1-ConnectionListResAck"
            )?
            .cloned(),
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `ErrorIndication` (InitiatingMessage, ProcedureCode = 15, TS 36.413 §9.1.8.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrorIndication {
    pub mme_ue_s1ap_id: Option<u32>,
    pub enb_ue_s1ap_id: Option<u32>,
    pub cause: Option<Cause>,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl ErrorIndication {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = Vec::new();
        if let Some(mme_id) = self.mme_ue_s1ap_id {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(mme_id),
            ));
        }
        if let Some(enb_id) = self.enb_ue_s1ap_id {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(enb_id),
            ));
        }
        if let Some(cause) = self.cause {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::Cause,
                Criticality::Ignore,
                S1apIe::Cause(cause),
            ));
        }
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::ErrorIndication,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::ErrorIndication,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: extract_opt!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?
            .copied(),
            enb_ue_s1ap_id: extract_opt!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?
            .copied(),
            cause: extract_opt!(msg, ProtocolIeId::Cause, S1apIe::Cause, "Cause")?.copied(),
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `UECapabilityInfoIndication` (InitiatingMessage, ProcedureCode = 22, TS 36.413 §9.1.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UeCapabilityInfoIndication {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub ue_radio_capability: Bytes,
}

impl UeCapabilityInfoIndication {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::UeRadioCapability,
                Criticality::Ignore,
                S1apIe::UeRadioCapability(self.ue_radio_capability.clone()),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::UeCapabilityInfoIndication,
            Criticality::Ignore,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::UeCapabilityInfoIndication,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            ue_radio_capability: extract_req!(
                msg,
                ProtocolIeId::UeRadioCapability,
                S1apIe::UeRadioCapability,
                "UERadioCapability"
            )?
            .clone(),
        })
    }
}

/// `PathSwitchRequest` (InitiatingMessage, ProcedureCode = 3, TS 36.413 §9.1.5.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSwitchRequest {
    pub enb_ue_s1ap_id: u32,
    pub e_rabs_to_be_switched_dl: Vec<ERabToBeSwitchedDlItem>,
    pub source_mme_ue_s1ap_id: u32,
    pub eutran_cgi: EutranCgi,
    pub tai: Tai,
    pub ue_security_capabilities: UeSecurityCapabilities,
}

impl PathSwitchRequest {
    pub fn to_pdu(&self) -> S1apPdu {
        let ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::ERabToBeSwitchedDlList,
                Criticality::Reject,
                S1apIe::ERabToBeSwitchedDlList(self.e_rabs_to_be_switched_dl.clone()),
            ),
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.source_mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EutranCgi,
                Criticality::Ignore,
                S1apIe::EutranCgi(self.eutran_cgi),
            ),
            ProtocolIeField::new(
                ProtocolIeId::Tai,
                Criticality::Ignore,
                S1apIe::Tai(self.tai),
            ),
            ProtocolIeField::new(
                ProtocolIeId::UeSecurityCapabilities,
                Criticality::Ignore,
                S1apIe::UeSecurityCapabilities(self.ue_security_capabilities),
            ),
        ];
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::PathSwitchRequest,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::PathSwitchRequest,
        )?;
        Ok(Self {
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            e_rabs_to_be_switched_dl: extract_req!(
                msg,
                ProtocolIeId::ERabToBeSwitchedDlList,
                S1apIe::ERabToBeSwitchedDlList,
                "E-RABToBeSwitchedDLList"
            )?
            .clone(),
            source_mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "SourceMME-UE-S1AP-ID"
            )?,
            eutran_cgi: *extract_req!(
                msg,
                ProtocolIeId::EutranCgi,
                S1apIe::EutranCgi,
                "EUTRAN-CGI"
            )?,
            tai: *extract_req!(msg, ProtocolIeId::Tai, S1apIe::Tai, "TAI")?,
            ue_security_capabilities: *extract_req!(
                msg,
                ProtocolIeId::UeSecurityCapabilities,
                S1apIe::UeSecurityCapabilities,
                "UESecurityCapabilities"
            )?,
        })
    }
}

/// `PathSwitchRequestAcknowledge` (SuccessfulOutcome, ProcedureCode = 3, TS 36.413 §9.1.5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSwitchRequestAcknowledge {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub ue_ambr: Option<UeAggregateMaximumBitrate>,
    pub e_rabs_to_be_switched_ul: Option<Vec<ERabToBeSwitchedUlItem>>,
    pub e_rabs_to_be_released: Option<Vec<ERabItem>>,
    pub security_context: SecurityContext,
    pub criticality_diagnostics: Option<CriticalityDiagnostics>,
}

impl PathSwitchRequestAcknowledge {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
        ];
        if let Some(ambr) = self.ue_ambr {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::UeAggregateMaximumBitrate,
                Criticality::Ignore,
                S1apIe::UeAggregateMaximumBitrate(ambr),
            ));
        }
        if let Some(ul) = &self.e_rabs_to_be_switched_ul {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabToBeSwitchedUlList,
                Criticality::Ignore,
                S1apIe::ERabToBeSwitchedUlList(ul.clone()),
            ));
        }
        if let Some(rel) = &self.e_rabs_to_be_released {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabToBeReleasedList,
                Criticality::Ignore,
                S1apIe::ERabList(rel.clone()),
            ));
        }
        ies.push(ProtocolIeField::new(
            ProtocolIeId::SecurityContext,
            Criticality::Reject,
            S1apIe::SecurityContext(self.security_context),
        ));
        if let Some(cd) = &self.criticality_diagnostics {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::CriticalityDiagnostics,
                Criticality::Ignore,
                S1apIe::CriticalityDiagnostics(cd.clone()),
            ));
        }
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::PathSwitchRequest,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::SuccessfulOutcome,
            ProcedureCode::PathSwitchRequest,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            ue_ambr: extract_opt!(
                msg,
                ProtocolIeId::UeAggregateMaximumBitrate,
                S1apIe::UeAggregateMaximumBitrate,
                "UEAggregateMaximumBitrate"
            )?
            .copied(),
            e_rabs_to_be_switched_ul: extract_opt!(
                msg,
                ProtocolIeId::ERabToBeSwitchedUlList,
                S1apIe::ERabToBeSwitchedUlList,
                "E-RABToBeSwitchedULList"
            )?
            .cloned(),
            e_rabs_to_be_released: extract_opt!(
                msg,
                ProtocolIeId::ERabToBeReleasedList,
                S1apIe::ERabList,
                "E-RABToBeReleasedList"
            )?
            .cloned(),
            security_context: *extract_req!(
                msg,
                ProtocolIeId::SecurityContext,
                S1apIe::SecurityContext,
                "SecurityContext"
            )?,
            criticality_diagnostics: extract_opt!(
                msg,
                ProtocolIeId::CriticalityDiagnostics,
                S1apIe::CriticalityDiagnostics,
                "CriticalityDiagnostics"
            )?
            .cloned(),
        })
    }
}

/// `E-RABModificationIndication` (InitiatingMessage, ProcedureCode = 50, EN-DC Option 3x, TS 36.413 §9.1.3.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ERabModificationIndication {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub e_rabs_to_be_modified: Vec<ERabToBeModifiedItemBearerModInd>,
    pub e_rabs_not_to_be_modified: Option<Vec<ERabToBeModifiedItemBearerModInd>>,
}

impl ERabModificationIndication {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Reject,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Reject,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::ERabToBeModifiedListBearerModInd,
                Criticality::Reject,
                S1apIe::ERabToBeModifiedListBearerModInd(self.e_rabs_to_be_modified.clone()),
            ),
        ];
        if let Some(not_mod) = &self.e_rabs_not_to_be_modified {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabNotToBeModifiedListBearerModInd,
                Criticality::Reject,
                S1apIe::ERabNotToBeModifiedListBearerModInd(not_mod.clone()),
            ));
        }
        S1apPdu::InitiatingMessage(S1apMessage::new(
            ProcedureCode::ERabModificationIndication,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::InitiatingMessage,
            ProcedureCode::ERabModificationIndication,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            e_rabs_to_be_modified: extract_req!(
                msg,
                ProtocolIeId::ERabToBeModifiedListBearerModInd,
                S1apIe::ERabToBeModifiedListBearerModInd,
                "E-RABToBeModifiedListBearerModInd"
            )?
            .clone(),
            e_rabs_not_to_be_modified: extract_opt!(
                msg,
                ProtocolIeId::ERabNotToBeModifiedListBearerModInd,
                S1apIe::ERabNotToBeModifiedListBearerModInd,
                "E-RABNotToBeModifiedListBearerModInd"
            )?
            .cloned(),
        })
    }
}

/// `E-RABModificationConfirm` (SuccessfulOutcome, ProcedureCode = 50, EN-DC Option 3x, TS 36.413 §9.1.3.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ERabModificationConfirm {
    pub mme_ue_s1ap_id: u32,
    pub enb_ue_s1ap_id: u32,
    pub e_rabs_modified: Option<Vec<ERabModifyItemBearerModConf>>,
    pub e_rabs_failed_to_modify: Option<Vec<ERabItem>>,
    pub e_rabs_to_be_released: Option<Vec<ERabItem>>,
}

impl ERabModificationConfirm {
    pub fn to_pdu(&self) -> S1apPdu {
        let mut ies = vec![
            ProtocolIeField::new(
                ProtocolIeId::MmeUeS1apId,
                Criticality::Ignore,
                S1apIe::MmeUeS1apId(self.mme_ue_s1ap_id),
            ),
            ProtocolIeField::new(
                ProtocolIeId::EnbUeS1apId,
                Criticality::Ignore,
                S1apIe::EnbUeS1apId(self.enb_ue_s1ap_id),
            ),
        ];
        if let Some(modified) = &self.e_rabs_modified {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabModifyListBearerModConf,
                Criticality::Ignore,
                S1apIe::ERabModifyListBearerModConf(modified.clone()),
            ));
        }
        if let Some(failed) = &self.e_rabs_failed_to_modify {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabFailedToModifyListBearerModConf,
                Criticality::Ignore,
                S1apIe::ERabList(failed.clone()),
            ));
        }
        if let Some(released) = &self.e_rabs_to_be_released {
            ies.push(ProtocolIeField::new(
                ProtocolIeId::ERabToBeReleasedListBearerModConf,
                Criticality::Ignore,
                S1apIe::ERabList(released.clone()),
            ));
        }
        S1apPdu::SuccessfulOutcome(S1apMessage::new(
            ProcedureCode::ERabModificationIndication,
            Criticality::Reject,
            ies,
        ))
    }

    pub fn from_pdu(pdu: &S1apPdu) -> Result<Self, S1apError> {
        let msg = expect_pdu(
            pdu,
            PduChoice::SuccessfulOutcome,
            ProcedureCode::ERabModificationIndication,
        )?;
        Ok(Self {
            mme_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::MmeUeS1apId,
                S1apIe::MmeUeS1apId,
                "MME-UE-S1AP-ID"
            )?,
            enb_ue_s1ap_id: *extract_req!(
                msg,
                ProtocolIeId::EnbUeS1apId,
                S1apIe::EnbUeS1apId,
                "eNB-UE-S1AP-ID"
            )?,
            e_rabs_modified: extract_opt!(
                msg,
                ProtocolIeId::ERabModifyListBearerModConf,
                S1apIe::ERabModifyListBearerModConf,
                "E-RABModifyListBearerModConf"
            )?
            .cloned(),
            e_rabs_failed_to_modify: extract_opt!(
                msg,
                ProtocolIeId::ERabFailedToModifyListBearerModConf,
                S1apIe::ERabList,
                "E-RABFailedToModifyListBearerModConf"
            )?
            .cloned(),
            e_rabs_to_be_released: extract_opt!(
                msg,
                ProtocolIeId::ERabToBeReleasedListBearerModConf,
                S1apIe::ERabList,
                "E-RABToBeReleasedListBearerModConf"
            )?
            .cloned(),
        })
    }
}
