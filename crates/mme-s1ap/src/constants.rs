//! 3GPP TS 36.413 (Rel-15/16) S1AP constants: ProcedureCode, ProtocolIE-ID, Criticality, PduChoice.
//!
//! Values match `kb/dictionaries/s1ap_procedures.json` and `kb/dictionaries/s1ap_ie_ids.json`.

use serde::{Deserialize, Serialize};

use crate::error::S1apError;

/// Top-level `S1AP-PDU` CHOICE discriminant (TS 36.413 §9.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PduChoice {
    InitiatingMessage = 0,
    SuccessfulOutcome = 1,
    UnsuccessfulOutcome = 2,
}

impl PduChoice {
    /// Number of root alternatives in `S1AP-PDU` CHOICE.
    pub const ROOT_COUNT: u32 = 3;

    /// Converts a wire CHOICE index (`0..=2`) to `PduChoice`.
    pub fn from_u8(v: u8) -> Result<Self, S1apError> {
        match v {
            0 => Ok(Self::InitiatingMessage),
            1 => Ok(Self::SuccessfulOutcome),
            2 => Ok(Self::UnsuccessfulOutcome),
            other => Err(S1apError::InvalidDiscriminant {
                context: "S1AP-PDU CHOICE",
                value: u64::from(other),
            }),
        }
    }

    /// Returns the numeric CHOICE index (`0..=2`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// S1AP `Criticality` (TS 36.413 §9.3.1, non-extensible ENUMERATED: `reject(0), ignore(1), notify(2)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum Criticality {
    Reject = 0,
    Ignore = 1,
    Notify = 2,
}

impl Criticality {
    /// Number of enumerated values (non-extensible, encoded in 2 bits).
    pub const COUNT: u32 = 3;

    /// Converts a 2-bit APER enumerated index (`0..=2`) to `Criticality`.
    pub fn from_u8(v: u8) -> Result<Self, S1apError> {
        match v {
            0 => Ok(Self::Reject),
            1 => Ok(Self::Ignore),
            2 => Ok(Self::Notify),
            other => Err(S1apError::InvalidDiscriminant {
                context: "Criticality",
                value: u64::from(other),
            }),
        }
    }

    /// Returns the numeric APER index (`0..=2`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 3GPP TS 36.413 §9.3.6 Elementary Procedure Codes (`ProcedureCode ::= INTEGER (0..255)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProcedureCode {
    HandoverPreparation = 0,
    HandoverResourceAllocation = 1,
    HandoverNotification = 2,
    PathSwitchRequest = 3,
    HandoverCancel = 4,
    ERabSetup = 5,
    ERabModify = 6,
    ERabRelease = 7,
    ERabReleaseIndication = 8,
    InitialContextSetup = 9,
    Paging = 10,
    DownlinkNasTransport = 11,
    InitialUeMessage = 12,
    UplinkNasTransport = 13,
    Reset = 14,
    ErrorIndication = 15,
    NasNonDeliveryIndication = 16,
    S1Setup = 17,
    UeContextReleaseRequest = 18,
    DownlinkS1Cdma2000Tunnelling = 19,
    UplinkS1Cdma2000Tunnelling = 20,
    UeContextModification = 21,
    UeCapabilityInfoIndication = 22,
    UeContextRelease = 23,
    EnbStatusTransfer = 24,
    MmeStatusTransfer = 25,
    DeactivateTrace = 26,
    TraceStart = 27,
    TraceFailureIndication = 28,
    EnbConfigurationUpdate = 29,
    MmeConfigurationUpdate = 30,
    LocationReportingControl = 31,
    LocationReportingFailureIndication = 32,
    LocationReport = 33,
    OverloadStart = 34,
    OverloadStop = 35,
    WriteReplaceWarning = 36,
    EnbDirectInformationTransfer = 37,
    MmeDirectInformationTransfer = 38,
    PrivateMessage = 39,
    EnbConfigurationTransfer = 40,
    MmeConfigurationTransfer = 41,
    CellTrafficTrace = 42,
    Kill = 43,
    DownlinkUeAssociatedLppaTransport = 44,
    UplinkUeAssociatedLppaTransport = 45,
    DownlinkNonUeAssociatedLppaTransport = 46,
    UplinkNonUeAssociatedLppaTransport = 47,
    UeRadioCapabilityMatch = 48,
    PwsRestartIndication = 49,
    ERabModificationIndication = 50,
    PwsFailureIndication = 51,
    RerouteNasRequest = 52,
    UeContextModificationIndication = 53,
    ConnectionEstablishmentIndication = 54,
    UeContextSuspend = 55,
    UeContextResume = 56,
    NasDeliveryIndication = 57,
    RetrieveUeInformation = 58,
    UeInformationTransfer = 59,
    EnbCpRelocationIndication = 60,
    MmeCpRelocationIndication = 61,
    SecondaryRatDataUsageReport = 62,
}

impl ProcedureCode {
    /// Converts a raw `u8` procedure code into a known `ProcedureCode` if defined in TS 36.413 R15/R16.
    pub fn from_u8(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::HandoverPreparation),
            1 => Some(Self::HandoverResourceAllocation),
            2 => Some(Self::HandoverNotification),
            3 => Some(Self::PathSwitchRequest),
            4 => Some(Self::HandoverCancel),
            5 => Some(Self::ERabSetup),
            6 => Some(Self::ERabModify),
            7 => Some(Self::ERabRelease),
            8 => Some(Self::ERabReleaseIndication),
            9 => Some(Self::InitialContextSetup),
            10 => Some(Self::Paging),
            11 => Some(Self::DownlinkNasTransport),
            12 => Some(Self::InitialUeMessage),
            13 => Some(Self::UplinkNasTransport),
            14 => Some(Self::Reset),
            15 => Some(Self::ErrorIndication),
            16 => Some(Self::NasNonDeliveryIndication),
            17 => Some(Self::S1Setup),
            18 => Some(Self::UeContextReleaseRequest),
            19 => Some(Self::DownlinkS1Cdma2000Tunnelling),
            20 => Some(Self::UplinkS1Cdma2000Tunnelling),
            21 => Some(Self::UeContextModification),
            22 => Some(Self::UeCapabilityInfoIndication),
            23 => Some(Self::UeContextRelease),
            24 => Some(Self::EnbStatusTransfer),
            25 => Some(Self::MmeStatusTransfer),
            26 => Some(Self::DeactivateTrace),
            27 => Some(Self::TraceStart),
            28 => Some(Self::TraceFailureIndication),
            29 => Some(Self::EnbConfigurationUpdate),
            30 => Some(Self::MmeConfigurationUpdate),
            31 => Some(Self::LocationReportingControl),
            32 => Some(Self::LocationReportingFailureIndication),
            33 => Some(Self::LocationReport),
            34 => Some(Self::OverloadStart),
            35 => Some(Self::OverloadStop),
            36 => Some(Self::WriteReplaceWarning),
            37 => Some(Self::EnbDirectInformationTransfer),
            38 => Some(Self::MmeDirectInformationTransfer),
            39 => Some(Self::PrivateMessage),
            40 => Some(Self::EnbConfigurationTransfer),
            41 => Some(Self::MmeConfigurationTransfer),
            42 => Some(Self::CellTrafficTrace),
            43 => Some(Self::Kill),
            44 => Some(Self::DownlinkUeAssociatedLppaTransport),
            45 => Some(Self::UplinkUeAssociatedLppaTransport),
            46 => Some(Self::DownlinkNonUeAssociatedLppaTransport),
            47 => Some(Self::UplinkNonUeAssociatedLppaTransport),
            48 => Some(Self::UeRadioCapabilityMatch),
            49 => Some(Self::PwsRestartIndication),
            50 => Some(Self::ERabModificationIndication),
            51 => Some(Self::PwsFailureIndication),
            52 => Some(Self::RerouteNasRequest),
            53 => Some(Self::UeContextModificationIndication),
            54 => Some(Self::ConnectionEstablishmentIndication),
            55 => Some(Self::UeContextSuspend),
            56 => Some(Self::UeContextResume),
            57 => Some(Self::NasDeliveryIndication),
            58 => Some(Self::RetrieveUeInformation),
            59 => Some(Self::UeInformationTransfer),
            60 => Some(Self::EnbCpRelocationIndication),
            61 => Some(Self::MmeCpRelocationIndication),
            62 => Some(Self::SecondaryRatDataUsageReport),
            _ => None,
        }
    }

    /// Returns the raw `u8` procedure code.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the standard TS 36.413 procedure-level criticality.
    pub const fn default_criticality(self) -> Criticality {
        match self {
            Self::HandoverPreparation
            | Self::HandoverResourceAllocation
            | Self::PathSwitchRequest
            | Self::HandoverCancel
            | Self::ERabSetup
            | Self::ERabModify
            | Self::ERabRelease
            | Self::InitialContextSetup
            | Self::Reset
            | Self::S1Setup
            | Self::UeContextModification
            | Self::UeContextRelease
            | Self::EnbConfigurationUpdate
            | Self::MmeConfigurationUpdate
            | Self::OverloadStop
            | Self::WriteReplaceWarning
            | Self::Kill
            | Self::UeRadioCapabilityMatch
            | Self::ERabModificationIndication
            | Self::RerouteNasRequest
            | Self::UeContextModificationIndication
            | Self::ConnectionEstablishmentIndication
            | Self::UeContextSuspend
            | Self::UeContextResume
            | Self::RetrieveUeInformation
            | Self::UeInformationTransfer
            | Self::EnbCpRelocationIndication
            | Self::MmeCpRelocationIndication => Criticality::Reject,
            _ => Criticality::Ignore,
        }
    }
}

/// 3GPP TS 36.413 §9.3.6 `ProtocolIE-ID` constants (`INTEGER (0..65535)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum ProtocolIeId {
    MmeUeS1apId = 0,
    HandoverType = 1,
    Cause = 2,
    SourceId = 3,
    TargetId = 4,
    EnbUeS1apId = 8,
    ERabSubjecttoDataForwardingList = 12,
    ERabtoReleaseListHoCmd = 13,
    ERabDataForwardingItem = 14,
    ERabReleaseItemBearerRelComp = 15,
    ERabToBeSetupListBearerSuReq = 16,
    ERabToBeSetupItemBearerSuReq = 17,
    ERabAdmittedList = 18,
    ERabFailedToSetupListHoReqAck = 19,
    ERabAdmittedItem = 20,
    ERabFailedtoSetupItemHoReqAck = 21,
    ERabToBeSwitchedDlList = 22,
    ERabToBeSwitchedDlItem = 23,
    ERabToBeSetupListCtxtSuReq = 24,
    NasPdu = 26,
    ERabSetupListBearerSuRes = 28,
    ERabFailedToSetupListBearerSuRes = 29,
    ERabToBeModifiedListBearerModReq = 30,
    ERabModifyListBearerModRes = 31,
    ERabFailedToModifyList = 32,
    ERabToBeReleasedList = 33,
    ERabFailedToReleaseList = 34,
    ERabItem = 35,
    ERabToBeModifiedItemBearerModReq = 36,
    ERabModifyItemBearerModRes = 37,
    ERabSetupItemBearerSuRes = 39,
    SecurityContext = 40,
    HandoverRestrictionList = 41,
    UePagingId = 43,
    PagingDrx = 44,
    TaiList = 46,
    TaiItem = 47,
    ERabFailedToSetupListCtxtSuRes = 48,
    ERabSetupItemCtxtSuRes = 50,
    ERabSetupListCtxtSuRes = 51,
    ERabToBeSetupItemCtxtSuReq = 52,
    ERabToBeSetupListHoReq = 53,
    ERabToBeSetupItemHoReq = 54,
    CriticalityDiagnostics = 58,
    GlobalEnbId = 59,
    EnbName = 60,
    MmeName = 61,
    SupportedTas = 64,
    TimeToWait = 65,
    UeAggregateMaximumBitrate = 66,
    Tai = 67,
    ERabReleaseListBearerRelComp = 69,
    SecurityKey = 73,
    UeRadioCapability = 74,
    GummeiId = 75,
    UeIdentityIndexValue = 80,
    RelativeMmeCapacity = 87,
    BearersSubjectToStatusTransferItem = 89,
    EnbStatusTransferTransparentContainer = 90,
    UeAssociatedLogicalS1ConnectionItem = 91,
    ResetType = 92,
    UeAssociatedLogicalS1ConnectionListResAck = 93,
    ERabToBeSwitchedUlItem = 94,
    ERabToBeSwitchedUlList = 95,
    STmsi = 96,
    UeS1apIds = 99,
    EutranCgi = 100,
    OverloadResponse = 101,
    SourceToTargetTransparentContainer = 104,
    ServedGummeis = 105,
    SubscriberProfileIdForRfp = 106,
    UeSecurityCapabilities = 107,
    CnDomain = 109,
    ERabReleasedList = 110,
    TargetToSourceTransparentContainer = 123,
    RrcEstablishmentCause = 134,
    DefaultPagingDrx = 137,
    MaskedImeisv = 192,
    ERabToBeModifiedListBearerModInd = 199,
    ERabToBeModifiedItemBearerModInd = 200,
    ERabNotToBeModifiedListBearerModInd = 201,
    ERabNotToBeModifiedItemBearerModInd = 202,
    ERabModifyListBearerModConf = 203,
    ERabModifyItemBearerModConf = 204,
    ERabFailedToModifyListBearerModConf = 205,
    ERabToBeReleasedListBearerModConf = 210,
    DlCpSecurityInformation = 253,
    ExtendedUeAggregateMaximumBitRateDl = 259,
    ExtendedUeAggregateMaximumBitRateUl = 260,
    NrRestrictionInEpsAsSecondaryRat = 261,
    SecondaryRatDataUsageReportList = 264,
    SecondaryRatDataUsageReportItem = 265,
    HandoverFlag = 266,
    ERabUsageReportItem = 267,
    SecondaryRatDataUsageRequest = 268,
    NrUeSecurityCapabilities = 269,
}

impl ProtocolIeId {
    /// Returns the numeric `ProtocolIE-ID`.
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Attempts to map a numeric `u16` to a known `ProtocolIeId`.
    pub fn from_u16(id: u16) -> Option<Self> {
        match id {
            0 => Some(Self::MmeUeS1apId),
            1 => Some(Self::HandoverType),
            2 => Some(Self::Cause),
            3 => Some(Self::SourceId),
            4 => Some(Self::TargetId),
            8 => Some(Self::EnbUeS1apId),
            12 => Some(Self::ERabSubjecttoDataForwardingList),
            13 => Some(Self::ERabtoReleaseListHoCmd),
            14 => Some(Self::ERabDataForwardingItem),
            15 => Some(Self::ERabReleaseItemBearerRelComp),
            16 => Some(Self::ERabToBeSetupListBearerSuReq),
            17 => Some(Self::ERabToBeSetupItemBearerSuReq),
            18 => Some(Self::ERabAdmittedList),
            19 => Some(Self::ERabFailedToSetupListHoReqAck),
            20 => Some(Self::ERabAdmittedItem),
            21 => Some(Self::ERabFailedtoSetupItemHoReqAck),
            22 => Some(Self::ERabToBeSwitchedDlList),
            23 => Some(Self::ERabToBeSwitchedDlItem),
            24 => Some(Self::ERabToBeSetupListCtxtSuReq),
            26 => Some(Self::NasPdu),
            28 => Some(Self::ERabSetupListBearerSuRes),
            29 => Some(Self::ERabFailedToSetupListBearerSuRes),
            30 => Some(Self::ERabToBeModifiedListBearerModReq),
            31 => Some(Self::ERabModifyListBearerModRes),
            32 => Some(Self::ERabFailedToModifyList),
            33 => Some(Self::ERabToBeReleasedList),
            34 => Some(Self::ERabFailedToReleaseList),
            35 => Some(Self::ERabItem),
            36 => Some(Self::ERabToBeModifiedItemBearerModReq),
            37 => Some(Self::ERabModifyItemBearerModRes),
            39 => Some(Self::ERabSetupItemBearerSuRes),
            40 => Some(Self::SecurityContext),
            41 => Some(Self::HandoverRestrictionList),
            43 => Some(Self::UePagingId),
            44 => Some(Self::PagingDrx),
            46 => Some(Self::TaiList),
            47 => Some(Self::TaiItem),
            48 => Some(Self::ERabFailedToSetupListCtxtSuRes),
            50 => Some(Self::ERabSetupItemCtxtSuRes),
            51 => Some(Self::ERabSetupListCtxtSuRes),
            52 => Some(Self::ERabToBeSetupItemCtxtSuReq),
            53 => Some(Self::ERabToBeSetupListHoReq),
            54 => Some(Self::ERabToBeSetupItemHoReq),
            58 => Some(Self::CriticalityDiagnostics),
            59 => Some(Self::GlobalEnbId),
            60 => Some(Self::EnbName),
            61 => Some(Self::MmeName),
            64 => Some(Self::SupportedTas),
            65 => Some(Self::TimeToWait),
            66 => Some(Self::UeAggregateMaximumBitrate),
            67 => Some(Self::Tai),
            69 => Some(Self::ERabReleaseListBearerRelComp),
            73 => Some(Self::SecurityKey),
            74 => Some(Self::UeRadioCapability),
            75 => Some(Self::GummeiId),
            80 => Some(Self::UeIdentityIndexValue),
            87 => Some(Self::RelativeMmeCapacity),
            89 => Some(Self::BearersSubjectToStatusTransferItem),
            90 => Some(Self::EnbStatusTransferTransparentContainer),
            91 => Some(Self::UeAssociatedLogicalS1ConnectionItem),
            92 => Some(Self::ResetType),
            93 => Some(Self::UeAssociatedLogicalS1ConnectionListResAck),
            94 => Some(Self::ERabToBeSwitchedUlItem),
            95 => Some(Self::ERabToBeSwitchedUlList),
            96 => Some(Self::STmsi),
            99 => Some(Self::UeS1apIds),
            100 => Some(Self::EutranCgi),
            101 => Some(Self::OverloadResponse),
            104 => Some(Self::SourceToTargetTransparentContainer),
            105 => Some(Self::ServedGummeis),
            106 => Some(Self::SubscriberProfileIdForRfp),
            107 => Some(Self::UeSecurityCapabilities),
            109 => Some(Self::CnDomain),
            110 => Some(Self::ERabReleasedList),
            123 => Some(Self::TargetToSourceTransparentContainer),
            134 => Some(Self::RrcEstablishmentCause),
            137 => Some(Self::DefaultPagingDrx),
            192 => Some(Self::MaskedImeisv),
            199 => Some(Self::ERabToBeModifiedListBearerModInd),
            200 => Some(Self::ERabToBeModifiedItemBearerModInd),
            201 => Some(Self::ERabNotToBeModifiedListBearerModInd),
            202 => Some(Self::ERabNotToBeModifiedItemBearerModInd),
            203 => Some(Self::ERabModifyListBearerModConf),
            204 => Some(Self::ERabModifyItemBearerModConf),
            205 => Some(Self::ERabFailedToModifyListBearerModConf),
            210 => Some(Self::ERabToBeReleasedListBearerModConf),
            253 => Some(Self::DlCpSecurityInformation),
            259 => Some(Self::ExtendedUeAggregateMaximumBitRateDl),
            260 => Some(Self::ExtendedUeAggregateMaximumBitRateUl),
            261 => Some(Self::NrRestrictionInEpsAsSecondaryRat),
            264 => Some(Self::SecondaryRatDataUsageReportList),
            265 => Some(Self::SecondaryRatDataUsageReportItem),
            266 => Some(Self::HandoverFlag),
            267 => Some(Self::ERabUsageReportItem),
            268 => Some(Self::SecondaryRatDataUsageRequest),
            269 => Some(Self::NrUeSecurityCapabilities),
            _ => None,
        }
    }
}
